/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Memory-pressure stall accounting — the PSI-equivalent `some` signal
 * (atrium-memory-pressure.md, modelled deterministically in gpusim
 * engine/src/pressure.rs). Bracketed at the memory-reclaim sleep points in
 * vm_page.c, this measures the wall-clock time during which at least one thread
 * is blocked waiting on memory — the productivity-loss signal a federated memory
 * controller / OOM policy consumes, in place of the misleading free-page count.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/callout.h>
#include <sys/conf.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/pcpu.h>
#include <sys/proc.h>
#include <sys/racct.h>
#include <sys/sbuf.h>
#include <sys/smp.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/ucred.h>
#include <sys/pressure.h>


/*
 * `some` accounting: nstalled is the count of threads currently blocked on
 * memory; some_ns accumulates wall-clock nanoseconds during which nstalled > 0
 * (the PSI `some` definition — wall time with at least one stall, NOT a sum of
 * per-thread stall times). The 0->1 transition starts the clock, 1->0 stops it
 * and banks the interval. A leaf mutex serializes the transition with the count.
 */
static struct mtx pressure_mtx;
MTX_SYSINIT(pressure_mtx, &pressure_mtx, "mem pressure", MTX_DEF);

static int		pressure_nstalled;	/* threads currently stalled */
static sbintime_t	pressure_some_since;	/* sbinuptime at the 0->1 edge */
static uint64_t		pressure_some_ns;	/* banked wall-ns with >=1 stalled */

/*
 * `full` (PSI full): wall-time during which a thread is blocked on memory AND no
 * CPU is doing productive work — nothing is progressing because the only things
 * that want the CPU are stalled. "Productive" excludes the idle thread and the
 * pagedaemon (reclaim is not progress). Sampled at the scheduler control cadence
 * via pressure_sample_cpus(); ended promptly when the last staller exits.
 */
static sbintime_t	pressure_full_last;	/* sbinuptime at the previous sample */
static uint64_t		pressure_full_ns;	/* banked wall-ns fully stalled */

static uint64_t		pressure_jail_slots_reclaimed;

/*
 * Per-jail `some` attribution — the federation-member granularity (jails are the
 * Atrium app/member unit). A fixed table (the energy_members pattern: no pr_osd
 * lifecycle, no malloc in the stall path), claimed on a jail's first stall and
 * updated under pressure_mtx. Dead jails (nstalled == 0 and gone from prison0)
 * are swept by pressure_reclaim_dead_jails() keeping lock order allprison_lock ->
 * pressure_mtx so destroyed ephemeral jails never exhaust PRESSURE_MAX_JAILS.
 * PRESSURE_MAX_JAILS comes from <sys/pressure.h> (shared with the ioctl ABI).
 */
static struct pressure_jail {
	int		jid;
	bool		used;
	int		nstalled;
	sbintime_t	some_since;
	uint64_t	some_ns;
	uint64_t	full_ns;	/* wall-ns this jail was fully stalled */
	/* decaying `full` averages (fixed-point, like the global ones) so a per-jail
	 * consumer gets a directly-usable RATE, not a raw counter — the Linux PSI
	 * per-cgroup avg10/60/300 analog. Folded by the 1 s aggregation callout. */
	uint32_t	full_avg10, full_avg60, full_avg300;
	uint64_t	last_full_ns;	/* clamped full_ns at the previous sample */
} pressure_jails[PRESSURE_MAX_JAILS];

/*
 * Reclaim slots belonging to destroyed jails.
 * Lock order: allprison_lock (shared) -> pr->pr_mtx (via prison_find_child,
 * released immediately) and separately allprison_lock -> pressure_mtx (leaf).
 * NEVER called from pressure_mem_enter()/exit() (which only take pressure_mtx).
 * When `nonblocking` is true (1 s softclock callout), uses sx_try_slock so we
 * never sleep inside callout context.
 */
static void
pressure_reclaim_dead_jails(bool nonblocking)
{
	int cand_jid[PRESSURE_MAX_JAILS];
	bool dead[PRESSURE_MAX_JAILS];
	struct prison *pr;
	int i;

	if (nonblocking) {
		if (!sx_try_slock(&allprison_lock))
			return;
	} else {
		sx_slock(&allprison_lock);
	}

	mtx_lock(&pressure_mtx);
	for (i = 0; i < PRESSURE_MAX_JAILS; i++) {
		struct pressure_jail *pj = &pressure_jails[i];

		cand_jid[i] = (pj->used && pj->jid > 0 && pj->nstalled == 0) ?
		    pj->jid : 0;
		dead[i] = false;
	}
	mtx_unlock(&pressure_mtx);

	for (i = 0; i < PRESSURE_MAX_JAILS; i++) {
		if (cand_jid[i] <= 0)
			continue;
		pr = prison_find_child(&prison0, cand_jid[i]);
		if (pr == NULL) {
			dead[i] = true;
		} else {
			if (!prison_isalive(pr))
				dead[i] = true;
			mtx_unlock(&pr->pr_mtx);
		}
	}

	mtx_lock(&pressure_mtx);
	for (i = 0; i < PRESSURE_MAX_JAILS; i++) {
		struct pressure_jail *pj = &pressure_jails[i];

		if (!dead[i] || !pj->used || pj->jid != cand_jid[i] ||
		    pj->nstalled != 0)
			continue;
		pj->used = false;
		pj->jid = 0;
		pj->nstalled = 0;
		pj->some_since = 0;
		pj->some_ns = 0;
		pj->full_ns = 0;
		pj->full_avg10 = 0;
		pj->full_avg60 = 0;
		pj->full_avg300 = 0;
		pj->last_full_ns = 0;
		pressure_jail_slots_reclaimed++;
	}
	mtx_unlock(&pressure_mtx);

	sx_sunlock(&allprison_lock);
}

/* The current thread's jail id (0 = host/prison0). */
static int
pressure_curjid(void)
{
	struct prison *pr = curthread->td_ucred->cr_prison;

	return (pr != NULL ? pr->pr_id : 0);
}

/* Find or claim the slot for `jid`; caller holds pressure_mtx. NULL if full. */
static struct pressure_jail *
pressure_jail_slot(int jid)
{
	int i, free = -1;

	for (i = 0; i < PRESSURE_MAX_JAILS; i++) {
		if (pressure_jails[i].used && pressure_jails[i].jid == jid)
			return (&pressure_jails[i]);
		if (!pressure_jails[i].used && free < 0)
			free = i;
	}
	if (free < 0)
		return (NULL);
	pressure_jails[free].used = true;
	pressure_jails[free].jid = jid;
	pressure_jails[free].nstalled = 0;
	pressure_jails[free].some_ns = 0;
	pressure_jails[free].full_ns = 0;
	pressure_jails[free].full_avg10 = 0;
	pressure_jails[free].full_avg60 = 0;
	pressure_jails[free].full_avg300 = 0;
	pressure_jails[free].last_full_ns = 0;
	return (&pressure_jails[free]);
}

void
pressure_mem_enter(void)
{
	struct pressure_jail *pj;

	mtx_lock(&pressure_mtx);
	if (pressure_nstalled++ == 0) {
		pressure_some_since = sbinuptime();
		pressure_full_last = pressure_some_since;
	}
	pj = pressure_jail_slot(pressure_curjid());
	if (pj != NULL && pj->nstalled++ == 0)
		pj->some_since = sbinuptime();
	mtx_unlock(&pressure_mtx);
}

void
pressure_mem_exit(void)
{
	struct pressure_jail *pj;
	sbintime_t now;

	mtx_lock(&pressure_mtx);
	if (--pressure_nstalled == 0) {
		now = sbinuptime();
		if (now > pressure_some_since)
			pressure_some_ns += (uint64_t)
			    sbttons(now - pressure_some_since);
	}
	KASSERT(pressure_nstalled >= 0, ("pressure_nstalled underflow"));
	pj = pressure_jail_slot(pressure_curjid());
	if (pj != NULL && pj->nstalled > 0 && --pj->nstalled == 0) {
		now = sbinuptime();
		if (now > pj->some_since)
			pj->some_ns += (uint64_t)sbttons(now - pj->some_since);
	}
	mtx_unlock(&pressure_mtx);
}

/*
 * Sample whether the system is in `full` stall: a thread is blocked on memory
 * (nstalled > 0) AND no CPU is running productive work. "Productive" = a USER
 * thread making progress; the idle thread and any KERNEL thread (P_KPROC: the
 * pagedaemon, laundry, swap-I/O workers, …) do not count — they are reclaim/IO
 * infrastructure, not workload progress. Counting them productive is exactly the
 * confound that made the total_load proxy useless (`full` stuck at 0). Called from
 * the scheduler control loop (~100 ms); no hot-path hook. Reading other CPUs'
 * pc_curthread is racy by design — a sampled signal tolerates the occasional miss.
 */
void
pressure_sample_cpus(void)
{
	struct thread *td;
	struct proc *p;
	struct ucred *cr;
	sbintime_t now;
	uint64_t dt;
	bool jail_prod[PRESSURE_MAX_JAILS];
	int cpu, i, jid, productive = 0;

	/*
	 * Walk the CPUs under the lock so the same pass feeds both the global
	 * `full` (any productive thread anywhere) and per-jail `full` (a productive
	 * thread OF THAT JAIL). For each running user thread, mark its jail's slot
	 * productive. Reading other CPUs' pc_curthread (and its cred) is racy by
	 * design — a sampled signal tolerates the occasional miss.
	 */
	for (i = 0; i < PRESSURE_MAX_JAILS; i++)
		jail_prod[i] = false;

	mtx_lock(&pressure_mtx);
	CPU_FOREACH(cpu) {
		td = pcpu_find(cpu)->pc_curthread;
		if (td == NULL || TD_IS_IDLETHREAD(td))
			continue;
		p = td->td_proc;
		if (p == NULL || (p->p_flag & P_KPROC) != 0)
			continue;
		productive++;		/* a user thread is making progress */
		cr = td->td_ucred;
		jid = (cr != NULL && cr->cr_prison != NULL) ?
		    cr->cr_prison->pr_id : 0;
		for (i = 0; i < PRESSURE_MAX_JAILS; i++) {
			if (pressure_jails[i].used &&
			    pressure_jails[i].jid == jid) {
				jail_prod[i] = true;
				break;
			}
		}
	}

	/*
	 * Riemann-sum integration at the sample rate: attribute the elapsed period
	 * to `full` iff the full condition holds now. Each period is added at most
	 * once → `full_ns` can never exceed wall-clock (the interval-tracking version
	 * could double-count against the precise some-exit path).
	 */
	now = sbinuptime();
	if (pressure_full_last != 0 && now > pressure_full_last) {
		dt = (uint64_t)sbttons(now - pressure_full_last);
		if (pressure_nstalled > 0 && productive == 0)
			pressure_full_ns += dt;
		/*
		 * Per-jail `full`: the jail has a thread blocked on memory and
		 * none of its own threads ran this sample — it is locally
		 * thrashing, possibly while the system overall progresses via a
		 * different jail. (global full ⊆ every jail's full, never the
		 * reverse.)
		 */
		for (i = 0; i < PRESSURE_MAX_JAILS; i++) {
			if (pressure_jails[i].used &&
			    pressure_jails[i].nstalled > 0 && !jail_prod[i])
				pressure_jails[i].full_ns += dt;
		}
	}
	pressure_full_last = now;
	mtx_unlock(&pressure_mtx);
}

bool
pressure_has_stallers(void)
{

	return (atomic_load_int(&pressure_nstalled) > 0);
}

/*
 * The banked `some` total plus any in-flight interval, so the counter is live
 * even while a stall is ongoing (otherwise a sustained stall reads flat until it
 * ends). Caller must hold pressure_mtx.
 */
static uint64_t
pressure_some_ns_locked(void)
{
	uint64_t v = pressure_some_ns;
	sbintime_t now;

	if (pressure_nstalled > 0) {
		now = sbinuptime();
		if (now > pressure_some_since)
			v += (uint64_t)sbttons(now - pressure_some_since);
	}
	return (v);
}

static int
pressure_some_ns_sysctl(SYSCTL_HANDLER_ARGS)
{
	uint64_t v;

	mtx_lock(&pressure_mtx);
	v = pressure_some_ns_locked();
	mtx_unlock(&pressure_mtx);
	return (sysctl_handle_64(oidp, &v, 0, req));
}

static int
pressure_full_ns_sysctl(SYSCTL_HANDLER_ARGS)
{
	uint64_t v;

	mtx_lock(&pressure_mtx);
	v = pressure_full_ns;
	mtx_unlock(&pressure_mtx);
	return (sysctl_handle_64(oidp, &v, 0, req));
}

/*
 * PSI-style decaying averages: the % of recent wall-time spent in `some` stall,
 * over 10/60/300 s, so the signal is a directly-consumable RATE (not a raw
 * counter). A 1 s callout samples the `some` delta, forms the instantaneous
 * fraction, and folds it into three fixed-point EWMAs. Fixed point (no kernel
 * FPU): FIXED_1 = 1<<16; decay_W = exp(-period/W) for a 1 s period, so a window
 * loses 1/W of its weight per second. Exposed as fraction x10000 (100% = 10000).
 */
#define	PRESSURE_FIXED_1	65536u
#define	PRESSURE_DECAY_10	59303u	/* exp(-1/10)  * 65536 */
#define	PRESSURE_DECAY_60	64453u	/* exp(-1/60)  * 65536 */
#define	PRESSURE_DECAY_300	65318u	/* exp(-1/300) * 65536 */

static uint32_t	pressure_avg10;		/* fixed-point `some` EWMAs, 0..FIXED_1 */
static uint32_t	pressure_avg60;
static uint32_t	pressure_avg300;
static uint32_t	pressure_full_avg10;	/* fixed-point `full` EWMAs */
static uint32_t	pressure_full_avg60;
static uint32_t	pressure_full_avg300;
static uint64_t	pressure_last_some_ns;	/* `some_ns` at the previous sample */
static uint64_t	pressure_last_full_ns;	/* `full_ns` at the previous sample */
static sbintime_t pressure_last_sbt;	/* sbinuptime at the previous sample */
static struct callout pressure_callout;

static uint32_t
pressure_ewma(uint32_t avg, uint32_t frac, uint32_t decay)
{
	/* avg = avg*decay + frac*(1-decay), all in FIXED_1 units. */
	uint64_t a = (uint64_t)avg * decay +
	    (uint64_t)frac * (PRESSURE_FIXED_1 - decay);
	return ((uint32_t)(a / PRESSURE_FIXED_1));
}

/*
 * kqueue edge-trigger — the BSD-native realization of PSI's poll/trigger (Linux
 * exposes this via poll() on /proc/pressure/memory with a written threshold). A
 * userspace controller (memoryd) opens /dev/pressure and registers an EVFILT_READ
 * knote whose `data` field carries a `full` threshold in basis points (fraction
 * x10000, the same unit as the sysctls — 40% = 4000). The 1 s aggregation callout
 * KNOTEs the list; a knote is active while full_avg10 >= its threshold. So the
 * controller sleeps in kevent() with ZERO wakeups until the kernel pushes a
 * pressure edge — no 1 Hz poll, no idle CPU ([[feedback_kqueue_native]]).
 */
static struct mtx	pressure_knl_mtx;
static struct knlist	pressure_knl;
static struct cdev	*pressure_cdev;

/* full_avg10 in basis points (fraction x10000), matching the sysctl unit. */
static int
pressure_full_avg10_bp(void)
{
	return ((int)((uint64_t)pressure_full_avg10 * 10000 / PRESSURE_FIXED_1));
}

static int
pressure_kqf_event(struct knote *kn, long hint __unused)
{
	int bp = pressure_full_avg10_bp();

	kn->kn_data = bp;
	return (bp >= (int)kn->kn_sdata);
}

static void
pressure_kqf_detach(struct knote *kn)
{
	knlist_remove(&pressure_knl, kn, 0);
}

static const struct filterops pressure_filterops = {
	.f_isfd = 1,
	.f_detach = pressure_kqf_detach,
	.f_event = pressure_kqf_event,
};

static int
pressure_dev_kqfilter(struct cdev *dev __unused, struct knote *kn)
{
	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	kn->kn_fop = &pressure_filterops;
	knlist_add(&pressure_knl, kn, 0);
	return (0);
}

static int
pressure_dev_open(struct cdev *dev __unused, int oflags __unused,
    int devtype __unused, struct thread *td __unused)
{
	return (0);
}

/* fixed-point EWMA -> basis points (fraction x10000), the snapshot/sysctl unit. */
static uint32_t
pressure_bp(uint32_t avg)
{
	return ((uint32_t)((uint64_t)avg * 10000 / PRESSURE_FIXED_1));
}

/*
 * PRESSURE_GET: copy the complete pressure state (global + per-jail) out in one
 * call, so a jailed governor reads everything from this one granted device — no
 * host sysctl. The device node in the governor's devfs ruleset IS the access
 * grant; there is no per-jail filtering here (the governor is cross-jail by
 * design, like frescod seeing every app's pixels).
 */
/*
 * Collect global + per-jail pressure snapshot (supporting both v2 64-jail and
 * legacy v1 16-jail callers on /dev/pressure).
 */
static void
pressure_collect_snapshot(uint64_t *ps_some_ns, uint64_t *ps_full_ns,
    uint32_t *ps_some_avg10, uint32_t *ps_some_avg60, uint32_t *ps_some_avg300,
    uint32_t *ps_full_avg10, uint32_t *ps_full_avg60, uint32_t *ps_full_avg300,
    int32_t *ps_nstalled, uint32_t *ps_njails,
    struct pressure_jail_stat *jails_out, uint32_t max_jails)
{
	struct prison *pr;
	struct pressure_jail *pj;
	sbintime_t now;
	uint64_t v, fv;
	uint32_t i, j, n, npsi;
	/* PSI for the active jails, captured under pressure_mtx, then merged
	 * into the all-jails enumeration done under allprison_lock. */
	struct {
		int		jid;
		uint64_t	some_ns, full_ns;
		uint32_t	a10, a60, a300;
	} psi[PRESSURE_MAX_JAILS];

	pressure_reclaim_dead_jails(false);

	mtx_lock(&pressure_mtx);
	*ps_some_ns = pressure_some_ns_locked();
	*ps_full_ns = pressure_full_ns;
	*ps_some_avg10 = pressure_bp(pressure_avg10);
	*ps_some_avg60 = pressure_bp(pressure_avg60);
	*ps_some_avg300 = pressure_bp(pressure_avg300);
	*ps_full_avg10 = pressure_bp(pressure_full_avg10);
	*ps_full_avg60 = pressure_bp(pressure_full_avg60);
	*ps_full_avg300 = pressure_bp(pressure_full_avg300);
	*ps_nstalled = pressure_nstalled;
	/*
	 * Phase 1: capture PSI for the jails that have stalled (the
	 * lazily-populated pressure_jails table), under pressure_mtx.
	 */
	npsi = 0;
	for (i = 0; i < PRESSURE_MAX_JAILS; i++) {
		pj = &pressure_jails[i];
		if (!pj->used)
			continue;
		v = pj->some_ns;
		if (pj->nstalled > 0) {
			now = sbinuptime();
			if (now > pj->some_since)
				v += (uint64_t)sbttons(now - pj->some_since);
		}
		fv = pj->full_ns;
		if (fv > v)	/* full subset of some */
			fv = v;
		psi[npsi].jid = pj->jid;
		psi[npsi].some_ns = v;
		psi[npsi].full_ns = fv;
		psi[npsi].a10 = pressure_bp(pj->full_avg10);
		psi[npsi].a60 = pressure_bp(pj->full_avg60);
		psi[npsi].a300 = pressure_bp(pj->full_avg300);
		npsi++;
	}
	mtx_unlock(&pressure_mtx);

	/*
	 * Phase 2: enumerate ALL jails (so memfed sees idle jails it must
	 * still budget, by name — a jailed governor can't resolve sibling
	 * jids), filling name + RSS (RACCT_RSS bytes) and merging phase-1 PSI;
	 * jails with no stall get PSI 0. Host (pr_id 0) is skipped.
	 *
	 * Done AFTER dropping pressure_mtx: allprison_lock is sleepable.
	 */
	n = 0;
	sx_slock(&allprison_lock);
	TAILQ_FOREACH(pr, &allprison, pr_list) {
		if (n >= max_jails)
			break;
		if (pr->pr_id == 0 || !prison_isalive(pr))
			continue;
		jails_out[n].pjs_jid = pr->pr_id;
		strlcpy(jails_out[n].pjs_name, pr->pr_name,
		    sizeof(jails_out[n].pjs_name));
		jails_out[n].pjs_memoryuse = 0;
#ifdef RACCT
		if (racct_enable) {
			RACCT_LOCK();
			if (pr->pr_prison_racct != NULL &&
			    pr->pr_prison_racct->prr_racct != NULL)
				jails_out[n].pjs_memoryuse = (uint64_t)
				    pr->pr_prison_racct->prr_racct
				    ->r_resources[RACCT_RSS];
			RACCT_UNLOCK();
		}
#endif
		for (j = 0; j < npsi; j++) {
			if (psi[j].jid != pr->pr_id)
				continue;
			jails_out[n].pjs_some_ns = psi[j].some_ns;
			jails_out[n].pjs_full_ns = psi[j].full_ns;
			jails_out[n].pjs_full_avg10 = psi[j].a10;
			jails_out[n].pjs_full_avg60 = psi[j].a60;
			jails_out[n].pjs_full_avg300 = psi[j].a300;
			break;
		}
		n++;
	}
	sx_sunlock(&allprison_lock);
	*ps_njails = n;
}

static int
pressure_dev_ioctl(struct cdev *dev __unused, u_long cmd, caddr_t data,
    int fflag __unused, struct thread *td __unused)
{
	struct pressure_snapshot *s;
	struct pressure_snapshot_v1 *s1;

	switch (cmd) {
	case PRESSURE_GET:
		s = (struct pressure_snapshot *)data;
		bzero(s, sizeof(*s));
		pressure_collect_snapshot(&s->ps_some_ns, &s->ps_full_ns,
		    &s->ps_some_avg10, &s->ps_some_avg60, &s->ps_some_avg300,
		    &s->ps_full_avg10, &s->ps_full_avg60, &s->ps_full_avg300,
		    &s->ps_nstalled, &s->ps_njails, s->ps_jails,
		    PRESSURE_MAX_JAILS);
		return (0);
	case PRESSURE_GET_V1:
		s1 = (struct pressure_snapshot_v1 *)data;
		bzero(s1, sizeof(*s1));
		pressure_collect_snapshot(&s1->ps_some_ns, &s1->ps_full_ns,
		    &s1->ps_some_avg10, &s1->ps_some_avg60, &s1->ps_some_avg300,
		    &s1->ps_full_avg10, &s1->ps_full_avg60, &s1->ps_full_avg300,
		    &s1->ps_nstalled, &s1->ps_njails, s1->ps_jails,
		    PRESSURE_MAX_JAILS_V1);
		return (0);
	default:
		return (ENOTTY);
	}
}

static struct cdevsw pressure_cdevsw = {
	.d_version = D_VERSION,
	.d_open = pressure_dev_open,
	.d_ioctl = pressure_dev_ioctl,
	.d_kqfilter = pressure_dev_kqfilter,
	.d_name = "pressure",
};

static void
pressure_aggregate(void *arg __unused)
{
	uint64_t some, full, delta, period_ns;
	sbintime_t now;
	uint32_t frac;
	int i;

	mtx_lock(&pressure_mtx);
	some = pressure_some_ns_locked();
	full = pressure_full_ns;
	now = sbinuptime();
	period_ns = (now > pressure_last_sbt) ?
	    (uint64_t)sbttons(now - pressure_last_sbt) : 1;

	/* `some` fraction this period, clamped to [0, 1]. */
	delta = some - pressure_last_some_ns;
	if (period_ns == 0)
		frac = 0;
	else if (delta >= period_ns)
		frac = PRESSURE_FIXED_1;
	else
		frac = (uint32_t)(delta * PRESSURE_FIXED_1 / period_ns);
	pressure_avg10 = pressure_ewma(pressure_avg10, frac, PRESSURE_DECAY_10);
	pressure_avg60 = pressure_ewma(pressure_avg60, frac, PRESSURE_DECAY_60);
	pressure_avg300 = pressure_ewma(pressure_avg300, frac, PRESSURE_DECAY_300);

	/* `full` fraction this period. */
	delta = full - pressure_last_full_ns;
	if (period_ns == 0)
		frac = 0;
	else if (delta >= period_ns)
		frac = PRESSURE_FIXED_1;
	else
		frac = (uint32_t)(delta * PRESSURE_FIXED_1 / period_ns);
	pressure_full_avg10 = pressure_ewma(pressure_full_avg10, frac, PRESSURE_DECAY_10);
	pressure_full_avg60 = pressure_ewma(pressure_full_avg60, frac, PRESSURE_DECAY_60);
	pressure_full_avg300 = pressure_ewma(pressure_full_avg300, frac, PRESSURE_DECAY_300);

	/*
	 * Per-jail `full` EWMAs: same fold, per member. Clamp each jail's full to its
	 * live `some` (full ⊆ some) before differencing — both are monotonic so the
	 * clamped delta stays non-negative, and the per-jail rate never exceeds the
	 * jail's degraded rate.
	 */
	for (i = 0; i < PRESSURE_MAX_JAILS; i++) {
		struct pressure_jail *pj = &pressure_jails[i];
		uint64_t js, jf;

		if (!pj->used)
			continue;
		js = pj->some_ns;
		if (pj->nstalled > 0 && now > pj->some_since)
			js += (uint64_t)sbttons(now - pj->some_since);
		jf = pj->full_ns;
		if (jf > js)
			jf = js;
		delta = jf - pj->last_full_ns;
		if (period_ns == 0)
			frac = 0;
		else if (delta >= period_ns)
			frac = PRESSURE_FIXED_1;
		else
			frac = (uint32_t)(delta * PRESSURE_FIXED_1 / period_ns);
		pj->full_avg10 = pressure_ewma(pj->full_avg10, frac, PRESSURE_DECAY_10);
		pj->full_avg60 = pressure_ewma(pj->full_avg60, frac, PRESSURE_DECAY_60);
		pj->full_avg300 = pressure_ewma(pj->full_avg300, frac, PRESSURE_DECAY_300);
		pj->last_full_ns = jf;
	}

	pressure_last_some_ns = some;
	pressure_last_full_ns = full;
	pressure_last_sbt = now;
	mtx_unlock(&pressure_mtx);

	pressure_reclaim_dead_jails(true);

	/*
	 * Push the pressure edge to any kevent() waiter. Each knote re-evaluates
	 * full_avg10 against its own threshold; KNOTE_UNLOCKED takes the knlist
	 * lock itself (we hold no lock here, dodging any pressure_mtx ordering).
	 */
	KNOTE_UNLOCKED(&pressure_knl, 0);

	callout_reset(&pressure_callout, hz, pressure_aggregate, NULL);
}

static void
pressure_init(void *arg __unused)
{

	mtx_init(&pressure_knl_mtx, "mem pressure knote", NULL, MTX_DEF);
	knlist_init_mtx(&pressure_knl, &pressure_knl_mtx);
	pressure_cdev = make_dev(&pressure_cdevsw, 0, UID_ROOT, GID_WHEEL, 0640,
	    "pressure");

	pressure_last_sbt = sbinuptime();
	callout_init(&pressure_callout, 1);
	callout_reset(&pressure_callout, hz, pressure_aggregate, NULL);
}
SYSINIT(pressure, SI_SUB_KICK_SCHEDULER, SI_ORDER_ANY, pressure_init, NULL);

/* fraction x10000 (100.00% = 10000) of an EWMA, for the sysctl. */
static int
pressure_avg_sysctl(SYSCTL_HANDLER_ARGS)
{
	uint32_t *avgp = arg1;
	int pct;

	pct = (int)((uint64_t)*avgp * 10000 / PRESSURE_FIXED_1);
	return (sysctl_handle_int(oidp, &pct, 0, req));
}

static SYSCTL_NODE(_kern, OID_AUTO, pressure, CTLFLAG_RD | CTLFLAG_MPSAFE, NULL,
    "Resource pressure stall information");
static SYSCTL_NODE(_kern_pressure, OID_AUTO, memory,
    CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, "Memory pressure (PSI-equivalent)");

SYSCTL_PROC(_kern_pressure_memory, OID_AUTO, some_ns,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    pressure_some_ns_sysctl, "QU",
    "Cumulative wall-ns with >=1 thread stalled on memory (PSI 'some')");

SYSCTL_INT(_kern_pressure_memory, OID_AUTO, nstalled, CTLFLAG_RD,
    &pressure_nstalled, 0,
    "Threads currently blocked on memory");

/* Per-jail `some` (the federation-member granularity): one line per jail that has
 * stalled, "jail <jid> some_ns=<ns>" (jid 0 = host). Includes any in-flight stall. */
static int
pressure_jails_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct sbuf sb;
	uint64_t v, fv;
	sbintime_t now;
	int i, error;

	pressure_reclaim_dead_jails(false);
	sbuf_new_for_sysctl(&sb, NULL, 256, req);
	mtx_lock(&pressure_mtx);
	for (i = 0; i < PRESSURE_MAX_JAILS; i++) {
		if (!pressure_jails[i].used)
			continue;
		v = pressure_jails[i].some_ns;
		if (pressure_jails[i].nstalled > 0) {
			now = sbinuptime();
			if (now > pressure_jails[i].some_since)
				v += (uint64_t)
				    sbttons(now - pressure_jails[i].some_since);
		}
		/*
		 * `full` is definitionally a subset of `some` (both need a
		 * staller; full adds "nothing of this jail ran"). But `some` is
		 * measured precisely at the stall transitions while `full` is
		 * Riemann-sampled at the sched cadence, so a single-threaded jail
		 * whose stalls are shorter than a sample can push the sampled
		 * full_ns a tick past some_ns. Clamp to keep full <= some.
		 */
		fv = pressure_jails[i].full_ns;
		if (fv > v)
			fv = v;
		sbuf_printf(&sb,
		    "jail %d some_ns=%ju full_ns=%ju full_avg10=%d full_avg60=%d full_avg300=%d\n",
		    pressure_jails[i].jid, (uintmax_t)v, (uintmax_t)fv,
		    (int)((uint64_t)pressure_jails[i].full_avg10 * 10000 / PRESSURE_FIXED_1),
		    (int)((uint64_t)pressure_jails[i].full_avg60 * 10000 / PRESSURE_FIXED_1),
		    (int)((uint64_t)pressure_jails[i].full_avg300 * 10000 / PRESSURE_FIXED_1));
	}
	mtx_unlock(&pressure_mtx);
	error = sbuf_finish(&sb);
	sbuf_delete(&sb);
	return (error);
}
SYSCTL_PROC(_kern_pressure_memory, OID_AUTO, jails,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    pressure_jails_sysctl, "A",
    "Per-jail memory stall 'some' (jid some_ns) — federation-member granularity");

SYSCTL_PROC(_kern_pressure_memory, OID_AUTO, full_ns,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    pressure_full_ns_sysctl, "QU",
    "Cumulative wall-ns fully stalled — a thread blocked on memory and no CPU "
    "doing productive work, pagedaemon excluded (PSI 'full')");

SYSCTL_PROC(_kern_pressure_memory, OID_AUTO, avg10,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, &pressure_avg10, 0,
    pressure_avg_sysctl, "I",
    "Memory stall 'some' over 10s, fraction x10000 (PSI avg10)");
SYSCTL_PROC(_kern_pressure_memory, OID_AUTO, avg60,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, &pressure_avg60, 0,
    pressure_avg_sysctl, "I",
    "Memory stall 'some' over 60s, fraction x10000 (PSI avg60)");
SYSCTL_PROC(_kern_pressure_memory, OID_AUTO, avg300,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, &pressure_avg300, 0,
    pressure_avg_sysctl, "I",
    "Memory stall 'some' over 300s, fraction x10000 (PSI avg300)");

SYSCTL_PROC(_kern_pressure_memory, OID_AUTO, full_avg10,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, &pressure_full_avg10, 0,
    pressure_avg_sysctl, "I",
    "Memory 'full' stall over 10s, fraction x10000 (PSI full avg10)");
SYSCTL_PROC(_kern_pressure_memory, OID_AUTO, full_avg60,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, &pressure_full_avg60, 0,
    pressure_avg_sysctl, "I",
    "Memory 'full' stall over 60s, fraction x10000 (PSI full avg60)");
SYSCTL_PROC(_kern_pressure_memory, OID_AUTO, full_avg300,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, &pressure_full_avg300, 0,
    pressure_avg_sysctl, "I",
    "Memory 'full' stall over 300s, fraction x10000 (PSI full avg300)");

SYSCTL_U64(_kern_pressure_memory, OID_AUTO, jail_slots_reclaimed,
    CTLFLAG_RD | CTLFLAG_MPSAFE, &pressure_jail_slots_reclaimed, 0,
    "Dead-jail /dev/pressure slots reclaimed");
