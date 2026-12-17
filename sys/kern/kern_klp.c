/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The Atrium Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/cdefs.h>
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/ctype.h>
#include <sys/errno.h>
#include <sys/eventhandler.h>
#include <sys/ioccom.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/klp.h>
#include <sys/limits.h>
#include <sys/linker.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/_pctrie.h>
#include <sys/power.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/rwlock.h>
#include <sys/sched.h>
#include <sys/smp.h>
#include <sys/stack.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/types.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_kern.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>
#include <vm/vm_param.h>

#include <machine/atomic.h>
#include <machine/elf.h>
#include <machine/klp_machdep.h>
#ifdef SMP
#include <machine/smp.h>
#endif
#include <machine/vmparam.h>

#include "linker_if.h"

/*
 * Additional AArch64 ELF relocation types not present in sys/elf_common.h.
 */
#ifndef R_AARCH64_MOVW_UABS_G0
#define	R_AARCH64_MOVW_UABS_G0		263
#define	R_AARCH64_MOVW_UABS_G0_NC	264
#define	R_AARCH64_MOVW_UABS_G1		265
#define	R_AARCH64_MOVW_UABS_G1_NC	266
#define	R_AARCH64_MOVW_UABS_G2		267
#define	R_AARCH64_MOVW_UABS_G2_NC	268
#define	R_AARCH64_MOVW_UABS_G3		269
#endif
#ifndef R_AARCH64_ADR_PREL_LO21
#define	R_AARCH64_ADR_PREL_LO21		274
#endif
#ifndef R_AARCH64_ADR_PREL_PG_HI21
#define	R_AARCH64_ADR_PREL_PG_HI21	275
#define	R_AARCH64_ADR_PREL_PG_HI21_NC	276
#endif
#ifndef R_AARCH64_ADD_ABS_LO12_NC
#define	R_AARCH64_ADD_ABS_LO12_NC	277
#define	R_AARCH64_LDST8_ABS_LO12_NC	278
#endif
#ifndef R_AARCH64_LDST16_ABS_LO12_NC
#define	R_AARCH64_LDST16_ABS_LO12_NC	284
#define	R_AARCH64_LDST32_ABS_LO12_NC	285
#define	R_AARCH64_LDST64_ABS_LO12_NC	286
#define	R_AARCH64_LDST128_ABS_LO12_NC	299
#endif
#ifndef R_AARCH64_ADR_GOT_PAGE
#define	R_AARCH64_ADR_GOT_PAGE		311
#define	R_AARCH64_LD64_GOT_LO12_NC	312
#endif

#if defined(__aarch64__)
#define	KLP_ELF_MACHINE		EM_AARCH64
#elif defined(__amd64__)
#define	KLP_ELF_MACHINE		EM_X86_64
#else
#error "Unsupported architecture for KLP"
#endif

#define	KLP_SELF_TARGET_OBJ	"__klp_self__"

#define	KLP_MAX_LOAD_SEGS	16U
#define	KLP_MAX_FUNCS_PER_PATCH	512U
#define	KLP_MAX_RELOCS_PER_PATCH 65536U
#define	KLP_MAX_PENDING_PATCHES	16U
#define	KLP_MAX_IMAGE_SIZE	(32U * 1024U * 1024U)
#define	KLP_MAX_BUILD_ID_LEN	64U
#define	KLP_TRAMP_SIZE		16U
#define	KLP_DRAIN_TIMEOUT_MS	1000U
#define	KLP_REAP_INTERVAL_SEC	5U

/* AArch64 BTI landing pad encodings for indirect branch trampoline check. */
#define	AARCH64_INSN_BTI_C	0xd503245fU
#define	AARCH64_INSN_BTI_J	0xd503249fU
#define	AARCH64_INSN_BTI_JC	0xd50324dfU
#define	AARCH64_INSN_LDR_X16_8	0x58000050U	/* ldr x16, .+8 */
#define	AARCH64_INSN_BR_X16	0xd61f0200U	/* br x16 */
#define	AARCH64_INSN_RET_X16	0xd65f0200U	/* ret x16 */

extern char __build_id_start[];
extern char __build_id_end[];

static MALLOC_DEFINE(M_KLP, "klp", "Kernel live patch allocations");

/*
 * Strict lock order:
 *   kld_sx (kern_linker.c) -> klp_sx -> allproc_lock -> PROC_LOCK -> thread_lock
 *   kld_sx -> klp_verifier_sx
 *
 * Invariant: klp_sx and klp_busy are NEVER held across any linker_file_* call.
 * All target lookups, pool registrations, and veneer allocations happen either
 * inside linker_file_foreach() (where kld_sx is held) or inside kld_load.
 */
static struct sx klp_sx;
SX_SYSINIT(klp_sx, &klp_sx, "klp state");

static struct sx klp_verifier_sx;
SX_SYSINIT(klp_verifier_sx, &klp_verifier_sx, "klp verifier");

enum klp_patch_state {
	KLP_STATE_PENDING = 0,
	KLP_STATE_ACTIVE,
	KLP_STATE_RETIRED,
};

struct klp_seg_info {
	vm_offset_t	vaddr;
	vm_size_t	filesz;
	vm_size_t	memsz;
	vm_offset_t	file_off;
	uint32_t	flags;
};

struct klp_parsed_elf {
	const uint8_t		*raw;
	size_t			raw_len;
	vm_offset_t		base_vaddr;
	vm_size_t		image_size;
	struct klp_seg_info	segs[KLP_MAX_LOAD_SEGS];
	uint32_t		nsegs;
	const struct klp_func_desc *funcs;
	uint32_t		nfuncs;
	const struct klp_reloc_desc *relocs;
	uint32_t		nrelocs;
	const Elf64_Rela	*rela_dyn;
	uint32_t		nrela_dyn;
	char			name[KLP_PATCH_NAME_MAX];
	char			target_obj[KLP_OBJ_NAME_MAX];
};

struct klp_func_runtime {
	uintptr_t	old_addr;
	uint64_t	old_size;
	uintptr_t	new_addr;
	uint64_t	new_size;
	uintptr_t	veneer_cond;
	uintptr_t	veneer_settled;
	uintptr_t	veneer_revert;
	uintptr_t	prev_new_addr;
	uint64_t	prev_new_size;
	uintptr_t	prev_veneer_settled;
	struct klp_func_runtime *superseded_func;
	bool		patched;
	bool		superseded;
};

struct klp_patch {
	TAILQ_ENTRY(klp_patch)	link;
	enum klp_patch_state	state;
	char			name[KLP_PATCH_NAME_MAX];
	char			target_obj[KLP_OBJ_NAME_MAX];
	uint64_t		epoch;
	uint32_t		timeout_ms;
	struct linker_file	*target_lf;
	vm_offset_t		mapbase;
	vm_size_t		mapsize;
	struct klp_func_runtime	*funcs;
	uint32_t		nfuncs;
	/* Retained only while KLP_STATE_PENDING awaiting kld_load. */
	uint8_t			*pending_elf;
	size_t			pending_elf_len;
	uint8_t			*pending_sig;
	size_t			pending_sig_len;
};

TAILQ_HEAD(klp_patch_list, klp_patch);
static struct klp_patch_list klp_active_patches =
    TAILQ_HEAD_INITIALIZER(klp_active_patches);
static struct klp_patch_list klp_pending_patches =
    TAILQ_HEAD_INITIALIZER(klp_pending_patches);
static struct klp_patch_list klp_retired_patches =
    TAILQ_HEAD_INITIALIZER(klp_retired_patches);

struct klp_retired_veneer {
	TAILQ_ENTRY(klp_retired_veneer)	link;
	struct linker_file		*target_lf;
	uintptr_t			addr;
};
TAILQ_HEAD(klp_retired_veneer_list, klp_retired_veneer);
static struct klp_retired_veneer_list klp_retired_veneers =
    TAILQ_HEAD_INITIALIZER(klp_retired_veneers);

static klp_verify_fn_t klp_verifier;
static bool klp_busy;
static struct linker_file *klp_attaching_lf;
static uint8_t klp_cur_universe;
static uint8_t klp_target_universe;

static uint32_t klp_enabled = 1;
static uint64_t klp_min_epoch;
static uint64_t klp_active_epoch;
static uint32_t klp_active_count;
static uint32_t klp_transitions_ok;
static uint32_t klp_transitions_timeout;
static uint32_t klp_require_sig = 1;
static uint32_t klp_retired_count;
static uint32_t klp_retired_reaped;

static struct timeout_task klp_reap_task;
static bool klp_reap_armed;
static bool klp_suspending;
static uint32_t klp_suspend_count;

static struct cdev *klp_cdev;
static eventhandler_tag klp_kld_load_tag;
static eventhandler_tag klp_kld_unload_try_tag;
static eventhandler_tag klp_power_suspend_tag;
static eventhandler_tag klp_power_resume_tag;

static void
klp_schedule_reap_locked(void)
{
	sx_assert(&klp_sx, SA_XLOCKED);
	if (!klp_reap_armed) {
		klp_reap_armed = true;
		taskqueue_enqueue_timeout(taskqueue_thread, &klp_reap_task,
		    KLP_REAP_INTERVAL_SEC * hz);
	}
}

static const char *const klp_denylist_prefixes[] = {
	"klp_",
	"stack_save",
	"unwind_frame",
	"cpu_switch",
	"pmap_change_prot",
	"atrium_ksig_",
	"handle_el1",
};

static d_open_t		klp_open;
static d_ioctl_t	klp_ioctl;

static struct cdevsw klp_cdevsw = {
	.d_version =	D_VERSION,
	.d_open =	klp_open,
	.d_ioctl =	klp_ioctl,
	.d_name =	"klp",
};

static uint32_t
klp_clamp_timeout(uint32_t timeout_ms)
{
	if (timeout_ms == 0)
		return (KLP_TIMEOUT_DEFAULT_MS);
	if (timeout_ms < KLP_TIMEOUT_MIN_MS)
		return (KLP_TIMEOUT_MIN_MS);
	if (timeout_ms > KLP_TIMEOUT_MAX_MS)
		return (KLP_TIMEOUT_MAX_MS);
	return (timeout_ms);
}

static bool
klp_valid_token_str(const char *s, size_t maxlen, bool allow_colon)
{
	size_t i;

	if (s == NULL || maxlen == 0)
		return (false);
	for (i = 0; i < maxlen; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '\0')
			return (i > 0);
		if (isalpha(c) || isdigit(c) || c == '.' || c == '_' ||
		    c == '-' || (allow_colon && c == ':'))
			continue;
		return (false);
	}
	return (false);
}

static bool
klp_valid_cstr(const char *s, size_t maxlen)
{
	size_t i;

	if (s == NULL || maxlen == 0)
		return (false);
	for (i = 0; i < maxlen; i++) {
		if (s[i] == '\0')
			return (i > 0);
	}
	return (false);
}

static bool
klp_is_denylisted_name(const char *name)
{
	size_t i, plen;

	for (i = 0; i < nitems(klp_denylist_prefixes); i++) {
		plen = strlen(klp_denylist_prefixes[i]);
		if (strncmp(name, klp_denylist_prefixes[i], plen) == 0)
			return (true);
	}
	return (false);
}

static bool
klp_add_u64_overflow(uint64_t a, uint64_t b, uint64_t *out)
{
	if (a > UINT64_MAX - b)
		return (true);
	*out = a + b;
	return (false);
}

static bool
klp_vaddr_in_load_segs(const struct klp_parsed_elf *pe, uint64_t rel_off,
    uint64_t width, uint32_t req_flags)
{
	uint64_t end;
	uint32_t i;

	if (klp_add_u64_overflow(rel_off, width, &end))
		return (false);
	for (i = 0; i < pe->nsegs; i++) {
		uint64_t seg_start = pe->segs[i].vaddr - pe->base_vaddr;
		uint64_t seg_end = seg_start + pe->segs[i].memsz;
		if (rel_off >= seg_start && end <= seg_end &&
		    (pe->segs[i].flags & req_flags) == req_flags)
			return (true);
	}
	return (false);
}

static int
klp_parse_elf(const uint8_t *raw, size_t raw_len, struct klp_parsed_elf *pe)
{
	const Elf64_Ehdr *eh;
	const Elf64_Phdr *phdr;
	const Elf64_Shdr *shdr, *shstr_sec;
	const char *shstr;
	uint64_t end, min_va, max_va;
	uint32_t i, j;
	bool have_min;

	bzero(pe, sizeof(*pe));
	pe->raw = raw;
	pe->raw_len = raw_len;

	if (raw_len < sizeof(*eh) || raw_len > KLP_MAX_ELF_SIZE)
		return (EINVAL);

	eh = (const Elf64_Ehdr *)raw;
	if (!IS_ELF(*eh) ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh->e_ident[EI_DATA] != ELFDATA2LSB ||
	    eh->e_ident[EI_VERSION] != EV_CURRENT ||
	    eh->e_version != EV_CURRENT ||
	    eh->e_type != ET_DYN ||
	    eh->e_machine != KLP_ELF_MACHINE)
		return (EINVAL);

	if (eh->e_phentsize != sizeof(Elf64_Phdr) ||
	    eh->e_phnum == 0 || eh->e_phnum > 64 ||
	    eh->e_phoff > raw_len ||
	    (uint64_t)eh->e_phnum * sizeof(Elf64_Phdr) > raw_len - eh->e_phoff)
		return (EINVAL);

	if (eh->e_shentsize != sizeof(Elf64_Shdr) ||
	    eh->e_shnum == 0 || eh->e_shnum > 4096 ||
	    eh->e_shoff > raw_len ||
	    (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > raw_len - eh->e_shoff)
		return (EINVAL);

	if (eh->e_shstrndx >= eh->e_shnum)
		return (EINVAL);

	phdr = (const Elf64_Phdr *)(raw + eh->e_phoff);
	shdr = (const Elf64_Shdr *)(raw + eh->e_shoff);
	shstr_sec = &shdr[eh->e_shstrndx];
	if (shstr_sec->sh_type != SHT_STRTAB ||
	    shstr_sec->sh_size == 0 ||
	    shstr_sec->sh_offset > raw_len ||
	    shstr_sec->sh_size > raw_len - shstr_sec->sh_offset)
		return (EINVAL);
	shstr = (const char *)(raw + shstr_sec->sh_offset);

	have_min = false;
	min_va = 0;
	max_va = 0;
	for (i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *ph = &phdr[i];
		uint64_t seg_end;

		if (ph->p_type != PT_LOAD)
			continue;
		if (ph->p_memsz == 0)
			continue;
		if (pe->nsegs >= KLP_MAX_LOAD_SEGS)
			return (EINVAL);
		if (ph->p_filesz > ph->p_memsz ||
		    ph->p_offset > raw_len ||
		    ph->p_filesz > raw_len - ph->p_offset)
			return (EINVAL);
		if ((ph->p_flags & (PF_W | PF_X)) == (PF_W | PF_X))
			return (EINVAL);
		if (klp_add_u64_overflow(ph->p_vaddr, ph->p_memsz, &seg_end))
			return (EINVAL);

		pe->segs[pe->nsegs].vaddr = ph->p_vaddr;
		pe->segs[pe->nsegs].filesz = ph->p_filesz;
		pe->segs[pe->nsegs].memsz = ph->p_memsz;
		pe->segs[pe->nsegs].file_off = ph->p_offset;
		pe->segs[pe->nsegs].flags = ph->p_flags;
		pe->nsegs++;

		if (!have_min || ph->p_vaddr < min_va) {
			min_va = ph->p_vaddr;
			have_min = true;
		}
		if (seg_end > max_va)
			max_va = seg_end;
	}
	if (!have_min || pe->nsegs == 0)
		return (EINVAL);

	pe->base_vaddr = trunc_page(min_va);
	if (round_page(max_va) < max_va ||
	    round_page(max_va) <= pe->base_vaddr)
		return (EINVAL);
	pe->image_size = round_page(max_va) - pe->base_vaddr;
	if (pe->image_size == 0 || pe->image_size > KLP_MAX_IMAGE_SIZE)
		return (EINVAL);

	/* Ensure overlapping page-rounded segments do not conflict on W^X. */
	for (i = 0; i < pe->nsegs; i++) {
		vm_offset_t s1 = trunc_page(pe->segs[i].vaddr - pe->base_vaddr);
		vm_offset_t e1 = round_page(pe->segs[i].vaddr +
		    pe->segs[i].memsz - pe->base_vaddr);
		for (j = i + 1; j < pe->nsegs; j++) {
			vm_offset_t s2 = trunc_page(pe->segs[j].vaddr -
			    pe->base_vaddr);
			vm_offset_t e2 = round_page(pe->segs[j].vaddr +
			    pe->segs[j].memsz - pe->base_vaddr);
			if (s1 < e2 && s2 < e1 &&
			    (pe->segs[i].flags & (PF_R | PF_W | PF_X)) !=
			    (pe->segs[j].flags & (PF_R | PF_W | PF_X)))
				return (EINVAL);
		}
	}

	for (i = 0; i < eh->e_shnum; i++) {
		const Elf64_Shdr *sh = &shdr[i];
		const char *sname;
		size_t max_name;

		if (sh->sh_name >= shstr_sec->sh_size)
			return (EINVAL);
		sname = shstr + sh->sh_name;
		max_name = shstr_sec->sh_size - sh->sh_name;
		if (strnlen(sname, max_name) == max_name)
			return (EINVAL);

		if (sh->sh_type != SHT_NOBITS) {
			if (sh->sh_offset > raw_len ||
			    sh->sh_size > raw_len - sh->sh_offset)
				return (EINVAL);
		}

		if (strcmp(sname, KLP_FUNCS_SEC) == 0) {
			if (sh->sh_type == SHT_NOBITS ||
			    sh->sh_size < sizeof(struct klp_func_desc) ||
			    (sh->sh_size % sizeof(struct klp_func_desc)) != 0)
				return (EINVAL);
			if (sh->sh_size / sizeof(struct klp_func_desc) >
			    KLP_MAX_FUNCS_PER_PATCH)
				return (EINVAL);
			pe->funcs = (const struct klp_func_desc *)
			    (raw + sh->sh_offset);
			pe->nfuncs = (uint32_t)(sh->sh_size /
			    sizeof(struct klp_func_desc));
		} else if (strcmp(sname, KLP_RELOC_SEC) == 0) {
			if (sh->sh_size > 0) {
				if (sh->sh_type == SHT_NOBITS ||
				    (sh->sh_size %
				    sizeof(struct klp_reloc_desc)) != 0)
					return (EINVAL);
				if (sh->sh_size / sizeof(struct klp_reloc_desc) >
				    KLP_MAX_RELOCS_PER_PATCH)
					return (EINVAL);
				pe->relocs = (const struct klp_reloc_desc *)
				    (raw + sh->sh_offset);
				pe->nrelocs = (uint32_t)(sh->sh_size /
				    sizeof(struct klp_reloc_desc));
			}
		} else if (strcmp(sname, ".rela.dyn") == 0) {
			if (sh->sh_size > 0) {
				if (sh->sh_type == SHT_NOBITS ||
				    (sh->sh_size % sizeof(Elf64_Rela)) != 0)
					return (EINVAL);
				if (sh->sh_size / sizeof(Elf64_Rela) >
				    KLP_MAX_RELOCS_PER_PATCH)
					return (EINVAL);
				pe->rela_dyn = (const Elf64_Rela *)
				    (raw + sh->sh_offset);
				pe->nrela_dyn = (uint32_t)(sh->sh_size /
				    sizeof(Elf64_Rela));
			}
		} else if (strcmp(sname, KLP_NAME_SEC) == 0) {
			const char *nsec;
			size_t nlen;

			if (sh->sh_type == SHT_NOBITS || sh->sh_size == 0 ||
			    sh->sh_size > KLP_PATCH_NAME_MAX)
				return (EINVAL);
			nsec = (const char *)(raw + sh->sh_offset);
			nlen = strnlen(nsec, sh->sh_size);
			if (nlen == 0 || nlen == sh->sh_size)
				return (EINVAL);
			if (!klp_valid_token_str(nsec, KLP_PATCH_NAME_MAX, true))
				return (EINVAL);
			strlcpy(pe->name, nsec, sizeof(pe->name));
		}
	}

	if (pe->funcs == NULL || pe->nfuncs == 0)
		return (EINVAL);

	for (i = 0; i < pe->nfuncs; i++) {
		const struct klp_func_desc *fd = &pe->funcs[i];

		if (fd->magic != KLP_FUNC_DESC_MAGIC ||
		    fd->version != KLP_FUNC_DESC_VERSION ||
		    fd->flags != 0 || fd->reserved != 0)
			return (EINVAL);
		if (!klp_valid_token_str(fd->target_obj, KLP_OBJ_NAME_MAX, false))
			return (EINVAL);
		if (!klp_valid_cstr(fd->old_name, KLP_SYM_NAME_MAX))
			return (EINVAL);
		if (klp_is_denylisted_name(fd->old_name))
			return (EINVAL);
#ifdef __amd64__
		if (fd->old_size < 6U || fd->old_size > KLP_MAX_ELF_SIZE ||
		    fd->new_size < 6U)
			return (EINVAL);
		if (klp_add_u64_overflow(fd->new_addr, fd->new_size, &end) ||
		    end > pe->image_size ||
		    !klp_vaddr_in_load_segs(pe, fd->new_addr, fd->new_size,
		    PF_R | PF_X))
			return (EINVAL);
#else
		if (fd->old_size < 8U || fd->old_size > KLP_MAX_ELF_SIZE ||
		    fd->new_size < 8U)
			return (EINVAL);
		if ((fd->new_addr & 3U) != 0 ||
		    klp_add_u64_overflow(fd->new_addr, fd->new_size, &end) ||
		    end > pe->image_size ||
		    !klp_vaddr_in_load_segs(pe, fd->new_addr, fd->new_size,
		    PF_R | PF_X))
			return (EINVAL);
#endif

		if (i == 0)
			strlcpy(pe->target_obj, fd->target_obj,
			    sizeof(pe->target_obj));
		else if (strcmp(pe->target_obj, fd->target_obj) != 0)
			return (EINVAL);
	}

	if (pe->name[0] == '\0')
		strlcpy(pe->name, pe->target_obj, sizeof(pe->name));

	for (i = 0; i < pe->nrelocs; i++) {
		const struct klp_reloc_desc *rd = &pe->relocs[i];
		uint64_t rwidth;

		if (rd->reserved != 0)
			return (EINVAL);
		if (!klp_valid_token_str(rd->target_obj, KLP_OBJ_NAME_MAX, false))
			return (EINVAL);
		if (!klp_valid_cstr(rd->sym_name, KLP_SYM_NAME_MAX))
			return (EINVAL);
		if (strcmp(rd->target_obj, KLP_SELF_TARGET_OBJ) == 0) {
			if (strcmp(rd->sym_name, KLP_SELF_TARGET_OBJ) != 0 ||
			    rd->sympos != 0 || rd->addend < 0 ||
			    (uint64_t)rd->addend >= pe->image_size ||
			    !klp_vaddr_in_load_segs(pe, (uint64_t)rd->addend,
			    1, PF_R))
				return (EINVAL);
		}
#ifdef __amd64__
		rwidth = (rd->reloc_type == R_X86_64_64 ||
		    rd->reloc_type == R_X86_64_PC64) ? 8 :
		    (rd->reloc_type == R_X86_64_NONE ? 0 : 4);
#else
		rwidth = (rd->reloc_type == R_AARCH64_ABS64 ||
		    rd->reloc_type == R_AARCH64_PREL64) ? 8 : 4;
#endif
		if (!klp_vaddr_in_load_segs(pe, rd->patch_offset, rwidth, PF_R))
			return (EINVAL);
	}

	return (0);
}

static int
klp_parse_note_build_id(const uint8_t *buf, size_t len, uint8_t *out_id,
    size_t *out_len)
{
	size_t off;

	off = 0;
	while (off + sizeof(Elf_Note) <= len) {
		const Elf_Note *note = (const Elf_Note *)(buf + off);
		size_t name_off, desc_off, next_off;
		uint32_t namesz = note->n_namesz;
		uint32_t descsz = note->n_descsz;

		if (namesz > len || descsz > len)
			return (EINVAL);
		name_off = off + sizeof(Elf_Note);
		desc_off = name_off + roundup2((size_t)namesz, 4);
		if (desc_off < name_off || desc_off > len ||
		    roundup2((size_t)descsz, 4) > len - desc_off)
			return (EINVAL);
		next_off = desc_off + roundup2((size_t)descsz, 4);

		if (note->n_type == NT_GNU_BUILD_ID && namesz == 4 &&
		    memcmp(buf + name_off, "GNU\0", 4) == 0 &&
		    (descsz == 20 || descsz == 32)) {
			memcpy(out_id, buf + desc_off, descsz);
			*out_len = descsz;
			return (0);
		}
		off = next_off;
	}
	return (ENOENT);
}

/*
 * Must be called with kld_sx held (or for linker_kernel_file).
 */
static int
klp_read_target_build_id(linker_file_t lf, const char *target_obj,
    uint8_t *out_id, size_t *out_len)
{
	const Elf64_Ehdr *eh;
	const Elf64_Phdr *phdr;
	uint16_t i;

	if (strcmp(target_obj, "kernel") == 0) {
		size_t seclen;

		if ((uintptr_t)__build_id_end <= (uintptr_t)__build_id_start)
			return (ENOENT);
		seclen = (size_t)((uintptr_t)__build_id_end -
		    (uintptr_t)__build_id_start);
		return (klp_parse_note_build_id(
		    (const uint8_t *)__build_id_start, seclen,
		    out_id, out_len));
	}

	if (lf != NULL && lf->note_build_id_addr != NULL &&
	    lf->note_build_id_size > 0) {
		return (klp_parse_note_build_id(
		    (const uint8_t *)lf->note_build_id_addr,
		    lf->note_build_id_size, out_id, out_len));
	}

	if (lf == NULL || lf->address == NULL || lf->size < sizeof(*eh))
		return (ENOENT);

	eh = (const Elf64_Ehdr *)lf->address;
	if (!IS_ELF(*eh) ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh->e_phentsize != sizeof(Elf64_Phdr) ||
	    eh->e_phoff > lf->size ||
	    (uint64_t)eh->e_phnum * sizeof(Elf64_Phdr) >
	    lf->size - eh->e_phoff)
		return (ENOENT);

	phdr = (const Elf64_Phdr *)(lf->address + eh->e_phoff);
	for (i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *ph = &phdr[i];
		uint64_t end;

		if (ph->p_type != PT_NOTE || ph->p_memsz == 0)
			continue;
		if (klp_add_u64_overflow(ph->p_vaddr, ph->p_memsz, &end) ||
		    end > lf->size)
			continue;
		if (klp_parse_note_build_id(
		    (const uint8_t *)(lf->address + ph->p_vaddr),
		    ph->p_memsz, out_id, out_len) == 0)
			return (0);
	}
	return (ENOENT);
}

/*
 * Resolve a symbol in a loaded linker_file, supporting sympos disambiguation
 * for STB_LOCAL symbols via LINKER_SYMTAB_GET / LINKER_STRTAB_GET.
 * Must be called with kld_sx held.
 */
static int
klp_resolve_symbol(linker_file_t lf, const char *name, uint64_t sympos,
    bool require_func, uintptr_t *out_addr, size_t *out_size)
{
	const Elf_Sym *symtab;
	caddr_t strtab;
	long nsyms, strsz, i;
	uint64_t matches, gmatches;
	const Elf_Sym *matched, *gmatched;
	linker_symval_t symval;
	caddr_t gaddr;

	if (lf == NULL)
		return (ENOENT);

	if (sympos == 0 && !require_func) {
		gaddr = linker_file_lookup_symbol(lf, name, 0);
		if (gaddr != NULL) {
			c_linker_sym_t lsym;

			*out_addr = (uintptr_t)gaddr;
			*out_size = 0;
			if (LINKER_LOOKUP_SYMBOL(lf, name, &lsym) == 0 &&
			    LINKER_SYMBOL_VALUES(lf, lsym, &symval) == 0)
				*out_size = symval.size;
			return (0);
		}
	}

	nsyms = LINKER_SYMTAB_GET(lf, &symtab);
	strsz = LINKER_STRTAB_GET(lf, &strtab);
	if (nsyms <= 0 || strsz <= 0 || symtab == NULL || strtab == NULL)
		return (ENOENT);

	matches = 0;
	gmatches = 0;
	matched = NULL;
	gmatched = NULL;
	for (i = 0; i < nsyms; i++) {
		const Elf_Sym *s = &symtab[i];
		const char *sname;
		size_t max_len;

		if (s->st_shndx == SHN_UNDEF || s->st_name == 0 ||
		    (long)s->st_name >= strsz)
			continue;
		if (require_func &&
		    ELF_ST_TYPE(s->st_info) != STT_FUNC &&
		    ELF_ST_TYPE(s->st_info) != STT_GNU_IFUNC)
			continue;
		sname = strtab + s->st_name;
		max_len = (size_t)(strsz - (long)s->st_name);
		if (strnlen(sname, max_len) == max_len)
			continue;
		if (strcmp(sname, name) != 0)
			continue;

		matches++;
		if (sympos == 0) {
			if (ELF_ST_BIND(s->st_info) != STB_LOCAL) {
				gmatches++;
				gmatched = s;
			}
			matched = s;
		} else if (matches == sympos) {
			matched = s;
			break;
		}
	}

	if (sympos == 0) {
		if (gmatches == 1)
			matched = gmatched;
		else if (gmatches > 1 || matches > 1)
			return (EINVAL);
	}

	if (matched == NULL)
		return (ENOENT);

	if (LINKER_DEBUG_SYMBOL_VALUES(lf, (c_linker_sym_t)matched,
	    &symval) != 0)
		return (ENOENT);
	*out_addr = (uintptr_t)symval.value;
	*out_size = symval.size;
	return (0);
}

static bool
klp_func_bounds_valid(linker_file_t lf, uintptr_t old_addr, uint64_t old_size)
{
	uint64_t end;

#ifdef __amd64__
	if (old_addr < VM_MIN_KERNEL_ADDRESS)
		return (false);
#else
	if (old_addr < VM_MIN_KERNEL_ADDRESS || (old_addr & 3U) != 0)
		return (false);
#endif
	if (klp_add_u64_overflow(old_addr, old_size, &end))
		return (false);
	if (lf != NULL && lf != linker_kernel_file && lf->address != NULL &&
	    lf->size > 0) {
		uintptr_t lf_start = (uintptr_t)lf->address;
		uintptr_t lf_end = lf_start + lf->size;
		if (old_addr < lf_start || end > lf_end)
			return (false);
	}
	return (true);
}

static int
klp_check_nopatch(linker_file_t lf, uintptr_t old_addr)
{
	uintptr_t start_addr, stop_addr;
	size_t dummy_sz;

	if (klp_resolve_symbol(lf, "__klp_nopatch_start", 0, false,
	    &start_addr, &dummy_sz) == 0 &&
	    klp_resolve_symbol(lf, "__klp_nopatch_end", 0, false,
	    &stop_addr, &dummy_sz) == 0 &&
	    start_addr < stop_addr &&
	    old_addr >= start_addr && old_addr < stop_addr)
		return (EINVAL);
	return (0);
}

static int
klp_register_lf_pool(linker_file_t lf)
{
	uintptr_t pstart, pend;
	size_t dummy_sz;

	if (lf == NULL || lf == linker_kernel_file)
		return (klp_md_register_pool(linker_kernel_file, 0, 0));

	if (klp_resolve_symbol(lf, "klp_stub_pool_start", 0, false,
	    &pstart, &dummy_sz) != 0 ||
	    klp_resolve_symbol(lf, "klp_stub_pool_end", 0, false,
	    &pend, &dummy_sz) != 0) {
#ifdef __amd64__
		/*
		 * On amd64, ET_REL kernel modules are mapped above KERNBASE
		 * within +/-2 GiB of the kernel's 64 KiB .klp_stub_pool;
		 * modules without a dedicated pool share the kernel pool.
		 */
		return (klp_md_register_pool(lf, 0, 0));
#else
		return (ENOENT);
#endif
	}
	if (pstart >= pend)
		return (EINVAL);
	return (klp_md_register_pool(lf, pstart, pend));
}

static int
klp_verify_signature(const uint8_t *elf, size_t elf_len,
    const uint8_t *sig, size_t sig_len, const char *target_name,
    const uint8_t *build_id, size_t build_id_len, uint64_t *out_epoch)
{
	klp_verify_fn_t fn;
	int error;

	*out_epoch = 0;

	if (atomic_load_32(&klp_require_sig) == 0) {
		*out_epoch = atomic_load_64(&klp_min_epoch) + 1;
		return (0);
	}

	if (sig == NULL || sig_len == 0)
		return (EACCES);

	sx_slock(&klp_verifier_sx);
	fn = klp_verifier;
	if (fn == NULL) {
		sx_sunlock(&klp_verifier_sx);
		return (EACCES);
	}
	error = fn(elf, elf_len, sig, sig_len, target_name,
	    build_id, build_id_len, atomic_load_64(&klp_min_epoch),
	    out_epoch);
	sx_sunlock(&klp_verifier_sx);

	if (error != 0)
		return (EACCES);
	if (*out_epoch <= atomic_load_64(&klp_min_epoch))
		return (EACCES);
	return (0);
}

static uintptr_t
klp_get_or_alloc_got(uint64_t val, vm_offset_t got_base, vm_offset_t *got_cursor,
    vm_offset_t got_end)
{
	vm_offset_t p;

	for (p = got_base; p < *got_cursor; p += sizeof(uint64_t)) {
		if (*(uint64_t *)p == val)
			return ((uintptr_t)p);
	}
	if (*got_cursor + sizeof(uint64_t) > got_end)
		return (0);
	p = *got_cursor;
	*got_cursor += sizeof(uint64_t);
	*(uint64_t *)p = val;
	return ((uintptr_t)p);
}

#ifdef __aarch64__
static int
klp_apply_aarch64_reloc(vm_offset_t mapbase, uint64_t patch_offset,
    uint32_t reloc_type, uintptr_t sym_addr, int64_t addend,
    vm_offset_t *tramp_cursor, vm_offset_t tramp_end,
    vm_offset_t got_base, vm_offset_t *got_cursor, vm_offset_t got_end)
{
	uintptr_t where_va = (uintptr_t)(mapbase + patch_offset);
	uint32_t *insn_p = (uint32_t *)where_va;
	uint64_t target = (uint64_t)sym_addr + (uint64_t)addend;
	int64_t off, page_off;
	uint32_t insn, imm12;

	switch (reloc_type) {
	case R_AARCH64_NONE:
		return (0);

	case R_AARCH64_ABS64:
		if ((where_va & 7U) != 0)
			return (EINVAL);
		*(uint64_t *)where_va = target;
		return (0);

	case R_AARCH64_ABS32:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		if ((int64_t)target < INT32_MIN || target > UINT32_MAX)
			return (ERANGE);
		*(uint32_t *)where_va = (uint32_t)target;
		return (0);

	case R_AARCH64_PREL64:
		if ((where_va & 7U) != 0)
			return (EINVAL);
		*(uint64_t *)where_va = target - (uint64_t)where_va;
		return (0);

	case R_AARCH64_PREL32:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		off = (int64_t)(target - (uint64_t)where_va);
		if (off < INT32_MIN || off > INT32_MAX)
			return (ERANGE);
		*(uint32_t *)where_va = (uint32_t)(int32_t)off;
		return (0);

	case R_AARCH64_ADR_PREL_LO21:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		off = (int64_t)(target - (uint64_t)where_va);
		if (off < -(1LL << 20) || off >= (1LL << 20))
			return (ERANGE);
		insn = *insn_p & ~((0x3U << 29) | (0x7ffffU << 5));
		insn |= (((uint32_t)off & 0x3U) << 29) |
		    ((((uint32_t)off >> 2) & 0x7ffffU) << 5);
		*insn_p = insn;
		return (0);

	case R_AARCH64_ADR_PREL_PG_HI21:
	case R_AARCH64_ADR_PREL_PG_HI21_NC:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		page_off = (int64_t)((target & ~0xfffULL) -
		    ((uint64_t)where_va & ~0xfffULL)) >> 12;
		if (reloc_type == R_AARCH64_ADR_PREL_PG_HI21 &&
		    (page_off < -(1LL << 20) || page_off >= (1LL << 20)))
			return (ERANGE);
		insn = *insn_p & ~((0x3U << 29) | (0x7ffffU << 5));
		insn |= (((uint32_t)page_off & 0x3U) << 29) |
		    ((((uint32_t)page_off >> 2) & 0x7ffffU) << 5);
		*insn_p = insn;
		return (0);

	case R_AARCH64_ADD_ABS_LO12_NC:
	case R_AARCH64_LDST8_ABS_LO12_NC:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		imm12 = (uint32_t)(target & 0xfffU);
		*insn_p = (*insn_p & ~(0xfffU << 10)) | (imm12 << 10);
		return (0);

	case R_AARCH64_LDST16_ABS_LO12_NC:
		if ((where_va & 3U) != 0 || (target & 1U) != 0)
			return (EINVAL);
		imm12 = (uint32_t)(target & 0xfffU) >> 1;
		*insn_p = (*insn_p & ~(0xfffU << 10)) | (imm12 << 10);
		return (0);

	case R_AARCH64_LDST32_ABS_LO12_NC:
		if ((where_va & 3U) != 0 || (target & 3U) != 0)
			return (EINVAL);
		imm12 = (uint32_t)(target & 0xfffU) >> 2;
		*insn_p = (*insn_p & ~(0xfffU << 10)) | (imm12 << 10);
		return (0);

	case R_AARCH64_LDST64_ABS_LO12_NC:
		if ((where_va & 3U) != 0 || (target & 7U) != 0)
			return (EINVAL);
		imm12 = (uint32_t)(target & 0xfffU) >> 3;
		*insn_p = (*insn_p & ~(0xfffU << 10)) | (imm12 << 10);
		return (0);

	case R_AARCH64_LDST128_ABS_LO12_NC:
		if ((where_va & 3U) != 0 || (target & 15U) != 0)
			return (EINVAL);
		imm12 = (uint32_t)(target & 0xfffU) >> 4;
		*insn_p = (*insn_p & ~(0xfffU << 10)) | (imm12 << 10);
		return (0);

	case R_AARCH64_TSTBR14:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		off = (int64_t)(target - (uint64_t)where_va);
		if ((off & 3) != 0 || off < -(1LL << 15) || off >= (1LL << 15))
			return (ERANGE);
		*insn_p = (*insn_p & ~(0x3fffU << 5)) |
		    (((uint32_t)(off >> 2) & 0x3fffU) << 5);
		return (0);

	case R_AARCH64_CONDBR19:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		off = (int64_t)(target - (uint64_t)where_va);
		if ((off & 3) != 0 || off < -(1LL << 20) || off >= (1LL << 20))
			return (ERANGE);
		*insn_p = (*insn_p & ~(0x7ffffU << 5)) |
		    (((uint32_t)(off >> 2) & 0x7ffffU) << 5);
		return (0);

	case R_AARCH64_JUMP26:
	case R_AARCH64_CALL26:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		off = (int64_t)(target - (uint64_t)where_va);
		if ((off & 3) != 0)
			return (EINVAL);
		if (off < -(1LL << 27) || off >= (1LL << 27)) {
			vm_offset_t tramp_va, canon;
			vm_paddr_t pa;
			uint32_t *tp;
			uint32_t first_insn;
			uint32_t br_insn;

			if (*tramp_cursor + KLP_TRAMP_SIZE > tramp_end)
				return (ENOMEM);
			canon = (vm_offset_t)ADDR_MAKE_CANONICAL(target);
			if ((canon & 3U) != 0 ||
			    canon < VM_MIN_KERNEL_ADDRESS ||
			    !pmap_klookup(canon, &pa))
				return (EINVAL);

			tramp_va = *tramp_cursor;
			*tramp_cursor += KLP_TRAMP_SIZE;

			/*
			 * If target lacks BTI landing pad (e.g. static function),
			 * use RET x16 which sets PSTATE.BTYPE = 0 and leaves x30
			 * untouched.
			 */
			first_insn = *(const uint32_t *)canon;
			if (first_insn == AARCH64_INSN_BTI_C ||
			    first_insn == AARCH64_INSN_BTI_JC ||
			    first_insn == AARCH64_INSN_BTI_J)
				br_insn = AARCH64_INSN_BR_X16;
			else
				br_insn = AARCH64_INSN_RET_X16;

			tp = (uint32_t *)tramp_va;
			tp[0] = AARCH64_INSN_LDR_X16_8;
			tp[1] = br_insn;
			*(uint64_t *)(tramp_va + 8) = target;

			off = (int64_t)((uint64_t)tramp_va -
			    (uint64_t)where_va);
			if (off < -(1LL << 27) || off >= (1LL << 27))
				return (ERANGE);
		}
		*insn_p = (*insn_p & ~0x03ffffffU) |
		    ((uint32_t)(off >> 2) & 0x03ffffffU);
		return (0);

	case R_AARCH64_ADR_GOT_PAGE: {
		uintptr_t got_va;

		if ((where_va & 3U) != 0)
			return (EINVAL);
		got_va = klp_get_or_alloc_got(target, got_base, got_cursor,
		    got_end);
		if (got_va == 0)
			return (ENOMEM);
		page_off = (int64_t)(((uint64_t)got_va & ~0xfffULL) -
		    ((uint64_t)where_va & ~0xfffULL)) >> 12;
		if (page_off < -(1LL << 20) || page_off >= (1LL << 20))
			return (ERANGE);
		insn = *insn_p & ~((0x3U << 29) | (0x7ffffU << 5));
		insn |= (((uint32_t)page_off & 0x3U) << 29) |
		    ((((uint32_t)page_off >> 2) & 0x7ffffU) << 5);
		*insn_p = insn;
		return (0);
	}

	case R_AARCH64_LD64_GOT_LO12_NC: {
		uintptr_t got_va;

		if ((where_va & 3U) != 0)
			return (EINVAL);
		got_va = klp_get_or_alloc_got(target, got_base, got_cursor,
		    got_end);
		if (got_va == 0 || (got_va & 7U) != 0)
			return (ENOMEM);
		imm12 = (uint32_t)(got_va & 0xfffU) >> 3;
		*insn_p = (*insn_p & ~(0xfffU << 10)) | (imm12 << 10);
		return (0);
	}

	case R_AARCH64_MOVW_UABS_G0:
	case R_AARCH64_MOVW_UABS_G0_NC:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		*insn_p = (*insn_p & ~(0xffffU << 5)) |
		    (((uint32_t)target & 0xffffU) << 5);
		return (0);

	case R_AARCH64_MOVW_UABS_G1:
	case R_AARCH64_MOVW_UABS_G1_NC:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		*insn_p = (*insn_p & ~(0xffffU << 5)) |
		    (((uint32_t)(target >> 16) & 0xffffU) << 5);
		return (0);

	case R_AARCH64_MOVW_UABS_G2:
	case R_AARCH64_MOVW_UABS_G2_NC:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		*insn_p = (*insn_p & ~(0xffffU << 5)) |
		    (((uint32_t)(target >> 32) & 0xffffU) << 5);
		return (0);

	case R_AARCH64_MOVW_UABS_G3:
		if ((where_va & 3U) != 0)
			return (EINVAL);
		*insn_p = (*insn_p & ~(0xffffU << 5)) |
		    (((uint32_t)(target >> 48) & 0xffffU) << 5);
		return (0);

	default:
		return (EINVAL);
	}
}
#endif /* __aarch64__ */

#ifdef __amd64__
static int
klp_apply_x86_64_reloc(vm_offset_t mapbase, uint64_t patch_offset,
    uint32_t reloc_type, uintptr_t sym_addr, int64_t addend,
    vm_offset_t *tramp_cursor, vm_offset_t tramp_end,
    vm_offset_t got_base, vm_offset_t *got_cursor, vm_offset_t got_end)
{
	uintptr_t where_va = (uintptr_t)(mapbase + patch_offset);
	uint64_t target = (uint64_t)sym_addr + (uint64_t)addend;
	int64_t off;
	uint64_t val64;
	uint32_t val32u;
	int32_t val32;

	switch (reloc_type) {
	case R_X86_64_NONE:
		return (0);

	case R_X86_64_64:
		val64 = target;
		memcpy((void *)where_va, &val64, sizeof(val64));
		return (0);

	case R_X86_64_PC64:
		val64 = target - (uint64_t)where_va;
		memcpy((void *)where_va, &val64, sizeof(val64));
		return (0);

	case R_X86_64_32:
		if (target > UINT32_MAX)
			return (ERANGE);
		val32u = (uint32_t)target;
		memcpy((void *)where_va, &val32u, sizeof(val32u));
		return (0);

	case R_X86_64_32S:
		if ((int64_t)target < INT32_MIN ||
		    (int64_t)target > INT32_MAX)
			return (ERANGE);
		val32 = (int32_t)(int64_t)target;
		memcpy((void *)where_va, &val32, sizeof(val32));
		return (0);

	case R_X86_64_PC32:
		off = (int64_t)(target - (uint64_t)where_va);
		if (off < INT32_MIN || off > INT32_MAX)
			return (ERANGE);
		val32 = (int32_t)off;
		memcpy((void *)where_va, &val32, sizeof(val32));
		return (0);

	case R_X86_64_PLT32:
		off = (int64_t)(target - (uint64_t)where_va);
		if (off < INT32_MIN || off > INT32_MAX) {
			vm_offset_t tramp_va;
			uint8_t *tp;
			int32_t disp;

			if (addend != -4)
				return (EINVAL);
			if (*tramp_cursor + KLP_TRAMP_SIZE > tramp_end)
				return (ENOMEM);
			if (sym_addr < VM_MIN_KERNEL_ADDRESS ||
			    pmap_extract(kernel_pmap,
			    trunc_page(sym_addr)) == 0)
				return (EINVAL);

			tramp_va = *tramp_cursor;
			*tramp_cursor += KLP_TRAMP_SIZE;

			tp = (uint8_t *)tramp_va;
			tp[0] = 0xff;
			tp[1] = 0x25;
			disp = 2;
			memcpy(&tp[2], &disp, sizeof(disp));
			tp[6] = 0xcc;
			tp[7] = 0xcc;
			val64 = (uint64_t)sym_addr;
			memcpy(&tp[8], &val64, sizeof(val64));

			off = (int64_t)(((uint64_t)tramp_va +
			    (uint64_t)addend) - (uint64_t)where_va);
			if (off < INT32_MIN || off > INT32_MAX)
				return (ERANGE);
		}
		val32 = (int32_t)off;
		memcpy((void *)where_va, &val32, sizeof(val32));
		return (0);

	case R_X86_64_GOTPCREL:
	case R_X86_64_GOTPCRELX:
	case R_X86_64_REX_GOTPCRELX: {
		uintptr_t got_va;

		got_va = klp_get_or_alloc_got((uint64_t)sym_addr, got_base,
		    got_cursor, got_end);
		if (got_va == 0)
			return (ENOMEM);
		off = (int64_t)(((uint64_t)got_va + (uint64_t)addend) -
		    (uint64_t)where_va);
		if (off < INT32_MIN || off > INT32_MAX)
			return (ERANGE);
		val32 = (int32_t)off;
		memcpy((void *)where_va, &val32, sizeof(val32));
		return (0);
	}

	default:
		return (EINVAL);
	}
}
#endif /* __amd64__ */

static int
klp_map_and_relocate(const struct klp_parsed_elf *pe,
    const uintptr_t *reloc_addrs, vm_offset_t *out_base, vm_size_t *out_size)
{
	vm_object_t obj;
	vm_offset_t mapbase, tramp_base, tramp_cursor, tramp_end;
	vm_offset_t got_base, got_cursor, got_end;
	vm_size_t tramp_size, got_size, total_size;
	uint32_t i, nbranch, ngot;
	int error;

	nbranch = 0;
	ngot = 0;
	for (i = 0; i < pe->nrelocs; i++) {
#ifdef __aarch64__
		if (pe->relocs[i].reloc_type == R_AARCH64_CALL26 ||
		    pe->relocs[i].reloc_type == R_AARCH64_JUMP26)
			nbranch++;
		else if (pe->relocs[i].reloc_type == R_AARCH64_ADR_GOT_PAGE ||
		    pe->relocs[i].reloc_type == R_AARCH64_LD64_GOT_LO12_NC)
			ngot++;
#elif defined(__amd64__)
		if (pe->relocs[i].reloc_type == R_X86_64_PLT32)
			nbranch++;
		else if (pe->relocs[i].reloc_type == R_X86_64_GOTPCREL ||
		    pe->relocs[i].reloc_type == R_X86_64_GOTPCRELX ||
		    pe->relocs[i].reloc_type == R_X86_64_REX_GOTPCRELX)
			ngot++;
#endif
	}

	tramp_size = (nbranch > 0) ?
	    round_page((vm_size_t)nbranch * KLP_TRAMP_SIZE) : 0;
	got_size = (ngot > 0) ?
	    round_page((vm_size_t)ngot * sizeof(uint64_t)) : 0;
	total_size = pe->image_size + tramp_size + got_size;

	obj = vm_pager_allocate(OBJT_PHYS, NULL, total_size, VM_PROT_ALL,
	    0, thread0.td_ucred);
	if (obj == NULL)
		return (ENOMEM);

#ifdef __amd64__
	mapbase = KERNBASE;
#else
	mapbase = vm_map_min(kernel_map);
#endif
	error = vm_map_find(kernel_map, obj, 0, &mapbase, total_size, 0,
	    VMFS_OPTIMAL_SPACE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_ALL, 0);
	if (error != KERN_SUCCESS) {
		vm_object_deallocate(obj);
		return (ENOMEM);
	}

	error = vm_map_wire(kernel_map, mapbase, mapbase + total_size,
	    VM_MAP_WIRE_SYSTEM | VM_MAP_WIRE_NOHOLES);
	if (error != KERN_SUCCESS) {
		vm_map_remove(kernel_map, mapbase, mapbase + total_size);
		return (ENOMEM);
	}

	/* Load PT_LOAD segments while mapped RW (never RWX). */
	for (i = 0; i < pe->nsegs; i++) {
		vm_offset_t dst = mapbase +
		    (pe->segs[i].vaddr - pe->base_vaddr);
		if (pe->segs[i].filesz > 0)
			memcpy((void *)dst, pe->raw + pe->segs[i].file_off,
			    pe->segs[i].filesz);
		if (pe->segs[i].memsz > pe->segs[i].filesz)
			bzero((void *)(dst + pe->segs[i].filesz),
			    pe->segs[i].memsz - pe->segs[i].filesz);
	}

	/* Apply internal .rela.dyn RELATIVE relocations if present. */
	for (i = 0; i < pe->nrela_dyn; i++) {
		const Elf64_Rela *rela = &pe->rela_dyn[i];
		uint32_t rtype = (uint32_t)ELF64_R_TYPE(rela->r_info);
		uint64_t rel_off;

#ifdef __amd64__
		if (rtype == R_X86_64_NONE)
			continue;
		if (rtype != R_X86_64_RELATIVE) {
#else
		if (rtype == R_AARCH64_NONE)
			continue;
		if (rtype != R_AARCH64_RELATIVE) {
#endif
			vm_map_remove(kernel_map, mapbase,
			    mapbase + total_size);
			return (EINVAL);
		}
		if (rela->r_offset < pe->base_vaddr) {
			vm_map_remove(kernel_map, mapbase,
			    mapbase + total_size);
			return (EINVAL);
		}
		rel_off = rela->r_offset - pe->base_vaddr;
		if ((rel_off & 7U) != 0 ||
		    !klp_vaddr_in_load_segs(pe, rel_off, 8, PF_R)) {
			vm_map_remove(kernel_map, mapbase,
			    mapbase + total_size);
			return (EINVAL);
		}
		*(uint64_t *)(mapbase + rel_off) = (uint64_t)mapbase +
		    (uint64_t)(rela->r_addend - (int64_t)pe->base_vaddr);
	}

	tramp_base = mapbase + pe->image_size;
	tramp_cursor = tramp_base;
	tramp_end = tramp_base + tramp_size;
	got_base = tramp_end;
	got_cursor = got_base;
	got_end = got_base + got_size;

	for (i = 0; i < pe->nrelocs; i++) {
		uintptr_t sym_va = reloc_addrs[i];

		if (strcmp(pe->relocs[i].target_obj, KLP_SELF_TARGET_OBJ) == 0)
			sym_va = (uintptr_t)mapbase;
#ifdef __amd64__
		error = klp_apply_x86_64_reloc(mapbase,
		    pe->relocs[i].patch_offset, pe->relocs[i].reloc_type,
		    sym_va, pe->relocs[i].addend,
		    &tramp_cursor, tramp_end, got_base, &got_cursor, got_end);
#else
		error = klp_apply_aarch64_reloc(mapbase,
		    pe->relocs[i].patch_offset, pe->relocs[i].reloc_type,
		    sym_va, pe->relocs[i].addend,
		    &tramp_cursor, tramp_end, got_base, &got_cursor, got_end);
#endif
		if (error != 0) {
			vm_map_remove(kernel_map, mapbase,
			    mapbase + total_size);
			return (error);
		}
	}

	/* Downgrade segment protections to strict W^X. */
	for (i = 0; i < pe->nsegs; i++) {
		vm_prot_t prot = VM_PROT_READ;
		vm_offset_t s = trunc_page(mapbase +
		    (pe->segs[i].vaddr - pe->base_vaddr));
		vm_offset_t e = round_page(mapbase +
		    (pe->segs[i].vaddr - pe->base_vaddr) + pe->segs[i].memsz);

		if ((pe->segs[i].flags & PF_W) != 0)
			prot |= VM_PROT_WRITE;
		if ((pe->segs[i].flags & PF_X) != 0)
			prot |= VM_PROT_EXECUTE;
		if (vm_map_protect(kernel_map, s, e, prot, 0,
		    VM_MAP_PROTECT_SET_PROT) != KERN_SUCCESS) {
			vm_map_remove(kernel_map, mapbase,
			    mapbase + total_size);
			return (ENOMEM);
		}
	}

	if (tramp_size > 0) {
		if (vm_map_protect(kernel_map, tramp_base, tramp_end,
		    VM_PROT_READ | VM_PROT_EXECUTE, 0,
		    VM_MAP_PROTECT_SET_PROT) != KERN_SUCCESS) {
			vm_map_remove(kernel_map, mapbase,
			    mapbase + total_size);
			return (ENOMEM);
		}
	}

	if (got_size > 0) {
		if (vm_map_protect(kernel_map, got_base, got_end,
		    VM_PROT_READ, 0,
		    VM_MAP_PROTECT_SET_PROT) != KERN_SUCCESS) {
			vm_map_remove(kernel_map, mapbase,
			    mapbase + total_size);
			return (ENOMEM);
		}
	}

#ifdef __aarch64__
	cpu_icache_sync_range((void *)mapbase, total_size);
#elif defined(__amd64__)
	klp_md_sync_cpus();
#endif
	*out_base = mapbase;
	*out_size = total_size;
	return (0);
}

static bool
klp_stack_clean_curthread(struct stack *st, const uintptr_t *starts,
    const uintptr_t *ends, size_t count)
{
	int i;
	size_t j;

	stack_save(st);
	for (i = 0; i < st->depth; i++) {
		uintptr_t pc = (uintptr_t)st->pcs[i];
		for (j = 0; j < count; j++) {
			if (pc >= starts[j] && pc < ends[j])
				return (false);
		}
	}
	return (true);
}

static void
klp_convert_idle_threads(uint8_t target_universe, const uintptr_t *starts,
    const uintptr_t *ends, size_t count)
{
	struct thread *itd;
	int cpu;

	CPU_FOREACH(cpu) {
		thread_lock(curthread);
		sched_bind(curthread, cpu);
		thread_unlock(curthread);

		itd = PCPU_GET(idlethread);
		if (itd != NULL) {
			thread_lock(itd);
			if (itd->td_klp_universe != target_universe &&
			    !TD_IS_RUNNING(itd) &&
			    TD_GET_STATE(itd) != TDS_INACTIVE &&
			    (itd->td_flags & TDF_INMEM) != 0 &&
			    itd->td_pcb != NULL &&
			    klp_md_check_thread_stack(itd, starts, ends,
			    count) == 0) {
				itd->td_klp_universe = target_universe;
				itd->td_flags &= ~TDF_KLP_PENDING;
				ast_unsched_locked(itd, TDA_KLP);
			}
			thread_unlock(itd);
		}

		thread_lock(curthread);
		sched_unbind(curthread);
		thread_unlock(curthread);
	}
}

/*
 * Hybrid consistency transition: mark all threads pending and drive every
 * thread onto target_universe via AST userret or fail-closed stack unwind.
 */
static int
klp_transition_threads(uint8_t target_universe, const uintptr_t *starts,
    const uintptr_t *ends, size_t count, uint32_t timeout_ms)
{
	struct stack *st;
	struct proc *p;
	struct thread *td;
	sbintime_t deadline;
	uint32_t remaining;
	bool need_idle_bind;

	st = stack_create(M_WAITOK);
	atomic_store_8(&klp_target_universe, target_universe);
	atomic_thread_fence_rel();

	deadline = sbinuptime() + mstosbt((int64_t)timeout_ms);

	for (;;) {
		remaining = 0;
		need_idle_bind = false;

		sx_slock(&allproc_lock);
		FOREACH_PROC_IN_SYSTEM(p) {
			PROC_LOCK(p);
			if (p->p_state == PRS_NEW || p->p_state == PRS_ZOMBIE) {
				PROC_UNLOCK(p);
				continue;
			}
			FOREACH_THREAD_IN_PROC(p, td) {
				thread_lock(td);
				if (td->td_klp_universe == target_universe) {
					td->td_flags &= ~TDF_KLP_PENDING;
					ast_unsched_locked(td, TDA_KLP);
					thread_unlock(td);
					continue;
				}
				if (td == curthread) {
					if (klp_stack_clean_curthread(st,
					    starts, ends, count)) {
						td->td_klp_universe =
						    target_universe;
						td->td_flags &=
						    ~TDF_KLP_PENDING;
						ast_unsched_locked(td, TDA_KLP);
					} else {
						remaining++;
					}
					thread_unlock(td);
					continue;
				}

				td->td_flags |= TDF_KLP_PENDING;
				ast_sched_locked(td, TDA_KLP);

				if (!TD_IS_RUNNING(td) &&
				    TD_GET_STATE(td) != TDS_INACTIVE &&
				    (td->td_flags & TDF_INMEM) != 0 &&
				    td->td_pcb != NULL) {
					if (klp_md_check_thread_stack(td,
					    starts, ends, count) == 0) {
						td->td_klp_universe =
						    target_universe;
						td->td_flags &=
						    ~TDF_KLP_PENDING;
						ast_unsched_locked(td, TDA_KLP);
					} else {
						remaining++;
					}
				} else {
					remaining++;
					if (TD_IS_RUNNING(td) &&
					    TD_IS_IDLETHREAD(td)) {
						need_idle_bind = true;
					}
#ifdef SMP
					else if (TD_IS_RUNNING(td) &&
					    td->td_oncpu != NOCPU &&
					    td->td_oncpu != PCPU_GET(cpuid)) {
						ipi_cpu(td->td_oncpu, IPI_AST);
					}
#endif
				}
				thread_unlock(td);
			}
			PROC_UNLOCK(p);
		}
		sx_sunlock(&allproc_lock);

		if (remaining == 0)
			break;

		if (need_idle_bind) {
			klp_convert_idle_threads(target_universe, starts, ends,
			    count);
			continue;
		}

		if (sbinuptime() >= deadline) {
			stack_destroy(st);
			return (EBUSY);
		}

		pause_sbt("klpwait", mstosbt(10), 0, 0);
	}

	stack_destroy(st);
	return (0);
}

/*
 * Verify no thread stack currently references [starts[i], ends[i]) or any
 * active veneer slot before freeing executable memory.
 */
static bool
klp_drain_ranges(const uintptr_t *starts, const uintptr_t *ends, size_t count,
    uint32_t timeout_ms)
{
	struct stack *st;
	struct proc *p;
	struct thread *td;
	sbintime_t deadline;
	uint32_t busy_cnt, idle_running;

	st = stack_create(M_WAITOK);
	deadline = sbinuptime() + mstosbt((int64_t)timeout_ms);

	for (;;) {
		busy_cnt = 0;
		idle_running = 0;

		sx_slock(&allproc_lock);
		FOREACH_PROC_IN_SYSTEM(p) {
			PROC_LOCK(p);
			if (p->p_state == PRS_NEW || p->p_state == PRS_ZOMBIE) {
				PROC_UNLOCK(p);
				continue;
			}
			FOREACH_THREAD_IN_PROC(p, td) {
				thread_lock(td);
				if (td == curthread) {
					if (!klp_stack_clean_curthread(st,
					    starts, ends, count))
						busy_cnt++;
				} else if (!TD_IS_RUNNING(td) &&
				    TD_GET_STATE(td) != TDS_INACTIVE &&
				    (td->td_flags & TDF_INMEM) != 0 &&
				    td->td_pcb != NULL) {
					if (klp_md_check_thread_stack(td,
					    starts, ends, count) != 0)
						busy_cnt++;
				} else if (TD_IS_RUNNING(td)) {
					if (TD_IS_IDLETHREAD(td)) {
						idle_running++;
					} else {
						busy_cnt++;
#ifdef SMP
						if (td->td_oncpu != NOCPU &&
						    td->td_oncpu !=
						    PCPU_GET(cpuid))
							ipi_cpu(td->td_oncpu,
							    IPI_AST);
#endif
					}
				}
				thread_unlock(td);
			}
			PROC_UNLOCK(p);
		}
		sx_sunlock(&allproc_lock);

		if (idle_running > 0) {
			int cpu;

			CPU_FOREACH(cpu) {
				struct thread *itd;

				thread_lock(curthread);
				sched_bind(curthread, cpu);
				thread_unlock(curthread);

				itd = PCPU_GET(idlethread);
				if (itd != NULL) {
					thread_lock(itd);
					if (TD_IS_RUNNING(itd) ||
					    (TD_GET_STATE(itd) != TDS_INACTIVE &&
					    (itd->td_flags & TDF_INMEM) != 0 &&
					    itd->td_pcb != NULL &&
					    klp_md_check_thread_stack(itd,
					    starts, ends, count) != 0))
						busy_cnt++;
					thread_unlock(itd);
				}

				thread_lock(curthread);
				sched_unbind(curthread);
				thread_unlock(curthread);
			}
		}

		if (busy_cnt == 0) {
			stack_destroy(st);
			return (true);
		}

		if (sbinuptime() >= deadline) {
			stack_destroy(st);
			return (false);
		}
		pause_sbt("klpdrn", mstosbt(5), 0, 0);
	}
}

static void
klp_reset_threads_universe(uint8_t universe)
{
	struct proc *p;
	struct thread *td;

	atomic_store_8(&klp_target_universe, universe);
	atomic_thread_fence_rel();

	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		PROC_LOCK(p);
		if (p->p_state == PRS_ZOMBIE) {
			PROC_UNLOCK(p);
			continue;
		}
		FOREACH_THREAD_IN_PROC(p, td) {
			thread_lock(td);
			td->td_klp_universe = universe;
			td->td_flags &= ~TDF_KLP_PENDING;
			ast_unsched_locked(td, TDA_KLP);
			thread_unlock(td);
		}
		PROC_UNLOCK(p);
	}
	sx_sunlock(&allproc_lock);
}

static void
klp_free_patch_mem(struct klp_patch *patch)
{
	if (patch == NULL)
		return;
	if (patch->mapbase != 0 && patch->mapsize != 0)
		vm_map_remove(kernel_map, patch->mapbase,
		    patch->mapbase + patch->mapsize);
	if (patch->funcs != NULL)
		free(patch->funcs, M_KLP);
	if (patch->pending_elf != NULL)
		free(patch->pending_elf, M_KLP);
	if (patch->pending_sig != NULL)
		free(patch->pending_sig, M_KLP);
	free(patch, M_KLP);
}

struct klp_prep_ctx {
	const struct klp_parsed_elf *pe;
	const uint8_t		*sig;
	size_t			sig_len;
	uint32_t		timeout_ms;
	linker_file_t		target_lf;
	struct klp_patch	*patch;
	uintptr_t		*reloc_addrs;
	uint8_t			build_id[KLP_MAX_BUILD_ID_LEN];
	size_t			build_id_len;
	uint8_t			next_universe;
	int			error;
	bool			found_target;
	bool			queued_pending;
	bool			busy_retry;
	bool			owns_busy;
};

static struct klp_func_runtime *
klp_find_active_func_locked(uintptr_t old_addr)
{
	struct klp_patch *p;
	uint32_t i;

	sx_assert(&klp_sx, SA_LOCKED);
	TAILQ_FOREACH(p, &klp_active_patches, link) {
		for (i = 0; i < p->nfuncs; i++) {
			if (!p->funcs[i].superseded &&
			    p->funcs[i].old_addr == old_addr)
				return (&p->funcs[i]);
		}
	}
	return (NULL);
}

static bool
klp_name_exists_locked(const char *name)
{
	struct klp_patch *p;

	sx_assert(&klp_sx, SA_LOCKED);
	TAILQ_FOREACH(p, &klp_active_patches, link) {
		if (strcmp(p->name, name) == 0)
			return (true);
	}
	TAILQ_FOREACH(p, &klp_pending_patches, link) {
		if (strcmp(p->name, name) == 0)
			return (true);
	}
	return (false);
}

static int
klp_find_target_cb(linker_file_t lf, void *arg)
{
	struct klp_prep_ctx *ctx = arg;
	const struct klp_parsed_elf *pe = ctx->pe;
	uint32_t i, j;
	int error;

	if (strcmp(pe->target_obj, "kernel") == 0) {
		if (lf != linker_kernel_file)
			goto check_last;
	} else {
		if (strcmp(lf->filename, pe->target_obj) != 0)
			goto check_last;
	}

	ctx->found_target = true;
	ctx->target_lf = lf;

	sx_xlock(&klp_sx);
	if (klp_busy) {
		sx_xunlock(&klp_sx);
		ctx->busy_retry = true;
		ctx->error = EBUSY;
		return (1);
	}
	if (klp_name_exists_locked(pe->name)) {
		sx_xunlock(&klp_sx);
		ctx->error = EEXIST;
		return (1);
	}

	/*
	 * Reserve exclusive KLP mutation ownership while kld_sx is held so
	 * kld_unload_try vetoes unloading target_lf until we finish.
	 */
	klp_busy = true;
	klp_attaching_lf = lf;
	ctx->owns_busy = true;
	ctx->next_universe = klp_cur_universe ^ 1U;

	for (i = 0; i < pe->nfuncs; i++) {
		uintptr_t old_addr;
		size_t old_sz;
		struct klp_func_runtime *prev;

		error = klp_resolve_symbol(lf, pe->funcs[i].old_name,
		    pe->funcs[i].old_sympos, true, &old_addr, &old_sz);
		if (error != 0 ||
		    !klp_func_bounds_valid(lf, old_addr,
		    pe->funcs[i].old_size)) {
			klp_attaching_lf = NULL;
			klp_busy = false;
			ctx->owns_busy = false;
			wakeup(&klp_busy);
			sx_xunlock(&klp_sx);
			ctx->error = EINVAL;
			return (1);
		}
		if (old_sz != 0 && old_sz != pe->funcs[i].old_size) {
			klp_attaching_lf = NULL;
			klp_busy = false;
			ctx->owns_busy = false;
			wakeup(&klp_busy);
			sx_xunlock(&klp_sx);
			ctx->error = EINVAL;
			return (1);
		}
		if (klp_check_nopatch(lf, old_addr) != 0) {
			klp_attaching_lf = NULL;
			klp_busy = false;
			ctx->owns_busy = false;
			wakeup(&klp_busy);
			sx_xunlock(&klp_sx);
			ctx->error = EINVAL;
			return (1);
		}
		for (j = 0; j < i; j++) {
			if (ctx->patch->funcs[j].old_addr == old_addr) {
				klp_attaching_lf = NULL;
				klp_busy = false;
				ctx->owns_busy = false;
				wakeup(&klp_busy);
				sx_xunlock(&klp_sx);
				ctx->error = EINVAL;
				return (1);
			}
		}

		ctx->patch->funcs[i].old_addr = old_addr;
		ctx->patch->funcs[i].old_size = pe->funcs[i].old_size;
		ctx->patch->funcs[i].new_size = pe->funcs[i].new_size;

		prev = klp_find_active_func_locked(old_addr);
		if (prev != NULL) {
			ctx->patch->funcs[i].prev_new_addr = prev->new_addr;
			ctx->patch->funcs[i].prev_new_size = prev->new_size;
			ctx->patch->funcs[i].prev_veneer_settled =
			    prev->veneer_settled;
			ctx->patch->funcs[i].superseded_func = prev;
		}
	}
	sx_xunlock(&klp_sx);

	/* Now kld_sx is still held, klp_sx is NOT held. */
	error = klp_register_lf_pool(lf);
	if (error != 0) {
		ctx->error = error;
		return (1);
	}

	error = klp_read_target_build_id(lf, pe->target_obj, ctx->build_id,
	    &ctx->build_id_len);
	if (error != 0 && atomic_load_32(&klp_require_sig) != 0) {
		ctx->error = EACCES;
		return (1);
	}

	for (i = 0; i < pe->nrelocs; i++) {
		const struct klp_reloc_desc *rd = &pe->relocs[i];
		size_t dummy_sz;

		if (strcmp(rd->target_obj, KLP_SELF_TARGET_OBJ) == 0) {
			ctx->reloc_addrs[i] = 0;
			error = 0;
		} else if (strcmp(rd->target_obj, pe->target_obj) == 0) {
			error = klp_resolve_symbol(lf, rd->sym_name,
			    rd->sympos, false, &ctx->reloc_addrs[i], &dummy_sz);
		} else if (strcmp(rd->target_obj, "kernel") == 0) {
			error = klp_resolve_symbol(linker_kernel_file,
			    rd->sym_name, rd->sympos, false,
			    &ctx->reloc_addrs[i], &dummy_sz);
		} else {
			ctx->error = ENOENT;
			return (1);
		}
		if (error != 0) {
			ctx->error = EINVAL;
			return (1);
		}
	}

	ctx->error = 0;
	return (1);

check_last:
	if (TAILQ_NEXT(lf, link) == NULL && !ctx->found_target) {
		uint32_t pend_cnt = 0;
		struct klp_patch *pp;

		/* Target kmod is not loaded yet: queue as pending under lock. */
		sx_xlock(&klp_sx);
		if (klp_busy) {
			sx_xunlock(&klp_sx);
			ctx->busy_retry = true;
			ctx->error = EBUSY;
			return (1);
		}
		if (klp_name_exists_locked(pe->name)) {
			sx_xunlock(&klp_sx);
			ctx->error = EEXIST;
			return (1);
		}
		TAILQ_FOREACH(pp, &klp_pending_patches, link)
			pend_cnt++;
		if (pend_cnt >= KLP_MAX_PENDING_PATCHES) {
			sx_xunlock(&klp_sx);
			ctx->error = ENOSPC;
			return (1);
		}
		if (atomic_load_32(&klp_require_sig) != 0) {
			bool has_ver;
			sx_slock(&klp_verifier_sx);
			has_ver = (klp_verifier != NULL);
			sx_sunlock(&klp_verifier_sx);
			if (!has_ver || ctx->sig == NULL || ctx->sig_len == 0) {
				sx_xunlock(&klp_sx);
				ctx->error = EACCES;
				return (1);
			}
		}

		ctx->patch->state = KLP_STATE_PENDING;
		ctx->patch->timeout_ms = ctx->timeout_ms;
		strlcpy(ctx->patch->name, pe->name, sizeof(ctx->patch->name));
		strlcpy(ctx->patch->target_obj, pe->target_obj,
		    sizeof(ctx->patch->target_obj));
		ctx->patch->pending_elf = malloc(pe->raw_len, M_KLP,
		    M_WAITOK);
		memcpy(ctx->patch->pending_elf, pe->raw, pe->raw_len);
		ctx->patch->pending_elf_len = pe->raw_len;
		if (ctx->sig_len > 0) {
			ctx->patch->pending_sig = malloc(ctx->sig_len, M_KLP,
			    M_WAITOK);
			memcpy(ctx->patch->pending_sig, ctx->sig, ctx->sig_len);
			ctx->patch->pending_sig_len = ctx->sig_len;
		}
		TAILQ_INSERT_TAIL(&klp_pending_patches, ctx->patch, link);
		ctx->queued_pending = true;
		ctx->error = 0;
		sx_xunlock(&klp_sx);
		return (1);
	}
	return (0);
}

static void
klp_release_busy(void)
{
	sx_xlock(&klp_sx);
	klp_attaching_lf = NULL;
	klp_busy = false;
	wakeup(&klp_busy);
	sx_xunlock(&klp_sx);
}

static void
klp_free_patch_veneers(struct klp_patch *patch)
{
	uint32_t i;

	if (patch == NULL || patch->funcs == NULL)
		return;
	for (i = 0; i < patch->nfuncs; i++) {
		if (patch->funcs[i].veneer_cond != 0) {
			klp_md_free_veneer(patch->target_lf,
			    patch->funcs[i].veneer_cond);
			patch->funcs[i].veneer_cond = 0;
		}
		if (patch->funcs[i].veneer_settled != 0) {
			klp_md_free_veneer(patch->target_lf,
			    patch->funcs[i].veneer_settled);
			patch->funcs[i].veneer_settled = 0;
		}
		if (patch->funcs[i].veneer_revert != 0) {
			klp_md_free_veneer(patch->target_lf,
			    patch->funcs[i].veneer_revert);
			patch->funcs[i].veneer_revert = 0;
		}
	}
}

/*
 * Core attachment path once target_lf is found, symbols/build-id resolved,
 * and klp_busy ownership is held.
 */
static int
klp_attach_loaded(struct klp_prep_ctx *ctx)
{
	const struct klp_parsed_elf *pe = ctx->pe;
	struct klp_patch *patch = ctx->patch;
	uintptr_t *bad_starts, *bad_ends;
	uint64_t out_epoch;
	uint32_t i, nbad;
	int error;

	error = klp_verify_signature(pe->raw, pe->raw_len, ctx->sig,
	    ctx->sig_len, pe->target_obj, ctx->build_id, ctx->build_id_len,
	    &out_epoch);
	if (error != 0)
		return (error);

	patch->state = KLP_STATE_ACTIVE;
	patch->epoch = out_epoch;
	patch->timeout_ms = ctx->timeout_ms;
	patch->target_lf = ctx->target_lf;
	strlcpy(patch->name, pe->name, sizeof(patch->name));
	strlcpy(patch->target_obj, pe->target_obj, sizeof(patch->target_obj));

	error = klp_map_and_relocate(pe, ctx->reloc_addrs, &patch->mapbase,
	    &patch->mapsize);
	if (error != 0)
		return (error);

	for (i = 0; i < pe->nfuncs; i++) {
		patch->funcs[i].new_addr = (uintptr_t)(patch->mapbase +
		    pe->funcs[i].new_addr);
		if (patch->funcs[i].prev_veneer_settled == 0) {
			error = klp_md_validate_site(patch->funcs[i].old_addr);
			if (error != 0)
				return (error);
		}
	}

	/* Allocate both conditional and settled veneers before patching text. */
	for (i = 0; i < patch->nfuncs; i++) {
		error = klp_md_alloc_veneer_ex(patch->target_lf,
		    patch->funcs[i].old_addr, patch->funcs[i].new_addr,
		    patch->funcs[i].prev_new_addr, ctx->next_universe,
		    &patch->funcs[i].veneer_cond);
		if (error != 0) {
			klp_free_patch_veneers(patch);
			return (error);
		}
		error = klp_md_alloc_veneer_ex(patch->target_lf,
		    patch->funcs[i].old_addr, patch->funcs[i].new_addr, 0,
		    KLP_UNIVERSE_SETTLED, &patch->funcs[i].veneer_settled);
		if (error != 0) {
			klp_free_patch_veneers(patch);
			return (error);
		}
	}

	/* Patch callsites to conditional veneers. */
	for (i = 0; i < patch->nfuncs; i++) {
		error = klp_md_patch_callsite(patch->funcs[i].old_addr,
		    patch->funcs[i].veneer_cond);
		if (error != 0) {
			uint32_t j;
			for (j = 0; j < i; j++) {
				if (patch->funcs[j].prev_veneer_settled != 0)
					(void)klp_md_patch_callsite(
					    patch->funcs[j].old_addr,
					    patch->funcs[j].prev_veneer_settled);
				else
					(void)klp_md_restore_callsite(
					    patch->funcs[j].old_addr);
			}
			klp_md_sync_cpus();
			klp_free_patch_veneers(patch);
			return (error);
		}
		patch->funcs[i].patched = true;
	}
	klp_md_sync_cpus();

	/* Build stack check ranges: old, new, and any superseded new ranges. */
	bad_starts = malloc(sizeof(uintptr_t) * (patch->nfuncs * 3U), M_KLP,
	    M_WAITOK | M_ZERO);
	bad_ends = malloc(sizeof(uintptr_t) * (patch->nfuncs * 3U), M_KLP,
	    M_WAITOK | M_ZERO);
	nbad = 0;
	for (i = 0; i < patch->nfuncs; i++) {
		bad_starts[nbad] = patch->funcs[i].old_addr;
		bad_ends[nbad++] = patch->funcs[i].old_addr +
		    patch->funcs[i].old_size;
		bad_starts[nbad] = patch->funcs[i].new_addr;
		bad_ends[nbad++] = patch->funcs[i].new_addr +
		    patch->funcs[i].new_size;
		if (patch->funcs[i].prev_new_addr != 0) {
			bad_starts[nbad] = patch->funcs[i].prev_new_addr;
			bad_ends[nbad++] = patch->funcs[i].prev_new_addr +
			    patch->funcs[i].prev_new_size;
		}
	}

	error = klp_transition_threads(ctx->next_universe, bad_starts,
	    bad_ends, nbad, ctx->timeout_ms);
	if (error != 0) {
		uint32_t ndrain = 0;
		bool drained;

		/* Revert callsites cleanly back to baseline or prior settled. */
		for (i = 0; i < patch->nfuncs; i++) {
			if (patch->funcs[i].prev_veneer_settled != 0)
				(void)klp_md_patch_callsite(
				    patch->funcs[i].old_addr,
				    patch->funcs[i].prev_veneer_settled);
			else
				(void)klp_md_restore_callsite(
				    patch->funcs[i].old_addr);
		}
		klp_md_sync_cpus();
		klp_reset_threads_universe(ctx->next_universe ^ 1U);

		/* Drain new_addr and conditional veneers before freeing. */
		for (i = 0; i < patch->nfuncs; i++) {
			bad_starts[ndrain] = patch->funcs[i].new_addr;
			bad_ends[ndrain++] = patch->funcs[i].new_addr +
			    patch->funcs[i].new_size;
			bad_starts[ndrain] = patch->funcs[i].veneer_cond;
			bad_ends[ndrain++] = patch->funcs[i].veneer_cond + 64U;
		}
		drained = klp_drain_ranges(bad_starts, bad_ends, ndrain,
		    KLP_DRAIN_TIMEOUT_MS);
		free(bad_starts, M_KLP);
		free(bad_ends, M_KLP);

		sx_xlock(&klp_sx);
		klp_transitions_timeout++;
		sx_xunlock(&klp_sx);

		if (drained) {
			klp_free_patch_veneers(patch);
			return (EBUSY);
		}
		/* Retain memory safely rather than risking UAF. */
		patch->state = KLP_STATE_RETIRED;
		sx_xlock(&klp_sx);
		TAILQ_INSERT_TAIL(&klp_retired_patches, patch, link);
		klp_retired_count++;
		klp_schedule_reap_locked();
		sx_xunlock(&klp_sx);
		ctx->patch = NULL;
		return (EBUSY);
	}

	/*
	 * All threads converged onto next_universe. Atomically swap callsites
	 * to unconditional settled veneers so subsequent patches can flip
	 * cur_universe without unpatching this patch.
	 */
	for (i = 0; i < patch->nfuncs; i++) {
		if (klp_md_patch_callsite(patch->funcs[i].old_addr,
		    patch->funcs[i].veneer_settled) != 0) {
			/* Keep conditional veneer if swap failed; free unused settled slot. */
			klp_md_free_veneer(patch->target_lf,
			    patch->funcs[i].veneer_settled);
			patch->funcs[i].veneer_settled = 0;
		}
	}
	klp_md_sync_cpus();

	/* Drain conditional & superseded settled veneers before freeing them. */
	nbad = 0;
	for (i = 0; i < patch->nfuncs; i++) {
		if (patch->funcs[i].veneer_settled != 0 &&
		    patch->funcs[i].veneer_cond != 0) {
			bad_starts[nbad] = patch->funcs[i].veneer_cond;
			bad_ends[nbad++] = patch->funcs[i].veneer_cond + 64U;
		}
		if (patch->funcs[i].prev_veneer_settled != 0) {
			bad_starts[nbad] = patch->funcs[i].prev_veneer_settled;
			bad_ends[nbad++] =
			    patch->funcs[i].prev_veneer_settled + 64U;
		}
	}
	bool drained_old = (nbad == 0) ||
	    klp_drain_ranges(bad_starts, bad_ends, nbad, KLP_DRAIN_TIMEOUT_MS);
	if (drained_old) {
		for (i = 0; i < patch->nfuncs; i++) {
			if (patch->funcs[i].veneer_settled != 0 &&
			    patch->funcs[i].veneer_cond != 0) {
				klp_md_free_veneer(patch->target_lf,
				    patch->funcs[i].veneer_cond);
				patch->funcs[i].veneer_cond = 0;
			}
			if (patch->funcs[i].superseded_func != NULL) {
				struct klp_func_runtime *prev =
				    patch->funcs[i].superseded_func;
				if (prev->veneer_settled != 0) {
					klp_md_free_veneer(patch->target_lf,
					    prev->veneer_settled);
					prev->veneer_settled = 0;
				}
				prev->superseded = true;
			}
		}
	} else {
		for (i = 0; i < patch->nfuncs; i++) {
			if (patch->funcs[i].superseded_func != NULL)
				patch->funcs[i].superseded_func->superseded =
				    true;
		}
	}

	free(bad_starts, M_KLP);
	free(bad_ends, M_KLP);

	{
		struct klp_patch_list retire_now =
		    TAILQ_HEAD_INITIALIZER(retire_now);
		struct klp_patch *ap, *ap_tmp;

		sx_xlock(&klp_sx);
		klp_cur_universe = ctx->next_universe;
		if (out_epoch > klp_min_epoch)
			atomic_store_64(&klp_min_epoch, out_epoch);
		klp_transitions_ok++;
		TAILQ_FOREACH_SAFE(ap, &klp_active_patches, link, ap_tmp) {
			bool any_live = false;
			for (i = 0; i < ap->nfuncs; i++) {
				if (!ap->funcs[i].superseded) {
					any_live = true;
					break;
				}
			}
			if (!any_live) {
				TAILQ_REMOVE(&klp_active_patches, ap, link);
				if (klp_active_count > 0)
					klp_active_count--;
				if (drained_old) {
					TAILQ_INSERT_TAIL(&retire_now, ap,
					    link);
				} else {
					ap->state = KLP_STATE_RETIRED;
					TAILQ_INSERT_TAIL(&klp_retired_patches,
					    ap, link);
					klp_retired_count++;
					klp_schedule_reap_locked();
				}
			}
		}
		TAILQ_INSERT_TAIL(&klp_active_patches, patch, link);
		klp_active_count++;
		klp_active_epoch = out_epoch;
		sx_xunlock(&klp_sx);

		TAILQ_FOREACH_SAFE(ap, &retire_now, link, ap_tmp) {
			TAILQ_REMOVE(&retire_now, ap, link);
			klp_free_patch_veneers(ap);
			klp_free_patch_mem(ap);
		}
	}

	if (patch->pending_elf != NULL) {
		free(patch->pending_elf, M_KLP);
		patch->pending_elf = NULL;
		patch->pending_elf_len = 0;
	}
	if (patch->pending_sig != NULL) {
		free(patch->pending_sig, M_KLP);
		patch->pending_sig = NULL;
		patch->pending_sig_len = 0;
	}

	ctx->patch = NULL;
	return (0);
}

static int
klp_do_apply(const uint8_t *elf, size_t elf_len, const uint8_t *sig,
    size_t sig_len, uint32_t timeout_ms)
{
	struct klp_parsed_elf *pe;
	struct klp_prep_ctx *ctx;
	uint32_t attempts;
	int error;

	pe = malloc(sizeof(*pe), M_KLP, M_WAITOK | M_ZERO);
	error = klp_parse_elf(elf, elf_len, pe);
	if (error != 0) {
		free(pe, M_KLP);
		return (error);
	}

	ctx = malloc(sizeof(*ctx), M_KLP, M_WAITOK | M_ZERO);
	ctx->pe = pe;
	ctx->sig = sig;
	ctx->sig_len = sig_len;
	ctx->timeout_ms = timeout_ms;
	if (pe->nrelocs > 0)
		ctx->reloc_addrs = malloc(sizeof(uintptr_t) * pe->nrelocs,
		    M_KLP, M_WAITOK | M_ZERO);

	for (attempts = 0; attempts < 50; attempts++) {
		bzero(ctx->build_id, sizeof(ctx->build_id));
		ctx->build_id_len = 0;
		ctx->found_target = false;
		ctx->queued_pending = false;
		ctx->busy_retry = false;
		ctx->owns_busy = false;
		ctx->target_lf = NULL;
		ctx->error = 0;

		if (ctx->patch == NULL) {
			ctx->patch = malloc(sizeof(*ctx->patch), M_KLP,
			    M_WAITOK | M_ZERO);
			ctx->patch->nfuncs = pe->nfuncs;
			ctx->patch->funcs = malloc(
			    sizeof(struct klp_func_runtime) * pe->nfuncs,
			    M_KLP, M_WAITOK | M_ZERO);
		} else {
			bzero(ctx->patch->funcs,
			    sizeof(struct klp_func_runtime) * pe->nfuncs);
		}

		(void)linker_file_foreach(klp_find_target_cb, ctx);
		if (!ctx->busy_retry)
			break;
		pause_sbt("klpbw", mstosbt(20), 0, 0);
	}

	if (ctx->queued_pending) {
		ctx->patch = NULL;
		error = 0;
		goto out;
	}

	if (!ctx->found_target) {
		if (ctx->owns_busy)
			klp_release_busy();
		error = ctx->busy_retry ? EBUSY : ENOENT;
		goto out;
	}

	if (ctx->error != 0) {
		if (ctx->owns_busy)
			klp_release_busy();
		error = ctx->error;
		goto out;
	}

	error = klp_attach_loaded(ctx);
	if (ctx->owns_busy)
		klp_release_busy();

out:
	if (ctx->patch != NULL)
		klp_free_patch_mem(ctx->patch);
	if (ctx->reloc_addrs != NULL)
		free(ctx->reloc_addrs, M_KLP);
	free(ctx, M_KLP);
	free(pe, M_KLP);
	return (error);
}

struct klp_revert_ctx {
	const char		*name;
	uint32_t		timeout_ms;
	struct klp_patch	*patch;
	uint8_t			cur_universe;
	uint8_t			next_universe;
	bool			busy_retry;
	bool			found_active;
	bool			found_pending;
	int			error;
};

static int
klp_prepare_revert_cb(linker_file_t lf, void *arg)
{
	struct klp_revert_ctx *rc = arg;
	struct klp_patch *p;
	uint32_t i;
	int error;

	sx_xlock(&klp_sx);
	if (klp_busy) {
		sx_xunlock(&klp_sx);
		rc->busy_retry = true;
		rc->error = EBUSY;
		return (1);
	}

	TAILQ_FOREACH(p, &klp_active_patches, link) {
		if (strcmp(p->name, rc->name) == 0)
			break;
	}
	if (p == NULL) {
		TAILQ_FOREACH(p, &klp_pending_patches, link) {
			if (strcmp(p->name, rc->name) == 0) {
				TAILQ_REMOVE(&klp_pending_patches, p, link);
				rc->patch = p;
				rc->found_pending = true;
				rc->error = 0;
				sx_xunlock(&klp_sx);
				return (1);
			}
		}
		sx_xunlock(&klp_sx);
		rc->error = ENOENT;
		return (1);
	}

	if (p->target_lf != lf) {
		sx_xunlock(&klp_sx);
		return (0);
	}

	rc->found_active = true;
	rc->patch = p;
	klp_busy = true;
	klp_attaching_lf = lf;
	rc->cur_universe = klp_cur_universe;
	rc->next_universe = klp_cur_universe ^ 1U;
	sx_xunlock(&klp_sx);

	for (i = 0; i < p->nfuncs; i++) {
		if (p->funcs[i].superseded)
			continue;
		error = klp_md_alloc_veneer_ex(p->target_lf,
		    p->funcs[i].old_addr, p->funcs[i].new_addr, 0,
		    rc->cur_universe, &p->funcs[i].veneer_revert);
		if (error != 0) {
			uint32_t j;
			for (j = 0; j < i; j++) {
				if (p->funcs[j].veneer_revert != 0) {
					klp_md_free_veneer(p->target_lf,
					    p->funcs[j].veneer_revert);
					p->funcs[j].veneer_revert = 0;
				}
			}
			rc->error = error;
			return (1);
		}
	}

	rc->error = 0;
	return (1);
}

static int
klp_do_revert(const char *name, uint32_t timeout_ms)
{
	struct klp_revert_ctx *rc;
	struct klp_patch *p;
	uintptr_t *bad_starts, *bad_ends;
	uint32_t attempts, i, nbad;
	int error;

	if (!klp_valid_token_str(name, KLP_PATCH_NAME_MAX, true))
		return (EINVAL);

	rc = malloc(sizeof(*rc), M_KLP, M_WAITOK | M_ZERO);
	rc->name = name;
	rc->timeout_ms = timeout_ms;

	for (attempts = 0; attempts < 50; attempts++) {
		rc->busy_retry = false;
		rc->found_active = false;
		rc->found_pending = false;
		rc->patch = NULL;
		rc->error = ENOENT;

		(void)linker_file_foreach(klp_prepare_revert_cb, rc);
		if (!rc->busy_retry)
			break;
		pause_sbt("klprw", mstosbt(20), 0, 0);
	}

	if (rc->found_pending) {
		klp_free_patch_mem(rc->patch);
		free(rc, M_KLP);
		return (0);
	}

	if (!rc->found_active) {
		error = rc->busy_retry ? EBUSY : ENOENT;
		free(rc, M_KLP);
		return (error);
	}

	if (rc->error != 0) {
		klp_release_busy();
		error = rc->error;
		free(rc, M_KLP);
		return (error);
	}

	p = rc->patch;
	bad_starts = malloc(sizeof(uintptr_t) * (p->nfuncs * 3U), M_KLP,
	    M_WAITOK | M_ZERO);
	bad_ends = malloc(sizeof(uintptr_t) * (p->nfuncs * 3U), M_KLP,
	    M_WAITOK | M_ZERO);

	/* Swap settled veneers to conditional revert veneers (cur_universe). */
	for (i = 0; i < p->nfuncs; i++) {
		if (p->funcs[i].superseded)
			continue;
		error = klp_md_patch_callsite(p->funcs[i].old_addr,
		    p->funcs[i].veneer_revert);
		if (error != 0) {
			uint32_t j;
			for (j = 0; j < i; j++) {
				uintptr_t prev_v = p->funcs[j].veneer_settled ?
				    p->funcs[j].veneer_settled :
				    p->funcs[j].veneer_cond;
				if (!p->funcs[j].superseded && prev_v != 0)
					(void)klp_md_patch_callsite(
					    p->funcs[j].old_addr, prev_v);
			}
			klp_md_sync_cpus();
			for (j = 0; j < p->nfuncs; j++) {
				if (p->funcs[j].veneer_revert != 0) {
					klp_md_free_veneer(p->target_lf,
					    p->funcs[j].veneer_revert);
					p->funcs[j].veneer_revert = 0;
				}
			}
			klp_release_busy();
			free(bad_starts, M_KLP);
			free(bad_ends, M_KLP);
			free(rc, M_KLP);
			return (error);
		}
	}
	klp_md_sync_cpus();

	nbad = 0;
	for (i = 0; i < p->nfuncs; i++) {
		if (p->funcs[i].superseded)
			continue;
		bad_starts[nbad] = p->funcs[i].old_addr;
		bad_ends[nbad++] = p->funcs[i].old_addr + p->funcs[i].old_size;
		bad_starts[nbad] = p->funcs[i].new_addr;
		bad_ends[nbad++] = p->funcs[i].new_addr + p->funcs[i].new_size;
	}

	error = klp_transition_threads(rc->next_universe, bad_starts,
	    bad_ends, nbad, rc->timeout_ms);
	if (error != 0) {
		/* Timeout: restore settled veneers and stay active. */
		for (i = 0; i < p->nfuncs; i++) {
			uintptr_t prev_v = p->funcs[i].veneer_settled ?
			    p->funcs[i].veneer_settled :
			    p->funcs[i].veneer_cond;
			if (!p->funcs[i].superseded && prev_v != 0)
				(void)klp_md_patch_callsite(
				    p->funcs[i].old_addr, prev_v);
		}
		klp_md_sync_cpus();
		klp_reset_threads_universe(rc->cur_universe);

		nbad = 0;
		for (i = 0; i < p->nfuncs; i++) {
			if (p->funcs[i].veneer_revert != 0) {
				bad_starts[nbad] = p->funcs[i].veneer_revert;
				bad_ends[nbad++] =
				    p->funcs[i].veneer_revert + 64U;
			}
		}
		if (nbad == 0 || klp_drain_ranges(bad_starts, bad_ends, nbad,
		    KLP_DRAIN_TIMEOUT_MS)) {
			for (i = 0; i < p->nfuncs; i++) {
				if (p->funcs[i].veneer_revert != 0) {
					klp_md_free_veneer(p->target_lf,
					    p->funcs[i].veneer_revert);
					p->funcs[i].veneer_revert = 0;
				}
			}
		} else {
			struct klp_retired_veneer_list new_rv =
			    TAILQ_HEAD_INITIALIZER(new_rv);
			struct klp_retired_veneer *rv;

			for (i = 0; i < p->nfuncs; i++) {
				if (p->funcs[i].veneer_revert == 0)
					continue;
				rv = malloc(sizeof(*rv), M_KLP,
				    M_WAITOK | M_ZERO);
				rv->target_lf = p->target_lf;
				rv->addr = p->funcs[i].veneer_revert;
				p->funcs[i].veneer_revert = 0;
				TAILQ_INSERT_TAIL(&new_rv, rv, link);
			}
			if (!TAILQ_EMPTY(&new_rv)) {
				sx_xlock(&klp_sx);
				TAILQ_CONCAT(&klp_retired_veneers, &new_rv,
				    link);
				klp_schedule_reap_locked();
				sx_xunlock(&klp_sx);
			}
		}

		sx_xlock(&klp_sx);
		klp_transitions_timeout++;
		sx_xunlock(&klp_sx);

		klp_release_busy();
		free(bad_starts, M_KLP);
		free(bad_ends, M_KLP);
		free(rc, M_KLP);
		return (EBUSY);
	}

	/* Converged to baseline: restore original nop callsites. */
	for (i = 0; i < p->nfuncs; i++) {
		if (!p->funcs[i].superseded)
			(void)klp_md_restore_callsite(p->funcs[i].old_addr);
	}
	klp_md_sync_cpus();

	nbad = 0;
	for (i = 0; i < p->nfuncs; i++) {
		bad_starts[nbad] = p->funcs[i].new_addr;
		bad_ends[nbad++] = p->funcs[i].new_addr + p->funcs[i].new_size;
		if (p->funcs[i].veneer_settled != 0) {
			bad_starts[nbad] = p->funcs[i].veneer_settled;
			bad_ends[nbad++] = p->funcs[i].veneer_settled + 64U;
		}
		if (p->funcs[i].veneer_revert != 0) {
			bad_starts[nbad] = p->funcs[i].veneer_revert;
			bad_ends[nbad++] = p->funcs[i].veneer_revert + 64U;
		}
	}

	bool drained = (nbad == 0) ||
	    klp_drain_ranges(bad_starts, bad_ends, nbad, KLP_DRAIN_TIMEOUT_MS);

	/* Anti-rollback: min_epoch is NEVER decremented on revert. */
	sx_xlock(&klp_sx);
	klp_cur_universe = rc->next_universe;
	klp_transitions_ok++;
	TAILQ_REMOVE(&klp_active_patches, p, link);
	if (klp_active_count > 0)
		klp_active_count--;
	if (TAILQ_EMPTY(&klp_active_patches))
		klp_active_epoch = 0;
	else
		klp_active_epoch =
		    TAILQ_LAST(&klp_active_patches, klp_patch_list)->epoch;
	if (!drained) {
		p->state = KLP_STATE_RETIRED;
		TAILQ_INSERT_TAIL(&klp_retired_patches, p, link);
		klp_retired_count++;
		klp_schedule_reap_locked();
	}
	sx_xunlock(&klp_sx);

	if (drained) {
		klp_free_patch_veneers(p);
		klp_free_patch_mem(p);
	}

	klp_release_busy();
	free(bad_starts, M_KLP);
	free(bad_ends, M_KLP);
	free(rc, M_KLP);
	return (0);
}

static void
klp_kld_load_cb(void *arg __unused, linker_file_t lf)
{
	struct klp_patch *pending;
	struct klp_parsed_elf *pe;
	struct klp_prep_ctx *ctx;
	uint32_t i;
	int error;

	uint8_t next_u;

	if (lf == NULL || lf->filename == NULL)
		return;

	for (;;) {
		sx_xlock(&klp_sx);
		TAILQ_FOREACH(pending, &klp_pending_patches, link) {
			if (strcmp(pending->target_obj, lf->filename) == 0)
				break;
		}
		if (pending == NULL) {
			sx_xunlock(&klp_sx);
			return;
		}
		if (klp_busy) {
			sx_sleep(&klp_busy, &klp_sx, 0, "klpld", 0);
			sx_xunlock(&klp_sx);
			continue;
		}
		TAILQ_REMOVE(&klp_pending_patches, pending, link);
		klp_busy = true;
		klp_attaching_lf = lf;
		next_u = klp_cur_universe ^ 1U;
		sx_xunlock(&klp_sx);

		pe = malloc(sizeof(*pe), M_KLP, M_WAITOK | M_ZERO);
		ctx = malloc(sizeof(*ctx), M_KLP, M_WAITOK | M_ZERO);
		ctx->patch = pending;
		error = klp_parse_elf(pending->pending_elf,
		    pending->pending_elf_len, pe);
		if (error == 0) {
			ctx->pe = pe;
			ctx->sig = pending->pending_sig;
			ctx->sig_len = pending->pending_sig_len;
			ctx->timeout_ms = pending->timeout_ms;
			ctx->target_lf = lf;
			ctx->next_universe = next_u;
			if (pe->nrelocs > 0)
				ctx->reloc_addrs = malloc(
				    sizeof(uintptr_t) * pe->nrelocs, M_KLP,
				    M_WAITOK | M_ZERO);

			error = klp_register_lf_pool(lf);
			if (error == 0) {
				error = klp_read_target_build_id(lf,
				    pe->target_obj, ctx->build_id,
				    &ctx->build_id_len);
				if (error != 0 &&
				    atomic_load_32(&klp_require_sig) != 0)
					error = EACCES;
				else
					error = 0;
			}
			for (i = 0; i < pe->nfuncs && error == 0; i++) {
				uintptr_t old_addr;
				size_t old_sz;
				error = klp_resolve_symbol(lf,
				    pe->funcs[i].old_name,
				    pe->funcs[i].old_sympos, true, &old_addr,
				    &old_sz);
				if (error != 0 ||
				    !klp_func_bounds_valid(lf, old_addr,
				    pe->funcs[i].old_size) ||
				    (old_sz != 0 &&
				    old_sz != pe->funcs[i].old_size) ||
				    klp_check_nopatch(lf, old_addr) != 0) {
					error = EINVAL;
					break;
				}
				pending->funcs[i].old_addr = old_addr;
				pending->funcs[i].old_size =
				    pe->funcs[i].old_size;
				pending->funcs[i].new_size =
				    pe->funcs[i].new_size;
			}
			for (i = 0; i < pe->nrelocs && error == 0; i++) {
				const struct klp_reloc_desc *rd =
				    &pe->relocs[i];
				size_t dummy_sz;
				if (strcmp(rd->target_obj,
				    KLP_SELF_TARGET_OBJ) == 0) {
					ctx->reloc_addrs[i] = 0;
					error = 0;
				} else if (strcmp(rd->target_obj,
				    pe->target_obj) == 0)
					error = klp_resolve_symbol(lf,
					    rd->sym_name, rd->sympos, false,
					    &ctx->reloc_addrs[i], &dummy_sz);
				else if (strcmp(rd->target_obj, "kernel") == 0)
					error = klp_resolve_symbol(
					    linker_kernel_file, rd->sym_name,
					    rd->sympos, false,
					    &ctx->reloc_addrs[i], &dummy_sz);
				else
					error = ENOENT;
			}
			if (error == 0)
				error = klp_attach_loaded(ctx);
		}
		if (error != 0) {
			printf("klp: deferred patch %s for %s failed (%d)\n",
			    pending->name, lf->filename, error);
			if (ctx->patch != NULL)
				klp_free_patch_mem(ctx->patch);
		}
		if (ctx->reloc_addrs != NULL)
			free(ctx->reloc_addrs, M_KLP);
		free(ctx, M_KLP);
		free(pe, M_KLP);
		klp_release_busy();
	}
}

static void
klp_kld_unload_try_cb(void *arg __unused, linker_file_t lf, int *error)
{
	struct klp_patch *p;
	struct klp_retired_veneer *rv;

	if (*error != 0)
		return;

	sx_xlock(&klp_sx);
	if (klp_attaching_lf == lf) {
		*error = EBUSY;
		sx_xunlock(&klp_sx);
		return;
	}
	TAILQ_FOREACH(p, &klp_active_patches, link) {
		if (p->target_lf == lf) {
			*error = EBUSY;
			sx_xunlock(&klp_sx);
			return;
		}
	}
	TAILQ_FOREACH(p, &klp_retired_patches, link) {
		if (p->target_lf == lf) {
			*error = EBUSY;
			sx_xunlock(&klp_sx);
			return;
		}
	}
	TAILQ_FOREACH(rv, &klp_retired_veneers, link) {
		if (rv->target_lf == lf) {
			*error = EBUSY;
			sx_xunlock(&klp_sx);
			return;
		}
	}
	sx_xunlock(&klp_sx);

	klp_md_unregister_pool(lf);
}

static void
klp_reap_cb(void *arg __unused, int pending __unused)
{
	struct klp_patch_list free_patches =
	    TAILQ_HEAD_INITIALIZER(free_patches);
	struct klp_retired_veneer_list free_veneers =
	    TAILQ_HEAD_INITIALIZER(free_veneers);
	struct klp_patch *p, *p_tmp;
	struct klp_retired_veneer *rv, *rv_tmp;

	sx_xlock(&klp_sx);
	klp_reap_armed = false;
	if (klp_suspending) {
		sx_xunlock(&klp_sx);
		return;
	}
	if (TAILQ_EMPTY(&klp_retired_patches) &&
	    TAILQ_EMPTY(&klp_retired_veneers)) {
		sx_xunlock(&klp_sx);
		return;
	}
	if (klp_busy) {
		klp_schedule_reap_locked();
		sx_xunlock(&klp_sx);
		return;
	}
	klp_busy = true;

	/*
	 * Keep each candidate on klp_retired_patches while draining so
	 * klp_kld_unload_try_cb continues to veto target kmod unload until
	 * all stacks are proven clear.
	 */
	p = TAILQ_FIRST(&klp_retired_patches);
	while (p != NULL) {
		uintptr_t *bad_starts = NULL, *bad_ends = NULL;
		uint32_t i, nbad = 0;
		bool drained = true;

		if (p->funcs != NULL && p->nfuncs > 0) {
			bad_starts = malloc(sizeof(uintptr_t) *
			    (p->nfuncs * 4U + 1U), M_KLP, M_WAITOK | M_ZERO);
			bad_ends = malloc(sizeof(uintptr_t) *
			    (p->nfuncs * 4U + 1U), M_KLP, M_WAITOK | M_ZERO);
			for (i = 0; i < p->nfuncs; i++) {
				if (p->funcs[i].new_addr != 0 &&
				    p->funcs[i].new_size != 0) {
					bad_starts[nbad] = p->funcs[i].new_addr;
					bad_ends[nbad++] = p->funcs[i].new_addr +
					    p->funcs[i].new_size;
				}
				if (p->funcs[i].veneer_cond != 0) {
					bad_starts[nbad] =
					    p->funcs[i].veneer_cond;
					bad_ends[nbad++] =
					    p->funcs[i].veneer_cond + 64U;
				}
				if (p->funcs[i].veneer_settled != 0) {
					bad_starts[nbad] =
					    p->funcs[i].veneer_settled;
					bad_ends[nbad++] =
					    p->funcs[i].veneer_settled + 64U;
				}
				if (p->funcs[i].veneer_revert != 0) {
					bad_starts[nbad] =
					    p->funcs[i].veneer_revert;
					bad_ends[nbad++] =
					    p->funcs[i].veneer_revert + 64U;
				}
			}
			sx_xunlock(&klp_sx);
			drained = (nbad == 0) ||
			    klp_drain_ranges(bad_starts, bad_ends, nbad, 0);
			free(bad_starts, M_KLP);
			free(bad_ends, M_KLP);
			sx_xlock(&klp_sx);
		}

		p_tmp = TAILQ_NEXT(p, link);
		if (drained) {
			TAILQ_REMOVE(&klp_retired_patches, p, link);
			if (klp_retired_count > 0)
				klp_retired_count--;
			klp_retired_reaped++;
			TAILQ_INSERT_TAIL(&free_patches, p, link);
		}
		p = p_tmp;
	}

	if (!TAILQ_EMPTY(&klp_retired_veneers)) {
		size_t nrv = 0;

		TAILQ_FOREACH(rv, &klp_retired_veneers, link)
			nrv++;
		if (nrv > 0) {
			uintptr_t *bad_starts, *bad_ends;
			size_t idx = 0;
			bool drained;

			bad_starts = malloc(sizeof(uintptr_t) * nrv, M_KLP,
			    M_WAITOK | M_ZERO);
			bad_ends = malloc(sizeof(uintptr_t) * nrv, M_KLP,
			    M_WAITOK | M_ZERO);
			TAILQ_FOREACH(rv, &klp_retired_veneers, link) {
				bad_starts[idx] = rv->addr;
				bad_ends[idx++] = rv->addr + 64U;
			}
			sx_xunlock(&klp_sx);
			drained = klp_drain_ranges(bad_starts, bad_ends, idx,
			    0);
			free(bad_starts, M_KLP);
			free(bad_ends, M_KLP);
			sx_xlock(&klp_sx);

			if (drained) {
				size_t k = 0;
				TAILQ_FOREACH_SAFE(rv, &klp_retired_veneers,
				    link, rv_tmp) {
					if (k++ >= nrv)
						break;
					TAILQ_REMOVE(&klp_retired_veneers, rv,
					    link);
					TAILQ_INSERT_TAIL(&free_veneers, rv,
					    link);
				}
			}
		}
	}

	klp_busy = false;
	wakeup(&klp_busy);
	if (!TAILQ_EMPTY(&klp_retired_patches) ||
	    !TAILQ_EMPTY(&klp_retired_veneers))
		klp_schedule_reap_locked();
	sx_xunlock(&klp_sx);

	TAILQ_FOREACH_SAFE(p, &free_patches, link, p_tmp) {
		TAILQ_REMOVE(&free_patches, p, link);
		klp_free_patch_veneers(p);
		klp_free_patch_mem(p);
	}
	TAILQ_FOREACH_SAFE(rv, &free_veneers, link, rv_tmp) {
		TAILQ_REMOVE(&free_veneers, rv, link);
		klp_md_free_veneer(rv->target_lf, rv->addr);
		free(rv, M_KLP);
	}
}

static int
klp_open(struct cdev *dev __unused, int oflags __unused, int devtype __unused,
    struct thread *td)
{
	if (jailed(td->td_ucred))
		return (EPERM);
	return (priv_check(td, PRIV_KLD_LOAD));
}

static int
klp_ioctl(struct cdev *dev __unused, u_long cmd, caddr_t data,
    int fflag __unused, struct thread *td)
{
	int error;

	if (jailed(td->td_ucred))
		return (EPERM);
	error = priv_check(td, PRIV_KLD_LOAD);
	if (error != 0)
		return (error);

	switch (cmd) {
	case KLP_IOC_APPLY: {
		const struct klp_ioc_apply *ap =
		    (const struct klp_ioc_apply *)data;
		uint8_t *elf_buf, *sig_buf;
		uint32_t timeout_ms;

		if (ap->flags != 0)
			return (EINVAL);
		if (ap->elf_ptr == NULL || ap->elf_len < sizeof(Elf64_Ehdr) ||
		    ap->elf_len > KLP_MAX_ELF_SIZE)
			return (EINVAL);
		if (ap->sig_len > KLP_MAX_SIG_SIZE ||
		    (ap->sig_len > 0 && ap->sig_ptr == NULL))
			return (EINVAL);

		timeout_ms = klp_clamp_timeout(ap->timeout_ms);
		elf_buf = malloc(ap->elf_len, M_KLP, M_WAITOK);
		error = copyin(ap->elf_ptr, elf_buf, ap->elf_len);
		if (error != 0) {
			free(elf_buf, M_KLP);
			return (error);
		}
		sig_buf = NULL;
		if (ap->sig_len > 0) {
			sig_buf = malloc(ap->sig_len, M_KLP, M_WAITOK);
			error = copyin(ap->sig_ptr, sig_buf, ap->sig_len);
			if (error != 0) {
				free(sig_buf, M_KLP);
				free(elf_buf, M_KLP);
				return (error);
			}
		}

		error = klp_do_apply(elf_buf, ap->elf_len, sig_buf,
		    ap->sig_len, timeout_ms);
		if (sig_buf != NULL)
			free(sig_buf, M_KLP);
		free(elf_buf, M_KLP);
		return (error);
	}

	case KLP_IOC_REVERT: {
		const struct klp_ioc_revert *rp =
		    (const struct klp_ioc_revert *)data;
		char name_buf[KLP_PATCH_NAME_MAX];
		uint32_t timeout_ms;

		if (rp->flags != 0)
			return (EINVAL);
		if (strnlen(rp->name, sizeof(rp->name)) == sizeof(rp->name))
			return (EINVAL);
		strlcpy(name_buf, rp->name, sizeof(name_buf));
		timeout_ms = klp_clamp_timeout(rp->timeout_ms);
		return (klp_do_revert(name_buf, timeout_ms));
	}

	case KLP_IOC_STATUS: {
		struct klp_ioc_status *st = (struct klp_ioc_status *)data;
		struct klp_patch *last;

		bzero(st, sizeof(*st));
		sx_slock(&klp_sx);
		st->min_epoch = klp_min_epoch;
		st->active_epoch = klp_active_epoch;
		st->active_count = klp_active_count;
		st->transitions_ok = klp_transitions_ok;
		st->transitions_timeout = klp_transitions_timeout;
		st->require_sig = atomic_load_32(&klp_require_sig);
		last = TAILQ_LAST(&klp_active_patches, klp_patch_list);
		if (last != NULL)
			strlcpy(st->active_name, last->name,
			    sizeof(st->active_name));
		sx_sunlock(&klp_sx);

		sx_slock(&klp_verifier_sx);
		st->verifier_registered = (klp_verifier != NULL) ? 1U : 0U;
		sx_sunlock(&klp_verifier_sx);
		return (0);
	}

	default:
		return (ENOTTY);
	}
}

void
klp_userret(struct thread *td)
{
	thread_lock(td);
	if ((td->td_flags & TDF_KLP_PENDING) != 0) {
		td->td_klp_universe = atomic_load_8(&klp_target_universe);
		td->td_flags &= ~TDF_KLP_PENDING;
	}
	ast_unsched_locked(td, TDA_KLP);
	thread_unlock(td);
}

static void
klp_ast(struct thread *td, int asts __unused)
{
	klp_userret(td);
}

int
klp_register_verifier(klp_verify_fn_t fn)
{
	int error;

	if (fn == NULL)
		return (EINVAL);
	sx_xlock(&klp_verifier_sx);
	if (klp_verifier != NULL) {
		error = EBUSY;
	} else {
		klp_verifier = fn;
		error = 0;
	}
	sx_xunlock(&klp_verifier_sx);
	return (error);
}

int
klp_unregister_verifier(klp_verify_fn_t fn)
{
	int error;

	if (fn == NULL)
		return (EINVAL);
	sx_xlock(&klp_verifier_sx);
	if (klp_verifier == NULL) {
		error = ENOENT;
	} else if (klp_verifier != fn) {
		error = EINVAL;
	} else {
		klp_verifier = NULL;
		error = 0;
	}
	sx_xunlock(&klp_verifier_sx);
	return (error);
}

SYSCTL_NODE(_kern, OID_AUTO, klp, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "Kernel live patching");

SYSCTL_U32(_kern_klp, OID_AUTO, enabled, CTLFLAG_RD | CTLFLAG_MPSAFE,
    &klp_enabled, 0, "Kernel live patching enabled");

static int
sysctl_klp_u64(SYSCTL_HANDLER_ARGS)
{
	uint64_t val;

	sx_slock(&klp_sx);
	val = *(uint64_t *)arg1;
	sx_sunlock(&klp_sx);
	return (sysctl_handle_64(oidp, &val, 0, req));
}

static int
sysctl_klp_u32(SYSCTL_HANDLER_ARGS)
{
	uint32_t val;

	sx_slock(&klp_sx);
	val = *(uint32_t *)arg1;
	sx_sunlock(&klp_sx);
	return (sysctl_handle_32(oidp, &val, 0, req));
}

static int
sysctl_klp_require_sig(SYSCTL_HANDLER_ARGS)
{
	uint32_t val;
	int error;

	val = atomic_load_32(&klp_require_sig);
	error = sysctl_handle_32(oidp, &val, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	error = securelevel_gt(req->td->td_ucred, 0);
	if (error != 0)
		return (error);
	atomic_store_32(&klp_require_sig, val != 0 ? 1U : 0U);
	return (0);
}

static int
sysctl_klp_verifier_registered(SYSCTL_HANDLER_ARGS)
{
	uint32_t val;

	sx_slock(&klp_verifier_sx);
	val = (klp_verifier != NULL) ? 1U : 0U;
	sx_sunlock(&klp_verifier_sx);
	return (sysctl_handle_32(oidp, &val, 0, req));
}

SYSCTL_PROC(_kern_klp, OID_AUTO, min_epoch,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, &klp_min_epoch, 0,
    sysctl_klp_u64, "QU", "Minimum accepted KLP patch epoch");

SYSCTL_PROC(_kern_klp, OID_AUTO, active_epoch,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, &klp_active_epoch, 0,
    sysctl_klp_u64, "QU", "Latest active KLP patch epoch");

SYSCTL_PROC(_kern_klp, OID_AUTO, active_count,
    CTLTYPE_U32 | CTLFLAG_RD | CTLFLAG_MPSAFE, &klp_active_count, 0,
    sysctl_klp_u32, "IU", "Number of active KLP patches");

SYSCTL_PROC(_kern_klp, OID_AUTO, transitions_ok,
    CTLTYPE_U32 | CTLFLAG_RD | CTLFLAG_MPSAFE, &klp_transitions_ok, 0,
    sysctl_klp_u32, "IU", "Successful KLP universe transitions");

SYSCTL_PROC(_kern_klp, OID_AUTO, transitions_timeout,
    CTLTYPE_U32 | CTLFLAG_RD | CTLFLAG_MPSAFE, &klp_transitions_timeout, 0,
    sysctl_klp_u32, "IU", "Timed-out KLP universe transitions");

SYSCTL_PROC(_kern_klp, OID_AUTO, require_sig,
    CTLTYPE_U32 | CTLFLAG_RW | CTLFLAG_SECURE | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_klp_require_sig, "IU", "Require valid KLP signature");

SYSCTL_PROC(_kern_klp, OID_AUTO, verifier_registered,
    CTLTYPE_U32 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_klp_verifier_registered, "IU",
    "Whether an in-kernel KLP signature verifier is registered");

SYSCTL_PROC(_kern_klp, OID_AUTO, retired_count,
    CTLTYPE_U32 | CTLFLAG_RD | CTLFLAG_MPSAFE, &klp_retired_count, 0,
    sysctl_klp_u32, "IU", "Number of retired KLP patches awaiting drain");

SYSCTL_PROC(_kern_klp, OID_AUTO, retired_reaped,
    CTLTYPE_U32 | CTLFLAG_RD | CTLFLAG_MPSAFE, &klp_retired_reaped, 0,
    sysctl_klp_u32, "IU", "Number of retired KLP patches freed by reaper");

SYSCTL_PROC(_kern_klp, OID_AUTO, suspend_count,
    CTLTYPE_U32 | CTLFLAG_RD | CTLFLAG_MPSAFE, &klp_suspend_count, 0,
    sysctl_klp_u32, "IU", "Number of system sleep cycles serialized by KLP");

static void
klp_sync_active_text_locked(bool clean_poc)
{
	struct klp_patch *p;
	uint32_t i;

	sx_assert(&klp_sx, SA_LOCKED);
	TAILQ_FOREACH(p, &klp_active_patches, link) {
		if (clean_poc) {
			klp_md_clean_text_poc(p->mapbase, p->mapsize);
		} else {
			klp_md_sync_text(p->mapbase, p->mapsize);
		}
		if (p->funcs == NULL)
			continue;
		for (i = 0; i < p->nfuncs; i++) {
			struct klp_func_runtime *f = &p->funcs[i];
			if (!f->patched)
				continue;
			if (clean_poc) {
				klp_md_clean_text_poc(f->old_addr,
				    3U * sizeof(uint32_t));
				klp_md_clean_text_poc(f->veneer_settled, 64U);
				klp_md_clean_text_poc(f->veneer_cond, 64U);
				klp_md_clean_text_poc(f->veneer_revert, 64U);
			} else {
				klp_md_sync_text(f->old_addr,
				    3U * sizeof(uint32_t));
				klp_md_sync_text(f->veneer_settled, 64U);
				klp_md_sync_text(f->veneer_cond, 64U);
				klp_md_sync_text(f->veneer_revert, 64U);
			}
		}
	}
}

static void
klp_power_suspend_cb(void *arg __unused, enum power_stype stype __unused)
{
	sx_xlock(&klp_sx);
	while (klp_busy)
		sx_sleep(&klp_busy, &klp_sx, 0, "klpsus", 0);
	klp_suspending = true;
	klp_busy = true;
	if (klp_reap_armed &&
	    taskqueue_cancel_timeout(taskqueue_thread, &klp_reap_task, NULL) == 0)
		klp_reap_armed = false;
	klp_sync_active_text_locked(true);
	klp_suspend_count++;
	sx_xunlock(&klp_sx);
}

static void
klp_power_resume_cb(void *arg __unused, enum power_stype stype __unused)
{
	sx_xlock(&klp_sx);
	if (!klp_suspending) {
		sx_xunlock(&klp_sx);
		return;
	}
	klp_sync_active_text_locked(false);
	sx_xunlock(&klp_sx);

	klp_md_sync_cpus();

	sx_xlock(&klp_sx);
	klp_suspending = false;
	klp_busy = false;
	wakeup(&klp_busy);
	if (!TAILQ_EMPTY(&klp_retired_patches) ||
	    !TAILQ_EMPTY(&klp_retired_veneers))
		klp_schedule_reap_locked();
	sx_xunlock(&klp_sx);
}

static void
klp_init(void *dummy __unused)
{
	int error;

	ast_register(TDA_KLP, ASTR_ASTF_REQUIRED, 0, klp_ast);
	TIMEOUT_TASK_INIT(taskqueue_thread, &klp_reap_task, 0, klp_reap_cb,
	    NULL);

	klp_kld_load_tag = EVENTHANDLER_REGISTER(kld_load, klp_kld_load_cb,
	    NULL, EVENTHANDLER_PRI_ANY);
	klp_kld_unload_try_tag = EVENTHANDLER_REGISTER(kld_unload_try,
	    klp_kld_unload_try_cb, NULL, EVENTHANDLER_PRI_FIRST);
	klp_power_suspend_tag = EVENTHANDLER_REGISTER(power_suspend_early,
	    klp_power_suspend_cb, NULL, EVENTHANDLER_PRI_FIRST);
	klp_power_resume_tag = EVENTHANDLER_REGISTER(power_resume,
	    klp_power_resume_cb, NULL, EVENTHANDLER_PRI_LAST);

	error = make_dev_p(MAKEDEV_CHECKNAME | MAKEDEV_WAITOK, &klp_cdev,
	    &klp_cdevsw, NULL, UID_ROOT, GID_WHEEL, 0600, "klp");
	if (error != 0)
		printf("klp: make_dev_p failed (%d)\n", error);
}
SYSINIT(klp_init, SI_SUB_PSEUDO, SI_ORDER_ANY, klp_init, NULL);
