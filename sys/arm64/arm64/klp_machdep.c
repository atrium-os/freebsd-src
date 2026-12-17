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

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/klp.h>
#include <sys/linker.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/pcpu.h>
#include <sys/proc.h>
#include <sys/smp.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_param.h>

#include <machine/atomic.h>
#include <machine/cpu.h>
#include <machine/cpufunc.h>
#include <machine/frame.h>
#include <machine/klp_machdep.h>
#include <machine/pcb.h>
#include <machine/stack.h>
#include <machine/vmparam.h>

#define	KLP_INSN_BTI_C		0xd503245fU	/* bti c */
#define	KLP_INSN_BTI_JC		0xd50324dfU	/* bti jc */
#define	KLP_INSN_NOP		0xd503201fU	/* nop */
#define	KLP_INSN_UDF_0		0x00000000U	/* udf #0 */
#define	KLP_INSN_B_MASK		0xfc000000U
#define	KLP_INSN_B_OPC		0x14000000U	/* b <imm26> */

#define	KLP_VENEER_SIZE		48U
#define	KLP_MAX_POOLS		16U
#define	KLP_POOL_MAX_SLOTS	2048U
#define	KLP_MAX_UNWIND_FRAMES	64U

/*
 * Verify the exact field sizes and offsets encoded directly into the
 * per-thread universe check in each veneer.
 */
_Static_assert(sizeof(((struct thread *)0)->td_klp_universe) == 1,
    "td_klp_universe must be 1 byte for ldrb");
_Static_assert(offsetof(struct thread, td_klp_universe) < 4096,
    "td_klp_universe offset exceeds arm64 ldrb imm12");
_Static_assert((offsetof(struct pcpu, pc_curthread) & 7U) == 0,
    "pc_curthread must be 8-byte aligned for ldr");
_Static_assert((offsetof(struct pcpu, pc_curthread) >> 3) < 4096,
    "pc_curthread offset exceeds arm64 ldr imm12");

/*
 * Reserve a 64 KiB RX stub pool adjacent to kernel .text (before etext in
 * ldscript.arm64) so every kernel callsite is within +/-128 MiB of its veneer.
 */
extern char klp_kernel_stub_pool_start[];
extern char klp_kernel_stub_pool_end[];

/*
 * Assembly exception vector & thread trampoline bounds from exception.S and
 * swtch.S used by klp_md_check_thread_stack() without touching kld_sx.
 */
extern char handle_el1h_sync[];
extern char handle_el0_sync[];
extern char exception_vectors[];

__asm__(
    ".section " KLP_STUB_POOL_SEC ", \"ax\", @progbits\n"
    ".balign 4096\n"
    ".globl klp_kernel_stub_pool_start\n"
    "klp_kernel_stub_pool_start:\n"
    ".zero 65536\n"
    ".globl klp_kernel_stub_pool_end\n"
    "klp_kernel_stub_pool_end:\n"
    ".previous\n"
);

struct klp_stub_pool {
	bool			in_use;
	bool			unregistered;
	struct linker_file	*lf;
	uintptr_t		start;
	uintptr_t		end;
	uint32_t		nslots;
	uint32_t		active_slots;
	uint8_t			bitmap[KLP_POOL_MAX_SLOTS / 8U];
};

static struct klp_stub_pool klp_pools[KLP_MAX_POOLS];
static struct mtx klp_md_pool_mtx;
MTX_SYSINIT(klp_md_pool_mtx, &klp_md_pool_mtx, "klp_md_pool", MTX_SPIN);

static bool
klp_addr_mapped(uintptr_t va, size_t len)
{
	vm_paddr_t pa;
	uintptr_t cur, end;

	if (va < VM_MIN_KERNEL_ADDRESS || len == 0 || va > UINTPTR_MAX - len)
		return (false);
	end = va + len;
	for (cur = trunc_page(va); cur < end; cur += PAGE_SIZE) {
		if (!pmap_klookup((vm_offset_t)cur, &pa))
			return (false);
	}
	return (true);
}

static int
klp_encode_b(uintptr_t from, uintptr_t to, uint32_t *out_insn)
{
	int64_t off;

	if ((from & 3U) != 0 || (to & 3U) != 0)
		return (EINVAL);
	off = (int64_t)to - (int64_t)from;
	if (off < -(1LL << 27) || off >= (1LL << 27))
		return (ERANGE);
	*out_insn = KLP_INSN_B_OPC |
	    (((uint32_t)((uint64_t)off >> 2)) & 0x03ffffffU);
	return (0);
}

static int
klp_write_insn32(uintptr_t va, uint32_t insn)
{
	void *wptr;

	if ((va & 3U) != 0 || va < VM_MIN_KERNEL_ADDRESS)
		return (EINVAL);
	if (!arm64_get_writable_addr((void *)va, &wptr))
		return (EFAULT);

	__atomic_store_n((volatile uint32_t *)wptr, insn, __ATOMIC_RELEASE);
	dsb(ish);
	cpu_icache_sync_range((void *)va, INSN_SIZE);
	return (0);
}

/*
 * Inspect a target callsite and determine the patch slot (where B <veneer>
 * sits) and the unconverted resume target immediately following it.
 *
 * When allow_patched is false, only unpatched prologues are accepted:
 *   - bti c; nop; nop  (patch slot at +4, resume at +8)
 *   - nop; nop         (patch slot at +0, resume at +4)
 * When allow_patched is true, an existing direct B at the patch slot is also
 * accepted for cumulative B -> B replacement or restoration to nop.
 */
static int
klp_inspect_callsite(uintptr_t func_addr, bool allow_patched,
    uintptr_t *out_patch_addr, uintptr_t *out_resume_addr)
{
	const uint32_t *insns;
	uint32_t i0, i1, i2;
	uintptr_t patch_addr, resume_addr;

	if ((func_addr & 3U) != 0 || !klp_addr_mapped(func_addr, 3U * INSN_SIZE))
		return (EINVAL);

	insns = (const uint32_t *)func_addr;
	i0 = insns[0];
	i1 = insns[1];
	i2 = insns[2];

	if (i0 == KLP_INSN_BTI_C && i2 == KLP_INSN_NOP &&
	    (i1 == KLP_INSN_NOP ||
	    (allow_patched && (i1 & KLP_INSN_B_MASK) == KLP_INSN_B_OPC))) {
		patch_addr = func_addr + INSN_SIZE;
		resume_addr = func_addr + 2U * INSN_SIZE;
	} else if (i1 == KLP_INSN_NOP &&
	    (i0 == KLP_INSN_NOP ||
	    (allow_patched && (i0 & KLP_INSN_B_MASK) == KLP_INSN_B_OPC))) {
		patch_addr = func_addr;
		resume_addr = func_addr + INSN_SIZE;
	} else {
		return (EINVAL);
	}

	if (out_patch_addr != NULL)
		*out_patch_addr = patch_addr;
	if (out_resume_addr != NULL)
		*out_resume_addr = resume_addr;
	return (0);
}

static void
klp_md_isb_ipi(void *arg __unused)
{
	isb();
}

void
klp_md_sync_cpus(void)
{
	smp_rendezvous(NULL, klp_md_isb_ipi, NULL, NULL);
}

void
klp_md_clean_text_poc(uintptr_t addr, size_t len)
{
	if (addr == 0 || len == 0)
		return;
	cpu_dcache_wb_range((void *)addr, len);
	dsb(sy);
}

void
klp_md_sync_text(uintptr_t addr, size_t len)
{
	if (addr == 0 || len == 0)
		return;
	cpu_icache_sync_range((void *)addr, len);
}

int
klp_md_validate_site(uintptr_t func_addr)
{
	uintptr_t patch_addr;
	void *wptr;
	int error;

	error = klp_inspect_callsite(func_addr, false, &patch_addr, NULL);
	if (error != 0)
		return (error);
	if (!arm64_get_writable_addr((void *)patch_addr, &wptr))
		return (EFAULT);
	return (0);
}

static struct linker_file *
klp_canon_lf(struct linker_file *lf)
{
	if (lf == NULL)
		return (linker_kernel_file);
	return (lf);
}

static int
klp_register_pool_bounds(struct linker_file *target_lf, uintptr_t pool_start,
    uintptr_t pool_end)
{
	struct klp_stub_pool *pool, *empty_pool;
	struct linker_file *canon_lf;
	uintptr_t start;
	uint32_t i, nslots;

	if (pool_end <= pool_start)
		return (EINVAL);
	start = roundup2(pool_start, 16U);
	if (pool_end <= start || (pool_end - start) < KLP_VENEER_SIZE)
		return (ENOSPC);
	if (!klp_addr_mapped(start, pool_end - start))
		return (EFAULT);

	nslots = (uint32_t)min((pool_end - start) / KLP_VENEER_SIZE,
	    (uintptr_t)KLP_POOL_MAX_SLOTS);
	if (nslots == 0)
		return (ENOSPC);

	canon_lf = klp_canon_lf(target_lf);

	mtx_lock_spin(&klp_md_pool_mtx);
	pool = NULL;
	empty_pool = NULL;
	for (i = 0; i < KLP_MAX_POOLS; i++) {
		if (!klp_pools[i].in_use) {
			if (empty_pool == NULL)
				empty_pool = &klp_pools[i];
			continue;
		}
		if (klp_pools[i].lf == canon_lf && !klp_pools[i].unregistered) {
			if (klp_pools[i].start == start &&
			    klp_pools[i].end == pool_end) {
				mtx_unlock_spin(&klp_md_pool_mtx);
				return (0);
			}
			if (klp_pools[i].active_slots != 0) {
				mtx_unlock_spin(&klp_md_pool_mtx);
				return (EBUSY);
			}
			pool = &klp_pools[i];
			break;
		}
		if (klp_pools[i].active_slots == 0 &&
		    (klp_pools[i].unregistered ||
		     !(pool_end <= klp_pools[i].start ||
		       start >= klp_pools[i].end))) {
			klp_pools[i].in_use = false;
			if (empty_pool == NULL)
				empty_pool = &klp_pools[i];
		}
	}

	if (pool == NULL)
		pool = empty_pool;
	if (pool == NULL) {
		mtx_unlock_spin(&klp_md_pool_mtx);
		return (ENOSPC);
	}

	memset(pool, 0, sizeof(*pool));
	pool->in_use = true;
	pool->unregistered = false;
	pool->lf = canon_lf;
	pool->start = start;
	pool->end = pool_end;
	pool->nslots = nslots;
	mtx_unlock_spin(&klp_md_pool_mtx);
	return (0);
}

int
klp_md_register_pool(struct linker_file *target_lf, uintptr_t pool_start,
    uintptr_t pool_end)
{
	if ((target_lf == NULL || target_lf == linker_kernel_file) &&
	    pool_start == 0 && pool_end == 0) {
		pool_start = (uintptr_t)klp_kernel_stub_pool_start;
		pool_end = (uintptr_t)klp_kernel_stub_pool_end;
	}
	return (klp_register_pool_bounds(target_lf, pool_start, pool_end));
}

void
klp_md_unregister_pool(struct linker_file *target_lf)
{
	struct linker_file *canon_lf;
	uint32_t i;

	canon_lf = klp_canon_lf(target_lf);

	mtx_lock_spin(&klp_md_pool_mtx);
	for (i = 0; i < KLP_MAX_POOLS; i++) {
		if (!klp_pools[i].in_use || klp_pools[i].lf != canon_lf)
			continue;
		if (klp_pools[i].active_slots == 0)
			klp_pools[i].in_use = false;
		else {
			klp_pools[i].unregistered = true;
			klp_pools[i].lf = NULL;
		}
	}
	mtx_unlock_spin(&klp_md_pool_mtx);
}

static int
klp_pool_reserve_slot(struct linker_file *target_lf, uintptr_t *out_slot)
{
	struct linker_file *canon_lf;
	struct klp_stub_pool *pool;
	uint32_t i;
	int error;

	canon_lf = klp_canon_lf(target_lf);

	/*
	 * Kernel pool is built directly into the image and can always be
	 * registered lazily without calling linker_file_* / kld_sx.
	 */
	if (target_lf == NULL || target_lf == linker_kernel_file) {
		error = klp_register_pool_bounds(canon_lf,
		    (uintptr_t)klp_kernel_stub_pool_start,
		    (uintptr_t)klp_kernel_stub_pool_end);
		if (error != 0)
			return (error);
	}

	mtx_lock_spin(&klp_md_pool_mtx);
	pool = NULL;
	for (i = 0; i < KLP_MAX_POOLS; i++) {
		if (klp_pools[i].in_use && !klp_pools[i].unregistered &&
		    klp_pools[i].lf == canon_lf) {
			pool = &klp_pools[i];
			break;
		}
	}
	if (pool == NULL) {
		mtx_unlock_spin(&klp_md_pool_mtx);
		return (ENOENT);
	}

	for (i = 0; i < pool->nslots; i++) {
		uint32_t byte_idx = i >> 3;
		uint8_t bit_mask = (uint8_t)(1U << (i & 7U));

		if ((pool->bitmap[byte_idx] & bit_mask) == 0) {
			pool->bitmap[byte_idx] |= bit_mask;
			pool->active_slots++;
			*out_slot = pool->start + (uintptr_t)i * KLP_VENEER_SIZE;
			mtx_unlock_spin(&klp_md_pool_mtx);
			return (0);
		}
	}

	mtx_unlock_spin(&klp_md_pool_mtx);
	return (ENOSPC);
}

static void
klp_pool_release_slot(uintptr_t veneer_addr)
{
	uint32_t i;

	mtx_lock_spin(&klp_md_pool_mtx);
	for (i = 0; i < KLP_MAX_POOLS; i++) {
		struct klp_stub_pool *pool = &klp_pools[i];
		uintptr_t off;
		uint32_t idx;

		if (!pool->in_use || veneer_addr < pool->start ||
		    veneer_addr >= pool->end)
			continue;
		off = veneer_addr - pool->start;
		if ((off % KLP_VENEER_SIZE) != 0)
			break;
		idx = (uint32_t)(off / KLP_VENEER_SIZE);
		if (idx < pool->nslots) {
			uint32_t byte_idx = idx >> 3;
			uint8_t bit_mask = (uint8_t)(1U << (idx & 7U));

			if ((pool->bitmap[byte_idx] & bit_mask) != 0) {
				pool->bitmap[byte_idx] &= (uint8_t)~bit_mask;
				if (pool->active_slots > 0)
					pool->active_slots--;
				if (pool->active_slots == 0 &&
				    pool->unregistered)
					pool->in_use = false;
			}
		}
		break;
	}
	mtx_unlock_spin(&klp_md_pool_mtx);
}

/*
 * Ensure an indirect `br x16` target is valid for ARMv8.5 BTI. Global
 * functions begin with `bti c`; static replacement functions compiled with
 * -fpatchable-function-entry=2,0 begin with `nop; nop` and have their unused
 * first `nop` promoted to `bti c` before any veneer branches to them.
 */
static int
klp_prepare_entry_bti(uintptr_t target_addr)
{
	const uint32_t *insns;
	uint32_t i0, i1;

	if ((target_addr & 3U) != 0 ||
	    !klp_addr_mapped(target_addr, 2U * INSN_SIZE))
		return (EINVAL);

	insns = (const uint32_t *)target_addr;
	i0 = insns[0];
	i1 = insns[1];

	if (i0 == KLP_INSN_BTI_C || i0 == KLP_INSN_BTI_JC)
		return (0);
	if (i0 == KLP_INSN_NOP && i1 == KLP_INSN_NOP)
		return (klp_write_insn32(target_addr, KLP_INSN_BTI_C));
	return (EINVAL);
}

int
klp_md_alloc_veneer_ex(struct linker_file *target_lf, uintptr_t old_addr,
    uintptr_t new_addr, uintptr_t fallback_addr, uint8_t target_universe,
    uintptr_t *out_veneer)
{
	uintptr_t patch_addr, resume_addr, veneer_va;
	uint32_t b_resume, b_check;
	uint32_t ldr_td, ldrb_univ, cmp_univ;
	uint32_t words[12];
	void *wptr;
	int error;

	if (out_veneer == NULL)
		return (EINVAL);
	*out_veneer = 0;

	error = klp_inspect_callsite(old_addr, true, &patch_addr, &resume_addr);
	if (error != 0)
		return (error);

	error = klp_prepare_entry_bti(new_addr);
	if (error != 0)
		return (error);

	if (target_universe != KLP_UNIVERSE_SETTLED && fallback_addr != 0) {
		error = klp_prepare_entry_bti(fallback_addr);
		if (error != 0)
			return (error);
	}

	error = klp_pool_reserve_slot(target_lf, &veneer_va);
	if (error != 0)
		return (error);

	/*
	 * Verify the forward branch (patch_addr -> veneer) fits within
	 * +/-128 MiB, and when falling back to old_resume_addr, verify the
	 * direct return branch (veneer+0x18 -> resume_addr) also fits.
	 */
	error = klp_encode_b(patch_addr, veneer_va, &b_check);
	if (error != 0)
		goto fail;
	b_resume = 0;
	if (target_universe != KLP_UNIVERSE_SETTLED && fallback_addr == 0) {
		error = klp_encode_b(veneer_va + 0x18U, resume_addr, &b_resume);
		if (error != 0)
			goto fail;
	}
	if (!arm64_get_writable_addr((void *)veneer_va, &wptr)) {
		error = EFAULT;
		goto fail;
	}

	if (target_universe == KLP_UNIVERSE_SETTLED) {
		/*
		 * Settled unconditional veneer:
		 *   +0x00: ldr x16, +8
		 *   +0x04: br  x16
		 *   +0x08: .quad new_addr
		 */
		words[0] = 0x58000050U;		/* ldr x16, +8 */
		words[1] = 0xd61f0200U;		/* br x16 */
		words[2] = (uint32_t)(new_addr & 0xffffffffULL);
		words[3] = (uint32_t)((uint64_t)new_addr >> 32);
		for (size_t k = 4; k < nitems(words); k++)
			words[k] = KLP_INSN_UDF_0;
	} else {
		/*
		 * Universe-gated veneer (48 bytes, 16-byte aligned, BTI/PAC-safe):
		 *   +0x00: ldr  x16, [x18, #PC_CURTHREAD]
		 *   +0x04: ldrb w16, [x16, #TD_KLP_UNIVERSE]
		 *   +0x08: cmp  w16, #target_universe
		 *   +0x0c: b.ne +12 (to +0x18)
		 *   +0x10: ldr  x16, +16 (literal at +0x20 -> new_addr)
		 *   +0x14: br   x16 (BTYPE=2 -> valid for bti c)
		 *   +0x18: if fallback_addr == 0:
		 *            b resume_addr (BTYPE=0 -> safe past bti c)
		 *            nop
		 *          else:
		 *            ldr x16, +16 (literal at +0x28 -> fallback_addr)
		 *            br  x16 (BTYPE=2 -> valid for bti c)
		 *   +0x20: .quad new_addr
		 *   +0x28: .quad fallback_addr (or udf #0; udf #0)
		 */
		ldr_td = 0xf9400000U |
		    (((uint32_t)(offsetof(struct pcpu, pc_curthread) >> 3) &
		    0xfffU) << 10) | (18U << 5) | 16U;
		ldrb_univ = 0x39400000U |
		    (((uint32_t)offsetof(struct thread, td_klp_universe) &
		    0xfffU) << 10) | (16U << 5) | 16U;
		cmp_univ = 0x7100001fU |
		    (((uint32_t)target_universe & 0xfffU) << 10) | (16U << 5);

		words[0] = ldr_td;
		words[1] = ldrb_univ;
		words[2] = cmp_univ;
		words[3] = 0x54000061U;		/* b.ne +12 */
		words[4] = 0x58000090U;		/* ldr x16, +16 */
		words[5] = 0xd61f0200U;		/* br x16 */
		words[8] = (uint32_t)(new_addr & 0xffffffffULL);
		words[9] = (uint32_t)((uint64_t)new_addr >> 32);
		if (fallback_addr == 0) {
			words[6] = b_resume;
			words[7] = KLP_INSN_NOP;
			words[10] = KLP_INSN_UDF_0;
			words[11] = KLP_INSN_UDF_0;
		} else {
			words[6] = 0x58000090U;	/* ldr x16, +16 */
			words[7] = 0xd61f0200U;	/* br x16 */
			words[10] = (uint32_t)(fallback_addr & 0xffffffffULL);
			words[11] = (uint32_t)((uint64_t)fallback_addr >> 32);
		}
	}

	memcpy(wptr, words, sizeof(words));
	dsb(ish);
	cpu_icache_sync_range((void *)veneer_va, KLP_VENEER_SIZE);
	klp_md_sync_cpus();

	*out_veneer = veneer_va;
	return (0);

fail:
	klp_pool_release_slot(veneer_va);
	return (error);
}

int
klp_md_alloc_veneer(struct linker_file *target_lf, uintptr_t old_addr,
    uintptr_t new_addr, uint8_t target_universe, uintptr_t *out_veneer)
{
	return (klp_md_alloc_veneer_ex(target_lf, old_addr, new_addr, 0,
	    target_universe, out_veneer));
}

int
klp_md_patch_callsite(uintptr_t old_addr, uintptr_t veneer_addr)
{
	uintptr_t patch_addr;
	uint32_t b_insn;
	int error;

	error = klp_inspect_callsite(old_addr, true, &patch_addr, NULL);
	if (error != 0)
		return (error);
	error = klp_encode_b(patch_addr, veneer_addr, &b_insn);
	if (error != 0)
		return (error);
	error = klp_write_insn32(patch_addr, b_insn);
	if (error != 0)
		return (error);

	klp_md_sync_cpus();
	return (0);
}

int
klp_md_restore_callsite(uintptr_t old_addr)
{
	uintptr_t patch_addr;
	int error;

	error = klp_inspect_callsite(old_addr, true, &patch_addr, NULL);
	if (error != 0)
		return (error);
	if (*(const uint32_t *)patch_addr == KLP_INSN_NOP)
		return (0);
	error = klp_write_insn32(patch_addr, KLP_INSN_NOP);
	if (error != 0)
		return (error);

	klp_md_sync_cpus();
	return (0);
}

void
klp_md_free_veneer(struct linker_file *target_lf __unused,
    uintptr_t veneer_addr)
{
	if (veneer_addr == 0)
		return;
	klp_pool_release_slot(veneer_addr);
}

static bool
klp_pc_in_protected(uintptr_t pc, const uintptr_t *starts,
    const uintptr_t *ends, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		if (starts[i] < ends[i] && pc >= starts[i] && pc < ends[i])
			return (true);
	}

	if (pc >= (uintptr_t)klp_kernel_stub_pool_start &&
	    pc < (uintptr_t)klp_kernel_stub_pool_end)
		return (true);

	mtx_lock_spin(&klp_md_pool_mtx);
	for (i = 0; i < KLP_MAX_POOLS; i++) {
		if (klp_pools[i].in_use && pc >= klp_pools[i].start &&
		    pc < klp_pools[i].end) {
			mtx_unlock_spin(&klp_md_pool_mtx);
			return (true);
		}
	}
	mtx_unlock_spin(&klp_md_pool_mtx);

	return (false);
}

int
klp_md_check_thread_stack(struct thread *td, const uintptr_t *starts,
    const uintptr_t *ends, size_t count)
{
	struct unwind_state frame;
	uintptr_t prev_fp;
	u_int depth;

	if (td == NULL || (count > 0 && (starts == NULL || ends == NULL)))
		return (EINVAL);

	THREAD_LOCK_ASSERT(td, MA_OWNED);

	if (TD_IS_RUNNING(td) || td->td_pcb == NULL || td->td_kstack == 0)
		return (EBUSY);

	frame.fp = td->td_pcb->pcb_x[PCB_FP];
	frame.pc = ADDR_MAKE_CANONICAL(td->td_pcb->pcb_x[PCB_LR]);

	for (depth = 0; depth < KLP_MAX_UNWIND_FRAMES; depth++) {
		if (klp_pc_in_protected(frame.pc, starts, ends, count))
			return (EBUSY);

		if (frame.pc >= (uintptr_t)fork_trampoline &&
		    frame.pc < (uintptr_t)savectx)
			return (0);

		if (frame.pc >= (uintptr_t)handle_el0_sync &&
		    frame.pc < (uintptr_t)exception_vectors) {
			struct trapframe *tf;

			tf = (struct trapframe *)(uintptr_t)frame.fp - 1;
			if (!__is_aligned(tf, _Alignof(struct trapframe)) ||
			    !kstack_contains(td, (vm_offset_t)tf, sizeof(*tf)))
				return (EBUSY);
			if (INKERNEL(ADDR_MAKE_CANONICAL(tf->tf_elr)))
				return (EBUSY);
			return (0);
		}

		if (frame.pc >= (uintptr_t)handle_el1h_sync &&
		    frame.pc < (uintptr_t)handle_el0_sync) {
			struct trapframe *tf;
			uintptr_t elr, lr, next_fp;

			tf = (struct trapframe *)(uintptr_t)frame.fp - 1;
			if (!__is_aligned(tf, _Alignof(struct trapframe)) ||
			    !kstack_contains(td, (vm_offset_t)tf, sizeof(*tf)))
				return (EBUSY);

			elr = ADDR_MAKE_CANONICAL(tf->tf_elr);
			lr = ADDR_MAKE_CANONICAL(tf->tf_x[30]);
			if (!INKERNEL(elr))
				return (EBUSY);
			if (klp_pc_in_protected(elr, starts, ends, count))
				return (EBUSY);
			if (INKERNEL(lr) &&
			    (klp_pc_in_protected(lr, starts, ends, count) ||
			    (lr >= 4U && klp_pc_in_protected(lr - 4U, starts,
			    ends, count))))
				return (EBUSY);

			next_fp = tf->tf_x[29];
			if (next_fp != 0 &&
			    (next_fp <= (uintptr_t)tf ||
			    !kstack_contains(td, next_fp,
			    sizeof(uintptr_t) * 2U)))
				return (EBUSY);

			frame.fp = next_fp;
			frame.pc = elr;
			continue;
		}

		if (frame.fp == 0)
			return (td == &thread0 ? 0 : EBUSY);

		prev_fp = frame.fp;
		if (!unwind_frame(td, &frame))
			return (EBUSY);
		if (!INKERNEL((vm_offset_t)frame.pc))
			return (EBUSY);
		if (frame.fp != 0 && frame.fp <= prev_fp)
			return (EBUSY);
	}

	return (EBUSY);
}
