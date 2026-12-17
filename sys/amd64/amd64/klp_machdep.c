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
#include <sys/sx.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_param.h>

#include <machine/atomic.h>
#include <machine/cpu.h>
#include <machine/cpufunc.h>
#include <machine/frame.h>
#include <machine/klp_machdep.h>
#include <machine/pcb.h>
#include <machine/pmap.h>
#include <machine/segments.h>
#include <machine/stack.h>
#include <machine/vmparam.h>

#define	KLP_PATCH_SIZE		5U
#define	KLP_ENDBR64_SIZE	4U
#define	KLP_VENEER_SIZE		48U
#define	KLP_MAX_POOLS		16U
#define	KLP_POOL_MAX_SLOTS	2048U
#define	KLP_MAX_UNWIND_FRAMES	64U
#define	KLP_FORK_TRAMPOLINE_MAX_SIZE	36U

/*
 * Verify field sizes and offsets encoded directly into each veneer's
 * %gs:PC_CURTHREAD -> td_klp_universe check.
 */
_Static_assert(sizeof(((struct thread *)0)->td_klp_universe) == 1,
    "td_klp_universe must be 1 byte for cmpb");
_Static_assert(offsetof(struct thread, td_klp_universe) <= INT32_MAX,
    "td_klp_universe offset exceeds amd64 disp32");
_Static_assert(offsetof(struct pcpu, pc_curthread) <= INT32_MAX,
    "pc_curthread offset exceeds amd64 disp32");

/*
 * Reserve a 64 KiB RX stub pool adjacent to kernel .text (before etext in
 * ldscript.amd64) so every kernel callsite is within +/-2 GiB of its veneer.
 */
extern char klp_kernel_stub_pool_start[];
extern char klp_kernel_stub_pool_end[];

/*
 * Assembly trap, syscall, interrupt, and fork_trampoline (from <machine/cpu.h>)
 * bounds from exception.S / apic_vector.S used by klp_md_check_thread_stack()
 * without touching kld_sx.
 */
extern char Xspuriousint[];
extern char calltrap[];
extern char alltraps_noen_u[];
extern char Xfast_syscall_pti[];
extern char Xfast_syscall32[];
extern char doreti[];
extern char doreti_iret[];
extern char ds_load_fault[];
extern char fred_out_of_nmi[];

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

static const uint8_t klp_endbr64[KLP_ENDBR64_SIZE] = {
	0xf3, 0x0f, 0x1e, 0xfa
};

/*
 * Recognized 5-byte NOP encodings from clang/gcc -fpatchable-function-entry=5,0:
 *   - 0f 1f 44 00 00 : Intel/AMD canonical 5B nopl 0x0(%rax,%rax,1)
 *   - 0f 1f 44 00 08 : LLVM 21 emitted 5B nopl 0x8(%rax,%rax,1)
 *   - 66 66 66 66 90 : 4x data16 nop
 *   - 90 90 90 90 90 : 5x 1B nop
 */
static const uint8_t klp_nop5_variants[4][KLP_PATCH_SIZE] = {
	{ 0x0f, 0x1f, 0x44, 0x00, 0x00 },
	{ 0x0f, 0x1f, 0x44, 0x00, 0x08 },
	{ 0x66, 0x66, 0x66, 0x66, 0x90 },
	{ 0x90, 0x90, 0x90, 0x90, 0x90 },
};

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

static struct sx klp_md_write_sx;
SX_SYSINIT(klp_md_write_sx, &klp_md_write_sx, "klp_md_write");

static bool
klp_addr_mapped(uintptr_t va, size_t len)
{
	uintptr_t cur, end;

	if (va < VM_MIN_KERNEL_ADDRESS || len == 0 || va > UINTPTR_MAX - len)
		return (false);
	end = va + len;
	for (cur = trunc_page(va); cur < end; cur += PAGE_SIZE) {
		if (pmap_extract(kernel_pmap, cur) == 0)
			return (false);
	}
	return (true);
}

static bool
klp_is_nop5(const uint8_t *p)
{
	size_t i;

	for (i = 0; i < nitems(klp_nop5_variants); i++) {
		if (memcmp(p, klp_nop5_variants[i], KLP_PATCH_SIZE) == 0)
			return (true);
	}
	return (false);
}

static int
klp_encode_jmp_rel32(uintptr_t from, uintptr_t to, uint8_t out[KLP_PATCH_SIZE])
{
	int64_t off;
	int32_t disp;

	off = (int64_t)to - ((int64_t)from + (int64_t)KLP_PATCH_SIZE);
	if (off < INT32_MIN || off > INT32_MAX)
		return (ERANGE);
	disp = (int32_t)off;
	out[0] = 0xe9;
	memcpy(&out[1], &disp, sizeof(disp));
	return (0);
}

struct klp_rv_write_ctx {
	void		*dst;
	const void	*src;
	size_t		len;
	volatile u_int	claimed;
};

static void
klp_rv_write_action(void *arg)
{
	struct klp_rv_write_ctx *ctx = arg;

	/*
	 * All online CPUs are parked inside smp_rendezvous_action() with
	 * interrupts disabled between Barrier 1 and Barrier 2, so exactly one
	 * CPU performs the 5-byte/veneer write safely.
	 */
	if (atomic_cmpset_int(&ctx->claimed, 0, 1) != 0) {
		memcpy(ctx->dst, ctx->src, ctx->len);
		wmb();
	}
}

static void
klp_rv_cpuid_teardown(void *arg __unused)
{
	u_int regs[4];

	do_cpuid(0, regs);
}

/*
 * Write executable kernel or veneer bytes via a temporary single-page (or at
 * most 2-page) RW+NX KVA alias while all CPUs are parked in smp_rendezvous().
 * Original .text/.klp_stub_pool pages remain strictly RX at all times.
 */
static int
klp_write_rx_bytes(uintptr_t va, const void *src, size_t len)
{
	struct klp_rv_write_ctx ctx;
	vm_offset_t start_pg, end_pg, alias_va, cur;
	vm_size_t map_sz;
	size_t npages, i;

	if (len == 0 || len > PAGE_SIZE || va < VM_MIN_KERNEL_ADDRESS ||
	    va > UINTPTR_MAX - len)
		return (EINVAL);

	start_pg = trunc_page(va);
	end_pg = round_page(va + len);
	map_sz = end_pg - start_pg;
	npages = (size_t)(map_sz / PAGE_SIZE);
	if (npages == 0 || npages > 2)
		return (EINVAL);

	sx_xlock(&klp_md_write_sx);

	alias_va = (vm_offset_t)kva_alloc(map_sz);
	if (alias_va == 0) {
		sx_xunlock(&klp_md_write_sx);
		return (ENOMEM);
	}

	for (i = 0, cur = start_pg; i < npages; i++, cur += PAGE_SIZE) {
		vm_paddr_t pa = pmap_extract(kernel_pmap, cur);
		if (pa == 0) {
			for (size_t j = 0; j < i; j++)
				pmap_kremove(alias_va + j * PAGE_SIZE);
			if (i > 0)
				pmap_invalidate_range(kernel_pmap, alias_va,
				    alias_va + i * PAGE_SIZE);
			kva_free((void *)alias_va, map_sz);
			sx_xunlock(&klp_md_write_sx);
			return (EFAULT);
		}
		pmap_kenter(alias_va + i * PAGE_SIZE, trunc_page(pa));
	}
	pmap_invalidate_range(kernel_pmap, alias_va, alias_va + map_sz);

	ctx.dst = (void *)(alias_va + (va - start_pg));
	ctx.src = src;
	ctx.len = len;
	ctx.claimed = 0;

	smp_rendezvous(NULL, klp_rv_write_action, klp_rv_cpuid_teardown, &ctx);

	for (i = 0; i < npages; i++)
		pmap_kremove(alias_va + i * PAGE_SIZE);
	pmap_invalidate_range(kernel_pmap, alias_va, alias_va + map_sz);
	kva_free((void *)alias_va, map_sz);

	sx_xunlock(&klp_md_write_sx);
	return (0);
}

/*
 * Inspect a target callsite and determine the 5-byte patch slot and resume
 * address immediately following it.
 *
 * Recognized prologues:
 *   - 5-byte NOP (patch slot at +0, resume at +5)
 *   - endbr64 + 5-byte NOP (patch slot at +4, resume at +9)
 * When allow_patched is true, an existing `jmp rel32` (0xe9) at the patch
 * slot is also accepted for cumulative replacement or restoration to NOP.
 */
static int
klp_inspect_callsite(uintptr_t func_addr, bool allow_patched,
    uintptr_t *out_patch_addr, uintptr_t *out_resume_addr)
{
	const uint8_t *code;
	uintptr_t patch_addr, resume_addr;

	if (!klp_addr_mapped(func_addr, KLP_PATCH_SIZE + 1U))
		return (EINVAL);

	code = (const uint8_t *)func_addr;
	if (memcmp(code, klp_endbr64, KLP_ENDBR64_SIZE) == 0) {
		if (!klp_addr_mapped(func_addr,
		    KLP_ENDBR64_SIZE + KLP_PATCH_SIZE + 1U))
			return (EINVAL);
		patch_addr = func_addr + KLP_ENDBR64_SIZE;
		resume_addr = patch_addr + KLP_PATCH_SIZE;
	} else {
		patch_addr = func_addr;
		resume_addr = func_addr + KLP_PATCH_SIZE;
	}

	code = (const uint8_t *)patch_addr;
	if (!klp_is_nop5(code) && !(allow_patched && code[0] == 0xe9))
		return (EINVAL);

	if (out_patch_addr != NULL)
		*out_patch_addr = patch_addr;
	if (out_resume_addr != NULL)
		*out_resume_addr = resume_addr;
	return (0);
}

void
klp_md_sync_cpus(void)
{
	smp_rendezvous(NULL, klp_rv_cpuid_teardown, NULL, NULL);
}

void
klp_md_clean_text_poc(uintptr_t addr __unused, size_t len __unused)
{
}

void
klp_md_sync_text(uintptr_t addr __unused, size_t len __unused)
{
}

int
klp_md_validate_site(uintptr_t func_addr)
{
	uintptr_t patch_addr;
	int error;

	error = klp_inspect_callsite(func_addr, false, &patch_addr, NULL);
	if (error != 0)
		return (error);
	if (!klp_addr_mapped(patch_addr, KLP_PATCH_SIZE))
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
	if (pool_start == 0 && pool_end == 0) {
		target_lf = NULL;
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
	struct klp_stub_pool *pool, *kernel_pool;
	uint32_t i;
	int error;

	canon_lf = klp_canon_lf(target_lf);

	/*
	 * Ensure the built-in kernel pool is registered; modules without
	 * their own pool share it when within +/-2 GiB rel32 reach.
	 */
	error = klp_register_pool_bounds(NULL,
	    (uintptr_t)klp_kernel_stub_pool_start,
	    (uintptr_t)klp_kernel_stub_pool_end);
	if (error != 0)
		return (error);

	mtx_lock_spin(&klp_md_pool_mtx);
	pool = NULL;
	kernel_pool = NULL;
	for (i = 0; i < KLP_MAX_POOLS; i++) {
		if (!klp_pools[i].in_use || klp_pools[i].unregistered)
			continue;
		if (klp_pools[i].lf == canon_lf) {
			pool = &klp_pools[i];
			break;
		}
		if (klp_pools[i].lf == NULL ||
		    klp_pools[i].lf == linker_kernel_file)
			kernel_pool = &klp_pools[i];
	}
	if (pool == NULL)
		pool = kernel_pool;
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

int
klp_md_alloc_veneer_ex(struct linker_file *target_lf, uintptr_t old_addr,
    uintptr_t new_addr, uintptr_t fallback_addr, uint8_t target_universe,
    uintptr_t *out_veneer)
{
	uint8_t veneer[KLP_VENEER_SIZE];
	uint8_t jmp_check[KLP_PATCH_SIZE];
	uintptr_t patch_addr, resume_addr, veneer_va;
	int32_t disp;
	uint32_t pc_curthread_off, td_univ_off;
	uint64_t val64;
	int error;

	if (out_veneer == NULL)
		return (EINVAL);
	*out_veneer = 0;

	error = klp_inspect_callsite(old_addr, true, &patch_addr, &resume_addr);
	if (error != 0)
		return (error);

	if (!klp_addr_mapped(new_addr, 6U))
		return (EINVAL);
	if (target_universe != KLP_UNIVERSE_SETTLED && fallback_addr != 0 &&
	    !klp_addr_mapped(fallback_addr, 6U))
		return (EINVAL);

	error = klp_pool_reserve_slot(target_lf, &veneer_va);
	if (error != 0)
		return (error);

	/*
	 * Verify patch_addr -> veneer fits within +/-2 GiB rel32, and when
	 * falling back to resume_addr, verify veneer+0x18 -> resume_addr fits.
	 */
	error = klp_encode_jmp_rel32(patch_addr, veneer_va, jmp_check);
	if (error != 0)
		goto fail;

	memset(veneer, 0xcc, sizeof(veneer));

	if (target_universe == KLP_UNIVERSE_SETTLED) {
		/*
		 * Settled unconditional veneer:
		 *   +0x00: ff 25 02 00 00 00   jmpq *0x2(%rip)  -> +0x08
		 *   +0x06: cc cc               int3; int3
		 *   +0x08: .quad new_addr
		 */
		veneer[0] = 0xff;
		veneer[1] = 0x25;
		disp = 2;
		memcpy(&veneer[2], &disp, sizeof(disp));
		val64 = (uint64_t)new_addr;
		memcpy(&veneer[8], &val64, sizeof(val64));
	} else {
		/*
		 * Universe-gated veneer (48 bytes, 16-byte aligned, SysV ABI
		 * safe: clobbers ONLY %r11 and RFLAGS before function prologue):
		 *   +0x00: 65 4c 8b 1c 25 <pc_curthread>  movq %gs:PC_CURTHREAD, %r11
		 *   +0x09: 41 80 bb <td_univ> <u8>        cmpb $u8, TD_KLP_UNIVERSE(%r11)
		 *   +0x11: 75 06                          jne  +6  (to +0x19)
		 *   +0x13: ff 25 07 00 00 00              jmpq *0x7(%rip)  -> +0x20
		 *   +0x19: if fallback_addr == 0:
		 *            e9 <rel32>                   jmp  resume_addr
		 *            cc cc                        int3; int3
		 *          else:
		 *            ff 25 09 00 00 00            jmpq *0x9(%rip)  -> +0x28
		 *            cc                           int3
		 *   +0x20: .quad new_addr
		 *   +0x28: .quad fallback_addr
		 */
		pc_curthread_off = (uint32_t)offsetof(struct pcpu, pc_curthread);
		td_univ_off = (uint32_t)offsetof(struct thread, td_klp_universe);

		veneer[0] = 0x65;
		veneer[1] = 0x4c;
		veneer[2] = 0x8b;
		veneer[3] = 0x1c;
		veneer[4] = 0x25;
		memcpy(&veneer[5], &pc_curthread_off, sizeof(pc_curthread_off));

		veneer[9] = 0x41;
		veneer[10] = 0x80;
		veneer[11] = 0xbb;
		memcpy(&veneer[12], &td_univ_off, sizeof(td_univ_off));
		veneer[16] = target_universe;

		veneer[17] = 0x75;
		veneer[18] = 0x06;

		veneer[19] = 0xff;
		veneer[20] = 0x25;
		disp = 0x07;
		memcpy(&veneer[21], &disp, sizeof(disp));

		val64 = (uint64_t)new_addr;
		memcpy(&veneer[0x20], &val64, sizeof(val64));

		if (fallback_addr == 0) {
			uint8_t jmp_resume[KLP_PATCH_SIZE];

			error = klp_encode_jmp_rel32(veneer_va + 0x19U,
			    resume_addr, jmp_resume);
			if (error != 0)
				goto fail;
			memcpy(&veneer[0x19], jmp_resume, sizeof(jmp_resume));
		} else {
			veneer[0x19] = 0xff;
			veneer[0x1a] = 0x25;
			disp = 0x09;
			memcpy(&veneer[0x1b], &disp, sizeof(disp));
			val64 = (uint64_t)fallback_addr;
			memcpy(&veneer[0x28], &val64, sizeof(val64));
		}
	}

	error = klp_write_rx_bytes(veneer_va, veneer, sizeof(veneer));
	if (error != 0)
		goto fail;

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
	uint8_t jmp_bytes[KLP_PATCH_SIZE];
	int error;

	error = klp_inspect_callsite(old_addr, true, &patch_addr, NULL);
	if (error != 0)
		return (error);
	error = klp_encode_jmp_rel32(patch_addr, veneer_addr, jmp_bytes);
	if (error != 0)
		return (error);
	return (klp_write_rx_bytes(patch_addr, jmp_bytes, sizeof(jmp_bytes)));
}

int
klp_md_restore_callsite(uintptr_t old_addr)
{
	uintptr_t patch_addr;
	int error;

	error = klp_inspect_callsite(old_addr, true, &patch_addr, NULL);
	if (error != 0)
		return (error);
	if (klp_is_nop5((const uint8_t *)patch_addr))
		return (0);
	return (klp_write_rx_bytes(patch_addr, klp_nop5_variants[0],
	    KLP_PATCH_SIZE));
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

static bool
klp_pc_in_range(uintptr_t pc, const char *start, const char *end)
{
	uintptr_t s = (uintptr_t)start;
	uintptr_t e = (uintptr_t)end;

	return (s < e && pc >= s && pc < e);
}

static bool
klp_pc_is_fork_trampoline(uintptr_t pc)
{
	uintptr_t start = (uintptr_t)fork_trampoline;
	uintptr_t end = start + KLP_FORK_TRAMPOLINE_MAX_SIZE;

	if ((uintptr_t)Xspuriousint > start && (uintptr_t)Xspuriousint < end)
		end = (uintptr_t)Xspuriousint;
	return (pc >= start && pc < end);
}

static bool
klp_pc_is_trap_entry(uintptr_t pc)
{
	return (klp_pc_in_range(pc, calltrap, alltraps_noen_u) ||
	    klp_pc_in_range(pc, Xfast_syscall_pti, Xfast_syscall32) ||
	    klp_pc_in_range(pc, Xspuriousint, doreti) ||
	    klp_pc_in_range(pc, doreti, doreti_iret) ||
	    klp_pc_in_range(pc, ds_load_fault, fred_out_of_nmi));
}

int
klp_md_check_thread_stack(struct thread *td, const uintptr_t *starts,
    const uintptr_t *ends, size_t count)
{
	uintptr_t fp, pc, prev_fp;
	u_int depth;

	if (td == NULL || (count > 0 && (starts == NULL || ends == NULL)))
		return (EINVAL);

	THREAD_LOCK_ASSERT(td, MA_OWNED);

	if (TD_IS_RUNNING(td) || td->td_pcb == NULL || td->td_kstack == 0)
		return (EBUSY);

	pc = (uintptr_t)td->td_pcb->pcb_rip;
	fp = (uintptr_t)td->td_pcb->pcb_rbp;
	prev_fp = 0;

	for (depth = 0; depth < KLP_MAX_UNWIND_FRAMES; depth++) {
		const struct amd64_frame *frame;
		uintptr_t next_fp, ret_pc;

		if (!INKERNEL(pc))
			return (EBUSY);
		if (klp_pc_in_protected(pc, starts, ends, count))
			return (EBUSY);
		if (depth > 0 && pc > 0 &&
		    klp_pc_in_protected(pc - 1U, starts, ends, count))
			return (EBUSY);

		if (klp_pc_is_fork_trampoline(pc))
			return (0);

		if (klp_pc_is_trap_entry(pc)) {
			const struct trapframe *tf;
			uintptr_t tf_addr, rip, rsp, next_rbp;

			if (depth == 0)
				return (EBUSY);
			tf_addr = prev_fp + sizeof(struct amd64_frame);
			if (!__is_aligned(tf_addr, _Alignof(struct trapframe)) ||
			    !kstack_contains(td, (vm_offset_t)tf_addr,
			    sizeof(*tf)))
				return (EBUSY);
			tf = (const struct trapframe *)tf_addr;

			if ((tf->tf_cs & SEL_RPL_MASK) != 0) {
				if (INKERNEL(tf->tf_rip))
					return (EBUSY);
				return (0);
			}

			rip = (uintptr_t)tf->tf_rip;
			if (!INKERNEL(rip))
				return (EBUSY);
			if (klp_pc_in_protected(rip, starts, ends, count))
				return (EBUSY);
			if (klp_pc_is_trap_entry(rip) ||
			    klp_pc_is_fork_trampoline(rip))
				return (EBUSY);

			rsp = (uintptr_t)tf->tf_rsp;
			if (kstack_contains(td, (vm_offset_t)rsp,
			    sizeof(uintptr_t))) {
				uintptr_t tos = *(const uintptr_t *)rsp;

				if (INKERNEL(tos) &&
				    (klp_pc_in_protected(tos, starts, ends,
				    count) || (tos > 0 &&
				    klp_pc_in_protected(tos - 1U, starts, ends,
				    count))))
					return (EBUSY);
			}

			next_rbp = (uintptr_t)tf->tf_rbp;
			if (next_rbp == 0)
				return (td == &thread0 ? 0 : EBUSY);
			if (next_rbp <= tf_addr ||
			    !__is_aligned(next_rbp,
			    _Alignof(struct amd64_frame)) ||
			    !kstack_contains(td, (vm_offset_t)next_rbp,
			    sizeof(*frame)))
				return (EBUSY);

			prev_fp = 0;
			fp = next_rbp;
			pc = rip;
			continue;
		}

		if (fp == 0)
			return (td == &thread0 ? 0 : EBUSY);

		/*
		 * Enforce monotonicity and stack bounds here rather than on
		 * next_fp at the bottom of the loop: trap/syscall/fork frames
		 * preserve the userland %rbp (or 0) in frame->f_frame, so
		 * klp_pc_is_fork_trampoline() / klp_pc_is_trap_entry() must
		 * inspect the next pc before fp is validated or dereferenced.
		 */
		if ((prev_fp != 0 && fp <= prev_fp) ||
		    !__is_aligned(fp, _Alignof(struct amd64_frame)) ||
		    !kstack_contains(td, (vm_offset_t)fp, sizeof(*frame)))
			return (EBUSY);

		frame = (const struct amd64_frame *)fp;
		next_fp = (uintptr_t)frame->f_frame;
		ret_pc = (uintptr_t)frame->f_retaddr;

		prev_fp = fp;
		fp = next_fp;
		pc = ret_pc;
	}

	return (EBUSY);
}
