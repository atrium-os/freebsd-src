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

#ifndef _MACHINE_KLP_MACHDEP_H_
#define	_MACHINE_KLP_MACHDEP_H_

#include <sys/types.h>

#ifdef _KERNEL

struct linker_file;
struct thread;

#define	KLP_UNIVERSE_SETTLED	0xffU

int	klp_md_register_pool(struct linker_file *target_lf,
	    uintptr_t pool_start, uintptr_t pool_end);
void	klp_md_unregister_pool(struct linker_file *target_lf);
int	klp_md_validate_site(uintptr_t func_addr);
int	klp_md_alloc_veneer(struct linker_file *target_lf, uintptr_t old_addr,
	    uintptr_t new_addr, uint8_t target_universe, uintptr_t *out_veneer);
int	klp_md_alloc_veneer_ex(struct linker_file *target_lf,
	    uintptr_t old_addr, uintptr_t new_addr, uintptr_t fallback_addr,
	    uint8_t target_universe, uintptr_t *out_veneer);
int	klp_md_patch_callsite(uintptr_t old_addr, uintptr_t veneer_addr);
int	klp_md_restore_callsite(uintptr_t old_addr);
void	klp_md_free_veneer(struct linker_file *target_lf, uintptr_t veneer_addr);
void	klp_md_sync_cpus(void);
void	klp_md_clean_text_poc(uintptr_t addr, size_t len);
void	klp_md_sync_text(uintptr_t addr, size_t len);
int	klp_md_check_thread_stack(struct thread *td, const uintptr_t *starts,
	    const uintptr_t *ends, size_t count);

#endif /* _KERNEL */

#endif /* !_MACHINE_KLP_MACHDEP_H_ */
