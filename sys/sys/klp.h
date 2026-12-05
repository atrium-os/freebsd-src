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

#ifndef _SYS_KLP_H_
#define	_SYS_KLP_H_

#include <sys/cdefs.h>
#include <sys/types.h>
#include <sys/ioccom.h>

/*
 * ELF section names used by kernel live-patch (.klp.ko) modules and
 * patchable kernel / kmod targets.
 */
#define	KLP_FUNCS_SEC		".klp.funcs"
#define	KLP_RELOC_SEC		".klp.reloc"
#define	KLP_NAME_SEC		".klp.name"
#define	KLP_NOPATCH_SEC		".klp.nopatch"
#define	KLP_STUB_POOL_SEC	".klp_stub_pool"

#define	KLP_FUNC_DESC_MAGIC	0x4b4c5046U	/* "KLPF" */
#define	KLP_FUNC_DESC_VERSION	1U

#define	KLP_OBJ_NAME_MAX	64
#define	KLP_SYM_NAME_MAX	128
#define	KLP_PATCH_NAME_MAX	64

/*
 * Descriptor entry in the .klp.funcs section of a .klp.ko patch module.
 */
struct klp_func_desc {
	uint32_t	magic;		/* KLP_FUNC_DESC_MAGIC */
	uint32_t	version;	/* KLP_FUNC_DESC_VERSION */
	char		target_obj[KLP_OBJ_NAME_MAX]; /* "kernel" or kmod */
	char		old_name[KLP_SYM_NAME_MAX];   /* target function */
	uint64_t	old_sympos;	/* disambiguator for local syms */
	uint64_t	new_addr;	/* relocated replacement address */
	uint64_t	old_size;	/* expected original size (bytes) */
	uint64_t	new_size;	/* replacement size (bytes) */
	uint32_t	flags;		/* must be 0 */
	uint32_t	reserved;	/* must be 0 */
} __aligned(8);

/*
 * Descriptor entry in the .klp.reloc section of a .klp.ko patch module.
 */
struct klp_reloc_desc {
	char		target_obj[KLP_OBJ_NAME_MAX]; /* "kernel" or kmod */
	char		sym_name[KLP_SYM_NAME_MAX];   /* referenced symbol */
	uint64_t	sympos;		/* disambiguator for local syms */
	uint64_t	patch_offset;	/* offset in patch section to fix up */
	int64_t		addend;		/* relocation addend */
	uint32_t	reloc_type;	/* ELF relocation type */
	uint32_t	reserved;	/* must be 0 */
} __aligned(8);

_Static_assert(sizeof(struct klp_func_desc) == 240,
    "klp_func_desc size mismatch");
_Static_assert(sizeof(struct klp_reloc_desc) == 224,
    "klp_reloc_desc size mismatch");

/*
 * /dev/klp device bounds and ioctl interface.
 */
#define	KLP_MAX_ELF_SIZE	(16U * 1024U * 1024U)	/* 16 MiB */
#define	KLP_MAX_SIG_SIZE	4096U
#define	KLP_TIMEOUT_MIN_MS	100U
#define	KLP_TIMEOUT_MAX_MS	60000U
#define	KLP_TIMEOUT_DEFAULT_MS	15000U

struct klp_ioc_apply {
	const void	*elf_ptr;
	size_t		elf_len;
	const void	*sig_ptr;
	size_t		sig_len;
	uint32_t	timeout_ms;
	uint32_t	flags;
};

struct klp_ioc_revert {
	char		name[KLP_PATCH_NAME_MAX];
	uint32_t	timeout_ms;
	uint32_t	flags;
};

struct klp_ioc_status {
	uint64_t	min_epoch;
	uint64_t	active_epoch;
	uint32_t	active_count;
	uint32_t	transitions_ok;
	uint32_t	transitions_timeout;
	uint32_t	require_sig;
	uint32_t	verifier_registered;
	char		active_name[KLP_PATCH_NAME_MAX];
};

#ifdef __LP64__
_Static_assert(sizeof(struct klp_ioc_status) == 104,
    "klp_ioc_status size mismatch");
#endif

#define	KLP_IOC_APPLY	_IOW('K', 1, struct klp_ioc_apply)
#define	KLP_IOC_REVERT	_IOW('K', 2, struct klp_ioc_revert)
#define	KLP_IOC_STATUS	_IOR('K', 3, struct klp_ioc_status)

#ifdef _KERNEL

/*
 * In-kernel signature verifier callback registered by atrium_ksig.
 * Returns 0 on success (setting *out_epoch) or an errno on failure.
 */
typedef int (*klp_verify_fn_t)(const uint8_t *elf, size_t elf_len,
    const uint8_t *sig, size_t sig_len, const char *target_name,
    const uint8_t *target_build_id, size_t build_id_len,
    uint64_t min_epoch, uint64_t *out_epoch);

int	klp_register_verifier(klp_verify_fn_t fn);
int	klp_unregister_verifier(klp_verify_fn_t fn);

/*
 * In-kernel KLD (.ko) signature verifier callback registered by atrium_ksig.
 * Returns 0 on success (setting *out_epoch) or an errno on failure.
 */
typedef int (*kld_verify_fn_t)(const char *path, const uint8_t *ko_bytes,
    size_t ko_len, const uint8_t *sig_bytes, size_t sig_len,
    const uint8_t *ko_build_id, size_t build_id_len,
    uint64_t min_epoch, uint64_t *out_epoch);

int	kld_register_verifier(kld_verify_fn_t fn);
int	kld_unregister_verifier(kld_verify_fn_t fn);

struct vnode;
int	kld_check_pinned_vnode(const char *filename, struct vnode *vp);

#endif /* _KERNEL */

#endif /* !_SYS_KLP_H_ */
