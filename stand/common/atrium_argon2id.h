/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Clean RFC 9106 Argon2id + RFC 7693 BLAKE2b implementation for standalone
 * loader FDE unlock and host verification.
 */

#ifndef _ATRIUM_ARGON2ID_H_
#define	_ATRIUM_ARGON2ID_H_

#include <stddef.h>
#include <stdint.h>

#define	ATRIUM_ARGON2_MIN_MEM_KIB	16384U
#define	ATRIUM_ARGON2_MAX_MEM_KIB	262144U
#define	ATRIUM_ARGON2_MIN_TIME		1U
#define	ATRIUM_ARGON2_MAX_TIME		16U
#define	ATRIUM_ARGON2_LANES		1U

typedef void *(*atrium_argon2_alloc_fn)(size_t bytes);
typedef void (*atrium_argon2_free_fn)(void *ptr, size_t bytes);

/*
 * Register an optional block-memory allocator for environments with a bounded
 * standard malloc heap (e.g., UEFI loader EFI_BOOT_SERVICES.AllocatePages).
 * Passing NULL for either callback restores default calloc()/free().
 */
void	atrium_argon2_set_allocator(atrium_argon2_alloc_fn alloc_fn,
	    atrium_argon2_free_fn free_fn);

/*
 * Compute Argon2id per RFC 9106 (lanes strictly constrained to 1 for FDE
 * standalone use via atrium_fde_argon2id(), or general p=1..=4 for KATs
 * via atrium_argon2id_raw()). Returns 0 on success, errno otherwise.
 */
int	atrium_argon2id_raw(const uint8_t *pwd, size_t pwd_len,
	    const uint8_t *salt, size_t salt_len,
	    uint32_t t_cost, uint32_t m_cost_kib, uint32_t parallelism,
	    uint8_t *out, size_t out_len);

int	atrium_fde_argon2id(const uint8_t *pwd, size_t pwd_len,
	    const uint8_t salt[16], uint32_t t_cost, uint32_t m_cost_kib,
	    uint32_t lanes, uint8_t out_key[32]);

#endif /* !_ATRIUM_ARGON2ID_H_ */
