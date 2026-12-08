/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Clean XChaCha20-Poly1305 AEAD (RFC 8439 + draft-irtf-cfrg-xchacha)
 * using 26-bit Poly1305 limbs (no 128-bit compiler intrinsics required).
 */

#ifndef _ATRIUM_XCHACHA_H_
#define	_ATRIUM_XCHACHA_H_

#include <stddef.h>
#include <stdint.h>

void	atrium_hchacha20(const uint8_t key[32], const uint8_t nonce16[16],
	    uint8_t out_subkey[32]);

int	atrium_xchacha20poly1305_encrypt(const uint8_t key[32],
	    const uint8_t nonce24[24], const uint8_t *aad, size_t aad_len,
	    const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16]);

int	atrium_xchacha20poly1305_decrypt(const uint8_t key[32],
	    const uint8_t nonce24[24], const uint8_t *aad, size_t aad_len,
	    const uint8_t *ct, size_t len, const uint8_t tag[16], uint8_t *pt);

#endif /* !_ATRIUM_XCHACHA_H_ */
