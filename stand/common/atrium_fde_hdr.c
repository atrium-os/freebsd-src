/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Strict bounded parser, HKDF-SHA-256 key schedule, HMAC verification, and
 * 6x5 Crockford recovery key codec for Tessera FDE (`/boot/fde.hdr` & `fde.hwm`).
 */

#ifdef _STANDALONE
#include <stand.h>
#include <crypto/sha2/sha256.h>
#else
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <bearssl.h>
#endif

#include "atrium_argon2id.h"
#include "atrium_fde.h"
#include "atrium_xchacha.h"

void
atrium_fde_bzero(void *p, size_t n)
{
#ifdef _STANDALONE
	if (p != NULL && n > 0)
		explicit_bzero(p, n);
#elif defined(__APPLE__)
	volatile uint8_t *vp = (volatile uint8_t *)p;
	while (vp != NULL && n-- > 0)
		*vp++ = 0;
#else
	if (p != NULL && n > 0)
		explicit_bzero(p, n);
#endif
}

int
atrium_fde_ct_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
	uint8_t diff = 0;

	if (a == NULL || b == NULL)
		return (0);
	for (size_t i = 0; i < n; i++)
		diff |= a[i] ^ b[i];
	return (diff == 0);
}

static uint16_t
rd16_le(const uint8_t *p)
{
	return ((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t
rd32_le(const uint8_t *p)
{
	return ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
}

static uint64_t
rd64_le(const uint8_t *p)
{
	return ((uint64_t)rd32_le(p) | ((uint64_t)rd32_le(p + 4) << 32));
}

void
atrium_fde_sha256(const void *data, size_t len, uint8_t out[32])
{
#ifdef _STANDALONE
	SHA256_CTX ctx;
	SHA256_Init(&ctx);
	if (len > 0)
		SHA256_Update(&ctx, data, len);
	SHA256_Final(out, &ctx);
	atrium_fde_bzero(&ctx, sizeof(ctx));
#else
	br_sha256_context ctx;
	br_sha256_init(&ctx);
	if (len > 0)
		br_sha256_update(&ctx, data, len);
	br_sha256_out(&ctx, out);
	atrium_fde_bzero(&ctx, sizeof(ctx));
#endif
}

void
atrium_fde_hmac_sha256(const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len, uint8_t out[32])
{
	uint8_t kblock[64], ipad[64], opad[64], inner[32];

	memset(kblock, 0, sizeof(kblock));
	if (key_len > 64U)
		atrium_fde_sha256(key, key_len, kblock);
	else if (key_len > 0)
		memcpy(kblock, key, key_len);

	for (size_t i = 0; i < 64U; i++) {
		ipad[i] = kblock[i] ^ 0x36U;
		opad[i] = kblock[i] ^ 0x5cU;
	}

#ifdef _STANDALONE
	SHA256_CTX ctx;
	SHA256_Init(&ctx);
	SHA256_Update(&ctx, ipad, 64);
	if (data_len > 0)
		SHA256_Update(&ctx, data, data_len);
	SHA256_Final(inner, &ctx);

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, opad, 64);
	SHA256_Update(&ctx, inner, 32);
	SHA256_Final(out, &ctx);
	atrium_fde_bzero(&ctx, sizeof(ctx));
#else
	br_sha256_context ctx;
	br_sha256_init(&ctx);
	br_sha256_update(&ctx, ipad, 64);
	if (data_len > 0)
		br_sha256_update(&ctx, data, data_len);
	br_sha256_out(&ctx, inner);

	br_sha256_init(&ctx);
	br_sha256_update(&ctx, opad, 64);
	br_sha256_update(&ctx, inner, 32);
	br_sha256_out(&ctx, out);
	atrium_fde_bzero(&ctx, sizeof(ctx));
#endif

	atrium_fde_bzero(kblock, sizeof(kblock));
	atrium_fde_bzero(ipad, sizeof(ipad));
	atrium_fde_bzero(opad, sizeof(opad));
	atrium_fde_bzero(inner, sizeof(inner));
}

void
atrium_fde_hkdf_sha256(const uint8_t *salt, size_t salt_len,
    const uint8_t *ikm, size_t ikm_len,
    const uint8_t *info, size_t info_len,
    uint8_t *okm, size_t okm_len)
{
	uint8_t prk[32], t[32];
	uint8_t zeros[32];
	uint8_t msg[32 + 128 + 1];

	memset(zeros, 0, sizeof(zeros));
	if (salt == NULL || salt_len == 0)
		atrium_fde_hmac_sha256(zeros, 32, ikm, ikm_len, prk);
	else
		atrium_fde_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);

	size_t off = 0;
	uint8_t ctr = 1;
	size_t prev_len = 0;

	while (off < okm_len) {
		size_t ilen = (info_len > 128U) ? 128U : info_len;
		if (prev_len > 0)
			memcpy(msg, t, 32);
		if (ilen > 0)
			memcpy(msg + prev_len, info, ilen);
		msg[prev_len + ilen] = ctr++;
		atrium_fde_hmac_sha256(prk, 32, msg, prev_len + ilen + 1U, t);
		size_t take = okm_len - off;
		if (take > 32U)
			take = 32U;
		memcpy(okm + off, t, take);
		off += take;
		prev_len = 32U;
	}

	atrium_fde_bzero(prk, sizeof(prk));
	atrium_fde_bzero(t, sizeof(t));
	atrium_fde_bzero(msg, sizeof(msg));
}

void
atrium_fde_derive_subkeys(const uint8_t fde_mk[32],
    const uint8_t fde_key_id[16], uint8_t out_k_hdr[32],
    uint8_t out_fde_check[32])
{
	static const uint8_t salt[] = "atrium-fde-v1";
	static const uint8_t check_msg[] = "atrium-fde-check/v1";
	uint8_t info_hdr[3 + 16], info_chk[5 + 16], k_chk[32];

	memcpy(info_hdr, "hdr", 3);
	memcpy(info_hdr + 3, fde_key_id, 16);
	atrium_fde_hkdf_sha256(salt, sizeof(salt) - 1, fde_mk, 32,
	    info_hdr, sizeof(info_hdr), out_k_hdr, 32);

	memcpy(info_chk, "check", 5);
	memcpy(info_chk + 5, fde_key_id, 16);
	atrium_fde_hkdf_sha256(salt, sizeof(salt) - 1, fde_mk, 32,
	    info_chk, sizeof(info_chk), k_chk, 32);
	atrium_fde_hmac_sha256(k_chk, 32, check_msg, sizeof(check_msg) - 1,
	    out_fde_check);

	atrium_fde_bzero(k_chk, sizeof(k_chk));
	atrium_fde_bzero(info_hdr, sizeof(info_hdr));
	atrium_fde_bzero(info_chk, sizeof(info_chk));
}

int
atrium_fde_parse_hdr(const uint8_t *buf, size_t len,
    struct atrium_fde_hdr *out)
{
	const uint8_t *p;

	if (buf == NULL || out == NULL || len != ATRIUM_FDE_HDR_SIZE)
		return (EINVAL);

	memset(out, 0, sizeof(*out));
	if (memcmp(buf, ATRIUM_FDE_HDR_MAGIC, 8) != 0)
		return (EINVAL);

	memcpy(out->magic, buf, 8);
	out->version = rd32_le(buf + 8);
	out->flags = rd32_le(buf + 12);
	if (out->version != ATRIUM_FDE_HDR_VERSION)
		return (EINVAL);

	memcpy(out->fde_key_id, buf + 16, 16);
	memcpy(out->fde_check, buf + 32, 32);
	out->tpm_nv_index = rd32_le(buf + 64);
	out->enc_suite = buf[68];
	if (out->enc_suite != ATRIUM_FDE_SUITE_XAES_256_GCM &&
	    out->enc_suite != ATRIUM_FDE_SUITE_XCHACHA20_POLY)
		return (EINVAL);

	memcpy(out->srk_pub_x, buf + 72, 32);
	memcpy(out->srk_pub_y, buf + 104, 32);
	out->nvols = buf[136];
	out->nslots = buf[137];
	if (out->nvols < 1U || out->nvols > ATRIUM_FDE_MAX_VOLS ||
	    out->nslots < 1U || out->nslots > ATRIUM_FDE_MAX_SLOTS)
		return (EINVAL);

	p = buf + 144;
	for (uint8_t i = 0; i < ATRIUM_FDE_MAX_VOLS; i++) {
		out->vols[i].role = p[0];
		memcpy(out->vols[i].uuid, p + 4, 16);
		memcpy(out->vols[i].key_id, p + 20, 16);
		memcpy(out->vols[i].gpt_label, p + 36, 28);
		if (i < out->nvols) {
			if (out->vols[i].role < ATRIUM_FDE_ROLE_ROOT ||
			    out->vols[i].role > ATRIUM_FDE_ROLE_DATA)
				return (EINVAL);
		}
		p += 64;
	}

	p = buf + 400;
	for (uint8_t i = 0; i < ATRIUM_FDE_MAX_SLOTS; i++) {
		struct atrium_fde_key_slot *s = &out->slots[i];
		s->slot_type = p[0];
		s->kdf_alg = p[1];
		s->slot_flags = rd16_le(p + 2);
		s->argon2_mem_kib = rd32_le(p + 4);
		s->argon2_time = rd32_le(p + 8);
		s->argon2_lanes = rd32_le(p + 12);
		memcpy(s->salt, p + 16, 16);
		memcpy(s->wrapped_key, p + 32, 72);
		s->tpm_pub_len = rd16_le(p + 104);
		s->tpm_priv_len = rd16_le(p + 106);
		s->tpm_policy_ref_len = p[108];
		memcpy(s->tpm_policy_ref, p + 112, 32);
		memcpy(s->tpm_pub, p + 144, 256);
		memcpy(s->tpm_priv, p + 400, 256);

		if (s->slot_type > ATRIUM_FDE_SLOT_RECOVERY ||
		    s->kdf_alg > ATRIUM_FDE_KDF_ARGON2ID)
			return (EINVAL);
		if (i < out->nslots) {
			if (s->slot_type == ATRIUM_FDE_SLOT_PASSPHRASE ||
			    s->slot_type == ATRIUM_FDE_SLOT_RECOVERY) {
				if (s->kdf_alg != ATRIUM_FDE_KDF_ARGON2ID ||
				    s->argon2_mem_kib < ATRIUM_ARGON2_MIN_MEM_KIB ||
				    s->argon2_mem_kib > ATRIUM_ARGON2_MAX_MEM_KIB ||
				    s->argon2_time < ATRIUM_ARGON2_MIN_TIME ||
				    s->argon2_time > ATRIUM_ARGON2_MAX_TIME ||
				    s->argon2_lanes != ATRIUM_ARGON2_LANES)
					return (EINVAL);
			} else if (s->slot_type == ATRIUM_FDE_SLOT_TPM2) {
				if (s->tpm_pub_len == 0 || s->tpm_pub_len > 256U ||
				    s->tpm_priv_len == 0 || s->tpm_priv_len > 256U ||
				    s->tpm_policy_ref_len > 32U)
					return (EINVAL);
			}
		}
		p += 768;
	}

	memcpy(out->hdr_mac, buf + 6544, 32);
	return (0);
}

int
atrium_fde_verify_hdr(const uint8_t raw[ATRIUM_FDE_HDR_SIZE],
    const struct atrium_fde_hdr *hdr, const uint8_t fde_mk[32],
    uint8_t out_k_hdr[32])
{
	uint8_t k_hdr[32], expected_chk[32], expected_mac[32];
	int ok;

	if (raw == NULL || hdr == NULL || fde_mk == NULL)
		return (EINVAL);

	atrium_fde_derive_subkeys(fde_mk, hdr->fde_key_id, k_hdr, expected_chk);
	atrium_fde_hmac_sha256(k_hdr, 32, raw, 6544, expected_mac);

	ok = atrium_fde_ct_eq(expected_chk, hdr->fde_check, 32) &
	    atrium_fde_ct_eq(expected_mac, hdr->hdr_mac, 32);

	if (ok && out_k_hdr != NULL)
		memcpy(out_k_hdr, k_hdr, 32);

	atrium_fde_bzero(k_hdr, sizeof(k_hdr));
	atrium_fde_bzero(expected_chk, sizeof(expected_chk));
	atrium_fde_bzero(expected_mac, sizeof(expected_mac));
	return (ok ? 0 : EAUTH);
}

int
atrium_fde_parse_verify_hwm(const uint8_t *buf, size_t len,
    const struct atrium_fde_hdr *hdr, const uint8_t k_hdr[32],
    struct atrium_fde_hwm *out)
{
	static const uint8_t pfx[] = "atrium-fde-hwm/v1";
	uint8_t msg[sizeof(pfx) - 1U + 96U], expected[32];

	if (buf == NULL || hdr == NULL || k_hdr == NULL || out == NULL ||
	    len != ATRIUM_FDE_HWM_SIZE)
		return (EINVAL);

	if (memcmp(buf, ATRIUM_FDE_HWM_MAGIC, 8) != 0)
		return (EINVAL);

	memset(out, 0, sizeof(*out));
	memcpy(out->magic, buf, 8);
	out->version = rd32_le(buf + 8);
	out->pad = rd32_le(buf + 12);
	if (out->version != ATRIUM_FDE_HWM_VERSION)
		return (EINVAL);

	memcpy(out->fde_key_id, buf + 16, 16);
	if (!atrium_fde_ct_eq(out->fde_key_id, hdr->fde_key_id, 16))
		return (EAUTH);

	out->nv_counter = rd64_le(buf + 32);
	out->gen_root   = rd64_le(buf + 40);
	out->gen_root_a = rd64_le(buf + 48);
	out->gen_root_b = rd64_le(buf + 56);
	out->gen_data   = rd64_le(buf + 64);
	memcpy(out->hwm_mac, buf + 96, 32);

	memcpy(msg, pfx, sizeof(pfx) - 1U);
	memcpy(msg + sizeof(pfx) - 1U, buf, 96U);
	atrium_fde_hmac_sha256(k_hdr, 32, msg, sizeof(msg), expected);
	int ok = atrium_fde_ct_eq(expected, out->hwm_mac, 32);

	atrium_fde_bzero(msg, sizeof(msg));
	atrium_fde_bzero(expected, sizeof(expected));
	if (!ok) {
		atrium_fde_bzero(out, sizeof(*out));
		return (EAUTH);
	}
	return (0);
}

int
atrium_fde_unwrap_slot_aead(const struct atrium_fde_hdr *hdr,
    const struct atrium_fde_key_slot *slot, const uint8_t kek[32],
    uint8_t out_mk[32])
{
	static const uint8_t pfx[] = "atrium-fde-slot/v1";
	uint8_t aad[sizeof(pfx) - 1U + 16U + 1U];

	if (hdr == NULL || slot == NULL || kek == NULL || out_mk == NULL)
		return (EINVAL);

	memcpy(aad, pfx, sizeof(pfx) - 1U);
	memcpy(aad + sizeof(pfx) - 1U, hdr->fde_key_id, 16);
	aad[sizeof(pfx) - 1U + 16U] = slot->slot_type;

	int rc = atrium_xchacha20poly1305_decrypt(kek,
	    slot->wrapped_key, aad, sizeof(aad),
	    slot->wrapped_key + 24, 32, slot->wrapped_key + 56, out_mk);
	atrium_fde_bzero(aad, sizeof(aad));
	return (rc);
}

int
atrium_fde_unwrap_passphrase_slot(const struct atrium_fde_hdr *hdr,
    const struct atrium_fde_key_slot *slot, const uint8_t *secret,
    size_t secret_len, uint8_t out_mk[32])
{
	uint8_t kek[32];
	int rc;

	if (hdr == NULL || slot == NULL)
		return (EINVAL);
	if (slot->slot_type != ATRIUM_FDE_SLOT_PASSPHRASE &&
	    slot->slot_type != ATRIUM_FDE_SLOT_RECOVERY)
		return (EINVAL);

	rc = atrium_fde_argon2id(secret, secret_len, slot->salt,
	    slot->argon2_time, slot->argon2_mem_kib, slot->argon2_lanes, kek);
	if (rc != 0)
		return (rc);

	rc = atrium_fde_unwrap_slot_aead(hdr, slot, kek, out_mk);
	atrium_fde_bzero(kek, sizeof(kek));
	return (rc);
}

/* ── 6x5 Crockford base-32 Recovery Key (128-bit key + 22-bit check) ── */

static const char CROCKFORD_ALPH[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static int
crockford_val(char ch)
{
	if (ch >= 'a' && ch <= 'z')
		ch = (char)(ch - ('a' - 'A'));
	if (ch == 'O') ch = '0';
	if (ch == 'I' || ch == 'L') ch = '1';
	for (int i = 0; i < 32; i++) {
		if (CROCKFORD_ALPH[i] == ch)
			return (i);
	}
	return (-1);
}

static void
recovery_checksum(const uint8_t raw_key[16], uint8_t out_buf[19])
{
	static const uint8_t pfx[] = "atrium-fde-recovery-chk/v1";
	uint8_t in[sizeof(pfx) - 1U + 16U], h[32];

	memcpy(in, pfx, sizeof(pfx) - 1U);
	memcpy(in + sizeof(pfx) - 1U, raw_key, 16);
	atrium_fde_sha256(in, sizeof(in), h);

	memcpy(out_buf, raw_key, 16);
	out_buf[16] = h[0];
	out_buf[17] = h[1];
	out_buf[18] = (uint8_t)(h[2] & 0xFCU);	/* 22 bits: 128 + 22 = 150 */

	atrium_fde_bzero(in, sizeof(in));
	atrium_fde_bzero(h, sizeof(h));
}

int
atrium_fde_encode_recovery_key(const uint8_t raw_key[16],
    char *out_str, size_t out_sz)
{
	uint8_t bits[19];
	size_t pos = 0;

	/* "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" = 35 chars + NUL = 36 */
	if (raw_key == NULL || out_str == NULL || out_sz < 36U)
		return (EINVAL);

	recovery_checksum(raw_key, bits);
	for (size_t g = 0; g < 6U; g++) {
		if (g > 0)
			out_str[pos++] = '-';
		for (size_t c = 0; c < 5U; c++) {
			size_t sym_idx = g * 5U + c;
			size_t bit_base = sym_idx * 5U;
			uint8_t v = 0;
			for (size_t k = 0; k < 5U; k++) {
				size_t bi = bit_base + k;
				uint8_t b = (bits[bi / 8U] >> (7U - (bi % 8U))) & 1U;
				v = (uint8_t)((v << 1) | b);
			}
			out_str[pos++] = CROCKFORD_ALPH[v];
		}
	}
	out_str[pos] = '\0';
	atrium_fde_bzero(bits, sizeof(bits));
	return (0);
}

int
atrium_fde_decode_recovery_key(const char *input, uint8_t out_key[16])
{
	uint8_t syms[30], bits[19], expected[19];
	size_t count = 0;

	if (input == NULL || out_key == NULL)
		return (EINVAL);

	for (const char *p = input; *p != '\0'; p++) {
		if (*p == '-' || *p == ' ' || *p == '\t')
			continue;
		int v = crockford_val(*p);
		if (v < 0 || count >= 30U) {
			atrium_fde_bzero(syms, sizeof(syms));
			return (EINVAL);
		}
		syms[count++] = (uint8_t)v;
	}
	if (count != 30U) {
		atrium_fde_bzero(syms, sizeof(syms));
		return (EINVAL);
	}

	memset(bits, 0, sizeof(bits));
	for (size_t sym_idx = 0; sym_idx < 30U; sym_idx++) {
		size_t bit_base = sym_idx * 5U;
		uint8_t v = syms[sym_idx];
		for (size_t k = 0; k < 5U; k++) {
			size_t bi = bit_base + k;
			uint8_t b = (v >> (4U - k)) & 1U;
			bits[bi / 8U] |= (uint8_t)(b << (7U - (bi % 8U)));
		}
	}

	recovery_checksum(bits, expected);
	int ok = atrium_fde_ct_eq(bits, expected, 19U);
	if (ok)
		memcpy(out_key, bits, 16);

	atrium_fde_bzero(syms, sizeof(syms));
	atrium_fde_bzero(bits, sizeof(bits));
	atrium_fde_bzero(expected, sizeof(expected));
	return (ok ? 0 : EINVAL);
}
