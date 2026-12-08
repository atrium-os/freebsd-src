/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * TPM 2.0 salted AES-128-CFB PolicyAuthorize + PolicyAuthValue unsealer and
 * NV monotonic counter reader for stand/ UEFI loader and host swtpm tests
 * (docs/spec/tessera-fde.md §4.3).
 */

#ifdef _STANDALONE
#include <stand.h>
#else
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#endif

#include <bearssl.h>

#include "atrium_fde.h"

/* TPM 2.0 constants (Part 2). */
#define	TPM_ST_NO_SESSIONS		0x8001U
#define	TPM_ST_SESSIONS			0x8002U

#define	TPM_CC_NV_READ_PUBLIC		0x00000169U
#define	TPM_CC_NV_READ			0x0000014EU
#define	TPM_CC_START_AUTH_SESSION	0x00000176U
#define	TPM_CC_VERIFY_SIGNATURE		0x00000177U
#define	TPM_CC_POLICY_PCR		0x0000017FU
#define	TPM_CC_CREATE_PRIMARY		0x00000131U
#define	TPM_CC_LOAD			0x00000157U
#define	TPM_CC_LOAD_EXTERNAL		0x00000167U
#define	TPM_CC_UNSEAL			0x0000015EU
#define	TPM_CC_FLUSH_CONTEXT		0x00000165U
#define	TPM_CC_GET_RANDOM		0x0000017BU
#define	TPM_CC_POLICY_AUTHORIZE		0x0000016AU
#define	TPM_CC_POLICY_AUTH_VALUE	0x0000016BU

#define	TPM_RH_OWNER			0x40000001U
#define	TPM_RH_NULL			0x40000007U
#define	TPM_RS_PW			0x40000009U

#define	TPM_SE_POLICY			0x01U
#define	TPMA_SESSION_CONTINUE_SESSION	0x01U
#define	TPMA_SESSION_ENCRYPT		0x40U

#define	TPM_ALG_AES			0x0006U
#define	TPM_ALG_SHA256			0x000BU
#define	TPM_ALG_NULL			0x0010U
#define	TPM_ALG_ECDSA			0x0018U
#define	TPM_ALG_ECC			0x0023U
#define	TPM_ALG_CFB			0x0043U
#define	TPM_ECC_NIST_P256		0x0003U

#define	TPMA_OBJECT_FIXED_TPM		(1U << 1)
#define	TPMA_OBJECT_FIXED_PARENT	(1U << 4)
#define	TPMA_OBJECT_SENSITIVE_ORIGIN	(1U << 5)
#define	TPMA_OBJECT_USER_WITH_AUTH	(1U << 6)
#define	TPMA_OBJECT_NO_DA		(1U << 10)
#define	TPMA_OBJECT_RESTRICTED		(1U << 16)
#define	TPMA_OBJECT_DECRYPT		(1U << 17)
#define	TPMA_OBJECT_SIGN		(1U << 18)

#define	TPM_BUF_MAX			2048U
#define	BOOT_POLICY_MAX_BYTES		16384U

/* Big-endian wire helpers. */
static uint16_t
be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8 | (uint16_t)p[1]);
}

static uint32_t
be32(const uint8_t *p)
{
	return (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	    ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}

static uint64_t
be64(const uint8_t *p)
{
	return (((uint64_t)be32(p) << 32) | (uint64_t)be32(p + 4));
}

struct tpm_wr {
	uint8_t *buf;
	size_t   cap;
	size_t   len;
	int      err;
};

static void
wr_init(struct tpm_wr *w, uint8_t *buf, size_t cap)
{
	w->buf = buf;
	w->cap = cap;
	w->len = 0;
	w->err = 0;
}

static void
wr_bytes(struct tpm_wr *w, const void *p, size_t n)
{
	if (w->err || n > w->cap - w->len) {
		w->err = 1;
		return;
	}
	if (n > 0)
		memcpy(w->buf + w->len, p, n);
	w->len += n;
}

static void
wr_u8(struct tpm_wr *w, uint8_t v)
{
	wr_bytes(w, &v, 1);
}

static void
wr_u16(struct tpm_wr *w, uint16_t v)
{
	uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };
	wr_bytes(w, b, 2);
}

static void
wr_u32(struct tpm_wr *w, uint32_t v)
{
	uint8_t b[4] = {
		(uint8_t)(v >> 24), (uint8_t)(v >> 16),
		(uint8_t)(v >> 8), (uint8_t)v
	};
	wr_bytes(w, b, 4);
}

static void
wr_tpm2b(struct tpm_wr *w, const void *p, size_t n)
{
	if (n > 0xFFFFU) {
		w->err = 1;
		return;
	}
	wr_u16(w, (uint16_t)n);
	wr_bytes(w, p, n);
}

struct tpm_rd {
	const uint8_t *buf;
	size_t         len;
	size_t         pos;
	int            err;
};

static void
rd_init(struct tpm_rd *r, const uint8_t *buf, size_t len)
{
	r->buf = buf;
	r->len = len;
	r->pos = 0;
	r->err = 0;
}

static const uint8_t *
rd_take(struct tpm_rd *r, size_t n)
{
	if (r->err || n > r->len - r->pos) {
		r->err = 1;
		return (NULL);
	}
	const uint8_t *p = r->buf + r->pos;
	r->pos += n;
	return (p);
}

static uint16_t
rd_u16(struct tpm_rd *r)
{
	const uint8_t *p = rd_take(r, 2);
	return (p != NULL ? be16(p) : 0);
}

static uint32_t
rd_u32(struct tpm_rd *r)
{
	const uint8_t *p = rd_take(r, 4);
	return (p != NULL ? be32(p) : 0);
}

static uint8_t
rd_u8(struct tpm_rd *r)
{
	const uint8_t *p = rd_take(r, 1);
	return (p != NULL ? p[0] : 0);
}

static const uint8_t *
rd_tpm2b(struct tpm_rd *r, size_t max_len, uint16_t *out_len)
{
	uint16_t n = rd_u16(r);
	if (r->err || n > max_len) {
		r->err = 1;
		if (out_len != NULL)
			*out_len = 0;
		return (NULL);
	}
	const uint8_t *p = rd_take(r, n);
	if (p == NULL) {
		if (out_len != NULL)
			*out_len = 0;
		return (NULL);
	}
	if (out_len != NULL)
		*out_len = n;
	return (p);
}

/* ── FIPS-197 AES-128 Forward Cipher & SP 800-38A CFB-128 Decrypt ──── */

static const uint8_t aes_sbox[256] = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t aes_rcon[11] = {
	0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static uint8_t
xtime(uint8_t x)
{
	return ((uint8_t)((x << 1) ^ (((x >> 7) & 1U) * 0x1bU)));
}

static void
aes128_key_expand(const uint8_t key[16], uint8_t rk[176])
{
	memcpy(rk, key, 16);
	for (size_t i = 4; i < 44; i++) {
		uint8_t tmp[4];
		memcpy(tmp, rk + (i - 1) * 4, 4);
		if (i % 4 == 0) {
			uint8_t t = tmp[0];
			tmp[0] = aes_sbox[tmp[1]] ^ aes_rcon[i / 4];
			tmp[1] = aes_sbox[tmp[2]];
			tmp[2] = aes_sbox[tmp[3]];
			tmp[3] = aes_sbox[t];
		}
		for (size_t j = 0; j < 4; j++)
			rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ tmp[j];
	}
}

static void
aes128_enc_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];
	memcpy(s, in, 16);

	for (size_t i = 0; i < 16; i++)
		s[i] ^= rk[i];

	for (size_t round = 1; round <= 10; round++) {
		uint8_t t;
		for (size_t i = 0; i < 16; i++)
			s[i] = aes_sbox[s[i]];
		/* ShiftRows */
		t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
		t = s[2]; s[2] = s[10]; s[10] = t;
		t = s[6]; s[6] = s[14]; s[14] = t;
		t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

		if (round < 10) {
			for (size_t c = 0; c < 16; c += 4) {
				uint8_t a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
				uint8_t all = a0 ^ a1 ^ a2 ^ a3;
				s[c + 0] = a0 ^ xtime(a0 ^ a1) ^ all;
				s[c + 1] = a1 ^ xtime(a1 ^ a2) ^ all;
				s[c + 2] = a2 ^ xtime(a2 ^ a3) ^ all;
				s[c + 3] = a3 ^ xtime(a3 ^ a0) ^ all;
			}
		}
		const uint8_t *rkp = rk + round * 16;
		for (size_t i = 0; i < 16; i++)
			s[i] ^= rkp[i];
	}

	memcpy(out, s, 16);
	atrium_fde_bzero(s, sizeof(s));
}

static void
aes128_cfb_decrypt(const uint8_t key[16], const uint8_t iv[16],
    uint8_t *data, size_t len)
{
	uint8_t rk[176], fb[16], ks[16], next_fb[16];

	aes128_key_expand(key, rk);
	memcpy(fb, iv, 16);
	while (len > 0) {
		size_t n = len >= 16U ? 16U : len;
		if (n == 16U)
			memcpy(next_fb, data, 16);
		aes128_enc_block(rk, fb, ks);
		for (size_t i = 0; i < n; i++)
			data[i] ^= ks[i];
		if (n == 16U)
			memcpy(fb, next_fb, 16);
		data += n;
		len -= n;
	}
	atrium_fde_bzero(rk, sizeof(rk));
	atrium_fde_bzero(fb, sizeof(fb));
	atrium_fde_bzero(ks, sizeof(ks));
	atrium_fde_bzero(next_fb, sizeof(next_fb));
}

/* ── TPM 2.0 KDFa / KDFe & Command Helpers ─────────────────────────── */

static void
tpm_kdfa_sha256(const uint8_t *key, size_t key_len, const char *label_z,
    size_t label_len, const uint8_t *u, size_t u_len,
    const uint8_t *v, size_t v_len, uint8_t *out, size_t out_bytes)
{
	uint8_t msg[256], blk[32];
	uint32_t ctr = 1;
	uint32_t bits = (uint32_t)(out_bytes * 8U);
	size_t off = 0;

	while (off < out_bytes) {
		size_t p = 0;
		msg[p++] = (uint8_t)(ctr >> 24);
		msg[p++] = (uint8_t)(ctr >> 16);
		msg[p++] = (uint8_t)(ctr >> 8);
		msg[p++] = (uint8_t)ctr;
		memcpy(msg + p, label_z, label_len); p += label_len;
		if (u_len > 0) { memcpy(msg + p, u, u_len); p += u_len; }
		if (v_len > 0) { memcpy(msg + p, v, v_len); p += v_len; }
		msg[p++] = (uint8_t)(bits >> 24);
		msg[p++] = (uint8_t)(bits >> 16);
		msg[p++] = (uint8_t)(bits >> 8);
		msg[p++] = (uint8_t)bits;
		atrium_fde_hmac_sha256(key, key_len, msg, p, blk);
		size_t take = out_bytes - off;
		if (take > 32U)
			take = 32U;
		memcpy(out + off, blk, take);
		off += take;
		ctr++;
	}
	atrium_fde_bzero(msg, sizeof(msg));
	atrium_fde_bzero(blk, sizeof(blk));
}

static void
tpm_kdfe_sha256(const uint8_t *z, size_t z_len, const char *label_z,
    size_t label_len, const uint8_t *party_u, size_t u_len,
    const uint8_t *party_v, size_t v_len, uint8_t *out, size_t out_bytes)
{
	uint8_t msg[256], blk[32];
	uint32_t ctr = 1;
	size_t off = 0;

	while (off < out_bytes) {
		size_t p = 0;
		msg[p++] = (uint8_t)(ctr >> 24);
		msg[p++] = (uint8_t)(ctr >> 16);
		msg[p++] = (uint8_t)(ctr >> 8);
		msg[p++] = (uint8_t)ctr;
		memcpy(msg + p, z, z_len); p += z_len;
		memcpy(msg + p, label_z, label_len); p += label_len;
		if (u_len > 0) { memcpy(msg + p, party_u, u_len); p += u_len; }
		if (v_len > 0) { memcpy(msg + p, party_v, v_len); p += v_len; }
		atrium_fde_sha256(msg, p, blk);
		size_t take = out_bytes - off;
		if (take > 32U)
			take = 32U;
		memcpy(out + off, blk, take);
		off += take;
		ctr++;
	}
	atrium_fde_bzero(msg, sizeof(msg));
	atrium_fde_bzero(blk, sizeof(blk));
}

static int
tpm_submit_and_check(const struct atrium_fde_tpm_ops *ops, const uint8_t *cmd,
    size_t cmd_len, uint8_t *rsp, uint32_t *rsp_len,
    size_t nhandles, int has_sessions, uint32_t *out_tpm_rc,
    uint32_t handles_out[4], const uint8_t **params_out, size_t *params_len_out,
    const uint8_t **auth_out, size_t *auth_len_out)
{
	*rsp_len = TPM_BUF_MAX;
	if (ops->submit(ops->ctx, cmd, (uint32_t)cmd_len, rsp, rsp_len) != 0)
		return (EIO);
	if (*rsp_len < 10U || *rsp_len > TPM_BUF_MAX)
		return (EIO);

	struct tpm_rd r;
	rd_init(&r, rsp, *rsp_len);
	uint16_t tag = rd_u16(&r);
	uint32_t total = rd_u32(&r);
	uint32_t rc = rd_u32(&r);
	if (r.err || total != *rsp_len)
		return (EIO);
	if (out_tpm_rc != NULL)
		*out_tpm_rc = rc;
	if (rc != 0)
		return (EACCES);

	uint16_t exp_tag = has_sessions ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS;
	if (tag != exp_tag)
		return (EIO);

	for (size_t i = 0; i < nhandles; i++)
		handles_out[i] = rd_u32(&r);
	if (r.err)
		return (EIO);

	if (has_sessions) {
		uint32_t plen = rd_u32(&r);
		const uint8_t *p = rd_take(&r, plen);
		if (r.err)
			return (EIO);
		*params_out = p;
		*params_len_out = plen;
		if (auth_out != NULL && auth_len_out != NULL) {
			*auth_out = r.buf + r.pos;
			*auth_len_out = r.len - r.pos;
		}
	} else {
		*params_out = r.buf + r.pos;
		*params_len_out = r.len - r.pos;
	}
	return (0);
}

static void
tpm_flush(const struct atrium_fde_tpm_ops *ops, uint32_t handle)
{
	uint8_t cmd[16], rsp[TPM_BUF_MAX];
	uint32_t rsp_len = sizeof(rsp);
	struct tpm_wr w;

	if (handle == 0 || ops == NULL || ops->submit == NULL)
		return;
	wr_init(&w, cmd, sizeof(cmd));
	wr_u16(&w, TPM_ST_NO_SESSIONS);
	wr_u32(&w, 14U);
	wr_u32(&w, TPM_CC_FLUSH_CONTEXT);
	wr_u32(&w, handle);
	(void)ops->submit(ops->ctx, cmd, (uint32_t)w.len, rsp, &rsp_len);
}

static int
tpm_get_random(const struct atrium_fde_tpm_ops *ops, uint8_t *out, size_t want)
{
	size_t off = 0;

	if (want == 0 || want > 64U)
		return (EINVAL);

	while (off < want) {
		uint8_t cmd[16], rsp[TPM_BUF_MAX];
		uint32_t rsp_len = 0, dummy_h[4];
		const uint8_t *params = NULL;
		size_t params_len = 0;
		struct tpm_wr w;
		uint16_t chunk = (uint16_t)(want - off);

		wr_init(&w, cmd, sizeof(cmd));
		wr_u16(&w, TPM_ST_NO_SESSIONS);
		wr_u32(&w, 12U);
		wr_u32(&w, TPM_CC_GET_RANDOM);
		wr_u16(&w, chunk);

		int rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
		    0, 0, NULL, dummy_h, &params, &params_len, NULL, NULL);
		if (rc != 0)
			return (rc);

		struct tpm_rd r;
		uint16_t got_len = 0;
		rd_init(&r, params, params_len);
		const uint8_t *b = rd_tpm2b(&r, 64, &got_len);
		if (r.err || got_len == 0) {
			atrium_fde_bzero(rsp, sizeof(rsp));
			return (EIO);
		}
		size_t take = (got_len > want - off) ? (want - off) : got_len;
		memcpy(out + off, b, take);
		off += take;
		atrium_fde_bzero(rsp, sizeof(rsp));
	}
	return (0);
}

/* Pad coordinate (<= 32 B) to big-endian 32 bytes. */
static int
pad_p256(const uint8_t *in, size_t in_len, uint8_t out[32])
{
	if (in == NULL || in_len == 0 || in_len > 32U)
		return (EINVAL);
	memset(out, 0, 32);
	memcpy(out + (32U - in_len), in, in_len);
	return (0);
}

/* Check 0 < sk < P256_N. */
static int
p256_sk_valid(const uint8_t sk[32])
{
	static const uint8_t n[32] = {
		0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,
		0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
		0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,
		0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51
	};
	uint8_t nonzero = 0;
	for (size_t i = 0; i < 32U; i++)
		nonzero |= sk[i];
	if (nonzero == 0)
		return (0);
	for (size_t i = 0; i < 32U; i++) {
		if (sk[i] < n[i])
			return (1);
		if (sk[i] > n[i])
			return (0);
	}
	return (0);
}

struct parsed_boot_policy {
	uint8_t  boot_x[32];
	uint8_t  boot_y[32];
	uint8_t  policy_ref[32];
	size_t   policy_ref_len;
	uint8_t  pcr_sel_wire[64];
	size_t   pcr_sel_len;
	uint8_t  approved_policy[64];
	size_t   approved_policy_len;
	uint16_t sig_hash_alg;
	uint8_t  sig_r[32];
	size_t   sig_r_len;
	uint8_t  sig_s[32];
	size_t   sig_s_len;
};

static int
parse_boot_policy_v2(const uint8_t *buf, size_t len, struct parsed_boot_policy *out)
{
	struct tpm_rd r;
	uint16_t n = 0;
	const uint8_t *p;

	if (buf == NULL || out == NULL || len > BOOT_POLICY_MAX_BYTES)
		return (EINVAL);
	memset(out, 0, sizeof(*out));
	rd_init(&r, buf, len);
	p = rd_take(&r, 8);
	if (r.err || memcmp(p, "ATRMBPL2", 8) != 0)
		return (EINVAL);

	(void)rd_tpm2b(&r, 128, &n);		/* release */
	(void)rd_take(&r, 32);			/* manifest_digest */

	p = rd_tpm2b(&r, 32, &n);
	if (r.err || pad_p256(p, n, out->boot_x) != 0)
		return (EINVAL);
	p = rd_tpm2b(&r, 32, &n);
	if (r.err || pad_p256(p, n, out->boot_y) != 0)
		return (EINVAL);

	p = rd_tpm2b(&r, 32, &n);
	if (r.err)
		return (EINVAL);
	if (n > 0)
		memcpy(out->policy_ref, p, n);
	out->policy_ref_len = n;

	/* Record raw TPML_PCR_SELECTION bytes verbatim. */
	size_t sel_start = r.pos;
	uint32_t scount = rd_u32(&r);
	if (r.err || scount == 0 || scount > 4U)
		return (EINVAL);
	for (uint32_t i = 0; i < scount; i++) {
		(void)rd_u16(&r);
		uint8_t ssz = rd_u8(&r);
		if (r.err || ssz == 0 || ssz > 8U)
			return (EINVAL);
		(void)rd_take(&r, ssz);
	}
	if (r.err)
		return (EINVAL);
	out->pcr_sel_len = r.pos - sel_start;
	if (out->pcr_sel_len > sizeof(out->pcr_sel_wire))
		return (EINVAL);
	memcpy(out->pcr_sel_wire, buf + sel_start, out->pcr_sel_len);

	p = rd_tpm2b(&r, 64, &n);
	if (r.err || n == 0)
		return (EINVAL);
	memcpy(out->approved_policy, p, n);
	out->approved_policy_len = n;

	out->sig_hash_alg = rd_u16(&r);
	if (r.err || out->sig_hash_alg != TPM_ALG_SHA256)
		return (EINVAL);

	p = rd_tpm2b(&r, 32, &n);
	if (r.err || n == 0)
		return (EINVAL);
	memcpy(out->sig_r, p, n);
	out->sig_r_len = n;

	p = rd_tpm2b(&r, 32, &n);
	if (r.err || n == 0)
		return (EINVAL);
	memcpy(out->sig_s, p, n);
	out->sig_s_len = n;

	if (r.pos != r.len)
		return (EINVAL);
	return (0);
}

/* Encode TpmtPublic::srk_p256() body into TPM2B_PUBLIC wire format. */
static void
wr_srk_p256_public_tpm2b(struct tpm_wr *w)
{
	uint8_t body[64];
	struct tpm_wr b;

	wr_init(&b, body, sizeof(body));
	wr_u16(&b, TPM_ALG_ECC);
	wr_u16(&b, TPM_ALG_SHA256);
	wr_u32(&b, TPMA_OBJECT_FIXED_TPM | TPMA_OBJECT_FIXED_PARENT |
	    TPMA_OBJECT_SENSITIVE_ORIGIN | TPMA_OBJECT_USER_WITH_AUTH |
	    TPMA_OBJECT_NO_DA | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT);
	wr_tpm2b(&b, NULL, 0);		/* authPolicy */
	wr_u16(&b, TPM_ALG_AES);	/* symmetric = AES-128-CFB */
	wr_u16(&b, 128U);
	wr_u16(&b, TPM_ALG_CFB);
	wr_u16(&b, TPM_ALG_NULL);	/* scheme */
	wr_u16(&b, TPM_ECC_NIST_P256);	/* curveID */
	wr_u16(&b, TPM_ALG_NULL);	/* kdf */
	wr_tpm2b(&b, NULL, 0);		/* unique.x */
	wr_tpm2b(&b, NULL, 0);		/* unique.y */
	wr_tpm2b(w, body, b.len);
}

/* Parse outPublic TPM2B_PUBLIC of an ECC key to extract P-256 (x,y). */
static int
extract_ecc_xy_from_tpm2b_public(const uint8_t *pub, size_t pub_len,
    uint8_t out_x[32], uint8_t out_y[32])
{
	struct tpm_rd r;
	uint16_t n = 0;

	rd_init(&r, pub, pub_len);
	uint16_t obj_type = rd_u16(&r);
	(void)rd_u16(&r);		/* nameAlg */
	(void)rd_u32(&r);		/* attrs */
	(void)rd_tpm2b(&r, 64, &n);	/* authPolicy */
	if (r.err || obj_type != TPM_ALG_ECC)
		return (EINVAL);

	uint16_t sym_alg = rd_u16(&r);
	if (sym_alg != TPM_ALG_NULL) {
		(void)rd_u16(&r);	/* bits */
		(void)rd_u16(&r);	/* mode */
	}
	uint16_t scheme = rd_u16(&r);
	if (scheme != TPM_ALG_NULL)
		(void)rd_u16(&r);	/* scheme hashAlg */
	uint16_t curve = rd_u16(&r);
	(void)rd_u16(&r);		/* kdf */
	if (r.err || curve != TPM_ECC_NIST_P256)
		return (EINVAL);

	const uint8_t *px = rd_tpm2b(&r, 32, &n);
	if (r.err || pad_p256(px, n, out_x) != 0)
		return (EINVAL);
	const uint8_t *py = rd_tpm2b(&r, 32, &n);
	if (r.err || pad_p256(py, n, out_y) != 0)
		return (EINVAL);
	return (0);
}

/* Write empty password auth area (TPM_RS_PW, empty nonce/hmac). */
static void
wr_pw_auth_area(struct tpm_wr *w)
{
	uint8_t area[16];
	struct tpm_wr a;

	wr_init(&a, area, sizeof(area));
	wr_u32(&a, TPM_RS_PW);
	wr_tpm2b(&a, NULL, 0);	/* nonce */
	wr_u8(&a, 0x00U);	/* sessionAttributes */
	wr_tpm2b(&a, NULL, 0);	/* hmac */
	wr_u32(w, (uint32_t)a.len);
	wr_bytes(w, area, a.len);
}

/* Write TPM2 command with 0x8001 header and finalize total length at offset 2. */
static void
finalize_cmd_len(uint8_t *cmd, size_t len)
{
	cmd[2] = (uint8_t)(len >> 24);
	cmd[3] = (uint8_t)(len >> 16);
	cmd[4] = (uint8_t)(len >> 8);
	cmd[5] = (uint8_t)len;
}

int
atrium_fde_tpm_unseal_slot(const struct atrium_fde_tpm_ops *ops,
    const struct atrium_fde_hdr *hdr,
    const struct atrium_fde_key_slot *slot,
    const uint8_t *policy_buf, size_t policy_len,
    const uint8_t *pin, size_t pin_len,
    uint8_t out_mk[32], uint32_t *out_tpm_rc)
{
	struct parsed_boot_policy pol;
	uint8_t cmd[TPM_BUF_MAX], rsp[TPM_BUF_MAX];
	uint32_t rsp_len = 0, dummy_h[4];
	const uint8_t *params = NULL, *auth_rsp = NULL;
	size_t params_len = 0, auth_rsp_len = 0;

	uint32_t srk_handle = 0, boot_key_handle = 0, sess_handle = 0, sealed_handle = 0;
	uint8_t srk_x[32], srk_y[32], eph_sk[32], eph_sec1[65], z[32];
	uint8_t salt[32], nonce_caller[32], nonce_tpm[64], sess_key[32];
	uint8_t hmac_key[128], cfb_key[128], pin_trimmed[64];
	uint8_t boot_key_name[68], sealed_name[68];
	size_t nonce_tpm_len = 0, boot_name_len = 0, sealed_name_len = 0;
	size_t pin_trim_len = 0;
	int rc = EINVAL;

	if (ops == NULL || ops->submit == NULL || ops->rng == NULL ||
	    hdr == NULL || slot == NULL || out_mk == NULL)
		return (EINVAL);
	if (slot->slot_type != ATRIUM_FDE_SLOT_TPM2)
		return (EINVAL);
	if (out_tpm_rc != NULL)
		*out_tpm_rc = 0;

	if (parse_boot_policy_v2(policy_buf, policy_len, &pol) != 0)
		return (EINVAL);
	if (pol.policy_ref_len != slot->tpm_policy_ref_len ||
	    (pol.policy_ref_len > 0 &&
	     !atrium_fde_ct_eq(pol.policy_ref, slot->tpm_policy_ref, pol.policy_ref_len)))
		return (EAUTH);

	/* Trim trailing zero bytes from PIN per TPM 2.0 Part 1 §19.6.5. */
	if (pin != NULL && pin_len > 0) {
		size_t plen = pin_len > sizeof(pin_trimmed) ? sizeof(pin_trimmed) : pin_len;
		memcpy(pin_trimmed, pin, plen);
		while (plen > 0 && pin_trimmed[plen - 1U] == 0)
			plen--;
		pin_trim_len = plen;
	}

	/* Step 1: CreatePrimary fixed P-256 SRK under TPM_RH_OWNER. */
	{
		struct tpm_wr w;
		wr_init(&w, cmd, sizeof(cmd));
		wr_u16(&w, TPM_ST_SESSIONS);
		wr_u32(&w, 0);
		wr_u32(&w, TPM_CC_CREATE_PRIMARY);
		wr_u32(&w, TPM_RH_OWNER);
		wr_pw_auth_area(&w);
		wr_u16(&w, 4U);		/* inSensitive size */
		wr_u16(&w, 0);		/* userAuth */
		wr_u16(&w, 0);		/* data */
		wr_srk_p256_public_tpm2b(&w);
		wr_tpm2b(&w, NULL, 0);	/* outsideInfo */
		wr_u32(&w, 0);		/* creationPCR count = 0 */
		finalize_cmd_len(cmd, w.len);

		rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
		    1, 1, out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
		if (rc != 0)
			goto cleanup;
		srk_handle = dummy_h[0];

		struct tpm_rd r;
		uint16_t pub_sz = 0;
		rd_init(&r, params, params_len);
		const uint8_t *out_pub = rd_tpm2b(&r, 512, &pub_sz);
		if (r.err || extract_ecc_xy_from_tpm2b_public(out_pub, pub_sz,
		    srk_x, srk_y) != 0) {
			rc = EIO;
			goto cleanup;
		}
		if ((hdr->flags & ATRIUM_FDE_HDR_TPM_PINNED) != 0) {
			int ok = atrium_fde_ct_eq(srk_x, hdr->srk_pub_x, 32) &
			    atrium_fde_ct_eq(srk_y, hdr->srk_pub_y, 32);
			if (!ok) {
				rc = EAUTH;
				goto cleanup;
			}
		}
	}

	/* Step 2: Generate ephemeral P-256 ECDH salt mixed with host RNG + TPM GetRandom. */
	{
		uint8_t mix[64], tpm_rnd[32];
		if (ops->rng(ops->ctx, mix, 32) != 0 ||
		    tpm_get_random(ops, tpm_rnd, 32) != 0) {
			atrium_fde_bzero(mix, sizeof(mix));
			atrium_fde_bzero(tpm_rnd, sizeof(tpm_rnd));
			rc = EIO;
			goto cleanup;
		}
		memcpy(mix + 32, tpm_rnd, 32);
		atrium_fde_bzero(tpm_rnd, sizeof(tpm_rnd));

		int got_sk = 0;
		for (int attempt = 0; attempt < 16; attempt++) {
			mix[0] ^= (uint8_t)(attempt + 1);
			atrium_fde_sha256(mix, sizeof(mix), eph_sk);
			memcpy(mix, eph_sk, 32);
			if (p256_sk_valid(eph_sk)) {
				got_sk = 1;
				break;
			}
		}
		atrium_fde_bzero(mix, sizeof(mix));
		if (!got_sk) {
			rc = EIO;
			goto cleanup;
		}
		if (br_ec_p256_m31.mulgen(eph_sec1, eph_sk, 32, BR_EC_secp256r1) != 65U) {
			rc = EIO;
			goto cleanup;
		}
		uint8_t peer_sec1[65];
		peer_sec1[0] = 0x04U;
		memcpy(peer_sec1 + 1, srk_x, 32);
		memcpy(peer_sec1 + 33, srk_y, 32);
		if (br_ec_p256_m31.mul(peer_sec1, 65, eph_sk, 32, BR_EC_secp256r1) != 1U) {
			atrium_fde_bzero(peer_sec1, sizeof(peer_sec1));
			rc = EIO;
			goto cleanup;
		}
		memcpy(z, peer_sec1 + 1, 32);
		atrium_fde_bzero(peer_sec1, sizeof(peer_sec1));
		tpm_kdfe_sha256(z, 32, "SECRET\0", 7, eph_sec1 + 1, 32,
		    srk_x, 32, salt, 32);
		atrium_fde_bzero(z, sizeof(z));
		atrium_fde_bzero(eph_sk, sizeof(eph_sk));
	}

	/* Step 3: LoadExternal boot P-256 public key + VerifySignature on boot.policy. */
	{
		uint8_t pub_body[160];
		struct tpm_wr pb, w;
		wr_init(&pb, pub_body, sizeof(pub_body));
		wr_u16(&pb, TPM_ALG_ECC);
		wr_u16(&pb, TPM_ALG_SHA256);
		wr_u32(&pb, TPMA_OBJECT_USER_WITH_AUTH | TPMA_OBJECT_SIGN);
		wr_tpm2b(&pb, NULL, 0);
		wr_u16(&pb, TPM_ALG_NULL);
		wr_u16(&pb, TPM_ALG_ECDSA);
		wr_u16(&pb, TPM_ALG_SHA256);
		wr_u16(&pb, TPM_ECC_NIST_P256);
		wr_u16(&pb, TPM_ALG_NULL);
		wr_tpm2b(&pb, pol.boot_x, 32);
		wr_tpm2b(&pb, pol.boot_y, 32);

		wr_init(&w, cmd, sizeof(cmd));
		wr_u16(&w, TPM_ST_NO_SESSIONS);
		wr_u32(&w, 0);
		wr_u32(&w, TPM_CC_LOAD_EXTERNAL);
		wr_tpm2b(&w, NULL, 0);	/* empty inPrivate */
		wr_tpm2b(&w, pub_body, pb.len);
		wr_u32(&w, TPM_RH_OWNER);
		finalize_cmd_len(cmd, w.len);

		rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
		    1, 0, out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
		if (rc != 0)
			goto cleanup;
		boot_key_handle = dummy_h[0];

		struct tpm_rd r;
		uint16_t n = 0;
		rd_init(&r, params, params_len);
		const uint8_t *nm = rd_tpm2b(&r, sizeof(boot_key_name), &n);
		if (r.err || n == 0) {
			rc = EIO;
			goto cleanup;
		}
		memcpy(boot_key_name, nm, n);
		boot_name_len = n;
	}

	uint8_t ticket_wire[128];
	size_t ticket_len = 0;
	{
		uint8_t ahash_in[96], ahash[32];
		memcpy(ahash_in, pol.approved_policy, pol.approved_policy_len);
		if (pol.policy_ref_len > 0)
			memcpy(ahash_in + pol.approved_policy_len,
			    pol.policy_ref, pol.policy_ref_len);
		atrium_fde_sha256(ahash_in, pol.approved_policy_len + pol.policy_ref_len, ahash);

		struct tpm_wr w;
		wr_init(&w, cmd, sizeof(cmd));
		wr_u16(&w, TPM_ST_NO_SESSIONS);
		wr_u32(&w, 0);
		wr_u32(&w, TPM_CC_VERIFY_SIGNATURE);
		wr_u32(&w, boot_key_handle);
		wr_tpm2b(&w, ahash, 32);
		wr_u16(&w, TPM_ALG_ECDSA);
		wr_u16(&w, TPM_ALG_SHA256);
		wr_tpm2b(&w, pol.sig_r, pol.sig_r_len);
		wr_tpm2b(&w, pol.sig_s, pol.sig_s_len);
		finalize_cmd_len(cmd, w.len);

		rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
		    0, 0, out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
		if (rc != 0)
			goto cleanup;
		if (params_len == 0 || params_len > sizeof(ticket_wire)) {
			rc = EIO;
			goto cleanup;
		}
		memcpy(ticket_wire, params, params_len);
		ticket_len = params_len;
	}

	/* Step 4: StartAuthSession (salted TPM_SE_POLICY, AES-128-CFB). */
	{
		uint8_t enc_salt[128];
		struct tpm_wr es, w;
		if (ops->rng(ops->ctx, nonce_caller, 32) != 0) {
			rc = EIO;
			goto cleanup;
		}
		wr_init(&es, enc_salt, sizeof(enc_salt));
		wr_tpm2b(&es, eph_sec1 + 1, 32);
		wr_tpm2b(&es, eph_sec1 + 33, 32);

		wr_init(&w, cmd, sizeof(cmd));
		wr_u16(&w, TPM_ST_NO_SESSIONS);
		wr_u32(&w, 0);
		wr_u32(&w, TPM_CC_START_AUTH_SESSION);
		wr_u32(&w, srk_handle);
		wr_u32(&w, TPM_RH_NULL);
		wr_tpm2b(&w, nonce_caller, 32);
		wr_tpm2b(&w, enc_salt, es.len);
		wr_u8(&w, TPM_SE_POLICY);
		wr_u16(&w, TPM_ALG_AES);
		wr_u16(&w, 128U);
		wr_u16(&w, TPM_ALG_CFB);
		wr_u16(&w, TPM_ALG_SHA256);
		finalize_cmd_len(cmd, w.len);

		rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
		    1, 0, out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
		if (rc != 0)
			goto cleanup;
		sess_handle = dummy_h[0];

		struct tpm_rd r;
		uint16_t ntlen = 0;
		rd_init(&r, params, params_len);
		const uint8_t *nt = rd_tpm2b(&r, sizeof(nonce_tpm), &ntlen);
		if (r.err || ntlen == 0) {
			rc = EIO;
			goto cleanup;
		}
		memcpy(nonce_tpm, nt, ntlen);
		nonce_tpm_len = ntlen;

		tpm_kdfa_sha256(salt, 32, "ATH\0", 4, nonce_tpm, nonce_tpm_len,
		    nonce_caller, 32, sess_key, 32);
		atrium_fde_bzero(salt, sizeof(salt));
	}

	/* Step 5: PolicyPCR -> PolicyAuthorize -> optional PolicyAuthValue. */
	{
		struct tpm_wr w;
		wr_init(&w, cmd, sizeof(cmd));
		wr_u16(&w, TPM_ST_NO_SESSIONS);
		wr_u32(&w, 0);
		wr_u32(&w, TPM_CC_POLICY_PCR);
		wr_u32(&w, sess_handle);
		wr_tpm2b(&w, NULL, 0);	/* pcrDigest evaluated live */
		wr_bytes(&w, pol.pcr_sel_wire, pol.pcr_sel_len);
		finalize_cmd_len(cmd, w.len);

		rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
		    0, 0, out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
		if (rc != 0)
			goto cleanup;

		wr_init(&w, cmd, sizeof(cmd));
		wr_u16(&w, TPM_ST_NO_SESSIONS);
		wr_u32(&w, 0);
		wr_u32(&w, TPM_CC_POLICY_AUTHORIZE);
		wr_u32(&w, sess_handle);
		wr_tpm2b(&w, pol.approved_policy, pol.approved_policy_len);
		wr_tpm2b(&w, pol.policy_ref, pol.policy_ref_len);
		wr_tpm2b(&w, boot_key_name, boot_name_len);
		wr_bytes(&w, ticket_wire, ticket_len);
		finalize_cmd_len(cmd, w.len);

		rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
		    0, 0, out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
		if (rc != 0)
			goto cleanup;

		if ((slot->slot_flags & ATRIUM_FDE_SLOT_TPM_PIN_REQUIRED) != 0) {
			wr_init(&w, cmd, sizeof(cmd));
			wr_u16(&w, TPM_ST_NO_SESSIONS);
			wr_u32(&w, 0);
			wr_u32(&w, TPM_CC_POLICY_AUTH_VALUE);
			wr_u32(&w, sess_handle);
			finalize_cmd_len(cmd, w.len);

			rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
			    0, 0, out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
			if (rc != 0)
				goto cleanup;
		}
	}

	/* Step 6: TPM2_Load sealed object under SRK. */
	{
		struct tpm_wr w;
		wr_init(&w, cmd, sizeof(cmd));
		wr_u16(&w, TPM_ST_SESSIONS);
		wr_u32(&w, 0);
		wr_u32(&w, TPM_CC_LOAD);
		wr_u32(&w, srk_handle);
		wr_pw_auth_area(&w);
		wr_tpm2b(&w, slot->tpm_priv, slot->tpm_priv_len);
		wr_tpm2b(&w, slot->tpm_pub, slot->tpm_pub_len);
		finalize_cmd_len(cmd, w.len);

		rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
		    1, 1, out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
		if (rc != 0)
			goto cleanup;
		sealed_handle = dummy_h[0];

		struct tpm_rd r;
		uint16_t n = 0;
		rd_init(&r, params, params_len);
		const uint8_t *nm = rd_tpm2b(&r, sizeof(sealed_name), &n);
		if (r.err || n == 0) {
			rc = EIO;
			goto cleanup;
		}
		memcpy(sealed_name, nm, n);
		sealed_name_len = n;
	}

	/* Step 7: TPM2_Unseal with TPMA_SESSION_ENCRYPT (AES-128-CFB) + HMAC check. */
	{
		if (ops->rng(ops->ctx, nonce_caller, 32) != 0) {
			rc = EIO;
			goto cleanup;
		}

		/*
		 * For PolicyAuthValue objects when bound_handle == NULL, TPM 2.0
		 * sets hmac_key = sessionKey || authValue and cfb_key = sessionKey || authValue.
		 */
		size_t key_len = 32U;
		memcpy(hmac_key, sess_key, 32);
		memcpy(cfb_key, sess_key, 32);
		if ((slot->slot_flags & ATRIUM_FDE_SLOT_TPM_PIN_REQUIRED) != 0 &&
		    pin_trim_len > 0) {
			memcpy(hmac_key + 32, pin_trimmed, pin_trim_len);
			memcpy(cfb_key + 32, pin_trimmed, pin_trim_len);
			key_len += pin_trim_len;
		}

		/* cpHash = SHA256(TPM_CC_UNSEAL || sealed_name) (empty params). */
		uint8_t cp_in[4 + 68], cp_hash[32];
		cp_in[0] = (uint8_t)(TPM_CC_UNSEAL >> 24);
		cp_in[1] = (uint8_t)(TPM_CC_UNSEAL >> 16);
		cp_in[2] = (uint8_t)(TPM_CC_UNSEAL >> 8);
		cp_in[3] = (uint8_t)TPM_CC_UNSEAL;
		memcpy(cp_in + 4, sealed_name, sealed_name_len);
		atrium_fde_sha256(cp_in, 4U + sealed_name_len, cp_hash);

		uint8_t attrs = TPMA_SESSION_CONTINUE_SESSION | TPMA_SESSION_ENCRYPT;
		uint8_t hm_in[136], cmd_hmac[32];
		size_t hp = 0;
		memcpy(hm_in + hp, cp_hash, 32); hp += 32;
		memcpy(hm_in + hp, nonce_caller, 32); hp += 32;
		memcpy(hm_in + hp, nonce_tpm, nonce_tpm_len); hp += nonce_tpm_len;
		hm_in[hp++] = attrs;
		atrium_fde_hmac_sha256(hmac_key, key_len, hm_in, hp, cmd_hmac);

		uint8_t area[128];
		struct tpm_wr a, w;
		wr_init(&a, area, sizeof(area));
		wr_u32(&a, sess_handle);
		wr_tpm2b(&a, nonce_caller, 32);
		wr_u8(&a, attrs);
		wr_tpm2b(&a, cmd_hmac, 32);

		wr_init(&w, cmd, sizeof(cmd));
		wr_u16(&w, TPM_ST_SESSIONS);
		wr_u32(&w, 0);
		wr_u32(&w, TPM_CC_UNSEAL);
		wr_u32(&w, sealed_handle);
		wr_u32(&w, (uint32_t)a.len);
		wr_bytes(&w, area, a.len);
		finalize_cmd_len(cmd, w.len);

		rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len,
		    0, 1, out_tpm_rc, dummy_h, &params, &params_len,
		    &auth_rsp, &auth_rsp_len);
		if (rc != 0)
			goto cleanup;

		/* Verify response HMAC before decrypting sensitive payload. */
		struct tpm_rd ar;
		uint16_t nt_new_len = 0, r_hmac_len = 0;
		rd_init(&ar, auth_rsp, auth_rsp_len);
		const uint8_t *nt_new = rd_tpm2b(&ar, sizeof(nonce_tpm), &nt_new_len);
		uint8_t rattrs = rd_u8(&ar);
		const uint8_t *r_hmac = rd_tpm2b(&ar, 32, &r_hmac_len);
		if (ar.err || nt_new_len == 0 || r_hmac_len != 32U) {
			rc = EIO;
			goto cleanup;
		}

		uint8_t rp_in[8 + 128], rp_hash[32], exp_hmac[32];
		if (params_len > 128U) {
			rc = EIO;
			goto cleanup;
		}
		memset(rp_in, 0, 4); /* responseCode == 0 */
		rp_in[4] = (uint8_t)(TPM_CC_UNSEAL >> 24);
		rp_in[5] = (uint8_t)(TPM_CC_UNSEAL >> 16);
		rp_in[6] = (uint8_t)(TPM_CC_UNSEAL >> 8);
		rp_in[7] = (uint8_t)TPM_CC_UNSEAL;
		memcpy(rp_in + 8, params, params_len);
		atrium_fde_sha256(rp_in, 8U + params_len, rp_hash);

		hp = 0;
		memcpy(hm_in + hp, rp_hash, 32); hp += 32;
		memcpy(hm_in + hp, nt_new, nt_new_len); hp += nt_new_len;
		memcpy(hm_in + hp, nonce_caller, 32); hp += 32;
		hm_in[hp++] = rattrs;
		atrium_fde_hmac_sha256(hmac_key, key_len, hm_in, hp, exp_hmac);
		if (!atrium_fde_ct_eq(exp_hmac, r_hmac, 32)) {
			rc = EAUTH;
			goto cleanup;
		}

		if (params_len < 4U) {
			rc = EIO;
			goto cleanup;
		}
		uint16_t dlen = be16(params);
		if (dlen != 32U || (size_t)dlen + 2U != params_len) {
			rc = EIO;
			goto cleanup;
		}

		uint8_t cfb_iv_key[32], pt[32];
		tpm_kdfa_sha256(cfb_key, key_len, "CFB\0", 4, nt_new, nt_new_len,
		    nonce_caller, 32, cfb_iv_key, 32);
		memcpy(pt, params + 2, 32);
		aes128_cfb_decrypt(cfb_iv_key, cfb_iv_key + 16, pt, 32);
		memcpy(out_mk, pt, 32);

		atrium_fde_bzero(cfb_iv_key, sizeof(cfb_iv_key));
		atrium_fde_bzero(pt, sizeof(pt));
		atrium_fde_bzero(hm_in, sizeof(hm_in));
		atrium_fde_bzero(exp_hmac, sizeof(exp_hmac));
		rc = 0;
	}

cleanup:
	tpm_flush(ops, sealed_handle);
	tpm_flush(ops, sess_handle);
	tpm_flush(ops, boot_key_handle);
	tpm_flush(ops, srk_handle);

	atrium_fde_bzero(cmd, sizeof(cmd));
	atrium_fde_bzero(rsp, sizeof(rsp));
	atrium_fde_bzero(eph_sk, sizeof(eph_sk));
	atrium_fde_bzero(z, sizeof(z));
	atrium_fde_bzero(salt, sizeof(salt));
	atrium_fde_bzero(sess_key, sizeof(sess_key));
	atrium_fde_bzero(hmac_key, sizeof(hmac_key));
	atrium_fde_bzero(cfb_key, sizeof(cfb_key));
	atrium_fde_bzero(pin_trimmed, sizeof(pin_trimmed));
	return (rc);
}

int
atrium_fde_tpm_nv_read_u64(const struct atrium_fde_tpm_ops *ops,
    uint32_t nv_index, uint64_t *out_val, uint32_t *out_tpm_rc)
{
	uint8_t cmd[256], rsp[TPM_BUF_MAX], nv_name[68];
	uint32_t rsp_len = 0, dummy_h[4];
	const uint8_t *params = NULL;
	size_t params_len = 0, nv_name_len = 0;
	struct tpm_wr w;

	if (ops == NULL || ops->submit == NULL || out_val == NULL)
		return (EINVAL);
	if (out_tpm_rc != NULL)
		*out_tpm_rc = 0;

	/* First read NV public name cleanly via TPM2_NV_ReadPublic. */
	wr_init(&w, cmd, sizeof(cmd));
	wr_u16(&w, TPM_ST_NO_SESSIONS);
	wr_u32(&w, 14U);
	wr_u32(&w, TPM_CC_NV_READ_PUBLIC);
	wr_u32(&w, nv_index);

	int rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len, 0, 0,
	    out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
	if (rc != 0)
		return (rc);

	struct tpm_rd r;
	uint16_t pub_sz = 0, nm_sz = 0;
	rd_init(&r, params, params_len);
	(void)rd_tpm2b(&r, 256, &pub_sz);
	const uint8_t *nm = rd_tpm2b(&r, sizeof(nv_name), &nm_sz);
	if (r.err || nm_sz == 0)
		return (EIO);
	memcpy(nv_name, nm, nm_sz);
	nv_name_len = nm_sz;
	(void)nv_name_len;

	/* Now TPM2_NV_Read(authHandle=nv_index, nvIndex=nv_index, 8 bytes @ 0). */
	wr_init(&w, cmd, sizeof(cmd));
	wr_u16(&w, TPM_ST_SESSIONS);
	wr_u32(&w, 0);
	wr_u32(&w, TPM_CC_NV_READ);
	wr_u32(&w, nv_index);
	wr_u32(&w, nv_index);
	wr_pw_auth_area(&w);
	wr_u16(&w, 8U);
	wr_u16(&w, 0U);
	finalize_cmd_len(cmd, w.len);

	rc = tpm_submit_and_check(ops, cmd, w.len, rsp, &rsp_len, 0, 1,
	    out_tpm_rc, dummy_h, &params, &params_len, NULL, NULL);
	if (rc != 0)
		return (rc);

	uint16_t dlen = 0;
	rd_init(&r, params, params_len);
	const uint8_t *valp = rd_tpm2b(&r, 64, &dlen);
	if (r.err || dlen != 8U)
		return (EIO);
	*out_val = be64(valp);
	return (0);
}
