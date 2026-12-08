/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Clean XChaCha20-Poly1305 AEAD implementation for standalone loader FDE.
 */

#ifdef _STANDALONE
#include <stand.h>
#else
#include <errno.h>
#include <string.h>
#endif

#include "atrium_xchacha.h"

#ifdef __APPLE__
static void
xchacha_bzero(void *p, size_t n)
{
	volatile uint8_t *vp = (volatile uint8_t *)p;
	while (n-- > 0)
		*vp++ = 0;
}
#else
#define	xchacha_bzero(p, n)	explicit_bzero((p), (n))
#endif

static inline uint32_t
rd32_le(const uint8_t *p)
{
	return ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
}

static inline void
wr32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static inline void
wr64_le(uint8_t *p, uint64_t v)
{
	wr32_le(p, (uint32_t)v);
	wr32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t
rotl32(uint32_t x, unsigned n)
{
	return ((x << n) | (x >> (32U - n)));
}

#define QR(a, b, c, d) do {		\
	a += b; d = rotl32(d ^ a, 16);	\
	c += d; b = rotl32(b ^ c, 12);	\
	a += b; d = rotl32(d ^ a, 8);	\
	c += d; b = rotl32(b ^ c, 7);	\
} while (0)

static void
chacha20_core(uint32_t out[16], const uint32_t st[16], int add_back)
{
	uint32_t x[16];

	for (size_t i = 0; i < 16; i++)
		x[i] = st[i];
	for (int r = 0; r < 10; r++) {
		QR(x[0], x[4], x[ 8], x[12]);
		QR(x[1], x[5], x[ 9], x[13]);
		QR(x[2], x[6], x[10], x[14]);
		QR(x[3], x[7], x[11], x[15]);
		QR(x[0], x[5], x[10], x[15]);
		QR(x[1], x[6], x[11], x[12]);
		QR(x[2], x[7], x[ 8], x[13]);
		QR(x[3], x[4], x[ 9], x[14]);
	}
	if (add_back) {
		for (size_t i = 0; i < 16; i++)
			out[i] = x[i] + st[i];
	} else {
		for (size_t i = 0; i < 16; i++)
			out[i] = x[i];
	}
	xchacha_bzero(x, sizeof(x));
}

static void
chacha_init_state(uint32_t st[16], const uint8_t key[32], uint32_t ctr,
    const uint8_t nonce12[12])
{
	st[0] = 0x61707865U;
	st[1] = 0x3320646eU;
	st[2] = 0x79622d32U;
	st[3] = 0x6b206574U;
	for (size_t i = 0; i < 8; i++)
		st[4 + i] = rd32_le(key + i * 4);
	st[12] = ctr;
	st[13] = rd32_le(nonce12 + 0);
	st[14] = rd32_le(nonce12 + 4);
	st[15] = rd32_le(nonce12 + 8);
}

void
atrium_hchacha20(const uint8_t key[32], const uint8_t nonce16[16],
    uint8_t out_subkey[32])
{
	uint32_t st[16], out[16];

	st[0] = 0x61707865U;
	st[1] = 0x3320646eU;
	st[2] = 0x79622d32U;
	st[3] = 0x6b206574U;
	for (size_t i = 0; i < 8; i++)
		st[4 + i] = rd32_le(key + i * 4);
	for (size_t i = 0; i < 4; i++)
		st[12 + i] = rd32_le(nonce16 + i * 4);

	chacha20_core(out, st, 0);
	for (size_t i = 0; i < 4; i++) {
		wr32_le(out_subkey + i * 4, out[i]);
		wr32_le(out_subkey + 16 + i * 4, out[12 + i]);
	}
	xchacha_bzero(st, sizeof(st));
	xchacha_bzero(out, sizeof(out));
}

static void
chacha20_xor(const uint8_t key[32], const uint8_t nonce12[12], uint32_t ctr,
    const uint8_t *in, uint8_t *out, size_t len)
{
	uint32_t st[16], ks[16];
	uint8_t block[64];

	chacha_init_state(st, key, ctr, nonce12);
	while (len > 0) {
		chacha20_core(ks, st, 1);
		for (size_t i = 0; i < 16; i++)
			wr32_le(block + i * 4, ks[i]);
		size_t n = (len > 64U) ? 64U : len;
		for (size_t i = 0; i < n; i++)
			out[i] = in[i] ^ block[i];
		in += n;
		out += n;
		len -= n;
		st[12]++;
	}
	xchacha_bzero(st, sizeof(st));
	xchacha_bzero(ks, sizeof(ks));
	xchacha_bzero(block, sizeof(block));
}

/* Poly1305 (RFC 8439, 26-bit radix limbs with uint64 products). */
struct poly1305_ctx {
	uint32_t r[5];
	uint32_t h[5];
	uint32_t pad[4];
	uint8_t  buf[16];
	size_t   left;
};

static void
poly_init(struct poly1305_ctx *st, const uint8_t key[32])
{
	st->r[0] = (rd32_le(key +  0))       & 0x3ffffffU;
	st->r[1] = (rd32_le(key +  3) >>  2) & 0x3ffff03U;
	st->r[2] = (rd32_le(key +  6) >>  4) & 0x3ffc0ffU;
	st->r[3] = (rd32_le(key +  9) >>  6) & 0x3f03fffU;
	st->r[4] = (rd32_le(key + 12) >>  8) & 0x00fffffU;

	for (size_t i = 0; i < 5; i++)
		st->h[i] = 0;
	for (size_t i = 0; i < 4; i++)
		st->pad[i] = rd32_le(key + 16 + i * 4);
	st->left = 0;
}

static void
poly_blocks(struct poly1305_ctx *st, const uint8_t *m, size_t bytes,
    uint32_t hibit)
{
	const uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2];
	const uint32_t r3 = st->r[3], r4 = st->r[4];
	const uint32_t s1 = r1 * 5U, s2 = r2 * 5U, s3 = r3 * 5U, s4 = r4 * 5U;
	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2];
	uint32_t h3 = st->h[3], h4 = st->h[4];

	while (bytes >= 16U) {
		h0 += (rd32_le(m +  0))       & 0x3ffffffU;
		h1 += (rd32_le(m +  3) >>  2) & 0x3ffffffU;
		h2 += (rd32_le(m +  6) >>  4) & 0x3ffffffU;
		h3 += (rd32_le(m +  9) >>  6) & 0x3ffffffU;
		h4 += (rd32_le(m + 12) >>  8) | hibit;

		uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 +
		    (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
		uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 +
		    (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
		uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 +
		    (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
		uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 +
		    (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
		uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 +
		    (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

		uint32_t c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffU; d1 += c;
		c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffU; d2 += c;
		c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffU; d3 += c;
		c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffU; d4 += c;
		c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffU;
		h0 += c * 5U;
		c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;

		m += 16U;
		bytes -= 16U;
	}
	st->h[0] = h0; st->h[1] = h1; st->h[2] = h2;
	st->h[3] = h3; st->h[4] = h4;
}

static void
poly_update(struct poly1305_ctx *st, const uint8_t *m, size_t bytes)
{
	if (st->left > 0) {
		size_t want = 16U - st->left;
		if (want > bytes)
			want = bytes;
		memcpy(st->buf + st->left, m, want);
		bytes -= want;
		m += want;
		st->left += want;
		if (st->left < 16U)
			return;
		poly_blocks(st, st->buf, 16U, 1U << 24);
		st->left = 0;
	}
	if (bytes >= 16U) {
		size_t want = bytes & ~(size_t)15U;
		poly_blocks(st, m, want, 1U << 24);
		m += want;
		bytes -= want;
	}
	if (bytes > 0) {
		memcpy(st->buf, m, bytes);
		st->left = bytes;
	}
}

static void
poly_final(struct poly1305_ctx *st, uint8_t mac[16])
{
	if (st->left > 0) {
		size_t i = st->left;
		st->buf[i++] = 1U;
		while (i < 16U)
			st->buf[i++] = 0U;
		poly_blocks(st, st->buf, 16U, 0U);
	}

	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2];
	uint32_t h3 = st->h[3], h4 = st->h[4];
	uint32_t c;

	c = h1 >> 26; h1 &= 0x3ffffffU; h2 += c;
	c = h2 >> 26; h2 &= 0x3ffffffU; h3 += c;
	c = h3 >> 26; h3 &= 0x3ffffffU; h4 += c;
	c = h4 >> 26; h4 &= 0x3ffffffU; h0 += c * 5U;
	c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;

	uint32_t g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x3ffffffU;
	uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffU;
	uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffU;
	uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffU;
	uint32_t g4 = h4 + c - (1U << 26);

	uint32_t mask = (g4 >> 31) - 1U;
	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0;
	h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2;
	h3 = (h3 & mask) | g3;
	h4 = (h4 & mask) | g4;

	h0 = (h0 | (h1 << 26)) & 0xffffffffU;
	h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffU;
	h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffU;
	h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffU;

	uint64_t f = (uint64_t)h0 + st->pad[0]; h0 = (uint32_t)f;
	f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
	f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
	f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

	wr32_le(mac +  0, h0);
	wr32_le(mac +  4, h1);
	wr32_le(mac +  8, h2);
	wr32_le(mac + 12, h3);

	xchacha_bzero(st, sizeof(*st));
}

static void
aead_compute_tag(const uint8_t subkey[32], const uint8_t nonce12[12],
    const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t len,
    uint8_t tag[16])
{
	static const uint8_t zeros[16] = { 0 };
	struct poly1305_ctx pctx;
	uint8_t otk_blk[64], lens[16];

	memset(otk_blk, 0, sizeof(otk_blk));
	chacha20_xor(subkey, nonce12, 0U, otk_blk, otk_blk, 32U);
	poly_init(&pctx, otk_blk);
	if (aad_len > 0) {
		poly_update(&pctx, aad, aad_len);
		if (aad_len % 16U != 0)
			poly_update(&pctx, zeros, 16U - (aad_len % 16U));
	}
	if (len > 0) {
		poly_update(&pctx, ct, len);
		if (len % 16U != 0)
			poly_update(&pctx, zeros, 16U - (len % 16U));
	}
	wr64_le(lens + 0, (uint64_t)aad_len);
	wr64_le(lens + 8, (uint64_t)len);
	poly_update(&pctx, lens, 16);
	poly_final(&pctx, tag);

	xchacha_bzero(otk_blk, sizeof(otk_blk));
}

int
atrium_xchacha20poly1305_encrypt(const uint8_t key[32],
    const uint8_t nonce24[24], const uint8_t *aad, size_t aad_len,
    const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16])
{
	uint8_t subkey[32], nonce12[12];

	if (key == NULL || nonce24 == NULL || tag == NULL)
		return (EINVAL);
	if ((len > 0 && (pt == NULL || ct == NULL)) ||
	    (aad_len > 0 && aad == NULL))
		return (EINVAL);

	atrium_hchacha20(key, nonce24, subkey);
	memset(nonce12, 0, 4);
	memcpy(nonce12 + 4, nonce24 + 16, 8);
	chacha20_xor(subkey, nonce12, 1U, pt, ct, len);
	aead_compute_tag(subkey, nonce12, aad, aad_len, ct, len, tag);

	xchacha_bzero(subkey, sizeof(subkey));
	return (0);
}

int
atrium_xchacha20poly1305_decrypt(const uint8_t key[32],
    const uint8_t nonce24[24], const uint8_t *aad, size_t aad_len,
    const uint8_t *ct, size_t len, const uint8_t tag[16], uint8_t *pt)
{
	uint8_t subkey[32], nonce12[12], expected[16];
	uint8_t diff = 0;

	if (key == NULL || nonce24 == NULL || tag == NULL)
		return (EINVAL);
	if ((len > 0 && (pt == NULL || ct == NULL)) ||
	    (aad_len > 0 && aad == NULL))
		return (EINVAL);

	atrium_hchacha20(key, nonce24, subkey);
	memset(nonce12, 0, 4);
	memcpy(nonce12 + 4, nonce24 + 16, 8);
	aead_compute_tag(subkey, nonce12, aad, aad_len, ct, len, expected);

	for (size_t i = 0; i < 16U; i++)
		diff |= expected[i] ^ tag[i];
	xchacha_bzero(expected, sizeof(expected));
	if (diff != 0) {
		if (len > 0)
			xchacha_bzero(pt, len);
		xchacha_bzero(subkey, sizeof(subkey));
		return (EAUTH);
	}

	chacha20_xor(subkey, nonce12, 1U, ct, pt, len);
	xchacha_bzero(subkey, sizeof(subkey));
	return (0);
}
