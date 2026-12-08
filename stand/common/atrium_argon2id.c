/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Clean RFC 9106 Argon2id + RFC 7693 BLAKE2b implementation.
 */

#ifdef _STANDALONE
#include <stand.h>
#else
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#endif

#include "atrium_argon2id.h"

#ifdef __APPLE__
static void
argon_bzero(void *p, size_t n)
{
	volatile uint8_t *vp = (volatile uint8_t *)p;
	while (n-- > 0)
		*vp++ = 0;
}
#else
#define	argon_bzero(p, n)	explicit_bzero((p), (n))
#endif

static inline uint32_t
load32_le(const uint8_t *p)
{
	return ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
}

static inline void
store32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v);
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static inline uint64_t
load64_le(const uint8_t *p)
{
	return ((uint64_t)load32_le(p) | ((uint64_t)load32_le(p + 4) << 32));
}

static inline void
store64_le(uint8_t *p, uint64_t v)
{
	store32_le(p, (uint32_t)v);
	store32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint64_t
rotr64(uint64_t x, unsigned n)
{
	return ((x >> n) | (x << (64U - n)));
}

/* ── RFC 7693 BLAKE2b ─────────────────────────────────────────────── */

struct b2b_state {
	uint64_t h[8];
	uint64_t t[2];
	uint64_t f[2];
	uint8_t  buf[128];
	size_t   buflen;
	size_t   outlen;
};

static const uint64_t b2b_iv[8] = {
	0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
	0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
	0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
	0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t b2b_sigma[12][16] = {
	{  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
	{ 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
	{ 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
	{  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
	{  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
	{  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
	{ 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
	{ 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
	{  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
	{ 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 },
	{  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
	{ 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 }
};

#define B2B_G(v, a, b, c, d, x, y) do {		\
	v[a] = v[a] + v[b] + (x);		\
	v[d] = rotr64(v[d] ^ v[a], 32);		\
	v[c] = v[c] + v[d];			\
	v[b] = rotr64(v[b] ^ v[c], 24);		\
	v[a] = v[a] + v[b] + (y);		\
	v[d] = rotr64(v[d] ^ v[a], 16);		\
	v[c] = v[c] + v[d];			\
	v[b] = rotr64(v[b] ^ v[c], 63);		\
} while (0)

static void
b2b_compress(struct b2b_state *S, const uint8_t block[128])
{
	uint64_t m[16], v[16];

	for (size_t i = 0; i < 16; i++)
		m[i] = load64_le(block + i * 8);
	for (size_t i = 0; i < 8; i++) {
		v[i] = S->h[i];
		v[i + 8] = b2b_iv[i];
	}
	v[12] ^= S->t[0];
	v[13] ^= S->t[1];
	v[14] ^= S->f[0];
	v[15] ^= S->f[1];

	for (size_t r = 0; r < 12; r++) {
		const uint8_t *s = b2b_sigma[r];
		B2B_G(v, 0, 4,  8, 12, m[s[0]],  m[s[1]]);
		B2B_G(v, 1, 5,  9, 13, m[s[2]],  m[s[3]]);
		B2B_G(v, 2, 6, 10, 14, m[s[4]],  m[s[5]]);
		B2B_G(v, 3, 7, 11, 15, m[s[6]],  m[s[7]]);
		B2B_G(v, 0, 5, 10, 15, m[s[8]],  m[s[9]]);
		B2B_G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
		B2B_G(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
		B2B_G(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
	}
	for (size_t i = 0; i < 8; i++)
		S->h[i] ^= v[i] ^ v[i + 8];

	argon_bzero(m, sizeof(m));
	argon_bzero(v, sizeof(v));
}

static void
b2b_init(struct b2b_state *S, size_t outlen)
{
	memset(S, 0, sizeof(*S));
	for (size_t i = 0; i < 8; i++)
		S->h[i] = b2b_iv[i];
	S->h[0] ^= 0x01010000ULL ^ (uint64_t)outlen;
	S->outlen = outlen;
}

static void
b2b_update(struct b2b_state *S, const void *in, size_t inlen)
{
	const uint8_t *p = (const uint8_t *)in;

	while (inlen > 0) {
		size_t left = S->buflen;
		size_t fill = 128U - left;

		if (inlen > fill) {
			memcpy(S->buf + left, p, fill);
			S->t[0] += 128;
			if (S->t[0] < 128)
				S->t[1]++;
			b2b_compress(S, S->buf);
			S->buflen = 0;
			p += fill;
			inlen -= fill;
		} else {
			memcpy(S->buf + left, p, inlen);
			S->buflen += inlen;
			break;
		}
	}
}

static void
b2b_update_u32(struct b2b_state *S, uint32_t v)
{
	uint8_t b[4];
	store32_le(b, v);
	b2b_update(S, b, 4);
}

static void
b2b_final(struct b2b_state *S, uint8_t *out)
{
	uint8_t full[64];

	S->t[0] += S->buflen;
	if (S->t[0] < S->buflen)
		S->t[1]++;
	while (S->buflen < 128)
		S->buf[S->buflen++] = 0;
	S->f[0] = ~0ULL;
	b2b_compress(S, S->buf);

	for (size_t i = 0; i < 8; i++)
		store64_le(full + i * 8, S->h[i]);
	memcpy(out, full, S->outlen);
	argon_bzero(full, sizeof(full));
	argon_bzero(S, sizeof(*S));
}

static void
blake2b_long(uint8_t *out, size_t outlen, const void *in, size_t inlen)
{
	struct b2b_state S;
	uint8_t outlen_le[4];

	store32_le(outlen_le, (uint32_t)outlen);
	if (outlen <= 64U) {
		b2b_init(&S, outlen);
		b2b_update(&S, outlen_le, 4);
		b2b_update(&S, in, inlen);
		b2b_final(&S, out);
		return;
	}

	uint8_t in_buf[64], out_buf[64];
	b2b_init(&S, 64);
	b2b_update(&S, outlen_le, 4);
	b2b_update(&S, in, inlen);
	b2b_final(&S, in_buf);

	memcpy(out, in_buf, 32);
	out += 32;
	size_t rem = outlen - 32U;

	while (rem > 64U) {
		b2b_init(&S, 64);
		b2b_update(&S, in_buf, 64);
		b2b_final(&S, out_buf);
		memcpy(in_buf, out_buf, 64);
		memcpy(out, out_buf, 32);
		out += 32;
		rem -= 32U;
	}
	b2b_init(&S, rem);
	b2b_update(&S, in_buf, 64);
	b2b_final(&S, out);

	argon_bzero(in_buf, sizeof(in_buf));
	argon_bzero(out_buf, sizeof(out_buf));
}

/* ── RFC 9106 Argon2id ────────────────────────────────────────────── */

struct argon_block {
	uint64_t v[128];
};

static inline uint64_t
fblamka(uint64_t x, uint64_t y)
{
	uint64_t m = 0xFFFFFFFFULL;
	uint64_t xy = (x & m) * (y & m);
	return (x + y + 2ULL * xy);
}

#define ARGON_G(a, b, c, d) do {		\
	(a) = fblamka((a), (b));		\
	(d) = rotr64((d) ^ (a), 32);		\
	(c) = fblamka((c), (d));		\
	(b) = rotr64((b) ^ (c), 24);		\
	(a) = fblamka((a), (b));		\
	(d) = rotr64((d) ^ (a), 16);		\
	(c) = fblamka((c), (d));		\
	(b) = rotr64((b) ^ (c), 63);		\
} while (0)

#define BLAKE2_ROUND_NOMSG(v0, v1, v2, v3, v4, v5, v6, v7, \
    v8, v9, v10, v11, v12, v13, v14, v15) do {		\
	ARGON_G(v0, v4,  v8, v12);			\
	ARGON_G(v1, v5,  v9, v13);			\
	ARGON_G(v2, v6, v10, v14);			\
	ARGON_G(v3, v7, v11, v15);			\
	ARGON_G(v0, v5, v10, v15);			\
	ARGON_G(v1, v6, v11, v12);			\
	ARGON_G(v2, v7,  v8, v13);			\
	ARGON_G(v3, v4,  v9, v14);			\
} while (0)

static void
fill_block(const struct argon_block *prev, const struct argon_block *ref,
    struct argon_block *next, int with_xor)
{
	struct argon_block blockR, block_tmp;

	for (size_t i = 0; i < 128; i++)
		blockR.v[i] = ref->v[i] ^ prev->v[i];
	block_tmp = blockR;
	if (with_xor) {
		for (size_t i = 0; i < 128; i++)
			block_tmp.v[i] ^= next->v[i];
	}

	/* Apply Blake2 to rows (0..7) */
	for (size_t i = 0; i < 8; i++) {
		size_t b = 16U * i;
		BLAKE2_ROUND_NOMSG(
		    blockR.v[b +  0], blockR.v[b +  1], blockR.v[b +  2], blockR.v[b +  3],
		    blockR.v[b +  4], blockR.v[b +  5], blockR.v[b +  6], blockR.v[b +  7],
		    blockR.v[b +  8], blockR.v[b +  9], blockR.v[b + 10], blockR.v[b + 11],
		    blockR.v[b + 12], blockR.v[b + 13], blockR.v[b + 14], blockR.v[b + 15]);
	}
	/* Apply Blake2 to columns (0..7) */
	for (size_t i = 0; i < 8; i++) {
		size_t c = 2U * i;
		BLAKE2_ROUND_NOMSG(
		    blockR.v[c +   0], blockR.v[c +   1], blockR.v[c +  16], blockR.v[c +  17],
		    blockR.v[c +  32], blockR.v[c +  33], blockR.v[c +  48], blockR.v[c +  49],
		    blockR.v[c +  64], blockR.v[c +  65], blockR.v[c +  80], blockR.v[c +  81],
		    blockR.v[c +  96], blockR.v[c +  97], blockR.v[c + 112], blockR.v[c + 113]);
	}

	for (size_t i = 0; i < 128; i++)
		next->v[i] = block_tmp.v[i] ^ blockR.v[i];

	argon_bzero(&blockR, sizeof(blockR));
	argon_bzero(&block_tmp, sizeof(block_tmp));
}

static void
next_addresses(struct argon_block *addr_block, struct argon_block *input_block,
    const struct argon_block *zero_block)
{
	struct argon_block tmp;

	input_block->v[6]++;
	fill_block(zero_block, input_block, &tmp, 0);
	fill_block(zero_block, &tmp, addr_block, 0);
	argon_bzero(&tmp, sizeof(tmp));
}

static uint32_t
index_alpha(uint32_t pass, uint32_t slice, uint32_t index, uint32_t lane_length,
    uint32_t segment_length, uint32_t pseudo_rand, int same_lane)
{
	uint32_t ref_area_size;
	uint64_t rel_pos, start_pos;

	if (pass == 0) {
		if (slice == 0) {
			ref_area_size = index - 1U;
		} else if (same_lane) {
			ref_area_size = slice * segment_length + index - 1U;
		} else {
			ref_area_size = slice * segment_length -
			    ((index == 0) ? 1U : 0U);
		}
	} else {
		if (same_lane) {
			ref_area_size = lane_length - segment_length + index - 1U;
		} else {
			ref_area_size = lane_length - segment_length -
			    ((index == 0) ? 1U : 0U);
		}
	}

	rel_pos = pseudo_rand;
	rel_pos = (rel_pos * rel_pos) >> 32;
	rel_pos = ref_area_size - 1U - (((uint64_t)ref_area_size * rel_pos) >> 32);

	start_pos = 0;
	if (pass != 0)
		start_pos = (slice == 3U) ? 0U : ((uint64_t)(slice + 1U) * segment_length);

	return ((uint32_t)((start_pos + rel_pos) % lane_length));
}

static void
load_block_le(struct argon_block *b, const uint8_t bytes[1024])
{
	for (size_t i = 0; i < 128; i++)
		b->v[i] = load64_le(bytes + i * 8);
}

static void
store_block_le(uint8_t bytes[1024], const struct argon_block *b)
{
	for (size_t i = 0; i < 128; i++)
		store64_le(bytes + i * 8, b->v[i]);
}

static atrium_argon2_alloc_fn argon2_alloc_fn = NULL;
static atrium_argon2_free_fn argon2_free_fn = NULL;

void
atrium_argon2_set_allocator(atrium_argon2_alloc_fn alloc_fn,
    atrium_argon2_free_fn free_fn)
{
	if (alloc_fn != NULL && free_fn != NULL) {
		argon2_alloc_fn = alloc_fn;
		argon2_free_fn = free_fn;
	} else {
		argon2_alloc_fn = NULL;
		argon2_free_fn = NULL;
	}
}

int
atrium_argon2id_raw(const uint8_t *pwd, size_t pwd_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t t_cost, uint32_t m_cost_kib, uint32_t parallelism,
    uint8_t *out, size_t out_len)
{
	struct b2b_state S;
	struct argon_block *mem = NULL;
	struct argon_block zero_block, input_block, addr_block;
	uint8_t h0[64], seed_buf[72], blk_bytes[1024];
	int used_custom = 0;

	if (out == NULL || out_len < 4U || out_len > 64U)
		return (EINVAL);
	if (pwd_len > 256U || (pwd_len > 0 && pwd == NULL))
		return (EINVAL);
	if (salt_len < 8U || salt_len > 64U || salt == NULL)
		return (EINVAL);
	if (parallelism < 1U || parallelism > 16U || t_cost < 1U || t_cost > 64U)
		return (EINVAL);
	if (m_cost_kib < 8U * parallelism || m_cost_kib > ATRIUM_ARGON2_MAX_MEM_KIB)
		return (EINVAL);

	uint32_t mem_blocks = m_cost_kib;
	uint32_t segment_length = mem_blocks / (parallelism * 4U);
	if (segment_length == 0)
		return (EINVAL);
	uint32_t lane_length = segment_length * 4U;
	uint32_t total_blocks = lane_length * parallelism;
	size_t mem_bytes = (size_t)total_blocks * sizeof(*mem);
	if (total_blocks == 0 || mem_bytes / sizeof(*mem) != total_blocks)
		return (EINVAL);

	if (argon2_alloc_fn != NULL && argon2_free_fn != NULL) {
		mem = argon2_alloc_fn(mem_bytes);
		used_custom = 1;
	} else {
		mem = calloc(total_blocks, sizeof(*mem));
	}
	if (mem == NULL)
		return (ENOMEM);

	/* H0 */
	b2b_init(&S, 64);
	b2b_update_u32(&S, parallelism);
	b2b_update_u32(&S, (uint32_t)out_len);
	b2b_update_u32(&S, m_cost_kib);
	b2b_update_u32(&S, t_cost);
	b2b_update_u32(&S, 0x13U);	/* version 1.3 */
	b2b_update_u32(&S, 2U);		/* Argon2id */
	b2b_update_u32(&S, (uint32_t)pwd_len);
	if (pwd_len > 0)
		b2b_update(&S, pwd, pwd_len);
	b2b_update_u32(&S, (uint32_t)salt_len);
	b2b_update(&S, salt, salt_len);
	b2b_update_u32(&S, 0U);		/* secret */
	b2b_update_u32(&S, 0U);		/* associated data */
	b2b_final(&S, h0);

	memcpy(seed_buf, h0, 64);
	for (uint32_t lane = 0; lane < parallelism; lane++) {
		store32_le(seed_buf + 64, 0U);
		store32_le(seed_buf + 68, lane);
		blake2b_long(blk_bytes, 1024, seed_buf, 72);
		load_block_le(&mem[lane * lane_length + 0U], blk_bytes);

		store32_le(seed_buf + 64, 1U);
		store32_le(seed_buf + 68, lane);
		blake2b_long(blk_bytes, 1024, seed_buf, 72);
		load_block_le(&mem[lane * lane_length + 1U], blk_bytes);
	}

	memset(&zero_block, 0, sizeof(zero_block));
	for (uint32_t r = 0; r < t_cost; r++) {
		for (uint32_t s = 0; s < 4U; s++) {
			for (uint32_t lane = 0; lane < parallelism; lane++) {
				int data_indep = (r == 0 && s < 2U);
				uint32_t start_idx = (r == 0 && s == 0) ? 2U : 0U;

				if (data_indep) {
					memset(&input_block, 0, sizeof(input_block));
					input_block.v[0] = r;
					input_block.v[1] = lane;
					input_block.v[2] = s;
					input_block.v[3] = total_blocks;
					input_block.v[4] = t_cost;
					input_block.v[5] = 2U; /* Argon2id */
					if (start_idx == 2U)
						next_addresses(&addr_block, &input_block, &zero_block);
				}

				uint32_t cur_offset = lane * lane_length + s * segment_length + start_idx;
				uint32_t prev_offset = (cur_offset % lane_length == 0)
				    ? (cur_offset + lane_length - 1U)
				    : (cur_offset - 1U);

				for (uint32_t i = start_idx; i < segment_length; i++) {
					uint64_t prand;
					if (data_indep) {
						if (i % 128U == 0)
							next_addresses(&addr_block, &input_block, &zero_block);
						prand = addr_block.v[i % 128U];
					} else {
						prand = mem[prev_offset].v[0];
					}

					uint32_t j1 = (uint32_t)(prand & 0xFFFFFFFFULL);
					uint32_t j2 = (uint32_t)(prand >> 32);
					uint32_t ref_lane = j2 % parallelism;
					if (r == 0 && s == 0)
						ref_lane = lane;

					uint32_t ref_idx = index_alpha(r, s, i, lane_length,
					    segment_length, j1, ref_lane == lane);
					uint32_t ref_off = ref_lane * lane_length + ref_idx;

					fill_block(&mem[prev_offset], &mem[ref_off],
					    &mem[cur_offset], r != 0);

					prev_offset = cur_offset;
					cur_offset++;
					if (cur_offset % lane_length == 0)
						cur_offset = lane * lane_length;
				}
			}
		}
	}

	struct argon_block final_blk = mem[lane_length - 1U];
	for (uint32_t lane = 1; lane < parallelism; lane++) {
		const struct argon_block *last = &mem[lane * lane_length + lane_length - 1U];
		for (size_t k = 0; k < 128; k++)
			final_blk.v[k] ^= last->v[k];
	}
	store_block_le(blk_bytes, &final_blk);
	blake2b_long(out, out_len, blk_bytes, 1024);

	argon_bzero(&final_blk, sizeof(final_blk));
	argon_bzero(&input_block, sizeof(input_block));
	argon_bzero(&addr_block, sizeof(addr_block));
	argon_bzero(h0, sizeof(h0));
	argon_bzero(seed_buf, sizeof(seed_buf));
	argon_bzero(blk_bytes, sizeof(blk_bytes));
	argon_bzero(mem, mem_bytes);
	if (used_custom)
		argon2_free_fn(mem, mem_bytes);
	else
		free(mem);
	return (0);
}

int
atrium_fde_argon2id(const uint8_t *pwd, size_t pwd_len,
    const uint8_t salt[16], uint32_t t_cost, uint32_t m_cost_kib,
    uint32_t lanes, uint8_t out_key[32])
{
	if (lanes != ATRIUM_ARGON2_LANES)
		return (EINVAL);
	if (m_cost_kib < ATRIUM_ARGON2_MIN_MEM_KIB ||
	    m_cost_kib > ATRIUM_ARGON2_MAX_MEM_KIB)
		return (EINVAL);
	if (t_cost < ATRIUM_ARGON2_MIN_TIME || t_cost > ATRIUM_ARGON2_MAX_TIME)
		return (EINVAL);
	if (salt == NULL || out_key == NULL)
		return (EINVAL);

	return (atrium_argon2id_raw(pwd, pwd_len, salt, 16, t_cost, m_cost_kib,
	    lanes, out_key, 32));
}
