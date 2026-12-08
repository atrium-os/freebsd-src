/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Host C ASan+UBSan test suite for stand/common Argon2id, XChaCha20-Poly1305,
 * ATRMFDE1 / ATRMHWM1 parsing & HMAC verification, 6x5 Crockford recovery key
 * codec, and live swtpm salted AES-128-CFB PolicyAuthorize/PolicyAuthValue +
 * NV counter + PCR 11 lockout verification.
 */

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <bearssl.h>

#include "atrium_argon2id.h"
#include "atrium_boot_manifest.h"
#include "atrium_fde.h"
#include "atrium_xchacha.h"

static int tests_run = 0;

static void
wr32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void
wr64_le(uint8_t *p, uint64_t v)
{
	wr32_le(p, (uint32_t)v);
	wr32_le(p + 4, (uint32_t)(v >> 32));
}

static void
wr16_be(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}

static void
wr32_be(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static uint32_t
rd32_be(const uint8_t *p)
{
	return (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	    ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}

static uint16_t
rd16_be(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8 | (uint16_t)p[1]);
}

static int
host_rng(void *ctx, uint8_t *out, size_t len)
{
	static uint64_t ctr = 1;
	(void)ctx;
	for (size_t off = 0; off < len; ) {
		uint8_t in[16], d[32];
		memset(in, 0xa5, sizeof(in));
		wr64_le(in, ctr++);
		atrium_fde_sha256(in, sizeof(in), d);
		size_t take = (len - off > 32U) ? 32U : (len - off);
		memcpy(out + off, d, take);
		off += take;
	}
	return (0);
}

/* ── 1. XChaCha20-Poly1305 draft-irtf-cfrg-xchacha §A.3.1 KAT ─────── */

static void
test_xchacha20poly1305_kat(void)
{
	/* RFC / draft-irtf-cfrg-xchacha Section A.3.1 vector */
	static const uint8_t key[32] = {
		0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,
		0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
		0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,
		0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
	};
	static const uint8_t nonce[24] = {
		0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,
		0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
		0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57
	};
	static const uint8_t aad[12] = {
		0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
	};
	static const char pt_str[] =
	    "Ladies and Gentlemen of the class of '99: If I could offer you only "
	    "one tip for the future, sunscreen would be it.";
	static const uint8_t expected_ct[114] = {
		0xbd,0x6d,0x17,0x9d,0x3e,0x83,0xd4,0x3b,0x95,0x76,0x57,0x94,0x93,0xc0,0xe9,0x39,
		0x57,0x2a,0x17,0x00,0x25,0x2b,0xfa,0xcc,0xbe,0xd2,0x90,0x2c,0x21,0x39,0x6c,0xbb,
		0x73,0x1c,0x7f,0x1b,0x0b,0x4a,0xa6,0x44,0x0b,0xf3,0xa8,0x2f,0x4e,0xda,0x7e,0x39,
		0xae,0x64,0xc6,0x70,0x8c,0x54,0xc2,0x16,0xcb,0x96,0xb7,0x2e,0x12,0x13,0xb4,0x52,
		0x2f,0x8c,0x9b,0xa4,0x0d,0xb5,0xd9,0x45,0xb1,0x1b,0x69,0xb9,0x82,0xc1,0xbb,0x9e,
		0x3f,0x3f,0xac,0x2b,0xc3,0x69,0x48,0x8f,0x76,0xb2,0x38,0x35,0x65,0xd3,0xff,0xf9,
		0x21,0xf9,0x66,0x4c,0x97,0x63,0x7d,0xa9,0x76,0x88,0x12,0xf6,0x15,0xc6,0x8b,0x13,
		0xb5,0x2e
	};
	static const uint8_t expected_tag[16] = {
		0xc0,0x87,0x59,0x24,0xc1,0xc7,0x98,0x79,
		0x47,0xde,0xaf,0xd8,0x78,0x0a,0xcf,0x49
	};

	uint8_t ct[114], dec[114], tag[16], bad_tag[16];
	assert(sizeof(pt_str) - 1 == 114);
	assert(atrium_xchacha20poly1305_encrypt(key, nonce, aad, sizeof(aad),
	    (const uint8_t *)pt_str, 114, ct, tag) == 0);
	assert(memcmp(ct, expected_ct, 114) == 0);
	assert(memcmp(tag, expected_tag, 16) == 0);

	assert(atrium_xchacha20poly1305_decrypt(key, nonce, aad, sizeof(aad),
	    ct, 114, tag, dec) == 0);
	assert(memcmp(dec, pt_str, 114) == 0);

	memcpy(bad_tag, tag, 16);
	bad_tag[7] ^= 0x01;
	memset(dec, 0xaa, sizeof(dec));
	assert(atrium_xchacha20poly1305_decrypt(key, nonce, aad, sizeof(aad),
	    ct, 114, bad_tag, dec) == EAUTH);
	/* Ensure dec was zeroed on auth failure. */
	for (size_t i = 0; i < sizeof(dec); i++)
		assert(dec[i] == 0);

	tests_run++;
}

/* ── 2. Argon2id bounds + determinism ─────────────────────────────── */

static void
test_argon2id(void)
{
	uint8_t out1[32], out2[32], out3[32];
	uint8_t salt[16];
	const uint8_t pw[] = "correct-horse-battery-staple";

	static const uint8_t expected_argon[32] = {
		0xf0,0x4b,0x50,0xca,0xa8,0xe7,0x1b,0x4d,0xe6,0xcb,0x98,0xe9,0x3d,0xa7,0xa9,0x57,
		0xad,0xb2,0xfa,0x0f,0xb0,0x59,0x07,0xdc,0x77,0xed,0x7d,0x7e,0x12,0xd1,0x45,0xf5
	};

	memset(salt, 0x42, sizeof(salt));
	assert(atrium_fde_argon2id(pw, sizeof(pw) - 1, salt, 2, 16384, 1, out1) == 0);
	assert(memcmp(out1, expected_argon, 32) == 0);
	assert(atrium_fde_argon2id(pw, sizeof(pw) - 1, salt, 2, 16384, 1, out2) == 0);
	assert(memcmp(out1, out2, 32) == 0);

	assert(atrium_fde_argon2id((const uint8_t *)"wrong", 5, salt, 2, 16384, 1, out3) == 0);
	assert(memcmp(out1, out3, 32) != 0);

	/* Bounded parameter enforcement */
	assert(atrium_fde_argon2id(pw, sizeof(pw) - 1, salt, 2, 16384, 2, out1) == EINVAL);
	assert(atrium_fde_argon2id(pw, sizeof(pw) - 1, salt, 2, 4096, 1, out1) == EINVAL);
	assert(atrium_fde_argon2id(pw, sizeof(pw) - 1, salt, 2, 524288, 1, out1) == EINVAL);
	assert(atrium_fde_argon2id(pw, sizeof(pw) - 1, salt, 0, 16384, 1, out1) == EINVAL);
	assert(atrium_fde_argon2id(pw, sizeof(pw) - 1, salt, 17, 16384, 1, out1) == EINVAL);

	tests_run++;
}

/* ── 3. ATRMFDE1 / ATRMHWM1 / Recovery 6x5 Crockford ─────────────── */

static void
build_test_hdr_and_hwm(uint8_t hdr_raw[ATRIUM_FDE_HDR_SIZE],
    uint8_t hwm_raw[ATRIUM_FDE_HWM_SIZE], const uint8_t fde_mk[32],
    const uint8_t fde_key_id[16], const char *pw, const uint8_t rec_raw[16])
{
	uint8_t k_hdr[32], chk[32], kek[32], nonce[24];
	static const uint8_t salt[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
	static const uint8_t aad_pfx[] = "atrium-fde-slot/v1";

	atrium_fde_derive_subkeys(fde_mk, fde_key_id, k_hdr, chk);

	memset(hdr_raw, 0, ATRIUM_FDE_HDR_SIZE);
	memcpy(hdr_raw, "ATRMFDE1", 8);
	wr32_le(hdr_raw + 8, 1);
	wr32_le(hdr_raw + 12, ATRIUM_FDE_HDR_ROOT_REQUIRED);
	memcpy(hdr_raw + 16, fde_key_id, 16);
	memcpy(hdr_raw + 32, chk, 32);
	wr32_le(hdr_raw + 64, ATRIUM_FDE_NV_HWM_INDEX);
	hdr_raw[68] = ATRIUM_FDE_SUITE_XAES_256_GCM;
	hdr_raw[136] = 2; /* nvols */
	hdr_raw[137] = 2; /* nslots */

	/* Volume 0: root, Volume 1: data */
	hdr_raw[144] = ATRIUM_FDE_ROLE_ROOT;
	memset(hdr_raw + 144 + 4, 0xaa, 16);
	memset(hdr_raw + 144 + 20, 0xbb, 16);
	hdr_raw[208] = ATRIUM_FDE_ROLE_DATA;
	memset(hdr_raw + 208 + 4, 0xcc, 16);
	memset(hdr_raw + 208 + 20, 0xdd, 16);

	/* Slot 0: passphrase */
	uint8_t *s0 = hdr_raw + 400;
	s0[0] = ATRIUM_FDE_SLOT_PASSPHRASE;
	s0[1] = ATRIUM_FDE_KDF_ARGON2ID;
	wr32_le(s0 + 4, 16384);
	wr32_le(s0 + 8, 1);
	wr32_le(s0 + 12, 1);
	memcpy(s0 + 16, salt, 16);
	assert(atrium_fde_argon2id((const uint8_t *)pw, strlen(pw), salt,
	    1, 16384, 1, kek) == 0);
	memset(nonce, 0x33, 24);
	uint8_t aad[35];
	memcpy(aad, aad_pfx, 18);
	memcpy(aad + 18, fde_key_id, 16);
	aad[34] = ATRIUM_FDE_SLOT_PASSPHRASE;
	memcpy(s0 + 32, nonce, 24);
	assert(atrium_xchacha20poly1305_encrypt(kek, nonce, aad, sizeof(aad),
	    fde_mk, 32, s0 + 32 + 24, s0 + 32 + 56) == 0);

	/* Slot 1: recovery */
	uint8_t *s1 = hdr_raw + 400 + 768;
	s1[0] = ATRIUM_FDE_SLOT_RECOVERY;
	s1[1] = ATRIUM_FDE_KDF_ARGON2ID;
	wr32_le(s1 + 4, 16384);
	wr32_le(s1 + 8, 1);
	wr32_le(s1 + 12, 1);
	memcpy(s1 + 16, salt, 16);
	assert(atrium_fde_argon2id(rec_raw, 16, salt, 1, 16384, 1, kek) == 0);
	memset(nonce, 0x44, 24);
	aad[34] = ATRIUM_FDE_SLOT_RECOVERY;
	memcpy(s1 + 32, nonce, 24);
	assert(atrium_xchacha20poly1305_encrypt(kek, nonce, aad, sizeof(aad),
	    fde_mk, 32, s1 + 32 + 24, s1 + 32 + 56) == 0);

	atrium_fde_hmac_sha256(k_hdr, 32, hdr_raw, 6544, hdr_raw + 6544);

	/* HWM */
	memset(hwm_raw, 0, ATRIUM_FDE_HWM_SIZE);
	memcpy(hwm_raw, "ATRMHWM1", 8);
	wr32_le(hwm_raw + 8, 1);
	memcpy(hwm_raw + 16, fde_key_id, 16);
	wr64_le(hwm_raw + 32, 7);
	wr64_le(hwm_raw + 40, 42);
	wr64_le(hwm_raw + 64, 99);
	uint8_t hwm_msg[17 + 96];
	memcpy(hwm_msg, "atrium-fde-hwm/v1", 17);
	memcpy(hwm_msg + 17, hwm_raw, 96);
	atrium_fde_hmac_sha256(k_hdr, 32, hwm_msg, sizeof(hwm_msg), hwm_raw + 96);
}

static void
test_hdr_hwm_and_recovery(void)
{
	uint8_t hdr_raw[ATRIUM_FDE_HDR_SIZE], hwm_raw[ATRIUM_FDE_HWM_SIZE];
	uint8_t fde_mk[32], fde_key_id[16], rec_raw[16], dec_rec[16], out_mk[32], k_hdr[32];
	struct atrium_fde_hdr hdr;
	struct atrium_fde_hwm hwm;
	char rec_str[40];

	memset(fde_mk, 0x5a, sizeof(fde_mk));
	memset(fde_key_id, 0x71, sizeof(fde_key_id));
	for (size_t i = 0; i < 16; i++)
		rec_raw[i] = (uint8_t)(0x10 + i * 7);

	assert(atrium_fde_encode_recovery_key(rec_raw, rec_str, sizeof(rec_str)) == 0);
	assert(strlen(rec_str) == 35);
	assert(atrium_fde_decode_recovery_key(rec_str, dec_rec) == 0);
	assert(memcmp(rec_raw, dec_rec, 16) == 0);

	/* Single-char typo rejected */
	rec_str[3] = (rec_str[3] == 'A') ? 'B' : 'A';
	assert(atrium_fde_decode_recovery_key(rec_str, dec_rec) == EINVAL);

	build_test_hdr_and_hwm(hdr_raw, hwm_raw, fde_mk, fde_key_id, "unlock-pw", rec_raw);

	assert(atrium_fde_parse_hdr(hdr_raw, 100, &hdr) == EINVAL);
	assert(atrium_fde_parse_hdr(hdr_raw, sizeof(hdr_raw), &hdr) == 0);

	/* Unlock passphrase & recovery */
	assert(atrium_fde_unwrap_passphrase_slot(&hdr, &hdr.slots[0],
	    (const uint8_t *)"bad-pw", 6, out_mk) == EAUTH);
	assert(atrium_fde_unwrap_passphrase_slot(&hdr, &hdr.slots[0],
	    (const uint8_t *)"unlock-pw", 9, out_mk) == 0);
	assert(memcmp(out_mk, fde_mk, 32) == 0);

	memset(out_mk, 0, 32);
	assert(atrium_fde_unwrap_passphrase_slot(&hdr, &hdr.slots[1],
	    rec_raw, 16, out_mk) == 0);
	assert(memcmp(out_mk, fde_mk, 32) == 0);

	/* Verify HDR HMAC and HWM HMAC */
	assert(atrium_fde_verify_hdr(hdr_raw, &hdr, fde_mk, k_hdr) == 0);
	assert(atrium_fde_parse_verify_hwm(hwm_raw, sizeof(hwm_raw), &hdr, k_hdr, &hwm) == 0);
	assert(hwm.nv_counter == 7 && hwm.gen_root == 42 && hwm.gen_data == 99);

	/* Tamper HDR -> rejected */
	hdr_raw[144] ^= 0x01;
	assert(atrium_fde_verify_hdr(hdr_raw, &hdr, fde_mk, NULL) == EAUTH);
	hdr_raw[144] ^= 0x01;

	/* Tamper HWM -> rejected */
	hwm_raw[40] ^= 0x01;
	assert(atrium_fde_parse_verify_hwm(hwm_raw, sizeof(hwm_raw), &hdr, k_hdr, &hwm) == EAUTH);

	tests_run++;
}

/* ── 4. Live swtpm TPM2 Salted-CFB + NV_Read + PCR 11 Lockout Test ─── */

static int
swtpm_submit(void *ctx, const uint8_t *cmd, uint32_t cmd_len,
    uint8_t *rsp, uint32_t *rsp_len)
{
	int fd = *(int *)ctx;
	size_t off = 0;

	while (off < cmd_len) {
		ssize_t n = write(fd, cmd + off, cmd_len - off);
		if (n <= 0)
			return (EIO);
		off += (size_t)n;
	}
	off = 0;
	while (off < 10) {
		ssize_t n = read(fd, rsp + off, 10 - off);
		if (n <= 0)
			return (EIO);
		off += (size_t)n;
	}
	uint32_t total = rd32_be(rsp + 2);
	if (total < 10 || total > *rsp_len)
		return (EIO);
	while (off < total) {
		ssize_t n = read(fd, rsp + off, total - off);
		if (n <= 0)
			return (EIO);
		off += (size_t)n;
	}
	*rsp_len = total;
	return (0);
}

static uint32_t
tpm_raw_tx(const struct atrium_fde_tpm_ops *ops, const uint8_t *cmd, size_t len,
    uint8_t *rsp, uint32_t *rsp_len)
{
	*rsp_len = 2048U;
	assert(ops->submit(ops->ctx, cmd, (uint32_t)len, rsp, rsp_len) == 0);
	assert(*rsp_len >= 10);
	return (rd32_be(rsp + 6));
}

static size_t
add_pw_auth(uint8_t *buf, const char *pw)
{
	size_t plen = pw != NULL ? strlen(pw) : 0;
	size_t area_len = 4 + 2 + 1 + 2 + plen;
	wr32_be(buf, (uint32_t)area_len);
	wr32_be(buf + 4, 0x40000009U); /* TPM_RS_PW */
	wr16_be(buf + 8, 0);
	buf[10] = 0;
	wr16_be(buf + 11, (uint16_t)plen);
	if (plen > 0)
		memcpy(buf + 13, pw, plen);
	return (4 + area_len);
}

static void
test_swtpm_live(const char *sock_path)
{
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(fd >= 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	assert(strlen(sock_path) < sizeof(addr.sun_path));
	strcpy(addr.sun_path, sock_path);
	assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

	struct atrium_fde_tpm_ops ops = {
		.submit = swtpm_submit,
		.rng = host_rng,
		.ctx = &fd,
	};
	uint8_t cmd[2048], rsp[2048];
	uint32_t rlen = 0;

	/* Generate host EC P-256 boot signing key with deterministic sk */
	uint8_t boot_sk_raw[32];
	memset(boot_sk_raw, 0x2b, 32);
	boot_sk_raw[0] = 0x10;
	uint8_t boot_pk_sec1[65];
	assert(br_ec_p256_m31.mulgen(boot_pk_sec1, boot_sk_raw, 32, BR_EC_secp256r1) == 65);
	const uint8_t *boot_x = boot_pk_sec1 + 1;
	const uint8_t *boot_y = boot_pk_sec1 + 33;

	/* Compute boot_key_name = TPM_ALG_SHA256(0x000B) || SHA256(TpmtPublic::external_p256_verify) */
	uint8_t bpub[160], bpname[34];
	size_t bp = 0;
	wr16_be(bpub + bp, 0x0023); bp += 2;
	wr16_be(bpub + bp, 0x000B); bp += 2;
	wr32_be(bpub + bp, (1U << 6) | (1U << 18)); bp += 4;
	wr16_be(bpub + bp, 0); bp += 2;
	wr16_be(bpub + bp, 0x0010); bp += 2;
	wr16_be(bpub + bp, 0x0018); bp += 2;
	wr16_be(bpub + bp, 0x000B); bp += 2;
	wr16_be(bpub + bp, 0x0003); bp += 2;
	wr16_be(bpub + bp, 0x0010); bp += 2;
	wr16_be(bpub + bp, 32); bp += 2; memcpy(bpub + bp, boot_x, 32); bp += 32;
	wr16_be(bpub + bp, 32); bp += 2; memcpy(bpub + bp, boot_y, 32); bp += 32;
	wr16_be(bpname, 0x000B);
	atrium_fde_sha256(bpub, bp, bpname + 2);

	/* 1. CreatePrimary SRK under OWNER */
	size_t p = 0;
	wr16_be(cmd + p, 0x8002); p += 2;
	p += 4;
	wr32_be(cmd + p, 0x00000131U); p += 4;
	wr32_be(cmd + p, 0x40000001U); p += 4;
	p += add_pw_auth(cmd + p, NULL);
	wr16_be(cmd + p, 4); p += 2; wr16_be(cmd + p, 0); p += 2; wr16_be(cmd + p, 0); p += 2;
	uint8_t srk_tmpl[64];
	size_t st = 0;
	wr16_be(srk_tmpl + st, 0x0023); st += 2;
	wr16_be(srk_tmpl + st, 0x000B); st += 2;
	wr32_be(srk_tmpl + st, 0x00030472U); st += 4;
	wr16_be(srk_tmpl + st, 0); st += 2;
	wr16_be(srk_tmpl + st, 0x0006); st += 2; wr16_be(srk_tmpl + st, 128); st += 2; wr16_be(srk_tmpl + st, 0x0043); st += 2;
	wr16_be(srk_tmpl + st, 0x0010); st += 2; wr16_be(srk_tmpl + st, 0x0003); st += 2; wr16_be(srk_tmpl + st, 0x0010); st += 2;
	wr16_be(srk_tmpl + st, 0); st += 2; wr16_be(srk_tmpl + st, 0); st += 2;
	wr16_be(cmd + p, (uint16_t)st); p += 2; memcpy(cmd + p, srk_tmpl, st); p += st;
	wr16_be(cmd + p, 0); p += 2; wr32_be(cmd + p, 0); p += 4;
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);
	uint32_t srk_h = rd32_be(rsp + 10);
	const uint8_t *op = rsp + 14 + 4; /* after paramSize */
	uint16_t srk_pub_sz = rd16_be(op); op += 2;
	/* parse trailing unique.x, unique.y inside srk_pub */
	uint8_t srk_x[32], srk_y[32];
	memcpy(srk_x, op + srk_pub_sz - 66, 32);
	memcpy(srk_y, op + srk_pub_sz - 32, 32);

	/* 2. NV DefineSpace(0x01800041) & NV Increment */
	p = 0;
	wr16_be(cmd + p, 0x8002); p += 2; p += 4;
	wr32_be(cmd + p, 0x0000012AU); p += 4; /* TPM_CC_NV_DefineSpace */
	wr32_be(cmd + p, 0x40000001U); p += 4; /* OWNER */
	p += add_pw_auth(cmd + p, NULL);
	wr16_be(cmd + p, 0); p += 2; /* empty auth */
	wr16_be(cmd + p, 14); p += 2; /* TPM2B_NV_PUBLIC size */
	wr32_be(cmd + p, ATRIUM_FDE_NV_HWM_INDEX); p += 4;
	wr16_be(cmd + p, 0x000B); p += 2;
	wr32_be(cmd + p, 0x02060012U); p += 4; /* OWNERWRITE|NT_COUNTER|OWNERREAD|AUTHREAD|NO_DA */
	wr16_be(cmd + p, 0); p += 2; /* authPolicy */
	wr16_be(cmd + p, 8); p += 2; /* dataSize */
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);

	p = 0;
	wr16_be(cmd + p, 0x8002); p += 2; p += 4;
	wr32_be(cmd + p, 0x00000134U); p += 4; /* TPM_CC_NV_Increment */
	wr32_be(cmd + p, 0x40000001U); p += 4;
	wr32_be(cmd + p, ATRIUM_FDE_NV_HWM_INDEX); p += 4;
	p += add_pw_auth(cmd + p, NULL);
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);

	uint64_t nv_val = 0;
	uint32_t trc = 0;
	assert(atrium_fde_tpm_nv_read_u64(&ops, ATRIUM_FDE_NV_HWM_INDEX, &nv_val, &trc) == 0);
	assert(nv_val == 1);

	/* 3. Trial session #1: PolicyPCR(PCR 11 = 0) -> approved_policy */
	p = 0;
	wr16_be(cmd + p, 0x8001); p += 2; p += 4;
	wr32_be(cmd + p, 0x00000176U); p += 4;
	wr32_be(cmd + p, 0x40000007U); p += 4; wr32_be(cmd + p, 0x40000007U); p += 4;
	wr16_be(cmd + p, 16); p += 2; memset(cmd + p, 0x11, 16); p += 16;
	wr16_be(cmd + p, 0); p += 2;
	cmd[p++] = 0x03; /* TPM_SE_TRIAL */
	wr16_be(cmd + p, 0x0010); p += 2; wr16_be(cmd + p, 0x000B); p += 2;
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);
	uint32_t ts = rd32_be(rsp + 10);

	/* PCR selection: PCR 11 -> bitmap byte[1] bit (11-8)=3 = 0x08 */
	uint8_t pcr_sel[10];
	wr32_be(pcr_sel, 1);
	wr16_be(pcr_sel + 4, 0x000B);
	pcr_sel[6] = 3;
	pcr_sel[7] = 0; pcr_sel[8] = 0x08; pcr_sel[9] = 0;

	p = 0;
	wr16_be(cmd + p, 0x8001); p += 2; p += 4;
	wr32_be(cmd + p, 0x0000017FU); p += 4; wr32_be(cmd + p, ts); p += 4;
	wr16_be(cmd + p, 0); p += 2; memcpy(cmd + p, pcr_sel, sizeof(pcr_sel)); p += sizeof(pcr_sel);
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);

	p = 0;
	wr16_be(cmd + p, 0x8001); p += 2; p += 4;
	wr32_be(cmd + p, 0x00000189U); p += 4; /* TPM_CC_PolicyGetDigest */
	wr32_be(cmd + p, ts); p += 4;
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);
	assert(rd16_be(rsp + 10) == 32);
	uint8_t approved_policy[32];
	memcpy(approved_policy, rsp + 12, 32);

	/* Flush ts */
	wr16_be(cmd, 0x8001); wr32_be(cmd + 2, 14); wr32_be(cmd + 6, 0x00000165U); wr32_be(cmd + 10, ts);
	tpm_raw_tx(&ops, cmd, 14, rsp, &rlen);

	/* Sign approved_policy || "atrium-fde-v1" with BearSSL ECDSA P-256 */
	uint8_t ahash_in[32 + 13], ahash[32], sig_raw[64];
	memcpy(ahash_in, approved_policy, 32);
	memcpy(ahash_in + 32, ATRIUM_FDE_POLICY_REF, 13);
	atrium_fde_sha256(ahash_in, sizeof(ahash_in), ahash);
	br_ec_private_key br_sk = { .curve = BR_EC_secp256r1, .x = boot_sk_raw, .xlen = 32 };
	assert(br_ecdsa_i31_sign_raw(&br_ec_p256_m31, &br_sha256_vtable, ahash, &br_sk, sig_raw) == 64);

	/* Build ATRMBPL2 buffer */
	uint8_t pol_buf[512];
	size_t pp = 0;
	memcpy(pol_buf + pp, "ATRMBPL2", 8); pp += 8;
	wr16_be(pol_buf + pp, 4); pp += 2; memcpy(pol_buf + pp, "test", 4); pp += 4;
	memset(pol_buf + pp, 0x12, 32); pp += 32;
	wr16_be(pol_buf + pp, 32); pp += 2; memcpy(pol_buf + pp, boot_x, 32); pp += 32;
	wr16_be(pol_buf + pp, 32); pp += 2; memcpy(pol_buf + pp, boot_y, 32); pp += 32;
	wr16_be(pol_buf + pp, 13); pp += 2; memcpy(pol_buf + pp, ATRIUM_FDE_POLICY_REF, 13); pp += 13;
	memcpy(pol_buf + pp, pcr_sel, sizeof(pcr_sel)); pp += sizeof(pcr_sel);
	wr16_be(pol_buf + pp, 32); pp += 2; memcpy(pol_buf + pp, approved_policy, 32); pp += 32;
	wr16_be(pol_buf + pp, 0x000B); pp += 2;
	wr16_be(pol_buf + pp, 32); pp += 2; memcpy(pol_buf + pp, sig_raw, 32); pp += 32;
	wr16_be(pol_buf + pp, 32); pp += 2; memcpy(pol_buf + pp, sig_raw + 32, 32); pp += 32;

	/* 4. Trial session #2: PolicyAuthorize -> (unattended digest, then +PolicyAuthValue -> pin digest) */
	p = 0;
	wr16_be(cmd + p, 0x8001); p += 2; p += 4;
	wr32_be(cmd + p, 0x00000176U); p += 4;
	wr32_be(cmd + p, 0x40000007U); p += 4; wr32_be(cmd + p, 0x40000007U); p += 4;
	wr16_be(cmd + p, 16); p += 2; memset(cmd + p, 0x22, 16); p += 16;
	wr16_be(cmd + p, 0); p += 2; cmd[p++] = 0x03;
	wr16_be(cmd + p, 0x0010); p += 2; wr16_be(cmd + p, 0x000B); p += 2;
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);
	ts = rd32_be(rsp + 10);

	/* In trial session #2, match policyDigest == approved_policy via PolicyPCR first. */
	p = 0;
	wr16_be(cmd + p, 0x8001); p += 2; p += 4;
	wr32_be(cmd + p, 0x0000017FU); p += 4; wr32_be(cmd + p, ts); p += 4;
	wr16_be(cmd + p, 0); p += 2; memcpy(cmd + p, pcr_sel, sizeof(pcr_sel)); p += sizeof(pcr_sel);
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);

	p = 0;
	wr16_be(cmd + p, 0x8001); p += 2; p += 4;
	wr32_be(cmd + p, 0x0000016AU); p += 4; wr32_be(cmd + p, ts); p += 4;
	wr16_be(cmd + p, 32); p += 2; memcpy(cmd + p, approved_policy, 32); p += 32;
	wr16_be(cmd + p, 13); p += 2; memcpy(cmd + p, ATRIUM_FDE_POLICY_REF, 13); p += 13;
	wr16_be(cmd + p, 34); p += 2; memcpy(cmd + p, bpname, 34); p += 34;
	wr16_be(cmd + p, 0x8022); p += 2; wr32_be(cmd + p, 0x40000007U); p += 4; wr16_be(cmd + p, 0); p += 2;
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);

	p = 0;
	wr16_be(cmd + p, 0x8001); p += 2; p += 4;
	wr32_be(cmd + p, 0x00000189U); p += 4; wr32_be(cmd + p, ts); p += 4;
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);
	uint8_t auth_pol_unatt[32];
	memcpy(auth_pol_unatt, rsp + 12, 32);

	p = 0;
	wr16_be(cmd + p, 0x8001); p += 2; p += 4;
	wr32_be(cmd + p, 0x0000016BU); p += 4; wr32_be(cmd + p, ts); p += 4;
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);

	p = 0;
	wr16_be(cmd + p, 0x8001); p += 2; p += 4;
	wr32_be(cmd + p, 0x00000189U); p += 4; wr32_be(cmd + p, ts); p += 4;
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);
	uint8_t auth_pol_pin[32];
	memcpy(auth_pol_pin, rsp + 12, 32);

	wr16_be(cmd, 0x8001); wr32_be(cmd + 2, 14); wr32_be(cmd + 6, 0x00000165U); wr32_be(cmd + 10, ts);
	tpm_raw_tx(&ops, cmd, 14, rsp, &rlen);

	/* 5. Create sealed KeyedHash objects for unattended and Boot PIN */
	uint8_t fde_mk[32], fde_mk_pin[32];
	memset(fde_mk, 0x9c, 32);
	memset(fde_mk_pin, 0x7d, 32);

	struct atrium_fde_hdr hdr;
	memset(&hdr, 0, sizeof(hdr));
	memcpy(hdr.magic, "ATRMFDE1", 8);
	hdr.version = 1;
	hdr.flags = ATRIUM_FDE_HDR_ROOT_REQUIRED | ATRIUM_FDE_HDR_TPM_PINNED | ATRIUM_FDE_HDR_HAS_NV_HWM;
	hdr.tpm_nv_index = ATRIUM_FDE_NV_HWM_INDEX;
	hdr.enc_suite = 1;
	memcpy(hdr.srk_pub_x, srk_x, 32);
	memcpy(hdr.srk_pub_y, srk_y, 32);

	for (int sidx = 0; sidx < 2; sidx++) {
		const char *pin = (sidx == 1) ? "246810" : "";
		const uint8_t *sec = (sidx == 1) ? fde_mk_pin : fde_mk;
		const uint8_t *apol = (sidx == 1) ? auth_pol_pin : auth_pol_unatt;
		size_t plen = strlen(pin);

		p = 0;
		wr16_be(cmd + p, 0x8002); p += 2; p += 4;
		wr32_be(cmd + p, 0x00000153U); p += 4; /* TPM_CC_Create */
		wr32_be(cmd + p, srk_h); p += 4;
		p += add_pw_auth(cmd + p, NULL);
		/* inSensitive: 2B(userAuth) + 2B(data) */
		wr16_be(cmd + p, (uint16_t)(4 + plen + 32)); p += 2;
		wr16_be(cmd + p, (uint16_t)plen); p += 2; memcpy(cmd + p, pin, plen); p += plen;
		wr16_be(cmd + p, 32); p += 2; memcpy(cmd + p, sec, 32); p += 32;
		/* inPublic: KEYEDHASH, FIXED_TPM|FIXED_PARENT|ADMIN_WITH_POLICY (no USER_WITH_AUTH!) */
		uint8_t kp[80];
		size_t klen = 0;
		wr16_be(kp + klen, 0x0008); klen += 2; /* KEYEDHASH */
		wr16_be(kp + klen, 0x000B); klen += 2;
		wr32_be(kp + klen, (1U << 1) | (1U << 4) | (1U << 7)); klen += 4; /* FIXED_TPM|FIXED_PARENT|ADMIN_WITH_POLICY */
		wr16_be(kp + klen, 32); klen += 2; memcpy(kp + klen, apol, 32); klen += 32;
		wr16_be(kp + klen, 0x0010); klen += 2; /* NULL scheme */
		wr16_be(kp + klen, 0); klen += 2; /* empty unique */
		wr16_be(cmd + p, (uint16_t)klen); p += 2; memcpy(cmd + p, kp, klen); p += klen;
		wr16_be(cmd + p, 0); p += 2; wr32_be(cmd + p, 0); p += 4;
		wr32_be(cmd + 2, (uint32_t)p);
		assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);

		const uint8_t *rp = rsp + 10 + 4;
		uint16_t priv_len = rd16_be(rp); rp += 2;
		assert(priv_len <= 256);
		memcpy(hdr.slots[sidx].tpm_priv, rp, priv_len); rp += priv_len;
		uint16_t pub_len = rd16_be(rp); rp += 2;
		assert(pub_len <= 256);
		memcpy(hdr.slots[sidx].tpm_pub, rp, pub_len);

		hdr.slots[sidx].slot_type = ATRIUM_FDE_SLOT_TPM2;
		hdr.slots[sidx].slot_flags = (sidx == 1) ? ATRIUM_FDE_SLOT_TPM_PIN_REQUIRED : 0;
		hdr.slots[sidx].tpm_priv_len = priv_len;
		hdr.slots[sidx].tpm_pub_len = pub_len;
		hdr.slots[sidx].tpm_policy_ref_len = 13;
		memcpy(hdr.slots[sidx].tpm_policy_ref, ATRIUM_FDE_POLICY_REF, 13);
	}

	/* Flush srk_h so atrium_fde_tpm_unseal_slot recreates SRK from scratch! */
	wr16_be(cmd, 0x8001); wr32_be(cmd + 2, 14); wr32_be(cmd + 6, 0x00000165U); wr32_be(cmd + 10, srk_h);
	tpm_raw_tx(&ops, cmd, 14, rsp, &rlen);

	/* 6. Unseal unattended + verify salted-CFB decrypted FDE_MK matches! */
	uint8_t got_mk[32];
	assert(atrium_fde_tpm_unseal_slot(&ops, &hdr, &hdr.slots[0], pol_buf, pp,
	    NULL, 0, got_mk, &trc) == 0);
	assert(memcmp(got_mk, fde_mk, 32) == 0);

	/* 7. Wrong SRK pin must fail before Unseal! */
	hdr.srk_pub_x[0] ^= 0xff;
	assert(atrium_fde_tpm_unseal_slot(&ops, &hdr, &hdr.slots[0], pol_buf, pp,
	    NULL, 0, got_mk, &trc) == EAUTH);
	hdr.srk_pub_x[0] ^= 0xff;

	/* 8. Boot PIN unseal: wrong PIN refused, right PIN succeeds! */
	assert(atrium_fde_tpm_unseal_slot(&ops, &hdr, &hdr.slots[1], pol_buf, pp,
	    (const uint8_t *)"999999", 6, got_mk, &trc) != 0);
	memset(got_mk, 0, 32);
	assert(atrium_fde_tpm_unseal_slot(&ops, &hdr, &hdr.slots[1], pol_buf, pp,
	    (const uint8_t *)"246810", 6, got_mk, &trc) == 0);
	assert(memcmp(got_mk, fde_mk_pin, 32) == 0);

	/* 9. Extend PCR 11 -> both unattended & PIN unseals MUST now fail! */
	uint8_t ext_d[32];
	atrium_fde_sha256("atrium-fde-post-loader/1:tpm-sealed", 35, ext_d);
	p = 0;
	wr16_be(cmd + p, 0x8002); p += 2; p += 4;
	wr32_be(cmd + p, 0x00000182U); p += 4; /* TPM_CC_PCR_Extend */
	wr32_be(cmd + p, 11); p += 4;
	p += add_pw_auth(cmd + p, NULL);
	wr32_be(cmd + p, 1); p += 4; wr16_be(cmd + p, 0x000B); p += 2;
	memcpy(cmd + p, ext_d, 32); p += 32;
	wr32_be(cmd + 2, (uint32_t)p);
	assert(tpm_raw_tx(&ops, cmd, p, rsp, &rlen) == 0);

	assert(atrium_fde_tpm_unseal_slot(&ops, &hdr, &hdr.slots[0], pol_buf, pp,
	    NULL, 0, got_mk, &trc) != 0);
	assert(atrium_fde_tpm_unseal_slot(&ops, &hdr, &hdr.slots[1], pol_buf, pp,
	    (const uint8_t *)"246810", 6, got_mk, &trc) != 0);

	close(fd);
	tests_run++;
}

int
main(int argc, char **argv)
{
	test_xchacha20poly1305_kat();
	test_argon2id();
	test_hdr_hwm_and_recovery();
	if (argc == 3 && strcmp(argv[1], "--swtpm") == 0)
		test_swtpm_live(argv[2]);

	printf("atrium_fde_test: %d/%d test suites passed\n", tests_run, tests_run);
	return (0);
}
