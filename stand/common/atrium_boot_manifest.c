/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Atrium signed boot manifest (`atrium-boot-manifest/1`), bounded `root.toml`
 * `"boot"` P-256 key verification via BearSSL, kernel/kmod SHA-256 verification,
 * and loader environment tunable filtering (`docs/spec/tpm-boot.md` §5).
 */

#ifdef _STANDALONE
#include <stand.h>
#include <sys/param.h>
#include <string.h>
#ifdef EFI
#include <efi.h>
#include <efilib.h>
#endif
#include "bootstrap.h"
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#endif

#include <bearssl.h>
#include "atrium_boot_manifest.h"

#ifdef _STANDALONE
#define	ABM_STRCASECMP	strcasecmp
#define	ABM_STRNCASECMP	strncasecmp
#else
#include <strings.h>
#define	ABM_STRCASECMP	strcasecmp
#define	ABM_STRNCASECMP	strncasecmp
#endif

static bool
ct_eq_bytes(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t diff = 0;
	size_t i;

	for (i = 0; i < len; i++)
		diff |= a[i] ^ b[i];
	return (diff == 0);
}

static bool
is_ascii_alnum(unsigned char c)
{
	return ((c >= '0' && c <= '9') ||
	    (c >= 'a' && c <= 'z') ||
	    (c >= 'A' && c <= 'Z'));
}

static bool
is_ascii_ws(unsigned char c)
{
	return (c == ' ' || c == '\t' || c == '\n' || c == '\r');
}

static int
hex_nibble(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return (c - '0');
	if (c >= 'a' && c <= 'f')
		return (c - 'a' + 10);
	return (-1);
}

static int
decode_lower_hex32(const char *s, size_t len, uint8_t out[32])
{
	size_t i;

	if (s == NULL || len != 64)
		return (EINVAL);
	for (i = 0; i < 32; i++) {
		int hi = hex_nibble((unsigned char)s[2 * i]);
		int lo = hex_nibble((unsigned char)s[2 * i + 1]);
		if (hi < 0 || lo < 0)
			return (EINVAL);
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return (0);
}

static void
encode_lower_hex(const uint8_t *in, size_t len, char *out)
{
	static const char hexchars[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < len; i++) {
		out[2 * i] = hexchars[(in[i] >> 4) & 0x0f];
		out[2 * i + 1] = hexchars[in[i] & 0x0f];
	}
	out[len * 2] = '\0';
}

static int
b64_val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return (c - 'A');
	if (c >= 'a' && c <= 'z')
		return (c - 'a' + 26);
	if (c >= '0' && c <= '9')
		return (c - '0' + 52);
	if (c == '+')
		return (62);
	if (c == '/')
		return (63);
	return (-1);
}

/*
 * Strict RFC 4648 Base64 decoder (with optional ASCII whitespace stripping only
 * when `allow_ws` is true, e.g., inside PEM bodies).
 */
static int
decode_b64(const char *in, size_t in_len, bool allow_ws,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
	char clean[4096];
	size_t clen = 0;
	size_t i, olen = 0;

	if (in == NULL || out == NULL || out_len == NULL)
		return (EINVAL);

	for (i = 0; i < in_len; i++) {
		unsigned char c = (unsigned char)in[i];
		if (c == '\0')
			return (EINVAL);
		if (allow_ws && is_ascii_ws(c))
			continue;
		if (clen >= sizeof(clean))
			return (EFBIG);
		clean[clen++] = (char)c;
	}

	if (clen == 0 || (clen % 4) != 0)
		return (EINVAL);

	for (i = 0; i < clen; i += 4) {
		bool is_last = (i + 4 == clen);
		int vals[4];
		size_t pad = 0;
		size_t j;
		uint32_t n;

		for (j = 0; j < 4; j++) {
			unsigned char c = (unsigned char)clean[i + j];
			if (c == '=') {
				if (!is_last || j < 2)
					return (EINVAL);
				pad++;
				vals[j] = 0;
			} else {
				if (pad > 0)
					return (EINVAL);
				vals[j] = b64_val(c);
				if (vals[j] < 0)
					return (EINVAL);
			}
		}

		/* Reject non-zero unused padding bits per RFC 4648 §3.5. */
		if (pad == 1 && (vals[2] & 0x03) != 0)
			return (EINVAL);
		if (pad == 2 && (vals[1] & 0x0f) != 0)
			return (EINVAL);

		n = ((uint32_t)vals[0] << 18) |
		    ((uint32_t)vals[1] << 12) |
		    ((uint32_t)vals[2] << 6) |
		    (uint32_t)vals[3];

		if (olen >= out_cap)
			return (EFBIG);
		out[olen++] = (uint8_t)((n >> 16) & 0xff);
		if (pad < 2) {
			if (olen >= out_cap)
				return (EFBIG);
			out[olen++] = (uint8_t)((n >> 8) & 0xff);
		}
		if (pad == 0) {
			if (olen >= out_cap)
				return (EFBIG);
			out[olen++] = (uint8_t)(n & 0xff);
		}
	}

	*out_len = olen;
	return (0);
}

static bool
ends_with_ci(const char *s, size_t slen, const char *sfx)
{
	size_t fxlen = strlen(sfx);

	if (slen < fxlen)
		return (false);
	return (ABM_STRCASECMP(s + slen - fxlen, sfx) == 0);
}

static bool
starts_with_ci(const char *s, const char *pfx)
{
	return (ABM_STRNCASECMP(s, pfx, strlen(pfx)) == 0);
}

bool
atrium_boot_is_forbidden_tunable(const char *name)
{
	static const char *const exact[] = {
		"boot_single",
		"boot.single",
		"kern.securelevel",
		"kernel",
		"kernel_options",
		"kernelname",
		"bootfile",
		"module_path",
		"module_blacklist",
		"loader_conf_files",
		"loader_conf_dirs",
		"local_loader_conf_files",
		"nextboot_enable",
		"nextboot_conf",
		"currdev",
		"rootdev",
		"loaddev",
		"init_path",
		"init_script",
		"init_shell",
		"init_chroot",
		"boot_ddb",
		"boot_gdb",
		"boot_kmdb",
		"ddb",
		"security",
		"vfs.root.mountfrom",
		"vfs.root.mountfrom.options",
	};
	static const char *const suffixes[] = {
		"_load",
		"_name",
		"_type",
		"_flags",
		"_before",
		"_after",
		"_error",
	};
	size_t i, len;

	if (name == NULL || name[0] == '\0')
		return (true);

	len = strlen(name);
	for (i = 0; i < sizeof(exact) / sizeof(exact[0]); i++) {
		if (ABM_STRCASECMP(name, exact[i]) == 0)
			return (true);
	}

	if (starts_with_ci(name, "kern.securelevel.") ||
	    starts_with_ci(name, "atrium.fde.") ||
	    starts_with_ci(name, "ddb.") ||
	    starts_with_ci(name, "debug.") ||
	    starts_with_ci(name, "security."))
		return (true);

	for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
		if (ends_with_ci(name, len, suffixes[i]))
			return (true);
	}

	return (false);
}

static bool
release_ok(const char *s, size_t len)
{
	size_t i;

	if (len == 0 || len > ATRIUM_BOOT_MAX_RELEASE_LEN)
		return (false);
	for (i = 0; i < len; i++) {
		unsigned char b = (unsigned char)s[i];
		if (!is_ascii_alnum(b) &&
		    b != '.' && b != '-' && b != '_' && b != '+')
			return (false);
	}
	return (true);
}

static bool
boot_path_ok(const char *p, size_t len)
{
	size_t i, seg_start;

	if (len <= 6 || len > ATRIUM_BOOT_MAX_PATH_LEN)
		return (false);
	if (memcmp(p, "/boot/", 6) != 0)
		return (false);
	if (p[len - 1] == '/')
		return (false);

	for (i = 0; i < len; i++) {
		unsigned char b = (unsigned char)p[i];
		if (!is_ascii_alnum(b) &&
		    b != '/' && b != '.' && b != '_' && b != '-')
			return (false);
		if (b == '/' && i + 1 < len && p[i + 1] == '/')
			return (false);
	}

	seg_start = 1;
	for (i = 1; i <= len; i++) {
		if (i == len || p[i] == '/') {
			size_t slen = i - seg_start;
			if (slen == 0)
				return (false);
			if (slen == 1 && p[seg_start] == '.')
				return (false);
			if (slen == 2 && p[seg_start] == '.' &&
			    p[seg_start + 1] == '.')
				return (false);
			seg_start = i + 1;
		}
	}

	return (true);
}

static bool
is_kernel_path(const char *p, size_t len)
{
	if (len < 13 || memcmp(p, "/boot/", 6) != 0)
		return (false);
	return (memcmp(p + len - 7, "/kernel", 7) == 0);
}

static bool
tunable_name_ok(const char *name, size_t len)
{
	size_t i;

	if (len == 0 || len > ATRIUM_BOOT_MAX_TUNABLE_NAME)
		return (false);
	if (name[0] == '.' || name[len - 1] == '.')
		return (false);
	for (i = 0; i < len; i++) {
		unsigned char b = (unsigned char)name[i];
		if (!is_ascii_alnum(b) &&
		    b != '.' && b != '_' && b != '-')
			return (false);
		if (b == '.' && i + 1 < len && name[i + 1] == '.')
			return (false);
	}
	return (true);
}

int
atrium_boot_pcr9_digest(const char *buf, size_t len,
    uint8_t out_sha256[ATRIUM_BOOT_SHA256_LEN])
{
	br_sha256_context ctx;

	if (buf == NULL || out_sha256 == NULL ||
	    len == 0 || len > ATRIUM_BOOT_MANIFEST_MAX_BYTES)
		return (EINVAL);

	br_sha256_init(&ctx);
	br_sha256_update(&ctx, buf, len);
	br_sha256_out(&ctx, out_sha256);
	return (0);
}

int
atrium_boot_expected_pcr9(const char *buf, size_t len,
    uint8_t out_pcr9[ATRIUM_BOOT_SHA256_LEN])
{
	uint8_t digest[ATRIUM_BOOT_SHA256_LEN];
	uint8_t zeros[ATRIUM_BOOT_SHA256_LEN];
	br_sha256_context ctx;
	int err;

	if (out_pcr9 == NULL)
		return (EINVAL);

	err = atrium_boot_pcr9_digest(buf, len, digest);
	if (err != 0)
		return (err);

	memset(zeros, 0, sizeof(zeros));
	br_sha256_init(&ctx);
	br_sha256_update(&ctx, zeros, sizeof(zeros));
	br_sha256_update(&ctx, digest, sizeof(digest));
	br_sha256_out(&ctx, out_pcr9);
	return (0);
}

int
atrium_boot_manifest_parse(struct atrium_boot_manifest *m,
    const char *buf, size_t len)
{
	size_t pos = 0;
	size_t magic_len = strlen(ATRIUM_BOOT_MANIFEST_MAGIC);
	const char *nl;
	size_t llen;
	bool seen_tunable = false;
	bool has_kernel = false;
	int err;

	if (m == NULL || buf == NULL || len == 0 ||
	    len > ATRIUM_BOOT_MANIFEST_MAX_BYTES)
		return (EINVAL);

	memset(m, 0, sizeof(*m));

	if (buf[len - 1] != '\n')
		return (EINVAL);
	if (memchr(buf, '\r', len) != NULL || memchr(buf, '\0', len) != NULL)
		return (EINVAL);

	/* Line 1: magic */
	nl = memchr(buf, '\n', len);
	if (nl == NULL)
		return (EINVAL);
	llen = (size_t)(nl - buf);
	if (llen != magic_len || memcmp(buf, ATRIUM_BOOT_MANIFEST_MAGIC, magic_len) != 0)
		return (EINVAL);
	pos = llen + 1;

	/* Line 2: release <rel> */
	if (pos >= len)
		return (EINVAL);
	nl = memchr(buf + pos, '\n', len - pos);
	if (nl == NULL)
		return (EINVAL);
	llen = (size_t)(nl - (buf + pos));
	if (llen <= 8 || memcmp(buf + pos, "release ", 8) != 0)
		return (EINVAL);
	if (!release_ok(buf + pos + 8, llen - 8))
		return (EINVAL);
	memcpy(m->release, buf + pos + 8, llen - 8);
	m->release[llen - 8] = '\0';
	pos += llen + 1;

	/* Remaining lines: file ... then allow-tunable ... */
	while (pos < len) {
		const char *line = buf + pos;
		nl = memchr(line, '\n', len - pos);
		if (nl == NULL)
			return (EINVAL);
		llen = (size_t)(nl - line);

		if (llen > 5 && memcmp(line, "file ", 5) == 0) {
			const char *rest = line + 5;
			size_t rlen = llen - 5;
			const char *sp = memchr(rest, ' ', rlen);
			size_t path_len, hex_len;
			const char *hex_part;
			struct atrium_boot_file *bf;

			if (seen_tunable)
				return (EINVAL);
			if (m->num_files >= ATRIUM_BOOT_MAX_FILES)
				return (EFBIG);
			if (sp == NULL)
				return (EINVAL);

			path_len = (size_t)(sp - rest);
			hex_part = sp + 1;
			hex_len = rlen - path_len - 1;
			if (!boot_path_ok(rest, path_len))
				return (EINVAL);
			if (memchr(hex_part, ' ', hex_len) != NULL)
				return (EINVAL);

			bf = &m->files[m->num_files];
			memcpy(bf->path, rest, path_len);
			bf->path[path_len] = '\0';
			err = decode_lower_hex32(hex_part, hex_len, bf->sha256);
			if (err != 0)
				return (err);

			if (m->num_files > 0 &&
			    strcmp(m->files[m->num_files - 1].path, bf->path) >= 0)
				return (EINVAL);

			if (is_kernel_path(bf->path, path_len))
				has_kernel = true;
			m->num_files++;
		} else if (llen > 14 && memcmp(line, "allow-tunable ", 14) == 0) {
			const char *tname = line + 14;
			size_t tlen = llen - 14;
			char *dst;

			seen_tunable = true;
			if (m->num_tunables >= ATRIUM_BOOT_MAX_TUNABLES)
				return (EFBIG);
			if (!tunable_name_ok(tname, tlen))
				return (EINVAL);

			dst = m->allowed_tunables[m->num_tunables];
			memcpy(dst, tname, tlen);
			dst[tlen] = '\0';

			if (atrium_boot_is_forbidden_tunable(dst))
				return (EPERM);
			if (m->num_tunables > 0 &&
			    strcmp(m->allowed_tunables[m->num_tunables - 1], dst) >= 0)
				return (EINVAL);
			m->num_tunables++;
		} else {
			return (EINVAL);
		}

		pos += llen + 1;
	}

	if (m->num_files == 0 || !has_kernel)
		return (EINVAL);

	return (atrium_boot_pcr9_digest(buf, len, m->pcr9_digest));
}

/*
 * Canonical P-256 SubjectPublicKeyInfo (RFC 5480):
 *   30 59
 *     30 13
 *       06 07 2a 86 48 ce 3d 02 01          (id-ecPublicKey)
 *       06 08 2a 86 48 ce 3d 03 01 07       (prime256v1 / secp256r1)
 *     03 42 00 04 <32B X> <32B Y>
 */
static const uint8_t P256_SPKI_PREFIX[27] = {
	0x30, 0x59,
	0x30, 0x13,
	0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
	0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
	0x03, 0x42, 0x00, 0x04
};

/*
 * Verify an uncompressed P-256 point is on curve y^2 = x^3 - 3x + b (mod p)
 * by performing a minimal check via BearSSL's br_ec_p256_m31.mul(G_or_Q, 1)
 * (BearSSL validates subgroup membership on every point passed to mul()).
 */
static bool
p256_point_valid(const uint8_t q[ATRIUM_BOOT_P256_PUBKEY_LEN])
{
	uint8_t pt[ATRIUM_BOOT_P256_PUBKEY_LEN];
	static const uint8_t one[1] = { 1 };

	if (q[0] != 0x04)
		return (false);
	memcpy(pt, q, sizeof(pt));
	return (br_ec_p256_m31.mul(pt, sizeof(pt), one, sizeof(one),
	    BR_EC_secp256r1) == 1);
}

int
atrium_boot_parse_spki_pem(const char *pem, size_t pem_len,
    struct atrium_boot_pubkey *out, uint8_t out_any_id[ATRIUM_BOOT_SHA256_LEN],
    bool require_p256)
{
	static const char begin_hdr[] = "-----BEGIN PUBLIC KEY-----";
	static const char end_hdr[] = "-----END PUBLIC KEY-----";
	const char *b, *e, *body;
	size_t body_len, der_len = 0;
	uint8_t der[512];
	uint8_t key_id[ATRIUM_BOOT_SHA256_LEN];
	br_sha256_context ctx;
	int err;

	if (pem == NULL || pem_len == 0 || pem_len > 4096)
		return (EINVAL);
	if (memchr(pem, '\0', pem_len) != NULL)
		return (EINVAL);

	/* Bounded search inside pem[0..pem_len]. */
	b = NULL;
	for (size_t i = 0; i + sizeof(begin_hdr) - 1 <= pem_len; i++) {
		if (memcmp(pem + i, begin_hdr, sizeof(begin_hdr) - 1) == 0) {
			b = pem + i;
			break;
		}
	}
	if (b == NULL)
		return (EINVAL);

	/* Require only whitespace before BEGIN banner. */
	for (const char *p = pem; p < b; p++) {
		if (!is_ascii_ws((unsigned char)*p))
			return (EINVAL);
	}

	body = b + sizeof(begin_hdr) - 1;
	if ((size_t)(body - pem) >= pem_len)
		return (EINVAL);
	if (*body == '\r')
		body++;
	if ((size_t)(body - pem) >= pem_len || *body != '\n')
		return (EINVAL);
	body++;

	e = NULL;
	for (size_t i = (size_t)(body - pem);
	    i + sizeof(end_hdr) - 1 <= pem_len; i++) {
		if (memcmp(pem + i, end_hdr, sizeof(end_hdr) - 1) == 0) {
			e = pem + i;
			break;
		}
	}
	if (e == NULL || e <= body)
		return (EINVAL);

	/* Require only whitespace after END banner. */
	for (const char *p = e + sizeof(end_hdr) - 1; p < pem + pem_len; p++) {
		if (!is_ascii_ws((unsigned char)*p))
			return (EINVAL);
	}

	body_len = (size_t)(e - body);
	err = decode_b64(body, body_len, true, der, sizeof(der), &der_len);
	if (err != 0 || der_len < 2 || der[0] != 0x30)
		return (EINVAL);

	br_sha256_init(&ctx);
	br_sha256_update(&ctx, der, der_len);
	br_sha256_out(&ctx, key_id);

	if (out_any_id != NULL)
		memcpy(out_any_id, key_id, sizeof(key_id));

	if (require_p256) {
		if (der_len != 91 ||
		    memcmp(der, P256_SPKI_PREFIX, sizeof(P256_SPKI_PREFIX)) != 0)
			return (EINVAL);
		if (!p256_point_valid(der + 26))
			return (EINVAL);
	}

	if (out != NULL) {
		if (der_len != 91 ||
		    memcmp(der, P256_SPKI_PREFIX, sizeof(P256_SPKI_PREFIX)) != 0)
			return (EINVAL);
		memcpy(out->key_id, key_id, sizeof(key_id));
		encode_lower_hex(key_id, sizeof(key_id), out->key_id_hex);
		memcpy(out->q, der + 26, ATRIUM_BOOT_P256_PUBKEY_LEN);
	}

	return (0);
}

/* ── Strict bounded root.toml ("atrium-catalog-root/1") parser ─────────── */

#define	ROOT_MAX_STR		4096U
#define	ROOT_MAX_ARR_ITEMS	64U
#define	ROOT_MAX_ITEM_LEN	64U

struct root_parser {
	const char	*buf;
	size_t		len;
	size_t		pos;
};

static void
rp_skip_inline_ws(struct root_parser *rp)
{
	while (rp->pos < rp->len) {
		char c = rp->buf[rp->pos];
		if (c == ' ' || c == '\t')
			rp->pos++;
		else
			break;
	}
}

static int
rp_skip_ws_comment_eol(struct root_parser *rp)
{
	rp_skip_inline_ws(rp);
	if (rp->pos >= rp->len)
		return (0);
	if (rp->buf[rp->pos] == '\r') {
		rp->pos++;
		if (rp->pos < rp->len && rp->buf[rp->pos] == '\n')
			rp->pos++;
		return (0);
	}
	if (rp->buf[rp->pos] == '\n') {
		rp->pos++;
		return (0);
	}
	if (rp->buf[rp->pos] == '#') {
		while (rp->pos < rp->len && rp->buf[rp->pos] != '\n')
			rp->pos++;
		if (rp->pos < rp->len && rp->buf[rp->pos] == '\n')
			rp->pos++;
		return (0);
	}
	return (EINVAL);
}

static int
rp_parse_bare_key(struct root_parser *rp, char out[33])
{
	size_t n = 0;

	while (rp->pos < rp->len) {
		unsigned char c = (unsigned char)rp->buf[rp->pos];
		if (is_ascii_alnum(c) || c == '_' || c == '-') {
			if (n >= 32)
				return (EINVAL);
			out[n++] = (char)c;
			rp->pos++;
		} else {
			break;
		}
	}
	if (n == 0)
		return (EINVAL);
	out[n] = '\0';
	return (0);
}

static int
rp_parse_u64(struct root_parser *rp, uint64_t *out)
{
	uint64_t val = 0;
	bool any = false;

	while (rp->pos < rp->len) {
		unsigned char c = (unsigned char)rp->buf[rp->pos];
		if (c >= '0' && c <= '9') {
			uint64_t d = (uint64_t)(c - '0');
			if (val > (UINT64_MAX - d) / 10ULL)
				return (EOVERFLOW);
			val = val * 10ULL + d;
			any = true;
			rp->pos++;
		} else if (c == '_' && any) {
			rp->pos++;
		} else {
			break;
		}
	}
	if (!any)
		return (EINVAL);
	*out = val;
	return (0);
}

static int
rp_parse_bool(struct root_parser *rp, bool *out)
{
	if (rp->pos + 4 <= rp->len &&
	    memcmp(rp->buf + rp->pos, "true", 4) == 0) {
		rp->pos += 4;
		*out = true;
		return (0);
	}
	if (rp->pos + 5 <= rp->len &&
	    memcmp(rp->buf + rp->pos, "false", 5) == 0) {
		rp->pos += 5;
		*out = false;
		return (0);
	}
	return (EINVAL);
}

static int
rp_unescape(struct root_parser *rp, char *ch)
{
	char esc;

	if (rp->pos >= rp->len)
		return (EINVAL);
	esc = rp->buf[rp->pos++];
	switch (esc) {
	case 'n': *ch = '\n'; return (0);
	case 'r': *ch = '\r'; return (0);
	case 't': *ch = '\t'; return (0);
	case '\\': *ch = '\\'; return (0);
	case '"': *ch = '"'; return (0);
	default: return (EINVAL);
	}
}

static int
rp_parse_string(struct root_parser *rp, char *out, size_t cap, size_t *out_len)
{
	size_t n = 0;
	char quote;

	if (rp->pos >= rp->len)
		return (EINVAL);
	quote = rp->buf[rp->pos];
	if (quote == '"') {
		if (rp->pos + 3 <= rp->len &&
		    memcmp(rp->buf + rp->pos, "\"\"\"", 3) == 0) {
			rp->pos += 3;
			if (rp->pos < rp->len && rp->buf[rp->pos] == '\r')
				rp->pos++;
			if (rp->pos < rp->len && rp->buf[rp->pos] == '\n')
				rp->pos++;
			while (rp->pos < rp->len) {
				char c;
				if (rp->pos + 3 <= rp->len &&
				    memcmp(rp->buf + rp->pos, "\"\"\"", 3) == 0) {
					rp->pos += 3;
					out[n] = '\0';
					if (out_len != NULL)
						*out_len = n;
					return (0);
				}
				c = rp->buf[rp->pos++];
				if (c == '\\') {
					int err = rp_unescape(rp, &c);
					if (err != 0)
						return (err);
				}
				if (n + 1 >= cap)
					return (EFBIG);
				out[n++] = c;
			}
			return (EINVAL);
		}
		rp->pos++;
		while (rp->pos < rp->len) {
			char c = rp->buf[rp->pos++];
			if (c == '"') {
				out[n] = '\0';
				if (out_len != NULL)
					*out_len = n;
				return (0);
			}
			if (c == '\n' || c == '\r')
				return (EINVAL);
			if (c == '\\') {
				int err = rp_unescape(rp, &c);
				if (err != 0)
					return (err);
			}
			if (n + 1 >= cap)
				return (EFBIG);
			out[n++] = c;
		}
		return (EINVAL);
	} else if (quote == '\'') {
		if (rp->pos + 3 <= rp->len &&
		    memcmp(rp->buf + rp->pos, "'''", 3) == 0) {
			rp->pos += 3;
			if (rp->pos < rp->len && rp->buf[rp->pos] == '\r')
				rp->pos++;
			if (rp->pos < rp->len && rp->buf[rp->pos] == '\n')
				rp->pos++;
			while (rp->pos < rp->len) {
				if (rp->pos + 3 <= rp->len &&
				    memcmp(rp->buf + rp->pos, "'''", 3) == 0) {
					rp->pos += 3;
					out[n] = '\0';
					if (out_len != NULL)
						*out_len = n;
					return (0);
				}
				if (n + 1 >= cap)
					return (EFBIG);
				out[n++] = rp->buf[rp->pos++];
			}
			return (EINVAL);
		}
		rp->pos++;
		while (rp->pos < rp->len) {
			char c = rp->buf[rp->pos++];
			if (c == '\'') {
				out[n] = '\0';
				if (out_len != NULL)
					*out_len = n;
				return (0);
			}
			if (c == '\n' || c == '\r')
				return (EINVAL);
			if (n + 1 >= cap)
				return (EFBIG);
			out[n++] = c;
		}
		return (EINVAL);
	}
	return (EINVAL);
}

static int
rp_parse_string_array(struct root_parser *rp,
    char items[ROOT_MAX_ARR_ITEMS][ROOT_MAX_ITEM_LEN], size_t *out_count)
{
	size_t count = 0;

	if (rp->pos >= rp->len || rp->buf[rp->pos] != '[')
		return (EINVAL);
	rp->pos++;

	for (;;) {
		while (rp->pos < rp->len) {
			unsigned char c = (unsigned char)rp->buf[rp->pos];
			if (is_ascii_ws(c)) {
				rp->pos++;
			} else if (c == '#') {
				while (rp->pos < rp->len &&
				    rp->buf[rp->pos] != '\n')
					rp->pos++;
			} else {
				break;
			}
		}
		if (rp->pos >= rp->len)
			return (EINVAL);
		if (rp->buf[rp->pos] == ']') {
			rp->pos++;
			*out_count = count;
			return (0);
		}
		if (count >= ROOT_MAX_ARR_ITEMS)
			return (EFBIG);

		{
			size_t ilen = 0;
			int err = rp_parse_string(rp, items[count],
			    ROOT_MAX_ITEM_LEN, &ilen);
			if (err != 0)
				return (err);
			count++;
		}

		while (rp->pos < rp->len &&
		    is_ascii_ws((unsigned char)rp->buf[rp->pos]))
			rp->pos++;
		if (rp->pos >= rp->len)
			return (EINVAL);
		if (rp->buf[rp->pos] == ',') {
			rp->pos++;
		} else if (rp->buf[rp->pos] != ']') {
			return (EINVAL);
		}
	}
}

struct parsed_root_key {
	bool		has_pem;
	char		pem[ROOT_MAX_STR];
	size_t		pem_len;
	bool		has_roles;
	size_t		num_roles;
	char		roles[ROOT_MAX_ARR_ITEMS][ROOT_MAX_ITEM_LEN];
	bool		has_prefixes;
	size_t		num_prefixes;
	bool		has_kinds;
	size_t		num_kinds;
	char		kinds[ROOT_MAX_ARR_ITEMS][ROOT_MAX_ITEM_LEN];
	bool		has_devices;
	bool		devices;
	bool		has_until;
};

static bool
valid_role(const char *r)
{
	return (strcmp(r, "root") == 0 || strcmp(r, "catalog") == 0 ||
	    strcmp(r, "platform") == 0 || strcmp(r, "boot") == 0);
}

static bool
valid_kind(const char *k)
{
	return (strcmp(k, "app") == 0 || strcmp(k, "service") == 0 ||
	    strcmp(k, "layer") == 0 || strcmp(k, "font") == 0 ||
	    strcmp(k, "driver") == 0 || strcmp(k, "firmware") == 0 ||
	    strcmp(k, "runtime") == 0);
}

static int
validate_and_record_root_key(const struct parsed_root_key *k,
    uint8_t seen_ids[ATRIUM_BOOT_MAX_ROOT_KEYS][ATRIUM_BOOT_SHA256_LEN],
    size_t seen_count, size_t *root_count, size_t *catalog_count,
    size_t *platform_count, size_t *active_platform_count,
    struct atrium_boot_keyring *out)
{
	bool is_root = false, is_cat = false, is_plat = false, is_boot = false;
	uint8_t kid[ATRIUM_BOOT_SHA256_LEN];
	struct atrium_boot_pubkey pk;
	size_t j;
	int err;

	if (!k->has_pem || !k->has_roles || k->num_roles == 0)
		return (EINVAL);

	for (j = 0; j < k->num_roles; j++) {
		size_t m;
		if (!valid_role(k->roles[j]))
			return (EINVAL);
		for (m = 0; m < j; m++) {
			if (strcmp(k->roles[m], k->roles[j]) == 0)
				return (EINVAL);
		}
		if (strcmp(k->roles[j], "root") == 0)
			is_root = true;
		else if (strcmp(k->roles[j], "catalog") == 0)
			is_cat = true;
		else if (strcmp(k->roles[j], "platform") == 0)
			is_plat = true;
		else if (strcmp(k->roles[j], "boot") == 0)
			is_boot = true;
	}

	for (j = 0; j < k->num_kinds; j++) {
		if (!valid_kind(k->kinds[j]))
			return (EINVAL);
	}

	err = atrium_boot_parse_spki_pem(k->pem, k->pem_len,
	    is_boot ? &pk : NULL, kid, is_boot);
	if (err != 0)
		return (err);

	for (j = 0; j < seen_count; j++) {
		if (ct_eq_bytes(seen_ids[j], kid, sizeof(kid)))
			return (EINVAL);
	}
	memcpy(seen_ids[seen_count], kid, sizeof(kid));

	if (is_root) {
		if (k->num_roles != 1)
			return (EINVAL);
		(*root_count)++;
	}
	if (is_cat)
		(*catalog_count)++;
	if (is_plat) {
		(*platform_count)++;
		if (!k->has_until)
			(*active_platform_count)++;
	}
	if (k->has_until && !(is_plat && k->num_roles == 1))
		return (EINVAL);
	if (is_boot) {
		if (k->num_roles != 1 ||
		    k->num_prefixes > 0 || k->num_kinds > 0 ||
		    (k->has_devices && k->devices))
			return (EPERM);
		if (out->num_keys >= ATRIUM_BOOT_MAX_BOOT_KEYS)
			return (EFBIG);
		out->keys[out->num_keys++] = pk;
	}

	return (0);
}

int
atrium_boot_parse_root_toml(const char *toml, size_t toml_len,
    struct atrium_boot_keyring *out)
{
	struct root_parser rp;
	bool has_schema = false, has_name = false, has_version = false;
	bool has_expires = false, has_threshold = false;
	char schema[64];
	char tmp_str[ROOT_MAX_STR];
	char arr_tmp[ROOT_MAX_ARR_ITEMS][ROOT_MAX_ITEM_LEN];
	uint64_t threshold = 0, dummy_u64 = 0;
	struct parsed_root_key *cur = NULL;
	bool in_key = false;
	size_t num_keys = 0;
	uint8_t seen_ids[ATRIUM_BOOT_MAX_ROOT_KEYS][ATRIUM_BOOT_SHA256_LEN];
	size_t root_count = 0, catalog_count = 0;
	size_t platform_count = 0, active_platform_count = 0;
	int err = 0;

	if (toml == NULL || out == NULL || toml_len == 0 ||
	    toml_len > ATRIUM_BOOT_MAX_ROOT_TOML_BYTES)
		return (EINVAL);
	if (memchr(toml, '\0', toml_len) != NULL)
		return (EINVAL);

	memset(out, 0, sizeof(*out));
	cur = calloc(1, sizeof(*cur));
	if (cur == NULL)
		return (ENOMEM);

	rp.buf = toml;
	rp.len = toml_len;
	rp.pos = 0;

	while (rp.pos < rp.len) {
		unsigned char ch = (unsigned char)rp.buf[rp.pos];
		char field[33];

		if (is_ascii_ws(ch)) {
			rp.pos++;
			continue;
		}
		if (ch == '#') {
			while (rp.pos < rp.len && rp.buf[rp.pos] != '\n')
				rp.pos++;
			continue;
		}
		if (rp.pos + 7 <= rp.len &&
		    memcmp(rp.buf + rp.pos, "[[key]]", 7) == 0) {
			rp.pos += 7;
			err = rp_skip_ws_comment_eol(&rp);
			if (err != 0)
				goto out;
			if (in_key) {
				err = validate_and_record_root_key(cur,
				    seen_ids, num_keys, &root_count,
				    &catalog_count, &platform_count,
				    &active_platform_count, out);
				if (err != 0)
					goto out;
				num_keys++;
			}
			if (num_keys >= ATRIUM_BOOT_MAX_ROOT_KEYS) {
				err = EFBIG;
				goto out;
			}
			memset(cur, 0, sizeof(*cur));
			in_key = true;
			continue;
		}
		if (ch == '[') {
			err = EINVAL;
			goto out;
		}

		err = rp_parse_bare_key(&rp, field);
		if (err != 0)
			goto out;
		rp_skip_inline_ws(&rp);
		if (rp.pos >= rp.len || rp.buf[rp.pos] != '=') {
			err = EINVAL;
			goto out;
		}
		rp.pos++;
		rp_skip_inline_ws(&rp);

		if (!in_key) {
			if (strcmp(field, "schema") == 0) {
				size_t slen = 0;
				if (has_schema) { err = EINVAL; goto out; }
				err = rp_parse_string(&rp, schema,
				    sizeof(schema), &slen);
				if (err != 0) goto out;
				has_schema = true;
			} else if (strcmp(field, "name") == 0) {
				if (has_name) { err = EINVAL; goto out; }
				err = rp_parse_string(&rp, tmp_str,
				    sizeof(tmp_str), NULL);
				if (err != 0) goto out;
				has_name = true;
			} else if (strcmp(field, "version") == 0) {
				if (has_version) { err = EINVAL; goto out; }
				err = rp_parse_u64(&rp, &dummy_u64);
				if (err != 0) goto out;
				has_version = true;
			} else if (strcmp(field, "expires") == 0) {
				if (has_expires) { err = EINVAL; goto out; }
				err = rp_parse_u64(&rp, &dummy_u64);
				if (err != 0) goto out;
				has_expires = true;
			} else if (strcmp(field, "threshold") == 0) {
				if (has_threshold) { err = EINVAL; goto out; }
				err = rp_parse_u64(&rp, &threshold);
				if (err != 0) goto out;
				has_threshold = true;
			} else {
				err = EINVAL;
				goto out;
			}
		} else {
			if (strcmp(field, "pem") == 0) {
				if (cur->has_pem) { err = EINVAL; goto out; }
				err = rp_parse_string(&rp, cur->pem,
				    sizeof(cur->pem), &cur->pem_len);
				if (err != 0) goto out;
				cur->has_pem = true;
			} else if (strcmp(field, "roles") == 0) {
				if (cur->has_roles) { err = EINVAL; goto out; }
				err = rp_parse_string_array(&rp, cur->roles,
				    &cur->num_roles);
				if (err != 0) goto out;
				cur->has_roles = true;
			} else if (strcmp(field, "prefixes") == 0) {
				if (cur->has_prefixes) { err = EINVAL; goto out; }
				err = rp_parse_string_array(&rp, arr_tmp,
				    &cur->num_prefixes);
				if (err != 0) goto out;
				cur->has_prefixes = true;
			} else if (strcmp(field, "kinds") == 0) {
				if (cur->has_kinds) { err = EINVAL; goto out; }
				err = rp_parse_string_array(&rp, cur->kinds,
				    &cur->num_kinds);
				if (err != 0) goto out;
				cur->has_kinds = true;
			} else if (strcmp(field, "devices") == 0) {
				if (cur->has_devices) { err = EINVAL; goto out; }
				err = rp_parse_bool(&rp, &cur->devices);
				if (err != 0) goto out;
				cur->has_devices = true;
			} else if (strcmp(field, "until") == 0) {
				if (cur->has_until) { err = EINVAL; goto out; }
				err = rp_parse_u64(&rp, &dummy_u64);
				if (err != 0) goto out;
				cur->has_until = true;
			} else {
				err = EINVAL;
				goto out;
			}
		}

		err = rp_skip_ws_comment_eol(&rp);
		if (err != 0)
			goto out;
	}

	if (in_key) {
		err = validate_and_record_root_key(cur, seen_ids, num_keys,
		    &root_count, &catalog_count, &platform_count,
		    &active_platform_count, out);
		if (err != 0)
			goto out;
		num_keys++;
	}

	if (!has_schema || strcmp(schema, ATRIUM_ROOT_SCHEMA) != 0) {
		err = EINVAL;
		goto out;
	}
	if (!has_name || !has_version || !has_expires || !has_threshold) {
		err = EINVAL;
		goto out;
	}
	if (threshold == 0 || threshold > root_count) {
		err = EINVAL;
		goto out;
	}
	if (catalog_count == 0) {
		err = EINVAL;
		goto out;
	}
	if (platform_count > 0 && active_platform_count == 0) {
		err = EINVAL;
		goto out;
	}
	if (out->num_keys == 0) {
		err = EAUTH;
		goto out;
	}

	err = 0;
out:
	free(cur);
	return (err);
}

/*
 * Strict DER validation for ECDSA signature:
 *   SEQUENCE { r INTEGER (>= 0, minimal), s INTEGER (>= 0, minimal) }
 */
static bool
der_int_valid(const uint8_t *buf, size_t len, size_t *off, size_t end)
{
	size_t ilen;

	if (*off + 2 > end || buf[*off] != 0x02)
		return (false);
	ilen = buf[*off + 1];
	*off += 2;
	if (ilen == 0 || ilen >= 0x80 || *off + ilen > end || ilen > 33)
		return (false);
	/* Must be non-negative. */
	if ((buf[*off] & 0x80) != 0)
		return (false);
	/* Reject non-minimal leading zero. */
	if (ilen > 1 && buf[*off] == 0x00 && (buf[*off + 1] & 0x80) == 0)
		return (false);
	*off += ilen;
	return (true);
}

static bool
ecdsa_der_sig_valid(const uint8_t *sig, size_t sig_len)
{
	size_t seq_len, off;

	if (sig_len < 8 || sig_len > 80)
		return (false);
	if (sig[0] != 0x30)
		return (false);
	seq_len = sig[1];
	if (seq_len >= 0x80 || 2 + seq_len != sig_len)
		return (false);
	off = 2;
	if (!der_int_valid(sig, sig_len, &off, sig_len))
		return (false);
	if (!der_int_valid(sig, sig_len, &off, sig_len))
		return (false);
	return (off == sig_len);
}

int
atrium_boot_verify_manifest_sig(const char *manifest_buf, size_t manifest_len,
    const char *sig_buf, size_t sig_len,
    const struct atrium_boot_keyring *keyring,
    char *out_signer_hex, size_t out_signer_sz)
{
	struct atrium_boot_manifest parsed;
	uint8_t signer_id[ATRIUM_BOOT_SHA256_LEN];
	uint8_t sig_der[128];
	size_t sig_der_len = 0;
	const char *p, *end, *tok1, *tok2;
	size_t tok1_len, tok2_len, i;
	int err;

	if (manifest_buf == NULL || sig_buf == NULL || keyring == NULL ||
	    keyring->num_keys == 0)
		return (EINVAL);
	if (sig_len == 0 || sig_len > ATRIUM_BOOT_MAX_SIG_LINE_BYTES)
		return (EINVAL);
	if (memchr(sig_buf, '\0', sig_len) != NULL)
		return (EINVAL);

	/* Strictly parse and canonical-validate the manifest first. */
	err = atrium_boot_manifest_parse(&parsed, manifest_buf, manifest_len);
	if (err != 0)
		return (err);

	/* Parse `<key_id_hex> <base64_der_sig>` (no extra tokens). */
	p = sig_buf;
	end = sig_buf + sig_len;
	while (p < end && is_ascii_ws((unsigned char)*p))
		p++;
	tok1 = p;
	while (p < end && !is_ascii_ws((unsigned char)*p))
		p++;
	tok1_len = (size_t)(p - tok1);
	while (p < end && is_ascii_ws((unsigned char)*p))
		p++;
	tok2 = p;
	while (p < end && !is_ascii_ws((unsigned char)*p))
		p++;
	tok2_len = (size_t)(p - tok2);
	while (p < end && is_ascii_ws((unsigned char)*p))
		p++;

	if (tok1_len != ATRIUM_BOOT_KEY_ID_HEX_LEN || tok2_len == 0 || p != end)
		return (EINVAL);

	err = decode_lower_hex32(tok1, tok1_len, signer_id);
	if (err != 0)
		return (err);

	err = decode_b64(tok2, tok2_len, false, sig_der, sizeof(sig_der),
	    &sig_der_len);
	if (err != 0 || !ecdsa_der_sig_valid(sig_der, sig_der_len))
		return (EAUTH);

	for (i = 0; i < keyring->num_keys; i++) {
		const struct atrium_boot_pubkey *pk = &keyring->keys[i];
		br_ec_public_key ec_pk;

		if (!ct_eq_bytes(pk->key_id, signer_id, sizeof(signer_id)))
			continue;

		ec_pk.curve = BR_EC_secp256r1;
		ec_pk.q = (unsigned char *)(uintptr_t)pk->q;
		ec_pk.qlen = sizeof(pk->q);
		if (br_ecdsa_i31_vrfy_asn1(&br_ec_p256_m31,
		    parsed.pcr9_digest, sizeof(parsed.pcr9_digest),
		    &ec_pk, sig_der, sig_der_len) == 1) {
			if (out_signer_hex != NULL &&
			    out_signer_sz > ATRIUM_BOOT_KEY_ID_HEX_LEN) {
				memcpy(out_signer_hex, pk->key_id_hex,
				    ATRIUM_BOOT_KEY_ID_HEX_LEN + 1);
			}
			return (0);
		}
	}

	return (EAUTH);
}

int
atrium_boot_manifest_check_file_hash(const struct atrium_boot_manifest *m,
    const char *path, const uint8_t actual_sha256[ATRIUM_BOOT_SHA256_LEN])
{
	char slot_canon[ATRIUM_BOOT_MAX_PATH_LEN + 1];
	const char *canon = NULL;
	size_t i, plen;

	if (m == NULL || path == NULL || actual_sha256 == NULL)
		return (EINVAL);

	plen = strlen(path);
	if (!boot_path_ok(path, plen))
		return (EAUTH);

	for (i = 0; i < m->num_files; i++) {
		if (strcmp(m->files[i].path, path) == 0) {
			if (ct_eq_bytes(m->files[i].sha256, actual_sha256,
			    ATRIUM_BOOT_SHA256_LEN))
				return (0);
			return (EAUTH);
		}
	}

	/*
	 * A/B slot bundles sign files under canonical `/boot/kernel/...` and are
	 * staged into `/boot/kernel.A/` or `/boot/kernel.B/`. Map only those two
	 * validated slot prefixes back to `/boot/kernel/` after exact lookup.
	 */
	if (strncmp(path, "/boot/kernel.A/", 15) == 0 ||
	    strncmp(path, "/boot/kernel.B/", 15) == 0) {
		size_t rest_len = plen - 15;
		if (13 + rest_len <= ATRIUM_BOOT_MAX_PATH_LEN) {
			memcpy(slot_canon, "/boot/kernel/", 13);
			memcpy(slot_canon + 13, path + 15, rest_len + 1);
			if (boot_path_ok(slot_canon, 13 + rest_len))
				canon = slot_canon;
		}
	}
	if (canon != NULL) {
		for (i = 0; i < m->num_files; i++) {
			if (strcmp(m->files[i].path, canon) == 0) {
				if (ct_eq_bytes(m->files[i].sha256, actual_sha256,
				    ATRIUM_BOOT_SHA256_LEN))
					return (0);
				return (EAUTH);
			}
		}
	}

	return (EAUTH);
}

int
atrium_boot_manifest_check_tunable(const struct atrium_boot_manifest *m,
    const char *name, const char *value)
{
	size_t i, nlen, vlen;
	bool listed = false;

	if (m == NULL || name == NULL || value == NULL)
		return (EINVAL);

	nlen = strlen(name);
	if (!tunable_name_ok(name, nlen))
		return (EPERM);
	if (atrium_boot_is_forbidden_tunable(name))
		return (EPERM);

	for (i = 0; i < m->num_tunables; i++) {
		if (strcmp(m->allowed_tunables[i], name) == 0) {
			listed = true;
			break;
		}
	}
	if (!listed)
		return (EPERM);

	vlen = strlen(value);
	if (vlen > ATRIUM_BOOT_MAX_TUNABLE_VALUE)
		return (EINVAL);
	for (i = 0; i < vlen; i++) {
		unsigned char b = (unsigned char)value[i];
		if (b < 0x20 || b == 0x7f)
			return (EINVAL);
	}

	return (0);
}

/*
 * Check whether an environment variable in `environ` is permitted when a
 * verified boot manifest is active.
 *
 * - Manifest `allow-tunable` entries (verified non-forbidden, bounded value)
 *   are always permitted.
 * - `is_forbidden_tunable()` overrides like `boot_single`, `kern.securelevel*`,
 *   `init_*`, `ddb*`, `debug.*`, `security*`, `kernel_options`, `*_load`..`*_error`
 *   are ALWAYS refused from reaching the kernel kenv, except loader-internal
 *   boot routing variables that FreeBSD's loader/kernel ABI requires
 *   (`currdev`, `loaddev`, `rootdev`, `kernel`, `kernelname`, `module_path`,
 *   `nextboot_enable`, `nextboot_conf`, `vfs.root.mountfrom*`), because the
 *   actual loaded kernel and module binaries are SHA-256 verified against the
 *   manifest.
 * - Unlisted arbitrary sysctls/tunables are stripped unless listed in
 *   `allow-tunable` or in the minimal loader/firmware-probed set.
 */
bool
atrium_boot_env_var_allowed(const struct atrium_boot_manifest *m,
    const char *name, const char *value)
{
	static const char *const loader_internal_exact[] = {
		"acpi.revision",
		"acpi.rsdp",
		"acpi.oem",
		"autoboot_delay",
		"bootfile",
		"console",
		"currdev",
		"efi-version",
		"efi_8250_uid",
		"efi_com_speed",
		"hw.uart.console",
		"interpret",
		"kernel",
		"kernel_path",
		"kernelname",
		"loaddev",
		"LoaderDev",
		"LoaderPath",
		"module_path",
		"nextboot_conf",
		"nextboot_enable",
		"prompt",
		"rootdev",
		"script.lang",
		"twiddle_divisor",
		"vfs.root.mountfrom",
		"vfs.root.mountfrom.options",
		"LINES",
		"COLUMNS",
		"atrium.boot.manifest_verified",
		"atrium.boot.release",
		"atrium.boot.require_manifest",
		"atrium.boot.signer",
		"atrium.efi.secure_boot",
		"atrium.efi.setup_mode",
		"atrium.tpm.pcr9_measured",
	};
	size_t i, vlen;

	if (m == NULL || name == NULL || name[0] == '\0')
		return (false);
	if (value == NULL)
		value = "";

	vlen = strlen(value);
	if (vlen > ATRIUM_BOOT_MAX_TUNABLE_VALUE)
		return (false);
	for (i = 0; i < vlen; i++) {
		unsigned char b = (unsigned char)value[i];
		if (b < 0x20 || b == 0x7f)
			return (false);
	}

	if (atrium_boot_manifest_check_tunable(m, name, value) == 0)
		return (true);

	/* Explicit high-risk tunables are NEVER passed through. */
	if (ABM_STRCASECMP(name, "boot_single") == 0 ||
	    ABM_STRCASECMP(name, "boot.single") == 0 ||
	    ABM_STRCASECMP(name, "kern.securelevel") == 0 ||
	    starts_with_ci(name, "kern.securelevel.") ||
	    ABM_STRCASECMP(name, "kernel_options") == 0 ||
	    ABM_STRCASECMP(name, "init_path") == 0 ||
	    ABM_STRCASECMP(name, "init_script") == 0 ||
	    ABM_STRCASECMP(name, "init_shell") == 0 ||
	    ABM_STRCASECMP(name, "init_chroot") == 0 ||
	    ABM_STRCASECMP(name, "boot_ddb") == 0 ||
	    ABM_STRCASECMP(name, "boot_gdb") == 0 ||
	    ABM_STRCASECMP(name, "boot_kmdb") == 0 ||
	    ABM_STRCASECMP(name, "ddb") == 0 ||
	    starts_with_ci(name, "ddb.") ||
	    starts_with_ci(name, "debug.") ||
	    ABM_STRCASECMP(name, "security") == 0 ||
	    starts_with_ci(name, "security."))
		return (false);

	for (i = 0; i < sizeof(loader_internal_exact) / sizeof(loader_internal_exact[0]); i++) {
		if (strcmp(name, loader_internal_exact[i]) == 0)
			return (true);
	}

	if (strncmp(name, "hint.smbios.", 12) == 0 ||
	    strncmp(name, "smbios.", 7) == 0)
		return (true);

	return (false);
}

static uint32_t
read_le32_unaligned(const uint8_t *p)
{
	return ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
}

int
atrium_boot_dbx_esl_contains_sha256(const uint8_t *esl_buf, size_t esl_len,
    const uint8_t sha256[ATRIUM_BOOT_SHA256_LEN], bool *out_found)
{
	/* EFI_CERT_SHA256_GUID: {c1c41626, 504c, 4092, {ac,a9,41,f9,36,93,43,28}} */
	static const uint8_t sha256_list_guid[16] = {
		0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40,
		0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
	};
	size_t off = 0;

	if (sha256 == NULL || out_found == NULL)
		return (EINVAL);

	*out_found = false;
	if (esl_len == 0)
		return (0);
	if (esl_buf == NULL || esl_len > ATRIUM_BOOT_MAX_DBX_BYTES)
		return (EINVAL);

	while (off < esl_len) {
		const uint8_t *hdr = esl_buf + off;
		uint32_t list_size, hdr_size, sig_size, sig_area_len;

		if (esl_len - off < 28U)
			return (EINVAL);

		list_size = read_le32_unaligned(hdr + 16);
		hdr_size = read_le32_unaligned(hdr + 20);
		sig_size = read_le32_unaligned(hdr + 24);

		if (list_size < 28U || (size_t)list_size > esl_len - off)
			return (EINVAL);
		if (hdr_size > list_size - 28U)
			return (EINVAL);

		sig_area_len = list_size - 28U - hdr_size;
		if (ct_eq_bytes(hdr, sha256_list_guid, sizeof(sha256_list_guid))) {
			size_t pos;

			if (hdr_size != 0U || sig_size != 16U + ATRIUM_BOOT_SHA256_LEN ||
			    (sig_area_len % sig_size) != 0U)
				return (EINVAL);

			for (pos = 0; pos < (size_t)sig_area_len; pos += sig_size) {
				const uint8_t *entry = hdr + 28U + pos;
				if (ct_eq_bytes(entry + 16U, sha256,
				    ATRIUM_BOOT_SHA256_LEN)) {
					*out_found = true;
					return (0);
				}
			}
		} else {
			if (sig_area_len != 0U &&
			    (sig_size < 16U || (sig_area_len % sig_size) != 0U))
				return (EINVAL);
		}

		off += (size_t)list_size;
	}

	return (0);
}

#ifdef _STANDALONE

enum atrium_boot_state {
	ABM_UNINITIALIZED = 0,
	ABM_UNMANIFESTED,
	ABM_ACTIVE,
	ABM_FAILED,
};

static enum atrium_boot_state abm_state = ABM_UNINITIALIZED;
static struct atrium_boot_manifest abm_manifest;
static char abm_signer_hex[ATRIUM_BOOT_KEY_ID_HEX_LEN + 1];

static bool
env_truthy(const char *val)
{
	if (val == NULL || val[0] == '\0')
		return (false);
	return (strcmp(val, "1") == 0 ||
	    strcasecmp(val, "yes") == 0 ||
	    strcasecmp(val, "true") == 0);
}

bool
atrium_boot_require_manifest_set(void)
{
#ifdef EFI
	if (efi_atrium_secure_boot_enforced())
		return (true);
#endif
	return (env_truthy(getenv("atrium.boot.require_manifest")));
}

bool
atrium_boot_manifest_active(void)
{
	return (abm_state == ABM_ACTIVE);
}

bool
atrium_boot_failed(void)
{
	return (abm_state == ABM_FAILED);
}

static int
read_bounded_file(const char *path, size_t max_bytes, char **out_buf,
    size_t *out_len)
{
	int fd;
	size_t cap, total = 0;
	char *buf;
	ssize_t n;

	if (path == NULL || out_buf == NULL || out_len == NULL)
		return (EINVAL);

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return (errno != 0 ? errno : ENOENT);

	cap = max_bytes + 1;
	buf = malloc(cap);
	if (buf == NULL) {
		close(fd);
		return (ENOMEM);
	}

	while (total < cap) {
		n = read(fd, buf + total, cap - total);
		if (n < 0) {
			int e = errno != 0 ? errno : EIO;
			free(buf);
			close(fd);
			return (e);
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	close(fd);

	if (total == 0 || total > max_bytes) {
		free(buf);
		return (total == 0 ? EINVAL : EFBIG);
	}

	*out_buf = buf;
	*out_len = total;
	return (0);
}

static bool
file_exists_plain(const char *path)
{
	struct stat st;

	return (stat(path, &st) == 0 && S_ISREG(st.st_mode));
}

static int
load_boot_keyring(struct atrium_boot_keyring *kr)
{
	static const char *const root_paths[] = {
		"/etc/atrium/opifex/root.toml",
		"/boot/root.toml",
	};
	size_t i;

	memset(kr, 0, sizeof(*kr));

	for (i = 0; i < sizeof(root_paths) / sizeof(root_paths[0]); i++) {
		char *toml_buf = NULL;
		size_t toml_len = 0;
		int err;

		if (!file_exists_plain(root_paths[i]))
			continue;
		err = read_bounded_file(root_paths[i],
		    ATRIUM_BOOT_MAX_ROOT_TOML_BYTES, &toml_buf, &toml_len);
		if (err != 0)
			return (err);
		err = atrium_boot_parse_root_toml(toml_buf, toml_len, kr);
		free(toml_buf);
		return (err);
	}

#ifdef ATRIUM_PINNED_BOOT_KEY_PEM
	{
		struct atrium_boot_pubkey pk;
		int err = atrium_boot_parse_spki_pem(ATRIUM_PINNED_BOOT_KEY_PEM,
		    strlen(ATRIUM_PINNED_BOOT_KEY_PEM), &pk, NULL, true);
		if (err != 0)
			return (err);
		kr->keys[0] = pk;
		kr->num_keys = 1;
		return (0);
	}
#endif

	if (!atrium_boot_require_manifest_set()) {
		const char *kenv_pem = getenv("atrium.boot.pubkey");
		if (kenv_pem != NULL && kenv_pem[0] != '\0') {
			struct atrium_boot_pubkey pk;
			int err = atrium_boot_parse_spki_pem(kenv_pem,
			    strlen(kenv_pem), &pk, NULL, true);
			if (err != 0)
				return (err);
			kr->keys[0] = pk;
			kr->num_keys = 1;
			return (0);
		}
	}

	return (ENOENT);
}

static void
mark_boot_failed(const char *reason)
{
	abm_state = ABM_FAILED;
	setenv("atrium.boot.manifest_verified", "0", 1);
#ifdef EFI
	efi_tpm_mark_unmeasured();
#endif
	printf("atrium-boot: FAIL-CLOSED: %s\n", reason);
}

static int
try_activate_manifest_pair(const char *manifest_path, const char *sig_path)
{
	bool has_m = file_exists_plain(manifest_path);
	bool has_s = file_exists_plain(sig_path);
	char *m_buf = NULL, *s_buf = NULL;
	size_t m_len = 0, s_len = 0;
	struct atrium_boot_keyring kr;
	int err;

	if (!has_m && !has_s)
		return (ENOENT);

	if (!has_m || !has_s) {
		mark_boot_failed("boot.manifest or boot.manifest.sig missing");
		return (EAUTH);
	}

	err = load_boot_keyring(&kr);
	if (err != 0) {
		mark_boot_failed("failed to load pinned boot key(s)");
		return (EAUTH);
	}

	err = read_bounded_file(manifest_path, ATRIUM_BOOT_MANIFEST_MAX_BYTES,
	    &m_buf, &m_len);
	if (err != 0) {
		mark_boot_failed("failed to read boot.manifest");
		return (EAUTH);
	}

	err = read_bounded_file(sig_path, ATRIUM_BOOT_MAX_SIG_LINE_BYTES,
	    &s_buf, &s_len);
	if (err != 0) {
		free(m_buf);
		mark_boot_failed("failed to read boot.manifest.sig");
		return (EAUTH);
	}

	err = atrium_boot_verify_manifest_sig(m_buf, m_len, s_buf, s_len,
	    &kr, abm_signer_hex, sizeof(abm_signer_hex));
	if (err != 0) {
		free(s_buf);
		free(m_buf);
		mark_boot_failed("boot.manifest signature verification failed");
		return (EAUTH);
	}

	err = atrium_boot_manifest_parse(&abm_manifest, m_buf, m_len);
	if (err != 0) {
		free(s_buf);
		free(m_buf);
		mark_boot_failed("boot.manifest canonical parse failed");
		return (EAUTH);
	}

#ifdef EFI
	/* Measure canonical raw bytes once into PCR 9; Tier N returns ENODEV/ENOENT. */
	(void)efi_tpm_measure_pcr9(m_buf, m_len, ATRIUM_BOOT_MANIFEST_MAGIC);
#endif

	free(s_buf);
	free(m_buf);

	abm_state = ABM_ACTIVE;
	setenv("atrium.boot.manifest_verified", "1", 1);
	setenv("atrium.boot.release", abm_manifest.release, 1);
	setenv("atrium.boot.signer", abm_signer_hex, 1);
	atrium_boot_filter_env();
	printf("atrium-boot: verified %s (release %s, %zu files)\n",
	    manifest_path, abm_manifest.release, abm_manifest.num_files);
	return (0);
}

static bool
slot_token_ok(const char *s)
{
	size_t i, len;

	if (s == NULL || s[0] == '\0')
		return (false);
	len = strlen(s);
	if (len > 64)
		return (false);
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!is_ascii_alnum(c) && c != '.' && c != '_' && c != '-')
			return (false);
		if (c == '.' && i + 1 < len && s[i + 1] == '.')
			return (false);
	}
	return (true);
}

int
atrium_boot_init(void)
{
	const char *kern;
	char mpath[ATRIUM_BOOT_MAX_PATH_LEN + 1];
	char spath[ATRIUM_BOOT_MAX_PATH_LEN + 1];
	int err;

	if (abm_state == ABM_ACTIVE)
		return (0);
#ifdef EFI
	efi_atrium_secure_boot_init();
#endif
	if (abm_state == ABM_FAILED)
		return (EAUTH);

	/* Ensure status kenv starts unspoofed. */
	setenv("atrium.boot.manifest_verified", "0", 1);
	unsetenv("atrium.boot.release");
	unsetenv("atrium.boot.signer");
#ifdef EFI
	efi_atrium_secure_boot_init();
	efi_tpm_mark_unmeasured();
#endif

	kern = getenv("kernel");
	if (slot_token_ok(kern)) {
		snprintf(mpath, sizeof(mpath), "/boot/%s/boot.manifest", kern);
		snprintf(spath, sizeof(spath), "/boot/%s/boot.manifest.sig", kern);
		err = try_activate_manifest_pair(mpath, spath);
		if (err != ENOENT)
			return (err);
	}

	err = try_activate_manifest_pair("/boot/boot.manifest",
	    "/boot/boot.manifest.sig");
	if (err != ENOENT)
		return (err);

	/* Defer missing-manifest failure until first file_load so A/B slot
	 * manifests inside /boot/kernel.<slot>/ can still be discovered after
	 * config.lua reads nextboot.conf / loader.conf.d/atrium-ab.conf. */
	return (0);
}

static const char *
strip_dev_prefix(const char *filename)
{
	const char *rel = filename;

	if (archsw.arch_getdev != NULL)
		archsw.arch_getdev(NULL, filename, &rel);
	return (rel != NULL ? rel : filename);
}

static int
hash_and_verify_file(const char *filename)
{
	const char *rel;
	int fd;
	uint8_t buf[16384];
	uint8_t digest[ATRIUM_BOOT_SHA256_LEN];
	br_sha256_context ctx;
	ssize_t n;
	size_t total = 0;
	int err;

	rel = strip_dev_prefix(filename);
	if (!boot_path_ok(rel, strlen(rel))) {
		printf("atrium-boot: refused non-canonical path '%s'\n", filename);
		return (EAUTH);
	}

	fd = open(filename, O_RDONLY);
	if (fd < 0)
		return (errno != 0 ? errno : ENOENT);

	br_sha256_init(&ctx);
	for (;;) {
		n = read(fd, buf, sizeof(buf));
		if (n < 0) {
			err = errno != 0 ? errno : EIO;
			close(fd);
			return (err);
		}
		if (n == 0)
			break;
		if ((size_t)n > ATRIUM_BOOT_MAX_FILE_BYTES - total) {
			close(fd);
			return (EFBIG);
		}
		total += (size_t)n;
		br_sha256_update(&ctx, buf, (size_t)n);
	}
	close(fd);

	br_sha256_out(&ctx, digest);
	err = atrium_boot_manifest_check_file_hash(&abm_manifest, rel, digest);
	if (err != 0) {
		printf("atrium-boot: SHA-256/manifest check failed for '%s'\n",
		    rel);
		return (EAUTH);
	}
#ifdef EFI
	{
		bool revoked = false;
		err = efi_atrium_dbx_forbids_sha256(digest, &revoked);
		if (err != 0) {
			printf("atrium-boot: UEFI dbx verification error (%d) for '%s'\n",
			    err, rel);
			return (EAUTH);
		}
		if (revoked) {
			printf("atrium-boot: FAIL-CLOSED: '%s' SHA-256 revoked by UEFI dbx\n",
			    rel);
			return (EAUTH);
		}
	}
#endif
	return (0);
}

int
atrium_boot_on_file_load(const char *filename)
{
	if (filename == NULL)
		return (EINVAL);

#ifdef EFI
	efi_atrium_secure_boot_init();
#endif
	if (abm_state == ABM_FAILED)
		return (EAUTH);

	if (abm_state == ABM_UNINITIALIZED) {
		const char *rel = strip_dev_prefix(filename);
		const char *slash = strrchr(rel, '/');
		int err;

		if (slash != NULL && slash > rel &&
		    (size_t)(slash - rel) + 20 < ATRIUM_BOOT_MAX_PATH_LEN) {
			char mpath[ATRIUM_BOOT_MAX_PATH_LEN + 1];
			char spath[ATRIUM_BOOT_MAX_PATH_LEN + 1];
			size_t dlen = (size_t)(slash - rel);

			memcpy(mpath, rel, dlen);
			snprintf(mpath + dlen, sizeof(mpath) - dlen,
			    "/boot.manifest");
			memcpy(spath, rel, dlen);
			snprintf(spath + dlen, sizeof(spath) - dlen,
			    "/boot.manifest.sig");
			err = try_activate_manifest_pair(mpath, spath);
			if (err != ENOENT && err != 0)
				return (err);
		}

		if (abm_state == ABM_UNINITIALIZED) {
			err = try_activate_manifest_pair("/boot/boot.manifest",
			    "/boot/boot.manifest.sig");
			if (err != ENOENT && err != 0)
				return (err);
		}

		if (abm_state == ABM_UNINITIALIZED) {
			if (atrium_boot_require_manifest_set()) {
				mark_boot_failed("require_manifest=1 and no boot.manifest present");
				return (EAUTH);
			}
			abm_state = ABM_UNMANIFESTED;
			setenv("atrium.boot.manifest_verified", "0", 1);
			unsetenv("atrium.boot.release");
			unsetenv("atrium.boot.signer");
#ifdef EFI
			efi_tpm_mark_unmeasured();
#endif
			return (0);
		}
	}

	if (abm_state == ABM_UNMANIFESTED)
		return (0);

	atrium_boot_filter_env();
	return (hash_and_verify_file(filename));
}

void
atrium_boot_filter_env(void)
{
	struct env_var *ev, *next;

	if (abm_state != ABM_ACTIVE)
		return;

	for (ev = environ; ev != NULL; ev = next) {
		const char *val = ev->ev_value != NULL ? (const char *)ev->ev_value : "";
		next = ev->ev_next;
		if (!atrium_boot_env_var_allowed(&abm_manifest, ev->ev_name, val)) {
			printf("atrium-boot: filtering tunable '%s'\n",
			    ev->ev_name);
			env_discard(ev);
		}
	}
}

static bool
f_args_forbidden(const char *args)
{
	const char *p = args;

	if (args == NULL)
		return (false);

	while (*p != '\0') {
		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == '\0')
			break;
		if (*p == '-') {
			p++;
			while (*p != '\0' && *p != ' ' && *p != '\t') {
				if (*p == 's' || *p == 'd' || *p == 'g' || *p == 'a')
					return (true);
				p++;
			}
		} else {
			const char *eq = strchr(p, '=');
			const char *sp = p;
			while (*sp != '\0' && *sp != ' ' && *sp != '\t')
				sp++;
			if (eq != NULL && eq < sp) {
				char kbuf[ATRIUM_BOOT_MAX_TUNABLE_NAME + 1];
				char vbuf[ATRIUM_BOOT_MAX_TUNABLE_VALUE + 1];
				size_t klen = (size_t)(eq - p);
				size_t vlen = (size_t)(sp - (eq + 1));

				if (klen > ATRIUM_BOOT_MAX_TUNABLE_NAME ||
				    vlen > ATRIUM_BOOT_MAX_TUNABLE_VALUE)
					return (true);
				memcpy(kbuf, p, klen);
				kbuf[klen] = '\0';
				memcpy(vbuf, eq + 1, vlen);
				vbuf[vlen] = '\0';
				if (!atrium_boot_env_var_allowed(&abm_manifest,
				    kbuf, vbuf))
					return (true);
			}
			p = sp;
		}
	}
	return (false);
}

int
atrium_boot_pre_exec_check(void)
{
	struct preloaded_file *fp;

#ifdef EFI
	efi_atrium_secure_boot_init();
#endif
	if (abm_state == ABM_FAILED)
		return (EAUTH);

	if (abm_state != ABM_ACTIVE) {
		if (atrium_boot_require_manifest_set()) {
			mark_boot_failed("require_manifest=1 before kernel exec");
			return (EAUTH);
		}
		setenv("atrium.boot.manifest_verified", "0", 1);
		unsetenv("atrium.boot.release");
		unsetenv("atrium.boot.signer");
#ifdef EFI
		efi_tpm_mark_unmeasured();
#endif
		return (0);
	}

	atrium_boot_filter_env();

	for (fp = preloaded_files; fp != NULL; fp = fp->f_next) {
		if (fp->f_loader >= 0) {
			if (hash_and_verify_file(fp->f_name) != 0) {
				mark_boot_failed("preloaded binary failed manifest check");
				return (EAUTH);
			}
		}
		if (fp->f_args != NULL && f_args_forbidden(fp->f_args)) {
			mark_boot_failed("forbidden boot argument refused");
			return (EAUTH);
		}
	}

	return (0);
}

#endif /* _STANDALONE */
