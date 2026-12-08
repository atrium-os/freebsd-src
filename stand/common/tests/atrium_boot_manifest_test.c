/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Host C unit test harness for stand/common/atrium_boot_manifest.c linked
 * against BearSSL.
 */

#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "atrium_boot_manifest.h"

/* Minimal UEFI scalar shims so host tests directly verify Protocol/Tcg2.h. */
typedef uint8_t UINT8;
typedef uint16_t UINT16;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
typedef uint8_t BOOLEAN;
typedef void VOID;
typedef uintptr_t EFI_STATUS;
typedef uint64_t EFI_PHYSICAL_ADDRESS;
#define EFIAPI
#define IN
#define OUT
#include "../../efi/include/Protocol/Tcg2.h"

static const char TEST_ROOT_TOML[] =
	"schema = \"atrium-catalog-root/1\"\n"
	"name = \"Atrium\"\n"
	"version = 1\n"
	"expires = 2000000000\n"
	"threshold = 1\n"
	"\n"
	"[[key]]\n"
	"pem = \"\"\"\n"
	"-----BEGIN PUBLIC KEY-----\n"
	"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEifhMQCMEBiY8NurSRwmAjxXMOdvB\n"
	"pVS0yOwnB3rk+BB0+rzDSQW39Jd7S97KXUoElgA/9CqeI45HPbSUTf7S6g==\n"
	"-----END PUBLIC KEY-----\n"
	"\"\"\"\n"
	"roles = [\"root\"]\n"
	"\n"
	"[[key]]\n"
	"pem = \"\"\"\n"
	"-----BEGIN PUBLIC KEY-----\n"
	"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMpT/nzLEWWa+Fjo1SHCOfNdeOttq\n"
	"twSA4GzxMg7i3Il8qhVANLhA+1AGKw3dzI4pJBSVUV2L1ZDeGGwEUNHung==\n"
	"-----END PUBLIC KEY-----\n"
	"\"\"\"\n"
	"roles = [\"catalog\"]\n"
	"\n"
	"[[key]]\n"
	"pem = \"\"\"\n"
	"-----BEGIN PUBLIC KEY-----\n"
	"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4Uk3ChuXX9IqT4UN3Bo8jg41Ixea\n"
	"6UZJXQ6+1CPeINWfuhveue/Y0F/LGxSdcDsDXAv8/ZNGg+Vsre93w6CV7A==\n"
	"-----END PUBLIC KEY-----\n"
	"\"\"\"\n"
	"roles = [\"platform\"]\n"
	"prefixes = [\"org.atrium.\"]\n"
	"kinds = [\"app\", \"layer\"]\n"
	"\n"
	"[[key]]\n"
	"pem = \"\"\"\n"
	"-----BEGIN PUBLIC KEY-----\n"
	"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+52prGUffkPGwgOUveA9KqB07H5u\n"
	"sUx3A749balm+qmnYDbTdAlK87x3/aimFoRzcXtwaa2Imxxti2pchxj8Bw==\n"
	"-----END PUBLIC KEY-----\n"
	"\"\"\"\n"
	"roles = [\"boot\"]\n";

static const char TEST_MANIFEST[] =
	"atrium-boot-manifest/1\n"
	"release 16.0-ATRIUM-p5b\n"
	"file /boot/kernel/kernel "
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
	"file /boot/kernel/tessera_fs.ko "
	"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
	"allow-tunable autoboot_delay\n"
	"allow-tunable console\n"
	"allow-tunable kern.hz\n";

static const char TEST_BOOT_SIG[] =
	"31b6a47eb74dff501bbd876edc44375daec41cedbb232de85a1c320c41e7f083 "
	"MEQCIB5jf1SLP0zPClHaWXRNorIcNKZP0nLNAEb3kX2bTzWuAiAE2P8+5awH/"
	"c2C9WXQATcSt4P5JJm3VkT7jRzaM7AUAw==\n";

static const char TEST_PLAT_SIG[] =
	"39baed329c46597fa794725364c7fb35825c6bee2c68796e8d560d7943f002dc "
	"MEUCIQChKX/N+JIFehRxiyu5AZ67D5J1k3VwlF6FkHX8U3p9dQIgCV6+8+zTThU8i+"
	"h6Y6BxLttJ1mUYpJOFX3xNc4DzCK4=\n";

static const char TEST_ROGUE_SIG[] =
	"cb89f6675eb2d413571921291e35915e02639450d1f2535d5d08cc12fe3d9275 "
	"MEQCICb07M49LiTblcAfcX5Ws/bLNK3gFF4vnYrjBCBPeLoQAiB26a9Hzs5a2aCzf3"
	"Os2HZYgWeo8SKRTeMCY0WcyzQnlQ==\n";

static const uint8_t EXPECTED_PCR9_DIGEST[32] = {
	0x7e, 0x97, 0x3c, 0xa8, 0xf7, 0xe0, 0x37, 0x56,
	0x1e, 0x27, 0xea, 0xa0, 0xfc, 0x27, 0x50, 0x8c,
	0x0c, 0x2d, 0xe3, 0x2d, 0x8d, 0x00, 0xea, 0x15,
	0x92, 0x7c, 0xdf, 0xd1, 0xa0, 0x15, 0xf3, 0xfd
};

static const uint8_t EXPECTED_PCR9_VALUE[32] = {
	0xec, 0x18, 0x68, 0x50, 0x95, 0x7a, 0x0f, 0x4a,
	0xa2, 0xa4, 0x68, 0xc8, 0xdc, 0xa8, 0x41, 0x38,
	0x5a, 0xaf, 0x12, 0xb1, 0x12, 0xb4, 0x96, 0xbb,
	0x91, 0xa7, 0x0e, 0xcb, 0x6c, 0x46, 0x1b, 0x53
};

static int tests_run = 0;

static void
test_valid_fixture_and_pcr9(void)
{
	struct atrium_boot_keyring kr;
	struct atrium_boot_manifest m;
	char signer[ATRIUM_BOOT_KEY_ID_HEX_LEN + 1];
	uint8_t digest[32], pcr9[32];
	uint8_t ksha[32], tsha[32];

	assert(atrium_boot_parse_root_toml(TEST_ROOT_TOML,
	    strlen(TEST_ROOT_TOML), &kr) == 0);
	assert(kr.num_keys == 1);
	assert(strcmp(kr.keys[0].key_id_hex,
	    "31b6a47eb74dff501bbd876edc44375daec41cedbb232de85a1c320c41e7f083") == 0);

	assert(atrium_boot_verify_manifest_sig(TEST_MANIFEST,
	    strlen(TEST_MANIFEST), TEST_BOOT_SIG, strlen(TEST_BOOT_SIG),
	    &kr, signer, sizeof(signer)) == 0);
	assert(strcmp(signer, kr.keys[0].key_id_hex) == 0);

	assert(atrium_boot_manifest_parse(&m, TEST_MANIFEST,
	    strlen(TEST_MANIFEST)) == 0);
	assert(strcmp(m.release, "16.0-ATRIUM-p5b") == 0);
	assert(m.num_files == 2);
	assert(m.num_tunables == 3);

	assert(atrium_boot_pcr9_digest(TEST_MANIFEST, strlen(TEST_MANIFEST),
	    digest) == 0);
	assert(memcmp(digest, EXPECTED_PCR9_DIGEST, 32) == 0);

	assert(atrium_boot_expected_pcr9(TEST_MANIFEST, strlen(TEST_MANIFEST),
	    pcr9) == 0);
	assert(memcmp(pcr9, EXPECTED_PCR9_VALUE, 32) == 0);

	memset(ksha, 0xaa, sizeof(ksha));
	memset(tsha, 0xbb, sizeof(tsha));
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel/kernel", ksha) == 0);
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel/tessera_fs.ko", tsha) == 0);

	assert(atrium_boot_manifest_check_tunable(&m, "kern.hz", "1000") == 0);
	assert(atrium_boot_manifest_check_tunable(&m, "autoboot_delay", "2") == 0);
	assert(atrium_boot_manifest_check_tunable(&m, "console", "efi") == 0);
	tests_run++;
}

static void
test_tampered_manifest_refused(void)
{
	struct atrium_boot_keyring kr;
	char buf[sizeof(TEST_MANIFEST) + 8];
	char signer[ATRIUM_BOOT_KEY_ID_HEX_LEN + 1];

	assert(atrium_boot_parse_root_toml(TEST_ROOT_TOML,
	    strlen(TEST_ROOT_TOML), &kr) == 0);

	/* 1-byte tampered manifest release char. */
	memcpy(buf, TEST_MANIFEST, sizeof(TEST_MANIFEST));
	buf[strlen("atrium-boot-manifest/1\nrelease 1")] = '7';
	assert(atrium_boot_verify_manifest_sig(buf, strlen(TEST_MANIFEST),
	    TEST_BOOT_SIG, strlen(TEST_BOOT_SIG), &kr,
	    signer, sizeof(signer)) != 0);

	/* 1-byte tampered file hash nibble. */
	memcpy(buf, TEST_MANIFEST, sizeof(TEST_MANIFEST));
	char *pos = strstr(buf, "aaaa");
	assert(pos != NULL);
	*pos = 'c';
	assert(atrium_boot_verify_manifest_sig(buf, strlen(TEST_MANIFEST),
	    TEST_BOOT_SIG, strlen(TEST_BOOT_SIG), &kr,
	    signer, sizeof(signer)) != 0);

	/* Missing trailing newline, CRLF, NUL byte smuggling. */
	assert(atrium_boot_verify_manifest_sig(TEST_MANIFEST,
	    strlen(TEST_MANIFEST) - 1, TEST_BOOT_SIG, strlen(TEST_BOOT_SIG),
	    &kr, signer, sizeof(signer)) != 0);

	memcpy(buf, TEST_MANIFEST, sizeof(TEST_MANIFEST));
	buf[10] = '\0';
	assert(atrium_boot_verify_manifest_sig(buf, strlen(TEST_MANIFEST),
	    TEST_BOOT_SIG, strlen(TEST_BOOT_SIG), &kr,
	    signer, sizeof(signer)) != 0);

	const char *crlf =
		"atrium-boot-manifest/1\r\n"
		"release 16.0\r\n"
		"file /boot/kernel/kernel "
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
	struct atrium_boot_manifest m;
	assert(atrium_boot_manifest_parse(&m, crlf, strlen(crlf)) != 0);
	tests_run++;
}

static void
test_wrong_key_and_bad_sig_refused(void)
{
	struct atrium_boot_keyring kr;
	char sig[512];
	char signer[ATRIUM_BOOT_KEY_ID_HEX_LEN + 1];

	assert(atrium_boot_parse_root_toml(TEST_ROOT_TOML,
	    strlen(TEST_ROOT_TOML), &kr) == 0);

	/* Platform key (even though present in root.toml) must be refused. */
	assert(atrium_boot_verify_manifest_sig(TEST_MANIFEST,
	    strlen(TEST_MANIFEST), TEST_PLAT_SIG, strlen(TEST_PLAT_SIG),
	    &kr, signer, sizeof(signer)) != 0);

	/* Rogue key not in root.toml must be refused. */
	assert(atrium_boot_verify_manifest_sig(TEST_MANIFEST,
	    strlen(TEST_MANIFEST), TEST_ROGUE_SIG, strlen(TEST_ROGUE_SIG),
	    &kr, signer, sizeof(signer)) != 0);

	/* Platform sig paired with boot key id must fail ECDSA verify. */
	const char *plat_b64 = strchr(TEST_PLAT_SIG, ' ');
	assert(plat_b64 != NULL);
	snprintf(sig, sizeof(sig), "%s%s", kr.keys[0].key_id_hex, plat_b64);
	assert(atrium_boot_verify_manifest_sig(TEST_MANIFEST,
	    strlen(TEST_MANIFEST), sig, strlen(sig), &kr,
	    signer, sizeof(signer)) != 0);

	/* 1-byte tampered base64 sig. */
	snprintf(sig, sizeof(sig), "%s", TEST_BOOT_SIG);
	size_t slen = strlen(sig);
	sig[slen - 6] = (sig[slen - 6] == 'A') ? 'B' : 'A';
	assert(atrium_boot_verify_manifest_sig(TEST_MANIFEST,
	    strlen(TEST_MANIFEST), sig, slen, &kr,
	    signer, sizeof(signer)) != 0);

	/* Trailing extra token in sig line must be refused. */
	snprintf(sig, sizeof(sig), "%.*s extra\n",
	    (int)(strlen(TEST_BOOT_SIG) - 1), TEST_BOOT_SIG);
	assert(atrium_boot_verify_manifest_sig(TEST_MANIFEST,
	    strlen(TEST_MANIFEST), sig, strlen(sig), &kr,
	    signer, sizeof(signer)) != 0);

	/* NUL byte smuggling in sig line. */
	snprintf(sig, sizeof(sig), "%s", TEST_BOOT_SIG);
	sig[5] = '\0';
	assert(atrium_boot_verify_manifest_sig(TEST_MANIFEST,
	    strlen(TEST_MANIFEST), sig, strlen(TEST_BOOT_SIG), &kr,
	    signer, sizeof(signer)) != 0);
	tests_run++;
}

static void
test_tampered_or_unlisted_files_refused(void)
{
	struct atrium_boot_manifest m;
	uint8_t bad_sha[32], ksha[32];

	assert(atrium_boot_manifest_parse(&m, TEST_MANIFEST,
	    strlen(TEST_MANIFEST)) == 0);

	memset(ksha, 0xaa, sizeof(ksha));
	memcpy(bad_sha, ksha, sizeof(bad_sha));
	bad_sha[31] ^= 0x01;

	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel/kernel", bad_sha) != 0);
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel/evil.ko", ksha) != 0);
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel/../kernel/kernel", ksha) != 0);
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot//kernel/kernel", ksha) != 0);
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel/kernel/", ksha) != 0);
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "kernel", ksha) != 0);
	tests_run++;
}

static void
test_forbidden_and_unlisted_tunables_refused(void)
{
	static const char *const forbidden[] = {
		"boot_single",
		"BOOT_SINGLE",
		"boot.single",
		"kern.securelevel",
		"kern.securelevel.override",
		"kernel",
		"kernel_options",
		"kernelname",
		"bootfile",
		"module_path",
		"module_blacklist",
		"loader_conf_files",
		"nextboot_enable",
		"nextboot_conf",
		"init_path",
		"init_script",
		"init_shell",
		"init_chroot",
		"boot_ddb",
		"boot_gdb",
		"boot_kmdb",
		"ddb",
		"ddb.onpanic",
		"debug.kdb.panic",
		"security",
		"security.bsd.see_other_uids",
		"vfs.root.mountfrom",
		"atrium.fde.disable",
		"ATRIUM.FDE.UNLOCK",
		"evil_load",
		"evil_flags",
		"EVIL_LOAD",
	};
	struct atrium_boot_manifest m;
	char buf[512];
	char longval[300];
	size_t i;

	for (i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
		assert(atrium_boot_is_forbidden_tunable(forbidden[i]));
		snprintf(buf, sizeof(buf),
		    "atrium-boot-manifest/1\n"
		    "release 16.0-ATRIUM\n"
		    "file /boot/kernel/kernel "
		    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
		    "allow-tunable %s\n", forbidden[i]);
		assert(atrium_boot_manifest_parse(&m, buf, strlen(buf)) == EPERM);
	}

	assert(atrium_boot_manifest_parse(&m, TEST_MANIFEST,
	    strlen(TEST_MANIFEST)) == 0);
	assert(atrium_boot_manifest_check_tunable(&m, "hw.evil", "1") == EPERM);
	assert(atrium_boot_manifest_check_tunable(&m, "kern.hz", "1\x01") == EINVAL);
	assert(atrium_boot_manifest_check_tunable(&m, "kern.hz", "1\x7f") == EINVAL);
	memset(longval, 'a', sizeof(longval) - 1);
	longval[sizeof(longval) - 1] = '\0';
	assert(atrium_boot_manifest_check_tunable(&m, "kern.hz", longval) == EINVAL);

	/* Loader env filtering policy when manifest is active. */
	assert(!atrium_boot_env_var_allowed(&m, "boot_single", "YES"));
	assert(!atrium_boot_env_var_allowed(&m, "BOOT_SINGLE", "1"));
	assert(!atrium_boot_env_var_allowed(&m, "kern.securelevel", "-1"));
	assert(!atrium_boot_env_var_allowed(&m, "init_path", "/bin/sh"));
	assert(!atrium_boot_env_var_allowed(&m, "ddb.enable", "1"));
	assert(!atrium_boot_env_var_allowed(&m, "debug.kdb.panic", "1"));
	assert(!atrium_boot_env_var_allowed(&m, "security.jail.allow_raw", "1"));
	assert(!atrium_boot_env_var_allowed(&m, "evil_load", "YES"));
	assert(!atrium_boot_env_var_allowed(&m, "kernel_options", "-s"));
	assert(!atrium_boot_env_var_allowed(&m, "hw.unlisted_sysctl", "1"));
	assert(atrium_boot_env_var_allowed(&m, "kern.hz", "1000"));
	assert(atrium_boot_env_var_allowed(&m, "console", "efi,comconsole"));
	assert(atrium_boot_env_var_allowed(&m, "atrium.tpm.pcr9_measured", "1"));
	tests_run++;
}

static void
test_bounds_and_canonical_order(void)
{
	struct atrium_boot_manifest m;
	char *big;
	size_t pos = 0;
	size_t i;

	/* Oversized manifest (> 64 KiB) refused. */
	big = malloc(ATRIUM_BOOT_MANIFEST_MAX_BYTES + 1024);
	assert(big != NULL);
	memcpy(big, TEST_MANIFEST, strlen(TEST_MANIFEST));
	memset(big + strlen(TEST_MANIFEST), 'a',
	    ATRIUM_BOOT_MANIFEST_MAX_BYTES + 1 - strlen(TEST_MANIFEST));
	big[ATRIUM_BOOT_MANIFEST_MAX_BYTES] = '\n';
	assert(atrium_boot_manifest_parse(&m, big,
	    ATRIUM_BOOT_MANIFEST_MAX_BYTES + 1) == EINVAL);

	/* > 128 files refused. */
	pos = (size_t)snprintf(big, ATRIUM_BOOT_MANIFEST_MAX_BYTES + 1024,
	    "atrium-boot-manifest/1\nrelease 16.0\n"
	    "file /boot/kernel/kernel "
	    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
	for (i = 0; i < ATRIUM_BOOT_MAX_FILES; i++) {
		pos += (size_t)snprintf(big + pos, 256,
		    "file /boot/modules/m%03zu.ko "
		    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
		    i);
	}
	assert(atrium_boot_manifest_parse(&m, big, pos) == EFBIG);

	/* > 32 tunables refused. */
	pos = (size_t)snprintf(big, 256,
	    "atrium-boot-manifest/1\nrelease 16.0\n"
	    "file /boot/kernel/kernel "
	    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
	for (i = 0; i <= ATRIUM_BOOT_MAX_TUNABLES; i++) {
		pos += (size_t)snprintf(big + pos, 128,
		    "allow-tunable kern.t%02zu\n", i);
	}
	assert(atrium_boot_manifest_parse(&m, big, pos) == EFBIG);
	free(big);

	/* Unsorted files refused. */
	const char *unsorted_files =
		"atrium-boot-manifest/1\n"
		"release 16.0\n"
		"file /boot/modules/z.ko "
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
		"file /boot/kernel/kernel "
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
	assert(atrium_boot_manifest_parse(&m, unsorted_files,
	    strlen(unsorted_files)) == EINVAL);

	/* Duplicate files refused. */
	const char *dup_files =
		"atrium-boot-manifest/1\n"
		"release 16.0\n"
		"file /boot/kernel/kernel "
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
		"file /boot/kernel/kernel "
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
	assert(atrium_boot_manifest_parse(&m, dup_files,
	    strlen(dup_files)) == EINVAL);

	/* File after allow-tunable refused. */
	const char *file_after_tun =
		"atrium-boot-manifest/1\n"
		"release 16.0\n"
		"allow-tunable kern.hz\n"
		"file /boot/kernel/kernel "
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
	assert(atrium_boot_manifest_parse(&m, file_after_tun,
	    strlen(file_after_tun)) == EINVAL);

	/* Missing kernel entry refused. */
	const char *no_kern =
		"atrium-boot-manifest/1\n"
		"release 16.0\n"
		"file /boot/modules/a.ko "
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
	assert(atrium_boot_manifest_parse(&m, no_kern,
	    strlen(no_kern)) == EINVAL);
	tests_run++;
}

static void
test_root_toml_adversarial(void)
{
	struct atrium_boot_keyring kr;
	char buf[8192];

	/* Boot key with extra role refused. */
	snprintf(buf, sizeof(buf), "%s", TEST_ROOT_TOML);
	char *p = strstr(buf, "roles = [\"boot\"]");
	assert(p != NULL);
	memcpy(p, "roles = [\"boot\", \"platform\"]\n", 29);
	/* Build clean bad root.toml with mixed role on boot key. */
	const char *mixed_boot =
		"schema = \"atrium-catalog-root/1\"\n"
		"name = \"Atrium\"\nversion = 1\nexpires = 2000000000\nthreshold = 1\n"
		"[[key]]\npem = \"\"\"\n-----BEGIN PUBLIC KEY-----\n"
		"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEifhMQCMEBiY8NurSRwmAjxXMOdvB\n"
		"pVS0yOwnB3rk+BB0+rzDSQW39Jd7S97KXUoElgA/9CqeI45HPbSUTf7S6g==\n"
		"-----END PUBLIC KEY-----\n\"\"\"\nroles = [\"root\"]\n"
		"[[key]]\npem = \"\"\"\n-----BEGIN PUBLIC KEY-----\n"
		"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMpT/nzLEWWa+Fjo1SHCOfNdeOttq\n"
		"twSA4GzxMg7i3Il8qhVANLhA+1AGKw3dzI4pJBSVUV2L1ZDeGGwEUNHung==\n"
		"-----END PUBLIC KEY-----\n\"\"\"\nroles = [\"catalog\"]\n"
		"[[key]]\npem = \"\"\"\n-----BEGIN PUBLIC KEY-----\n"
		"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+52prGUffkPGwgOUveA9KqB07H5u\n"
		"sUx3A749balm+qmnYDbTdAlK87x3/aimFoRzcXtwaa2Imxxti2pchxj8Bw==\n"
		"-----END PUBLIC KEY-----\n\"\"\"\nroles = [\"boot\", \"platform\"]\n";
	assert(atrium_boot_parse_root_toml(mixed_boot, strlen(mixed_boot), &kr) != 0);

	/* Boot key with prefixes scope refused. */
	snprintf(buf, sizeof(buf), "%sprefixes = [\"org.atrium.\"]\n",
	    TEST_ROOT_TOML);
	assert(atrium_boot_parse_root_toml(buf, strlen(buf), &kr) == EPERM);

	/* Boot key with devices = true refused. */
	snprintf(buf, sizeof(buf), "%sdevices = true\n", TEST_ROOT_TOML);
	assert(atrium_boot_parse_root_toml(buf, strlen(buf), &kr) == EPERM);

	/* Root.toml with no boot keys refused. */
	snprintf(buf, sizeof(buf), "%s", TEST_ROOT_TOML);
	p = strstr(buf, "roles = [\"boot\"]");
	assert(p != NULL);
	memcpy(p, "roles = [\"platform\"]", 20);
	/* Keep lengths balanced by rewriting cleanly. */
	const char *no_boot =
		"schema = \"atrium-catalog-root/1\"\n"
		"name = \"Atrium\"\nversion = 1\nexpires = 2000000000\nthreshold = 1\n"
		"[[key]]\npem = \"\"\"\n-----BEGIN PUBLIC KEY-----\n"
		"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEifhMQCMEBiY8NurSRwmAjxXMOdvB\n"
		"pVS0yOwnB3rk+BB0+rzDSQW39Jd7S97KXUoElgA/9CqeI45HPbSUTf7S6g==\n"
		"-----END PUBLIC KEY-----\n\"\"\"\nroles = [\"root\"]\n"
		"[[key]]\npem = \"\"\"\n-----BEGIN PUBLIC KEY-----\n"
		"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMpT/nzLEWWa+Fjo1SHCOfNdeOttq\n"
		"twSA4GzxMg7i3Il8qhVANLhA+1AGKw3dzI4pJBSVUV2L1ZDeGGwEUNHung==\n"
		"-----END PUBLIC KEY-----\n\"\"\"\nroles = [\"catalog\"]\n";
	assert(atrium_boot_parse_root_toml(no_boot, strlen(no_boot), &kr) == EAUTH);

	/* Oversized root.toml refused. */
	char *big = malloc(ATRIUM_BOOT_MAX_ROOT_TOML_BYTES + 16);
	assert(big != NULL);
	memcpy(big, TEST_ROOT_TOML, strlen(TEST_ROOT_TOML));
	memset(big + strlen(TEST_ROOT_TOML), '\n',
	    ATRIUM_BOOT_MAX_ROOT_TOML_BYTES + 1 - strlen(TEST_ROOT_TOML));
	assert(atrium_boot_parse_root_toml(big,
	    ATRIUM_BOOT_MAX_ROOT_TOML_BYTES + 1, &kr) == EINVAL);
	free(big);
	tests_run++;
}

static void
test_tcg2_abi_layout(void)
{
	struct atrium_boot_manifest m;
	const char *slot_a_manifest =
		"atrium-boot-manifest/1\n"
		"release 16.0-ATRIUM-slotA\n"
		"file /boot/kernel.A/kernel "
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
		"file /boot/kernel.A/tessera_fs.ko "
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";

	_Static_assert(sizeof(EFI_TCG2_VERSION) == 2,
	    "EFI_TCG2_VERSION size mismatch");
	_Static_assert(sizeof(EFI_TCG2_BOOT_SERVICE_CAPABILITY) == 36,
	    "EFI_TCG2_BOOT_SERVICE_CAPABILITY size mismatch");
	_Static_assert(sizeof(EFI_TCG2_EVENT_HEADER) == 14,
	    "EFI_TCG2_EVENT_HEADER size mismatch");
	_Static_assert(offsetof(EFI_TCG2_EVENT, Header) == 4,
	    "EFI_TCG2_EVENT.Header offset mismatch");
	_Static_assert(offsetof(EFI_TCG2_EVENT, Event) == 18,
	    "EFI_TCG2_EVENT.Event offset mismatch");
	_Static_assert(sizeof(EFI_TCG2_PROTOCOL) == 7 * sizeof(void *),
	    "EFI_TCG2_PROTOCOL size mismatch");

	assert(sizeof(EFI_TCG2_BOOT_SERVICE_CAPABILITY) == 36);
	assert(offsetof(EFI_TCG2_BOOT_SERVICE_CAPABILITY, TPMPresentFlag) == 16);
	assert(offsetof(EFI_TCG2_BOOT_SERVICE_CAPABILITY, MaxCommandSize) == 18);
	assert(offsetof(EFI_TCG2_BOOT_SERVICE_CAPABILITY, ActivePcrBanks) == 32);
	assert(sizeof(EFI_TCG2_EVENT_HEADER) == 14);
	assert(offsetof(EFI_TCG2_EVENT, Header) == 4);
	assert(offsetof(EFI_TCG2_EVENT, Event) == 18);
	assert(EV_IPL == 0x0000000DU);
	assert(ATRIUM_TCG2_PCR9_INDEX == 9U);

	/* Verify A/B slot kernel path (/boot/kernel.A/kernel) parses cleanly. */
	assert(atrium_boot_manifest_parse(&m, slot_a_manifest,
	    strlen(slot_a_manifest)) == 0);
	assert(strcmp(m.release, "16.0-ATRIUM-slotA") == 0);
	assert(m.num_files == 2);
	tests_run++;
}

static void
put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void
test_dbx_esl_sha256(void)
{
	static const uint8_t sha256_guid[16] = {
		0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40,
		0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
	};
	static const uint8_t x509_guid[16] = {
		0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a,
		0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
	};
	uint8_t target[ATRIUM_BOOT_SHA256_LEN];
	uint8_t other[ATRIUM_BOOT_SHA256_LEN];
	uint8_t esl[256];
	bool found = true;

	memset(target, 0x5a, sizeof(target));
	memset(other, 0x3c, sizeof(other));

	/* Empty dbx cleanly reports not found. */
	assert(atrium_boot_dbx_esl_contains_sha256(esl, 0, target, &found) == 0);
	assert(!found);

	/* Multi-list ESL: X.509 list (skipped) followed by 2-entry SHA-256 list. */
	memset(esl, 0, sizeof(esl));
	/* List 0: X.509 list of total size 48 (28 header + 20 payload), sig_size = 20. */
	memcpy(esl, x509_guid, 16);
	put_le32(esl + 16, 48U);
	put_le32(esl + 20, 0U);
	put_le32(esl + 24, 20U);
	/* List 1 at off=48: SHA-256 list of 2 entries (28 + 2 * 48 = 124). */
	memcpy(esl + 48, sha256_guid, 16);
	put_le32(esl + 48 + 16, 124U);
	put_le32(esl + 48 + 20, 0U);
	put_le32(esl + 48 + 24, 48U);
	memcpy(esl + 48 + 28 + 16, other, 32);
	memcpy(esl + 48 + 28 + 48 + 16, target, 32);

	found = false;
	assert(atrium_boot_dbx_esl_contains_sha256(esl, 48 + 124, target, &found) == 0);
	assert(found);

	memset(other, 0x7e, sizeof(other));
	assert(atrium_boot_dbx_esl_contains_sha256(esl, 48 + 124, other, &found) == 0);
	assert(!found);

	/* Truncated / malformed headers fail closed with EINVAL. */
	assert(atrium_boot_dbx_esl_contains_sha256(esl, 48 + 100, target, &found) == EINVAL);
	assert(atrium_boot_dbx_esl_contains_sha256(esl, 12, target, &found) == EINVAL);

	/* Bad SHA-256 SignatureHeaderSize or SignatureSize fails closed. */
	put_le32(esl + 48 + 20, 4U);
	assert(atrium_boot_dbx_esl_contains_sha256(esl, 48 + 124, target, &found) == EINVAL);
	put_le32(esl + 48 + 20, 0U);
	put_le32(esl + 48 + 24, 49U);
	assert(atrium_boot_dbx_esl_contains_sha256(esl, 48 + 124, target, &found) == EINVAL);

	/* Oversized dbx payload fails closed. */
	assert(atrium_boot_dbx_esl_contains_sha256(esl, ATRIUM_BOOT_MAX_DBX_BYTES + 1,
	    target, &found) == EINVAL);
	tests_run++;
}

static void
test_ab_slot_canonical_hash_check(void)
{
	struct atrium_boot_manifest m;
	const char *canon_manifest =
		"atrium-boot-manifest/1\n"
		"release 16.0-ATRIUM-ab\n"
		"file /boot/kernel/kernel "
		"1111111111111111111111111111111111111111111111111111111111111111\n"
		"file /boot/kernel/tessera_fs.ko "
		"2222222222222222222222222222222222222222222222222222222222222222\n";
	uint8_t h_kern[ATRIUM_BOOT_SHA256_LEN];
	uint8_t h_bad[ATRIUM_BOOT_SHA256_LEN];
	uint8_t h_kmod[ATRIUM_BOOT_SHA256_LEN];

	memset(h_kern, 0x11, sizeof(h_kern));
	memset(h_bad, 0x99, sizeof(h_bad));
	memset(h_kmod, 0x22, sizeof(h_kmod));

	assert(atrium_boot_manifest_parse(&m, canon_manifest,
	    strlen(canon_manifest)) == 0);

	/* Canonical /boot/kernel/ entries match /boot/kernel.A/ and /boot/kernel.B/. */
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel/kernel", h_kern) == 0);
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel.A/kernel", h_kern) == 0);
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel.B/kernel", h_kern) == 0);
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel.B/tessera_fs.ko", h_kmod) == 0);

	/* Wrong hash on slot B refuses with EAUTH. */
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel.B/kernel", h_bad) == EAUTH);

	/* Arbitrary other slot prefix (/boot/kernel.C/) is refused with EAUTH. */
	assert(atrium_boot_manifest_check_file_hash(&m,
	    "/boot/kernel.C/kernel", h_kern) == EAUTH);

	tests_run++;
}

int
main(void)
{
	test_valid_fixture_and_pcr9();
	test_tampered_manifest_refused();
	test_wrong_key_and_bad_sig_refused();
	test_tampered_or_unlisted_files_refused();
	test_forbidden_and_unlisted_tunables_refused();
	test_bounds_and_canonical_order();
	test_root_toml_adversarial();
	test_tcg2_abi_layout();
	test_dbx_esl_sha256();
	test_ab_slot_canonical_hash_check();
	printf("atrium_boot_manifest_test: %d/%d test suites passed\n",
	    tests_run, tests_run);
	return (0);
}
