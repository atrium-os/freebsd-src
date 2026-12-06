/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Atrium signed boot manifest (`atrium-boot-manifest/1`), bounded `root.toml`
 * `"boot"` P-256 key verification (BearSSL), kernel/kmod SHA-256 checking, and
 * loader tunable allowlist enforcement (`docs/spec/tpm-boot.md` §5).
 */

#ifndef _ATRIUM_BOOT_MANIFEST_H_
#define	_ATRIUM_BOOT_MANIFEST_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define	ATRIUM_BOOT_MANIFEST_MAGIC	"atrium-boot-manifest/1"
#define	ATRIUM_ROOT_SCHEMA		"atrium-catalog-root/1"

#define	ATRIUM_BOOT_MANIFEST_MAX_BYTES	(64U * 1024U)
#define	ATRIUM_BOOT_MAX_RELEASE_LEN	128U
#define	ATRIUM_BOOT_MAX_FILES		128U
#define	ATRIUM_BOOT_MAX_PATH_LEN	256U
#define	ATRIUM_BOOT_MAX_TUNABLES	32U
#define	ATRIUM_BOOT_MAX_TUNABLE_NAME	64U
#define	ATRIUM_BOOT_MAX_TUNABLE_VALUE	256U
#define	ATRIUM_BOOT_MAX_SIG_LINE_BYTES	512U
#define	ATRIUM_BOOT_MAX_ROOT_TOML_BYTES	(256U * 1024U)
#define	ATRIUM_BOOT_MAX_ROOT_KEYS	64U
#define	ATRIUM_BOOT_MAX_BOOT_KEYS	16U
#define	ATRIUM_BOOT_SHA256_LEN		32U
#define	ATRIUM_BOOT_KEY_ID_HEX_LEN	64U
#define	ATRIUM_BOOT_P256_PUBKEY_LEN	65U
#define	ATRIUM_BOOT_MAX_FILE_BYTES	(256U * 1024U * 1024U)
#define	ATRIUM_BOOT_MAX_DBX_BYTES	(256U * 1024U)

struct atrium_boot_file {
	char	path[ATRIUM_BOOT_MAX_PATH_LEN + 1];
	uint8_t	sha256[ATRIUM_BOOT_SHA256_LEN];
};

struct atrium_boot_manifest {
	char			release[ATRIUM_BOOT_MAX_RELEASE_LEN + 1];
	size_t			num_files;
	struct atrium_boot_file	files[ATRIUM_BOOT_MAX_FILES];
	size_t			num_tunables;
	char			allowed_tunables[ATRIUM_BOOT_MAX_TUNABLES][ATRIUM_BOOT_MAX_TUNABLE_NAME + 1];
	uint8_t			pcr9_digest[ATRIUM_BOOT_SHA256_LEN];
};

struct atrium_boot_pubkey {
	uint8_t	key_id[ATRIUM_BOOT_SHA256_LEN];
	char	key_id_hex[ATRIUM_BOOT_KEY_ID_HEX_LEN + 1];
	uint8_t	q[ATRIUM_BOOT_P256_PUBKEY_LEN];
};

struct atrium_boot_keyring {
	size_t				num_keys;
	struct atrium_boot_pubkey	keys[ATRIUM_BOOT_MAX_BOOT_KEYS];
};

/* Pure parsing, cryptography, and policy helpers (host + standalone). */
bool	atrium_boot_is_forbidden_tunable(const char *name);
int	atrium_boot_manifest_parse(struct atrium_boot_manifest *m,
	    const char *buf, size_t len);
int	atrium_boot_pcr9_digest(const char *buf, size_t len,
	    uint8_t out_sha256[ATRIUM_BOOT_SHA256_LEN]);
int	atrium_boot_expected_pcr9(const char *buf, size_t len,
	    uint8_t out_pcr9[ATRIUM_BOOT_SHA256_LEN]);
int	atrium_boot_parse_spki_pem(const char *pem, size_t pem_len,
	    struct atrium_boot_pubkey *out, uint8_t out_any_id[ATRIUM_BOOT_SHA256_LEN],
	    bool require_p256);
int	atrium_boot_parse_root_toml(const char *toml, size_t toml_len,
	    struct atrium_boot_keyring *out);
int	atrium_boot_verify_manifest_sig(const char *manifest_buf,
	    size_t manifest_len, const char *sig_buf, size_t sig_len,
	    const struct atrium_boot_keyring *keyring,
	    char *out_signer_hex, size_t out_signer_sz);
int	atrium_boot_manifest_check_file_hash(
	    const struct atrium_boot_manifest *m, const char *path,
	    const uint8_t actual_sha256[ATRIUM_BOOT_SHA256_LEN]);
int	atrium_boot_manifest_check_tunable(
	    const struct atrium_boot_manifest *m, const char *name,
	    const char *value);
bool	atrium_boot_env_var_allowed(const struct atrium_boot_manifest *m,
	    const char *name, const char *value);
int	atrium_boot_dbx_esl_contains_sha256(const uint8_t *esl_buf,
	    size_t esl_len, const uint8_t sha256[ATRIUM_BOOT_SHA256_LEN],
	    bool *out_found);

#ifdef _STANDALONE
/* EFI TCG2 measured boot hooks (stand/efi/libefi/efi_tpm.c). */
bool	efi_tpm_is_present(void);
void	efi_tpm_mark_unmeasured(void);
int	efi_tpm_measure_pcr9(const void *data, size_t len, const char *desc);

/* EFI Secure Boot status & dbx revocation hooks (stand/efi/libefi/efi_secureboot.c). */
void	efi_atrium_secure_boot_init(void);
bool	efi_atrium_secure_boot_enforced(void);
int	efi_atrium_dbx_forbids_sha256(
	    const uint8_t sha256[ATRIUM_BOOT_SHA256_LEN], bool *out_revoked);

/* Loader runtime integration hooks. */
int	atrium_boot_init(void);
int	atrium_boot_on_file_load(const char *filename);
int	atrium_boot_pre_exec_check(void);
void	atrium_boot_filter_env(void);
bool	atrium_boot_manifest_active(void);
bool	atrium_boot_failed(void);
bool	atrium_boot_require_manifest_set(void);
#endif

#endif /* !_ATRIUM_BOOT_MANIFEST_H_ */
