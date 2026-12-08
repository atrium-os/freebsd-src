/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Tessera FDE standalone loader definitions, header/HWM parsers,
 * HKDF key derivation, and TPM2 salted-CFB unseal interface
 * (docs/spec/tessera-fde.md).
 */

#ifndef _ATRIUM_FDE_H_
#define	_ATRIUM_FDE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define	ATRIUM_FDE_HDR_MAGIC		"ATRMFDE1"
#define	ATRIUM_FDE_HWM_MAGIC		"ATRMHWM1"
#define	ATRIUM_FDE_HDR_VERSION		1U
#define	ATRIUM_FDE_HWM_VERSION		1U

#define	ATRIUM_FDE_HDR_SIZE		6576U
#define	ATRIUM_FDE_HWM_SIZE		128U
#define	ATRIUM_FDE_MAX_FILE_BYTES	16384U

#define	ATRIUM_FDE_MAX_VOLS		4U
#define	ATRIUM_FDE_MAX_SLOTS		8U

#define	ATRIUM_FDE_HDR_ROOT_REQUIRED	(1U << 0)
#define	ATRIUM_FDE_HDR_TPM_PINNED	(1U << 1)
#define	ATRIUM_FDE_HDR_HAS_NV_HWM	(1U << 2)

#define	ATRIUM_FDE_SLOT_UNUSED		0U
#define	ATRIUM_FDE_SLOT_PASSPHRASE	1U
#define	ATRIUM_FDE_SLOT_TPM2		2U
#define	ATRIUM_FDE_SLOT_RECOVERY	3U

#define	ATRIUM_FDE_KDF_NONE		0U
#define	ATRIUM_FDE_KDF_ARGON2ID		1U

#define	ATRIUM_FDE_SLOT_TPM_PIN_REQUIRED (1U << 0)
#define	ATRIUM_FDE_SLOT_TPM_PCR7_BOUND	(1U << 1)

#define	ATRIUM_FDE_SUITE_XAES_256_GCM	1U
#define	ATRIUM_FDE_SUITE_XCHACHA20_POLY	2U

#define	ATRIUM_FDE_NV_HWM_INDEX		0x01800041U
#define	ATRIUM_FDE_POLICY_REF		"atrium-fde-v1"

#define	ATRIUM_FDE_ROLE_ROOT		1U
#define	ATRIUM_FDE_ROLE_ROOT_A		2U
#define	ATRIUM_FDE_ROLE_ROOT_B		3U
#define	ATRIUM_FDE_ROLE_DATA		4U

struct atrium_fde_vol_entry {
	uint8_t  role;
	uint8_t  pad[3];
	uint8_t  uuid[16];
	uint8_t  key_id[16];
	char     gpt_label[28];
};

struct atrium_fde_key_slot {
	uint8_t  slot_type;
	uint8_t  kdf_alg;
	uint16_t slot_flags;
	uint32_t argon2_mem_kib;
	uint32_t argon2_time;
	uint32_t argon2_lanes;
	uint8_t  salt[16];
	uint8_t  wrapped_key[72];	/* nonce[24] || ct[32] || tag[16] */
	uint16_t tpm_pub_len;
	uint16_t tpm_priv_len;
	uint8_t  tpm_policy_ref_len;
	uint8_t  pad[3];
	uint8_t  tpm_policy_ref[32];
	uint8_t  tpm_pub[256];
	uint8_t  tpm_priv[256];
	uint8_t  reserved[112];
};

struct atrium_fde_hdr {
	uint8_t  magic[8];
	uint32_t version;
	uint32_t flags;
	uint8_t  fde_key_id[16];
	uint8_t  fde_check[32];
	uint32_t tpm_nv_index;
	uint8_t  enc_suite;
	uint8_t  pad[3];
	uint8_t  srk_pub_x[32];
	uint8_t  srk_pub_y[32];
	uint8_t  nvols;
	uint8_t  nslots;
	uint8_t  reserved[6];
	struct atrium_fde_vol_entry vols[ATRIUM_FDE_MAX_VOLS];
	struct atrium_fde_key_slot slots[ATRIUM_FDE_MAX_SLOTS];
	uint8_t  hdr_mac[32];
};

struct atrium_fde_hwm {
	uint8_t  magic[8];
	uint32_t version;
	uint32_t pad;
	uint8_t  fde_key_id[16];
	uint64_t nv_counter;
	uint64_t gen_root;
	uint64_t gen_root_a;
	uint64_t gen_root_b;
	uint64_t gen_data;
	uint8_t  reserved[24];
	uint8_t  hwm_mac[32];
};

#ifndef __cplusplus
_Static_assert(sizeof(struct atrium_fde_vol_entry) == 64,
    "atrium_fde_vol_entry must be 64 bytes");
_Static_assert(sizeof(struct atrium_fde_key_slot) == 768,
    "atrium_fde_key_slot must be 768 bytes");
_Static_assert(sizeof(struct atrium_fde_hdr) == ATRIUM_FDE_HDR_SIZE,
    "atrium_fde_hdr must be 6576 bytes");
_Static_assert(sizeof(struct atrium_fde_hwm) == ATRIUM_FDE_HWM_SIZE,
    "atrium_fde_hwm must be 128 bytes");
#endif

/* Pure crypto & format helpers (stand/common/atrium_fde_hdr.c). */
void	atrium_fde_bzero(void *p, size_t n);
int	atrium_fde_ct_eq(const uint8_t *a, const uint8_t *b, size_t n);
void	atrium_fde_sha256(const void *data, size_t len, uint8_t out[32]);
void	atrium_fde_hmac_sha256(const uint8_t *key, size_t key_len,
	    const uint8_t *data, size_t data_len, uint8_t out[32]);
void	atrium_fde_hkdf_sha256(const uint8_t *salt, size_t salt_len,
	    const uint8_t *ikm, size_t ikm_len,
	    const uint8_t *info, size_t info_len,
	    uint8_t *okm, size_t okm_len);

void	atrium_fde_derive_subkeys(const uint8_t fde_mk[32],
	    const uint8_t fde_key_id[16], uint8_t out_k_hdr[32],
	    uint8_t out_fde_check[32]);

int	atrium_fde_parse_hdr(const uint8_t *buf, size_t len,
	    struct atrium_fde_hdr *out);
int	atrium_fde_verify_hdr(const uint8_t raw[ATRIUM_FDE_HDR_SIZE],
	    const struct atrium_fde_hdr *hdr, const uint8_t fde_mk[32],
	    uint8_t out_k_hdr[32]);

int	atrium_fde_parse_verify_hwm(const uint8_t *buf, size_t len,
	    const struct atrium_fde_hdr *hdr, const uint8_t k_hdr[32],
	    struct atrium_fde_hwm *out);

int	atrium_fde_unwrap_slot_aead(const struct atrium_fde_hdr *hdr,
	    const struct atrium_fde_key_slot *slot, const uint8_t kek[32],
	    uint8_t out_mk[32]);
int	atrium_fde_unwrap_passphrase_slot(const struct atrium_fde_hdr *hdr,
	    const struct atrium_fde_key_slot *slot, const uint8_t *secret,
	    size_t secret_len, uint8_t out_mk[32]);

int	atrium_fde_encode_recovery_key(const uint8_t raw_key[16],
	    char *out_str, size_t out_sz);
int	atrium_fde_decode_recovery_key(const char *input,
	    uint8_t out_key[16]);

/*
 * TPM2 salted-CFB unseal and NV counter transport abstraction
 * (implemented cleanly for both UEFI TCG2 and host swtpm unit tests).
 */
typedef int (*atrium_tpm_submit_fn)(void *ctx, const uint8_t *cmd,
	    uint32_t cmd_len, uint8_t *rsp, uint32_t *rsp_len);
typedef int (*atrium_rng_fn)(void *ctx, uint8_t *out, size_t len);

struct atrium_fde_tpm_ops {
	atrium_tpm_submit_fn submit;
	atrium_rng_fn        rng;
	void                *ctx;
};

int	atrium_fde_tpm_unseal_slot(const struct atrium_fde_tpm_ops *ops,
	    const struct atrium_fde_hdr *hdr,
	    const struct atrium_fde_key_slot *slot,
	    const uint8_t *policy_buf, size_t policy_len,
	    const uint8_t *pin, size_t pin_len,
	    uint8_t out_mk[32], uint32_t *out_tpm_rc);

int	atrium_fde_tpm_nv_read_u64(const struct atrium_fde_tpm_ops *ops,
	    uint32_t nv_index, uint64_t *out_val, uint32_t *out_tpm_rc);

#ifdef _STANDALONE
struct preloaded_file;

int	atrium_fde_unlock(void);
void	atrium_fde_export_key_metadata(struct preloaded_file *kfp);
bool	atrium_fde_is_active(void);
bool	atrium_fde_requires_root(void);
const char *atrium_fde_posture(void);

int	efi_tpm_submit_command(const uint8_t *cmd, uint32_t cmd_len,
	    uint8_t *rsp, uint32_t *rsp_len);
int	efi_tpm_extend_pcr11(const char *posture);
#endif

#endif /* !_ATRIUM_FDE_H_ */
