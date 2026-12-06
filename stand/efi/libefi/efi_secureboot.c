/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * UEFI Secure Boot status (SecureBoot / SetupMode) and dbx SHA-256
 * revocation checks for FreeBSD loader (`docs/spec/tpm-boot.md` §6).
 */

#include <stand.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <efi.h>
#include <efilib.h>
#include <Guid/ImageAuthentication.h>

#include "atrium_boot_manifest.h"

static EFI_GUID img_sec_db_guid = EFI_IMAGE_SECURITY_DATABASE_GUID;
static bool sb_initialized = false;
static bool sb_enforced = false;
static bool sb_setup_mode = false;

static void
stamp_sb_kenv(void)
{
	setenv("atrium.efi.secure_boot", sb_enforced ? "1" : "0", 1);
	setenv("atrium.efi.setup_mode", sb_setup_mode ? "1" : "0", 1);
}

void
efi_atrium_secure_boot_init(void)
{
	uint8_t secure_boot = 0;
	uint8_t setup_mode = 0;
	size_t sz;
	EFI_STATUS rv;

	if (sb_initialized) {
		stamp_sb_kenv();
		return;
	}

	if (RS != NULL) {
		sz = sizeof(secure_boot);
		rv = efi_global_getenv("SecureBoot", &secure_boot, &sz);
		if (rv != EFI_SUCCESS || sz != sizeof(secure_boot))
			secure_boot = 0;

		sz = sizeof(setup_mode);
		rv = efi_global_getenv("SetupMode", &setup_mode, &sz);
		if (rv != EFI_SUCCESS || sz != sizeof(setup_mode))
			setup_mode = 0;
	}

	sb_setup_mode = (setup_mode == SETUP_MODE);
	sb_enforced = (secure_boot == SECURE_BOOT_MODE_ENABLE && !sb_setup_mode);
	sb_initialized = true;
	stamp_sb_kenv();
}

bool
efi_atrium_secure_boot_enforced(void)
{
	if (!sb_initialized)
		efi_atrium_secure_boot_init();
	return (sb_enforced);
}

int
efi_atrium_dbx_forbids_sha256(const uint8_t sha256[ATRIUM_BOOT_SHA256_LEN],
    bool *out_revoked)
{
	uint8_t dummy = 0;
	uint8_t *buf;
	size_t len = 0;
	EFI_STATUS rv;
	int err;

	if (sha256 == NULL || out_revoked == NULL)
		return (EINVAL);

	*out_revoked = false;
	if (RS == NULL)
		return (0);

	rv = efi_getenv(&img_sec_db_guid, "dbx", &dummy, &len);
	if (rv == EFI_NOT_FOUND || (rv == EFI_SUCCESS && len == 0))
		return (0);
	if (rv != EFI_BUFFER_TOO_SMALL && rv != EFI_SUCCESS)
		return (efi_status_to_errno(rv));
	if (len > ATRIUM_BOOT_MAX_DBX_BYTES)
		return (EFBIG);

	buf = malloc(len);
	if (buf == NULL)
		return (ENOMEM);

	rv = efi_getenv(&img_sec_db_guid, "dbx", buf, &len);
	if (EFI_ERROR(rv)) {
		free(buf);
		return (efi_status_to_errno(rv));
	}

	err = atrium_boot_dbx_esl_contains_sha256(buf, len, sha256,
	    out_revoked);
	free(buf);
	return (err);
}
