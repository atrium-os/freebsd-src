/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * UEFI TCG2 measured boot client for Atrium boot manifest (PCR 9).
 */

#include <stand.h>
#include <string.h>
#include <sys/stddef.h>

#include <efi.h>
#include <efilib.h>
#include <Protocol/Tcg2.h>

#include "atrium_boot_manifest.h"
#include "atrium_fde.h"

static EFI_GUID tcg2_guid = EFI_TCG2_PROTOCOL_GUID;
static bool pcr9_measured = false;

_Static_assert(sizeof(EFI_TCG2_VERSION) == 2,
    "EFI_TCG2_VERSION must be 2 bytes");
_Static_assert(sizeof(EFI_TCG2_BOOT_SERVICE_CAPABILITY) == 36,
    "EFI_TCG2_BOOT_SERVICE_CAPABILITY must match EDK2 36-byte layout");
_Static_assert(sizeof(EFI_TCG2_EVENT_HEADER) == 14,
    "EFI_TCG2_EVENT_HEADER must match packed 14-byte layout");
_Static_assert(offsetof(EFI_TCG2_EVENT, Header) == 4,
    "EFI_TCG2_EVENT.Header must sit at offset 4");
_Static_assert(offsetof(EFI_TCG2_EVENT, Event) == 18,
    "EFI_TCG2_EVENT.Event must sit at offset 18");
_Static_assert(sizeof(EFI_TCG2_PROTOCOL) == 7 * sizeof(void *),
    "EFI_TCG2_PROTOCOL must contain 7 method pointers");

static EFI_TCG2_PROTOCOL *
efi_tpm_locate(void)
{
	EFI_TCG2_PROTOCOL *tcg2;
	EFI_TCG2_BOOT_SERVICE_CAPABILITY cap;
	EFI_STATUS status;

	if (BS == NULL || !boot_services_active)
		return (NULL);

	tcg2 = NULL;
	status = BS->LocateProtocol(&tcg2_guid, NULL, (VOID **)&tcg2);
	if (EFI_ERROR(status) || tcg2 == NULL)
		return (NULL);

	if (tcg2->GetCapability == NULL || tcg2->HashLogExtendEvent == NULL)
		return (NULL);

	memset(&cap, 0, sizeof(cap));
	cap.Size = sizeof(cap);
	status = tcg2->GetCapability(tcg2, &cap);
	if (EFI_ERROR(status))
		return (NULL);

	if (!cap.TPMPresentFlag)
		return (NULL);

	if ((cap.ActivePcrBanks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0)
		return (NULL);

	return (tcg2);
}

bool
efi_tpm_is_present(void)
{
	return (efi_tpm_locate() != NULL);
}

void
efi_tpm_mark_unmeasured(void)
{
	if (!pcr9_measured)
		setenv("atrium.tpm.pcr9_measured", "0", 1);
}

int
efi_tpm_measure_pcr9(const void *data, size_t len, const char *desc)
{
	EFI_TCG2_PROTOCOL *tcg2;
	EFI_TCG2_EVENT *ev;
	EFI_STATUS status;
	uint8_t ev_buf[offsetof(EFI_TCG2_EVENT, Event) + 256];
	size_t desc_len;

	if (pcr9_measured)
		return (0);

	if (data == NULL || len == 0 || len > ATRIUM_BOOT_MANIFEST_MAX_BYTES) {
		setenv("atrium.tpm.pcr9_measured", "0", 1);
		return (EINVAL);
	}

	if (desc == NULL || desc[0] == '\0')
		desc = ATRIUM_BOOT_MANIFEST_MAGIC;
	desc_len = strnlen(desc, 256);
	if (desc_len == 0) {
		setenv("atrium.tpm.pcr9_measured", "0", 1);
		return (EINVAL);
	}

	tcg2 = efi_tpm_locate();
	if (tcg2 == NULL) {
		setenv("atrium.tpm.pcr9_measured", "0", 1);
		return (ENODEV);
	}

	memset(ev_buf, 0, sizeof(ev_buf));
	ev = (EFI_TCG2_EVENT *)ev_buf;
	ev->Size = (UINT32)(offsetof(EFI_TCG2_EVENT, Event) + desc_len);
	ev->Header.HeaderSize = sizeof(EFI_TCG2_EVENT_HEADER);
	ev->Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
	ev->Header.PCRIndex = ATRIUM_TCG2_PCR9_INDEX;
	ev->Header.EventType = EV_IPL;
	memcpy(ev->Event, desc, desc_len);

	status = tcg2->HashLogExtendEvent(tcg2, 0,
	    (EFI_PHYSICAL_ADDRESS)(uintptr_t)data, (UINT64)len, ev);
	if (EFI_ERROR(status)) {
		setenv("atrium.tpm.pcr9_measured", "0", 1);
		return (efi_status_to_errno(status));
	}

	pcr9_measured = true;
	setenv("atrium.tpm.pcr9_measured", "1", 1);
	return (0);
}

int
efi_tpm_submit_command(const uint8_t *cmd, uint32_t cmd_len,
    uint8_t *rsp, uint32_t *rsp_len)
{
	EFI_TCG2_PROTOCOL *tcg2;
	EFI_TCG2_BOOT_SERVICE_CAPABILITY cap;
	EFI_STATUS status;
	uint32_t rsp_cap, wire_len;

	if (cmd == NULL || rsp == NULL || rsp_len == NULL ||
	    cmd_len < 10U || *rsp_len < 10U)
		return (EINVAL);

	tcg2 = efi_tpm_locate();
	if (tcg2 == NULL || tcg2->SubmitCommand == NULL)
		return (ENODEV);

	memset(&cap, 0, sizeof(cap));
	cap.Size = sizeof(cap);
	status = tcg2->GetCapability(tcg2, &cap);
	if (EFI_ERROR(status))
		return (efi_status_to_errno(status));

	if (cap.MaxCommandSize != 0 && cmd_len > cap.MaxCommandSize)
		return (EMSGSIZE);
	rsp_cap = *rsp_len;
	if (cap.MaxResponseSize != 0 && rsp_cap > cap.MaxResponseSize)
		rsp_cap = cap.MaxResponseSize;
	if (rsp_cap < 10U)
		return (EINVAL);

	memset(rsp, 0, rsp_cap);
	status = tcg2->SubmitCommand(tcg2, cmd_len, (UINT8 *)(uintptr_t)cmd,
	    rsp_cap, (UINT8 *)rsp);
	if (EFI_ERROR(status))
		return (efi_status_to_errno(status));

	wire_len = ((uint32_t)rsp[2] << 24) | ((uint32_t)rsp[3] << 16) |
	    ((uint32_t)rsp[4] << 8) | (uint32_t)rsp[5];
	if (wire_len < 10U || wire_len > rsp_cap)
		return (EIO);
	*rsp_len = wire_len;
	return (0);
}

int
efi_tpm_extend_pcr11(const char *posture)
{
	EFI_TCG2_PROTOCOL *tcg2;
	EFI_TCG2_EVENT *ev;
	EFI_STATUS status;
	uint8_t ev_buf[offsetof(EFI_TCG2_EVENT, Event) + 128];
	size_t plen;

	if (posture == NULL || posture[0] == '\0')
		return (EINVAL);
	plen = strnlen(posture, 128);
	if (plen == 0 || plen >= 128U)
		return (EINVAL);

	tcg2 = efi_tpm_locate();
	if (tcg2 == NULL)
		return (ENODEV);

	memset(ev_buf, 0, sizeof(ev_buf));
	ev = (EFI_TCG2_EVENT *)ev_buf;
	ev->Size = (UINT32)(offsetof(EFI_TCG2_EVENT, Event) + plen);
	ev->Header.HeaderSize = sizeof(EFI_TCG2_EVENT_HEADER);
	ev->Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
	ev->Header.PCRIndex = 11U;
	ev->Header.EventType = EV_IPL;
	memcpy(ev->Event, posture, plen);

	status = tcg2->HashLogExtendEvent(tcg2, 0,
	    (EFI_PHYSICAL_ADDRESS)(uintptr_t)posture, (UINT64)plen, ev);
	if (EFI_ERROR(status))
		return (efi_status_to_errno(status));
	return (0);
}
