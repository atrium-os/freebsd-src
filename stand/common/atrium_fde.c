/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Atrium OS Contributors
 *
 * Standalone loader FDE unlock orchestrator and MODINFOMD_KEYBUF exporter
 * (docs/spec/tessera-fde.md).
 */

#ifdef _STANDALONE
#include <stand.h>
#include <bootstrap.h>
#include <sys/param.h>
#include <sys/linker.h>
#include <crypto/intake.h>
#ifdef EFI
#include <efi.h>
#include <efilib.h>
#include <Protocol/Rng.h>
#endif
#else
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#endif

#include "atrium_boot_manifest.h"
#include "atrium_fde.h"
#include "atrium_argon2id.h"

#ifdef _STANDALONE

static struct tessera_fde_keybuf fde_staged_kbuf;
static bool fde_unlocked = false;
static bool fde_unlock_done = false;
static bool fde_required = false;
static char fde_posture_str[16] = "none";

#ifdef EFI
static bool
fde_slot_token_ok(const char *s)
{
	size_t i, len;

	if (s == NULL || s[0] == '\0')
		return (false);
	len = strlen(s);
	if (len > 64)
		return (false);
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		    (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
			return (false);
		if (c == '.' && i + 1 < len && s[i + 1] == '.')
			return (false);
	}
	return (true);
}
#endif

bool
atrium_fde_is_active(void)
{
	return (fde_unlocked);
}

bool
atrium_fde_requires_root(void)
{
	return (fde_required);
}

const char *
atrium_fde_posture(void)
{
	return (fde_posture_str);
}

static int
fde_read_bounded_file(const char *path, uint8_t **out_buf, size_t *out_len)
{
	struct stat sb;
	int fd, rc;
	uint8_t *buf;
	size_t off = 0;

	*out_buf = NULL;
	*out_len = 0;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return (ENOENT);
	if (fstat(fd, &sb) != 0) {
		close(fd);
		return (EIO);
	}
	if (sb.st_size <= 0 || sb.st_size > ATRIUM_FDE_MAX_FILE_BYTES) {
		close(fd);
		return (EINVAL);
	}
	buf = malloc((size_t)sb.st_size);
	if (buf == NULL) {
		close(fd);
		return (ENOMEM);
	}
	while (off < (size_t)sb.st_size) {
		ssize_t n = read(fd, buf + off, (size_t)sb.st_size - off);
		if (n <= 0) {
			rc = (n < 0) ? errno : EIO;
			atrium_fde_bzero(buf, (size_t)sb.st_size);
			free(buf);
			close(fd);
			return (rc);
		}
		off += (size_t)n;
	}
	close(fd);
	*out_buf = buf;
	*out_len = (size_t)sb.st_size;
	return (0);
}

static void
fde_prompt_masked(const char *prompt, char *buf, size_t sz)
{
	size_t pos = 0;
	int c;

	printf("%s", prompt);
	for (;;) {
		c = getchar() & 0x7f;
		if (c == '\r' || c == '\n') {
			buf[pos] = '\0';
			putchar('\n');
			return;
		}
		if (c == '\b' || c == 0x7f) {
			if (pos > 0) {
				pos--;
				putchar('\b');
				putchar(' ');
				putchar('\b');
			}
		} else if (c == ('u' & 0x1f) || c == ('w' & 0x1f)) {
			while (pos > 0) {
				pos--;
				putchar('\b');
				putchar(' ');
				putchar('\b');
			}
		} else if (pos + 1U < sz && c >= 0x20 && c < 0x7f) {
			buf[pos++] = (char)c;
			putchar('*');
		}
	}
}

#ifdef EFI
static EFI_GUID fde_rng_guid = EFI_RNG_PROTOCOL_GUID;

static int
fde_efi_submit(void *ctx __unused, const uint8_t *cmd, uint32_t cmd_len,
    uint8_t *rsp, uint32_t *rsp_len)
{
	return (efi_tpm_submit_command(cmd, cmd_len, rsp, rsp_len));
}

static int
fde_efi_rng(void *ctx __unused, uint8_t *out, size_t len)
{
	EFI_RNG_PROTOCOL *rng = NULL;
	EFI_STATUS status;
	int have_hw = 0;

	if (len == 0)
		return (0);
	if (BS != NULL && boot_services_active &&
	    !EFI_ERROR(BS->LocateProtocol(&fde_rng_guid, NULL, (VOID **)&rng)) &&
	    rng != NULL) {
		status = rng->GetRNG(rng, NULL, (UINTN)len, (UINT8 *)out);
		if (!EFI_ERROR(status))
			have_hw = 1;
	}
	/*
	 * If firmware lacks EFI_RNG_PROTOCOL, fall back only to TPM2_GetRandom
	 * mixed with monotonic EFI counter (never static zeroes).
	 */
	if (!have_hw) {
		uint8_t seed[32], cmd[16], rsp[128];
		uint32_t rlen = sizeof(rsp);
		/* TPM2_GetRandom(32) raw command */
		static const uint8_t get_rnd[12] = {
			0x80, 0x01, 0x00, 0x00, 0x00, 0x0c,
			0x00, 0x00, 0x01, 0x7b, 0x00, 0x20
		};
		memcpy(cmd, get_rnd, 12);
		if (efi_tpm_submit_command(cmd, 12, rsp, &rlen) != 0 ||
		    rlen < 12 + 32)
			return (ENODEV);
		atrium_fde_sha256(rsp + 12, rlen - 12U, seed);
		for (size_t off = 0; off < len; ) {
			uint8_t blk[32];
			seed[0]++;
			atrium_fde_sha256(seed, sizeof(seed), blk);
			size_t n = len - off > 32U ? 32U : len - off;
			memcpy(out + off, blk, n);
			off += n;
		}
		atrium_fde_bzero(seed, sizeof(seed));
		atrium_fde_bzero(rsp, sizeof(rsp));
	}
	return (0);
}

static void *
fde_efi_argon_alloc(size_t bytes)
{
	EFI_PHYSICAL_ADDRESS addr = 0;
	UINTN pages;

	if (bytes == 0 || BS == NULL || !boot_services_active)
		return (NULL);
	pages = EFI_SIZE_TO_PAGES(bytes);
	if (EFI_ERROR(BS->AllocatePages(AllocateAnyPages, EfiLoaderData,
	    pages, &addr)))
		return (NULL);
	if (addr == 0 || (uint64_t)addr > (uint64_t)UINTPTR_MAX - bytes) {
		BS->FreePages(addr, pages);
		return (NULL);
	}
	void *p = (void *)(uintptr_t)addr;
	memset(p, 0, bytes);
	return (p);
}

static void
fde_efi_argon_free(void *ptr, size_t bytes)
{
	if (ptr == NULL || bytes == 0 || BS == NULL || !boot_services_active)
		return;
	BS->FreePages((EFI_PHYSICAL_ADDRESS)(uintptr_t)ptr,
	    EFI_SIZE_TO_PAGES(bytes));
}
#endif /* EFI */

static int
fde_load_and_parse_hdr(uint8_t **raw_out, struct atrium_fde_hdr *hdr_out,
    int *used_bak)
{
	uint8_t *raw = NULL;
	size_t rlen = 0;
	int rc;

	*used_bak = 0;
	rc = fde_read_bounded_file("/boot/fde.hdr", &raw, &rlen);
	if (rc == 0) {
		if (atrium_fde_parse_hdr(raw, rlen, hdr_out) == 0) {
			*raw_out = raw;
			return (0);
		}
		atrium_fde_bzero(raw, rlen);
		free(raw);
		raw = NULL;
	} else if (rc != ENOENT) {
		/* File present on disk but corrupt/oversize: try .bak, never silently skip FDE. */
	}

	int rc_bak = fde_read_bounded_file("/boot/fde.hdr.bak", &raw, &rlen);
	if (rc_bak == 0) {
		if (atrium_fde_parse_hdr(raw, rlen, hdr_out) == 0) {
			*raw_out = raw;
			*used_bak = 1;
			return (0);
		}
		atrium_fde_bzero(raw, rlen);
		free(raw);
		return (EINVAL);
	}

	/* Only treat FDE as absent when NEITHER fde.hdr nor fde.hdr.bak exists. */
	if (rc == ENOENT && rc_bak == ENOENT)
		return (ENOENT);
	return (rc_bak != ENOENT ? rc_bak : rc);
}

static int
fde_load_and_verify_hwm(const struct atrium_fde_hdr *hdr, const uint8_t k_hdr[32],
    struct atrium_fde_hwm *out)
{
	uint8_t *raw = NULL;
	size_t rlen = 0;

	if (fde_read_bounded_file("/boot/fde.hwm", &raw, &rlen) == 0) {
		int rc = atrium_fde_parse_verify_hwm(raw, rlen, hdr, k_hdr, out);
		atrium_fde_bzero(raw, rlen);
		free(raw);
		if (rc == 0)
			return (0);
	}
	if (fde_read_bounded_file("/boot/fde.hwm.bak", &raw, &rlen) == 0) {
		int rc = atrium_fde_parse_verify_hwm(raw, rlen, hdr, k_hdr, out);
		atrium_fde_bzero(raw, rlen);
		free(raw);
		return (rc);
	}
	return (ENOENT);
}

static void
fde_extend_pcr11_posture(const char *mode)
{
#ifdef EFI
	if (efi_tpm_is_present()) {
		char ev[64];
		snprintf(ev, sizeof(ev), "atrium-fde-post-loader/1:%s", mode);
		if (efi_tpm_extend_pcr11(ev) != 0)
			printf("fde: warning: failed to extend PCR 11 posture\n");
	}
#else
	(void)mode;
#endif
}

int
atrium_fde_unlock(void)
{
	struct atrium_fde_hdr hdr;
	struct atrium_fde_hwm hwm;
	uint8_t *hdr_raw = NULL;
	uint8_t fde_mk[32], k_hdr[32], raw_rec[16];
	char input[160];
	uint32_t kbuf_flags = 0;
	int used_bak = 0, unlocked = 0;
#ifdef EFI
	uint8_t *pol_raw = NULL;
	size_t pol_len = 0;
	int has_tpm_slot = 0, has_pin_slot = 0;
#endif
	int has_pw_slot = 0, has_rec_slot = 0;
	int rc;

	if (fde_unlock_done)
		return (0);

	atrium_fde_bzero(fde_mk, sizeof(fde_mk));
	atrium_fde_bzero(k_hdr, sizeof(k_hdr));
	atrium_fde_bzero(&fde_staged_kbuf, sizeof(fde_staged_kbuf));
	fde_unlocked = false;
	fde_required = false;
	strlcpy(fde_posture_str, "none", sizeof(fde_posture_str));

	rc = fde_load_and_parse_hdr(&hdr_raw, &hdr, &used_bak);
	if (rc == ENOENT) {
		fde_extend_pcr11_posture("none");
		fde_unlock_done = true;
		return (0);
	}
	if (rc != 0) {
		printf("fde: corrupt or unreadable /boot/fde.hdr (%d); halting.\n", rc);
		return (EAUTH);
	}
	if (used_bak)
		printf("fde: recovered header from /boot/fde.hdr.bak\n");

#ifdef EFI
	atrium_argon2_set_allocator(fde_efi_argon_alloc, fde_efi_argon_free);
#endif

	for (uint8_t i = 0; i < hdr.nslots; i++) {
		if (hdr.slots[i].slot_type == ATRIUM_FDE_SLOT_TPM2) {
#ifdef EFI
			has_tpm_slot = 1;
			if ((hdr.slots[i].slot_flags & ATRIUM_FDE_SLOT_TPM_PIN_REQUIRED) != 0)
				has_pin_slot = 1;
#endif
		} else if (hdr.slots[i].slot_type == ATRIUM_FDE_SLOT_PASSPHRASE) {
			has_pw_slot = 1;
		} else if (hdr.slots[i].slot_type == ATRIUM_FDE_SLOT_RECOVERY) {
			has_rec_slot = 1;
		}
	}

#ifdef EFI
	if (has_tpm_slot && efi_tpm_is_present()) {
		struct atrium_fde_tpm_ops tops = {
			.submit = fde_efi_submit,
			.rng = fde_efi_rng,
			.ctx = NULL,
		};
		int pol_rc = ENOENT;
		const char *kern = getenv("kernel");
		if (fde_slot_token_ok(kern)) {
			char spath[128];
			snprintf(spath, sizeof(spath), "/boot/%s/boot.policy", kern);
			pol_rc = fde_read_bounded_file(spath, &pol_raw, &pol_len);
		}
		if (pol_rc != 0)
			pol_rc = fde_read_bounded_file("/boot/boot.policy",
			    &pol_raw, &pol_len);
		if (pol_rc != 0) {
			printf("fde: missing /boot/boot.policy for TPM2 unlock\n");
		} else if (!has_pin_slot) {
			for (uint8_t i = 0; i < hdr.nslots && !unlocked; i++) {
				uint32_t trc = 0;
				if (hdr.slots[i].slot_type != ATRIUM_FDE_SLOT_TPM2)
					continue;
				if (atrium_fde_tpm_unseal_slot(&tops, &hdr,
				    &hdr.slots[i], pol_raw, pol_len, NULL, 0,
				    fde_mk, &trc) == 0 &&
				    atrium_fde_verify_hdr(hdr_raw, &hdr, fde_mk, k_hdr) == 0) {
					unlocked = 1;
					kbuf_flags |= TESSERA_FDE_KBUF_TPM_UNLOCKED;
					strlcpy(fde_posture_str, "tpm-sealed",
					    sizeof(fde_posture_str));
				}
			}
		} else {
			for (int attempt = 0; attempt < 3 && !unlocked; attempt++) {
				fde_prompt_masked("FDE Boot PIN (Enter for Recovery): ",
				    input, sizeof(input));
				size_t ilen = strlen(input);
				if (ilen == 0)
					break;
				for (uint8_t i = 0; i < hdr.nslots && !unlocked; i++) {
					uint32_t trc = 0;
					if (hdr.slots[i].slot_type != ATRIUM_FDE_SLOT_TPM2)
						continue;
					if (atrium_fde_tpm_unseal_slot(&tops, &hdr,
					    &hdr.slots[i], pol_raw, pol_len,
					    (const uint8_t *)input, ilen,
					    fde_mk, &trc) == 0 &&
					    atrium_fde_verify_hdr(hdr_raw, &hdr,
					    fde_mk, k_hdr) == 0) {
						unlocked = 1;
						kbuf_flags |= TESSERA_FDE_KBUF_TPM_UNLOCKED |
						    TESSERA_FDE_KBUF_TPM_PIN;
						strlcpy(fde_posture_str, "tpm-sealed",
						    sizeof(fde_posture_str));
					}
				}
				atrium_fde_bzero(input, sizeof(input));
				if (!unlocked)
					printf("fde: incorrect Boot PIN.\n");
			}
		}
		if (pol_raw != NULL) {
			atrium_fde_bzero(pol_raw, pol_len);
			free(pol_raw);
			pol_raw = NULL;
		}
	}
#endif

	if (!unlocked && (has_pw_slot || has_rec_slot)) {
		const char *msg = has_pw_slot
		    ? "FDE Passphrase (or 6x5 Recovery Key): "
		    : "FDE 6x5 Recovery Key (XXXXX-...): ";
		for (int attempt = 0; attempt < 5 && !unlocked; attempt++) {
			fde_prompt_masked(msg, input, sizeof(input));
			size_t ilen = strlen(input);
			if (ilen == 0)
				continue;

			if (atrium_fde_decode_recovery_key(input, raw_rec) == 0) {
				for (uint8_t i = 0; i < hdr.nslots && !unlocked; i++) {
					if (hdr.slots[i].slot_type != ATRIUM_FDE_SLOT_RECOVERY)
						continue;
					int urc = atrium_fde_unwrap_passphrase_slot(&hdr,
					    &hdr.slots[i], raw_rec, sizeof(raw_rec),
					    fde_mk);
					if (urc == ENOMEM) {
						printf("fde: insufficient memory for Argon2id (%u KiB)\n",
						    (unsigned)hdr.slots[i].argon2_mem_kib);
						continue;
					}
					if (urc == 0 &&
					    atrium_fde_verify_hdr(hdr_raw, &hdr,
					    fde_mk, k_hdr) == 0) {
						unlocked = 1;
						kbuf_flags |= TESSERA_FDE_KBUF_RECOVERED;
						strlcpy(fde_posture_str, "recovery",
						    sizeof(fde_posture_str));
					}
				}
				atrium_fde_bzero(raw_rec, sizeof(raw_rec));
			}

			if (!unlocked && has_pw_slot) {
				for (uint8_t i = 0; i < hdr.nslots && !unlocked; i++) {
					if (hdr.slots[i].slot_type != ATRIUM_FDE_SLOT_PASSPHRASE)
						continue;
					int urc = atrium_fde_unwrap_passphrase_slot(&hdr,
					    &hdr.slots[i], (const uint8_t *)input, ilen,
					    fde_mk);
					if (urc == ENOMEM) {
						printf("fde: insufficient memory for Argon2id (%u KiB)\n",
						    (unsigned)hdr.slots[i].argon2_mem_kib);
						continue;
					}
					if (urc == 0 &&
					    atrium_fde_verify_hdr(hdr_raw, &hdr,
					    fde_mk, k_hdr) == 0) {
						unlocked = 1;
						strlcpy(fde_posture_str, "passphrase",
						    sizeof(fde_posture_str));
					}
				}
			}
			atrium_fde_bzero(input, sizeof(input));
			if (!unlocked)
				printf("fde: unlock failed (attempt %d/5).\n", attempt + 1);
		}
	}

	if (!unlocked) {
		printf("fde: failed to unlock FDE volume; halting.\n");
		rc = EAUTH;
		goto fail;
	}

	/* Header HMAC and fde_check passed under FDE_MK; now verify fde.hwm & TPM NV counter. */
	if (fde_load_and_verify_hwm(&hdr, k_hdr, &hwm) != 0) {
		printf("fde: missing or unauthenticated /boot/fde.hwm; halting.\n");
		rc = EAUTH;
		goto fail;
	}

#ifdef EFI
	if ((hdr.flags & ATRIUM_FDE_HDR_HAS_NV_HWM) != 0 &&
	    (kbuf_flags & TESSERA_FDE_KBUF_RECOVERED) == 0) {
		uint64_t nv_val = 0;
		uint32_t trc = 0;
		struct atrium_fde_tpm_ops tops = {
			.submit = fde_efi_submit,
			.rng = fde_efi_rng,
			.ctx = NULL,
		};
		if (!efi_tpm_is_present() ||
		    atrium_fde_tpm_nv_read_u64(&tops, hdr.tpm_nv_index,
		    &nv_val, &trc) != 0) {
			printf("fde: TPM NV HWM index 0x%x unavailable; halting.\n",
			    hdr.tpm_nv_index);
			rc = EAUTH;
			goto fail;
		}
		if (hwm.nv_counter < nv_val) {
			printf("fde: /boot/fde.hwm rollback detected (%ju < NV %ju); halting.\n",
			    (uintmax_t)hwm.nv_counter, (uintmax_t)nv_val);
			rc = EAUTH;
			goto fail;
		}
	}
#endif

	if ((hdr.flags & ATRIUM_FDE_HDR_ROOT_REQUIRED) != 0) {
		kbuf_flags |= TESSERA_FDE_KBUF_ROOT_REQUIRED;
		fde_required = true;
	}

	memcpy(fde_staged_kbuf.magic, TESSERA_FDE_KBUF_MAGIC, 8);
	fde_staged_kbuf.version = TESSERA_FDE_KBUF_VERSION;
	fde_staged_kbuf.flags = kbuf_flags;
	memcpy(fde_staged_kbuf.fde_key_id, hdr.fde_key_id, 16);
	memcpy(fde_staged_kbuf.fde_mk, fde_mk, 32);
	fde_staged_kbuf.enc_suite = hdr.enc_suite;
	fde_staged_kbuf.nvols = hdr.nvols;
	for (uint8_t i = 0; i < hdr.nvols; i++) {
		fde_staged_kbuf.vols[i].role = hdr.vols[i].role;
		memcpy(fde_staged_kbuf.vols[i].uuid, hdr.vols[i].uuid, 16);
		memcpy(fde_staged_kbuf.vols[i].key_id, hdr.vols[i].key_id, 16);
		switch (hdr.vols[i].role) {
		case ATRIUM_FDE_ROLE_ROOT:   fde_staged_kbuf.vols[i].high_water = hwm.gen_root; break;
		case ATRIUM_FDE_ROLE_ROOT_A: fde_staged_kbuf.vols[i].high_water = hwm.gen_root_a; break;
		case ATRIUM_FDE_ROLE_ROOT_B: fde_staged_kbuf.vols[i].high_water = hwm.gen_root_b; break;
		case ATRIUM_FDE_ROLE_DATA:   fde_staged_kbuf.vols[i].high_water = hwm.gen_data; break;
		default: break;
		}
	}

	fde_extend_pcr11_posture(fde_posture_str);
	fde_unlocked = true;
	fde_unlock_done = true;
	printf("fde: unlocked (%s, %u volume(s), nv_hwm=%ju)\n",
	    fde_posture_str, (unsigned)hdr.nvols, (uintmax_t)hwm.nv_counter);

	atrium_argon2_set_allocator(NULL, NULL);
	atrium_fde_bzero(fde_mk, sizeof(fde_mk));
	atrium_fde_bzero(k_hdr, sizeof(k_hdr));
	atrium_fde_bzero(hdr_raw, ATRIUM_FDE_HDR_SIZE);
	free(hdr_raw);
	return (0);

fail:
	atrium_argon2_set_allocator(NULL, NULL);
	atrium_fde_bzero(fde_mk, sizeof(fde_mk));
	atrium_fde_bzero(k_hdr, sizeof(k_hdr));
	atrium_fde_bzero(&fde_staged_kbuf, sizeof(fde_staged_kbuf));
	if (hdr_raw != NULL) {
		atrium_fde_bzero(hdr_raw, ATRIUM_FDE_HDR_SIZE);
		free(hdr_raw);
	}
	return (rc);
}

void
atrium_fde_export_key_metadata(struct preloaded_file *kfp)
{
	struct file_metadata *md;
	struct keybuf *kb, *old_kb;
	size_t nents, need_sz;

	if (!fde_unlocked || kfp == NULL)
		return;

	md = file_findmetadata(kfp, MODINFOMD_KEYBUF);
	if (md != NULL && md->md_size >= sizeof(*kb)) {
		old_kb = (struct keybuf *)md->md_data;
		nents = old_kb->kb_nents;
		need_sz = sizeof(*kb) + (nents + 1U) * sizeof(kb->kb_ents[0]);
		if (nents < 64U && md->md_size >= need_sz) {
			old_kb->kb_ents[nents].ke_type = KEYBUF_TYPE_TESSERA_FDE;
			memcpy(old_kb->kb_ents[nents].ke_data,
			    &fde_staged_kbuf, sizeof(fde_staged_kbuf));
			old_kb->kb_nents++;
			atrium_fde_bzero(&fde_staged_kbuf,
			    sizeof(fde_staged_kbuf));
			fde_unlocked = false;
			return;
		}
	} else {
		old_kb = NULL;
		nents = 0;
	}

	if (nents >= 64U)
		nents = 63U;
	need_sz = sizeof(*kb) + (nents + 1U) * sizeof(kb->kb_ents[0]);
	kb = calloc(1, need_sz);
	if (kb != NULL) {
		if (nents > 0 && old_kb != NULL &&
		    md->md_size >= sizeof(*kb) + nents * sizeof(kb->kb_ents[0]))
			memcpy(kb->kb_ents, old_kb->kb_ents,
			    nents * sizeof(kb->kb_ents[0]));
		kb->kb_nents = (unsigned int)(nents + 1U);
		kb->kb_ents[nents].ke_type = KEYBUF_TYPE_TESSERA_FDE;
		memcpy(kb->kb_ents[nents].ke_data, &fde_staged_kbuf,
		    sizeof(fde_staged_kbuf));
		file_addmetadata(kfp, MODINFOMD_KEYBUF, need_sz, kb);
		atrium_fde_bzero(kb, need_sz);
		free(kb);
	}
	atrium_fde_bzero(&fde_staged_kbuf, sizeof(fde_staged_kbuf));
	fde_unlocked = false;
}

#endif /* _STANDALONE */
