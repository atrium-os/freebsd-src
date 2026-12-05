/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The Atrium Project
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Clean-room PKCS#11 v2.40 signing backend for uefisign(8), derived from the
 * OASIS PKCS#11 Base Specification v2.40 ABI.
 */

#include <sys/types.h>
#include <ctype.h>
#include <dlfcn.h>
#include <err.h>
#include <errno.h>
#include <limits.h>
#include <readpassphrase.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __FreeBSD__
#include <strings.h>
#endif
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>

#include "uefisign.h"

/*
 * OASIS PKCS#11 v2.40 ABI types and constants.
 */
typedef unsigned char		CK_BYTE;
typedef CK_BYTE			CK_CHAR;
typedef CK_BYTE			CK_UTF8CHAR;
typedef CK_BYTE			CK_BBOOL;
typedef unsigned long int	CK_ULONG;
typedef long int		CK_LONG;
typedef CK_ULONG		CK_FLAGS;
typedef CK_ULONG		CK_RV;
typedef CK_ULONG		CK_SLOT_ID;
typedef CK_ULONG		CK_SESSION_HANDLE;
typedef CK_ULONG		CK_OBJECT_HANDLE;
typedef CK_ULONG		CK_OBJECT_CLASS;
typedef CK_ULONG		CK_KEY_TYPE;
typedef CK_ULONG		CK_ATTRIBUTE_TYPE;
typedef CK_ULONG		CK_MECHANISM_TYPE;
typedef CK_ULONG		CK_USER_TYPE;
typedef void			*CK_VOID_PTR;
typedef CK_BYTE			*CK_BYTE_PTR;
typedef CK_UTF8CHAR		*CK_UTF8CHAR_PTR;
typedef CK_ULONG		*CK_ULONG_PTR;
typedef CK_SLOT_ID		*CK_SLOT_ID_PTR;
typedef CK_SESSION_HANDLE	*CK_SESSION_HANDLE_PTR;
typedef CK_OBJECT_HANDLE	*CK_OBJECT_HANDLE_PTR;

typedef CK_RV (*CK_NOTIFY)(CK_SESSION_HANDLE, CK_ULONG, CK_VOID_PTR);

#define	CK_FALSE				0
#define	CK_TRUE					1

#define	CKR_OK					0x00000000UL
#define	CKR_PIN_INCORRECT			0x000000A0UL
#define	CKR_PIN_LOCKED				0x000000A4UL
#define	CKR_USER_ALREADY_LOGGED_IN		0x00000100UL
#define	CKR_BUFFER_TOO_SMALL			0x00000150UL
#define	CKR_CRYPTOKI_ALREADY_INITIALIZED	0x00000191UL

#define	CKF_RW_SESSION				0x00000002UL
#define	CKF_SERIAL_SESSION			0x00000004UL
#define	CKF_LOGIN_REQUIRED			0x00000004UL
#define	CKF_PROTECTED_AUTHENTICATION_PATH	0x00000100UL

#define	CKU_SO					0UL
#define	CKU_USER				1UL
#define	CKU_CONTEXT_SPECIFIC			2UL

#define	CKO_PRIVATE_KEY				0x00000003UL

#define	CKK_RSA					0x00000000UL
#define	CKK_EC					0x00000003UL

#define	CKA_CLASS				0x00000000UL
#define	CKA_LABEL				0x00000003UL
#define	CKA_KEY_TYPE				0x00000100UL
#define	CKA_ID					0x00000102UL
#define	CKA_ALWAYS_AUTHENTICATE			0x00000202UL

#define	CKM_RSA_PKCS				0x00000001UL
#define	CKM_ECDSA				0x00001041UL

typedef struct CK_VERSION {
	CK_BYTE		major;
	CK_BYTE		minor;
} CK_VERSION;

typedef struct CK_TOKEN_INFO {
	CK_UTF8CHAR	label[32];
	CK_UTF8CHAR	manufacturerID[32];
	CK_UTF8CHAR	model[16];
	CK_CHAR		serialNumber[16];
	CK_FLAGS	flags;
	CK_ULONG	ulMaxSessionCount;
	CK_ULONG	ulSessionCount;
	CK_ULONG	ulMaxRwSessionCount;
	CK_ULONG	ulRwSessionCount;
	CK_ULONG	ulMaxPinLen;
	CK_ULONG	ulMinPinLen;
	CK_ULONG	ulTotalPublicMemory;
	CK_ULONG	ulFreePublicMemory;
	CK_ULONG	ulTotalPrivateMemory;
	CK_ULONG	ulFreePrivateMemory;
	CK_VERSION	hardwareVersion;
	CK_VERSION	firmwareVersion;
	CK_CHAR		utcTime[16];
} CK_TOKEN_INFO;

typedef struct CK_ATTRIBUTE {
	CK_ATTRIBUTE_TYPE	type;
	CK_VOID_PTR		pValue;
	CK_ULONG		ulValueLen;
} CK_ATTRIBUTE;

typedef struct CK_MECHANISM {
	CK_MECHANISM_TYPE	mechanism;
	CK_VOID_PTR		pParameter;
	CK_ULONG		ulParameterLen;
} CK_MECHANISM;

typedef struct CK_FUNCTION_LIST CK_FUNCTION_LIST;
typedef CK_FUNCTION_LIST *CK_FUNCTION_LIST_PTR;
typedef CK_FUNCTION_LIST_PTR *CK_FUNCTION_LIST_PTR_PTR;

typedef CK_RV (*CK_C_Initialize)(CK_VOID_PTR);
typedef CK_RV (*CK_C_Finalize)(CK_VOID_PTR);
typedef CK_RV (*CK_C_GetFunctionList)(CK_FUNCTION_LIST_PTR_PTR);
typedef CK_RV (*CK_C_GetSlotList)(CK_BBOOL, CK_SLOT_ID_PTR, CK_ULONG_PTR);
typedef CK_RV (*CK_C_GetTokenInfo)(CK_SLOT_ID, CK_TOKEN_INFO *);
typedef CK_RV (*CK_C_OpenSession)(CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR,
    CK_NOTIFY, CK_SESSION_HANDLE_PTR);
typedef CK_RV (*CK_C_CloseSession)(CK_SESSION_HANDLE);
typedef CK_RV (*CK_C_Login)(CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR,
    CK_ULONG);
typedef CK_RV (*CK_C_Logout)(CK_SESSION_HANDLE);
typedef CK_RV (*CK_C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE,
    CK_ATTRIBUTE *, CK_ULONG);
typedef CK_RV (*CK_C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE *,
    CK_ULONG);
typedef CK_RV (*CK_C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR,
    CK_ULONG, CK_ULONG_PTR);
typedef CK_RV (*CK_C_FindObjectsFinal)(CK_SESSION_HANDLE);
typedef CK_RV (*CK_C_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM *,
    CK_OBJECT_HANDLE);
typedef CK_RV (*CK_C_Sign)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG,
    CK_BYTE_PTR, CK_ULONG_PTR);
typedef CK_RV (*CK_GENERIC_FN)(void);

struct CK_FUNCTION_LIST {
	CK_VERSION		version;
	CK_C_Initialize		C_Initialize;
	CK_C_Finalize		C_Finalize;
	CK_GENERIC_FN		C_GetInfo;
	CK_C_GetFunctionList	C_GetFunctionList;
	CK_C_GetSlotList	C_GetSlotList;
	CK_GENERIC_FN		C_GetSlotInfo;
	CK_C_GetTokenInfo	C_GetTokenInfo;
	CK_GENERIC_FN		C_GetMechanismList;
	CK_GENERIC_FN		C_GetMechanismInfo;
	CK_GENERIC_FN		C_InitToken;
	CK_GENERIC_FN		C_InitPIN;
	CK_GENERIC_FN		C_SetPIN;
	CK_C_OpenSession	C_OpenSession;
	CK_C_CloseSession	C_CloseSession;
	CK_GENERIC_FN		C_CloseAllSessions;
	CK_GENERIC_FN		C_GetSessionInfo;
	CK_GENERIC_FN		C_GetOperationState;
	CK_GENERIC_FN		C_SetOperationState;
	CK_C_Login		C_Login;
	CK_C_Logout		C_Logout;
	CK_GENERIC_FN		C_CreateObject;
	CK_GENERIC_FN		C_CopyObject;
	CK_GENERIC_FN		C_DestroyObject;
	CK_GENERIC_FN		C_GetObjectSize;
	CK_C_GetAttributeValue	C_GetAttributeValue;
	CK_GENERIC_FN		C_SetAttributeValue;
	CK_C_FindObjectsInit	C_FindObjectsInit;
	CK_C_FindObjects	C_FindObjects;
	CK_C_FindObjectsFinal	C_FindObjectsFinal;
	CK_GENERIC_FN		C_EncryptInit;
	CK_GENERIC_FN		C_Encrypt;
	CK_GENERIC_FN		C_EncryptUpdate;
	CK_GENERIC_FN		C_EncryptFinal;
	CK_GENERIC_FN		C_DecryptInit;
	CK_GENERIC_FN		C_Decrypt;
	CK_GENERIC_FN		C_DecryptUpdate;
	CK_GENERIC_FN		C_DecryptFinal;
	CK_GENERIC_FN		C_DigestInit;
	CK_GENERIC_FN		C_Digest;
	CK_GENERIC_FN		C_DigestUpdate;
	CK_GENERIC_FN		C_DigestKey;
	CK_GENERIC_FN		C_DigestFinal;
	CK_C_SignInit		C_SignInit;
	CK_C_Sign		C_Sign;
	CK_GENERIC_FN		C_SignUpdate;
	CK_GENERIC_FN		C_SignFinal;
	CK_GENERIC_FN		C_SignRecoverInit;
	CK_GENERIC_FN		C_SignRecover;
	CK_GENERIC_FN		C_VerifyInit;
	CK_GENERIC_FN		C_Verify;
	CK_GENERIC_FN		C_VerifyUpdate;
	CK_GENERIC_FN		C_VerifyFinal;
	CK_GENERIC_FN		C_VerifyRecoverInit;
	CK_GENERIC_FN		C_VerifyRecover;
	CK_GENERIC_FN		C_DigestEncryptUpdate;
	CK_GENERIC_FN		C_DecryptDigestUpdate;
	CK_GENERIC_FN		C_SignEncryptUpdate;
	CK_GENERIC_FN		C_DecryptVerifyUpdate;
	CK_GENERIC_FN		C_GenerateKey;
	CK_GENERIC_FN		C_GenerateKeyPair;
	CK_GENERIC_FN		C_WrapKey;
	CK_GENERIC_FN		C_UnwrapKey;
	CK_GENERIC_FN		C_DeriveKey;
	CK_GENERIC_FN		C_SeedRandom;
	CK_GENERIC_FN		C_GenerateRandom;
	CK_GENERIC_FN		C_GetFunctionStatus;
	CK_GENERIC_FN		C_CancelFunction;
	CK_GENERIC_FN		C_WaitForSlotEvent;
};

#define	MAX_PKCS11_SLOTS	1024U
#define	MAX_PKCS11_ID_BYTES	128U
#define	MAX_PKCS11_LABEL_LEN	256U
#define	MAX_PKCS11_PIN_LEN	256U
#define	MAX_PKCS11_SIG_LEN	2048U

struct pkcs11_ctx {
	void			*dl_handle;
	CK_FUNCTION_LIST_PTR	fl;
	bool			did_init;
	bool			logged_in;
	bool			session_open;
	CK_SESSION_HANDLE	session;
	CK_OBJECT_HANDLE	key_handle;
	CK_KEY_TYPE		key_type;
	bool			always_auth;
	char			pin[MAX_PKCS11_PIN_LEN];
	size_t			pin_len;
};

enum key_match_mode {
	MATCH_ID_ONLY,
	MATCH_LABEL_ONLY,
	MATCH_ID_OR_LABEL,
};

void
pkcs11_zeroize(void *ptr, size_t len)
{
	if (ptr == NULL || len == 0)
		return;
#ifdef __FreeBSD__
	explicit_bzero(ptr, len);
#else
	volatile unsigned char *p = (volatile unsigned char *)ptr;

	while (len-- > 0)
		*p++ = 0;
#endif
}

static int
hex_val(char ch)
{
	if (ch >= '0' && ch <= '9')
		return (ch - '0');
	if (ch >= 'a' && ch <= 'f')
		return (ch - 'a' + 10);
	if (ch >= 'A' && ch <= 'F')
		return (ch - 'A' + 10);
	return (-1);
}

int
pkcs11_parse_hex_id(const char *hex, unsigned char *buf, size_t buf_sz,
    size_t *out_len)
{
	size_t len, i, nbytes;
	int hi, lo;

	if (hex == NULL || buf == NULL || out_len == NULL || buf_sz == 0)
		return (-1);

	if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
		hex += 2;

	len = strlen(hex);
	if (len == 0 || (len % 2) != 0)
		return (-1);

	nbytes = len / 2;
	if (nbytes > buf_sz)
		return (-1);

	for (i = 0; i < nbytes; i++) {
		hi = hex_val(hex[i * 2]);
		lo = hex_val(hex[i * 2 + 1]);
		if (hi < 0 || lo < 0)
			return (-1);
		buf[i] = (unsigned char)((hi << 4) | lo);
	}

	*out_len = nbytes;
	return (0);
}

int
pkcs11_read_pin_from_fd(int fd, char *buf, size_t buf_sz, size_t *out_len)
{
	size_t used = 0;
	ssize_t n;
	char ch;

	if (fd < 0 || buf == NULL || out_len == NULL || buf_sz < 2)
		return (-1);

	for (;;) {
		n = read(fd, &ch, 1);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			pkcs11_zeroize(buf, buf_sz);
			return (-1);
		}
		if (n == 0)
			break;
		if (ch == '\n')
			break;
		if (ch == '\r')
			continue;
		if (used + 1 >= buf_sz) {
			pkcs11_zeroize(buf, buf_sz);
			return (-1);
		}
		buf[used++] = ch;
	}

	if (used == 0) {
		pkcs11_zeroize(buf, buf_sz);
		return (-1);
	}

	buf[used] = '\0';
	*out_len = used;
	return (0);
}

static int
parse_fd_env(const char *val, int *fd_out)
{
	char *endp = NULL;
	long v;

	if (val == NULL || val[0] == '\0')
		return (-1);
	for (const char *p = val; *p != '\0'; p++) {
		if (!isdigit((unsigned char)*p))
			return (-1);
	}

	errno = 0;
	v = strtol(val, &endp, 10);
	if (errno != 0 || endp == val || *endp != '\0' || v < 0 || v > INT_MAX)
		return (-1);

	*fd_out = (int)v;
	return (0);
}

static int
obtain_pin(char *buf, size_t buf_sz, size_t *out_len, bool *have_pin)
{
	const char *env_fd, *env_pin;
	int fd;
	size_t len;

	*have_pin = false;
	*out_len = 0;

	env_fd = getenv("UEFISIGN_PKCS11_PIN_FD");
	if (env_fd != NULL) {
		if (parse_fd_env(env_fd, &fd) != 0) {
			warnx("invalid UEFISIGN_PKCS11_PIN_FD value");
			return (-1);
		}
		if (pkcs11_read_pin_from_fd(fd, buf, buf_sz, out_len) != 0) {
			warnx("failed to read PKCS#11 PIN from fd %d", fd);
			return (-1);
		}
		*have_pin = true;
		return (0);
	}

	env_pin = getenv("UEFISIGN_PKCS11_PIN");
	if (env_pin != NULL) {
		len = strlen(env_pin);
		if (len == 0 || len >= buf_sz) {
			warnx("invalid UEFISIGN_PKCS11_PIN length");
			return (-1);
		}
		memcpy(buf, env_pin, len + 1);
		*out_len = len;
		*have_pin = true;
		return (0);
	}

	if (readpassphrase("Enter PKCS#11 PIN: ", buf, buf_sz,
	    RPP_ECHO_OFF | RPP_REQUIRE_TTY) == NULL) {
		pkcs11_zeroize(buf, buf_sz);
		warn("readpassphrase");
		return (-1);
	}

	len = strlen(buf);
	if (len == 0) {
		pkcs11_zeroize(buf, buf_sz);
		warnx("empty PKCS#11 PIN");
		return (-1);
	}

	*out_len = len;
	*have_pin = true;
	return (0);
}

static int
find_matching_key(CK_FUNCTION_LIST_PTR fl, CK_SESSION_HANDLE session,
    CK_ATTRIBUTE_TYPE attr_type, const void *val, size_t val_len,
    CK_OBJECT_HANDLE *out_handle, bool *found)
{
	CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
	CK_ATTRIBUTE tmpl[2];
	CK_OBJECT_HANDLE handles[2];
	CK_ULONG count = 0;
	CK_RV rv;
	void *val_copy;

	*found = false;
	*out_handle = 0;

	if (val_len == 0)
		return (-1);

	val_copy = malloc(val_len);
	if (val_copy == NULL)
		return (-1);
	memcpy(val_copy, val, val_len);

	tmpl[0].type = CKA_CLASS;
	tmpl[0].pValue = &cls;
	tmpl[0].ulValueLen = sizeof(cls);
	tmpl[1].type = attr_type;
	tmpl[1].pValue = val_copy;
	tmpl[1].ulValueLen = (CK_ULONG)val_len;

	rv = fl->C_FindObjectsInit(session, tmpl, 2);
	free(val_copy);
	if (rv != CKR_OK) {
		warnx("C_FindObjectsInit failed (0x%lx)", rv);
		return (-1);
	}

	rv = fl->C_FindObjects(session, handles, 2, &count);
	(void)fl->C_FindObjectsFinal(session);
	if (rv != CKR_OK) {
		warnx("C_FindObjects failed (0x%lx)", rv);
		return (-1);
	}

	if (count > 1) {
		warnx("multiple PKCS#11 private keys match selector");
		return (-1);
	}
	if (count == 1) {
		*out_handle = handles[0];
		*found = true;
	}
	return (0);
}

static int
validate_function_list(CK_FUNCTION_LIST_PTR fl)
{
	if (fl == NULL)
		return (-1);
	if (fl->version.major != 2 && fl->version.major != 3) {
		warnx("unsupported PKCS#11 version %u.%u",
		    fl->version.major, fl->version.minor);
		return (-1);
	}
	if (fl->C_Initialize == NULL || fl->C_Finalize == NULL ||
	    fl->C_GetFunctionList == NULL || fl->C_GetSlotList == NULL ||
	    fl->C_GetTokenInfo == NULL || fl->C_OpenSession == NULL ||
	    fl->C_CloseSession == NULL || fl->C_Login == NULL ||
	    fl->C_Logout == NULL || fl->C_GetAttributeValue == NULL ||
	    fl->C_FindObjectsInit == NULL || fl->C_FindObjects == NULL ||
	    fl->C_FindObjectsFinal == NULL || fl->C_SignInit == NULL ||
	    fl->C_Sign == NULL) {
		warnx("PKCS#11 module missing required function pointers");
		return (-1);
	}
	return (0);
}

static int
parse_key_spec(const char *key_spec, enum key_match_mode *mode,
    unsigned char *id_buf, size_t id_buf_sz, size_t *id_len,
    const char **label_out, size_t *label_len_out)
{
	size_t llen;

	if (key_spec == NULL || key_spec[0] == '\0') {
		warnx("empty PKCS#11 key selector");
		return (-1);
	}

	if (strncmp(key_spec, "id:", 3) == 0) {
		if (pkcs11_parse_hex_id(key_spec + 3, id_buf, id_buf_sz,
		    id_len) != 0) {
			warnx("invalid PKCS#11 hex key ID: %s", key_spec);
			return (-1);
		}
		*mode = MATCH_ID_ONLY;
		*label_out = NULL;
		*label_len_out = 0;
		return (0);
	}

	if (strncmp(key_spec, "label:", 6) == 0) {
		llen = strlen(key_spec + 6);
		if (llen == 0 || llen > MAX_PKCS11_LABEL_LEN) {
			warnx("invalid PKCS#11 key label");
			return (-1);
		}
		*mode = MATCH_LABEL_ONLY;
		*id_len = 0;
		*label_out = key_spec + 6;
		*label_len_out = llen;
		return (0);
	}

	if (key_spec[0] == '0' && (key_spec[1] == 'x' || key_spec[1] == 'X')) {
		if (pkcs11_parse_hex_id(key_spec, id_buf, id_buf_sz,
		    id_len) != 0) {
			warnx("invalid PKCS#11 hex key ID: %s", key_spec);
			return (-1);
		}
		*mode = MATCH_ID_ONLY;
		*label_out = NULL;
		*label_len_out = 0;
		return (0);
	}

	llen = strlen(key_spec);
	if (llen > MAX_PKCS11_LABEL_LEN) {
		warnx("PKCS#11 key selector too long");
		return (-1);
	}

	*label_out = key_spec;
	*label_len_out = llen;
	if (pkcs11_parse_hex_id(key_spec, id_buf, id_buf_sz, id_len) == 0)
		*mode = MATCH_ID_OR_LABEL;
	else {
		*id_len = 0;
		*mode = MATCH_LABEL_ONLY;
	}
	return (0);
}

struct pkcs11_ctx *
pkcs11_open(const char *mod_path, const char *key_spec)
{
	struct pkcs11_ctx *ctx = NULL;
	CK_C_GetFunctionList get_fn_list = NULL;
	void *sym;
	CK_RV rv;
	CK_ULONG nslots = 0, i;
	CK_SLOT_ID *slots = NULL;
	unsigned char id_buf[MAX_PKCS11_ID_BYTES];
	size_t id_len = 0, label_len = 0;
	const char *label = NULL;
	enum key_match_mode mode;
	char pin_buf[MAX_PKCS11_PIN_LEN];
	size_t pin_len = 0;
	bool pin_loaded = false, has_pin = false;
	bool env_pin_set;

	if (mod_path == NULL || mod_path[0] == '\0') {
		warnx("missing PKCS#11 module path");
		return (NULL);
	}

	if (parse_key_spec(key_spec, &mode, id_buf, sizeof(id_buf), &id_len,
	    &label, &label_len) != 0)
		return (NULL);

	memset(pin_buf, 0, sizeof(pin_buf));

	ctx = calloc(1, sizeof(*ctx));
	if (ctx == NULL) {
		warn("calloc");
		return (NULL);
	}

	(void)dlerror();
	ctx->dl_handle = dlopen(mod_path, RTLD_NOW | RTLD_LOCAL);
	if (ctx->dl_handle == NULL) {
		warnx("dlopen(%s): %s", mod_path, dlerror());
		goto fail;
	}

	sym = dlsym(ctx->dl_handle, "C_GetFunctionList");
	if (sym == NULL) {
		warnx("dlsym(C_GetFunctionList) in %s: %s", mod_path, dlerror());
		goto fail;
	}
	memcpy(&get_fn_list, &sym, sizeof(get_fn_list));

	rv = get_fn_list(&ctx->fl);
	if (rv != CKR_OK) {
		warnx("C_GetFunctionList failed (0x%lx)", rv);
		goto fail;
	}
	if (validate_function_list(ctx->fl) != 0)
		goto fail;

	rv = ctx->fl->C_Initialize(NULL);
	if (rv == CKR_OK) {
		ctx->did_init = true;
	} else if (rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
		warnx("C_Initialize failed (0x%lx)", rv);
		goto fail;
	}

	rv = ctx->fl->C_GetSlotList(CK_TRUE, NULL, &nslots);
	if (rv != CKR_OK) {
		warnx("C_GetSlotList failed (0x%lx)", rv);
		goto fail;
	}
	if (nslots == 0 || nslots > MAX_PKCS11_SLOTS) {
		warnx("invalid PKCS#11 token slot count: %lu", nslots);
		goto fail;
	}

	slots = calloc(nslots, sizeof(*slots));
	if (slots == NULL) {
		warn("calloc");
		goto fail;
	}
	rv = ctx->fl->C_GetSlotList(CK_TRUE, slots, &nslots);
	if (rv != CKR_OK) {
		warnx("C_GetSlotList(slots) failed (0x%lx)", rv);
		goto fail;
	}

	env_pin_set = (getenv("UEFISIGN_PKCS11_PIN_FD") != NULL ||
	    getenv("UEFISIGN_PKCS11_PIN") != NULL);

	for (i = 0; i < nslots; i++) {
		CK_TOKEN_INFO tinfo;
		CK_SESSION_HANDLE sess = 0;
		CK_OBJECT_HANDLE handle = 0;
		bool logged = false, found = false;

		memset(&tinfo, 0, sizeof(tinfo));
		rv = ctx->fl->C_GetTokenInfo(slots[i], &tinfo);
		if (rv != CKR_OK)
			continue;

		rv = ctx->fl->C_OpenSession(slots[i], CKF_SERIAL_SESSION,
		    NULL, NULL, &sess);
		if (rv != CKR_OK)
			continue;

		if ((tinfo.flags & CKF_LOGIN_REQUIRED) != 0 || env_pin_set) {
			if ((tinfo.flags & CKF_PROTECTED_AUTHENTICATION_PATH) != 0) {
				rv = ctx->fl->C_Login(sess, CKU_USER, NULL, 0);
			} else {
				if (!pin_loaded) {
					if (obtain_pin(pin_buf, sizeof(pin_buf),
					    &pin_len, &has_pin) != 0) {
						(void)ctx->fl->C_CloseSession(sess);
						goto fail;
					}
					pin_loaded = true;
				}
				rv = ctx->fl->C_Login(sess, CKU_USER,
				    (CK_UTF8CHAR_PTR)pin_buf,
				    (CK_ULONG)pin_len);
			}
			if (rv == CKR_OK) {
				logged = true;
			} else if (rv != CKR_USER_ALREADY_LOGGED_IN) {
				if (rv == CKR_PIN_INCORRECT)
					warnx("PKCS#11 PIN incorrect");
				else if (rv == CKR_PIN_LOCKED)
					warnx("PKCS#11 PIN locked");
				else
					warnx("C_Login failed (0x%lx)", rv);
				(void)ctx->fl->C_CloseSession(sess);
				goto fail;
			}
		}

		if (mode == MATCH_ID_ONLY || mode == MATCH_ID_OR_LABEL) {
			if (find_matching_key(ctx->fl, sess, CKA_ID, id_buf,
			    id_len, &handle, &found) != 0) {
				if (logged)
					(void)ctx->fl->C_Logout(sess);
				(void)ctx->fl->C_CloseSession(sess);
				goto fail;
			}
		}
		if (!found && (mode == MATCH_LABEL_ONLY ||
		    mode == MATCH_ID_OR_LABEL)) {
			if (find_matching_key(ctx->fl, sess, CKA_LABEL, label,
			    label_len, &handle, &found) != 0) {
				if (logged)
					(void)ctx->fl->C_Logout(sess);
				(void)ctx->fl->C_CloseSession(sess);
				goto fail;
			}
		}

		if (found) {
			CK_KEY_TYPE ktype = 0;
			CK_BBOOL always_auth = CK_FALSE;
			CK_ATTRIBUTE attr;

			attr.type = CKA_KEY_TYPE;
			attr.pValue = &ktype;
			attr.ulValueLen = sizeof(ktype);
			rv = ctx->fl->C_GetAttributeValue(sess, handle, &attr, 1);
			if (rv != CKR_OK || attr.ulValueLen != sizeof(ktype)) {
				warnx("C_GetAttributeValue(CKA_KEY_TYPE) failed (0x%lx)",
				    rv);
				if (logged)
					(void)ctx->fl->C_Logout(sess);
				(void)ctx->fl->C_CloseSession(sess);
				goto fail;
			}
			if (ktype != CKK_EC && ktype != CKK_RSA) {
				warnx("unsupported PKCS#11 key type 0x%lx", ktype);
				if (logged)
					(void)ctx->fl->C_Logout(sess);
				(void)ctx->fl->C_CloseSession(sess);
				goto fail;
			}

			attr.type = CKA_ALWAYS_AUTHENTICATE;
			attr.pValue = &always_auth;
			attr.ulValueLen = sizeof(always_auth);
			rv = ctx->fl->C_GetAttributeValue(sess, handle, &attr, 1);
			if (rv == CKR_OK && attr.ulValueLen == sizeof(always_auth))
				ctx->always_auth = (always_auth != CK_FALSE);

			ctx->session = sess;
			ctx->session_open = true;
			ctx->logged_in = logged;
			ctx->key_handle = handle;
			ctx->key_type = ktype;

			if (ctx->always_auth && has_pin) {
				memcpy(ctx->pin, pin_buf, pin_len + 1);
				ctx->pin_len = pin_len;
			}

			pkcs11_zeroize(pin_buf, sizeof(pin_buf));
			free(slots);
			return (ctx);
		}

		if (logged)
			(void)ctx->fl->C_Logout(sess);
		(void)ctx->fl->C_CloseSession(sess);
	}

	warnx("PKCS#11 private key '%s' not found", key_spec);

fail:
	pkcs11_zeroize(pin_buf, sizeof(pin_buf));
	free(slots);
	pkcs11_close(ctx);
	return (NULL);
}

int
pkcs11_ecdsa_raw_to_der(const unsigned char *raw, size_t raw_len,
    unsigned char **der_out, size_t *der_len_out)
{
	ECDSA_SIG *sig = NULL;
	BIGNUM *r = NULL, *s = NULL;
	unsigned char *der = NULL, *p;
	int der_len;
	size_t half;

	if (raw == NULL || der_out == NULL || der_len_out == NULL)
		return (-1);
	if (raw_len != 64 && raw_len != 96 && raw_len != 132)
		return (-1);

	half = raw_len / 2;
	r = BN_bin2bn(raw, (int)half, NULL);
	s = BN_bin2bn(raw + half, (int)half, NULL);
	if (r == NULL || s == NULL || BN_is_zero(r) || BN_is_zero(s)) {
		BN_free(r);
		BN_free(s);
		return (-1);
	}

	sig = ECDSA_SIG_new();
	if (sig == NULL) {
		BN_free(r);
		BN_free(s);
		return (-1);
	}
	if (ECDSA_SIG_set0(sig, r, s) != 1) {
		BN_free(r);
		BN_free(s);
		ECDSA_SIG_free(sig);
		return (-1);
	}

	der_len = i2d_ECDSA_SIG(sig, NULL);
	if (der_len <= 0) {
		ECDSA_SIG_free(sig);
		return (-1);
	}

	der = malloc((size_t)der_len);
	if (der == NULL) {
		ECDSA_SIG_free(sig);
		return (-1);
	}
	p = der;
	if (i2d_ECDSA_SIG(sig, &p) != der_len) {
		free(der);
		ECDSA_SIG_free(sig);
		return (-1);
	}

	ECDSA_SIG_free(sig);
	*der_out = der;
	*der_len_out = (size_t)der_len;
	return (0);
}

int
pkcs11_rsa_pkcs_digest_info(const unsigned char *digest, size_t digest_len,
    unsigned char **out, size_t *out_len)
{
	/*
	 * DER DigestInfo prefix for SHA-256 (RFC 8017 Section 9.2):
	 * SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL }, OCTET STRING(32) }
	 */
	static const unsigned char sha256_prefix[19] = {
		0x30, 0x31, 0x30, 0x0d,
		0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
		0x05, 0x00, 0x04, 0x20
	};
	unsigned char *buf;

	if (digest == NULL || digest_len != 32 || out == NULL || out_len == NULL)
		return (-1);

	buf = malloc(sizeof(sha256_prefix) + digest_len);
	if (buf == NULL)
		return (-1);

	memcpy(buf, sha256_prefix, sizeof(sha256_prefix));
	memcpy(buf + sizeof(sha256_prefix), digest, digest_len);

	*out = buf;
	*out_len = sizeof(sha256_prefix) + digest_len;
	return (0);
}

static int
expected_ec_coord_len(const EVP_PKEY *pubkey, size_t *coord_len)
{
	char grp[64];
	size_t grp_len = 0;
	int nid;

	if (EVP_PKEY_get_group_name(pubkey, grp, sizeof(grp), &grp_len) != 1)
		return (-1);

	nid = OBJ_txt2nid(grp);
	if (nid == NID_X9_62_prime256v1) {
		*coord_len = 32;
		return (0);
	}
	if (nid == NID_secp384r1) {
		*coord_len = 48;
		return (0);
	}
	return (-1);
}

int
pkcs11_sign_digest(struct pkcs11_ctx *ctx, EVP_PKEY *pubkey,
    const unsigned char *digest, size_t digest_len,
    unsigned char **sig_out, size_t *sig_len_out)
{
	CK_MECHANISM mech;
	CK_RV rv;
	unsigned char *input = NULL;
	size_t input_len = 0;
	unsigned char *sig_buf = NULL;
	CK_ULONG sig_len = 0;
	size_t expected_ec_raw = 0;
	int key_bits;

	if (ctx == NULL || pubkey == NULL || digest == NULL ||
	    sig_out == NULL || sig_len_out == NULL || digest_len != 32)
		return (-1);

	*sig_out = NULL;
	*sig_len_out = 0;

	memset(&mech, 0, sizeof(mech));

	if (ctx->key_type == CKK_EC) {
		size_t coord_len = 0;

		if (!EVP_PKEY_is_a(pubkey, "EC")) {
			warnx("certificate key type does not match PKCS#11 EC key");
			return (-1);
		}
		if (expected_ec_coord_len(pubkey, &coord_len) != 0) {
			warnx("unsupported EC curve (only P-256 and P-384 supported)");
			return (-1);
		}
		expected_ec_raw = coord_len * 2;
		mech.mechanism = CKM_ECDSA;

		input = malloc(digest_len);
		if (input == NULL)
			return (-1);
		memcpy(input, digest, digest_len);
		input_len = digest_len;
		sig_len = 256;
	} else if (ctx->key_type == CKK_RSA) {
		if (!EVP_PKEY_is_a(pubkey, "RSA")) {
			warnx("certificate key type does not match PKCS#11 RSA key");
			return (-1);
		}
		if (pkcs11_rsa_pkcs_digest_info(digest, digest_len, &input,
		    &input_len) != 0)
			return (-1);
		mech.mechanism = CKM_RSA_PKCS;
		key_bits = EVP_PKEY_get_size(pubkey);
		if (key_bits <= 0 || (size_t)key_bits > MAX_PKCS11_SIG_LEN)
			sig_len = MAX_PKCS11_SIG_LEN;
		else
			sig_len = (CK_ULONG)key_bits;
	} else {
		return (-1);
	}

	rv = ctx->fl->C_SignInit(ctx->session, &mech, ctx->key_handle);
	if (rv != CKR_OK) {
		warnx("C_SignInit failed (0x%lx)", rv);
		free(input);
		return (-1);
	}

	if (ctx->always_auth) {
		if (ctx->pin_len > 0) {
			rv = ctx->fl->C_Login(ctx->session,
			    CKU_CONTEXT_SPECIFIC,
			    (CK_UTF8CHAR_PTR)ctx->pin,
			    (CK_ULONG)ctx->pin_len);
		} else {
			rv = ctx->fl->C_Login(ctx->session,
			    CKU_CONTEXT_SPECIFIC, NULL, 0);
		}
		pkcs11_zeroize(ctx->pin, sizeof(ctx->pin));
		ctx->pin_len = 0;
		if (rv != CKR_OK) {
			warnx("C_Login(CKU_CONTEXT_SPECIFIC) failed (0x%lx)", rv);
			free(input);
			return (-1);
		}
	}

	sig_buf = calloc(1, sig_len);
	if (sig_buf == NULL) {
		free(input);
		return (-1);
	}

	rv = ctx->fl->C_Sign(ctx->session, input, (CK_ULONG)input_len,
	    sig_buf, &sig_len);
	if (rv == CKR_BUFFER_TOO_SMALL && sig_len > 0 &&
	    sig_len <= MAX_PKCS11_SIG_LEN) {
		unsigned char *resized = realloc(sig_buf, sig_len);

		if (resized == NULL) {
			free(sig_buf);
			free(input);
			return (-1);
		}
		sig_buf = resized;
		rv = ctx->fl->C_Sign(ctx->session, input, (CK_ULONG)input_len,
		    sig_buf, &sig_len);
	}
	free(input);

	if (rv != CKR_OK || sig_len == 0 || sig_len > MAX_PKCS11_SIG_LEN) {
		warnx("C_Sign failed (0x%lx, len %lu)", rv, sig_len);
		free(sig_buf);
		return (-1);
	}

	if (ctx->key_type == CKK_EC) {
		if (sig_len != expected_ec_raw) {
			warnx("unexpected ECDSA signature length %lu (expected %zu)",
			    sig_len, expected_ec_raw);
			free(sig_buf);
			return (-1);
		}
		if (pkcs11_ecdsa_raw_to_der(sig_buf, sig_len, sig_out,
		    sig_len_out) != 0) {
			warnx("invalid ECDSA r||s signature from PKCS#11 token");
			free(sig_buf);
			return (-1);
		}
		free(sig_buf);
		return (0);
	}

	*sig_out = sig_buf;
	*sig_len_out = (size_t)sig_len;
	return (0);
}

void
pkcs11_close(struct pkcs11_ctx *ctx)
{
	if (ctx == NULL)
		return;

	pkcs11_zeroize(ctx->pin, sizeof(ctx->pin));
	ctx->pin_len = 0;

	if (ctx->fl != NULL) {
		if (ctx->logged_in && ctx->session_open)
			(void)ctx->fl->C_Logout(ctx->session);
		if (ctx->session_open)
			(void)ctx->fl->C_CloseSession(ctx->session);
		if (ctx->did_init)
			(void)ctx->fl->C_Finalize(NULL);
	}

	if (ctx->dl_handle != NULL)
		(void)dlclose(ctx->dl_handle);

	free(ctx);
}
