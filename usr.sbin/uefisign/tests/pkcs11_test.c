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
 * Host unit and integration tests for uefisign(8) PKCS#11 support.
 * Compile with -DMOCK_PKCS11_MODULE -shared -fPIC to build the mock PKCS#11
 * shared library; compile normally with pkcs11.c to run the test suite.
 */

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#ifdef MOCK_PKCS11_MODULE

/*
 * Clean-room OASIS PKCS#11 v2.40 mock module for testing.
 */
typedef unsigned char		CK_BYTE;
typedef CK_BYTE			CK_CHAR;
typedef CK_BYTE			CK_UTF8CHAR;
typedef CK_BYTE			CK_BBOOL;
typedef unsigned long int	CK_ULONG;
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
#define	CKR_ARGUMENTS_BAD			0x00000007UL
#define	CKR_ATTRIBUTE_TYPE_INVALID		0x00000012UL
#define	CKR_KEY_HANDLE_INVALID			0x00000060UL
#define	CKR_MECHANISM_INVALID			0x00000070UL
#define	CKR_OBJECT_HANDLE_INVALID		0x00000082UL
#define	CKR_OPERATION_NOT_INITIALIZED		0x00000091UL
#define	CKR_PIN_INCORRECT			0x000000A0UL
#define	CKR_SESSION_HANDLE_INVALID		0x000000B3UL
#define	CKR_USER_NOT_LOGGED_IN			0x00000101UL
#define	CKR_BUFFER_TOO_SMALL			0x00000150UL
#define	CKR_CRYPTOKI_NOT_INITIALIZED		0x00000190UL
#define	CKR_CRYPTOKI_ALREADY_INITIALIZED	0x00000191UL
#define	CKF_LOGIN_REQUIRED			0x00000004UL
#define	CKF_USER_PIN_INITIALIZED		0x00000008UL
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
	CK_BYTE major;
	CK_BYTE minor;
} CK_VERSION;

typedef struct CK_TOKEN_INFO {
	CK_UTF8CHAR label[32];
	CK_UTF8CHAR manufacturerID[32];
	CK_UTF8CHAR model[16];
	CK_CHAR serialNumber[16];
	CK_FLAGS flags;
	CK_ULONG ulMaxSessionCount;
	CK_ULONG ulSessionCount;
	CK_ULONG ulMaxRwSessionCount;
	CK_ULONG ulRwSessionCount;
	CK_ULONG ulMaxPinLen;
	CK_ULONG ulMinPinLen;
	CK_ULONG ulTotalPublicMemory;
	CK_ULONG ulFreePublicMemory;
	CK_ULONG ulTotalPrivateMemory;
	CK_ULONG ulFreePrivateMemory;
	CK_VERSION hardwareVersion;
	CK_VERSION firmwareVersion;
	CK_CHAR utcTime[16];
} CK_TOKEN_INFO;

typedef struct CK_ATTRIBUTE {
	CK_ATTRIBUTE_TYPE type;
	CK_VOID_PTR pValue;
	CK_ULONG ulValueLen;
} CK_ATTRIBUTE;

typedef struct CK_MECHANISM {
	CK_MECHANISM_TYPE mechanism;
	CK_VOID_PTR pParameter;
	CK_ULONG ulParameterLen;
} CK_MECHANISM;

typedef struct CK_FUNCTION_LIST CK_FUNCTION_LIST;
typedef CK_FUNCTION_LIST *CK_FUNCTION_LIST_PTR;
typedef CK_FUNCTION_LIST_PTR *CK_FUNCTION_LIST_PTR_PTR;
typedef CK_RV (*CK_C_GetFunctionList)(CK_FUNCTION_LIST_PTR_PTR);
typedef CK_RV (*CK_GENERIC_FN)(void);

struct CK_FUNCTION_LIST {
	CK_VERSION version;
	CK_RV (*C_Initialize)(CK_VOID_PTR);
	CK_RV (*C_Finalize)(CK_VOID_PTR);
	CK_GENERIC_FN C_GetInfo;
	CK_C_GetFunctionList C_GetFunctionList;
	CK_RV (*C_GetSlotList)(CK_BBOOL, CK_SLOT_ID_PTR, CK_ULONG_PTR);
	CK_GENERIC_FN C_GetSlotInfo;
	CK_RV (*C_GetTokenInfo)(CK_SLOT_ID, CK_TOKEN_INFO *);
	CK_GENERIC_FN C_GetMechanismList;
	CK_GENERIC_FN C_GetMechanismInfo;
	CK_GENERIC_FN C_InitToken;
	CK_GENERIC_FN C_InitPIN;
	CK_GENERIC_FN C_SetPIN;
	CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR, CK_NOTIFY,
	    CK_SESSION_HANDLE_PTR);
	CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
	CK_GENERIC_FN C_CloseAllSessions;
	CK_GENERIC_FN C_GetSessionInfo;
	CK_GENERIC_FN C_GetOperationState;
	CK_GENERIC_FN C_SetOperationState;
	CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR,
	    CK_ULONG);
	CK_RV (*C_Logout)(CK_SESSION_HANDLE);
	CK_GENERIC_FN C_CreateObject;
	CK_GENERIC_FN C_CopyObject;
	CK_GENERIC_FN C_DestroyObject;
	CK_GENERIC_FN C_GetObjectSize;
	CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE,
	    CK_ATTRIBUTE *, CK_ULONG);
	CK_GENERIC_FN C_SetAttributeValue;
	CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE *,
	    CK_ULONG);
	CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR,
	    CK_ULONG, CK_ULONG_PTR);
	CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
	CK_GENERIC_FN C_EncryptInit;
	CK_GENERIC_FN C_Encrypt;
	CK_GENERIC_FN C_EncryptUpdate;
	CK_GENERIC_FN C_EncryptFinal;
	CK_GENERIC_FN C_DecryptInit;
	CK_GENERIC_FN C_Decrypt;
	CK_GENERIC_FN C_DecryptUpdate;
	CK_GENERIC_FN C_DecryptFinal;
	CK_GENERIC_FN C_DigestInit;
	CK_GENERIC_FN C_Digest;
	CK_GENERIC_FN C_DigestUpdate;
	CK_GENERIC_FN C_DigestKey;
	CK_GENERIC_FN C_DigestFinal;
	CK_RV (*C_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM *,
	    CK_OBJECT_HANDLE);
	CK_RV (*C_Sign)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG,
	    CK_BYTE_PTR, CK_ULONG_PTR);
	CK_GENERIC_FN C_SignUpdate;
	CK_GENERIC_FN C_SignFinal;
	CK_GENERIC_FN C_SignRecoverInit;
	CK_GENERIC_FN C_SignRecover;
	CK_GENERIC_FN C_VerifyInit;
	CK_GENERIC_FN C_Verify;
	CK_GENERIC_FN C_VerifyUpdate;
	CK_GENERIC_FN C_VerifyFinal;
	CK_GENERIC_FN C_VerifyRecoverInit;
	CK_GENERIC_FN C_VerifyRecover;
	CK_GENERIC_FN C_DigestEncryptUpdate;
	CK_GENERIC_FN C_DecryptDigestUpdate;
	CK_GENERIC_FN C_SignEncryptUpdate;
	CK_GENERIC_FN C_DecryptVerifyUpdate;
	CK_GENERIC_FN C_GenerateKey;
	CK_GENERIC_FN C_GenerateKeyPair;
	CK_GENERIC_FN C_WrapKey;
	CK_GENERIC_FN C_UnwrapKey;
	CK_GENERIC_FN C_DeriveKey;
	CK_GENERIC_FN C_SeedRandom;
	CK_GENERIC_FN C_GenerateRandom;
	CK_GENERIC_FN C_GetFunctionStatus;
	CK_GENERIC_FN C_CancelFunction;
	CK_GENERIC_FN C_WaitForSlotEvent;
};

struct mock_key {
	CK_SLOT_ID slot;
	CK_OBJECT_HANDLE handle;
	CK_KEY_TYPE key_type;
	unsigned char id[1];
	const char *label;
	CK_BBOOL always_auth;
	bool truncate_ecdsa;
	size_t coord_len;
	const char *env_pem;
};

static const struct mock_key mock_keys[] = {
	{ 1, 101, CKK_EC, { 0x01 }, "boot-p256", CK_FALSE, false, 32,
	  "MOCK_P256_KEY" },
	{ 1, 102, CKK_EC, { 0x02 }, "boot-p384", CK_FALSE, false, 48,
	  "MOCK_P384_KEY" },
	{ 1, 103, CKK_RSA, { 0x03 }, "boot-rsa", CK_FALSE, false, 0,
	  "MOCK_RSA_KEY" },
	{ 1, 104, CKK_EC, { 0x04 }, "boot-trunc", CK_FALSE, true, 32,
	  "MOCK_P256_KEY" },
	{ 2, 201, CKK_EC, { 0x05 }, "boot-always-auth", CK_TRUE, false, 32,
	  "MOCK_P256_KEY" },
};

static bool g_initialized;
static bool g_sess_open;
static CK_SLOT_ID g_sess_slot;
static bool g_logged_in;
static bool g_ctx_logged_in;
static bool g_find_active;
static CK_OBJECT_HANDLE g_find_results[8];
static size_t g_find_count;
static size_t g_find_pos;
static bool g_sign_active;
static CK_OBJECT_HANDLE g_sign_handle;
static CK_MECHANISM_TYPE g_sign_mech;

static const struct mock_key *
find_key_by_handle(CK_OBJECT_HANDLE h)
{
	size_t i;

	for (i = 0; i < sizeof(mock_keys) / sizeof(mock_keys[0]); i++) {
		if (mock_keys[i].handle == h && mock_keys[i].slot == g_sess_slot)
			return (&mock_keys[i]);
	}
	return (NULL);
}

static EVP_PKEY *
load_mock_pkey(const char *env_name)
{
	const char *path = getenv(env_name);
	FILE *fp;
	EVP_PKEY *pkey;

	if (path == NULL)
		return (NULL);
	fp = fopen(path, "r");
	if (fp == NULL)
		return (NULL);
	pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
	fclose(fp);
	return (pkey);
}

static CK_RV
mock_Initialize(CK_VOID_PTR pInitArgs)
{
	(void)pInitArgs;
	if (g_initialized)
		return (CKR_CRYPTOKI_ALREADY_INITIALIZED);
	g_initialized = true;
	return (CKR_OK);
}

static CK_RV
mock_Finalize(CK_VOID_PTR pReserved)
{
	(void)pReserved;
	if (!g_initialized)
		return (CKR_CRYPTOKI_NOT_INITIALIZED);
	g_initialized = false;
	g_sess_open = false;
	g_logged_in = false;
	g_ctx_logged_in = false;
	g_find_active = false;
	g_sign_active = false;
	return (CKR_OK);
}

static CK_RV
mock_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList,
    CK_ULONG_PTR pulCount)
{
	static const CK_SLOT_ID present_slots[2] = { 1, 2 };
	static const CK_SLOT_ID all_slots[3] = { 0, 1, 2 };
	const CK_SLOT_ID *src;
	CK_ULONG n;

	if (!g_initialized)
		return (CKR_CRYPTOKI_NOT_INITIALIZED);
	if (pulCount == NULL)
		return (CKR_ARGUMENTS_BAD);

	src = tokenPresent ? present_slots : all_slots;
	n = tokenPresent ? 2 : 3;
	if (pSlotList == NULL) {
		*pulCount = n;
		return (CKR_OK);
	}
	if (*pulCount < n) {
		*pulCount = n;
		return (CKR_BUFFER_TOO_SMALL);
	}
	memcpy(pSlotList, src, n * sizeof(CK_SLOT_ID));
	*pulCount = n;
	return (CKR_OK);
}

static CK_RV
mock_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO *pInfo)
{
	if (!g_initialized)
		return (CKR_CRYPTOKI_NOT_INITIALIZED);
	if (pInfo == NULL || (slotID != 1 && slotID != 2))
		return (CKR_ARGUMENTS_BAD);
	memset(pInfo, 0, sizeof(*pInfo));
	memset(pInfo->label, ' ', sizeof(pInfo->label));
	memcpy(pInfo->label, "AtriumTestToken", 15);
	pInfo->flags = CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED;
	pInfo->hardwareVersion.major = 2;
	pInfo->firmwareVersion.major = 2;
	return (CKR_OK);
}

static CK_RV
mock_OpenSession(CK_SLOT_ID slotID, CK_FLAGS flags, CK_VOID_PTR pApplication,
    CK_NOTIFY Notify, CK_SESSION_HANDLE_PTR phSession)
{
	(void)flags;
	(void)pApplication;
	(void)Notify;
	if (!g_initialized)
		return (CKR_CRYPTOKI_NOT_INITIALIZED);
	if (phSession == NULL || (slotID != 1 && slotID != 2))
		return (CKR_ARGUMENTS_BAD);
	g_sess_open = true;
	g_sess_slot = slotID;
	g_logged_in = false;
	g_ctx_logged_in = false;
	*phSession = 42;
	return (CKR_OK);
}

static CK_RV
mock_CloseSession(CK_SESSION_HANDLE hSession)
{
	if (!g_sess_open || hSession != 42)
		return (CKR_SESSION_HANDLE_INVALID);
	g_sess_open = false;
	g_logged_in = false;
	g_ctx_logged_in = false;
	g_find_active = false;
	g_sign_active = false;
	return (CKR_OK);
}

static CK_RV
mock_Login(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType,
    CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen)
{
	static const char expected_pin[] = "123456";

	if (!g_sess_open || hSession != 42)
		return (CKR_SESSION_HANDLE_INVALID);
	if (pPin == NULL || ulPinLen != strlen(expected_pin) ||
	    memcmp(pPin, expected_pin, ulPinLen) != 0)
		return (CKR_PIN_INCORRECT);
	if (userType == CKU_USER)
		g_logged_in = true;
	else if (userType == CKU_CONTEXT_SPECIFIC)
		g_ctx_logged_in = true;
	else
		return (CKR_ARGUMENTS_BAD);
	return (CKR_OK);
}

static CK_RV
mock_Logout(CK_SESSION_HANDLE hSession)
{
	if (!g_sess_open || hSession != 42)
		return (CKR_SESSION_HANDLE_INVALID);
	g_logged_in = false;
	g_ctx_logged_in = false;
	return (CKR_OK);
}

static CK_RV
mock_GetAttributeValue(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject,
    CK_ATTRIBUTE *pTemplate, CK_ULONG ulCount)
{
	const struct mock_key *k;
	CK_ULONG i;

	if (!g_sess_open || hSession != 42)
		return (CKR_SESSION_HANDLE_INVALID);
	k = find_key_by_handle(hObject);
	if (k == NULL)
		return (CKR_OBJECT_HANDLE_INVALID);
	for (i = 0; i < ulCount; i++) {
		if (pTemplate[i].type == CKA_KEY_TYPE) {
			if (pTemplate[i].pValue == NULL) {
				pTemplate[i].ulValueLen = sizeof(CK_KEY_TYPE);
			} else if (pTemplate[i].ulValueLen < sizeof(CK_KEY_TYPE)) {
				return (CKR_BUFFER_TOO_SMALL);
			} else {
				memcpy(pTemplate[i].pValue, &k->key_type,
				    sizeof(CK_KEY_TYPE));
				pTemplate[i].ulValueLen = sizeof(CK_KEY_TYPE);
			}
		} else if (pTemplate[i].type == CKA_ALWAYS_AUTHENTICATE) {
			if (pTemplate[i].pValue == NULL) {
				pTemplate[i].ulValueLen = sizeof(CK_BBOOL);
			} else if (pTemplate[i].ulValueLen < sizeof(CK_BBOOL)) {
				return (CKR_BUFFER_TOO_SMALL);
			} else {
				memcpy(pTemplate[i].pValue, &k->always_auth,
				    sizeof(CK_BBOOL));
				pTemplate[i].ulValueLen = sizeof(CK_BBOOL);
			}
		} else {
			return (CKR_ATTRIBUTE_TYPE_INVALID);
		}
	}
	return (CKR_OK);
}

static CK_RV
mock_FindObjectsInit(CK_SESSION_HANDLE hSession, CK_ATTRIBUTE *pTemplate,
    CK_ULONG ulCount)
{
	size_t i;
	CK_ULONG j;

	if (!g_sess_open || hSession != 42)
		return (CKR_SESSION_HANDLE_INVALID);
	if (!g_logged_in)
		return (CKR_USER_NOT_LOGGED_IN);

	g_find_count = 0;
	g_find_pos = 0;
	g_find_active = true;

	for (i = 0; i < sizeof(mock_keys) / sizeof(mock_keys[0]); i++) {
		const struct mock_key *k = &mock_keys[i];
		bool match = (k->slot == g_sess_slot);

		for (j = 0; j < ulCount && match; j++) {
			if (pTemplate[j].type == CKA_CLASS) {
				CK_OBJECT_CLASS cls = 0;
				if (pTemplate[j].ulValueLen != sizeof(cls)) {
					match = false;
					break;
				}
				memcpy(&cls, pTemplate[j].pValue, sizeof(cls));
				if (cls != CKO_PRIVATE_KEY)
					match = false;
			} else if (pTemplate[j].type == CKA_ID) {
				if (pTemplate[j].ulValueLen != sizeof(k->id) ||
				    memcmp(pTemplate[j].pValue, k->id,
				    sizeof(k->id)) != 0)
					match = false;
			} else if (pTemplate[j].type == CKA_LABEL) {
				size_t llen = strlen(k->label);
				if (pTemplate[j].ulValueLen != llen ||
				    memcmp(pTemplate[j].pValue, k->label,
				    llen) != 0)
					match = false;
			} else {
				match = false;
			}
		}
		if (match && g_find_count < 8)
			g_find_results[g_find_count++] = k->handle;
	}
	return (CKR_OK);
}

static CK_RV
mock_FindObjects(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE_PTR phObject,
    CK_ULONG ulMaxObjectCount, CK_ULONG_PTR pulObjectCount)
{
	CK_ULONG n = 0;

	if (!g_sess_open || hSession != 42)
		return (CKR_SESSION_HANDLE_INVALID);
	if (!g_find_active)
		return (CKR_OPERATION_NOT_INITIALIZED);
	while (n < ulMaxObjectCount && g_find_pos < g_find_count) {
		phObject[n++] = g_find_results[g_find_pos++];
	}
	*pulObjectCount = n;
	return (CKR_OK);
}

static CK_RV
mock_FindObjectsFinal(CK_SESSION_HANDLE hSession)
{
	if (!g_sess_open || hSession != 42)
		return (CKR_SESSION_HANDLE_INVALID);
	g_find_active = false;
	return (CKR_OK);
}

static CK_RV
mock_SignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism,
    CK_OBJECT_HANDLE hKey)
{
	const struct mock_key *k;

	if (!g_sess_open || hSession != 42)
		return (CKR_SESSION_HANDLE_INVALID);
	if (!g_logged_in)
		return (CKR_USER_NOT_LOGGED_IN);
	k = find_key_by_handle(hKey);
	if (k == NULL || pMechanism == NULL)
		return (CKR_KEY_HANDLE_INVALID);
	if (k->key_type == CKK_EC && pMechanism->mechanism != CKM_ECDSA)
		return (CKR_MECHANISM_INVALID);
	if (k->key_type == CKK_RSA && pMechanism->mechanism != CKM_RSA_PKCS)
		return (CKR_MECHANISM_INVALID);
	g_sign_active = true;
	g_sign_handle = hKey;
	g_sign_mech = pMechanism->mechanism;
	g_ctx_logged_in = false;
	return (CKR_OK);
}

static CK_RV
mock_Sign(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen,
    CK_BYTE_PTR pSignature, CK_ULONG_PTR pulSignatureLen)
{
	const struct mock_key *k;
	EVP_PKEY *pkey = NULL;
	EVP_PKEY_CTX *pctx = NULL;
	unsigned char *der = NULL;
	size_t der_len = 0;

	if (!g_sess_open || hSession != 42)
		return (CKR_SESSION_HANDLE_INVALID);
	if (!g_sign_active)
		return (CKR_OPERATION_NOT_INITIALIZED);
	k = find_key_by_handle(g_sign_handle);
	if (k == NULL || pulSignatureLen == NULL)
		return (CKR_ARGUMENTS_BAD);
	if (k->always_auth && !g_ctx_logged_in)
		return (CKR_USER_NOT_LOGGED_IN);

	pkey = load_mock_pkey(k->env_pem);
	if (pkey == NULL)
		return (CKR_KEY_HANDLE_INVALID);

	if (k->key_type == CKK_EC) {
		ECDSA_SIG *esig = NULL;
		const BIGNUM *r = NULL, *s = NULL;
		const unsigned char *p;
		size_t raw_len = k->coord_len * 2;
		size_t out_len = k->truncate_ecdsa ? (raw_len - 1) : raw_len;
		unsigned char raw_buf[128];

		if (pSignature == NULL) {
			*pulSignatureLen = (CK_ULONG)out_len;
			EVP_PKEY_free(pkey);
			return (CKR_OK);
		}
		if (*pulSignatureLen < out_len) {
			*pulSignatureLen = (CK_ULONG)out_len;
			EVP_PKEY_free(pkey);
			return (CKR_BUFFER_TOO_SMALL);
		}

		pctx = EVP_PKEY_CTX_new(pkey, NULL);
		if (pctx == NULL || EVP_PKEY_sign_init(pctx) != 1 ||
		    EVP_PKEY_sign(pctx, NULL, &der_len, pData, ulDataLen) != 1) {
			EVP_PKEY_CTX_free(pctx);
			EVP_PKEY_free(pkey);
			return (CKR_ARGUMENTS_BAD);
		}
		der = malloc(der_len);
		if (der == NULL ||
		    EVP_PKEY_sign(pctx, der, &der_len, pData, ulDataLen) != 1) {
			free(der);
			EVP_PKEY_CTX_free(pctx);
			EVP_PKEY_free(pkey);
			return (CKR_ARGUMENTS_BAD);
		}
		EVP_PKEY_CTX_free(pctx);

		p = der;
		esig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
		free(der);
		if (esig == NULL) {
			EVP_PKEY_free(pkey);
			return (CKR_ARGUMENTS_BAD);
		}
		ECDSA_SIG_get0(esig, &r, &s);
		if (BN_bn2binpad(r, raw_buf, (int)k->coord_len) !=
		    (int)k->coord_len ||
		    BN_bn2binpad(s, raw_buf + k->coord_len, (int)k->coord_len) !=
		    (int)k->coord_len) {
			ECDSA_SIG_free(esig);
			EVP_PKEY_free(pkey);
			return (CKR_ARGUMENTS_BAD);
		}
		ECDSA_SIG_free(esig);
		memcpy(pSignature, raw_buf, out_len);
		*pulSignatureLen = (CK_ULONG)out_len;
	} else {
		pctx = EVP_PKEY_CTX_new(pkey, NULL);
		if (pctx == NULL || EVP_PKEY_sign_init(pctx) != 1 ||
		    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) <= 0 ||
		    EVP_PKEY_sign(pctx, NULL, &der_len, pData, ulDataLen) != 1) {
			EVP_PKEY_CTX_free(pctx);
			EVP_PKEY_free(pkey);
			return (CKR_ARGUMENTS_BAD);
		}
		if (pSignature == NULL) {
			*pulSignatureLen = (CK_ULONG)der_len;
			EVP_PKEY_CTX_free(pctx);
			EVP_PKEY_free(pkey);
			return (CKR_OK);
		}
		if (*pulSignatureLen < der_len) {
			*pulSignatureLen = (CK_ULONG)der_len;
			EVP_PKEY_CTX_free(pctx);
			EVP_PKEY_free(pkey);
			return (CKR_BUFFER_TOO_SMALL);
		}
		if (EVP_PKEY_sign(pctx, pSignature, &der_len, pData,
		    ulDataLen) != 1) {
			EVP_PKEY_CTX_free(pctx);
			EVP_PKEY_free(pkey);
			return (CKR_ARGUMENTS_BAD);
		}
		*pulSignatureLen = (CK_ULONG)der_len;
		EVP_PKEY_CTX_free(pctx);
	}

	EVP_PKEY_free(pkey);
	g_sign_active = false;
	g_ctx_logged_in = false;
	return (CKR_OK);
}

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList);

static CK_FUNCTION_LIST mock_fn_list = {
	.version = { 2, 40 },
	.C_Initialize = mock_Initialize,
	.C_Finalize = mock_Finalize,
	.C_GetFunctionList = C_GetFunctionList,
	.C_GetSlotList = mock_GetSlotList,
	.C_GetTokenInfo = mock_GetTokenInfo,
	.C_OpenSession = mock_OpenSession,
	.C_CloseSession = mock_CloseSession,
	.C_Login = mock_Login,
	.C_Logout = mock_Logout,
	.C_GetAttributeValue = mock_GetAttributeValue,
	.C_FindObjectsInit = mock_FindObjectsInit,
	.C_FindObjects = mock_FindObjects,
	.C_FindObjectsFinal = mock_FindObjectsFinal,
	.C_SignInit = mock_SignInit,
	.C_Sign = mock_Sign,
};

CK_RV
C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList)
{
	if (ppFunctionList == NULL)
		return (CKR_ARGUMENTS_BAD);
	*ppFunctionList = &mock_fn_list;
	return (CKR_OK);
}

#else /* !MOCK_PKCS11_MODULE */

#include "../uefisign.h"

struct test_fixtures {
	char dir[PATH_MAX];
	char p256_key[PATH_MAX];
	char p256_cert_pem[PATH_MAX];
	char p256_cert_der[PATH_MAX];
	char p384_key[PATH_MAX];
	char p384_cert_pem[PATH_MAX];
	char rsa_key[PATH_MAX];
	char rsa_cert_pem[PATH_MAX];
	EVP_PKEY *p256_pub;
	EVP_PKEY *p384_pub;
	EVP_PKEY *rsa_pub;
};

static EVP_PKEY *
gen_ec_key(const char *curve)
{
	EVP_PKEY_CTX *pctx = NULL;
	EVP_PKEY *pkey = NULL;

	pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	assert(pctx != NULL);
	assert(EVP_PKEY_keygen_init(pctx) == 1);
	assert(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx,
	    OBJ_txt2nid(curve)) == 1);
	assert(EVP_PKEY_keygen(pctx, &pkey) == 1);
	EVP_PKEY_CTX_free(pctx);
	return (pkey);
}

static EVP_PKEY *
gen_rsa_key(void)
{
	EVP_PKEY_CTX *pctx = NULL;
	EVP_PKEY *pkey = NULL;

	pctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
	assert(pctx != NULL);
	assert(EVP_PKEY_keygen_init(pctx) == 1);
	assert(EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) == 1);
	assert(EVP_PKEY_keygen(pctx, &pkey) == 1);
	EVP_PKEY_CTX_free(pctx);
	return (pkey);
}

static void
write_key_and_cert(EVP_PKEY *pkey, const char *cn, const char *key_path,
    const char *cert_pem_path, const char *cert_der_path)
{
	X509 *x = X509_new();
	X509_NAME *name;
	FILE *fp;
	unsigned char *der = NULL;
	int der_len;

	assert(x != NULL);
	assert(X509_set_version(x, 2) == 1);
	assert(ASN1_INTEGER_set(X509_get_serialNumber(x), 1) == 1);
	assert(X509_gmtime_adj(X509_getm_notBefore(x), 0) != NULL);
	assert(X509_gmtime_adj(X509_getm_notAfter(x), 86400L * 30L) != NULL);
	assert(X509_set_pubkey(x, pkey) == 1);
	name = X509_get_subject_name(x);
	assert(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
	    (const unsigned char *)cn, -1, -1, 0) == 1);
	assert(X509_set_issuer_name(x, name) == 1);
	assert(X509_sign(x, pkey, EVP_sha256()) > 0);

	fp = fopen(key_path, "w");
	assert(fp != NULL);
	assert(PEM_write_PrivateKey(fp, pkey, NULL, NULL, 0, NULL, NULL) == 1);
	fclose(fp);

	fp = fopen(cert_pem_path, "w");
	assert(fp != NULL);
	assert(PEM_write_X509(fp, x) == 1);
	fclose(fp);

	if (cert_der_path != NULL) {
		der_len = i2d_X509(x, &der);
		assert(der_len > 0 && der != NULL);
		fp = fopen(cert_der_path, "wb");
		assert(fp != NULL);
		assert(fwrite(der, 1, (size_t)der_len, fp) == (size_t)der_len);
		fclose(fp);
		OPENSSL_free(der);
	}

	X509_free(x);
}

static void
setup_fixtures(struct test_fixtures *fx)
{
	char tmpl[] = "/tmp/uefisign_p11_test_XXXXXX";
	char *d = mkdtemp(tmpl);

	assert(d != NULL);
	snprintf(fx->dir, sizeof(fx->dir), "%s", d);
	snprintf(fx->p256_key, sizeof(fx->p256_key), "%s/p256.key", fx->dir);
	snprintf(fx->p256_cert_pem, sizeof(fx->p256_cert_pem), "%s/p256.pem",
	    fx->dir);
	snprintf(fx->p256_cert_der, sizeof(fx->p256_cert_der), "%s/p256.der",
	    fx->dir);
	snprintf(fx->p384_key, sizeof(fx->p384_key), "%s/p384.key", fx->dir);
	snprintf(fx->p384_cert_pem, sizeof(fx->p384_cert_pem), "%s/p384.pem",
	    fx->dir);
	snprintf(fx->rsa_key, sizeof(fx->rsa_key), "%s/rsa.key", fx->dir);
	snprintf(fx->rsa_cert_pem, sizeof(fx->rsa_cert_pem), "%s/rsa.pem",
	    fx->dir);

	fx->p256_pub = gen_ec_key("prime256v1");
	fx->p384_pub = gen_ec_key("secp384r1");
	fx->rsa_pub = gen_rsa_key();

	write_key_and_cert(fx->p256_pub, "Atrium Boot P256",
	    fx->p256_key, fx->p256_cert_pem, fx->p256_cert_der);
	write_key_and_cert(fx->p384_pub, "Atrium Boot P384",
	    fx->p384_key, fx->p384_cert_pem, NULL);
	write_key_and_cert(fx->rsa_pub, "Atrium Boot RSA",
	    fx->rsa_key, fx->rsa_cert_pem, NULL);

	assert(setenv("MOCK_P256_KEY", fx->p256_key, 1) == 0);
	assert(setenv("MOCK_P384_KEY", fx->p384_key, 1) == 0);
	assert(setenv("MOCK_RSA_KEY", fx->rsa_key, 1) == 0);
}

static void
test_parse_hex_id(void)
{
	unsigned char buf[16];
	size_t out_len = 0;

	assert(pkcs11_parse_hex_id("01", buf, sizeof(buf), &out_len) == 0);
	assert(out_len == 1 && buf[0] == 0x01);

	assert(pkcs11_parse_hex_id("0x01", buf, sizeof(buf), &out_len) == 0);
	assert(out_len == 1 && buf[0] == 0x01);

	assert(pkcs11_parse_hex_id("0X0aFb", buf, sizeof(buf), &out_len) == 0);
	assert(out_len == 2 && buf[0] == 0x0a && buf[1] == 0xfb);

	assert(pkcs11_parse_hex_id(NULL, buf, sizeof(buf), &out_len) == -1);
	assert(pkcs11_parse_hex_id("", buf, sizeof(buf), &out_len) == -1);
	assert(pkcs11_parse_hex_id("0x", buf, sizeof(buf), &out_len) == -1);
	assert(pkcs11_parse_hex_id("1", buf, sizeof(buf), &out_len) == -1);
	assert(pkcs11_parse_hex_id("abc", buf, sizeof(buf), &out_len) == -1);
	assert(pkcs11_parse_hex_id("0g", buf, sizeof(buf), &out_len) == -1);
	assert(pkcs11_parse_hex_id("01:02", buf, sizeof(buf), &out_len) == -1);
	assert(pkcs11_parse_hex_id("010203", buf, 2, &out_len) == -1);
	printf("PASS test_parse_hex_id\n");
}

static void
test_ecdsa_raw_to_der_edge_cases(void)
{
	unsigned char raw[96];
	unsigned char *der = NULL;
	size_t der_len = 0;
	const unsigned char *p;
	ECDSA_SIG *sig;
	const BIGNUM *r = NULL, *s = NULL;
	unsigned char out_r[48], out_s[48];

	/* Case 1: MSB 0x80 in both r and s (requires 0x00 sign padding in DER). */
	memset(raw, 0x11, 64);
	raw[0] = 0x80;
	raw[32] = 0xff;
	assert(pkcs11_ecdsa_raw_to_der(raw, 64, &der, &der_len) == 0);
	assert(der != NULL && der_len == 72);
	p = der;
	sig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
	assert(sig != NULL && p == der + der_len);
	ECDSA_SIG_get0(sig, &r, &s);
	assert(BN_bn2binpad(r, out_r, 32) == 32 && memcmp(out_r, raw, 32) == 0);
	assert(BN_bn2binpad(s, out_s, 32) == 32 &&
	    memcmp(out_s, raw + 32, 32) == 0);
	ECDSA_SIG_free(sig);
	free(der);
	der = NULL;

	/* Case 2: Leading zeros stripped in canonical DER INTEGER. */
	memset(raw, 0, 64);
	raw[3] = 0x05;
	raw[31] = 0x42;
	raw[35] = 0x80;
	raw[63] = 0x77;
	assert(pkcs11_ecdsa_raw_to_der(raw, 64, &der, &der_len) == 0);
	assert(der != NULL);
	p = der;
	sig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
	assert(sig != NULL && p == der + der_len);
	ECDSA_SIG_get0(sig, &r, &s);
	assert(BN_num_bytes(r) == 29 && BN_num_bytes(s) == 29);
	assert(BN_bn2binpad(r, out_r, 32) == 32 && memcmp(out_r, raw, 32) == 0);
	assert(BN_bn2binpad(s, out_s, 32) == 32 &&
	    memcmp(out_s, raw + 32, 32) == 0);
	ECDSA_SIG_free(sig);
	free(der);
	der = NULL;

	/* Case 3: P-384 (96 bytes) with MSB 0x80 -> multi-byte DER len > 127. */
	memset(raw, 0x22, 96);
	raw[0] = 0x80;
	raw[48] = 0x80;
	assert(pkcs11_ecdsa_raw_to_der(raw, 96, &der, &der_len) == 0);
	assert(der != NULL && der_len == 104);
	p = der;
	sig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
	assert(sig != NULL && p == der + der_len);
	ECDSA_SIG_free(sig);
	free(der);
	der = NULL;

	/* Negative: truncated / odd / zero components. */
	assert(pkcs11_ecdsa_raw_to_der(NULL, 64, &der, &der_len) == -1);
	assert(pkcs11_ecdsa_raw_to_der(raw, 0, &der, &der_len) == -1);
	assert(pkcs11_ecdsa_raw_to_der(raw, 63, &der, &der_len) == -1);
	assert(pkcs11_ecdsa_raw_to_der(raw, 65, &der, &der_len) == -1);
	assert(pkcs11_ecdsa_raw_to_der(raw, 32, &der, &der_len) == -1);

	memset(raw, 0, 64);
	raw[63] = 0x01;
	assert(pkcs11_ecdsa_raw_to_der(raw, 64, &der, &der_len) == -1);
	memset(raw, 0, 64);
	raw[31] = 0x01;
	assert(pkcs11_ecdsa_raw_to_der(raw, 64, &der, &der_len) == -1);
	printf("PASS test_ecdsa_raw_to_der_edge_cases\n");
}

static void
test_rsa_digest_info(void)
{
	unsigned char digest[32];
	unsigned char *di = NULL;
	size_t di_len = 0;
	static const unsigned char expected_prefix[19] = {
		0x30, 0x31, 0x30, 0x0d,
		0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
		0x05, 0x00, 0x04, 0x20
	};

	memset(digest, 0xa5, sizeof(digest));
	assert(pkcs11_rsa_pkcs_digest_info(digest, sizeof(digest), &di,
	    &di_len) == 0);
	assert(di != NULL && di_len == 51);
	assert(memcmp(di, expected_prefix, 19) == 0);
	assert(memcmp(di + 19, digest, 32) == 0);
	free(di);

	assert(pkcs11_rsa_pkcs_digest_info(NULL, 32, &di, &di_len) == -1);
	assert(pkcs11_rsa_pkcs_digest_info(digest, 31, &di, &di_len) == -1);
	assert(pkcs11_rsa_pkcs_digest_info(digest, 33, &di, &di_len) == -1);
	printf("PASS test_rsa_digest_info\n");
}

static void
test_pin_fd_and_zeroization(void)
{
	int pfd[2];
	char buf[32];
	size_t len = 0, i;

	assert(pipe(pfd) == 0);
	assert(write(pfd[1], "123456\n", 7) == 7);
	close(pfd[1]);
	assert(pkcs11_read_pin_from_fd(pfd[0], buf, sizeof(buf), &len) == 0);
	close(pfd[0]);
	assert(len == 6 && strcmp(buf, "123456") == 0);

	pkcs11_zeroize(buf, sizeof(buf));
	for (i = 0; i < sizeof(buf); i++)
		assert(buf[i] == 0);

	/* Empty pipe fails. */
	assert(pipe(pfd) == 0);
	close(pfd[1]);
	assert(pkcs11_read_pin_from_fd(pfd[0], buf, sizeof(buf), &len) == -1);
	close(pfd[0]);

	/* Oversized PIN fails and zeroizes. */
	assert(pipe(pfd) == 0);
	assert(write(pfd[1], "1234567890", 10) == 10);
	close(pfd[1]);
	assert(pkcs11_read_pin_from_fd(pfd[0], buf, 8, &len) == -1);
	close(pfd[0]);
	for (i = 0; i < 8; i++)
		assert(buf[i] == 0);
	printf("PASS test_pin_fd_and_zeroization\n");
}

static void
verify_sig(EVP_PKEY *pubkey, const unsigned char *digest, size_t digest_len,
    const unsigned char *sig, size_t sig_len)
{
	EVP_PKEY_CTX *vctx;

	if (EVP_PKEY_is_a(pubkey, "EC")) {
		vctx = EVP_PKEY_CTX_new(pubkey, NULL);
		assert(vctx != NULL);
		assert(EVP_PKEY_verify_init(vctx) == 1);
		assert(EVP_PKEY_verify(vctx, sig, sig_len, digest,
		    digest_len) == 1);
		EVP_PKEY_CTX_free(vctx);
	} else {
		unsigned char *di = NULL;
		size_t di_len = 0;

		assert(pkcs11_rsa_pkcs_digest_info(digest, digest_len, &di,
		    &di_len) == 0);
		vctx = EVP_PKEY_CTX_new(pubkey, NULL);
		assert(vctx != NULL);
		assert(EVP_PKEY_verify_init(vctx) == 1);
		assert(EVP_PKEY_CTX_set_rsa_padding(vctx,
		    RSA_PKCS1_PADDING) > 0);
		assert(EVP_PKEY_verify(vctx, sig, sig_len, di, di_len) == 1);
		EVP_PKEY_CTX_free(vctx);
		free(di);
	}
}

static void
test_pkcs11_signing_modes(const char *mock_so, struct test_fixtures *fx)
{
	struct pkcs11_ctx *ctx;
	unsigned char digest[32];
	unsigned char *sig = NULL;
	size_t sig_len = 0;
	const char *selectors[] = { "01", "0x01", "id:01", "boot-p256",
	    "label:boot-p256", "05" };
	size_t i;

	memset(digest, 0x5a, sizeof(digest));
	assert(setenv("UEFISIGN_PKCS11_PIN", "123456", 1) == 0);
	unsetenv("UEFISIGN_PKCS11_PIN_FD");

	for (i = 0; i < sizeof(selectors) / sizeof(selectors[0]); i++) {
		ctx = pkcs11_open(mock_so, selectors[i]);
		assert(ctx != NULL);
		assert(pkcs11_sign_digest(ctx, fx->p256_pub, digest,
		    sizeof(digest), &sig, &sig_len) == 0);
		verify_sig(fx->p256_pub, digest, sizeof(digest), sig, sig_len);
		free(sig);
		sig = NULL;
		pkcs11_close(ctx);
	}

	/* P-384 via CKM_ECDSA */
	ctx = pkcs11_open(mock_so, "02");
	assert(ctx != NULL);
	assert(pkcs11_sign_digest(ctx, fx->p384_pub, digest, sizeof(digest),
	    &sig, &sig_len) == 0);
	verify_sig(fx->p384_pub, digest, sizeof(digest), sig, sig_len);
	free(sig);
	sig = NULL;
	pkcs11_close(ctx);

	/* RSA-2048 via CKM_RSA_PKCS */
	ctx = pkcs11_open(mock_so, "03");
	assert(ctx != NULL);
	assert(pkcs11_sign_digest(ctx, fx->rsa_pub, digest, sizeof(digest),
	    &sig, &sig_len) == 0);
	verify_sig(fx->rsa_pub, digest, sizeof(digest), sig, sig_len);
	free(sig);
	sig = NULL;
	pkcs11_close(ctx);

	/* PIN via UEFISIGN_PKCS11_PIN_FD */
	int pfd[2];
	char fd_str[16];
	assert(pipe(pfd) == 0);
	assert(write(pfd[1], "123456\n", 7) == 7);
	close(pfd[1]);
	snprintf(fd_str, sizeof(fd_str), "%d", pfd[0]);
	assert(setenv("UEFISIGN_PKCS11_PIN_FD", fd_str, 1) == 0);
	unsetenv("UEFISIGN_PKCS11_PIN");
	ctx = pkcs11_open(mock_so, "01");
	close(pfd[0]);
	unsetenv("UEFISIGN_PKCS11_PIN_FD");
	assert(ctx != NULL);
	assert(pkcs11_sign_digest(ctx, fx->p256_pub, digest, sizeof(digest),
	    &sig, &sig_len) == 0);
	verify_sig(fx->p256_pub, digest, sizeof(digest), sig, sig_len);
	free(sig);
	pkcs11_close(ctx);

	printf("PASS test_pkcs11_signing_modes\n");
}

static void
test_pkcs11_negative(const char *mock_so, struct test_fixtures *fx)
{
	struct pkcs11_ctx *ctx;
	unsigned char digest[32];
	unsigned char *sig = NULL;
	size_t sig_len = 0;

	memset(digest, 0x33, sizeof(digest));
	assert(setenv("UEFISIGN_PKCS11_PIN", "123456", 1) == 0);
	unsetenv("UEFISIGN_PKCS11_PIN_FD");

	/* Missing module */
	assert(pkcs11_open("/nonexistent/does_not_exist.so", "01") == NULL);

	/* Missing key ID / label */
	assert(pkcs11_open(mock_so, "99") == NULL);
	assert(pkcs11_open(mock_so, "id:99") == NULL);
	assert(pkcs11_open(mock_so, "no-such-label") == NULL);

	/* Invalid hex ID */
	assert(pkcs11_open(mock_so, "") == NULL);
	assert(pkcs11_open(mock_so, "id:zz") == NULL);
	assert(pkcs11_open(mock_so, "0x1") == NULL);
	assert(pkcs11_open(mock_so, "0xzz") == NULL);

	/* Wrong PIN */
	assert(setenv("UEFISIGN_PKCS11_PIN", "000000", 1) == 0);
	assert(pkcs11_open(mock_so, "01") == NULL);
	assert(setenv("UEFISIGN_PKCS11_PIN", "123456", 1) == 0);

	/* Truncated ECDSA signature (63 bytes instead of 64) */
	ctx = pkcs11_open(mock_so, "04");
	assert(ctx != NULL);
	assert(pkcs11_sign_digest(ctx, fx->p256_pub, digest, sizeof(digest),
	    &sig, &sig_len) == -1);
	assert(sig == NULL);
	pkcs11_close(ctx);

	/* Key type mismatch */
	ctx = pkcs11_open(mock_so, "01");
	assert(ctx != NULL);
	assert(pkcs11_sign_digest(ctx, fx->rsa_pub, digest, sizeof(digest),
	    &sig, &sig_len) == -1);
	pkcs11_close(ctx);

	printf("PASS test_pkcs11_negative\n");
}

static void
put_u16_le(unsigned char *p, uint16_t v)
{
	p[0] = (unsigned char)(v & 0xff);
	p[1] = (unsigned char)((v >> 8) & 0xff);
}

static void
put_u32_le(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v & 0xff);
	p[1] = (unsigned char)((v >> 8) & 0xff);
	p[2] = (unsigned char)((v >> 16) & 0xff);
	p[3] = (unsigned char)((v >> 24) & 0xff);
}

static void
write_minimal_pe(const char *path)
{
	unsigned char pe[1024];
	FILE *fp;

	memset(pe, 0, sizeof(pe));
	/* DOS header */
	pe[0] = 'M';
	pe[1] = 'Z';
	put_u32_le(pe + 0x3C, 0x40);
	/* PE signature + COFF header at 0x40 */
	put_u32_le(pe + 0x40, 0x00004550);
	put_u16_le(pe + 0x44, 0xAA64);	/* ARM64 machine */
	put_u16_le(pe + 0x46, 1);	/* NumberOfSections */
	put_u16_le(pe + 0x54, 240);	/* SizeOfOptionalHeader */
	/* Optional header PE32+ at 0x58 */
	put_u16_le(pe + 0x58, 0x020B);
	put_u32_le(pe + 0x58 + 60, 512);	/* SizeOfHeaders */
	put_u16_le(pe + 0x58 + 68, 10);		/* EFI_APPLICATION */
	put_u32_le(pe + 0x58 + 108, 16);	/* NumberOfRvaAndSizes */
	/* Section header at 0x58 + 240 = 0x148 */
	memcpy(pe + 0x148, ".text", 5);
	put_u32_le(pe + 0x148 + 16, 512);	/* SizeOfRawData */
	put_u32_le(pe + 0x148 + 20, 512);	/* PointerToRawData */
	memset(pe + 512, 0xCC, 512);

	fp = fopen(path, "wb");
	assert(fp != NULL);
	assert(fwrite(pe, 1, sizeof(pe), fp) == sizeof(pe));
	fclose(fp);
}

static int
run_cmd(char *const argv[])
{
	pid_t pid = fork();
	int status = 0;

	assert(pid >= 0);
	if (pid == 0) {
		execv(argv[0], argv);
		_exit(127);
	}
	assert(waitpid(pid, &status, 0) == pid);
	if (!WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

static void
verify_win_cert_pkcs7(const char *pe_path, const char *cert_pem_path)
{
	FILE *fp;
	unsigned char *buf = NULL;
	long fsize;
	uint32_t pe_off, cert_off, cert_sz, dw_len;
	uint16_t rev, wtype;
	const unsigned char *p7_bytes;
	PKCS7 *p7;
	X509 *cert;
	X509_STORE *store;
	BIO *in;
	size_t spc_body_len;

	fp = fopen(pe_path, "rb");
	assert(fp != NULL);
	assert(fseek(fp, 0, SEEK_END) == 0);
	fsize = ftell(fp);
	assert(fsize > 1024);
	assert(fseek(fp, 0, SEEK_SET) == 0);
	buf = malloc((size_t)fsize);
	assert(buf != NULL);
	assert(fread(buf, 1, (size_t)fsize, fp) == (size_t)fsize);
	fclose(fp);

	memcpy(&pe_off, buf + 0x3C, sizeof(pe_off));
	/* DataDirectory[4] is at pe_off + 4 + 20 + 112 + 4 * 8 */
	memcpy(&cert_off, buf + pe_off + 168, sizeof(cert_off));
	memcpy(&cert_sz, buf + pe_off + 172, sizeof(cert_sz));
	assert(cert_off == 1024);
	assert(cert_off + cert_sz == (uint32_t)fsize);

	memcpy(&dw_len, buf + cert_off, 4);
	memcpy(&rev, buf + cert_off + 4, 2);
	memcpy(&wtype, buf + cert_off + 6, 2);
	assert(rev == 0x0200 && wtype == 0x0002);
	assert(dw_len > 8 && dw_len <= cert_sz);

	p7_bytes = buf + cert_off + 8;
	p7 = d2i_PKCS7(NULL, &p7_bytes, (long)(dw_len - 8));
	assert(p7 != NULL);
	assert(PKCS7_type_is_signed(p7));
	assert(p7->d.sign->contents != NULL);
	assert(p7->d.sign->contents->d.other != NULL);
	assert(p7->d.sign->contents->d.other->type == V_ASN1_SEQUENCE);

	/* SpcIndirectDataContent outer SEQUENCE (tag+len = 2 bytes). */
	assert(p7->d.sign->contents->d.other->value.sequence->length > 2);
	spc_body_len = (size_t)
	    (p7->d.sign->contents->d.other->value.sequence->length - 2);
	in = BIO_new_mem_buf(
	    p7->d.sign->contents->d.other->value.sequence->data + 2,
	    (int)spc_body_len);
	assert(in != NULL);

	fp = fopen(cert_pem_path, "r");
	assert(fp != NULL);
	cert = PEM_read_X509(fp, NULL, NULL, NULL);
	fclose(fp);
	assert(cert != NULL);

	store = X509_STORE_new();
	assert(store != NULL);
	assert(X509_STORE_add_cert(store, cert) == 1);
	assert(PKCS7_verify(p7, NULL, store, in, NULL, PKCS7_BINARY) == 1);

	X509_STORE_free(store);
	X509_free(cert);
	BIO_free(in);
	PKCS7_free(p7);
	free(buf);
}

static void
test_full_uefisign_pe_flow(const char *uefisign_bin, const char *mock_so,
    struct test_fixtures *fx)
{
	char unsigned_pe[PATH_MAX], signed_p256[PATH_MAX], signed_rsa[PATH_MAX];
	int pfd[2];
	char fd_str[16];
	const char *out_dir = getenv("UEFISIGN_TEST_OUT_DIR");

	snprintf(unsigned_pe, sizeof(unsigned_pe), "%s/unsigned.efi", fx->dir);
	snprintf(signed_p256, sizeof(signed_p256), "%s/signed_p256.efi", fx->dir);
	snprintf(signed_rsa, sizeof(signed_rsa), "%s/signed_rsa.efi", fx->dir);
	write_minimal_pe(unsigned_pe);

	/* Sign P-256 via child-pipe + PKCS#11 using UEFISIGN_PKCS11_PIN_FD */
	assert(pipe(pfd) == 0);
	assert(write(pfd[1], "123456\n", 7) == 7);
	close(pfd[1]);
	snprintf(fd_str, sizeof(fd_str), "%d", pfd[0]);
	assert(setenv("UEFISIGN_PKCS11_PIN_FD", fd_str, 1) == 0);
	unsetenv("UEFISIGN_PKCS11_PIN");
	{
		char *const argv[] = {
			(char *)(uintptr_t)uefisign_bin,
			(char *)(uintptr_t)"-c", fx->p256_cert_pem,
			(char *)(uintptr_t)"-P", (char *)(uintptr_t)mock_so,
			(char *)(uintptr_t)"-K", (char *)(uintptr_t)"01",
			(char *)(uintptr_t)"-o", signed_p256,
			(char *)(uintptr_t)"-v", unsigned_pe, NULL
		};
		assert(run_cmd(argv) == 0);
	}
	close(pfd[0]);
	unsetenv("UEFISIGN_PKCS11_PIN_FD");

	/* Verify -V -v succeeds on signed P-256 PE */
	{
		char *const argv[] = {
			(char *)(uintptr_t)uefisign_bin,
			(char *)(uintptr_t)"-V", (char *)(uintptr_t)"-v",
			signed_p256, NULL
		};
		assert(run_cmd(argv) == 0);
	}
	verify_win_cert_pkcs7(signed_p256, fx->p256_cert_pem);

	/* Sign RSA via child-pipe + PKCS#11 */
	assert(setenv("UEFISIGN_PKCS11_PIN", "123456", 1) == 0);
	{
		char *const argv[] = {
			(char *)(uintptr_t)uefisign_bin,
			(char *)(uintptr_t)"-c", fx->rsa_cert_pem,
			(char *)(uintptr_t)"-P", (char *)(uintptr_t)mock_so,
			(char *)(uintptr_t)"-K", (char *)(uintptr_t)"03",
			(char *)(uintptr_t)"-o", signed_rsa,
			unsigned_pe, NULL
		};
		assert(run_cmd(argv) == 0);
	}
	{
		char *const argv[] = {
			(char *)(uintptr_t)uefisign_bin,
			(char *)(uintptr_t)"-V", signed_rsa, NULL
		};
		assert(run_cmd(argv) == 0);
	}
	verify_win_cert_pkcs7(signed_rsa, fx->rsa_cert_pem);

	/* Negative CLI combinations */
	{
		char *const argv1[] = {
			(char *)(uintptr_t)uefisign_bin,
			(char *)(uintptr_t)"-V",
			(char *)(uintptr_t)"-P", (char *)(uintptr_t)mock_so,
			signed_p256, NULL
		};
		char *const argv2[] = {
			(char *)(uintptr_t)uefisign_bin,
			(char *)(uintptr_t)"-c", fx->p256_cert_pem,
			(char *)(uintptr_t)"-k", fx->p256_key,
			(char *)(uintptr_t)"-P", (char *)(uintptr_t)mock_so,
			(char *)(uintptr_t)"-K", (char *)(uintptr_t)"01",
			(char *)(uintptr_t)"-o", signed_p256,
			unsigned_pe, NULL
		};
		char *const argv3[] = {
			(char *)(uintptr_t)uefisign_bin,
			(char *)(uintptr_t)"-c", fx->p256_cert_pem,
			(char *)(uintptr_t)"-P", (char *)(uintptr_t)mock_so,
			(char *)(uintptr_t)"-o", signed_p256,
			unsigned_pe, NULL
		};
		assert(run_cmd(argv1) != 0);
		assert(run_cmd(argv2) != 0);
		assert(run_cmd(argv3) != 0);
	}

	if (out_dir != NULL) {
		char dst_pe[PATH_MAX], dst_cert[PATH_MAX];
		char buf[4096];
		FILE *in, *out;
		size_t n;

		snprintf(dst_pe, sizeof(dst_pe), "%s/signed_p256.efi", out_dir);
		snprintf(dst_cert, sizeof(dst_cert), "%s/p256.der", out_dir);
		in = fopen(signed_p256, "rb");
		out = fopen(dst_pe, "wb");
		assert(in != NULL && out != NULL);
		while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
			assert(fwrite(buf, 1, n, out) == n);
		fclose(in);
		fclose(out);

		in = fopen(fx->p256_cert_der, "rb");
		out = fopen(dst_cert, "wb");
		assert(in != NULL && out != NULL);
		while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
			assert(fwrite(buf, 1, n, out) == n);
		fclose(in);
		fclose(out);
	}

	printf("PASS test_full_uefisign_pe_flow\n");
}

static void
cleanup_fixtures(struct test_fixtures *fx)
{
	char tmp[PATH_MAX];

	unlink(fx->p256_key);
	unlink(fx->p256_cert_pem);
	unlink(fx->p256_cert_der);
	unlink(fx->p384_key);
	unlink(fx->p384_cert_pem);
	unlink(fx->rsa_key);
	unlink(fx->rsa_cert_pem);
	snprintf(tmp, sizeof(tmp), "%s/unsigned.efi", fx->dir);
	unlink(tmp);
	snprintf(tmp, sizeof(tmp), "%s/signed_p256.efi", fx->dir);
	unlink(tmp);
	snprintf(tmp, sizeof(tmp), "%s/signed_rsa.efi", fx->dir);
	unlink(tmp);
	rmdir(fx->dir);
	EVP_PKEY_free(fx->p256_pub);
	EVP_PKEY_free(fx->p384_pub);
	EVP_PKEY_free(fx->rsa_pub);
}

int
main(int argc, char **argv)
{
	const char *mock_so;
	const char *uefisign_bin;
	struct test_fixtures fx;

	if (argc < 3) {
		fprintf(stderr, "usage: %s <mock_pkcs11.so> <uefisign_bin>\n",
		    argv[0]);
		return (2);
	}
	mock_so = argv[1];
	uefisign_bin = argv[2];

	setup_fixtures(&fx);
	test_parse_hex_id();
	test_ecdsa_raw_to_der_edge_cases();
	test_rsa_digest_info();
	test_pin_fd_and_zeroization();
	test_pkcs11_signing_modes(mock_so, &fx);
	test_pkcs11_negative(mock_so, &fx);
	test_full_uefisign_pe_flow(uefisign_bin, mock_so, &fx);
	cleanup_fixtures(&fx);

	printf("ALL PKCS#11 TESTS PASSED\n");
	return (0);
}

#endif /* MOCK_PKCS11_MODULE */
