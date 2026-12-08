/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2014 The FreeBSD Foundation
 *
 * This software was developed by Edward Tomasz Napierala under sponsorship
 * from the FreeBSD Foundation.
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
 *
 */

#include <sys/cdefs.h>
#ifndef __FreeBSD__
#include <sys/socket.h>
#endif
#include <sys/wait.h>
#include <assert.h>
#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/conf.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>

#include "efisign.h"
#include "magic.h"

#define	MAX_IPC_CHUNK	(16U * 1024U * 1024U)

static void
usage(void)
{

	fprintf(stderr, "usage: efisign -c cert -k key -o outfile [-v] file\n"
			"       efisign -c cert -P module -K keyid -o outfile [-v] file\n"
			"       efisign -V [-c cert] [-v] file\n");
	exit(1);
}

static char *
checked_strdup(const char *s)
{
	char *c;

	c = strdup(s);
	if (c == NULL)
		err(1, "strdup");
	return (c);
}

FILE *
checked_fopen(const char *path, const char *mode)
{
	FILE *fp;

	assert(path != NULL);

	fp = fopen(path, mode);
	if (fp == NULL)
		err(1, "%s", path);
	return (fp);
}

static void
write_exact(int fd, const void *buf, size_t len)
{
	const unsigned char *p = buf;
	size_t off = 0;
	ssize_t ret;

	while (off < len) {
		ret = write(fd, p + off, len - off);
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			err(1, "write");
		}
		if (ret == 0)
			errx(1, "short write");
		off += (size_t)ret;
	}
}

static void
read_exact(int fd, void *buf, size_t len)
{
	unsigned char *p = buf;
	size_t off = 0;
	ssize_t ret;

	while (off < len) {
		ret = read(fd, p + off, len - off);
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			err(1, "read");
		}
		if (ret == 0)
			errx(1, "unexpected EOF on pipe");
		off += (size_t)ret;
	}
}

void
send_chunk(const void *buf, size_t len, int pipefd)
{

	write_exact(pipefd, &len, sizeof(len));
	write_exact(pipefd, buf, len);
}

void
receive_chunk(void **bufp, size_t *lenp, int pipefd)
{
	size_t len;
	void *buf;

	read_exact(pipefd, &len, sizeof(len));
	if (len == 0 || len > MAX_IPC_CHUNK)
		errx(1, "invalid IPC chunk size %zu", len);

	buf = calloc(1, len);
	if (buf == NULL)
		err(1, "calloc");

	read_exact(pipefd, buf, len);

	*bufp = buf;
	*lenp = len;
}

static char *
bin2hex(const char *bin, size_t bin_len)
{
	char *hex, *tmp;
	unsigned char ch;
	size_t hex_len;
	size_t i;

	hex_len = bin_len * 2 + 1; /* +1 for '\0'. */
	hex = malloc(hex_len);
	if (hex == NULL)
		err(1, "malloc");

	tmp = hex;
	for (i = 0; i < bin_len; i++) {
		ch = (unsigned char)bin[i];
		tmp += snprintf(tmp, 3, "%02x", ch);
	}

	return (hex);
}

/*
 * We need to replace a standard chunk of PKCS7 signature with one mandated
 * by Authenticode.  Problem is, replacing it just like that and then calling
 * PKCS7_final() would make OpenSSL segfault somewhere in PKCS7_dataFinal().
 * So, instead, we call PKCS7_dataInit(), then put our Authenticode-specific
 * data into BIO it returned, then call PKCS7_dataFinal() - which now somehow
 * does not panic - and _then_ we replace it in the signature.  This technique
 * was used in sbsigntool by Jeremy Kerr, and might have originated in
 * osslsigncode.
 */
static void
magic(PKCS7 *pkcs7, const char *digest, size_t digest_len,
    struct pkcs11_ctx *p11, EVP_PKEY *pubkey, const EVP_MD *md)
{
	BIO *bio, *t_bio;
	ASN1_TYPE *t;
	ASN1_STRING *s;
	CONF *cnf;
	unsigned char *buf, *tmp;
	char *digest_hex, *magic_conf, *str;
	int len, nid, ok;

	digest_hex = bin2hex(digest, digest_len);

	/*
	 * Construct the SpcIndirectDataContent chunk.
	 */
	nid = OBJ_create("1.3.6.1.4.1.311.2.1.4", NULL, NULL);

	asprintf(&magic_conf, magic_fmt, digest_hex);
	if (magic_conf == NULL)
		err(1, "asprintf");

	bio = BIO_new_mem_buf(magic_conf, -1);
	if (bio == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "BIO_new_mem_buf(3) failed");
	}

	cnf = NCONF_new(NULL);
	if (cnf == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "NCONF_new(3) failed");
	}

	ok = NCONF_load_bio(cnf, bio, NULL);
	if (ok == 0) {
		ERR_print_errors_fp(stderr);
		errx(1, "NCONF_load_bio(3) failed");
	}

	str = NCONF_get_string(cnf, "default", "asn1");
	if (str == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "NCONF_get_string(3) failed");
	}

	t = ASN1_generate_nconf(str, cnf);
	if (t == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "ASN1_generate_nconf(3) failed");
	}

	/*
	 * We now have our proprietary piece of ASN.1.  Let's do
	 * the actual signing.
	 */
	len = i2d_ASN1_TYPE(t, NULL);
	if (len <= 2)
		errx(1, "unexpected ASN1 length %d", len);
	tmp = buf = OPENSSL_zalloc(len);
	if (tmp == NULL)
		err(1, "OPENSSL_zalloc");
	i2d_ASN1_TYPE(t, &tmp);
	ASN1_TYPE_free(t);

	/*
	 * We now have contents of 't' stuffed into memory buffer 'buf'.
	 */
	tmp = NULL;
	t = NULL;

	t_bio = PKCS7_dataInit(pkcs7, NULL);
	if (t_bio == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "PKCS7_dataInit(3) failed");
	}

	BIO_write(t_bio, buf + 2, len - 2);

	if (p11 == NULL) {
		ok = PKCS7_dataFinal(pkcs7, t_bio);
		if (ok == 0) {
			ERR_print_errors_fp(stderr);
			errx(1, "PKCS7_dataFinal(3) failed");
		}
	} else {
		PKCS7_SIGNER_INFO *si;
		unsigned char md_data[EVP_MAX_MD_SIZE];
		unsigned int md_len = 0;
		unsigned char attr_digest[EVP_MAX_MD_SIZE];
		unsigned int attr_digest_len = 0;
		unsigned char *abuf = NULL;
		int alen;
		unsigned char *sig = NULL;
		size_t sig_len = 0;
		EVP_MD_CTX *vctx;

		BIO_free_all(t_bio);

		if ((unsigned char)buf[0] != 0x30 ||
		    (unsigned char)buf[1] >= 0x80)
			errx(1, "unexpected SpcIndirectDataContent DER header");

		si = sk_PKCS7_SIGNER_INFO_value(pkcs7->d.sign->signer_info, 0);
		if (si == NULL)
			errx(1, "missing PKCS7 signer info");
		if (!PKCS7_get_signed_attribute(si, NID_pkcs9_signingTime)) {
			if (!PKCS7_add0_attrib_signing_time(si, NULL)) {
				ERR_print_errors_fp(stderr);
				errx(1, "PKCS7_add0_attrib_signing_time failed");
			}
		}
		if (!EVP_Digest(buf + 2, (size_t)(len - 2), md_data, &md_len,
		    md, NULL)) {
			ERR_print_errors_fp(stderr);
			errx(1, "EVP_Digest failed");
		}
		if (!PKCS7_add1_attrib_digest(si, md_data, md_len)) {
			ERR_print_errors_fp(stderr);
			errx(1, "PKCS7_add1_attrib_digest failed");
		}

		alen = ASN1_item_i2d((ASN1_VALUE *)si->auth_attr, &abuf,
		    ASN1_ITEM_rptr(PKCS7_ATTR_SIGN));
		if (alen <= 0 || abuf == NULL) {
			ERR_print_errors_fp(stderr);
			errx(1, "ASN1_item_i2d(PKCS7_ATTR_SIGN) failed");
		}
		if (!EVP_Digest(abuf, (size_t)alen, attr_digest,
		    &attr_digest_len, md, NULL)) {
			OPENSSL_free(abuf);
			ERR_print_errors_fp(stderr);
			errx(1, "EVP_Digest(auth_attr) failed");
		}
		if (pkcs11_sign_digest(p11, pubkey, attr_digest,
		    attr_digest_len, &sig, &sig_len) != 0) {
			OPENSSL_free(abuf);
			errx(1, "PKCS#11 signing failed");
		}

		vctx = EVP_MD_CTX_new();
		if (vctx == NULL ||
		    EVP_DigestVerifyInit(vctx, NULL, md, NULL, pubkey) != 1 ||
		    EVP_DigestVerifyUpdate(vctx, abuf, (size_t)alen) != 1 ||
		    EVP_DigestVerifyFinal(vctx, sig, sig_len) != 1) {
			EVP_MD_CTX_free(vctx);
			free(sig);
			OPENSSL_free(abuf);
			ERR_print_errors_fp(stderr);
			errx(1, "PKCS#11 signature verification against certificate failed");
		}
		EVP_MD_CTX_free(vctx);
		OPENSSL_free(abuf);

		if (!ASN1_STRING_set(si->enc_digest, sig, (int)sig_len)) {
			free(sig);
			ERR_print_errors_fp(stderr);
			errx(1, "ASN1_STRING_set failed");
		}
		free(sig);
	}

	t = ASN1_TYPE_new();
	s = ASN1_STRING_new();
	/* s takes ownership of buf. */
	ASN1_STRING_set0(s, buf, len);
	buf = NULL;
	ASN1_TYPE_set(t, V_ASN1_SEQUENCE, s);

	PKCS7_set0_type_other(pkcs7->d.sign->contents, nid, t);

	NCONF_free(cnf);
	BIO_free(bio);
	free(magic_conf);
	free(digest_hex);
}

static void
sign(X509 *cert, EVP_PKEY *key, struct pkcs11_ctx *p11, int pipefd)
{
	PKCS7 *pkcs7;
	BIO *bio, *out;
	const EVP_MD *md;
	EVP_PKEY *sign_key;
	PKCS7_SIGNER_INFO *info;
	void *digest, *signature;
	size_t digest_len, signature_len;
	long mem_len;
	int ok;

	assert(cert != NULL);
	assert((key != NULL) ^ (p11 != NULL));

	sign_key = (key != NULL) ? key : X509_get0_pubkey(cert);
	if (sign_key == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "certificate does not contain a public key");
	}

	receive_chunk(&digest, &digest_len, pipefd);

	bio = BIO_new_mem_buf(digest, (int)digest_len);
	if (bio == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "BIO_new_mem_buf(3) failed");
	}

	pkcs7 = PKCS7_sign(NULL, NULL, NULL, bio, PKCS7_BINARY | PKCS7_PARTIAL);
	if (pkcs7 == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "PKCS7_sign(3) failed");
	}

	md = EVP_get_digestbyname(DIGEST);
	if (md == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "EVP_get_digestbyname(\"%s\") failed", DIGEST);
	}

	info = PKCS7_sign_add_signer(pkcs7, cert, sign_key, md, 0);
	if (info == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "PKCS7_sign_add_signer(3) failed");
	}

	/*
	 * XXX: All the signed binaries seem to have this, but where is it
	 *      described in the spec?
	 */
	PKCS7_add_signed_attribute(info, NID_pkcs9_contentType,
	    V_ASN1_OBJECT, OBJ_txt2obj("1.3.6.1.4.1.311.2.1.4", 1));

	magic(pkcs7, digest, digest_len, p11, sign_key, md);

#if 0
	out = BIO_new(BIO_s_file());
	BIO_set_fp(out, stdout, BIO_NOCLOSE);
	PKCS7_print_ctx(out, pkcs7, 0, NULL);

	i2d_PKCS7_bio(out, pkcs7);
#endif

	out = BIO_new(BIO_s_mem());
	if (out == NULL) {
		ERR_print_errors_fp(stderr);
		errx(1, "BIO_new(3) failed");
	}

	ok = i2d_PKCS7_bio(out, pkcs7);
	if (ok == 0) {
		ERR_print_errors_fp(stderr);
		errx(1, "i2d_PKCS7_bio(3) failed");
	}

	mem_len = BIO_get_mem_data(out, &signature);
	if (mem_len <= 0) {
		ERR_print_errors_fp(stderr);
		errx(1, "BIO_get_mem_data(3) failed");
	}
	signature_len = (size_t)mem_len;

	send_chunk(signature, signature_len, pipefd);

	BIO_free(out);
	PKCS7_free(pkcs7);
	BIO_free(bio);
	free(digest);
}

static int
wait_for_child(pid_t pid)
{
	int status;

	pid = waitpid(pid, &status, 0);
	if (pid == -1)
		err(1, "waitpid");

	if (!WIFEXITED(status))
		return (1);

	return (WEXITSTATUS(status));
}

int
main(int argc, char **argv)
{
	int ch, error;
	bool Vflag = false, vflag = false;
	const char *certpath = NULL, *keypath = NULL, *outpath = NULL, *inpath = NULL;
	const char *pkcs11_mod = NULL, *pkcs11_key = NULL;
	FILE *certfp = NULL, *keyfp = NULL;
	X509 *cert = NULL;
	EVP_PKEY *key = NULL;
	struct pkcs11_ctx *p11 = NULL;
	pid_t pid;
	int pipefds[2];

	while ((ch = getopt(argc, argv, "K:P:Vc:k:o:v")) != -1) {
		switch (ch) {
		case 'K':
			if (pkcs11_key == NULL)
				pkcs11_key = checked_strdup(optarg);
			else
				errx(1, "-K can only be specified once");
			break;
		case 'P':
			if (pkcs11_mod == NULL)
				pkcs11_mod = checked_strdup(optarg);
			else
				errx(1, "-P can only be specified once");
			break;
		case 'V':
			Vflag = true;
			break;
		case 'c':
			if (certpath == NULL)
				certpath = checked_strdup(optarg);
			else
				err(1, "-c can only be specified once");
			break;
		case 'k':
			if (keypath == NULL)
				keypath = checked_strdup(optarg);
			else
				err(1, "-k can only be specified once");
			break;
		case 'o':
			if (outpath == NULL)
				outpath = checked_strdup(optarg);
			else
				err(1, "-o can only be specified once");
			break;
		case 'v':
			vflag = true;
			break;
		default:
			usage();
		}
	}

	argc -= optind;
	argv += optind;
	if (argc != 1)
		usage();

	if (Vflag) {
		if (certpath != NULL)
			errx(1, "-V and -c are mutually exclusive");
		if (keypath != NULL)
			errx(1, "-V and -k are mutually exclusive");
		if (pkcs11_mod != NULL)
			errx(1, "-V and -P are mutually exclusive");
		if (pkcs11_key != NULL)
			errx(1, "-V and -K are mutually exclusive");
		if (outpath != NULL)
			errx(1, "-V and -o are mutually exclusive");
	} else {
		if (certpath == NULL)
			errx(1, "-c option is mandatory");
		if (outpath == NULL)
			errx(1, "-o option is mandatory");
		if (keypath != NULL &&
		    (pkcs11_mod != NULL || pkcs11_key != NULL))
			errx(1, "-k and -P/-K are mutually exclusive");
		if ((pkcs11_mod != NULL) != (pkcs11_key != NULL))
			errx(1, "-P and -K must be specified together");
		if (keypath == NULL && pkcs11_mod == NULL)
			errx(1, "either -k or -P/-K is mandatory");
	}

	inpath = argv[0];

	OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG |
	    OPENSSL_INIT_LOAD_CRYPTO_STRINGS |
	    OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS, NULL);

#ifdef __FreeBSD__
	error = pipe(pipefds);
#else
	error = socketpair(AF_UNIX, SOCK_STREAM, 0, pipefds);
#endif
	if (error != 0)
		err(1, "pipe");

	pid = fork();
	if (pid < 0)
		err(1, "fork");

	if (pid == 0) {
		close(pipefds[0]);
		exit(child(inpath, outpath, pipefds[1], Vflag, vflag));
	}

	close(pipefds[1]);

	if (!Vflag) {
		certfp = checked_fopen(certpath, "r");
		cert = PEM_read_X509(certfp, NULL, NULL, NULL);
		fclose(certfp);
		if (cert == NULL) {
			ERR_print_errors_fp(stderr);
			errx(1, "failed to load certificate from %s", certpath);
		}

		if (keypath != NULL) {
			keyfp = checked_fopen(keypath, "r");
			key = PEM_read_PrivateKey(keyfp, NULL, NULL, NULL);
			fclose(keyfp);
			if (key == NULL) {
				ERR_print_errors_fp(stderr);
				errx(1, "failed to load private key from %s",
				    keypath);
			}
		} else {
			p11 = pkcs11_open(pkcs11_mod, pkcs11_key);
			if (p11 == NULL)
				errx(1, "failed to open PKCS#11 key %s",
				    pkcs11_key);
		}

		sign(cert, key, p11, pipefds[0]);
		pkcs11_close(p11);
		EVP_PKEY_free(key);
		X509_free(cert);
	}

	close(pipefds[0]);
	exit(wait_for_child(pid));
}
