/***************************************************************************
 *          ___       ___
 *         /   \     /   \    VESvault
 *         \__ /     \ __/    Encrypt Everything without fear of losing the Key
 *            \\     //                   https://vesvault.com https://ves.host
 *             \\   //
 *     ___      \\_//
 *    /   \     /   \         libVES:                      VESvault API library
 *    \__ /     \ __/
 *       \\     //            VES Utility:   A command line interface to libVES
 *        \\   //
 *         \\_//              - Key Management and Exchange
 *         /   \              - Item Encryption and Sharing
 *         \___/              - Stream Encryption
 *
 *
 * (c) 2018 VESvault Corp
 * Jim Zubov <jz@vesvault.com>
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License in the accompanying LICENSE
 * file, or at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied.  See the License for the specific language governing
 * permissions and limitations under the License.
 *
 * libVES/KeyAlgo_EVP.c       libVES: Vault Key algorithms: ECDH, RSA,
 *                                    via OpenSSL EVP
 *
 ***************************************************************************/
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include <sys/types.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#if OPENSSL_VERSION_NUMBER < 0x40000000L
#include <openssl/engine.h>
#define libVES_KeyAlgo_EVP_ENGINE_RSA	ENGINE_get_default_RSA()
#else
/* OpenSSL 4 has no engines. */
#define libVES_KeyAlgo_EVP_ENGINE_RSA	NULL
#endif
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include "../jVar.h"
#include "../libVES.h"
#include "VaultKey.h"
#include "Util.h"
#include "KeyAlgo_EVP.h"
#ifdef HAVE_LIBOQS
#include "KeyAlgo_OQS.h"
#endif


libVES_VaultKey *libVES_KeyAlgo_autoEVP_new(const libVES_KeyAlgo *algo, void *pkey, const libVES_veskey *veskey, libVES *ves) {
    if (!pkey) libVES_throw(ves, LIBVES_E_PARAM, "EVP private key is not available", NULL);
    switch (EVP_PKEY_base_id((EVP_PKEY *) pkey)) {
	case EVP_PKEY_RSA: algo = &libVES_KeyAlgo_RSA; break;
	case EVP_PKEY_EC: algo = &libVES_KeyAlgo_ECDH; break;
	default: libVES_throw(ves, LIBVES_E_UNSUPPORTED, "Unsupported algorithm in the supplied private key", NULL);
    }
    return algo->newfn(algo, pkey, veskey, ves);
}

libVES_VaultKey *libVES_KeyAlgo_autoPEM_new(const libVES_KeyAlgo *algo, void *pkey, const libVES_veskey *veskey, libVES *ves) {
    if (!pkey) libVES_throw(ves, LIBVES_E_PARAM, "PEM private key expected", NULL);
    /* Try EVP first (RSA / EC). */
    EVP_PKEY *p = libVES_KeyAlgo_EVP_fromPEM(veskey, pkey);
    if (p) {
	libVES_VaultKey *vkey = libVES_KeyAlgo_autoEVP_new(algo, p, veskey, ves);
	if (vkey) return vkey;
	/* EVP parsed the PEM but autoEVP_new doesn't recognize the algorithm
	 * (could be ML-KEM with newer OpenSSL provider support, OID-known but
	 * not RSA/EC). Free the EVP_PKEY, clear the error it set, and fall
	 * through to the OQS attempt below. */
	EVP_PKEY_free(p);
	(void) libVES_getError(ves);
    }
#ifdef HAVE_LIBOQS
    /* The PEM may carry a non-EVP algorithm (OQS / ML-KEM).
     * Clear OpenSSL's error queue so it doesn't leak into the OQS attempt. */
    ERR_clear_error();
    libVES_VaultKey stub = {.ves = ves, .algo = &libVES_KeyAlgo_OQS};
    void *oqspkey = libVES_KeyAlgo_OQS.str2privfn(&stub, (const char *) pkey, veskey);
    if (oqspkey) return libVES_KeyAlgo_OQS.newfn(&libVES_KeyAlgo_OQS, oqspkey, veskey, ves);
#endif
    libVES_throw(ves, LIBVES_E_CRYPTO, "Unsupported PEM private key (tried EVP/OQS)", NULL);
}

void *libVES_KeyAlgo_EVP_str2pub(libVES_VaultKey *vkey, const char *pub) {
    BIO *bio = BIO_new_mem_buf((void *) pub, strlen(pub));
    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    if (!pkey) libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "[str2pub]");
    BIO_free(bio);
    return pkey;
}

char *libVES_KeyAlgo_EVP_pub2str(libVES_VaultKey *vkey, void *pkey) {
    char *buf, *str;
    int len;
    BIO *mem = BIO_new(BIO_s_mem());
    if (PEM_write_bio_PUBKEY(mem, (EVP_PKEY *) pkey) > 0) {
	len = BIO_get_mem_data(mem, &buf);
	if ((str = malloc(len + 1))) {
	    memcpy(str, buf, len);
	    str[len] = 0;
	}
    } else str = NULL;
    BIO_free(mem);
    return str;
}

void *libVES_KeyAlgo_EVP_str2priv(libVES_VaultKey *vkey, const char *priv, const libVES_veskey *veskey) {
    EVP_PKEY *pkey = libVES_KeyAlgo_EVP_fromPEM(veskey, priv);
    if (!pkey) libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "[str2priv] (Incorrect VESkey?)");
    return pkey;
}

char *libVES_KeyAlgo_EVP_priv2str(libVES_VaultKey *vkey, void *pkey, const libVES_veskey *veskey) {
    char *priv = libVES_KeyAlgo_EVP_toPEM(veskey, pkey);
    if (!priv) libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "[priv2str]");
    return priv;
}

void libVES_KeyAlgo_EVP_lock(libVES_VaultKey *vkey) {
    if (vkey->pPub && vkey->pPub != vkey->pPriv) EVP_PKEY_free(vkey->pPub);
    if (vkey->pPriv) EVP_PKEY_free(vkey->pPriv);
    vkey->pPriv = vkey->pPub = NULL;
}

int libVES_KeyAlgo_EVP_dump(libVES_VaultKey *vkey, int fd, int flags) {
    BIO *out = BIO_new_fd(fd, BIO_NOCLOSE);
    int res = 0;
    if (vkey->pPub) {
	res = EVP_PKEY_print_public(out, vkey->pPub, 8, NULL) > 0;
	EVP_PKEY_print_params(out, vkey->pPub, 8, NULL);
    }
    if (vkey->pPriv) {
	EVP_PKEY_print_private(out, vkey->pPriv, 8, NULL);
	EVP_PKEY_print_params(out, vkey->pPriv, 8, NULL);
    }
    BIO_free(out);
    return res;
}

void libVES_KeyAlgo_EVP_pkeyfree(const libVES_KeyAlgo *algo, void *pkey) {
    EVP_PKEY_free(pkey);
}

int libVES_KeyAlgo_EVP_veskey_cb(char *buf, int size, int rwflag, void *u) {
    libVES_veskey *vk = (libVES_veskey *) u;
    if (!vk || size < vk->keylen) return -1;
    memcpy(buf, vk->veskey, vk->keylen);
    return vk->keylen;
}

struct evp_pkey_st *libVES_KeyAlgo_EVP_fromPEM(const libVES_veskey *veskey, const char *pem) {
    if (!veskey || !pem) return NULL;
    BIO *bio = BIO_new_mem_buf((void *) pem, strlen(pem));
    struct evp_pkey_st *pkey = PEM_read_bio_PrivateKey(bio, NULL, &libVES_KeyAlgo_EVP_veskey_cb, (void *)veskey);
    BIO_free(bio);
    return pkey;
}

char *libVES_KeyAlgo_EVP_toPEM(const libVES_veskey *veskey, struct evp_pkey_st *pkey) {
    BIO *mem = BIO_new(BIO_s_mem());
    char *res;
    if (PEM_write_bio_PKCS8PrivateKey(mem, pkey, (veskey ? EVP_aes_256_cbc() : NULL), (veskey ? (void *)veskey->veskey : NULL), (veskey ? veskey->keylen : 0), NULL, NULL) > 0) {
	char *buf;
	int len = BIO_get_mem_data(mem, &buf);
	if ((res = malloc(len + 1))) {
	    memcpy(res, buf, len);
	    res[len] = 0;
	}
    } else res = NULL;
    BIO_free(mem);
    return res;
}


void *libVES_KeyAlgo_RSA_pkeygen(const libVES_KeyAlgo *algo, const char *algostr) {
    int bits, pex;
    const char *s = algostr ? strchr(algostr, ':') : NULL;
    int c = s ? sscanf(s + 1, "%i:%i", &bits, &pex) : 0;
    if (c < 2) pex = 0x10001;
    if (c < 1) bits = libVES_KeyAlgo_RSA_defaultBits;
    BIGNUM *e = BN_new();
    BN_set_word(e, pex);
    RSA *rsa = RSA_new();
    EVP_PKEY *pkey;
    if (RSA_generate_key_ex(rsa, bits, e, NULL)) {
	pkey = EVP_PKEY_new();
	EVP_PKEY_assign_RSA(pkey, rsa);
    } else {
	RSA_free(rsa);
	pkey = NULL;
    }
    BN_free(e);
    return pkey;
}

libVES_VaultKey *libVES_KeyAlgo_RSA_new(const libVES_KeyAlgo *algo, void *pkey, const libVES_veskey *veskey, libVES *ves) {
    if (pkey) {
	if (EVP_PKEY_base_id((EVP_PKEY *) pkey) != EVP_PKEY_RSA) libVES_throw(ves, LIBVES_E_PARAM, "Invalid pkey type, expected RSA", NULL);
    } else {
	pkey = libVES_KeyAlgo_RSA_pkeygen(algo, NULL);
    }
    if (!pkey) libVES_throw(ves, LIBVES_E_CRYPTO, "[generate RSA]", NULL);
    libVES_VaultKey *vkey = malloc(sizeof(libVES_VaultKey));
    if (!vkey) return NULL;
    vkey->algo = algo;
    vkey->pPriv = pkey;
    vkey->pPub = NULL;
    vkey->ves = ves;
    return vkey;
}

int libVES_KeyAlgo_RSA_decrypt(libVES_VaultKey *vkey, const char *ciphertext, size_t *ctlen, char *plaintext, char *key, size_t *keylen) {
    int len = EVP_PKEY_size(vkey->pPriv);
    unsigned char *keybuf = NULL;
    unsigned char *d;
    if (*ctlen > len) {
	*ctlen = len;
	d = keybuf = malloc(len);
	libVES_assert(vkey->ves, d, -1);
    } else {
	if (!plaintext) return len;
	d = (unsigned char *) plaintext;
    }
    int res = -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(vkey->pPriv, libVES_KeyAlgo_EVP_ENGINE_RSA);
    if (!ctx || EVP_PKEY_decrypt_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
	libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "RSA decrypt init");
    } else {
	size_t dlen = len;
	if (EVP_PKEY_decrypt(ctx, d, &dlen, (unsigned char *) ciphertext, *ctlen) <= 0) {
	    libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "RSA decrypt");
	} else if (keybuf) {
	    if (dlen > *keylen) dlen = *keylen;
	    else *keylen = dlen;
	    memcpy(key, keybuf, dlen);
	    res = 0;
	} else res = dlen;
    }
    if (keybuf) OPENSSL_cleanse(keybuf, len);
    free(keybuf);
    EVP_PKEY_CTX_free(ctx);
    return res;
}

#define libVES_KeyAlgo_RSA_LENpad	42

int libVES_KeyAlgo_RSA_encrypt(libVES_VaultKey *vkey, const char *plaintext, size_t *ptlen, char *ciphertext, char *key, size_t *keylen) {
    int len = EVP_PKEY_size(vkey->pPub);
    const char *s;
    int sl;
    if (*ptlen + libVES_KeyAlgo_RSA_LENpad > len && *ptlen > *keylen) {
	*ptlen = 0;
	if (!ciphertext) return len;
	if (RAND_bytes((unsigned char *) key, *keylen) <= 0) libVES_throwEVP(vkey->ves, LIBVES_E_CRYPTO, "RAND_bytes", -1);
	s = key;
	sl = *keylen;
    } else {
	if (!ciphertext) return len;
	s = plaintext;
	sl = *ptlen;
    }
    int res = -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(vkey->pPub, libVES_KeyAlgo_EVP_ENGINE_RSA);
    if (!ctx || EVP_PKEY_encrypt_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
	libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "RSA encrypt init");
    } else {
	size_t elen = len;
	if (EVP_PKEY_encrypt(ctx, (unsigned char *) ciphertext, &elen, (unsigned char *) s, sl) > 0) {
	    res = elen;
	} else {
	    libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "RSA encrypt");
	}
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
    return res;
}

int libVES_KeyAlgo_RSA_methodstr(const libVES_KeyAlgo *algo, char *buf, size_t buflen, int idx) {
    static const char rsainfo[] = "{bits}[:{pubexp}]";
    if (idx) return -1;
    if (buflen < sizeof(rsainfo)) return 0;
    strcpy(buf, rsainfo);
    return strlen(buf);
}

int libVES_KeyAlgo_RSA_keymethodstr(libVES_VaultKey *vkey, char *buf, size_t buflen) {
    EVP_PKEY *pkey = vkey->pPriv ? vkey->pPriv : vkey->pPub;
    if (!pkey) return -1;
    int bits = EVP_PKEY_bits(pkey);
    if (bits <= 0) return -1;
    int l = snprintf(buf, buflen, "%d", bits);
    if (l < 0 || (size_t) l >= buflen) return 0;
    return l;
}


void *libVES_KeyAlgo_ECDH_pkeygen(const libVES_KeyAlgo *algo, const char *algostr) {
    const char *s = algostr ? strchr(algostr, ':') : NULL;
    EC_GROUP *grp = EC_GROUP_new_by_curve_name(s ? OBJ_txt2nid(s + 1) : libVES_KeyAlgo_ECDH_defaultCurve);
    if (!grp) return NULL;
    EC_KEY *ec_priv = EC_KEY_new();
    EC_KEY_set_group(ec_priv, grp);
    EC_GROUP_free(grp);
    EC_KEY_set_asn1_flag(ec_priv, OPENSSL_EC_NAMED_CURVE);
    EVP_PKEY *pkey;
    if (EC_KEY_generate_key(ec_priv)) {
	pkey = EVP_PKEY_new();
	EVP_PKEY_assign_EC_KEY(pkey, ec_priv);
    } else {
	EC_KEY_free(ec_priv);
	pkey = NULL;
    }
    return pkey;
}

libVES_VaultKey *libVES_KeyAlgo_ECDH_new(const libVES_KeyAlgo *algo, void *pkey, const libVES_veskey *veskey, libVES *ves) {
    if (pkey) {
	if (EVP_PKEY_base_id((EVP_PKEY *) pkey) != EVP_PKEY_EC) libVES_throw(ves, LIBVES_E_PARAM, "Invalid pkey type, expected EC", NULL);
    } else {
	pkey = libVES_KeyAlgo_ECDH_pkeygen(algo, NULL);
    }
    if (!pkey) libVES_throw(ves, LIBVES_E_CRYPTO, "[generate EC]", NULL);
    libVES_VaultKey *vkey = malloc(sizeof(libVES_VaultKey));
    if (!vkey) return NULL;
    vkey->algo = algo;
    vkey->pPriv = pkey;
    vkey->pPub = NULL;
    vkey->ves = ves;
    return vkey;
}

int libVES_KeyAlgo_ECDH_derive(EVP_PKEY *pub, EVP_PKEY *priv, char *buf, size_t len) {
    if (!priv || !pub) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    if (!ctx) return -1;
    unsigned char dh[256];
    size_t dhlen = sizeof(dh);
    int res = -1;
    if (EVP_PKEY_derive_init(ctx) > 0
	&& EVP_PKEY_derive_set_peer(ctx, pub) > 0
	&& EVP_PKEY_derive(ctx, dh, &dhlen) > 0) {
	EVP_MD_CTX *mdctx = EVP_MD_CTX_create();
	unsigned int shalen = sizeof(dh);
	if (EVP_DigestInit_ex(mdctx, EVP_sha384(), NULL) > 0
	    && EVP_DigestUpdate(mdctx, dh, dhlen) > 0
	    && EVP_DigestFinal_ex(mdctx, dh, &shalen) > 0) {
	    res = shalen;
	    if (len < res) res = len;
	    memcpy(buf, dh, res);
	}
	if (mdctx) EVP_MD_CTX_destroy(mdctx);
    }
    OPENSSL_cleanse(dh, sizeof(dh));
    EVP_PKEY_CTX_free(ctx);
    return res;
}

int libVES_KeyAlgo_ECDH_decrypt(libVES_VaultKey *vkey, const char *ciphertext, size_t *ctlen, char *plaintext, char *key, size_t *keylen) {
    const char *ctext = ciphertext;
    EVP_PKEY* epub = d2i_PUBKEY(NULL, (const unsigned char **) &ctext, *ctlen);
    if (!epub) libVES_throwEVP(vkey->ves, LIBVES_E_CRYPTO, "read ePub", -1);
    *ctlen = ctext - ciphertext;
    int l = libVES_KeyAlgo_ECDH_derive(epub, vkey->pPriv, key, *keylen);
    if (l < 0) libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "ECDH derive");
    else *keylen = l;
    EVP_PKEY_free(epub);
    return l < 0 ? -1 : 0;
}

int libVES_KeyAlgo_ECDH_encrypt(libVES_VaultKey *vkey, const char *plaintext, size_t *ptlen, char *ciphertext, char *key, size_t *keylen) {
    EC_KEY *ec_vkey = EVP_PKEY_get1_EC_KEY(vkey->pPub);
    if (!ec_vkey) libVES_throwEVP(vkey->ves, LIBVES_E_CRYPTO, "EC pub", -1);
    EC_KEY *ec_epriv = EC_KEY_new();
    EC_KEY_set_group(ec_epriv, EC_KEY_get0_group(ec_vkey));
    EC_KEY_free(ec_vkey);
    EC_KEY_generate_key(ec_epriv);
    EVP_PKEY *epriv = EVP_PKEY_new();
    EVP_PKEY_assign_EC_KEY(epriv, ec_epriv);
    int res = -1;
    int l = libVES_KeyAlgo_ECDH_derive(vkey->pPub, epriv, key, *keylen);
    if (l < 0) libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "ECDH derive");
    else {
	*keylen = l;
	res = i2d_PUBKEY(epriv, (ciphertext ? (unsigned char **) &ciphertext : NULL));
	if (res < 0) libVES_setErrorEVP(vkey->ves, LIBVES_E_CRYPTO, "write ePub");
	else *ptlen = 0;
    }
    EVP_PKEY_free(epriv);
    return res;
}

int libVES_KeyAlgo_ECDH_methodstr(const libVES_KeyAlgo *algo, char *buf, size_t buflen, int idx) {
    static EC_builtin_curve *curves = NULL;
    static int crvct;
    if (idx >= 0 && !curves) {
	curves = malloc(sizeof(curves[0]) * 1024);
	crvct = EC_get_builtin_curves(curves, 1024);
	curves = realloc(curves, sizeof(curves[0]) * crvct);
    }
    if (idx < 0 || idx >= crvct) {
	free(curves);
	curves = NULL;
	return -1;
    }
    const char *crv = OBJ_nid2ln(curves[idx].nid);
    if (!crv) return 0;
    int l = strlen(crv);
    if (l >= buflen) return 0;
    strcpy(buf, crv);
    return l;
}

int libVES_KeyAlgo_ECDH_keymethodstr(libVES_VaultKey *vkey, char *buf, size_t buflen) {
    EVP_PKEY *pkey = vkey->pPriv ? vkey->pPriv : vkey->pPub;
    if (!pkey) return -1;
    EC_KEY *eckey = EVP_PKEY_get0_EC_KEY(pkey);
    if (!eckey) return -1;
    const EC_GROUP *grp = EC_KEY_get0_group(eckey);
    if (!grp) return -1;
    int nid = EC_GROUP_get_curve_name(grp);
    if (nid == NID_undef) return -1;
    const char *name = OBJ_nid2sn(nid);
    if (!name) return -1;
    size_t l = strlen(name);
    if (l >= buflen) return 0;
    strcpy(buf, name);
    return (int) l;
}


void *libVES_KeyAlgo_autoEVPfn = (void *) &libVES_KeyAlgo_autoEVP_new;
void *libVES_KeyAlgo_autoPEMfn = (void *) &libVES_KeyAlgo_autoPEM_new;

const libVES_KeyAlgo libVES_KeyAlgo_RSA = {
    .str = "RSA",
    .name = "RSA with OAEP padding",
    .newfn = &libVES_KeyAlgo_RSA_new,
    .str2pubfn = &libVES_KeyAlgo_EVP_str2pub,
    .pub2strfn = &libVES_KeyAlgo_EVP_pub2str,
    .str2privfn = &libVES_KeyAlgo_EVP_str2priv,
    .priv2strfn = &libVES_KeyAlgo_EVP_priv2str,
    .priv2pubfn = NULL,
    .encfn = &libVES_KeyAlgo_RSA_encrypt,
    .decfn = &libVES_KeyAlgo_RSA_decrypt,
    .lockfn = &libVES_KeyAlgo_EVP_lock,
    .dumpfn = &libVES_KeyAlgo_EVP_dump,
    .freefn = NULL,
    .pkeygenfn = &libVES_KeyAlgo_RSA_pkeygen,
    .pkeyfreefn = &libVES_KeyAlgo_EVP_pkeyfree,
    .methodstrfn = &libVES_KeyAlgo_RSA_methodstr,
    .keymethodstrfn = &libVES_KeyAlgo_RSA_keymethodstr,
    .len = sizeof(libVES_KeyAlgo)
};

const libVES_KeyAlgo libVES_KeyAlgo_ECDH = {
    .str = "ECDH",
    .name = "ECDH ECIES",
    .newfn = &libVES_KeyAlgo_ECDH_new,
    .str2pubfn = &libVES_KeyAlgo_EVP_str2pub,
    .pub2strfn = &libVES_KeyAlgo_EVP_pub2str,
    .str2privfn = &libVES_KeyAlgo_EVP_str2priv,
    .priv2strfn = &libVES_KeyAlgo_EVP_priv2str,
    .priv2pubfn = NULL,
    .encfn = &libVES_KeyAlgo_ECDH_encrypt,
    .decfn = &libVES_KeyAlgo_ECDH_decrypt,
    .lockfn = &libVES_KeyAlgo_EVP_lock,
    .dumpfn = &libVES_KeyAlgo_EVP_dump,
    .freefn = NULL,
    .pkeygenfn = &libVES_KeyAlgo_ECDH_pkeygen,
    .pkeyfreefn = &libVES_KeyAlgo_EVP_pkeyfree,
    .methodstrfn = &libVES_KeyAlgo_ECDH_methodstr,
    .keymethodstrfn = &libVES_KeyAlgo_ECDH_keymethodstr,
    .len = sizeof(libVES_KeyAlgo)
};
