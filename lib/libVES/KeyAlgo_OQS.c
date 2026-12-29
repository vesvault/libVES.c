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
 * (c) 2022 VESvault Corp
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
 * libVES/KeyAlgo_OQS.c       libVES: Vault Key algorithms via libOQS
 *
 ***************************************************************************/
/* For LIBVES_KEYALGO_OQS_DEFAULT[_ENABLE] from --with-oqs-algo; must precede
 * both the liboqs guard below and KeyAlgo_OQS.h. Guarded like the other
 * sources: a build that never ran configure (Android's ndk-build) has no
 * config.h, and the fallback below covers it. */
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
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/pkcs12.h>

#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <oqs/kem.h>
#include <oqs/oqsconfig.h>

/* The default parameter set has to be compiled into the liboqs being linked,
 * or every newly generated vault key fails at runtime with "libOQS does not
 * support this ML-KEM parameter set". liboqs before 0.10 has no ML-KEM at all
 * (it spells these sets "Kyber*") and a trimmed liboqs can omit whole
 * families, so refuse to build rather than ship that.
 *
 * configure checks this as well; the guard here also covers builds that never
 * ran configure, and catches a config.h left stale against a rebuilt liboqs.
 * LIBVES_KEYALGO_OQS_DEFAULT_ENABLE expands to liboqs' OQS_ENABLE_KEM_* macro
 * for the configured default. liboqs defines those as 1, and an identifier
 * that is not defined evaluates to 0 in #if, so "!= 1" catches both the
 * disabled and the absent case. */
#ifdef LIBVES_KEYALGO_OQS_DEFAULT_ENABLE
#if LIBVES_KEYALGO_OQS_DEFAULT_ENABLE != 1
#error The installed liboqs does not provide the KEM selected by --with-oqs-algo. Upgrade liboqs (ML-KEM needs 0.10+, seed import 0.13+), rebuild it with that algorithm enabled, or pick another with --with-oqs-algo.
#endif
#elif !defined(OQS_ENABLE_KEM_ml_kem_768)
/* No config.h: guard the built-in default from KeyAlgo_OQS.h. */
#error The installed liboqs does not provide ML-KEM-768, the default vault key algorithm. It is too old (ML-KEM needs liboqs 0.10+, and libVES wants 0.13+ for seed-based key import) or was built without ML-KEM. Upgrade liboqs, or run configure --with-oqs-algo=ALGO to select an algorithm it does provide.
#endif

/* OQS_KEM_keypair_derand and kem->length_keypair_seed appear in libOQS 0.13.0.
 * Older builds skip the seed CHOICE code path and return an error at runtime. */
#if defined(OQS_VERSION_MAJOR) && (OQS_VERSION_MAJOR > 0 || OQS_VERSION_MINOR >= 13)
#define LIBVES_HAVE_OQS_DERAND 1
#endif

#include "../jVar.h"
#include "../libVES.h"
#include "VaultKey.h"
#include "Util.h"
#include "KeyAlgo_EVP.h"
#include "KeyAlgo_OQS.h"


typedef struct libVES_KeyAlgo_OQS_PRIVATEKEY_st {
    int32_t version;
    ASN1_OCTET_STRING *privateKey;
    ASN1_BIT_STRING *publicKey;
} libVES_KeyAlgo_OQS_PRIVATEKEY;

ASN1_SEQUENCE(libVES_KeyAlgo_OQS_PRIVATEKEY) = {
    ASN1_EMBED(libVES_KeyAlgo_OQS_PRIVATEKEY, version, INT32),
    ASN1_SIMPLE(libVES_KeyAlgo_OQS_PRIVATEKEY, privateKey, ASN1_OCTET_STRING),
    ASN1_EXP_OPT(libVES_KeyAlgo_OQS_PRIVATEKEY, publicKey, ASN1_BIT_STRING, 1)
} static_ASN1_SEQUENCE_END(libVES_KeyAlgo_OQS_PRIVATEKEY)

#if OPENSSL_VERSION_NUMBER >= 0x30000000
DECLARE_ASN1_FUNCTIONS(libVES_KeyAlgo_OQS_PRIVATEKEY)
DECLARE_ASN1_ENCODE_FUNCTIONS_name(libVES_KeyAlgo_OQS_PRIVATEKEY, libVES_KeyAlgo_OQS_PRIVATEKEY)
IMPLEMENT_ASN1_FUNCTIONS(libVES_KeyAlgo_OQS_PRIVATEKEY)
#else
DECLARE_ASN1_FUNCTIONS_const(libVES_KeyAlgo_OQS_PRIVATEKEY)
DECLARE_ASN1_ENCODE_FUNCTIONS_const(libVES_KeyAlgo_OQS_PRIVATEKEY, libVES_KeyAlgo_OQS_PRIVATEKEY)
IMPLEMENT_ASN1_FUNCTIONS_const(libVES_KeyAlgo_OQS_PRIVATEKEY)
#endif

/*
 * ML-KEM standard PEM/DER encoding (FIPS 203, draft-ietf-lamps-kyber-certificates).
 *   id-alg-ml-kem-{512,768,1024} = 2.16.840.1.101.3.4.4.{1,2,3} ; parameters ABSENT
 *
 *   ML-KEM-PrivateKey ::= CHOICE {
 *       seed        [0] IMPLICIT OCTET STRING,
 *       expandedKey     OCTET STRING,
 *       both            SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
 *   }
 *
 * Export emits the expandedKey form with an outer [1] IMPLICIT BIT STRING publicKey
 * (OneAsymmetricKey v2) so consumers don't have to re-derive at unlock time.
 * Encrypted PEMs round-trip via PKCS8_PRIV_KEY_INFO and drop the outer publicKey;
 * the encapsulation key is recovered from the embedded ek per FIPS 203 §7.3.
 *
 * Import accepts all three CHOICE forms. The seed form calls
 * OQS_KEM_keypair_derand (requires libOQS >= 0.13).
 */

typedef struct libVES_KeyAlgo_MLKEM_PRIV_BOTH_st {
    ASN1_OCTET_STRING *seed;
    ASN1_OCTET_STRING *expandedKey;
} libVES_KeyAlgo_MLKEM_PRIV_BOTH;

ASN1_SEQUENCE(libVES_KeyAlgo_MLKEM_PRIV_BOTH) = {
    ASN1_SIMPLE(libVES_KeyAlgo_MLKEM_PRIV_BOTH, seed, ASN1_OCTET_STRING),
    ASN1_SIMPLE(libVES_KeyAlgo_MLKEM_PRIV_BOTH, expandedKey, ASN1_OCTET_STRING)
} static_ASN1_SEQUENCE_END(libVES_KeyAlgo_MLKEM_PRIV_BOTH)

typedef struct libVES_KeyAlgo_MLKEM_PRIV_st {
    int type;
    union {
	ASN1_OCTET_STRING *seed;
	ASN1_OCTET_STRING *expandedKey;
	libVES_KeyAlgo_MLKEM_PRIV_BOTH *both;
    } value;
} libVES_KeyAlgo_MLKEM_PRIV;

ASN1_CHOICE(libVES_KeyAlgo_MLKEM_PRIV) = {
    ASN1_IMP(libVES_KeyAlgo_MLKEM_PRIV, value.seed, ASN1_OCTET_STRING, 0),
    ASN1_SIMPLE(libVES_KeyAlgo_MLKEM_PRIV, value.expandedKey, ASN1_OCTET_STRING),
    ASN1_SIMPLE(libVES_KeyAlgo_MLKEM_PRIV, value.both, libVES_KeyAlgo_MLKEM_PRIV_BOTH)
} static_ASN1_CHOICE_END(libVES_KeyAlgo_MLKEM_PRIV)

#define LIBVES_MLKEM_PRIV_SEED		0
#define LIBVES_MLKEM_PRIV_EXPANDED	1
#define LIBVES_MLKEM_PRIV_BOTH		2

/* OneAsymmetricKey (RFC 5958) with the optional [1] IMPLICIT publicKey. */
typedef struct libVES_KeyAlgo_MLKEM_OAK_st {
    int32_t version;
    X509_ALGOR *privateKeyAlgorithm;
    ASN1_OCTET_STRING *privateKey;
    STACK_OF(X509_ATTRIBUTE) *attributes;
    ASN1_BIT_STRING *publicKey;
} libVES_KeyAlgo_MLKEM_OAK;

ASN1_SEQUENCE(libVES_KeyAlgo_MLKEM_OAK) = {
    ASN1_EMBED(libVES_KeyAlgo_MLKEM_OAK, version, INT32),
    ASN1_SIMPLE(libVES_KeyAlgo_MLKEM_OAK, privateKeyAlgorithm, X509_ALGOR),
    ASN1_SIMPLE(libVES_KeyAlgo_MLKEM_OAK, privateKey, ASN1_OCTET_STRING),
    ASN1_IMP_SET_OF_OPT(libVES_KeyAlgo_MLKEM_OAK, attributes, X509_ATTRIBUTE, 0),
    ASN1_IMP_OPT(libVES_KeyAlgo_MLKEM_OAK, publicKey, ASN1_BIT_STRING, 1)
} static_ASN1_SEQUENCE_END(libVES_KeyAlgo_MLKEM_OAK)

#if OPENSSL_VERSION_NUMBER >= 0x30000000
DECLARE_ASN1_FUNCTIONS(libVES_KeyAlgo_MLKEM_PRIV_BOTH)
IMPLEMENT_ASN1_FUNCTIONS(libVES_KeyAlgo_MLKEM_PRIV_BOTH)
DECLARE_ASN1_FUNCTIONS(libVES_KeyAlgo_MLKEM_PRIV)
IMPLEMENT_ASN1_FUNCTIONS(libVES_KeyAlgo_MLKEM_PRIV)
DECLARE_ASN1_FUNCTIONS(libVES_KeyAlgo_MLKEM_OAK)
IMPLEMENT_ASN1_FUNCTIONS(libVES_KeyAlgo_MLKEM_OAK)
#else
DECLARE_ASN1_FUNCTIONS_const(libVES_KeyAlgo_MLKEM_PRIV_BOTH)
IMPLEMENT_ASN1_FUNCTIONS_const(libVES_KeyAlgo_MLKEM_PRIV_BOTH)
DECLARE_ASN1_FUNCTIONS_const(libVES_KeyAlgo_MLKEM_PRIV)
IMPLEMENT_ASN1_FUNCTIONS_const(libVES_KeyAlgo_MLKEM_PRIV)
DECLARE_ASN1_FUNCTIONS_const(libVES_KeyAlgo_MLKEM_OAK)
IMPLEMENT_ASN1_FUNCTIONS_const(libVES_KeyAlgo_MLKEM_OAK)
#endif

void libVES_KeyAlgo_OQS_keyfree(libVES_KeyAlgo_OQS_Key *oqs);

struct libVES_KeyAlgo_MLKEM_spec {
    const char *oid;
    const char *oqs;
    int pub_len;
    int priv_len;
};

static const struct libVES_KeyAlgo_MLKEM_spec libVES_KeyAlgo_MLKEM_specs[] = {
    {"2.16.840.1.101.3.4.4.1", "ML-KEM-512",  800,  1632},
    {"2.16.840.1.101.3.4.4.2", "ML-KEM-768",  1184, 2400},
    {"2.16.840.1.101.3.4.4.3", "ML-KEM-1024", 1568, 3168},
    {NULL, NULL, 0, 0}
};

/* Set all len bytes of the BIT STRING, with no unused bits. Without that i2d drops trailing
 * zero bytes, and a sntrup761 public key ends in one about a quarter of the time. */
static int libVES_KeyAlgo_OQS_setbits(ASN1_BIT_STRING *bits, const unsigned char *data, int len) {
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
    return ASN1_BIT_STRING_set1(bits, data, len, 0);
#else
    if (!ASN1_STRING_set(bits, data, len)) return 0;
    bits->flags &= ~0x07;
    bits->flags |= ASN1_STRING_FLAG_BITS_LEFT;
    return 1;
#endif
}

static const struct libVES_KeyAlgo_MLKEM_spec *libVES_KeyAlgo_MLKEM_find_oid(const char *oid) {
    const struct libVES_KeyAlgo_MLKEM_spec *s;
    for (s = libVES_KeyAlgo_MLKEM_specs; s->oid; s++) if (!strcmp(s->oid, oid)) return s;
    return NULL;
}

static const struct libVES_KeyAlgo_MLKEM_spec *libVES_KeyAlgo_MLKEM_find_algo(const char *algo) {
    const struct libVES_KeyAlgo_MLKEM_spec *s;
    if (!algo) return NULL;
    for (s = libVES_KeyAlgo_MLKEM_specs; s->oid; s++) if (!strcmp(s->oqs, algo)) return s;
    return NULL;
}

/* Build a libVES_KeyAlgo_OQS_Key with libOQS initialized for `spec` and copy in pub bytes. */
static libVES_KeyAlgo_OQS_Key *libVES_KeyAlgo_MLKEM_oqsnew(libVES_VaultKey *vkey, const struct libVES_KeyAlgo_MLKEM_spec *spec, int want_priv) {
    OQS_KEM *kem = OQS_KEM_new(spec->oqs);
    if (!kem) {
	libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "libOQS does not support this ML-KEM parameter set (rebuild against libOQS >= 0.10?)");
	return NULL;
    }
    if ((int)kem->length_public_key != spec->pub_len || (int)kem->length_secret_key != spec->priv_len) {
	libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "ML-KEM key length mismatch with libOQS");
	OQS_KEM_free(kem);
	return NULL;
    }
    libVES_KeyAlgo_OQS_Key *oqs = malloc(sizeof(*oqs));
    if (!oqs) { OQS_KEM_free(kem); return NULL; }
    oqs->kem = kem;
    oqs->pub = malloc(kem->length_public_key);
    oqs->priv = want_priv ? malloc(kem->length_secret_key) : NULL;
    if (!oqs->pub || (want_priv && !oqs->priv)) {
	free(oqs->pub); free(oqs->priv); OQS_KEM_free(kem); free(oqs);
	return NULL;
    }
    return oqs;
}

/* Compose the standard ML-KEM SPKI PEM. */
static char *libVES_KeyAlgo_MLKEM_pub2str(const struct libVES_KeyAlgo_MLKEM_spec *spec, const unsigned char *pub) {
    char *str = NULL;
    ASN1_OBJECT *obj = OBJ_txt2obj(spec->oid, 1);
    if (!obj) return NULL;
    X509_PUBKEY *pubkey = X509_PUBKEY_new();
    if (pubkey) {
	unsigned char *penc = malloc(spec->pub_len);
	if (penc) {
	    memcpy(penc, pub, spec->pub_len);
	    if (X509_PUBKEY_set0_param(pubkey, obj, V_ASN1_UNDEF, NULL, penc, spec->pub_len) > 0) {
		obj = NULL; penc = NULL;
		unsigned char *asn = NULL;
		int len = i2d_X509_PUBKEY(pubkey, &asn);
		if (len > 0) {
		    BIO *mem = BIO_new(BIO_s_mem());
		    if (mem && PEM_write_bio(mem, "PUBLIC KEY", "", asn, len) > 0) {
			char *pem;
			int l = BIO_get_mem_data(mem, &pem);
			if ((str = malloc(l + 1))) { memcpy(str, pem, l); str[l] = 0; }
		    }
		    BIO_free(mem);
		}
		free(asn);
	    }
	    free(penc);
	}
	X509_PUBKEY_free(pubkey);
    }
    if (obj) ASN1_OBJECT_free(obj);
    return str;
}

/* Per FIPS 203 §7.3, dk = dk_PKE || ek || H(ek) || z; ek is at offset (priv_len - 64 - pub_len). */
static const unsigned char *libVES_KeyAlgo_MLKEM_pub_from_expanded(const struct libVES_KeyAlgo_MLKEM_spec *spec, const unsigned char *expanded) {
    return expanded + (spec->priv_len - 64 - spec->pub_len);
}

/* Materialize an ML-KEM key from a parsed CHOICE plus optional outer pub. Caller verifies sizes. */
static libVES_KeyAlgo_OQS_Key *libVES_KeyAlgo_MLKEM_materialize(libVES_VaultKey *vkey, const struct libVES_KeyAlgo_MLKEM_spec *spec, const libVES_KeyAlgo_MLKEM_PRIV *priv, const unsigned char *outer_pub) {
    libVES_KeyAlgo_OQS_Key *oqs = libVES_KeyAlgo_MLKEM_oqsnew(vkey, spec, 1);
    if (!oqs) return NULL;
    const unsigned char *expanded = NULL;
    const unsigned char *seed = NULL;
    int seedlen = 0;
    switch (priv->type) {
	case LIBVES_MLKEM_PRIV_EXPANDED:
	    if (ASN1_STRING_length(priv->value.expandedKey) != spec->priv_len) {
		libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "ML-KEM expandedKey length mismatch");
		libVES_KeyAlgo_OQS_keyfree(oqs); return NULL;
	    }
	    expanded = ASN1_STRING_get0_data(priv->value.expandedKey);
	    break;
	case LIBVES_MLKEM_PRIV_BOTH:
	    if (ASN1_STRING_length(priv->value.both->expandedKey) != spec->priv_len) {
		libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "ML-KEM expandedKey length mismatch (in CHOICE both)");
		libVES_KeyAlgo_OQS_keyfree(oqs); return NULL;
	    }
	    expanded = ASN1_STRING_get0_data(priv->value.both->expandedKey);
	    break;
	case LIBVES_MLKEM_PRIV_SEED:
	    seed = ASN1_STRING_get0_data(priv->value.seed);
	    seedlen = ASN1_STRING_length(priv->value.seed);
	    break;
	default:
	    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Unknown ML-KEM-PrivateKey CHOICE tag");
	    libVES_KeyAlgo_OQS_keyfree(oqs); return NULL;
    }
    if (expanded) {
	memcpy(oqs->priv, expanded, spec->priv_len);
	memcpy(oqs->pub, outer_pub ? outer_pub : libVES_KeyAlgo_MLKEM_pub_from_expanded(spec, expanded), spec->pub_len);
    } else {
#ifdef LIBVES_HAVE_OQS_DERAND
	if (seedlen != (int)oqs->kem->length_keypair_seed) {
	    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "ML-KEM seed length mismatch with libOQS length_keypair_seed");
	    libVES_KeyAlgo_OQS_keyfree(oqs); return NULL;
	}
	if (OQS_KEM_keypair_derand(oqs->kem, oqs->pub, oqs->priv, seed) != OQS_SUCCESS) {
	    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "ML-KEM seed-based key derivation failed");
	    libVES_KeyAlgo_OQS_keyfree(oqs); return NULL;
	}
	if (outer_pub && memcmp(oqs->pub, outer_pub, spec->pub_len) != 0) {
	    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "ML-KEM seed import: derived public key mismatch with outer publicKey");
	    libVES_KeyAlgo_OQS_keyfree(oqs); return NULL;
	}
#else
	(void)seed; (void)seedlen;
	libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "ML-KEM seed-only CHOICE requires libOQS >= 0.13 (this build was compiled against an older libOQS without OQS_KEM_keypair_derand)");
	libVES_KeyAlgo_OQS_keyfree(oqs); return NULL;
#endif
    }
    return oqs;
}

/* Compose the standard ML-KEM PKCS#8 v2 PEM (with optional encryption). */
static char *libVES_KeyAlgo_MLKEM_priv2str(const struct libVES_KeyAlgo_MLKEM_spec *spec, const unsigned char *pub, const unsigned char *priv, const libVES_veskey *veskey) {
    char *str = NULL;
    ASN1_OCTET_STRING *priv_choice = ASN1_OCTET_STRING_new();
    if (!priv_choice || !ASN1_OCTET_STRING_set(priv_choice, priv, spec->priv_len)) {
	ASN1_OCTET_STRING_free(priv_choice);
	return NULL;
    }
    unsigned char *choice_der = NULL;
    int choice_len = i2d_ASN1_OCTET_STRING(priv_choice, &choice_der);
    ASN1_OCTET_STRING_free(priv_choice);
    if (choice_len <= 0) { OPENSSL_free(choice_der); return NULL; }

    if (veskey) {
	/* Encrypted path: PKCS8_PRIV_KEY_INFO + PKCS8_encrypt; drops the outer publicKey,
	 * but the encapsulation key is recoverable from the embedded ek on decryption. */
	PKCS8_PRIV_KEY_INFO *privkey = PKCS8_PRIV_KEY_INFO_new();
	if (privkey) {
	    ASN1_OBJECT *obj = OBJ_txt2obj(spec->oid, 1);
	    if (obj && PKCS8_pkey_set0(privkey, obj, 0, V_ASN1_UNDEF, NULL, choice_der, choice_len)) {
		obj = NULL; choice_der = NULL; /* ownership transferred to privkey */
		X509_SIG *sig = PKCS8_encrypt(-1, EVP_aes_256_cbc(), veskey->veskey, veskey->keylen, NULL, 0, 0, privkey);
		if (sig) {
		    BIO *mem = BIO_new(BIO_s_mem());
		    if (mem && PEM_write_bio_PKCS8(mem, sig) > 0) {
			char *pem; int l = BIO_get_mem_data(mem, &pem);
			if ((str = malloc(l + 1))) { memcpy(str, pem, l); str[l] = 0; }
		    }
		    BIO_free(mem);
		    X509_SIG_free(sig);
		}
	    }
	    if (obj) ASN1_OBJECT_free(obj);
	    PKCS8_PRIV_KEY_INFO_free(privkey);
	}
    } else {
	/* Unencrypted: emit OneAsymmetricKey v2 with the outer publicKey field. */
	libVES_KeyAlgo_MLKEM_OAK *oak = libVES_KeyAlgo_MLKEM_OAK_new();
	if (oak) {
	    ASN1_OBJECT *obj = OBJ_txt2obj(spec->oid, 1);
	    if (obj && X509_ALGOR_set0(oak->privateKeyAlgorithm, obj, V_ASN1_UNDEF, NULL)) {
		obj = NULL;
		if (ASN1_OCTET_STRING_set(oak->privateKey, choice_der, choice_len)) {
		    oak->version = 1;
		    if (!oak->publicKey) oak->publicKey = ASN1_BIT_STRING_new();
		    if (oak->publicKey && libVES_KeyAlgo_OQS_setbits(oak->publicKey, pub, spec->pub_len)) {
			unsigned char *asn = NULL;
			int len = i2d_libVES_KeyAlgo_MLKEM_OAK(oak, &asn);
			if (len > 0) {
			    BIO *mem = BIO_new(BIO_s_mem());
			    if (mem && PEM_write_bio(mem, "PRIVATE KEY", "", asn, len) > 0) {
				char *pem; int l = BIO_get_mem_data(mem, &pem);
				if ((str = malloc(l + 1))) { memcpy(str, pem, l); str[l] = 0; }
			    }
			    BIO_free(mem);
			}
			free(asn);
		    }
		}
	    }
	    if (obj) ASN1_OBJECT_free(obj);
	    libVES_KeyAlgo_MLKEM_OAK_free(oak);
	}
    }
    OPENSSL_free(choice_der);
    return str;
}

/* Parse the privateKey OCTET STRING contents (the CHOICE bytes) into a libVES_KeyAlgo_OQS_Key.
 * outer_pub may be NULL (encrypted PKCS#8 path or expandedKey-only without explicit pub). */
static libVES_KeyAlgo_OQS_Key *libVES_KeyAlgo_MLKEM_load_priv(libVES_VaultKey *vkey, const struct libVES_KeyAlgo_MLKEM_spec *spec, const unsigned char *choice_bytes, int choice_len, const unsigned char *outer_pub, int outer_pub_len) {
    if (outer_pub && outer_pub_len != spec->pub_len) {
	libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "ML-KEM outer publicKey length mismatch");
	return NULL;
    }
    libVES_KeyAlgo_MLKEM_PRIV *priv = NULL;
    const unsigned char *p = choice_bytes;
    if (!d2i_libVES_KeyAlgo_MLKEM_PRIV(&priv, &p, choice_len)) {
	libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Malformed ML-KEM-PrivateKey CHOICE");
	return NULL;
    }
    libVES_KeyAlgo_OQS_Key *oqs = libVES_KeyAlgo_MLKEM_materialize(vkey, spec, priv, outer_pub);
    libVES_KeyAlgo_MLKEM_PRIV_free(priv);
    return oqs;
}

#define libVES_KeyAlgo_OQS_chklimits(kem)	((kem)->length_ciphertext <= LIBVES_MAXLEN_ENCDATA - 256 && (kem)->length_secret_key + (kem)->length_public_key <= LIBVES_MAXLEN_KEY * 3 / 4 - 256)

void *libVES_KeyAlgo_OQS_pkeygen(const libVES_KeyAlgo *algo, const char *algostr) {
    libVES_KeyAlgo_OQS_Key *oqs = malloc(sizeof(*oqs));
    if (!oqs) return NULL;
    const char *s = algostr ? strchr(algostr, ':') : NULL;
    oqs->kem = OQS_KEM_new(s ? s + 1 : libVES_KeyAlgo_OQS_defaultAlgo);
    /* OQS_KEM_new() is NULL for an algorithm name that libOQS does not know or has disabled. */
    if (!oqs->kem || !libVES_KeyAlgo_OQS_chklimits(oqs->kem)) return OQS_KEM_free(oqs->kem), free(oqs), NULL;
    oqs->pub = NULL;
    oqs->priv = NULL;
    return oqs;
}

libVES_VaultKey *libVES_KeyAlgo_OQS_new(const libVES_KeyAlgo *algo, void *pkey, const libVES_veskey *veskey, libVES *ves) {
    libVES_KeyAlgo_OQS_Key *oqs = pkey;
    if (!oqs) oqs = libVES_KeyAlgo_OQS_pkeygen(algo, NULL);
    if (!oqs || !oqs->kem) {
	libVES_setError(ves, LIBVES_E_CRYPTO, "Error allocating OQS");
	if (!pkey) free(oqs);
	return NULL;
    }
    if (!oqs->pub) {
	oqs->pub = malloc(oqs->kem->length_public_key);
	oqs->priv = malloc(oqs->kem->length_secret_key);
	if (!oqs->pub || !oqs->priv || OQS_KEM_keypair(oqs->kem, oqs->pub, oqs->priv) != OQS_SUCCESS) {
	    libVES_setError(ves, LIBVES_E_CRYPTO, "Error generating OQS keypair");
	    if (!pkey) {
		free(oqs->pub);
		free(oqs->priv);
		OQS_KEM_free(oqs->kem);
		free(oqs);
	    }
	    return NULL;
	}
    }
    libVES_VaultKey *vkey = malloc(sizeof(libVES_VaultKey));
    if (!vkey) return NULL;
    vkey->algo = algo;
    vkey->pPriv = oqs;
    vkey->pPub = NULL;
    vkey->ves = ves;
    return vkey;
}

void *libVES_KeyAlgo_OQS_str2pub(libVES_VaultKey *vkey, const char *pub) {
    libVES_KeyAlgo_OQS_Key *oqs = NULL;
    BIO *bio = BIO_new_mem_buf((void *) pub, strlen(pub));
    unsigned char *asn = NULL;
    long asnl;
    if (PEM_bytes_read_bio(&asn, &asnl, NULL, "PUBLIC KEY", bio, NULL, NULL)) {
	X509_PUBKEY *pubkey = NULL;
	const unsigned char *asn1 = asn;
	if (d2i_X509_PUBKEY(&pubkey, &asn1, asnl)) {
	    int len;
	    X509_ALGOR *algor;
	    const unsigned char *asn2;
	    if (X509_PUBKEY_get0_param(NULL, &asn2, &len, &algor, pubkey) > 0) {
		const ASN1_OBJECT *obj;
		const ASN1_STRING *pval;
		int ptype;
		char oid[40];
		X509_ALGOR_get0(&obj, &ptype, (const void **)&pval, algor);
		if (OBJ_obj2txt(oid, sizeof(oid), obj, 1) > 0) {
		    const struct libVES_KeyAlgo_MLKEM_spec *spec;
		    if ((spec = libVES_KeyAlgo_MLKEM_find_oid(oid))) {
			if (ptype != V_ASN1_UNDEF && ptype != V_ASN1_NULL) {
			    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "ML-KEM AlgorithmIdentifier must have absent parameters");
			} else if (len != spec->pub_len) {
			    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Incorrect ML-KEM public key length");
			} else {
			    oqs = libVES_KeyAlgo_MLKEM_oqsnew(vkey, spec, 0);
			    if (oqs) memcpy(oqs->pub, asn2, spec->pub_len);
			}
		    } else if (!strcmp(oid, libVES_KeyAlgo_OQS_OID) && ptype == V_ASN1_OCTET_STRING && pval && ASN1_STRING_length(pval) < 48) {
			char algo[48];
			OQS_KEM *kem;
			memcpy(algo, ASN1_STRING_get0_data(pval), ASN1_STRING_length(pval));
			algo[ASN1_STRING_length(pval)] = 0;
			kem = OQS_KEM_new(algo);
			if (kem) {
			    if (kem->length_public_key == len) {
				oqs = malloc(sizeof(*oqs));
				if (oqs && ((oqs->pub = malloc(len)))) {
				    oqs->kem = kem;
				    oqs->priv = NULL;
				    memcpy(oqs->pub, asn2, len);
				} else {
				    free(oqs);
				    oqs = NULL;
				}
			    } else {
				libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Incorrect public key length");
				OQS_KEM_free(kem);
			    }
			} else {
			    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "OQS KEM error (unsupported algorithm?)");
			}
		    } else {
			libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Incorrect public key type");
		    }
		}
	    }
	    X509_PUBKEY_free(pubkey);
	} else {
	    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Malformed public key");
	}
	free(asn);
    } else {
	libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Expected: Public Key");
    }
    BIO_free(bio);
    return oqs;
}

char *libVES_KeyAlgo_OQS_pub2str(libVES_VaultKey *vkey, void *pkey) {
    libVES_KeyAlgo_OQS_Key *oqs = pkey;
    ASN1_OBJECT *obj;
    ASN1_STRING *algo;
    char *str = NULL;
    if (!oqs || !oqs->kem || !oqs->pub) return NULL;
    const struct libVES_KeyAlgo_MLKEM_spec *spec = libVES_KeyAlgo_MLKEM_find_algo(oqs->kem->method_name);
    if (spec) return libVES_KeyAlgo_MLKEM_pub2str(spec, oqs->pub);
    if ((obj = OBJ_txt2obj(libVES_KeyAlgo_OQS_OID, 1))) {
	if ((algo = ASN1_STRING_new())) {
	    X509_PUBKEY *pub = X509_PUBKEY_new();
	    if (pub) {
		if (ASN1_STRING_set(algo, oqs->kem->method_name, strlen(oqs->kem->method_name))) {
		    unsigned char *penc = malloc(oqs->kem->length_public_key);
		    if (penc && (memcpy(penc, oqs->pub, oqs->kem->length_public_key)
		    , X509_PUBKEY_set0_param(pub, obj, V_ASN1_OCTET_STRING, algo, penc, oqs->kem->length_public_key)) > 0) {
			unsigned char *asn = NULL;
			int len = i2d_X509_PUBKEY(pub, &asn);
			if (len > 0) {
			    BIO *mem = BIO_new(BIO_s_mem());
			    char *pem;
			    if (PEM_write_bio(mem, "PUBLIC KEY", "", asn, len) > 0) {
				int l = BIO_get_mem_data(mem, &pem);
				if ((str = malloc(l + 1))) {
				    memcpy(str, pem, l);
				    str[l] = 0;
				}
			    }
			    BIO_free(mem);
			}
			free(asn);
		    } else free(penc);
		    algo = NULL;
		    obj = NULL;
		}
		X509_PUBKEY_free(pub);
	    }
	    ASN1_STRING_free(algo);
	}
	ASN1_OBJECT_free(obj);
    }
    return str;
}



void *libVES_KeyAlgo_OQS_str2priv(libVES_VaultKey *vkey, const char *priv, const libVES_veskey *veskey) {
    libVES_KeyAlgo_OQS_Key *oqs = NULL;
    BIO *bio = BIO_new_mem_buf((void *) priv, strlen(priv));
    unsigned char *asn = NULL;
    long asnl;
    if (PEM_bytes_read_bio(&asn, &asnl, NULL, PEM_STRING_EVP_PKEY, bio, (veskey ? &libVES_KeyAlgo_EVP_veskey_cb : NULL), (void *)veskey)) {
	PKCS8_PRIV_KEY_INFO *privkey = NULL;
	X509_SIG *sig = NULL;
	const unsigned char *asn1 = asn;
	int encrypted = 0;
	if (veskey && d2i_X509_SIG(&sig, &asn1, asnl)) {
	    privkey = PKCS8_decrypt(sig, veskey->veskey, veskey->keylen);
	    X509_SIG_free(sig);
	    encrypted = 1;
	    if (!privkey) libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Error decrypting private key (bad VESkey?)");
	} else if (!d2i_PKCS8_PRIV_KEY_INFO(&privkey, &asn1, asnl)) {
	    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Malformed private key");
	}
	if (privkey) {
	    int len;
	    const X509_ALGOR *algor;
	    const unsigned char *asn2;
	    if (PKCS8_pkey_get0(NULL, &asn2, &len, &algor, privkey) > 0) {
		const ASN1_OBJECT *obj;
		const ASN1_STRING *pval;
		int ptype;
		char oid[40];
		X509_ALGOR_get0(&obj, &ptype, (const void **)&pval, algor);
		if (OBJ_obj2txt(oid, sizeof(oid), obj, 1) > 0) {
		    char algo[48];
		    OQS_KEM *kem;
		    const struct libVES_KeyAlgo_MLKEM_spec *spec;
		    if ((spec = libVES_KeyAlgo_MLKEM_find_oid(oid))) {
			const unsigned char *outer_pub = NULL;
			int outer_pub_len = 0;
			libVES_KeyAlgo_MLKEM_OAK *oak = NULL;
			if (!encrypted) {
			    /* Re-parse the original DER with the OAK template to capture publicKey [1]. */
			    const unsigned char *p = asn;
			    if (d2i_libVES_KeyAlgo_MLKEM_OAK(&oak, &p, asnl) && oak->publicKey) {
				outer_pub = ASN1_STRING_get0_data(oak->publicKey);
				outer_pub_len = ASN1_STRING_length(oak->publicKey);
			    }
			}
			oqs = libVES_KeyAlgo_MLKEM_load_priv(vkey, spec, asn2, len, outer_pub, outer_pub_len);
			if (oak) libVES_KeyAlgo_MLKEM_OAK_free(oak);
		    } else if (!strcmp(oid, libVES_KeyAlgo_OQS_OID) && ptype == V_ASN1_OCTET_STRING && pval && ASN1_STRING_length(pval) < sizeof(algo)) {
			memcpy(algo, ASN1_STRING_get0_data(pval), ASN1_STRING_length(pval));
			algo[ASN1_STRING_length(pval)] = 0;
			kem = OQS_KEM_new(algo);
			if (kem) {
			    libVES_KeyAlgo_OQS_PRIVATEKEY *priv = NULL;
			    if (d2i_libVES_KeyAlgo_OQS_PRIVATEKEY(&priv, &asn2, len)) {
				if (!priv->publicKey) {
				    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "No public key is OQS bundle");
				} else if (ASN1_STRING_length(priv->privateKey) != kem->length_secret_key) {
				    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Incorrect OQS private key length");
				} else if (ASN1_STRING_length(priv->publicKey) <= 0 || (size_t) ASN1_STRING_length(priv->publicKey) > kem->length_public_key) {
				    /* Shorter is allowed: up to 1.37 the writer below let i2d drop
				     * trailing zero bytes from this BIT STRING. They are restored here,
				     * so those keys still open. */
				    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Incorrect OQS public key length");
				} else {
				    oqs = malloc(sizeof(*oqs));
				    if (oqs) {
					oqs->priv = malloc(kem->length_secret_key);
					oqs->pub = malloc(kem->length_public_key);
					if (oqs->priv && oqs->pub) {
					    oqs->kem = kem;
					    memcpy(oqs->priv, ASN1_STRING_get0_data(priv->privateKey), kem->length_secret_key);
					    memcpy(oqs->pub, ASN1_STRING_get0_data(priv->publicKey), ASN1_STRING_length(priv->publicKey));
					    memset(oqs->pub + ASN1_STRING_length(priv->publicKey), 0, kem->length_public_key - ASN1_STRING_length(priv->publicKey));
					} else {
					    free(oqs->priv);
					    free(oqs->pub);
					    OQS_KEM_free(kem);
					    free(oqs);
					    oqs = NULL;
					}
				    }
				}
				libVES_KeyAlgo_OQS_PRIVATEKEY_free(priv);
			    } else {
				libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Incorrect public key length");
				OQS_KEM_free(kem);
			    }
			} else {
			    libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "OQS KEM error (unsupported algorithm?)");
			}
		    } else {
			libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Incorrect public key type");
		    }
		}
	    }
	    PKCS8_PRIV_KEY_INFO_free(privkey);
	}
	free(asn);
    } else {
	libVES_setError(vkey->ves, LIBVES_E_CRYPTO, "Missing private key or bad VESkey");
    }
    BIO_free(bio);
    return oqs;
}



char *libVES_KeyAlgo_OQS_priv2str(libVES_VaultKey *vkey, void *pkey, const libVES_veskey *veskey) {
    libVES_KeyAlgo_OQS_Key *oqs = pkey;
    ASN1_OBJECT *obj;
    ASN1_STRING *algo;
    char *str = NULL;
    if (!oqs || !oqs->kem || !oqs->pub || !oqs->priv) return NULL;
    const struct libVES_KeyAlgo_MLKEM_spec *spec = libVES_KeyAlgo_MLKEM_find_algo(oqs->kem->method_name);
    if (spec) return libVES_KeyAlgo_MLKEM_priv2str(spec, oqs->pub, oqs->priv, veskey);
    if ((obj = OBJ_txt2obj(libVES_KeyAlgo_OQS_OID, 1))) {
	if ((algo = ASN1_STRING_new()) && ASN1_STRING_set(algo, oqs->kem->method_name, strlen(oqs->kem->method_name))) {
	    PKCS8_PRIV_KEY_INFO *privkey = PKCS8_PRIV_KEY_INFO_new();
	    if (privkey) {
		libVES_KeyAlgo_OQS_PRIVATEKEY *priv = libVES_KeyAlgo_OQS_PRIVATEKEY_new();
		if (priv) {
		    priv->publicKey = ASN1_STRING_type_new(V_ASN1_BIT_STRING);
		    if (priv->publicKey
		    && ASN1_STRING_set(priv->privateKey, oqs->priv, oqs->kem->length_secret_key)
		    && libVES_KeyAlgo_OQS_setbits(priv->publicKey, oqs->pub, oqs->kem->length_public_key)) {
			unsigned char *asn = NULL;
			int len = i2d_libVES_KeyAlgo_OQS_PRIVATEKEY(priv, &asn);
			if (len > 0 && PKCS8_pkey_set0(privkey, obj, 0, V_ASN1_OCTET_STRING, algo, asn, len)) {
			    BIO *mem = BIO_new(BIO_s_mem());
			    int w;
			    unsigned char *pem;
			    if (veskey) {
				X509_SIG *sig = PKCS8_encrypt(-1, EVP_aes_256_cbc(), veskey->veskey, veskey->keylen, NULL, 0, 0, privkey);
				w = sig ? PEM_write_bio_PKCS8(mem, sig) : -1;
				X509_SIG_free(sig);
			    } else {
				w = PEM_write_bio_PKCS8_PRIV_KEY_INFO(mem, privkey);
			    }
			    if (w > 0) {
				int l = BIO_get_mem_data(mem, &pem);
				if ((str = malloc(l + 1))) {
				    memcpy(str, pem, l);
				    str[l] = 0;
				}
			    }
			    BIO_free(mem);
			    obj = NULL;
			    algo = NULL;
			} else free(asn);
		    }
		    libVES_KeyAlgo_OQS_PRIVATEKEY_free(priv);
		}
	    }
	    PKCS8_PRIV_KEY_INFO_free(privkey);
	}
	ASN1_STRING_free(algo);
	ASN1_OBJECT_free(obj);
    }
    return str;
}

void libVES_KeyAlgo_OQS_keyfree(libVES_KeyAlgo_OQS_Key *oqs) {
    if (!oqs) return;
    /* The wipe length comes from the KEM context, so wipe before freeing it. */
    if (oqs->priv && oqs->kem) OPENSSL_cleanse(oqs->priv, oqs->kem->length_secret_key);
    free(oqs->priv);
    free(oqs->pub);
    OQS_KEM_free(oqs->kem);
    free(oqs);
}

void libVES_KeyAlgo_OQS_lock(libVES_VaultKey *vkey) {
    if (vkey->pPub && vkey->pPub != vkey->pPriv) libVES_KeyAlgo_OQS_keyfree(vkey->pPub);
    if (vkey->pPriv) libVES_KeyAlgo_OQS_keyfree(vkey->pPriv);
    vkey->pPriv = vkey->pPub = NULL;
}

int libVES_KeyAlgo_OQS_dump(libVES_VaultKey *vkey, int fd, int flags) {
    libVES_KeyAlgo_OQS_Key *oqs = vkey->pPriv;
    if (!oqs) oqs = vkey->pPub;
    BIO *out;
    if (!oqs || !oqs->kem) return -1;
    out = BIO_new_fd(fd, BIO_NOCLOSE);
    int w = BIO_printf(out, "\tOQS: %s (%s)\n\tNIST level: %d\n\tIND-%s\n", oqs->kem->method_name, oqs->kem->alg_version, oqs->kem->claimed_nist_level, (oqs->kem->ind_cca ? "CCA" : "CPA"));
    BIO_free(out);
    return w;
}

int libVES_KeyAlgo_OQS_derive(unsigned char *secret, size_t slen, char *buf, size_t len) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_create();
    unsigned char sha[48];
    int res;
    unsigned int shalen = sizeof(sha);
    if (EVP_DigestInit_ex(mdctx, EVP_sha384(), NULL) > 0
    && EVP_DigestUpdate(mdctx, secret, slen) > 0
    && EVP_DigestFinal_ex(mdctx, sha, &shalen) > 0) {
	res = shalen;
	if (len < res) res = len;
	memcpy(buf, sha, res);
    } else res = -1;
    EVP_MD_CTX_destroy(mdctx);
    OPENSSL_cleanse(secret, slen);
    return res;
}

int libVES_KeyAlgo_OQS_decrypt(libVES_VaultKey *vkey, const char *ciphertext, size_t *ctlen, char *plaintext, char *key, size_t *keylen) {
    libVES_KeyAlgo_OQS_Key *oqs = vkey->pPriv;
    unsigned char secret[128];
    int len;
    if (!oqs || !oqs->kem || !oqs->priv) libVES_throw(vkey->ves, LIBVES_E_CRYPTO, "Missing OQS private key", -1);
    if (oqs->kem->length_shared_secret > sizeof(secret)) libVES_throw(vkey->ves, LIBVES_E_CRYPTO, "OQS secret is too long", -1);
    if (*ctlen < oqs->kem->length_ciphertext) libVES_throw(vkey->ves, LIBVES_E_CRYPTO, "OQS ciphertext is too short", -1);
    if (OQS_KEM_decaps(oqs->kem, secret, (const unsigned char *)ciphertext, oqs->priv) != OQS_SUCCESS) libVES_throw(vkey->ves, LIBVES_E_CRYPTO, "OQS decaps failed", -1);
    len = libVES_KeyAlgo_OQS_derive(secret, oqs->kem->length_shared_secret, key, *keylen);
    if (len < 0) libVES_throw(vkey->ves, LIBVES_E_CRYPTO, "OQS key derivation failed", -1);
    *keylen = len;
    *ctlen = oqs->kem->length_ciphertext;
    return 0;
}

int libVES_KeyAlgo_OQS_encrypt(libVES_VaultKey *vkey, const char *plaintext, size_t *ptlen, char *ciphertext, char *key, size_t *keylen) {
    libVES_KeyAlgo_OQS_Key *oqs = vkey->pPub;
    unsigned char secret[128];
    int len;
    if (!oqs || !oqs->kem || !oqs->pub) libVES_throw(vkey->ves, LIBVES_E_CRYPTO, "Missing OQS public key", -1);
    if (oqs->kem->length_shared_secret > sizeof(secret)) libVES_throw(vkey->ves, LIBVES_E_CRYPTO, "OQS secret is too long", -1);
    if (ciphertext) {
	if (OQS_KEM_encaps(oqs->kem, (unsigned char *)ciphertext, secret, oqs->pub) != OQS_SUCCESS) libVES_throw(vkey->ves, LIBVES_E_CRYPTO, "OQS encaps failed", -1);
	len = libVES_KeyAlgo_OQS_derive(secret, oqs->kem->length_shared_secret, key, *keylen);
	if (len <= 0) libVES_throw(vkey->ves, LIBVES_E_CRYPTO, "OQS key derivation failed", -1);
	*keylen = len;
    }
    *ptlen = 0;
    return oqs->kem->length_ciphertext;
}

void libVES_KeyAlgo_OQS_pkeyfree(const libVES_KeyAlgo *algo, void *pkey) {
    libVES_KeyAlgo_OQS_keyfree(pkey);
}

int libVES_KeyAlgo_OQS_methodstr(const libVES_KeyAlgo *algo, char *buf, size_t buflen, int idx) {
    const char *a = idx >= 0 ? OQS_KEM_alg_identifier(idx) : NULL;
    if (!a) return -1;
    int l = strlen(a);
    if (l >= buflen || !OQS_KEM_alg_is_enabled(a)) return 0;
    OQS_KEM *kem = OQS_KEM_new(a);
    if (!kem) return 0;
    if (!libVES_KeyAlgo_OQS_chklimits(kem)) l = 0;
    OQS_KEM_free(kem);
    if (l) strcpy(buf, a);
    return l;
}

int libVES_KeyAlgo_OQS_keymethodstr(libVES_VaultKey *vkey, char *buf, size_t buflen) {
    libVES_KeyAlgo_OQS_Key *oqs = vkey->pPriv ? vkey->pPriv : vkey->pPub;
    if (!oqs || !oqs->kem || !oqs->kem->method_name) return -1;
    size_t l = strlen(oqs->kem->method_name);
    if (l >= buflen) return 0;
    strcpy(buf, oqs->kem->method_name);
    return (int) l;
}


const libVES_KeyAlgo libVES_KeyAlgo_OQS = {
    .str = "OQS",
    .name = "libOQS Post-Quantum Suite",
    .newfn = &libVES_KeyAlgo_OQS_new,
    .str2pubfn = &libVES_KeyAlgo_OQS_str2pub,
    .pub2strfn = &libVES_KeyAlgo_OQS_pub2str,
    .str2privfn = &libVES_KeyAlgo_OQS_str2priv,
    .priv2strfn = &libVES_KeyAlgo_OQS_priv2str,
    .priv2pubfn = NULL,
    .encfn = &libVES_KeyAlgo_OQS_encrypt,
    .decfn = &libVES_KeyAlgo_OQS_decrypt,
    .lockfn = &libVES_KeyAlgo_OQS_lock,
    .dumpfn = &libVES_KeyAlgo_OQS_dump,
    .freefn = NULL,
    .pkeygenfn = &libVES_KeyAlgo_OQS_pkeygen,
    .pkeyfreefn = &libVES_KeyAlgo_OQS_pkeyfree,
    .methodstrfn = &libVES_KeyAlgo_OQS_methodstr,
    .keymethodstrfn = &libVES_KeyAlgo_OQS_keymethodstr,
    .len = sizeof(libVES_KeyAlgo)
};
