/* Optional OpenSSL 3 provider. It owns heap allocations outside the arena. */
#include "biscuit.h"
#ifdef BISCUIT_BUNDLED_ECDSA
#error "Choose one ECDSA provider"
#endif
#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#if OPENSSL_VERSION_MAJOR < 3
#error "OpenSSL 3 or newer required"
#endif

typedef struct {
  const char *group;
  size_t width;
  const EVP_MD *digest;
} curve;

static curve parameters(bs_alg alg) {
  switch (alg) {
  case BS_ALG_SECP384R1:
    return (curve){"secp384r1", BS_SECP384R1_PUBKEY_LEN, EVP_sha384()};
  case BS_ALG_SECP256R1:
#ifdef BISCUIT_WITH_P256
    return (curve){"prime256v1", BS_SECP256R1_PUBKEY_LEN, EVP_sha256()};
#else
    return (curve){NULL, 0U, NULL};
#endif
  case BS_ALG_ED25519:
  default:
    return (curve){NULL, 0U, NULL};
  }
}

/* Import the compressed public point. For an open proof, also import the
 * scalar and require the provider to check the pair before accepting it. */
static EVP_PKEY *import_key(bs_public_key key, bs_span proof,
                            bs_status *failure) {
  const curve spec = parameters(key.alg);
  OSSL_PARAM_BLD *builder = NULL;
  OSSL_PARAM *params = NULL;
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY_CTX *check = NULL;
  EVP_PKEY *result = NULL;
  BIGNUM *scalar = NULL;
  int ok = 0;
  *failure = BS_ERR_SIGNATURE;
  if (spec.group == NULL || key.key.p == NULL || key.key.n != spec.width ||
      (key.key.p[0] != 2U && key.key.p[0] != 3U)) {
    return NULL;
  }
  *failure = BS_ERR_PROVIDER;
  builder = OSSL_PARAM_BLD_new();
  if (builder == NULL ||
      OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME,
                                      spec.group, 0) != 1 ||
      OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY,
                                       key.key.p, key.key.n) != 1) {
    goto done;
  }
  if (proof.p != NULL) {
    if (proof.n != key.key.n - 1U) {
      *failure = BS_ERR_SIGNATURE;
      goto done;
    }
    scalar = BN_secure_new();
    if (scalar == NULL || BN_bin2bn(proof.p, (int)proof.n, scalar) == NULL ||
        OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, scalar) !=
            1) {
      goto done;
    }
  }
  params = OSSL_PARAM_BLD_to_param(builder);
  ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
  if (params == NULL || ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1 ||
      EVP_PKEY_fromdata(ctx, &result,
                        scalar == NULL ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEYPAIR,
                        params) != 1) {
    goto done;
  }
  check = EVP_PKEY_CTX_new_from_pkey(NULL, result, NULL);
  if (check == NULL) {
    goto done;
  }
  *failure = BS_ERR_SIGNATURE;
  if (EVP_PKEY_public_check(check) != 1) {
    goto done;
  }
  if (scalar != NULL && (EVP_PKEY_private_check(check) != 1 ||
                         EVP_PKEY_pairwise_check(check) != 1)) {
    goto done;
  }
  ok = 1;
done:
  EVP_PKEY_CTX_free(check);
  EVP_PKEY_CTX_free(ctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(builder);
  BN_clear_free(scalar);
  if (!ok) {
    EVP_PKEY_free(result);
    return NULL;
  }
  return result;
}

bs_status bs_ec_verify_parts(bs_public_key key, bs_span signature,
                             const bs_span *parts, size_t count) {
  bs_status status;
  EVP_PKEY *pub = import_key(key, (bs_span){NULL, 0U}, &status);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t i;
  if (pub == NULL) {
    goto done;
  }
  status = BS_ERR_PROVIDER;
  if (ctx == NULL || signature.p == NULL || parts == NULL ||
      EVP_DigestVerifyInit(ctx, NULL, parameters(key.alg).digest, NULL, pub) !=
          1) {
    goto done;
  }
  for (i = 0; i < count; i++) {
    if (parts[i].n != 0U &&
        (parts[i].p == NULL ||
         EVP_DigestVerifyUpdate(ctx, parts[i].p, parts[i].n) != 1)) {
      goto done;
    }
  }
  {
    int answer = EVP_DigestVerifyFinal(ctx, signature.p, signature.n);
    if (answer == 1) {
      status = BS_OK;
    } else if (answer == 0) {
      status = BS_ERR_SIGNATURE;
    }
  }
done:
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(pub);
  return status;
}

bs_status bs_ec_verify_proof(bs_public_key key, bs_span proof) {
  EVP_PKEY *pair;
  bs_status failure;
  if (proof.p == NULL) {
    return BS_ERR_SIGNATURE;
  }
  pair = import_key(key, proof, &failure);
  if (pair == NULL) {
    return failure;
  }
  EVP_PKEY_free(pair);
  return BS_OK;
}

/* A verified EC block has two equivalent revocation identifiers. Derive
 * the second once, compare opaque host records and keep the bytes local. */
bs_status bs_ec_revoked(bs_public_key key, bs_span signature,
                        const bs_span *records, size_t count, int *match) {
  EVP_PKEY *pub = NULL;
  BIGNUM *order = NULL;
  BIGNUM *r = NULL;
  BIGNUM *s = NULL;
  ECDSA_SIG *actual = NULL;
  ECDSA_SIG *other = NULL;
  const unsigned char *p = signature.p;
  unsigned char buffer[BS_EC_MAX_DER];
  unsigned char *cursor = buffer;
  int len;
  size_t i;
  bs_status status = BS_ERR_SIGNATURE;
  if (match == NULL || p == NULL || signature.n > BS_EC_MAX_DER ||
      records == NULL) {
    return BS_ERR_ARGUMENT;
  }
  *match = 0;
  pub = import_key(key, (bs_span){NULL, 0U}, &status);
  if (pub == NULL) {
    goto done;
  }
  status = BS_ERR_PROVIDER;
  actual = d2i_ECDSA_SIG(NULL, &p, (long)signature.n);
  if (actual == NULL || p != signature.p + signature.n ||
      EVP_PKEY_get_bn_param(pub, OSSL_PKEY_PARAM_EC_ORDER, &order) != 1) {
    goto done;
  }
  other = ECDSA_SIG_new();
  r = BN_dup(ECDSA_SIG_get0_r(actual));
  s = BN_new();
  if (other == NULL || r == NULL || s == NULL ||
      BN_sub(s, order, ECDSA_SIG_get0_s(actual)) != 1 || BN_is_negative(s) ||
      BN_is_zero(s) || ECDSA_SIG_set0(other, r, s) != 1) {
    goto done;
  }
  /* set0 transfers both BIGNUMs to other on success. */
  r = NULL;
  s = NULL;
  len = i2d_ECDSA_SIG(other, NULL);
  if (len <= 0 || (size_t)len > sizeof buffer ||
      i2d_ECDSA_SIG(other, &cursor) != len) {
    goto done;
  }
  for (i = 0; i < count; i++) {
    if (records[i].p == NULL) {
      status = BS_ERR_ARGUMENT;
      goto done;
    }
    if (records[i].n == (size_t)len &&
        memcmp(buffer, records[i].p, records[i].n) == 0) {
      *match = 1;
      break;
    }
  }
  status = BS_OK;
done:
  BN_free(r);
  BN_free(s);
  BN_free(order);
  EVP_PKEY_free(pub);
  ECDSA_SIG_free(other);
  ECDSA_SIG_free(actual);
  return status;
}
