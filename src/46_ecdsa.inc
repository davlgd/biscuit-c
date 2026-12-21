#ifdef BISCUIT_BUNDLED_ECDSA
/* Both the key and all message spans are borrowed until return. No message
 * copy, heap, signing entry point or shared mutable state. */
static bse_uECC_Curve bs_ec_curve(bs_public_key key, unsigned *width) {
  uint8_t prefix;
  if (key.key.p == NULL || !bs_span_at(key.key, 0U, &prefix) ||
      (prefix != 2U && prefix != 3U))
    return NULL;
  if (key.alg == BS_ALG_SECP384R1 && key.key.n == 49U) {
    *width = 48U;
    return bse_uECC_secp384r1();
  }
  if (key.alg == BS_ALG_SECP256R1 && key.key.n == 33U) {
#ifdef BISCUIT_WITH_P256
    *width = 32U;
    return bse_uECC_secp256r1();
#else
    (void)bse_uECC_secp256r1;
#endif
  }
  return NULL;
}

/* BearSSL converts in place. Its decoder accepts a wider input language
 * than DER. Require a byte-exact round trip before using either integer. */
static int bs_ec_raw(bs_span sig, unsigned width, uint8_t raw[96]) {
  uint8_t der[256];
  size_t n;
  if (sig.p == NULL || sig.n < 8U || sig.n > 2U * width + 8U)
    return 0;
  memcpy(der, sig.p, sig.n);
  n = bse_br_ecdsa_asn1_to_raw(der, sig.n);
  if (!n || n % 2U != 0U || n > 2U * width)
    return 0;
  memset(raw, 0, 2U * width);
  memcpy(raw + width - n / 2U, der, n / 2U);
  memcpy(raw + 2U * width - n / 2U, der + n / 2U, n / 2U);
  memcpy(der, raw, 2U * width);
  return bse_br_ecdsa_raw_to_asn1(der, 2U * width) == sig.n &&
         memcmp(der, sig.p, sig.n) == 0;
}

static bs_status bs_ec_verify_parts(bs_public_key key, bs_span signature,
                                    const bs_span *parts, size_t count) {
  union {
    bse_br_sha256_context small;
    bse_br_sha384_context big;
  } ctx;
  unsigned width;
  bse_uECC_Curve curve = bs_ec_curve(key, &width);
  uint8_t digest[48], raw[96], point[96];
  size_t i;
  if (parts == NULL || curve == NULL || !bs_ec_raw(signature, width, raw) ||
      !bse_uECC_decompress(key.key.p, point, curve))
    return BS_ERR_SIGNATURE;
  if (width == 32U)
    bse_br_sha256_init(&ctx.small);
  else
    bse_br_sha384_init(&ctx.big);
  for (i = 0; i < count; i++) {
    if (parts[i].n == 0U)
      continue;
    if (parts[i].p == NULL)
      return BS_ERR_ARGUMENT;
    if (width == 32U)
      bse_br_sha224_update(&ctx.small, parts[i].p, parts[i].n);
    else
      bse_br_sha384_update(&ctx.big, parts[i].p, parts[i].n);
  }
  if (width == 32U)
    bse_br_sha256_out(&ctx.small, digest);
  else
    bse_br_sha384_out(&ctx.big, digest);
  return bse_uECC_verify(point, digest, width, raw, curve) == 1
             ? BS_OK
             : BS_ERR_SIGNATURE;
}

static bs_status bs_ec_verify_proof(bs_public_key key, bs_span proof) {
  unsigned width;
  bse_uECC_Curve curve = bs_ec_curve(key, &width);
  uint8_t point[96], compressed[49];
  bs_status status = BS_ERR_SIGNATURE;
  if (curve != NULL && proof.n == width && proof.p != NULL &&
      bse_uECC_compute_public_key(proof.p, point, curve) == 1) {
    bse_uECC_compress(point, compressed, curve);
    if (memcmp(compressed, key.key.p, key.key.n) == 0)
      status = BS_OK;
  }
  bse_clear(point, sizeof point);
  bse_clear(compressed, sizeof compressed);
  return status;
}

/* Normalize local copies only. Never change the bytes in the signed chain
 * or assume that an arbitrary revocation record is itself a DER signature. */
static bs_status bs_ec_revoked(bs_public_key key, bs_span signature,
                               const bs_span *records, size_t count,
                               int *match) {
  unsigned width;
  bse_uECC_Curve curve = bs_ec_curve(key, &width);
  uint8_t actual[96], other[96];
  size_t i;
  if (!match || !records)
    return BS_ERR_ARGUMENT;
  *match = 0;
  if (!curve || !bs_ec_raw(signature, width, actual) ||
      !bse_uECC_normalize_signature(actual, NULL, curve))
    return BS_ERR_SIGNATURE;
  for (i = 0; i < count; i++) {
    if (bs_ec_raw(records[i], width, other) &&
        bse_uECC_normalize_signature(other, NULL, curve) &&
        memcmp(actual, other, 2U * width) == 0) {
      *match = 1;
      break;
    }
  }
  return BS_OK;
}
#endif
