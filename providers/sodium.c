/* Optional Ed25519 provider for applications already linking libsodium.
 * Verify ordinary Ed25519 over the concatenation. The multipart API uses
 * Ed25519ph, which is not the algorithm used by Biscuit. */
#include "biscuits.h"
#include <sodium.h>
#include <string.h>

#ifndef BISCUITS_NO_BUNDLED_CRYPTO
#error "Compile the header and this provider with BISCUITS_NO_BUNDLED_CRYPTO"
#endif

/* A fixed per-call stack reservation, independent of untrusted input.
 * The cap includes protocol framing and applies to one signature payload. */
#ifndef BS_SODIUM_MAX_MESSAGE
#define BS_SODIUM_MAX_MESSAGE 2048
#endif
#if BS_SODIUM_MAX_MESSAGE < 1
#error "BS_SODIUM_MAX_MESSAGE must be positive"
#endif

bs_status bs_ed25519_verify_parts(bs_span pk, bs_span sig, const bs_span *parts,
                                  size_t count) {
  unsigned char message[BS_SODIUM_MAX_MESSAGE];
  size_t i;
  size_t used = 0;
  if (pk.n != crypto_sign_ed25519_PUBLICKEYBYTES || !pk.p ||
      sig.n != crypto_sign_ed25519_BYTES || !sig.p ||
      count > BS_MAX_SIG_PARTS || (count && !parts))
    return BS_ERR_SIGNATURE;
  if (sodium_init() < 0)
    return BS_ERR_PROVIDER;
  for (i = 0; i < count; ++i) {
    if (parts[i].n > sizeof(message) - used)
      return BS_ERR_LIMIT;
    if (parts[i].n != 0) {
      if (!parts[i].p)
        return BS_ERR_SIGNATURE;
      memcpy(&message[used], parts[i].p, parts[i].n);
      used += parts[i].n;
    }
  }
  return crypto_sign_ed25519_verify_detached(
             sig.p, message, (unsigned long long)used, pk.p) == 0
             ? BS_OK
             : BS_ERR_SIGNATURE;
}

bs_status bs_ed25519_public_from_secret(bs_span seed, uint8_t out[32]) {
  unsigned char secret[crypto_sign_ed25519_SECRETKEYBYTES];
  int rc;
  if (seed.n != crypto_sign_ed25519_SEEDBYTES || !seed.p || !out)
    return BS_ERR_SIGNATURE;
  if (sodium_init() < 0)
    return BS_ERR_PROVIDER;
  rc = crypto_sign_ed25519_seed_keypair(out, secret, seed.p);
  sodium_memzero(secret, sizeof secret);
  return rc == 0 ? BS_OK : BS_ERR_PROVIDER;
}
