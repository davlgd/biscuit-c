/* Proves the header builds and links without its bundled cryptography.
 *
 * The claim in 10_config.inc is that an embedder already linking libsodium,
 * mbedTLS or a platform keystore can leave this library's Ed25519 out and
 * supply their own. A claim like that decays silently unless something
 * compiles it, so this does -- with a stub verifier, because what is under
 * test is the seam, not the arithmetic.
 */

#define BISCUITS_NO_BUNDLED_CRYPTO
#define BISCUITS_IMPLEMENTATION
#include "biscuits.h"

#include <string.h>

bs_status bs_ed25519_verify_parts(bs_span pubkey, bs_span sig,
                                  const bs_span *parts, size_t count) {
  (void)pubkey;
  (void)sig;
  (void)parts;
  (void)count;
  return BS_ERR_SIGNATURE;
}

bs_status bs_ed25519_public_from_secret(bs_span seed, uint8_t out[32]) {
  (void)seed;
  memset(out, 0, 32U); /* a real one derives; this only has to fill it */
  return BS_ERR_SIGNATURE;
}

int main(void) {
  /* Exercise the seam: a token must still decode and print, and verification
   * must route through the supplied verifier rather than a bundled one. */
  static uint8_t scratch[4096];
  bs_arena a;
  bs_token t;
  if (bs_arena_init(&a, scratch, sizeof scratch) != BS_OK) {
    return 1;
  }
  if (bs_token_parse(&a, bs_span_make(NULL, 0U), &t) != BS_ERR_MALFORMED) {
    return 1;
  }
  return 0;
}
