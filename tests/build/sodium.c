/* Compile the real adapter with injectable initialization failure. */
#include <sodium.h>
#include <stdio.h>
#include <string.h>
#define BISCUITS_IMPLEMENTATION
#include "biscuits.h"
#include "../unit/bs_test.h"

static int unavailable;
static int test_init(void) {
  return unavailable ? -1 : sodium_init();
}

#define sodium_init test_init
#include "../../providers/sodium.c"
#undef sodium_init

static void test_payload(void) {
  unsigned char data[BS_SODIUM_MAX_MESSAGE + 1U];
  unsigned char seed[32] = {0};
  unsigned char pk[32], sk[64], sig[64], derived[32];
  size_t n;
  REQUIRE(sodium_init() >= 0);
  REQUIRE(crypto_sign_ed25519_seed_keypair(pk, sk, seed) == 0);
  REQUIRE(bs_ed25519_public_from_secret(bs_span_make(seed, sizeof seed),
                                        derived) == BS_OK);
  CHECK(memcmp(pk, derived, sizeof pk) == 0);
  for (n = 0U; n < sizeof data; n++)
    data[n] = (uint8_t)(n % 251U);
  for (n = BS_SODIUM_MAX_MESSAGE - 1U; n <= sizeof data; n++) {
    size_t split = n / 2U;
    bs_span pieces[] = {bs_span_make(data, split), bs_span_make(NULL, 0U),
                        bs_span_make(&data[split], n - split)};
    bs_status st;
    REQUIRE(crypto_sign_ed25519_detached(sig, NULL, data, (unsigned long long)n,
                                         sk) == 0);
    st = bs_ed25519_verify_parts(bs_span_make(pk, sizeof pk),
                                 bs_span_make(sig, sizeof sig), pieces, 3U);
    CHECK(st == (n <= BS_SODIUM_MAX_MESSAGE ? BS_OK : BS_ERR_LIMIT));
  }
  sodium_memzero(sk, sizeof sk);
}

static void test_decision(void) {
  static const uint8_t key[] = {0x10, 0x55, 0xc7, 0x50, 0xb1, 0xa1, 0x50, 0x59,
                                0x37, 0xaf, 0x15, 0x37, 0xc6, 0x26, 0xba, 0x32,
                                0x63, 0x99, 0x5c, 0x33, 0xa6, 0x47, 0x58, 0xaa,
                                0xaf, 0xb1, 0x27, 0x5b, 0x03, 0x12, 0xe2, 0x84};
  static const char policy[] =
      "resource(\"file1\"); operation(\"read\"); allow if true;";
  static uint8_t bytes[4096], storage[65536];
  bs_request r = bs_request_default();
  bs_decision d;
  size_t n;
  FILE *fp =
      fopen("vendor/biscuit-spec/samples/current/test020_sealed.bc", "rb");
  REQUIRE(fp != NULL);
  n = fread(bytes, 1U, sizeof bytes, fp);
  REQUIRE(fclose(fp) == 0);
  REQUIRE(n > 0U && n < sizeof bytes);
  r.root.key = bs_span_make(key, sizeof key);
  r.token = bs_span_make(bytes, n);
  r.authorizer = bs_span_make(policy, sizeof policy - 1U);
  r.limits = bs_limits_small();
  unavailable = 1;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_ERR_PROVIDER && d.kind == BS_DECISION_ERROR &&
        !d.has_policy);
  unavailable = 0;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
#if BS_SODIUM_MAX_MESSAGE == 1
  CHECK(d.status == BS_ERR_LIMIT && d.kind == BS_DECISION_ERROR &&
        !d.has_policy);
#else
  CHECK(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
#endif
}
int main(void) {
  test_payload();
  test_decision();
  return bs_test_finish();
}
