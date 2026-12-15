/* Evaluate the official sealed sample with its public test key and an empty
 * revocation list. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BISCUITS_IMPLEMENTATION
#include "biscuits.h"

static const uint8_t sample_key[] = {
    0x10, 0x55, 0xc7, 0x50, 0xb1, 0xa1, 0x50, 0x59, 0x37, 0xaf, 0x15,
    0x37, 0xc6, 0x26, 0xba, 0x32, 0x63, 0x99, 0x5c, 0x33, 0xa6, 0x47,
    0x58, 0xaa, 0xaf, 0xb1, 0x27, 0x5b, 0x03, 0x12, 0xe2, 0x84};

int main(void) {
  static const char *const policies[] = {
      "resource(\"file1\"); operation(\"read\"); allow if right(\"file1\", "
      "\"read\");",
      "resource(\"file1\"); operation(\"write\"); allow if right(\"file1\", "
      "\"write\");"};
  static const char *const operations[] = {"read", "write"};
  static uint8_t input[4096];
#if defined(BS_TEST_TINY)
  const size_t capacity = 32768U;
#elif defined(BS_TEST_SMALL)
  const size_t capacity = 65536U;
#else
  const size_t capacity = (size_t)1024U * 1024U;
#endif
  bs_request request = bs_request_default();
  void *storage;
  size_t n;
  size_t i;
  int result = EXIT_FAILURE;
  FILE *file =
      fopen("vendor/biscuit-spec/samples/current/test020_sealed.bc", "rb");
  if (file == NULL) {
    (void)fprintf(
        stderr, "Run from the repository root with submodules initialized.\n");
    return EXIT_FAILURE;
  }
  n = fread(input, 1U, sizeof input, file);
  if (n == sizeof input || ferror(file)) {
    (void)fclose(file);
    return EXIT_FAILURE;
  }
  if (fclose(file) != 0) {
    return EXIT_FAILURE;
  }

#ifdef BS_REQUIRE_32
  if (sizeof(void *) != 4U || sizeof(size_t) != 4U) {
    return EXIT_FAILURE;
  }
#endif
  /* The application owns this single allocation across both decisions. */
  storage = malloc(capacity);
  if (storage == NULL) {
    return EXIT_FAILURE;
  }
#if defined(BS_TEST_TINY)
  request.limits = bs_limits_tiny();
#elif defined(BS_TEST_SMALL)
  request.limits = bs_limits_small();
#endif
  request.algorithms = BS_ALLOW_ED25519;
  request.max_token_bytes = sizeof input;
  request.max_blocks = 2U;
  request.root.alg = BS_ALG_ED25519;
  request.root.key = bs_span_make(sample_key, sizeof sample_key);
  request.token = bs_span_make(input, n);
  for (i = 0; i < 2U; ++i) {
    bs_decision decision;
    request.authorizer = bs_span_make(policies[i], strlen(policies[i]));
    decision = bs_verify_and_authorize(&request, storage, capacity);
#ifdef BS_TEST_REPORT
    (void)fprintf(stderr,
                  "pointer=%zu align=%zu token=%zu policy=%zu arena=%zu/%zu "
                  "request=%zu decision=%zu\n",
                  sizeof(void *), (size_t)BS_ALIGN_MAX, n, request.authorizer.n,
                  decision.arena_peak, capacity, sizeof request,
                  sizeof decision);
#endif
    if (decision.status != BS_OK) {
      (void)fprintf(stderr, "Evaluation failed: %s\n",
                    bs_strstatus(decision.status));
      goto done;
    }
    (void)printf("%s file1: %s\n", operations[i],
                 decision.kind == BS_DECISION_ALLOW ? "allow" : "deny");
    if (decision.kind != (i == 0U ? BS_DECISION_ALLOW : BS_DECISION_DENY)) {
      goto done;
    }
  }
  result = EXIT_SUCCESS;
done:
  free(storage);
  return result;
}
