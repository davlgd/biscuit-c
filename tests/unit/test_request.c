#include <assert.h>
#include <stdio.h>
#include <string.h>
#define BS_ASSERT(cond) assert(cond)
#define BISCUITS_IMPLEMENTATION
#include "biscuits.h"
#include "bs_test.h"

static const uint8_t sample_key[] = {
    0x10, 0x55, 0xc7, 0x50, 0xb1, 0xa1, 0x50, 0x59, 0x37, 0xaf, 0x15,
    0x37, 0xc6, 0x26, 0xba, 0x32, 0x63, 0x99, 0x5c, 0x33, 0xa6, 0x47,
    0x58, 0xaa, 0xaf, 0xb1, 0x27, 0x5b, 0x03, 0x12, 0xe2, 0x84};

static uint8_t input[4096];
static uint8_t storage[512 * 1024];

static void check_capacity(const bs_request *r, uint8_t *buf, size_t len,
                           size_t peak) {
  bs_decision d;
  bs_arena a;
  size_t capacity;
  REQUIRE(bs_arena_init(&a, buf, len) == BS_OK);
  REQUIRE(peak > 0U && peak <= a.cap);
  capacity = (len - a.cap) + peak;
  d = bs_verify_and_authorize(r, buf, capacity);
  CHECK(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
  {
    bs_diagnostics info;
    d = bs_verify_and_authorize_ex(r, buf, capacity - 1U, &info);
    CHECK(d.status == BS_ERR_NOMEM && d.kind == BS_DECISION_ERROR);
    CHECK(info.pressure.resource == BS_RESOURCE_ARENA);
    CHECK(info.arena_capacity == peak - 1U && info.pressure.required == peak);
    d = bs_verify_and_authorize_ex(r, buf, capacity, &info);
    CHECK(d.status == BS_OK && info.stage == BS_STAGE_COMPLETE &&
          info.pressure.resource == BS_RESOURCE_NONE);
  }
}

static void test_request(void) {
  const char read_policy[] =
      "resource(\"file1\"); operation(\"read\"); allow if true;";
  const char no_policy[] = "resource(\"file1\"); operation(\"read\");";
  const char deny_policy[] =
      "resource(\"file1\"); operation(\"read\"); deny if true;";
  bs_request r = bs_request_default();
  bs_decision d;
  bs_decision saved;
  bs_arena a;
  bs_token token;
  bs_span id;
  size_t n;
  FILE *f =
      fopen("vendor/biscuit-spec/samples/current/test020_sealed.bc", "rb");
  REQUIRE(f != NULL);
  n = fread(input, 1U, sizeof input, f);
  REQUIRE(fclose(f) == 0);
  REQUIRE(n > 0U && n < sizeof input);
  r.root.key = bs_span_make(sample_key, sizeof sample_key);
  r.token = bs_span_make(input, n);
  r.authorizer = bs_span_make(read_policy, sizeof read_policy - 1U);
  saved = bs_verify_and_authorize(&r, storage, sizeof storage);
  REQUIRE(saved.status == BS_OK && saved.kind == BS_DECISION_ALLOW);
  check_capacity(&r, storage, sizeof storage, saved.arena_peak);
#ifdef UINTPTR_MAX
  check_capacity(&r, &storage[1], sizeof storage - 1U, saved.arena_peak);
#endif
  r.limits = bs_limits_small();
  d = bs_verify_and_authorize(&r, storage, 65536U);
  REQUIRE(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
  CHECK(d.arena_peak < saved.arena_peak);
  check_capacity(&r, storage, sizeof storage, d.arena_peak);
#ifdef UINTPTR_MAX
  check_capacity(&r, &storage[1], sizeof storage - 1U, d.arena_peak);
#endif
  {
    size_t small_peak = d.arena_peak;
    r.limits = bs_limits_tiny();
    CHECK(r.limits.max_steps == bs_limits_default().max_steps);
    CHECK(r.limits.max_iterations == bs_limits_default().max_iterations);
    d = bs_verify_and_authorize(&r, storage, sizeof storage);
    REQUIRE(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
    CHECK(d.arena_peak < small_peak);
    check_capacity(&r, storage, sizeof storage, d.arena_peak);
    d = bs_verify_and_authorize(&r, storage, sizeof storage);
    CHECK(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
#ifdef BS_TEST_TINY
    {
      static const char too_long[] =
          "resource(\"file1\"); operation(\"read\"); "
          "allow if \"file1\".matches(\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\");";
      static const char too_many_args[] =
          "args(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,"
          "17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33); allow if true;";
      r.authorizer = bs_span_make(too_many_args, sizeof too_many_args - 1U);
      d = bs_verify_and_authorize(&r, storage, 32768U);
      CHECK(d.status == BS_ERR_LIMIT && d.kind == BS_DECISION_ERROR);
      r.authorizer = bs_span_make(too_long, sizeof too_long - 1U);
      d = bs_verify_and_authorize(&r, storage, 32768U);
      CHECK(d.status == BS_ERR_LIMIT && d.kind == BS_DECISION_ERROR);
      r.authorizer = bs_span_make(read_policy, sizeof read_policy - 1U);
      d = bs_verify_and_authorize(&r, storage, 32768U);
      CHECK(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
    }
#endif
    {
      bs_diagnostics info;
      r.limits.max_terms = 1U;
      d = bs_verify_and_authorize_ex(&r, storage, sizeof storage, &info);
      CHECK(d.status == BS_ERR_NOMEM && d.kind == BS_DECISION_ERROR);
      CHECK(info.pressure.resource == BS_RESOURCE_TERMS &&
            info.pressure.required > 1 && info.pressure.capacity == 1);
      CHECK(info.stage == BS_STAGE_FACTS && info.has_block && info.block == 0);
      r.limits = bs_limits_micro();
      r.limits.max_policies = 0;
      d = bs_verify_and_authorize_ex(&r, storage, sizeof storage, &info);
      CHECK(d.status == BS_ERR_NOMEM && info.stage == BS_STAGE_POLICY &&
            info.pressure.resource == BS_RESOURCE_POLICIES);
      r.limits = bs_limits_micro();
      r.limits.max_terms = SIZE_MAX;
      d = bs_verify_and_authorize_ex(&r, storage, sizeof storage, &info);
      CHECK(d.status == BS_ERR_NOMEM && info.pressure.required == SIZE_MAX &&
            info.pressure.resource == BS_RESOURCE_ARENA);
    }
  }
  r.limits = bs_limits_default();
  r.max_blocks = 2U;
  r.max_token_bytes = n;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.kind == BS_DECISION_ALLOW && d.status == BS_OK);
  r.max_blocks = 1U;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_ERR_LIMIT && d.arena_peak == 0U);
  r.max_blocks = BS_MAX_BLOCKS;
  r.max_token_bytes = n - 1U;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_ERR_LIMIT && d.arena_peak == 0U);
  r.max_token_bytes = SIZE_MAX;
  r.algorithms = 0U;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_ERR_DISABLED && d.kind == BS_DECISION_ERROR);
  r.algorithms = BS_ALLOW_P384;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_ERR_DISABLED);
  r.root.alg = BS_ALG_SECP384R1;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_ERR_UNSUPPORTED);
  r.root.alg = BS_ALG_ED25519;
  r.algorithms = BS_ALLOW_ED25519;
  {
    const bs_function bad = {bs_span_make("test", 4U), NULL, NULL};
    const char denied[] = "resource(\"file1\"); operation(\"read\"); check if "
                          "false; allow if true;";
    r.functions = &bad;
    r.function_count = 1U;
    d = bs_verify_and_authorize(&r, storage, sizeof storage);
    CHECK(d.status == BS_ERR_ARGUMENT);
    r.functions = NULL;
    r.function_count = 0U;
    r.authorizer = bs_span_make(denied, sizeof denied - 1U);
    d = bs_verify_and_authorize(&r, storage, sizeof storage);
    CHECK(d.status == BS_OK && d.kind == BS_DECISION_DENY &&
          d.failed_count == 1U && d.has_policy);
    r.authorizer = bs_span_make(read_policy, sizeof read_policy - 1U);
  }
  d = bs_verify_and_authorize(&r, NULL, sizeof storage);
  CHECK(d.status == BS_ERR_ARGUMENT && d.kind == BS_DECISION_ERROR);
  d = bs_verify_and_authorize(NULL, storage, sizeof storage);
  CHECK(d.status == BS_ERR_ARGUMENT && d.kind == BS_DECISION_ERROR);
  r.authorizer = bs_span_make(no_policy, sizeof no_policy - 1U);
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_OK && d.kind == BS_DECISION_NO_POLICY && !d.has_policy);
  r.authorizer = bs_span_make(deny_policy, sizeof deny_policy - 1U);
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_OK && d.kind == BS_DECISION_DENY && d.has_policy);
  REQUIRE(bs_arena_init(&a, storage, sizeof storage) == BS_OK);
  REQUIRE(bs_token_parse(&a, r.token, &token) == BS_OK);
  REQUIRE(token.block_count > 1U);
  /* The identifier borrows input, independently of storage. */
  id = bs_token_revocation_id(&token, 1U);
  r.revoked = &id;
  r.revoked_count = 1U;
  r.authorizer = bs_span_make("?", 1U);
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_OK && d.kind == BS_DECISION_REVOKED && !d.has_policy);
  id.n = 1U;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_ERR_ARGUMENT && d.kind == BS_DECISION_ERROR);
  r.revoked = NULL;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_ERR_ARGUMENT && d.kind == BS_DECISION_ERROR);
  r.revoked_count = 0U;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status != BS_OK && d.kind == BS_DECISION_ERROR);
  CHECK(saved.kind == BS_DECISION_ALLOW && saved.has_policy &&
        saved.policy == 0U);
}

static void test_algorithms(const char *path, unsigned int external) {
  FILE *f = fopen(path, "rb");
  bs_request r = bs_request_default();
  bs_decision d;
  size_t n;
  REQUIRE(f != NULL);
  n = fread(input, 1U, sizeof input, f);
  REQUIRE(fclose(f) == 0);
  REQUIRE(n > 0U && n < sizeof input);
  r.root.key = bs_span_make(sample_key, sizeof sample_key);
  r.token = bs_span_make(input, n);
  r.authorizer = bs_span_make("allow if true;", sizeof "allow if true;" - 1U);
  r.external_algorithms = external;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == BS_ERR_DISABLED && d.kind == BS_DECISION_ERROR);
  r.algorithms |= BS_ALLOW_P256;
  r.external_algorithms = r.algorithms;
  d = bs_verify_and_authorize(&r, storage, sizeof storage);
  CHECK(d.status == (external == 0U ? BS_OK : BS_ERR_UNSUPPORTED));
}

int main(void) {
  test_algorithms("vendor/biscuit-spec/samples/current/test024_third_party.bc",
                  0U);
  test_algorithms("vendor/biscuit-spec/samples/current/test036_secp256r1.bc",
                  BS_ALLOW_ED25519);
  test_algorithms(
      "vendor/biscuit-spec/samples/current/test037_secp256r1_third_party.bc",
      BS_ALLOW_ED25519);
  test_request();
  return bs_test_finish();
}
