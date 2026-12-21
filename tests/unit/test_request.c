#include <assert.h>
#include <stdio.h>
#include <string.h>
#define BS_ASSERT(cond) assert(cond)
#define BISCUIT_IMPLEMENTATION
#include "biscuit.h"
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
    CHECK(!bs_decision_allows(d));
    CHECK(bs_pressure_shortfall(info.pressure) == 1U);
    CHECK(strcmp(bs_strresource(info.pressure.resource), "arena") == 0);
    CHECK(info.arena_capacity == peak - 1U && info.pressure.required == peak);
    d = bs_verify_and_authorize_ex(r, buf, capacity, &info);
    CHECK(bs_decision_allows(d));
    CHECK(strcmp(bs_strstage(info.stage), "complete") == 0);
    CHECK(bs_pressure_shortfall(info.pressure) == 0U);
    d.status = BS_ERR_ARGUMENT;
    CHECK(!bs_decision_allows(d));
    d.status = BS_OK;
    d.kind = BS_DECISION_DENY;
    CHECK(!bs_decision_allows(d));
    d.kind = BS_DECISION_ALLOW;
    CHECK(d.status == BS_OK && info.stage == BS_STAGE_COMPLETE &&
          info.pressure.resource == BS_RESOURCE_NONE);
  }
}

static bs_decision with_reading(bs_request request, const bs_value *operation,
                                const bs_value *values, bs_diagnostics *info) {
  bs_value resource = {0};
  const bs_context_fact facts[3] = {
      {bs_span_make("operation", 9U), operation, 1U},
      {bs_span_make("reading", 7U), values, 2U},
      {bs_span_make("resource", 8U), &resource, 1U}};
  resource.kind = BS_T_STRING;
  resource.as.data = bs_span_make("file1", 5U);
  request.context = facts;
  request.context_count = 3U;
  return bs_verify_and_authorize_ex(&request, storage, sizeof storage, info);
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
  {
    bs_request q = r;
    bs_revocation_id copy;
    bs_diagnostics info;
    bs_span revoked;
    const char rule[] = "allow if reading(42, true), operation(\"read\");";
    const char dates[] = "allow if reading(1970-01-01T00:00:00Z, null);";
    const char special[] = "x\"\0; deny if true;";
    bs_value op = {0};
    bs_value values[2] = {{0}, {0}};
    q.authorizer = bs_span_make(rule, sizeof rule - 1U);
    op.kind = BS_T_STRING;
    op.as.data = bs_span_make("read", 4U);
    values[0].kind = BS_T_INTEGER;
    values[0].as.integer = 42;
    values[1].kind = BS_T_BOOL;
    values[1].as.boolean = 1;
    d = with_reading(q, &op, values, &info);
    CHECK(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
    op.as.data = bs_span_make(special, sizeof special - 1U);
    d = with_reading(q, &op, values, NULL);
    CHECK(d.status == BS_OK && d.kind != BS_DECISION_ALLOW);
    op.as.data = bs_span_make("read", 4U);
    op.kind = BS_T_BYTES;
    d = with_reading(q, &op, values, NULL);
    CHECK(d.status == BS_OK && d.kind != BS_DECISION_ALLOW);
    op.kind = BS_T_VARIABLE;
    d = with_reading(q, &op, values, &info);
    CHECK(d.status == BS_ERR_ARGUMENT && info.stage == BS_STAGE_CONTEXT);
    op.kind = BS_T_STRING;
    {
      values[1].as.boolean = 2;
      d = with_reading(q, &op, values, NULL);
      CHECK(d.status == BS_ERR_ARGUMENT);
      values[0].kind = BS_T_DATE;
      values[0].as.date = 0U;
      values[1].kind = BS_T_NULL;
      q.authorizer = bs_span_make(dates, sizeof dates - 1U);
      d = with_reading(q, &op, values, NULL);
      CHECK(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
      q.limits.max_syms = 0U;
      d = with_reading(q, &op, values, &info);
      CHECK(d.status == BS_ERR_NOMEM &&
            info.pressure.resource == BS_RESOURCE_SYMBOLS);
      q.limits = bs_limits_default();
    }
    d = with_reading(q, &op, NULL, NULL);
    CHECK(d.status == BS_ERR_ARGUMENT);
    REQUIRE(bs_verified_revocation_id(&r, 1U, storage, sizeof storage, &copy) ==
            BS_OK);
    CHECK(copy.length == 64U);
    revoked = bs_span_make(copy.bytes, copy.length);
    q = r;
    q.revoked = &revoked;
    q.revoked_count = 1U;
    d = bs_verify_and_authorize_ex(&q, storage, sizeof storage, &info);
    CHECK(d.status == BS_OK && d.kind == BS_DECISION_REVOKED &&
          info.has_block && info.block == 1U);
    CHECK(bs_verified_revocation_id(&r, 2U, storage, sizeof storage, &copy) ==
              BS_ERR_ARGUMENT &&
          !copy.length);
    q = r;
    q.algorithms = 0;
    CHECK(bs_verified_revocation_id(&q, 0U, storage, sizeof storage, &copy) ==
              BS_ERR_DISABLED &&
          !copy.length);
    CHECK(bs_verified_revocation_id(&r, 0U, storage, 1U, &copy) ==
              BS_ERR_NOMEM &&
          !copy.length);
  }
#ifdef BS_TEST_MICRO
  {
    const char prefix[] =
        "resource(\"file1\"); operation(\"read\"); "
        "a(1,2,3,4,5,6,7,8); b(1,2,3,4,5,6,7,8); c(1); "
        "allow if a($a,$b,$c,$d,$e,$f,$g,$h), b($i,$j,$k,$l,$m,$n,$o,$p)";
    char policy[256];
    bs_request q = r;
    q.limits = bs_limits_micro();
    d = bs_verify_and_authorize(&q, storage, 28672U);
    REQUIRE(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
    check_capacity(&q, storage, 28672U, d.arena_peak);
    q.limits = bs_limits_small();
    REQUIRE(sizeof prefix + 12U < sizeof policy);
    memcpy(policy, prefix, sizeof prefix - 1U);
    memcpy(policy + sizeof prefix - 1U, ";", 1U);
    q.authorizer = bs_span_make(policy, sizeof prefix);
    d = bs_verify_and_authorize(&q, storage, sizeof storage);
    CHECK(d.status == BS_OK && d.kind == BS_DECISION_ALLOW);
    memcpy(policy + sizeof prefix - 1U, ", c($q);", 8U);
    q.authorizer = bs_span_make(policy, sizeof prefix + 7U);
    d = bs_verify_and_authorize(&q, storage, sizeof storage);
    CHECK(d.status == BS_ERR_LIMIT && d.kind == BS_DECISION_ERROR);
  }
#endif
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
