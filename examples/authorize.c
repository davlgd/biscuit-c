/* Evaluate the official sealed sample. This example accepts ordinary blocks
 * only. It has no revocation service and uses the public test key. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BISCUITS_IMPLEMENTATION
#include "biscuits.h"

static const uint8_t sample_key[] = {
    0x10, 0x55, 0xc7, 0x50, 0xb1, 0xa1, 0x50, 0x59, 0x37, 0xaf, 0x15,
    0x37, 0xc6, 0x26, 0xba, 0x32, 0x63, 0x99, 0x5c, 0x33, 0xa6, 0x47,
    0x58, 0xaa, 0xaf, 0xb1, 0x27, 0x5b, 0x03, 0x12, 0xe2, 0x84};

/* A failed step invalidates the entire evaluation. */
#define TRY(call)                                                              \
  do {                                                                         \
    bs_status status_ = (call);                                                \
    if (status_ != BS_OK)                                                      \
      return status_;                                                          \
  } while (0)

static bs_status decide(bs_arena *arena, bs_span input, const char *policy,
                        bs_verdict *verdict) {
  bs_token token;
  bs_tables tables;
  bs_symtab symbols;
  bs_world world;
  bs_limits limits = bs_limits_default();
  size_t i;

  TRY(bs_token_parse(arena, input, &token));
  TRY(bs_token_verify(&token, bs_span_make(sample_key, sizeof sample_key)));
  TRY(bs_tables_build(arena, &token, &tables));
  TRY(bs_symtab_init(&symbols, arena, &tables.symbols, limits.max_syms));
  TRY(bs_world_init(&world, arena, &tables, token.block_count, &limits));
  for (i = 0; i < token.block_count; ++i) {
    if (token.blocks[i].has_external) {
      return BS_ERR_UNSUPPORTED;
    }
    TRY(bs_world_load_facts(&world, &symbols, &tables.symbols,
                            token.blocks[i].block, i));
  }
  for (i = 0; i < token.block_count; ++i) {
    TRY(bs_world_load_logic(&world, &symbols, &tables.symbols, &token, &tables,
                            token.blocks[i].block, i));
  }
  TRY(bs_world_parse(&world, &symbols, arena,
                     bs_span_make(policy, strlen(policy)), BS_MAX_BLOCKS,
                     &token, &tables));
  return bs_authorize(&world, &symbols, arena, limits.max_iterations, verdict);
}

int main(void) {
  static const char *const policies[] = {
      "resource(\"file1\"); operation(\"read\"); allow if right(\"file1\", "
      "\"read\");",
      "resource(\"file1\"); operation(\"write\"); allow if right(\"file1\", "
      "\"write\");"};
  static const char *const operations[] = {"read", "write"};
  static uint8_t input[4096];
  const size_t capacity = (size_t)1024U * 1024U;
  bs_arena arena;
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

  /* The application owns this single allocation across both decisions. */
  storage = malloc(capacity);
  if (storage == NULL || bs_arena_init(&arena, storage, capacity) != BS_OK) {
    free(storage);
    return EXIT_FAILURE;
  }
  for (i = 0; i < 2U; ++i) {
    bs_verdict verdict;
    bs_status status =
        decide(&arena, bs_span_make(input, n), policies[i], &verdict);
    if (status != BS_OK) {
      (void)fprintf(stderr, "Evaluation failed: %s\n", bs_strstatus(status));
      goto done;
    }
    (void)printf("%s file1: %s\n", operations[i],
                 verdict.kind == BS_VERDICT_ALLOW ? "allow" : "deny");
    if (verdict.kind != (i == 0U ? BS_VERDICT_ALLOW : BS_VERDICT_DENY)) {
      goto done;
    }
    bs_arena_reset(&arena);
  }
  result = EXIT_SUCCESS;
done:
  free(storage);
  return result;
}
