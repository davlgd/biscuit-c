/* Unix-only adapter for disposable interop fixtures. No production keys. */
#include <stdio.h>
#include <sodium.h>
#define BISCUIT_ATTENUATION
#define BISCUIT_IMPLEMENTATION
#include "biscuit.h"

static bs_status sign_parts(bs_span seed, const bs_span *parts, size_t n,
                            uint8_t sig[64]) {
  uint8_t bytes[256], secret[crypto_sign_SECRETKEYBYTES], pub[32];
  bs_writer writer;
  size_t i;
  int rc;
  if (seed.n != crypto_sign_SEEDBYTES ||
      bs_writer_init(&writer, bytes, sizeof bytes) != BS_OK)
    return BS_ERR_ARGUMENT;
  for (i = 0; i < n; i++)
    bs_put_span(&writer, parts[i]);
  if (bs_writer_overflow(&writer))
    return BS_ERR_NOMEM;
  rc = crypto_sign_seed_keypair(pub, secret, seed.p);
  if (rc == 0)
    rc = crypto_sign_detached(
        sig, NULL, bytes, (unsigned long long)bs_writer_len(&writer), secret);
  sodium_memzero(secret, sizeof secret);
  return rc == 0 ? BS_OK : BS_ERR_PROVIDER;
}

static uint8_t arena[8192], out[8192], parent[8193], root[32], seed[32];
static bs_delegation run(size_t size, const bs_revocation_id *rev, size_t count,
                         void *dest, size_t cap, bs_sign_fn sign) {
  return bs_seal_for_read(bs_span_make(parent, size), bs_span_make(root, 32),
                          rev, count, bs_span_make(seed, 32), sign, arena,
                          sizeof arena, dest, cap);
}

static bs_status bad_sign(bs_span key, const bs_span *parts, size_t n,
                          uint8_t sig[64]) {
  (void)key;
  (void)parts;
  (void)n;
  memset(sig, 0, 64);
  return BS_OK;
}

static int check(size_t size) {
  bs_delegation res;
  bs_token token;
  bs_arena a;
  bs_revocation_id id = {{0}, 64};
  size_t i;
  uint8_t tmp[8192];
  if (size > sizeof out - 160U)
    return 1;
  res = run(size, NULL, 0, out, size + 160U, sign_parts);
  if (res.status != BS_OK || res.length != size + 160U ||
      bs_arena_init(&a, arena, sizeof arena) != BS_OK ||
      bs_token_parse(&a, bs_span_make(out, res.length), &token) != BS_OK ||
      !token.sealed || bs_token_verify(&token, bs_span_make(root, 32)) != BS_OK)
    return 1;
  /* Copy all identifiers before the arena is reused. */
  {
    bs_revocation_id all[8];
    size_t blocks = token.block_count;
    if (blocks > 8U)
      return 1;
    for (i = 0; i < blocks; i++) {
      if (token.blocks[i].signature.n != 64U)
        return 1;
      memcpy(all[i].bytes, token.blocks[i].signature.p, 64U);
      all[i].length = 64U;
    }
    for (i = 0; i < blocks; i++) {
      memset(tmp, 165, sizeof tmp);
      res = run(size, &all[i], 1, tmp, sizeof tmp, sign_parts);
      if (res.status != BS_ERR_DISABLED || res.length || tmp[0] != 165)
        return 1;
    }
  }
  id.length = 63U;
  if (run(size, &id, 1, tmp, sizeof tmp, sign_parts).status !=
          BS_ERR_ARGUMENT ||
      run(size, NULL, 0, out, size + 159U, sign_parts).status != BS_ERR_NOMEM ||
      run(size, NULL, 0, parent, sizeof parent, sign_parts).status !=
          BS_ERR_ARGUMENT ||
      run(size, NULL, 0, arena, sizeof arena, sign_parts).status !=
          BS_ERR_ARGUMENT)
    return 1;
  res = run(size, NULL, 0, tmp, sizeof tmp, bad_sign);
  if (res.status == BS_OK || res.length)
    return 1;
  for (i = 0; i < size + 160U; i++)
    if (tmp[i])
      return 1;
  return 0;
}

int main(int argc, char **argv) {
  size_t size;
  int rc = 1;
  if (sodium_init() < 0 || fread(root, 1, sizeof root, stdin) != sizeof root)
    return 1;
  size = fread(parent, 1, sizeof parent, stdin);
  if (!ferror(stdin) && size > 0U && size < sizeof parent) {
    randombytes_buf(seed, sizeof seed);
    if (argc == 2 && !strcmp(argv[1], "--check"))
      rc = check(size);
    else if (argc == 1) {
      bs_delegation res = run(size, NULL, 0, out, sizeof out, sign_parts);
      if (res.status == BS_OK && res.length > 0U &&
          fwrite(out, 1, res.length, stdout) == res.length &&
          fflush(stdout) == 0)
        rc = 0;
    }
  }
  sodium_memzero(seed, sizeof seed);
  sodium_memzero(parent, sizeof parent);
  sodium_memzero(arena, sizeof arena);
  return rc;
}
