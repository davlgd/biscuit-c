/* Conformance shim for biscuits.h.
 *
 * Speaks the protocol in README.md so tests/conformance/run.py can score this
 * implementation against the official specification samples. This is a test
 * tool, not part of the library: it may use stdio and it may allocate on the
 * stack freely. The library it exercises does neither.
 *
 * Capabilities are declared, not assumed. The runner skips any tier this shim
 * does not claim, so the suite gives a useful signal from the first day rather
 * than a flat zero until the last.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BISCUITS_IMPLEMENTATION
#include "biscuits.h"

/* Grows as the library does. Each name here is a promise the runner will
 * hold us to; adding one before it works turns a skip into a failure. */
static const char *const CAPABILITIES[] = {
    "decode", "revocation_ids", "signatures", "blocks", "authorize", NULL,
};

/* Use identical pool limits in both API paths on each run. */
#ifdef BS_TEST_MICRO
static uint8_t g_arena_buf[28 * 1024];
#define SHIM_LIMITS bs_limits_micro
#elif defined(BS_TEST_TINY)
static uint8_t g_arena_buf[32 * 1024];
#define SHIM_LIMITS bs_limits_tiny
#elif defined(BS_TEST_SMALL)
static uint8_t g_arena_buf[64 * 1024];
#define SHIM_LIMITS bs_limits_small
#else
static uint8_t g_arena_buf[1024 * 1024];
#define SHIM_LIMITS bs_limits_default
#endif

static void emit_capabilities(void) {
  size_t i;
  (void)printf("{\"capabilities\":[");
  for (i = 0; CAPABILITIES[i] != NULL; i++) {
    (void)printf("%s\"%s\"", (i > 0) ? "," : "", CAPABILITIES[i]);
  }
  (void)printf("]}\n");
}

static int read_file(const char *path, uint8_t *buf, size_t cap, size_t *len) {
  FILE *f = fopen(path, "rb");
  size_t n;
  if (f == NULL) {
    return 0;
  }
  n = fread(buf, 1, cap, f);
  /* A token that exactly fills the buffer is indistinguishable from one that
   * was truncated, so refuse both rather than silently testing the wrong
   * bytes. */
  if (!feof(f) || ferror(f)) {
    (void)fclose(f);
    return 0;
  }
  (void)fclose(f);
  *len = n;
  return 1;
}

static const char *error_kind(bs_status st);
static bs_decision checked;

static void compare_error(bs_status st) {
  if (checked.status != st || checked.kind != BS_DECISION_ERROR) {
    (void)fprintf(stderr, "API disagreement: %s vs %s\n", bs_strstatus(st),
                  bs_strstatus(checked.status));
    exit(EXIT_FAILURE);
  }
}

/* A token that never decoded still has a result: it was not authorized, and
 * the reason is that it is not a token. Reporting only the decode failure
 * would leave the authorize tier with nothing to compare. */
static void emit_decode_error(bs_status st) {
  compare_error(st);
  (void)printf("{\"decode\":{\"error\":\"%s\"},"
               "\"result\":{\"ok\":false,\"kind\":\"%s\"}}\n",
               bs_strstatus(st), error_kind(st));
}

static void emit_hex(bs_span s) {
  static const char digits[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < s.n; i++) {
    unsigned byte = s.p[i];
    (void)putchar(digits[byte >> 4U]);
    (void)putchar(digits[byte & 0x0FU]);
  }
}

/* JSON string escaping. The block source contains newlines and quotes, and
 * the runner parses this with a real JSON parser, so it has to be right. */
static void emit_json_string(const char *p, size_t n) {
  size_t i;
  (void)putchar('"');
  for (i = 0; i < n; i++) {
    unsigned char ch = (unsigned char)p[i];
    switch (ch) {
    case '"':
      (void)fputs("\\\"", stdout);
      break;
    case '\\':
      (void)fputs("\\\\", stdout);
      break;
    case '\n':
      (void)fputs("\\n", stdout);
      break;
    case '\r':
      (void)fputs("\\r", stdout);
      break;
    case '\t':
      (void)fputs("\\t", stdout);
      break;
    default:
      if (ch < 0x20U) {
        (void)printf("\\u%04x", ch);
      } else {
        (void)putchar((int)ch);
      }
      break;
    }
  }
  (void)putchar('"');
}

static char block_buf[64 * 1024];
static char authorizer_src[64 * 1024];
static size_t authorizer_len;
static uint8_t g_root_key[BS_SECP384R1_PUBKEY_LEN];
static size_t g_root_key_len;

/* Hex to bytes, for the root key the runner passes on the command line. */
static size_t unhex(const char *h, uint8_t *out, size_t cap) {
  size_t n = 0;
  while (h[0] != '\0' && h[1] != '\0' && n < cap) {
    unsigned int v = 0;
    size_t k;
    for (k = 0; k < 2U; k++) {
      unsigned int c = (unsigned int)(unsigned char)h[k];
      unsigned int d = (c >= (unsigned int)'0' && c <= (unsigned int)'9')
                           ? c - (unsigned int)'0'
                           : (c | 0x20U) - (unsigned int)'a' + 10U;
      v = (v << 4U) | d;
    }
    out[n++] = (uint8_t)v;
    h += 2;
  }
  return n;
}

/* The result vocabulary in tests/conformance/README.md. The runner normalises
 * the reference's error enum to the same words, so both sides are compared on
 * what the specification says rather than on one language's struct shapes. */
static const char *error_kind(bs_status st) {
  switch (st) {
  case BS_ERR_PROVIDER:
    return "provider";
  case BS_ERR_DISABLED:
    return "disabled";
  case BS_ERR_UNSUPPORTED:
    return "unsupported";
  case BS_ERR_OVERFLOW:
    return "overflow";
  case BS_ERR_TYPE:
    return "invalid_type";
  case BS_ERR_SHADOWED:
    return "shadowed_variable";
  case BS_ERR_SIGNATURE:
    return "signature";
  case BS_ERR_UNBOUND:
    return "invalid_block_rule";
  case BS_OK:
  case BS_ERR_MALFORMED:
  case BS_ERR_ARGUMENT:
  case BS_ERR_NOMEM:
  case BS_ERR_DEPTH:
  case BS_ERR_LIMIT:
  case BS_STATUS_COUNT:
  default:
    return "format";
  }
}

static void emit_result_error(const char *kind) {
  (void)printf(",\"result\":{\"ok\":false,\"kind\":\"%s\"}", kind);
}

/* Where a generic failure came from, for debugging the shim itself. */
static void note(const char *where, bs_status st) {
  if (getenv("SHIM_TRACE") != NULL) {
    (void)fprintf(stderr, "shim: %s -> %s\n", where, bs_strstatus(st));
  }
}

/* The external call the specification's own sample reaches.
 *
 * `extern::test` is not part of the Biscuit specification: the specification
 * defines the opcode and says the meaning is supplied by the host language,
 * and the sample was produced by a harness that registered this one. So it
 * lives here, in the harness, exactly as it does there -- a built-in
 * `extern::test` inside the library would be this implementation inventing
 * semantics the specification declines to fix.
 *
 * With no argument it returns its receiver; with one it reports whether the
 * two are equal, which is what `test035_ffi.bc` asks of it. */
static bs_status extern_test(void *ctx, bs_term left, const bs_term *right,
                             bs_symtab *syms, bs_term *out) {
  (void)ctx;
  if (right == NULL) {
    *out = left;
    return BS_OK;
  }
  {
    const char *answer = "different strings";
    size_t n = sizeof "different strings" - 1U;
    if (left.kind == right->kind && left.kind == (uint8_t)BS_T_STRING &&
        left.as.sym == right->as.sym) {
      answer = "equal strings";
      n = sizeof "equal strings" - 1U;
    }
    out->kind = (uint8_t)BS_T_STRING;
    return bs_symtab_intern(syms, bs_span_make(answer, n), &out->as.sym);
  }
}

/* Load every block into the world, add the authorizer's own statements, and
 * decide. */
static void emit_authorize(const bs_token *t, const bs_tables *tab,
                           const bs_tables *per_block, bs_arena *arena) {
  static bs_world world;
  static bs_symtab syms;
  static char check_buf[8 * 1024];
  bs_verdict v;
  bs_limits lim = SHIM_LIMITS();
  bs_status st;
  size_t i;

  if (bs_symtab_init(&syms, arena, &tab->symbols, lim.max_syms) != BS_OK ||
      bs_world_init(&world, arena, tab, t->block_count, &lim) != BS_OK) {
    exit(EXIT_FAILURE);
  }

  {
    static bs_extern externs[1];
    externs[0].fn = extern_test;
    externs[0].ctx = NULL;
    if (bs_symtab_intern(&syms, bs_span_make("test", 4U), &externs[0].name) !=
            BS_OK ||
        bs_world_set_externs(&world, externs, 1U) != BS_OK) {
      exit(EXIT_FAILURE);
    }
  }

  /* Facts first, then rules and checks: a rule may only be loaded once the
   * symbols its predicates name are interned, and facts do that interning. */
  for (i = 0; i < t->block_count; i++) {
    const bs_tables *use = &per_block[i];
    st = bs_world_load_facts(&world, &syms, &use->symbols, t->blocks[i].block,
                             i);
    if (st != BS_OK) {
      note("load_facts", st);
      compare_error(st);
      emit_result_error(error_kind(st));
      return;
    }
  }
  for (i = 0; i < t->block_count; i++) {
    const bs_tables *use = &per_block[i];
    st = bs_world_load_logic(&world, &syms, &use->symbols, t, use,
                             t->blocks[i].block, i);
    if (st != BS_OK) {
      note("load_logic", st);
      compare_error(st);
      emit_result_error(error_kind(st));
      return;
    }
  }

  st = bs_world_parse(&world, &syms, arena,
                      bs_span_make(authorizer_src, authorizer_len),
                      (size_t)BS_MAX_BLOCKS, t, tab);
  if (st != BS_OK) {
    note("parse", st);
    compare_error(st);
    emit_result_error(error_kind(st));
    return;
  }

  st = bs_authorize(&world, &syms, arena, lim.max_iterations, &v);
  if (st != BS_OK) {
    note("authorize", st);
    compare_error(st);
    emit_result_error(error_kind(st));
    return;
  }

  if (checked.status != BS_OK || checked.failed_count != v.failed_count ||
      checked.has_policy != v.has_policy ||
      (v.has_policy && checked.policy != v.policy) ||
      (v.kind == BS_VERDICT_ALLOW && checked.kind != BS_DECISION_ALLOW) ||
      (v.kind == BS_VERDICT_DENY && checked.kind != BS_DECISION_DENY) ||
      (v.kind == BS_VERDICT_NO_POLICY &&
       checked.kind != BS_DECISION_NO_POLICY)) {
    (void)fprintf(stderr, "API disagreement on decision\n");
    exit(EXIT_FAILURE);
  }
  if (v.kind == (uint8_t)BS_VERDICT_ALLOW) {
    (void)printf(",\"result\":{\"ok\":true,\"policy\":%u}", (unsigned)v.policy);
    return;
  }
  (void)printf(",\"result\":{\"ok\":false,\"kind\":\"%s\"",
               (v.kind == (uint8_t)BS_VERDICT_NO_POLICY) ? "no_matching_policy"
                                                         : "unauthorized");
  if (v.has_policy) {
    if (v.policy >= world.policy_count) {
      exit(EXIT_FAILURE);
    }
    (void)printf(",\"matched\":{\"type\":\"%s\",\"value\":%u}",
                 world.policies[v.policy].kind == BS_POLICY_ALLOW ? "allow"
                                                                  : "deny",
                 (unsigned)v.policy);
  }
  (void)printf(",\"failed_checks\":[");
  for (i = 0; i < v.failed_count; i++) {
    bs_writer w;
    const bs_tables *use = tab;
    if (v.failed[i].block < t->block_count) {
      use = &per_block[v.failed[i].block];
    }
    if (bs_writer_init(&w, check_buf, sizeof check_buf) != BS_OK ||
        bs_failed_check_print(&w, arena, use, &v.failed[i]) != BS_OK) {
      exit(EXIT_FAILURE);
    }
    if (i > 0) {
      (void)putchar(',');
    }
    emit_json_string(check_buf, bs_writer_len(&w));
  }
  (void)printf("]}");
}

static void emit_token(const bs_token *t, bs_arena *arena) {
  bs_tables tab;
  size_t i;
  bs_tables per_block[BS_MAX_BLOCKS];
  bs_status signature =
      bs_token_verify(t, bs_span_make(g_root_key, g_root_key_len));

  /* Decode includes resolving references. A bad signature takes precedence:
   * those samples may deliberately have reordered or corrupted blocks. */
  if (signature == BS_OK) {
    bs_status st = bs_tables_build(arena, t, &tab);
    for (i = 0; i < t->block_count && st == BS_OK; i++) {
      if (t->blocks[i].has_external) {
        st = bs_tables_build_block(arena, t->blocks[i].block, &per_block[i]);
      } else {
        per_block[i] = tab;
      }
    }
    if (st != BS_OK) {
      emit_decode_error(st);
      return;
    }
  }

  (void)printf("{\"decode\":\"ok\",\"revocation_ids\":[");
  for (i = 0; i < t->block_count; i++) {
    (void)printf("%s\"", (i > 0) ? "," : "");
    emit_hex(bs_token_revocation_id(t, i));
    (void)putchar('"');
  }
  (void)printf("],\"sealed\":%s", t->sealed ? "true" : "false");

  if (signature != BS_OK) {
    (void)printf(",\"signatures\":{\"error\":\"%s\"}", bs_strstatus(signature));
    compare_error(signature);
    emit_result_error(error_kind(signature));
  } else {
    (void)printf(",\"signatures\":\"ok\"");
    (void)printf(",\"blocks\":[");
    for (i = 0; i < t->block_count; i++) {
      bs_writer w;
      const bs_tables *use = &per_block[i];
      if (bs_writer_init(&w, block_buf, sizeof block_buf) != BS_OK ||
          bs_block_print(&w, arena, use, t->blocks[i].block) != BS_OK) {
        (void)printf("%snull", (i > 0) ? "," : "");
        continue;
      }
      if (i > 0) {
        (void)putchar(',');
      }
      emit_json_string(block_buf, bs_writer_len(&w));
    }
    (void)printf("]");
    emit_authorize(t, &tab, per_block, arena);
  }

  (void)printf("}\n");
}

int main(int argc, char **argv) {
  static uint8_t token_buf[1024 * 1024];
  const char *token_path = NULL;
  size_t token_len = 0;
  uint8_t record[BS_EC_MAX_DER];
  bs_span revoked = bs_span_make(NULL, 0U);
  bs_alg root_alg = BS_ALG_ED25519;
  int probe = 0;
  int restrict_ed = 0;
  bs_arena arena;
  int i;

  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--capabilities") == 0) {
      emit_capabilities();
      return 0;
    }
    if (strcmp(argv[i], "--version") == 0) {
      (void)printf("biscuits.h %s\n", BS_VERSION_STRING);
      return 0;
    }
    if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
      token_path = argv[++i];
    } else if (strcmp(argv[i], "--root-key") == 0 && i + 1 < argc) {
      g_root_key_len = unhex(argv[++i], g_root_key, sizeof g_root_key);
    } else if (strcmp(argv[i], "--revoked") == 0 && i + 1 < argc) {
      size_t len = unhex(argv[++i], record, sizeof record);
      revoked = bs_span_make(record, len);
      probe = 1;
    } else if (strcmp(argv[i], "--probe") == 0) {
      probe = 1;
    } else if (strcmp(argv[i], "--root-p256") == 0) {
      root_alg = BS_ALG_SECP256R1;
      probe = 1;
    } else if (strcmp(argv[i], "--root-p384") == 0) {
      root_alg = BS_ALG_SECP384R1;
      probe = 1;
    } else if (strcmp(argv[i], "--restrict-ed") == 0) {
      restrict_ed = 1;
      probe = 1;
    } else if (strcmp(argv[i], "--authorizer-stdin") == 0) {
      /* Read to EOF, always: the runner writes the whole authorizer before
       * waiting for output, so stopping early would deadlock on a full pipe
       * even in a build that ignored the text. */
      int ch;
      while ((ch = getchar()) != EOF) {
        if (authorizer_len + 1U < sizeof authorizer_src) {
          authorizer_src[authorizer_len] = (char)ch;
          authorizer_len++;
        }
      }
    }
  }

  if (token_path == NULL) {
    (void)fprintf(stderr, "usage: shim --token FILE --root-key HEX "
                          "[--authorizer-stdin] | --capabilities\n");
    return 2;
  }
  if (!read_file(token_path, token_buf, sizeof token_buf, &token_len)) {
    (void)fprintf(stderr, "shim: cannot read %s\n", token_path);
    return 2;
  }

  {
    bs_request r = bs_request_default();
    const bs_function function = {bs_span_make("test", 4U), extern_test, NULL};
    r.algorithms = BS_ALLOW_ED25519 | BS_ALLOW_P256 | BS_ALLOW_P384;
    r.limits = SHIM_LIMITS();
    r.root.alg = root_alg;
    if (restrict_ed) {
      r.algorithms = BS_ALLOW_ED25519;
    }
    if (revoked.p != NULL) {
      r.revoked = &revoked;
      r.revoked_count = 1U;
    }
    r.root.key = bs_span_make(g_root_key, g_root_key_len);
    r.token = bs_span_make(token_buf, token_len);
    r.authorizer = bs_span_make(authorizer_src, authorizer_len);
    r.functions = &function;
    r.function_count = 1U;
    checked = bs_verify_and_authorize(&r, g_arena_buf, sizeof g_arena_buf);
    /* The owned primary ID survives scratch reuse on every provider. */
    {
      bs_revocation_id copy;
      bs_status verify = bs_verified_revocation_id(&r, 0U, g_arena_buf,
                                                   sizeof g_arena_buf, &copy);
      if (verify == BS_OK) {
        bs_token parsed;
        if (bs_arena_init(&arena, g_arena_buf, sizeof g_arena_buf) != BS_OK ||
            bs_parse_limited(&arena, r.token, &parsed, r.algorithms,
                             r.external_algorithms, r.max_blocks,
                             r.root.alg) != BS_OK ||
            !bs_span_eq(bs_span_make(copy.bytes, copy.length),
                        bs_token_revocation_id(&parsed, 0U))) {
          return 2;
        }
      } else if (checked.status == BS_OK || copy.length != 0U) {
        return 2;
      }
    }
    if (probe) {
      if (checked.status != BS_OK) {
        (void)puts(error_kind(checked.status));
      } else if (checked.kind == BS_DECISION_REVOKED) {
        (void)puts("revoked");
      } else if (checked.kind == BS_DECISION_ALLOW) {
        (void)printf("allow %u\n", (unsigned)checked.policy);
      } else {
        (void)puts("deny");
      }
      return 0;
    }
    if (getenv("SHIM_TRACE") != NULL) {
      (void)fprintf(stderr, "arena_peak=%zu\n", checked.arena_peak);
    }
  }

  if (bs_arena_init(&arena, g_arena_buf, sizeof g_arena_buf) != BS_OK) {
    (void)fprintf(stderr, "shim: arena init failed\n");
    return 2;
  }

  {
    bs_token token;
    bs_status st =
        bs_token_parse(&arena, bs_span_make(token_buf, token_len), &token);
    if (st != BS_OK) {
      emit_decode_error(st);
      return 0;
    }
    emit_token(&token, &arena);
  }
  return 0;
}
