/*
 * biscuit.h -- Biscuit authorization tokens in a single C99 header.
 *
 * Copyright 2026 davlgd
 * Licensed under the Apache License, Version 2.0. See LICENSE.
 * Includes public domain TweetNaCl code and ISC-licensed
 * ref10 routines from libsodium. See the notice in 45_ref10.inc.
 *
 * GENERATED FILE -- do not edit. Sources live in src/, assembled by
 * tools/amalgamate.py. Run `make amalgamate` after editing a fragment.
 *
 * ---------------------------------------------------------------------------
 * Usage
 * ---------------------------------------------------------------------------
 * Drop this file in your project. In exactly one translation unit:
 *
 *     #define BISCUIT_IMPLEMENTATION
 *     #include "biscuit.h"
 *
 * Everywhere else, include it plain.
 *
 * ---------------------------------------------------------------------------
 * Design invariants
 * ---------------------------------------------------------------------------
 * The host supplies storage and owns the lifetime of borrowed input.
 * A reset invalidates all arena views. Check return values before reading
 * results. Require BS_OK with BS_DECISION_ALLOW for bs_verify_and_authorize
 * or BS_VERDICT_ALLOW for the lower-level bs_authorize.
 *
 * The library uses explicit stacks, bounded pools, checked byte accessors
 * and a limited C runtime. Review work limits and aliasing separately.
 * Host callbacks and cryptographic providers have their own resource costs.
 * See docs/SAFETY.md for the checks and their limits.
 *
 * Experimental. Read SECURITY.md before integrating this header.
 */

#if defined(BISCUITS_IMPLEMENTATION) || defined(BISCUITS_STATIC) ||            \
    defined(BISCUITS_TWEETNACL) || defined(BISCUITS_NO_BUNDLED_CRYPTO) ||      \
    defined(BISCUITS_REF10) || defined(BISCUITS_REF10_COMPACT) ||              \
    defined(BISCUITS_REF10_25) || defined(BISCUITS_REF10_51) ||                \
    defined(BISCUITS_WITH_P256) || defined(BISCUITS_WITH_P384) ||              \
    defined(BISCUITS_H_INCLUDED)
#error "obsolete BISCUITS_ option: migrate every unit to BISCUIT_ and biscuit.h"
#endif

#ifndef BISCUIT_H_INCLUDED
#define BISCUIT_H_INCLUDED

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ===========================================================================
 * 10_config.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Compile-time configuration
 *
 * Every knob below has a safe default. Overriding one is a deliberate act:
 * define it before including this header, in the implementation translation
 * unit and in every consumer, or the ABI will not match.
 * ------------------------------------------------------------------------ */

/* Linkage of the public API. Define BISCUIT_STATIC to confine the library to
 * a single translation unit, which lets the compiler inline and drop unused
 * entry points -- worth several kilobytes on an -Os build. */
#ifndef BS_API
#ifdef BISCUIT_STATIC
#define BS_API static
#else
#define BS_API extern
#endif
#endif

/* Internal invariant checks.
 *
 * BS_ASSERT documents facts the code has already established; it is compiled
 * out by default and must never be the thing standing between attacker input
 * and a buffer. Input validation always returns a bs_status. If you can reach
 * a BS_ASSERT with hostile bytes, that is a bug in the caller of the assert,
 * not a missing assert.
 *
 * Test and fuzz builds define BS_ASSERT to abort, which turns every documented
 * invariant into a fuzzing oracle -- that is where the value is. */
#ifndef BS_ASSERT
#define BS_ASSERT(cond) ((void)0)
#endif

/* Maximum nesting depth for terms (sets, arrays, maps) and for expression
 * closures. Invariant 2 forbids recursion, so this bound is what a heap-
 * allocated recursive decoder would call "stack depth"; here it is a fixed
 * array and exceeding it is a clean BS_ERR_DEPTH, never a crash.
 *
 * The specification's own samples nest at most 3 deep. 16 is generous. */
#ifndef BS_MAX_DEPTH
#define BS_MAX_DEPTH 16
#endif
#if BS_MAX_DEPTH < 1
#error "BS_MAX_DEPTH must be positive"
#endif

/* The Datalog loader checks the Block version when loading facts and logic.
 * Wire values 3 through 6 represent Datalog 3.0 through 3.3. */
#define BS_F_BLOCK_VERSION 3U
#define BS_DATALOG_VERSION_MIN 3U
#define BS_DATALOG_VERSION_MAX 6U

/* Maximum number of blocks in a token, authority included. A Biscuit is
 * attenuated by appending blocks, so this bounds how far a token may have
 * travelled. Each block costs a signature verification.
 *
 * Sixty-three and not sixty-four: origins are a 64-bit set and the top bit is
 * the authorizer's, so blocks own bits 0..62 and nothing else may. A block
 * holding bit 63 would be indistinguishable from the authorizer, and since
 * every authorizer rule trusts the authorizer by default, the last block of a
 * full-length token would have been trusted as though the application had
 * stated its facts itself. */
#ifndef BS_MAX_BLOCKS
#define BS_MAX_BLOCKS 63
#endif
#if BS_MAX_BLOCKS < 1 || BS_MAX_BLOCKS > 63
#error "BS_MAX_BLOCKS must be between 1 and 63"
#endif

/* Check annotated results explicitly. GCC also diagnoses casts to void. */
#ifndef BS_MUST_USE
#if defined(__GNUC__) || defined(__clang__)
#define BS_MUST_USE __attribute__((warn_unused_result))
#else
#define BS_MUST_USE
#endif
#endif

/* Bundled cryptography.
 *
 * By default the library carries its own Ed25519 verifier, so the header is
 * self-contained. Define BISCUIT_NO_BUNDLED_CRYPTO to omit it and supply
 * your own instead -- worth doing when the process already links libsodium,
 * mbedTLS, BearSSL or a platform keystore, since a second copy of the same
 * curve arithmetic costs space and doubles the code a reviewer must trust.
 *
 * In that mode you define two functions.
 *
 *   bs_status bs_ed25519_verify_parts(bs_span pubkey, bs_span sig,
 *                                     const bs_span *parts, size_t count);
 *
 * Returns BS_OK when `sig` is a valid Ed25519 signature by `pubkey` over the
 * concatenation of the parts. Return BS_ERR_SIGNATURE for a failed check,
 * BS_ERR_LIMIT for a provider capacity limit and BS_ERR_PROVIDER if the
 * backend fails. Both primitives must propagate failures. Reject a
 * non-canonical scalar (S >= L) and a small-order public key, as RFC 8032's
 * strict verification and the reference implementation both do: a signature
 * that is malleable is a revocation identifier that is malleable. The parts
 * are given separately rather than joined because the message includes the
 * block data, and joining it would mean a buffer the size of the input in a
 * library whose first invariant is that it never allocates. Every part is
 * valid for the duration of the call.
 *
 *   bs_status bs_ed25519_public_from_secret(bs_span seed, uint8_t out[32]);
 *
 * Takes a 32-byte Ed25519 seed and writes the RFC 8032 public key derived
 * from it. This is how an unsealed token's proof is checked against the last
 * block's next key, which is what proves the chain was not truncated. */
#ifndef BISCUIT_NO_BUNDLED_CRYPTO
#define BS_BUNDLED_CRYPTO 1
/* Test the actual C types. Preprocessor expressions would promote both
 * operands to intmax_t. A negative bound also works in C99. */
typedef char bs_require_arithmetic_int_shift[(-1 >> 1) == -1 ? 1 : -1];
typedef char bs_require_arithmetic_i64_shift[((int64_t)-1 >> 1) == -1 ? 1 : -1];
#endif

/* Select the arithmetic once at build time. There is no runtime fallback. */
#if defined(BISCUIT_TWEETNACL) &&                                              \
    (defined(BISCUIT_NO_BUNDLED_CRYPTO) || defined(BISCUIT_REF10) ||           \
     defined(BISCUIT_REF10_25) || defined(BISCUIT_REF10_51) ||                 \
     defined(BISCUIT_REF10_COMPACT))
#error "BISCUIT_TWEETNACL conflicts with external or ref10 options"
#endif
#if defined(BS_BUNDLED_CRYPTO) && !defined(BISCUIT_TWEETNACL) &&               \
    !defined(BISCUIT_REF10)
#define BISCUIT_REF10 1
#endif
#if defined(BS_REF10_WIDE) || defined(BS_REF10_FULL)
#error "BS_REF10_WIDE and BS_REF10_FULL are internal"
#endif
#ifdef BISCUIT_REF10
#ifndef BS_BUNDLED_CRYPTO
#error "BISCUIT_REF10 requires bundled cryptography"
#endif
#if defined(BISCUIT_REF10_25) && defined(BISCUIT_REF10_51)
#error "Select at most one ref10 limb width"
#endif
#include <limits.h>
#if UINT_MAX != UINT32_MAX || INT_MIN != INT32_MIN
#error "ref10 requires a 32-bit two's complement int"
#endif
#ifndef BISCUIT_REF10_COMPACT
#define BS_REF10_FULL 1
#endif
#if defined(__SIZEOF_INT128__) && __SIZEOF_INT128__ == 16
#if defined(BISCUIT_REF10_51) ||                                               \
    (!defined(BISCUIT_REF10_25) && defined(UINTPTR_MAX) &&                     \
     UINTPTR_MAX > UINT32_MAX)
#define BS_REF10_WIDE 1
#endif
#elif defined(BISCUIT_REF10_51)
#error "BISCUIT_REF10_51 requires a 128-bit unsigned integer type"
#endif
#elif defined(BISCUIT_REF10_25) || defined(BISCUIT_REF10_51) ||                \
    defined(BISCUIT_REF10_COMPACT)
#error "Select BISCUIT_REF10 before configuring ref10"
#endif

/* ---------------------------------------------------------------------------
 * Protocol constants
 *
 * Widths the wire format fixes, not choices this library makes. They live
 * here rather than beside the cryptography because the container decoder
 * needs them whether or not the bundled verifier is compiled in.
 * ------------------------------------------------------------------------ */

/* Ed25519 keys are compressed Edwards points; ECDSA keys are compressed
 * SEC1 points, whose leading byte must be 0x02 or 0x03. */
#define BS_ED25519_PUBKEY_LEN 32U
#define BS_ED25519_SIG_LEN 64U
#define BS_ED25519_SECRET_LEN 32U
#define BS_SECP256R1_PUBKEY_LEN 33U
#define BS_SECP384R1_PUBKEY_LEN 49U
#define BS_EC_MAX_DER 104U

/* P-256 interoperability requires both a build opt-in and application policy.
 */
#if defined(BISCUIT_BUNDLED_ECDSA) && !defined(BISCUIT_WITH_P384)
#define BISCUIT_WITH_P384
#endif
#if defined(BISCUIT_WITH_P256) && !defined(BISCUIT_WITH_P384)
#error "BISCUIT_WITH_P256 requires BISCUIT_WITH_P384"
#endif

/* The most pieces any signature payload is built from: a version-1 block
 * signature over a third-party block, which is markers, version, data,
 * algorithm, next key, previous signature and external signature. */
#define BS_MAX_SIG_PARTS 12U

/* ===========================================================================
 * 20_api.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Version
 * ------------------------------------------------------------------------ */

#define BS_VERSION_MAJOR 0
#define BS_VERSION_MINOR 13
#define BS_VERSION_PATCH 0
#define BS_VERSION_STRING "0.13.0"

/* ---------------------------------------------------------------------------
 * Status codes
 *
 * Only use results after success. An error can leave outputs and mutable
 * state partially populated unless a function explicitly says otherwise.
 * Discard a failed evaluation and reset its arena before starting another.
 * ------------------------------------------------------------------------ */

typedef enum bs_status {
  BS_OK = 0,
  BS_ERR_ARGUMENT,  /* caller passed a null or nonsensical argument */
  BS_ERR_NOMEM,     /* insufficient storage */
  BS_ERR_MALFORMED, /* input violates the wire format, truncation included */
  BS_ERR_DEPTH,     /* nesting deeper than BS_MAX_DEPTH */
  BS_ERR_OVERFLOW,  /* an arithmetic operation overflowed */
  BS_ERR_LIMIT,     /* a configured evaluation limit was reached */
  BS_ERR_TYPE,      /* an operation applied to an operand of the wrong type */
  BS_ERR_SHADOWED, /* a closure parameter shadows a variable already in scope */
  BS_ERR_UNSUPPORTED, /* well-formed, but this build cannot handle it */
  BS_ERR_SIGNATURE,   /* a signature did not verify */
  BS_ERR_UNBOUND,     /* a rule's head names a variable its body never binds */
  BS_ERR_DISABLED,    /* algorithm forbidden by application policy */
  BS_ERR_PROVIDER,    /* cryptographic provider failed */
  BS_STATUS_COUNT,    /* not a status; keep last */
} bs_status;

/* Short, allocation-free diagnostic. Use the enum for program logic. Never
 * NULL, even for a value outside the enum -- a corrupted status must not become
 * a crash. */
BS_API BS_MUST_USE const char *bs_strstatus(bs_status st);

/* ---------------------------------------------------------------------------
 * Byte ranges
 *
 * Construct borrowed byte ranges with bs_span_make. For n > 0 supply a
 * pointer to at least n readable bytes. A null pointer produces an empty
 * span regardless of n. A slice borrows the same storage as its parent.
 *
 * The owner must keep those bytes alive and unchanged through the last
 * read, including any diagnostics. Reset or rewind invalidates spans into
 * the released part of an arena. Bounds checks use the declared length
 * and cannot verify the size or lifetime of the underlying allocation.
 * ------------------------------------------------------------------------ */

typedef struct bs_span {
  const uint8_t *p;
  size_t n;
} bs_span;

BS_API BS_MUST_USE bs_span bs_span_make(const void *p, size_t n);

/* Byte at index i. Returns 0 and leaves *out untouched if i is out of range. */
BS_API BS_MUST_USE int bs_span_at(bs_span s, size_t i, uint8_t *out);

/* Sub-range [off, off+len). Returns 0 on any overflow or overrun. */
BS_API BS_MUST_USE int bs_span_slice(bs_span s, size_t off, size_t len,
                                     bs_span *out);

/* Content equality. Two empty spans are equal regardless of their pointers. */
BS_API BS_MUST_USE int bs_span_eq(bs_span a, bs_span b);

/* ---------------------------------------------------------------------------
 * Cursor
 *
 * A forward-only reader over a span. Every take_* either advances the cursor
 * and reports success, or leaves it exactly where it was. There is no
 * "partially consumed" state to reason about, which is what makes the decoder
 * safe to write as a straight line of unchecked-looking calls followed by a
 * single error test.
 * ------------------------------------------------------------------------ */

typedef struct bs_cursor {
  bs_span s;
  size_t off;
} bs_cursor;

BS_API BS_MUST_USE bs_cursor bs_cursor_make(bs_span s);
BS_API BS_MUST_USE size_t bs_cursor_left(const bs_cursor *c);
BS_API BS_MUST_USE int bs_cursor_done(const bs_cursor *c);

BS_API BS_MUST_USE int bs_take_u8(bs_cursor *c, uint8_t *out);
BS_API BS_MUST_USE int bs_take_bytes(bs_cursor *c, size_t n, bs_span *out);

/* ---------------------------------------------------------------------------
 * Arena
 *
 * The caller provides working storage. Keep it separate from borrowed input.
 * Reset invalidates all allocations, preserves the peak and does not erase
 * bytes. Check every allocation before use. Failure is sticky until reset.
 * ------------------------------------------------------------------------ */

typedef struct bs_arena {
  uint8_t *base;
  size_t cap;
  size_t off;
  size_t peak;       /* high-water mark, to size buffers from real workloads */
  int failed;        /* sticky exhaustion flag */
  size_t failed_end; /* first unsuccessful end offset, SIZE_MAX on overflow */
} bs_arena;

/* Storage alignment budget for the library's scalar and pointer types. */
typedef union bs_max_align {
  long long ll;
  void *p;
  void (*fp)(void);
} bs_max_align;

#define BS_ALIGN_MAX (sizeof(bs_max_align))

/* buf may be NULL only if cap is 0, which yields an empty arena.
 * Peak usage only measures successful reservations.
 *
 * A misaligned buffer is accepted: the leading pad is absorbed and the usable
 * capacity shrinks accordingly, so carving an arena out of a larger buffer is
 * safe. On a target without uintptr_t the base cannot be inspected portably
 * and the caller must supply a BS_ALIGN_MAX-aligned buffer. */
BS_API BS_MUST_USE bs_status bs_arena_init(bs_arena *a, void *buf, size_t cap);

/* align must be a power of two and at most BS_ALIGN_MAX. Returns NULL on
 * exhaustion, on overflow, or if the arena has already failed. */
BS_API BS_MUST_USE void *bs_arena_alloc(bs_arena *a, size_t size, size_t align);

/* Zero-initialised array of n elements of the given size. Guards the
 * multiplication; a hostile count cannot wrap into a small allocation. */
BS_API BS_MUST_USE void *bs_arena_array(bs_arena *a, size_t n, size_t size,
                                        size_t align);

/* Rewind to empty. Keeps the peak, clears the failure flag. */
BS_API void bs_arena_reset(bs_arena *a);

BS_API BS_MUST_USE size_t bs_arena_used(const bs_arena *a);
BS_API BS_MUST_USE size_t bs_arena_peak(const bs_arena *a);
BS_API BS_MUST_USE int bs_arena_failed(const bs_arena *a);

/* ---------------------------------------------------------------------------
 * Tokens
 *
 * A parsed token borrows every byte from the caller's input buffer: spans
 * point into it, nothing is copied. The arena holds only the block array. So
 * a bs_token is valid exactly as long as both the input and the arena are,
 * and neither may be reused underneath it.
 * ------------------------------------------------------------------------ */

typedef enum bs_alg {
  BS_ALG_ED25519 = 0,
  BS_ALG_SECP256R1 = 1,
  BS_ALG_SECP384R1 = 2,
} bs_alg;

typedef struct bs_public_key {
  bs_alg alg;
  bs_span key;
} bs_public_key;

typedef struct bs_signed_block {
  bs_span block; /* the serialized Block, still encoded */
  bs_public_key next_key;
  bs_span signature;
  bs_span external_signature;
  bs_public_key external_key;
  int has_external;
  uint32_t version; /* signature payload version; absent means 0 */
} bs_signed_block;

typedef struct bs_token {
  bs_signed_block *blocks; /* blocks[0] is the authority block */
  size_t block_count;
  bs_span proof; /* nextSecret, or finalSignature when sealed */
  uint32_t root_key_id;
  int has_root_key_id;
  int sealed;
} bs_token;

/* The low-level parse, parse_text and verify APIs assume an Ed25519 root.
 * Use bs_verify_and_authorize for other roots and per-request policy.
 * Decode the container. Does not verify anything: a BS_OK here means the
 * token is well-formed, not that it is authentic.
 *
 * Returns BS_ERR_UNSUPPORTED for a token whose keys use an algorithm this
 * build does not implement, so an unverifiable token can never be confused
 * with a verified one. */
BS_API BS_MUST_USE bs_status bs_token_parse(bs_arena *a, bs_span input,
                                            bs_token *out);

/* Decode a token from its text form -- URL-safe base64, with an optional
 * `biscuit:` prefix -- and parse it. The decoded bytes come from the arena, so
 * the arena rather than the text is what must outlive the token. */
BS_API BS_MUST_USE bs_status bs_token_parse_text(bs_arena *a, bs_span text,
                                                 bs_token *out);

/* Decode URL-safe base64 into arena memory.
 *
 * Strict: padding must be canonical, the bits a partial final group leaves
 * over must be zero, and whitespace is not skipped. A lenient decoder accepts
 * several strings for one token, which turns "have I seen this token before?"
 * into a question with more than one answer -- and any cache, rate limiter or
 * deny-list keyed on the string form is then wrong in a way nobody notices
 * until it matters. */
BS_API BS_MUST_USE bs_status bs_base64url_decode(bs_arena *a, bs_span text,
                                                 bs_span *out);

/* Only the primary revocation identifier, the signature as transmitted.
 * Use bs_verify_and_authorize for both ECDSA identifiers. Returns an
 * empty span for an out-of-range index. */
BS_API BS_MUST_USE bs_span bs_token_revocation_id(const bs_token *t,
                                                  size_t index);

/* ---------------------------------------------------------------------------
 * Output writer
 *
 * Rendering Datalog needs somewhere to put the bytes, and this library does
 * not allocate. The caller supplies the buffer; overflow is sticky and
 * reported once at the end rather than checked on every append.
 * ------------------------------------------------------------------------ */

typedef struct bs_writer {
  uint8_t *buf;
  size_t cap;
  size_t len;
  int overflow;
} bs_writer;

BS_API BS_MUST_USE bs_status bs_writer_init(bs_writer *w, void *buf,
                                            size_t cap);
BS_API BS_MUST_USE int bs_writer_overflow(const bs_writer *w);
BS_API BS_MUST_USE size_t bs_writer_len(const bs_writer *w);

/* ---------------------------------------------------------------------------
 * Symbol table
 *
 * Predicate names and string terms travel as indices. Indices below 1024 name
 * a default symbol or a reserved slot. Higher indices refer to symbols
 * from ordinary blocks in order or to a third-party block's private table.
 *
 * `entries` is not owned: it points at spans into the token's own bytes.
 * ------------------------------------------------------------------------ */

typedef struct bs_symbols {
  const bs_span *entries; /* token-provided symbols, in block order */
  size_t count;
} bs_symbols;

/* Resolve an index to its text. Returns 0 for an index this build cannot
 * name, which includes a reserved index a future specification may define --
 * guessing would make the token read differently here than elsewhere. */
BS_API BS_MUST_USE int bs_symbol_get(const bs_symbols *s, uint64_t index,
                                     bs_span *out);

/* How many well-known symbols this build knows. */
BS_API BS_MUST_USE size_t bs_symbol_default_count(void);

/* ---------------------------------------------------------------------------
 * Datalog rendering
 * ------------------------------------------------------------------------ */

/* Render one encoded Term as Datalog source into `w`.
 *
 * `term` is the bytes of a protobuf Term message, as they appear inside a
 * block. Nesting deeper than BS_MAX_DEPTH returns BS_ERR_DEPTH rather than
 * consuming stack.
 *
 * On any error the bytes already written to `w` are undefined: the caller
 * discards the whole rendering, never a prefix of it. */
BS_API BS_MUST_USE bs_status bs_term_print(bs_writer *w, const bs_symbols *sym,
                                           bs_span term);

/* ---------------------------------------------------------------------------
 * Token-wide tables
 *
 * Each ordinary block can reference its own symbols and public keys and
 * those of earlier ordinary blocks. bs_tables_build checks these references
 * before publishing the combined tables. For each third-party block call
 * bs_tables_build_block separately to validate and use its private tables.
 *
 * Like bs_token, these borrow: the spans point into the token's own bytes,
 * and only the two index arrays come from the arena.
 * ------------------------------------------------------------------------ */

typedef struct bs_tables {
  bs_symbols symbols;
  bs_public_key *public_keys;
  size_t public_key_count;
} bs_tables;

BS_API BS_MUST_USE bs_status bs_tables_build(bs_arena *a, const bs_token *t,
                                             bs_tables *out);

/* The tables of a single block, standing alone.
 *
 * Use these, not the token-wide ones, for a block carrying an external key: a
 * third-party signer never saw the rest of the token, so its indices number
 * only its own symbols and keys. Reading such a block against the token-wide
 * tables silently resolves every index to the wrong entry. */
BS_API BS_MUST_USE bs_status bs_tables_build_block(bs_arena *a, bs_span block,
                                                   bs_tables *out);

/* Render one encoded Predicate as `name(term, ...)`. */
BS_API BS_MUST_USE bs_status bs_predicate_print(bs_writer *w,
                                                const bs_tables *tab,
                                                bs_span pred);

/* Render one encoded Fact. Identical output to its predicate; the wrapper
 * exists because the wire format has one. */
BS_API BS_MUST_USE bs_status bs_fact_print(bs_writer *w, const bs_tables *tab,
                                           bs_span fact);

/* Render one encoded Scope: `authority`, `previous`, or `<alg>/<hex key>`. */
BS_API BS_MUST_USE bs_status bs_scope_print(bs_writer *w, const bs_tables *tab,
                                            bs_span scope);

/* Render one encoded Expression as Datalog source.
 *
 * Needs the arena: reconstructing the tree from the opcode stream costs one
 * node array and one stack, both sized from the expression's own length. The
 * alternative -- rendering operands to text and concatenating -- is quadratic
 * on a long chain of operators, which is a shape an attacker can choose. */
BS_API BS_MUST_USE bs_status bs_expr_print(bs_writer *w, bs_arena *a,
                                           const bs_tables *tab, bs_span expr);

/* Render one encoded Rule as `head <- body`. */
BS_API BS_MUST_USE bs_status bs_rule_print(bs_writer *w, bs_arena *a,
                                           const bs_tables *tab, bs_span rule);

/* Render one encoded Check: `check if`, `check all`, or `reject if`. */
BS_API BS_MUST_USE bs_status bs_check_print(bs_writer *w, bs_arena *a,
                                            const bs_tables *tab,
                                            bs_span check);

/* Render the block scope, facts, rules and checks as Datalog source. */
BS_API BS_MUST_USE bs_status bs_block_print(bs_writer *w, bs_arena *a,
                                            const bs_tables *tab,
                                            bs_span block);

/* ---------------------------------------------------------------------------
 * Verification
 *
 * With BISCUIT_NO_BUNDLED_CRYPTO you supply the two primitives below; see
 * the note in the configuration section for why they take the message in
 * pieces rather than as one buffer.
 * ------------------------------------------------------------------------ */

#ifndef BS_BUNDLED_CRYPTO
bs_status bs_ed25519_verify_parts(bs_span pubkey, bs_span sig,
                                  const bs_span *parts, size_t count);
bs_status bs_ed25519_public_from_secret(bs_span seed, uint8_t out[32]);
#endif

/* Compile the optional provider separately with the same configuration. */
#if defined(BISCUIT_WITH_P384) && !defined(BISCUIT_BUNDLED_ECDSA)
bs_status bs_ec_verify_parts(bs_public_key key, bs_span signature,
                             const bs_span *parts, size_t count);
bs_status bs_ec_verify_proof(bs_public_key key, bs_span proof);
bs_status bs_ec_revoked(bs_public_key key, bs_span signature,
                        const bs_span *records, size_t count, int *match);
#endif

/* Check a token's signature chain against a root public key.
 *
 * BS_OK means every block signature verifies, every third-party signature
 * verifies, and the proof at the end of the token matches -- so the token is
 * authentic and has not been truncated. Every other status means it is not
 * authentic; none of them means "probably fine".
 *
 * This says nothing about whether the token authorizes anything: that is a
 * separate question with a separate answer, and keeping them apart is what
 * stops an authentic token from being mistaken for an authorized one. */
BS_API BS_MUST_USE bs_status bs_token_verify(const bs_token *t,
                                             bs_span root_key);

/* ---------------------------------------------------------------------------
 * The world
 *
 * Everything so far has read the wire format in place: decode a span, print
 * it, never build anything. That works for printing and it does not work for
 * evaluation, because Datalog generates facts that were never on any wire,
 * and because it has to compare facts that arrived from different blocks.
 *
 * So this is the in-memory form, and it is deliberately flat. Terms, ops,
 * predicates, facts and rules each live in one arena-allocated pool, and
 * everything refers to everything else by index rather than by pointer. Three
 * reasons, in order of how much they matter:
 *
 *   - Comparing two facts is comparing two runs of a pool, which is what the
 *     fixpoint loop does more than anything else.
 *   - An index is stable when a pool is refilled; a pointer is not.
 *   - Reset invalidates all pools together. Input spans remain borrowed.
 *
 * The cost is that reading this code means holding "index into which pool?"
 * in your head. The pools are named for what they hold, and every index field
 * says which pool it indexes.
 * ------------------------------------------------------------------------ */

/* Term kinds, matching the wire format's oneof but numbered independently:
 * the wire numbers are field tags and would tie this representation to the
 * encoding it is meant to be free of. */
#define BS_T_VARIABLE 0U
#define BS_T_INTEGER 1U
#define BS_T_STRING 2U
#define BS_T_DATE 3U
#define BS_T_BYTES 4U
#define BS_T_BOOL 5U
#define BS_T_SET 6U
#define BS_T_NULL 7U
#define BS_T_ARRAY 8U
#define BS_T_MAP 9U

/* Internal only: a closure sitting on the evaluation stack, waiting for the
 * operator that will decide whether to run it. Never encoded, never decoded,
 * and numbered past every kind the wire format can express. */
#define BS_T_CLOSURE 10U

typedef struct bs_term {
  uint8_t kind;
  union {
    uint64_t sym; /* BS_T_VARIABLE, BS_T_STRING: a symbol table index */
    int64_t integer;
    uint64_t date; /* seconds since the epoch, unsigned per the specification */
    bs_span bytes; /* borrowed from the token, never copied */
    int boolean;
    /* SET, ARRAY: a run in the term pool. MAP: a run of key/value pairs,
     * stored adjacently, so count is always even. */
    struct {
      uint32_t at;
      uint32_t count;
    } list;
  } as;
} bs_term;

/* `name(t0, t1, ...)`, with the terms in a run of the term pool. */
typedef struct bs_predicate {
  uint64_t name; /* symbol table index */
  uint32_t at;   /* into the term pool */
  uint32_t count;
} bs_predicate;

/* Which blocks a fact came from.
 *
 * A fact stated in block n has origin {n}. A fact a rule produced has the
 * union of the rule's block and the origins of every fact it matched. That
 * union is what `trusting` filters on, and getting it wrong does not fail --
 * it silently authorizes things.
 *
 * A bitset, because a union is then one OR. Bits 0..62 are blocks and bit
 * 63 is the authorizer, which is why BS_MAX_BLOCKS is 63 rather than 64. */
typedef uint64_t bs_origin;

#define BS_ORIGIN_NONE ((bs_origin)0)
#define BS_ORIGIN_ONE(block) ((bs_origin)1 << (block))

/* The authorizer's own facts and rules are not in any block. They are given
 * the highest bit, which keeps `origin` a single word and keeps "authorizer"
 * expressible in a trust mask like any other source. No block may hold this
 * bit: see BS_MAX_BLOCKS. */
#define BS_ORIGIN_AUTHORIZER BS_ORIGIN_ONE(63U)

typedef struct bs_fact {
  bs_predicate pred;
  bs_origin origin;
} bs_fact;

/* An expression, as a run of the op pool. Ops are postfix, exactly as the
 * wire format carries them -- and exactly what the text parser will produce,
 * so the evaluator has one input shape rather than two. */
typedef struct bs_expr {
  uint32_t at;
  uint32_t count;
} bs_expr;

#define BS_OP_VALUE 0U
#define BS_OP_UNARY 1U
#define BS_OP_BINARY 2U
#define BS_OP_CLOSURE 3U

typedef struct bs_op {
  uint8_t tag;   /* BS_OP_* */
  uint32_t kind; /* the unary or binary opcode */
  union {
    uint32_t term; /* BS_OP_VALUE: into the term pool */
    uint64_t ffi;  /* BS_OP_UNARY, BS_OP_BINARY: an external call's name */
    struct {
      uint32_t at;    /* parameters, into the symbol run pool */
      uint32_t count; /* parameter count */
      bs_expr body;   /* the closure's own ops, once placed */
      bs_span src;    /* the encoded ops, while the body is still pending */
    } closure;
  } as;
} bs_op;

typedef struct bs_rule {
  bs_predicate head;
  /* A check's queries live in this pool too, and must not take part in the
   * fixpoint: a query is asked once, when the check is evaluated, and does
   * not add its head to the world. */
  uint8_t is_query;
  uint32_t body_at; /* into the predicate pool */
  uint32_t body_count;
  uint32_t expr_at; /* into the expression pool */
  uint32_t expr_count;
  bs_origin trust; /* which blocks this rule's premises may come from */
  uint32_t block;  /* the block that stated it */
} bs_rule;

#define BS_CHECK_KIND_ONE 0U
#define BS_CHECK_KIND_ALL 1U
#define BS_CHECK_KIND_REJECT 2U

typedef struct bs_check {
  uint32_t query_at; /* into the rule pool: one rule per query */
  uint32_t query_count;
  uint8_t kind;
  uint32_t block; /* the block that stated it, for reporting */
  /* How to render this check when it fails. A block's check is printed from
   * its own encoding, by the printer the `blocks` conformance tier already
   * exercises; the authorizer's is echoed back from the source the
   * application wrote, because that is the text its author will recognise. */
  bs_span src;
  uint8_t from_text;
} bs_check;

#define BS_POLICY_ALLOW 0U
#define BS_POLICY_DENY 1U

typedef struct bs_policy {
  uint32_t query_at;
  uint32_t query_count;
  uint8_t kind;
} bs_policy;

/* --------------------------------------------------------------------------
 * External calls
 *
 * The specification defines the opcode and says the meaning is
 * implementation-defined: an external call reaches a function the host
 * language provides. So the library supplies the mechanism and never a
 * function -- a built-in `extern::` would be this implementation inventing
 * semantics the specification declines to fix.
 *
 * `left` is the receiver. `right` is the argument, or NULL for a call
 * written with none. Return anything but BS_OK to fail the expression, which
 * is what `try_or` catches.
 *
 * Keep callback arguments only during a call. Returned or interned strings
 * must live through the last evaluation or diagnostic using them.
 *
 * This is the one indirect call in the library, and it is the boundary of two
 * guarantees: the measured worst-case stack covers library frames up to this
 * call, and the no-recursion proof cannot see through it. A callback that
 * re-enters the library is the host's responsibility, not something the tools
 * can rule out. `tools/check_invariants.py` pins this as the only indirect
 * call site, so a second one cannot appear unnoticed.
 * ----------------------------------------------------------------------- */
/* Forward-declared: the symbol table is described further down, and a
 * callback that interns a string it returns needs it here. */
struct bs_symtab;

typedef bs_status (*bs_extern_fn)(void *ctx, bs_term left, const bs_term *right,
                                  struct bs_symtab *syms, bs_term *out);

typedef struct bs_extern {
  uint64_t name; /* the call's name, interned in the world's symbol table */
  bs_extern_fn fn;
  void *ctx;
} bs_extern;

/* The first unsatisfied reservation, in bytes for the arena and slots for
 * pools. required is a lower bound for this operation, not a sizing promise. */
typedef enum bs_resource {
  BS_RESOURCE_NONE,
  BS_RESOURCE_ARENA,
  BS_RESOURCE_TERMS,
  BS_RESOURCE_OPS,
  BS_RESOURCE_EXPRS,
  BS_RESOURCE_PREDS,
  BS_RESOURCE_PARAMS,
  BS_RESOURCE_FACTS,
  BS_RESOURCE_RULES,
  BS_RESOURCE_CHECKS,
  BS_RESOURCE_POLICIES,
  BS_RESOURCE_SYMBOLS
} bs_resource;
typedef struct bs_pressure {
  bs_resource resource;
  size_t capacity;
  size_t required;
} bs_pressure;

/* bs_limits sets each pool capacity at initialization. A pool can report
 * BS_ERR_NOMEM even when the arena has room left. */
typedef struct bs_world {
  bs_term *terms;
  size_t term_count;
  size_t term_cap;

  bs_op *ops;
  size_t op_count;
  size_t op_cap;

  bs_expr *exprs;
  size_t expr_count;
  size_t expr_cap;

  bs_predicate *preds; /* rule bodies */
  size_t pred_count;
  size_t pred_cap;

  uint64_t *syms; /* closure parameter runs */
  size_t sym_count;
  size_t sym_cap;

  bs_fact *facts;
  size_t fact_count;
  size_t fact_cap;

  bs_rule *rules;
  size_t rule_count;
  size_t rule_cap;

  bs_check *checks;
  size_t check_count;
  size_t check_cap;

  bs_policy *policies;
  size_t policy_count;
  size_t policy_cap;

  const bs_tables *tables; /* symbols and public keys, borrowed */
  size_t steps;            /* remaining evaluation work units */
  /* External calls the host registered, borrowed. Empty by default: an
   * `extern::` in a token then fails the expression rather than resolving to
   * something this library made up. */
  const bs_extern *externs;
  size_t extern_count;
  size_t block_count;
  bs_pressure pressure;
} bs_world;

/* ---------------------------------------------------------------------------
 * Interning table
 *
 * Reading a token needs one symbol table; evaluating one needs a different
 * table. A third-party block numbers its symbols from its own array, because
 * whoever signed it never saw the rest of the token -- fine for printing,
 * wrong for evaluation, where two facts spelled the same way must be the same
 * fact whichever block stated them.
 *
 * So the engine interns: seeded with the token-wide symbols, so ordinary
 * blocks keep their indices unchanged, then extended with whatever the
 * third-party blocks and the authorizer introduce. Entries are borrowed
 * spans, never copies. */
typedef struct bs_symtab {
  bs_span *entries;
  size_t count;
  size_t cap;
  int exhausted;
} bs_symtab;

/* Reserve room for the seed plus `extra` new symbols. */
BS_API BS_MUST_USE bs_status bs_symtab_init(bs_symtab *t, bs_arena *a,
                                            const bs_symbols *seed,
                                            size_t extra);

/* Resolve an index to its text. Returns 0 for an index this table cannot
 * name. */
BS_API BS_MUST_USE int bs_symtab_get(const bs_symtab *t, uint64_t index,
                                     bs_span *out);

/* Find `text`, appending it if absent, and report its index. */
BS_API BS_MUST_USE bs_status bs_symtab_intern(bs_symtab *t, bs_span text,
                                              uint64_t *out);

/* Translate an index from a block's own numbering into this table's. Safe to
 * call for an ordinary block too, where it returns the index unchanged. */
BS_API BS_MUST_USE bs_status bs_symtab_translate(bs_symtab *t,
                                                 const bs_symbols *from,
                                                 uint64_t index, uint64_t *out);

/* Reserve every pool in one go.
 *
 * The capacities are the caller's to choose because only the caller knows
 * what it is willing to spend. A gateway with a 64 KB scratch buffer and a
 * batch job with a megabyte want different answers, and a library that picks
 * for them is wrong for one of them. */
typedef struct bs_limits {
  size_t max_terms;
  size_t max_ops;
  size_t max_exprs;
  size_t max_preds;
  size_t max_syms;
  size_t max_facts;
  size_t max_rules;
  size_t max_checks;
  size_t max_policies;
  size_t
      max_iterations; /* fixpoint rounds, per the specification's run limits */
  /* Work budget for joins, expressions, comparisons and regex matching.
   * Zero selects the default. This does not bound wall time or host code. */
  size_t max_steps;
} bs_limits;

/* Defaults sized for the tokens the specification's own suite contains, with
 * room to spare. A starting point, not a recommendation: measure with
 * bs_arena_peak() against your own traffic. */
BS_API BS_MUST_USE bs_limits bs_limits_default(void);

/* Smaller pools for constrained consumers. The caller still sets the byte,
 * block and arena limits. Size these against representative workloads. */
BS_API BS_MUST_USE bs_limits bs_limits_small(void);

/* Smaller per-request pools. The 32 KiB example also limits parser and regex
 * scratch space at build time. See docs/SAFETY.md for the tested settings. */
BS_API BS_MUST_USE bs_limits bs_limits_tiny(void);
/* Measured with BS_PARSE_SCRATCH=16, BS_RE_MAX_INSTS=48, BS_MAX_BINDINGS=16. */
BS_API BS_MUST_USE bs_limits bs_limits_micro(void);

/* Reserve fixed-capacity pools. Later steps still need arena space for
 * temporary work and diagnostics. The world borrows tab. */
BS_API BS_MUST_USE bs_status bs_world_init(bs_world *w, bs_arena *a,
                                           const bs_tables *tab,
                                           size_t block_count,
                                           const bs_limits *lim);

/* Load every fact a block states into the world, tagged with that block as
 * its origin.
 *
 * `from` is the symbol table the block's indices are numbered against: its
 * own for a third-party block, the token-wide one otherwise. Supplying the
 * wrong one does not fail, it renames every predicate in the block, so the
 * caller that knows the difference is the one that passes it. */
BS_API BS_MUST_USE bs_status bs_world_load_facts(bs_world *w, bs_symtab *syms,
                                                 const bs_symbols *from,
                                                 bs_span block,
                                                 size_t block_index);

/* Load every rule and check a block states.
 *
 * Scope annotations are resolved to block-id sets here rather than during
 * evaluation, so the fixpoint loop compares two bitmasks and nothing else.
 * The token and its tables are needed because a scope may name a public key,
 * which means "every block carrying an external signature by that key". */
BS_API BS_MUST_USE bs_status bs_world_load_logic(
    bs_world *w, bs_symtab *syms, const bs_symbols *from, const bs_token *t,
    const bs_tables *tab, bs_span block, size_t block_index);

/* ---------------------------------------------------------------------------
 * Expression evaluation
 * ------------------------------------------------------------------------ */

/* A variable's value for the duration of one evaluation, taken from the
 * predicates a rule matched. */
typedef struct bs_binding {
  uint64_t sym;
  bs_term value;
} bs_binding;

/* Evaluate one expression to a boolean.
 *
 * Failure modes are distinct on purpose: an overflow, a type error and a
 * malformed opcode stream are different outcomes, and the specification's own
 * conformance suite tells them apart. */
BS_API BS_MUST_USE bs_status bs_expr_evaluate(bs_world *w, bs_symtab *syms,
                                              bs_arena *a, bs_expr expr,
                                              const bs_binding *bindings,
                                              size_t binding_count, int *out);

/* ---------------------------------------------------------------------------
 * Evaluation
 * ------------------------------------------------------------------------ */

/* Register the external calls a token may reach. The array is borrowed and
 * must outlive the world. Names are interned with bs_symtab_intern, so
 * register after the symbol table exists and before evaluating. */
BS_API BS_MUST_USE bs_status bs_world_set_externs(bs_world *w,
                                                  const bs_extern *externs,
                                                  size_t count);

/* Parse borrowed Datalog source into a block or the authorizer (BS_MAX_BLOCKS).
 * Keep the source alive through evaluation and diagnostic rendering. Supply
 * token and tab to resolve public key scopes. */
BS_API BS_MUST_USE bs_status bs_world_parse(bs_world *w, bs_symtab *syms,
                                            bs_arena *a, bs_span source,
                                            size_t block, const bs_token *token,
                                            const bs_tables *tab);

/* --------------------------------------------------------------------------
 * Authorization
 * ----------------------------------------------------------------------- */

#define BS_VERDICT_ALLOW 0U
#define BS_VERDICT_DENY 1U
#define BS_VERDICT_NO_POLICY 2U

/* A check that did not hold, and enough to say which one. */
typedef struct bs_failed_check {
  uint32_t block; /* the block that stated it, or BS_MAX_BLOCKS: authorizer */
  uint32_t index; /* which check within that block */
  bs_span src;
  uint8_t from_text; /* whether `src` is source text or an encoded check */
} bs_failed_check;

typedef struct bs_verdict {
  uint8_t kind;    /* BS_VERDICT_* */
  uint32_t policy; /* which policy decided, when one did */
  uint8_t has_policy;
  size_t failed_count;
  const bs_failed_check *failed;
} bs_verdict;

/* Run the world to a fixpoint, evaluate every check, then every policy.
 *
 * A token is authorized when a policy allows it *and* no check failed. Those
 * are separate conditions and both are reported: a caller that only looks at
 * the policy will authorize a token whose checks all failed.
 *
 * The verdict's `failed` array is allocated from `a` and lives as long as the
 * arena does. Its source spans also borrow the token or policy text. */
BS_API BS_MUST_USE bs_status bs_authorize(bs_world *w, bs_symtab *syms,
                                          bs_arena *a, size_t max_iterations,
                                          bs_verdict *out);

/* Render a failed check as the text its author would recognise. */
BS_API BS_MUST_USE bs_status bs_failed_check_print(bs_writer *wr, bs_arena *a,
                                                   const bs_tables *tab,
                                                   const bs_failed_check *f);

/* Derive facts up to the iteration limit. Zero selects the default. */
BS_API BS_MUST_USE bs_status bs_world_run(bs_world *w, bs_symtab *syms,
                                          bs_arena *a, size_t max_iterations);

#define BS_ALLOW_ED25519 1U
#define BS_ALLOW_P256 2U
#define BS_ALLOW_P384 4U

/* Inputs and callback contexts are borrowed for one synchronous call.
 * The application supplies trusted Datalog and the root key. Never substitute
 * token contents for these. The first function with a given name wins.
 * Keep callback-provided strings alive until bs_verify_and_authorize returns.
 * An empty revocation list skips revocation checks.
 */
typedef struct bs_function {
  bs_span name;
  bs_extern_fn fn;
  void *ctx;
} bs_function;

/* Typed authorizer facts. Names, arrays and byte ranges are borrowed through
 * the call. Strings are interned as data, never interpreted as Datalog. */
typedef struct bs_value {
  uint8_t kind; /* BS_T_STRING, BYTES, DATE, INTEGER, BOOL or NULL */
  union {
    bs_span data; /* string or binary */
    int64_t integer;
    uint64_t date;
    int boolean; /* 0 or 1 */
  } as;
} bs_value;
typedef struct bs_context_fact {
  bs_span name;
  const bs_value *values;
  size_t count;
} bs_context_fact;

typedef struct bs_request {
  unsigned int algorithms; /* BS_ALLOW_* mask. Zero disables every scheme. */
  unsigned int
      external_algorithms; /* additional restriction for third parties */
  size_t max_token_bytes;
  size_t max_blocks; /* includes the authority */
  bs_span token;     /* binary */
  bs_public_key root;
  bs_span authorizer;
  bs_limits limits;
  const bs_span *revoked;
  size_t revoked_count;
  const bs_function *functions;
  size_t function_count;
  const bs_context_fact *context;
  size_t context_count;
} bs_request;

/* Owned primary identifier. Verifies the entire chain and proof using request
 * root, token, algorithm and size limits. Does not authorize or check
 * revocation. The output must be disjoint from scratch and inputs. It is zero
 * on failure. */
typedef struct bs_revocation_id {
  uint8_t bytes[BS_EC_MAX_DER];
  size_t length;
} bs_revocation_id;
BS_API BS_MUST_USE bs_status bs_verified_revocation_id(const bs_request *r,
                                                       size_t block,
                                                       void *storage,
                                                       size_t capacity,
                                                       bs_revocation_id *out);

typedef enum bs_decision_kind {
  BS_DECISION_ERROR = 0,
  BS_DECISION_DENY,
  BS_DECISION_NO_POLICY,
  BS_DECISION_REVOKED,
  BS_DECISION_ALLOW
} bs_decision_kind;

typedef struct bs_decision {
  bs_status status;
  bs_decision_kind kind;
  size_t arena_peak; /* successful reservations excluding initial alignment */
  size_t failed_count;
  uint32_t policy;
  uint8_t has_policy;
} bs_decision;

BS_API BS_MUST_USE bs_request bs_request_default(void);

typedef enum bs_stage {
  BS_STAGE_INPUT,
  BS_STAGE_PARSE,
  BS_STAGE_VERIFY,
  BS_STAGE_REVOCATION,
  BS_STAGE_TABLES,
  BS_STAGE_POOLS,
  BS_STAGE_FACTS,
  BS_STAGE_LOGIC,
  BS_STAGE_CONTEXT,
  BS_STAGE_POLICY,
  BS_STAGE_EVALUATE,
  BS_STAGE_COMPLETE
} bs_stage;

typedef struct bs_diagnostics {
  bs_stage stage;
  size_t arena_capacity; /* usable bytes after alignment */
  bs_pressure pressure;  /* set only for a known allocation failure */
  size_t block;          /* zero-based, valid when has_block is set */
  int has_block;
} bs_diagnostics;

/* Check both fields. The zero initializer and every error refuse access. */
BS_API BS_MUST_USE int bs_decision_allows(bs_decision decision);
/* The first unmet reservation only, in bytes for arena or slots for pools.
 * Zero means no measured shortfall. No arena pointers are retained. */
BS_API BS_MUST_USE size_t bs_pressure_shortfall(bs_pressure pressure);
BS_API BS_MUST_USE const char *bs_strstage(bs_stage value);
BS_API BS_MUST_USE const char *bs_strresource(bs_resource value);

/* Optional diagnostics are overwritten on every call. Keep the output
 * separate from all request data, the arena and callbacks. */
BS_API BS_MUST_USE bs_decision
bs_verify_and_authorize_ex(const bs_request *r, void *storage, size_t capacity,
                           bs_diagnostics *diagnostics);

/* Use separate writable storage. Callbacks must not retain arena views.
 * Grant only on BS_OK and BS_DECISION_ALLOW. Other results also own their
 * diagnostics by value. Read policy only if has_policy is set. */
BS_API BS_MUST_USE bs_decision bs_verify_and_authorize(const bs_request *r,
                                                       void *storage,
                                                       size_t capacity);

#ifdef BISCUIT_ATTENUATION
/* The trusted signer consumes its arguments synchronously. Sign the exact
 * concatenation with Ed25519, erase private copies, never retain pointers.
 * The example provider uses libsodium. No issuer key is passed here. */
typedef bs_status (*bs_sign_fn)(bs_span seed, const bs_span *parts,
                                size_t count, uint8_t signature[64]);
typedef struct bs_delegation {
  bs_status status;
  size_t length; /* zero unless successful */
} bs_delegation;

/* Append check if operation("read") and seal. Only the application may supply
 * operation facts. Reauthorize the result. Parent and fresh 32-byte random
 * seed are secret. The caller owns and erases both. Use disjoint buffers.
 * Ed25519 first-party chains only, no root id, one to seven input blocks.
 * Revocations are an array of 64-byte identifiers. */
BS_API BS_MUST_USE bs_delegation
bs_seal_for_read(bs_span parent, bs_span root, const bs_revocation_id *revoked,
                 size_t count, bs_span fresh, bs_sign_fn sign, void *storage,
                 size_t capacity, void *out, size_t out_capacity);
#endif

/* ===========================================================================
 * 30_impl_open.inc
 * ======================================================================== */

#ifdef BISCUIT_IMPLEMENTATION

/* The entire libc surface of this library. Invariant 5.
 *
 * memcpy, memcmp and memset only: no stdio, no locale-sensitive string
 * handling, no allocation, no floating point. This is what makes the header
 * usable in a kernel module, a WASM sandbox or a bare-metal firmware without
 * a shim.
 *
 * The str* family is absent by construction, not by discipline: string
 * lengths come from sizeof at compile time, because a hand-written scan for
 * the terminator is recognised by the optimiser and rewritten into a call to
 * strlen. tools/check_invariants.py reads the undefined symbols off the
 * compiled object, which is the only place that shows. */
#include <string.h>

/* ===========================================================================
 * 40_util.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Checked size arithmetic
 *
 * Every length computed from input goes through these. A silent wrap here is
 * how a bounds check becomes a no-op, so there is no unchecked `a + b` on a
 * size derived from bytes we did not write ourselves.
 * ------------------------------------------------------------------------ */

/* Gated on the compilers that actually have these builtins rather than on
 * __GNUC__ alone: clang reports __GNUC__ as 4 regardless of its own version,
 * so a bare "__GNUC__ >= 5" would silently drop every clang build onto the
 * portable path.
 *
 * __has_builtin would be the elegant test and is not used: not every
 * preprocessor that reads this header can evaluate it -- cppcheck's cannot --
 * and a version test is just as correct here. Clang has had both builtins
 * since 3.4, GCC since 5.
 *
 * Defining BS_NO_OVERFLOW_BUILTINS selects the portable path. CI builds the
 * whole test suite that way as well, so the fallback cannot rot unnoticed. */
#ifndef BS_NO_OVERFLOW_BUILTINS
#if defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 5)
#define BS_HAS_OVERFLOW_BUILTINS 1
#endif
#endif

/* All three return 1 on success, 0 on overflow, and leave *out untouched on
 * failure so a caller that ignores the result cannot read a wrapped value. */

static int bs_size_add(size_t a, size_t b, size_t *out) {
#ifdef BS_HAS_OVERFLOW_BUILTINS
  size_t r;
  if (__builtin_add_overflow(a, b, &r)) {
    return 0;
  }
  *out = r;
  return 1;
#else
  if (b > SIZE_MAX - a) {
    return 0;
  }
  *out = a + b;
  return 1;
#endif
}

static int bs_size_mul(size_t a, size_t b, size_t *out) {
#ifdef BS_HAS_OVERFLOW_BUILTINS
  size_t r;
  if (__builtin_mul_overflow(a, b, &r)) {
    return 0;
  }
  *out = r;
  return 1;
#else
  if (a != 0 && b > SIZE_MAX / a) {
    return 0;
  }
  *out = a * b;
  return 1;
#endif
}

/* align must be a power of two; callers validate that before calling. */
static int bs_size_align_up(size_t v, size_t align, size_t *out) {
  size_t rem = v & (align - 1U);
  return bs_size_add(v, (rem == 0U) ? 0U : align - rem, out);
}

static int bs_is_pow2(size_t v) {
  return v != 0U && (v & (v - 1U)) == 0U;
}

/* ---------------------------------------------------------------------------
 * Status codes
 * ------------------------------------------------------------------------ */

BS_API const char *bs_strstatus(bs_status st) {
  /* Indexed rather than switched: a switch over an enum whose value came from
   * memory has a default case that is easy to get wrong, and -Wswitch-enum
   * would demand a case for the sentinel. A table has one bounds check. */
  static const char *const names[BS_STATUS_COUNT] = {
      "ok",
      "invalid argument",
      "insufficient storage",
      "malformed input",
      "nesting too deep",
      "arithmetic overflow",
      "configured limit reached",
      "type error",
      "shadowed variable",
      "unsupported by this build",
      "signature verification failed",
      "rule head variable not bound by its body",
      "algorithm disabled by policy",
      "cryptographic provider failed",
  };
  if ((unsigned int)st >= (unsigned int)BS_STATUS_COUNT) {
    return "unknown status";
  }
  return names[st];
}

/* ---------------------------------------------------------------------------
 * Byte ranges
 * ------------------------------------------------------------------------ */

BS_API bs_span bs_span_make(const void *p, size_t n) {
  bs_span s;
  s.p = (const uint8_t *)p;
  /* A null pointer with a nonzero length is a caller bug we normalise rather
   * than propagate: every accessor below would otherwise have to re-check. */
  s.n = (p == NULL) ? 0U : n;
  return s;
}

BS_API int bs_span_at(bs_span s, size_t i, uint8_t *out) {
  if (out == NULL || i >= s.n) {
    return 0;
  }
  *out = s.p[i];
  return 1;
}

BS_API int bs_span_slice(bs_span s, size_t off, size_t len, bs_span *out) {
  size_t end;
  if (out == NULL) {
    return 0;
  }
  if (!bs_size_add(off, len, &end) || end > s.n) {
    return 0;
  }
  /* Avoid arithmetic on a null pointer for empty ranges. */
  if (len == 0U) {
    out->p = NULL;
    out->n = 0U;
    return 1;
  }
  /* Past here the slice is non-empty, so s.n is non-zero, so s.p is non-null
   * by the invariant bs_span_make establishes. Restating it costs one compare
   * and turns an invariant the static analyser cannot derive across a struct
   * into one it can see. */
  if (s.p == NULL) {
    return 0;
  }
  out->p = s.p + off;
  out->n = len;
  return 1;
}

BS_API int bs_span_eq(bs_span a, bs_span b) {
  if (a.n != b.n) {
    return 0;
  }
  if (a.n == 0U) {
    return 1;
  }
  return memcmp(a.p, b.p, a.n) == 0;
}

/* ---------------------------------------------------------------------------
 * Cursor
 * ------------------------------------------------------------------------ */

BS_API bs_cursor bs_cursor_make(bs_span s) {
  bs_cursor c;
  c.s = s;
  c.off = 0U;
  return c;
}

BS_API size_t bs_cursor_left(const bs_cursor *c) {
  /* c->off is an invariant of the cursor, never assigned past c->s.n, so the
   * subtraction cannot wrap. The guard documents that and survives a future
   * edit that breaks the invariant. */
  if (c == NULL) {
    return 0U;
  }
  /* The cursor never advances past its span; every take_* checks first. The
   * assert states that belief so the fuzzer can falsify it, while the guard
   * below keeps a release build correct if it is ever wrong. */
  BS_ASSERT(c->off <= c->s.n);
  if (c->off > c->s.n) {
    return 0U;
  }
  return c->s.n - c->off;
}

BS_API int bs_cursor_done(const bs_cursor *c) {
  return bs_cursor_left(c) == 0U;
}

BS_API int bs_take_u8(bs_cursor *c, uint8_t *out) {
  if (c == NULL || out == NULL || bs_cursor_left(c) < 1U) {
    return 0;
  }
  *out = c->s.p[c->off];
  c->off += 1U;
  return 1;
}

BS_API int bs_take_bytes(bs_cursor *c, size_t n, bs_span *out) {
  bs_span sub;
  if (c == NULL || out == NULL || bs_cursor_left(c) < n) {
    return 0;
  }
  if (!bs_span_slice(c->s, c->off, n, &sub)) {
    return 0;
  }
  c->off += n; /* bounded by the bs_cursor_left check above */
  BS_ASSERT(c->off <= c->s.n);
  *out = sub;
  return 1;
}

/* ---------------------------------------------------------------------------
 * Arena
 * ------------------------------------------------------------------------ */

BS_API bs_status bs_arena_init(bs_arena *a, void *buf, size_t cap) {
  uint8_t *base = (uint8_t *)buf;

  if (a == NULL) {
    return BS_ERR_ARGUMENT;
  }
  if (buf == NULL && cap != 0U) {
    return BS_ERR_ARGUMENT;
  }

  /* bs_arena_alloc aligns the *offset*, so every pointer it returns inherits
   * whatever misalignment the base has. A caller carving an arena out of a
   * larger buffer -- bs_arena_init(&a, scratch + used, n) -- would otherwise
   * get struct pointers that are undefined to dereference under C99 and a
   * bus fault on ARMv7-M, SPARC or RISC-V without misaligned access.
   *
   * The leading pad is absorbed here rather than rejected: refusing the
   * buffer would push this arithmetic onto every caller, which is exactly
   * where it gets forgotten. */
#ifdef UINTPTR_MAX
  if (base != NULL) {
    size_t misalign =
        (size_t)((uintptr_t)base & (uintptr_t)(BS_ALIGN_MAX - 1U));
    size_t pad = (misalign == 0U) ? 0U : (size_t)(BS_ALIGN_MAX - misalign);
    if (pad >= cap) {
      /* Nothing usable survives the padding. An arena that fails every
       * allocation is the honest outcome, not a short one. */
      base = NULL;
      cap = 0U;
    } else {
      base += pad;
      cap -= pad;
    }
  }
#else
  /* No uintptr_t: the alignment of the base cannot be inspected portably, so
   * the caller must supply a suitably aligned buffer. Documented in the API. */
#endif

  a->base = base;
  a->cap = (base == NULL) ? 0U : cap;
  a->off = 0U;
  a->peak = 0U;
  a->failed = 0;
  a->failed_end = 0U;
  return BS_OK;
}

BS_API void *bs_arena_alloc(bs_arena *a, size_t size, size_t align) {
  size_t start;
  size_t end = SIZE_MAX;

  if (a == NULL || a->failed) {
    return NULL;
  }
  if (!bs_is_pow2(align) || align > BS_ALIGN_MAX) {
    a->failed = 1;
    a->failed_end = SIZE_MAX;
    return NULL;
  }
  /* A zero-size request still yields a distinct address, so two live objects
   * never compare equal by accident. */
  if (size == 0U) {
    size = 1U;
  }
  /* `start > end` cannot happen once bs_size_add has reported no overflow and
   * size is at least 1. It is checked anyway: the overflow builtin is opaque
   * to the static analyser, which therefore cannot relate `end` back to
   * `start`, and without that relation it must assume the returned pointer
   * may lie outside the buffer. Stating the invariant costs one comparison
   * and buys a clean bounds proof. */
  if (!bs_size_align_up(a->off, align, &start) ||
      !bs_size_add(start, size, &end) || start > end || end > a->cap) {
    a->failed = 1;
    a->failed_end = end;
    return NULL;
  }

  BS_ASSERT(start <= end);
  BS_ASSERT(end <= a->cap);
  a->off = end;
  if (end > a->peak) {
    a->peak = end;
  }
  return a->base + start;
}

BS_API void *bs_arena_array(bs_arena *a, size_t n, size_t size, size_t align) {
  size_t total;
  void *p;
  if (!bs_size_mul(n, size, &total)) {
    if (a != NULL && !a->failed) {
      a->failed = 1;
      a->failed_end = SIZE_MAX;
    }
    return NULL;
  }
  p = bs_arena_alloc(a, total, align);
  if (p != NULL) {
    memset(p, 0, total == 0U ? 1U : total);
  }
  return p;
}

/* Rewind only after all views allocated since the mark are dead. */
static size_t bs_arena_mark(const bs_arena *a) {
  return (a == NULL) ? 0U : a->off;
}

static void bs_arena_rewind(bs_arena *a, size_t mark) {
  if (a == NULL || mark > a->off) {
    return;
  }
  a->off = mark;
}

BS_API void bs_arena_reset(bs_arena *a) {
  if (a == NULL) {
    return;
  }
  a->off = 0U;
  a->failed = 0;
  a->failed_end = 0U;
  /* peak is deliberately kept: it is what tells a caller how big the buffer
   * had to be across the whole workload, not just the current pass. */
}

BS_API size_t bs_arena_used(const bs_arena *a) {
  return (a == NULL) ? 0U : a->off;
}

BS_API size_t bs_arena_peak(const bs_arena *a) {
  return (a == NULL) ? 0U : a->peak;
}

BS_API int bs_arena_failed(const bs_arena *a) {
  return (a == NULL) ? 1 : a->failed;
}

/* ===========================================================================
 * 45_ed25519.inc
 * ======================================================================== */

#ifdef BS_BUNDLED_CRYPTO

/* ---------------------------------------------------------------------------
 * Ed25519 signature verification
 *
 * VENDORED CODE. The curve and hash arithmetic below is extracted from
 * TweetNaCl, which is public domain:
 *
 *   upstream:  https://tweetnacl.cr.yp.to/20140427/tweetnacl.c
 *   sha256:    02e65bc3013ff2168983365e55906bc783c4c7e0a60d8100f17bb303a17175c4
 *
 * The default build uses TweetNaCl curve arithmetic. All bundled builds
 * share SHA-512 compression and the final byte comparison. Compact ref10
 * builds also use TweetNaCl to derive the public key for an open proof.
 * Only the required functions are compiled for each profile.
 *
 * The symbols have a bs_na_ prefix and internal linkage. Signed carries
 * use multiplication in place of left shifts. The streaming adapter is
 * in 46_verify.inc. The code below retains upstream formatting.
 * ------------------------------------------------------------------------ */

/* clang-format off */
/* NOLINTBEGIN */
/* cppcheck-suppress-begin [variableScope,constParameterPointer,constVariablePointer,unreadVariable,shadowVariable,knownConditionTrueFalse,cstyleCast,invalidPointerCast,nullPointerRedundantCheck] */

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wcast-qual"
#pragma GCC diagnostic ignored "-Wsign-compare"
#endif
#if defined(__clang__)
#pragma clang diagnostic ignored "-Wimplicit-int-conversion"
#pragma clang diagnostic ignored "-Wshorten-64-to-32"
#endif

#define BS_NA_FOR(i,n) for (i = 0;i < n;++i)

typedef unsigned char bs_na_u8;
typedef unsigned long bs_na_u32;
typedef unsigned long long bs_na_u64;
#ifndef BS_REF10_FULL
typedef long long bs_na_i64;
typedef bs_na_i64 bs_na_gf[16];

static const bs_na_gf
  bs_na_gf0,
  bs_na_gf1 = {1},
#ifndef BISCUIT_REF10
  bs_na_D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203},
#endif
  bs_na_D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406},
  bs_na_X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169},
  bs_na_Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
#ifndef BISCUIT_REF10
static const bs_na_gf bs_na_I = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};
#endif
#endif

static bs_na_u64 bs_na_dl64(const bs_na_u8 *x)
{
  bs_na_u64 i,u=0;
  BS_NA_FOR(i,8) u=(u<<8)|x[i];
  return u;
}


static void bs_na_ts64(bs_na_u8 *x,bs_na_u64 u)
{
  int i;
  for (i = 7;i >= 0;--i) { x[i] = u; u >>= 8; }
}


static int bs_na_vn(const bs_na_u8 *x,const bs_na_u8 *y,int n)
{
  bs_na_u32 i,d = 0;
  BS_NA_FOR(i,n) d |= x[i]^y[i];
  return (1 & ((d - 1) >> 8)) - 1;
}


static int bs_na_crypto_verify_32(const bs_na_u8 *x,const bs_na_u8 *y)
{
  return bs_na_vn(x,y,32);
}


#ifndef BS_REF10_FULL
static void bs_na_set25519(bs_na_gf r, const bs_na_gf a)
{
  int i;
  BS_NA_FOR(i,16) r[i]=a[i];
}

static void bs_na_car25519(bs_na_gf o)
{
  int i;
  bs_na_i64 c;
  BS_NA_FOR(i,16) {
    o[i]+=(1LL<<16);
    c=o[i]>>16;
    o[(i+1)*(i<15)]+=c-1+37*(c-1)*(i==15);
    o[i]-=c*65536LL;
  }
}

static void bs_na_sel25519(bs_na_gf p,bs_na_gf q,int b)
{
  bs_na_i64 t,i,c=~(b-1);
  BS_NA_FOR(i,16) {
    t= c&(p[i]^q[i]);
    p[i]^=t;
    q[i]^=t;
  }
}

static void bs_na_pack25519(bs_na_u8 *o,const bs_na_gf n)
{
  int i,j,b;
  bs_na_gf m,t;
  BS_NA_FOR(i,16) t[i]=n[i];
  bs_na_car25519(t);
  bs_na_car25519(t);
  bs_na_car25519(t);
  BS_NA_FOR(j,2) {
    m[0]=t[0]-0xffed;
    for(i=1;i<15;i++) {
      m[i]=t[i]-0xffff-((m[i-1]>>16)&1);
      m[i-1]&=0xffff;
    }
    m[15]=t[15]-0x7fff-((m[14]>>16)&1);
    b=(m[15]>>16)&1;
    m[14]&=0xffff;
    bs_na_sel25519(t,m,1-b);
  }
  BS_NA_FOR(i,16) {
    o[2*i]=t[i]&0xff;
    o[2*i+1]=t[i]>>8;
  }
}

#ifndef BISCUIT_REF10
static int bs_na_neq25519(const bs_na_gf a, const bs_na_gf b)
{
  bs_na_u8 c[32],d[32];
  bs_na_pack25519(c,a);
  bs_na_pack25519(d,b);
  return bs_na_crypto_verify_32(c,d);
}
#endif

static bs_na_u8 bs_na_par25519(const bs_na_gf a)
{
  bs_na_u8 d[32];
  bs_na_pack25519(d,a);
  return d[0]&1;
}

#ifndef BISCUIT_REF10
static void bs_na_unpack25519(bs_na_gf o, const bs_na_u8 *n)
{
  int i;
  BS_NA_FOR(i,16) o[i]=n[2*i]+((bs_na_i64)n[2*i+1]<<8);
  o[15]&=0x7fff;
}
#endif

static void bs_na_A(bs_na_gf o,const bs_na_gf a,const bs_na_gf b)
{
  int i;
  BS_NA_FOR(i,16) o[i]=a[i]+b[i];
}

static void bs_na_Z(bs_na_gf o,const bs_na_gf a,const bs_na_gf b)
{
  int i;
  BS_NA_FOR(i,16) o[i]=a[i]-b[i];
}

static void bs_na_M(bs_na_gf o,const bs_na_gf a,const bs_na_gf b)
{
  bs_na_i64 i,j,t[31];
  BS_NA_FOR(i,31) t[i]=0;
  BS_NA_FOR(i,16) BS_NA_FOR(j,16) t[i+j]+=a[i]*b[j];
  BS_NA_FOR(i,15) t[i]+=38*t[i+16];
  BS_NA_FOR(i,16) o[i]=t[i];
  bs_na_car25519(o);
  bs_na_car25519(o);
}

static void bs_na_S(bs_na_gf o,const bs_na_gf a)
{
  bs_na_M(o,a,a);
}

static void bs_na_inv25519(bs_na_gf o,const bs_na_gf i)
{
  bs_na_gf c;
  int a;
  BS_NA_FOR(a,16) c[a]=i[a];
  for(a=253;a>=0;a--) {
    bs_na_S(c,c);
    if(a!=2&&a!=4) bs_na_M(c,c,i);
  }
  BS_NA_FOR(a,16) o[a]=c[a];
}

#ifndef BISCUIT_REF10
static void bs_na_pow2523(bs_na_gf o,const bs_na_gf i)
{
  bs_na_gf c;
  int a;
  BS_NA_FOR(a,16) c[a]=i[a];
  for(a=250;a>=0;a--) {
    bs_na_S(c,c);
    if(a!=1) bs_na_M(c,c,i);
  }
  BS_NA_FOR(a,16) o[a]=c[a];
}
#endif
#endif

static bs_na_u64 bs_na_R(bs_na_u64 x,int c) { return (x >> c) | (x << (64 - c)); }
static bs_na_u64 bs_na_Ch(bs_na_u64 x,bs_na_u64 y,bs_na_u64 z) { return (x & y) ^ (~x & z); }
static bs_na_u64 bs_na_Maj(bs_na_u64 x,bs_na_u64 y,bs_na_u64 z) { return (x & y) ^ (x & z) ^ (y & z); }
static bs_na_u64 bs_na_Sigma0(bs_na_u64 x) { return bs_na_R(x,28) ^ bs_na_R(x,34) ^ bs_na_R(x,39); }
static bs_na_u64 bs_na_Sigma1(bs_na_u64 x) { return bs_na_R(x,14) ^ bs_na_R(x,18) ^ bs_na_R(x,41); }
static bs_na_u64 bs_na_sigma0(bs_na_u64 x) { return bs_na_R(x, 1) ^ bs_na_R(x, 8) ^ (x >> 7); }
static bs_na_u64 bs_na_sigma1(bs_na_u64 x) { return bs_na_R(x,19) ^ bs_na_R(x,61) ^ (x >> 6); }

static const bs_na_u64 bs_na_K[80] = 
{
  0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
  0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
  0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
  0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
  0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
  0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
  0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
  0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
  0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
  0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
  0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
  0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
  0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
  0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
  0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
  0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
  0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
  0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
  0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
  0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};


static int bs_na_crypto_hashblocks(bs_na_u8 *x,const bs_na_u8 *m,bs_na_u64 n)
{
  bs_na_u64 z[8],b[8],a[8],w[16],t;
  int i,j;

  BS_NA_FOR(i,8) z[i] = a[i] = bs_na_dl64(x + 8 * i);

  while (n >= 128) {
    BS_NA_FOR(i,16) w[i] = bs_na_dl64(m + 8 * i);

    BS_NA_FOR(i,80) {
      BS_NA_FOR(j,8) b[j] = a[j];
      t = a[7] + bs_na_Sigma1(a[4]) + bs_na_Ch(a[4],a[5],a[6]) + bs_na_K[i] + w[i%16];
      b[7] = t + bs_na_Sigma0(a[0]) + bs_na_Maj(a[0],a[1],a[2]);
      b[3] += t;
      BS_NA_FOR(j,8) a[(j+1)%8] = b[j];
      if (i%16 == 15)
	BS_NA_FOR(j,16)
	  w[j] += w[(j+9)%16] + bs_na_sigma0(w[(j+1)%16]) + bs_na_sigma1(w[(j+14)%16]);
    }

    BS_NA_FOR(i,8) { a[i] += z[i]; z[i] = a[i]; }

    m += 128;
    n -= 128;
  }

  BS_NA_FOR(i,8) bs_na_ts64(x+8*i,z[i]);

  return n;
}


static const bs_na_u8 bs_na_iv[64] = {
  0x6a,0x09,0xe6,0x67,0xf3,0xbc,0xc9,0x08,
  0xbb,0x67,0xae,0x85,0x84,0xca,0xa7,0x3b,
  0x3c,0x6e,0xf3,0x72,0xfe,0x94,0xf8,0x2b,
  0xa5,0x4f,0xf5,0x3a,0x5f,0x1d,0x36,0xf1,
  0x51,0x0e,0x52,0x7f,0xad,0xe6,0x82,0xd1,
  0x9b,0x05,0x68,0x8c,0x2b,0x3e,0x6c,0x1f,
  0x1f,0x83,0xd9,0xab,0xfb,0x41,0xbd,0x6b,
  0x5b,0xe0,0xcd,0x19,0x13,0x7e,0x21,0x79
} ;


#ifndef BS_REF10_FULL
static void bs_na_add(bs_na_gf p[4],bs_na_gf q[4])
{
  bs_na_gf a,b,c,d,t,e,f,g,h;
  
  bs_na_Z(a, p[1], p[0]);
  bs_na_Z(t, q[1], q[0]);
  bs_na_M(a, a, t);
  bs_na_A(b, p[0], p[1]);
  bs_na_A(t, q[0], q[1]);
  bs_na_M(b, b, t);
  bs_na_M(c, p[3], q[3]);
  bs_na_M(c, c, bs_na_D2);
  bs_na_M(d, p[2], q[2]);
  bs_na_A(d, d, d);
  bs_na_Z(e, b, a);
  bs_na_Z(f, d, c);
  bs_na_A(g, d, c);
  bs_na_A(h, b, a);

  bs_na_M(p[0], e, f);
  bs_na_M(p[1], h, g);
  bs_na_M(p[2], g, f);
  bs_na_M(p[3], e, h);
}

static void bs_na_cswap(bs_na_gf p[4],bs_na_gf q[4],bs_na_u8 b)
{
  int i;
  BS_NA_FOR(i,4)
    bs_na_sel25519(p[i],q[i],b);
}

static void bs_na_pack(bs_na_u8 *r,bs_na_gf p[4])
{
  bs_na_gf tx, ty, zi;
  bs_na_inv25519(zi, p[2]); 
  bs_na_M(tx, p[0], zi);
  bs_na_M(ty, p[1], zi);
  bs_na_pack25519(r, ty);
  r[31] ^= bs_na_par25519(tx) << 7;
}

static void bs_na_scalarmult(bs_na_gf p[4],bs_na_gf q[4],const bs_na_u8 *s)
{
  int i;
  bs_na_set25519(p[0],bs_na_gf0);
  bs_na_set25519(p[1],bs_na_gf1);
  bs_na_set25519(p[2],bs_na_gf1);
  bs_na_set25519(p[3],bs_na_gf0);
  for (i = 255;i >= 0;--i) {
    bs_na_u8 b = (s[i/8]>>(i&7))&1;
    bs_na_cswap(p,q,b);
    bs_na_add(q,p);
    bs_na_add(p,p);
    bs_na_cswap(p,q,b);
  }
}

static void bs_na_scalarbase(bs_na_gf p[4],const bs_na_u8 *s)
{
  bs_na_gf q[4];
  bs_na_set25519(q[0],bs_na_X);
  bs_na_set25519(q[1],bs_na_Y);
  bs_na_set25519(q[2],bs_na_gf1);
  bs_na_M(q[3],bs_na_X,bs_na_Y);
  bs_na_scalarmult(p,q,s);
}
#endif

#ifndef BISCUIT_REF10
static const bs_na_u64 bs_na_L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};

static void bs_na_modL(bs_na_u8 *r,bs_na_i64 x[64])
{
  bs_na_i64 carry,i,j;
  for (i = 63;i >= 32;--i) {
    carry = 0;
    for (j = i - 32;j < i - 12;++j) {
      x[j] += carry - 16 * x[i] * bs_na_L[j - (i - 32)];
      carry = (x[j] + 128) >> 8;
      x[j] -= carry * 256LL;
    }
    x[j] += carry;
    x[i] = 0;
  }
  carry = 0;
  BS_NA_FOR(j,32) {
    x[j] += carry - (x[31] >> 4) * bs_na_L[j];
    carry = x[j] >> 8;
    x[j] &= 255;
  }
  BS_NA_FOR(j,32) x[j] -= carry * bs_na_L[j];
  BS_NA_FOR(i,32) {
    x[i+1] += x[i] >> 8;
    r[i] = x[i] & 255;
  }
}

static void bs_na_reduce(bs_na_u8 *r)
{
  bs_na_i64 x[64],i;
  BS_NA_FOR(i,64) x[i] = (bs_na_u64) r[i];
  BS_NA_FOR(i,64) r[i] = 0;
  bs_na_modL(r,x);
}


static int bs_na_unpackneg(bs_na_gf r[4],const bs_na_u8 p[32])
{
  bs_na_gf t, chk, num, den, den2, den4, den6;
  bs_na_set25519(r[2],bs_na_gf1);
  bs_na_unpack25519(r[1],p);
  bs_na_S(num,r[1]);
  bs_na_M(den,num,bs_na_D);
  bs_na_Z(num,num,r[2]);
  bs_na_A(den,r[2],den);

  bs_na_S(den2,den);
  bs_na_S(den4,den2);
  bs_na_M(den6,den4,den2);
  bs_na_M(t,den6,num);
  bs_na_M(t,t,den);

  bs_na_pow2523(t,t);
  bs_na_M(t,t,num);
  bs_na_M(t,t,den);
  bs_na_M(t,t,den);
  bs_na_M(r[0],t,den);

  bs_na_S(chk,r[0]);
  bs_na_M(chk,chk,den);
  if (bs_na_neq25519(chk, num)) bs_na_M(r[0],r[0],bs_na_I);

  bs_na_S(chk,r[0]);
  bs_na_M(chk,chk,den);
  if (bs_na_neq25519(chk, num)) return -1;

  if (bs_na_par25519(r[0]) == (p[31]>>7)) bs_na_Z(r[0],bs_na_gf0,r[0]);

  bs_na_M(r[3],r[0],r[1]);
  return 0;
}
#endif

#undef BS_NA_FOR

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* cppcheck-suppress-end [variableScope,constParameterPointer,constVariablePointer,unreadVariable,shadowVariable,knownConditionTrueFalse,cstyleCast,invalidPointerCast,nullPointerRedundantCheck] */
/* NOLINTEND */
/* clang-format on */

#endif /* BS_BUNDLED_CRYPTO */

/* ===========================================================================
 * 45_ref10.inc
 * ======================================================================== */

/* Generated by tools/import_ref10.py from libsodium 1.0.22.
 * SHA-256 adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349
 * Portable C functions and tables. See SECURITY.md for adaptations. */
/*
 * ISC License
 *
 * Copyright (c) 2013-2026
 * Frank Denis <j at pureftpd dot org>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
#ifdef BISCUIT_REF10
/* clang-format off */
/* NOLINTBEGIN */
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif

#ifdef BS_REF10_WIDE
typedef __uint128_t bs_r10_uint128_t;
typedef uint64_t bs_r10_fe25519[5];
static const bs_r10_fe25519 bs_r10_d = {
    929955233495203, 466365720129213, 1662059464998953, 2033849074728123, 1442794654840575
};
static const bs_r10_fe25519 bs_r10_d2 = {
    1859910466990425, 932731440258426, 1072319116312658, 1815898335770999, 633789495995903
};
static const bs_r10_fe25519 bs_r10_sqrtm1 = {
    1718705420411056, 234908883556509, 2233514472574048, 2117202627021982, 765476049583133
};
#else
typedef int32_t bs_r10_fe25519[10];
static const bs_r10_fe25519 bs_r10_d = {
    -10913610, 13857413, -15372611, 6949391,   114729, -8787816, -6275908, -3247719, -18696448, -12055116
};
static const bs_r10_fe25519 bs_r10_d2 = {
    -21827239, -5839606,  -30745221, 13898782, 229458, 15978800, -12551817, -6495438, 29715968, 9444199 };
static const bs_r10_fe25519 bs_r10_sqrtm1 = {
    -32595792, -7943725,  9377950,  3500415, 12389472, -272473, -25146209, -2005654, 326686, 11406482
};
#endif

typedef struct {
    bs_r10_fe25519 bs_r10_X;
    bs_r10_fe25519 bs_r10_Y;
    bs_r10_fe25519 bs_r10_Z;
} bs_r10_ge25519_p2;

typedef struct {
    bs_r10_fe25519 bs_r10_X;
    bs_r10_fe25519 bs_r10_Y;
    bs_r10_fe25519 bs_r10_Z;
    bs_r10_fe25519 bs_r10_T;
} bs_r10_ge25519_p3;

typedef struct {
    bs_r10_fe25519 bs_r10_X;
    bs_r10_fe25519 bs_r10_Y;
    bs_r10_fe25519 bs_r10_Z;
    bs_r10_fe25519 bs_r10_T;
} bs_r10_ge25519_p1p1;

typedef struct {
    bs_r10_fe25519 yplusx;
    bs_r10_fe25519 yminusx;
    bs_r10_fe25519 xy2d;
} bs_r10_ge25519_precomp;

typedef struct {
    bs_r10_fe25519 YplusX;
    bs_r10_fe25519 YminusX;
    bs_r10_fe25519 bs_r10_Z;
    bs_r10_fe25519 T2d;
} bs_r10_ge25519_cached;

#ifndef BISCUIT_REF10_COMPACT
static volatile unsigned char bs_r10_optblocker_u8;
#endif

#ifdef BS_REF10_WIDE
static inline void
bs_r10_fe25519_0(bs_r10_fe25519 h);

static inline void
bs_r10_fe25519_1(bs_r10_fe25519 h);

static inline void
bs_r10_fe25519_add(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g);

static void
bs_r10_fe25519_sub(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g);

static inline void
bs_r10_fe25519_neg(bs_r10_fe25519 h, const bs_r10_fe25519 f);

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_fe25519_cmov(bs_r10_fe25519 f, const bs_r10_fe25519 g, unsigned int b);
#endif

static inline void
bs_r10_fe25519_copy(bs_r10_fe25519 h, const bs_r10_fe25519 f);

static void
bs_r10_fe25519_mul(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g);

static void
bs_r10_fe25519_sq(bs_r10_fe25519 h, const bs_r10_fe25519 f);

static void
bs_r10_fe25519_sq2(bs_r10_fe25519 h, const bs_r10_fe25519 f);

static void
bs_r10_fe25519_frombytes(bs_r10_fe25519 h, const unsigned char *s);

static void
bs_r10_fe25519_reduce(bs_r10_fe25519 h, const bs_r10_fe25519 f);

static void
bs_r10_fe25519_tobytes(unsigned char *s, const bs_r10_fe25519 h);

static inline uint64_t
bs_r10_load64_le(const uint8_t src[8]);

static inline void
bs_r10_store64_le(uint8_t dst[8], uint64_t w);
#else
static inline void
bs_r10_fe25519_0(bs_r10_fe25519 h);

static inline void
bs_r10_fe25519_1(bs_r10_fe25519 h);

static inline void
bs_r10_fe25519_add(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g);

static void
bs_r10_fe25519_sub(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g);

static inline void
bs_r10_fe25519_neg(bs_r10_fe25519 h, const bs_r10_fe25519 f);

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_fe25519_cmov(bs_r10_fe25519 f, const bs_r10_fe25519 g, unsigned int b);
#endif

static inline void
bs_r10_fe25519_copy(bs_r10_fe25519 h, const bs_r10_fe25519 f);

static void
bs_r10_fe25519_mul(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g);

static void
bs_r10_fe25519_sq(bs_r10_fe25519 h, const bs_r10_fe25519 f);

static void
bs_r10_fe25519_sq2(bs_r10_fe25519 h, const bs_r10_fe25519 f);

static void
bs_r10_fe25519_frombytes(bs_r10_fe25519 h, const unsigned char *s);

static void
bs_r10_fe25519_reduce(bs_r10_fe25519 h, const bs_r10_fe25519 f);

static void
bs_r10_fe25519_tobytes(unsigned char *s, const bs_r10_fe25519 h);
#endif

static inline uint64_t
bs_r10_load_3(const unsigned char *in);

static inline uint64_t
bs_r10_load_4(const unsigned char *in);

static void
bs_r10_fe25519_invert(bs_r10_fe25519 out, const bs_r10_fe25519 z);

static void
bs_r10_fe25519_pow22523(bs_r10_fe25519 out, const bs_r10_fe25519 z);

static void
bs_r10_ge25519_add(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p, const bs_r10_ge25519_cached *q);

static void
bs_r10_slide_vartime(signed char *r, const unsigned char *a);

static int
bs_r10_ge25519_frombytes_negate_vartime(bs_r10_ge25519_p3 *h, const unsigned char *s);

static void
bs_r10_ge25519_madd(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p, const bs_r10_ge25519_precomp *q);

static void
bs_r10_ge25519_msub(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p, const bs_r10_ge25519_precomp *q);

static void
bs_r10_ge25519_p1p1_to_p2(bs_r10_ge25519_p2 *r, const bs_r10_ge25519_p1p1 *p);

static void
bs_r10_ge25519_p1p1_to_p3(bs_r10_ge25519_p3 *r, const bs_r10_ge25519_p1p1 *p);

static void
bs_r10_ge25519_p2_0(bs_r10_ge25519_p2 *h);

static void
bs_r10_ge25519_p2_dbl(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p2 *p);

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_p3_0(bs_r10_ge25519_p3 *h);
#endif

static void
bs_r10_ge25519_p3_to_cached(bs_r10_ge25519_cached *r, const bs_r10_ge25519_p3 *p);

static void
bs_r10_ge25519_p3_to_p2(bs_r10_ge25519_p2 *r, const bs_r10_ge25519_p3 *p);

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_p3_tobytes(unsigned char *s, const bs_r10_ge25519_p3 *h);
#endif

static void
bs_r10_ge25519_p3_dbl(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p);

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_precomp_0(bs_r10_ge25519_precomp *h);
#endif

#ifndef BISCUIT_REF10_COMPACT
static unsigned char
bs_r10_equal(signed char b, signed char c);
#endif

#ifndef BISCUIT_REF10_COMPACT
static unsigned char
bs_r10_negative(signed char b);
#endif

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_cmov(bs_r10_ge25519_precomp *t, const bs_r10_ge25519_precomp *u, unsigned char b);
#endif

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_cmov8(bs_r10_ge25519_precomp *t, const bs_r10_ge25519_precomp precomp[8], const signed char b);
#endif

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_cmov8_base(bs_r10_ge25519_precomp *t, const int pos, const signed char b);
#endif

static void
bs_r10_ge25519_sub(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p, const bs_r10_ge25519_cached *q);

static void
bs_r10_ge25519_tobytes(unsigned char *s, const bs_r10_ge25519_p2 *h);

static void
bs_r10_ge25519_double_scalarmult_vartime(bs_r10_ge25519_p2 *r, const unsigned char *a,
                                  const bs_r10_ge25519_p3 *bs_r10_A, const unsigned char *b);

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_scalarmult_base(bs_r10_ge25519_p3 *h, const unsigned char *a);
#endif

static int
bs_r10_ge25519_is_canonical(const unsigned char *s);

static int
bs_r10_ge25519_has_small_order(const unsigned char s[32]);

static void
bs_r10_sc25519_reduce(unsigned char s[64]);

static int
bs_r10_sc25519_is_canonical(const unsigned char s[32]);

static int
bs_r10_sodium_is_zero(const unsigned char *n, const size_t nlen);

static inline int
bs_r10_fe25519_isnegative(const bs_r10_fe25519 f);

static inline int
bs_r10_fe25519_iszero(const bs_r10_fe25519 f);

#ifdef BS_REF10_WIDE
static inline void
bs_r10_fe25519_0(bs_r10_fe25519 h)
{
    memset(&h[0], 0, 5 * sizeof h[0]);
}

static inline void
bs_r10_fe25519_1(bs_r10_fe25519 h)
{
    h[0] = 1;
    memset(&h[1], 0, 4 * sizeof h[0]);
}

static inline void
bs_r10_fe25519_add(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g)
{
    uint64_t h0 = f[0] + g[0];
    uint64_t h1 = f[1] + g[1];
    uint64_t h2 = f[2] + g[2];
    uint64_t h3 = f[3] + g[3];
    uint64_t h4 = f[4] + g[4];

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
}

static void
bs_r10_fe25519_sub(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g)
{
    const uint64_t mask = 0x7ffffffffffffULL;
    uint64_t h0, h1, h2, h3, h4;

    h0 = g[0];
    h1 = g[1];
    h2 = g[2];
    h3 = g[3];
    h4 = g[4];

    h1 += h0 >> 51;
    h0 &= mask;
    h2 += h1 >> 51;
    h1 &= mask;
    h3 += h2 >> 51;
    h2 &= mask;
    h4 += h3 >> 51;
    h3 &= mask;
    h0 += 19ULL * (h4 >> 51);
    h4 &= mask;

    h0 = (f[0] + 0xfffffffffffdaULL) - h0;
    h1 = (f[1] + 0xffffffffffffeULL) - h1;
    h2 = (f[2] + 0xffffffffffffeULL) - h2;
    h3 = (f[3] + 0xffffffffffffeULL) - h3;
    h4 = (f[4] + 0xffffffffffffeULL) - h4;

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
}

static inline void
bs_r10_fe25519_neg(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    bs_r10_fe25519 zero;

    bs_r10_fe25519_0(zero);
    bs_r10_fe25519_sub(h, zero, f);
}

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_fe25519_cmov(bs_r10_fe25519 f, const bs_r10_fe25519 g, unsigned int b)
{
    const uint64_t mask = (uint64_t) (-(int64_t) b);

    uint64_t f0 = f[0];
    uint64_t f1 = f[1];
    uint64_t f2 = f[2];
    uint64_t f3 = f[3];
    uint64_t f4 = f[4];

    uint64_t x0 = f0 ^ g[0];
    uint64_t x1 = f1 ^ g[1];
    uint64_t x2 = f2 ^ g[2];
    uint64_t x3 = f3 ^ g[3];
    uint64_t x4 = f4 ^ g[4];

    x0 &= mask;
    x1 &= mask;
    x2 &= mask;
    x3 &= mask;
    x4 &= mask;

    f[0] = f0 ^ x0;
    f[1] = f1 ^ x1;
    f[2] = f2 ^ x2;
    f[3] = f3 ^ x3;
    f[4] = f4 ^ x4;
}
#endif

static inline void
bs_r10_fe25519_copy(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    memcpy(h, f, 5 * sizeof h[0]);
}

static void
bs_r10_fe25519_mul(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g)
{
    const uint64_t mask = 0x7ffffffffffffULL;
    bs_r10_uint128_t r0, r1, r2, r3, r4, carry;
    uint64_t  f0, f1, f2, f3, f4;
    uint64_t  f1_19, f2_19, f3_19, f4_19;
    uint64_t  g0, g1, g2, g3, g4;
    uint64_t  r00, r01, r02, r03, r04;

    f0 = f[0];
    f1 = f[1];
    f2 = f[2];
    f3 = f[3];
    f4 = f[4];

    g0 = g[0];
    g1 = g[1];
    g2 = g[2];
    g3 = g[3];
    g4 = g[4];

    f1_19 = 19ULL * f1;
    f2_19 = 19ULL * f2;
    f3_19 = 19ULL * f3;
    f4_19 = 19ULL * f4;

    r0  = ((bs_r10_uint128_t) f0   ) * ((bs_r10_uint128_t) g0);
    r0 += ((bs_r10_uint128_t) f1_19) * ((bs_r10_uint128_t) g4);
    r0 += ((bs_r10_uint128_t) f2_19) * ((bs_r10_uint128_t) g3);
    r0 += ((bs_r10_uint128_t) f3_19) * ((bs_r10_uint128_t) g2);
    r0 += ((bs_r10_uint128_t) f4_19) * ((bs_r10_uint128_t) g1);

    r1  = ((bs_r10_uint128_t) f0   ) * ((bs_r10_uint128_t) g1);
    r1 += ((bs_r10_uint128_t) f1   ) * ((bs_r10_uint128_t) g0);
    r1 += ((bs_r10_uint128_t) f2_19) * ((bs_r10_uint128_t) g4);
    r1 += ((bs_r10_uint128_t) f3_19) * ((bs_r10_uint128_t) g3);
    r1 += ((bs_r10_uint128_t) f4_19) * ((bs_r10_uint128_t) g2);

    r2  = ((bs_r10_uint128_t) f0   ) * ((bs_r10_uint128_t) g2);
    r2 += ((bs_r10_uint128_t) f1   ) * ((bs_r10_uint128_t) g1);
    r2 += ((bs_r10_uint128_t) f2   ) * ((bs_r10_uint128_t) g0);
    r2 += ((bs_r10_uint128_t) f3_19) * ((bs_r10_uint128_t) g4);
    r2 += ((bs_r10_uint128_t) f4_19) * ((bs_r10_uint128_t) g3);

    r3  = ((bs_r10_uint128_t) f0   ) * ((bs_r10_uint128_t) g3);
    r3 += ((bs_r10_uint128_t) f1   ) * ((bs_r10_uint128_t) g2);
    r3 += ((bs_r10_uint128_t) f2   ) * ((bs_r10_uint128_t) g1);
    r3 += ((bs_r10_uint128_t) f3   ) * ((bs_r10_uint128_t) g0);
    r3 += ((bs_r10_uint128_t) f4_19) * ((bs_r10_uint128_t) g4);

    r4  = ((bs_r10_uint128_t) f0   ) * ((bs_r10_uint128_t) g4);
    r4 += ((bs_r10_uint128_t) f1   ) * ((bs_r10_uint128_t) g3);
    r4 += ((bs_r10_uint128_t) f2   ) * ((bs_r10_uint128_t) g2);
    r4 += ((bs_r10_uint128_t) f3   ) * ((bs_r10_uint128_t) g1);
    r4 += ((bs_r10_uint128_t) f4   ) * ((bs_r10_uint128_t) g0);

    r00    = ((uint64_t) r0) & mask;
    carry  = r0 >> 51;
    r1    += carry;
    r01    = ((uint64_t) r1) & mask;
    carry  = r1 >> 51;
    r2    += carry;
    r02    = ((uint64_t) r2) & mask;
    carry  = r2 >> 51;
    r3    += carry;
    r03    = ((uint64_t) r3) & mask;
    carry  = r3 >> 51;
    r4    += carry;
    r04    = ((uint64_t) r4) & mask;
    carry  = r4 >> 51;
    r00   += 19ULL * (uint64_t) carry;
    carry  = r00 >> 51;
    r00   &= mask;
    r01   += (uint64_t) carry;
    carry  = r01 >> 51;
    r01   &= mask;
    r02   += (uint64_t) carry;

    h[0] = r00;
    h[1] = r01;
    h[2] = r02;
    h[3] = r03;
    h[4] = r04;
}

static void
bs_r10_fe25519_sq(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    const uint64_t mask = 0x7ffffffffffffULL;
    bs_r10_uint128_t r0, r1, r2, r3, r4, carry;
    uint64_t  f0, f1, f2, f3, f4;
    uint64_t  f0_2, f1_2, f1_38, f2_38, f3_38, f3_19, f4_19;
    uint64_t  r00, r01, r02, r03, r04;

    f0 = f[0];
    f1 = f[1];
    f2 = f[2];
    f3 = f[3];
    f4 = f[4];

    f0_2 = f0 << 1;
    f1_2 = f1 << 1;

    f1_38 = 38ULL * f1;
    f2_38 = 38ULL * f2;
    f3_38 = 38ULL * f3;

    f3_19 = 19ULL * f3;
    f4_19 = 19ULL * f4;

    r0  = ((bs_r10_uint128_t) f0   ) * ((bs_r10_uint128_t) f0);
    r0 += ((bs_r10_uint128_t) f1_38) * ((bs_r10_uint128_t) f4);
    r0 += ((bs_r10_uint128_t) f2_38) * ((bs_r10_uint128_t) f3);

    r1  = ((bs_r10_uint128_t) f0_2 ) * ((bs_r10_uint128_t) f1);
    r1 += ((bs_r10_uint128_t) f2_38) * ((bs_r10_uint128_t) f4);
    r1 += ((bs_r10_uint128_t) f3_19) * ((bs_r10_uint128_t) f3);

    r2  = ((bs_r10_uint128_t) f0_2 ) * ((bs_r10_uint128_t) f2);
    r2 += ((bs_r10_uint128_t) f1   ) * ((bs_r10_uint128_t) f1);
    r2 += ((bs_r10_uint128_t) f3_38) * ((bs_r10_uint128_t) f4);

    r3  = ((bs_r10_uint128_t) f0_2 ) * ((bs_r10_uint128_t) f3);
    r3 += ((bs_r10_uint128_t) f1_2 ) * ((bs_r10_uint128_t) f2);
    r3 += ((bs_r10_uint128_t) f4_19) * ((bs_r10_uint128_t) f4);

    r4  = ((bs_r10_uint128_t) f0_2 ) * ((bs_r10_uint128_t) f4);
    r4 += ((bs_r10_uint128_t) f1_2 ) * ((bs_r10_uint128_t) f3);
    r4 += ((bs_r10_uint128_t) f2   ) * ((bs_r10_uint128_t) f2);

    r00    = ((uint64_t) r0) & mask;
    carry  = r0 >> 51;
    r1    += carry;
    r01    = ((uint64_t) r1) & mask;
    carry  = r1 >> 51;
    r2    += carry;
    r02    = ((uint64_t) r2) & mask;
    carry  = r2 >> 51;
    r3    += carry;
    r03    = ((uint64_t) r3) & mask;
    carry  = r3 >> 51;
    r4    += carry;
    r04    = ((uint64_t) r4) & mask;
    carry  = r4 >> 51;
    r00   += 19ULL * (uint64_t) carry;
    carry  = r00 >> 51;
    r00   &= mask;
    r01   += (uint64_t) carry;
    carry  = r01 >> 51;
    r01   &= mask;
    r02   += (uint64_t) carry;

    h[0] = r00;
    h[1] = r01;
    h[2] = r02;
    h[3] = r03;
    h[4] = r04;
}

static void
bs_r10_fe25519_sq2(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    const uint64_t mask = 0x7ffffffffffffULL;
    bs_r10_uint128_t r0, r1, r2, r3, r4, carry;
    uint64_t  f0, f1, f2, f3, f4;
    uint64_t  f0_2, f1_2, f1_38, f2_38, f3_38, f3_19, f4_19;
    uint64_t  r00, r01, r02, r03, r04;

    f0 = f[0];
    f1 = f[1];
    f2 = f[2];
    f3 = f[3];
    f4 = f[4];

    f0_2 = f0 << 1;
    f1_2 = f1 << 1;

    f1_38 = 38ULL * f1;
    f2_38 = 38ULL * f2;
    f3_38 = 38ULL * f3;

    f3_19 = 19ULL * f3;
    f4_19 = 19ULL * f4;

    r0  = ((bs_r10_uint128_t) f0   ) * ((bs_r10_uint128_t) f0);
    r0 += ((bs_r10_uint128_t) f1_38) * ((bs_r10_uint128_t) f4);
    r0 += ((bs_r10_uint128_t) f2_38) * ((bs_r10_uint128_t) f3);

    r1  = ((bs_r10_uint128_t) f0_2 ) * ((bs_r10_uint128_t) f1);
    r1 += ((bs_r10_uint128_t) f2_38) * ((bs_r10_uint128_t) f4);
    r1 += ((bs_r10_uint128_t) f3_19) * ((bs_r10_uint128_t) f3);

    r2  = ((bs_r10_uint128_t) f0_2 ) * ((bs_r10_uint128_t) f2);
    r2 += ((bs_r10_uint128_t) f1   ) * ((bs_r10_uint128_t) f1);
    r2 += ((bs_r10_uint128_t) f3_38) * ((bs_r10_uint128_t) f4);

    r3  = ((bs_r10_uint128_t) f0_2 ) * ((bs_r10_uint128_t) f3);
    r3 += ((bs_r10_uint128_t) f1_2 ) * ((bs_r10_uint128_t) f2);
    r3 += ((bs_r10_uint128_t) f4_19) * ((bs_r10_uint128_t) f4);

    r4  = ((bs_r10_uint128_t) f0_2 ) * ((bs_r10_uint128_t) f4);
    r4 += ((bs_r10_uint128_t) f1_2 ) * ((bs_r10_uint128_t) f3);
    r4 += ((bs_r10_uint128_t) f2   ) * ((bs_r10_uint128_t) f2);

    r0 <<= 1;
    r1 <<= 1;
    r2 <<= 1;
    r3 <<= 1;
    r4 <<= 1;

    r00    = ((uint64_t) r0) & mask;
    carry  = r0 >> 51;
    r1    += carry;
    r01    = ((uint64_t) r1) & mask;
    carry  = r1 >> 51;
    r2    += carry;
    r02    = ((uint64_t) r2) & mask;
    carry  = r2 >> 51;
    r3    += carry;
    r03    = ((uint64_t) r3) & mask;
    carry  = r3 >> 51;
    r4    += carry;
    r04    = ((uint64_t) r4) & mask;
    carry  = r4 >> 51;
    r00   += 19ULL * (uint64_t) carry;
    carry  = r00 >> 51;
    r00   &= mask;
    r01   += (uint64_t) carry;
    carry  = r01 >> 51;
    r01   &= mask;
    r02   += (uint64_t) carry;

    h[0] = r00;
    h[1] = r01;
    h[2] = r02;
    h[3] = r03;
    h[4] = r04;
}

static void
bs_r10_fe25519_frombytes(bs_r10_fe25519 h, const unsigned char *s)
{
    const uint64_t mask = 0x7ffffffffffffULL;
    uint64_t h0, h1, h2, h3, h4;

    h0 = (bs_r10_load64_le(s     )      ) & mask;
    h1 = (bs_r10_load64_le(s +  6) >>  3) & mask;
    h2 = (bs_r10_load64_le(s + 12) >>  6) & mask;
    h3 = (bs_r10_load64_le(s + 19) >>  1) & mask;
    h4 = (bs_r10_load64_le(s + 24) >> 12) & mask;

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
}

static void
bs_r10_fe25519_reduce(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    const uint64_t mask = 0x7ffffffffffffULL;
    bs_r10_uint128_t t[5];

    t[0] = f[0];
    t[1] = f[1];
    t[2] = f[2];
    t[3] = f[3];
    t[4] = f[4];

    t[1] += t[0] >> 51;
    t[0] &= mask;
    t[2] += t[1] >> 51;
    t[1] &= mask;
    t[3] += t[2] >> 51;
    t[2] &= mask;
    t[4] += t[3] >> 51;
    t[3] &= mask;
    t[0] += 19 * (t[4] >> 51);
    t[4] &= mask;

    t[1] += t[0] >> 51;
    t[0] &= mask;
    t[2] += t[1] >> 51;
    t[1] &= mask;
    t[3] += t[2] >> 51;
    t[2] &= mask;
    t[4] += t[3] >> 51;
    t[3] &= mask;
    t[0] += 19 * (t[4] >> 51);
    t[4] &= mask;

    /* now t is between 0 and 2^255-1, properly carried. */
    /* case 1: between 0 and 2^255-20. case 2: between 2^255-19 and 2^255-1. */

    t[0] += 19ULL;

    t[1] += t[0] >> 51;
    t[0] &= mask;
    t[2] += t[1] >> 51;
    t[1] &= mask;
    t[3] += t[2] >> 51;
    t[2] &= mask;
    t[4] += t[3] >> 51;
    t[3] &= mask;
    t[0] += 19ULL * (t[4] >> 51);
    t[4] &= mask;

    /* now between 19 and 2^255-1 in both cases, and offset by 19. */

    t[0] += 0x8000000000000 - 19ULL;
    t[1] += 0x8000000000000 - 1ULL;
    t[2] += 0x8000000000000 - 1ULL;
    t[3] += 0x8000000000000 - 1ULL;
    t[4] += 0x8000000000000 - 1ULL;

    /* now between 2^255 and 2^256-20, and offset by 2^255. */

    t[1] += t[0] >> 51;
    t[0] &= mask;
    t[2] += t[1] >> 51;
    t[1] &= mask;
    t[3] += t[2] >> 51;
    t[2] &= mask;
    t[4] += t[3] >> 51;
    t[3] &= mask;
    t[4] &= mask;

    h[0] = t[0];
    h[1] = t[1];
    h[2] = t[2];
    h[3] = t[3];
    h[4] = t[4];
}

static void
bs_r10_fe25519_tobytes(unsigned char *s, const bs_r10_fe25519 h)
{
    bs_r10_fe25519  t;
    uint64_t t0, t1, t2, t3;

    bs_r10_fe25519_reduce(t, h);
    t0 = t[0] | (t[1] << 51);
    t1 = (t[1] >> 13) | (t[2] << 38);
    t2 = (t[2] >> 26) | (t[3] << 25);
    t3 = (t[3] >> 39) | (t[4] << 12);
    bs_r10_store64_le(s +  0, t0);
    bs_r10_store64_le(s +  8, t1);
    bs_r10_store64_le(s + 16, t2);
    bs_r10_store64_le(s + 24, t3);
}

static inline uint64_t
bs_r10_load64_le(const uint8_t src[8])
{
    uint64_t w = (uint64_t) src[0];
    w |= (uint64_t) src[1] <<  8;
    w |= (uint64_t) src[2] << 16;
    w |= (uint64_t) src[3] << 24;
    w |= (uint64_t) src[4] << 32;
    w |= (uint64_t) src[5] << 40;
    w |= (uint64_t) src[6] << 48;
    w |= (uint64_t) src[7] << 56;
    return w;
}

static inline void
bs_r10_store64_le(uint8_t dst[8], uint64_t w)
{
    dst[0] = (uint8_t) w; w >>= 8;
    dst[1] = (uint8_t) w; w >>= 8;
    dst[2] = (uint8_t) w; w >>= 8;
    dst[3] = (uint8_t) w; w >>= 8;
    dst[4] = (uint8_t) w; w >>= 8;
    dst[5] = (uint8_t) w; w >>= 8;
    dst[6] = (uint8_t) w; w >>= 8;
    dst[7] = (uint8_t) w;
}
#else
static inline void
bs_r10_fe25519_0(bs_r10_fe25519 h)
{
    memset(&h[0], 0, 10 * sizeof h[0]);
}

static inline void
bs_r10_fe25519_1(bs_r10_fe25519 h)
{
    h[0] = 1;
    h[1] = 0;
    memset(&h[2], 0, 8 * sizeof h[0]);
}

static inline void
bs_r10_fe25519_add(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g)
{
    int32_t h0 = f[0] + g[0];
    int32_t h1 = f[1] + g[1];
    int32_t h2 = f[2] + g[2];
    int32_t h3 = f[3] + g[3];
    int32_t h4 = f[4] + g[4];
    int32_t h5 = f[5] + g[5];
    int32_t h6 = f[6] + g[6];
    int32_t h7 = f[7] + g[7];
    int32_t h8 = f[8] + g[8];
    int32_t h9 = f[9] + g[9];

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
    h[5] = h5;
    h[6] = h6;
    h[7] = h7;
    h[8] = h8;
    h[9] = h9;
}

static void
bs_r10_fe25519_sub(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g)
{
    int32_t h0 = f[0] - g[0];
    int32_t h1 = f[1] - g[1];
    int32_t h2 = f[2] - g[2];
    int32_t h3 = f[3] - g[3];
    int32_t h4 = f[4] - g[4];
    int32_t h5 = f[5] - g[5];
    int32_t h6 = f[6] - g[6];
    int32_t h7 = f[7] - g[7];
    int32_t h8 = f[8] - g[8];
    int32_t h9 = f[9] - g[9];

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
    h[5] = h5;
    h[6] = h6;
    h[7] = h7;
    h[8] = h8;
    h[9] = h9;
}

static inline void
bs_r10_fe25519_neg(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    int32_t h0 = -f[0];
    int32_t h1 = -f[1];
    int32_t h2 = -f[2];
    int32_t h3 = -f[3];
    int32_t h4 = -f[4];
    int32_t h5 = -f[5];
    int32_t h6 = -f[6];
    int32_t h7 = -f[7];
    int32_t h8 = -f[8];
    int32_t h9 = -f[9];

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
    h[5] = h5;
    h[6] = h6;
    h[7] = h7;
    h[8] = h8;
    h[9] = h9;
}

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_fe25519_cmov(bs_r10_fe25519 f, const bs_r10_fe25519 g, unsigned int b)
{
    const uint32_t mask = (uint32_t) (-(int32_t) b);

    int32_t f0 = f[0];
    int32_t f1 = f[1];
    int32_t f2 = f[2];
    int32_t f3 = f[3];
    int32_t f4 = f[4];
    int32_t f5 = f[5];
    int32_t f6 = f[6];
    int32_t f7 = f[7];
    int32_t f8 = f[8];
    int32_t f9 = f[9];

    int32_t x0 = f0 ^ g[0];
    int32_t x1 = f1 ^ g[1];
    int32_t x2 = f2 ^ g[2];
    int32_t x3 = f3 ^ g[3];
    int32_t x4 = f4 ^ g[4];
    int32_t x5 = f5 ^ g[5];
    int32_t x6 = f6 ^ g[6];
    int32_t x7 = f7 ^ g[7];
    int32_t x8 = f8 ^ g[8];
    int32_t x9 = f9 ^ g[9];

    x0 &= mask;
    x1 &= mask;
    x2 &= mask;
    x3 &= mask;
    x4 &= mask;
    x5 &= mask;
    x6 &= mask;
    x7 &= mask;
    x8 &= mask;
    x9 &= mask;

    f[0] = f0 ^ x0;
    f[1] = f1 ^ x1;
    f[2] = f2 ^ x2;
    f[3] = f3 ^ x3;
    f[4] = f4 ^ x4;
    f[5] = f5 ^ x5;
    f[6] = f6 ^ x6;
    f[7] = f7 ^ x7;
    f[8] = f8 ^ x8;
    f[9] = f9 ^ x9;
}
#endif

static inline void
bs_r10_fe25519_copy(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    memcpy(h, f, 10 * sizeof h[0]);
}

static void
bs_r10_fe25519_mul(bs_r10_fe25519 h, const bs_r10_fe25519 f, const bs_r10_fe25519 g)
{
    int32_t f0 = f[0];
    int32_t f1 = f[1];
    int32_t f2 = f[2];
    int32_t f3 = f[3];
    int32_t f4 = f[4];
    int32_t f5 = f[5];
    int32_t f6 = f[6];
    int32_t f7 = f[7];
    int32_t f8 = f[8];
    int32_t f9 = f[9];

    int32_t g0 = g[0];
    int32_t g1 = g[1];
    int32_t g2 = g[2];
    int32_t g3 = g[3];
    int32_t g4 = g[4];
    int32_t g5 = g[5];
    int32_t g6 = g[6];
    int32_t g7 = g[7];
    int32_t g8 = g[8];
    int32_t g9 = g[9];

    int32_t g1_19 = 19 * g1; /* 1.959375*2^29 */
    int32_t g2_19 = 19 * g2; /* 1.959375*2^30; still ok */
    int32_t g3_19 = 19 * g3;
    int32_t g4_19 = 19 * g4;
    int32_t g5_19 = 19 * g5;
    int32_t g6_19 = 19 * g6;
    int32_t g7_19 = 19 * g7;
    int32_t g8_19 = 19 * g8;
    int32_t g9_19 = 19 * g9;
    int32_t f1_2  = 2 * f1;
    int32_t f3_2  = 2 * f3;
    int32_t f5_2  = 2 * f5;
    int32_t f7_2  = 2 * f7;
    int32_t f9_2  = 2 * f9;

    int64_t f0g0    = f0 * (int64_t) g0;
    int64_t f0g1    = f0 * (int64_t) g1;
    int64_t f0g2    = f0 * (int64_t) g2;
    int64_t f0g3    = f0 * (int64_t) g3;
    int64_t f0g4    = f0 * (int64_t) g4;
    int64_t f0g5    = f0 * (int64_t) g5;
    int64_t f0g6    = f0 * (int64_t) g6;
    int64_t f0g7    = f0 * (int64_t) g7;
    int64_t f0g8    = f0 * (int64_t) g8;
    int64_t f0g9    = f0 * (int64_t) g9;
    int64_t f1g0    = f1 * (int64_t) g0;
    int64_t f1g1_2  = f1_2 * (int64_t) g1;
    int64_t f1g2    = f1 * (int64_t) g2;
    int64_t f1g3_2  = f1_2 * (int64_t) g3;
    int64_t f1g4    = f1 * (int64_t) g4;
    int64_t f1g5_2  = f1_2 * (int64_t) g5;
    int64_t f1g6    = f1 * (int64_t) g6;
    int64_t f1g7_2  = f1_2 * (int64_t) g7;
    int64_t f1g8    = f1 * (int64_t) g8;
    int64_t f1g9_38 = f1_2 * (int64_t) g9_19;
    int64_t f2g0    = f2 * (int64_t) g0;
    int64_t f2g1    = f2 * (int64_t) g1;
    int64_t f2g2    = f2 * (int64_t) g2;
    int64_t f2g3    = f2 * (int64_t) g3;
    int64_t f2g4    = f2 * (int64_t) g4;
    int64_t f2g5    = f2 * (int64_t) g5;
    int64_t f2g6    = f2 * (int64_t) g6;
    int64_t f2g7    = f2 * (int64_t) g7;
    int64_t f2g8_19 = f2 * (int64_t) g8_19;
    int64_t f2g9_19 = f2 * (int64_t) g9_19;
    int64_t f3g0    = f3 * (int64_t) g0;
    int64_t f3g1_2  = f3_2 * (int64_t) g1;
    int64_t f3g2    = f3 * (int64_t) g2;
    int64_t f3g3_2  = f3_2 * (int64_t) g3;
    int64_t f3g4    = f3 * (int64_t) g4;
    int64_t f3g5_2  = f3_2 * (int64_t) g5;
    int64_t f3g6    = f3 * (int64_t) g6;
    int64_t f3g7_38 = f3_2 * (int64_t) g7_19;
    int64_t f3g8_19 = f3 * (int64_t) g8_19;
    int64_t f3g9_38 = f3_2 * (int64_t) g9_19;
    int64_t f4g0    = f4 * (int64_t) g0;
    int64_t f4g1    = f4 * (int64_t) g1;
    int64_t f4g2    = f4 * (int64_t) g2;
    int64_t f4g3    = f4 * (int64_t) g3;
    int64_t f4g4    = f4 * (int64_t) g4;
    int64_t f4g5    = f4 * (int64_t) g5;
    int64_t f4g6_19 = f4 * (int64_t) g6_19;
    int64_t f4g7_19 = f4 * (int64_t) g7_19;
    int64_t f4g8_19 = f4 * (int64_t) g8_19;
    int64_t f4g9_19 = f4 * (int64_t) g9_19;
    int64_t f5g0    = f5 * (int64_t) g0;
    int64_t f5g1_2  = f5_2 * (int64_t) g1;
    int64_t f5g2    = f5 * (int64_t) g2;
    int64_t f5g3_2  = f5_2 * (int64_t) g3;
    int64_t f5g4    = f5 * (int64_t) g4;
    int64_t f5g5_38 = f5_2 * (int64_t) g5_19;
    int64_t f5g6_19 = f5 * (int64_t) g6_19;
    int64_t f5g7_38 = f5_2 * (int64_t) g7_19;
    int64_t f5g8_19 = f5 * (int64_t) g8_19;
    int64_t f5g9_38 = f5_2 * (int64_t) g9_19;
    int64_t f6g0    = f6 * (int64_t) g0;
    int64_t f6g1    = f6 * (int64_t) g1;
    int64_t f6g2    = f6 * (int64_t) g2;
    int64_t f6g3    = f6 * (int64_t) g3;
    int64_t f6g4_19 = f6 * (int64_t) g4_19;
    int64_t f6g5_19 = f6 * (int64_t) g5_19;
    int64_t f6g6_19 = f6 * (int64_t) g6_19;
    int64_t f6g7_19 = f6 * (int64_t) g7_19;
    int64_t f6g8_19 = f6 * (int64_t) g8_19;
    int64_t f6g9_19 = f6 * (int64_t) g9_19;
    int64_t f7g0    = f7 * (int64_t) g0;
    int64_t f7g1_2  = f7_2 * (int64_t) g1;
    int64_t f7g2    = f7 * (int64_t) g2;
    int64_t f7g3_38 = f7_2 * (int64_t) g3_19;
    int64_t f7g4_19 = f7 * (int64_t) g4_19;
    int64_t f7g5_38 = f7_2 * (int64_t) g5_19;
    int64_t f7g6_19 = f7 * (int64_t) g6_19;
    int64_t f7g7_38 = f7_2 * (int64_t) g7_19;
    int64_t f7g8_19 = f7 * (int64_t) g8_19;
    int64_t f7g9_38 = f7_2 * (int64_t) g9_19;
    int64_t f8g0    = f8 * (int64_t) g0;
    int64_t f8g1    = f8 * (int64_t) g1;
    int64_t f8g2_19 = f8 * (int64_t) g2_19;
    int64_t f8g3_19 = f8 * (int64_t) g3_19;
    int64_t f8g4_19 = f8 * (int64_t) g4_19;
    int64_t f8g5_19 = f8 * (int64_t) g5_19;
    int64_t f8g6_19 = f8 * (int64_t) g6_19;
    int64_t f8g7_19 = f8 * (int64_t) g7_19;
    int64_t f8g8_19 = f8 * (int64_t) g8_19;
    int64_t f8g9_19 = f8 * (int64_t) g9_19;
    int64_t f9g0    = f9 * (int64_t) g0;
    int64_t f9g1_38 = f9_2 * (int64_t) g1_19;
    int64_t f9g2_19 = f9 * (int64_t) g2_19;
    int64_t f9g3_38 = f9_2 * (int64_t) g3_19;
    int64_t f9g4_19 = f9 * (int64_t) g4_19;
    int64_t f9g5_38 = f9_2 * (int64_t) g5_19;
    int64_t f9g6_19 = f9 * (int64_t) g6_19;
    int64_t f9g7_38 = f9_2 * (int64_t) g7_19;
    int64_t f9g8_19 = f9 * (int64_t) g8_19;
    int64_t f9g9_38 = f9_2 * (int64_t) g9_19;

    int64_t h0 = f0g0 + f1g9_38 + f2g8_19 + f3g7_38 + f4g6_19 + f5g5_38 +
                 f6g4_19 + f7g3_38 + f8g2_19 + f9g1_38;
    int64_t h1 = f0g1 + f1g0 + f2g9_19 + f3g8_19 + f4g7_19 + f5g6_19 + f6g5_19 +
                 f7g4_19 + f8g3_19 + f9g2_19;
    int64_t h2 = f0g2 + f1g1_2 + f2g0 + f3g9_38 + f4g8_19 + f5g7_38 + f6g6_19 +
                 f7g5_38 + f8g4_19 + f9g3_38;
    int64_t h3 = f0g3 + f1g2 + f2g1 + f3g0 + f4g9_19 + f5g8_19 + f6g7_19 +
                 f7g6_19 + f8g5_19 + f9g4_19;
    int64_t h4 = f0g4 + f1g3_2 + f2g2 + f3g1_2 + f4g0 + f5g9_38 + f6g8_19 +
                 f7g7_38 + f8g6_19 + f9g5_38;
    int64_t h5 = f0g5 + f1g4 + f2g3 + f3g2 + f4g1 + f5g0 + f6g9_19 + f7g8_19 +
                 f8g7_19 + f9g6_19;
    int64_t h6 = f0g6 + f1g5_2 + f2g4 + f3g3_2 + f4g2 + f5g1_2 + f6g0 +
                 f7g9_38 + f8g8_19 + f9g7_38;
    int64_t h7 = f0g7 + f1g6 + f2g5 + f3g4 + f4g3 + f5g2 + f6g1 + f7g0 +
                 f8g9_19 + f9g8_19;
    int64_t h8 = f0g8 + f1g7_2 + f2g6 + f3g5_2 + f4g4 + f5g3_2 + f6g2 + f7g1_2 +
                 f8g0 + f9g9_38;
    int64_t h9 =
        f0g9 + f1g8 + f2g7 + f3g6 + f4g5 + f5g4 + f6g3 + f7g2 + f8g1 + f9g0;

    int64_t carry0;
    int64_t carry1;
    int64_t carry2;
    int64_t carry3;
    int64_t carry4;
    int64_t carry5;
    int64_t carry6;
    int64_t carry7;
    int64_t carry8;
    int64_t carry9;

    /*
     |h0| <= (1.65*1.65*2^52*(1+19+19+19+19)+1.65*1.65*2^50*(38+38+38+38+38))
     i.e. |h0| <= 1.4*2^60; narrower ranges for h2, h4, h6, h8
     |h1| <= (1.65*1.65*2^51*(1+1+19+19+19+19+19+19+19+19))
     i.e. |h1| <= 1.7*2^59; narrower ranges for h3, h5, h7, h9
     */

    carry0 = (h0 + (int64_t)(1L << 25)) >> 26;
    h1 += carry0;
    h0 -= carry0 * ((uint64_t) 1L << 26);
    carry4 = (h4 + (int64_t)(1L << 25)) >> 26;
    h5 += carry4;
    h4 -= carry4 * ((uint64_t) 1L << 26);
    /* |h0| <= 2^25 */
    /* |h4| <= 2^25 */
    /* |h1| <= 1.71*2^59 */
    /* |h5| <= 1.71*2^59 */

    carry1 = (h1 + (int64_t)(1L << 24)) >> 25;
    h2 += carry1;
    h1 -= carry1 * ((uint64_t) 1L << 25);
    carry5 = (h5 + (int64_t)(1L << 24)) >> 25;
    h6 += carry5;
    h5 -= carry5 * ((uint64_t) 1L << 25);
    /* |h1| <= 2^24; from now on fits into int32 */
    /* |h5| <= 2^24; from now on fits into int32 */
    /* |h2| <= 1.41*2^60 */
    /* |h6| <= 1.41*2^60 */

    carry2 = (h2 + (int64_t)(1L << 25)) >> 26;
    h3 += carry2;
    h2 -= carry2 * ((uint64_t) 1L << 26);
    carry6 = (h6 + (int64_t)(1L << 25)) >> 26;
    h7 += carry6;
    h6 -= carry6 * ((uint64_t) 1L << 26);
    /* |h2| <= 2^25; from now on fits into int32 unchanged */
    /* |h6| <= 2^25; from now on fits into int32 unchanged */
    /* |h3| <= 1.71*2^59 */
    /* |h7| <= 1.71*2^59 */

    carry3 = (h3 + (int64_t)(1L << 24)) >> 25;
    h4 += carry3;
    h3 -= carry3 * ((uint64_t) 1L << 25);
    carry7 = (h7 + (int64_t)(1L << 24)) >> 25;
    h8 += carry7;
    h7 -= carry7 * ((uint64_t) 1L << 25);
    /* |h3| <= 2^24; from now on fits into int32 unchanged */
    /* |h7| <= 2^24; from now on fits into int32 unchanged */
    /* |h4| <= 1.72*2^34 */
    /* |h8| <= 1.41*2^60 */

    carry4 = (h4 + (int64_t)(1L << 25)) >> 26;
    h5 += carry4;
    h4 -= carry4 * ((uint64_t) 1L << 26);
    carry8 = (h8 + (int64_t)(1L << 25)) >> 26;
    h9 += carry8;
    h8 -= carry8 * ((uint64_t) 1L << 26);
    /* |h4| <= 2^25; from now on fits into int32 unchanged */
    /* |h8| <= 2^25; from now on fits into int32 unchanged */
    /* |h5| <= 1.01*2^24 */
    /* |h9| <= 1.71*2^59 */

    carry9 = (h9 + (int64_t)(1L << 24)) >> 25;
    h0 += carry9 * 19;
    h9 -= carry9 * ((uint64_t) 1L << 25);
    /* |h9| <= 2^24; from now on fits into int32 unchanged */
    /* |h0| <= 1.1*2^39 */

    carry0 = (h0 + (int64_t)(1L << 25)) >> 26;
    h1 += carry0;
    h0 -= carry0 * ((uint64_t) 1L << 26);
    /* |h0| <= 2^25; from now on fits into int32 unchanged */
    /* |h1| <= 1.01*2^24 */

    h[0] = (int32_t) h0;
    h[1] = (int32_t) h1;
    h[2] = (int32_t) h2;
    h[3] = (int32_t) h3;
    h[4] = (int32_t) h4;
    h[5] = (int32_t) h5;
    h[6] = (int32_t) h6;
    h[7] = (int32_t) h7;
    h[8] = (int32_t) h8;
    h[9] = (int32_t) h9;
}

static void
bs_r10_fe25519_sq(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    int32_t f0 = f[0];
    int32_t f1 = f[1];
    int32_t f2 = f[2];
    int32_t f3 = f[3];
    int32_t f4 = f[4];
    int32_t f5 = f[5];
    int32_t f6 = f[6];
    int32_t f7 = f[7];
    int32_t f8 = f[8];
    int32_t f9 = f[9];

    int32_t f0_2  = 2 * f0;
    int32_t f1_2  = 2 * f1;
    int32_t f2_2  = 2 * f2;
    int32_t f3_2  = 2 * f3;
    int32_t f4_2  = 2 * f4;
    int32_t f5_2  = 2 * f5;
    int32_t f6_2  = 2 * f6;
    int32_t f7_2  = 2 * f7;
    int32_t f5_38 = 38 * f5; /* 1.959375*2^30 */
    int32_t f6_19 = 19 * f6; /* 1.959375*2^30 */
    int32_t f7_38 = 38 * f7; /* 1.959375*2^30 */
    int32_t f8_19 = 19 * f8; /* 1.959375*2^30 */
    int32_t f9_38 = 38 * f9; /* 1.959375*2^30 */

    int64_t f0f0    = f0 * (int64_t) f0;
    int64_t f0f1_2  = f0_2 * (int64_t) f1;
    int64_t f0f2_2  = f0_2 * (int64_t) f2;
    int64_t f0f3_2  = f0_2 * (int64_t) f3;
    int64_t f0f4_2  = f0_2 * (int64_t) f4;
    int64_t f0f5_2  = f0_2 * (int64_t) f5;
    int64_t f0f6_2  = f0_2 * (int64_t) f6;
    int64_t f0f7_2  = f0_2 * (int64_t) f7;
    int64_t f0f8_2  = f0_2 * (int64_t) f8;
    int64_t f0f9_2  = f0_2 * (int64_t) f9;
    int64_t f1f1_2  = f1_2 * (int64_t) f1;
    int64_t f1f2_2  = f1_2 * (int64_t) f2;
    int64_t f1f3_4  = f1_2 * (int64_t) f3_2;
    int64_t f1f4_2  = f1_2 * (int64_t) f4;
    int64_t f1f5_4  = f1_2 * (int64_t) f5_2;
    int64_t f1f6_2  = f1_2 * (int64_t) f6;
    int64_t f1f7_4  = f1_2 * (int64_t) f7_2;
    int64_t f1f8_2  = f1_2 * (int64_t) f8;
    int64_t f1f9_76 = f1_2 * (int64_t) f9_38;
    int64_t f2f2    = f2 * (int64_t) f2;
    int64_t f2f3_2  = f2_2 * (int64_t) f3;
    int64_t f2f4_2  = f2_2 * (int64_t) f4;
    int64_t f2f5_2  = f2_2 * (int64_t) f5;
    int64_t f2f6_2  = f2_2 * (int64_t) f6;
    int64_t f2f7_2  = f2_2 * (int64_t) f7;
    int64_t f2f8_38 = f2_2 * (int64_t) f8_19;
    int64_t f2f9_38 = f2 * (int64_t) f9_38;
    int64_t f3f3_2  = f3_2 * (int64_t) f3;
    int64_t f3f4_2  = f3_2 * (int64_t) f4;
    int64_t f3f5_4  = f3_2 * (int64_t) f5_2;
    int64_t f3f6_2  = f3_2 * (int64_t) f6;
    int64_t f3f7_76 = f3_2 * (int64_t) f7_38;
    int64_t f3f8_38 = f3_2 * (int64_t) f8_19;
    int64_t f3f9_76 = f3_2 * (int64_t) f9_38;
    int64_t f4f4    = f4 * (int64_t) f4;
    int64_t f4f5_2  = f4_2 * (int64_t) f5;
    int64_t f4f6_38 = f4_2 * (int64_t) f6_19;
    int64_t f4f7_38 = f4 * (int64_t) f7_38;
    int64_t f4f8_38 = f4_2 * (int64_t) f8_19;
    int64_t f4f9_38 = f4 * (int64_t) f9_38;
    int64_t f5f5_38 = f5 * (int64_t) f5_38;
    int64_t f5f6_38 = f5_2 * (int64_t) f6_19;
    int64_t f5f7_76 = f5_2 * (int64_t) f7_38;
    int64_t f5f8_38 = f5_2 * (int64_t) f8_19;
    int64_t f5f9_76 = f5_2 * (int64_t) f9_38;
    int64_t f6f6_19 = f6 * (int64_t) f6_19;
    int64_t f6f7_38 = f6 * (int64_t) f7_38;
    int64_t f6f8_38 = f6_2 * (int64_t) f8_19;
    int64_t f6f9_38 = f6 * (int64_t) f9_38;
    int64_t f7f7_38 = f7 * (int64_t) f7_38;
    int64_t f7f8_38 = f7_2 * (int64_t) f8_19;
    int64_t f7f9_76 = f7_2 * (int64_t) f9_38;
    int64_t f8f8_19 = f8 * (int64_t) f8_19;
    int64_t f8f9_38 = f8 * (int64_t) f9_38;
    int64_t f9f9_38 = f9 * (int64_t) f9_38;

    int64_t h0 = f0f0 + f1f9_76 + f2f8_38 + f3f7_76 + f4f6_38 + f5f5_38;
    int64_t h1 = f0f1_2 + f2f9_38 + f3f8_38 + f4f7_38 + f5f6_38;
    int64_t h2 = f0f2_2 + f1f1_2 + f3f9_76 + f4f8_38 + f5f7_76 + f6f6_19;
    int64_t h3 = f0f3_2 + f1f2_2 + f4f9_38 + f5f8_38 + f6f7_38;
    int64_t h4 = f0f4_2 + f1f3_4 + f2f2 + f5f9_76 + f6f8_38 + f7f7_38;
    int64_t h5 = f0f5_2 + f1f4_2 + f2f3_2 + f6f9_38 + f7f8_38;
    int64_t h6 = f0f6_2 + f1f5_4 + f2f4_2 + f3f3_2 + f7f9_76 + f8f8_19;
    int64_t h7 = f0f7_2 + f1f6_2 + f2f5_2 + f3f4_2 + f8f9_38;
    int64_t h8 = f0f8_2 + f1f7_4 + f2f6_2 + f3f5_4 + f4f4 + f9f9_38;
    int64_t h9 = f0f9_2 + f1f8_2 + f2f7_2 + f3f6_2 + f4f5_2;

    int64_t carry0;
    int64_t carry1;
    int64_t carry2;
    int64_t carry3;
    int64_t carry4;
    int64_t carry5;
    int64_t carry6;
    int64_t carry7;
    int64_t carry8;
    int64_t carry9;

    carry0 = (h0 + (int64_t)(1L << 25)) >> 26;
    h1 += carry0;
    h0 -= carry0 * ((uint64_t) 1L << 26);
    carry4 = (h4 + (int64_t)(1L << 25)) >> 26;
    h5 += carry4;
    h4 -= carry4 * ((uint64_t) 1L << 26);

    carry1 = (h1 + (int64_t)(1L << 24)) >> 25;
    h2 += carry1;
    h1 -= carry1 * ((uint64_t) 1L << 25);
    carry5 = (h5 + (int64_t)(1L << 24)) >> 25;
    h6 += carry5;
    h5 -= carry5 * ((uint64_t) 1L << 25);

    carry2 = (h2 + (int64_t)(1L << 25)) >> 26;
    h3 += carry2;
    h2 -= carry2 * ((uint64_t) 1L << 26);
    carry6 = (h6 + (int64_t)(1L << 25)) >> 26;
    h7 += carry6;
    h6 -= carry6 * ((uint64_t) 1L << 26);

    carry3 = (h3 + (int64_t)(1L << 24)) >> 25;
    h4 += carry3;
    h3 -= carry3 * ((uint64_t) 1L << 25);
    carry7 = (h7 + (int64_t)(1L << 24)) >> 25;
    h8 += carry7;
    h7 -= carry7 * ((uint64_t) 1L << 25);

    carry4 = (h4 + (int64_t)(1L << 25)) >> 26;
    h5 += carry4;
    h4 -= carry4 * ((uint64_t) 1L << 26);
    carry8 = (h8 + (int64_t)(1L << 25)) >> 26;
    h9 += carry8;
    h8 -= carry8 * ((uint64_t) 1L << 26);

    carry9 = (h9 + (int64_t)(1L << 24)) >> 25;
    h0 += carry9 * 19;
    h9 -= carry9 * ((uint64_t) 1L << 25);

    carry0 = (h0 + (int64_t)(1L << 25)) >> 26;
    h1 += carry0;
    h0 -= carry0 * ((uint64_t) 1L << 26);

    h[0] = (int32_t) h0;
    h[1] = (int32_t) h1;
    h[2] = (int32_t) h2;
    h[3] = (int32_t) h3;
    h[4] = (int32_t) h4;
    h[5] = (int32_t) h5;
    h[6] = (int32_t) h6;
    h[7] = (int32_t) h7;
    h[8] = (int32_t) h8;
    h[9] = (int32_t) h9;
}

static void
bs_r10_fe25519_sq2(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    int32_t f0 = f[0];
    int32_t f1 = f[1];
    int32_t f2 = f[2];
    int32_t f3 = f[3];
    int32_t f4 = f[4];
    int32_t f5 = f[5];
    int32_t f6 = f[6];
    int32_t f7 = f[7];
    int32_t f8 = f[8];
    int32_t f9 = f[9];

    int32_t f0_2  = 2 * f0;
    int32_t f1_2  = 2 * f1;
    int32_t f2_2  = 2 * f2;
    int32_t f3_2  = 2 * f3;
    int32_t f4_2  = 2 * f4;
    int32_t f5_2  = 2 * f5;
    int32_t f6_2  = 2 * f6;
    int32_t f7_2  = 2 * f7;
    int32_t f5_38 = 38 * f5; /* 1.959375*2^30 */
    int32_t f6_19 = 19 * f6; /* 1.959375*2^30 */
    int32_t f7_38 = 38 * f7; /* 1.959375*2^30 */
    int32_t f8_19 = 19 * f8; /* 1.959375*2^30 */
    int32_t f9_38 = 38 * f9; /* 1.959375*2^30 */

    int64_t f0f0    = f0 * (int64_t) f0;
    int64_t f0f1_2  = f0_2 * (int64_t) f1;
    int64_t f0f2_2  = f0_2 * (int64_t) f2;
    int64_t f0f3_2  = f0_2 * (int64_t) f3;
    int64_t f0f4_2  = f0_2 * (int64_t) f4;
    int64_t f0f5_2  = f0_2 * (int64_t) f5;
    int64_t f0f6_2  = f0_2 * (int64_t) f6;
    int64_t f0f7_2  = f0_2 * (int64_t) f7;
    int64_t f0f8_2  = f0_2 * (int64_t) f8;
    int64_t f0f9_2  = f0_2 * (int64_t) f9;
    int64_t f1f1_2  = f1_2 * (int64_t) f1;
    int64_t f1f2_2  = f1_2 * (int64_t) f2;
    int64_t f1f3_4  = f1_2 * (int64_t) f3_2;
    int64_t f1f4_2  = f1_2 * (int64_t) f4;
    int64_t f1f5_4  = f1_2 * (int64_t) f5_2;
    int64_t f1f6_2  = f1_2 * (int64_t) f6;
    int64_t f1f7_4  = f1_2 * (int64_t) f7_2;
    int64_t f1f8_2  = f1_2 * (int64_t) f8;
    int64_t f1f9_76 = f1_2 * (int64_t) f9_38;
    int64_t f2f2    = f2 * (int64_t) f2;
    int64_t f2f3_2  = f2_2 * (int64_t) f3;
    int64_t f2f4_2  = f2_2 * (int64_t) f4;
    int64_t f2f5_2  = f2_2 * (int64_t) f5;
    int64_t f2f6_2  = f2_2 * (int64_t) f6;
    int64_t f2f7_2  = f2_2 * (int64_t) f7;
    int64_t f2f8_38 = f2_2 * (int64_t) f8_19;
    int64_t f2f9_38 = f2 * (int64_t) f9_38;
    int64_t f3f3_2  = f3_2 * (int64_t) f3;
    int64_t f3f4_2  = f3_2 * (int64_t) f4;
    int64_t f3f5_4  = f3_2 * (int64_t) f5_2;
    int64_t f3f6_2  = f3_2 * (int64_t) f6;
    int64_t f3f7_76 = f3_2 * (int64_t) f7_38;
    int64_t f3f8_38 = f3_2 * (int64_t) f8_19;
    int64_t f3f9_76 = f3_2 * (int64_t) f9_38;
    int64_t f4f4    = f4 * (int64_t) f4;
    int64_t f4f5_2  = f4_2 * (int64_t) f5;
    int64_t f4f6_38 = f4_2 * (int64_t) f6_19;
    int64_t f4f7_38 = f4 * (int64_t) f7_38;
    int64_t f4f8_38 = f4_2 * (int64_t) f8_19;
    int64_t f4f9_38 = f4 * (int64_t) f9_38;
    int64_t f5f5_38 = f5 * (int64_t) f5_38;
    int64_t f5f6_38 = f5_2 * (int64_t) f6_19;
    int64_t f5f7_76 = f5_2 * (int64_t) f7_38;
    int64_t f5f8_38 = f5_2 * (int64_t) f8_19;
    int64_t f5f9_76 = f5_2 * (int64_t) f9_38;
    int64_t f6f6_19 = f6 * (int64_t) f6_19;
    int64_t f6f7_38 = f6 * (int64_t) f7_38;
    int64_t f6f8_38 = f6_2 * (int64_t) f8_19;
    int64_t f6f9_38 = f6 * (int64_t) f9_38;
    int64_t f7f7_38 = f7 * (int64_t) f7_38;
    int64_t f7f8_38 = f7_2 * (int64_t) f8_19;
    int64_t f7f9_76 = f7_2 * (int64_t) f9_38;
    int64_t f8f8_19 = f8 * (int64_t) f8_19;
    int64_t f8f9_38 = f8 * (int64_t) f9_38;
    int64_t f9f9_38 = f9 * (int64_t) f9_38;

    int64_t h0 = f0f0 + f1f9_76 + f2f8_38 + f3f7_76 + f4f6_38 + f5f5_38;
    int64_t h1 = f0f1_2 + f2f9_38 + f3f8_38 + f4f7_38 + f5f6_38;
    int64_t h2 = f0f2_2 + f1f1_2 + f3f9_76 + f4f8_38 + f5f7_76 + f6f6_19;
    int64_t h3 = f0f3_2 + f1f2_2 + f4f9_38 + f5f8_38 + f6f7_38;
    int64_t h4 = f0f4_2 + f1f3_4 + f2f2 + f5f9_76 + f6f8_38 + f7f7_38;
    int64_t h5 = f0f5_2 + f1f4_2 + f2f3_2 + f6f9_38 + f7f8_38;
    int64_t h6 = f0f6_2 + f1f5_4 + f2f4_2 + f3f3_2 + f7f9_76 + f8f8_19;
    int64_t h7 = f0f7_2 + f1f6_2 + f2f5_2 + f3f4_2 + f8f9_38;
    int64_t h8 = f0f8_2 + f1f7_4 + f2f6_2 + f3f5_4 + f4f4 + f9f9_38;
    int64_t h9 = f0f9_2 + f1f8_2 + f2f7_2 + f3f6_2 + f4f5_2;

    int64_t carry0;
    int64_t carry1;
    int64_t carry2;
    int64_t carry3;
    int64_t carry4;
    int64_t carry5;
    int64_t carry6;
    int64_t carry7;
    int64_t carry8;
    int64_t carry9;

    h0 += h0;
    h1 += h1;
    h2 += h2;
    h3 += h3;
    h4 += h4;
    h5 += h5;
    h6 += h6;
    h7 += h7;
    h8 += h8;
    h9 += h9;

    carry0 = (h0 + (int64_t)(1L << 25)) >> 26;
    h1 += carry0;
    h0 -= carry0 * ((uint64_t) 1L << 26);
    carry4 = (h4 + (int64_t)(1L << 25)) >> 26;
    h5 += carry4;
    h4 -= carry4 * ((uint64_t) 1L << 26);

    carry1 = (h1 + (int64_t)(1L << 24)) >> 25;
    h2 += carry1;
    h1 -= carry1 * ((uint64_t) 1L << 25);
    carry5 = (h5 + (int64_t)(1L << 24)) >> 25;
    h6 += carry5;
    h5 -= carry5 * ((uint64_t) 1L << 25);

    carry2 = (h2 + (int64_t)(1L << 25)) >> 26;
    h3 += carry2;
    h2 -= carry2 * ((uint64_t) 1L << 26);
    carry6 = (h6 + (int64_t)(1L << 25)) >> 26;
    h7 += carry6;
    h6 -= carry6 * ((uint64_t) 1L << 26);

    carry3 = (h3 + (int64_t)(1L << 24)) >> 25;
    h4 += carry3;
    h3 -= carry3 * ((uint64_t) 1L << 25);
    carry7 = (h7 + (int64_t)(1L << 24)) >> 25;
    h8 += carry7;
    h7 -= carry7 * ((uint64_t) 1L << 25);

    carry4 = (h4 + (int64_t)(1L << 25)) >> 26;
    h5 += carry4;
    h4 -= carry4 * ((uint64_t) 1L << 26);
    carry8 = (h8 + (int64_t)(1L << 25)) >> 26;
    h9 += carry8;
    h8 -= carry8 * ((uint64_t) 1L << 26);

    carry9 = (h9 + (int64_t)(1L << 24)) >> 25;
    h0 += carry9 * 19;
    h9 -= carry9 * ((uint64_t) 1L << 25);

    carry0 = (h0 + (int64_t)(1L << 25)) >> 26;
    h1 += carry0;
    h0 -= carry0 * ((uint64_t) 1L << 26);

    h[0] = (int32_t) h0;
    h[1] = (int32_t) h1;
    h[2] = (int32_t) h2;
    h[3] = (int32_t) h3;
    h[4] = (int32_t) h4;
    h[5] = (int32_t) h5;
    h[6] = (int32_t) h6;
    h[7] = (int32_t) h7;
    h[8] = (int32_t) h8;
    h[9] = (int32_t) h9;
}

static void
bs_r10_fe25519_frombytes(bs_r10_fe25519 h, const unsigned char *s)
{
    int64_t h0 = bs_r10_load_4(s);
    int64_t h1 = bs_r10_load_3(s + 4) << 6;
    int64_t h2 = bs_r10_load_3(s + 7) << 5;
    int64_t h3 = bs_r10_load_3(s + 10) << 3;
    int64_t h4 = bs_r10_load_3(s + 13) << 2;
    int64_t h5 = bs_r10_load_4(s + 16);
    int64_t h6 = bs_r10_load_3(s + 20) << 7;
    int64_t h7 = bs_r10_load_3(s + 23) << 5;
    int64_t h8 = bs_r10_load_3(s + 26) << 4;
    int64_t h9 = (bs_r10_load_3(s + 29) & 8388607) << 2;

    int64_t carry0;
    int64_t carry1;
    int64_t carry2;
    int64_t carry3;
    int64_t carry4;
    int64_t carry5;
    int64_t carry6;
    int64_t carry7;
    int64_t carry8;
    int64_t carry9;

    carry9 = (h9 + (int64_t)(1L << 24)) >> 25;
    h0 += carry9 * 19;
    h9 -= carry9 * ((uint64_t) 1L << 25);
    carry1 = (h1 + (int64_t)(1L << 24)) >> 25;
    h2 += carry1;
    h1 -= carry1 * ((uint64_t) 1L << 25);
    carry3 = (h3 + (int64_t)(1L << 24)) >> 25;
    h4 += carry3;
    h3 -= carry3 * ((uint64_t) 1L << 25);
    carry5 = (h5 + (int64_t)(1L << 24)) >> 25;
    h6 += carry5;
    h5 -= carry5 * ((uint64_t) 1L << 25);
    carry7 = (h7 + (int64_t)(1L << 24)) >> 25;
    h8 += carry7;
    h7 -= carry7 * ((uint64_t) 1L << 25);

    carry0 = (h0 + (int64_t)(1L << 25)) >> 26;
    h1 += carry0;
    h0 -= carry0 * ((uint64_t) 1L << 26);
    carry2 = (h2 + (int64_t)(1L << 25)) >> 26;
    h3 += carry2;
    h2 -= carry2 * ((uint64_t) 1L << 26);
    carry4 = (h4 + (int64_t)(1L << 25)) >> 26;
    h5 += carry4;
    h4 -= carry4 * ((uint64_t) 1L << 26);
    carry6 = (h6 + (int64_t)(1L << 25)) >> 26;
    h7 += carry6;
    h6 -= carry6 * ((uint64_t) 1L << 26);
    carry8 = (h8 + (int64_t)(1L << 25)) >> 26;
    h9 += carry8;
    h8 -= carry8 * ((uint64_t) 1L << 26);

    h[0] = (int32_t) h0;
    h[1] = (int32_t) h1;
    h[2] = (int32_t) h2;
    h[3] = (int32_t) h3;
    h[4] = (int32_t) h4;
    h[5] = (int32_t) h5;
    h[6] = (int32_t) h6;
    h[7] = (int32_t) h7;
    h[8] = (int32_t) h8;
    h[9] = (int32_t) h9;
}

static void
bs_r10_fe25519_reduce(bs_r10_fe25519 h, const bs_r10_fe25519 f)
{
    int32_t h0 = f[0];
    int32_t h1 = f[1];
    int32_t h2 = f[2];
    int32_t h3 = f[3];
    int32_t h4 = f[4];
    int32_t h5 = f[5];
    int32_t h6 = f[6];
    int32_t h7 = f[7];
    int32_t h8 = f[8];
    int32_t h9 = f[9];

    int32_t q;
    int32_t carry0, carry1, carry2, carry3, carry4, carry5, carry6, carry7, carry8, carry9;

    q = (19 * h9 + ((uint32_t) 1L << 24)) >> 25;
    q = (h0 + q) >> 26;
    q = (h1 + q) >> 25;
    q = (h2 + q) >> 26;
    q = (h3 + q) >> 25;
    q = (h4 + q) >> 26;
    q = (h5 + q) >> 25;
    q = (h6 + q) >> 26;
    q = (h7 + q) >> 25;
    q = (h8 + q) >> 26;
    q = (h9 + q) >> 25;

    /* Goal: Output h-(2^255-19)q, which is between 0 and 2^255-20. */
    h0 += 19 * q;
    /* Goal: Output h-2^255 q, which is between 0 and 2^255-20. */

    carry0 = h0 >> 26;
    h1 += carry0;
    h0 -= carry0 * ((uint32_t) 1L << 26);
    carry1 = h1 >> 25;
    h2 += carry1;
    h1 -= carry1 * ((uint32_t) 1L << 25);
    carry2 = h2 >> 26;
    h3 += carry2;
    h2 -= carry2 * ((uint32_t) 1L << 26);
    carry3 = h3 >> 25;
    h4 += carry3;
    h3 -= carry3 * ((uint32_t) 1L << 25);
    carry4 = h4 >> 26;
    h5 += carry4;
    h4 -= carry4 * ((uint32_t) 1L << 26);
    carry5 = h5 >> 25;
    h6 += carry5;
    h5 -= carry5 * ((uint32_t) 1L << 25);
    carry6 = h6 >> 26;
    h7 += carry6;
    h6 -= carry6 * ((uint32_t) 1L << 26);
    carry7 = h7 >> 25;
    h8 += carry7;
    h7 -= carry7 * ((uint32_t) 1L << 25);
    carry8 = h8 >> 26;
    h9 += carry8;
    h8 -= carry8 * ((uint32_t) 1L << 26);
    carry9 = h9 >> 25;
    h9 -= carry9 * ((uint32_t) 1L << 25);

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
    h[5] = h5;
    h[6] = h6;
    h[7] = h7;
    h[8] = h8;
    h[9] = h9;
}

static void
bs_r10_fe25519_tobytes(unsigned char *s, const bs_r10_fe25519 h)
{
    bs_r10_fe25519 t;

    bs_r10_fe25519_reduce(t, h);
    s[0]  = t[0] >> 0;
    s[1]  = t[0] >> 8;
    s[2]  = t[0] >> 16;
    s[3]  = (t[0] >> 24) | (t[1] * ((uint32_t) 1 << 2));
    s[4]  = t[1] >> 6;
    s[5]  = t[1] >> 14;
    s[6]  = (t[1] >> 22) | (t[2] * ((uint32_t) 1 << 3));
    s[7]  = t[2] >> 5;
    s[8]  = t[2] >> 13;
    s[9]  = (t[2] >> 21) | (t[3] * ((uint32_t) 1 << 5));
    s[10] = t[3] >> 3;
    s[11] = t[3] >> 11;
    s[12] = (t[3] >> 19) | (t[4] * ((uint32_t) 1 << 6));
    s[13] = t[4] >> 2;
    s[14] = t[4] >> 10;
    s[15] = t[4] >> 18;
    s[16] = t[5] >> 0;
    s[17] = t[5] >> 8;
    s[18] = t[5] >> 16;
    s[19] = (t[5] >> 24) | (t[6] * ((uint32_t) 1 << 1));
    s[20] = t[6] >> 7;
    s[21] = t[6] >> 15;
    s[22] = (t[6] >> 23) | (t[7] * ((uint32_t) 1 << 3));
    s[23] = t[7] >> 5;
    s[24] = t[7] >> 13;
    s[25] = (t[7] >> 21) | (t[8] * ((uint32_t) 1 << 4));
    s[26] = t[8] >> 4;
    s[27] = t[8] >> 12;
    s[28] = (t[8] >> 20) | (t[9] * ((uint32_t) 1 << 6));
    s[29] = t[9] >> 2;
    s[30] = t[9] >> 10;
    s[31] = t[9] >> 18;
}
#endif

static inline uint64_t
bs_r10_load_3(const unsigned char *in)
{
    uint64_t result;

    result = (uint64_t) in[0];
    result |= ((uint64_t) in[1]) << 8;
    result |= ((uint64_t) in[2]) << 16;

    return result;
}

static inline uint64_t
bs_r10_load_4(const unsigned char *in)
{
    uint64_t result;

    result = (uint64_t) in[0];
    result |= ((uint64_t) in[1]) << 8;
    result |= ((uint64_t) in[2]) << 16;
    result |= ((uint64_t) in[3]) << 24;

    return result;
}

static void
bs_r10_fe25519_invert(bs_r10_fe25519 out, const bs_r10_fe25519 z)
{
    bs_r10_fe25519 t0;
    bs_r10_fe25519 t1;
    bs_r10_fe25519 t2;
    bs_r10_fe25519 t3;
    int     i;

    bs_r10_fe25519_sq(t0, z);
    bs_r10_fe25519_sq(t1, t0);
    bs_r10_fe25519_sq(t1, t1);
    bs_r10_fe25519_mul(t1, z, t1);
    bs_r10_fe25519_mul(t0, t0, t1);
    bs_r10_fe25519_sq(t2, t0);
    bs_r10_fe25519_mul(t1, t1, t2);
    bs_r10_fe25519_sq(t2, t1);
    for (i = 1; i < 5; ++i) {
        bs_r10_fe25519_sq(t2, t2);
    }
    bs_r10_fe25519_mul(t1, t2, t1);
    bs_r10_fe25519_sq(t2, t1);
    for (i = 1; i < 10; ++i) {
        bs_r10_fe25519_sq(t2, t2);
    }
    bs_r10_fe25519_mul(t2, t2, t1);
    bs_r10_fe25519_sq(t3, t2);
    for (i = 1; i < 20; ++i) {
        bs_r10_fe25519_sq(t3, t3);
    }
    bs_r10_fe25519_mul(t2, t3, t2);
    for (i = 1; i < 11; ++i) {
        bs_r10_fe25519_sq(t2, t2);
    }
    bs_r10_fe25519_mul(t1, t2, t1);
    bs_r10_fe25519_sq(t2, t1);
    for (i = 1; i < 50; ++i) {
        bs_r10_fe25519_sq(t2, t2);
    }
    bs_r10_fe25519_mul(t2, t2, t1);
    bs_r10_fe25519_sq(t3, t2);
    for (i = 1; i < 100; ++i) {
        bs_r10_fe25519_sq(t3, t3);
    }
    bs_r10_fe25519_mul(t2, t3, t2);
    for (i = 1; i < 51; ++i) {
        bs_r10_fe25519_sq(t2, t2);
    }
    bs_r10_fe25519_mul(t1, t2, t1);
    for (i = 1; i < 6; ++i) {
        bs_r10_fe25519_sq(t1, t1);
    }
    bs_r10_fe25519_mul(out, t1, t0);
}

static void
bs_r10_fe25519_pow22523(bs_r10_fe25519 out, const bs_r10_fe25519 z)
{
    bs_r10_fe25519 t0;
    bs_r10_fe25519 t1;
    bs_r10_fe25519 t2;
    int     i;

    bs_r10_fe25519_sq(t0, z);
    bs_r10_fe25519_sq(t1, t0);
    bs_r10_fe25519_sq(t1, t1);
    bs_r10_fe25519_mul(t1, z, t1);
    bs_r10_fe25519_mul(t0, t0, t1);
    bs_r10_fe25519_sq(t0, t0);
    bs_r10_fe25519_mul(t0, t1, t0);
    bs_r10_fe25519_sq(t1, t0);
    for (i = 1; i < 5; ++i) {
        bs_r10_fe25519_sq(t1, t1);
    }
    bs_r10_fe25519_mul(t0, t1, t0);
    bs_r10_fe25519_sq(t1, t0);
    for (i = 1; i < 10; ++i) {
        bs_r10_fe25519_sq(t1, t1);
    }
    bs_r10_fe25519_mul(t1, t1, t0);
    bs_r10_fe25519_sq(t2, t1);
    for (i = 1; i < 20; ++i) {
        bs_r10_fe25519_sq(t2, t2);
    }
    bs_r10_fe25519_mul(t1, t2, t1);
    for (i = 1; i < 11; ++i) {
        bs_r10_fe25519_sq(t1, t1);
    }
    bs_r10_fe25519_mul(t0, t1, t0);
    bs_r10_fe25519_sq(t1, t0);
    for (i = 1; i < 50; ++i) {
        bs_r10_fe25519_sq(t1, t1);
    }
    bs_r10_fe25519_mul(t1, t1, t0);
    bs_r10_fe25519_sq(t2, t1);
    for (i = 1; i < 100; ++i) {
        bs_r10_fe25519_sq(t2, t2);
    }
    bs_r10_fe25519_mul(t1, t2, t1);
    for (i = 1; i < 51; ++i) {
        bs_r10_fe25519_sq(t1, t1);
    }
    bs_r10_fe25519_mul(t0, t1, t0);
    bs_r10_fe25519_sq(t0, t0);
    bs_r10_fe25519_sq(t0, t0);
    bs_r10_fe25519_mul(out, t0, z);
}

static void
bs_r10_ge25519_add(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p, const bs_r10_ge25519_cached *q)
{
    bs_r10_fe25519 t0;

    bs_r10_fe25519_add(r->bs_r10_X, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_sub(r->bs_r10_Y, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_mul(r->bs_r10_Z, r->bs_r10_X, q->YplusX);
    bs_r10_fe25519_mul(r->bs_r10_Y, r->bs_r10_Y, q->YminusX);
    bs_r10_fe25519_mul(r->bs_r10_T, q->T2d, p->bs_r10_T);
    bs_r10_fe25519_mul(r->bs_r10_X, p->bs_r10_Z, q->bs_r10_Z);
    bs_r10_fe25519_add(t0, r->bs_r10_X, r->bs_r10_X);
    bs_r10_fe25519_sub(r->bs_r10_X, r->bs_r10_Z, r->bs_r10_Y);
    bs_r10_fe25519_add(r->bs_r10_Y, r->bs_r10_Z, r->bs_r10_Y);
    bs_r10_fe25519_add(r->bs_r10_Z, t0, r->bs_r10_T);
    bs_r10_fe25519_sub(r->bs_r10_T, t0, r->bs_r10_T);
}

static void
bs_r10_slide_vartime(signed char *r, const unsigned char *a)
{
    int i;
    int b;
    int k;
    int ribs;
    int cmp;

    for (i = 0; i < 256; ++i) {
        r[i] = 1 & (a[i >> 3] >> (i & 7));
    }
    for (i = 0; i < 256; ++i) {
        if (! r[i]) {
            continue;
        }
        for (b = 1; b <= 6 && i + b < 256; ++b) {
            if (! r[i + b]) {
                continue;
            }
            ribs = r[i + b] << b;
            cmp = r[i] + ribs;
            if (cmp <= 15) {
                r[i] = cmp;
                r[i + b] = 0;
            } else {
                cmp = r[i] - ribs;
                if (cmp < -15) {
                    break;
                }
                r[i] = cmp;
                for (k = i + b; k < 256; ++k) {
                    if (! r[k]) {
                        r[k] = 1;
                        break;
                    }
                    r[k] = 0;
                }
            }
        }
    }
}

static int
bs_r10_ge25519_frombytes_negate_vartime(bs_r10_ge25519_p3 *h, const unsigned char *s)
{
    bs_r10_fe25519 u;
    bs_r10_fe25519 v;
    bs_r10_fe25519 v3;
    bs_r10_fe25519 vxx;
    /* cppcheck-suppress variableScope */
    bs_r10_fe25519 m_root_check, p_root_check;

    bs_r10_fe25519_frombytes(h->bs_r10_Y, s);
    bs_r10_fe25519_1(h->bs_r10_Z);
    bs_r10_fe25519_sq(u, h->bs_r10_Y);
    bs_r10_fe25519_mul(v, u, bs_r10_d);
    bs_r10_fe25519_sub(u, u, h->bs_r10_Z); /* u = y^2-1 */
    bs_r10_fe25519_add(v, v, h->bs_r10_Z); /* v = dy^2+1 */

    bs_r10_fe25519_sq(v3, v);
    bs_r10_fe25519_mul(v3, v3, v); /* v3 = v^3 */
    bs_r10_fe25519_sq(h->bs_r10_X, v3);
    bs_r10_fe25519_mul(h->bs_r10_X, h->bs_r10_X, v);
    bs_r10_fe25519_mul(h->bs_r10_X, h->bs_r10_X, u); /* x = uv^7 */

    bs_r10_fe25519_pow22523(h->bs_r10_X, h->bs_r10_X); /* x = (uv^7)^((q-5)/8) */
    bs_r10_fe25519_mul(h->bs_r10_X, h->bs_r10_X, v3);
    bs_r10_fe25519_mul(h->bs_r10_X, h->bs_r10_X, u); /* x = uv^3(uv^7)^((q-5)/8) */

    bs_r10_fe25519_sq(vxx, h->bs_r10_X);
    bs_r10_fe25519_mul(vxx, vxx, v);
    bs_r10_fe25519_sub(m_root_check, vxx, u); /* vx^2-u */
    if (bs_r10_fe25519_iszero(m_root_check) == 0) {
        bs_r10_fe25519_add(p_root_check, vxx, u); /* vx^2+u */
        if (bs_r10_fe25519_iszero(p_root_check) == 0) {
            return -1;
        }
        bs_r10_fe25519_mul(h->bs_r10_X, h->bs_r10_X, bs_r10_sqrtm1);
    }

    if (bs_r10_fe25519_isnegative(h->bs_r10_X) == (s[31] >> 7)) {
        bs_r10_fe25519_neg(h->bs_r10_X, h->bs_r10_X);
    }
    bs_r10_fe25519_mul(h->bs_r10_T, h->bs_r10_X, h->bs_r10_Y);

    return 0;
}

static void
bs_r10_ge25519_madd(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p, const bs_r10_ge25519_precomp *q)
{
    bs_r10_fe25519 t0;

    bs_r10_fe25519_add(r->bs_r10_X, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_sub(r->bs_r10_Y, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_mul(r->bs_r10_Z, r->bs_r10_X, q->yplusx);
    bs_r10_fe25519_mul(r->bs_r10_Y, r->bs_r10_Y, q->yminusx);
    bs_r10_fe25519_mul(r->bs_r10_T, q->xy2d, p->bs_r10_T);
    bs_r10_fe25519_add(t0, p->bs_r10_Z, p->bs_r10_Z);
    bs_r10_fe25519_sub(r->bs_r10_X, r->bs_r10_Z, r->bs_r10_Y);
    bs_r10_fe25519_add(r->bs_r10_Y, r->bs_r10_Z, r->bs_r10_Y);
    bs_r10_fe25519_add(r->bs_r10_Z, t0, r->bs_r10_T);
    bs_r10_fe25519_sub(r->bs_r10_T, t0, r->bs_r10_T);
}

static void
bs_r10_ge25519_msub(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p, const bs_r10_ge25519_precomp *q)
{
    bs_r10_fe25519 t0;

    bs_r10_fe25519_add(r->bs_r10_X, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_sub(r->bs_r10_Y, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_mul(r->bs_r10_Z, r->bs_r10_X, q->yminusx);
    bs_r10_fe25519_mul(r->bs_r10_Y, r->bs_r10_Y, q->yplusx);
    bs_r10_fe25519_mul(r->bs_r10_T, q->xy2d, p->bs_r10_T);
    bs_r10_fe25519_add(t0, p->bs_r10_Z, p->bs_r10_Z);
    bs_r10_fe25519_sub(r->bs_r10_X, r->bs_r10_Z, r->bs_r10_Y);
    bs_r10_fe25519_add(r->bs_r10_Y, r->bs_r10_Z, r->bs_r10_Y);
    bs_r10_fe25519_sub(r->bs_r10_Z, t0, r->bs_r10_T);
    bs_r10_fe25519_add(r->bs_r10_T, t0, r->bs_r10_T);
}

static void
bs_r10_ge25519_p1p1_to_p2(bs_r10_ge25519_p2 *r, const bs_r10_ge25519_p1p1 *p)
{
    bs_r10_fe25519_mul(r->bs_r10_X, p->bs_r10_X, p->bs_r10_T);
    bs_r10_fe25519_mul(r->bs_r10_Y, p->bs_r10_Y, p->bs_r10_Z);
    bs_r10_fe25519_mul(r->bs_r10_Z, p->bs_r10_Z, p->bs_r10_T);
}

static void
bs_r10_ge25519_p1p1_to_p3(bs_r10_ge25519_p3 *r, const bs_r10_ge25519_p1p1 *p)
{
    bs_r10_fe25519_mul(r->bs_r10_X, p->bs_r10_X, p->bs_r10_T);
    bs_r10_fe25519_mul(r->bs_r10_Y, p->bs_r10_Y, p->bs_r10_Z);
    bs_r10_fe25519_mul(r->bs_r10_Z, p->bs_r10_Z, p->bs_r10_T);
    bs_r10_fe25519_mul(r->bs_r10_T, p->bs_r10_X, p->bs_r10_Y);
}

static void
bs_r10_ge25519_p2_0(bs_r10_ge25519_p2 *h)
{
    bs_r10_fe25519_0(h->bs_r10_X);
    bs_r10_fe25519_1(h->bs_r10_Y);
    bs_r10_fe25519_1(h->bs_r10_Z);
}

static void
bs_r10_ge25519_p2_dbl(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p2 *p)
{
    bs_r10_fe25519 t0;

    bs_r10_fe25519_sq(r->bs_r10_X, p->bs_r10_X);
    bs_r10_fe25519_sq(r->bs_r10_Z, p->bs_r10_Y);
    bs_r10_fe25519_sq2(r->bs_r10_T, p->bs_r10_Z);
    bs_r10_fe25519_add(r->bs_r10_Y, p->bs_r10_X, p->bs_r10_Y);
    bs_r10_fe25519_sq(t0, r->bs_r10_Y);
    bs_r10_fe25519_add(r->bs_r10_Y, r->bs_r10_Z, r->bs_r10_X);
    bs_r10_fe25519_sub(r->bs_r10_Z, r->bs_r10_Z, r->bs_r10_X);
    bs_r10_fe25519_sub(r->bs_r10_X, t0, r->bs_r10_Y);
    bs_r10_fe25519_sub(r->bs_r10_T, r->bs_r10_T, r->bs_r10_Z);
}

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_p3_0(bs_r10_ge25519_p3 *h)
{
    bs_r10_fe25519_0(h->bs_r10_X);
    bs_r10_fe25519_1(h->bs_r10_Y);
    bs_r10_fe25519_1(h->bs_r10_Z);
    bs_r10_fe25519_0(h->bs_r10_T);
}
#endif

static void
bs_r10_ge25519_p3_to_cached(bs_r10_ge25519_cached *r, const bs_r10_ge25519_p3 *p)
{
    bs_r10_fe25519_add(r->YplusX, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_sub(r->YminusX, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_copy(r->bs_r10_Z, p->bs_r10_Z);
    bs_r10_fe25519_mul(r->T2d, p->bs_r10_T, bs_r10_d2);
}

static void
bs_r10_ge25519_p3_to_p2(bs_r10_ge25519_p2 *r, const bs_r10_ge25519_p3 *p)
{
    bs_r10_fe25519_copy(r->bs_r10_X, p->bs_r10_X);
    bs_r10_fe25519_copy(r->bs_r10_Y, p->bs_r10_Y);
    bs_r10_fe25519_copy(r->bs_r10_Z, p->bs_r10_Z);
}

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_p3_tobytes(unsigned char *s, const bs_r10_ge25519_p3 *h)
{
    bs_r10_fe25519 recip;
    bs_r10_fe25519 x;
    bs_r10_fe25519 y;

    bs_r10_fe25519_invert(recip, h->bs_r10_Z);
    bs_r10_fe25519_mul(x, h->bs_r10_X, recip);
    bs_r10_fe25519_mul(y, h->bs_r10_Y, recip);
    bs_r10_fe25519_tobytes(s, y);
    s[31] ^= bs_r10_fe25519_isnegative(x) << 7;
}
#endif

static void
bs_r10_ge25519_p3_dbl(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p)
{
    bs_r10_ge25519_p2 q;
    bs_r10_ge25519_p3_to_p2(&q, p);
    bs_r10_ge25519_p2_dbl(r, &q);
}

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_precomp_0(bs_r10_ge25519_precomp *h)
{
    bs_r10_fe25519_1(h->yplusx);
    bs_r10_fe25519_1(h->yminusx);
    bs_r10_fe25519_0(h->xy2d);
}
#endif

#ifndef BISCUIT_REF10_COMPACT
static unsigned char
bs_r10_equal(signed char b, signed char c)
{
    const unsigned char x  = (unsigned char) b ^ (unsigned char) c; /* 0: yes; 1..255: no */
    uint32_t            y  = (uint32_t) x; /* 0: yes; 1..255: no */

    y--;
    return ((y >> 29) ^ bs_r10_optblocker_u8) >> 2; /* 1: yes; 0: no */
}
#endif

#ifndef BISCUIT_REF10_COMPACT
static unsigned char
bs_r10_negative(signed char b)
{
    const uint8_t x = (uint8_t) b; /* 0..127: no 128..255: yes */
    return ((x >> 5) ^ bs_r10_optblocker_u8) >> 2; /* 1: yes; 0: no */
}
#endif

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_cmov(bs_r10_ge25519_precomp *t, const bs_r10_ge25519_precomp *u, unsigned char b)
{
    bs_r10_fe25519_cmov(t->yplusx, u->yplusx, b);
    bs_r10_fe25519_cmov(t->yminusx, u->yminusx, b);
    bs_r10_fe25519_cmov(t->xy2d, u->xy2d, b);
}
#endif

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_cmov8(bs_r10_ge25519_precomp *t, const bs_r10_ge25519_precomp precomp[8], const signed char b)
{
    bs_r10_ge25519_precomp     minust;
    const unsigned char bnegative = bs_r10_negative(b);
    const unsigned char babs      = b - (((-bnegative) & b) * ((signed char) 1 << 1));

    bs_r10_ge25519_precomp_0(t);
    bs_r10_ge25519_cmov(t, &precomp[0], bs_r10_equal(babs, 1));
    bs_r10_ge25519_cmov(t, &precomp[1], bs_r10_equal(babs, 2));
    bs_r10_ge25519_cmov(t, &precomp[2], bs_r10_equal(babs, 3));
    bs_r10_ge25519_cmov(t, &precomp[3], bs_r10_equal(babs, 4));
    bs_r10_ge25519_cmov(t, &precomp[4], bs_r10_equal(babs, 5));
    bs_r10_ge25519_cmov(t, &precomp[5], bs_r10_equal(babs, 6));
    bs_r10_ge25519_cmov(t, &precomp[6], bs_r10_equal(babs, 7));
    bs_r10_ge25519_cmov(t, &precomp[7], bs_r10_equal(babs, 8));
    bs_r10_fe25519_copy(minust.yplusx, t->yminusx);
    bs_r10_fe25519_copy(minust.yminusx, t->yplusx);
    bs_r10_fe25519_neg(minust.xy2d, t->xy2d);
    bs_r10_ge25519_cmov(t, &minust, bnegative);
}
#endif

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_cmov8_base(bs_r10_ge25519_precomp *t, const int pos, const signed char b)
{
    static const bs_r10_ge25519_precomp base[32][8] = { /* base[i][j] = (j+1)*256^i*bs_r10_B */
#ifdef BS_REF10_WIDE
{ /* 0/31 */
  {
    { 1288382639258501, 245678601348599, 269427782077623, 1462984067271730, 137412439391563 },
    { 62697248952638, 204681361388450, 631292143396476, 338455783676468, 1213667448819585 },
    { 301289933810280, 1259582250014073, 1422107436869536, 796239922652654, 1953934009299142 }
  },
  {
    { 1380971894829527, 790832306631236, 2067202295274102, 1995808275510000, 1566530869037010 },
    { 463307831301544, 432984605774163, 1610641361907204, 750899048855000, 1894842303421586 },
    { 748439484463711, 1033211726465151, 1396005112841647, 1611506220286469, 1972177495910992 }
  },
  {
    { 1601611775252272, 1720807796594148, 1132070835939856, 1260455018889551, 2147779492816911 },
    { 316559037616741, 2177824224946892, 1459442586438991, 1461528397712656, 751590696113597 },
    { 1850748884277385, 1200145853858453, 1068094770532492, 672251375690438, 1586055907191707 }
  },
  {
    { 934282339813791, 1846903124198670, 1172395437954843, 1007037127761661, 1830588347719256 },
    { 1694390458783935, 1735906047636159, 705069562067493, 648033061693059, 696214010414170 },
    { 1121406372216585, 192876649532226, 190294192191717, 1994165897297032, 2245000007398739 }
  },
  {
    { 769950342298419, 132954430919746, 844085933195555, 974092374476333, 726076285546016 },
    { 425251763115706, 608463272472562, 442562545713235, 837766094556764, 374555092627893 },
    { 1086255230780037, 274979815921559, 1960002765731872, 929474102396301, 1190409889297339 }
  },
  {
    { 1388594989461809, 316767091099457, 394298842192982, 1230079486801005, 1440737038838979 },
    { 7380825640100, 146210432690483, 304903576448906, 1198869323871120, 997689833219095 },
    { 1181317918772081, 114573476638901, 262805072233344, 265712217171332, 294181933805782 }
  },
  {
    { 665000864555967, 2065379846933859, 370231110385876, 350988370788628, 1233371373142985 },
    { 2019367628972465, 676711900706637, 110710997811333, 1108646842542025, 517791959672113 },
    { 965130719900578, 247011430587952, 526356006571389, 91986625355052, 2157223321444601 }
  },
  {
    { 2068619540119183, 1966274918058806, 957728544705549, 729906502578991, 159834893065166 },
    { 2073601412052185, 31021124762708, 264500969797082, 248034690651703, 1030252227928288 },
    { 551790716293402, 1989538725166328, 801169423371717, 2052451893578887, 678432056995012 }
  }
},
{ /* 1/31 */
  {
    { 1368953770187805, 790347636712921, 437508475667162, 2142576377050580, 1932081720066286 },
    { 953638594433374, 1092333936795051, 1419774766716690, 805677984380077, 859228993502513 },
    { 1200766035879111, 20142053207432, 1465634435977050, 1645256912097844, 295121984874596 }
  },
  {
    { 1735718747031557, 1248237894295956, 1204753118328107, 976066523550493, 65943769534592 },
    { 1060098822528990, 1586825862073490, 212301317240126, 1975302711403555, 666724059764335 },
    { 1091990273418756, 1572899409348578, 80968014455247, 306009358661350, 1520450739132526 }
  },
  {
    { 1480517209436112, 1511153322193952, 1244343858991172, 304788150493241, 369136856496443 },
    { 2151330273626164, 762045184746182, 1688074332551515, 823046109005759, 907602769079491 },
    { 2047386910586836, 168470092900250, 1552838872594810, 340951180073789, 360819374702533 }
  },
  {
    { 1982622644432056, 2014393600336956, 128909208804214, 1617792623929191, 105294281913815 },
    { 980234343912898, 1712256739246056, 588935272190264, 204298813091998, 841798321043288 },
    { 197561292938973, 454817274782871, 1963754960082318, 2113372252160468, 971377527342673 }
  },
  {
    { 164699448829328, 3127451757672, 1199504971548753, 1766155447043652, 1899238924683527 },
    { 732262946680281, 1674412764227063, 2182456405662809, 1350894754474250, 558458873295247 },
    { 2103305098582922, 1960809151316468, 715134605001343, 1454892949167181, 40827143824949 }
  },
  {
    { 1239289043050212, 1744654158124578, 758702410031698, 1796762995074688, 1603056663766 },
    { 2232056027107988, 987343914584615, 2115594492994461, 1819598072792159, 1119305654014850 },
    { 320153677847348, 939613871605645, 641883205761567, 1930009789398224, 329165806634126 }
  },
  {
    { 980930490474130, 1242488692177893, 1251446316964684, 1086618677993530, 1961430968465772 },
    { 276821765317453, 1536835591188030, 1305212741412361, 61473904210175, 2051377036983058 },
    { 833449923882501, 1750270368490475, 1123347002068295, 185477424765687, 278090826653186 }
  },
  {
    { 794524995833413, 1849907304548286, 53348672473145, 1272368559505217, 1147304168324779 },
    { 1504846112759364, 1203096289004681, 562139421471418, 274333017451844, 1284344053775441 },
    { 483048732424432, 2116063063343382, 30120189902313, 292451576741007, 1156379271702225 }
  }
},
{ /* 2/31 */
  {
    { 928372153029038, 2147692869914564, 1455665844462196, 1986737809425946, 185207050258089 },
    { 137732961814206, 706670923917341, 1387038086865771, 1965643813686352, 1384777115696347 },
    { 481144981981577, 2053319313589856, 2065402289827512, 617954271490316, 1106602634668125 }
  },
  {
    { 696298019648792, 893299659040895, 1148636718636009, 26734077349617, 2203955659340681 },
    { 657390353372855, 998499966885562, 991893336905797, 810470207106761, 343139804608786 },
    { 791736669492960, 934767652997115, 824656780392914, 1759463253018643, 361530362383518 }
  },
  {
    { 2022541353055597, 2094700262587466, 1551008075025686, 242785517418164, 695985404963562 },
    { 1287487199965223, 2215311941380308, 1552928390931986, 1664859529680196, 1125004975265243 },
    { 677434665154918, 989582503122485, 1817429540898386, 1052904935475344, 1143826298169798 }
  },
  {
    { 367266328308408, 318431188922404, 695629353755355, 634085657580832, 24581612564426 },
    { 773360688841258, 1815381330538070, 363773437667376, 539629987070205, 783280434248437 },
    { 180820816194166, 168937968377394, 748416242794470, 1227281252254508, 1567587861004268 }
  },
  {
    { 478775558583645, 2062896624554807, 699391259285399, 358099408427873, 1277310261461761 },
    { 1984740906540026, 1079164179400229, 1056021349262661, 1659958556483663, 1088529069025527 },
    { 580736401511151, 1842931091388998, 1177201471228238, 2075460256527244, 1301133425678027 }
  },
  {
    { 1515728832059182, 1575261009617579, 1510246567196186, 191078022609704, 116661716289141 },
    { 1295295738269652, 1714742313707026, 545583042462581, 2034411676262552, 1513248090013606 },
    { 230710545179830, 30821514358353, 760704303452229, 390668103790604, 573437871383156 }
  },
  {
    { 1169380107545646, 263167233745614, 2022901299054448, 819900753251120, 2023898464874585 },
    { 2102254323485823, 1570832666216754, 34696906544624, 1993213739807337, 70638552271463 },
    { 894132856735058, 548675863558441, 845349339503395, 1942269668326667, 1615682209874691 }
  },
  {
    { 1287670217537834, 1222355136884920, 1846481788678694, 1150426571265110, 1613523400722047 },
    { 793388516527298, 1315457083650035, 1972286999342417, 1901825953052455, 338269477222410 },
    { 550201530671806, 778605267108140, 2063911101902983, 115500557286349, 2041641272971022 }
  }
},
{ /* 3/31 */
  {
    { 717255318455100, 519313764361315, 2080406977303708, 541981206705521, 774328150311600 },
    { 261715221532238, 1795354330069993, 1496878026850283, 499739720521052, 389031152673770 },
    { 1997217696294013, 1717306351628065, 1684313917746180, 1644426076011410, 1857378133465451 }
  },
  {
    { 1475434724792648, 76931896285979, 1116729029771667, 2002544139318042, 725547833803938 },
    { 2022306639183567, 726296063571875, 315345054448644, 1058733329149221, 1448201136060677 },
    { 1710065158525665, 1895094923036397, 123988286168546, 1145519900776355, 1607510767693874 }
  },
  {
    { 561605375422540, 1071733543815037, 131496498800990, 1946868434569999, 828138133964203 },
    { 1548495173745801, 442310529226540, 998072547000384, 553054358385281, 644824326376171 },
    { 1445526537029440, 2225519789662536, 914628859347385, 1064754194555068, 1660295614401091 }
  },
  {
    { 1199690223111956, 24028135822341, 66638289244341, 57626156285975, 565093967979607 },
    { 876926774220824, 554618976488214, 1012056309841565, 839961821554611, 1414499340307677 },
    { 703047626104145, 1266841406201770, 165556500219173, 486991595001879, 1011325891650656 }
  },
  {
    { 1622861044480487, 1156394801573634, 1869132565415504, 327103985777730, 2095342781472284 },
    { 334886927423922, 489511099221528, 129160865966726, 1720809113143481, 619700195649254 },
    { 1646545795166119, 1758370782583567, 714746174550637, 1472693650165135, 898994790308209 }
  },
  {
    { 333403773039279, 295772542452938, 1693106465353610, 912330357530760, 471235657950362 },
    { 1811196219982022, 1068969825533602, 289602974833439, 1988956043611592, 863562343398367 },
    { 906282429780072, 2108672665779781, 432396390473936, 150625823801893, 1708930497638539 }
  },
  {
    { 925664675702328, 21416848568684, 1831436641861340, 601157008940113, 371818055044496 },
    { 1479786007267725, 1738881859066675, 68646196476567, 2146507056100328, 1247662817535471 },
    { 52035296774456, 939969390708103, 312023458773250, 59873523517659, 1231345905848899 }
  },
  {
    { 643355106415761, 290186807495774, 2013561737429023, 319648069511546, 393736678496162 },
    { 129358342392716, 1932811617704777, 1176749390799681, 398040349861790, 1170779668090425 },
    { 2051980782668029, 121859921510665, 2048329875753063, 1235229850149665, 519062146124755 }
  }
},
{ /* 4/31 */
  {
    { 1608170971973096, 415809060360428, 1350468408164766, 2038620059057678, 1026904485989112 },
    { 1837656083115103, 1510134048812070, 906263674192061, 1821064197805734, 565375124676301 },
    { 578027192365650, 2034800251375322, 2128954087207123, 478816193810521, 2196171989962750 }
  },
  {
    { 1633188840273139, 852787172373708, 1548762607215796, 1266275218902681, 1107218203325133 },
    { 462189358480054, 1784816734159228, 1611334301651368, 1303938263943540, 707589560319424 },
    { 1038829280972848, 38176604650029, 753193246598573, 1136076426528122, 595709990562434 }
  },
  {
    { 1408451820859834, 2194984964010833, 2198361797561729, 1061962440055713, 1645147963442934 },
    { 4701053362120, 1647641066302348, 1047553002242085, 1923635013395977, 206970314902065 },
    { 1750479161778571, 1362553355169293, 1891721260220598, 966109370862782, 1024913988299801 }
  },
  {
    { 212699049131723, 1117950018299775, 1873945661751056, 1403802921984058, 130896082652698 },
    { 636808533673210, 1262201711667560, 390951380330599, 1663420692697294, 561951321757406 },
    { 520731594438141, 1446301499955692, 273753264629267, 1565101517999256, 1019411827004672 }
  },
  {
    { 926527492029409, 1191853477411379, 734233225181171, 184038887541270, 1790426146325343 },
    { 1464651961852572, 1483737295721717, 1519450561335517, 1161429831763785, 405914998179977 },
    { 996126634382301, 796204125879525, 127517800546509, 344155944689303, 615279846169038 }
  },
  {
    { 738724080975276, 2188666632415296, 1961313708559162, 1506545807547587, 1151301638969740 },
    { 622917337413835, 1218989177089035, 1284857712846592, 970502061709359, 351025208117090 },
    { 2067814584765580, 1677855129927492, 2086109782475197, 235286517313238, 1416314046739645 }
  },
  {
    { 586844262630358, 307444381952195, 458399356043426, 602068024507062, 1028548203415243 },
    { 678489922928203, 2016657584724032, 90977383049628, 1026831907234582, 615271492942522 },
    { 301225714012278, 1094837270268560, 1202288391010439, 644352775178361, 1647055902137983 }
  },
  {
    { 1210746697896478, 1416608304244708, 686487477217856, 1245131191434135, 1051238336855737 },
    { 1135604073198207, 1683322080485474, 769147804376683, 2086688130589414, 900445683120379 },
    { 1971518477615628, 401909519527336, 448627091057375, 1409486868273821, 1214789035034363 }
  }
},
{ /* 5/31 */
  {
    { 1364039144731711, 1897497433586190, 2203097701135459, 145461396811251, 1349844460790699 },
    { 1045230323257973, 818206601145807, 630513189076103, 1672046528998132, 807204017562437 },
    { 439961968385997, 386362664488986, 1382706320807688, 309894000125359, 2207801346498567 }
  },
  {
    { 1229004686397588, 920643968530863, 123975893911178, 681423993215777, 1400559197080973 },
    { 2003766096898049, 170074059235165, 1141124258967971, 1485419893480973, 1573762821028725 },
    { 729905708611432, 1270323270673202, 123353058984288, 426460209632942, 2195574535456672 }
  },
  {
    { 1271140255321235, 2044363183174497, 52125387634689, 1445120246694705, 942541986339084 },
    { 1761608437466135, 583360847526804, 1586706389685493, 2157056599579261, 1170692369685772 },
    { 871476219910823, 1878769545097794, 2241832391238412, 548957640601001, 690047440233174 }
  },
  {
    { 297194732135507, 1366347803776820, 1301185512245601, 561849853336294, 1533554921345731 },
    { 999628998628371, 1132836708493400, 2084741674517453, 469343353015612, 678782988708035 },
    { 2189427607417022, 699801937082607, 412764402319267, 1478091893643349, 2244675696854460 }
  },
  {
    { 1712292055966563, 204413590624874, 1405738637332841, 408981300829763, 861082219276721 },
    { 508561155940631, 966928475686665, 2236717801150132, 424543858577297, 2089272956986143 },
    { 221245220129925, 1156020201681217, 491145634799213, 542422431960839, 828100817819207 }
  },
  {
    { 153756971240384, 1299874139923977, 393099165260502, 1058234455773022, 996989038681183 },
    { 559086812798481, 573177704212711, 1629737083816402, 1399819713462595, 1646954378266038 },
    { 1887963056288059, 228507035730124, 1468368348640282, 930557653420194, 613513962454686 }
  },
  {
    { 1224529808187553, 1577022856702685, 2206946542980843, 625883007765001, 279930793512158 },
    { 1076287717051609, 1114455570543035, 187297059715481, 250446884292121, 1885187512550540 },
    { 902497362940219, 76749815795675, 1657927525633846, 1420238379745202, 1340321636548352 }
  },
  {
    { 1129576631190784, 1281994010027327, 996844254743018, 257876363489249, 1150850742055018 },
    { 628740660038789, 1943038498527841, 467786347793886, 1093341428303375, 235413859513003 },
    { 237425418909360, 469614029179605, 1512389769174935, 1241726368345357, 441602891065214 }
  }
},
{ /* 6/31 */
  {
    { 1736417953058555, 726531315520508, 1833335034432527, 1629442561574747, 624418919286085 },
    { 1960754663920689, 497040957888962, 1909832851283095, 1271432136996826, 2219780368020940 },
    { 1537037379417136, 1358865369268262, 2130838645654099, 828733687040705, 1999987652890901 }
  },
  {
    { 629042105241814, 1098854999137608, 887281544569320, 1423102019874777, 7911258951561 },
    { 1811562332665373, 1501882019007673, 2213763501088999, 359573079719636, 36370565049116 },
    { 218907117361280, 1209298913016966, 1944312619096112, 1130690631451061, 1342327389191701 }
  },
  {
    { 1369976867854704, 1396479602419169, 1765656654398856, 2203659200586299, 998327836117241 },
    { 2230701885562825, 1348173180338974, 2172856128624598, 1426538746123771, 444193481326151 },
    { 784210426627951, 918204562375674, 1284546780452985, 1324534636134684, 1872449409642708 }
  },
  {
    { 319638829540294, 596282656808406, 2037902696412608, 1557219121643918, 341938082688094 },
    { 1901860206695915, 2004489122065736, 1625847061568236, 973529743399879, 2075287685312905 },
    { 1371853944110545, 1042332820512553, 1949855697918254, 1791195775521505, 37487364849293 }
  },
  {
    { 687200189577855, 1082536651125675, 644224940871546, 340923196057951, 343581346747396 },
    { 2082717129583892, 27829425539422, 145655066671970, 1690527209845512, 1865260509673478 },
    { 1059729620568824, 2163709103470266, 1440302280256872, 1769143160546397, 869830310425069 }
  },
  {
    { 1609516219779025, 777277757338817, 2101121130363987, 550762194946473, 1905542338659364 },
    { 2024821921041576, 426948675450149, 595133284085473, 471860860885970, 600321679413000 },
    { 598474602406721, 1468128276358244, 1191923149557635, 1501376424093216, 1281662691293476 }
  },
  {
    { 1721138489890707, 1264336102277790, 433064545421287, 1359988423149466, 1561871293409447 },
    { 719520245587143, 393380711632345, 132350400863381, 1543271270810729, 1819543295798660 },
    { 396397949784152, 1811354474471839, 1362679985304303, 2117033964846756, 498041172552279 }
  },
  {
    { 1812471844975748, 1856491995543149, 126579494584102, 1036244859282620, 1975108050082550 },
    { 650623932407995, 1137551288410575, 2125223403615539, 1725658013221271, 2134892965117796 },
    { 522584000310195, 1241762481390450, 1743702789495384, 2227404127826575, 1686746002148897 }
  }
},
{ /* 7/31 */
  {
    { 427904865186312, 1703211129693455, 1585368107547509, 1436984488744336, 761188534613978 },
    { 318101947455002, 248138407995851, 1481904195303927, 309278454311197, 1258516760217879 },
    { 1275068538599310, 513726919533379, 349926553492294, 688428871968420, 1702400196000666 }
  },
  {
    { 1061864036265233, 961611260325381, 321859632700838, 1045600629959517, 1985130202504038 },
    { 1558816436882417, 1962896332636523, 1337709822062152, 1501413830776938, 294436165831932 },
    { 818359826554971, 1862173000996177, 626821592884859, 573655738872376, 1749691246745455 }
  },
  {
    { 1988022651432119, 1082111498586040, 1834020786104821, 1454826876423687, 692929915223122 },
    { 2146513703733331, 584788900394667, 464965657279958, 2183973639356127, 238371159456790 },
    { 1129007025494441, 2197883144413266, 265142755578169, 971864464758890, 1983715884903702 }
  },
  {
    { 1291366624493075, 381456718189114, 1711482489312444, 1815233647702022, 892279782992467 },
    { 444548969917454, 1452286453853356, 2113731441506810, 645188273895859, 810317625309512 },
    { 2242724082797924, 1373354730327868, 1006520110883049, 2147330369940688, 1151816104883620 }
  },
  {
    { 1745720200383796, 1911723143175317, 2056329390702074, 355227174309849, 879232794371100 },
    { 163723479936298, 115424889803150, 1156016391581227, 1894942220753364, 1970549419986329 },
    { 681981452362484, 267208874112496, 1374683991933094, 638600984916117, 646178654558546 }
  },
  {
    { 13378654854251, 106237307029567, 1944412051589651, 1841976767925457, 230702819835573 },
    { 260683893467075, 854060306077237, 913639551980112, 4704576840123, 280254810808712 },
    { 715374893080287, 1173334812210491, 1806524662079626, 1894596008000979, 398905715033393 }
  },
  {
    { 500026409727661, 1596431288195371, 1420380351989370, 985211561521489, 392444930785633 },
    { 2096421546958141, 1922523000950363, 789831022876840, 427295144688779, 320923973161730 },
    { 1927770723575450, 1485792977512719, 1850996108474547, 551696031508956, 2126047405475647 }
  },
  {
    { 2112099158080148, 742570803909715, 6484558077432, 1951119898618916, 93090382703416 },
    { 383905201636970, 859946997631870, 855623867637644, 1017125780577795, 794250831877809 },
    { 77571826285752, 999304298101753, 487841111777762, 1038031143212339, 339066367948762 }
  }
},
{ /* 8/31 */
  {
    { 674994775520533, 266035846330789, 826951213393478, 1405007746162285, 1781791018620876 },
    { 1001412661522686, 348196197067298, 1666614366723946, 888424995032760, 580747687801357 },
    { 1939560076207777, 1409892634407635, 552574736069277, 383854338280405, 190706709864139 }
  },
  {
    { 2177087163428741, 1439255351721944, 1208070840382793, 2230616362004769, 1396886392021913 },
    { 676962063230039, 1880275537148808, 2046721011602706, 888463247083003, 1318301552024067 },
    { 1466980508178206, 617045217998949, 652303580573628, 757303753529064, 207583137376902 }
  },
  {
    { 1511056752906902, 105403126891277, 493434892772846, 1091943425335976, 1802717338077427 },
    { 1853982405405128, 1878664056251147, 1528011020803992, 1019626468153565, 1128438412189035 },
    { 1963939888391106, 293456433791664, 697897559513649, 985882796904380, 796244541237972 }
  },
  {
    { 416770998629779, 389655552427054, 1314476859406756, 1749382513022778, 1161905598739491 },
    { 1428358296490651, 1027115282420478, 304840698058337, 441410174026628, 1819358356278573 },
    { 204943430200135, 1554861433819175, 216426658514651, 264149070665950, 2047097371738319 }
  },
  {
    { 1934415182909034, 1393285083565062, 516409331772960, 1157690734993892, 121039666594268 },
    { 662035583584445, 286736105093098, 1131773000510616, 818494214211439, 472943792054479 },
    { 665784778135882, 1893179629898606, 808313193813106, 276797254706413, 1563426179676396 }
  },
  {
    { 945205108984232, 526277562959295, 1324180513733566, 1666970227868664, 153547609289173 },
    { 2031433403516252, 203996615228162, 170487168837083, 981513604791390, 843573964916831 },
    { 1476570093962618, 838514669399805, 1857930577281364, 2017007352225784, 317085545220047 }
  },
  {
    { 1461557121912842, 1600674043318359, 2157134900399597, 1670641601940616, 127765583803283 },
    { 1293543509393474, 2143624609202546, 1058361566797508, 214097127393994, 946888515472729 },
    { 357067959932916, 1290876214345711, 521245575443703, 1494975468601005, 800942377643885 }
  },
  {
    { 566116659100033, 820247422481740, 994464017954148, 327157611686365, 92591318111744 },
    { 617256647603209, 1652107761099439, 1857213046645471, 1085597175214970, 817432759830522 },
    { 771808161440705, 1323510426395069, 680497615846440, 851580615547985, 1320806384849017 }
  }
},
{ /* 9/31 */
  {
    { 1219260086131915, 647169006596815, 79601124759706, 2161724213426748, 404861897060198 },
    { 1327968293887866, 1335500852943256, 1401587164534264, 558137311952440, 1551360549268902 },
    { 417621685193956, 1429953819744454, 396157358457099, 1940470778873255, 214000046234152 }
  },
  {
    { 1268047918491973, 2172375426948536, 1533916099229249, 1761293575457130, 1590622667026765 },
    { 1627072914981959, 2211603081280073, 1912369601616504, 1191770436221309, 2187309757525860 },
    { 1149147819689533, 378692712667677, 828475842424202, 2218619146419342, 70688125792186 }
  },
  {
    { 1299739417079761, 1438616663452759, 1536729078504412, 2053896748919838, 1008421032591246 },
    { 2040723824657366, 399555637875075, 632543375452995, 872649937008051, 1235394727030233 },
    { 2211311599327900, 2139787259888175, 938706616835350, 12609661139114, 2081897930719789 }
  },
  {
    { 1324994503390450, 336982330582631, 1183998925654177, 1091654665913274, 48727673971319 },
    { 1845522914617879, 1222198248335542, 150841072760134, 1927029069940982, 1189913404498011 },
    { 1079559557592645, 2215338383666441, 1903569501302605, 49033973033940, 305703433934152 }
  },
  {
    { 94653405416909, 1386121349852999, 1062130477891762, 36553947479274, 833669648948846 },
    { 1432015813136298, 440364795295369, 1395647062821501, 1976874522764578, 934452372723352 },
    { 1296625309219774, 2068273464883862, 1858621048097805, 1492281814208508, 2235868981918946 }
  },
  {
    { 1490330266465570, 1858795661361448, 1436241134969763, 294573218899647, 1208140011028933 },
    { 1282462923712748, 741885683986255, 2027754642827561, 518989529541027, 1826610009555945 },
    { 1525827120027511, 723686461809551, 1597702369236987, 244802101764964, 1502833890372311 }
  },
  {
    { 113622036244513, 1233740067745854, 674109952278496, 2114345180342965, 166764512856263 },
    { 2041668749310338, 2184405322203901, 1633400637611036, 2110682505536899, 2048144390084644 },
    { 503058759232932, 760293024620937, 2027152777219493, 666858468148475, 1539184379870952 }
  },
  {
    { 1916168475367211, 915626432541343, 883217071712575, 363427871374304, 1976029821251593 },
    { 678039535434506, 570587290189340, 1605302676614120, 2147762562875701, 1706063797091704 },
    { 1439489648586438, 2194580753290951, 832380563557396, 561521973970522, 584497280718389 }
  }
},
{ /* 10/31 */
  {
    { 187989455492609, 681223515948275, 1933493571072456, 1872921007304880, 488162364135671 },
    { 1413466089534451, 410844090765630, 1397263346404072, 408227143123410, 1594561803147811 },
    { 2102170800973153, 719462588665004, 1479649438510153, 1097529543970028, 1302363283777685 }
  },
  {
    { 942065717847195, 1069313679352961, 2007341951411051, 70973416446291, 1419433790163706 },
    { 1146565545556377, 1661971299445212, 406681704748893, 564452436406089, 1109109865829139 },
    { 2214421081775077, 1165671861210569, 1890453018796184, 3556249878661, 442116172656317 }
  },
  {
    { 753830546620811, 1666955059895019, 1530775289309243, 1119987029104146, 2164156153857580 },
    { 615171919212796, 1523849404854568, 854560460547503, 2067097370290715, 1765325848586042 },
    { 1094538949313667, 1796592198908825, 870221004284388, 2025558921863561, 1699010892802384 }
  },
  {
    { 1951351290725195, 1916457206844795, 198025184438026, 1909076887557595, 1938542290318919 },
    { 1014323197538413, 869150639940606, 1756009942696599, 1334952557375672, 1544945379082874 },
    { 764055910920305, 1603590757375439, 146805246592357, 1843313433854297, 954279890114939 }
  },
  {
    { 80113526615750, 764536758732259, 1055139345100233, 469252651759390, 617897512431515 },
    { 74497112547268, 740094153192149, 1745254631717581, 727713886503130, 1283034364416928 },
    { 525892105991110, 1723776830270342, 1476444848991936, 573789489857760, 133864092632978 }
  },
  {
    { 542611720192581, 1986812262899321, 1162535242465837, 481498966143464, 544600533583622 },
    { 64123227344372, 1239927720647794, 1360722983445904, 222610813654661, 62429487187991 },
    { 1793193323953132, 91096687857833, 70945970938921, 2158587638946380, 1537042406482111 }
  },
  {
    { 1895854577604609, 1394895708949416, 1728548428495944, 1140864900240149, 563645333603061 },
    { 141358280486863, 91435889572504, 1087208572552643, 1829599652522921, 1193307020643647 },
    { 1611230858525381, 950720175540785, 499589887488610, 2001656988495019, 88977313255908 }
  },
  {
    { 1189080501479658, 2184348804772597, 1040818725742319, 2018318290311834, 1712060030915354 },
    { 873966876953756, 1090638350350440, 1708559325189137, 672344594801910, 1320437969700239 },
    { 1508590048271766, 1131769479776094, 101550868699323, 428297785557897, 561791648661744 }
  }
},
{ /* 11/31 */
  {
    { 756417570499462, 237882279232602, 2136263418594016, 1701968045454886, 703713185137472 },
    { 1781187809325462, 1697624151492346, 1381393690939988, 175194132284669, 1483054666415238 },
    { 2175517777364616, 708781536456029, 955668231122942, 1967557500069555, 2021208005604118 }
  },
  {
    { 1115135966606887, 224217372950782, 915967306279222, 593866251291540, 561747094208006 },
    { 1443163092879439, 391875531646162, 2180847134654632, 464538543018753, 1594098196837178 },
    { 850858855888869, 319436476624586, 327807784938441, 740785849558761, 17128415486016 }
  },
  {
    { 2132756334090067, 536247820155645, 48907151276867, 608473197600695, 1261689545022784 },
    { 1525176236978354, 974205476721062, 293436255662638, 148269621098039, 137961998433963 },
    { 1121075518299410, 2071745529082111, 1265567917414828, 1648196578317805, 496232102750820 }
  },
  {
    { 122321229299801, 1022922077493685, 2001275453369484, 2017441881607947, 993205880778002 },
    { 654925550560074, 1168810995576858, 575655959430926, 905758704861388, 496774564663534 },
    { 1954109525779738, 2117022646152485, 338102630417180, 1194140505732026, 107881734943492 }
  },
  {
    { 1714785840001267, 2036500018681589, 1876380234251966, 2056717182974196, 1645855254384642 },
    { 106431476499341, 62482972120563, 1513446655109411, 807258751769522, 538491469114 },
    { 2002850762893643, 1243624520538135, 1486040410574605, 2184752338181213, 378495998083531 }
  },
  {
    { 922510868424903, 1089502620807680, 402544072617374, 1131446598479839, 1290278588136533 },
    { 1867998812076769, 715425053580701, 39968586461416, 2173068014586163, 653822651801304 },
    { 162892278589453, 182585796682149, 75093073137630, 497037941226502, 133871727117371 }
  },
  {
    { 1914596576579670, 1608999621851578, 1987629837704609, 1519655314857977, 1819193753409464 },
    { 1949315551096831, 1069003344994464, 1939165033499916, 1548227205730856, 1933767655861407 },
    { 1730519386931635, 1393284965610134, 1597143735726030, 416032382447158, 1429665248828629 }
  },
  {
    { 360275475604565, 547835731063078, 215360904187529, 596646739879007, 332709650425085 },
    { 47602113726801, 1522314509708010, 437706261372925, 814035330438027, 335930650933545 },
    { 1291597595523886, 1058020588994081, 402837842324045, 1363323695882781, 2105763393033193 }
  }
},
{ /* 12/31 */
  {
    { 109521982566564, 1715257748585139, 1112231216891516, 2046641005101484, 134249157157013 },
    { 2156991030936798, 2227544497153325, 1869050094431622, 754875860479115, 1754242344267058 },
    { 1846089562873800, 98894784984326, 1412430299204844, 171351226625762, 1100604760929008 }
  },
  {
    { 84172382130492, 499710970700046, 425749630620778, 1762872794206857, 612842602127960 },
    { 868309334532756, 1703010512741873, 1952690008738057, 4325269926064, 2071083554962116 },
    { 523094549451158, 401938899487815, 1407690589076010, 2022387426254453, 158660516411257 }
  },
  {
    { 612867287630009, 448212612103814, 571629077419196, 1466796750919376, 1728478129663858 },
    { 1723848973783452, 2208822520534681, 1718748322776940, 1974268454121942, 1194212502258141 },
    { 1254114807944608, 977770684047110, 2010756238954993, 1783628927194099, 1525962994408256 }
  },
  {
    { 232464058235826, 1948628555342434, 1835348780427694, 1031609499437291, 64472106918373 },
    { 767338676040683, 754089548318405, 1523192045639075, 435746025122062, 512692508440385 },
    { 1255955808701983, 1700487367990941, 1166401238800299, 1175121994891534, 1190934801395380 }
  },
  {
    { 349144008168292, 1337012557669162, 1475912332999108, 1321618454900458, 47611291904320 },
    { 877519947135419, 2172838026132651, 272304391224129, 1655143327559984, 886229406429814 },
    { 375806028254706, 214463229793940, 572906353144089, 572168269875638, 697556386112979 }
  },
  {
    { 1168827102357844, 823864273033637, 2071538752104697, 788062026895924, 599578340743362 },
    { 1948116082078088, 2054898304487796, 2204939184983900, 210526805152138, 786593586607626 },
    { 1915320147894736, 156481169009469, 655050471180417, 592917090415421, 2165897438660879 }
  },
  {
    { 1726336468579724, 1119932070398949, 1929199510967666, 33918788322959, 1836837863503150 },
    { 829996854845988, 217061778005138, 1686565909803640, 1346948817219846, 1723823550730181 },
    { 384301494966394, 687038900403062, 2211195391021739, 254684538421383, 1245698430589680 }
  },
  {
    { 1247567493562688, 1978182094455847, 183871474792955, 806570235643435, 288461518067916 },
    { 1449077384734201, 38285445457996, 2136537659177832, 2146493000841573, 725161151123125 },
    { 1201928866368855, 800415690605445, 1703146756828343, 997278587541744, 1858284414104014 }
  }
},
{ /* 13/31 */
  {
    { 356468809648877, 782373916933152, 1718002439402870, 1392222252219254, 663171266061951 },
    { 759628738230460, 1012693474275852, 353780233086498, 246080061387552, 2030378857679162 },
    { 2040672435071076, 888593182036908, 1298443657189359, 1804780278521327, 354070726137060 }
  },
  {
    { 1894938527423184, 1463213041477277, 474410505497651, 247294963033299, 877975941029128 },
    { 207937160991127, 12966911039119, 820997788283092, 1010440472205286, 1701372890140810 },
    { 218882774543183, 533427444716285, 1233243976733245, 435054256891319, 1509568989549904 }
  },
  {
    { 1888838535711826, 1052177758340622, 1213553803324135, 169182009127332, 463374268115872 },
    { 299137589460312, 1594371588983567, 868058494039073, 257771590636681, 1805012993142921 },
    { 1806842755664364, 2098896946025095, 1356630998422878, 1458279806348064, 347755825962072 }
  },
  {
    { 1402334161391744, 1560083671046299, 1008585416617747, 1147797150908892, 1420416683642459 },
    { 665506704253369, 273770475169863, 799236974202630, 848328990077558, 1811448782807931 },
    { 1468412523962641, 771866649897997, 1931766110147832, 799561180078482, 524837559150077 }
  },
  {
    { 2223212657821850, 630416247363666, 2144451165500328, 816911130947791, 1024351058410032 },
    { 1266603897524861, 156378408858100, 1275649024228779, 447738405888420, 253186462063095 },
    { 2022215964509735, 136144366993649, 1800716593296582, 1193970603800203, 871675847064218 }
  },
  {
    { 1862751661970328, 851596246739884, 1519315554814041, 1542798466547449, 1417975335901520 },
    { 1228168094547481, 334133883362894, 587567568420081, 433612590281181, 603390400373205 },
    { 121893973206505, 1843345804916664, 1703118377384911, 497810164760654, 101150811654673 }
  },
  {
    { 458346255946468, 290909935619344, 1452768413850679, 550922875254215, 1537286854336538 },
    { 584322311184395, 380661238802118, 114839394528060, 655082270500073, 2111856026034852 },
    { 996965581008991, 2148998626477022, 1012273164934654, 1073876063914522, 1688031788934939 }
  },
  {
    { 923487018849600, 2085106799623355, 528082801620136, 1606206360876188, 735907091712524 },
    { 1697697887804317, 1335343703828273, 831288615207040, 949416685250051, 288760277392022 },
    { 1419122478109648, 1325574567803701, 602393874111094, 2107893372601700, 1314159682671307 }
  }
},
{ /* 14/31 */
  {
    { 2201150872731804, 2180241023425241, 97663456423163, 1633405770247824, 848945042443986 },
    { 1173339555550611, 818605084277583, 47521504364289, 924108720564965, 735423405754506 },
    { 830104860549448, 1886653193241086, 1600929509383773, 1475051275443631, 286679780900937 }
  },
  {
    { 1577111294832995, 1030899169768747, 144900916293530, 1964672592979567, 568390100955250 },
    { 278388655910247, 487143369099838, 927762205508727, 181017540174210, 1616886700741287 },
    { 1191033906638969, 940823957346562, 1606870843663445, 861684761499847, 658674867251089 }
  },
  {
    { 1875032594195546, 1427106132796197, 724736390962158, 901860512044740, 635268497268760 },
    { 622869792298357, 1903919278950367, 1922588621661629, 1520574711600434, 1087100760174640 },
    { 25465949416618, 1693639527318811, 1526153382657203, 125943137857169, 145276964043999 }
  },
  {
    { 214739857969358, 920212862967915, 1939901550972269, 1211862791775221, 85097515720120 },
    { 2006245852772938, 734762734836159, 254642929763427, 1406213292755966, 239303749517686 },
    { 1619678837192149, 1919424032779215, 1357391272956794, 1525634040073113, 1310226789796241 }
  },
  {
    { 1040763709762123, 1704449869235352, 605263070456329, 1998838089036355, 1312142911487502 },
    { 1996723311435669, 1844342766567060, 985455700466044, 1165924681400960, 311508689870129 },
    { 43173156290518, 2202883069785309, 1137787467085917, 1733636061944606, 1394992037553852 }
  },
  {
    { 670078326344559, 555655025059356, 471959386282438, 2141455487356409, 849015953823125 },
    { 2197214573372804, 794254097241315, 1030190060513737, 267632515541902, 2040478049202624 },
    { 1812516004670529, 1609256702920783, 1706897079364493, 258549904773295, 996051247540686 }
  },
  {
    { 1540374301420584, 1764656898914615, 1810104162020396, 923808779163088, 664390074196579 },
    { 1323460699404750, 1262690757880991, 871777133477900, 1060078894988977, 1712236889662886 },
    { 1696163952057966, 1391710137550823, 608793846867416, 1034391509472039, 1780770894075012 }
  },
  {
    { 1367603834210841, 2131988646583224, 890353773628144, 1908908219165595, 270836895252891 },
    { 597536315471731, 40375058742586, 1942256403956049, 1185484645495932, 312666282024145 },
    { 1919411405316294, 1234508526402192, 1066863051997083, 1008444703737597, 1348810787701552 }
  }
},
{ /* 15/31 */
  {
    { 2102881477513865, 1570274565945361, 1573617900503708, 18662635732583, 2232324307922098 },
    { 1853931367696942, 8107973870707, 350214504129299, 775206934582587, 1752317649166792 },
    { 1417148368003523, 721357181628282, 505725498207811, 373232277872983, 261634707184480 }
  },
  {
    { 2186733281493267, 2250694917008620, 1014829812957440, 479998161452389, 83566193876474 },
    { 1268116367301224, 560157088142809, 802626839600444, 2210189936605713, 1129993785579988 },
    { 615183387352312, 917611676109240, 878893615973325, 978940963313282, 938686890583575 }
  },
  {
    { 522024729211672, 1045059315315808, 1892245413707790, 1907891107684253, 2059998109500714 },
    { 1799679152208884, 912132775900387, 25967768040979, 432130448590461, 274568990261996 },
    { 98698809797682, 2144627600856209, 1907959298569602, 811491302610148, 1262481774981493 }
  },
  {
    { 1791451399743152, 1713538728337276, 118349997257490, 1882306388849954, 158235232210248 },
    { 1217809823321928, 2173947284933160, 1986927836272325, 1388114931125539, 12686131160169 },
    { 1650875518872272, 1136263858253897, 1732115601395988, 734312880662190, 1252904681142109 }
  },
  {
    { 372986456113865, 525430915458171, 2116279931702135, 501422713587815, 1907002872974925 },
    { 803147181835288, 868941437997146, 316299302989663, 943495589630550, 571224287904572 },
    { 227742695588364, 1776969298667369, 628602552821802, 457210915378118, 2041906378111140 }
  },
  {
    { 815000523470260, 913085688728307, 1052060118271173, 1345536665214223, 541623413135555 },
    { 1580216071604333, 1877997504342444, 857147161260913, 703522726778478, 2182763974211603 },
    { 1870080310923419, 71988220958492, 1783225432016732, 615915287105016, 1035570475990230 }
  },
  {
    { 730987750830150, 857613889540280, 1083813157271766, 1002817255970169, 1719228484436074 },
    { 377616581647602, 1581980403078513, 804044118130621, 2034382823044191, 643844048472185 },
    { 176957326463017, 1573744060478586, 528642225008045, 1816109618372371, 1515140189765006 }
  },
  {
    { 1888911448245718, 1387110895611080, 1924503794066429, 1731539523700949, 2230378382645454 },
    { 443392177002051, 233793396845137, 2199506622312416, 1011858706515937, 974676837063129 },
    { 1846351103143623, 1949984838808427, 671247021915253, 1946756846184401, 1929296930380217 }
  }
},
{ /* 16/31 */
  {
    { 849646212452002, 1410198775302919, 73767886183695, 1641663456615812, 762256272452411 },
    { 692017667358279, 723305578826727, 1638042139863265, 748219305990306, 334589200523901 },
    { 22893968530686, 2235758574399251, 1661465835630252, 925707319443452, 1203475116966621 }
  },
  {
    { 801299035785166, 1733292596726131, 1664508947088596, 467749120991922, 1647498584535623 },
    { 903105258014366, 427141894933047, 561187017169777, 1884330244401954, 1914145708422219 },
    { 1344191060517578, 1960935031767890, 1518838929955259, 1781502350597190, 1564784025565682 }
  },
  {
    { 673723351748086, 1979969272514923, 1175287312495508, 1187589090978666, 1881897672213940 },
    { 1917185587363432, 1098342571752737, 5935801044414, 2000527662351839, 1538640296181569 },
    { 2495540013192, 678856913479236, 224998292422872, 219635787698590, 1972465269000940 }
  },
  {
    { 271413961212179, 1353052061471651, 344711291283483, 2014925838520662, 2006221033113941 },
    { 194583029968109, 514316781467765, 829677956235672, 1676415686873082, 810104584395840 },
    { 1980510813313589, 1948645276483975, 152063780665900, 129968026417582, 256984195613935 }
  },
  {
    { 1860190562533102, 1936576191345085, 461100292705964, 1811043097042830, 957486749306835 },
    { 796664815624365, 1543160838872951, 1500897791837765, 1667315977988401, 599303877030711 },
    { 1151480509533204, 2136010406720455, 738796060240027, 319298003765044, 1150614464349587 }
  },
  {
    { 1731069268103150, 735642447616087, 1364750481334268, 417232839982871, 927108269127661 },
    { 1017222050227968, 1987716148359, 2234319589635701, 621282683093392, 2132553131763026 },
    { 1567828528453324, 1017807205202360, 565295260895298, 829541698429100, 307243822276582 }
  },
  {
    { 249079270936248, 1501514259790706, 947909724204848, 944551802437487, 552658763982480 },
    { 2089966982947227, 1854140343916181, 2151980759220007, 2139781292261749, 158070445864917 },
    { 1338766321464554, 1906702607371284, 1519569445519894, 115384726262267, 1393058953390992 }
  },
  {
    { 1364621558265400, 1512388234908357, 1926731583198686, 2041482526432505, 920401122333774 },
    { 1884844597333588, 601480070269079, 620203503079537, 1079527400117915, 1202076693132015 },
    { 840922919763324, 727955812569642, 1303406629750194, 522898432152867, 294161410441865 }
  }
},
{ /* 17/31 */
  {
    { 353760790835310, 1598361541848743, 1122905698202299, 1922533590158905, 419107700666580 },
    { 359856369838236, 180914355488683, 861726472646627, 218807937262986, 575626773232501 },
    { 755467689082474, 909202735047934, 730078068932500, 936309075711518, 2007798262842972 }
  },
  {
    { 1609384177904073, 362745185608627, 1335318541768201, 800965770436248, 547877979267412 },
    { 984339177776787, 815727786505884, 1645154585713747, 1659074964378553, 1686601651984156 },
    { 1697863093781930, 599794399429786, 1104556219769607, 830560774794755, 12812858601017 }
  },
  {
    { 1168737550514982, 897832437380552, 463140296333799, 302564600022547, 2008360505135501 },
    { 1856930662813910, 678090852002597, 1920179140755167, 1259527833759868, 55540971895511 },
    { 1158643631044921, 476554103621892, 178447851439725, 1305025542653569, 103433927680625 }
  },
  {
    { 2176793111709008, 1576725716350391, 2009350167273523, 2012390194631546, 2125297410909580 },
    { 825403285195098, 2144208587560784, 1925552004644643, 1915177840006985, 1015952128947864 },
    { 1807108316634472, 1534392066433717, 347342975407218, 1153820745616376, 7375003497471 }
  },
  {
    { 983061001799725, 431211889901241, 2201903782961093, 817393911064341, 2214616493042167 },
    { 228567918409756, 865093958780220, 358083886450556, 159617889659320, 1360637926292598 },
    { 234147501399755, 2229469128637390, 2175289352258889, 1397401514549353, 1885288963089922 }
  },
  {
    { 1111762412951562, 252849572507389, 1048714233823341, 146111095601446, 1237505378776770 },
    { 1113790697840279, 1051167139966244, 1045930658550944, 2011366241542643, 1686166824620755 },
    { 1054097349305049, 1872495070333352, 182121071220717, 1064378906787311, 100273572924182 }
  },
  {
    { 1306410853171605, 1627717417672447, 50983221088417, 1109249951172250, 870201789081392 },
    { 104233794644221, 1548919791188248, 2224541913267306, 2054909377116478, 1043803389015153 },
    { 216762189468802, 707284285441622, 190678557969733, 973969342604308, 1403009538434867 }
  },
  {
    { 1279024291038477, 344776835218310, 273722096017199, 1834200436811442, 634517197663804 },
    { 343805853118335, 1302216857414201, 566872543223541, 2051138939539004, 321428858384280 },
    { 470067171324852, 1618629234173951, 2000092177515639, 7307679772789, 1117521120249968 }
  }
},
{ /* 18/31 */
  {
    { 278151578291475, 1810282338562947, 1771599529530998, 1383659409671631, 685373414471841 },
    { 577009397403102, 1791440261786291, 2177643735971638, 174546149911960, 1412505077782326 },
    { 893719721537457, 1201282458018197, 1522349501711173, 58011597740583, 1130406465887139 }
  },
  {
    { 412607348255453, 1280455764199780, 2233277987330768, 14180080401665, 331584698417165 },
    { 262483770854550, 990511055108216, 526885552771698, 571664396646158, 354086190278723 },
    { 1820352417585487, 24495617171480, 1547899057533253, 10041836186225, 480457105094042 }
  },
  {
    { 2023310314989233, 637905337525881, 2106474638900687, 557820711084072, 1687858215057826 },
    { 1144168702609745, 604444390410187, 1544541121756138, 1925315550126027, 626401428894002 },
    { 1922168257351784, 2018674099908659, 1776454117494445, 956539191509034, 36031129147635 }
  },
  {
    { 544644538748041, 1039872944430374, 876750409130610, 710657711326551, 1216952687484972 },
    { 58242421545916, 2035812695641843, 2118491866122923, 1191684463816273, 46921517454099 },
    { 272268252444639, 1374166457774292, 2230115177009552, 1053149803909880, 1354288411641016 }
  },
  {
    { 1857910905368338, 1754729879288912, 885945464109877, 1516096106802166, 1602902393369811 },
    { 1193437069800958, 901107149704790, 999672920611411, 477584824802207, 364239578697845 },
    { 886299989548838, 1538292895758047, 1590564179491896, 1944527126709657, 837344427345298 }
  },
  {
    { 754558365378305, 1712186480903618, 1703656826337531, 750310918489786, 518996040250900 },
    { 1309847803895382, 1462151862813074, 211370866671570, 1544595152703681, 1027691798954090 },
    { 803217563745370, 1884799722343599, 1357706345069218, 2244955901722095, 730869460037413 }
  },
  {
    { 689299471295966, 1831210565161071, 1375187341585438, 1106284977546171, 1893781834054269 },
    { 696351368613042, 1494385251239250, 738037133616932, 636385507851544, 927483222611406 },
    { 1949114198209333, 1104419699537997, 783495707664463, 1747473107602770, 2002634765788641 }
  },
  {
    { 1607325776830197, 530883941415333, 1451089452727895, 1581691157083423, 496100432831154 },
    { 1068900648804224, 2006891997072550, 1134049269345549, 1638760646180091, 2055396084625778 },
    { 2222475519314561, 1870703901472013, 1884051508440561, 1344072275216753, 1318025677799069 }
  }
},
{ /* 19/31 */
  {
    { 155711679280656, 681100400509288, 389811735211209, 2135723811340709, 408733211204125 },
    { 7813206966729, 194444201427550, 2071405409526507, 1065605076176312, 1645486789731291 },
    { 16625790644959, 1647648827778410, 1579910185572704, 436452271048548, 121070048451050 }
  },
  {
    { 1037263028552531, 568385780377829, 297953104144430, 1558584511931211, 2238221839292471 },
    { 190565267697443, 672855706028058, 338796554369226, 337687268493904, 853246848691734 },
    { 1763863028400139, 766498079432444, 1321118624818005, 69494294452268, 858786744165651 }
  },
  {
    { 1292056768563024, 1456632109855638, 1100631247050184, 1386133165675321, 1232898350193752 },
    { 366253102478259, 525676242508811, 1449610995265438, 1183300845322183, 185960306491545 },
    { 28315355815982, 460422265558930, 1799675876678724, 1969256312504498, 1051823843138725 }
  },
  {
    { 156914999361983, 1606148405719949, 1665208410108430, 317643278692271, 1383783705665320 },
    { 54684536365732, 2210010038536222, 1194984798155308, 535239027773705, 1516355079301361 },
    { 1484387703771650, 198537510937949, 2186282186359116, 617687444857508, 647477376402122 }
  },
  {
    { 2147715541830533, 500032538445817, 646380016884826, 352227855331122, 1488268620408052 },
    { 159386186465542, 1877626593362941, 618737197060512, 1026674284330807, 1158121760792685 },
    { 1744544377739822, 1964054180355661, 1685781755873170, 2169740670377448, 1286112621104591 }
  },
  {
    { 81977249784993, 1667943117713086, 1668983819634866, 1605016835177615, 1353960708075544 },
    { 1602253788689063, 439542044889886, 2220348297664483, 657877410752869, 157451572512238 },
    { 1029287186166717, 65860128430192, 525298368814832, 1491902500801986, 1461064796385400 }
  },
  {
    { 408216988729246, 2121095722306989, 913562102267595, 1879708920318308, 241061448436731 },
    { 1185483484383269, 1356339572588553, 584932367316448, 102132779946470, 1792922621116791 },
    { 1966196870701923, 2230044620318636, 1425982460745905, 261167817826569, 46517743394330 }
  },
  {
    { 107077591595359, 884959942172345, 27306869797400, 2224911448949390, 964352058245223 },
    { 1730194207717538, 431790042319772, 1831515233279467, 1372080552768581, 1074513929381760 },
    { 1450880638731607, 1019861580989005, 1229729455116861, 1174945729836143, 826083146840706 }
  }
},
{ /* 20/31 */
  {
    { 1899935429242705, 1602068751520477, 940583196550370, 82431069053859, 1540863155745696 },
    { 2136688454840028, 2099509000964294, 1690800495246475, 1217643678575476, 828720645084218 },
    { 765548025667841, 462473984016099, 998061409979798, 546353034089527, 2212508972466858 }
  },
  {
    { 46575283771160, 892570971573071, 1281983193144090, 1491520128287375, 75847005908304 },
    { 1801436127943107, 1734436817907890, 1268728090345068, 167003097070711, 2233597765834956 },
    { 1997562060465113, 1048700225534011, 7615603985628, 1855310849546841, 2242557647635213 }
  },
  {
    { 1161017320376250, 492624580169043, 2169815802355237, 976496781732542, 1770879511019629 },
    { 1357044908364776, 729130645262438, 1762469072918979, 1365633616878458, 181282906404941 },
    { 1080413443139865, 1155205815510486, 1848782073549786, 622566975152580, 124965574467971 }
  },
  {
    { 1184526762066993, 247622751762817, 692129017206356, 820018689412496, 2188697339828085 },
    { 2020536369003019, 202261491735136, 1053169669150884, 2056531979272544, 778165514694311 },
    { 237404399610207, 1308324858405118, 1229680749538400, 720131409105291, 1958958863624906 }
  },
  {
    { 515583508038846, 17656978857189, 1717918437373989, 1568052070792483, 46975803123923 },
    { 281527309158085, 36970532401524, 866906920877543, 2222282602952734, 1289598729589882 },
    { 1278207464902042, 494742455008756, 1262082121427081, 1577236621659884, 1888786707293291 }
  },
  {
    { 353042527954210, 1830056151907359, 1111731275799225, 174960955838824, 404312815582675 },
    { 2064251142068628, 1666421603389706, 1419271365315441, 468767774902855, 191535130366583 },
    { 1716987058588002, 1859366439773457, 1767194234188234, 64476199777924, 1117233614485261 }
  },
  {
    { 984292135520292, 135138246951259, 2220652137473167, 1722843421165029, 190482558012909 },
    { 298845952651262, 1166086588952562, 1179896526238434, 1347812759398693, 1412945390096208 },
    { 1143239552672925, 906436640714209, 2177000572812152, 2075299936108548, 325186347798433 }
  },
  {
    { 721024854374772, 684487861263316, 1373438744094159, 2193186935276995, 1387043709851261 },
    { 418098668140962, 715065997721283, 1471916138376055, 2168570337288357, 937812682637044 },
    { 1043584187226485, 2143395746619356, 2209558562919611, 482427979307092, 847556718384018 }
  }
},
{ /* 21/31 */
  {
    { 1248731221520759, 1465200936117687, 540803492710140, 52978634680892, 261434490176109 },
    { 1057329623869501, 620334067429122, 461700859268034, 2012481616501857, 297268569108938 },
    { 1055352180870759, 1553151421852298, 1510903185371259, 1470458349428097, 1226259419062731 }
  },
  {
    { 1492988790301668, 790326625573331, 1190107028409745, 1389394752159193, 1620408196604194 },
    { 47000654413729, 1004754424173864, 1868044813557703, 173236934059409, 588771199737015 },
    { 30498470091663, 1082245510489825, 576771653181956, 806509986132686, 1317634017056939 }
  },
  {
    { 420308055751555, 1493354863316002, 165206721528088, 1884845694919786, 2065456951573059 },
    { 1115636332012334, 1854340990964155, 83792697369514, 1972177451994021, 457455116057587 },
    { 1698968457310898, 1435137169051090, 1083661677032510, 938363267483709, 340103887207182 }
  },
  {
    { 1995325341336574, 911500251774648, 164010755403692, 855378419194762, 1573601397528842 },
    { 241719380661528, 310028521317150, 1215881323380194, 1408214976493624, 2141142156467363 },
    { 1315157046163473, 727368447885818, 1363466668108618, 1668921439990361, 1398483384337907 }
  },
  {
    { 75029678299646, 1015388206460473, 1849729037055212, 1939814616452984, 444404230394954 },
    { 2053597130993710, 2024431685856332, 2233550957004860, 2012407275509545, 872546993104440 },
    { 1217269667678610, 599909351968693, 1390077048548598, 1471879360694802, 739586172317596 }
  },
  {
    { 1718318639380794, 1560510726633958, 904462881159922, 1418028351780052, 94404349451937 },
    { 2132502667405250, 214379346175414, 1502748313768060, 1960071701057800, 1353971822643138 },
    { 319394212043702, 2127459436033571, 717646691535162, 663366796076914, 318459064945314 }
  },
  {
    { 405989424923593, 1960452633787083, 667349034401665, 1492674260767112, 1451061489880787 },
    { 947085906234007, 323284730494107, 1485778563977200, 728576821512394, 901584347702286 },
    { 1575783124125742, 2126210792434375, 1569430791264065, 1402582372904727, 1891780248341114 }
  },
  {
    { 838432205560695, 1997703511451664, 1018791879907867, 1662001808174331, 78328132957753 },
    { 739152638255629, 2074935399403557, 505483666745895, 1611883356514088, 628654635394878 },
    { 1822054032121349, 643057948186973, 7306757352712, 577249257962099, 284735863382083 }
  }
},
{ /* 22/31 */
  {
    { 1366558556363930, 1448606567552086, 1478881020944768, 165803179355898, 1115718458123498 },
    { 204146226972102, 1630511199034723, 2215235214174763, 174665910283542, 956127674017216 },
    { 1562934578796716, 1070893489712745, 11324610642270, 958989751581897, 2172552325473805 }
  },
  {
    { 1770564423056027, 735523631664565, 1326060113795289, 1509650369341127, 65892421582684 },
    { 623682558650637, 1337866509471512, 990313350206649, 1314236615762469, 1164772974270275 },
    { 223256821462517, 723690150104139, 1000261663630601, 933280913953265, 254872671543046 }
  },
  {
    { 1969087237026041, 624795725447124, 1335555107635969, 2069986355593023, 1712100149341902 },
    { 1236103475266979, 1837885883267218, 1026072585230455, 1025865513954973, 1801964901432134 },
    { 1115241013365517, 1712251818829143, 2148864332502771, 2096001471438138, 2235017246626125 }
  },
  {
    { 1299268198601632, 2047148477845621, 2165648650132450, 1612539282026145, 514197911628890 },
    { 118352772338543, 1067608711804704, 1434796676193498, 1683240170548391, 230866769907437 },
    { 1850689576796636, 1601590730430274, 1139674615958142, 1954384401440257, 76039205311 }
  },
  {
    { 1723387471374172, 997301467038410, 533927635123657, 20928644693965, 1756575222802513 },
    { 2146711623855116, 503278928021499, 625853062251406, 1109121378393107, 1033853809911861 },
    { 571005965509422, 2005213373292546, 1016697270349626, 56607856974274, 914438579435146 }
  },
  {
    { 1346698876211176, 2076651707527589, 1084761571110205, 265334478828406, 1068954492309671 },
    { 1769967932677654, 1695893319756416, 1151863389675920, 1781042784397689, 400287774418285 },
    { 1851867764003121, 403841933237558, 820549523771987, 761292590207581, 1743735048551143 }
  },
  {
    { 410915148140008, 2107072311871739, 1004367461876503, 99684895396761, 1180818713503224 },
    { 285945406881439, 648174397347453, 1098403762631981, 1366547441102991, 1505876883139217 },
    { 672095903120153, 1675918957959872, 636236529315028, 1569297300327696, 2164144194785875 }
  },
  {
    { 1902708175321798, 1035343530915438, 1178560808893263, 301095684058146, 1280977479761118 },
    { 1615357281742403, 404257611616381, 2160201349780978, 1160947379188955, 1578038619549541 },
    { 2013087639791217, 822734930507457, 1785668418619014, 1668650702946164, 389450875221715 }
  }
},
{ /* 23/31 */
  {
    { 453918449698368, 106406819929001, 2072540975937135, 308588860670238, 1304394580755385 },
    { 1295082798350326, 2091844511495996, 1851348972587817, 3375039684596, 789440738712837 },
    { 2083069137186154, 848523102004566, 993982213589257, 1405313299916317, 1532824818698468 }
  },
  {
    { 1495961298852430, 1397203457344779, 1774950217066942, 139302743555696, 66603584342787 },
    { 1782411379088302, 1096724939964781, 27593390721418, 542241850291353, 1540337798439873 },
    { 693543956581437, 171507720360750, 1557908942697227, 1074697073443438, 1104093109037196 }
  },
  {
    { 345288228393419, 1099643569747172, 134881908403743, 1740551994106740, 248212179299770 },
    { 231429562203065, 1526290236421172, 2021375064026423, 1520954495658041, 806337791525116 },
    { 1079623667189886, 872403650198613, 766894200588288, 2163700860774109, 2023464507911816 }
  },
  {
    { 854645372543796, 1936406001954827, 151460662541253, 825325739271555, 1554306377287556 },
    { 1497138821904622, 1044820250515590, 1742593886423484, 1237204112746837, 849047450816987 },
    { 667962773375330, 1897271816877105, 1399712621683474, 1143302161683099, 2081798441209593 }
  },
  {
    { 127147851567005, 1936114012888110, 1704424366552046, 856674880716312, 716603621335359 },
    { 1072409664800960, 2146937497077528, 1508780108920651, 935767602384853, 1112800433544068 },
    { 333549023751292, 280219272863308, 2104176666454852, 1036466864875785, 536135186520207 }
  },
  {
    { 373666279883137, 146457241530109, 304116267127857, 416088749147715, 1258577131183391 },
    { 1186115062588401, 2251609796968486, 1098944457878953, 1153112761201374, 1791625503417267 },
    { 1870078460219737, 2129630962183380, 852283639691142, 292865602592851, 401904317342226 }
  },
  {
    { 1361070124828035, 815664541425524, 1026798897364671, 1951790935390647, 555874891834790 },
    { 1546301003424277, 459094500062839, 1097668518375311, 1780297770129643, 720763293687608 },
    { 1212405311403990, 1536693382542438, 61028431067459, 1863929423417129, 1223219538638038 }
  },
  {
    { 1294303766540260, 1183557465955093, 882271357233093, 63854569425375, 2213283684565087 },
    { 339050984211414, 601386726509773, 413735232134068, 966191255137228, 1839475899458159 },
    { 235605972169408, 2174055643032978, 1538335001838863, 1281866796917192, 1815940222628465 }
  }
},
{ /* 24/31 */
  {
    { 1632352921721536, 1833328609514701, 2092779091951987, 1923956201873226, 2210068022482919 },
    { 35271216625062, 1712350667021807, 983664255668860, 98571260373038, 1232645608559836 },
    { 1998172393429622, 1798947921427073, 784387737563581, 1589352214827263, 1589861734168180 }
  },
  {
    { 1733739258725305, 31715717059538, 201969945218860, 992093044556990, 1194308773174556 },
    { 846415389605137, 746163495539180, 829658752826080, 592067705956946, 957242537821393 },
    { 1758148849754419, 619249044817679, 168089007997045, 1371497636330523, 1867101418880350 }
  },
  {
    { 326633984209635, 261759506071016, 1700682323676193, 1577907266349064, 1217647663383016 },
    { 1714182387328607, 1477856482074168, 574895689942184, 2159118410227270, 1555532449716575 },
    { 853828206885131, 998498946036955, 1835887550391235, 207627336608048, 258363815956050 }
  },
  {
    { 141141474651677, 1236728744905256, 643101419899887, 1646615130509173, 1208239602291765 },
    { 1501663228068911, 1354879465566912, 1444432675498247, 897812463852601, 855062598754348 },
    { 714380763546606, 1032824444965790, 1774073483745338, 1063840874947367, 1738680636537158 }
  },
  {
    { 1640635546696252, 633168953192112, 2212651044092396, 30590958583852, 368515260889378 },
    { 1171650314802029, 1567085444565577, 1453660792008405, 757914533009261, 1619511342778196 },
    { 420958967093237, 971103481109486, 2169549185607107, 1301191633558497, 1661514101014240 }
  },
  {
    { 907123651818302, 1332556122804146, 1824055253424487, 1367614217442959, 1982558335973172 },
    { 1121533090144639, 1021251337022187, 110469995947421, 1511059774758394, 2110035908131662 },
    { 303213233384524, 2061932261128138, 352862124777736, 40828818670255, 249879468482660 }
  },
  {
    { 856559257852200, 508517664949010, 1378193767894916, 1723459126947129, 1962275756614521 },
    { 1445691340537320, 40614383122127, 402104303144865, 485134269878232, 1659439323587426 },
    { 20057458979482, 1183363722525800, 2140003847237215, 2053873950687614, 2112017736174909 }
  },
  {
    { 2228654250927986, 1483591363415267, 1368661293910956, 1076511285177291, 526650682059608 },
    { 709481497028540, 531682216165724, 316963769431931, 1814315888453765, 258560242424104 },
    { 1053447823660455, 1955135194248683, 1010900954918985, 1182614026976701, 1240051576966610 }
  }
},
{ /* 25/31 */
  {
    { 1957943897155497, 1788667368028035, 137692910029106, 1039519607062, 826404763313028 },
    { 1848942433095597, 1582009882530495, 1849292741020143, 1068498323302788, 2001402229799484 },
    { 1528282417624269, 2142492439828191, 2179662545816034, 362568973150328, 1591374675250271 }
  },
  {
    { 160026679434388, 232341189218716, 2149181472355545, 598041771119831, 183859001910173 },
    { 2013278155187349, 662660471354454, 793981225706267, 411706605985744, 804490933124791 },
    { 2051892037280204, 488391251096321, 2230187337030708, 930221970662692, 679002758255210 }
  },
  {
    { 1530723630438670, 875873929577927, 341560134269988, 449903119530753, 1055551308214179 },
    { 1461835919309432, 1955256480136428, 180866187813063, 1551979252664528, 557743861963950 },
    { 359179641731115, 1324915145732949, 902828372691474, 294254275669987, 1887036027752957 }
  },
  {
    { 2043271609454323, 2038225437857464, 1317528426475850, 1398989128982787, 2027639881006861 },
    { 2072902725256516, 312132452743412, 309930885642209, 996244312618453, 1590501300352303 },
    { 1397254305160710, 695734355138021, 2233992044438756, 1776180593969996, 1085588199351115 }
  },
  {
    { 440567051331029, 254894786356681, 493869224930222, 1556322069683366, 1567456540319218 },
    { 1950722461391320, 1907845598854797, 1822757481635527, 2121567704750244, 73811931471221 },
    { 387139307395758, 2058036430315676, 1220915649965325, 1794832055328951, 1230009312169328 }
  },
  {
    { 1765973779329517, 659344059446977, 19821901606666, 1301928341311214, 1116266004075885 },
    { 1127572801181483, 1224743760571696, 1276219889847274, 1529738721702581, 1589819666871853 },
    { 2181229378964934, 2190885205260020, 1511536077659137, 1246504208580490, 668883326494241 }
  },
  {
    { 437866655573314, 669026411194768, 81896997980338, 523874406393178, 245052060935236 },
    { 1975438052228868, 1071801519999806, 594652299224319, 1877697652668809, 1489635366987285 },
    { 958592545673770, 233048016518599, 851568750216589, 567703851596087, 1740300006094761 }
  },
  {
    { 2014540178270324, 192672779514432, 213877182641530, 2194819933853411, 1716422829364835 },
    { 1540769606609725, 2148289943846077, 1597804156127445, 1230603716683868, 815423458809453 },
    { 1738560251245018, 1779576754536888, 1783765347671392, 1880170990446751, 1088225159617541 }
  }
},
{ /* 26/31 */
  {
    { 659303913929492, 1956447718227573, 1830568515922666, 841069049744408, 1669607124206368 },
    { 1143465490433355, 1532194726196059, 1093276745494697, 481041706116088, 2121405433561163 },
    { 1686424298744462, 1451806974487153, 266296068846582, 1834686947542675, 1720762336132256 }
  },
  {
    { 889217026388959, 1043290623284660, 856125087551909, 1669272323124636, 1603340330827879 },
    { 1206396181488998, 333158148435054, 1402633492821422, 1120091191722026, 1945474114550509 },
    { 766720088232571, 1512222781191002, 1189719893490790, 2091302129467914, 2141418006894941 }
  },
  {
    { 419663647306612, 1998875112167987, 1426599870253707, 1154928355379510, 486538532138187 },
    { 938160078005954, 1421776319053174, 1941643234741774, 180002183320818, 1414380336750546 },
    { 398001940109652, 1577721237663248, 1012748649830402, 1540516006905144, 1011684812884559 }
  },
  {
    { 1653276489969630, 6081825167624, 1921777941170836, 1604139841794531, 861211053640641 },
    { 996661541407379, 1455877387952927, 744312806857277, 139213896196746, 1000282908547789 },
    { 1450817495603008, 1476865707053229, 1030490562252053, 620966950353376, 1744760161539058 }
  },
  {
    { 559728410002599, 37056661641185, 2038622963352006, 1637244893271723, 1026565352238948 },
    { 962165956135846, 1116599660248791, 182090178006815, 1455605467021751, 196053588803284 },
    { 796863823080135, 1897365583584155, 420466939481601, 2165972651724672, 932177357788289 }
  },
  {
    { 877047233620632, 1375632631944375, 643773611882121, 660022738847877, 19353932331831 },
    { 2216943882299338, 394841323190322, 2222656898319671, 558186553950529, 1077236877025190 },
    { 801118384953213, 1914330175515892, 574541023311511, 1471123787903705, 1526158900256288 }
  },
  {
    { 949617889087234, 2207116611267331, 912920039141287, 501158539198789, 62362560771472 },
    { 1474518386765335, 1760793622169197, 1157399790472736, 1622864308058898, 165428294422792 },
    { 1961673048027128, 102619413083113, 1051982726768458, 1603657989805485, 1941613251499678 }
  },
  {
    { 1401939116319266, 335306339903072, 72046196085786, 862423201496006, 850518754531384 },
    { 1234706593321979, 1083343891215917, 898273974314935, 1640859118399498, 157578398571149 },
    { 1143483057726416, 1992614991758919, 674268662140796, 1773370048077526, 674318359920189 }
  }
},
{ /* 27/31 */
  {
    { 1835401379538542, 173900035308392, 818247630716732, 1762100412152786, 1021506399448291 },
    { 1506632088156630, 2127481795522179, 513812919490255, 140643715928370, 442476620300318 },
    { 2056683376856736, 219094741662735, 2193541883188309, 1841182310235800, 556477468664293 }
  },
  {
    { 1315019427910827, 1049075855992603, 2066573052986543, 266904467185534, 2040482348591520 },
    { 94096246544434, 922482381166992, 24517828745563, 2139430508542503, 2097139044231004 },
    { 537697207950515, 1399352016347350, 1563663552106345, 2148749520888918, 549922092988516 }
  },
  {
    { 1747985413252434, 680511052635695, 1809559829982725, 594274250930054, 201673170745982 },
    { 323583936109569, 1973572998577657, 1192219029966558, 79354804385273, 1374043025560347 },
    { 213277331329947, 416202017849623, 1950535221091783, 1313441578103244, 2171386783823658 }
  },
  {
    { 189088804229831, 993969372859110, 895870121536987, 1547301535298256, 1477373024911350 },
    { 1620578418245010, 541035331188469, 2235785724453865, 2154865809088198, 1974627268751826 },
    { 1346805451740245, 1350981335690626, 942744349501813, 2155094562545502, 1012483751693409 }
  },
  {
    { 2107080134091762, 1132567062788208, 1824935377687210, 769194804343737, 1857941799971888 },
    { 1074666112436467, 249279386739593, 1174337926625354, 1559013532006480, 1472287775519121 },
    { 1872620123779532, 1892932666768992, 1921559078394978, 1270573311796160, 1438913646755037 }
  },
  {
    { 837390187648199, 1012253300223599, 989780015893987, 1351393287739814, 328627746545550 },
    { 1028328827183114, 1711043289969857, 1350832470374933, 1923164689604327, 1495656368846911 },
    { 1900828492104143, 430212361082163, 687437570852799, 832514536673512, 1685641495940794 }
  },
  {
    { 842632847936398, 605670026766216, 290836444839585, 163210774892356, 2213815011799645 },
    { 1176336383453996, 1725477294339771, 12700622672454, 678015708818208, 162724078519879 },
    { 1448049969043497, 1789411762943521, 385587766217753, 90201620913498, 832999441066823 }
  },
  {
    { 516086333293313, 2240508292484616, 1351669528166508, 1223255565316488, 750235824427138 },
    { 1263624896582495, 1102602401673328, 526302183714372, 2152015839128799, 1483839308490010 },
    { 442991718646863, 1599275157036458, 1925389027579192, 899514691371390, 350263251085160 }
  }
},
{ /* 28/31 */
  {
    { 1689713572022143, 593854559254373, 978095044791970, 1985127338729499, 1676069120347625 },
    { 1557207018622683, 340631692799603, 1477725909476187, 614735951619419, 2033237123746766 },
    { 968764929340557, 1225534776710944, 662967304013036, 1155521416178595, 791142883466590 }
  },
  {
    { 1487081286167458, 993039441814934, 1792378982844640, 698652444999874, 2153908693179754 },
    { 1123181311102823, 685575944875442, 507605465509927, 1412590462117473, 568017325228626 },
    { 560258797465417, 2193971151466401, 1824086900849026, 579056363542056, 1690063960036441 }
  },
  {
    { 1918407319222416, 353767553059963, 1930426334528099, 1564816146005724, 1861342381708096 },
    { 2131325168777276, 1176636658428908, 1756922641512981, 1390243617176012, 1966325177038383 },
    { 2063958120364491, 2140267332393533, 699896251574968, 273268351312140, 375580724713232 }
  },
  {
    { 2024297515263178, 416959329722687, 1079014235017302, 171612225573183, 1031677520051053 },
    { 2033900009388450, 1744902869870788, 2190580087917640, 1949474984254121, 231049754293748 },
    { 343868674606581, 550155864008088, 1450580864229630, 481603765195050, 896972360018042 }
  },
  {
    { 2151139328380127, 314745882084928, 59756825775204, 1676664391494651, 2048348075599360 },
    { 1528930066340597, 1605003907059576, 1055061081337675, 1458319101947665, 1234195845213142 },
    { 830430507734812, 1780282976102377, 1425386760709037, 362399353095425, 2168861579799910 }
  },
  {
    { 1155762232730333, 980662895504006, 2053766700883521, 490966214077606, 510405877041357 },
    { 1683750316716132, 652278688286128, 1221798761193539, 1897360681476669, 319658166027343 },
    { 618808732869972, 72755186759744, 2060379135624181, 1730731526741822, 48862757828238 }
  },
  {
    { 1463171970593505, 1143040711767452, 614590986558883, 1409210575145591, 1882816996436803 },
    { 2230133264691131, 563950955091024, 2042915975426398, 827314356293472, 672028980152815 },
    { 264204366029760, 1654686424479449, 2185050199932931, 2207056159091748, 506015669043634 }
  },
  {
    { 1784446333136569, 1973746527984364, 334856327359575, 1156769775884610, 1023950124675478 },
    { 2065270940578383, 31477096270353, 306421879113491, 181958643936686, 1907105536686083 },
    { 1496516440779464, 1748485652986458, 872778352227340, 818358834654919, 97932669284220 }
  }
},
{ /* 29/31 */
  {
    { 471636015770351, 672455402793577, 1804995246884103, 1842309243470804, 1501862504981682 },
    { 1013216974933691, 538921919682598, 1915776722521558, 1742822441583877, 1886550687916656 },
    { 2094270000643336, 303971879192276, 40801275554748, 649448917027930, 1818544418535447 }
  },
  {
    { 2241737709499165, 549397817447461, 838180519319392, 1725686958520781, 1705639080897747 },
    { 1216074541925116, 50120933933509, 1565829004133810, 721728156134580, 349206064666188 },
    { 948617110470858, 346222547451945, 1126511960599975, 1759386906004538, 493053284802266 }
  },
  {
    { 1454933046815146, 874696014266362, 1467170975468588, 1432316382418897, 2111710746366763 },
    { 2105387117364450, 1996463405126433, 1303008614294500, 851908115948209, 1353742049788635 },
    { 750300956351719, 1487736556065813, 15158817002104, 1511998221598392, 971739901354129 }
  },
  {
    { 1874648163531693, 2124487685930551, 1810030029384882, 918400043048335, 586348627300650 },
    { 1235084464747900, 1166111146432082, 1745394857881591, 1405516473883040, 4463504151617 },
    { 1663810156463827, 327797390285791, 1341846161759410, 1964121122800605, 1747470312055380 }
  },
  {
    { 660005247548233, 2071860029952887, 1358748199950107, 911703252219107, 1014379923023831 },
    { 2206641276178231, 1690587809721504, 1600173622825126, 2156096097634421, 1106822408548216 },
    { 1344788193552206, 1949552134239140, 1735915881729557, 675891104100469, 1834220014427292 }
  },
  {
    { 1920949492387964, 158885288387530, 70308263664033, 626038464897817, 1468081726101009 },
    { 622221042073383, 1210146474039168, 1742246422343683, 1403839361379025, 417189490895736 },
    { 22727256592983, 168471543384997, 1324340989803650, 1839310709638189, 504999476432775 }
  },
  {
    { 1313240518756327, 1721896294296942, 52263574587266, 2065069734239232, 804910473424630 },
    { 1337466662091884, 1287645354669772, 2018019646776184, 652181229374245, 898011753211715 },
    { 1969792547910734, 779969968247557, 2011350094423418, 1823964252907487, 1058949448296945 }
  },
  {
    { 207343737062002, 1118176942430253, 758894594548164, 806764629546266, 1157700123092949 },
    { 1273565321399022, 1638509681964574, 759235866488935, 666015124346707, 897983460943405 },
    { 1717263794012298, 1059601762860786, 1837819172257618, 1054130665797229, 680893204263559 }
  }
},
{ /* 30/31 */
  {
    { 2237039662793603, 2249022333361206, 2058613546633703, 149454094845279, 2215176649164582 },
    { 79472182719605, 1851130257050174, 1825744808933107, 821667333481068, 781795293511946 },
    { 755822026485370, 152464789723500, 1178207602290608, 410307889503239, 156581253571278 }
  },
  {
    { 1418185496130297, 484520167728613, 1646737281442950, 1401487684670265, 1349185550126961 },
    { 1495380034400429, 325049476417173, 46346894893933, 1553408840354856, 828980101835683 },
    { 1280337889310282, 2070832742866672, 1640940617225222, 2098284908289951, 450929509534434 }
  },
  {
    { 407703353998781, 126572141483652, 286039827513621, 1999255076709338, 2030511179441770 },
    { 1254958221100483, 1153235960999843, 942907704968834, 637105404087392, 1149293270147267 },
    { 894249020470196, 400291701616810, 406878712230981, 1599128793487393, 1145868722604026 }
  },
  {
    { 1497955250203334, 110116344653260, 1128535642171976, 1900106496009660, 129792717460909 },
    { 452487513298665, 1352120549024569, 1173495883910956, 1999111705922009, 367328130454226 },
    { 1717539401269642, 1475188995688487, 891921989653942, 836824441505699, 1885988485608364 }
  },
  {
    { 1241784121422547, 187337051947583, 1118481812236193, 428747751936362, 30358898927325 },
    { 2022432361201842, 1088816090685051, 1977843398539868, 1854834215890724, 564238862029357 },
    { 938868489100585, 1100285072929025, 1017806255688848, 1957262154788833, 152787950560442 }
  },
  {
    { 867319417678923, 620471962942542, 226032203305716, 342001443957629, 1761675818237336 },
    { 1295072362439987, 931227904689414, 1355731432641687, 922235735834035, 892227229410209 },
    { 1680989767906154, 535362787031440, 2136691276706570, 1942228485381244, 1267350086882274 }
  },
  {
    { 366018233770527, 432660629755596, 126409707644535, 1973842949591662, 645627343442376 },
    { 535509430575217, 546885533737322, 1524675609547799, 2138095752851703, 1260738089896827 },
    { 1159906385590467, 2198530004321610, 714559485023225, 81880727882151, 1484020820037082 }
  },
  {
    { 1377485731340769, 2046328105512000, 1802058637158797, 62146136768173, 1356993908853901 },
    { 2013612215646735, 1830770575920375, 536135310219832, 609272325580394, 270684344495013 },
    { 1237542585982777, 2228682050256790, 1385281931622824, 593183794882890, 493654978552689 }
  }
},
{ /* 31/31 */
  {
    { 47341488007760, 1891414891220257, 983894663308928, 176161768286818, 1126261115179708 },
    { 1694030170963455, 502038567066200, 1691160065225467, 949628319562187, 275110186693066 },
    { 1124515748676336, 1661673816593408, 1499640319059718, 1584929449166988, 558148594103306 }
  },
  {
    { 1784525599998356, 1619698033617383, 2097300287550715, 258265458103756, 1905684794832758 },
    { 1288941072872766, 931787902039402, 190731008859042, 2006859954667190, 1005931482221702 },
    { 1465551264822703, 152905080555927, 680334307368453, 173227184634745, 666407097159852 }
  },
  {
    { 2111017076203943, 1378760485794347, 1248583954016456, 1352289194864422, 1895180776543896 },
    { 171348223915638, 662766099800389, 462338943760497, 466917763340314, 656911292869115 },
    { 488623681976577, 866497561541722, 1708105560937768, 1673781214218839, 1506146329818807 }
  },
  {
    { 160425464456957, 950394373239689, 430497123340934, 711676555398832, 320964687779005 },
    { 988979367990485, 1359729327576302, 1301834257246029, 294141160829308, 29348272277475 },
    { 1434382743317910, 100082049942065, 221102347892623, 186982837860588, 1305765053501834 }
  },
  {
    { 2205916462268190, 499863829790820, 961960554686616, 158062762756985, 1841471168298305 },
    { 1191737341426592, 1847042034978363, 1382213545049056, 1039952395710448, 788812858896859 },
    { 1346965964571152, 1291881610839830, 2142916164336056, 786821641205979, 1571709146321039 }
  },
  {
    { 787164375951248, 202869205373189, 1356590421032140, 1431233331032510, 786341368775957 },
    { 492448143532951, 304105152670757, 1761767168301056, 233782684697790, 1981295323106089 },
    { 665807507761866, 1343384868355425, 895831046139653, 439338948736892, 1986828765695105 }
  },
  {
    { 756096210874553, 1721699973539149, 258765301727885, 1390588532210645, 1212530909934781 },
    { 852891097972275, 1816988871354562, 1543772755726524, 1174710635522444, 202129090724628 },
    { 1205281565824323, 22430498399418, 992947814485516, 1392458699738672, 688441466734558 }
  },
  {
    { 1050627428414972, 1955849529137135, 2171162376368357, 91745868298214, 447733118757826 },
    { 1287181461435438, 622722465530711, 880952150571872, 741035693459198, 311565274989772 },
    { 1003649078149734, 545233927396469, 1849786171789880, 1318943684880434, 280345687170552 }
  }
}
#else
{ /* 0/31 */
  {
    { 25967493, -14356035, 29566456, 3660896, -12694345, 4014787, 27544626, -11754271, -6079156, 2047605 },
    { -12545711, 934262, -2722910, 3049990, -727428, 9406986, 12720692, 5043384, 19500929, -15469378 },
    { -8738181, 4489570, 9688441, -14785194, 10184609, -12363380, 29287919, 11864899, -24514362, -4438546 }
  },
  {
    { -12815894, -12976347, -21581243, 11784320, -25355658, -2750717, -11717903, -3814571, -358445, -10211303 },
    { -21703237, 6903825, 27185491, 6451973, -29577724, -9554005, -15616551, 11189268, -26829678, -5319081 },
    { 26966642, 11152617, 32442495, 15396054, 14353839, -12752335, -3128826, -9541118, -15472047, -4166697 }
  },
  {
    { 15636291, -9688557, 24204773, -7912398, 616977, -16685262, 27787600, -14772189, 28944400, -1550024 },
    { 16568933, 4717097, -11556148, -1102322, 15682896, -11807043, 16354577, -11775962, 7689662, 11199574 },
    { 30464156, -5976125, -11779434, -15670865, 23220365, 15915852, 7512774, 10017326, -17749093, -9920357 }
  },
  {
    { -17036878, 13921892, 10945806, -6033431, 27105052, -16084379, -28926210, 15006023, 3284568, -6276540 },
    { 23599295, -8306047, -11193664, -7687416, 13236774, 10506355, 7464579, 9656445, 13059162, 10374397 },
    { 7798556, 16710257, 3033922, 2874086, 28997861, 2835604, 32406664, -3839045, -641708, -101325 }
  },
  {
    { 10861363, 11473154, 27284546, 1981175, -30064349, 12577861, 32867885, 14515107, -15438304, 10819380 },
    { 4708026, 6336745, 20377586, 9066809, -11272109, 6594696, -25653668, 12483688, -12668491, 5581306 },
    { 19563160, 16186464, -29386857, 4097519, 10237984, -4348115, 28542350, 13850243, -23678021, -15815942 }
  },
  {
    { -15371964, -12862754, 32573250, 4720197, -26436522, 5875511, -19188627, -15224819, -9818940, -12085777 },
    { -8549212, 109983, 15149363, 2178705, 22900618, 4543417, 3044240, -15689887, 1762328, 14866737 },
    { -18199695, -15951423, -10473290, 1707278, -17185920, 3916101, -28236412, 3959421, 27914454, 4383652 }
  },
  {
    { 5153746, 9909285, 1723747, -2777874, 30523605, 5516873, 19480852, 5230134, -23952439, -15175766 },
    { -30269007, -3463509, 7665486, 10083793, 28475525, 1649722, 20654025, 16520125, 30598449, 7715701 },
    { 28881845, 14381568, 9657904, 3680757, -20181635, 7843316, -31400660, 1370708, 29794553, -1409300 }
  },
  {
    { 14499471, -2729599, -33191113, -4254652, 28494862, 14271267, 30290735, 10876454, -33154098, 2381726 },
    { -7195431, -2655363, -14730155, 462251, -27724326, 3941372, -6236617, 3696005, -32300832, 15351955 },
    { 27431194, 8222322, 16448760, -3907995, -18707002, 11938355, -32961401, -2970515, 29551813, 10109425 }
  }
},
{ /* 1/31 */
  {
    { -13657040, -13155431, -31283750, 11777098, 21447386, 6519384, -2378284, -1627556, 10092783, -4764171 },
    { 27939166, 14210322, 4677035, 16277044, -22964462, -12398139, -32508754, 12005538, -17810127, 12803510 },
    { 17228999, -15661624, -1233527, 300140, -1224870, -11714777, 30364213, -9038194, 18016357, 4397660 }
  },
  {
    { -10958843, -7690207, 4776341, -14954238, 27850028, -15602212, -26619106, 14544525, -17477504, 982639 },
    { 29253598, 15796703, -2863982, -9908884, 10057023, 3163536, 7332899, -4120128, -21047696, 9934963 },
    { 5793303, 16271923, -24131614, -10116404, 29188560, 1206517, -14747930, 4559895, -30123922, -10897950 }
  },
  {
    { -27643952, -11493006, 16282657, -11036493, 28414021, -15012264, 24191034, 4541697, -13338309, 5500568 },
    { 12650548, -1497113, 9052871, 11355358, -17680037, -8400164, -17430592, 12264343, 10874051, 13524335 },
    { 25556948, -3045990, 714651, 2510400, 23394682, -10415330, 33119038, 5080568, -22528059, 5376628 }
  },
  {
    { -26088264, -4011052, -17013699, -3537628, -6726793, 1920897, -22321305, -9447443, 4535768, 1569007 },
    { -2255422, 14606630, -21692440, -8039818, 28430649, 8775819, -30494562, 3044290, 31848280, 12543772 },
    { -22028579, 2943893, -31857513, 6777306, 13784462, -4292203, -27377195, -2062731, 7718482, 14474653 }
  },
  {
    { 2385315, 2454213, -22631320, 46603, -4437935, -15680415, 656965, -7236665, 24316168, -5253567 },
    { 13741529, 10911568, -33233417, -8603737, -20177830, -1033297, 33040651, -13424532, -20729456, 8321686 },
    { 21060490, -2212744, 15712757, -4336099, 1639040, 10656336, 23845965, -11874838, -9984458, 608372 }
  },
  {
    { -13672732, -15087586, -10889693, -7557059, -6036909, 11305547, 1123968, -6780577, 27229399, 23887 },
    { -23244140, -294205, -11744728, 14712571, -29465699, -2029617, 12797024, -6440308, -1633405, 16678954 },
    { -29500620, 4770662, -16054387, 14001338, 7830047, 9564805, -1508144, -4795045, -17169265, 4904953 }
  },
  {
    { 24059557, 14617003, 19037157, -15039908, 19766093, -14906429, 5169211, 16191880, 2128236, -4326833 },
    { -16981152, 4124966, -8540610, -10653797, 30336522, -14105247, -29806336, 916033, -6882542, -2986532 },
    { -22630907, 12419372, -7134229, -7473371, -16478904, 16739175, 285431, 2763829, 15736322, 4143876 }
  },
  {
    { 2379352, 11839345, -4110402, -5988665, 11274298, 794957, 212801, -14594663, 23527084, -16458268 },
    { 33431127, -11130478, -17838966, -15626900, 8909499, 8376530, -32625340, 4087881, -15188911, -14416214 },
    { 1767683, 7197987, -13205226, -2022635, -13091350, 448826, 5799055, 4357868, -4774191, -16323038 }
  }
},
{ /* 2/31 */
  {
    { 6721966, 13833823, -23523388, -1551314, 26354293, -11863321, 23365147, -3949732, 7390890, 2759800 },
    { 4409041, 2052381, 23373853, 10530217, 7676779, -12885954, 21302353, -4264057, 1244380, -12919645 },
    { -4421239, 7169619, 4982368, -2957590, 30256825, -2777540, 14086413, 9208236, 15886429, 16489664 }
  },
  {
    { 1996075, 10375649, 14346367, 13311202, -6874135, -16438411, -13693198, 398369, -30606455, -712933 },
    { -25307465, 9795880, -2777414, 14878809, -33531835, 14780363, 13348553, 12076947, -30836462, 5113182 },
    { -17770784, 11797796, 31950843, 13929123, -25888302, 12288344, -30341101, -7336386, 13847711, 5387222 }
  },
  {
    { -18582163, -3416217, 17824843, -2340966, 22744343, -10442611, 8763061, 3617786, -19600662, 10370991 },
    { 20246567, -14369378, 22358229, -543712, 18507283, -10413996, 14554437, -8746092, 32232924, 16763880 },
    { 9648505, 10094563, 26416693, 14745928, -30374318, -6472621, 11094161, 15689506, 3140038, -16510092 }
  },
  {
    { -16160072, 5472695, 31895588, 4744994, 8823515, 10365685, -27224800, 9448613, -28774454, 366295 },
    { 19153450, 11523972, -11096490, -6503142, -24647631, 5420647, 28344573, 8041113, 719605, 11671788 },
    { 8678025, 2694440, -6808014, 2517372, 4964326, 11152271, -15432916, -15266516, 27000813, -10195553 }
  },
  {
    { -15157904, 7134312, 8639287, -2814877, -7235688, 10421742, 564065, 5336097, 6750977, -14521026 },
    { 11836410, -3979488, 26297894, 16080799, 23455045, 15735944, 1695823, -8819122, 8169720, 16220347 },
    { -18115838, 8653647, 17578566, -6092619, -8025777, -16012763, -11144307, -2627664, -5990708, -14166033 }
  },
  {
    { -23308498, -10968312, 15213228, -10081214, -30853605, -11050004, 27884329, 2847284, 2655861, 1738395 },
    { -27537433, -14253021, -25336301, -8002780, -9370762, 8129821, 21651608, -3239336, -19087449, -11005278 },
    { 1533110, 3437855, 23735889, 459276, 29970501, 11335377, 26030092, 5821408, 10478196, 8544890 }
  },
  {
    { 32173121, -16129311, 24896207, 3921497, 22579056, -3410854, 19270449, 12217473, 17789017, -3395995 },
    { -30552961, -2228401, -15578829, -10147201, 13243889, 517024, 15479401, -3853233, 30460520, 1052596 },
    { -11614875, 13323618, 32618793, 8175907, -15230173, 12596687, 27491595, -4612359, 3179268, -9478891 }
  },
  {
    { 31947069, -14366651, -4640583, -15339921, -15125977, -6039709, -14756777, -16411740, 19072640, -9511060 },
    { 11685058, 11822410, 3158003, -13952594, 33402194, -4165066, 5977896, -5215017, 473099, 5040608 },
    { -20290863, 8198642, -27410132, 11602123, 1290375, -2799760, 28326862, 1721092, -19558642, -3131606 }
  }
},
{ /* 3/31 */
  {
    { 7881532, 10687937, 7578723, 7738378, -18951012, -2553952, 21820786, 8076149, -27868496, 11538389 },
    { -19935666, 3899861, 18283497, -6801568, -15728660, -11249211, 8754525, 7446702, -5676054, 5797016 },
    { -11295600, -3793569, -15782110, -7964573, 12708869, -8456199, 2014099, -9050574, -2369172, -5877341 }
  },
  {
    { -22472376, -11568741, -27682020, 1146375, 18956691, 16640559, 1192730, -3714199, 15123619, 10811505 },
    { 14352098, -3419715, -18942044, 10822655, 32750596, 4699007, -70363, 15776356, -28886779, -11974553 },
    { -28241164, -8072475, -4978962, -5315317, 29416931, 1847569, -20654173, -16484855, 4714547, -9600655 }
  },
  {
    { 15200332, 8368572, 19679101, 15970074, -31872674, 1959451, 24611599, -4543832, -11745876, 12340220 },
    { 12876937, -10480056, 33134381, 6590940, -6307776, 14872440, 9613953, 8241152, 15370987, 9608631 },
    { -4143277, -12014408, 8446281, -391603, 4407738, 13629032, -7724868, 15866074, -28210621, -8814099 }
  },
  {
    { 26660628, -15677655, 8393734, 358047, -7401291, 992988, -23904233, 858697, 20571223, 8420556 },
    { 14620715, 13067227, -15447274, 8264467, 14106269, 15080814, 33531827, 12516406, -21574435, -12476749 },
    { 236881, 10476226, 57258, -14677024, 6472998, 2466984, 17258519, 7256740, 8791136, 15069930 }
  },
  {
    { 1276410, -9371918, 22949635, -16322807, -23493039, -5702186, 14711875, 4874229, -30663140, -2331391 },
    { 5855666, 4990204, -13711848, 7294284, -7804282, 1924647, -1423175, -7912378, -33069337, 9234253 },
    { 20590503, -9018988, 31529744, -7352666, -2706834, 10650548, 31559055, -11609587, 18979186, 13396066 }
  },
  {
    { 24474287, 4968103, 22267082, 4407354, 24063882, -8325180, -18816887, 13594782, 33514650, 7021958 },
    { -11566906, -6565505, -21365085, 15928892, -26158305, 4315421, -25948728, -3916677, -21480480, 12868082 },
    { -28635013, 13504661, 19988037, -2132761, 21078225, 6443208, -21446107, 2244500, -12455797, -8089383 }
  },
  {
    { -30595528, 13793479, -5852820, 319136, -25723172, -6263899, 33086546, 8957937, -15233648, 5540521 },
    { -11630176, -11503902, -8119500, -7643073, 2620056, 1022908, -23710744, -1568984, -16128528, -14962807 },
    { 23152971, 775386, 27395463, 14006635, -9701118, 4649512, 1689819, 892185, -11513277, -15205948 }
  },
  {
    { 9770129, 9586738, 26496094, 4324120, 1556511, -3550024, 27453819, 4763127, -19179614, 5867134 },
    { -32765025, 1927590, 31726409, -4753295, 23962434, -16019500, 27846559, 5931263, -29749703, -16108455 },
    { 27461885, -2977536, 22380810, 1815854, -23033753, -3031938, 7283490, -15148073, -19526700, 7734629 }
  }
},
{ /* 4/31 */
  {
    { -8010264, -9590817, -11120403, 6196038, 29344158, -13430885, 7585295, -3176626, 18549497, 15302069 },
    { -32658337, -6171222, -7672793, -11051681, 6258878, 13504381, 10458790, -6418461, -8872242, 8424746 },
    { 24687205, 8613276, -30667046, -3233545, 1863892, -1830544, 19206234, 7134917, -11284482, -828919 }
  },
  {
    { 11334899, -9218022, 8025293, 12707519, 17523892, -10476071, 10243738, -14685461, -5066034, 16498837 },
    { 8911542, 6887158, -9584260, -6958590, 11145641, -9543680, 17303925, -14124238, 6536641, 10543906 },
    { -28946384, 15479763, -17466835, 568876, -1497683, 11223454, -2669190, -16625574, -27235709, 8876771 }
  },
  {
    { -25742899, -12566864, -15649966, -846607, -33026686, -796288, -33481822, 15824474, -604426, -9039817 },
    { 10330056, 70051, 7957388, -9002667, 9764902, 15609756, 27698697, -4890037, 1657394, 3084098 },
    { 10477963, -7470260, 12119566, -13250805, 29016247, -5365589, 31280319, 14396151, -30233575, 15272409 }
  },
  {
    { -12288309, 3169463, 28813183, 16658753, 25116432, -5630466, -25173957, -12636138, -25014757, 1950504 },
    { -26180358, 9489187, 11053416, -14746161, -31053720, 5825630, -8384306, -8767532, 15341279, 8373727 },
    { 28685821, 7759505, -14378516, -12002860, -31971820, 4079242, 298136, -10232602, -2878207, 15190420 }
  },
  {
    { -32932876, 13806336, -14337485, -15794431, -24004620, 10940928, 8669718, 2742393, -26033313, -6875003 },
    { -1580388, -11729417, -25979658, -11445023, -17411874, -10912854, 9291594, -16247779, -12154742, 6048605 },
    { -30305315, 14843444, 1539301, 11864366, 20201677, 1900163, 13934231, 5128323, 11213262, 9168384 }
  },
  {
    { -26280513, 11007847, 19408960, -940758, -18592965, -4328580, -5088060, -11105150, 20470157, -16398701 },
    { -23136053, 9282192, 14855179, -15390078, -7362815, -14408560, -22783952, 14461608, 14042978, 5230683 },
    { 29969567, -2741594, -16711867, -8552442, 9175486, -2468974, 21556951, 3506042, -5933891, -12449708 }
  },
  {
    { -3144746, 8744661, 19704003, 4581278, -20430686, 6830683, -21284170, 8971513, -28539189, 15326563 },
    { -19464629, 10110288, -17262528, -3503892, -23500387, 1355669, -15523050, 15300988, -20514118, 9168260 },
    { -5353335, 4488613, -23803248, 16314347, 7780487, -15638939, -28948358, 9601605, 33087103, -9011387 }
  },
  {
    { -19443170, -15512900, -20797467, -12445323, -29824447, 10229461, -27444329, -15000531, -5996870, 15664672 },
    { 23294591, -16632613, -22650781, -8470978, 27844204, 11461195, 13099750, -2460356, 18151676, 13417686 },
    { -24722913, -4176517, -31150679, 5988919, -26858785, 6685065, 1661597, -12551441, 15271676, -15452665 }
  }
},
{ /* 5/31 */
  {
    { 11433042, -13228665, 8239631, -5279517, -1985436, -725718, -18698764, 2167544, -6921301, -13440182 },
    { -31436171, 15575146, 30436815, 12192228, -22463353, 9395379, -9917708, -8638997, 12215110, 12028277 },
    { 14098400, 6555944, 23007258, 5757252, -15427832, -12950502, 30123440, 4617780, -16900089, -655628 }
  },
  {
    { -4026201, -15240835, 11893168, 13718664, -14809462, 1847385, -15819999, 10154009, 23973261, -12684474 },
    { -26531820, -3695990, -1908898, 2534301, -31870557, -16550355, 18341390, -11419951, 32013174, -10103539 },
    { -25479301, 10876443, -11771086, -14625140, -12369567, 1838104, 21911214, 6354752, 4425632, -837822 }
  },
  {
    { -10433389, -14612966, 22229858, -3091047, -13191166, 776729, -17415375, -12020462, 4725005, 14044970 },
    { 19268650, -7304421, 1555349, 8692754, -21474059, -9910664, 6347390, -1411784, -19522291, -16109756 },
    { -24864089, 12986008, -10898878, -5558584, -11312371, -148526, 19541418, 8180106, 9282262, 10282508 }
  },
  {
    { -26205082, 4428547, -8661196, -13194263, 4098402, -14165257, 15522535, 8372215, 5542595, -10702683 },
    { -10562541, 14895633, 26814552, -16673850, -17480754, -2489360, -2781891, 6993761, -18093885, 10114655 },
    { -20107055, -929418, 31422704, 10427861, -7110749, 6150669, -29091755, -11529146, 25953725, -106158 }
  },
  {
    { -4234397, -8039292, -9119125, 3046000, 2101609, -12607294, 19390020, 6094296, -3315279, 12831125 },
    { -15998678, 7578152, 5310217, 14408357, -33548620, -224739, 31575954, 6326196, 7381791, -2421839 },
    { -20902779, 3296811, 24736065, -16328389, 18374254, 7318640, 6295303, 8082724, -15362489, 12339664 }
  },
  {
    { 27724736, 2291157, 6088201, -14184798, 1792727, 5857634, 13848414, 15768922, 25091167, 14856294 },
    { -18866652, 8331043, 24373479, 8541013, -701998, -9269457, 12927300, -12695493, -22182473, -9012899 },
    { -11423429, -5421590, 11632845, 3405020, 30536730, -11674039, -27260765, 13866390, 30146206, 9142070 }
  },
  {
    { 3924129, -15307516, -13817122, -10054960, 12291820, -668366, -27702774, 9326384, -8237858, 4171294 },
    { -15921940, 16037937, 6713787, 16606682, -21612135, 2790944, 26396185, 3731949, 345228, -5462949 },
    { -21327538, 13448259, 25284571, 1143661, 20614966, -8849387, 2031539, -12391231, -16253183, -13582083 }
  },
  {
    { 31016211, -16722429, 26371392, -14451233, -5027349, 14854137, 17477601, 3842657, 28012650, -16405420 },
    { -5075835, 9368966, -8562079, -4600902, -15249953, 6970560, -9189873, 16292057, -8867157, 3507940 },
    { 29439664, 3537914, 23333589, 6997794, -17555561, -11018068, -15209202, -15051267, -9164929, 6580396 }
  }
},
{ /* 6/31 */
  {
    { -12185861, -7679788, 16438269, 10826160, -8696817, -6235611, 17860444, -9273846, -2095802, 9304567 },
    { 20714564, -4336911, 29088195, 7406487, 11426967, -5095705, 14792667, -14608617, 5289421, -477127 },
    { -16665533, -10650790, -6160345, -13305760, 9192020, -1802462, 17271490, 12349094, 26939669, -3752294 }
  },
  {
    { -12889898, 9373458, 31595848, 16374215, 21471720, 13221525, -27283495, -12348559, -3698806, 117887 },
    { 22263325, -6560050, 3984570, -11174646, -15114008, -566785, 28311253, 5358056, -23319780, 541964 },
    { 16259219, 3261970, 2309254, -15534474, -16885711, -4581916, 24134070, -16705829, -13337066, -13552195 }
  },
  {
    { 9378160, -13140186, -22845982, -12745264, 28198281, -7244098, -2399684, -717351, 690426, 14876244 },
    { 24977353, -314384, -8223969, -13465086, 28432343, -1176353, -13068804, -12297348, -22380984, 6618999 },
    { -1538174, 11685646, 12944378, 13682314, -24389511, -14413193, 8044829, -13817328, 32239829, -5652762 }
  },
  {
    { -18603066, 4762990, -926250, 8885304, -28412480, -3187315, 9781647, -10350059, 32779359, 5095274 },
    { -33008130, -5214506, -32264887, -3685216, 9460461, -9327423, -24601656, 14506724, 21639561, -2630236 },
    { -16400943, -13112215, 25239338, 15531969, 3987758, -4499318, -1289502, -6863535, 17874574, 558605 }
  },
  {
    { -13600129, 10240081, 9171883, 16131053, -20869254, 9599700, 33499487, 5080151, 2085892, 5119761 },
    { -22205145, -2519528, -16381601, 414691, -25019550, 2170430, 30634760, -8363614, -31999993, -5759884 },
    { -6845704, 15791202, 8550074, -1312654, 29928809, -12092256, 27534430, -7192145, -22351378, 12961482 }
  },
  {
    { -24492060, -9570771, 10368194, 11582341, -23397293, -2245287, 16533930, 8206996, -30194652, -5159638 },
    { -11121496, -3382234, 2307366, 6362031, -135455, 8868177, -16835630, 7031275, 7589640, 8945490 },
    { -32152748, 8917967, 6661220, -11677616, -1192060, -15793393, 7251489, -11182180, 24099109, -14456170 }
  },
  {
    { 5019558, -7907470, 4244127, -14714356, -26933272, 6453165, -19118182, -13289025, -6231896, -10280736 },
    { 10853594, 10721687, 26480089, 5861829, -22995819, 1972175, -1866647, -10557898, -3363451, -6441124 },
    { -17002408, 5906790, 221599, -6563147, 7828208, -13248918, 24362661, -2008168, -13866408, 7421392 }
  },
  {
    { 8139927, -6546497, 32257646, -5890546, 30375719, 1886181, -21175108, 15441252, 28826358, -4123029 },
    { 6267086, 9695052, 7709135, -16603597, -32869068, -1886135, 14795160, -7840124, 13746021, -1742048 },
    { 28584902, 7787108, -6732942, -15050729, 22846041, -7571236, -3181936, -363524, 4771362, -8419958 }
  }
},
{ /* 7/31 */
  {
    { 24949256, 6376279, -27466481, -8174608, -18646154, -9930606, 33543569, -12141695, 3569627, 11342593 },
    { 26514989, 4740088, 27912651, 3697550, 19331575, -11472339, 6809886, 4608608, 7325975, -14801071 },
    { -11618399, -14554430, -24321212, 7655128, -1369274, 5214312, -27400540, 10258390, -17646694, -8186692 }
  },
  {
    { 11431204, 15823007, 26570245, 14329124, 18029990, 4796082, -31446179, 15580664, 9280358, -3973687 },
    { -160783, -10326257, -22855316, -4304997, -20861367, -13621002, -32810901, -11181622, -15545091, 4387441 },
    { -20799378, 12194512, 3937617, -5805892, -27154820, 9340370, -24513992, 8548137, 20617071, -7482001 }
  },
  {
    { -938825, -3930586, -8714311, 16124718, 24603125, -6225393, -13775352, -11875822, 24345683, 10325460 },
    { -19855277, -1568885, -22202708, 8714034, 14007766, 6928528, 16318175, -1010689, 4766743, 3552007 },
    { -21751364, -16730916, 1351763, -803421, -4009670, 3950935, 3217514, 14481909, 10988822, -3994762 }
  },
  {
    { 15564307, -14311570, 3101243, 5684148, 30446780, -8051356, 12677127, -6505343, -8295852, 13296005 },
    { -9442290, 6624296, -30298964, -11913677, -4670981, -2057379, 31521204, 9614054, -30000824, 12074674 },
    { 4771191, -135239, 14290749, -13089852, 27992298, 14998318, -1413936, -1556716, 29832613, -16391035 }
  },
  {
    { 7064884, -7541174, -19161962, -5067537, -18891269, -2912736, 25825242, 5293297, -27122660, 13101590 },
    { -2298563, 2439670, -7466610, 1719965, -27267541, -16328445, 32512469, -5317593, -30356070, -4190957 },
    { -30006540, 10162316, -33180176, 3981723, -16482138, -13070044, 14413974, 9515896, 19568978, 9628812 }
  },
  {
    { 33053803, 199357, 15894591, 1583059, 27380243, -4580435, -17838894, -6106839, -6291786, 3437740 },
    { -18978877, 3884493, 19469877, 12726490, 15913552, 13614290, -22961733, 70104, 7463304, 4176122 },
    { -27124001, 10659917, 11482427, -16070381, 12771467, -6635117, -32719404, -5322751, 24216882, 5944158 }
  },
  {
    { 8894125, 7450974, -2664149, -9765752, -28080517, -12389115, 19345746, 14680796, 11632993, 5847885 },
    { 26942781, -2315317, 9129564, -4906607, 26024105, 11769399, -11518837, 6367194, -9727230, 4782140 },
    { 19916461, -4828410, -22910704, -11414391, 25606324, -5972441, 33253853, 8220911, 6358847, -1873857 }
  },
  {
    { 801428, -2081702, 16569428, 11065167, 29875704, 96627, 7908388, -4480480, -13538503, 1387155 },
    { 19646058, 5720633, -11416706, 12814209, 11607948, 12749789, 14147075, 15156355, -21866831, 11835260 },
    { 19299512, 1155910, 28703737, 14890794, 2925026, 7269399, 26121523, 15467869, -26560550, 5052483 }
  }
},
{ /* 8/31 */
  {
    { -3017432, 10058206, 1980837, 3964243, 22160966, 12322533, -6431123, -12618185, 12228557, -7003677 },
    { 32944382, 14922211, -22844894, 5188528, 21913450, -8719943, 4001465, 13238564, -6114803, 8653815 },
    { 22865569, -4652735, 27603668, -12545395, 14348958, 8234005, 24808405, 5719875, 28483275, 2841751 }
  },
  {
    { -16420968, -1113305, -327719, -12107856, 21886282, -15552774, -1887966, -315658, 19932058, -12739203 },
    { -11656086, 10087521, -8864888, -5536143, -19278573, -3055912, 3999228, 13239134, -4777469, -13910208 },
    { 1382174, -11694719, 17266790, 9194690, -13324356, 9720081, 20403944, 11284705, -14013818, 3093230 }
  },
  {
    { 16650921, -11037932, -1064178, 1570629, -8329746, 7352753, -302424, 16271225, -24049421, -6691850 },
    { -21911077, -5927941, -4611316, -5560156, -31744103, -10785293, 24123614, 15193618, -21652117, -16739389 },
    { -9935934, -4289447, -25279823, 4372842, 2087473, 10399484, 31870908, 14690798, 17361620, 11864968 }
  },
  {
    { -11307610, 6210372, 13206574, 5806320, -29017692, -13967200, -12331205, -7486601, -25578460, -16240689 },
    { 14668462, -12270235, 26039039, 15305210, 25515617, 4542480, 10453892, 6577524, 9145645, -6443880 },
    { 5974874, 3053895, -9433049, -10385191, -31865124, 3225009, -7972642, 3936128, -5652273, -3050304 }
  },
  {
    { 30625386, -4729400, -25555961, -12792866, -20484575, 7695099, 17097188, -16303496, -27999779, 1803632 },
    { -3553091, 9865099, -5228566, 4272701, -5673832, -16689700, 14911344, 12196514, -21405489, 7047412 },
    { 20093277, 9920966, -11138194, -5343857, 13161587, 12044805, -32856851, 4124601, -32343828, -10257566 }
  },
  {
    { -20788824, 14084654, -13531713, 7842147, 19119038, -13822605, 4752377, -8714640, -21679658, 2288038 },
    { -26819236, -3283715, 29965059, 3039786, -14473765, 2540457, 29457502, 14625692, -24819617, 12570232 },
    { -1063558, -11551823, 16920318, 12494842, 1278292, -5869109, -21159943, -3498680, -11974704, 4724943 }
  },
  {
    { 17960970, -11775534, -4140968, -9702530, -8876562, -1410617, -12907383, -8659932, -29576300, 1903856 },
    { 23134274, -14279132, -10681997, -1611936, 20684485, 15770816, -12989750, 3190296, 26955097, 14109738 },
    { 15308788, 5320727, -30113809, -14318877, 22902008, 7767164, 29425325, -11277562, 31960942, 11934971 }
  },
  {
    { -27395711, 8435796, 4109644, 12222639, -24627868, 14818669, 20638173, 4875028, 10491392, 1379718 },
    { -13159415, 9197841, 3875503, -8936108, -1383712, -5879801, 33518459, 16176658, 21432314, 12180697 },
    { -11787308, 11500838, 13787581, -13832590, -22430679, 10140205, 1465425, 12689540, -10301319, -13872883 }
  }
},
{ /* 9/31 */
  {
    { 5414091, -15386041, -21007664, 9643570, 12834970, 1186149, -2622916, -1342231, 26128231, 6032912 },
    { -26337395, -13766162, 32496025, -13653919, 17847801, -12669156, 3604025, 8316894, -25875034, -10437358 },
    { 3296484, 6223048, 24680646, -12246460, -23052020, 5903205, -8862297, -4639164, 12376617, 3188849 }
  },
  {
    { 29190488, -14659046, 27549113, -1183516, 3520066, -10697301, 32049515, -7309113, -16109234, -9852307 },
    { -14744486, -9309156, 735818, -598978, -20407687, -5057904, 25246078, -15795669, 18640741, -960977 },
    { -6928835, -16430795, 10361374, 5642961, 4910474, 12345252, -31638386, -494430, 10530747, 1053335 }
  },
  {
    { -29265967, -14186805, -13538216, -12117373, -19457059, -10655384, -31462369, -2948985, 24018831, 15026644 },
    { -22592535, -3145277, -2289276, 5953843, -13440189, 9425631, 25310643, 13003497, -2314791, -15145616 },
    { -27419985, -603321, -8043984, -1669117, -26092265, 13987819, -27297622, 187899, -23166419, -2531735 }
  },
  {
    { -21744398, -13810475, 1844840, 5021428, -10434399, -15911473, 9716667, 16266922, -5070217, 726099 },
    { 29370922, -6053998, 7334071, -15342259, 9385287, 2247707, -13661962, -4839461, 30007388, -15823341 },
    { -936379, 16086691, 23751945, -543318, -1167538, -5189036, 9137109, 730663, 9835848, 4555336 }
  },
  {
    { -23376435, 1410446, -22253753, -12899614, 30867635, 15826977, 17693930, 544696, -11985298, 12422646 },
    { 31117226, -12215734, -13502838, 6561947, -9876867, -12757670, -5118685, -4096706, 29120153, 13924425 },
    { -17400879, -14233209, 19675799, -2734756, -11006962, -5858820, -9383939, -11317700, 7240931, -237388 }
  },
  {
    { -31361739, -11346780, -15007447, -5856218, -22453340, -12152771, 1222336, 4389483, 3293637, -15551743 },
    { -16684801, -14444245, 11038544, 11054958, -13801175, -3338533, -24319580, 7733547, 12796905, -6335822 },
    { -8759414, -10817836, -25418864, 10783769, -30615557, -9746811, -28253339, 3647836, 3222231, -11160462 }
  },
  {
    { 18606113, 1693100, -25448386, -15170272, 4112353, 10045021, 23603893, -2048234, -7550776, 2484985 },
    { 9255317, -3131197, -12156162, -1004256, 13098013, -9214866, 16377220, -2102812, -19802075, -3034702 },
    { -22729289, 7496160, -5742199, 11329249, 19991973, -3347502, -31718148, 9936966, -30097688, -10618797 }
  },
  {
    { 21878590, -5001297, 4338336, 13643897, -3036865, 13160960, 19708896, 5415497, -7360503, -4109293 },
    { 27736861, 10103576, 12500508, 8502413, -3413016, -9633558, 10436918, -1550276, -23659143, -8132100 },
    { 19492550, -12104365, -29681976, -852630, -3208171, 12403437, 30066266, 8367329, 13243957, 8709688 }
  }
},
{ /* 10/31 */
  {
    { 12015105, 2801261, 28198131, 10151021, 24818120, -4743133, -11194191, -5645734, 5150968, 7274186 },
    { 2831366, -12492146, 1478975, 6122054, 23825128, -12733586, 31097299, 6083058, 31021603, -9793610 },
    { -2529932, -2229646, 445613, 10720828, -13849527, -11505937, -23507731, 16354465, 15067285, -14147707 }
  },
  {
    { 7840942, 14037873, -33364863, 15934016, -728213, -3642706, 21403988, 1057586, -19379462, -12403220 },
    { 915865, -16469274, 15608285, -8789130, -24357026, 6060030, -17371319, 8410997, -7220461, 16527025 },
    { 32922597, -556987, 20336074, -16184568, 10903705, -5384487, 16957574, 52992, 23834301, 6588044 }
  },
  {
    { 32752030, 11232950, 3381995, -8714866, 22652988, -10744103, 17159699, 16689107, -20314580, -1305992 },
    { -4689649, 9166776, -25710296, -10847306, 11576752, 12733943, 7924251, -2752281, 1976123, -7249027 },
    { 21251222, 16309901, -2983015, -6783122, 30810597, 12967303, 156041, -3371252, 12331345, -8237197 }
  },
  {
    { 8651614, -4477032, -16085636, -4996994, 13002507, 2950805, 29054427, -5106970, 10008136, -4667901 },
    { 31486080, 15114593, -14261250, 12951354, 14369431, -7387845, 16347321, -13662089, 8684155, -10532952 },
    { 19443825, 11385320, 24468943, -9659068, -23919258, 2187569, -26263207, -6086921, 31316348, 14219878 }
  },
  {
    { -28594490, 1193785, 32245219, 11392485, 31092169, 15722801, 27146014, 6992409, 29126555, 9207390 },
    { 32382935, 1110093, 18477781, 11028262, -27411763, -7548111, -4980517, 10843782, -7957600, -14435730 },
    { 2814918, 7836403, 27519878, -7868156, -20894015, -11553689, -21494559, 8550130, 28346258, 1994730 }
  },
  {
    { -19578299, 8085545, -14000519, -3948622, 2785838, -16231307, -19516951, 7174894, 22628102, 8115180 },
    { -30405132, 955511, -11133838, -15078069, -32447087, -13278079, -25651578, 3317160, -9943017, 930272 },
    { -15303681, -6833769, 28856490, 1357446, 23421993, 1057177, 24091212, -1388970, -22765376, -10650715 }
  },
  {
    { -22751231, -5303997, -12907607, -12768866, -15811511, -7797053, -14839018, -16554220, -1867018, 8398970 },
    { -31969310, 2106403, -4736360, 1362501, 12813763, 16200670, 22981545, -6291273, 18009408, -15772772 },
    { -17220923, -9545221, -27784654, 14166835, 29815394, 7444469, 29551787, -3727419, 19288549, 1325865 }
  },
  {
    { 15100157, -15835752, -23923978, -1005098, -26450192, 15509408, 12376730, -3479146, 33166107, -8042750 },
    { 20909231, 13023121, -9209752, 16251778, -5778415, -8094914, 12412151, 10018715, 2213263, -13878373 },
    { 32529814, -11074689, 30361439, -16689753, -9135940, 1513226, 22922121, 6382134, -5766928, 8371348 }
  }
},
{ /* 11/31 */
  {
    { 9923462, 11271500, 12616794, 3544722, -29998368, -1721626, 12891687, -8193132, -26442943, 10486144 },
    { -22597207, -7012665, 8587003, -8257861, 4084309, -12970062, 361726, 2610596, -23921530, -11455195 },
    { 5408411, -1136691, -4969122, 10561668, 24145918, 14240566, 31319731, -4235541, 19985175, -3436086 }
  },
  {
    { -13994457, 16616821, 14549246, 3341099, 32155958, 13648976, -17577068, 8849297, 65030, 8370684 },
    { -8320926, -12049626, 31204563, 5839400, -20627288, -1057277, -19442942, 6922164, 12743482, -9800518 },
    { -2361371, 12678785, 28815050, 4759974, -23893047, 4884717, 23783145, 11038569, 18800704, 255233 }
  },
  {
    { -5269658, -1773886, 13957886, 7990715, 23132995, 728773, 13393847, 9066957, 19258688, -14753793 },
    { -2936654, -10827535, -10432089, 14516793, -3640786, 4372541, -31934921, 2209390, -1524053, 2055794 },
    { 580882, 16705327, 5468415, -2683018, -30926419, -14696000, -7203346, -8994389, -30021019, 7394435 }
  },
  {
    { 23838809, 1822728, -15738443, 15242727, 8318092, -3733104, -21672180, -3492205, -4821741, 14799921 },
    { 13345610, 9759151, 3371034, -16137791, 16353039, 8577942, 31129804, 13496856, -9056018, 7402518 },
    { 2286874, -4435931, -20042458, -2008336, -13696227, 5038122, 11006906, -15760352, 8205061, 1607563 }
  },
  {
    { 14414086, -8002132, 3331830, -3208217, 22249151, -5594188, 18364661, -2906958, 30019587, -9029278 },
    { -27688051, 1585953, -10775053, 931069, -29120221, -11002319, -14410829, 12029093, 9944378, 8024 },
    { 4368715, -3709630, 29874200, -15022983, -20230386, -11410704, -16114594, -999085, -8142388, 5640030 }
  },
  {
    { 10299610, 13746483, 11661824, 16234854, 7630238, 5998374, 9809887, -16694564, 15219798, -14327783 },
    { 27425505, -5719081, 3055006, 10660664, 23458024, 595578, -15398605, -1173195, -18342183, 9742717 },
    { 6744077, 2427284, 26042789, 2720740, -847906, 1118974, 32324614, 7406442, 12420155, 1994844 }
  },
  {
    { 14012521, -5024720, -18384453, -9578469, -26485342, -3936439, -13033478, -10909803, 24319929, -6446333 },
    { 16412690, -4507367, 10772641, 15929391, -17068788, -4658621, 10555945, -10484049, -30102368, -4739048 },
    { 22397382, -7767684, -9293161, -12792868, 17166287, -9755136, -27333065, 6199366, 21880021, -12250760 }
  },
  {
    { -4283307, 5368523, -31117018, 8163389, -30323063, 3209128, 16557151, 8890729, 8840445, 4957760 },
    { -15447727, 709327, -6919446, -10870178, -29777922, 6522332, -21720181, 12130072, -14796503, 5005757 },
    { -2114751, -14308128, 23019042, 15765735, -25269683, 6002752, 10183197, -13239326, -16395286, -2176112 }
  }
},
{ /* 12/31 */
  {
    { -19025756, 1632005, 13466291, -7995100, -23640451, 16573537, -32013908, -3057104, 22208662, 2000468 },
    { 3065073, -1412761, -25598674, -361432, -17683065, -5703415, -8164212, 11248527, -3691214, -7414184 },
    { 10379208, -6045554, 8877319, 1473647, -29291284, -12507580, 16690915, 2553332, -3132688, 16400289 }
  },
  {
    { 15716668, 1254266, -18472690, 7446274, -8448918, 6344164, -22097271, -7285580, 26894937, 9132066 },
    { 24158887, 12938817, 11085297, -8177598, -28063478, -4457083, -30576463, 64452, -6817084, -2692882 },
    { 13488534, 7794716, 22236231, 5989356, 25426474, -12578208, 2350710, -3418511, -4688006, 2364226 }
  },
  {
    { 16335052, 9132434, 25640582, 6678888, 1725628, 8517937, -11807024, -11697457, 15445875, -7798101 },
    { 29004207, -7867081, 28661402, -640412, -12794003, -7943086, 31863255, -4135540, -278050, -15759279 },
    { -6122061, -14866665, -28614905, 14569919, -10857999, -3591829, 10343412, -6976290, -29828287, -10815811 }
  },
  {
    { 27081650, 3463984, 14099042, -4517604, 1616303, -6205604, 29542636, 15372179, 17293797, 960709 },
    { 20263915, 11434237, -5765435, 11236810, 13505955, -10857102, -16111345, 6493122, -19384511, 7639714 },
    { -2830798, -14839232, 25403038, -8215196, -8317012, -16173699, 18006287, -16043750, 29994677, -15808121 }
  },
  {
    { 9769828, 5202651, -24157398, -13631392, -28051003, -11561624, -24613141, -13860782, -31184575, 709464 },
    { 12286395, 13076066, -21775189, -1176622, -25003198, 4057652, -32018128, -8890874, 16102007, 13205847 },
    { 13733362, 5599946, 10557076, 3195751, -5557991, 8536970, -25540170, 8525972, 10151379, 10394400 }
  },
  {
    { 4024660, -16137551, 22436262, 12276534, -9099015, -2686099, 19698229, 11743039, -33302334, 8934414 },
    { -15879800, -4525240, -8580747, -2934061, 14634845, -698278, -9449077, 3137094, -11536886, 11721158 },
    { 17555939, -5013938, 8268606, 2331751, -22738815, 9761013, 9319229, 8835153, -9205489, -1280045 }
  },
  {
    { -461409, -7830014, 20614118, 16688288, -7514766, -4807119, 22300304, 505429, 6108462, -6183415 },
    { -5070281, 12367917, -30663534, 3234473, 32617080, -8422642, 29880583, -13483331, -26898490, -7867459 },
    { -31975283, 5726539, 26934134, 10237677, -3173717, -605053, 24199304, 3795095, 7592688, -14992079 }
  },
  {
    { 21594432, -14964228, 17466408, -4077222, 32537084, 2739898, 6407723, 12018833, -28256052, 4298412 },
    { -20650503, -11961496, -27236275, 570498, 3767144, -1717540, 13891942, -1569194, 13717174, 10805743 },
    { -14676630, -15644296, 15287174, 11927123, 24177847, -8175568, -796431, 14860609, -26938930, -5863836 }
  }
},
{ /* 13/31 */
  {
    { 12962541, 5311799, -10060768, 11658280, 18855286, -7954201, 13286263, -12808704, -4381056, 9882022 },
    { 18512079, 11319350, -20123124, 15090309, 18818594, 5271736, -22727904, 3666879, -23967430, -3299429 },
    { -6789020, -3146043, 16192429, 13241070, 15898607, -14206114, -10084880, -6661110, -2403099, 5276065 }
  },
  {
    { 30169808, -5317648, 26306206, -11750859, 27814964, 7069267, 7152851, 3684982, 1449224, 13082861 },
    { 10342826, 3098505, 2119311, 193222, 25702612, 12233820, 23697382, 15056736, -21016438, -8202000 },
    { -33150110, 3261608, 22745853, 7948688, 19370557, -15177665, -26171976, 6482814, -10300080, -11060101 }
  },
  {
    { 32869458, -5408545, 25609743, 15678670, -10687769, -15471071, 26112421, 2521008, -22664288, 6904815 },
    { 29506923, 4457497, 3377935, -9796444, -30510046, 12935080, 1561737, 3841096, -29003639, -6657642 },
    { 10340844, -6630377, -18656632, -2278430, 12621151, -13339055, 30878497, -11824370, -25584551, 5181966 }
  },
  {
    { 25940115, -12658025, 17324188, -10307374, -8671468, 15029094, 24396252, -16450922, -2322852, -12388574 },
    { -21765684, 9916823, -1300409, 4079498, -1028346, 11909559, 1782390, 12641087, 20603771, -6561742 },
    { -18882287, -11673380, 24849422, 11501709, 13161720, -4768874, 1925523, 11914390, 4662781, 7820689 }
  },
  {
    { 12241050, -425982, 8132691, 9393934, 32846760, -1599620, 29749456, 12172924, 16136752, 15264020 },
    { -10349955, -14680563, -8211979, 2330220, -17662549, -14545780, 10658213, 6671822, 19012087, 3772772 },
    { 3753511, -3421066, 10617074, 2028709, 14841030, -6721664, 28718732, -15762884, 20527771, 12988982 }
  },
  {
    { -14822485, -5797269, -3707987, 12689773, -898983, -10914866, -24183046, -10564943, 3299665, -12424953 },
    { -16777703, -15253301, -9642417, 4978983, 3308785, 8755439, 6943197, 6461331, -25583147, 8991218 },
    { -17226263, 1816362, -1673288, -6086439, 31783888, -8175991, -32948145, 7417950, -30242287, 1507265 }
  },
  {
    { 29692663, 6829891, -10498800, 4334896, 20945975, -11906496, -28887608, 8209391, 14606362, -10647073 },
    { -3481570, 8707081, 32188102, 5672294, 22096700, 1711240, -33020695, 9761487, 4170404, -2085325 },
    { -11587470, 14855945, -4127778, -1531857, -26649089, 15084046, 22186522, 16002000, -14276837, -8400798 }
  },
  {
    { -4811456, 13761029, -31703877, -2483919, -3312471, 7869047, -7113572, -9620092, 13240845, 10965870 },
    { -7742563, -8256762, -14768334, -13656260, -23232383, 12387166, 4498947, 14147411, 29514390, 4302863 },
    { -13413405, -12407859, 20757302, -13801832, 14785143, 8976368, -5061276, -2144373, 17846988, -13971927 }
  }
},
{ /* 14/31 */
  {
    { -2244452, -754728, -4597030, -1066309, -6247172, 1455299, -21647728, -9214789, -5222701, 12650267 },
    { -9906797, -16070310, 21134160, 12198166, -27064575, 708126, 387813, 13770293, -19134326, 10958663 },
    { 22470984, 12369526, 23446014, -5441109, -21520802, -9698723, -11772496, -11574455, -25083830, 4271862 }
  },
  {
    { -25169565, -10053642, -19909332, 15361595, -5984358, 2159192, 75375, -4278529, -32526221, 8469673 },
    { 15854970, 4148314, -8893890, 7259002, 11666551, 13824734, -30531198, 2697372, 24154791, -9460943 },
    { 15446137, -15806644, 29759747, 14019369, 30811221, -9610191, -31582008, 12840104, 24913809, 9815020 }
  },
  {
    { -4709286, -5614269, -31841498, -12288893, -14443537, 10799414, -9103676, 13438769, 18735128, 9466238 },
    { 11933045, 9281483, 5081055, -5183824, -2628162, -4905629, -7727821, -10896103, -22728655, 16199064 },
    { 14576810, 379472, -26786533, -8317236, -29426508, -10812974, -102766, 1876699, 30801119, 2164795 }
  },
  {
    { 15995086, 3199873, 13672555, 13712240, -19378835, -4647646, -13081610, -15496269, -13492807, 1268052 },
    { -10290614, -3659039, -3286592, 10948818, 23037027, 3794475, -3470338, -12600221, -17055369, 3565904 },
    { 29210088, -9419337, -5919792, -4952785, 10834811, -13327726, -16512102, -10820713, -27162222, -14030531 }
  },
  {
    { -13161890, 15508588, 16663704, -8156150, -28349942, 9019123, -29183421, -3769423, 2244111, -14001979 },
    { -5152875, -3800936, -9306475, -6071583, 16243069, 14684434, -25673088, -16180800, 13491506, 4641841 },
    { 10813417, 643330, -19188515, -728916, 30292062, -16600078, 27548447, -7721242, 14476989, -12767431 }
  },
  {
    { 10292079, 9984945, 6481436, 8279905, -7251514, 7032743, 27282937, -1644259, -27912810, 12651324 },
    { -31185513, -813383, 22271204, 11835308, 10201545, 15351028, 17099662, 3988035, 21721536, -3148940 },
    { 10202177, -6545839, -31373232, -9574638, -32150642, -8119683, -12906320, 3852694, 13216206, 14842320 }
  },
  {
    { -15815640, -10601066, -6538952, -7258995, -6984659, -6581778, -31500847, 13765824, -27434397, 9900184 },
    { 14465505, -13833331, -32133984, -14738873, -27443187, 12990492, 33046193, 15796406, -7051866, -8040114 },
    { 30924417, -8279620, 6359016, -12816335, 16508377, 9071735, -25488601, 15413635, 9524356, -7018878 }
  },
  {
    { 12274201, -13175547, 32627641, -1785326, 6736625, 13267305, 5237659, -5109483, 15663516, 4035784 },
    { -2951309, 8903985, 17349946, 601635, -16432815, -4612556, -13732739, -15889334, -22258478, 4659091 },
    { -16916263, -4952973, -30393711, -15158821, 20774812, 15897498, 5736189, 15026997, -2178256, -13455585 }
  }
},
{ /* 15/31 */
  {
    { -8858980, -2219056, 28571666, -10155518, -474467, -10105698, -3801496, 278095, 23440562, -290208 },
    { 10226241, -5928702, 15139956, 120818, -14867693, 5218603, 32937275, 11551483, -16571960, -7442864 },
    { 17932739, -12437276, -24039557, 10749060, 11316803, 7535897, 22503767, 5561594, -3646624, 3898661 }
  },
  {
    { 7749907, -969567, -16339731, -16464, -25018111, 15122143, -1573531, 7152530, 21831162, 1245233 },
    { 26958459, -14658026, 4314586, 8346991, -5677764, 11960072, -32589295, -620035, -30402091, -16716212 },
    { -12165896, 9166947, 33491384, 13673479, 29787085, 13096535, 6280834, 14587357, -22338025, 13987525 }
  },
  {
    { -24349909, 7778775, 21116000, 15572597, -4833266, -5357778, -4300898, -5124639, -7469781, -2858068 },
    { 9681908, -6737123, -31951644, 13591838, -6883821, 386950, 31622781, 6439245, -14581012, 4091397 },
    { -8426427, 1470727, -28109679, -1596990, 3978627, -5123623, -19622683, 12092163, 29077877, -14741988 }
  },
  {
    { 5269168, -6859726, -13230211, -8020715, 25932563, 1763552, -5606110, -5505881, -20017847, 2357889 },
    { 32264008, -15407652, -5387735, -1160093, -2091322, -3946900, 23104804, -12869908, 5727338, 189038 },
    { 14609123, -8954470, -6000566, -16622781, -14577387, -7743898, -26745169, 10942115, -25888931, -14884697 }
  },
  {
    { 20513500, 5557931, -15604613, 7829531, 26413943, -2019404, -21378968, 7471781, 13913677, -5137875 },
    { -25574376, 11967826, 29233242, 12948236, -6754465, 4713227, -8940970, 14059180, 12878652, 8511905 },
    { -25656801, 3393631, -2955415, -7075526, -2250709, 9366908, -30223418, 6812974, 5568676, -3127656 }
  },
  {
    { 11630004, 12144454, 2116339, 13606037, 27378885, 15676917, -17408753, -13504373, -14395196, 8070818 },
    { 27117696, -10007378, -31282771, -5570088, 1127282, 12772488, -29845906, 10483306, -11552749, -1028714 },
    { 10637467, -5688064, 5674781, 1072708, -26343588, -6982302, -1683975, 9177853, -27493162, 15431203 }
  },
  {
    { 20525145, 10892566, -12742472, 12779443, -29493034, 16150075, -28240519, 14943142, -15056790, -7935931 },
    { -30024462, 5626926, -551567, -9981087, 753598, 11981191, 25244767, -3239766, -3356550, 9594024 },
    { -23752644, 2636870, -5163910, -10103818, 585134, 7877383, 11345683, -6492290, 13352335, -10977084 }
  },
  {
    { -1931799, -5407458, 3304649, -12884869, 17015806, -4877091, -29783850, -7752482, -13215537, -319204 },
    { 20239939, 6607058, 6203985, 3483793, -18386976, -779229, -20723742, 15077870, -22750759, 14523817 },
    { 27406042, -6041657, 27423596, -4497394, 4996214, 10002360, -28842031, -4545494, -30172742, -4805667 }
  }
},
{ /* 16/31 */
  {
    { 11374242, 12660715, 17861383, -12540833, 10935568, 1099227, -13886076, -9091740, -27727044, 11358504 },
    { -12730809, 10311867, 1510375, 10778093, -2119455, -9145702, 32676003, 11149336, -26123651, 4985768 },
    { -19096303, 341147, -6197485, -239033, 15756973, -8796662, -983043, 13794114, -19414307, -15621255 }
  },
  {
    { 6490081, 11940286, 25495923, -7726360, 8668373, -8751316, 3367603, 6970005, -1691065, -9004790 },
    { 1656497, 13457317, 15370807, 6364910, 13605745, 8362338, -19174622, -5475723, -16796596, -5031438 },
    { -22273315, -13524424, -64685, -4334223, -18605636, -10921968, -20571065, -7007978, -99853, -10237333 }
  },
  {
    { 17747465, 10039260, 19368299, -4050591, -20630635, -16041286, 31992683, -15857976, -29260363, -5511971 },
    { 31932027, -4986141, -19612382, 16366580, 22023614, 88450, 11371999, -3744247, 4882242, -10626905 },
    { 29796507, 37186, 19818052, 10115756, -11829032, 3352736, 18551198, 3272828, -5190932, -4162409 }
  },
  {
    { 12501286, 4044383, -8612957, -13392385, -32430052, 5136599, -19230378, -3529697, 330070, -3659409 },
    { 6384877, 2899513, 17807477, 7663917, -2358888, 12363165, 25366522, -8573892, -271295, 12071499 },
    { -8365515, -4042521, 25133448, -4517355, -6211027, 2265927, -32769618, 1936675, -5159697, 3829363 }
  },
  {
    { 28425966, -5835433, -577090, -4697198, -14217555, 6870930, 7921550, -6567787, 26333140, 14267664 },
    { -11067219, 11871231, 27385719, -10559544, -4585914, -11189312, 10004786, -8709488, -21761224, 8930324 },
    { -21197785, -16396035, 25654216, -1725397, 12282012, 11008919, 1541940, 4757911, -26491501, -16408940 }
  },
  {
    { 13537262, -7759490, -20604840, 10961927, -5922820, -13218065, -13156584, 6217254, -15943699, 13814990 },
    { -17422573, 15157790, 18705543, 29619, 24409717, -260476, 27361681, 9257833, -1956526, -1776914 },
    { -25045300, -10191966, 15366585, 15166509, -13105086, 8423556, -29171540, 12361135, -18685978, 4578290 }
  },
  {
    { 24579768, 3711570, 1342322, -11180126, -27005135, 14124956, -22544529, 14074919, 21964432, 8235257 },
    { -6528613, -2411497, 9442966, -5925588, 12025640, -1487420, -2981514, -1669206, 13006806, 2355433 },
    { -16304899, -13605259, -6632427, -5142349, 16974359, -10911083, 27202044, 1719366, 1141648, -12796236 }
  },
  {
    { -12863944, -13219986, -8318266, -11018091, -6810145, -4843894, 13475066, -3133972, 32674895, 13715045 },
    { 11423335, -5468059, 32344216, 8962751, 24989809, 9241752, -13265253, 16086212, -28740881, -15642093 },
    { -1409668, 12530728, -6368726, 10847387, 19531186, -14132160, -11709148, 7791794, -27245943, 4383347 }
  }
},
{ /* 17/31 */
  {
    { -28970898, 5271447, -1266009, -9736989, -12455236, 16732599, -4862407, -4906449, 27193557, 6245191 },
    { -15193956, 5362278, -1783893, 2695834, 4960227, 12840725, 23061898, 3260492, 22510453, 8577507 },
    { -12632451, 11257346, -32692994, 13548177, -721004, 10879011, 31168030, 13952092, -29571492, -3635906 }
  },
  {
    { 3877321, -9572739, 32416692, 5405324, -11004407, -13656635, 3759769, 11935320, 5611860, 8164018 },
    { -16275802, 14667797, 15906460, 12155291, -22111149, -9039718, 32003002, -8832289, 5773085, -8422109 },
    { -23788118, -8254300, 1950875, 8937633, 18686727, 16459170, -905725, 12376320, 31632953, 190926 }
  },
  {
    { -24593607, -16138885, -8423991, 13378746, 14162407, 6901328, -8288749, 4508564, -25341555, -3627528 },
    { 8884438, -5884009, 6023974, 10104341, -6881569, -4941533, 18722941, -14786005, -1672488, 827625 },
    { -32720583, -16289296, -32503547, 7101210, 13354605, 2659080, -1800575, -14108036, -24878478, 1541286 }
  },
  {
    { 2901347, -1117687, 3880376, -10059388, -17620940, -3612781, -21802117, -3567481, 20456845, -1885033 },
    { 27019610, 12299467, -13658288, -1603234, -12861660, -4861471, -19540150, -5016058, 29439641, 15138866 },
    { 21536104, -6626420, -32447818, -10690208, -22408077, 5175814, -5420040, -16361163, 7779328, 109896 }
  },
  {
    { 30279744, 14648750, -8044871, 6425558, 13639621, -743509, 28698390, 12180118, 23177719, -554075 },
    { 26572847, 3405927, -31701700, 12890905, -19265668, 5335866, -6493768, 2378492, 4439158, -13279347 },
    { -22716706, 3489070, -9225266, -332753, 18875722, -1140095, 14819434, -12731527, -17717757, -5461437 }
  },
  {
    { -5056483, 16566551, 15953661, 3767752, -10436499, 15627060, -820954, 2177225, 8550082, -15114165 },
    { -18473302, 16596775, -381660, 15663611, 22860960, 15585581, -27844109, -3582739, -23260460, -8428588 },
    { -32480551, 15707275, -8205912, -5652081, 29464558, 2713815, -22725137, 15860482, -21902570, 1494193 }
  },
  {
    { -19562091, -14087393, -25583872, -9299552, 13127842, 759709, 21923482, 16529112, 8742704, 12967017 },
    { -28464899, 1553205, 32536856, -10473729, -24691605, -406174, -8914625, -2933896, -29903758, 15553883 },
    { 21877909, 3230008, 9881174, 10539357, -4797115, 2841332, 11543572, 14513274, 19375923, -12647961 }
  },
  {
    { 8832269, -14495485, 13253511, 5137575, 5037871, 4078777, 24880818, -6222716, 2862653, 9455043 },
    { 29306751, 5123106, 20245049, -14149889, 9592566, 8447059, -2077124, -2990080, 15511449, 4789663 },
    { -20679756, 7004547, 8824831, -9434977, -4045704, -3750736, -5754762, 108893, 23513200, 16652362 }
  }
},
{ /* 18/31 */
  {
    { -33256173, 4144782, -4476029, -6579123, 10770039, -7155542, -6650416, -12936300, -18319198, 10212860 },
    { 2756081, 8598110, 7383731, -6859892, 22312759, -1105012, 21179801, 2600940, -9988298, -12506466 },
    { -24645692, 13317462, -30449259, -15653928, 21365574, -10869657, 11344424, 864440, -2499677, -16710063 }
  },
  {
    { -26432803, 6148329, -17184412, -14474154, 18782929, -275997, -22561534, 211300, 2719757, 4940997 },
    { -1323882, 3911313, -6948744, 14759765, -30027150, 7851207, 21690126, 8518463, 26699843, 5276295 },
    { -13149873, -6429067, 9396249, 365013, 24703301, -10488939, 1321586, 149635, -15452774, 7159369 }
  },
  {
    { 9987780, -3404759, 17507962, 9505530, 9731535, -2165514, 22356009, 8312176, 22477218, -8403385 },
    { 18155857, -16504990, 19744716, 9006923, 15154154, -10538976, 24256460, -4864995, -22548173, 9334109 },
    { 2986088, -4911893, 10776628, -3473844, 10620590, -7083203, -21413845, 14253545, -22587149, 536906 }
  },
  {
    { 4377756, 8115836, 24567078, 15495314, 11625074, 13064599, 7390551, 10589625, 10838060, -15420424 },
    { -19342404, 867880, 9277171, -3218459, -14431572, -1986443, 19295826, -15796950, 6378260, 699185 },
    { 7895026, 4057113, -7081772, -13077756, -17886831, -323126, -716039, 15693155, -5045064, -13373962 }
  },
  {
    { -7737563, -5869402, -14566319, -7406919, 11385654, 13201616, 31730678, -10962840, -3918636, -9669325 },
    { 10188286, -15770834, -7336361, 13427543, 22223443, 14896287, 30743455, 7116568, -21786507, 5427593 },
    { 696102, 13206899, 27047647, -10632082, 15285305, -9853179, 10798490, -4578720, 19236243, 12477404 }
  },
  {
    { -11229439, 11243796, -17054270, -8040865, -788228, -8167967, -3897669, 11180504, -23169516, 7733644 },
    { 17800790, -14036179, -27000429, -11766671, 23887827, 3149671, 23466177, -10538171, 10322027, 15313801 },
    { 26246234, 11968874, 32263343, -5468728, 6830755, -13323031, -15794704, -101982, -24449242, 10890804 }
  },
  {
    { -31365647, 10271363, -12660625, -6267268, 16690207, -13062544, -14982212, 16484931, 25180797, -5334884 },
    { -586574, 10376444, -32586414, -11286356, 19801893, 10997610, 2276632, 9482883, 316878, 13820577 },
    { -9882808, -4510367, -2115506, 16457136, -11100081, 11674996, 30756178, -7515054, 30696930, -3712849 }
  },
  {
    { 32988917, -9603412, 12499366, 7910787, -10617257, -11931514, -7342816, -9985397, -32349517, 7392473 },
    { -8855661, 15927861, 9866406, -3649411, -2396914, -16655781, -30409476, -9134995, 25112947, -2926644 },
    { -2504044, -436966, 25621774, -5678772, 15085042, -5479877, -24884878, -13526194, 5537438, -13914319 }
  }
},
{ /* 19/31 */
  {
    { -11225584, 2320285, -9584280, 10149187, -33444663, 5808648, -14876251, -1729667, 31234590, 6090599 },
    { -9633316, 116426, 26083934, 2897444, -6364437, -2688086, 609721, 15878753, -6970405, -9034768 },
    { -27757857, 247744, -15194774, -9002551, 23288161, -10011936, -23869595, 6503646, 20650474, 1804084 }
  },
  {
    { -27589786, 15456424, 8972517, 8469608, 15640622, 4439847, 3121995, -10329713, 27842616, -202328 },
    { -15306973, 2839644, 22530074, 10026331, 4602058, 5048462, 28248656, 5031932, -11375082, 12714369 },
    { 20807691, -7270825, 29286141, 11421711, -27876523, -13868230, -21227475, 1035546, -19733229, 12796920 }
  },
  {
    { 12076899, -14301286, -8785001, -11848922, -25012791, 16400684, -17591495, -12899438, 3480665, -15182815 },
    { -32361549, 5457597, 28548107, 7833186, 7303070, -11953545, -24363064, -15921875, -33374054, 2771025 },
    { -21389266, 421932, 26597266, 6860826, 22486084, -6737172, -17137485, -4210226, -24552282, 15673397 }
  },
  {
    { -20184622, 2338216, 19788685, -9620956, -4001265, -8740893, -20271184, 4733254, 3727144, -12934448 },
    { 6120119, 814863, -11794402, -622716, 6812205, -15747771, 2019594, 7975683, 31123697, -10958981 },
    { 30069250, -11435332, 30434654, 2958439, 18399564, -976289, 12296869, 9204260, -16432438, 9648165 }
  },
  {
    { 32705432, -1550977, 30705658, 7451065, -11805606, 9631813, 3305266, 5248604, -26008332, -11377501 },
    { 17219865, 2375039, -31570947, -5575615, -19459679, 9219903, 294711, 15298639, 2662509, -16297073 },
    { -1172927, -7558695, -4366770, -4287744, -21346413, -8434326, 32087529, -1222777, 32247248, -14389861 }
  },
  {
    { 14312628, 1221556, 17395390, -8700143, -4945741, -8684635, -28197744, -9637817, -16027623, -13378845 },
    { -1428825, -9678990, -9235681, 6549687, -7383069, -468664, 23046502, 9803137, 17597934, 2346211 },
    { 18510800, 15337574, 26171504, 981392, -22241552, 7827556, -23491134, -11323352, 3059833, -11782870 }
  },
  {
    { 10141598, 6082907, 17829293, -1947643, 9830092, 13613136, -25556636, -5544586, -33502212, 3592096 },
    { 33114168, -15889352, -26525686, -13343397, 33076705, 8716171, 1151462, 1521897, -982665, -6837803 },
    { -32939165, -4255815, 23947181, -324178, -33072974, -12305637, -16637686, 3891704, 26353178, 693168 }
  },
  {
    { 30374239, 1595580, -16884039, 13186931, 4600344, 406904, 9585294, -400668, 31375464, 14369965 },
    { -14370654, -7772529, 1510301, 6434173, -18784789, -6262728, 32732230, -13108839, 17901441, 16011505 },
    { 18171223, -11934626, -12500402, 15197122, -11038147, -15230035, -19172240, -16046376, 8764035, 12309598 }
  }
},
{ /* 20/31 */
  {
    { 5975908, -5243188, -19459362, -9681747, -11541277, 14015782, -23665757, 1228319, 17544096, -10593782 },
    { 5811932, -1715293, 3442887, -2269310, -18367348, -8359541, -18044043, -15410127, -5565381, 12348900 },
    { -31399660, 11407555, 25755363, 6891399, -3256938, 14872274, -24849353, 8141295, -10632534, -585479 }
  },
  {
    { -12675304, 694026, -5076145, 13300344, 14015258, -14451394, -9698672, -11329050, 30944593, 1130208 },
    { 8247766, -6710942, -26562381, -7709309, -14401939, -14648910, 4652152, 2488540, 23550156, -271232 },
    { 17294316, -3788438, 7026748, 15626851, 22990044, 113481, 2267737, -5908146, -408818, -137719 }
  },
  {
    { 16091085, -16253926, 18599252, 7340678, 2137637, -1221657, -3364161, 14550936, 3260525, -7166271 },
    { -4910104, -13332887, 18550887, 10864893, -16459325, -7291596, -23028869, -13204905, -12748722, 2701326 },
    { -8574695, 16099415, 4629974, -16340524, -20786213, -6005432, -10018363, 9276971, 11329923, 1862132 }
  },
  {
    { 14763076, -15903608, -30918270, 3689867, 3511892, 10313526, -21951088, 12219231, -9037963, -940300 },
    { 8894987, -3446094, 6150753, 3013931, 301220, 15693451, -31981216, -2909717, -15438168, 11595570 },
    { 15214962, 3537601, -26238722, -14058872, 4418657, -15230761, 13947276, 10730794, -13489462, -4363670 }
  },
  {
    { -2538306, 7682793, 32759013, 263109, -29984731, -7955452, -22332124, -10188635, 977108, 699994 },
    { -12466472, 4195084, -9211532, 550904, -15565337, 12917920, 19118110, -439841, -30534533, -14337913 },
    { 31788461, -14507657, 4799989, 7372237, 8808585, -14747943, 9408237, -10051775, 12493932, -5409317 }
  },
  {
    { -25680606, 5260744, -19235809, -6284470, -3695942, 16566087, 27218280, 2607121, 29375955, 6024730 },
    { 842132, -2794693, -4763381, -8722815, 26332018, -12405641, 11831880, 6985184, -9940361, 2854096 },
    { -4847262, -7969331, 2516242, -5847713, 9695691, -7221186, 16512645, 960770, 12121869, 16648078 }
  },
  {
    { -15218652, 14667096, -13336229, 2013717, 30598287, -464137, -31504922, -7882064, 20237806, 2838411 },
    { -19288047, 4453152, 15298546, -16178388, 22115043, -15972604, 12544294, -13470457, 1068881, -12499905 },
    { -9558883, -16518835, 33238498, 13506958, 30505848, -1114596, -8486907, -2630053, 12521378, 4845654 }
  },
  {
    { -28198521, 10744108, -2958380, 10199664, 7759311, -13088600, 3409348, -873400, -6482306, -12885870 },
    { -23561822, 6230156, -20382013, 10655314, -24040585, -11621172, 10477734, -1240216, -3113227, 13974498 },
    { 12966261, 15550616, -32038948, -1615346, 21025980, -629444, 5642325, 7188737, 18895762, 12629579 }
  }
},
{ /* 21/31 */
  {
    { 14741879, -14946887, 22177208, -11721237, 1279741, 8058600, 11758140, 789443, 32195181, 3895677 },
    { 10758205, 15755439, -4509950, 9243698, -4879422, 6879879, -2204575, -3566119, -8982069, 4429647 },
    { -2453894, 15725973, -20436342, -10410672, -5803908, -11040220, -7135870, -11642895, 18047436, -15281743 }
  },
  {
    { -25173001, -11307165, 29759956, 11776784, -22262383, -15820455, 10993114, -12850837, -17620701, -9408468 },
    { 21987233, 700364, -24505048, 14972008, -7774265, -5718395, 32155026, 2581431, -29958985, 8773375 },
    { -25568350, 454463, -13211935, 16126715, 25240068, 8594567, 20656846, 12017935, -7874389, -13920155 }
  },
  {
    { 6028182, 6263078, -31011806, -11301710, -818919, 2461772, -31841174, -5468042, -1721788, -2776725 },
    { -12278994, 16624277, 987579, -5922598, 32908203, 1248608, 7719845, -4166698, 28408820, 6816612 },
    { -10358094, -8237829, 19549651, -12169222, 22082623, 16147817, 20613181, 13982702, -10339570, 5067943 }
  },
  {
    { -30505967, -3821767, 12074681, 13582412, -19877972, 2443951, -19719286, 12746132, 5331210, -10105944 },
    { 30528811, 3601899, -1957090, 4619785, -27361822, -15436388, 24180793, -12570394, 27679908, -1648928 },
    { 9402404, -13957065, 32834043, 10838634, -26580150, -13237195, 26653274, -8685565, 22611444, -12715406 }
  },
  {
    { 22190590, 1118029, 22736441, 15130463, -30460692, -5991321, 19189625, -4648942, 4854859, 6622139 },
    { -8310738, -2953450, -8262579, -3388049, -10401731, -271929, 13424426, -3567227, 26404409, 13001963 },
    { -31241838, -15415700, -2994250, 8939346, 11562230, -12840670, -26064365, -11621720, -15405155, 11020693 }
  },
  {
    { 1866042, -7949489, -7898649, -10301010, 12483315, 13477547, 3175636, -12424163, 28761762, 1406734 },
    { -448555, -1777666, 13018551, 3194501, -9580420, -11161737, 24760585, -4347088, 25577411, -13378680 },
    { -24290378, 4759345, -690653, -1852816, 2066747, 10693769, -29595790, 9884936, -9368926, 4745410 }
  },
  {
    { -9141284, 6049714, -19531061, -4341411, -31260798, 9944276, -15462008, -11311852, 10931924, -11931931 },
    { -16561513, 14112680, -8012645, 4817318, -8040464, -11414606, -22853429, 10856641, -20470770, 13434654 },
    { 22759489, -10073434, -16766264, -1871422, 13637442, -10168091, 1765144, -12654326, 28445307, -5364710 }
  },
  {
    { 29875063, 12493613, 2795536, -3786330, 1710620, 15181182, -10195717, -8788675, 9074234, 1167180 },
    { -26205683, 11014233, -9842651, -2635485, -26908120, 7532294, -18716888, -9535498, 3843903, 9367684 },
    { -10969595, -6403711, 9591134, 9582310, 11349256, 108879, 16235123, 8601684, -139197, 4242895 }
  }
},
{ /* 22/31 */
  {
    { 22092954, -13191123, -2042793, -11968512, 32186753, -11517388, -6574341, 2470660, -27417366, 16625501 },
    { -11057722, 3042016, 13770083, -9257922, 584236, -544855, -7770857, 2602725, -27351616, 14247413 },
    { 6314175, -10264892, -32772502, 15957557, -10157730, 168750, -8618807, 14290061, 27108877, -1180880 }
  },
  {
    { -8586597, -7170966, 13241782, 10960156, -32991015, -13794596, 33547976, -11058889, -27148451, 981874 },
    { 22833440, 9293594, -32649448, -13618667, -9136966, 14756819, -22928859, -13970780, -10479804, -16197962 },
    { -7768587, 3326786, -28111797, 10783824, 19178761, 14905060, 22680049, 13906969, -15933690, 3797899 }
  },
  {
    { 21721356, -4212746, -12206123, 9310182, -3882239, -13653110, 23740224, -2709232, 20491983, -8042152 },
    { 9209270, -15135055, -13256557, -6167798, -731016, 15289673, 25947805, 15286587, 30997318, -6703063 },
    { 7392032, 16618386, 23946583, -8039892, -13265164, -1533858, -14197445, -2321576, 17649998, -250080 }
  },
  {
    { -9301088, -14193827, 30609526, -3049543, -25175069, -1283752, -15241566, -9525724, -2233253, 7662146 },
    { -17558673, 1763594, -33114336, 15908610, -30040870, -12174295, 7335080, -8472199, -3174674, 3440183 },
    { -19889700, -5977008, -24111293, -9688870, 10799743, -16571957, 40450, -4431835, 4862400, 1133 }
  },
  {
    { -32856209, -7873957, -5422389, 14860950, -16319031, 7956142, 7258061, 311861, -30594991, -7379421 },
    { -3773428, -1565936, 28985340, 7499440, 24445838, 9325937, 29727763, 16527196, 18278453, 15405622 },
    { -4381906, 8508652, -19898366, -3674424, -5984453, 15149970, -13313598, 843523, -21875062, 13626197 }
  },
  {
    { 2281448, -13487055, -10915418, -2609910, 1879358, 16164207, -10783882, 3953792, 13340839, 15928663 },
    { 31727126, -7179855, -18437503, -8283652, 2875793, -16390330, -25269894, -7014826, -23452306, 5964753 },
    { 4100420, -5959452, -17179337, 6017714, -18705837, 12227141, -26684835, 11344144, 2538215, -7570755 }
  },
  {
    { -9433605, 6123113, 11159803, -2156608, 30016280, 14966241, -20474983, 1485421, -629256, -15958862 },
    { -26804558, 4260919, 11851389, 9658551, -32017107, 16367492, -20205425, -13191288, 11659922, -11115118 },
    { 26180396, 10015009, -30844224, -8581293, 5418197, 9480663, 2231568, -10170080, 33100372, -1306171 }
  },
  {
    { 15121113, -5201871, -10389905, 15427821, -27509937, -15992507, 21670947, 4486675, -5931810, -14466380 },
    { 16166486, -9483733, -11104130, 6023908, -31926798, -1364923, 2340060, -16254968, -10735770, -10039824 },
    { 28042865, -3557089, -12126526, 12259706, -3717498, -6945899, 6766453, -8689599, 18036436, 5803270 }
  }
},
{ /* 23/31 */
  {
    { -817581, 6763912, 11803561, 1585585, 10958447, -2671165, 23855391, 4598332, -6159431, -14117438 },
    { -31031306, -14256194, 17332029, -2383520, 31312682, -5967183, 696309, 50292, -20095739, 11763584 },
    { -594563, -2514283, -32234153, 12643980, 12650761, 14811489, 665117, -12613632, -19773211, -10713562 }
  },
  {
    { 30464590, -11262872, -4127476, -12734478, 19835327, -7105613, -24396175, 2075773, -17020157, 992471 },
    { 18357185, -6994433, 7766382, 16342475, -29324918, 411174, 14578841, 8080033, -11574335, -10601610 },
    { 19598397, 10334610, 12555054, 2555664, 18821899, -10339780, 21873263, 16014234, 26224780, 16452269 }
  },
  {
    { -30223925, 5145196, 5944548, 16385966, 3976735, 2009897, -11377804, -7618186, -20533829, 3698650 },
    { 14187449, 3448569, -10636236, -10810935, -22663880, -3433596, 7268410, -10890444, 27394301, 12015369 },
    { 19695761, 16087646, 28032085, 12999827, 6817792, 11427614, 20244189, -1312777, -13259127, -3402461 }
  },
  {
    { 30860103, 12735208, -1888245, -4699734, -16974906, 2256940, -8166013, 12298312, -8550524, -10393462 },
    { -5719826, -11245325, -1910649, 15569035, 26642876, -7587760, -5789354, -15118654, -4976164, 12651793 },
    { -2848395, 9953421, 11531313, -5282879, 26895123, -12697089, -13118820, -16517902, 9768698, -2533218 }
  },
  {
    { -24719459, 1894651, -287698, -4704085, 15348719, -8156530, 32767513, 12765450, 4940095, 10678226 },
    { 18860224, 15980149, -18987240, -1562570, -26233012, -11071856, -7843882, 13944024, -24372348, 16582019 },
    { -15504260, 4970268, -29893044, 4175593, -20993212, -2199756, -11704054, 15444560, -11003761, 7989037 }
  },
  {
    { 31490452, 5568061, -2412803, 2182383, -32336847, 4531686, -32078269, 6200206, -19686113, -14800171 },
    { -17308668, -15879940, -31522777, -2831, -32887382, 16375549, 8680158, -16371713, 28550068, -6857132 },
    { -28126887, -5688091, 16837845, -1820458, -6850681, 12700016, -30039981, 4364038, 1155602, 5988841 }
  },
  {
    { 21890435, -13272907, -12624011, 12154349, -7831873, 15300496, 23148983, -4470481, 24618407, 8283181 },
    { -33136107, -10512751, 9975416, 6841041, -31559793, 16356536, 3070187, -7025928, 1466169, 10740210 },
    { -1509399, -15488185, -13503385, -10655916, 32799044, 909394, -13938903, -5779719, -32164649, -15327040 }
  },
  {
    { 3960823, -14267803, -28026090, -15918051, -19404858, 13146868, 15567327, 951507, -3260321, -573935 },
    { 24740841, 5052253, -30094131, 8961361, 25877428, 6165135, -24368180, 14397372, -7380369, -6144105 },
    { -28888365, 3510803, -28103278, -1158478, -11238128, -10631454, -15441463, -14453128, -1625486, -6494814 }
  }
},
{ /* 24/31 */
  {
    { 793299, -9230478, 8836302, -6235707, -27360908, -2369593, 33152843, -4885251, -9906200, -621852 },
    { 5666233, 525582, 20782575, -8038419, -24538499, 14657740, 16099374, 1468826, -6171428, -15186581 },
    { -4859255, -3779343, -2917758, -6748019, 7778750, 11688288, -30404353, -9871238, -1558923, -9863646 }
  },
  {
    { 10896332, -7719704, 824275, 472601, -19460308, 3009587, 25248958, 14783338, -30581476, -15757844 },
    { 10566929, 12612572, -31944212, 11118703, -12633376, 12362879, 21752402, 8822496, 24003793, 14264025 },
    { 27713862, -7355973, -11008240, 9227530, 27050101, 2504721, 23886875, -13117525, 13958495, -5732453 }
  },
  {
    { -23481610, 4867226, -27247128, 3900521, 29838369, -8212291, -31889399, -10041781, 7340521, -15410068 },
    { 4646514, -8011124, -22766023, -11532654, 23184553, 8566613, 31366726, -1381061, -15066784, -10375192 },
    { -17270517, 12723032, -16993061, 14878794, 21619651, -6197576, 27584817, 3093888, -8843694, 3849921 }
  },
  {
    { -9064912, 2103172, 25561640, -15125738, -5239824, 9582958, 32477045, -9017955, 5002294, -15550259 },
    { -12057553, -11177906, 21115585, -13365155, 8808712, -12030708, 16489530, 13378448, -25845716, 12741426 },
    { -5946367, 10645103, -30911586, 15390284, -3286982, -7118677, 24306472, 15852464, 28834118, -7646072 }
  },
  {
    { -17335748, -9107057, -24531279, 9434953, -8472084, -583362, -13090771, 455841, 20461858, 5491305 },
    { 13669248, -16095482, -12481974, -10203039, -14569770, -11893198, -24995986, 11293807, -28588204, -9421832 },
    { 28497928, 6272777, -33022994, 14470570, 8906179, -1225630, 18504674, -14165166, 29867745, -8795943 }
  },
  {
    { -16207023, 13517196, -27799630, -13697798, 24009064, -6373891, -6367600, -13175392, 22853429, -4012011 },
    { 24191378, 16712145, -13931797, 15217831, 14542237, 1646131, 18603514, -11037887, 12876623, -2112447 },
    { 17902668, 4518229, -411702, -2829247, 26878217, 5258055, -12860753, 608397, 16031844, 3723494 }
  },
  {
    { -28632773, 12763728, -20446446, 7577504, 33001348, -13017745, 17558842, -7872890, 23896954, -4314245 },
    { -20005381, -12011952, 31520464, 605201, 2543521, 5991821, -2945064, 7229064, -9919646, -8826859 },
    { 28816045, 298879, -28165016, -15920938, 19000928, -1665890, -12680833, -2949325, -18051778, -2082915 }
  },
  {
    { 16000882, -344896, 3493092, -11447198, -29504595, -13159789, 12577740, 16041268, -19715240, 7847707 },
    { 10151868, 10572098, 27312476, 7922682, 14825339, 4723128, -32855931, -6519018, -10020567, 3852848 },
    { -11430470, 15697596, -21121557, -4420647, 5386314, 15063598, 16514493, -15932110, 29330899, -15076224 }
  }
},
{ /* 25/31 */
  {
    { -25499735, -4378794, -15222908, -6901211, 16615731, 2051784, 3303702, 15490, -27548796, 12314391 },
    { 15683520, -6003043, 18109120, -9980648, 15337968, -5997823, -16717435, 15921866, 16103996, -3731215 },
    { -23169824, -10781249, 13588192, -1628807, -3798557, -1074929, -19273607, 5402699, -29815713, -9841101 }
  },
  {
    { 23190676, 2384583, -32714340, 3462154, -29903655, -1529132, -11266856, 8911517, -25205859, 2739713 },
    { 21374101, -3554250, -33524649, 9874411, 15377179, 11831242, -33529904, 6134907, 4931255, 11987849 },
    { -7732, -2978858, -16223486, 7277597, 105524, -322051, -31480539, 13861388, -30076310, 10117930 }
  },
  {
    { -29501170, -10744872, -26163768, 13051539, -25625564, 5089643, -6325503, 6704079, 12890019, 15728940 },
    { -21972360, -11771379, -951059, -4418840, 14704840, 2695116, 903376, -10428139, 12885167, 8311031 },
    { -17516482, 5352194, 10384213, -13811658, 7506451, 13453191, 26423267, 4384730, 1888765, -5435404 }
  },
  {
    { -25817338, -3107312, -13494599, -3182506, 30896459, -13921729, -32251644, -12707869, -19464434, -3340243 },
    { -23607977, -2665774, -526091, 4651136, 5765089, 4618330, 6092245, 14845197, 17151279, -9854116 },
    { -24830458, -12733720, -15165978, 10367250, -29530908, -265356, 22825805, -7087279, -16866484, 16176525 }
  },
  {
    { -23583256, 6564961, 20063689, 3798228, -4740178, 7359225, 2006182, -10363426, -28746253, -10197509 },
    { -10626600, -4486402, -13320562, -5125317, 3432136, -6393229, 23632037, -1940610, 32808310, 1099883 },
    { 15030977, 5768825, -27451236, -2887299, -6427378, -15361371, -15277896, -6809350, 2051441, -15225865 }
  },
  {
    { -3362323, -7239372, 7517890, 9824992, 23555850, 295369, 5148398, -14154188, -22686354, 16633660 },
    { 4577086, -16752288, 13249841, -15304328, 19958763, -14537274, 18559670, -10759549, 8402478, -9864273 },
    { -28406330, -1051581, -26790155, -907698, -17212414, -11030789, 9453451, -14980072, 17983010, 9967138 }
  },
  {
    { -25762494, 6524722, 26585488, 9969270, 24709298, 1220360, -1677990, 7806337, 17507396, 3651560 },
    { -10420457, -4118111, 14584639, 15971087, -15768321, 8861010, 26556809, -5574557, -18553322, -11357135 },
    { 2839101, 14284142, 4029895, 3472686, 14402957, 12689363, -26642121, 8459447, -5605463, -7621941 }
  },
  {
    { -4839289, -3535444, 9744961, 2871048, 25113978, 3187018, -25110813, -849066, 17258084, -7977739 },
    { 18164541, -10595176, -17154882, -1542417, 19237078, -9745295, 23357533, -15217008, 26908270, 12150756 },
    { -30264870, -7647865, 5112249, -7036672, -1499807, -6974257, 43168, -5537701, -32302074, 16215819 }
  }
},
{ /* 26/31 */
  {
    { -6898905, 9824394, -12304779, -4401089, -31397141, -6276835, 32574489, 12532905, -7503072, -8675347 },
    { -27343522, -16515468, -27151524, -10722951, 946346, 16291093, 254968, 7168080, 21676107, -1943028 },
    { 21260961, -8424752, -16831886, -11920822, -23677961, 3968121, -3651949, -6215466, -3556191, -7913075 }
  },
  {
    { 16544754, 13250366, -16804428, 15546242, -4583003, 12757258, -2462308, -8680336, -18907032, -9662799 },
    { -2415239, -15577728, 18312303, 4964443, -15272530, -12653564, 26820651, 16690659, 25459437, -4564609 },
    { -25144690, 11425020, 28423002, -11020557, -6144921, -15826224, 9142795, -2391602, -6432418, -1644817 }
  },
  {
    { -23104652, 6253476, 16964147, -3768872, -25113972, -12296437, -27457225, -16344658, 6335692, 7249989 },
    { -30333227, 13979675, 7503222, -12368314, -11956721, -4621693, -30272269, 2682242, 25993170, -12478523 },
    { 4364628, 5930691, 32304656, -10044554, -8054781, 15091131, 22857016, -10598955, 31820368, 15075278 }
  },
  {
    { 31879134, -8918693, 17258761, 90626, -8041836, -4917709, 24162788, -9650886, -17970238, 12833045 },
    { 19073683, 14851414, -24403169, -11860168, 7625278, 11091125, -19619190, 2074449, -9413939, 14905377 },
    { 24483667, -11935567, -2518866, -11547418, -1553130, 15355506, -25282080, 9253129, 27628530, -7555480 }
  },
  {
    { 17597607, 8340603, 19355617, 552187, 26198470, -3176583, 4593324, -9157582, -14110875, 15297016 },
    { 510886, 14337390, -31785257, 16638632, 6328095, 2713355, -20217417, -11864220, 8683221, 2921426 },
    { 18606791, 11874196, 27155355, -5281482, -24031742, 6265446, -25178240, -1278924, 4674690, 13890525 }
  },
  {
    { 13609624, 13069022, -27372361, -13055908, 24360586, 9592974, 14977157, 9835105, 4389687, 288396 },
    { 9922506, -519394, 13613107, 5883594, -18758345, -434263, -12304062, 8317628, 23388070, 16052080 },
    { 12720016, 11937594, -31970060, -5028689, 26900120, 8561328, -20155687, -11632979, -14754271, -10812892 }
  },
  {
    { 15961858, 14150409, 26716931, -665832, -22794328, 13603569, 11829573, 7467844, -28822128, 929275 },
    { 11038231, -11582396, -27310482, -7316562, -10498527, -16307831, -23479533, -9371869, -21393143, 2465074 },
    { 20017163, -4323226, 27915242, 1529148, 12396362, 15675764, 13817261, -9658066, 2463391, -4622140 }
  },
  {
    { -16358878, -12663911, -12065183, 4996454, -1256422, 1073572, 9583558, 12851107, 4003896, 12673717 },
    { -1731589, -15155870, -3262930, 16143082, 19294135, 13385325, 14741514, -9103726, 7903886, 2348101 },
    { 24536016, -16515207, 12715592, -3862155, 1511293, 10047386, -3842346, -7129159, -28377538, 10048127 }
  }
},
{ /* 27/31 */
  {
    { -12622226, -6204820, 30718825, 2591312, -10617028, 12192840, 18873298, -7297090, -32297756, 15221632 },
    { -26478122, -11103864, 11546244, -1852483, 9180880, 7656409, -21343950, 2095755, 29769758, 6593415 },
    { -31994208, -2907461, 4176912, 3264766, 12538965, -868111, 26312345, -6118678, 30958054, 8292160 }
  },
  {
    { 31429822, -13959116, 29173532, 15632448, 12174511, -2760094, 32808831, 3977186, 26143136, -3148876 },
    { 22648901, 1402143, -22799984, 13746059, 7936347, 365344, -8668633, -1674433, -3758243, -2304625 },
    { -15491917, 8012313, -2514730, -12702462, -23965846, -10254029, -1612713, -1535569, -16664475, 8194478 }
  },
  {
    { 27338066, -7507420, -7414224, 10140405, -19026427, -6589889, 27277191, 8855376, 28572286, 3005164 },
    { 26287124, 4821776, 25476601, -4145903, -3764513, -15788984, -18008582, 1182479, -26094821, -13079595 },
    { -7171154, 3178080, 23970071, 6201893, -17195577, -4489192, -21876275, -13982627, 32208683, -1198248 }
  },
  {
    { -16657702, 2817643, -10286362, 14811298, 6024667, 13349505, -27315504, -10497842, -27672585, -11539858 },
    { 15941029, -9405932, -21367050, 8062055, 31876073, -238629, -15278393, -1444429, 15397331, -4130193 },
    { 8934485, -13485467, -23286397, -13423241, -32446090, 14047986, 31170398, -1441021, -27505566, 15087184 }
  },
  {
    { -18357243, -2156491, 24524913, -16677868, 15520427, -6360776, -15502406, 11461896, 16788528, -5868942 },
    { -1947386, 16013773, 21750665, 3714552, -17401782, -16055433, -3770287, -10323320, 31322514, -11615635 },
    { 21426655, -5650218, -13648287, -5347537, -28812189, -4920970, -18275391, -14621414, 13040862, -12112948 }
  },
  {
    { 11293895, 12478086, -27136401, 15083750, -29307421, 14748872, 14555558, -13417103, 1613711, 4896935 },
    { -25894883, 15323294, -8489791, -8057900, 25967126, -13425460, 2825960, -4897045, -23971776, -11267415 },
    { -15924766, -5229880, -17443532, 6410664, 3622847, 10243618, 20615400, 12405433, -23753030, -8436416 }
  },
  {
    { -7091295, 12556208, -20191352, 9025187, -17072479, 4333801, 4378436, 2432030, 23097949, -566018 },
    { 4565804, -16025654, 20084412, -7842817, 1724999, 189254, 24767264, 10103221, -18512313, 2424778 },
    { 366633, -11976806, 8173090, -6890119, 30788634, 5745705, -7168678, 1344109, -3642553, 12412659 }
  },
  {
    { -24001791, 7690286, 14929416, -168257, -32210835, -13412986, 24162697, -15326504, -3141501, 11179385 },
    { 18289522, -14724954, 8056945, 16430056, -21729724, 7842514, -6001441, -1486897, -18684645, -11443503 },
    { 476239, 6601091, -6152790, -9723375, 17503545, -4863900, 27672959, 13403813, 11052904, 5219329 }
  }
},
{ /* 28/31 */
  {
    { 20678546, -8375738, -32671898, 8849123, -5009758, 14574752, 31186971, -3973730, 9014762, -8579056 },
    { -13644050, -10350239, -15962508, 5075808, -1514661, -11534600, -33102500, 9160280, 8473550, -3256838 },
    { 24900749, 14435722, 17209120, -15292541, -22592275, 9878983, -7689309, -16335821, -24568481, 11788948 }
  },
  {
    { -3118155, -11395194, -13802089, 14797441, 9652448, -6845904, -20037437, 10410733, -24568470, -1458691 },
    { -15659161, 16736706, -22467150, 10215878, -9097177, 7563911, 11871841, -12505194, -18513325, 8464118 },
    { -23400612, 8348507, -14585951, -861714, -3950205, -6373419, 14325289, 8628612, 33313881, -8370517 }
  },
  {
    { -20186973, -4967935, 22367356, 5271547, -1097117, -4788838, -24805667, -10236854, -8940735, -5818269 },
    { -6948785, -1795212, -32625683, -16021179, 32635414, -7374245, 15989197, -12838188, 28358192, -4253904 },
    { -23561781, -2799059, -32351682, -1661963, -9147719, 10429267, -16637684, 4072016, -5351664, 5596589 }
  },
  {
    { -28236598, -3390048, 12312896, 6213178, 3117142, 16078565, 29266239, 2557221, 1768301, 15373193 },
    { -7243358, -3246960, -4593467, -7553353, -127927, -912245, -1090902, -4504991, -24660491, 3442910 },
    { -30210571, 5124043, 14181784, 8197961, 18964734, -11939093, 22597931, 7176455, -18585478, 13365930 }
  },
  {
    { -7877390, -1499958, 8324673, 4690079, 6261860, 890446, 24538107, -8570186, -9689599, -3031667 },
    { 25008904, -10771599, -4305031, -9638010, 16265036, 15721635, 683793, -11823784, 15723479, -15163481 },
    { -9660625, 12374379, -27006999, -7026148, -7724114, -12314514, 11879682, 5400171, 519526, -1235876 }
  },
  {
    { 22258397, -16332233, -7869817, 14613016, -22520255, -2950923, -20353881, 7315967, 16648397, 7605640 },
    { -8081308, -8464597, -8223311, 9719710, 19259459, -15348212, 23994942, -5281555, -9468848, 4763278 },
    { -21699244, 9220969, -15730624, 1084137, -25476107, -2852390, 31088447, -7764523, -11356529, 728112 }
  },
  {
    { 26047220, -11751471, -6900323, -16521798, 24092068, 9158119, -4273545, -12555558, -29365436, -5498272 },
    { 17510331, -322857, 5854289, 8403524, 17133918, -3112612, -28111007, 12327945, 10750447, 10014012 },
    { -10312768, 3936952, 9156313, -8897683, 16498692, -994647, -27481051, -666732, 3424691, 7540221 }
  },
  {
    { 30322361, -6964110, 11361005, -4143317, 7433304, 4989748, -7071422, -16317219, -9244265, 15258046 },
    { 13054562, -2779497, 19155474, 469045, -12482797, 4566042, 5631406, 2711395, 1062915, -5136345 },
    { -19240248, -11254599, -29509029, -7499965, -5835763, 13005411, -6066489, 12194497, 32960380, 1459310 }
  }
},
{ /* 29/31 */
  {
    { 19852034, 7027924, 23669353, 10020366, 8586503, -6657907, 394197, -6101885, 18638003, -11174937 },
    { 31395534, 15098109, 26581030, 8030562, -16527914, -5007134, 9012486, -7584354, -6643087, -5442636 },
    { -9192165, -2347377, -1997099, 4529534, 25766844, 607986, -13222, 9677543, -32294889, -6456008 }
  },
  {
    { -2444496, -149937, 29348902, 8186665, 1873760, 12489863, -30934579, -7839692, -7852844, -8138429 },
    { -15236356, -15433509, 7766470, 746860, 26346930, -10221762, -27333451, 10754588, -9431476, 5203576 },
    { 31834314, 14135496, -770007, 5159118, 20917671, -16768096, -7467973, -7337524, 31809243, 7347066 }
  },
  {
    { -9606723, -11874240, 20414459, 13033986, 13716524, -11691881, 19797970, -12211255, 15192876, -2087490 },
    { -12663563, -2181719, 1168162, -3804809, 26747877, -14138091, 10609330, 12694420, 33473243, -13382104 },
    { 33184999, 11180355, 15832085, -11385430, -1633671, 225884, 15089336, -11023903, -6135662, 14480053 }
  },
  {
    { 31308717, -5619998, 31030840, -1897099, 15674547, -6582883, 5496208, 13685227, 27595050, 8737275 },
    { -20318852, -15150239, 10933843, -16178022, 8335352, -7546022, -31008351, -12610604, 26498114, 66511 },
    { 22644454, -8761729, -16671776, 4884562, -3105614, -13559366, 30540766, -4286747, -13327787, -7515095 }
  },
  {
    { -28017847, 9834845, 18617207, -2681312, -3401956, -13307506, 8205540, 13585437, -17127465, 15115439 },
    { 23711543, -672915, 31206561, -8362711, 6164647, -9709987, -33535882, -1426096, 8236921, 16492939 },
    { -23910559, -13515526, -26299483, -4503841, 25005590, -7687270, 19574902, 10071562, 6708380, -6222424 }
  },
  {
    { 2101391, -4930054, 19702731, 2367575, -15427167, 1047675, 5301017, 9328700, 29955601, -11678310 },
    { 3096359, 9271816, -21620864, -15521844, -14847996, -7592937, -25892142, -12635595, -9917575, 6216608 },
    { -32615849, 338663, -25195611, 2510422, -29213566, -13820213, 24822830, -6146567, -26767480, 7525079 }
  },
  {
    { -23066649, -13985623, 16133487, -7896178, -3389565, 778788, -910336, -2782495, -19386633, 11994101 },
    { 21691500, -13624626, -641331, -14367021, 3285881, -3483596, -25064666, 9718258, -7477437, 13381418 },
    { 18445390, -4202236, 14979846, 11622458, -1727110, -3582980, 23111648, -6375247, 28535282, 15779576 }
  },
  {
    { 30098053, 3089662, -9234387, 16662135, -21306940, 11308411, -14068454, 12021730, 9955285, -16303356 },
    { 9734894, -14576830, -7473633, -9138735, 2060392, 11313496, -18426029, 9924399, 20194861, 13380996 },
    { -26378102, -7965207, -22167821, 15789297, -18055342, -6168792, -1984914, 15707771, 26342023, 10146099 }
  }
},
{ /* 30/31 */
  {
    { -26016874, -219943, 21339191, -41388, 19745256, -2878700, -29637280, 2227040, 21612326, -545728 },
    { -13077387, 1184228, 23562814, -5970442, -20351244, -6348714, 25764461, 12243797, -20856566, 11649658 },
    { -10031494, 11262626, 27384172, 2271902, 26947504, -15997771, 39944, 6114064, 33514190, 2333242 }
  },
  {
    { -21433588, -12421821, 8119782, 7219913, -21830522, -9016134, -6679750, -12670638, 24350578, -13450001 },
    { -4116307, -11271533, -23886186, 4843615, -30088339, 690623, -31536088, -10406836, 8317860, 12352766 },
    { 18200138, -14475911, -33087759, -2696619, -23702521, -9102511, -23552096, -2287550, 20712163, 6719373 }
  },
  {
    { 26656208, 6075253, -7858556, 1886072, -28344043, 4262326, 11117530, -3763210, 26224235, -3297458 },
    { -17168938, -14854097, -3395676, -16369877, -19954045, 14050420, 21728352, 9493610, 18620611, -16428628 },
    { -13323321, 13325349, 11432106, 5964811, 18609221, 6062965, -5269471, -9725556, -30701573, -16479657 }
  },
  {
    { -23860538, -11233159, 26961357, 1640861, -32413112, -16737940, 12248509, -5240639, 13735342, 1934062 },
    { 25089769, 6742589, 17081145, -13406266, 21909293, -16067981, -15136294, -3765346, -21277997, 5473616 },
    { 31883677, -7961101, 1083432, -11572403, 22828471, 13290673, -7125085, 12469656, 29111212, -5451014 }
  },
  {
    { 24244947, -15050407, -26262976, 2791540, -14997599, 16666678, 24367466, 6388839, -10295587, 452383 },
    { -25640782, -3417841, 5217916, 16224624, 19987036, -4082269, -24236251, -5915248, 15766062, 8407814 },
    { -20406999, 13990231, 15495425, 16395525, 5377168, 15166495, -8917023, -4388953, -8067909, 2276718 }
  },
  {
    { 30157918, 12924066, -17712050, 9245753, 19895028, 3368142, -23827587, 5096219, 22740376, -7303417 },
    { 2041139, -14256350, 7783687, 13876377, -25946985, -13352459, 24051124, 13742383, -15637599, 13295222 },
    { 33338237, -8505733, 12532113, 7977527, 9106186, -1715251, -17720195, -4612972, -4451357, -14669444 }
  },
  {
    { -20045281, 5454097, -14346548, 6447146, 28862071, 1883651, -2469266, -4141880, 7770569, 9620597 },
    { 23208068, 7979712, 33071466, 8149229, 1758231, -10834995, 30945528, -1694323, -33502340, -14767970 },
    { 1439958, -16270480, -1079989, -793782, 4625402, 10647766, -5043801, 1220118, 30494170, -11440799 }
  },
  {
    { -5037580, -13028295, -2970559, -3061767, 15640974, -6701666, -26739026, 926050, -1684339, -13333647 },
    { 13908495, -3549272, 30919928, -6273825, -21521863, 7989039, 9021034, 9078865, 3353509, 4033511 },
    { -29663431, -15113610, 32259991, -344482, 24295849, -12912123, 23161163, 8839127, 27485041, 7356032 }
  }
},
{ /* 31/31 */
  {
    { 9661027, 705443, 11980065, -5370154, -1628543, 14661173, -6346142, 2625015, 28431036, -16771834 },
    { -23839233, -8311415, -25945511, 7480958, -17681669, -8354183, -22545972, 14150565, 15970762, 4099461 },
    { 29262576, 16756590, 26350592, -8793563, 8529671, -11208050, 13617293, -9937143, 11465739, 8317062 }
  },
  {
    { -25493081, -6962928, 32500200, -9419051, -23038724, -2302222, 14898637, 3848455, 20969334, -5157516 },
    { -20384450, -14347713, -18336405, 13884722, -33039454, 2842114, -21610826, -3649888, 11177095, 14989547 },
    { -24496721, -11716016, 16959896, 2278463, 12066309, 10137771, 13515641, 2581286, -28487508, 9930240 }
  },
  {
    { -17751622, -2097826, 16544300, -13009300, -15914807, -14949081, 18345767, -13403753, 16291481, -5314038 },
    { -33229194, 2553288, 32678213, 9875984, 8534129, 6889387, -9676774, 6957617, 4368891, 9788741 },
    { 16660756, 7281060, -10830758, 12911820, 20108584, -8101676, -21722536, -8613148, 16250552, -11111103 }
  },
  {
    { -19765507, 2390526, -16551031, 14161980, 1905286, 6414907, 4689584, 10604807, -30190403, 4782747 },
    { -1354539, 14736941, -7367442, -13292886, 7710542, -14155590, -9981571, 4383045, 22546403, 437323 },
    { 31665577, -12180464, -16186830, 1491339, -18368625, 3294682, 27343084, 2786261, -30633590, -14097016 }
  },
  {
    { -14467279, -683715, -33374107, 7448552, 19294360, 14334329, -19690631, 2355319, -19284671, -6114373 },
    { 15121312, -15796162, 6377020, -6031361, -10798111, -12957845, 18952177, 15496498, -29380133, 11754228 },
    { -2637277, -13483075, 8488727, -14303896, 12728761, -1622493, 7141596, 11724556, 22761615, -10134141 }
  },
  {
    { 16918416, 11729663, -18083579, 3022987, -31015732, -13339659, -28741185, -12227393, 32851222, 11717399 },
    { 11166634, 7338049, -6722523, 4531520, -29468672, -7302055, 31474879, 3483633, -1193175, -4030831 },
    { -185635, 9921305, 31456609, -13536438, -12013818, 13348923, 33142652, 6546660, -19985279, -3948376 }
  },
  {
    { -32460596, 11266712, -11197107, -7899103, 31703694, 3855903, -8537131, -12833048, -30772034, -15486313 },
    { -18006477, 12709068, 3991746, -6479188, -21491523, -10550425, -31135347, -16049879, 10928917, 3011958 },
    { -6957757, -15594337, 31696059, 334240, 29576716, 14796075, -30831056, -12805180, 18008031, 10258577 }
  },
  {
    { -22448644, 15655569, 7018479, -4410003, -30314266, -1201591, -1853465, 1367120, 25127874, 6671743 },
    { 29701166, -14373934, -10878120, 9279288, -17568, 13127210, 21382910, 11042292, 25838796, 4642684 },
    { -20430234, 14955537, -24126347, 8124619, -5369288, -5990470, 30468147, -13900640, 18423289, 4177476 }
  }
}
#endif
    };
    bs_r10_ge25519_cmov8(t, base[pos], b);
}
#endif

static void
bs_r10_ge25519_sub(bs_r10_ge25519_p1p1 *r, const bs_r10_ge25519_p3 *p, const bs_r10_ge25519_cached *q)
{
    bs_r10_fe25519 t0;

    bs_r10_fe25519_add(r->bs_r10_X, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_sub(r->bs_r10_Y, p->bs_r10_Y, p->bs_r10_X);
    bs_r10_fe25519_mul(r->bs_r10_Z, r->bs_r10_X, q->YminusX);
    bs_r10_fe25519_mul(r->bs_r10_Y, r->bs_r10_Y, q->YplusX);
    bs_r10_fe25519_mul(r->bs_r10_T, q->T2d, p->bs_r10_T);
    bs_r10_fe25519_mul(r->bs_r10_X, p->bs_r10_Z, q->bs_r10_Z);
    bs_r10_fe25519_add(t0, r->bs_r10_X, r->bs_r10_X);
    bs_r10_fe25519_sub(r->bs_r10_X, r->bs_r10_Z, r->bs_r10_Y);
    bs_r10_fe25519_add(r->bs_r10_Y, r->bs_r10_Z, r->bs_r10_Y);
    bs_r10_fe25519_sub(r->bs_r10_Z, t0, r->bs_r10_T);
    bs_r10_fe25519_add(r->bs_r10_T, t0, r->bs_r10_T);
}

static void
bs_r10_ge25519_tobytes(unsigned char *s, const bs_r10_ge25519_p2 *h)
{
    bs_r10_fe25519 recip;
    bs_r10_fe25519 x;
    bs_r10_fe25519 y;

    bs_r10_fe25519_invert(recip, h->bs_r10_Z);
    bs_r10_fe25519_mul(x, h->bs_r10_X, recip);
    bs_r10_fe25519_mul(y, h->bs_r10_Y, recip);
    bs_r10_fe25519_tobytes(s, y);
    s[31] ^= bs_r10_fe25519_isnegative(x) << 7;
}

static void
bs_r10_ge25519_double_scalarmult_vartime(bs_r10_ge25519_p2 *r, const unsigned char *a,
                                  const bs_r10_ge25519_p3 *bs_r10_A, const unsigned char *b)
{
    static const bs_r10_ge25519_precomp Bi[8] = {
#ifdef BS_REF10_WIDE
{
  { 1288382639258501, 245678601348599, 269427782077623, 1462984067271730, 137412439391563 },
  { 62697248952638, 204681361388450, 631292143396476, 338455783676468, 1213667448819585 },
  { 301289933810280, 1259582250014073, 1422107436869536, 796239922652654, 1953934009299142 }
},
{
  { 1601611775252272, 1720807796594148, 1132070835939856, 1260455018889551, 2147779492816911 },
  { 316559037616741, 2177824224946892, 1459442586438991, 1461528397712656, 751590696113597 },
  { 1850748884277385, 1200145853858453, 1068094770532492, 672251375690438, 1586055907191707 }
},
{
  { 769950342298419, 132954430919746, 844085933195555, 974092374476333, 726076285546016 },
  { 425251763115706, 608463272472562, 442562545713235, 837766094556764, 374555092627893 },
  { 1086255230780037, 274979815921559, 1960002765731872, 929474102396301, 1190409889297339 }
},
{
  { 665000864555967, 2065379846933859, 370231110385876, 350988370788628, 1233371373142985 },
  { 2019367628972465, 676711900706637, 110710997811333, 1108646842542025, 517791959672113 },
  { 965130719900578, 247011430587952, 526356006571389, 91986625355052, 2157223321444601 }
},
{
  { 1802695059465007, 1664899123557221, 593559490740857, 2160434469266659, 927570450755031 },
  { 1725674970513508, 1933645953859181, 1542344539275782, 1767788773573747, 1297447965928905 },
  { 1381809363726107, 1430341051343062, 2061843536018959, 1551778050872521, 2036394857967624 }
},
{
  { 1970894096313054, 528066325833207, 1619374932191227, 2207306624415883, 1169170329061080 },
  { 2070390218572616, 1458919061857835, 624171843017421, 1055332792707765, 433987520732508 },
  { 893653801273833, 1168026499324677, 1242553501121234, 1306366254304474, 1086752658510815 }
},
{
  { 213454002618221, 939771523987438, 1159882208056014, 317388369627517, 621213314200687 },
  { 1971678598905747, 338026507889165, 762398079972271, 655096486107477, 42299032696322 },
  { 177130678690680, 1754759263300204, 1864311296286618, 1180675631479880, 1292726903152791 }
},
{
  { 1913163449625248, 460779200291993, 2193883288642314, 1008900146920800, 1721983679009502 },
  { 1070401523076875, 1272492007800961, 1910153608563310, 2075579521696771, 1191169788841221 },
  { 692896803108118, 500174642072499, 2068223309439677, 1162190621851337, 1426986007309901 }
}
#else
{
  { 25967493, -14356035, 29566456, 3660896, -12694345, 4014787, 27544626, -11754271, -6079156, 2047605 },
  { -12545711, 934262, -2722910, 3049990, -727428, 9406986, 12720692, 5043384, 19500929, -15469378 },
  { -8738181, 4489570, 9688441, -14785194, 10184609, -12363380, 29287919, 11864899, -24514362, -4438546 }
},
{
  { 15636291, -9688557, 24204773, -7912398, 616977, -16685262, 27787600, -14772189, 28944400, -1550024 },
  { 16568933, 4717097, -11556148, -1102322, 15682896, -11807043, 16354577, -11775962, 7689662, 11199574 },
  { 30464156, -5976125, -11779434, -15670865, 23220365, 15915852, 7512774, 10017326, -17749093, -9920357 }
},
{
  { 10861363, 11473154, 27284546, 1981175, -30064349, 12577861, 32867885, 14515107, -15438304, 10819380 },
  { 4708026, 6336745, 20377586, 9066809, -11272109, 6594696, -25653668, 12483688, -12668491, 5581306 },
  { 19563160, 16186464, -29386857, 4097519, 10237984, -4348115, 28542350, 13850243, -23678021, -15815942 }
},
{
  { 5153746, 9909285, 1723747, -2777874, 30523605, 5516873, 19480852, 5230134, -23952439, -15175766 },
  { -30269007, -3463509, 7665486, 10083793, 28475525, 1649722, 20654025, 16520125, 30598449, 7715701 },
  { 28881845, 14381568, 9657904, 3680757, -20181635, 7843316, -31400660, 1370708, 29794553, -1409300 }
},
{
  { -22518993, -6692182, 14201702, -8745502, -23510406, 8844726, 18474211, -1361450, -13062696, 13821877 },
  { -6455177, -7839871, 3374702, -4740862, -27098617, -10571707, 31655028, -7212327, 18853322, -14220951 },
  { 4566830, -12963868, -28974889, -12240689, -7602672, -2830569, -8514358, -10431137, 2207753, -3209784 }
},
{
  { -25154831, -4185821, 29681144, 7868801, -6854661, -9423865, -12437364, -663000, -31111463, -16132436 },
  { 25576264, -2703214, 7349804, -11814844, 16472782, 9300885, 3844789, 15725684, 171356, 6466918 },
  { 23103977, 13316479, 9739013, -16149481, 817875, -15038942, 8965339, -14088058, -30714912, 16193877 }
},
{
  { -33521811, 3180713, -2394130, 14003687, -16903474, -16270840, 17238398, 4729455, -18074513, 9256800 },
  { -25182317, -4174131, 32336398, 5036987, -21236817, 11360617, 22616405, 9761698, -19827198, 630305 },
  { -13720693, 2639453, -24237460, -7406481, 9494427, -5774029, -6554551, -15960994, -2449256, -14291300 }
},
{
  { -3151181, -5046075, 9282714, 6866145, -31907062, -863023, -18940575, 15033784, 25105118, -7894876 },
  { -24326370, 15950226, -31801215, -14592823, -11662737, -5090925, 1573892, -2625887, 2198790, -15804619 },
  { -3099351, 10324967, -2241613, 7453183, -5446979, -2735503, -13812022, -16236442, -32461234, -12290683 }
}
#endif
    };
    signed char    aslide[256];
    signed char    bslide[256];
    bs_r10_ge25519_cached Ai[8]; /* bs_r10_A,3A,5A,7A,9A,11A,13A,15A */
    bs_r10_ge25519_p1p1   t;
    bs_r10_ge25519_p3     u;
    bs_r10_ge25519_p3     A2;
    int            i;

    bs_r10_slide_vartime(aslide, a);
    bs_r10_slide_vartime(bslide, b);

    bs_r10_ge25519_p3_to_cached(&Ai[0], bs_r10_A);

    bs_r10_ge25519_p3_dbl(&t, bs_r10_A);
    bs_r10_ge25519_p1p1_to_p3(&A2, &t);

    bs_r10_ge25519_add(&t, &A2, &Ai[0]);
    bs_r10_ge25519_p1p1_to_p3(&u, &t);
    bs_r10_ge25519_p3_to_cached(&Ai[1], &u);

    bs_r10_ge25519_add(&t, &A2, &Ai[1]);
    bs_r10_ge25519_p1p1_to_p3(&u, &t);
    bs_r10_ge25519_p3_to_cached(&Ai[2], &u);

    bs_r10_ge25519_add(&t, &A2, &Ai[2]);
    bs_r10_ge25519_p1p1_to_p3(&u, &t);
    bs_r10_ge25519_p3_to_cached(&Ai[3], &u);

    bs_r10_ge25519_add(&t, &A2, &Ai[3]);
    bs_r10_ge25519_p1p1_to_p3(&u, &t);
    bs_r10_ge25519_p3_to_cached(&Ai[4], &u);

    bs_r10_ge25519_add(&t, &A2, &Ai[4]);
    bs_r10_ge25519_p1p1_to_p3(&u, &t);
    bs_r10_ge25519_p3_to_cached(&Ai[5], &u);

    bs_r10_ge25519_add(&t, &A2, &Ai[5]);
    bs_r10_ge25519_p1p1_to_p3(&u, &t);
    bs_r10_ge25519_p3_to_cached(&Ai[6], &u);

    bs_r10_ge25519_add(&t, &A2, &Ai[6]);
    bs_r10_ge25519_p1p1_to_p3(&u, &t);
    bs_r10_ge25519_p3_to_cached(&Ai[7], &u);

    bs_r10_ge25519_p2_0(r);

    for (i = 255; i >= 0; --i) {
        if (aslide[i] || bslide[i]) {
            break;
        }
    }

    for (; i >= 0; --i) {
        bs_r10_ge25519_p2_dbl(&t, r);

        if (aslide[i] > 0) {
            bs_r10_ge25519_p1p1_to_p3(&u, &t);
            bs_r10_ge25519_add(&t, &u, &Ai[aslide[i] / 2]);
        } else if (aslide[i] < 0) {
            bs_r10_ge25519_p1p1_to_p3(&u, &t);
            bs_r10_ge25519_sub(&t, &u, &Ai[(-aslide[i]) / 2]);
        }

        if (bslide[i] > 0) {
            bs_r10_ge25519_p1p1_to_p3(&u, &t);
            bs_r10_ge25519_madd(&t, &u, &Bi[bslide[i] / 2]);
        } else if (bslide[i] < 0) {
            bs_r10_ge25519_p1p1_to_p3(&u, &t);
            bs_r10_ge25519_msub(&t, &u, &Bi[(-bslide[i]) / 2]);
        }

        bs_r10_ge25519_p1p1_to_p2(r, &t);
    }
}

#ifndef BISCUIT_REF10_COMPACT
static void
bs_r10_ge25519_scalarmult_base(bs_r10_ge25519_p3 *h, const unsigned char *a)
{
    signed char     e[64];
    signed char     carry;
    bs_r10_ge25519_p1p1    r;
    bs_r10_ge25519_p2      s;
    bs_r10_ge25519_precomp t;
    int             i;

    for (i = 0; i < 32; ++i) {
        e[2 * i + 0] = (a[i] >> 0) & 15;
        e[2 * i + 1] = (a[i] >> 4) & 15;
    }
    /* each e[i] is between 0 and 15 */
    /* e[63] is between 0 and 7 */

    carry = 0;
    for (i = 0; i < 63; ++i) {
        e[i] += carry;
        carry = e[i] + 8;
        carry >>= 4;
        e[i] -= carry * ((signed char) 1 << 4);
    }
    e[63] += carry;
    /* each e[i] is between -8 and 8 */

    bs_r10_ge25519_p3_0(h);

    for (i = 1; i < 64; i += 2) {
        bs_r10_ge25519_cmov8_base(&t, i / 2, e[i]);
        bs_r10_ge25519_madd(&r, h, &t);
        bs_r10_ge25519_p1p1_to_p3(h, &r);
    }

    bs_r10_ge25519_p3_dbl(&r, h);
    bs_r10_ge25519_p1p1_to_p2(&s, &r);
    bs_r10_ge25519_p2_dbl(&r, &s);
    bs_r10_ge25519_p1p1_to_p2(&s, &r);
    bs_r10_ge25519_p2_dbl(&r, &s);
    bs_r10_ge25519_p1p1_to_p2(&s, &r);
    bs_r10_ge25519_p2_dbl(&r, &s);
    bs_r10_ge25519_p1p1_to_p3(h, &r);

    for (i = 0; i < 64; i += 2) {
        bs_r10_ge25519_cmov8_base(&t, i / 2, e[i]);
        bs_r10_ge25519_madd(&r, h, &t);
        bs_r10_ge25519_p1p1_to_p3(h, &r);
    }
}
#endif

static int
bs_r10_ge25519_is_canonical(const unsigned char *s)
{
    unsigned char c;
    unsigned char bs_r10_byte;
    unsigned int  i;

    c = (s[31] & 0x7f) ^ 0x7f;
    for (i = 30; i > 0; i--) {
        c |= s[i] ^ 0xff;
    }
    c = (((unsigned int) c) - 1U) >> 8;
    bs_r10_byte = (0xed - 1U - (unsigned int) s[0]) >> 8;

    return 1 - (c & bs_r10_byte & 1);
}

static int
bs_r10_ge25519_has_small_order(const unsigned char s[32])
{
    static const unsigned char blacklist[][32] = {
        /* 0 (order 4) */
        { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        /* 1 (order 1) */
        { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        /* 2707385501144840649318225287225658788936804267575313519463743609750303402022
           (order 8) */
        { 0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4,
          0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6,
          0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05 },
        /* 55188659117513257062467267217118295137698188065244968500265048394206261417927
           (order 8) */
        { 0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
          0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
          0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a },
        /* p-1 (order 2) */
        { 0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
          0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
          0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
        /* p (=0, order 4) */
        { 0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
          0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
          0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
        /* p+1 (=1, order 1) */
        { 0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
          0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
          0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f }
    };
    unsigned char c[7] = { 0 };
    unsigned int  k;
    size_t        i, j;

    (void) sizeof(char[7 == sizeof blacklist / sizeof blacklist[0] ? 1 : -1]);
    for (j = 0; j < 31; j++) {
        for (i = 0; i < sizeof blacklist / sizeof blacklist[0]; i++) {
            c[i] |= s[j] ^ blacklist[i][j];
        }
    }
    for (i = 0; i < sizeof blacklist / sizeof blacklist[0]; i++) {
        c[i] |= (s[j] & 0x7f) ^ blacklist[i][j];
    }
    k = 0;
    for (i = 0; i < sizeof blacklist / sizeof blacklist[0]; i++) {
        k |= (c[i] - 1);
    }
    return (int) ((k >> 8) & 1);
}

static void
bs_r10_sc25519_reduce(unsigned char s[64])
{
    int64_t s0  = 2097151 & bs_r10_load_3(s);
    int64_t s1  = 2097151 & (bs_r10_load_4(s + 2) >> 5);
    int64_t s2  = 2097151 & (bs_r10_load_3(s + 5) >> 2);
    int64_t s3  = 2097151 & (bs_r10_load_4(s + 7) >> 7);
    int64_t s4  = 2097151 & (bs_r10_load_4(s + 10) >> 4);
    int64_t s5  = 2097151 & (bs_r10_load_3(s + 13) >> 1);
    int64_t s6  = 2097151 & (bs_r10_load_4(s + 15) >> 6);
    int64_t s7  = 2097151 & (bs_r10_load_3(s + 18) >> 3);
    int64_t s8  = 2097151 & bs_r10_load_3(s + 21);
    int64_t s9  = 2097151 & (bs_r10_load_4(s + 23) >> 5);
    int64_t s10 = 2097151 & (bs_r10_load_3(s + 26) >> 2);
    int64_t s11 = 2097151 & (bs_r10_load_4(s + 28) >> 7);
    int64_t s12 = 2097151 & (bs_r10_load_4(s + 31) >> 4);
    int64_t s13 = 2097151 & (bs_r10_load_3(s + 34) >> 1);
    int64_t s14 = 2097151 & (bs_r10_load_4(s + 36) >> 6);
    int64_t s15 = 2097151 & (bs_r10_load_3(s + 39) >> 3);
    int64_t s16 = 2097151 & bs_r10_load_3(s + 42);
    int64_t s17 = 2097151 & (bs_r10_load_4(s + 44) >> 5);
    int64_t s18 = 2097151 & (bs_r10_load_3(s + 47) >> 2);
    int64_t s19 = 2097151 & (bs_r10_load_4(s + 49) >> 7);
    int64_t s20 = 2097151 & (bs_r10_load_4(s + 52) >> 4);
    int64_t s21 = 2097151 & (bs_r10_load_3(s + 55) >> 1);
    int64_t s22 = 2097151 & (bs_r10_load_4(s + 57) >> 6);
    int64_t s23 = (bs_r10_load_4(s + 60) >> 3);

    int64_t carry0;
    int64_t carry1;
    int64_t carry2;
    int64_t carry3;
    int64_t carry4;
    int64_t carry5;
    int64_t carry6;
    int64_t carry7;
    int64_t carry8;
    int64_t carry9;
    int64_t carry10;
    int64_t carry11;
    int64_t carry12;
    int64_t carry13;
    int64_t carry14;
    int64_t carry15;
    int64_t carry16;

    s11 += s23 * 666643;
    s12 += s23 * 470296;
    s13 += s23 * 654183;
    s14 -= s23 * 997805;
    s15 += s23 * 136657;
    s16 -= s23 * 683901;

    s10 += s22 * 666643;
    s11 += s22 * 470296;
    s12 += s22 * 654183;
    s13 -= s22 * 997805;
    s14 += s22 * 136657;
    s15 -= s22 * 683901;

    s9 += s21 * 666643;
    s10 += s21 * 470296;
    s11 += s21 * 654183;
    s12 -= s21 * 997805;
    s13 += s21 * 136657;
    s14 -= s21 * 683901;

    s8 += s20 * 666643;
    s9 += s20 * 470296;
    s10 += s20 * 654183;
    s11 -= s20 * 997805;
    s12 += s20 * 136657;
    s13 -= s20 * 683901;

    s7 += s19 * 666643;
    s8 += s19 * 470296;
    s9 += s19 * 654183;
    s10 -= s19 * 997805;
    s11 += s19 * 136657;
    s12 -= s19 * 683901;

    s6 += s18 * 666643;
    s7 += s18 * 470296;
    s8 += s18 * 654183;
    s9 -= s18 * 997805;
    s10 += s18 * 136657;
    s11 -= s18 * 683901;

    carry6 = (s6 + (int64_t) (1L << 20)) >> 21;
    s7 += carry6;
    s6 -= carry6 * ((uint64_t) 1L << 21);
    carry8 = (s8 + (int64_t) (1L << 20)) >> 21;
    s9 += carry8;
    s8 -= carry8 * ((uint64_t) 1L << 21);
    carry10 = (s10 + (int64_t) (1L << 20)) >> 21;
    s11 += carry10;
    s10 -= carry10 * ((uint64_t) 1L << 21);
    carry12 = (s12 + (int64_t) (1L << 20)) >> 21;
    s13 += carry12;
    s12 -= carry12 * ((uint64_t) 1L << 21);
    carry14 = (s14 + (int64_t) (1L << 20)) >> 21;
    s15 += carry14;
    s14 -= carry14 * ((uint64_t) 1L << 21);
    carry16 = (s16 + (int64_t) (1L << 20)) >> 21;
    s17 += carry16;
    s16 -= carry16 * ((uint64_t) 1L << 21);

    carry7 = (s7 + (int64_t) (1L << 20)) >> 21;
    s8 += carry7;
    s7 -= carry7 * ((uint64_t) 1L << 21);
    carry9 = (s9 + (int64_t) (1L << 20)) >> 21;
    s10 += carry9;
    s9 -= carry9 * ((uint64_t) 1L << 21);
    carry11 = (s11 + (int64_t) (1L << 20)) >> 21;
    s12 += carry11;
    s11 -= carry11 * ((uint64_t) 1L << 21);
    carry13 = (s13 + (int64_t) (1L << 20)) >> 21;
    s14 += carry13;
    s13 -= carry13 * ((uint64_t) 1L << 21);
    carry15 = (s15 + (int64_t) (1L << 20)) >> 21;
    s16 += carry15;
    s15 -= carry15 * ((uint64_t) 1L << 21);

    s5 += s17 * 666643;
    s6 += s17 * 470296;
    s7 += s17 * 654183;
    s8 -= s17 * 997805;
    s9 += s17 * 136657;
    s10 -= s17 * 683901;

    s4 += s16 * 666643;
    s5 += s16 * 470296;
    s6 += s16 * 654183;
    s7 -= s16 * 997805;
    s8 += s16 * 136657;
    s9 -= s16 * 683901;

    s3 += s15 * 666643;
    s4 += s15 * 470296;
    s5 += s15 * 654183;
    s6 -= s15 * 997805;
    s7 += s15 * 136657;
    s8 -= s15 * 683901;

    s2 += s14 * 666643;
    s3 += s14 * 470296;
    s4 += s14 * 654183;
    s5 -= s14 * 997805;
    s6 += s14 * 136657;
    s7 -= s14 * 683901;

    s1 += s13 * 666643;
    s2 += s13 * 470296;
    s3 += s13 * 654183;
    s4 -= s13 * 997805;
    s5 += s13 * 136657;
    s6 -= s13 * 683901;

    s0 += s12 * 666643;
    s1 += s12 * 470296;
    s2 += s12 * 654183;
    s3 -= s12 * 997805;
    s4 += s12 * 136657;
    s5 -= s12 * 683901;
    s12 = 0;

    carry0 = (s0 + (int64_t) (1L << 20)) >> 21;
    s1 += carry0;
    s0 -= carry0 * ((uint64_t) 1L << 21);
    carry2 = (s2 + (int64_t) (1L << 20)) >> 21;
    s3 += carry2;
    s2 -= carry2 * ((uint64_t) 1L << 21);
    carry4 = (s4 + (int64_t) (1L << 20)) >> 21;
    s5 += carry4;
    s4 -= carry4 * ((uint64_t) 1L << 21);
    carry6 = (s6 + (int64_t) (1L << 20)) >> 21;
    s7 += carry6;
    s6 -= carry6 * ((uint64_t) 1L << 21);
    carry8 = (s8 + (int64_t) (1L << 20)) >> 21;
    s9 += carry8;
    s8 -= carry8 * ((uint64_t) 1L << 21);
    carry10 = (s10 + (int64_t) (1L << 20)) >> 21;
    s11 += carry10;
    s10 -= carry10 * ((uint64_t) 1L << 21);

    carry1 = (s1 + (int64_t) (1L << 20)) >> 21;
    s2 += carry1;
    s1 -= carry1 * ((uint64_t) 1L << 21);
    carry3 = (s3 + (int64_t) (1L << 20)) >> 21;
    s4 += carry3;
    s3 -= carry3 * ((uint64_t) 1L << 21);
    carry5 = (s5 + (int64_t) (1L << 20)) >> 21;
    s6 += carry5;
    s5 -= carry5 * ((uint64_t) 1L << 21);
    carry7 = (s7 + (int64_t) (1L << 20)) >> 21;
    s8 += carry7;
    s7 -= carry7 * ((uint64_t) 1L << 21);
    carry9 = (s9 + (int64_t) (1L << 20)) >> 21;
    s10 += carry9;
    s9 -= carry9 * ((uint64_t) 1L << 21);
    carry11 = (s11 + (int64_t) (1L << 20)) >> 21;
    s12 += carry11;
    s11 -= carry11 * ((uint64_t) 1L << 21);

    s0 += s12 * 666643;
    s1 += s12 * 470296;
    s2 += s12 * 654183;
    s3 -= s12 * 997805;
    s4 += s12 * 136657;
    s5 -= s12 * 683901;
    s12 = 0;

    carry0 = s0 >> 21;
    s1 += carry0;
    s0 -= carry0 * ((uint64_t) 1L << 21);
    carry1 = s1 >> 21;
    s2 += carry1;
    s1 -= carry1 * ((uint64_t) 1L << 21);
    carry2 = s2 >> 21;
    s3 += carry2;
    s2 -= carry2 * ((uint64_t) 1L << 21);
    carry3 = s3 >> 21;
    s4 += carry3;
    s3 -= carry3 * ((uint64_t) 1L << 21);
    carry4 = s4 >> 21;
    s5 += carry4;
    s4 -= carry4 * ((uint64_t) 1L << 21);
    carry5 = s5 >> 21;
    s6 += carry5;
    s5 -= carry5 * ((uint64_t) 1L << 21);
    carry6 = s6 >> 21;
    s7 += carry6;
    s6 -= carry6 * ((uint64_t) 1L << 21);
    carry7 = s7 >> 21;
    s8 += carry7;
    s7 -= carry7 * ((uint64_t) 1L << 21);
    carry8 = s8 >> 21;
    s9 += carry8;
    s8 -= carry8 * ((uint64_t) 1L << 21);
    carry9 = s9 >> 21;
    s10 += carry9;
    s9 -= carry9 * ((uint64_t) 1L << 21);
    carry10 = s10 >> 21;
    s11 += carry10;
    s10 -= carry10 * ((uint64_t) 1L << 21);
    carry11 = s11 >> 21;
    s12 += carry11;
    s11 -= carry11 * ((uint64_t) 1L << 21);

    s0 += s12 * 666643;
    s1 += s12 * 470296;
    s2 += s12 * 654183;
    s3 -= s12 * 997805;
    s4 += s12 * 136657;
    s5 -= s12 * 683901;

    carry0 = s0 >> 21;
    s1 += carry0;
    s0 -= carry0 * ((uint64_t) 1L << 21);
    carry1 = s1 >> 21;
    s2 += carry1;
    s1 -= carry1 * ((uint64_t) 1L << 21);
    carry2 = s2 >> 21;
    s3 += carry2;
    s2 -= carry2 * ((uint64_t) 1L << 21);
    carry3 = s3 >> 21;
    s4 += carry3;
    s3 -= carry3 * ((uint64_t) 1L << 21);
    carry4 = s4 >> 21;
    s5 += carry4;
    s4 -= carry4 * ((uint64_t) 1L << 21);
    carry5 = s5 >> 21;
    s6 += carry5;
    s5 -= carry5 * ((uint64_t) 1L << 21);
    carry6 = s6 >> 21;
    s7 += carry6;
    s6 -= carry6 * ((uint64_t) 1L << 21);
    carry7 = s7 >> 21;
    s8 += carry7;
    s7 -= carry7 * ((uint64_t) 1L << 21);
    carry8 = s8 >> 21;
    s9 += carry8;
    s8 -= carry8 * ((uint64_t) 1L << 21);
    carry9 = s9 >> 21;
    s10 += carry9;
    s9 -= carry9 * ((uint64_t) 1L << 21);
    carry10 = s10 >> 21;
    s11 += carry10;
    s10 -= carry10 * ((uint64_t) 1L << 21);

    s[0]  = s0 >> 0;
    s[1]  = s0 >> 8;
    s[2]  = (s0 >> 16) | (s1 * ((uint64_t) 1 << 5));
    s[3]  = s1 >> 3;
    s[4]  = s1 >> 11;
    s[5]  = (s1 >> 19) | (s2 * ((uint64_t) 1 << 2));
    s[6]  = s2 >> 6;
    s[7]  = (s2 >> 14) | (s3 * ((uint64_t) 1 << 7));
    s[8]  = s3 >> 1;
    s[9]  = s3 >> 9;
    s[10] = (s3 >> 17) | (s4 * ((uint64_t) 1 << 4));
    s[11] = s4 >> 4;
    s[12] = s4 >> 12;
    s[13] = (s4 >> 20) | (s5 * ((uint64_t) 1 << 1));
    s[14] = s5 >> 7;
    s[15] = (s5 >> 15) | (s6 * ((uint64_t) 1 << 6));
    s[16] = s6 >> 2;
    s[17] = s6 >> 10;
    s[18] = (s6 >> 18) | (s7 * ((uint64_t) 1 << 3));
    s[19] = s7 >> 5;
    s[20] = s7 >> 13;
    s[21] = s8 >> 0;
    s[22] = s8 >> 8;
    s[23] = (s8 >> 16) | (s9 * ((uint64_t) 1 << 5));
    s[24] = s9 >> 3;
    s[25] = s9 >> 11;
    s[26] = (s9 >> 19) | (s10 * ((uint64_t) 1 << 2));
    s[27] = s10 >> 6;
    s[28] = (s10 >> 14) | (s11 * ((uint64_t) 1 << 7));
    s[29] = s11 >> 1;
    s[30] = s11 >> 9;
    s[31] = s11 >> 17;
}

static int
bs_r10_sc25519_is_canonical(const unsigned char s[32])
{
    /* 2^252+27742317777372353535851937790883648493 */
    static const unsigned char bs_r10_L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
        0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    unsigned char c = 0;
    unsigned char n = 1;
    unsigned int  i = 32;

    do {
        i--;
        c |= ((s[i] - bs_r10_L[i]) >> 8) & n;
        n &= ((s[i] ^ bs_r10_L[i]) - 1) >> 8;
    } while (i != 0);

    return (c != 0);
}

static int
bs_r10_sodium_is_zero(const unsigned char *n, const size_t nlen)
{
    size_t                 i;
    volatile unsigned char bs_r10_byte = 0U;

    for (i = 0U; i < nlen; i++) {
        bs_r10_byte |= n[i];
    }
    /* cppcheck-suppress shiftNegativeLHS */
    return 1 & ((bs_r10_byte - 1) >> 8);
}

static inline int
bs_r10_fe25519_isnegative(const bs_r10_fe25519 f)
{
    unsigned char s[32];

    bs_r10_fe25519_tobytes(s, f);

    return s[0] & 1;
}

static inline int
bs_r10_fe25519_iszero(const bs_r10_fe25519 f)
{
    unsigned char s[32];

    bs_r10_fe25519_tobytes(s, f);

    return bs_r10_sodium_is_zero(s, 32);
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
/* NOLINTEND */
/* clang-format on */
#endif /* BISCUIT_REF10 */

/* ===========================================================================
 * 46_verify.inc
 * ======================================================================== */

#ifdef BS_BUNDLED_CRYPTO

/* Stream ordinary Ed25519 over R, the public key and all message fragments.
 * The SHA-512 state and all curve temporaries have fixed size. No message
 * copy, heap allocation or Ed25519ph substitution is needed. */

static void bs_crypto_clear(void *ptr, size_t len) {
  volatile unsigned char *bytes = (volatile unsigned char *)ptr;
  size_t i;
  for (i = 0U; i < len; ++i) {
    bytes[i] = 0U;
  }
}

#define BS_SHA512_BLOCK 128U
#define BS_SHA512_DIGEST 64U

typedef struct bs_sha512 {
  uint8_t state[BS_SHA512_DIGEST];
  uint8_t buf[BS_SHA512_BLOCK];
  size_t buflen;
  uint64_t total; /* message length in bytes */
} bs_sha512;

static void bs_sha512_init(bs_sha512 *h) {
  size_t i;
  for (i = 0; i < BS_SHA512_DIGEST; i++) {
    h->state[i] = bs_na_iv[i];
  }
  h->buflen = 0U;
  h->total = 0U;
}

static void bs_sha512_update(bs_sha512 *h, bs_span in) {
  size_t off = 0;
  bs_span chunk;

  h->total += (uint64_t)in.n;

  /* Top up a partial block first, so the fast path below can hand whole
   * blocks straight to the compression function without copying. */
  if (h->buflen != 0U) {
    size_t want = BS_SHA512_BLOCK - h->buflen;
    size_t take = (in.n < want) ? in.n : want;
    if (!bs_span_slice(in, 0U, take, &chunk)) {
      return;
    }
    if (take != 0U) {
      memcpy(&h->buf[h->buflen], chunk.p, take);
    }
    h->buflen += take;
    off = take;
    if (h->buflen < BS_SHA512_BLOCK) {
      return;
    }
    (void)bs_na_crypto_hashblocks(h->state, h->buf, BS_SHA512_BLOCK);
    h->buflen = 0U;
  }

  {
    size_t rest = in.n - off;
    size_t whole = rest & ~(size_t)(BS_SHA512_BLOCK - 1U);
    if (whole != 0U) {
      if (!bs_span_slice(in, off, whole, &chunk)) {
        return;
      }
      (void)bs_na_crypto_hashblocks(h->state, chunk.p, whole);
      off += whole;
      rest -= whole;
    }
    if (rest != 0U) {
      if (!bs_span_slice(in, off, rest, &chunk)) {
        return;
      }
      memcpy(h->buf, chunk.p, rest);
      h->buflen = rest;
    }
  }
}

/* The padding is upstream's, transcribed: the tail, a 0x80 byte, zeroes, and
 * the bit length in the last sixteen bytes -- one extra block when the tail
 * leaves no room for the length. */
static void bs_sha512_final(bs_sha512 *h, uint8_t out[BS_SHA512_DIGEST]) {
  uint8_t x[2U * BS_SHA512_BLOCK];
  uint64_t bits = h->total;
  size_t n = h->buflen;
  size_t i;

  memset(x, 0, sizeof x);
  memcpy(x, h->buf, n);
  x[n] = 0x80U;
  n = (n < 112U) ? BS_SHA512_BLOCK : (2U * BS_SHA512_BLOCK);
  x[n - 9U] = (uint8_t)(bits >> 61U);
  bs_na_ts64(&x[n - 8U], bits << 3U);
  (void)bs_na_crypto_hashblocks(h->state, x, n);

  bs_crypto_clear(x, sizeof x);
  for (i = 0; i < BS_SHA512_DIGEST; i++) {
    out[i] = h->state[i];
  }
}

#ifndef BISCUIT_REF10
/* Is the signature's S half a canonically reduced scalar, that is S < L?
 *
 * It has to be checked, and this cost the project a real defect. L*B is the
 * identity, so S and S + k*L give the same point and both satisfy the
 * verification equation: without this check a signature is malleable, and
 * anyone holding a token can produce a different byte string that still
 * verifies.
 *
 * That is not merely untidy here. The specification defines a block's
 * revocation identifier as its signature, "as it uniquely identifies the
 * block" -- so a malleable signature is a malleable revocation identifier,
 * and a deny-list keyed on it can be stepped around by the holder of the very
 * token it names. The reference implementation checks this (ed25519-dalek's
 * verify_strict); the vendored NaCl code predates the requirement and does
 * not.
 *
 * Constant-time, in the shape libsodium uses: walking down from the most
 * significant byte, `n` stays set while every byte so far has matched, and
 * `c` latches as soon as a byte of S falls below the corresponding byte of L.
 */
static int bs_scalar_is_canonical(bs_span s) {
  unsigned int c = 0;
  unsigned int n = 1;
  size_t i = 32U;

  if (s.n != 32U) {
    return 0;
  }
  do {
    unsigned int a;
    unsigned int b;
    i--;
    a = (unsigned int)s.p[i];
    b = (unsigned int)bs_na_L[i];
    c |= ((a - b) >> 8U) & n & 1U;
    n &= (((a ^ b) - 1U) >> 8U) & 1U;
  } while (i != 0U);

  return c != 0U;
}

/* Does this point have order dividing 8?
 *
 * A small-order public key makes one signature verify every message, which
 * turns "this block was signed by that third party" into a statement with no
 * content. The reference rejects these too, via verify_strict.
 *
 * Checked by tripling the point rather than by comparing against a table of
 * known small-order encodings: three doublings cost almost nothing next to
 * the scalar multiplication already happening, and a table is a transcription
 * that can be got wrong silently. */
/* Before C23 a pointer to an array cannot implicitly acquire const on
 * its element type. This helper reads q and doubles a local copy. */
static int bs_point_is_small_order(bs_na_gf *q) {
  bs_na_gf p[4];
  uint8_t enc[32];
  size_t i;
  size_t j;
  unsigned int diff;

  for (i = 0; i < 4U; i++) {
    for (j = 0; j < 16U; j++) {
      p[i][j] = q[i][j];
    }
  }
  bs_na_add(p, p); /* 2Q */
  bs_na_add(p, p); /* 4Q */
  bs_na_add(p, p); /* 8Q */
  bs_na_pack(enc, p);

  /* The identity encodes as 1. */
  diff = (unsigned int)enc[0] ^ 1U;
  for (i = 1U; i < 32U; i++) {
    diff |= (unsigned int)enc[i];
  }
  return diff == 0U;
}

#endif

/* RFC 8032 section 5.1.7. Only public signature verification uses
 * variable-time group operations. The two paths share hashing and the
 * comparison against the encoded R. */
static bs_status bs_ed25519_verify_parts(bs_span pubkey, bs_span sig,
                                         const bs_span *parts,
                                         size_t part_count) {
#ifdef BISCUIT_REF10
  bs_r10_ge25519_p3 a;
  bs_r10_ge25519_p2 point;
#else
  bs_na_gf p[4];
  bs_na_gf q[4];
#endif
  uint8_t h[BS_SHA512_DIGEST];
  uint8_t t[32];
  bs_sha512 sha;
  bs_span r;
  bs_span s;

  size_t i;
  uint64_t total = 64U;
  if (!pubkey.p || !sig.p || pubkey.n != 32U || sig.n != 64U ||
      part_count > BS_MAX_SIG_PARTS || (part_count != 0U && !parts) ||
      !bs_span_slice(sig, 0U, 32U, &r) || !bs_span_slice(sig, 32U, 32U, &s)) {
    return BS_ERR_SIGNATURE;
  }
  for (i = 0U; i < part_count; ++i) {
    if ((parts[i].n != 0U && !parts[i].p) || parts[i].n > UINT64_MAX - total) {
      return BS_ERR_SIGNATURE;
    }
    total += parts[i].n;
  }
#ifdef BISCUIT_REF10
  /* The strict checks follow libsodium 1.0.22's detached verifier.
   * In particular, require a canonical public key and reject small-order R. */
  if (!bs_r10_sc25519_is_canonical(s.p) ||
      bs_r10_ge25519_has_small_order(r.p) ||
      !bs_r10_ge25519_is_canonical(pubkey.p) ||
      bs_r10_ge25519_has_small_order(pubkey.p) ||
      bs_r10_ge25519_frombytes_negate_vartime(&a, pubkey.p) != 0) {
    return BS_ERR_SIGNATURE;
  }
#else
  if (!bs_scalar_is_canonical(s) || bs_na_unpackneg(q, pubkey.p) != 0 ||
      bs_point_is_small_order(q)) {
    return BS_ERR_SIGNATURE;
  }
#endif

  bs_sha512_init(&sha);
  bs_sha512_update(&sha, r);
  bs_sha512_update(&sha, pubkey);
  for (i = 0U; i < part_count; ++i) {
    bs_sha512_update(&sha, parts[i]);
  }
  bs_sha512_final(&sha, h);
#ifdef BISCUIT_REF10
  bs_r10_sc25519_reduce(h);
  bs_r10_ge25519_double_scalarmult_vartime(&point, h, &a, s.p);
  bs_r10_ge25519_tobytes(t, &point);
#else
  bs_na_reduce(h);
  bs_na_scalarmult(p, q, h);
  bs_na_scalarbase(q, s.p);
  bs_na_add(p, q);
  bs_na_pack(t, p);
#endif
  return bs_na_crypto_verify_32(r.p, t) == 0 ? BS_OK : BS_ERR_SIGNATURE;
}

/* Derive a public key from a 32-byte seed, to check that the proof at the end
 * of an unsealed token really belongs to the last block's next key. */
static bs_status bs_ed25519_public_from_secret(bs_span seed, uint8_t out[32]) {
  uint8_t h[BS_SHA512_DIGEST];
#ifdef BS_REF10_FULL
  bs_r10_ge25519_p3 p;
#else
  bs_na_gf p[4];
#endif
  bs_sha512 s;

  if (!seed.p || seed.n != 32U || !out) {
    return BS_ERR_SIGNATURE;
  }
  bs_sha512_init(&s);
  bs_sha512_update(&s, seed);
  bs_sha512_final(&s, h);
  /* RFC 8032 section 5.1.5 clamping. */
  h[0] &= 248U;
  h[31] &= 127U;
  h[31] |= 64U;
#ifdef BS_REF10_FULL
  bs_r10_ge25519_scalarmult_base(&p, h);
  bs_r10_ge25519_p3_tobytes(out, &p);
#else
  bs_na_scalarbase(p, h);
  bs_na_pack(out, p);
#endif
  bs_crypto_clear(&s, sizeof s);
  bs_crypto_clear(h, sizeof h);
  bs_crypto_clear(&p, sizeof p);
  return BS_OK;
}

#endif /* BS_BUNDLED_CRYPTO */

/* ===========================================================================
 * 46_import.inc
 * ======================================================================== */

/* Generated by tools/import_ec.py. micro-ecc
13d27b5c093ff99246b87bad0b4e496afcd5fa41 and BearSSL 0.6. Copyright (c) 2014,
Kenneth MacKay All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:
 * Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.
 * Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
#ifdef BISCUIT_BUNDLED_ECDSA
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
static void bse_clear(void *p, size_t n) {
  volatile unsigned char *bytes = (volatile unsigned char *)p;
  while (n > 0U) {
    bytes[--n] = 0;
  }
}

struct bse_uECC_Curve_t;
typedef const struct bse_uECC_Curve_t *bse_uECC_Curve;
static bse_uECC_Curve bse_uECC_secp256r1(void);
static bse_uECC_Curve bse_uECC_secp384r1(void);
typedef int (*bse_uECC_RNG_Function)(uint8_t *dest, unsigned size);
static void bse_uECC_compress(const uint8_t *public_key, uint8_t *compressed,
                              bse_uECC_Curve curve);
static int bse_uECC_decompress(const uint8_t *compressed, uint8_t *public_key,
                               bse_uECC_Curve curve);
static int bse_uECC_compute_public_key(const uint8_t *private_key,
                                       uint8_t *public_key,
                                       bse_uECC_Curve curve);
static int bse_uECC_normalize_signature(uint8_t *signature,
                                        uint8_t *recovery_id,
                                        bse_uECC_Curve curve);
static int bse_uECC_verify(const uint8_t *public_key,
                           const uint8_t *message_hash, unsigned hash_size,
                           const uint8_t *signature, bse_uECC_Curve curve);
typedef int8_t bse_wordcount_t;
typedef int16_t bse_bitcount_t;
typedef int8_t bse_cmpresult_t;
typedef uint32_t bse_uECC_word_t;
typedef uint64_t bse_uECC_dword_t;
static volatile uint8_t bse_uECC_ct_barrier_zero_ = 0;
static bse_uECC_word_t bse_ct_is_nonzero_bit(bse_uECC_word_t v) {
  bse_uECC_word_t neg = (bse_uECC_word_t)((bse_uECC_word_t)0 - v);
  do {
    (neg) ^= ((neg) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  return (bse_uECC_word_t)((bse_uECC_word_t)(v | neg) >> (32 - 1));
}
static bse_uECC_word_t bse_ct_bit_mask(bse_uECC_word_t bit) {
  do {
    (bit) ^= ((bit) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  return (bse_uECC_word_t)((bse_uECC_word_t)0 - bit);
}
enum {
  bse_uECC_CURVE_ID_SECP160R1 = 0,
  bse_uECC_CURVE_ID_SECP192R1 = 1,
  bse_uECC_CURVE_ID_SECP224R1 = 2,
  bse_uECC_CURVE_ID_SECP256R1 = 3,
  bse_uECC_CURVE_ID_SECP256K1 = 4,
  bse_uECC_CURVE_ID_SECP384R1 = 5,
  bse_uECC_CURVE_ID_BRAINPOOL_P256R1 = 6,
  bse_uECC_CURVE_ID_BRAINPOOL_P384R1 = 7
};
struct bse_uECC_Curve_t {
  bse_wordcount_t num_words;
  bse_wordcount_t num_bytes;
  bse_bitcount_t num_n_bits;
  uint8_t curve_id;
  const bse_uECC_word_t *p;
  const bse_uECC_word_t *n;
  const bse_uECC_word_t *G;
  const bse_uECC_word_t *b;
  void (*mmod_fast)(bse_uECC_word_t *result, bse_uECC_word_t *product);
  const bse_uECC_word_t *n_inv;
};
static const bse_uECC_RNG_Function bse_g_rng_function = 0;
static void bse_uECC_vli_clear(bse_uECC_word_t *vli,
                               bse_wordcount_t num_words) {
  bse_uECC_word_t zero = 0;
  bse_wordcount_t i;
  do {
    (zero) ^= ((zero) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  for (i = 0; i < num_words; ++i) {
    vli[i] = zero;
  }
}
static bse_uECC_word_t bse_uECC_vli_isZero(const bse_uECC_word_t *vli,
                                           bse_wordcount_t num_words) {
  bse_uECC_word_t bits = 0;
  bse_wordcount_t i;
  for (i = 0; i < num_words; ++i) {
    bits |= vli[i];
  }
  bits = (bse_uECC_word_t)(bse_ct_is_nonzero_bit(bits) ^ 1u);
  do {
    (bits) ^= ((bits) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  return bits;
}
static bse_uECC_word_t bse_uECC_vli_testBit(const bse_uECC_word_t *vli,
                                            bse_bitcount_t bit) {
  return (bse_uECC_word_t)(vli[bit >> 5] &
                           ((bse_uECC_word_t)1 << (bit & 0x01F)));
}
static bse_wordcount_t bse_vli_numDigits(const bse_uECC_word_t *vli,
                                         const bse_wordcount_t max_words) {
  bse_wordcount_t i;
  for (i = (bse_wordcount_t)(max_words - 1); i >= 0 && vli[i] == 0; --i) {
  }
  return (bse_wordcount_t)(i + 1);
}
static bse_bitcount_t bse_uECC_vli_numBits(const bse_uECC_word_t *vli,
                                           const bse_wordcount_t max_words) {
  bse_uECC_word_t i;
  bse_uECC_word_t digit;
  bse_wordcount_t num_digits = bse_vli_numDigits(vli, max_words);
  if (num_digits == 0) {
    return 0;
  }
  digit = vli[num_digits - 1];
  for (i = 0; digit; ++i) {
    digit >>= 1;
  }
  return (bse_bitcount_t)(((num_digits - 1) << 5) + (int)i);
}
static void bse_uECC_vli_set(bse_uECC_word_t *dest, const bse_uECC_word_t *src,
                             bse_wordcount_t num_words) {
  bse_wordcount_t i;
  for (i = 0; i < num_words; ++i) {
    dest[i] = src[i];
  }
}
static bse_cmpresult_t bse_uECC_vli_cmp_unsafe(const bse_uECC_word_t *left,
                                               const bse_uECC_word_t *right,
                                               bse_wordcount_t num_words) {
  bse_wordcount_t i;
  for (i = (bse_wordcount_t)(num_words - 1); i >= 0; --i) {
    if (left[i] > right[i]) {
      return 1;
    } else if (left[i] < right[i]) {
      return -1;
    }
  }
  return 0;
}
static bse_uECC_word_t bse_uECC_vli_equal(const bse_uECC_word_t *left,
                                          const bse_uECC_word_t *right,
                                          bse_wordcount_t num_words) {
  bse_uECC_word_t diff = 0;
  bse_wordcount_t i;
  for (i = (bse_wordcount_t)(num_words - 1); i >= 0; --i) {
    diff |= (left[i] ^ right[i]);
  }
  diff = (bse_uECC_word_t)(bse_ct_is_nonzero_bit(diff) ^ 1u);
  do {
    (diff) ^= ((diff) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  return diff;
}
static bse_uECC_word_t bse_uECC_vli_sub(bse_uECC_word_t *result,
                                        const bse_uECC_word_t *left,
                                        const bse_uECC_word_t *right,
                                        bse_wordcount_t num_words);
static bse_cmpresult_t bse_uECC_vli_cmp(const bse_uECC_word_t *left,
                                        const bse_uECC_word_t *right,
                                        bse_wordcount_t num_words) {
  bse_uECC_word_t b = 0, diff = 0;
  bse_uECC_word_t neg, neq;
  bse_wordcount_t i;
  for (i = 0; i < num_words; ++i) {
    bse_uECC_word_t l = left[i];
    bse_uECC_word_t r = right[i];
    bse_uECC_word_t d1 = (bse_uECC_word_t)(l - r);
    bse_uECC_word_t d2 = (bse_uECC_word_t)(d1 - b);
    b = (bse_uECC_word_t)((bse_uECC_word_t)((l) < (r)) |
                          (bse_uECC_word_t)((d1) < (b)));
    diff |= d2;
  }
  neg = bse_ct_is_nonzero_bit(b);
  neq = bse_ct_is_nonzero_bit(diff);
  do {
    (neg) ^= ((neg) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  do {
    (neq) ^= ((neq) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  return (bse_cmpresult_t)((int)neq - (int)(neg << 1));
}
static void bse_uECC_vli_rshift1(bse_uECC_word_t *vli,
                                 bse_wordcount_t num_words) {
  bse_uECC_word_t *end = vli;
  bse_uECC_word_t carry = 0;
  vli += num_words;
  while (vli-- > end) {
    bse_uECC_word_t temp = *vli;
    *vli = (temp >> 1) | carry;
    carry = (bse_uECC_word_t)(temp << (32 - 1));
  }
}
static bse_uECC_word_t bse_uECC_vli_add(bse_uECC_word_t *result,
                                        const bse_uECC_word_t *left,
                                        const bse_uECC_word_t *right,
                                        bse_wordcount_t num_words) {
  bse_uECC_word_t carry = 0;
  bse_wordcount_t i;
  for (i = 0; i < num_words; ++i) {
    bse_uECC_word_t l = left[i];
    bse_uECC_word_t sum1 = (bse_uECC_word_t)(l + right[i]);
    bse_uECC_word_t sum2 = (bse_uECC_word_t)(sum1 + carry);
    carry = (bse_uECC_word_t)((bse_uECC_word_t)((sum1) < (l)) |
                              (bse_uECC_word_t)((sum2) < (sum1)));
    result[i] = sum2;
  }
  return carry;
}
static bse_uECC_word_t bse_uECC_vli_sub(bse_uECC_word_t *result,
                                        const bse_uECC_word_t *left,
                                        const bse_uECC_word_t *right,
                                        bse_wordcount_t num_words) {
  bse_uECC_word_t borrow = 0;
  bse_wordcount_t i;
  for (i = 0; i < num_words; ++i) {
    bse_uECC_word_t l = left[i];
    bse_uECC_word_t r = right[i];
    bse_uECC_word_t diff1 = (bse_uECC_word_t)(l - r);
    bse_uECC_word_t diff2 = (bse_uECC_word_t)(diff1 - borrow);
    borrow = (bse_uECC_word_t)((bse_uECC_word_t)((l) < (r)) |
                               (bse_uECC_word_t)((diff1) < (borrow)));
    result[i] = diff2;
  }
  return borrow;
}
static void bse_vli_cadd_masked(bse_uECC_word_t *result,
                                const bse_uECC_word_t *addend,
                                bse_uECC_word_t mask,
                                bse_wordcount_t num_words) {
  bse_uECC_word_t carry = 0;
  bse_wordcount_t i;
  do {
    (mask) ^= ((mask) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  for (i = 0; i < num_words; ++i) {
    bse_uECC_word_t r = result[i];
    bse_uECC_word_t b = (bse_uECC_word_t)(addend[i] & mask);
    bse_uECC_word_t s1 = (bse_uECC_word_t)(r + b);
    bse_uECC_word_t s2 = (bse_uECC_word_t)(s1 + carry);
    carry = (bse_uECC_word_t)((bse_uECC_word_t)((s1) < (r)) |
                              (bse_uECC_word_t)((s2) < (s1)));
    result[i] = s2;
  }
}
static void bse_muladd(bse_uECC_word_t a, bse_uECC_word_t b,
                       bse_uECC_word_t *r0, bse_uECC_word_t *r1,
                       bse_uECC_word_t *r2) {
  bse_uECC_dword_t p =
      ((bse_uECC_dword_t)((bse_uECC_dword_t)(a) * (bse_uECC_dword_t)(b)));
  bse_uECC_word_t p0 = (bse_uECC_word_t)p;
  bse_uECC_word_t p1 = (bse_uECC_word_t)(p >> 32);
  bse_uECC_word_t lo = (bse_uECC_word_t)(*r0 + p0);
  bse_uECC_word_t c0 = (bse_uECC_word_t)((lo) < (p0));
  bse_uECC_word_t hi1 = (bse_uECC_word_t)(*r1 + p1);
  bse_uECC_word_t c1 = (bse_uECC_word_t)((hi1) < (p1));
  bse_uECC_word_t hi = (bse_uECC_word_t)(hi1 + c0);
  bse_uECC_word_t c2 = (bse_uECC_word_t)((hi) < (hi1));
  *r2 = (bse_uECC_word_t)(*r2 + c1 + c2);
  *r1 = hi;
  *r0 = lo;
}
static void bse_vli_mult_schoolbook(bse_uECC_word_t *result,
                                    const bse_uECC_word_t *left,
                                    const bse_uECC_word_t *right,
                                    bse_wordcount_t num_words) {
  bse_uECC_word_t r0 = 0;
  bse_uECC_word_t r1 = 0;
  bse_uECC_word_t r2 = 0;
  bse_wordcount_t i, k;
  for (k = 0; k < num_words; ++k) {
    for (i = 0; i <= k; ++i) {
      bse_muladd(left[i], right[k - i], &r0, &r1, &r2);
    }
    result[k] = r0;
    r0 = r1;
    r1 = r2;
    r2 = 0;
  }
  for (k = num_words; k < num_words * 2 - 1; ++k) {
    for (i = (bse_wordcount_t)((k + 1) - num_words); i < num_words; ++i) {
      bse_muladd(left[i], right[k - i], &r0, &r1, &r2);
    }
    result[k] = r0;
    r0 = r1;
    r1 = r2;
    r2 = 0;
  }
  result[num_words * 2 - 1] = r0;
}
static void bse_vli_mult_192(bse_uECC_word_t *result,
                             const bse_uECC_word_t *left,
                             const bse_uECC_word_t *right) {
  bse_vli_mult_schoolbook(result, left, right, (24 / 4));
}
static void bse_vli_mult_karatsuba_384(bse_uECC_word_t *result,
                                       const bse_uECC_word_t *left,
                                       const bse_uECC_word_t *right);
static void bse_uECC_vli_mult(bse_uECC_word_t *result,
                              const bse_uECC_word_t *left,
                              const bse_uECC_word_t *right,
                              bse_wordcount_t num_words) {
  if (num_words == (48 / 4)) {
    bse_vli_mult_karatsuba_384(result, left, right);
    return;
  }
  bse_vli_mult_schoolbook(result, left, right, num_words);
}
static void bse_mul2add(bse_uECC_word_t a, bse_uECC_word_t b,
                        bse_uECC_word_t *r0, bse_uECC_word_t *r1,
                        bse_uECC_word_t *r2) {
  bse_uECC_dword_t p =
      ((bse_uECC_dword_t)((bse_uECC_dword_t)(a) * (bse_uECC_dword_t)(b)));
  bse_uECC_word_t p0 = (bse_uECC_word_t)p;
  bse_uECC_word_t p1 = (bse_uECC_word_t)(p >> 32);
  bse_uECC_word_t hi_carry = (bse_uECC_word_t)(p1 >> (32 - 1));
  bse_uECC_word_t lo, c0, hi1, c1, hi, c2;
  p1 = (bse_uECC_word_t)((p1 << 1) | (p0 >> (32 - 1)));
  p0 = (bse_uECC_word_t)(p0 << 1);
  lo = (bse_uECC_word_t)(*r0 + p0);
  c0 = (bse_uECC_word_t)((lo) < (p0));
  hi1 = (bse_uECC_word_t)(*r1 + p1);
  c1 = (bse_uECC_word_t)((hi1) < (p1));
  hi = (bse_uECC_word_t)(hi1 + c0);
  c2 = (bse_uECC_word_t)((hi) < (hi1));
  *r2 = (bse_uECC_word_t)(*r2 + hi_carry + c1 + c2);
  *r1 = hi;
  *r0 = lo;
}
static void bse_vli_square_schoolbook(bse_uECC_word_t *result,
                                      const bse_uECC_word_t *left,
                                      bse_wordcount_t num_words) {
  bse_uECC_word_t r0 = 0;
  bse_uECC_word_t r1 = 0;
  bse_uECC_word_t r2 = 0;
  bse_wordcount_t i, k;
  for (k = 0; k < num_words * 2 - 1; ++k) {
    bse_wordcount_t min =
        (bse_wordcount_t)(k < num_words ? 0 : (k + 1) - num_words);
    for (i = min; i <= k && i <= k - i; ++i) {
      if (i < k - i) {
        bse_mul2add(left[i], left[k - i], &r0, &r1, &r2);
      } else {
        bse_muladd(left[i], left[k - i], &r0, &r1, &r2);
      }
    }
    result[k] = r0;
    r0 = r1;
    r1 = r2;
    r2 = 0;
  }
  result[num_words * 2 - 1] = r0;
}
static void bse_vli_square_192(bse_uECC_word_t *result,
                               const bse_uECC_word_t *left) {
  bse_vli_square_schoolbook(result, left, (24 / 4));
}
static void bse_vli_square_karatsuba_384(bse_uECC_word_t *result,
                                         const bse_uECC_word_t *left);
static void bse_uECC_vli_square(bse_uECC_word_t *result,
                                const bse_uECC_word_t *left,
                                bse_wordcount_t num_words) {
  if (num_words == (48 / 4)) {
    bse_vli_square_karatsuba_384(result, left);
    return;
  }
  bse_vli_square_schoolbook(result, left, num_words);
}
static bse_uECC_word_t bse_vli_abs_diff_half384(bse_uECC_word_t *dst,
                                                const bse_uECC_word_t *a,
                                                const bse_uECC_word_t *b,
                                                bse_uECC_word_t *alt) {
  bse_uECC_word_t borrow = bse_uECC_vli_sub(dst, a, b, (24 / 4));
  bse_uECC_word_t mask = bse_ct_bit_mask(borrow);
  bse_wordcount_t i;
  bse_uECC_vli_sub(alt, b, a, (24 / 4));
  for (i = 0; i < (24 / 4); ++i) {
    dst[i] = (alt[i] & mask) | (dst[i] & (bse_uECC_word_t)~mask);
  }
  return borrow;
}
static void bse_vli_prop_carry_half384(bse_uECC_word_t *dst,
                                       bse_uECC_word_t carry) {
  bse_wordcount_t i;
  for (i = 0; i < (24 / 4); ++i) {
    bse_uECC_word_t s = (bse_uECC_word_t)(dst[i] + carry);
    carry = ((s) < (carry));
    dst[i] = s;
  }
}
static void bse_vli_mult_karatsuba_384(bse_uECC_word_t *result,
                                       const bse_uECC_word_t *left,
                                       const bse_uECC_word_t *right) {
  const bse_wordcount_t h = (24 / 4);
  const bse_wordcount_t n = (48 / 4);
  bse_uECC_word_t dA[(24 / 4)];
  bse_uECC_word_t dB[(24 / 4)];
  bse_uECC_word_t P1[(48 / 4)];
  bse_uECC_word_t M[(48 / 4)];
  bse_uECC_word_t M_alt[(48 / 4)];
  bse_uECC_word_t sA, sB, mask, c0, c_add, b_sub, m_hi, carry;
  bse_wordcount_t i;
  bse_vli_mult_192(result, left, right);
  bse_vli_mult_192(result + n, left + h, right + h);
  sA = bse_vli_abs_diff_half384(dA, left + h, left, M);
  sB = bse_vli_abs_diff_half384(dB, right + h, right, M);
  bse_vli_mult_192(P1, dA, dB);
  c0 = bse_uECC_vli_add(M, result, result + n, n);
  b_sub = bse_uECC_vli_sub(M_alt, M, P1, n);
  c_add = bse_uECC_vli_add(M, M, P1, n);
  mask = bse_ct_bit_mask((bse_uECC_word_t)(sA ^ sB));
  for (i = 0; i < n; ++i) {
    M[i] = (M[i] & mask) | (M_alt[i] & (bse_uECC_word_t)~mask);
  }
  m_hi = (bse_uECC_word_t)(((bse_uECC_word_t)(c0 + c_add) & mask) |
                           ((bse_uECC_word_t)(c0 - b_sub) &
                            (bse_uECC_word_t)~mask));
  carry =
      (bse_uECC_word_t)(m_hi + bse_uECC_vli_add(result + h, result + h, M, n));
  bse_vli_prop_carry_half384(result + 3 * h, carry);
}
static void bse_vli_square_karatsuba_384(bse_uECC_word_t *result,
                                         const bse_uECC_word_t *left) {
  const bse_wordcount_t h = (24 / 4);
  const bse_wordcount_t n = (48 / 4);
  bse_uECC_word_t dA[(24 / 4)];
  bse_uECC_word_t P1[(48 / 4)];
  bse_uECC_word_t M[(48 / 4)];
  bse_uECC_word_t c0, b_sub, carry;
  bse_vli_square_192(result, left);
  bse_vli_square_192(result + n, left + h);
  (void)bse_vli_abs_diff_half384(dA, left + h, left, M);
  bse_vli_square_192(P1, dA);
  c0 = bse_uECC_vli_add(M, result, result + n, n);
  b_sub = bse_uECC_vli_sub(M, M, P1, n);
  carry = (bse_uECC_word_t)((c0 - b_sub) +
                            bse_uECC_vli_add(result + h, result + h, M, n));
  bse_vli_prop_carry_half384(result + 3 * h, carry);
}
static void bse_uECC_vli_modAdd(bse_uECC_word_t *result,
                                const bse_uECC_word_t *left,
                                const bse_uECC_word_t *right,
                                const bse_uECC_word_t *mod,
                                bse_wordcount_t num_words) {
  bse_uECC_word_t carry, borrow, mask;
  carry = bse_uECC_vli_add(result, left, right, num_words);
  borrow = bse_uECC_vli_sub(result, result, mod, num_words);
  mask = bse_ct_bit_mask((bse_uECC_word_t)(borrow & (carry ^ 1u)));
  bse_vli_cadd_masked(result, mod, mask, num_words);
}
static void bse_uECC_vli_modSub(bse_uECC_word_t *result,
                                const bse_uECC_word_t *left,
                                const bse_uECC_word_t *right,
                                const bse_uECC_word_t *mod,
                                bse_wordcount_t num_words) {
  bse_uECC_word_t borrow;
  borrow = bse_uECC_vli_sub(result, left, right, num_words);
  bse_vli_cadd_masked(result, mod, bse_ct_bit_mask(borrow), num_words);
}
static void bse_vli_montRedc(bse_uECC_word_t *result,
                             const bse_uECC_word_t *T_lo, bse_uECC_word_t *X,
                             bse_uECC_word_t has_hi, const bse_uECC_word_t *mod,
                             const bse_uECC_word_t *mod_inv,
                             bse_wordcount_t num_words) {
  bse_uECC_word_t *X1 = X + num_words;
  bse_uECC_word_t mask;
  bse_wordcount_t i;
  ((void)0);
  if (has_hi) {
    bse_uECC_vli_set(result, X1, num_words);
    bse_uECC_vli_mult(X1, X, mod_inv, num_words);
    bse_uECC_vli_set(X, X1, num_words);
  } else {
    bse_uECC_vli_mult(X, T_lo, mod_inv, num_words);
    bse_uECC_vli_clear(result, num_words);
  }
  bse_uECC_vli_mult((X1), (X), (mod), (num_words));
  mask = bse_ct_bit_mask(
      bse_uECC_vli_sub(result, result, X1 + num_words, num_words));
  for (i = 0; i < num_words; ++i) {
    X[i] = mod[i] & mask;
  }
  bse_uECC_vli_add(result, result, X, num_words);
}
static void
bse_vli_montMult(bse_uECC_word_t *result, const bse_uECC_word_t *left,
                 const bse_uECC_word_t *right, const bse_uECC_word_t *mod,
                 const bse_uECC_word_t *mod_inv, bse_wordcount_t num_words) {
  bse_uECC_word_t X[((0 ? 4 : 3) * 12)];
  bse_uECC_vli_mult(X, left, right, num_words);
  bse_vli_montRedc(result, X, X, 1, mod, mod_inv, num_words);
}
static void bse_vli_montReduce(bse_uECC_word_t *result,
                               const bse_uECC_word_t *left,
                               const bse_uECC_word_t *mod,
                               const bse_uECC_word_t *mod_inv,
                               bse_wordcount_t num_words) {
  bse_uECC_word_t X[((0 ? 4 : 3) * 12)];
  bse_vli_montRedc(result, left, X, 0, mod, mod_inv, num_words);
}
static void bse_vli_field_mult(bse_uECC_word_t *result,
                               const bse_uECC_word_t *left,
                               const bse_uECC_word_t *right,
                               bse_uECC_Curve curve) {
  (void)curve;
  {
    bse_uECC_word_t product[2 * 12];
    bse_uECC_vli_mult(product, left, right, ((curve)->num_words));
    (curve)->mmod_fast((result), (product));
  }
}
static void bse_vli_field_square(bse_uECC_word_t *result,
                                 const bse_uECC_word_t *left,
                                 bse_uECC_Curve curve) {
  (void)curve;
  {
    bse_uECC_word_t product[2 * 12];
    bse_uECC_vli_square(product, left, ((curve)->num_words));
    (curve)->mmod_fast((result), (product));
  }
}
typedef struct {
  int32_t u, v, q, r;
} bse_s30_trans;
static void bse_vli_to_s30(int32_t *r, const bse_uECC_word_t *a,
                           bse_wordcount_t num_words, bse_wordcount_t len) {
  uint64_t acc = 0;
  int nbits = 0;
  int k = 0;
  const int nbytes = num_words * 4;
  bse_wordcount_t i;
  for (i = 0; i < len; ++i) {
    while (nbits < 30 && k < nbytes) {
      acc |= (uint64_t)((uint8_t)((a)[(k) / 4] >> (8 * ((k) % 4)))) << nbits;
      nbits += 8;
      ++k;
    }
    r[i] = (int32_t)acc & ((int32_t)0x3FFFFFFF);
    acc >>= 30;
    nbits = (nbits > 30) ? nbits - 30 : 0;
  }
}
static void bse_s30_to_vli(bse_uECC_word_t *result, const int32_t *r,
                           bse_wordcount_t num_words, bse_wordcount_t len) {
  uint64_t acc = 0;
  int nbits = 0;
  bse_wordcount_t i = 0;
  int k;
  const int nbytes = num_words * 4;
  bse_uECC_vli_clear(result, num_words);
  for (k = 0; k < nbytes; ++k) {
    if (nbits < 8 && i < len) {
      acc |= (uint64_t)(uint32_t)r[i++] << nbits;
      nbits += 30;
    }
    result[k / 4] |= (bse_uECC_word_t)(uint8_t)acc << (8 * (k % 4));
    acc >>= 8;
    nbits -= 8;
  }
}
static int32_t bse_s30_divsteps(int32_t zeta, uint32_t f, uint32_t g,
                                bse_s30_trans *t) {
  uint32_t u = 1, v = 0, q = 0, r = 1;
  uint32_t c1, c2, x, y, z;
  int i;
  for (i = 0; i < 30; ++i) {
    c1 = (uint32_t)(zeta >> 31);
    c2 = -(g & 1);
    do {
      (c1) ^= ((c1) & 0) - bse_uECC_ct_barrier_zero_;
    } while (0);
    do {
      (c2) ^= ((c2) & 0) - bse_uECC_ct_barrier_zero_;
    } while (0);
    x = (f ^ c1) - c1;
    y = (u ^ c1) - c1;
    z = (v ^ c1) - c1;
    g += x & c2;
    q += y & c2;
    r += z & c2;
    c1 &= c2;
    zeta = (zeta ^ (int32_t)c1) - 1;
    f += g & c1;
    u += q & c1;
    v += r & c1;
    g >>= 1;
    u <<= 1;
    v <<= 1;
  }
  t->u = (int32_t)u;
  t->v = (int32_t)v;
  t->q = (int32_t)q;
  t->r = (int32_t)r;
  return zeta;
}
static int bse_vt_ctz32(uint32_t x) {
  int n = 0;
  while (!(x & 1)) {
    x >>= 1;
    ++n;
  }
  return n;
}
static int32_t bse_s30_divsteps_var(int32_t eta, uint32_t f, uint32_t g,
                                    bse_s30_trans *t) {
  uint32_t u = 1, v = 0, q = 0, r = 1;
  uint32_t m, w, x;
  int i = 30, limit, zeros;
  for (;;) {
    zeros = bse_vt_ctz32(g | (0xFFFFFFFFu << i));
    g >>= zeros;
    u <<= zeros;
    v <<= zeros;
    eta -= zeros;
    i -= zeros;
    if (i == 0) {
      break;
    }
    if (eta < 0) {
      eta = -eta;
      x = f;
      f = g;
      g = (uint32_t)0 - x;
      x = u;
      u = q;
      q = (uint32_t)0 - x;
      x = v;
      v = r;
      r = (uint32_t)0 - x;
    }
    limit = ((int)eta + 1) > i ? i : ((int)eta + 1);
    m = (0xFFFFFFFFu >> (32 - limit)) & 63u;
    w = (f * g * (f * f - 2)) & m;
    g += f * w;
    q += u * w;
    r += v * w;
  }
  t->u = (int32_t)u;
  t->v = (int32_t)v;
  t->q = (int32_t)q;
  t->r = (int32_t)r;
  return eta;
}
static void bse_s30_update_de(int32_t *d, int32_t *e, const bse_s30_trans *t,
                              const int32_t *mod, uint32_t mod_inv30,
                              bse_wordcount_t len) {
  const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
  int32_t di, ei, md, me, sd, se;
  int64_t cd, ce;
  bse_wordcount_t i;
  sd = d[len - 1] >> 31;
  se = e[len - 1] >> 31;
  do {
    (sd) ^= ((sd) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  do {
    (se) ^= ((se) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  md = (u & sd) + (v & se);
  me = (q & sd) + (r & se);
  di = d[0];
  ei = e[0];
  cd = (int64_t)u * di + (int64_t)v * ei;
  ce = (int64_t)q * di + (int64_t)r * ei;
  md -= (int32_t)((mod_inv30 * (uint32_t)cd + (uint32_t)md) &
                  ((int32_t)0x3FFFFFFF));
  me -= (int32_t)((mod_inv30 * (uint32_t)ce + (uint32_t)me) &
                  ((int32_t)0x3FFFFFFF));
  cd += (int64_t)mod[0] * md;
  ce += (int64_t)mod[0] * me;
  cd >>= 30;
  ce >>= 30;
  for (i = 1; i < len; ++i) {
    di = d[i];
    ei = e[i];
    cd += (int64_t)u * di + (int64_t)v * ei + (int64_t)mod[i] * md;
    ce += (int64_t)q * di + (int64_t)r * ei + (int64_t)mod[i] * me;
    d[i - 1] = (int32_t)cd & ((int32_t)0x3FFFFFFF);
    e[i - 1] = (int32_t)ce & ((int32_t)0x3FFFFFFF);
    cd >>= 30;
    ce >>= 30;
  }
  d[len - 1] = (int32_t)cd;
  e[len - 1] = (int32_t)ce;
}
static void bse_s30_update_fg(int32_t *f, int32_t *g, const bse_s30_trans *t,
                              bse_wordcount_t len) {
  const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
  int32_t fi, gi;
  int64_t cf, cg;
  bse_wordcount_t i;
  fi = f[0];
  gi = g[0];
  cf = (int64_t)u * fi + (int64_t)v * gi;
  cg = (int64_t)q * fi + (int64_t)r * gi;
  cf >>= 30;
  cg >>= 30;
  for (i = 1; i < len; ++i) {
    fi = f[i];
    gi = g[i];
    cf += (int64_t)u * fi + (int64_t)v * gi;
    cg += (int64_t)q * fi + (int64_t)r * gi;
    f[i - 1] = (int32_t)cf & ((int32_t)0x3FFFFFFF);
    g[i - 1] = (int32_t)cg & ((int32_t)0x3FFFFFFF);
    cf >>= 30;
    cg >>= 30;
  }
  f[len - 1] = (int32_t)cf;
  g[len - 1] = (int32_t)cg;
}
static void bse_s30_normalize(int32_t *r, int32_t sign, const int32_t *mod,
                              bse_wordcount_t len) {
  int32_t cond;
  bse_wordcount_t i;
  int pass;
  cond = r[len - 1] >> 31;
  do {
    (cond) ^= ((cond) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  for (i = 0; i < len; ++i) {
    r[i] += mod[i] & cond;
  }
  cond = sign >> 31;
  do {
    (cond) ^= ((cond) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  for (i = 0; i < len; ++i) {
    r[i] = (r[i] ^ cond) - cond;
  }
  for (pass = 0; pass < 2; ++pass) {
    for (i = 0; i < len - 1; ++i) {
      r[i + 1] += r[i] >> 30;
      r[i] &= ((int32_t)0x3FFFFFFF);
    }
    if (pass == 0) {
      cond = r[len - 1] >> 31;
      do {
        (cond) ^= ((cond) & 0) - bse_uECC_ct_barrier_zero_;
      } while (0);
      for (i = 0; i < len; ++i) {
        r[i] += mod[i] & cond;
      }
    }
  }
}
static uint32_t bse_s30_setup(int32_t *de, int32_t *fg,
                              const bse_uECC_word_t *input,
                              const bse_uECC_word_t *mod,
                              bse_wordcount_t num_words, bse_wordcount_t len) {
  int32_t *d = de, *e = de + 13, *m = de + 2 * 13;
  int32_t *f = fg, *g = fg + 13;
  uint32_t inv;
  bse_wordcount_t i;
  bse_vli_to_s30(m, mod, num_words, len);
  inv = (uint32_t)m[0] | ((uint32_t)m[1] << 30);
  {
    uint32_t m0 = inv;
    inv *= 2 - m0 * inv;
    inv *= 2 - m0 * inv;
    inv *= 2 - m0 * inv;
    inv *= 2 - m0 * inv;
  }
  for (i = 0; i < len; ++i) {
    d[i] = 0;
    e[i] = 0;
    f[i] = m[i];
  }
  e[0] = 1;
  bse_vli_to_s30(g, input, num_words, len);
  return inv;
}
static int32_t bse_s30_loop_ct(int32_t *de, int32_t *fg, uint32_t inv,
                               bse_wordcount_t len) {
  int32_t *f = fg, *g = fg + 13;
  bse_s30_trans t;
  int32_t zeta = -1;
  const bse_wordcount_t batches = (bse_wordcount_t)(((len) > 9) ? 30 : 20);
  bse_wordcount_t i;
  for (i = 0; i < batches; ++i) {
    zeta = bse_s30_divsteps(zeta, (uint32_t)f[0], (uint32_t)g[0], &t);
    do {
      bse_s30_update_de((de), (de) + 13, &(t), (de) + 2 * 13, (inv), (len));
      bse_s30_update_fg((fg), (fg) + 13, &(t), (len));
    } while (0);
  }
  return f[len - 1];
}
static int32_t bse_s30_loop_vt(int32_t *de, int32_t *fg, uint32_t inv,
                               bse_wordcount_t len) {
  int32_t *f = fg, *g = fg + 13;
  bse_s30_trans t;
  int32_t zeta = -1;
  bse_wordcount_t len_fg = len;
  for (;;) {
    int32_t fn, gn, c;
    bse_wordcount_t i;
    zeta = bse_s30_divsteps_var(zeta, (uint32_t)f[0], (uint32_t)g[0], &t);
    do {
      bse_s30_update_de((de), (de) + 13, &(t), (de) + 2 * 13, (inv), (len));
      bse_s30_update_fg((fg), (fg) + 13, &(t), (len_fg));
    } while (0);
    if (g[0] == 0) {
      c = 0;
      for (i = 1; i < len_fg; ++i) {
        c |= g[i];
      }
      if (c == 0) {
        break;
      }
    }
    fn = f[len_fg - 1];
    gn = g[len_fg - 1];
    if (len_fg > 2 && ((fn ^ (fn >> 31)) | (gn ^ (gn >> 31))) == 0) {
      f[len_fg - 2] |= (int32_t)((uint32_t)fn << 30);
      g[len_fg - 2] |= (int32_t)((uint32_t)gn << 30);
      --len_fg;
    }
  }
  return f[len_fg - 1];
}
static void bse_s30_modinv(bse_uECC_word_t *result,
                           const bse_uECC_word_t *input,
                           const bse_uECC_word_t *mod,
                           bse_wordcount_t num_words, uint8_t vt) {
  int32_t de[3 * 13], fg[2 * 13];
  const bse_wordcount_t len =
      ((((bse_wordcount_t)(((num_words) * 32 + 2 + 29) / 30)) < 2)
           ? (bse_wordcount_t)2
           : ((bse_wordcount_t)(((num_words) * 32 + 2 + 29) / 30)));
  const uint32_t inv = bse_s30_setup(de, fg, input, mod, num_words, len);
  int32_t sign = vt ? bse_s30_loop_vt(de, fg, inv, len)
                    : bse_s30_loop_ct(de, fg, inv, len);
  bse_s30_normalize(de, sign, de + 2 * 13, len);
  bse_s30_to_vli(result, de, num_words, len);
}
static void bse_uECC_vli_modInv(bse_uECC_word_t *result,
                                const bse_uECC_word_t *input,
                                const bse_uECC_word_t *mod,
                                bse_wordcount_t num_words) {
  bse_s30_modinv(result, input, mod, num_words, 0);
}
static int bse_uECC_generate_random_int(bse_uECC_word_t *random,
                                        const bse_uECC_word_t *top,
                                        bse_wordcount_t num_words) {
  bse_uECC_word_t mask = (bse_uECC_word_t)-1;
  bse_uECC_word_t tries;
  bse_bitcount_t num_bits;
  if (!bse_g_rng_function) {
    return 0;
  }
  num_bits = bse_uECC_vli_numBits(top, num_words);
  for (tries = 0; tries < 64; ++tries) {
    if (!bse_g_rng_function((uint8_t *)random, (unsigned)(num_words * 4))) {
      return 0;
    }
    random[num_words - 1] &=
        (bse_uECC_word_t)(mask >>
                          ((bse_bitcount_t)(num_words * 32 - num_bits)));
    if (!bse_uECC_vli_isZero(random, num_words) &&
        bse_uECC_vli_cmp(top, random, num_words) == 1) {
      return 1;
    }
  }
  return 0;
}
static void bse_uECC_vli_nativeToBytes(uint8_t *bytes, int num_bytes,
                                       const bse_uECC_word_t *native) {
  int i;
  for (i = 0; i < num_bytes; ++i) {
    unsigned b = (unsigned)(num_bytes - 1 - i);
    bytes[i] = (uint8_t)(native[b / 4] >> (8 * (b % 4)));
  }
}
static void bse_uECC_vli_bytesToNative(bse_uECC_word_t *native,
                                       const uint8_t *bytes, int num_bytes) {
  int i;
  int num_words;
  num_words = (num_bytes + (4 - 1)) / 4;
  {
    bse_uECC_vli_clear(native, (bse_wordcount_t)num_words);
  }
  for (i = 0; i < num_bytes; ++i) {
    unsigned b = (unsigned)(num_bytes - 1 - i);
    native[b / 4] |= (bse_uECC_word_t)bytes[i] << (8 * (b % 4));
  }
}
static void bse_vli_mmod_fast_secp256r1(bse_uECC_word_t *result,
                                        bse_uECC_word_t *product);
static const bse_uECC_word_t bse_p256_mont_one[8] = {
    0x00000001, 0x00000000, 0x00000000, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFE, 0x00000000};
static const bse_uECC_word_t bse_p256_mont_r2[8] = {
    0x00000003, 0x00000000, 0xFFFFFFFF, 0xFFFFFFFB,
    0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0x00000004};
static const bse_uECC_word_t bse_p256_mont_G[8 * 2] = {
    0x18A9143C, 0x79E730D4, 0x5FEDB601, 0x75BA95FC, 0x77622510, 0x79FB732B,
    0xA53755C6, 0x18905F76, 0xCE95560A, 0xDDF25357, 0xBA19E45C, 0x8B4AB8E4,
    0xDD21F325, 0xD2E88688, 0x25885D85, 0x8571FF18};
static void bse_mont_load_const(bse_uECC_word_t *dst,
                                const bse_uECC_word_t *src,
                                bse_wordcount_t nw) {
  bse_wordcount_t i;
  for (i = 0; i < nw; ++i) {
    dst[i] = (*(src + i));
  }
}
static void bse_p256_to_mont(bse_uECC_word_t *dst, const bse_uECC_word_t *src,
                             bse_uECC_Curve curve) {
  bse_vli_field_mult(dst, src, bse_p256_mont_r2, curve);
}
static void bse_p256_from_mont(bse_uECC_word_t *dst,
                               const bse_uECC_word_t *src) {
  bse_uECC_word_t product[2 * 8];
  bse_uECC_vli_set(product, src, 8);
  bse_uECC_vli_clear(product + 8, 8);
  bse_vli_mmod_fast_secp256r1(dst, product);
}
static void bse_vli_field_set_one(bse_uECC_word_t *z, bse_uECC_Curve curve) {
  (void)curve;
  if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
    bse_mont_load_const(z, bse_p256_mont_one, 8);
    return;
  }
  bse_uECC_vli_clear(z, ((curve)->num_words));
  z[0] = 1;
}
static void bse_vli_field_inv(bse_uECC_word_t *z, bse_uECC_Curve curve) {
  if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
    bse_p256_from_mont(z, z);
    bse_uECC_vli_modInv(z, z, curve->p, 8);
    bse_p256_to_mont(z, z, curve);
    return;
  }
  bse_uECC_vli_modInv(z, z, curve->p, ((curve)->num_words));
}
static void bse_vli_field_inv_pub(bse_uECC_word_t *z, bse_uECC_Curve curve) {
  if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
    bse_p256_from_mont(z, z);
    bse_s30_modinv(z, z, curve->p, 8, 1);
    bse_p256_to_mont(z, z, curve);
    return;
  }
  bse_s30_modinv(z, z, curve->p, ((curve)->num_words), 1);
}
static void bse_vli_modHalf(bse_uECC_word_t *a, bse_uECC_word_t *scratch,
                            const bse_uECC_word_t *p,
                            bse_wordcount_t num_words) {
  bse_uECC_word_t bit = a[0] & 1;
  bse_uECC_word_t mask, carry;
  unsigned i, nw_u = (unsigned)num_words;
  do {
    (bit) ^= ((bit) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  mask = (bse_uECC_word_t)((bse_uECC_word_t)0 - bit);
  for (i = 0; i < nw_u; ++i) {
    scratch[i] = p[i] & mask;
  }
  carry = bse_uECC_vli_add(a, a, scratch, num_words);
  bse_uECC_vli_rshift1(a, num_words);
  a[num_words - 1] |= (bse_uECC_word_t)(carry << (32 - 1));
}
static void bse_double_jacobian_default(bse_uECC_word_t *X1,
                                        bse_uECC_word_t *Y1,
                                        bse_uECC_word_t *Z1,
                                        bse_uECC_Curve curve) {
  bse_uECC_word_t t4[12];
  bse_uECC_word_t t5[12];
  bse_wordcount_t num_words = ((curve)->num_words);
  const bse_uECC_word_t *p = curve->p;
  bse_vli_field_square(t4, Z1, curve);
  bse_uECC_vli_modAdd(t5, X1, t4, p, num_words);
  bse_uECC_vli_modSub(t4, X1, t4, p, num_words);
  bse_vli_field_mult(t5, t5, t4, curve);
  bse_uECC_vli_modAdd(t4, t5, t5, p, num_words);
  bse_uECC_vli_modAdd(t5, t5, t4, p, num_words);
  bse_vli_modHalf(t5, t4, p, num_words);
  bse_vli_field_mult(Z1, Y1, Z1, curve);
  bse_vli_field_square(Y1, Y1, curve);
  bse_vli_field_mult(t4, X1, Y1, curve);
  bse_vli_field_square(Y1, Y1, curve);
  bse_vli_field_square(X1, t5, curve);
  bse_uECC_vli_modSub(X1, X1, t4, p, num_words);
  bse_uECC_vli_modSub(X1, X1, t4, p, num_words);
  bse_uECC_vli_modSub(t4, t4, X1, p, num_words);
  bse_vli_field_mult(t4, t5, t4, curve);
  bse_uECC_vli_modSub(Y1, t4, Y1, p, num_words);
}
static void bse_mod_sqrt_default(bse_uECC_word_t *a, bse_uECC_Curve curve) {
  bse_bitcount_t i;
  bse_uECC_word_t p1[12];
  bse_uECC_word_t l_result[12];
  bse_wordcount_t num_words = ((curve)->num_words);
  do {
    if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
      bse_p256_to_mont((a), (a), (curve));
    }
  } while (0);
  bse_vli_field_set_one(l_result, curve);
  bse_uECC_vli_clear(p1, num_words);
  p1[0] = 1;
  bse_uECC_vli_add(p1, curve->p, p1, num_words);
  for (i = (bse_bitcount_t)(bse_uECC_vli_numBits(p1, num_words) - 1); i > 1;
       --i) {
    bse_vli_field_square(l_result, l_result, curve);
    if (bse_uECC_vli_testBit(p1, i)) {
      bse_vli_field_mult(l_result, l_result, a, curve);
    }
  }
  do {
    if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
      bse_p256_from_mont((a), (l_result));
    } else {
      bse_uECC_vli_set((a), (l_result), ((curve)->num_words));
    }
  } while (0);
}
static const bse_uECC_word_t bse_modn_inv_secp256r1[] = {
    0x11FF43B1, 0x332E3755, 0x828B2D1B, 0xB736BBF7,
    0x3A773909, 0xAF018813, 0x5629D7E3, 0x9F2F99CC};
static const bse_uECC_word_t bse_curve_blob_secp256r1[] = {
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000, 0x00000000, 0x00000000,
    0x00000001, 0xFFFFFFFF, 0xFC632551, 0xF3B9CAC2, 0xA7179E84, 0xBCE6FAAD,
    0xFFFFFFFF, 0xFFFFFFFF, 0x00000000, 0xFFFFFFFF, 0xD898C296, 0xF4A13945,
    0x2DEB33A0, 0x77037D81, 0x63A440F2, 0xF8BCE6E5, 0xE12C4247, 0x6B17D1F2,
    0x37BF51F5, 0xCBB64068, 0x6B315ECE, 0x2BCE3357, 0x7C0F9E16, 0x8EE7EB4A,
    0xFE1A7F9B, 0x4FE342E2, 0x27D2604B, 0x3BCE3C3E, 0xCC53B0F6, 0x651D06B0,
    0x769886BC, 0xB3EBBD55, 0xAA3A93E7, 0x5AC635D8};
static const struct bse_uECC_Curve_t bse_curve_secp256r1 = {
    8,
    32,
    256,
    bse_uECC_CURVE_ID_SECP256R1,
    bse_curve_blob_secp256r1,
    bse_curve_blob_secp256r1 + 8,
    bse_curve_blob_secp256r1 + 8 + 8,
    bse_curve_blob_secp256r1 + 3 * 8 + 8,
    (&bse_vli_mmod_fast_secp256r1),
    bse_modn_inv_secp256r1};
static bse_uECC_Curve bse_uECC_secp256r1(void) {
  return &bse_curve_secp256r1;
}
static void bse_vli_mmod_fast_secp256r1_mont32(uint32_t *result,
                                               const uint32_t *t) {
  const uint32_t m0 = t[0], m1 = t[1], m2 = t[2];
  uint64_t u;
  int64_t s;
  uint32_t m3, m4, m5, m6, m7;
  int64_t c2;
  uint32_t r0, r1, r2, r3, r4, r5, r6, r7;
  uint32_t d0, d1, d2, d3, d4, d5, d6, d7;
  uint32_t top, borrow, mask;
  u = (uint64_t)t[3] + m0;
  m3 = (uint32_t)u;
  u >>= 32;
  u += (uint64_t)t[4] + m1;
  m4 = (uint32_t)u;
  u >>= 32;
  u += (uint64_t)t[5] + m2;
  m5 = (uint32_t)u;
  u >>= 32;
  s = (int64_t)t[6] + (int64_t)u + (int64_t)m0 + (int64_t)m3;
  m6 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)t[7] + (int64_t)m1 + (int64_t)m4 - (int64_t)m0;
  m7 = (uint32_t)s;
  c2 = s >> 32;
  s = (int64_t)t[8] + c2 + (int64_t)m0 + (int64_t)m2 + (int64_t)m5 -
      (int64_t)m1;
  r0 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)t[9] + (int64_t)m1 + (int64_t)m3 + (int64_t)m6 - (int64_t)m2;
  r1 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)t[10] + (int64_t)m2 + (int64_t)m4 + (int64_t)m7 - (int64_t)m3;
  r2 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)t[11] + (int64_t)m3 + (int64_t)m5 - (int64_t)m4;
  r3 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)t[12] + (int64_t)m4 + (int64_t)m6 - (int64_t)m5;
  r4 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)t[13] + (int64_t)m5 + (int64_t)m7 - (int64_t)m6;
  r5 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)t[14] + (int64_t)m6 - (int64_t)m7;
  r6 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)t[15] + (int64_t)m7;
  r7 = (uint32_t)s;
  top = (uint32_t)(s >> 32);
  s = (int64_t)r0 - 0xFFFFFFFFll;
  d0 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)r1 - 0xFFFFFFFFll;
  d1 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)r2 - 0xFFFFFFFFll;
  d2 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)r3;
  d3 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)r4;
  d4 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)r5;
  d5 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)r6 - 1ll;
  d6 = (uint32_t)s;
  s >>= 32;
  s += (int64_t)r7 - 0xFFFFFFFFll;
  d7 = (uint32_t)s;
  s >>= 32;
  borrow = (uint32_t)(s & 1);
  {
    uint32_t c_ = top | (borrow ^ 1u);
    do {
      (c_) ^= ((c_) & 0) - bse_uECC_ct_barrier_zero_;
    } while (0);
    mask = 0u - c_;
  }
  result[0] = r0 ^ ((r0 ^ d0) & mask);
  result[1] = r1 ^ ((r1 ^ d1) & mask);
  result[2] = r2 ^ ((r2 ^ d2) & mask);
  result[3] = r3 ^ ((r3 ^ d3) & mask);
  result[4] = r4 ^ ((r4 ^ d4) & mask);
  result[5] = r5 ^ ((r5 ^ d5) & mask);
  result[6] = r6 ^ ((r6 ^ d6) & mask);
  result[7] = r7 ^ ((r7 ^ d7) & mask);
}
static void bse_vli_mmod_fast_secp256r1(bse_uECC_word_t *result,
                                        bse_uECC_word_t *product) {
  bse_vli_mmod_fast_secp256r1_mont32(result, product);
}
static void bse_vli_mmod_fast_secp384r1(bse_uECC_word_t *result,
                                        bse_uECC_word_t *product);
static const bse_uECC_word_t bse_modn_inv_secp384r1[] = {
    0x177023BB, 0x912B9F76, 0xA2DF44D4, 0xAB577A66, 0x0BA9DB31, 0x119371C2,
    0x9929E878, 0x872B45A7, 0x1B0E6B53, 0x5EAFDF93, 0x1C6244E0, 0xCAA35782};
static const bse_uECC_word_t bse_curve_blob_secp384r1[] = {
    0xFFFFFFFF, 0x00000000, 0x00000000, 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    0xCCC52973, 0xECEC196A, 0x48B0A77A, 0x581A0DB2, 0xF4372DDF, 0xC7634D81,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    0x72760AB7, 0x3A545E38, 0xBF55296C, 0x5502F25D, 0x82542A38, 0x59F741E0,
    0x8BA79B98, 0x6E1D3B62, 0xF320AD74, 0x8EB1C71E, 0xBE8B0537, 0xAA87CA22,
    0x90EA0E5F, 0x7A431D7C, 0x1D7E819D, 0x0A60B1CE, 0xB5F0B8C0, 0xE9DA3113,
    0x289A147C, 0xF8F41DBD, 0x9292DC29, 0x5D9E98BF, 0x96262C6F, 0x3617DE4A,
    0xD3EC2AEF, 0x2A85C8ED, 0x8A2ED19D, 0xC656398D, 0x5013875A, 0x0314088F,
    0xFE814112, 0x181D9C6E, 0xE3F82D19, 0x988E056B, 0xE23EE7E4, 0xB3312FA7};
static const struct bse_uECC_Curve_t bse_curve_secp384r1 = {
    12,
    48,
    384,
    bse_uECC_CURVE_ID_SECP384R1,
    bse_curve_blob_secp384r1,
    bse_curve_blob_secp384r1 + 12,
    bse_curve_blob_secp384r1 + 12 + 12,
    bse_curve_blob_secp384r1 + 3 * 12 + 12,
    (&bse_vli_mmod_fast_secp384r1),
    bse_modn_inv_secp384r1};
static bse_uECC_Curve bse_uECC_secp384r1(void) {
  return &bse_curve_secp384r1;
}
static int32_t bse_mmod_fold_secp384r1(uint32_t *r, int64_t c) {
  int64_t acc;
  acc = (int64_t)r[0] + c;
  r[0] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)r[1] - c;
  r[1] = (uint32_t)acc;
  acc >>= 32;
  acc += r[2];
  r[2] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)r[3] + c;
  r[3] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)r[4] + c;
  r[4] = (uint32_t)acc;
  acc >>= 32;
  acc += r[5];
  r[5] = (uint32_t)acc;
  acc >>= 32;
  acc += r[6];
  r[6] = (uint32_t)acc;
  acc >>= 32;
  acc += r[7];
  r[7] = (uint32_t)acc;
  acc >>= 32;
  acc += r[8];
  r[8] = (uint32_t)acc;
  acc >>= 32;
  acc += r[9];
  r[9] = (uint32_t)acc;
  acc >>= 32;
  acc += r[10];
  r[10] = (uint32_t)acc;
  acc >>= 32;
  acc += r[11];
  r[11] = (uint32_t)acc;
  acc >>= 32;
  return (int32_t)acc;
}
static void bse_vli_mmod_fast_secp384r1_32(uint32_t *result,
                                           const uint32_t *product) {
  const int64_t a0 = product[12], a1 = product[13], a2 = product[14],
                a3 = product[15], a4 = product[16], a5 = product[17],
                a6 = product[18], a7 = product[19], a8 = product[20],
                a9 = product[21], a10 = product[22], a11 = product[23];
  int64_t acc;
  int32_t c;
  acc = (int64_t)product[0] + a0 + a8 + a9 - a11;
  result[0] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[1] - a0 + a1 - a8 + a10 + a11;
  result[1] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[2] - a1 + a2 - a9 + a11;
  result[2] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[3] + a0 - a2 + a3 + a8 + a9 - a10 - a11;
  result[3] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[4] + a0 + a1 - a3 + a4 + a8 + 2 * a9 + a10 - 2 * a11;
  result[4] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[5] + a1 + a2 - a4 + a5 + a9 + 2 * a10 + a11;
  result[5] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[6] + a2 + a3 - a5 + a6 + a10 + 2 * a11;
  result[6] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[7] + a3 + a4 - a6 + a7 + a11;
  result[7] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[8] + a4 + a5 - a7 + a8;
  result[8] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[9] + a5 + a6 - a8 + a9;
  result[9] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[10] + a6 + a7 - a9 + a10;
  result[10] = (uint32_t)acc;
  acc >>= 32;
  acc += (int64_t)product[11] + a7 + a8 - a10 + a11;
  result[11] = (uint32_t)acc;
  acc >>= 32;
  c = (int32_t)acc;
  do {
    int32_t c2_ = bse_mmod_fold_secp384r1((result), (int64_t)(c));
    int32_t s_ = c2_ | 1;
    int32_t k_, t_, u_;
    uint32_t tu_, neg_;
    do {
      (s_) ^= ((s_) & 0) - bse_uECC_ct_barrier_zero_;
    } while (0);
    k_ = bse_mmod_fold_secp384r1((result), s_);
    t_ = c2_ | k_;
    tu_ = (uint32_t)t_;
    neg_ = (uint32_t)0 - tu_;
    do {
      (neg_) ^= ((neg_) & 0) - bse_uECC_ct_barrier_zero_;
    } while (0);
    u_ = (int32_t)(((tu_ | neg_) >> 31) - 1u);
    do {
      (u_) ^= ((u_) & 0) - bse_uECC_ct_barrier_zero_;
    } while (0);
    bse_mmod_fold_secp384r1((result), u_);
  } while (0);
}
static void bse_vli_mmod_fast_secp384r1(uint32_t *result, uint32_t *product) {
  bse_vli_mmod_fast_secp384r1_32(result, product);
}
static void bse_apply_z(bse_uECC_word_t *X1, bse_uECC_word_t *Y1,
                        const bse_uECC_word_t *const Z, bse_uECC_Curve curve) {
  bse_uECC_word_t t1[12];
  bse_vli_field_square(t1, Z, curve);
  bse_vli_field_mult(X1, X1, t1, curve);
  bse_vli_field_mult(t1, t1, Z, curve);
  bse_vli_field_mult(Y1, Y1, t1, curve);
}
static void bse_XYcZ_add(bse_uECC_word_t *X1, bse_uECC_word_t *Y1,
                         bse_uECC_word_t *X2, bse_uECC_word_t *Y2,
                         bse_uECC_word_t *sub, bse_uECC_Curve curve) {
  bse_uECC_word_t t5[12];
  bse_wordcount_t num_words = ((curve)->num_words);
  bse_uECC_vli_modSub(t5, X2, X1, curve->p, num_words);
  bse_vli_field_square(t5, t5, curve);
  bse_vli_field_mult(X1, X1, t5, curve);
  bse_vli_field_mult(X2, X2, t5, curve);
  bse_uECC_vli_modSub(Y2, Y2, Y1, curve->p, num_words);
  bse_vli_field_square(t5, Y2, curve);
  bse_uECC_vli_modSub(t5, t5, X1, curve->p, num_words);
  bse_uECC_vli_modSub(t5, t5, X2, curve->p, num_words);
  bse_uECC_vli_modSub(X2, X2, X1, curve->p, num_words);
  bse_vli_field_mult(Y1, Y1, X2, curve);
  bse_uECC_vli_modSub(sub, X1, t5, curve->p, num_words);
  bse_vli_field_mult(Y2, Y2, sub, curve);
  bse_uECC_vli_modSub(Y2, Y2, Y1, curve->p, num_words);
  bse_uECC_vli_set(X2, t5, num_words);
}
static bse_uECC_word_t bse_vli_bit(const bse_uECC_word_t *vli,
                                   bse_bitcount_t bit) {
  return (vli[bit >> 5] >> (bit & 0x01F)) & 1;
}
static void bse_ct_cswap(bse_uECC_word_t *a, bse_uECC_word_t *b,
                         bse_uECC_word_t swap, bse_wordcount_t num_words) {
  bse_uECC_word_t mask = bse_ct_bit_mask(swap);
  bse_wordcount_t i;
  for (i = 0; i < num_words; ++i) {
    bse_uECC_word_t t = (bse_uECC_word_t)((a[i] ^ b[i]) & mask);
    a[i] = (bse_uECC_word_t)(a[i] ^ t);
    b[i] = (bse_uECC_word_t)(b[i] ^ t);
  }
}
static bse_uECC_word_t bse_ct_vli_is_zero_mask(const bse_uECC_word_t *vli,
                                               bse_wordcount_t num_words);
static void bse_hamburg_ct_cmov(bse_uECC_word_t *dst,
                                const bse_uECC_word_t *src,
                                bse_uECC_word_t mask,
                                bse_wordcount_t num_words) {
  bse_wordcount_t i;
  do {
    (mask) ^= ((mask) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  for (i = 0; i < num_words; ++i) {
    dst[i] ^= (bse_uECC_word_t)((dst[i] ^ src[i]) & mask);
  }
}
static void bse_hamburg_ct_and(bse_uECC_word_t *dst, bse_uECC_word_t mask,
                               bse_wordcount_t num_words) {
  bse_wordcount_t i;
  do {
    (mask) ^= ((mask) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  for (i = 0; i < num_words; ++i) {
    dst[i] &= mask;
  }
}
static void bse_hamburg_mod_mul3(bse_uECC_word_t *out,
                                 const bse_uECC_word_t *in,
                                 bse_uECC_word_t *scratch,
                                 const bse_uECC_word_t *p,
                                 bse_wordcount_t num_words) {
  bse_uECC_vli_modAdd(scratch, in, in, p, num_words);
  bse_uECC_vli_modAdd(out, scratch, in, p, num_words);
}
static void bse_hamburg_tangent_num(bse_uECC_word_t *out,
                                    const bse_uECC_word_t *xP,
                                    bse_uECC_word_t *scratch,
                                    bse_uECC_Curve curve) {
  bse_wordcount_t num_words = ((curve)->num_words);
  const bse_uECC_word_t *p = curve->p;
  bse_vli_field_square(scratch, xP, curve);
  bse_uECC_vli_modAdd(out, scratch, scratch, p, num_words);
  bse_uECC_vli_modAdd(out, out, scratch, p, num_words);
  if (!0) {
    bse_vli_field_set_one(scratch, curve);
    bse_uECC_vli_modSub(out, out, scratch, p, num_words);
    bse_uECC_vli_modSub(out, out, scratch, p, num_words);
    bse_uECC_vli_modSub(out, out, scratch, p, num_words);
  }
}
static void bse_EccPoint_mult(bse_uECC_word_t *result,
                              const bse_uECC_word_t *point,
                              const bse_uECC_word_t *scalar,
                              const bse_uECC_word_t *initial_Z,
                              bse_bitcount_t num_bits, bse_uECC_Curve curve) {
  {
    bse_uECC_word_t X[2][12];
    bse_uECC_word_t M[12];
    bse_uECC_word_t YP[12];
    bse_uECC_word_t t1[12];
    bse_uECC_word_t t2[12];
    bse_wordcount_t num_words = ((curve)->num_words);
    const bse_uECC_word_t *p = curve->p;
    bse_bitcount_t i;
    bse_uECC_word_t b;
    bse_uECC_word_t zero_mask;
    bse_uECC_word_t prev_b = 1;
    bse_uECC_word_t *x_qp = X[0];
    bse_uECC_word_t *x_rp = X[1];
    do {
      bse_wordcount_t fm_nw_ = ((curve)->num_words);
      if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
        bse_p256_to_mont((t1), (point), (curve));
        bse_p256_to_mont((t2), (point) + fm_nw_, (curve));
      } else {
        bse_uECC_vli_set((t1), (point), fm_nw_);
        bse_uECC_vli_set((t2), (point) + fm_nw_, fm_nw_);
      }
    } while (0);
    bse_hamburg_tangent_num(M, t1, X[0], curve);
    bse_uECC_vli_modAdd(t2, t2, t2, p, num_words);
    bse_vli_field_square(t2, t2, curve);
    bse_vli_field_square(YP, t2, curve);
    bse_vli_field_mult(t1, t1, t2, curve);
    bse_hamburg_mod_mul3(t1, t1, t2, p, num_words);
    bse_vli_field_square(X[1], M, curve);
    bse_uECC_vli_modSub(X[1], X[1], t1, p, num_words);
    bse_uECC_vli_clear(X[0], num_words);
    if (initial_Z) {
      bse_vli_field_mult(M, M, initial_Z, curve);
      bse_vli_field_square(t1, initial_Z, curve);
      bse_vli_field_mult(X[1], X[1], t1, curve);
      bse_vli_field_mult(t1, t1, initial_Z, curve);
      bse_vli_field_mult(YP, YP, t1, curve);
    }
    for (i = (bse_bitcount_t)(num_bits - 2); i >= 0; --i) {
      b = bse_vli_bit(scalar, i);
      bse_ct_cswap(X[0], X[1], (bse_uECC_word_t)(prev_b ^ b), num_words);
      prev_b = b;
      bse_vli_field_mult(t1, M, x_rp, curve);
      bse_uECC_vli_modAdd(t1, t1, t1, p, num_words);
      bse_uECC_vli_modAdd(t1, t1, YP, p, num_words);
      bse_uECC_vli_modSub(x_qp, x_qp, x_rp, p, num_words);
      bse_vli_field_mult(t2, t1, x_qp, curve);
      bse_vli_field_square(x_qp, x_qp, curve);
      bse_vli_field_mult(x_rp, x_rp, x_qp, curve);
      bse_vli_field_mult(M, M, t2, curve);
      bse_vli_field_mult(t2, t2, x_qp, curve);
      bse_vli_field_mult(YP, YP, t2, curve);
      bse_vli_field_square(t1, t1, curve);
      bse_uECC_vli_modAdd(x_qp, t1, M, p, num_words);
      bse_uECC_vli_modAdd(t2, x_qp, M, p, num_words);
      bse_uECC_vli_modSub(M, x_rp, x_qp, p, num_words);
      bse_vli_field_mult(x_qp, t1, t2, curve);
      bse_vli_field_square(x_rp, x_rp, curve);
      bse_uECC_vli_modAdd(x_rp, x_rp, YP, p, num_words);
      bse_vli_field_mult(YP, YP, t1, curve);
    }
    bse_ct_cswap(X[0], X[1], (bse_uECC_word_t)(prev_b ^ 1u), num_words);
    zero_mask = bse_ct_vli_is_zero_mask(YP, num_words);
    {
      bse_uECC_word_t x_is_zero = bse_uECC_vli_isZero(point, num_words);
      if (x_is_zero) {
        bse_vli_field_mult(t1, X[0], X[1], curve);
        bse_vli_field_mult(t2, M, YP, curve);
        bse_uECC_vli_modAdd(t1, t1, t2, p, num_words);
        bse_uECC_vli_clear(t2, num_words);
        bse_uECC_vli_modSub(t1, t2, t1, p, num_words);
        bse_hamburg_mod_mul3(X[1], YP, t2, p, num_words);
      } else {
        bse_vli_field_square(t2, M, curve);
        bse_uECC_vli_modSub(t2, t2, X[0], p, num_words);
        bse_uECC_vli_modSub(X[1], t2, X[1], p, num_words);
        do {
          if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
            bse_p256_to_mont((t1), (point), (curve));
          } else {
            bse_uECC_vli_set((t1), (point), ((curve)->num_words));
          }
        } while (0);
        bse_vli_field_mult(YP, YP, t1, curve);
        bse_hamburg_mod_mul3(YP, YP, t1, p, num_words);
      }
      do {
        if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
          bse_p256_to_mont((t2), (point + num_words), (curve));
        } else {
          bse_uECC_vli_set((t2), (point + num_words), ((curve)->num_words));
        }
      } while (0);
      bse_uECC_vli_modAdd(t2, t2, t2, p, num_words);
      bse_vli_field_mult(x_is_zero ? YP : X[1], x_is_zero ? t1 : X[1], t2,
                         curve);
    }
    {
      bse_uECC_word_t b0 = bse_vli_bit(scalar, 0);
      bse_uECC_word_t b1 = bse_vli_bit(scalar, 1);
      bse_uECC_word_t m_b0, m_b1, is_m2P, is_mP, is_O, clear_dx_mask,
          keep_res_mask;
      do {
        (b0) ^= ((b0) & 0) - bse_uECC_ct_barrier_zero_;
      } while (0);
      do {
        (b1) ^= ((b1) & 0) - bse_uECC_ct_barrier_zero_;
      } while (0);
      m_b0 = (bse_uECC_word_t)((bse_uECC_word_t)0 - b0);
      m_b1 = (bse_uECC_word_t)((bse_uECC_word_t)0 - b1);
      is_m2P = (bse_uECC_word_t)(zero_mask & (bse_uECC_word_t)~m_b1 &
                                 (bse_uECC_word_t)~m_b0);
      is_mP = (bse_uECC_word_t)(zero_mask & (bse_uECC_word_t)~m_b1 & m_b0);
      is_O = (bse_uECC_word_t)(zero_mask & m_b1 & (bse_uECC_word_t)~m_b0);
      clear_dx_mask = (bse_uECC_word_t) ~(
          bse_uECC_word_t)(zero_mask & (bse_uECC_word_t)~is_m2P);
      keep_res_mask = (bse_uECC_word_t)~is_O;
      bse_hamburg_ct_cmov(YP, t2, zero_mask, num_words);
      bse_vli_field_set_one(t1, curve);
      bse_hamburg_ct_cmov(X[1], t1, zero_mask, num_words);
      bse_vli_field_inv(YP, curve);
      bse_vli_field_mult(YP, X[1], YP, curve);
      do {
        if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
          bse_p256_to_mont((X[1]), (point), (curve));
        } else {
          bse_uECC_vli_set((X[1]), (point), ((curve)->num_words));
        }
      } while (0);
      bse_hamburg_tangent_num(t1, X[1], t2, curve);
      bse_hamburg_ct_cmov(M, t1, is_m2P, num_words);
      bse_vli_field_mult(M, M, YP, curve);
      bse_vli_field_square(YP, YP, curve);
      bse_vli_field_mult(t1, X[0], YP, curve);
      bse_hamburg_mod_mul3(YP, X[1], t2, p, num_words);
      bse_vli_field_square(t2, M, curve);
      bse_uECC_vli_modSub(t2, t2, YP, p, num_words);
      bse_hamburg_ct_cmov(t1, t2, is_m2P, num_words);
      bse_hamburg_ct_and(t1, clear_dx_mask, num_words);
      bse_uECC_vli_modAdd(X[0], X[1], t1, p, num_words);
      do {
        if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
          bse_p256_to_mont((X[1]), (point + num_words), (curve));
        } else {
          bse_uECC_vli_set((X[1]), (point + num_words), ((curve)->num_words));
        }
      } while (0);
      bse_vli_field_mult(t2, M, t1, curve);
      bse_uECC_vli_modAdd(t2, t2, X[1], p, num_words);
      bse_uECC_vli_clear(t1, num_words);
      bse_uECC_vli_modSub(t1, t1, t2, p, num_words);
      bse_hamburg_ct_cmov(t2, t1, is_mP, num_words);
      bse_hamburg_ct_and(X[0], keep_res_mask, num_words);
      bse_hamburg_ct_and(t2, keep_res_mask, num_words);
      do {
        bse_wordcount_t fm_nw_ = ((curve)->num_words);
        if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
          bse_p256_from_mont((result), (X[0]));
          bse_p256_from_mont((result) + fm_nw_, (t2));
        } else {
          bse_uECC_vli_set((result), (X[0]), fm_nw_);
          bse_uECC_vli_set((result) + fm_nw_, (t2), fm_nw_);
        }
      } while (0);
    }
  }
}
static bse_uECC_word_t bse_ct_is_zero_mask(bse_uECC_word_t v) {
  bse_uECC_word_t mask =
      (bse_uECC_word_t)(bse_ct_is_nonzero_bit(v) - (bse_uECC_word_t)1u);
  do {
    (mask) ^= ((mask) & 0) - bse_uECC_ct_barrier_zero_;
  } while (0);
  return mask;
}
static bse_uECC_word_t bse_ct_vli_is_zero_mask(const bse_uECC_word_t *vli,
                                               bse_wordcount_t num_words) {
  bse_uECC_word_t acc = 0;
  bse_wordcount_t i;
  for (i = 0; i < num_words; ++i) {
    acc |= vli[i];
  }
  return bse_ct_is_zero_mask(acc);
}
static bse_uECC_word_t bse_regularize_k(const bse_uECC_word_t *const k,
                                        bse_uECC_word_t *k0,
                                        bse_uECC_word_t *k1,
                                        bse_uECC_Curve curve) {
  bse_wordcount_t num_n_words =
      (bse_wordcount_t)(((((curve)->num_n_bits)) + ((4 * 8) - 1)) / (4 * 8));
  bse_bitcount_t num_n_bits = ((curve)->num_n_bits);
  bse_uECC_word_t carry = bse_uECC_vli_add(k0, k, curve->n, num_n_words);
  if (num_n_bits < ((bse_bitcount_t)num_n_words * 4 * 8)) {
    carry |= bse_vli_bit(k0, num_n_bits);
  }
  bse_uECC_vli_add(k1, k0, curve->n, num_n_words);
  bse_ct_cswap(k0, k1, (bse_uECC_word_t)(carry ^ 1u), num_n_words);
  return carry;
}
static int bse_EccPoint_mult_G(bse_uECC_word_t *result,
                               const bse_uECC_word_t *scalar,
                               bse_uECC_word_t *tmp1, bse_uECC_word_t *tmp2,
                               bse_uECC_Curve curve) {
  bse_uECC_word_t *k_reg, *other;
  bse_uECC_word_t *initial_Z = 0;
  (void)bse_regularize_k(scalar, tmp1, tmp2, curve);
  k_reg = tmp1;
  other = tmp2;
  if (bse_g_rng_function) {
    if (!bse_uECC_generate_random_int(other, curve->p, ((curve)->num_words))) {
      return 0;
    }
    initial_Z = other;
  }
  bse_EccPoint_mult(result, curve->G, k_reg, initial_Z,
                    (bse_bitcount_t)(((curve)->num_n_bits) + 1), curve);
  return 1;
}
static bse_uECC_word_t
bse_EccPoint_compute_public_key(bse_uECC_word_t *result,
                                const bse_uECC_word_t *private_key,
                                bse_uECC_Curve curve) {
  bse_uECC_word_t tmp1[13] = {0};
  bse_uECC_word_t tmp2[12];
  if (!bse_EccPoint_mult_G(result, private_key, tmp1, tmp2, curve)) {
    bse_clear(tmp1, sizeof tmp1);
    bse_clear(tmp2, sizeof tmp2);
    return 0;
  }
  bse_clear(tmp1, sizeof tmp1);
  bse_clear(tmp2, sizeof tmp2);
  return !bse_uECC_vli_isZero((result),
                              (bse_wordcount_t)(((curve)->num_words) * 2));
}
static void bse_curve_x_side_loaded(bse_uECC_word_t *result,
                                    const bse_uECC_word_t *x,
                                    bse_uECC_Curve curve) {
  bse_wordcount_t num_words = ((curve)->num_words);
  {
    bse_uECC_word_t mx[12];
    const bse_uECC_word_t *x_mul = x;
    if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
      bse_p256_to_mont(mx, x, curve);
      x_mul = mx;
    }
    bse_vli_field_mult(result, x_mul, x, curve);
    {
      bse_uECC_word_t a_val[12];
      if (!0) {
        bse_uECC_vli_clear(a_val, num_words);
        a_val[0] = 3;
        bse_uECC_vli_modSub(result, result, a_val, curve->p, num_words);
      }
    }
    bse_vli_field_mult(result, result, x_mul, curve);
  }
  bse_uECC_vli_modAdd(result, result, curve->b, curve->p, num_words);
}
static uint8_t bse_valid_point_internal(const bse_uECC_word_t *point,
                                        bse_uECC_Curve curve) {
  bse_uECC_word_t tmp1[12];
  bse_uECC_word_t tmp2[12];
  bse_wordcount_t num_words = ((curve)->num_words);
  const bse_uECC_word_t *coord = point;
  uint8_t i;
  for (i = 0;; ++i) {
    if (bse_uECC_vli_cmp_unsafe(curve->p, coord, num_words) != 1) {
      return 0;
    }
    if (i) {
      break;
    }
    coord += num_words;
  }
  bse_vli_field_mult(tmp1, coord, coord, curve);
  do {
    if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
      bse_p256_to_mont((tmp1), (tmp1), (curve));
    }
  } while (0);
  bse_curve_x_side_loaded((tmp2), (point), (curve));
  return (uint8_t)(bse_uECC_vli_cmp_unsafe(tmp1, tmp2, num_words) == 0);
}
static void bse_uECC_compress(const uint8_t *public_key, uint8_t *compressed,
                              bse_uECC_Curve curve) {
  bse_wordcount_t i;
  (void)curve;
  for (i = 0; i < ((curve)->num_bytes); ++i) {
    compressed[i + 1] = public_key[i];
  }
  compressed[0] =
      (uint8_t)(2u + (public_key[((curve)->num_bytes) * 2 - 1] & 0x01u));
}
static int bse_uECC_decompress(const uint8_t *compressed, uint8_t *public_key,
                               bse_uECC_Curve curve_in) {
  bse_uECC_Curve curve = (curve_in);
  bse_uECC_word_t point[12 * 2];
  bse_wordcount_t num_words = ((curve)->num_words);
  bse_wordcount_t num_bytes = ((curve)->num_bytes);
  bse_uECC_word_t *y = point + num_words;
  uint8_t ok = 0;
  if (compressed[0] == 0x02u || compressed[0] == 0x03u) {
    bse_uECC_vli_bytesToNative(point, compressed + 1, num_bytes);
    if (bse_uECC_vli_cmp_unsafe(curve->p, point, num_words) == 1) {
      bse_curve_x_side_loaded((y), (point), (curve));
      bse_mod_sqrt_default(y, curve);
      if ((y[0] & 0x01) != (compressed[0] & 0x01)) {
        bse_uECC_vli_sub(y, curve->p, y, num_words);
      }
      ok = bse_valid_point_internal((point), (curve));
    }
  }
  if (!ok) {
    bse_uECC_vli_clear(point, num_words);
    bse_uECC_vli_clear(y, num_words);
  }
  do {
    bse_uECC_vli_nativeToBytes((public_key), ((curve)->num_bytes), (point));
    bse_uECC_vli_nativeToBytes((public_key) + ((curve)->num_bytes),
                               ((curve)->num_bytes), (y));
  } while (0);
  return (int)ok;
}
static int bse_uECC_compute_public_key(const uint8_t *private_key,
                                       uint8_t *public_key,
                                       bse_uECC_Curve curve_in) {
  bse_uECC_Curve curve = (curve_in);
  bse_uECC_word_t _private[12];
  bse_uECC_word_t _public[12 * 2];
  bse_uECC_vli_bytesToNative(_private, private_key,
                             (((((curve)->num_n_bits)) + 7) / 8));
  if (bse_uECC_vli_isZero(_private, (bse_wordcount_t)(((((curve)->num_n_bits)) +
                                                       ((4 * 8) - 1)) /
                                                      (4 * 8)))) {
    bse_clear(_private, sizeof _private);
    bse_clear(_public, sizeof _public);
    return 0;
  }
  if (bse_uECC_vli_cmp(
          curve->n, _private,
          (bse_wordcount_t)(((((curve)->num_n_bits)) + ((4 * 8) - 1)) /
                            (4 * 8))) != 1) {
    bse_clear(_private, sizeof _private);
    bse_clear(_public, sizeof _public);
    return 0;
  }
  if (!bse_EccPoint_compute_public_key(_public, _private, curve)) {
    bse_clear(_private, sizeof _private);
    bse_clear(_public, sizeof _public);
    return 0;
  }
  do {
    bse_uECC_vli_nativeToBytes(((public_key)), (((curve))->num_bytes),
                               ((_public)));
    bse_uECC_vli_nativeToBytes(((public_key)) + (((curve))->num_bytes),
                               (((curve))->num_bytes),
                               ((_public) + ((curve)->num_words)));
  } while (0);
  bse_clear(_private, sizeof _private);
  bse_clear(_public, sizeof _public);
  return 1;
}
static void bse_bits2int_raw(bse_uECC_word_t *native, const uint8_t *bits,
                             unsigned bits_size, bse_uECC_Curve curve) {
  unsigned num_n_bytes = (unsigned)(((((curve)->num_n_bits)) + 7) / 8);
  unsigned num_n_words =
      (unsigned)(((((curve)->num_n_bits)) + ((4 * 8) - 1)) / (4 * 8));
  int shift;
  bse_uECC_word_t carry;
  bse_uECC_word_t *ptr;
  (void)curve;
  if (bits_size > num_n_bytes) {
    bits_size = num_n_bytes;
  }
  bse_uECC_vli_clear(native, (bse_wordcount_t)num_n_words);
  bse_uECC_vli_bytesToNative(native, bits, (int)bits_size);
  if (bits_size * 8 > (unsigned)((curve)->num_n_bits)) {
    shift = (int)(bits_size * 8 - (unsigned)((curve)->num_n_bits));
    carry = 0;
    ptr = native + num_n_words;
    while (ptr-- > native) {
      bse_uECC_word_t temp = *ptr;
      *ptr = (bse_uECC_word_t)((temp >> shift) | carry);
      carry = (bse_uECC_word_t)(temp << (32 - shift));
    }
  }
}
static void bse_bits2int(bse_uECC_word_t *native, const uint8_t *bits,
                         unsigned bits_size, bse_uECC_Curve curve) {
  bse_wordcount_t num_n_words =
      (bse_wordcount_t)(((((curve)->num_n_bits)) + ((4 * 8) - 1)) / (4 * 8));
  bse_bits2int_raw(native, bits, bits_size, curve);
  if (bse_uECC_vli_cmp_unsafe(curve->n, native, num_n_words) != 1) {
    bse_uECC_vli_sub(native, native, curve->n, num_n_words);
  }
}
static int bse_uECC_normalize_signature(uint8_t *signature,
                                        uint8_t *recovery_id,
                                        bse_uECC_Curve curve_in) {
  bse_uECC_Curve curve = (curve_in);
  bse_uECC_word_t r[12];
  bse_uECC_word_t s[12];
  bse_uECC_word_t half_n[12];
  bse_wordcount_t num_words = ((curve)->num_words);
  bse_wordcount_t num_n_words =
      (bse_wordcount_t)(((((curve)->num_n_bits)) + ((4 * 8) - 1)) / (4 * 8));
  r[num_n_words - 1] = 0;
  s[num_n_words - 1] = 0;
  bse_uECC_vli_bytesToNative(r, signature, ((curve)->num_bytes));
  bse_uECC_vli_bytesToNative(s, signature + ((curve)->num_bytes),
                             ((curve)->num_bytes));
  if (bse_uECC_vli_isZero(r, num_words) ||
      bse_uECC_vli_isZero(s, num_n_words) ||
      bse_uECC_vli_cmp_unsafe(curve->n, r, num_n_words) != 1 ||
      bse_uECC_vli_cmp_unsafe(curve->n, s, num_n_words) != 1) {
    return 0;
  }
  bse_uECC_vli_set(half_n, curve->n, num_n_words);
  bse_uECC_vli_rshift1(half_n, num_n_words);
  if (bse_uECC_vli_cmp_unsafe(s, half_n, num_n_words) == 1) {
    bse_uECC_vli_sub(s, curve->n, s, num_n_words);
    bse_uECC_vli_nativeToBytes(signature + ((curve)->num_bytes),
                               ((curve)->num_bytes), s);
    if (recovery_id) {
      *recovery_id ^= 1;
    }
  }
  return 1;
}
static bse_bitcount_t bse_smax(bse_bitcount_t a, bse_bitcount_t b) {
  return (a > b ? a : b);
}
static void bse_ecdsa_verify_u1_u2(bse_uECC_word_t *u1, bse_uECC_word_t *u2,
                                   bse_uECC_word_t *z, const bse_uECC_word_t *r,
                                   const bse_uECC_word_t *s,
                                   const uint8_t *message_hash,
                                   unsigned hash_size,
                                   bse_wordcount_t num_n_words,
                                   bse_uECC_Curve curve) {
  bse_vli_montReduce((z), (s), (curve)->n, (curve)->n_inv, (num_n_words));
  bse_s30_modinv(z, z, curve->n, num_n_words, 1);
  bse_bits2int(u1, message_hash, hash_size, curve);
  bse_vli_montMult((u1), (u1), (z), (curve)->n, (curve)->n_inv, (num_n_words));
  bse_vli_montMult((u2), (r), (z), (curve)->n, (curve)->n_inv, (num_n_words));
}
static int bse_EccPoint_verify_non_glv(bse_uECC_word_t *rx, bse_uECC_word_t *z,
                                       bse_uECC_word_t *u1, bse_uECC_word_t *u2,
                                       bse_uECC_word_t *Q,
                                       bse_uECC_Curve curve) {
  {
    bse_uECC_word_t sum[12 * 2];
    bse_uECC_word_t ry[12];
    bse_uECC_word_t tx[12];
    bse_uECC_word_t ty[12];
    bse_uECC_word_t tz[12];
    const bse_uECC_word_t *points[4];
    const bse_uECC_word_t *point;
    const bse_uECC_word_t *G_pt =
        (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1) ? bse_p256_mont_G
                                                            : (curve)->G);
    bse_wordcount_t num_words = ((curve)->num_words);
    bse_wordcount_t num_n_words =
        (bse_wordcount_t)(((((curve)->num_n_bits)) + ((4 * 8) - 1)) / (4 * 8));
    bse_bitcount_t num_bits, i;
    do {
      if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
        bse_p256_to_mont((Q), (Q), (curve));
        bse_p256_to_mont((Q) + 8, (Q) + 8, (curve));
      }
    } while (0);
    if (bse_uECC_vli_equal(Q, G_pt, num_words)) {
      if (bse_uECC_vli_equal(Q + num_words, G_pt + num_words, num_words)) {
        bse_uECC_vli_modAdd(u1, u1, u2, curve->n, num_n_words);
      } else {
        bse_uECC_vli_sub(z, curve->p, G_pt + num_words, num_words);
        if (!bse_uECC_vli_equal(Q + num_words, z, num_words)) {
          return 0;
        }
        bse_uECC_vli_modSub(u1, u1, u2, curve->n, num_n_words);
      }
      bse_uECC_vli_clear(u2, num_n_words);
      if (bse_uECC_vli_isZero(u1, num_n_words)) {
        return 0;
      }
    } else {
      bse_uECC_vli_set(sum, Q, num_words);
      bse_uECC_vli_set(sum + num_words, Q + num_words, num_words);
      bse_uECC_vli_set(tx, G_pt, num_words);
      bse_uECC_vli_set(ty, G_pt + num_words, num_words);
      bse_uECC_vli_modSub(z, sum, tx, curve->p, num_words);
      bse_XYcZ_add(tx, ty, sum, sum + num_words, tx, curve);
      bse_vli_field_inv_pub(z, curve);
      bse_apply_z(sum, sum + num_words, z, curve);
    }
    points[0] = 0;
    points[1] = G_pt;
    points[2] = Q;
    points[3] = sum;
    num_bits = bse_smax(bse_uECC_vli_numBits(u1, num_n_words),
                        bse_uECC_vli_numBits(u2, num_n_words));
    point =
        points[(!!bse_uECC_vli_testBit(u1, (bse_bitcount_t)(num_bits - 1))) |
               ((!!bse_uECC_vli_testBit(u2, (bse_bitcount_t)(num_bits - 1)))
                << 1)];
    bse_uECC_vli_set(rx, point, num_words);
    bse_uECC_vli_set(ry, point + num_words, num_words);
    bse_vli_field_set_one(z, curve);
    for (i = (bse_bitcount_t)(num_bits - 2); i >= 0; --i) {
      bse_uECC_word_t index;
      if (!bse_uECC_vli_isZero(z, num_words)) {
        bse_double_jacobian_default(rx, ry, z, curve);
      }
      index = (bse_uECC_word_t)((!!bse_uECC_vli_testBit(u1, i)) |
                                ((!!bse_uECC_vli_testBit(u2, i)) << 1));
      point = points[index];
      if (point) {
        if (bse_uECC_vli_isZero(z, num_words)) {
          bse_uECC_vli_set(rx, point, num_words);
          bse_uECC_vli_set(ry, point + num_words, num_words);
          bse_vli_field_set_one(z, curve);
        } else {
          bse_uECC_vli_set(tx, point, num_words);
          bse_uECC_vli_set(ty, point + num_words, num_words);
          bse_apply_z(tx, ty, z, curve);
          bse_uECC_vli_modSub(tz, rx, tx, curve->p, num_words);
          if (bse_uECC_vli_isZero(tz, num_words)) {
            if (bse_uECC_vli_equal(ry, ty, num_words)) {
              bse_double_jacobian_default(rx, ry, z, curve);
            } else {
              bse_uECC_vli_clear(z, num_words);
            }
          } else {
            bse_XYcZ_add(tx, ty, rx, ry, tx, curve);
            bse_vli_field_mult(z, z, tz, curve);
          }
        }
      }
    }
    return 1;
  }
}
static int bse_verify_finish(bse_uECC_word_t *rx, bse_uECC_word_t *z,
                             const bse_uECC_word_t *r,
                             bse_uECC_word_t *scratch_y, bse_uECC_Curve curve) {
  bse_wordcount_t num_words = ((curve)->num_words);
  bse_wordcount_t num_n_words =
      (bse_wordcount_t)(((((curve)->num_n_bits)) + ((4 * 8) - 1)) / (4 * 8));
  if (bse_uECC_vli_isZero(z, num_words)) {
    return 0;
  }
  bse_vli_field_inv_pub(z, curve);
  bse_apply_z(rx, scratch_y, z, curve);
  do {
    if (((curve)->curve_id == bse_uECC_CURVE_ID_SECP256R1)) {
      bse_p256_from_mont((rx), (rx));
    }
  } while (0);
  if (bse_uECC_vli_cmp_unsafe(curve->n, rx, num_n_words) != 1) {
    bse_uECC_vli_sub(rx, rx, curve->n, num_n_words);
  }
  return (int)(bse_uECC_vli_equal(rx, r, num_words));
}
static int bse_uECC_verify(const uint8_t *public_key,
                           const uint8_t *message_hash, unsigned hash_size,
                           const uint8_t *signature, bse_uECC_Curve curve_in) {
  bse_uECC_Curve curve = (curve_in);
  bse_uECC_word_t u1[12], u2[12];
  bse_uECC_word_t z[12];
  bse_uECC_word_t rx[12];
  bse_uECC_word_t r[12], s[12];
  bse_uECC_word_t _public[12 * 2];
  bse_wordcount_t num_words = ((curve)->num_words);
  bse_wordcount_t num_n_words =
      (bse_wordcount_t)(((((curve)->num_n_bits)) + ((4 * 8) - 1)) / (4 * 8));
  rx[num_n_words - 1] = 0;
  r[num_n_words - 1] = 0;
  s[num_n_words - 1] = 0;
  bse_uECC_vli_bytesToNative(r, signature, ((curve)->num_bytes));
  bse_uECC_vli_bytesToNative(s, signature + ((curve)->num_bytes),
                             ((curve)->num_bytes));
  if (bse_uECC_vli_isZero(r, num_words) || bse_uECC_vli_isZero(s, num_words)) {
    return 0;
  }
  if (bse_uECC_vli_cmp_unsafe(curve->n, r, num_n_words) != 1 ||
      bse_uECC_vli_cmp_unsafe(curve->n, s, num_n_words) != 1) {
    return 0;
  }
  do {
    bse_uECC_vli_bytesToNative((_public), (public_key), ((curve)->num_bytes));
    bse_uECC_vli_bytesToNative((_public) + ((curve)->num_words),
                               (public_key) + ((curve)->num_bytes),
                               ((curve)->num_bytes));
  } while (0);
  if (!bse_valid_point_internal((_public), (curve))) {
    return 0;
  }
  bse_ecdsa_verify_u1_u2(u1, u2, z, r, s, message_hash, hash_size, num_n_words,
                         curve);
  if (!bse_EccPoint_verify_non_glv((rx), (z), (u1), (u2), (_public), (curve))) {
    return 0;
  }
  return bse_verify_finish(rx, z, r, u1, curve);
}
typedef struct bse_br_hash_class_ bse_br_hash_class;
struct bse_br_hash_class_ {
  size_t context_size;
  uint32_t desc;
  void (*init)(const bse_br_hash_class **ctx);
  void (*update)(const bse_br_hash_class **ctx, const void *data, size_t len);
  void (*out)(const bse_br_hash_class *const *ctx, void *dst);
  uint64_t (*state)(const bse_br_hash_class *const *ctx, void *dst);
  void (*set_state)(const bse_br_hash_class **ctx, const void *stb,
                    uint64_t count);
};
typedef struct {
  const bse_br_hash_class *vtable;
  unsigned char buf[64];
  uint64_t count;
  uint32_t val[8];
} bse_br_sha224_context;
static void bse_br_sha224_update(bse_br_sha224_context *ctx, const void *data,
                                 size_t len);
static uint64_t bse_br_sha224_state(const bse_br_sha224_context *ctx,
                                    void *out);
static void bse_br_sha224_set_state(bse_br_sha224_context *ctx, const void *stb,
                                    uint64_t count);
static const bse_br_hash_class bse_br_sha256_vtable;
typedef bse_br_sha224_context bse_br_sha256_context;
static void bse_br_sha256_init(bse_br_sha256_context *ctx);
static void bse_br_sha256_out(const bse_br_sha256_context *ctx, void *out);
static const bse_br_hash_class bse_br_sha384_vtable;
typedef struct {
  const bse_br_hash_class *vtable;
  unsigned char buf[128];
  uint64_t count;
  uint64_t val[8];
} bse_br_sha384_context;
static void bse_br_sha384_init(bse_br_sha384_context *ctx);
static void bse_br_sha384_update(bse_br_sha384_context *ctx, const void *data,
                                 size_t len);
static void bse_br_sha384_out(const bse_br_sha384_context *ctx, void *out);
static uint64_t bse_br_sha384_state(const bse_br_sha384_context *ctx,
                                    void *out);
static void bse_br_sha384_set_state(bse_br_sha384_context *ctx, const void *stb,
                                    uint64_t count);
static size_t bse_br_ecdsa_raw_to_asn1(void *sig, size_t sig_len);
static size_t bse_br_ecdsa_asn1_to_raw(void *sig, size_t sig_len);
static inline void bse_br_enc32be(void *dst, uint32_t x) {
  unsigned char *buf;
  buf = dst;
  buf[0] = (unsigned char)(x >> 24);
  buf[1] = (unsigned char)(x >> 16);
  buf[2] = (unsigned char)(x >> 8);
  buf[3] = (unsigned char)x;
}
static inline uint32_t bse_br_dec32be(const void *src) {
  const unsigned char *buf;
  buf = src;
  return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
         ((uint32_t)buf[2] << 8) | (uint32_t)buf[3];
}
static inline void bse_br_enc64be(void *dst, uint64_t x) {
  unsigned char *buf;
  buf = dst;
  bse_br_enc32be(buf, (uint32_t)(x >> 32));
  bse_br_enc32be(buf + 4, (uint32_t)x);
}
static inline uint64_t bse_br_dec64be(const void *src) {
  const unsigned char *buf;
  buf = src;
  return ((uint64_t)bse_br_dec32be(buf) << 32) |
         (uint64_t)bse_br_dec32be(buf + 4);
}
static void bse_br_range_dec32be(uint32_t *v, size_t num, const void *src);
static void bse_br_range_enc32be(void *dst, const uint32_t *v, size_t num);
static void bse_br_range_dec64be(uint64_t *v, size_t num, const void *src);
static void bse_br_range_enc64be(void *dst, const uint64_t *v, size_t num);
static void bse_br_sha2small_round(const unsigned char *buf, uint32_t *val);
static void bse_br_range_dec32be(uint32_t *v, size_t num, const void *src) {
  const unsigned char *buf;
  buf = src;
  while (num-- > 0) {
    *v++ = bse_br_dec32be(buf);
    buf += 4;
  }
}
static void bse_br_range_dec64be(uint64_t *v, size_t num, const void *src) {
  const unsigned char *buf;
  buf = src;
  while (num-- > 0) {
    *v++ = bse_br_dec64be(buf);
    buf += 8;
  }
}
static void bse_br_range_enc32be(void *dst, const uint32_t *v, size_t num) {
  unsigned char *buf;
  buf = dst;
  while (num-- > 0) {
    bse_br_enc32be(buf, *v++);
    buf += 4;
  }
}
static void bse_br_range_enc64be(void *dst, const uint64_t *v, size_t num) {
  unsigned char *buf;
  buf = dst;
  while (num-- > 0) {
    bse_br_enc64be(buf, *v++);
    buf += 8;
  }
}
static const uint64_t bse_IV384[8] = {0xCBBB9D5DC1059ED8, 0x629A292A367CD507,
                                      0x9159015A3070DD17, 0x152FECD8F70E5939,
                                      0x67332667FFC00B31, 0x8EB44A8768581511,
                                      0xDB0C2E0D64F98FA7, 0x47B5481DBEFA4FA4};
static const uint64_t bse_K_big[80] = {
    0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F,
    0xE9B5DBA58189DBBC, 0x3956C25BF348B538, 0x59F111F1B605D019,
    0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118, 0xD807AA98A3030242,
    0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235,
    0xC19BF174CF692694, 0xE49B69C19EF14AD2, 0xEFBE4786384F25E3,
    0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65, 0x2DE92C6F592B0275,
    0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
    0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F,
    0xBF597FC7BEEF0EE4, 0xC6E00BF33DA88FC2, 0xD5A79147930AA725,
    0x06CA6351E003826F, 0x142929670A0E6E70, 0x27B70A8546D22FFC,
    0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
    0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6,
    0x92722C851482353B, 0xA2BFE8A14CF10364, 0xA81A664BBC423001,
    0xC24B8B70D0F89791, 0xC76C51A30654BE30, 0xD192E819D6EF5218,
    0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99,
    0x34B0BCB5E19B48A8, 0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB,
    0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3, 0x748F82EE5DEFB2FC,
    0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
    0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915,
    0xC67178F2E372532B, 0xCA273ECEEA26619C, 0xD186B8C721C0C207,
    0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178, 0x06F067AA72176FBA,
    0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B,
    0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC,
    0x431D67C49C100D4C, 0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A,
    0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817};
static void bse_sha2big_round(const unsigned char *buf, uint64_t *val) {
  int i;
  uint64_t a, b, c, d, e, f, g, h;
  uint64_t w[80];
  bse_br_range_dec64be(w, 16, buf);
  for (i = 16; i < 80; i++) {
    w[i] = ((((uint64_t)(w[i - 2]) << (64 - (19))) |
             ((uint64_t)(w[i - 2]) >> (19))) ^
            (((uint64_t)(w[i - 2]) << (64 - (61))) |
             ((uint64_t)(w[i - 2]) >> (61))) ^
            (uint64_t)((w[i - 2]) >> 6)) +
           w[i - 7] +
           ((((uint64_t)(w[i - 15]) << (64 - (1))) |
             ((uint64_t)(w[i - 15]) >> (1))) ^
            (((uint64_t)(w[i - 15]) << (64 - (8))) |
             ((uint64_t)(w[i - 15]) >> (8))) ^
            (uint64_t)((w[i - 15]) >> 7)) +
           w[i - 16];
  }
  a = val[0];
  b = val[1];
  c = val[2];
  d = val[3];
  e = val[4];
  f = val[5];
  g = val[6];
  h = val[7];
  for (i = 0; i < 80; i += 8) {
    do {
      uint64_t T1, T2;
      T1 = h +
           ((((uint64_t)(e) << (64 - (14))) | ((uint64_t)(e) >> (14))) ^
            (((uint64_t)(e) << (64 - (18))) | ((uint64_t)(e) >> (18))) ^
            (((uint64_t)(e) << (64 - (41))) | ((uint64_t)(e) >> (41)))) +
           ((((f) ^ (g)) & (e)) ^ (g)) + bse_K_big[i + 0] + w[i + 0];
      T2 = ((((uint64_t)(a) << (64 - (28))) | ((uint64_t)(a) >> (28))) ^
            (((uint64_t)(a) << (64 - (34))) | ((uint64_t)(a) >> (34))) ^
            (((uint64_t)(a) << (64 - (39))) | ((uint64_t)(a) >> (39)))) +
           (((b) & (c)) | (((b) | (c)) & (a)));
      d += T1;
      h = T1 + T2;
    } while (0);
    do {
      uint64_t T1, T2;
      T1 = g +
           ((((uint64_t)(d) << (64 - (14))) | ((uint64_t)(d) >> (14))) ^
            (((uint64_t)(d) << (64 - (18))) | ((uint64_t)(d) >> (18))) ^
            (((uint64_t)(d) << (64 - (41))) | ((uint64_t)(d) >> (41)))) +
           ((((e) ^ (f)) & (d)) ^ (f)) + bse_K_big[i + 1] + w[i + 1];
      T2 = ((((uint64_t)(h) << (64 - (28))) | ((uint64_t)(h) >> (28))) ^
            (((uint64_t)(h) << (64 - (34))) | ((uint64_t)(h) >> (34))) ^
            (((uint64_t)(h) << (64 - (39))) | ((uint64_t)(h) >> (39)))) +
           (((a) & (b)) | (((a) | (b)) & (h)));
      c += T1;
      g = T1 + T2;
    } while (0);
    do {
      uint64_t T1, T2;
      T1 = f +
           ((((uint64_t)(c) << (64 - (14))) | ((uint64_t)(c) >> (14))) ^
            (((uint64_t)(c) << (64 - (18))) | ((uint64_t)(c) >> (18))) ^
            (((uint64_t)(c) << (64 - (41))) | ((uint64_t)(c) >> (41)))) +
           ((((d) ^ (e)) & (c)) ^ (e)) + bse_K_big[i + 2] + w[i + 2];
      T2 = ((((uint64_t)(g) << (64 - (28))) | ((uint64_t)(g) >> (28))) ^
            (((uint64_t)(g) << (64 - (34))) | ((uint64_t)(g) >> (34))) ^
            (((uint64_t)(g) << (64 - (39))) | ((uint64_t)(g) >> (39)))) +
           (((h) & (a)) | (((h) | (a)) & (g)));
      b += T1;
      f = T1 + T2;
    } while (0);
    do {
      uint64_t T1, T2;
      T1 = e +
           ((((uint64_t)(b) << (64 - (14))) | ((uint64_t)(b) >> (14))) ^
            (((uint64_t)(b) << (64 - (18))) | ((uint64_t)(b) >> (18))) ^
            (((uint64_t)(b) << (64 - (41))) | ((uint64_t)(b) >> (41)))) +
           ((((c) ^ (d)) & (b)) ^ (d)) + bse_K_big[i + 3] + w[i + 3];
      T2 = ((((uint64_t)(f) << (64 - (28))) | ((uint64_t)(f) >> (28))) ^
            (((uint64_t)(f) << (64 - (34))) | ((uint64_t)(f) >> (34))) ^
            (((uint64_t)(f) << (64 - (39))) | ((uint64_t)(f) >> (39)))) +
           (((g) & (h)) | (((g) | (h)) & (f)));
      a += T1;
      e = T1 + T2;
    } while (0);
    do {
      uint64_t T1, T2;
      T1 = d +
           ((((uint64_t)(a) << (64 - (14))) | ((uint64_t)(a) >> (14))) ^
            (((uint64_t)(a) << (64 - (18))) | ((uint64_t)(a) >> (18))) ^
            (((uint64_t)(a) << (64 - (41))) | ((uint64_t)(a) >> (41)))) +
           ((((b) ^ (c)) & (a)) ^ (c)) + bse_K_big[i + 4] + w[i + 4];
      T2 = ((((uint64_t)(e) << (64 - (28))) | ((uint64_t)(e) >> (28))) ^
            (((uint64_t)(e) << (64 - (34))) | ((uint64_t)(e) >> (34))) ^
            (((uint64_t)(e) << (64 - (39))) | ((uint64_t)(e) >> (39)))) +
           (((f) & (g)) | (((f) | (g)) & (e)));
      h += T1;
      d = T1 + T2;
    } while (0);
    do {
      uint64_t T1, T2;
      T1 = c +
           ((((uint64_t)(h) << (64 - (14))) | ((uint64_t)(h) >> (14))) ^
            (((uint64_t)(h) << (64 - (18))) | ((uint64_t)(h) >> (18))) ^
            (((uint64_t)(h) << (64 - (41))) | ((uint64_t)(h) >> (41)))) +
           ((((a) ^ (b)) & (h)) ^ (b)) + bse_K_big[i + 5] + w[i + 5];
      T2 = ((((uint64_t)(d) << (64 - (28))) | ((uint64_t)(d) >> (28))) ^
            (((uint64_t)(d) << (64 - (34))) | ((uint64_t)(d) >> (34))) ^
            (((uint64_t)(d) << (64 - (39))) | ((uint64_t)(d) >> (39)))) +
           (((e) & (f)) | (((e) | (f)) & (d)));
      g += T1;
      c = T1 + T2;
    } while (0);
    do {
      uint64_t T1, T2;
      T1 = b +
           ((((uint64_t)(g) << (64 - (14))) | ((uint64_t)(g) >> (14))) ^
            (((uint64_t)(g) << (64 - (18))) | ((uint64_t)(g) >> (18))) ^
            (((uint64_t)(g) << (64 - (41))) | ((uint64_t)(g) >> (41)))) +
           ((((h) ^ (a)) & (g)) ^ (a)) + bse_K_big[i + 6] + w[i + 6];
      T2 = ((((uint64_t)(c) << (64 - (28))) | ((uint64_t)(c) >> (28))) ^
            (((uint64_t)(c) << (64 - (34))) | ((uint64_t)(c) >> (34))) ^
            (((uint64_t)(c) << (64 - (39))) | ((uint64_t)(c) >> (39)))) +
           (((d) & (e)) | (((d) | (e)) & (c)));
      f += T1;
      b = T1 + T2;
    } while (0);
    do {
      uint64_t T1, T2;
      T1 = a +
           ((((uint64_t)(f) << (64 - (14))) | ((uint64_t)(f) >> (14))) ^
            (((uint64_t)(f) << (64 - (18))) | ((uint64_t)(f) >> (18))) ^
            (((uint64_t)(f) << (64 - (41))) | ((uint64_t)(f) >> (41)))) +
           ((((g) ^ (h)) & (f)) ^ (h)) + bse_K_big[i + 7] + w[i + 7];
      T2 = ((((uint64_t)(b) << (64 - (28))) | ((uint64_t)(b) >> (28))) ^
            (((uint64_t)(b) << (64 - (34))) | ((uint64_t)(b) >> (34))) ^
            (((uint64_t)(b) << (64 - (39))) | ((uint64_t)(b) >> (39)))) +
           (((c) & (d)) | (((c) | (d)) & (b)));
      e += T1;
      a = T1 + T2;
    } while (0);
  }
  val[0] += a;
  val[1] += b;
  val[2] += c;
  val[3] += d;
  val[4] += e;
  val[5] += f;
  val[6] += g;
  val[7] += h;
}
static void bse_sha2big_update(bse_br_sha384_context *cc, const void *data,
                               size_t len) {
  const unsigned char *buf;
  size_t ptr;
  buf = data;
  ptr = (size_t)cc->count & 127;
  cc->count += (uint64_t)len;
  while (len > 0) {
    size_t clen;
    clen = 128 - ptr;
    if (clen > len) {
      clen = len;
    }
    memcpy(cc->buf + ptr, buf, clen);
    ptr += clen;
    buf += clen;
    len -= clen;
    if (ptr == 128) {
      bse_sha2big_round(cc->buf, cc->val);
      ptr = 0;
    }
  }
}
static void bse_sha2big_out(const bse_br_sha384_context *cc, void *dst,
                            int num) {
  unsigned char buf[128];
  uint64_t val[8];
  size_t ptr;
  ptr = (size_t)cc->count & 127;
  memcpy(buf, cc->buf, ptr);
  memcpy(val, cc->val, sizeof val);
  buf[ptr++] = 0x80;
  if (ptr > 112) {
    memset(buf + ptr, 0, 128 - ptr);
    bse_sha2big_round(buf, val);
    memset(buf, 0, 112);
  } else {
    memset(buf + ptr, 0, 112 - ptr);
  }
  bse_br_enc64be(buf + 112, cc->count >> 61);
  bse_br_enc64be(buf + 120, cc->count << 3);
  bse_sha2big_round(buf, val);
  bse_br_range_enc64be(dst, val, num);
}
static void bse_br_sha384_init(bse_br_sha384_context *cc) {
  cc->vtable = &bse_br_sha384_vtable;
  memcpy(cc->val, bse_IV384, sizeof bse_IV384);
  cc->count = 0;
}
static void bse_br_sha384_update(bse_br_sha384_context *cc, const void *data,
                                 size_t len) {
  bse_sha2big_update(cc, data, len);
}
static void bse_br_sha384_out(const bse_br_sha384_context *cc, void *dst) {
  bse_sha2big_out(cc, dst, 6);
}
static uint64_t bse_br_sha384_state(const bse_br_sha384_context *cc,
                                    void *dst) {
  bse_br_range_enc64be(dst, cc->val, 8);
  return cc->count;
}
static void bse_br_sha384_set_state(bse_br_sha384_context *cc, const void *stb,
                                    uint64_t count) {
  bse_br_range_dec64be(cc->val, 8, stb);
  cc->count = count;
}
static const bse_br_hash_class bse_br_sha384_vtable = {
    sizeof(bse_br_sha384_context),
    ((uint32_t)(5) << 0) | ((uint32_t)(48) << 8) | ((uint32_t)(64) << 15) |
        ((uint32_t)(7) << 23) | ((uint32_t)1 << 28) | ((uint32_t)1 << 30) |
        ((uint32_t)1 << 29),
    (void (*)(const bse_br_hash_class **))&bse_br_sha384_init,
    (void (*)(const bse_br_hash_class **, const void *,
              size_t))&bse_br_sha384_update,
    (void (*)(const bse_br_hash_class *const *, void *))&bse_br_sha384_out,
    (uint64_t (*)(const bse_br_hash_class *const *,
                  void *))&bse_br_sha384_state,
    (void (*)(const bse_br_hash_class **, const void *,
              uint64_t))&bse_br_sha384_set_state};
static const uint32_t bse_br_sha256_IV[8] = {0x6A09E667, 0xBB67AE85, 0x3C6EF372,
                                             0xA54FF53A, 0x510E527F, 0x9B05688C,
                                             0x1F83D9AB, 0x5BE0CD19};
static const uint32_t bse_K[64] = {
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2};
static void bse_br_sha2small_round(const unsigned char *buf, uint32_t *val) {
  int i;
  uint32_t a, b, c, d, e, f, g, h;
  uint32_t w[64];
  bse_br_range_dec32be(w, 16, buf);
  for (i = 16; i < 64; i++) {
    w[i] = ((((uint32_t)(w[i - 2]) << (32 - (17))) |
             ((uint32_t)(w[i - 2]) >> (17))) ^
            (((uint32_t)(w[i - 2]) << (32 - (19))) |
             ((uint32_t)(w[i - 2]) >> (19))) ^
            (uint32_t)((w[i - 2]) >> 10)) +
           w[i - 7] +
           ((((uint32_t)(w[i - 15]) << (32 - (7))) |
             ((uint32_t)(w[i - 15]) >> (7))) ^
            (((uint32_t)(w[i - 15]) << (32 - (18))) |
             ((uint32_t)(w[i - 15]) >> (18))) ^
            (uint32_t)((w[i - 15]) >> 3)) +
           w[i - 16];
  }
  a = val[0];
  b = val[1];
  c = val[2];
  d = val[3];
  e = val[4];
  f = val[5];
  g = val[6];
  h = val[7];
  for (i = 0; i < 64; i += 8) {
    do {
      uint32_t T1, T2;
      T1 = h +
           ((((uint32_t)(e) << (32 - (6))) | ((uint32_t)(e) >> (6))) ^
            (((uint32_t)(e) << (32 - (11))) | ((uint32_t)(e) >> (11))) ^
            (((uint32_t)(e) << (32 - (25))) | ((uint32_t)(e) >> (25)))) +
           ((((f) ^ (g)) & (e)) ^ (g)) + bse_K[i + 0] + w[i + 0];
      T2 = ((((uint32_t)(a) << (32 - (2))) | ((uint32_t)(a) >> (2))) ^
            (((uint32_t)(a) << (32 - (13))) | ((uint32_t)(a) >> (13))) ^
            (((uint32_t)(a) << (32 - (22))) | ((uint32_t)(a) >> (22)))) +
           (((b) & (c)) | (((b) | (c)) & (a)));
      d += T1;
      h = T1 + T2;
    } while (0);
    do {
      uint32_t T1, T2;
      T1 = g +
           ((((uint32_t)(d) << (32 - (6))) | ((uint32_t)(d) >> (6))) ^
            (((uint32_t)(d) << (32 - (11))) | ((uint32_t)(d) >> (11))) ^
            (((uint32_t)(d) << (32 - (25))) | ((uint32_t)(d) >> (25)))) +
           ((((e) ^ (f)) & (d)) ^ (f)) + bse_K[i + 1] + w[i + 1];
      T2 = ((((uint32_t)(h) << (32 - (2))) | ((uint32_t)(h) >> (2))) ^
            (((uint32_t)(h) << (32 - (13))) | ((uint32_t)(h) >> (13))) ^
            (((uint32_t)(h) << (32 - (22))) | ((uint32_t)(h) >> (22)))) +
           (((a) & (b)) | (((a) | (b)) & (h)));
      c += T1;
      g = T1 + T2;
    } while (0);
    do {
      uint32_t T1, T2;
      T1 = f +
           ((((uint32_t)(c) << (32 - (6))) | ((uint32_t)(c) >> (6))) ^
            (((uint32_t)(c) << (32 - (11))) | ((uint32_t)(c) >> (11))) ^
            (((uint32_t)(c) << (32 - (25))) | ((uint32_t)(c) >> (25)))) +
           ((((d) ^ (e)) & (c)) ^ (e)) + bse_K[i + 2] + w[i + 2];
      T2 = ((((uint32_t)(g) << (32 - (2))) | ((uint32_t)(g) >> (2))) ^
            (((uint32_t)(g) << (32 - (13))) | ((uint32_t)(g) >> (13))) ^
            (((uint32_t)(g) << (32 - (22))) | ((uint32_t)(g) >> (22)))) +
           (((h) & (a)) | (((h) | (a)) & (g)));
      b += T1;
      f = T1 + T2;
    } while (0);
    do {
      uint32_t T1, T2;
      T1 = e +
           ((((uint32_t)(b) << (32 - (6))) | ((uint32_t)(b) >> (6))) ^
            (((uint32_t)(b) << (32 - (11))) | ((uint32_t)(b) >> (11))) ^
            (((uint32_t)(b) << (32 - (25))) | ((uint32_t)(b) >> (25)))) +
           ((((c) ^ (d)) & (b)) ^ (d)) + bse_K[i + 3] + w[i + 3];
      T2 = ((((uint32_t)(f) << (32 - (2))) | ((uint32_t)(f) >> (2))) ^
            (((uint32_t)(f) << (32 - (13))) | ((uint32_t)(f) >> (13))) ^
            (((uint32_t)(f) << (32 - (22))) | ((uint32_t)(f) >> (22)))) +
           (((g) & (h)) | (((g) | (h)) & (f)));
      a += T1;
      e = T1 + T2;
    } while (0);
    do {
      uint32_t T1, T2;
      T1 = d +
           ((((uint32_t)(a) << (32 - (6))) | ((uint32_t)(a) >> (6))) ^
            (((uint32_t)(a) << (32 - (11))) | ((uint32_t)(a) >> (11))) ^
            (((uint32_t)(a) << (32 - (25))) | ((uint32_t)(a) >> (25)))) +
           ((((b) ^ (c)) & (a)) ^ (c)) + bse_K[i + 4] + w[i + 4];
      T2 = ((((uint32_t)(e) << (32 - (2))) | ((uint32_t)(e) >> (2))) ^
            (((uint32_t)(e) << (32 - (13))) | ((uint32_t)(e) >> (13))) ^
            (((uint32_t)(e) << (32 - (22))) | ((uint32_t)(e) >> (22)))) +
           (((f) & (g)) | (((f) | (g)) & (e)));
      h += T1;
      d = T1 + T2;
    } while (0);
    do {
      uint32_t T1, T2;
      T1 = c +
           ((((uint32_t)(h) << (32 - (6))) | ((uint32_t)(h) >> (6))) ^
            (((uint32_t)(h) << (32 - (11))) | ((uint32_t)(h) >> (11))) ^
            (((uint32_t)(h) << (32 - (25))) | ((uint32_t)(h) >> (25)))) +
           ((((a) ^ (b)) & (h)) ^ (b)) + bse_K[i + 5] + w[i + 5];
      T2 = ((((uint32_t)(d) << (32 - (2))) | ((uint32_t)(d) >> (2))) ^
            (((uint32_t)(d) << (32 - (13))) | ((uint32_t)(d) >> (13))) ^
            (((uint32_t)(d) << (32 - (22))) | ((uint32_t)(d) >> (22)))) +
           (((e) & (f)) | (((e) | (f)) & (d)));
      g += T1;
      c = T1 + T2;
    } while (0);
    do {
      uint32_t T1, T2;
      T1 = b +
           ((((uint32_t)(g) << (32 - (6))) | ((uint32_t)(g) >> (6))) ^
            (((uint32_t)(g) << (32 - (11))) | ((uint32_t)(g) >> (11))) ^
            (((uint32_t)(g) << (32 - (25))) | ((uint32_t)(g) >> (25)))) +
           ((((h) ^ (a)) & (g)) ^ (a)) + bse_K[i + 6] + w[i + 6];
      T2 = ((((uint32_t)(c) << (32 - (2))) | ((uint32_t)(c) >> (2))) ^
            (((uint32_t)(c) << (32 - (13))) | ((uint32_t)(c) >> (13))) ^
            (((uint32_t)(c) << (32 - (22))) | ((uint32_t)(c) >> (22)))) +
           (((d) & (e)) | (((d) | (e)) & (c)));
      f += T1;
      b = T1 + T2;
    } while (0);
    do {
      uint32_t T1, T2;
      T1 = a +
           ((((uint32_t)(f) << (32 - (6))) | ((uint32_t)(f) >> (6))) ^
            (((uint32_t)(f) << (32 - (11))) | ((uint32_t)(f) >> (11))) ^
            (((uint32_t)(f) << (32 - (25))) | ((uint32_t)(f) >> (25)))) +
           ((((g) ^ (h)) & (f)) ^ (h)) + bse_K[i + 7] + w[i + 7];
      T2 = ((((uint32_t)(b) << (32 - (2))) | ((uint32_t)(b) >> (2))) ^
            (((uint32_t)(b) << (32 - (13))) | ((uint32_t)(b) >> (13))) ^
            (((uint32_t)(b) << (32 - (22))) | ((uint32_t)(b) >> (22)))) +
           (((c) & (d)) | (((c) | (d)) & (b)));
      e += T1;
      a = T1 + T2;
    } while (0);
  }
  val[0] += a;
  val[1] += b;
  val[2] += c;
  val[3] += d;
  val[4] += e;
  val[5] += f;
  val[6] += g;
  val[7] += h;
}
static void bse_sha2small_update(bse_br_sha224_context *cc, const void *data,
                                 size_t len) {
  const unsigned char *buf;
  size_t ptr;
  buf = data;
  ptr = (size_t)cc->count & 63;
  cc->count += (uint64_t)len;
  while (len > 0) {
    size_t clen;
    clen = 64 - ptr;
    if (clen > len) {
      clen = len;
    }
    memcpy(cc->buf + ptr, buf, clen);
    ptr += clen;
    buf += clen;
    len -= clen;
    if (ptr == 64) {
      bse_br_sha2small_round(cc->buf, cc->val);
      ptr = 0;
    }
  }
}
static void bse_sha2small_out(const bse_br_sha224_context *cc, void *dst,
                              int num) {
  unsigned char buf[64];
  uint32_t val[8];
  size_t ptr;
  ptr = (size_t)cc->count & 63;
  memcpy(buf, cc->buf, ptr);
  memcpy(val, cc->val, sizeof val);
  buf[ptr++] = 0x80;
  if (ptr > 56) {
    memset(buf + ptr, 0, 64 - ptr);
    bse_br_sha2small_round(buf, val);
    memset(buf, 0, 56);
  } else {
    memset(buf + ptr, 0, 56 - ptr);
  }
  bse_br_enc64be(buf + 56, cc->count << 3);
  bse_br_sha2small_round(buf, val);
  bse_br_range_enc32be(dst, val, num);
}
static void bse_br_sha224_update(bse_br_sha224_context *cc, const void *data,
                                 size_t len) {
  bse_sha2small_update(cc, data, len);
}
static uint64_t bse_br_sha224_state(const bse_br_sha224_context *cc,
                                    void *dst) {
  bse_br_range_enc32be(dst, cc->val, 8);
  return cc->count;
}
static void bse_br_sha224_set_state(bse_br_sha224_context *cc, const void *stb,
                                    uint64_t count) {
  bse_br_range_dec32be(cc->val, 8, stb);
  cc->count = count;
}
static void bse_br_sha256_init(bse_br_sha256_context *cc) {
  cc->vtable = &bse_br_sha256_vtable;
  memcpy(cc->val, bse_br_sha256_IV, sizeof cc->val);
  cc->count = 0;
}
static void bse_br_sha256_out(const bse_br_sha256_context *cc, void *dst) {
  bse_sha2small_out(cc, dst, 8);
}
static const bse_br_hash_class bse_br_sha256_vtable = {
    sizeof(bse_br_sha256_context),
    ((uint32_t)(4) << 0) | ((uint32_t)(32) << 8) | ((uint32_t)(32) << 15) |
        ((uint32_t)(6) << 23) | ((uint32_t)1 << 28) | ((uint32_t)1 << 30),
    (void (*)(const bse_br_hash_class **))&bse_br_sha256_init,
    (void (*)(const bse_br_hash_class **, const void *,
              size_t))&bse_br_sha224_update,
    (void (*)(const bse_br_hash_class *const *, void *))&bse_br_sha256_out,
    (uint64_t (*)(const bse_br_hash_class *const *,
                  void *))&bse_br_sha224_state,
    (void (*)(const bse_br_hash_class **, const void *,
              uint64_t))&bse_br_sha224_set_state};
static size_t bse_br_ecdsa_asn1_to_raw(void *sig, size_t sig_len) {
  unsigned char *buf, *r, *s;
  size_t zlen, rlen, slen, off;
  unsigned char tmp[254];
  buf = sig;
  if (sig_len < 8) {
    return 0;
  }
  if (buf[0] != 0x30) {
    return 0;
  }
  zlen = buf[1];
  if (zlen > 0x80) {
    if (zlen != 0x81) {
      return 0;
    }
    zlen = buf[2];
    if (zlen != sig_len - 3) {
      return 0;
    }
    off = 3;
  } else {
    if (zlen != sig_len - 2) {
      return 0;
    }
    off = 2;
  }
  if (buf[off++] != 0x02) {
    return 0;
  }
  rlen = buf[off++];
  if (rlen >= 0x80) {
    return 0;
  }
  r = buf + off;
  off += rlen;
  if (off + 2 > sig_len) {
    return 0;
  }
  if (buf[off++] != 0x02) {
    return 0;
  }
  slen = buf[off++];
  if (slen >= 0x80 || slen != sig_len - off) {
    return 0;
  }
  s = buf + off;
  while (rlen > 0 && *r == 0) {
    rlen--;
    r++;
  }
  while (slen > 0 && *s == 0) {
    slen--;
    s++;
  }
  zlen = rlen > slen ? rlen : slen;
  sig_len = zlen << 1;
  memset(tmp, 0, sig_len);
  memcpy(tmp + zlen - rlen, r, rlen);
  memcpy(tmp + sig_len - slen, s, slen);
  memcpy(sig, tmp, sig_len);
  return sig_len;
}
static size_t bse_asn1_int_length(const unsigned char *x, size_t xlen) {
  while (xlen > 0 && *x == 0) {
    x++;
    xlen--;
  }
  if (xlen == 0 || *x >= 0x80) {
    xlen++;
  }
  return xlen;
}
static size_t bse_br_ecdsa_raw_to_asn1(void *sig, size_t sig_len) {
  unsigned char *buf;
  size_t hlen, rlen, slen, zlen, off;
  unsigned char tmp[257];
  buf = sig;
  if ((sig_len & 1) != 0) {
    return 0;
  }
  hlen = sig_len >> 1;
  rlen = bse_asn1_int_length(buf, hlen);
  slen = bse_asn1_int_length(buf + hlen, hlen);
  if (rlen > 125 || slen > 125) {
    return 0;
  }
  tmp[0] = 0x30;
  zlen = rlen + slen + 4;
  if (zlen >= 0x80) {
    tmp[1] = 0x81;
    tmp[2] = zlen;
    off = 3;
  } else {
    tmp[1] = zlen;
    off = 2;
  }
  tmp[off++] = 0x02;
  tmp[off++] = rlen;
  if (rlen > hlen) {
    tmp[off] = 0x00;
    memcpy(tmp + off + 1, buf, hlen);
  } else {
    memcpy(tmp + off, buf + hlen - rlen, rlen);
  }
  off += rlen;
  tmp[off++] = 0x02;
  tmp[off++] = slen;
  if (slen > hlen) {
    tmp[off] = 0x00;
    memcpy(tmp + off + 1, buf + hlen, hlen);
  } else {
    memcpy(tmp + off, buf + sig_len - slen, slen);
  }
  off += slen;
  memcpy(sig, tmp, off);
  return off;
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
#endif

/* ===========================================================================
 * 46_ecdsa.inc
 * ======================================================================== */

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

/* ===========================================================================
 * 47_chain.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Signature chain
 *
 * A Biscuit is a chain: the root key signs the authority block together with
 * the key that will sign the next one, and so on. Verification walks that
 * chain from the root outwards, and finishes by proving that whoever holds
 * the token also holds the last private key -- or, for a sealed token, that
 * nobody can extend it any further.
 *
 * The payloads below are byte-exact reproductions of what the reference
 * implementation signs. They are built as a list of spans and hashed in
 * order, never concatenated: the block data is the largest thing in a token,
 * and copying it to hash it would put a buffer the size of the input into a
 * library that does not allocate.
 *
 * One divergence is worth recording. For payload version 0 the specification
 * text lists the order as data, next key, algorithm; the reference
 * implementation writes data, algorithm, next key. The code is what tokens in
 * the wild are signed with, so the code is what is reproduced here. The
 * specification's own conformance samples agree with the code.
 * ------------------------------------------------------------------------ */

/* Payload markers, spelled out rather than assembled, so they can be compared
 * against the specification by eye. The leading and trailing NUL bytes are
 * part of each marker: they are what stops a crafted block from containing
 * text that impersonates a field boundary. */
#define BS_MARK_BLOCK "\0BLOCK\0\0VERSION\0"
#define BS_MARK_PAYLOAD "\0PAYLOAD\0"
#define BS_MARK_ALGORITHM "\0ALGORITHM\0"
#define BS_MARK_NEXTKEY "\0NEXTKEY\0"
#define BS_MARK_PREVSIG "\0PREVSIG\0"
#define BS_MARK_EXTERNALSIG "\0EXTERNALSIG\0"
#define BS_MARK_EXTERNAL "\0EXTERNAL\0\0VERSION\0"

/* A marker span. sizeof - 1 drops the terminator the compiler adds, not the
 * NUL that belongs to the marker itself. */
#define BS_MARK(lit) bs_span_make("" lit, sizeof(lit) - 1U)

static void bs_le32(uint8_t out[4], uint32_t v) {
  out[0] = (uint8_t)(v & 0xFFU);
  out[1] = (uint8_t)((v >> 8U) & 0xFFU);
  out[2] = (uint8_t)((v >> 16U) & 0xFFU);
  out[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

/* Build the payload a block's signature covers.
 *
 * `prev_sig` is empty for the authority block, which has no predecessor. In
 * payload version 1 that is load-bearing: the authority's payload has no
 * PREVSIG section, so an authority signature cannot be replayed in any other
 * position or any other token.
 *
 * Version 0 gives no such guarantee. There, the authority and appended
 * payloads are identical by construction -- data, algorithm, next key, with
 * nothing naming the position -- which is exactly the weakness version 1
 * exists to close. Reproduced here because tokens signed that way exist, not
 * because it is sound. */
static bs_status bs_block_payload(const bs_signed_block *b, bs_span prev_sig,
                                  int is_authority, uint8_t ver_le[4],
                                  uint8_t alg_le[4], bs_span *parts,
                                  size_t *count) {
  size_t n = 0;

  bs_le32(ver_le, b->version);
  bs_le32(alg_le, (uint32_t)b->next_key.alg);

  if (b->version == 0U) {
    /* Deprecated, and reproduced only because tokens signed this way exist.
     * Note the order: data, algorithm, next key -- see the file header. */
    parts[n++] = b->block;
    if (b->has_external) {
      parts[n++] = b->external_signature;
    }
    parts[n++] = bs_span_make(alg_le, 4U);
    parts[n++] = b->next_key.key;
    *count = n;
    return BS_OK;
  }

  if (b->version != 1U) {
    /* A version this build does not know how to hash. Refused rather than
     * guessed: a signature checked against the wrong payload is not a
     * signature check at all. */
    return BS_ERR_UNSUPPORTED;
  }

  parts[n++] = BS_MARK(BS_MARK_BLOCK);
  parts[n++] = bs_span_make(ver_le, 4U);
  parts[n++] = BS_MARK(BS_MARK_PAYLOAD);
  parts[n++] = b->block;
  parts[n++] = BS_MARK(BS_MARK_ALGORITHM);
  parts[n++] = bs_span_make(alg_le, 4U);
  parts[n++] = BS_MARK(BS_MARK_NEXTKEY);
  parts[n++] = b->next_key.key;

  if (!is_authority) {
    parts[n++] = BS_MARK(BS_MARK_PREVSIG);
    parts[n++] = prev_sig;
    if (b->has_external) {
      parts[n++] = BS_MARK(BS_MARK_EXTERNALSIG);
      parts[n++] = b->external_signature;
    }
  }

  BS_ASSERT(n <= BS_MAX_SIG_PARTS);
  *count = n;
  return BS_OK;
}

/* The payload a third-party signature covers.
 *
 * It deliberately does not name the next key: a third party signs its own
 * block and the chain position it was handed, so its signature says "I
 * authored this block, here" and nothing about what comes after. */
static bs_status bs_external_payload(const bs_signed_block *b, bs_span prev_sig,
                                     uint8_t ver_le[4], bs_span *parts,
                                     size_t *count) {
  size_t n = 0;

  if (b->version != 1U) {
    /* External signature payload v0 is withdrawn by the specification, and
     * the container decoder already refuses a third-party block that is not
     * version 1. */
    return BS_ERR_UNSUPPORTED;
  }

  bs_le32(ver_le, b->version);
  parts[n++] = BS_MARK(BS_MARK_EXTERNAL);
  parts[n++] = bs_span_make(ver_le, 4U);
  parts[n++] = BS_MARK(BS_MARK_PAYLOAD);
  parts[n++] = b->block;
  parts[n++] = BS_MARK(BS_MARK_PREVSIG);
  parts[n++] = prev_sig;

  BS_ASSERT(n <= BS_MAX_SIG_PARTS);
  *count = n;
  return BS_OK;
}

#define BS_KNOWN_ALGORITHMS (BS_ALLOW_ED25519 | BS_ALLOW_P256 | BS_ALLOW_P384)

/* The decoder applies policy before dispatching to any signature provider. */
static bs_status bs_algorithm_status(bs_alg alg, unsigned int allowed) {
  switch (alg) {
  case BS_ALG_ED25519:
    return (allowed & BS_ALLOW_ED25519) != 0U ? BS_OK : BS_ERR_DISABLED;
  case BS_ALG_SECP256R1:
    if ((allowed & BS_ALLOW_P256) == 0U) {
      return BS_ERR_DISABLED;
    }
#ifdef BISCUIT_WITH_P256
    return BS_OK;
#else
    return BS_ERR_UNSUPPORTED;
#endif
  case BS_ALG_SECP384R1:
    if ((allowed & BS_ALLOW_P384) == 0U) {
      return BS_ERR_DISABLED;
    }
#ifdef BISCUIT_WITH_P384
    return BS_OK;
#else
    return BS_ERR_UNSUPPORTED;
#endif
  default:
    return BS_ERR_UNSUPPORTED;
  }
}

static size_t bs_secret_width(bs_alg alg) {
  return alg == BS_ALG_SECP384R1 ? 48U : 32U;
}

static int bs_signature_size(bs_alg alg, size_t n) {
  if (alg == BS_ALG_ED25519) {
    return n == BS_ED25519_SIG_LEN;
  }
  return n >= 8U && n <= (alg == BS_ALG_SECP384R1 ? BS_EC_MAX_DER : 72U);
}

static bs_status bs_verify_parts(bs_public_key key, bs_span sig,
                                 const bs_span *parts, size_t count) {
  if (key.key.p == NULL || sig.p == NULL ||
      !bs_signature_size(key.alg, sig.n)) {
    return BS_ERR_SIGNATURE;
  }
  if (key.alg == BS_ALG_ED25519) {
    return bs_ed25519_verify_parts(key.key, sig, parts, count);
  }
#ifdef BISCUIT_WITH_P384
  if (bs_algorithm_status(key.alg, BS_KNOWN_ALGORITHMS) == BS_OK) {
    return bs_ec_verify_parts(key, sig, parts, count);
  }
#endif
  return BS_ERR_UNSUPPORTED;
}

/* Verify a token's signature chain against a root public key.
 *
 * Returns BS_OK only when every block verifies, every external signature
 * verifies, and the proof at the end matches. Any other status means the
 * token is not authentic; none of them means "probably fine".
 *
 * This says nothing about whether the token authorizes anything. That is the
 * authorizer's question, and keeping the two apart is what stops a caller
 * from treating a well-formed token as an authorized one. */
static bs_status bs_verify_chain(const bs_token *t, bs_public_key root_key) {
  bs_span parts[BS_MAX_SIG_PARTS];
  uint8_t ver_le[4];
  uint8_t alg_le[4];
  bs_public_key current = root_key;
  bs_span prev_sig = bs_span_make(NULL, 0);
  size_t i;

  if (t == NULL || t->blocks == NULL || t->block_count == 0U) {
    return BS_ERR_ARGUMENT;
  }
  if (root_key.key.p == NULL || (root_key.alg == BS_ALG_ED25519 &&
                                 root_key.key.n != BS_ED25519_PUBKEY_LEN)) {
    return BS_ERR_UNSUPPORTED;
  }

  for (i = 0; i < t->block_count; i++) {
    const bs_signed_block *b = &t->blocks[i];
    size_t count = 0;
    bs_status st;

    st =
        bs_block_payload(b, prev_sig, (i == 0U), ver_le, alg_le, parts, &count);
    if (st != BS_OK) {
      return st;
    }
    st = bs_verify_parts(current, b->signature, parts, count);
    if (st != BS_OK) {
      return st;
    }

    if (b->has_external) {
      st = bs_external_payload(b, prev_sig, ver_le, parts, &count);
      if (st != BS_OK) {
        return st;
      }
      st =
          bs_verify_parts(b->external_key, b->external_signature, parts, count);
      if (st != BS_OK) {
        return st;
      }
    }

    current = b->next_key;
    prev_sig = b->signature;
  }

  if (t->sealed) {
    /* A sealed token proves that no further block can be appended: the last
     * private key was used once more, over the last block, and then discarded.
     * The payload is the seal payload, which has no version marker. */
    const bs_signed_block *last = &t->blocks[t->block_count - 1U];
    size_t n = 0;
    bs_le32(alg_le, (uint32_t)last->next_key.alg);
    parts[n++] = last->block;
    parts[n++] = bs_span_make(alg_le, 4U);
    parts[n++] = last->next_key.key;
    parts[n++] = last->signature;
    return bs_verify_parts(current, t->proof, parts, n);
  }

  /* An open token carries the next private key, so that the holder can
   * attenuate it. Checking that it matches the last public key is what proves
   * the token was not truncated: lopping off the final block would leave a
   * proof that belongs to a key no longer in the chain. */
  if (current.alg != BS_ALG_ED25519) {
#ifdef BISCUIT_WITH_P384
    return bs_ec_verify_proof(current, t->proof);
#else
    return BS_ERR_UNSUPPORTED;
#endif
  }
  {
    uint8_t derived[BS_ED25519_PUBKEY_LEN];
    bs_status st = bs_ed25519_public_from_secret(t->proof, derived);
    if (st != BS_OK) {
      return st;
    }
    if (!bs_span_eq(bs_span_make(derived, sizeof derived), current.key)) {
      return BS_ERR_SIGNATURE;
    }
  }
  return BS_OK;
}

BS_API bs_status bs_token_verify(const bs_token *t, bs_span root_key) {
  const bs_public_key ed = {BS_ALG_ED25519, root_key};
  return bs_verify_chain(t, ed);
}

/* ===========================================================================
 * 50_pb.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Protocol Buffers wire format
 *
 * Just enough of proto2 to read the Biscuit schema, and deliberately no more.
 * There is no descriptor, no reflection and no generated code: the schema is
 * small, fixed, and read by hand in the decoders above. A generic protobuf
 * library would be larger than the whole of this one.
 *
 * This is the only code in the library that sees bytes an attacker chose. It
 * is written to be read: no state machine, no jump table, one function per
 * wire concept, and every length checked before it is trusted.
 * ------------------------------------------------------------------------ */

/* Wire types. Groups (3 and 4) were removed from proto2 long before this
 * schema existed; accepting them would mean a nesting construct with its own
 * termination rules, which is exactly the kind of surface this decoder exists
 * to not have. They are rejected. */
#define BS_PB_VARINT 0U
#define BS_PB_I64 1U
#define BS_PB_BYTES 2U
#define BS_PB_SGROUP 3U
#define BS_PB_EGROUP 4U
#define BS_PB_I32 5U

/* Field numbers are 29 bits in the wire format, and zero is not a valid one. */
#define BS_PB_MAX_FIELD 0x1FFFFFFFU

typedef struct bs_pb_field {
  uint32_t number;
  uint32_t wire;
  uint64_t varint; /* wire == VARINT, I64 or I32 */
  bs_span bytes;   /* wire == BYTES */
} bs_pb_field;

/* A base-128 varint, at most ten bytes.
 *
 * The tenth byte carries the 64th bit and nothing else, so any value above 1
 * in it would encode a number that does not fit. Protobuf writers in the wild
 * do emit non-minimal encodings (a value padded with 0x80 continuation
 * bytes), so those are accepted; what is rejected is an encoding that cannot
 * be represented at all.
 *
 * On failure the cursor is left exactly where it started. Every take_* in
 * this file keeps that property, which is what lets a decoder try a parse and
 * back out without tracking how far it got. */
static int bs_pb_varint(bs_cursor *c, uint64_t *out) {
  size_t save;
  uint64_t v = 0;
  unsigned shift = 0;
  size_t i;

  if (c == NULL || out == NULL) {
    return 0;
  }
  save = c->off;

  for (i = 0; i < 10U; i++) {
    uint8_t b;
    if (!bs_take_u8(c, &b)) {
      c->off = save;
      return 0; /* truncated mid-varint */
    }
    if (i == 9U && (b & 0x7FU) > 1U) {
      c->off = save;
      return 0; /* does not fit in 64 bits */
    }
    v |= (uint64_t)(b & 0x7FU) << shift;
    if ((b & 0x80U) == 0U) {
      *out = v;
      return 1;
    }
    shift += 7U;
  }

  c->off = save;
  return 0; /* eleventh byte: no valid varint is this long */
}

/* Read one field. Returns 1 on success, 0 at clean end of input or on a
 * malformed field; use bs_cursor_done() to tell the two apart. */
static int bs_pb_next(bs_cursor *c, bs_pb_field *f) {
  size_t save;
  uint64_t tag;
  uint64_t len;

  if (c == NULL || f == NULL || bs_cursor_done(c)) {
    return 0;
  }
  save = c->off;

  if (!bs_pb_varint(c, &tag)) {
    return 0;
  }

  f->wire = (uint32_t)(tag & 7U);
  tag >>= 3U;
  if (tag == 0U || tag > (uint64_t)BS_PB_MAX_FIELD) {
    c->off = save;
    return 0;
  }
  f->number = (uint32_t)tag;
  f->varint = 0;
  f->bytes = bs_span_make(NULL, 0);

  switch (f->wire) {
  case BS_PB_VARINT:
    if (!bs_pb_varint(c, &f->varint)) {
      c->off = save;
      return 0;
    }
    return 1;

  case BS_PB_BYTES:
    if (!bs_pb_varint(c, &len)) {
      c->off = save;
      return 0;
    }
    /* A length wider than the address space cannot be satisfied, and casting
     * it to size_t first is how a 64-bit length becomes a small one on a
     * 32-bit target. Compare before narrowing. */
    if (len > (uint64_t)bs_cursor_left(c)) {
      c->off = save;
      return 0;
    }
    if (!bs_take_bytes(c, (size_t)len, &f->bytes)) {
      c->off = save;
      return 0;
    }
    return 1;

  case BS_PB_I64:
  case BS_PB_I32: {
    size_t width = (f->wire == BS_PB_I64) ? 8U : 4U;
    bs_span raw;
    size_t i;
    if (!bs_take_bytes(c, width, &raw)) {
      c->off = save;
      return 0;
    }
    /* Little-endian, per the wire format. Assembled byte by byte rather than
     * cast, because the source is not guaranteed to be aligned and the host
     * is not guaranteed to be little-endian. */
    for (i = 0; i < width; i++) {
      f->varint |= (uint64_t)raw.p[i] << (8U * i);
    }
    return 1;
  }

  case BS_PB_SGROUP:
  case BS_PB_EGROUP:
  default:
    c->off = save;
    return 0;
  }
}

/* ===========================================================================
 * 55_base64.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * base64url
 *
 * How a token travels. The specification says a Biscuit is serialized to a
 * URL-safe base64 string, optionally prefixed with `biscuit:` when the
 * context does not already say what it is.
 *
 * The decoder here is strict, and that is a deliberate choice with a cost.
 * Padding must be canonical, the bits a final partial group leaves over must
 * be zero, and whitespace is not skipped. A lenient decoder would accept
 * several distinct strings for the same token, which turns "have I seen this
 * token before?" into a question with more than one answer -- and any cache,
 * rate limiter or deny-list keyed on the string form would be wrong in a way
 * nobody notices until it matters.
 *
 * The cost is that a token some other tool encoded sloppily is rejected here.
 * That is the trade this library makes everywhere else too.
 * ------------------------------------------------------------------------ */

#define BS_TOKEN_PREFIX "biscuit:"

/* Reverse alphabet: value for a valid character, 0xFF for everything else.
 * A table rather than a chain of range comparisons, so decoding one character
 * takes the same work regardless of which character it is -- token bytes are
 * public, but a uniform table is also simply smaller and easier to check. */
static const uint8_t BS_B64URL[256] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 62U,  0xFF, 0xFF,
    52U,  53U,  54U,  55U,  56U,  57U,  58U,  59U,  60U,  61U,  0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0U,   1U,   2U,   3U,   4U,   5U,   6U,
    7U,   8U,   9U,   10U,  11U,  12U,  13U,  14U,  15U,  16U,  17U,  18U,
    19U,  20U,  21U,  22U,  23U,  24U,  25U,  0xFF, 0xFF, 0xFF, 0xFF, 63U,
    0xFF, 26U,  27U,  28U,  29U,  30U,  31U,  32U,  33U,  34U,  35U,  36U,
    37U,  38U,  39U,  40U,  41U,  42U,  43U,  44U,  45U,  46U,  47U,  48U,
    49U,  50U,  51U,  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF,
};

/* Length of the optional `biscuit:` prefix, or zero.
 *
 * Returns an offset rather than a re-based span deliberately. Slicing would
 * hand back a pointer into the middle of the caller's buffer, and every index
 * afterwards would be relative to a base the reader has to track separately.
 * One origin, one set of indices. */
static size_t bs_prefix_len(bs_span text) {
  bs_span head;
  bs_span want = bs_span_make("" BS_TOKEN_PREFIX, sizeof BS_TOKEN_PREFIX - 1U);

  if (!bs_span_slice(text, 0U, want.n, &head) || !bs_span_eq(head, want)) {
    return 0U;
  }
  return want.n;
}

BS_API bs_status bs_base64url_decode(bs_arena *a, bs_span text, bs_span *out) {
  size_t start;
  size_t stop; /* one past the last character of the encoded body */
  size_t len;
  size_t groups;
  size_t tail;
  size_t capacity;
  uint8_t *buf;
  size_t written = 0;

  if (a == NULL || out == NULL) {
    return BS_ERR_ARGUMENT;
  }

  /* Everything below indexes `text` directly, between `start` and `stop`.
   * There is one buffer and one origin throughout. */
  start = bs_prefix_len(text);
  stop = text.n;

  /* Padding, which may only be the last one or two characters. */
  tail = 0;
  while (tail < 2U && stop > start) {
    uint8_t c = 0;
    if (!bs_span_at(text, stop - 1U, &c) || c != (uint8_t)'=') {
      break;
    }
    stop--;
    tail++;
  }
  BS_ASSERT(stop >= start);
  len = stop - start;

  /* With padding present the encoding is a whole number of four-character
   * groups; without it, a final group of two or three characters is allowed.
   * A final group of one is not: it carries no complete byte. */
  if (tail != 0U && ((len + tail) % 4U) != 0U) {
    return BS_ERR_MALFORMED;
  }
  if ((len % 4U) == 1U) {
    return BS_ERR_MALFORMED;
  }
  if (tail == 1U && (len % 4U) != 3U) {
    return BS_ERR_MALFORMED;
  }
  if (tail == 2U && (len % 4U) != 2U) {
    return BS_ERR_MALFORMED;
  }

  groups = len / 4U;
  capacity = groups * 3U;
  switch (len % 4U) {
  case 2U:
    capacity += 1U;
    break;
  case 3U:
    capacity += 2U;
    break;
  default:
    break;
  }

  buf = (uint8_t *)bs_arena_alloc(a, (capacity == 0U) ? 1U : capacity, 1U);
  if (buf == NULL) {
    return BS_ERR_NOMEM;
  }

  {
    uint32_t acc = 0;
    unsigned int bits = 0;
    size_t i;
    for (i = start; i < stop; i++) {
      uint8_t c = 0;
      uint8_t v;
      if (!bs_span_at(text, i, &c)) {
        return BS_ERR_MALFORMED;
      }
      v = BS_B64URL[c];
      if (v == 0xFFU) {
        /* Whitespace included: a decoder that skips it accepts several
         * strings for one token. */
        return BS_ERR_MALFORMED;
      }
      acc = (acc << 6U) | v;
      bits += 6U;
      if (bits >= 8U) {
        bits -= 8U;
        if (written >= capacity) {
          return BS_ERR_MALFORMED;
        }
        buf[written++] = (uint8_t)((acc >> bits) & 0xFFU);
      }
    }
    /* The bits a partial final group leaves over must be zero. Otherwise two
     * different strings decode to the same bytes, and the token has more than
     * one canonical form. */
    if (bits != 0U && (acc & ((1U << bits) - 1U)) != 0U) {
      return BS_ERR_MALFORMED;
    }
  }

  BS_ASSERT(written == capacity);
  *out = bs_span_make(buf, written);
  return BS_OK;
}

/* ===========================================================================
 * 60_token.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Token container
 *
 * Decodes the outer `Biscuit` message: the authority block, the appended
 * blocks, and the proof. The Datalog inside each block is left as bytes here
 * and decoded separately, because signature verification happens first and
 * operates on exactly these undecoded bytes.
 *
 * Nothing in this file verifies anything. A token that parses is a token that
 * is *shaped* correctly; whether it is authentic is a later question, and
 * keeping the two apart is what stops a decode error from ever being mistaken
 * for a successful verification.
 * ------------------------------------------------------------------------ */

/* Field numbers, from schema.proto. Named rather than inlined because a
 * transposed digit here is a silent misparse, not a compile error. */
#define BS_F_BISCUIT_ROOT_KEY_ID 1U
#define BS_F_BISCUIT_AUTHORITY 2U
#define BS_F_BISCUIT_BLOCKS 3U
#define BS_F_BISCUIT_PROOF 4U

#define BS_F_SIGNED_BLOCK 1U
#define BS_F_SIGNED_NEXT_KEY 2U
#define BS_F_SIGNED_SIGNATURE 3U
#define BS_F_SIGNED_EXTERNAL_SIG 4U
#define BS_F_SIGNED_VERSION 5U

#define BS_F_EXTSIG_SIGNATURE 1U
#define BS_F_EXTSIG_PUBLIC_KEY 2U

#define BS_F_PUBKEY_ALGORITHM 1U
#define BS_F_PUBKEY_KEY 2U

#define BS_F_PROOF_NEXT_SECRET 1U
#define BS_F_PROOF_FINAL_SIGNATURE 2U

static bs_status bs_pb_pubkey(bs_span in, bs_public_key *out,
                              unsigned int allowed) {
  bs_cursor c = bs_cursor_make(in);
  bs_pb_field f;
  int have_alg = 0;
  int have_key = 0;
  uint64_t alg = 0;
  bs_span key = bs_span_make(NULL, 0);

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number == BS_F_PUBKEY_ALGORITHM && f.wire == BS_PB_VARINT) {
      alg = f.varint;
      have_alg = 1;
    } else if (f.number == BS_F_PUBKEY_KEY && f.wire == BS_PB_BYTES) {
      key = f.bytes;
      have_key = 1;
    }
  }
  if (!have_alg || !have_key) {
    return BS_ERR_MALFORMED; /* both are `required` in the schema */
  }

  switch (alg) {
  case (uint64_t)BS_ALG_ED25519:
    if (key.n != BS_ED25519_PUBKEY_LEN) {
      return BS_ERR_MALFORMED;
    }
    break;
  case (uint64_t)BS_ALG_SECP256R1:
  case (uint64_t)BS_ALG_SECP384R1:
    if (key.n != (alg == BS_ALG_SECP256R1 ? BS_SECP256R1_PUBKEY_LEN
                                          : BS_SECP384R1_PUBKEY_LEN) ||
        (key.p[0] != 0x02U && key.p[0] != 0x03U)) {
      return BS_ERR_MALFORMED;
    }
    break;
  default:
    return BS_ERR_MALFORMED;
  }

  {
    bs_status st = bs_algorithm_status((bs_alg)alg, allowed);
    if (st != BS_OK) {
      return st;
    }
  }
  out->alg = (bs_alg)alg;
  out->key = key;
  return BS_OK;
}

static bs_status bs_pb_external_sig(bs_span in, bs_signed_block *out,
                                    unsigned int allowed) {
  bs_cursor c = bs_cursor_make(in);
  bs_pb_field f;
  int have_sig = 0;
  int have_key = 0;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number == BS_F_EXTSIG_SIGNATURE && f.wire == BS_PB_BYTES) {
      out->external_signature = f.bytes;
      have_sig = 1;
    } else if (f.number == BS_F_EXTSIG_PUBLIC_KEY && f.wire == BS_PB_BYTES) {
      bs_status st = bs_pb_pubkey(f.bytes, &out->external_key, allowed);
      if (st != BS_OK) {
        return st;
      }
      have_key = 1;
    }
  }
  if (!have_sig || !have_key) {
    return BS_ERR_MALFORMED;
  }
  out->has_external = 1;
  return BS_OK;
}

/* `is_authority` gates the rules that apply only to block 0. The decoder
 * cannot infer it: a SignedBlock looks identical wherever it sits. */
static bs_status bs_pb_signed_block(bs_span in, bs_signed_block *out,
                                    int is_authority, unsigned int allowed,
                                    unsigned int external, bs_alg signer) {
  bs_cursor c = bs_cursor_make(in);
  bs_pb_field f;
  int have_block = 0;
  int have_next = 0;
  int have_sig = 0;

  out->block = bs_span_make(NULL, 0);
  out->signature = bs_span_make(NULL, 0);
  out->external_signature = bs_span_make(NULL, 0);
  out->has_external = 0;
  out->version = 0; /* absent means version 0, per the specification */

  while (!bs_cursor_done(&c)) {
    bs_status st;
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    switch (f.number) {
    case BS_F_SIGNED_BLOCK:
      if (f.wire != BS_PB_BYTES) {
        return BS_ERR_MALFORMED;
      }
      out->block = f.bytes;
      have_block = 1;
      break;
    case BS_F_SIGNED_NEXT_KEY:
      if (f.wire != BS_PB_BYTES) {
        return BS_ERR_MALFORMED;
      }
      st = bs_pb_pubkey(f.bytes, &out->next_key, allowed);
      if (st != BS_OK) {
        return st;
      }
      have_next = 1;
      break;
    case BS_F_SIGNED_SIGNATURE:
      if (f.wire != BS_PB_BYTES) {
        return BS_ERR_MALFORMED;
      }
      out->signature = f.bytes;
      have_sig = 1;
      break;
    case BS_F_SIGNED_EXTERNAL_SIG:
      if (f.wire != BS_PB_BYTES) {
        return BS_ERR_MALFORMED;
      }
      /* SPECIFICATIONS.md: "The authority block can't carry an external
       * signature. This is necessary to make sure an external signature
       * can't be used for any other token." The verifying procedure is
       * scoped "from 1 to n" to match. Rejected here rather than left to the
       * verifier, because the authority's own signature payload has no slot
       * for an external signature -- so an injected one is not covered by
       * the root key and would survive chain verification untouched. */
      if (is_authority) {
        return BS_ERR_MALFORMED;
      }
      st = bs_pb_external_sig(f.bytes, out, allowed & external);
      if (st != BS_OK) {
        return st;
      }
      break;
    case BS_F_SIGNED_VERSION:
      if (f.wire != BS_PB_VARINT || f.varint > 0xFFFFFFFFU) {
        return BS_ERR_MALFORMED;
      }
      out->version = (uint32_t)f.varint;
      break;
    default:
      break; /* unknown field: well-formed, and ignored */
    }
  }

  if (!have_block || !have_next || !have_sig) {
    return BS_ERR_MALFORMED;
  }
  /* The previous block supplies the signing key, except at the root. */
  if (!bs_signature_size(signer, out->signature.n)) {
    return BS_ERR_MALFORMED;
  }
  if (out->has_external) {
    if (!bs_signature_size(out->external_key.alg, out->external_signature.n)) {
      return BS_ERR_MALFORMED;
    }
    /* SPECIFICATIONS.md: "Signature version 1 *must* be used for third-party
     * blocks." Version 0 has no external-signature payload defined at all. */
    if (out->version != 1U) {
      return BS_ERR_MALFORMED;
    }
  }
  return BS_OK;
}

static bs_status bs_pb_proof(bs_span in, bs_token *out) {
  bs_cursor c = bs_cursor_make(in);
  bs_pb_field f;
  int have_secret = 0;
  int have_final = 0;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.wire != BS_PB_BYTES) {
      continue;
    }
    /* Repeating the *same* branch is ordinary protobuf: canonical decoders
     * take the last occurrence, and rejecting it would make this stricter
     * than every writer. Repeating the *other* branch is the dangerous case,
     * and that is what the check below catches. */
    if (f.number == BS_F_PROOF_NEXT_SECRET) {
      out->sealed = 0;
      out->proof = f.bytes;
      have_secret = 1;
    } else if (f.number == BS_F_PROOF_FINAL_SIGNATURE) {
      out->sealed = 1;
      out->proof = f.bytes;
      have_final = 1;
    }
  }

  /* The schema makes these a oneof: exactly one branch, never both, never
   * neither. A token carrying both would let a verifier pick the reading it
   * prefers -- an unsealed token and a sealed one at the same time. */
  if (have_secret == have_final) {
    return BS_ERR_MALFORMED;
  }

  {
    bs_alg alg = out->blocks[out->block_count - 1U].next_key.alg;
    if (out->sealed ? !bs_signature_size(alg, out->proof.n)
                    : out->proof.n != bs_secret_width(alg)) {
      return BS_ERR_MALFORMED;
    }
  }
  return BS_OK;
}

static bs_status bs_parse_limited(bs_arena *a, bs_span input, bs_token *out,
                                  unsigned int allowed, unsigned int external,
                                  size_t max_blocks, bs_alg root_alg) {
  bs_cursor c;
  bs_pb_field f;
  size_t appended = 0;
  size_t total;
  size_t index;
  bs_span authority = bs_span_make(NULL, 0);
  bs_span proof = bs_span_make(NULL, 0);
  int have_authority = 0;
  int have_proof = 0;
  bs_token tok;

  if (a == NULL || out == NULL) {
    return BS_ERR_ARGUMENT;
  }

  tok.has_root_key_id = 0;
  tok.root_key_id = 0;
  tok.blocks = NULL;
  tok.block_count = 0;
  tok.sealed = 0;
  tok.proof = bs_span_make(NULL, 0);

  /* First pass: locate the top-level fields and count the appended blocks.
   * Counting before allocating is what keeps the arena free of any growth
   * strategy -- there is no realloc here because there is never a second
   * guess about how many blocks there are. */
  c = bs_cursor_make(input);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    switch (f.number) {
    case BS_F_BISCUIT_ROOT_KEY_ID:
      if (f.wire != BS_PB_VARINT || f.varint > 0xFFFFFFFFU) {
        return BS_ERR_MALFORMED;
      }
      tok.root_key_id = (uint32_t)f.varint;
      tok.has_root_key_id = 1;
      break;
    case BS_F_BISCUIT_AUTHORITY:
      /* Singular in the schema. Taking the last occurrence, as a general
       * protobuf decoder would, lets one token carry two authority blocks and
       * leaves which one is verified up to the reader. */
      if (f.wire != BS_PB_BYTES || have_authority) {
        return BS_ERR_MALFORMED;
      }
      authority = f.bytes;
      have_authority = 1;
      break;
    case BS_F_BISCUIT_BLOCKS:
      if (f.wire != BS_PB_BYTES) {
        return BS_ERR_MALFORMED;
      }
      if (!bs_size_add(appended, 1U, &appended)) {
        return BS_ERR_OVERFLOW;
      }
      break;
    case BS_F_BISCUIT_PROOF:
      if (f.wire != BS_PB_BYTES || have_proof) {
        return BS_ERR_MALFORMED;
      }
      proof = f.bytes;
      have_proof = 1;
      break;
    default:
      break;
    }
  }

  if (!have_authority || !have_proof) {
    return BS_ERR_MALFORMED;
  }
  /* Every block costs a signature verification, so the ceiling is a denial-of
   * -service bound as much as a memory one. */
  if (!bs_size_add(appended, 1U, &total)) {
    return BS_ERR_OVERFLOW;
  }
  if (total > max_blocks || total > (size_t)BS_MAX_BLOCKS) {
    return BS_ERR_LIMIT;
  }

  tok.block_count = total;
  tok.blocks = (bs_signed_block *)bs_arena_array(
      a, tok.block_count, sizeof(bs_signed_block), BS_ALIGN_MAX);
  if (tok.blocks == NULL) {
    return BS_ERR_NOMEM;
  }

  /* Second pass: decode each block in wire order. Order is load-bearing --
   * the signature chain is verified block by block from the authority
   * outwards, and a reordered token must not verify. */
  {
    bs_status st = bs_pb_signed_block(authority, &tok.blocks[0], 1, allowed,
                                      external, root_alg);
    if (st != BS_OK) {
      return st;
    }
  }

  index = 1U;
  c = bs_cursor_make(input);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED; /* unreachable: the first pass validated it */
    }
    if (f.number == BS_F_BISCUIT_BLOCKS && f.wire == BS_PB_BYTES) {
      bs_status st;
      if (index >= tok.block_count) {
        return BS_ERR_MALFORMED;
      }
      BS_ASSERT(index < tok.block_count);
      st = bs_pb_signed_block(f.bytes, &tok.blocks[index], 0, allowed, external,
                              tok.blocks[index - 1U].next_key.alg);
      if (st != BS_OK) {
        return st;
      }
      index++;
    }
  }
  if (index != tok.block_count) {
    return BS_ERR_MALFORMED;
  }

  {
    bs_status st = bs_pb_proof(proof, &tok);
    if (st != BS_OK) {
      return st;
    }
  }

  *out = tok;
  return BS_OK;
}

BS_API bs_status bs_token_parse(bs_arena *a, bs_span input, bs_token *out) {
  return bs_parse_limited(a, input, out, BS_KNOWN_ALGORITHMS,
                          BS_KNOWN_ALGORITHMS, BS_MAX_BLOCKS, BS_ALG_ED25519);
}

BS_API bs_span bs_token_revocation_id(const bs_token *t, size_t index) {
  if (t == NULL || t->blocks == NULL || index >= t->block_count) {
    return bs_span_make(NULL, 0);
  }
  /* The revocation identifier for a block is its signature, verbatim. */
  return t->blocks[index].signature;
}

/* Decode a token from its text form and parse it.
 *
 * This is how a Biscuit actually arrives: URL-safe base64, sometimes with a
 * `biscuit:` prefix when the surrounding context does not already say what it
 * is. The decoded bytes are allocated from the arena, so the returned token's
 * spans point into arena memory rather than into the caller's string -- which
 * means the arena, not the text, is what must outlive the token. */
BS_API bs_status bs_token_parse_text(bs_arena *a, bs_span text, bs_token *out) {
  bs_span raw;
  bs_status st;

  if (a == NULL || out == NULL) {
    return BS_ERR_ARGUMENT;
  }
  st = bs_base64url_decode(a, text, &raw);
  if (st != BS_OK) {
    return st;
  }
  return bs_token_parse(a, raw, out);
}

/* ===========================================================================
 * 70_writer.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Output writer
 *
 * The printer renders Datalog into a caller-provided buffer. There is no
 * stdio and no allocation here either, so the same code runs in a signal
 * handler, a kernel module or a WASM sandbox.
 *
 * Overflow is sticky, exactly like the arena: once the buffer is full the
 * writer stays full and every later call is a no-op. A long chain of appends
 * therefore needs one check at the end rather than one per call, and the
 * failure mode of forgetting that check is truncated output -- never a write
 * past the end.
 * ------------------------------------------------------------------------ */

BS_API bs_status bs_writer_init(bs_writer *w, void *buf, size_t cap) {
  if (w == NULL) {
    return BS_ERR_ARGUMENT;
  }
  if (buf == NULL && cap != 0U) {
    return BS_ERR_ARGUMENT;
  }
  w->buf = (uint8_t *)buf;
  w->cap = (buf == NULL) ? 0U : cap;
  w->len = 0U;
  w->overflow = 0;
  return BS_OK;
}

BS_API int bs_writer_overflow(const bs_writer *w) {
  return (w == NULL) ? 1 : w->overflow;
}

BS_API size_t bs_writer_len(const bs_writer *w) {
  return (w == NULL) ? 0U : w->len;
}

static void bs_put_span(bs_writer *w, bs_span s) {
  if (w == NULL || w->overflow) {
    return;
  }
  if (s.n > w->cap - w->len) {
    w->overflow = 1;
    return;
  }
  if (s.n != 0U) {
    memcpy(w->buf + w->len, s.p, s.n);
    w->len += s.n;
  }
}

static void bs_put_byte(bs_writer *w, uint8_t b) {
  bs_put_span(w, bs_span_make(&b, 1U));
}

/* Literal text, with its length taken at compile time.
 *
 * A scan for the terminator would be the obvious implementation and is the
 * wrong one: clang recognises that loop and rewrites it into a call to
 * strlen, which puts a str* function into the shipped object and breaks
 * invariant 5. tools/check_invariants.py caught exactly that. sizeof cannot
 * be rewritten into anything. */
/* Append a string literal, whose length the compiler already knows.
 *
 * The `"" lit` is a guard, not decoration. For a literal it concatenates to
 * the same literal and costs nothing; for anything else -- a `const char *`,
 * a ternary between two literals -- it is a syntax error. Without it `sizeof`
 * silently measures a pointer, and the writer emits seven or eight bytes of
 * whatever happened to be there. That has gone wrong twice. */
#define BS_PUT_LIT(w, lit)                                                     \
  bs_put_span((w), bs_span_make("" lit, sizeof("" lit) - 1U))

/* Signed decimal, INT64_MIN included.
 *
 * Negating INT64_MIN is undefined, so the digits are accumulated on the
 * negative side of zero, where every int64_t value is representable. */
static void bs_put_i64(bs_writer *w, int64_t v) {
  char digits[20];
  size_t n = 0;
  int64_t rest = (v < 0) ? v : -v;

  do {
    /* C99 truncates division toward zero, so this remainder is <= 0. */
    digits[n++] = (char)('0' - (int)(rest % 10));
    rest /= 10;
  } while (rest != 0);

  if (v < 0) {
    bs_put_byte(w, (uint8_t)'-');
  }
  while (n > 0U) {
    n--;
    bs_put_byte(w, (uint8_t)digits[n]);
  }
}

/* Zero-padded fixed-width decimal, for date components. */
static void bs_put_pad(bs_writer *w, uint64_t v, size_t width) {
  char digits[20];
  size_t n = 0;
  do {
    digits[n++] = (char)('0' + (int)(v % 10U));
    v /= 10U;
  } while (v != 0U);
  while (n < width) {
    bs_put_byte(w, (uint8_t)'0');
    width--;
  }
  while (n > 0U) {
    n--;
    bs_put_byte(w, (uint8_t)digits[n]);
  }
}

static void bs_put_hex(bs_writer *w, bs_span s) {
  static const char digits[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < s.n; i++) {
    unsigned int byte = s.p[i];
    bs_put_byte(w, (uint8_t)digits[byte >> 4U]);
    bs_put_byte(w, (uint8_t)digits[byte & 0x0FU]);
  }
}

/* Escape double quotes. Preserve other bytes, including literal tabs. */
static void bs_put_string(bs_writer *w, bs_span s) {
  size_t i;
  size_t run = 0;

  bs_put_byte(w, (uint8_t)'"');
  for (i = 0; i < s.n; i++) {
    uint8_t c = 0;
    if (!bs_span_at(s, i, &c)) {
      break;
    }
    if (c != (uint8_t)'"') {
      run++;
      continue;
    }
    {
      bs_span chunk = bs_span_make(NULL, 0);
      if (run > 0U && bs_span_slice(s, i - run, run, &chunk)) {
        bs_put_span(w, chunk);
      }
    }
    run = 0;
    bs_put_byte(w, (uint8_t)'\\');
    bs_put_byte(w, (uint8_t)'"');
  }
  {
    bs_span chunk = bs_span_make(NULL, 0);
    if (run > 0U && bs_span_slice(s, s.n - run, run, &chunk)) {
      bs_put_span(w, chunk);
    }
  }
  bs_put_byte(w, (uint8_t)'"');
}

/* An RFC 3339 timestamp in UTC, which is how the specification prints dates.
 *
 * The civil-date conversion is the standard shift-the-epoch-to-March algorithm:
 * moving the year boundary to 1 March makes the leap day the last day of the
 * year, which removes every special case from the month-length arithmetic.
 * Integer only, no division by zero, no floating point. */
static void bs_put_date(bs_writer *w, uint64_t seconds) {
  uint64_t days = seconds / 86400U;
  uint64_t rem = seconds % 86400U;
  uint64_t era;
  uint64_t doe;
  uint64_t yoe;
  uint64_t doy;
  uint64_t mp;
  uint64_t d;
  uint64_t m;
  uint64_t y;

  /* Shift the epoch from 1970-01-01 to 0000-03-01. */
  days += 719468U;
  era = days / 146097U;
  doe = days % 146097U;
  yoe = ((doe - (doe / 1460U)) + (doe / 36524U) - (doe / 146096U)) / 365U;
  y = yoe + (era * 400U);
  doy = doe - (((365U * yoe) + (yoe / 4U)) - (yoe / 100U));
  mp = ((5U * doy) + 2U) / 153U;
  d = (doy - (((153U * mp) + 2U) / 5U)) + 1U;
  m = (mp < 10U) ? (mp + 3U) : (mp - 9U);
  if (m <= 2U) {
    y += 1U;
  }

  bs_put_pad(w, y, 4U);
  bs_put_byte(w, (uint8_t)'-');
  bs_put_pad(w, m, 2U);
  bs_put_byte(w, (uint8_t)'-');
  bs_put_pad(w, d, 2U);
  bs_put_byte(w, (uint8_t)'T');
  bs_put_pad(w, rem / 3600U, 2U);
  bs_put_byte(w, (uint8_t)':');
  bs_put_pad(w, (rem / 60U) % 60U, 2U);
  bs_put_byte(w, (uint8_t)':');
  bs_put_pad(w, rem % 60U, 2U);
  bs_put_byte(w, (uint8_t)'Z');
}

/* ===========================================================================
 * 75_symbols.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Symbol table
 *
 * Predicate names and string terms are interned: the wire carries an index,
 * not the text. Indices below BS_SYMBOL_OFFSET name one of the well-known
 * symbols every implementation shares; indices at or above it name a symbol
 * the token itself carries.
 *
 * The token-provided half is the concatenation of every block's `symbols`
 * array, in block order, authority first. Getting that order wrong silently
 * renames every predicate in the token rather than failing, which is why the
 * blocks tier of the conformance suite -- decode, print, diff against the
 * expected source -- is the cheapest high-signal test in the whole project.
 * ------------------------------------------------------------------------ */

/* The gap between the two halves is not decoration: it lets the well-known
 * list grow in a later specification revision without renumbering symbols
 * inside tokens that already exist. */
#define BS_SYMBOL_OFFSET 1024U

/* Text and length together: a length taken by scanning for the terminator
 * compiles down to a call to strlen, which invariant 5 forbids. */
typedef struct bs_static_symbol {
  const char *text;
  size_t len;
} bs_static_symbol;

#define BS_SYM(s) {s, sizeof(s) - 1U}

static const bs_static_symbol BS_DEFAULT_SYMBOLS[] = {
    BS_SYM("read"),      BS_SYM("write"),     BS_SYM("resource"),
    BS_SYM("operation"), BS_SYM("right"),     BS_SYM("time"),
    BS_SYM("role"),      BS_SYM("owner"),     BS_SYM("tenant"),
    BS_SYM("namespace"), BS_SYM("user"),      BS_SYM("team"),
    BS_SYM("service"),   BS_SYM("admin"),     BS_SYM("email"),
    BS_SYM("group"),     BS_SYM("member"),    BS_SYM("ip_address"),
    BS_SYM("client"),    BS_SYM("client_ip"), BS_SYM("domain"),
    BS_SYM("path"),      BS_SYM("version"),   BS_SYM("cluster"),
    BS_SYM("node"),      BS_SYM("hostname"),  BS_SYM("nonce"),
    BS_SYM("query"),
};

#define BS_DEFAULT_SYMBOL_COUNT                                                \
  (sizeof BS_DEFAULT_SYMBOLS / sizeof BS_DEFAULT_SYMBOLS[0])

BS_API int bs_symbol_get(const bs_symbols *s, uint64_t index, bs_span *out) {
  if (out == NULL) {
    return 0;
  }

  if (index < BS_SYMBOL_OFFSET) {
    const bs_static_symbol *entry;
    if (index >= (uint64_t)BS_DEFAULT_SYMBOL_COUNT) {
      /* An index inside the reserved range but past the list this build
       * knows. A future specification may define it; this one cannot print
       * it, and guessing would produce a token that reads differently here
       * than everywhere else. */
      return 0;
    }
    entry = &BS_DEFAULT_SYMBOLS[(size_t)index];
    *out = bs_span_make(entry->text, entry->len);
    return 1;
  }

  if (s == NULL || s->entries == NULL) {
    return 0;
  }
  index -= BS_SYMBOL_OFFSET;
  if (index >= (uint64_t)s->count) {
    return 0;
  }
  *out = s->entries[(size_t)index];
  return 1;
}

BS_API size_t bs_symbol_default_count(void) {
  return (size_t)BS_DEFAULT_SYMBOL_COUNT;
}

/* ===========================================================================
 * 80_term.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Terms
 *
 * Terms are printed straight from the wire. There is no intermediate tree:
 * building one would cost an allocation per node and buy nothing, since every
 * consumer of a term either prints it or compares it, and both can be done in
 * one pass over the encoded bytes.
 *
 * Nesting is handled with an explicit frame stack (invariant 2). A frame is
 * pushed only for a container, so the depth limit counts exactly what a reader
 * would call nesting: `{"a": [1, {"b": 2}]}` is three deep. A scalar never
 * costs a frame, which is why the common case -- a flat list of strings --
 * runs at constant stack.
 * ------------------------------------------------------------------------ */

#define BS_F_TERM_VARIABLE 1U
#define BS_F_TERM_INTEGER 2U
#define BS_F_TERM_STRING 3U
#define BS_F_TERM_DATE 4U
#define BS_F_TERM_BYTES 5U
#define BS_F_TERM_BOOL 6U
#define BS_F_TERM_SET 7U
#define BS_F_TERM_NULL 8U
#define BS_F_TERM_ARRAY 9U
#define BS_F_TERM_MAP 10U

#define BS_F_MAPENTRY_KEY 1U
#define BS_F_MAPENTRY_VALUE 2U
#define BS_F_MAPKEY_INTEGER 1U
#define BS_F_MAPKEY_STRING 2U

/* Container kinds, and how each one brackets its items. Sets and maps share
 * the brace; what tells them apart when reading is the colon, which is why an
 * empty set and an empty map print identically. That ambiguity is in the
 * specification's text format, not introduced here. */
#define BS_CTR_SET 0U
#define BS_CTR_ARRAY 1U
#define BS_CTR_MAP 2U

typedef struct bs_pframe {
  bs_cursor c;   /* the container's remaining items */
  uint32_t kind; /* BS_CTR_* */
  int emitted;   /* items already written, for separator placement */
} bs_pframe;

static void bs_put_symbol(bs_writer *w, const bs_symbols *sym, uint64_t index,
                          int quoted, int *ok) {
  bs_span text;
  if (!bs_symbol_get(sym, index, &text)) {
    *ok = 0;
    return;
  }
  if (quoted) {
    bs_put_string(w, text);
  } else {
    bs_put_span(w, text);
  }
}

/* Print a term if it is a scalar, or report the container to descend into.
 *
 * Returns 0 on malformed input, 1 when the term was printed in full, and 2
 * when the caller must push a frame -- *kind and *inner then describe it.
 *
 * A Term is a protobuf oneof, so exactly one recognised field must be
 * present. Accepting several would let a token carry two readings of the same
 * value and leave it to the verifier to pick one. */
static int bs_term_step(bs_writer *w, const bs_symbols *sym, bs_span term,
                        uint32_t *kind, bs_span *inner) {
  bs_cursor c = bs_cursor_make(term);
  bs_pb_field f;
  int found = 0;
  int result = 0;
  int ok = 1;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return 0;
    }
    switch (f.number) {
    case BS_F_TERM_VARIABLE:
      if (f.wire != BS_PB_VARINT || found++) {
        return 0;
      }
      bs_put_byte(w, (uint8_t)'$');
      bs_put_symbol(w, sym, f.varint, 0, &ok);
      result = 1;
      break;
    case BS_F_TERM_INTEGER:
      if (f.wire != BS_PB_VARINT || found++) {
        return 0;
      }
      /* proto2 int64 is two's complement in a varint, not zigzag, so a
       * negative value arrives as a ten-byte encoding and this cast is the
       * decoding. */
      bs_put_i64(w, (int64_t)f.varint);
      result = 1;
      break;
    case BS_F_TERM_STRING:
      if (f.wire != BS_PB_VARINT || found++) {
        return 0;
      }
      bs_put_symbol(w, sym, f.varint, 1, &ok);
      result = 1;
      break;
    case BS_F_TERM_DATE:
      if (f.wire != BS_PB_VARINT || found++) {
        return 0;
      }
      bs_put_date(w, f.varint);
      result = 1;
      break;
    case BS_F_TERM_BYTES:
      if (f.wire != BS_PB_BYTES || found++) {
        return 0;
      }
      BS_PUT_LIT(w, "hex:");
      bs_put_hex(w, f.bytes);
      result = 1;
      break;
    case BS_F_TERM_BOOL:
      if (f.wire != BS_PB_VARINT || found++) {
        return 0;
      }
      /* Anything other than 0 or 1 is not a bool. A token that encodes 2 here
       * would read as true in one implementation and be rejected by another. */
      if (f.varint > 1U) {
        return 0;
      }
      if (f.varint != 0U) {
        BS_PUT_LIT(w, "true");
      } else {
        BS_PUT_LIT(w, "false");
      }
      result = 1;
      break;
    case BS_F_TERM_NULL:
      if (f.wire != BS_PB_BYTES || found++) {
        return 0;
      }
      BS_PUT_LIT(w, "null");
      result = 1;
      break;
    case BS_F_TERM_SET:
    case BS_F_TERM_ARRAY:
    case BS_F_TERM_MAP:
      if (f.wire != BS_PB_BYTES || found++) {
        return 0;
      }
      *kind = (f.number == BS_F_TERM_SET)     ? BS_CTR_SET
              : (f.number == BS_F_TERM_ARRAY) ? BS_CTR_ARRAY
                                              : BS_CTR_MAP;
      *inner = f.bytes;
      result = 2;
      break;
    default:
      break; /* unknown field: parsed, then ignored */
    }
  }

  if (!found || !ok) {
    return 0;
  }
  return result;
}

/* A map key is always a scalar, so it never needs a frame. */
static int bs_mapkey_print(bs_writer *w, const bs_symbols *sym, bs_span key) {
  bs_cursor c = bs_cursor_make(key);
  bs_pb_field f;
  int found = 0;
  int ok = 1;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return 0;
    }
    if (f.number == BS_F_MAPKEY_INTEGER && f.wire == BS_PB_VARINT) {
      if (found++) {
        return 0;
      }
      bs_put_i64(w, (int64_t)f.varint);
    } else if (f.number == BS_F_MAPKEY_STRING && f.wire == BS_PB_VARINT) {
      if (found++) {
        return 0;
      }
      bs_put_symbol(w, sym, f.varint, 1, &ok);
    }
  }
  return (found == 1 && ok) ? 1 : 0;
}

/* Split a MapEntry into its key and value. Both are required. */
static int bs_mapentry_split(bs_span entry, bs_span *key, bs_span *value) {
  bs_cursor c = bs_cursor_make(entry);
  bs_pb_field f;
  int have_key = 0;
  int have_value = 0;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return 0;
    }
    if (f.number == BS_F_MAPENTRY_KEY && f.wire == BS_PB_BYTES) {
      *key = f.bytes;
      have_key = 1;
    } else if (f.number == BS_F_MAPENTRY_VALUE && f.wire == BS_PB_BYTES) {
      *value = f.bytes;
      have_value = 1;
    }
  }
  return (have_key && have_value) ? 1 : 0;
}

static void bs_put_open(bs_writer *w, uint32_t kind) {
  bs_put_byte(w, (uint8_t)((kind == BS_CTR_ARRAY) ? '[' : '{'));
}

/* An empty set prints as `{,}`, not `{}`.
 *
 * Sets and maps share the brace, and the colon is what tells them apart --
 * which leaves nothing to distinguish an empty one from the other. The text
 * format resolves it with a lone comma in the set. The specification's own
 * sample checks `{,}.length() === 0`, so this is required, not cosmetic. */
static void bs_put_close(bs_writer *w, uint32_t kind, int emitted) {
  if (kind == BS_CTR_SET && emitted == 0) {
    bs_put_byte(w, (uint8_t)',');
  }
  bs_put_byte(w, (uint8_t)((kind == BS_CTR_ARRAY) ? ']' : '}'));
}

/* Render one encoded Term as Datalog source. */
BS_API bs_status bs_term_print(bs_writer *w, const bs_symbols *sym,
                               bs_span term) {
  bs_pframe stack[BS_MAX_DEPTH];
  size_t depth = 0;
  uint32_t kind = 0;
  bs_span inner = bs_span_make(NULL, 0);

  switch (bs_term_step(w, sym, term, &kind, &inner)) {
  case 0:
    return BS_ERR_MALFORMED;
  case 1:
    /* A scalar needs no stack at all -- but it has already been written, so
     * it still has to answer for whether the write fit. Returning BS_OK on
     * the early path was the whole defect the late check was meant to fix. */
    return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
  default:
    break;
  }

  bs_put_open(w, kind);
  stack[0].c = bs_cursor_make(inner);
  stack[0].kind = kind;
  stack[0].emitted = 0;
  depth = 1;

  while (depth > 0U) {
    bs_pframe *f = &stack[depth - 1U];
    bs_pb_field item;
    bs_span value;
    int step;

    if (bs_cursor_done(&f->c)) {
      bs_put_close(w, f->kind, f->emitted);
      depth--;
      continue;
    }

    if (!bs_pb_next(&f->c, &item)) {
      return BS_ERR_MALFORMED;
    }
    /* Every container holds its items in repeated field 1. */
    if (item.number != 1U || item.wire != BS_PB_BYTES) {
      continue; /* unknown field inside a container: parsed, then ignored */
    }

    if (f->emitted++ > 0) {
      BS_PUT_LIT(w, ", ");
    }

    value = item.bytes;
    if (f->kind == BS_CTR_MAP) {
      bs_span key;
      if (!bs_mapentry_split(item.bytes, &key, &value)) {
        return BS_ERR_MALFORMED;
      }
      if (!bs_mapkey_print(w, sym, key)) {
        return BS_ERR_MALFORMED;
      }
      BS_PUT_LIT(w, ": ");
    }

    step = bs_term_step(w, sym, value, &kind, &inner);
    if (step == 0) {
      return BS_ERR_MALFORMED;
    }
    if (step == 2) {
      if (depth >= (size_t)BS_MAX_DEPTH) {
        /* Deeper than this build will walk. A clean error, never a smashed
         * stack -- which is the whole point of not recursing. */
        return BS_ERR_DEPTH;
      }
      BS_ASSERT(depth < (size_t)BS_MAX_DEPTH);
      bs_put_open(w, kind);
      stack[depth].c = bs_cursor_make(inner);
      stack[depth].kind = kind;
      stack[depth].emitted = 0;
      depth++;
    }
  }

  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

/* ===========================================================================
 * 85_block.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Blocks
 *
 * A block carries the Datalog: facts, rules, checks, the scopes they trust,
 * and the symbols and public keys they refer to by index.
 *
 * Those indices are token-wide, not block-wide. The symbol table is the
 * concatenation of every block's `symbols` array in block order, authority
 * first, and the public key table works the same way. Building them is
 * therefore a whole-token operation that has to happen before any single
 * block can be read -- which is why it lives here rather than inside the
 * block decoder.
 *
 * Getting that order wrong does not fail; it silently renames every predicate
 * in the token. The blocks tier of the conformance suite catches exactly that,
 * by printing each decoded block and diffing it against the source the
 * specification says it should produce.
 * ------------------------------------------------------------------------ */

#define BS_F_BLOCK_SYMBOLS 1U
#define BS_F_BLOCK_CONTEXT 2U
/* The loader checks BS_F_BLOCK_VERSION against the range in 10_config.inc. */
#define BS_F_BLOCK_FACTS 4U
#define BS_F_BLOCK_RULES 5U
#define BS_F_BLOCK_CHECKS 6U
#define BS_F_BLOCK_SCOPE 7U
#define BS_F_BLOCK_PUBLIC_KEYS 8U

#define BS_F_FACT_PREDICATE 1U
#define BS_F_PREDICATE_NAME 1U
#define BS_F_PREDICATE_TERMS 2U

#define BS_F_SCOPE_TYPE 1U
#define BS_F_SCOPE_PUBLIC_KEY 2U

#define BS_SCOPE_AUTHORITY 0U
#define BS_SCOPE_PREVIOUS 1U

/* Count the entries of one repeated field in a message, and optionally copy
 * their payloads out. Two passes over the same bytes is what lets the arena
 * stay a bump allocator: the count is known before anything is reserved, so
 * there is never a growth step and never a realloc. */
static bs_status bs_repeated(bs_span msg, uint32_t field, bs_span *out,
                             size_t cap, size_t *count) {
  bs_cursor c = bs_cursor_make(msg);
  bs_pb_field f;
  size_t n = 0;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != field || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (out != NULL) {
      if (n >= cap) {
        return BS_ERR_LIMIT;
      }
      out[n] = f.bytes;
    }
    if (!bs_size_add(n, 1U, &n)) {
      return BS_ERR_OVERFLOW;
    }
  }
  *count = n;
  return BS_OK;
}

static int bs_pubkey_eq(const bs_public_key *x, const bs_public_key *y) {
  return x->alg == y->alg && bs_span_eq(x->key, y->key);
}

/* Defined after the expression and rule field numbers. */
static bs_status bs_block_references(bs_span block, size_t symbols,
                                     size_t keys);

/* Collect the symbol and public-key tables from a run of blocks.
 *
 * `skip_external` reproduces the rule in the specification's reference
 * decoder: a block carrying an external signature contributes nothing to the
 * token-wide tables. Its symbols and keys belong to the third party that
 * signed it, who never saw the rest of the token, so folding them in would
 * shift every index that follows.
 *
 * Public keys are deduplicated on insertion -- a key already in the table
 * keeps its index rather than gaining a second one. Symbols are not: they are
 * appended as they come. */
static bs_status bs_tables_collect(bs_arena *a, const bs_signed_block *blocks,
                                   size_t block_count, int skip_external,
                                   bs_tables *out) {
  size_t total_symbols = 0;
  size_t total_keys = 0;
  size_t block;
  size_t sym_at = 0;
  size_t key_at = 0;
  /* Filled through a non-const pointer and published as const: the table is
   * read-only to everyone but its builder, and casting the qualifier away at
   * the point of use would hide that. */
  bs_span *sym_slots = NULL;

  bs_public_key *key_slots = NULL;

  for (block = 0; block < block_count; block++) {
    size_t n;
    bs_status st;
    if (skip_external && blocks[block].has_external) {
      continue;
    }
    st = bs_repeated(blocks[block].block, BS_F_BLOCK_SYMBOLS, NULL, 0U, &n);
    if (st != BS_OK) {
      return st;
    }
    if (!bs_size_add(total_symbols, n, &total_symbols)) {
      return BS_ERR_OVERFLOW;
    }
    st = bs_repeated(blocks[block].block, BS_F_BLOCK_PUBLIC_KEYS, NULL, 0U, &n);
    if (st != BS_OK) {
      return st;
    }
    if (!bs_size_add(total_keys, n, &total_keys)) {
      return BS_ERR_OVERFLOW;
    }
  }

  if (total_symbols != 0U) {
    sym_slots = (bs_span *)bs_arena_array(a, total_symbols, sizeof(bs_span),
                                          BS_ALIGN_MAX);
    if (sym_slots == NULL) {
      return BS_ERR_NOMEM;
    }
  }
  if (total_keys != 0U) {
    key_slots = (bs_public_key *)bs_arena_array(
        a, total_keys, sizeof(bs_public_key), BS_ALIGN_MAX);
    if (key_slots == NULL) {
      return BS_ERR_NOMEM;
    }
  }

  for (block = 0; block < block_count; block++) {
    bs_cursor c;
    bs_pb_field f;
    if (skip_external && blocks[block].has_external) {
      continue;
    }
    c = bs_cursor_make(blocks[block].block);
    while (!bs_cursor_done(&c)) {
      if (!bs_pb_next(&c, &f)) {
        return BS_ERR_MALFORMED;
      }
      if (f.wire != BS_PB_BYTES) {
        continue;
      }
      if (f.number == BS_F_BLOCK_SYMBOLS) {
        /* The counting pass allocated exactly as many slots as this pass will
         * fill. If the two ever disagree the input changed underneath us,
         * which cannot happen -- but saying so here is what lets the static
         * analyser see that the array is non-null and in range. */
        if (sym_slots == NULL || sym_at >= total_symbols) {
          return BS_ERR_MALFORMED;
        }
        sym_slots[sym_at] = f.bytes;
        sym_at++;
      } else if (f.number == BS_F_BLOCK_PUBLIC_KEYS) {
        bs_public_key key;
        bs_status st = bs_pb_pubkey(f.bytes, &key, BS_KNOWN_ALGORITHMS);
        size_t seen;
        int duplicate = 0;
        if (st != BS_OK) {
          return st;
        }
        for (seen = 0; seen < key_at && key_slots != NULL; seen++) {
          if (bs_pubkey_eq(&key_slots[seen], &key)) {
            duplicate = 1;
            break;
          }
        }
        if (!duplicate) {
          if (key_slots == NULL || key_at >= total_keys) {
            return BS_ERR_MALFORMED;
          }
          key_slots[key_at] = key;
          key_at++;
        }
      }
    }
    /* A later block cannot supply a missing symbol or scope key. Collect
     * the entire current block first, regardless of protobuf field order. */
    {
      bs_status st = bs_block_references(blocks[block].block, sym_at, key_at);
      if (st != BS_OK) {
        return st;
      }
    }
  }

  BS_ASSERT(sym_at == total_symbols);
  BS_ASSERT(key_at <= total_keys); /* duplicates were folded away */
  out->symbols.entries = sym_slots;
  out->symbols.count = total_symbols;
  out->public_keys = key_slots;
  /* key_at, not total_keys: the count is of distinct keys actually written,
   * and duplicates were folded away. Publishing the pre-deduplication figure
   * would make scope indices in the gap resolve to zeroed entries and render
   * as a trust clause naming an all-zero key. */
  out->public_key_count = key_at;
  return BS_OK;
}

/* The token-wide tables: every block's symbols and keys, in block order.
 *
 * These are the tables a regular block is read against. A third-party block
 * is not -- see bs_tables_build_block. */
BS_API bs_status bs_tables_build(bs_arena *a, const bs_token *t,
                                 bs_tables *out) {
  if (a == NULL || t == NULL || out == NULL || t->blocks == NULL) {
    return BS_ERR_ARGUMENT;
  }
  return bs_tables_collect(a, t->blocks, t->block_count, 1, out);
}

/* The tables of a single block, standing alone.
 *
 * A third-party block is signed by someone who never saw the rest of the
 * token, so its indices number only its own symbols and keys. Reading it
 * against the token-wide tables resolves them to the wrong entries -- which
 * is silent, because both tables are populated and both indices are in range.
 * The specification's public-key interning sample is exactly this case, and
 * it is the reason this function exists. */
BS_API bs_status bs_tables_build_block(bs_arena *a, bs_span block,
                                       bs_tables *out) {
  bs_signed_block one[1];
  if (a == NULL || out == NULL) {
    return BS_ERR_ARGUMENT;
  }
  memset(one, 0, sizeof one);
  one[0].block = block;
  return bs_tables_collect(a, one, sizeof one / sizeof one[0], 0, out);
}

/* ---------------------------------------------------------------------------
 * Printing
 * ------------------------------------------------------------------------ */

/* A public key renders as its algorithm, a slash, and the key in hex. */
static bs_status bs_print_public_key(bs_writer *w, const bs_public_key *k) {
  if (k == NULL) {
    return BS_ERR_MALFORMED;
  }
  switch (k->alg) {
  case BS_ALG_ED25519:
    BS_PUT_LIT(w, "ed25519/");
    break;
  case BS_ALG_SECP256R1:
    BS_PUT_LIT(w, "secp256r1/");
    break;
  case BS_ALG_SECP384R1:
    BS_PUT_LIT(w, "secp384r1/");
    break;
  default:
    return BS_ERR_MALFORMED;
  }
  bs_put_hex(w, k->key);
  return BS_OK;
}

/* `authority`, `previous`, or a key from the token's public key table. */
BS_API bs_status bs_scope_print(bs_writer *w, const bs_tables *tab,
                                bs_span scope) {
  bs_cursor c = bs_cursor_make(scope);
  bs_pb_field f;
  int have_type = 0;
  int have_key = 0;
  uint64_t type = 0;
  int64_t key = 0;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.wire != BS_PB_VARINT) {
      continue;
    }
    if (f.number == BS_F_SCOPE_TYPE) {
      type = f.varint;
      have_type = 1;
    } else if (f.number == BS_F_SCOPE_PUBLIC_KEY) {
      key = (int64_t)f.varint;
      have_key = 1;
    }
  }

  /* The schema makes these a oneof: a scope names a kind or a key, never
   * both and never neither. */
  if (have_type == have_key) {
    return BS_ERR_MALFORMED;
  }

  if (have_type) {
    switch (type) {
    case BS_SCOPE_AUTHORITY:
      BS_PUT_LIT(w, "authority");
      break;
    case BS_SCOPE_PREVIOUS:
      BS_PUT_LIT(w, "previous");
      break;
    default:
      return BS_ERR_MALFORMED;
    }
    return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
  }

  if (tab == NULL || key < 0 ||
      (uint64_t)key >= (uint64_t)tab->public_key_count) {
    return BS_ERR_MALFORMED;
  }
  {
    bs_status st = bs_print_public_key(w, &tab->public_keys[(size_t)key]);
    if (st != BS_OK) {
      return st;
    }
  }
  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

/* `name(term, term, ...)`, the shape shared by facts, rule heads and rule
 * bodies. A predicate with no terms prints as `name()`. */
BS_API bs_status bs_predicate_print(bs_writer *w, const bs_tables *tab,
                                    bs_span pred) {
  bs_cursor c;
  if (w == NULL || tab == NULL) {
    return BS_ERR_ARGUMENT;
  }
  c = bs_cursor_make(pred);
  bs_pb_field f;
  bs_span name = bs_span_make(NULL, 0);
  int have_name = 0;
  int emitted = 0;

  /* The name comes before the terms on the wire, but the schema does not
   * guarantee it, so it is resolved in a first pass. */
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number == BS_F_PREDICATE_NAME && f.wire == BS_PB_VARINT) {
      if (!bs_symbol_get(&tab->symbols, f.varint, &name)) {
        return BS_ERR_MALFORMED;
      }
      have_name = 1;
    }
  }
  if (!have_name) {
    return BS_ERR_MALFORMED;
  }

  bs_put_span(w, name);
  bs_put_byte(w, (uint8_t)'(');

  c = bs_cursor_make(pred);
  while (!bs_cursor_done(&c)) {
    bs_status st;
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_PREDICATE_TERMS || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (emitted++ > 0) {
      BS_PUT_LIT(w, ", ");
    }
    st = bs_term_print(w, &tab->symbols, f.bytes);
    if (st != BS_OK) {
      return st;
    }
  }

  bs_put_byte(w, (uint8_t)')');
  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

/* A Fact is a Predicate in a one-field wrapper. */
BS_API bs_status bs_fact_print(bs_writer *w, const bs_tables *tab,
                               bs_span fact) {
  bs_cursor c;
  if (w == NULL || tab == NULL) {
    return BS_ERR_ARGUMENT;
  }
  c = bs_cursor_make(fact);
  bs_pb_field f;
  int found = 0;
  bs_span pred = bs_span_make(NULL, 0);

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number == BS_F_FACT_PREDICATE && f.wire == BS_PB_BYTES) {
      if (found++) {
        return BS_ERR_MALFORMED;
      }
      pred = f.bytes;
    }
  }
  if (found != 1) {
    return BS_ERR_MALFORMED;
  }
  {
    bs_status st = bs_predicate_print(w, tab, pred);
    if (st != BS_OK) {
      return st;
    }
  }
  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

/* ===========================================================================
 * 90_expr.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Expressions
 *
 * Expressions travel as a postfix opcode sequence for a stack machine. Turning
 * that back into source is the one place in this library where a naive design
 * is quadratic: rendering each operator by concatenating the text of its
 * operands copies the accumulated string once per operator, so `1+1+1+...`
 * costs O(n^2) bytes.
 *
 * So it is done in two passes instead. The first replays the stack machine but
 * pushes *node indices* rather than text, which reconstructs the tree in O(n).
 * The second walks that tree and writes straight to the output, with an
 * explicit stack and no intermediate buffers at all.
 *
 * Precedence needs no handling: the encoder emits an explicit `Parens` opcode
 * wherever the source had one, which is exactly why that opcode exists. The
 * printer therefore never adds a parenthesis and never removes one -- it
 * reproduces what the writer chose.
 * ------------------------------------------------------------------------ */

#define BS_F_EXPR_OPS 1U

#define BS_F_OP_VALUE 1U
#define BS_F_OP_UNARY 2U
#define BS_F_OP_BINARY 3U
#define BS_F_OP_CLOSURE 4U

#define BS_F_OPKIND 1U
#define BS_F_OPFFI 2U

#define BS_F_CLOSURE_PARAMS 1U
#define BS_F_CLOSURE_OPS 2U

#define BS_U_NEGATE 0U
#define BS_U_PARENS 1U
#define BS_U_LENGTH 2U
#define BS_U_TYPEOF 3U
#define BS_U_FFI 4U

#define BS_B_FFI 28U

/* How a binary operator is written.
 *
 * The specification defines the opcodes; this table defines their surface
 * syntax. Most entries come from the conformance samples, but the samples do
 * not exercise every opcode -- the eager And and Or are absent from all 38 --
 * so those were taken from the reference implementation's own printer, where
 * eager renders as `&&!` and `||!` and short-circuiting as `&&` and `||`.
 * Printing all four the same way was a real divergence that the samples could
 * not have caught. */
#define BS_OP_INFIX 0U
#define BS_OP_METHOD 1U

typedef struct bs_binop {
  uint8_t style;
  const char *text;
  size_t len;
} bs_binop;

#define BS_OP(style, lit) {style, lit, sizeof(lit) - 1U}

static const bs_binop BS_BINOPS[] = {
    BS_OP(BS_OP_INFIX, "<"),             /*  0 LessThan */
    BS_OP(BS_OP_INFIX, ">"),             /*  1 GreaterThan */
    BS_OP(BS_OP_INFIX, "<="),            /*  2 LessOrEqual */
    BS_OP(BS_OP_INFIX, ">="),            /*  3 GreaterOrEqual */
    BS_OP(BS_OP_INFIX, "==="),           /*  4 Equal */
    BS_OP(BS_OP_METHOD, "contains"),     /*  5 Contains */
    BS_OP(BS_OP_METHOD, "starts_with"),  /*  6 Prefix */
    BS_OP(BS_OP_METHOD, "ends_with"),    /*  7 Suffix */
    BS_OP(BS_OP_METHOD, "matches"),      /*  8 Regex */
    BS_OP(BS_OP_INFIX, "+"),             /*  9 Add */
    BS_OP(BS_OP_INFIX, "-"),             /* 10 Sub */
    BS_OP(BS_OP_INFIX, "*"),             /* 11 Mul */
    BS_OP(BS_OP_INFIX, "/"),             /* 12 Div */
    BS_OP(BS_OP_INFIX, "&&!"),           /* 13 And, eager */
    BS_OP(BS_OP_INFIX, "||!"),           /* 14 Or, eager */
    BS_OP(BS_OP_METHOD, "intersection"), /* 15 Intersection */
    BS_OP(BS_OP_METHOD, "union"),        /* 16 Union */
    BS_OP(BS_OP_INFIX, "&"),             /* 17 BitwiseAnd */
    BS_OP(BS_OP_INFIX, "|"),             /* 18 BitwiseOr */
    BS_OP(BS_OP_INFIX, "^"),             /* 19 BitwiseXor */
    BS_OP(BS_OP_INFIX, "!=="),           /* 20 NotEqual */
    BS_OP(BS_OP_INFIX, "=="),            /* 21 HeterogeneousEqual */
    BS_OP(BS_OP_INFIX, "!="),            /* 22 HeterogeneousNotEqual */
    BS_OP(BS_OP_INFIX, "&&"),            /* 23 LazyAnd, short-circuiting */
    BS_OP(BS_OP_INFIX, "||"),            /* 24 LazyOr, short-circuiting */
    BS_OP(BS_OP_METHOD, "all"),          /* 25 All */
    BS_OP(BS_OP_METHOD, "any"),          /* 26 Any */
    BS_OP(BS_OP_METHOD, "get"),          /* 27 Get */
    BS_OP(BS_OP_METHOD, "extern"),       /* 28 Ffi, name supplied separately */
    BS_OP(BS_OP_METHOD, "try_or"),       /* 29 TryOr */
};

#define BS_BINOP_COUNT (sizeof BS_BINOPS / sizeof BS_BINOPS[0])

#define BS_E_VALUE 0U
#define BS_E_UNARY 1U
#define BS_E_BINARY 2U
#define BS_E_CLOSURE 3U

#define BS_E_NONE 0xFFFFFFFFU

typedef struct bs_enode {
  bs_span payload; /* value: the Term bytes; closure: the Closure message */
  uint64_t ffi;    /* symbol index of an external call's name */
  uint32_t kind;   /* the unary or binary opcode */
  uint32_t a;      /* first operand, or BS_E_NONE */
  uint32_t b;      /* second operand, or BS_E_NONE */
  uint8_t tag;     /* BS_E_* */
  uint8_t has_ffi;
} bs_enode;

/* One frame of the reconstruction: an opcode list being replayed, and the
 * height of the value stack when it started. */
typedef struct bs_eframe {
  bs_cursor ops;
  bs_span closure; /* the Closure message, for its parameters */
  size_t base;
  uint32_t field; /* ops are field 1 of an Expression, field 2 of a Closure */
  int is_closure;
} bs_eframe;

/* Read an OpUnary or OpBinary: a kind, and optionally an external name. */
static bs_status bs_op_kind(bs_span msg, uint32_t *kind, uint64_t *ffi,
                            uint8_t *has_ffi) {
  bs_cursor c = bs_cursor_make(msg);
  bs_pb_field f;
  int found = 0;

  *has_ffi = 0;
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.wire != BS_PB_VARINT) {
      continue;
    }
    if (f.number == BS_F_OPKIND) {
      if (found++ || f.varint > 0xFFFFFFFFU) {
        return BS_ERR_MALFORMED;
      }
      *kind = (uint32_t)f.varint;
    } else if (f.number == BS_F_OPFFI) {
      *ffi = f.varint;
      *has_ffi = 1;
    }
  }
  return (found == 1) ? BS_OK : BS_ERR_MALFORMED;
}

/* Classify one Op. Returns the oneof branch that was present, or an error if
 * the count is anything but one -- an Op that claims to be two things at once
 * would let a token mean different things to different readers. */
static bs_status bs_op_branch(bs_span op, uint32_t *branch, bs_span *body) {
  bs_cursor c = bs_cursor_make(op);
  bs_pb_field f;
  int found = 0;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.wire != BS_PB_BYTES) {
      continue;
    }
    if (f.number == BS_F_OP_VALUE || f.number == BS_F_OP_UNARY ||
        f.number == BS_F_OP_BINARY || f.number == BS_F_OP_CLOSURE) {
      if (found++) {
        return BS_ERR_MALFORMED;
      }
      *branch = f.number;
      *body = f.bytes;
    }
  }
  return (found == 1) ? BS_OK : BS_ERR_MALFORMED;
}

/* Replay the opcode stream, pushing node indices instead of values. */
static bs_status bs_expr_build(bs_arena *a, bs_span expr, bs_enode **nodes_out,
                               uint32_t **stack_out, uint32_t *root,
                               size_t *node_count) {
  bs_eframe frames[BS_MAX_DEPTH];
  bs_enode *nodes;
  uint32_t *stack;
  size_t cap;
  size_t used = 0;
  size_t sp = 0;
  size_t depth = 1;

  /* Every Op is a length-delimited field, so it costs at least two bytes in
   * its parent message. That bounds the node count by half the expression's
   * length -- an upper bound derived from the input rather than a constant,
   * which is what keeps a hostile expression's cost proportional to what the
   * attacker actually sent. */
  cap = (expr.n / 2U) + 1U;
  nodes = (bs_enode *)bs_arena_array(a, cap, sizeof(bs_enode), BS_ALIGN_MAX);
  stack = (uint32_t *)bs_arena_array(a, cap, sizeof(uint32_t), BS_ALIGN_MAX);
  if (nodes == NULL || stack == NULL) {
    return BS_ERR_NOMEM;
  }

  frames[0].ops = bs_cursor_make(expr);
  frames[0].closure = bs_span_make(NULL, 0);
  frames[0].base = 0;
  frames[0].field = BS_F_EXPR_OPS;
  frames[0].is_closure = 0;

  while (depth > 0U) {
    bs_eframe *fr = &frames[depth - 1U];
    bs_pb_field f;
    bs_span body;
    uint32_t branch = 0;
    bs_status st;

    if (bs_cursor_done(&fr->ops)) {
      if (!fr->is_closure) {
        depth--;
        continue;
      }
      /* A closure body must leave exactly one value behind, like any
       * expression. */
      if (sp != fr->base + 1U) {
        return BS_ERR_MALFORMED;
      }
      if (used >= cap) {
        return BS_ERR_LIMIT;
      }
      nodes[used].tag = (uint8_t)BS_E_CLOSURE;
      nodes[used].payload = fr->closure;
      nodes[used].a = stack[fr->base];
      nodes[used].b = BS_E_NONE;
      nodes[used].kind = 0;
      nodes[used].ffi = 0;
      nodes[used].has_ffi = 0;
      sp = fr->base;
      stack[sp++] = (uint32_t)used;
      used++;
      depth--;
      continue;
    }

    if (!bs_pb_next(&fr->ops, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != fr->field || f.wire != BS_PB_BYTES) {
      continue;
    }

    st = bs_op_branch(f.bytes, &branch, &body);
    if (st != BS_OK) {
      return st;
    }
    if (used >= cap || sp >= cap) {
      return BS_ERR_LIMIT;
    }

    if (branch == BS_F_OP_CLOSURE) {
      if (depth >= (size_t)BS_MAX_DEPTH) {
        return BS_ERR_DEPTH;
      }
      frames[depth].ops = bs_cursor_make(body);
      frames[depth].closure = body;
      frames[depth].base = sp;
      frames[depth].field = BS_F_CLOSURE_OPS;
      frames[depth].is_closure = 1;
      depth++;
      continue;
    }

    nodes[used].payload = bs_span_make(NULL, 0);
    nodes[used].ffi = 0;
    nodes[used].has_ffi = 0;
    nodes[used].kind = 0;
    nodes[used].a = BS_E_NONE;
    nodes[used].b = BS_E_NONE;

    if (branch == BS_F_OP_VALUE) {
      nodes[used].tag = (uint8_t)BS_E_VALUE;
      nodes[used].payload = body;
    } else if (branch == BS_F_OP_UNARY) {
      if (sp < fr->base + 1U) {
        return BS_ERR_MALFORMED; /* not enough operands */
      }
      st = bs_op_kind(body, &nodes[used].kind, &nodes[used].ffi,
                      &nodes[used].has_ffi);
      if (st != BS_OK) {
        return st;
      }
      nodes[used].tag = (uint8_t)BS_E_UNARY;
      nodes[used].a = stack[--sp];
    } else {
      if (sp < fr->base + 2U) {
        return BS_ERR_MALFORMED;
      }
      st = bs_op_kind(body, &nodes[used].kind, &nodes[used].ffi,
                      &nodes[used].has_ffi);
      if (st != BS_OK) {
        return st;
      }
      nodes[used].tag = (uint8_t)BS_E_BINARY;
      /* The stack machine pushes the left operand first, so the top of the
       * stack is the right-hand side. */
      nodes[used].b = stack[--sp];
      nodes[used].a = stack[--sp];
    }

    stack[sp++] = (uint32_t)used;
    used++;
  }

  /* After the whole stream, exactly one value must remain. */
  if (sp != 1U) {
    return BS_ERR_MALFORMED;
  }
  *nodes_out = nodes;
  *stack_out = stack;
  *root = stack[0];
  *node_count = used;
  return BS_OK;
}

static void bs_put_extern(bs_writer *w, const bs_symbols *sym, uint64_t name,
                          int *ok) {
  BS_PUT_LIT(w, ".extern::");
  bs_put_symbol(w, sym, name, 0, ok);
  bs_put_byte(w, (uint8_t)'(');
}

/* Walk the tree and write the source. Two stages per node at most, so the
 * traversal is a flat loop over an explicit stack. */
static bs_status bs_expr_emit(bs_writer *w, const bs_tables *tab,
                              const bs_enode *nodes, size_t node_count,
                              uint32_t root, uint32_t *stack, size_t cap) {
  size_t sp = 0;
  int ok = 1;

  /* The traversal reuses the reconstruction stack, which is no longer needed
   * and is already sized to the node count. Each entry packs a node index
   * with a two-bit stage, so the index must fit in the remaining thirty bits.
   * An expression large enough to break that would have to be a gigabyte of
   * opcodes; the check costs one comparison and removes the assumption. */
  if (cap == 0U || node_count > 0x3FFFFFFFU) {
    return BS_ERR_LIMIT;
  }

  stack[sp++] = root << 2U;

  while (sp > 0U) {
    uint32_t packed = stack[sp - 1U];
    uint32_t index = packed >> 2U;
    uint32_t st = packed & 3U;
    const bs_enode *n;

    if (index >= (uint32_t)node_count) {
      return BS_ERR_MALFORMED;
    }
    n = &nodes[index];

    if (n->tag == BS_E_VALUE) {
      bs_status s = bs_term_print(w, &tab->symbols, n->payload);
      if (s != BS_OK) {
        return s;
      }
      sp--;
      continue;
    }

    if (n->tag == BS_E_UNARY) {
      if (st == 0U) {
        if (n->kind == BS_U_NEGATE) {
          bs_put_byte(w, (uint8_t)'!');
        } else if (n->kind == BS_U_PARENS) {
          bs_put_byte(w, (uint8_t)'(');
        }
        stack[sp - 1U] = (index << 2U) | 1U;
        if (sp >= cap) {
          return BS_ERR_LIMIT;
        }
        stack[sp++] = n->a << 2U;
        continue;
      }
      switch (n->kind) {
      case BS_U_NEGATE:
        break;
      case BS_U_PARENS:
        bs_put_byte(w, (uint8_t)')');
        break;
      case BS_U_LENGTH:
        BS_PUT_LIT(w, ".length()");
        break;
      case BS_U_TYPEOF:
        BS_PUT_LIT(w, ".type()");
        break;
      case BS_U_FFI:
        if (!n->has_ffi) {
          return BS_ERR_MALFORMED;
        }
        bs_put_extern(w, &tab->symbols, n->ffi, &ok);
        bs_put_byte(w, (uint8_t)')');
        break;
      default:
        return BS_ERR_MALFORMED;
      }
      sp--;
      continue;
    }

    if (n->tag == BS_E_CLOSURE) {
      if (st == 0U) {
        /* Parameters, when there are any. A zero-parameter closure is how the
         * short-circuiting operators carry their right-hand side, and it is
         * invisible in the source: `a && b`, not `a && (() -> b)`. */
        bs_cursor c = bs_cursor_make(n->payload);
        bs_pb_field f;
        int emitted = 0;
        while (!bs_cursor_done(&c)) {
          if (!bs_pb_next(&c, &f)) {
            return BS_ERR_MALFORMED;
          }
          if (f.number != BS_F_CLOSURE_PARAMS || f.wire != BS_PB_VARINT) {
            continue;
          }
          if (emitted++ > 0) {
            BS_PUT_LIT(w, ", ");
          }
          bs_put_byte(w, (uint8_t)'$');
          bs_put_symbol(w, &tab->symbols, f.varint, 0, &ok);
        }
        if (emitted > 0) {
          BS_PUT_LIT(w, " -> ");
        }
        stack[sp - 1U] = (index << 2U) | 1U;
        if (sp >= cap) {
          return BS_ERR_LIMIT;
        }
        stack[sp++] = n->a << 2U;
        continue;
      }
      sp--;
      continue;
    }

    /* Binary. */
    if (n->kind >= (uint32_t)BS_BINOP_COUNT) {
      return BS_ERR_MALFORMED;
    }
    if (st == 0U) {
      stack[sp - 1U] = (index << 2U) | 1U;
      if (sp >= cap) {
        return BS_ERR_LIMIT;
      }
      stack[sp++] = n->a << 2U;
      continue;
    }
    if (st == 1U) {
      const bs_binop *op = &BS_BINOPS[n->kind];
      if (n->kind == BS_B_FFI) {
        if (!n->has_ffi) {
          return BS_ERR_MALFORMED;
        }
        bs_put_extern(w, &tab->symbols, n->ffi, &ok);
      } else if (op->style == BS_OP_INFIX) {
        bs_put_byte(w, (uint8_t)' ');
        bs_put_span(w, bs_span_make(op->text, op->len));
        bs_put_byte(w, (uint8_t)' ');
      } else {
        bs_put_byte(w, (uint8_t)'.');
        bs_put_span(w, bs_span_make(op->text, op->len));
        bs_put_byte(w, (uint8_t)'(');
      }
      stack[sp - 1U] = (index << 2U) | 2U;
      if (sp >= cap) {
        return BS_ERR_LIMIT;
      }
      stack[sp++] = n->b << 2U;
      continue;
    }

    if (n->kind == BS_B_FFI || BS_BINOPS[n->kind].style == BS_OP_METHOD) {
      bs_put_byte(w, (uint8_t)')');
    }
    sp--;
  }

  if (!ok) {
    return BS_ERR_MALFORMED;
  }
  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

/* Render one encoded Expression as Datalog source. */
BS_API bs_status bs_expr_print(bs_writer *w, bs_arena *a, const bs_tables *tab,
                               bs_span expr) {
  bs_enode *nodes = NULL;
  uint32_t *stack = NULL;
  uint32_t root = 0;
  size_t count = 0;
  size_t mark;
  bs_status st;

  if (w == NULL || a == NULL || tab == NULL) {
    return BS_ERR_ARGUMENT;
  }

  /* The node array and the traversal stack are scratch: they are dead the
   * moment the rendering is written, and nothing published outward points
   * into them -- bs_enode.payload spans point at the token's own bytes, never
   * at the arena. So the arena is rewound on the way out.
   *
   * The bound is generous by design (half the expression's length, where a
   * typical expression needs a tenth of that), which is fine for one
   * expression and would not be for the twenty in a block. */
  mark = bs_arena_mark(a);
  st = bs_expr_build(a, expr, &nodes, &stack, &root, &count);
  if (st == BS_OK) {
    st = bs_expr_emit(w, tab, nodes, count, root, stack, (expr.n / 2U) + 1U);
  }
  bs_arena_rewind(a, mark);
  return st;
}

/* ===========================================================================
 * 95_datalog.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Rules, checks, and whole blocks
 *
 * This is where the pieces meet: a rule is a head, a body of predicates, a
 * list of expressions and the scopes it trusts, and a check is one or more
 * rules with a kind. The block is those in a fixed order -- facts, then rules,
 * then checks -- which is the order the reference implementation prints and
 * therefore the order the conformance suite expects.
 * ------------------------------------------------------------------------ */

#define BS_F_RULE_HEAD 1U
#define BS_F_RULE_BODY 2U
#define BS_F_RULE_EXPRESSIONS 3U
#define BS_F_RULE_SCOPE 4U

#define BS_F_CHECK_QUERIES 1U
#define BS_F_CHECK_KIND 2U

#define BS_CHECK_ONE 0U
#define BS_CHECK_ALL 1U
#define BS_CHECK_REJECT 2U

/* Render a rule's body: its predicates, then its expressions, comma
 * separated, then the scopes it trusts.
 *
 * A check prints only this part; a rule prints its head and an arrow first.
 * They are the same message, and which half is shown is the only difference
 * between the two forms. */
static bs_status bs_rule_body_print(bs_writer *w, bs_arena *a,
                                    const bs_tables *tab, bs_span rule) {
  bs_cursor c;
  bs_pb_field f;
  int emitted = 0;
  int scopes = 0;
  bs_status st;

  c = bs_cursor_make(rule);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_RULE_BODY || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (emitted++ > 0) {
      BS_PUT_LIT(w, ", ");
    }
    st = bs_predicate_print(w, tab, f.bytes);
    if (st != BS_OK) {
      return st;
    }
  }

  c = bs_cursor_make(rule);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_RULE_EXPRESSIONS || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (emitted++ > 0) {
      BS_PUT_LIT(w, ", ");
    }
    st = bs_expr_print(w, a, tab, f.bytes);
    if (st != BS_OK) {
      return st;
    }
  }

  c = bs_cursor_make(rule);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_RULE_SCOPE || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (scopes++ == 0) {
      BS_PUT_LIT(w, " trusting ");
    } else {
      BS_PUT_LIT(w, ", ");
    }
    st = bs_scope_print(w, tab, f.bytes);
    if (st != BS_OK) {
      return st;
    }
  }
  return BS_OK;
}

/* `head <- body`. */
BS_API bs_status bs_rule_print(bs_writer *w, bs_arena *a, const bs_tables *tab,
                               bs_span rule) {
  bs_cursor c = bs_cursor_make(rule);
  bs_pb_field f;
  bs_span head = bs_span_make(NULL, 0);
  int found = 0;
  bs_status st;

  if (w == NULL || a == NULL || tab == NULL) {
    return BS_ERR_ARGUMENT;
  }

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number == BS_F_RULE_HEAD && f.wire == BS_PB_BYTES) {
      if (found++) {
        return BS_ERR_MALFORMED;
      }
      head = f.bytes;
    }
  }
  if (found != 1) {
    return BS_ERR_MALFORMED;
  }

  st = bs_predicate_print(w, tab, head);
  if (st != BS_OK) {
    return st;
  }
  BS_PUT_LIT(w, " <- ");
  st = bs_rule_body_print(w, a, tab, rule);
  if (st != BS_OK) {
    return st;
  }
  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

/* `check if q`, `check all q`, or `reject if q`, with several queries joined
 * by ` or `. The head of each query is a synthetic predicate the writer never
 * printed, so it is not printed here either. */
BS_API bs_status bs_check_print(bs_writer *w, bs_arena *a, const bs_tables *tab,
                                bs_span check) {
  bs_cursor c;
  bs_pb_field f;
  uint64_t kind = BS_CHECK_ONE;
  int emitted = 0;
  bs_status st;

  if (w == NULL || a == NULL || tab == NULL) {
    return BS_ERR_ARGUMENT;
  }

  c = bs_cursor_make(check);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number == BS_F_CHECK_KIND && f.wire == BS_PB_VARINT) {
      kind = f.varint;
    }
  }

  switch (kind) {
  case BS_CHECK_ONE:
    BS_PUT_LIT(w, "check if ");
    break;
  case BS_CHECK_ALL:
    BS_PUT_LIT(w, "check all ");
    break;
  case BS_CHECK_REJECT:
    BS_PUT_LIT(w, "reject if ");
    break;
  default:
    return BS_ERR_MALFORMED;
  }

  c = bs_cursor_make(check);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_CHECK_QUERIES || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (emitted++ > 0) {
      BS_PUT_LIT(w, " or ");
    }
    st = bs_rule_body_print(w, a, tab, f.bytes);
    if (st != BS_OK) {
      return st;
    }
  }
  if (emitted == 0) {
    return BS_ERR_MALFORMED; /* a check with no query cannot mean anything */
  }
  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

/* Render a whole block as Datalog source: facts, then rules, then checks,
 * each terminated by a semicolon and a newline. That order is not arbitrary --
 * it is what the reference implementation emits, and the conformance suite
 * compares text. */
BS_API bs_status bs_block_print(bs_writer *w, bs_arena *a, const bs_tables *tab,
                                bs_span block) {
  static const uint32_t sections[3] = {
      BS_F_BLOCK_FACTS,
      BS_F_BLOCK_RULES,
      BS_F_BLOCK_CHECKS,
  };
  size_t i;

  if (w == NULL || a == NULL || tab == NULL) {
    return BS_ERR_ARGUMENT;
  }

  /* A block-level scope applies to everything in the block, and the grammar
   * puts it first: `<block> ::= (<origin_clause> ";" <sp>?)? ...`. No sample
   * in the specification's suite carries one, so this rendering is read from
   * the grammar rather than confirmed against the reference -- but the origin
   * elements themselves are the ones the rule-level annotation already emits,
   * which the conformance suite does check. */
  {
    bs_cursor c = bs_cursor_make(block);
    bs_pb_field f;
    int emitted = 0;
    while (!bs_cursor_done(&c)) {
      bs_status st;
      if (!bs_pb_next(&c, &f)) {
        return BS_ERR_MALFORMED;
      }
      if (f.number != BS_F_BLOCK_SCOPE || f.wire != BS_PB_BYTES) {
        continue;
      }
      if (emitted) {
        BS_PUT_LIT(w, ", ");
      } else {
        BS_PUT_LIT(w, "trusting ");
        emitted = 1;
      }
      st = bs_scope_print(w, tab, f.bytes);
      if (st != BS_OK) {
        return st;
      }
    }
    if (emitted) {
      BS_PUT_LIT(w, ";\n");
    }
  }

  for (i = 0; i < 3U; i++) {
    bs_cursor c = bs_cursor_make(block);
    bs_pb_field f;
    while (!bs_cursor_done(&c)) {
      bs_status st;
      if (!bs_pb_next(&c, &f)) {
        return BS_ERR_MALFORMED;
      }
      if (f.number != sections[i] || f.wire != BS_PB_BYTES) {
        continue;
      }
      if (sections[i] == BS_F_BLOCK_FACTS) {
        st = bs_fact_print(w, tab, f.bytes);
      } else if (sections[i] == BS_F_BLOCK_RULES) {
        st = bs_rule_print(w, a, tab, f.bytes);
      } else {
        st = bs_check_print(w, a, tab, f.bytes);
      }
      if (st != BS_OK) {
        return st;
      }
      BS_PUT_LIT(w, ";\n");
    }
  }

  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

/* Check reference visibility while the table builder still knows the
 * prefix available to each block. Follow only fields that can lead to
 * indices. Opaque bytes, strings and unknown fields are never traversed.
 * This is independent of formatting and of the evaluator's pool sizes. */
static bs_status bs_block_references(bs_span block, size_t symbols,
                                     size_t keys) {
  enum {
    REF_SKIP,
    REF_SYMBOL,
    REF_KEY,
    REF_BLOCK,
    REF_FACT,
    REF_CHECK,
    REF_RULE,
    REF_SCOPE,
    REF_PRED,
    REF_EXPR,
    REF_OP,
    REF_CALL,
    REF_CLOSURE,
    REF_TERM,
    REF_LIST,
    REF_MAP,
    REF_ENTRY,
    REF_MAPKEY
  };
  static const uint8_t fields[][BS_F_TERM_MAP + 1U] = {
      [REF_BLOCK] = {[BS_F_BLOCK_FACTS] = REF_FACT,
                     [BS_F_BLOCK_RULES] = REF_RULE,
                     [BS_F_BLOCK_CHECKS] = REF_CHECK,
                     [BS_F_BLOCK_SCOPE] = REF_SCOPE},
      [REF_FACT] = {[BS_F_FACT_PREDICATE] = REF_PRED},
      [REF_CHECK] = {[BS_F_CHECK_QUERIES] = REF_RULE},
      [REF_RULE] = {[BS_F_RULE_HEAD] = REF_PRED,
                    [BS_F_RULE_BODY] = REF_PRED,
                    [BS_F_RULE_EXPRESSIONS] = REF_EXPR,
                    [BS_F_RULE_SCOPE] = REF_SCOPE},
      [REF_SCOPE] = {[BS_F_SCOPE_PUBLIC_KEY] = REF_KEY},
      [REF_PRED] = {[BS_F_PREDICATE_NAME] = REF_SYMBOL,
                    [BS_F_PREDICATE_TERMS] = REF_TERM},
      [REF_EXPR] = {[BS_F_EXPR_OPS] = REF_OP},
      [REF_OP] = {[BS_F_OP_VALUE] = REF_TERM,
                  [BS_F_OP_UNARY] = REF_CALL,
                  [BS_F_OP_BINARY] = REF_CALL,
                  [BS_F_OP_CLOSURE] = REF_CLOSURE},
      [REF_CALL] = {[BS_F_OPFFI] = REF_SYMBOL},
      [REF_CLOSURE] = {[BS_F_CLOSURE_PARAMS] = REF_SYMBOL,
                       [BS_F_CLOSURE_OPS] = REF_OP},
      [REF_TERM] = {[BS_F_TERM_VARIABLE] = REF_SYMBOL,
                    [BS_F_TERM_STRING] = REF_SYMBOL,
                    [BS_F_TERM_SET] = REF_LIST,
                    [BS_F_TERM_ARRAY] = REF_LIST,
                    [BS_F_TERM_MAP] = REF_MAP},
      [REF_LIST] = {[1] = REF_TERM},
      [REF_MAP] = {[1] = REF_ENTRY},
      [REF_ENTRY] = {[BS_F_MAPENTRY_KEY] = REF_MAPKEY,
                     [BS_F_MAPENTRY_VALUE] = REF_TERM},
      [REF_MAPKEY] = {[BS_F_MAPKEY_STRING] = REF_SYMBOL},
  };
  /* Up to two messages per nested closure and three per nested map,
   * plus the path from the block to the outermost expression and term. */
  struct {
    bs_cursor cursor;
    uint8_t kind;
  } stack[8U + (5U * BS_MAX_DEPTH)];
  size_t depth = 1U;

  stack[0].cursor = bs_cursor_make(block);
  stack[0].kind = REF_BLOCK;
  while (depth > 0U) {
    bs_cursor *c = &stack[depth - 1U].cursor;
    bs_pb_field f;
    uint8_t next;
    if (bs_cursor_done(c)) {
      depth--;
      continue;
    }
    if (!bs_pb_next(c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number > BS_F_TERM_MAP) {
      continue;
    }
    next = fields[stack[depth - 1U].kind][f.number];
    if (next == REF_SKIP) {
      continue;
    }
    if (next == REF_SYMBOL || next == REF_KEY) {
      uint64_t id = f.varint;
      if (f.wire != BS_PB_VARINT) {
        return BS_ERR_MALFORMED;
      }
      if (next == REF_KEY) {
        if (id >= keys) {
          return BS_ERR_MALFORMED;
        }
      } else if (id < BS_SYMBOL_OFFSET ? id >= BS_DEFAULT_SYMBOL_COUNT
                                       : id - BS_SYMBOL_OFFSET >= symbols) {
        return BS_ERR_MALFORMED;
      }
      continue;
    }
    if (f.wire != BS_PB_BYTES) {
      return BS_ERR_MALFORMED;
    }
    if (depth >= sizeof stack / sizeof stack[0]) {
      return BS_ERR_DEPTH;
    }
    stack[depth].cursor = bs_cursor_make(f.bytes);
    stack[depth].kind = next;
    depth++;
  }
  return BS_OK;
}

/* ===========================================================================
 * 100_world.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * The world -- pool allocation
 *
 * The types live in the API section; what is here is the one function that
 * reserves them. See the commentary there for why everything is an index into
 * a flat pool rather than a pointer.
 * ------------------------------------------------------------------------ */

BS_API bs_limits bs_limits_default(void) {
  bs_limits l;
  l.max_terms = 4096U;
  l.max_ops = 4096U;
  l.max_exprs = 512U;
  l.max_preds = 1024U;
  l.max_syms = 512U;
  l.max_facts = 1024U;
  l.max_rules = 256U;
  l.max_checks = 256U;
  l.max_policies = 64U;
  l.max_iterations = 100U;
  l.max_steps = 10000000U;
  return l;
}

BS_API bs_limits bs_limits_small(void) {
  bs_limits l = bs_limits_default();
  l.max_terms = 320U;
  l.max_ops = 256U;
  l.max_exprs = 64U;
  l.max_preds = 64U;
  l.max_syms = 64U;
  l.max_facts = 64U;
  l.max_rules = 64U;
  l.max_checks = 64U;
  l.max_policies = 8U;
  return l;
}

BS_API bs_limits bs_limits_tiny(void) {
  bs_limits l = bs_limits_default();
  l.max_terms = 224U;
  l.max_ops = 152U;
  l.max_exprs = 48U;
  l.max_preds = 32U;
  l.max_syms = 16U;
  l.max_facts = 32U;
  l.max_rules = 44U;
  l.max_checks = 44U;
  l.max_policies = 8U;
  return l;
}

BS_API bs_limits bs_limits_micro(void) {
  bs_limits l = bs_limits_default();
  l.max_terms = 220U;
  l.max_ops = 144U;
  l.max_exprs = 42U;
  l.max_preds = 30U;
  l.max_syms = 10U;
  l.max_facts = 30U;
  l.max_rules = 41U;
  l.max_checks = 40U;
  l.max_policies = 5U;
  return l;
}

static void bs_pool_full(bs_world *w, bs_resource resource, size_t cap,
                         size_t used, size_t add) {
  if (w->pressure.resource == BS_RESOURCE_NONE) {
    w->pressure.resource = resource;
    w->pressure.capacity = cap;
    if (!bs_size_add(used, add, &w->pressure.required)) {
      w->pressure.required = SIZE_MAX;
    }
  }
}

/* Spend units of the evaluation's work budget.
 *
 * Saturates at zero rather than wrapping, so a caller that forgets to check
 * fails safe. Every loop whose length an attacker can influence charges here:
 * the Datalog join, the expression machine's opcode dispatch, term equality,
 * and the duplicate scan a derived fact runs against everything known. A
 * budget that covered only one of them would bound the cheapest of the four
 * and leave the rest to run as long as they liked. */
static void bs_spend(bs_world *w, size_t n) {
  w->steps = (w->steps > n) ? (w->steps - n) : 0U;
}

static int bs_exhausted(const bs_world *w) {
  return w->steps == 0U;
}

BS_API bs_status bs_world_set_externs(bs_world *w, const bs_extern *externs,
                                      size_t count) {
  if (w == NULL || (externs == NULL && count > 0U)) {
    return BS_ERR_ARGUMENT;
  }
  w->externs = externs;
  w->extern_count = count;
  return BS_OK;
}

BS_API bs_status bs_world_init(bs_world *w, bs_arena *a, const bs_tables *tab,
                               size_t block_count, const bs_limits *lim) {
  bs_limits l;

  if (w == NULL || a == NULL || tab == NULL) {
    return BS_ERR_ARGUMENT;
  }
  if (block_count > (size_t)BS_MAX_BLOCKS) {
    return BS_ERR_LIMIT;
  }
  l = (lim == NULL) ? bs_limits_default() : *lim;

  memset(w, 0, sizeof *w);
  w->tables = tab;
  w->block_count = block_count;

  w->terms =
      (bs_term *)bs_arena_array(a, l.max_terms, sizeof(bs_term), BS_ALIGN_MAX);
  w->ops = (bs_op *)bs_arena_array(a, l.max_ops, sizeof(bs_op), BS_ALIGN_MAX);
  w->exprs =
      (bs_expr *)bs_arena_array(a, l.max_exprs, sizeof(bs_expr), BS_ALIGN_MAX);
  w->preds = (bs_predicate *)bs_arena_array(a, l.max_preds,
                                            sizeof(bs_predicate), BS_ALIGN_MAX);
  w->syms =
      (uint64_t *)bs_arena_array(a, l.max_syms, sizeof(uint64_t), BS_ALIGN_MAX);
  w->facts =
      (bs_fact *)bs_arena_array(a, l.max_facts, sizeof(bs_fact), BS_ALIGN_MAX);
  w->rules =
      (bs_rule *)bs_arena_array(a, l.max_rules, sizeof(bs_rule), BS_ALIGN_MAX);
  w->checks = (bs_check *)bs_arena_array(a, l.max_checks, sizeof(bs_check),
                                         BS_ALIGN_MAX);
  w->policies = (bs_policy *)bs_arena_array(a, l.max_policies,
                                            sizeof(bs_policy), BS_ALIGN_MAX);

  if (w->terms == NULL || w->ops == NULL || w->exprs == NULL ||
      w->preds == NULL || w->syms == NULL || w->facts == NULL ||
      w->rules == NULL || w->checks == NULL || w->policies == NULL) {
    return BS_ERR_NOMEM;
  }

  w->term_cap = l.max_terms;
  w->op_cap = l.max_ops;
  w->expr_cap = l.max_exprs;
  w->pred_cap = l.max_preds;
  w->sym_cap = l.max_syms;
  w->fact_cap = l.max_facts;
  w->rule_cap = l.max_rules;
  w->check_cap = l.max_checks;
  w->policy_cap = l.max_policies;
  w->steps = (l.max_steps == 0U) ? bs_limits_default().max_steps : l.max_steps;
  return BS_OK;
}

/* Does every variable in the head appear somewhere in the body?
 *
 * The specification calls a rule that fails this invalid, and it is invalid
 * on sight rather than on use: a rule whose body happens to match nothing
 * would otherwise pass silently and become an error only once some later
 * token supplied the missing fact. Checking at load time makes the verdict a
 * property of the rule. */
static bs_status bs_rule_bound(const bs_world *w, const bs_rule *r) {
  uint32_t i;

  for (i = 0; i < r->head.count; i++) {
    bs_term t = w->terms[r->head.at + i];
    uint32_t j;
    int found = 0;

    if (t.kind != (uint8_t)BS_T_VARIABLE) {
      continue;
    }
    for (j = 0; j < r->body_count && !found; j++) {
      const bs_predicate *p = &w->preds[r->body_at + j];
      uint32_t k;
      for (k = 0; k < p->count; k++) {
        bs_term b = w->terms[p->at + k];
        if (b.kind == (uint8_t)BS_T_VARIABLE && b.as.sym == t.as.sym) {
          found = 1;
          break;
        }
      }
    }
    if (!found) {
      return BS_ERR_UNBOUND;
    }
  }
  return BS_OK;
}

/* ===========================================================================
 * 105_symtab.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Interning table
 *
 * Reading a token needs one symbol table. Evaluating one needs a different
 * table, and the difference is the whole reason this file exists.
 *
 * A third-party block numbers its symbols from its own array, because whoever
 * signed it never saw the rest of the token. That is fine for printing -- the
 * printer just uses the block's own table -- and it is not fine for
 * evaluation, because the engine compares facts from different blocks against
 * each other. Two facts spelled `group("admin")` must be the same fact
 * whichever block stated them, and they will not be if one block's index 1024
 * means "admin" while another's means "read".
 *
 * So the engine builds one table by interning: seeded with the token-wide
 * symbols so that ordinary blocks keep their existing indices unchanged, then
 * extended with whatever the third-party blocks and the authorizer text
 * introduce. Every symbol index the engine handles is an index into this
 * table, and every index that arrives from a block is translated on the way
 * in.
 *
 * Interning is a linear scan. Tokens carry tens of symbols, not thousands,
 * and a hash table here would be more code, more state and more to get wrong
 * for a saving nobody would measure.
 * ------------------------------------------------------------------------ */

BS_API bs_status bs_symtab_init(bs_symtab *t, bs_arena *a,
                                const bs_symbols *seed, size_t extra) {
  size_t total;

  if (t == NULL || a == NULL) {
    return BS_ERR_ARGUMENT;
  }
  t->entries = NULL;
  t->count = 0;
  t->cap = 0;
  t->exhausted = 0;

  total = (seed == NULL) ? 0U : seed->count;
  if (!bs_size_add(total, extra, &total)) {
    return BS_ERR_OVERFLOW;
  }
  if (total == 0U) {
    return BS_OK;
  }

  t->entries =
      (bs_span *)bs_arena_array(a, total, sizeof(bs_span), BS_ALIGN_MAX);
  if (t->entries == NULL) {
    return BS_ERR_NOMEM;
  }
  t->cap = total;

  /* Seeded in order, so a symbol index that came off the wire in an ordinary
   * block still names the same text after interning. Nothing is renumbered. */
  if (seed != NULL) {
    size_t i;
    for (i = 0; i < seed->count; i++) {
      t->entries[i] = seed->entries[i];
    }
    t->count = seed->count;
  }
  return BS_OK;
}

/* Resolve an index to its text. The well-known half is shared by every
 * implementation; the rest is what this table holds. */
BS_API int bs_symtab_get(const bs_symtab *t, uint64_t index, bs_span *out) {
  bs_symbols view;
  if (t == NULL) {
    return 0;
  }
  view.entries = t->entries;
  view.count = t->count;
  return bs_symbol_get(&view, index, out);
}

/* Find `text`, appending it if absent, and report its index.
 *
 * The well-known symbols are checked first so that a token which spells out
 * "read" gets index 0 rather than a fresh one -- otherwise two facts that
 * should be identical would differ. */
BS_API bs_status bs_symtab_intern(bs_symtab *t, bs_span text, uint64_t *out) {
  size_t i;
  size_t defaults;

  if (t == NULL || out == NULL) {
    return BS_ERR_ARGUMENT;
  }

  defaults = bs_symbol_default_count();
  for (i = 0; i < defaults; i++) {
    bs_span known;
    if (bs_symbol_get(NULL, (uint64_t)i, &known) && bs_span_eq(known, text)) {
      *out = (uint64_t)i;
      return BS_OK;
    }
  }

  for (i = 0; i < t->count; i++) {
    if (bs_span_eq(t->entries[i], text)) {
      *out = (uint64_t)BS_SYMBOL_OFFSET + (uint64_t)i;
      return BS_OK;
    }
  }

  if (t->count >= t->cap) {
    t->exhausted = 1;
    return BS_ERR_NOMEM;
  }
  t->entries[t->count] = text;
  *out = (uint64_t)BS_SYMBOL_OFFSET + (uint64_t)t->count;
  t->count++;
  return BS_OK;
}

/* Translate an index from a block's own numbering into this table's.
 *
 * `from` is the block's table: its own for a third-party block, the
 * token-wide one otherwise. Call it on every index rather than only on
 * third-party ones, because it is not the identity even for an ordinary
 * block: a token is free to carry its own copy of a well-known symbol, and
 * interning collapses that copy onto the shared index. Two blocks writing
 * owner("alice") must state one fact whichever spelling each used, and this
 * is where that happens. */
BS_API bs_status bs_symtab_translate(bs_symtab *t, const bs_symbols *from,
                                     uint64_t index, uint64_t *out) {
  bs_span text;
  if (t == NULL || out == NULL) {
    return BS_ERR_ARGUMENT;
  }
  if (!bs_symbol_get(from, index, &text)) {
    /* An index the source table cannot name. Refused rather than passed
     * through: a fact whose predicate has no name is not a fact. */
    return BS_ERR_MALFORMED;
  }
  return bs_symtab_intern(t, text, out);
}

/* ===========================================================================
 * 110_load.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Loading: wire format into the world
 *
 * The printers read the wire in place. The engine cannot: it generates facts
 * that were never encoded, and it compares facts across blocks whose symbol
 * numbering differs. So blocks are decoded into the pools, once, with every
 * symbol index translated through the interning table on the way in.
 *
 * Nested terms are the interesting part, because invariant 2 forbids
 * recursion and a container's children have to end up contiguous in the pool.
 *
 * The trick is to expand breadth-first, in the pool itself. A container is
 * first written as *pending*, holding the source bytes it was decoded from.
 * Then a single forward scan walks the pool: each pending term reserves a run
 * for its children at the current end, writes its scalars, and leaves its own
 * container children pending further along. Because expansion only ever
 * appends, the scan never revisits and never needs a worklist -- the pool is
 * the worklist.
 *
 * Depth falls out of the same walk: everything appended while expanding one
 * level forms the next, so tracking where each level ends counts nesting
 * without a stack.
 * ------------------------------------------------------------------------ */

/* A container whose children have not been placed yet. The source span lives
 * in the `bytes` variant, which is free because a pending term is never a
 * bytes term. */
#define BS_T_PENDING 0x80U

static bs_status bs_pool_reserve_terms(bs_world *w, size_t n, uint32_t *at) {
  size_t end;
  if (!bs_size_add(w->term_count, n, &end) || end > w->term_cap) {
    bs_pool_full(w, BS_RESOURCE_TERMS, w->term_cap, w->term_count, n);
    return BS_ERR_NOMEM;
  }
  if (end > 0xFFFFFFFFU) {
    return BS_ERR_LIMIT;
  }
  *at = (uint32_t)w->term_count;
  w->term_count = end;
  return BS_OK;
}

/* Decode one Term message into `out`, translating its symbol if it has one.
 * A container is left pending: its children are placed by the caller's scan. */
static bs_status bs_term_load_shallow(bs_symtab *syms, const bs_symbols *from,
                                      bs_span term, bs_term *out) {
  bs_cursor c = bs_cursor_make(term);
  bs_pb_field f;
  int found = 0;

  while (!bs_cursor_done(&c)) {
    bs_status st;
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    switch (f.number) {
    case BS_F_TERM_VARIABLE:
    case BS_F_TERM_STRING:
      if (f.wire != BS_PB_VARINT || found++) {
        return BS_ERR_MALFORMED;
      }
      out->kind = (f.number == BS_F_TERM_VARIABLE) ? (uint8_t)BS_T_VARIABLE
                                                   : (uint8_t)BS_T_STRING;
      st = bs_symtab_translate(syms, from, f.varint, &out->as.sym);
      if (st != BS_OK) {
        return st;
      }
      break;
    case BS_F_TERM_INTEGER:
      if (f.wire != BS_PB_VARINT || found++) {
        return BS_ERR_MALFORMED;
      }
      out->kind = (uint8_t)BS_T_INTEGER;
      out->as.integer = (int64_t)f.varint;
      break;
    case BS_F_TERM_DATE:
      if (f.wire != BS_PB_VARINT || found++) {
        return BS_ERR_MALFORMED;
      }
      out->kind = (uint8_t)BS_T_DATE;
      out->as.date = f.varint;
      break;
    case BS_F_TERM_BYTES:
      if (f.wire != BS_PB_BYTES || found++) {
        return BS_ERR_MALFORMED;
      }
      out->kind = (uint8_t)BS_T_BYTES;
      out->as.bytes = f.bytes;
      break;
    case BS_F_TERM_BOOL:
      if (f.wire != BS_PB_VARINT || found++ || f.varint > 1U) {
        return BS_ERR_MALFORMED;
      }
      out->kind = (uint8_t)BS_T_BOOL;
      out->as.boolean = (f.varint != 0U);
      break;
    case BS_F_TERM_NULL:
      if (f.wire != BS_PB_BYTES || found++) {
        return BS_ERR_MALFORMED;
      }
      out->kind = (uint8_t)BS_T_NULL;
      break;
    case BS_F_TERM_SET:
    case BS_F_TERM_ARRAY:
    case BS_F_TERM_MAP:
      if (f.wire != BS_PB_BYTES || found++) {
        return BS_ERR_MALFORMED;
      }
      out->kind = (uint8_t)(BS_T_PENDING |
                            ((f.number == BS_F_TERM_SET)     ? BS_T_SET
                             : (f.number == BS_F_TERM_ARRAY) ? BS_T_ARRAY
                                                             : BS_T_MAP));
      out->as.bytes = f.bytes;
      break;
    default:
      break; /* unknown field: parsed, then ignored */
    }
  }
  return (found == 1) ? BS_OK : BS_ERR_MALFORMED;
}

/* A map key is an integer or a string, never a container. */
static bs_status bs_mapkey_load(bs_symtab *syms, const bs_symbols *from,
                                bs_span key, bs_term *out) {
  bs_cursor c = bs_cursor_make(key);
  bs_pb_field f;
  int found = 0;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.wire != BS_PB_VARINT) {
      continue;
    }
    if (f.number == BS_F_MAPKEY_INTEGER) {
      if (found++) {
        return BS_ERR_MALFORMED;
      }
      out->kind = (uint8_t)BS_T_INTEGER;
      out->as.integer = (int64_t)f.varint;
    } else if (f.number == BS_F_MAPKEY_STRING) {
      bs_status st;
      if (found++) {
        return BS_ERR_MALFORMED;
      }
      out->kind = (uint8_t)BS_T_STRING;
      st = bs_symtab_translate(syms, from, f.varint, &out->as.sym);
      if (st != BS_OK) {
        return st;
      }
    }
  }
  return (found == 1) ? BS_OK : BS_ERR_MALFORMED;
}

/* Count the items of a container body: repeated field 1, whatever the kind.
 * A map entry counts as one item here and becomes two terms below. */
static bs_status bs_container_count(bs_span body, size_t *out) {
  return bs_repeated(body, 1U, NULL, 0U, out);
}

/* Place the children of every pending container, breadth-first, until none
 * are left. See the file header for why this needs no worklist. */
static bs_status bs_terms_expand(bs_world *w, bs_symtab *syms,
                                 const bs_symbols *from, uint32_t start) {
  size_t i = (size_t)start;
  size_t level_end = w->term_count;
  size_t depth = 1;

  while (i < w->term_count) {
    bs_term *t;
    uint8_t kind;
    bs_span body;
    size_t items;
    size_t placed = 0;
    uint32_t at = 0;
    bs_cursor c;
    bs_pb_field f;
    bs_status st;

    if (i >= level_end) {
      /* Everything appended while expanding the previous level is the next
       * one. Counting levels this way needs no stack at all. */
      depth++;
      level_end = w->term_count;
      if (depth > (size_t)BS_MAX_DEPTH) {
        return BS_ERR_DEPTH;
      }
    }

    t = &w->terms[i];
    if ((t->kind & BS_T_PENDING) == 0U) {
      i++;
      continue;
    }
    kind = (uint8_t)(t->kind & (uint8_t)~BS_T_PENDING);
    body = t->as.bytes;

    st = bs_container_count(body, &items);
    if (st != BS_OK) {
      return st;
    }
    /* A map stores its key and value adjacently, so it needs two slots per
     * entry rather than one. */
    if (kind == BS_T_MAP) {
      if (!bs_size_add(items, items, &items)) {
        return BS_ERR_OVERFLOW;
      }
    }
    st = bs_pool_reserve_terms(w, items, &at);
    if (st != BS_OK) {
      return st;
    }
    /* The pool is fixed and never moves, so `t` is still valid -- but it is
     * re-taken anyway, because a reader should not have to know that to trust
     * the next three lines. */
    t = &w->terms[i];
    t->kind = kind;
    t->as.list.at = at;
    t->as.list.count = (uint32_t)items;

    c = bs_cursor_make(body);
    while (!bs_cursor_done(&c)) {
      if (!bs_pb_next(&c, &f)) {
        return BS_ERR_MALFORMED;
      }
      if (f.number != 1U || f.wire != BS_PB_BYTES) {
        continue;
      }
      if (kind == BS_T_MAP) {
        bs_span key;
        bs_span value;
        if (!bs_mapentry_split(f.bytes, &key, &value)) {
          return BS_ERR_MALFORMED;
        }
        if (placed + 2U > items) {
          return BS_ERR_MALFORMED;
        }
        st = bs_mapkey_load(syms, from, key, &w->terms[at + placed]);
        if (st != BS_OK) {
          return st;
        }
        placed++;
        st = bs_term_load_shallow(syms, from, value, &w->terms[at + placed]);
        if (st != BS_OK) {
          return st;
        }
        placed++;
      } else {
        if (placed >= items) {
          return BS_ERR_MALFORMED;
        }
        st = bs_term_load_shallow(syms, from, f.bytes, &w->terms[at + placed]);
        if (st != BS_OK) {
          return st;
        }
        placed++;
      }
    }
    if (placed != items) {
      return BS_ERR_MALFORMED;
    }
    i++;
  }
  return BS_OK;
}

/* ---------------------------------------------------------------------------
 * Predicates and facts
 * ------------------------------------------------------------------------ */

/* `name(t0, ...)`. The terms are placed contiguously, which is what lets a
 * later comparison be a run-against-run walk rather than a chase. */
static bs_status bs_predicate_load(bs_world *w, bs_symtab *syms,
                                   const bs_symbols *from, bs_span pred,
                                   bs_predicate *out) {
  bs_cursor c;
  bs_pb_field f;
  size_t count = 0;
  size_t placed = 0;
  uint32_t at = 0;
  int have_name = 0;
  bs_status st;

  /* The name first, in its own pass: the schema does not promise field order,
   * and a predicate with no name is not a predicate. */
  c = bs_cursor_make(pred);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number == BS_F_PREDICATE_NAME && f.wire == BS_PB_VARINT) {
      if (have_name++) {
        return BS_ERR_MALFORMED;
      }
      st = bs_symtab_translate(syms, from, f.varint, &out->name);
      if (st != BS_OK) {
        return st;
      }
    }
  }
  if (have_name != 1) {
    return BS_ERR_MALFORMED;
  }

  st = bs_repeated(pred, BS_F_PREDICATE_TERMS, NULL, 0U, &count);
  if (st != BS_OK) {
    return st;
  }
  st = bs_pool_reserve_terms(w, count, &at);
  if (st != BS_OK) {
    return st;
  }
  out->at = at;
  out->count = (uint32_t)count;

  c = bs_cursor_make(pred);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_PREDICATE_TERMS || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (placed >= count) {
      return BS_ERR_MALFORMED;
    }
    st = bs_term_load_shallow(syms, from, f.bytes, &w->terms[at + placed]);
    if (st != BS_OK) {
      return st;
    }
    placed++;
  }
  if (placed != count) {
    return BS_ERR_MALFORMED;
  }
  /* One expansion pass for the whole predicate, rather than one per term:
   * the scan picks up every pending container the loop above left behind. */
  return bs_terms_expand(w, syms, from, at);
}

/* The datalog format a block declares, checked against what this build
 * implements.
 *
 * "An implementation must refuse a token containing blocks with a newer
 * format than the range they know" -- and with an older one. Checked here, on
 * the interpretation path, rather than in the container: a block whose
 * signature does not verify is never interpreted, and the container must be
 * able to decode a token far enough to report that its signature is wrong.
 *
 * Refusing matters because the alternative is silent: a block declaring a
 * format this build does not implement would otherwise be read with the rules
 * of a different one, and a field that means one thing here and another there
 * is how a check comes to mean something its author did not write. */
static bs_status bs_block_version_check(bs_span block) {
  bs_cursor c = bs_cursor_make(block);
  bs_pb_field f;
  int seen = 0;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_BLOCK_VERSION || f.wire != BS_PB_VARINT) {
      continue;
    }
    if (f.varint < (uint64_t)BS_DATALOG_VERSION_MIN ||
        f.varint > (uint64_t)BS_DATALOG_VERSION_MAX) {
      return BS_ERR_UNSUPPORTED;
    }
    seen = 1;
  }
  if (!seen) {
    return BS_ERR_MALFORMED; /* each block carries its own version */
  }
  return BS_OK;
}

/* Load every fact a block states, tagged with that block as its origin.
 *
 * `from` is the table the block's own indices are numbered against: its own
 * for a third-party block, the token-wide one otherwise. Passing the wrong
 * one does not fail -- it renames every predicate in the block -- which is
 * why the caller that knows the difference is the one that supplies it. */
BS_API bs_status bs_world_load_facts(bs_world *w, bs_symtab *syms,
                                     const bs_symbols *from, bs_span block,
                                     size_t block_index) {
  bs_cursor c;
  bs_pb_field f;

  if (w == NULL || syms == NULL) {
    return BS_ERR_ARGUMENT;
  }
  if (block_index >= (size_t)BS_MAX_BLOCKS) {
    return BS_ERR_LIMIT;
  }

  {
    bs_status vst = bs_block_version_check(block);
    if (vst != BS_OK) {
      return vst;
    }
  }

  c = bs_cursor_make(block);
  while (!bs_cursor_done(&c)) {
    bs_cursor inner;
    bs_pb_field g;
    int found = 0;
    bs_span pred = bs_span_make(NULL, 0);
    bs_status st;

    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_BLOCK_FACTS || f.wire != BS_PB_BYTES) {
      continue;
    }

    inner = bs_cursor_make(f.bytes);
    while (!bs_cursor_done(&inner)) {
      if (!bs_pb_next(&inner, &g)) {
        return BS_ERR_MALFORMED;
      }
      if (g.number == BS_F_FACT_PREDICATE && g.wire == BS_PB_BYTES) {
        if (found++) {
          return BS_ERR_MALFORMED;
        }
        pred = g.bytes;
      }
    }
    if (found != 1) {
      return BS_ERR_MALFORMED;
    }

    if (w->fact_count >= w->fact_cap) {
      bs_pool_full(w, BS_RESOURCE_FACTS, w->fact_cap, w->fact_count, 1U);
      return BS_ERR_NOMEM;
    }
    st = bs_predicate_load(w, syms, from, pred, &w->facts[w->fact_count].pred);
    if (st != BS_OK) {
      return st;
    }
    w->facts[w->fact_count].origin = BS_ORIGIN_ONE(block_index);
    w->fact_count++;
  }
  return BS_OK;
}

/* ---------------------------------------------------------------------------
 * Expressions
 *
 * Ops are loaded into the pool in the same postfix order the wire carries
 * them, and a closure keeps its body as a separate run so the evaluator can
 * decline to run it -- which is the whole point of a short-circuiting
 * operator.
 *
 * A closure's body has to be contiguous, and its own nested closures would
 * otherwise land in the middle of it. Same answer as for nested terms: mark
 * the closure pending, holding its source bytes, and let a forward scan place
 * each body at the current end. Appending only, so the scan never revisits.
 * ------------------------------------------------------------------------ */

#define BS_OP_PENDING 0x80U

static bs_status bs_pool_reserve_ops(bs_world *w, size_t n, uint32_t *at) {
  size_t end;
  if (!bs_size_add(w->op_count, n, &end) || end > w->op_cap) {
    bs_pool_full(w, BS_RESOURCE_OPS, w->op_cap, w->op_count, n);
    return BS_ERR_NOMEM;
  }
  if (end > 0xFFFFFFFFU) {
    return BS_ERR_LIMIT;
  }
  *at = (uint32_t)w->op_count;
  w->op_count = end;
  return BS_OK;
}

/* One Op, with a container's contents left for the scan below. */
static bs_status bs_op_load(bs_world *w, bs_symtab *syms,
                            const bs_symbols *from, bs_span op, bs_op *out) {
  bs_span body = bs_span_make(NULL, 0);
  uint32_t branch = 0;
  bs_status st = bs_op_branch(op, &branch, &body);

  if (st != BS_OK) {
    return st;
  }

  out->kind = 0;
  switch (branch) {
  case BS_F_OP_VALUE: {
    uint32_t at;
    st = bs_pool_reserve_terms(w, 1U, &at);
    if (st != BS_OK) {
      return st;
    }
    st = bs_term_load_shallow(syms, from, body, &w->terms[at]);
    if (st != BS_OK) {
      return st;
    }
    st = bs_terms_expand(w, syms, from, at);
    if (st != BS_OK) {
      return st;
    }
    out->tag = (uint8_t)BS_OP_VALUE;
    out->as.term = at;
    return BS_OK;
  }
  case BS_F_OP_UNARY:
  case BS_F_OP_BINARY: {
    uint64_t ffi = 0;
    uint8_t has_ffi = 0;
    st = bs_op_kind(body, &out->kind, &ffi, &has_ffi);
    if (st != BS_OK) {
      return st;
    }
    out->tag =
        (uint8_t)((branch == BS_F_OP_UNARY) ? BS_OP_UNARY : BS_OP_BINARY);
    out->as.ffi = 0;
    if (has_ffi) {
      /* The external call's name is a symbol like any other, so it goes
       * through the same translation: a third-party block naming a function
       * numbers it in its own table. */
      st = bs_symtab_translate(syms, from, ffi, &out->as.ffi);
      if (st != BS_OK) {
        return st;
      }
    }
    return BS_OK;
  }
  default:
    out->tag = (uint8_t)(BS_OP_PENDING | BS_OP_CLOSURE);
    out->as.closure.at = 0;
    out->as.closure.count = 0;
    out->as.closure.body.at = 0;
    out->as.closure.body.count = 0;
    out->as.closure.src = body;
    return BS_OK;
  }
}

/* Load one run of ops -- an Expression's or a Closure's -- leaving nested
 * closures pending. `field` is 1 inside an Expression and 2 inside a Closure.
 */
static bs_status bs_ops_load_run(bs_world *w, bs_symtab *syms,
                                 const bs_symbols *from, bs_span msg,
                                 uint32_t field, bs_expr *out) {
  size_t count = 0;
  size_t placed = 0;
  uint32_t at = 0;
  bs_cursor c;
  bs_pb_field f;
  bs_status st = bs_repeated(msg, field, NULL, 0U, &count);

  if (st != BS_OK) {
    return st;
  }
  st = bs_pool_reserve_ops(w, count, &at);
  if (st != BS_OK) {
    return st;
  }
  out->at = at;
  out->count = (uint32_t)count;

  c = bs_cursor_make(msg);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != field || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (placed >= count) {
      return BS_ERR_MALFORMED;
    }
    st = bs_op_load(w, syms, from, f.bytes, &w->ops[at + placed]);
    if (st != BS_OK) {
      return st;
    }
    placed++;
  }
  return (placed == count) ? BS_OK : BS_ERR_MALFORMED;
}

/* Place the body of every pending closure, breadth-first. */
static bs_status bs_ops_expand(bs_world *w, bs_symtab *syms,
                               const bs_symbols *from, uint32_t start) {
  size_t i = (size_t)start;
  size_t level_end = w->op_count;
  size_t depth = 1;

  while (i < w->op_count) {
    bs_op *o;
    bs_span src;
    bs_expr body;
    bs_cursor c;
    bs_pb_field f;
    size_t params = 0;
    uint32_t sym_at = 0;
    bs_status st;

    if (i >= level_end) {
      depth++;
      level_end = w->op_count;
      if (depth > (size_t)BS_MAX_DEPTH) {
        return BS_ERR_DEPTH;
      }
    }

    o = &w->ops[i];
    if ((o->tag & BS_OP_PENDING) == 0U) {
      i++;
      continue;
    }
    src = o->as.closure.src;

    /* Parameters first: symbol indices in the closure's own numbering,
     * translated like everything else. Counted by hand rather than with
     * bs_repeated, which only counts length-delimited fields and these are
     * varints. */
    params = 0;
    c = bs_cursor_make(src);
    while (!bs_cursor_done(&c)) {
      if (!bs_pb_next(&c, &f)) {
        return BS_ERR_MALFORMED;
      }
      if (f.number == BS_F_CLOSURE_PARAMS && f.wire == BS_PB_VARINT) {
        params++;
      }
    }
    if (params > 0U) {
      size_t end;
      if (!bs_size_add(w->sym_count, params, &end) || end > w->sym_cap) {
        bs_pool_full(w, BS_RESOURCE_PARAMS, w->sym_cap, w->sym_count, params);
        return BS_ERR_NOMEM;
      }
      sym_at = (uint32_t)w->sym_count;
      w->sym_count = end;
      {
        size_t k = 0;
        c = bs_cursor_make(src);
        while (!bs_cursor_done(&c)) {
          if (!bs_pb_next(&c, &f)) {
            return BS_ERR_MALFORMED;
          }
          if (f.number != BS_F_CLOSURE_PARAMS || f.wire != BS_PB_VARINT) {
            continue;
          }
          st = bs_symtab_translate(syms, from, f.varint, &w->syms[sym_at + k]);
          if (st != BS_OK) {
            return st;
          }
          k++;
        }
      }
    }

    st = bs_ops_load_run(w, syms, from, src, BS_F_CLOSURE_OPS, &body);
    if (st != BS_OK) {
      return st;
    }

    o = &w->ops[i];
    o->tag = (uint8_t)BS_OP_CLOSURE;
    o->as.closure.at = sym_at;
    o->as.closure.count = (uint32_t)params;
    o->as.closure.body = body;
    o->as.closure.src = bs_span_make(NULL, 0);
    i++;
  }
  return BS_OK;
}

static bs_status bs_expr_load(bs_world *w, bs_symtab *syms,
                              const bs_symbols *from, bs_span expr,
                              bs_expr *out) {
  bs_status st = bs_ops_load_run(w, syms, from, expr, BS_F_EXPR_OPS, out);
  if (st != BS_OK) {
    return st;
  }
  return bs_ops_expand(w, syms, from, out->at);
}

/* ---------------------------------------------------------------------------
 * Scopes, rules and checks
 *
 * A scope annotation names which blocks a rule may draw its premises from,
 * and it is resolved to a set of block ids here, once, rather than consulted
 * during evaluation.
 *
 * The specification is exact about the default and about what is always
 * included: "By default, only the current block, the authority block and the
 * authorizer are trusted", and "the current block and the authorizer are
 * always trusted" whatever annotations are present. Both are why the two bits
 * below are set before anything else is considered.
 *
 * The matching rule is worth stating too, because it is stricter than it
 * looks: "Only facts whose origin is a subset of these trusted origins are
 * matched." A fact derived from blocks {0, 2} is invisible to a rule trusting
 * only {0}, even though it partly comes from a block that rule trusts.
 * ------------------------------------------------------------------------ */

static bs_status bs_pool_reserve_preds(bs_world *w, size_t n, uint32_t *at) {
  size_t end;
  if (!bs_size_add(w->pred_count, n, &end) || end > w->pred_cap) {
    bs_pool_full(w, BS_RESOURCE_PREDS, w->pred_cap, w->pred_count, n);
    return BS_ERR_NOMEM;
  }
  if (end > 0xFFFFFFFFU) {
    return BS_ERR_LIMIT;
  }
  *at = (uint32_t)w->pred_count;
  w->pred_count = end;
  return BS_OK;
}

static bs_status bs_pool_reserve_exprs(bs_world *w, size_t n, uint32_t *at) {
  size_t end;
  if (!bs_size_add(w->expr_count, n, &end) || end > w->expr_cap) {
    bs_pool_full(w, BS_RESOURCE_EXPRS, w->expr_cap, w->expr_count, n);
    return BS_ERR_NOMEM;
  }
  if (end > 0xFFFFFFFFU) {
    return BS_ERR_LIMIT;
  }
  *at = (uint32_t)w->expr_count;
  w->expr_count = end;
  return BS_OK;
}

/* Which blocks one scope annotation adds. */
static bs_status bs_scope_resolve(const bs_token *t, const bs_tables *tab,
                                  size_t block_index, bs_span scope,
                                  bs_origin *add) {
  bs_cursor c = bs_cursor_make(scope);
  bs_pb_field f;
  int have_type = 0;
  int have_key = 0;
  uint64_t type = 0;
  int64_t key = 0;
  size_t i;

  *add = BS_ORIGIN_NONE;

  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.wire != BS_PB_VARINT) {
      continue;
    }
    if (f.number == BS_F_SCOPE_TYPE) {
      type = f.varint;
      have_type = 1;
    } else if (f.number == BS_F_SCOPE_PUBLIC_KEY) {
      key = (int64_t)f.varint;
      have_key = 1;
    }
  }
  if (have_type == have_key) {
    return BS_ERR_MALFORMED; /* a oneof: one branch, never both or neither */
  }

  if (have_type) {
    if (type == BS_SCOPE_AUTHORITY) {
      *add = BS_ORIGIN_ONE(0U);
      return BS_OK;
    }
    if (type == BS_SCOPE_PREVIOUS) {
      /* Every block up to and including this one. In the authorizer this
       * annotation is meaningless and the specification says to ignore it;
       * the authorizer never reaches here with a block index. */
      for (i = 0; i <= block_index && i < (size_t)BS_MAX_BLOCKS; i++) {
        *add |= BS_ORIGIN_ONE(i);
      }
      return BS_OK;
    }
    return BS_ERR_MALFORMED;
  }

  if (tab == NULL || t == NULL || key < 0 ||
      (uint64_t)key >= (uint64_t)tab->public_key_count) {
    return BS_ERR_MALFORMED;
  }
  /* A public key names every block carrying an external signature by it.
   * Naming a key nobody signed with is not an error -- it trusts nothing,
   * which is the honest reading of "the blocks verified by this key" when
   * there are none. */
  for (i = 0; i < t->block_count; i++) {
    if (t->blocks[i].has_external &&
        t->blocks[i].external_key.alg == tab->public_keys[key].alg &&
        bs_span_eq(t->blocks[i].external_key.key, tab->public_keys[key].key)) {
      *add |= BS_ORIGIN_ONE(i);
    }
  }
  return BS_OK;
}

/* The trust set of a rule: the always-trusted pair, plus whatever its scope
 * annotations add, or the authority block when there are none. */
/* The trust set of a rule, a check, or a block itself.
 *
 * `fallback` is what applies when the message carries no annotation of its
 * own. For a rule that is the block's set; for a block it is the authority,
 * which is the specification's default. A rule-level annotation takes
 * precedence over the block's, and both replace the default rather than
 * adding to it -- only the current block and the authorizer are always
 * trusted. */
static bs_status bs_trust_load(const bs_token *t, const bs_tables *tab,
                               size_t block_index, bs_span msg, uint32_t field,
                               bs_origin fallback, bs_origin *out) {
  bs_cursor c = bs_cursor_make(msg);
  bs_pb_field f;
  int annotated = 0;
  bs_origin trust = BS_ORIGIN_AUTHORIZER | BS_ORIGIN_ONE(block_index);

  while (!bs_cursor_done(&c)) {
    bs_origin add = BS_ORIGIN_NONE;
    bs_status st;
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != field || f.wire != BS_PB_BYTES) {
      continue;
    }
    st = bs_scope_resolve(t, tab, block_index, f.bytes, &add);
    if (st != BS_OK) {
      return st;
    }
    /* Multiple annotations are added, not intersected. */
    trust |= add;
    annotated = 1;
  }
  if (!annotated) {
    trust |= fallback;
  }
  *out = trust;
  return BS_OK;
}

/* What a block trusts by default: its own scope annotations if it carries
 * any, and the authority block if it does not.
 *
 * Reading this field is not optional. A block that says `trusting ed25519/k`
 * has deliberately narrowed what its own rules and checks may see, usually to
 * exclude the authority. Ignoring the annotation hands those rules the
 * default set instead -- which is wider, contains exactly what the block
 * asked to exclude, and produces no error. */
static bs_status bs_block_trust_load(const bs_token *t, const bs_tables *tab,
                                     size_t block_index, bs_span block,
                                     bs_origin *out) {
  bs_origin trust = BS_ORIGIN_NONE;
  bs_status st = bs_trust_load(t, tab, block_index, block, BS_F_BLOCK_SCOPE,
                               BS_ORIGIN_ONE(0U), &trust);
  if (st != BS_OK) {
    return st;
  }
  *out = trust;
  return BS_OK;
}

static bs_status bs_rule_load(bs_world *w, bs_symtab *syms,
                              const bs_symbols *from, const bs_token *t,
                              const bs_tables *tab, size_t block_index,
                              bs_origin block_trust, bs_span rule,
                              bs_rule *out) {
  bs_cursor c;
  bs_pb_field f;
  size_t body_count = 0;
  size_t expr_count = 0;
  size_t placed = 0;
  int have_head = 0;
  bs_status st;

  c = bs_cursor_make(rule);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number == BS_F_RULE_HEAD && f.wire == BS_PB_BYTES) {
      if (have_head++) {
        return BS_ERR_MALFORMED;
      }
      st = bs_predicate_load(w, syms, from, f.bytes, &out->head);
      if (st != BS_OK) {
        return st;
      }
    }
  }
  if (have_head != 1) {
    return BS_ERR_MALFORMED;
  }

  st = bs_repeated(rule, BS_F_RULE_BODY, NULL, 0U, &body_count);
  if (st != BS_OK) {
    return st;
  }
  st = bs_pool_reserve_preds(w, body_count, &out->body_at);
  if (st != BS_OK) {
    return st;
  }
  out->body_count = (uint32_t)body_count;

  c = bs_cursor_make(rule);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_RULE_BODY || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (placed >= body_count) {
      return BS_ERR_MALFORMED;
    }
    st = bs_predicate_load(w, syms, from, f.bytes,
                           &w->preds[out->body_at + placed]);
    if (st != BS_OK) {
      return st;
    }
    placed++;
  }
  if (placed != body_count) {
    return BS_ERR_MALFORMED;
  }

  st = bs_repeated(rule, BS_F_RULE_EXPRESSIONS, NULL, 0U, &expr_count);
  if (st != BS_OK) {
    return st;
  }
  st = bs_pool_reserve_exprs(w, expr_count, &out->expr_at);
  if (st != BS_OK) {
    return st;
  }
  out->expr_count = (uint32_t)expr_count;

  placed = 0;
  c = bs_cursor_make(rule);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_RULE_EXPRESSIONS || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (placed >= expr_count) {
      return BS_ERR_MALFORMED;
    }
    st = bs_expr_load(w, syms, from, f.bytes, &w->exprs[out->expr_at + placed]);
    if (st != BS_OK) {
      return st;
    }
    placed++;
  }
  if (placed != expr_count) {
    return BS_ERR_MALFORMED;
  }

  out->block = (uint32_t)block_index;
  return bs_trust_load(t, tab, block_index, rule, BS_F_RULE_SCOPE, block_trust,
                       &out->trust);
}

/* Load every rule and check a block states. */
BS_API bs_status bs_world_load_logic(bs_world *w, bs_symtab *syms,
                                     const bs_symbols *from, const bs_token *t,
                                     const bs_tables *tab, bs_span block,
                                     size_t block_index) {
  bs_cursor c;
  bs_pb_field f;
  bs_origin block_trust = BS_ORIGIN_NONE;
  bs_status st;

  if (w == NULL || syms == NULL) {
    return BS_ERR_ARGUMENT;
  }
  if (block_index >= (size_t)BS_MAX_BLOCKS) {
    return BS_ERR_LIMIT;
  }

  {
    bs_status vst = bs_block_version_check(block);
    if (vst != BS_OK) {
      return vst;
    }
  }

  /* What this block trusts, before any rule states its own preference. */
  st = bs_block_trust_load(t, tab, block_index, block, &block_trust);
  if (st != BS_OK) {
    return st;
  }

  c = bs_cursor_make(block);
  while (!bs_cursor_done(&c)) {
    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_BLOCK_RULES || f.wire != BS_PB_BYTES) {
      continue;
    }
    if (w->rule_count >= w->rule_cap) {
      bs_pool_full(w, BS_RESOURCE_RULES, w->rule_cap, w->rule_count, 1U);
      return BS_ERR_NOMEM;
    }
    st = bs_rule_load(w, syms, from, t, tab, block_index, block_trust, f.bytes,
                      &w->rules[w->rule_count]);
    if (st != BS_OK) {
      return st;
    }
    /* Invalid on sight, not on use: a rule whose head names a variable its
     * body never binds is rejected here rather than when it first fires. */
    st = bs_rule_bound(w, &w->rules[w->rule_count]);
    if (st != BS_OK) {
      return st;
    }
    w->rule_count++;
  }

  c = bs_cursor_make(block);
  while (!bs_cursor_done(&c)) {
    bs_cursor inner;
    bs_pb_field g;
    uint64_t kind = BS_CHECK_KIND_ONE;
    size_t queries = 0;
    uint32_t at;

    if (!bs_pb_next(&c, &f)) {
      return BS_ERR_MALFORMED;
    }
    if (f.number != BS_F_BLOCK_CHECKS || f.wire != BS_PB_BYTES) {
      continue;
    }

    inner = bs_cursor_make(f.bytes);
    while (!bs_cursor_done(&inner)) {
      if (!bs_pb_next(&inner, &g)) {
        return BS_ERR_MALFORMED;
      }
      if (g.number == BS_F_CHECK_KIND && g.wire == BS_PB_VARINT) {
        kind = g.varint;
      }
    }
    if (kind > (uint64_t)BS_CHECK_KIND_REJECT) {
      return BS_ERR_MALFORMED;
    }

    st = bs_repeated(f.bytes, BS_F_CHECK_QUERIES, NULL, 0U, &queries);
    if (st != BS_OK) {
      return st;
    }
    if (queries == 0U) {
      return BS_ERR_MALFORMED; /* a check with no query cannot mean anything */
    }
    {
      size_t end;
      if (!bs_size_add(w->rule_count, queries, &end) || end > w->rule_cap) {
        bs_pool_full(w, BS_RESOURCE_RULES, w->rule_cap, w->rule_count, queries);
        return BS_ERR_NOMEM;
      }
      at = (uint32_t)w->rule_count;
    }

    inner = bs_cursor_make(f.bytes);
    while (!bs_cursor_done(&inner)) {
      if (!bs_pb_next(&inner, &g)) {
        return BS_ERR_MALFORMED;
      }
      if (g.number != BS_F_CHECK_QUERIES || g.wire != BS_PB_BYTES) {
        continue;
      }
      if (w->rule_count >= w->rule_cap) {
        bs_pool_full(w, BS_RESOURCE_RULES, w->rule_cap, w->rule_count, 1U);
        return BS_ERR_NOMEM;
      }
      st = bs_rule_load(w, syms, from, t, tab, block_index, block_trust,
                        g.bytes, &w->rules[w->rule_count]);
      if (st != BS_OK) {
        return st;
      }
      w->rules[w->rule_count].is_query = 1;
      w->rule_count++;
    }

    if (w->check_count >= w->check_cap) {
      bs_pool_full(w, BS_RESOURCE_CHECKS, w->check_cap, w->check_count, 1U);
      return BS_ERR_NOMEM;
    }
    w->checks[w->check_count].query_at = at;
    w->checks[w->check_count].query_count = (uint32_t)queries;
    w->checks[w->check_count].kind = (uint8_t)kind;
    w->checks[w->check_count].block = (uint32_t)block_index;
    /* Its own encoding, so a failure can be reported through the same
     * printer the `blocks` tier already holds to the reference's output. */
    w->checks[w->check_count].src = f.bytes;
    w->checks[w->check_count].from_text = 0;
    w->check_count++;
  }
  return BS_OK;
}

/* ===========================================================================
 * 125_regex.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Regular expressions
 *
 * `.matches()` is the one operator whose argument is a small program written
 * by whoever made the token, run against text that also came from the token.
 * A backtracking matcher would be far less code and would be the wrong
 * answer: `(a+)+b` against a string of a's is exponential, and both halves of
 * that are attacker-chosen. So this is a Thompson simulation -- every thread
 * advanced in lockstep, one pass over the input, no backtracking -- which is
 * linear in the product of pattern and input length whatever either contains.
 *
 * The compiler is two passes, both iterative because invariant 2 forbids the
 * recursive descent this would normally be written as. First the pattern is
 * tokenised into atoms and operators with the implicit concatenations made
 * explicit; then shunting-yard turns that into postfix; then a fragment stack
 * assembles the program. Groups and alternation cost a stack entry each
 * rather than a call frame.
 *
 * Supported: literals, `.`, `[...]` with ranges and negation, `*`, `+`, `?`,
 * `|`, `(...)`, `^`, `$`, and backslash escapes.
 *
 * Not supported, and refused rather than approximated: repetition counts
 * (`{n,m}`), backreferences, lookaround, named classes (`\d`, `\w`). A
 * pattern using one of those is BS_ERR_UNSUPPORTED, never a silent mismatch,
 * because an expression that quietly answers "no" is a check that quietly
 * passes.
 *
 * One divergence to record: `.` and the classes match a *byte*, where the
 * reference implementation matches a Unicode scalar. For an ASCII pattern the
 * two agree exactly; for a pattern with a multi-byte character in a class, or
 * a `.` expected to consume one accented character, they do not. Every
 * pattern in the specification's own suite is ASCII.
 * ------------------------------------------------------------------------ */

#ifndef BS_RE_MAX_INSTS
#define BS_RE_MAX_INSTS 256
#endif

#ifndef BS_RE_MAX_CLASSES
#define BS_RE_MAX_CLASSES 16
#endif

#define BS_RE_CHAR 0U
#define BS_RE_ANY 1U
#define BS_RE_CLASS 2U
#define BS_RE_SPLIT 3U
#define BS_RE_JMP 4U
#define BS_RE_MATCH 5U
#define BS_RE_BOL 6U
#define BS_RE_EOL 7U

typedef struct bs_re_inst {
  uint8_t op;
  uint8_t ch;  /* BS_RE_CHAR */
  uint8_t cls; /* BS_RE_CLASS: which bitmap */
  uint32_t x;  /* next, or the first branch of a split */
  uint32_t y;  /* the second branch of a split */
} bs_re_inst;

/* --------------------------------------------------------------------------
 * Tokens and fragments
 * ----------------------------------------------------------------------- */

#define BS_RE_T_ATOM 0U /* a literal, `.`, or a class */
#define BS_RE_T_CONCAT 1U
#define BS_RE_T_ALT 2U
#define BS_RE_T_STAR 3U
#define BS_RE_T_PLUS 4U
#define BS_RE_T_OPT 5U
#define BS_RE_T_LPAREN 6U
#define BS_RE_T_RPAREN 7U
#define BS_RE_T_BOL 8U
#define BS_RE_T_EOL 9U

typedef struct bs_re_tok {
  uint8_t kind;
  uint8_t op; /* for atoms: BS_RE_CHAR, BS_RE_ANY or BS_RE_CLASS */
  uint8_t ch;
  uint8_t cls;
} bs_re_tok;

#ifndef BS_RE_MAX_TOKENS
#define BS_RE_MAX_TOKENS 256
#endif

/* A fragment: an entry point, and the list of instruction slots that still
 * need to be told where to go next. The dangling slots are threaded through
 * the instructions themselves, as in Thompson's original construction. */
typedef struct bs_re_frag {
  uint32_t start;
  uint32_t out; /* head of the patch list, or BS_RE_NONE */
} bs_re_frag;

#define BS_RE_NONE 0xFFFFFFFFU
/* A patch entry names an instruction and which of its two successors is the
 * hole: the low bit says x or y, the rest is the index. */
#define BS_RE_PATCH(i, is_y) (((i) << 1U) | (is_y))

/* The compiled program and everything the simulation needs to run it.
 *
 * The thread lists live here rather than as locals because a library that
 * advertises a bounded, small stack cannot spend three kilobytes of it on one
 * operator. This object comes from the evaluation arena, where its size is
 * the caller's choice rather than the C stack's. */
typedef struct bs_regex {
  bs_re_inst prog[BS_RE_MAX_INSTS];
  uint8_t classes[BS_RE_MAX_CLASSES][32]; /* 256 bits each */
  size_t count;
  size_t class_count;
  /* Simulation state. */
  uint32_t cur[BS_RE_MAX_INSTS];
  uint32_t next[BS_RE_MAX_INSTS];
  uint32_t work[BS_RE_MAX_INSTS]; /* the epsilon-closure walk */
  uint8_t seen[BS_RE_MAX_INSTS];
  /* Compilation scratch. Here for the same reason as the thread lists: as
   * locals they cost five kilobytes of stack, and the stack bound is a
   * documented number this project is measured against. */
  bs_re_tok toks[BS_RE_MAX_TOKENS];
  bs_re_tok post[BS_RE_MAX_TOKENS];
  bs_re_tok opstack[BS_RE_MAX_TOKENS];
  bs_re_frag frags[BS_RE_MAX_TOKENS];
} bs_regex;

/* --------------------------------------------------------------------------
 * Tokenising
 * ----------------------------------------------------------------------- */

/* Read a character class, `[` already consumed. */
static bs_status bs_re_class(bs_regex *re, bs_span p, size_t *i, uint8_t *out) {
  uint8_t *set;
  int negate = 0;
  size_t k;
  int first = 1;

  if (re->class_count >= (size_t)BS_RE_MAX_CLASSES) {
    return BS_ERR_LIMIT;
  }
  set = re->classes[re->class_count];
  for (k = 0; k < 32U; k++) {
    set[k] = 0;
  }

  if (*i < p.n && p.p[*i] == (uint8_t)'^') {
    negate = 1;
    (*i)++;
  }

  while (*i < p.n) {
    uint8_t lo;
    uint8_t hi;

    if (p.p[*i] == (uint8_t)']' && !first) {
      (*i)++;
      if (negate) {
        for (k = 0; k < 32U; k++) {
          set[k] = (uint8_t)~set[k];
        }
      }
      *out = (uint8_t)re->class_count;
      re->class_count++;
      return BS_OK;
    }
    first = 0;

    lo = p.p[*i];
    if (lo == (uint8_t)'\\') {
      (*i)++;
      if (*i >= p.n) {
        return BS_ERR_MALFORMED;
      }
      lo = p.p[*i];
    }
    (*i)++;

    hi = lo;
    /* A range, unless the `-` is the last character before the bracket. */
    if (*i + 1U < p.n && p.p[*i] == (uint8_t)'-' &&
        p.p[*i + 1U] != (uint8_t)']') {
      (*i)++;
      hi = p.p[*i];
      if (hi == (uint8_t)'\\') {
        (*i)++;
        if (*i >= p.n) {
          return BS_ERR_MALFORMED;
        }
        hi = p.p[*i];
      }
      (*i)++;
      if (hi < lo) {
        return BS_ERR_MALFORMED;
      }
    }

    for (k = (size_t)lo; k <= (size_t)hi; k++) {
      set[k >> 3U] |= (uint8_t)(1U << (k & 7U));
    }
  }
  return BS_ERR_MALFORMED; /* unterminated class */
}

/* Tokenise, inserting the concatenations the syntax leaves implicit. */
static bs_status bs_re_tokenise(bs_regex *re, bs_span p, bs_re_tok *out,
                                size_t *count) {
  size_t i = 0;
  size_t n = 0;
  int prev_atom = 0; /* whether a concatenation may precede the next token */
  int prev_quantifier = 0; /* the previous token was `*`, `+` or `?` */

  while (i < p.n) {
    uint8_t c = p.p[i];
    bs_re_tok t;
    int is_atom = 0;

    t.op = 0;
    t.ch = 0;
    t.cls = 0;

    switch (c) {
    case (uint8_t)'(':
      t.kind = (uint8_t)BS_RE_T_LPAREN;
      is_atom = 1;
      i++;
      break;
    case (uint8_t)')':
      t.kind = (uint8_t)BS_RE_T_RPAREN;
      i++;
      prev_atom = 1;
      prev_quantifier = 0;
      goto emit;
    case (uint8_t)'|':
      t.kind = (uint8_t)BS_RE_T_ALT;
      i++;
      prev_atom = 0;
      prev_quantifier = 0;
      goto emit;
    case (uint8_t)'*':
    case (uint8_t)'+':
    case (uint8_t)'?':
      /* A quantifier with nothing to repeat is a syntax error, not a literal.
       *
       * And a `?` directly after another quantifier is the lazy marker, which
       * changes which match an engine prefers and not whether one exists --
       * so for a yes/no test it is absorbed. Treating it as a second
       * quantifier instead made `X+?` compile to `(X+)?`, which matches the
       * empty string: a pattern demanding at least one repetition would then
       * match every subject, because the search is unanchored. Any other
       * doubled quantifier is refused rather than guessed at. */
      if (!prev_atom || prev_quantifier) {
        return BS_ERR_MALFORMED;
      }
      t.kind = (c == (uint8_t)'*')   ? (uint8_t)BS_RE_T_STAR
               : (c == (uint8_t)'+') ? (uint8_t)BS_RE_T_PLUS
                                     : (uint8_t)BS_RE_T_OPT;
      i++;
      if (i < p.n && p.p[i] == (uint8_t)'?') {
        i++; /* A single lazy suffix belongs to this quantifier. */
      }
      prev_atom = 1;
      prev_quantifier = 1;
      goto emit;
    case (uint8_t)'{':
      /* Repetition counts are not implemented. Refused, so a pattern using
       * one is an error rather than a mismatch. */
      return BS_ERR_UNSUPPORTED;
    case (uint8_t)'^':
      t.kind = (uint8_t)BS_RE_T_BOL;
      is_atom = 1;
      i++;
      break;
    case (uint8_t)'$':
      t.kind = (uint8_t)BS_RE_T_EOL;
      is_atom = 1;
      i++;
      break;
    case (uint8_t)'.':
      t.kind = (uint8_t)BS_RE_T_ATOM;
      t.op = (uint8_t)BS_RE_ANY;
      is_atom = 1;
      i++;
      break;
    case (uint8_t)'[': {
      bs_status st;
      i++;
      t.kind = (uint8_t)BS_RE_T_ATOM;
      t.op = (uint8_t)BS_RE_CLASS;
      st = bs_re_class(re, p, &i, &t.cls);
      if (st != BS_OK) {
        return st;
      }
      is_atom = 1;
      break;
    }
    case (uint8_t)'\\':
      i++;
      if (i >= p.n) {
        return BS_ERR_MALFORMED;
      }
      /* Only literal escapes. A named class such as \\d would need Unicode
       * tables to match the reference, so it is refused. */
      if ((p.p[i] >= (uint8_t)'a' && p.p[i] <= (uint8_t)'z') ||
          (p.p[i] >= (uint8_t)'A' && p.p[i] <= (uint8_t)'Z')) {
        return BS_ERR_UNSUPPORTED;
      }
      t.kind = (uint8_t)BS_RE_T_ATOM;
      t.op = (uint8_t)BS_RE_CHAR;
      t.ch = p.p[i];
      is_atom = 1;
      i++;
      break;
    default:
      t.kind = (uint8_t)BS_RE_T_ATOM;
      t.op = (uint8_t)BS_RE_CHAR;
      t.ch = c;
      is_atom = 1;
      i++;
      break;
    }

    /* Two adjacent atoms are a concatenation, and the grammar never writes
     * the operator down. */
    if (is_atom && prev_atom) {
      if (n >= (size_t)BS_RE_MAX_TOKENS) {
        return BS_ERR_LIMIT;
      }
      out[n].kind = (uint8_t)BS_RE_T_CONCAT;
      out[n].op = 0;
      out[n].ch = 0;
      out[n].cls = 0;
      n++;
    }
    prev_atom = (t.kind != (uint8_t)BS_RE_T_LPAREN);
    prev_quantifier = 0;

  emit:
    if (n >= (size_t)BS_RE_MAX_TOKENS) {
      return BS_ERR_LIMIT;
    }
    out[n] = t;
    n++;
  }
  *count = n;
  return BS_OK;
}

/* --------------------------------------------------------------------------
 * Shunting-yard, then assembly
 * ----------------------------------------------------------------------- */

static unsigned int bs_re_prec(uint8_t kind) {
  switch (kind) {
  case BS_RE_T_ALT:
    return 1U;
  case BS_RE_T_CONCAT:
    return 2U;
  default:
    return 3U; /* the postfix repetitions bind tightest */
  }
}

static bs_status bs_re_emit(bs_regex *re, uint8_t op, uint8_t ch, uint8_t cls,
                            uint32_t *at) {
  if (re->count >= (size_t)BS_RE_MAX_INSTS) {
    return BS_ERR_LIMIT;
  }
  re->prog[re->count].op = op;
  re->prog[re->count].ch = ch;
  re->prog[re->count].cls = cls;
  re->prog[re->count].x = 0;
  re->prog[re->count].y = 0;
  *at = (uint32_t)re->count;
  re->count++;
  return BS_OK;
}

static uint32_t *bs_re_slot(bs_regex *re, uint32_t patch) {
  bs_re_inst *in = &re->prog[patch >> 1U];
  return ((patch & 1U) != 0U) ? &in->y : &in->x;
}

static void bs_re_patch(bs_regex *re, uint32_t list, uint32_t target) {
  while (list != BS_RE_NONE) {
    uint32_t *slot = bs_re_slot(re, list);
    uint32_t next = *slot;
    *slot = target;
    list = next;
  }
}

static uint32_t bs_re_append(bs_regex *re, uint32_t a, uint32_t b) {
  uint32_t head = a;
  uint32_t cur;
  if (a == BS_RE_NONE) {
    return b;
  }
  cur = a;
  for (;;) {
    uint32_t *slot = bs_re_slot(re, cur);
    if (*slot == BS_RE_NONE) {
      *slot = b;
      return head;
    }
    cur = *slot;
  }
}

static bs_status bs_re_build(bs_regex *re, const bs_re_tok *post, size_t n) {
  bs_re_frag *stack = re->frags;
  size_t sp = 0;
  size_t i;
  bs_status st;
  uint32_t at;

  for (i = 0; i < n; i++) {
    const bs_re_tok *t = &post[i];
    bs_re_frag a;
    bs_re_frag b;

    switch (t->kind) {
    case BS_RE_T_ATOM:
      st = bs_re_emit(re, t->op, t->ch, t->cls, &at);
      if (st != BS_OK) {
        return st;
      }
      re->prog[at].x = BS_RE_NONE;
      stack[sp].start = at;
      stack[sp].out = BS_RE_PATCH(at, 0U);
      sp++;
      break;

    case BS_RE_T_BOL:
    case BS_RE_T_EOL:
      st = bs_re_emit(re,
                      (t->kind == (uint8_t)BS_RE_T_BOL) ? (uint8_t)BS_RE_BOL
                                                        : (uint8_t)BS_RE_EOL,
                      0, 0, &at);
      if (st != BS_OK) {
        return st;
      }
      re->prog[at].x = BS_RE_NONE;
      stack[sp].start = at;
      stack[sp].out = BS_RE_PATCH(at, 0U);
      sp++;
      break;

    case BS_RE_T_CONCAT:
      if (sp < 2U) {
        return BS_ERR_MALFORMED;
      }
      b = stack[--sp];
      a = stack[--sp];
      bs_re_patch(re, a.out, b.start);
      stack[sp].start = a.start;
      stack[sp].out = b.out;
      sp++;
      break;

    case BS_RE_T_ALT:
      if (sp < 2U) {
        return BS_ERR_MALFORMED;
      }
      b = stack[--sp];
      a = stack[--sp];
      st = bs_re_emit(re, (uint8_t)BS_RE_SPLIT, 0, 0, &at);
      if (st != BS_OK) {
        return st;
      }
      re->prog[at].x = a.start;
      re->prog[at].y = b.start;
      stack[sp].start = at;
      stack[sp].out = bs_re_append(re, a.out, b.out);
      sp++;
      break;

    case BS_RE_T_STAR:
    case BS_RE_T_PLUS:
    case BS_RE_T_OPT:
      if (sp < 1U) {
        return BS_ERR_MALFORMED;
      }
      a = stack[--sp];
      st = bs_re_emit(re, (uint8_t)BS_RE_SPLIT, 0, 0, &at);
      if (st != BS_OK) {
        return st;
      }
      re->prog[at].x = a.start;
      re->prog[at].y = BS_RE_NONE;
      if (t->kind == (uint8_t)BS_RE_T_STAR) {
        bs_re_patch(re, a.out, at);
        stack[sp].start = at;
        stack[sp].out = BS_RE_PATCH(at, 1U);
      } else if (t->kind == (uint8_t)BS_RE_T_PLUS) {
        bs_re_patch(re, a.out, at);
        stack[sp].start = a.start;
        stack[sp].out = BS_RE_PATCH(at, 1U);
      } else {
        stack[sp].start = at;
        stack[sp].out = bs_re_append(re, a.out, BS_RE_PATCH(at, 1U));
      }
      sp++;
      break;

    default:
      return BS_ERR_MALFORMED;
    }
  }

  if (sp == 0U) {
    /* An empty pattern matches everywhere. */
    st = bs_re_emit(re, (uint8_t)BS_RE_MATCH, 0, 0, &at);
    return st;
  }
  if (sp != 1U) {
    return BS_ERR_MALFORMED;
  }
  st = bs_re_emit(re, (uint8_t)BS_RE_MATCH, 0, 0, &at);
  if (st != BS_OK) {
    return st;
  }
  bs_re_patch(re, stack[0].out, at);
  /* The program's entry point is the fragment's start, which the simulation
   * below reads from prog[0].x of a synthesised jump so that entry is always
   * instruction zero's target. */
  if (re->count >= (size_t)BS_RE_MAX_INSTS) {
    return BS_ERR_LIMIT;
  }
  re->prog[re->count].op = (uint8_t)BS_RE_JMP;
  re->prog[re->count].ch = 0;
  re->prog[re->count].cls = 0;
  re->prog[re->count].x = stack[0].start;
  re->prog[re->count].y = 0;
  re->count++;
  return BS_OK;
}

static bs_status bs_re_compile(bs_regex *re, bs_span pattern) {
  bs_re_tok *toks = re->toks;
  bs_re_tok *post = re->post;
  bs_re_tok *ops = re->opstack;
  size_t ntok = 0;
  size_t npost = 0;
  size_t nops = 0;
  size_t i;
  bs_status st;

  re->count = 0;
  re->class_count = 0;

  st = bs_re_tokenise(re, pattern, toks, &ntok);
  if (st != BS_OK) {
    return st;
  }

  /* Shunting-yard: operators to a stack, atoms straight out, parentheses
   * flushing back to the matching opener. */
  for (i = 0; i < ntok; i++) {
    bs_re_tok t = toks[i];
    if (t.kind == (uint8_t)BS_RE_T_ATOM || t.kind == (uint8_t)BS_RE_T_BOL ||
        t.kind == (uint8_t)BS_RE_T_EOL) {
      post[npost] = t;
      npost++;
      continue;
    }
    if (t.kind == (uint8_t)BS_RE_T_LPAREN) {
      ops[nops] = t;
      nops++;
      continue;
    }
    if (t.kind == (uint8_t)BS_RE_T_RPAREN) {
      while (nops > 0U && ops[nops - 1U].kind != (uint8_t)BS_RE_T_LPAREN) {
        nops--;
        post[npost] = ops[nops];
        npost++;
      }
      if (nops == 0U) {
        return BS_ERR_MALFORMED; /* unbalanced */
      }
      nops--; /* discard the opener */
      continue;
    }
    while (nops > 0U && ops[nops - 1U].kind != (uint8_t)BS_RE_T_LPAREN &&
           bs_re_prec(ops[nops - 1U].kind) >= bs_re_prec(t.kind)) {
      nops--;
      post[npost] = ops[nops];
      npost++;
    }
    ops[nops] = t;
    nops++;
  }
  while (nops > 0U) {
    nops--;
    if (ops[nops].kind == (uint8_t)BS_RE_T_LPAREN) {
      return BS_ERR_MALFORMED;
    }
    post[npost] = ops[nops];
    npost++;
  }

  return bs_re_build(re, post, npost);
}

/* --------------------------------------------------------------------------
 * Simulation
 * ----------------------------------------------------------------------- */

/* Add a thread and everything reachable from it without consuming input.
 * `seen` keeps each instruction to one thread per position, which is what
 * bounds the work and removes backtracking entirely. */
static void bs_re_add(bs_regex *re, uint32_t pc, uint32_t *list, size_t *n,
                      uint8_t *seen, size_t pos, size_t len) {
  uint32_t *stack = re->work;
  size_t sp = 0;

  stack[sp] = pc;
  sp++;
  while (sp > 0U) {
    const bs_re_inst *in;
    sp--;
    pc = stack[sp];
    if (pc == BS_RE_NONE || (size_t)pc >= re->count || seen[pc]) {
      continue;
    }
    seen[pc] = 1;
    in = &re->prog[pc];
    if (in->op == (uint8_t)BS_RE_SPLIT || in->op == (uint8_t)BS_RE_JMP) {
      if (in->op == (uint8_t)BS_RE_SPLIT && sp < (size_t)BS_RE_MAX_INSTS) {
        stack[sp] = in->y;
        sp++;
      }
      if (sp < (size_t)BS_RE_MAX_INSTS) {
        stack[sp] = in->x;
        sp++;
      }
      continue;
    }
    if (in->op == (uint8_t)BS_RE_BOL) {
      if (pos == 0U && sp < (size_t)BS_RE_MAX_INSTS) {
        stack[sp] = in->x;
        sp++;
      }
      continue;
    }
    if (in->op == (uint8_t)BS_RE_EOL) {
      if (pos == len && sp < (size_t)BS_RE_MAX_INSTS) {
        stack[sp] = in->x;
        sp++;
      }
      continue;
    }
    list[*n] = pc;
    (*n)++;
  }
}

/* Does the pattern match anywhere in `text`?
 *
 * Unanchored, like the reference: a new thread starts at every position, all
 * of them advanced together. One pass, no backtracking, and the work is
 * bounded by pattern length times input length however hostile either is. */
/* The simulation is linear in the subject, but its constant is the program
 * size -- and a token chooses both. One `.matches()` costing one step made
 * the work budget say nothing at all about regex evaluation, which is the
 * fifth attacker-scaled loop in the library and the one whose whole design
 * rationale is that it cannot be made to blow up. Linear is not free. */
static bs_status bs_re_search(bs_world *w, bs_regex *re, bs_span text,
                              int *out) {
  uint32_t *cur = re->cur;
  uint32_t *next = re->next;
  uint8_t *seen = re->seen;
  size_t ncur = 0;
  size_t nnext;
  size_t pos;
  size_t k;
  uint32_t entry;

  if (re->count == 0U) {
    return BS_ERR_MALFORMED;
  }
  entry = re->prog[re->count - 1U].x;

  for (k = 0; k < re->count; k++) {
    seen[k] = 0;
  }
  bs_re_add(re, entry, cur, &ncur, seen, 0U, text.n);
  for (k = 0; k < ncur; k++) {
    if (re->prog[cur[k]].op == (uint8_t)BS_RE_MATCH) {
      *out = 1;
      return BS_OK;
    }
  }

  for (pos = 0; pos < text.n; pos++) {
    uint8_t c = text.p[pos];
    size_t j;

    /* One step per instruction the position costs: the thread lists are
     * bounded by the program, so this is the real work. */
    bs_spend(w, re->count);
    if (bs_exhausted(w)) {
      return BS_ERR_LIMIT;
    }

    nnext = 0;
    for (k = 0; k < re->count; k++) {
      seen[k] = 0;
    }

    for (j = 0; j < ncur; j++) {
      const bs_re_inst *in = &re->prog[cur[j]];
      int hit = 0;
      switch (in->op) {
      case BS_RE_CHAR:
        hit = (c == in->ch);
        break;
      case BS_RE_ANY:
        /* As in the reference, `.` does not cross a newline. */
        hit = (c != (uint8_t)'\n');
        break;
      case BS_RE_CLASS:
        hit =
            ((re->classes[in->cls][c >> 3U] & (uint8_t)(1U << (c & 7U))) != 0U);
        break;
      default:
        break;
      }
      if (hit) {
        bs_re_add(re, in->x, next, &nnext, seen, pos + 1U, text.n);
      }
    }

    /* Unanchored: a match may start here too. */
    bs_re_add(re, entry, next, &nnext, seen, pos + 1U, text.n);

    for (k = 0; k < nnext; k++) {
      cur[k] = next[k];
      if (re->prog[next[k]].op == (uint8_t)BS_RE_MATCH) {
        *out = 1;
        return BS_OK;
      }
    }
    ncur = nnext;
  }

  *out = 0;
  return BS_OK;
}

/* Compile and run in one call.
 *
 * The compiled program is a few kilobytes -- an instruction array and the
 * class bitmaps -- which is more than belongs on the stack in a library that
 * advertises a bounded one. It comes from the evaluation arena instead, and
 * goes back with everything else when the expression finishes.
 *
 * Nothing is cached between calls. A rule evaluated against a thousand facts
 * recompiles its pattern a thousand times, which is the honest trade for now:
 * a cache is state, and state that outlives one expression is the thing this
 * design has been avoiding everywhere else. */
static bs_status bs_re_match(bs_world *w, const bs_symtab *syms,
                             bs_arena *arena, bs_term subject, bs_term pattern,
                             int *out) {
  bs_span text;
  bs_span pat;
  bs_regex *re;
  bs_status st;

  if (!bs_symtab_get(syms, subject.as.sym, &text) ||
      !bs_symtab_get(syms, pattern.as.sym, &pat)) {
    return BS_ERR_TYPE;
  }
  re = (bs_regex *)bs_arena_alloc(arena, sizeof(bs_regex), BS_ALIGN_MAX);
  if (re == NULL) {
    return BS_ERR_NOMEM;
  }
  st = bs_re_compile(re, pat);
  if (st != BS_OK) {
    return st;
  }
  return bs_re_search(w, re, text, out);
}

/* ===========================================================================
 * 120_eval.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Expression evaluation
 *
 * The same postfix opcode stream the printer renders, actually executed. A
 * value stack, one pass, no allocation beyond what the world's pools already
 * hold -- and every intermediate value discarded afterwards, because an
 * expression must leave exactly one boolean behind and nothing else it built
 * along the way can be referred to again.
 *
 * Three semantics from the specification are easy to get subtly wrong, and
 * each one changes authorization outcomes rather than merely erroring:
 *
 *   - Integer arithmetic must *fail* on overflow, not wrap. A token that
 *     computes its way past INT64_MAX does not get a smaller number; the
 *     expression is an error and the check that contained it fails.
 *   - Strict equality (===) is a type error across types. Lenient equality
 *     (==) is simply false across types. Confusing them turns a check that
 *     should have failed loudly into one that quietly returns false, or the
 *     reverse.
 *   - Comparison is defined on integers and dates, and on nothing else.
 *     `"a" < "b"` is not false, it is a type error.
 * ------------------------------------------------------------------------ */

/* The stack an expression may use. The specification bounds expressions
 * through the run limits rather than by depth, so this is a structural
 * ceiling: an opcode stream that needs more is refused, never accommodated. */
#ifndef BS_MAX_EVAL_STACK
#define BS_MAX_EVAL_STACK 32
#endif

typedef struct bs_eval {
  bs_world *w;
  bs_symtab *syms;
  bs_arena *arena; /* scratch for values an operator builds, rewound after */
  const bs_binding *bindings;
  size_t binding_count;
  bs_term stack[BS_MAX_EVAL_STACK];
  size_t sp;
} bs_eval;

static bs_status bs_push(bs_eval *e, bs_term v) {
  if (e->sp >= (size_t)BS_MAX_EVAL_STACK) {
    return BS_ERR_LIMIT;
  }
  e->stack[e->sp] = v;
  e->sp++;
  return BS_OK;
}

static bs_status bs_pop(bs_eval *e, bs_term *out) {
  if (e->sp == 0U) {
    return BS_ERR_MALFORMED; /* the opcode stream underflows its own stack */
  }
  e->sp--;
  *out = e->stack[e->sp];
  return BS_OK;
}

/* Resolve a variable to its binding, or report that it has none. */
static bs_status bs_resolve(const bs_eval *e, bs_term in, bs_term *out) {
  size_t i;
  if (in.kind != (uint8_t)BS_T_VARIABLE) {
    *out = in;
    return BS_OK;
  }
  for (i = 0; i < e->binding_count; i++) {
    if (e->bindings[i].sym == in.as.sym) {
      *out = e->bindings[i].value;
      return BS_OK;
    }
  }
  /* An unbound variable in an expression. The specification requires every
   * variable in an expression to appear in a predicate of the same rule, so
   * reaching here means the rule was accepted when it should not have been. */
  return BS_ERR_TYPE;
}

static bs_term bs_bool(int b) {
  bs_term t;
  t.kind = (uint8_t)BS_T_BOOL;
  t.as.boolean = (b != 0);
  return t;
}

static bs_term bs_int(int64_t v) {
  bs_term t;
  t.kind = (uint8_t)BS_T_INTEGER;
  t.as.integer = v;
  return t;
}

/* Equality, without recursion.
 *
 * Comparing two nested terms is naturally a tree walk, and a tree walk is
 * naturally recursive -- which invariant 2 forbids, and for a good reason
 * here: the terms come off the wire, so their nesting is chosen by whoever
 * sent the token.
 *
 * So the walk carries an explicit frame stack. Each frame is one pending
 * comparison; `last` carries a finished frame's answer back to its parent,
 * which is what a return value would do. Arrays and maps compare position by
 * position. Sets compare as sets -- same size and every element of one present
 * in the other -- because the specification treats them as deduplicated
 * collections, so two encodings of the same set must be equal.
 */
typedef struct bs_eqframe {
  bs_term a;
  bs_term b;
  uint32_t i; /* position in a */
  uint32_t j; /* position in b, while searching for a match for a[i] */
  uint8_t mode;
} bs_eqframe;

static int bs_term_eq(bs_world *w, bs_term a, bs_term b) {
  bs_eqframe st[BS_MAX_DEPTH + 2];
  size_t d = 1;
  int last = 1;

  st[0].a = a;
  st[0].b = b;
  st[0].i = 0;
  st[0].j = 0;

  while (d > 0U) {
    bs_eqframe *f = &st[d - 1U];

    /* Comparing two containers is quadratic in their sizes, and both come
     * from the token. Charged per step so a single comparison cannot be an
     * unbounded amount of work hiding behind one opcode. */
    bs_spend(w, 1U);

    if (f->a.kind != f->b.kind) {
      last = 0;
      d--;
      continue;
    }

    switch (f->a.kind) {
    case BS_T_VARIABLE:
    case BS_T_STRING:
      last = (f->a.as.sym == f->b.as.sym);
      d--;
      continue;
    case BS_T_INTEGER:
      last = (f->a.as.integer == f->b.as.integer);
      d--;
      continue;
    case BS_T_DATE:
      last = (f->a.as.date == f->b.as.date);
      d--;
      continue;
    case BS_T_BYTES:
      last = bs_span_eq(f->a.as.bytes, f->b.as.bytes);
      d--;
      continue;
    case BS_T_BOOL:
      last = (f->a.as.boolean == f->b.as.boolean);
      d--;
      continue;
    case BS_T_NULL:
      last = 1; /* null is always equal to itself */
      d--;
      continue;
    case BS_T_CLOSURE:
      /* A closure is not a value and has no equality. Its `as.list.at` is an
       * index into the OPCODE pool, so letting it fall through to the
       * container path below would read the term pool at an offset that means
       * something else entirely. The parser never builds such a comparison,
       * but the wire format can carry one. */
      last = 0;
      d--;
      continue;
    default:
      break;
    }

    if (f->a.as.list.count != f->b.as.list.count) {
      last = 0;
      d--;
      continue;
    }
    if (d >= sizeof st / sizeof st[0]) {
      /* Deeper than the loader would have accepted, so unreachable through
       * the public API -- and answering "unequal" rather than reading past
       * the stack is the right answer if it ever is reached. */
      BS_ASSERT(0);
      return 0;
    }

    if (f->a.kind == (uint8_t)BS_T_SET) {
      /* Searching b for a match for a[i]. */
      if (f->j > 0U && last) {
        f->i++;
        f->j = 0;
      }
      if (f->i >= f->a.as.list.count) {
        last = 1;
        d--;
        continue;
      }
      if (f->j >= f->b.as.list.count) {
        last = 0; /* a[i] is in no position of b */
        d--;
        continue;
      }
      st[d].a = w->terms[f->a.as.list.at + f->i];
      st[d].b = w->terms[f->b.as.list.at + f->j];
      st[d].i = 0;
      st[d].j = 0;
      f->j++;
      d++;
      continue;
    }

    /* Arrays, and maps whose keys and values sit adjacently, compare
     * position by position. */
    if (f->i > 0U && !last) {
      d--;
      continue;
    }
    if (f->i >= f->a.as.list.count) {
      last = 1;
      d--;
      continue;
    }
    st[d].a = w->terms[f->a.as.list.at + f->i];
    st[d].b = w->terms[f->b.as.list.at + f->i];
    st[d].i = 0;
    st[d].j = 0;
    f->i++;
    d++;
  }
  return last;
}

static int bs_run_contains(bs_world *w, uint32_t at, uint32_t count,
                           bs_term needle) {
  uint32_t i = 0;
  for (; i < count; i++) {
    if (bs_term_eq(w, w->terms[at + i], needle)) {
      return 1;
    }
  }
  return 0;
}

/* `<`, `>`, `<=`, `>=`: integers and dates only. Anything else is a type
 * error rather than false, because "is this string less than that date" has
 * no answer and pretending it is `false` hides a mistake in the token. */
static bs_status bs_compare(bs_term a, bs_term b, int *out) {
  if (a.kind != b.kind) {
    return BS_ERR_TYPE;
  }
  if (a.kind == (uint8_t)BS_T_INTEGER) {
    *out = (a.as.integer < b.as.integer) ? -1 : (a.as.integer > b.as.integer);
    return BS_OK;
  }
  if (a.kind == (uint8_t)BS_T_DATE) {
    *out = (a.as.date < b.as.date) ? -1 : (a.as.date > b.as.date);
    return BS_OK;
  }
  return BS_ERR_TYPE;
}

/* Integer arithmetic, checked. The specification is explicit: "Integer
 * operations must have overflow checks. If it overflows, the expression
 * fails." Wrapping would let a token compute its way to a smaller number and
 * satisfy a bound it should not. */
static bs_status bs_arith(uint32_t op, int64_t x, int64_t y, int64_t *out) {
#ifdef BS_HAS_OVERFLOW_BUILTINS
  switch (op) {
  case 9U:
    return __builtin_add_overflow(x, y, out) ? BS_ERR_OVERFLOW : BS_OK;
  case 10U:
    return __builtin_sub_overflow(x, y, out) ? BS_ERR_OVERFLOW : BS_OK;
  case 11U:
    return __builtin_mul_overflow(x, y, out) ? BS_ERR_OVERFLOW : BS_OK;
  default:
    break;
  }
#else
  switch (op) {
  case 9U:
    if ((y > 0 && x > INT64_MAX - y) || (y < 0 && x < INT64_MIN - y)) {
      return BS_ERR_OVERFLOW;
    }
    *out = x + y;
    return BS_OK;
  case 10U:
    if ((y < 0 && x > INT64_MAX + y) || (y > 0 && x < INT64_MIN + y)) {
      return BS_ERR_OVERFLOW;
    }
    *out = x - y;
    return BS_OK;
  case 11U:
    if (x != 0 && y != 0) {
      int64_t r = x * y;
      if (r / x != y) {
        return BS_ERR_OVERFLOW;
      }
      *out = r;
    } else {
      *out = 0;
    }
    return BS_OK;
  default:
    break;
  }
#endif
  /* Division. Zero is an error, and so is INT64_MIN / -1, whose result has no
   * representation -- on most machines it traps rather than wrapping. */
  if (y == 0) {
    return BS_ERR_OVERFLOW;
  }
  if (x == INT64_MIN && y == -1) {
    return BS_ERR_OVERFLOW;
  }
  *out = x / y;
  return BS_OK;
}

/* The name `.type()` returns for each kind, interned on demand so the result
 * is an ordinary string term and comparisons against it are ordinary symbol
 * comparisons. */
static bs_status bs_typeof(bs_eval *e, bs_term v, bs_term *out) {
  /* Lengths from sizeof, not from a scan: a hand-written walk to the
   * terminator is an idiom the optimiser rewrites into a call to strlen,
   * which would put a str* function into the shipped object. That is not
   * hypothetical -- it is what tools/check_invariants.py caught here. */
  static const bs_static_symbol NAMES[] = {
      BS_SYM("variable"), BS_SYM("integer"), BS_SYM("string"), BS_SYM("date"),
      BS_SYM("bytes"),    BS_SYM("bool"),    BS_SYM("set"),    BS_SYM("null"),
      BS_SYM("array"),    BS_SYM("map"),
  };

  if (v.kind == (uint8_t)BS_T_VARIABLE ||
      v.kind >= (uint8_t)(sizeof NAMES / sizeof NAMES[0])) {
    /* A variable has no type of its own: it is resolved before it gets
     * here, and reaching this means it was never bound. */
    return BS_ERR_TYPE;
  }
  out->kind = (uint8_t)BS_T_STRING;
  return bs_symtab_intern(e->syms,
                          bs_span_make(NAMES[v.kind].text, NAMES[v.kind].len),
                          &out->as.sym);
}

/* `.length()`: bytes for a string, elements for a container. The
 * specification counts UTF-8 bytes rather than characters, deliberately --
 * counting grapheme clusters would give different answers in different
 * languages, which is not something an authorization decision can afford. */
static bs_status bs_length(const bs_eval *e, bs_term v, int64_t *out) {
  bs_span text;
  switch (v.kind) {
  case BS_T_STRING:
    if (!bs_symtab_get(e->syms, v.as.sym, &text)) {
      return BS_ERR_TYPE;
    }
    *out = (int64_t)text.n;
    return BS_OK;
  case BS_T_BYTES:
    *out = (int64_t)v.as.bytes.n;
    return BS_OK;
  case BS_T_SET:
  case BS_T_ARRAY:
    *out = (int64_t)v.as.list.count;
    return BS_OK;
  case BS_T_MAP:
    /* Keys and values are stored adjacently; the length of a map is its
     * number of entries, not its number of slots. */
    *out = (int64_t)(v.as.list.count / 2U);
    return BS_OK;
  default:
    return BS_ERR_TYPE;
  }
}

/* `.contains()`: membership for a container, superset for two sets, and a
 * substring test between two strings. */
static bs_status bs_contains(const bs_eval *e, bs_term hay, bs_term needle,
                             int *out) {
  uint32_t i;

  if (hay.kind == (uint8_t)BS_T_SET && needle.kind == (uint8_t)BS_T_SET) {
    /* Between two sets, whether the first is a superset of the second. */
    for (i = 0; i < needle.as.list.count; i++) {
      if (!bs_run_contains(e->w, hay.as.list.at, hay.as.list.count,
                           e->w->terms[needle.as.list.at + i])) {
        *out = 0;
        return BS_OK;
      }
    }
    *out = 1;
    return BS_OK;
  }

  switch (hay.kind) {
  case BS_T_SET:
  case BS_T_ARRAY:
    *out = bs_run_contains(e->w, hay.as.list.at, hay.as.list.count, needle);
    return BS_OK;
  case BS_T_MAP:
    /* For a map, whether the argument is one of its keys. Keys sit at even
     * offsets. Anything that is not an integer or a string cannot be a key,
     * and the answer is false rather than an error. */
    *out = 0;
    if (needle.kind != (uint8_t)BS_T_INTEGER &&
        needle.kind != (uint8_t)BS_T_STRING) {
      return BS_OK;
    }
    for (i = 0; i + 1U < hay.as.list.count; i += 2U) {
      if (bs_term_eq(e->w, e->w->terms[hay.as.list.at + i], needle)) {
        *out = 1;
        return BS_OK;
      }
    }
    return BS_OK;
  case BS_T_STRING: {
    bs_span h;
    bs_span n;
    size_t i2;
    if (needle.kind != (uint8_t)BS_T_STRING) {
      return BS_ERR_TYPE;
    }
    if (!bs_symtab_get(e->syms, hay.as.sym, &h) ||
        !bs_symtab_get(e->syms, needle.as.sym, &n)) {
      return BS_ERR_TYPE;
    }
    *out = 0;
    if (n.n > h.n) {
      return BS_OK;
    }
    for (i2 = 0; i2 + n.n <= h.n; i2++) {
      bs_span window;
      if (bs_span_slice(h, i2, n.n, &window) && bs_span_eq(window, n)) {
        *out = 1;
        return BS_OK;
      }
    }
    return BS_OK;
  }
  default:
    return BS_ERR_TYPE;
  }
}

/* Prefix and suffix, on strings and on arrays.
 *
 * The array case compares element by element rather than by run, because two
 * arrays holding equal values may hold them at different pool offsets. */
static bs_status bs_affix(const bs_eval *e, bs_term whole, bs_term part,
                          int suffix, int *out) {
  if (whole.kind != part.kind) {
    return BS_ERR_TYPE;
  }
  if (whole.kind == (uint8_t)BS_T_STRING) {
    bs_span h;
    bs_span n;
    bs_span window;
    if (!bs_symtab_get(e->syms, whole.as.sym, &h) ||
        !bs_symtab_get(e->syms, part.as.sym, &n)) {
      return BS_ERR_TYPE;
    }
    if (n.n > h.n) {
      *out = 0;
      return BS_OK;
    }
    *out = bs_span_slice(h, suffix ? (h.n - n.n) : 0U, n.n, &window) &&
           bs_span_eq(window, n);
    return BS_OK;
  }
  if (whole.kind == (uint8_t)BS_T_ARRAY) {
    uint32_t i;
    uint32_t off;
    if (part.as.list.count > whole.as.list.count) {
      *out = 0;
      return BS_OK;
    }
    off = suffix ? (whole.as.list.count - part.as.list.count) : 0U;
    for (i = 0; i < part.as.list.count; i++) {
      if (!bs_term_eq(e->w, e->w->terms[whole.as.list.at + off + i],
                      e->w->terms[part.as.list.at + i])) {
        *out = 0;
        return BS_OK;
      }
    }
    *out = 1;
    return BS_OK;
  }
  return BS_ERR_TYPE;
}

/* String concatenation.
 *
 * The result is a string, and strings are symbol indices, so the joined text
 * has to live somewhere and then be interned. It goes in the evaluation
 * arena, which is rewound when the expression finishes -- along with the
 * symbol table, so a symbol invented mid-expression does not outlive it and
 * leave the table holding a span into reclaimed scratch. */
static bs_status bs_str_concat(bs_eval *e, bs_term a, bs_term b, bs_term *out) {
  bs_span x;
  bs_span y;
  size_t total;
  uint8_t *buf;

  if (a.kind != (uint8_t)BS_T_STRING || b.kind != (uint8_t)BS_T_STRING) {
    return BS_ERR_TYPE;
  }
  if (!bs_symtab_get(e->syms, a.as.sym, &x) ||
      !bs_symtab_get(e->syms, b.as.sym, &y)) {
    return BS_ERR_TYPE;
  }
  if (!bs_size_add(x.n, y.n, &total)) {
    return BS_ERR_OVERFLOW;
  }
  buf = (uint8_t *)bs_arena_alloc(e->arena, (total == 0U) ? 1U : total, 1U);
  if (buf == NULL) {
    return BS_ERR_NOMEM;
  }
  if (x.n != 0U) {
    memcpy(buf, x.p, x.n);
  }
  if (y.n != 0U) {
    memcpy(&buf[x.n], y.p, y.n);
  }
  out->kind = (uint8_t)BS_T_STRING;
  return bs_symtab_intern(e->syms, bs_span_make(buf, total), &out->as.sym);
}

/* Intersection and union, which build a new set in the term pool.
 *
 * Both deduplicate as they go, because a set is a deduplicated collection and
 * a result that repeated an element would not compare equal to the same set
 * written by hand. */
static bs_status bs_set_op(bs_eval *e, bs_term a, bs_term b, int is_union,
                           bs_term *out) {
  uint32_t start;
  uint32_t i;

  if (a.kind != (uint8_t)BS_T_SET || b.kind != (uint8_t)BS_T_SET) {
    return BS_ERR_TYPE;
  }
  start = (uint32_t)e->w->term_count;

  for (i = 0; i < a.as.list.count; i++) {
    bs_term v = e->w->terms[a.as.list.at + i];
    int keep =
        is_union ? 1 : bs_run_contains(e->w, b.as.list.at, b.as.list.count, v);
    if (!keep ||
        bs_run_contains(e->w, start, (uint32_t)e->w->term_count - start, v)) {
      continue;
    }
    if (e->w->term_count >= e->w->term_cap) {
      bs_pool_full(e->w, BS_RESOURCE_TERMS, e->w->term_cap, e->w->term_count,
                   1U);
      return BS_ERR_NOMEM;
    }
    e->w->terms[e->w->term_count] = v;
    e->w->term_count++;
  }

  if (is_union) {
    for (i = 0; i < b.as.list.count; i++) {
      bs_term v = e->w->terms[b.as.list.at + i];
      if (bs_run_contains(e->w, start, (uint32_t)e->w->term_count - start, v)) {
        continue;
      }
      if (e->w->term_count >= e->w->term_cap) {
        bs_pool_full(e->w, BS_RESOURCE_TERMS, e->w->term_cap, e->w->term_count,
                     1U);
        return BS_ERR_NOMEM;
      }
      e->w->terms[e->w->term_count] = v;
      e->w->term_count++;
    }
  }

  out->kind = (uint8_t)BS_T_SET;
  out->as.list.at = start;
  out->as.list.count = (uint32_t)e->w->term_count - start;
  return BS_OK;
}

/* `.get()`: an element of an array by position, or a value of a map by key.
 * Out of range is `null` rather than an error, which is what makes `get`
 * usable without a length check in front of it. */
static bs_status bs_get(const bs_eval *e, bs_term container, bs_term key,
                        bs_term *out) {
  out->kind = (uint8_t)BS_T_NULL;
  if (container.kind == (uint8_t)BS_T_ARRAY) {
    if (key.kind != (uint8_t)BS_T_INTEGER) {
      return BS_ERR_TYPE;
    }
    if (key.as.integer < 0 ||
        (uint64_t)key.as.integer >= (uint64_t)container.as.list.count) {
      return BS_OK;
    }
    *out = e->w->terms[container.as.list.at + (uint32_t)key.as.integer];
    return BS_OK;
  }
  if (container.kind == (uint8_t)BS_T_MAP) {
    uint32_t i;
    if (key.kind != (uint8_t)BS_T_INTEGER && key.kind != (uint8_t)BS_T_STRING) {
      return BS_ERR_TYPE;
    }
    for (i = 0; i + 1U < container.as.list.count; i += 2U) {
      if (bs_term_eq(e->w, e->w->terms[container.as.list.at + i], key)) {
        *out = e->w->terms[container.as.list.at + i + 1U];
        return BS_OK;
      }
    }
    return BS_OK;
  }
  return BS_ERR_TYPE;
}

/* ---------------------------------------------------------------------------
 * The machine
 *
 * Postfix opcodes over a value stack. What makes this more than a loop is
 * closures: `a && b` encodes b as a zero-parameter closure so it can be
 * skipped, and `.all()` runs its closure once per element. Evaluating a
 * closure body from inside the evaluator would be recursion, which invariant
 * 2 forbids -- and forbids for a reason, since the nesting is chosen by
 * whoever sent the token.
 *
 * So the evaluator carries an explicit frame stack. A frame is one opcode run
 * being executed, plus at most one *pending* operator: the one that asked for
 * a closure body to be run and is waiting for its result. When a body frame
 * finishes, its value is on the stack and the parent's pending operator picks
 * it up -- exactly what a return value and a resumed call would do, laid out
 * where it can be bounded.
 * ------------------------------------------------------------------------ */

#define BS_PEND_NONE 0U
#define BS_PEND_LAZY 1U
#define BS_PEND_ALL 2U
#define BS_PEND_ANY 3U
#define BS_PEND_TRY 4U

#ifndef BS_MAX_EVAL_FRAMES
#define BS_MAX_EVAL_FRAMES 16
#endif

#ifndef BS_MAX_BINDINGS
#define BS_MAX_BINDINGS 32
#endif

typedef struct bs_frame {
  bs_expr expr;
  uint32_t pc;
  size_t bind_base; /* bindings above this belong to this frame */
  size_t sp_base;   /* value stack height when the pending child was entered */
  uint8_t pending;  /* the operator waiting on this frame's child */
  bs_term subject;  /* the container being walked, for all and any */
  bs_term fallback; /* what try_or returns when its closure fails */
  uint32_t index;   /* position in `subject` */
  uint32_t closure; /* the closure op being applied */
} bs_frame;

typedef struct bs_machine {
  bs_frame frames[BS_MAX_EVAL_FRAMES];
  bs_binding binds[BS_MAX_BINDINGS];
  size_t depth;
  size_t bind_count;
} bs_machine;

/* Push a frame for a closure's body, binding its parameter when it takes one.
 */
/* How many elements a container has, and what the nth one is.
 *
 * A map is walked as key-value pairs, and its keys and values already sit
 * adjacently in the term pool -- so the pair a closure receives is an array
 * term pointing at those two, costing nothing to build and nothing to free.
 * This is why the run holds them adjacently rather than in two runs. */
static uint32_t bs_iter_count(bs_term subject) {
  return (subject.kind == (uint8_t)BS_T_MAP) ? (subject.as.list.count / 2U)
                                             : subject.as.list.count;
}

static bs_term bs_iter_at(const bs_world *w, bs_term subject, uint32_t index) {
  bs_term out;
  if (subject.kind != (uint8_t)BS_T_MAP) {
    return w->terms[subject.as.list.at + index];
  }
  out.kind = (uint8_t)BS_T_ARRAY;
  out.as.list.at = subject.as.list.at + (2U * index);
  out.as.list.count = 2U;
  return out;
}

/* Reach a function the host registered.
 *
 * The one indirect call in the library. An unregistered name fails the
 * expression rather than evaluating to anything: a call to a function nobody
 * supplied has no answer, and inventing one would authorize on a guess. */
static bs_status bs_call_extern(bs_eval *e, uint64_t name, bs_term left,
                                const bs_term *right, bs_term *out) {
  size_t i;

  for (i = 0; i < e->w->extern_count; i++) {
    if (e->w->externs[i].name == name && e->w->externs[i].fn != NULL) {
      return e->w->externs[i].fn(e->w->externs[i].ctx, left, right, e->syms,
                                 out);
    }
  }
  return BS_ERR_UNSUPPORTED;
}

static bs_status bs_enter_closure(bs_eval *e, bs_machine *m,
                                  uint32_t closure_op, const bs_term *arg) {
  const bs_op *op;
  size_t base = m->bind_count;

  if (m->depth >= (size_t)BS_MAX_EVAL_FRAMES) {
    return BS_ERR_DEPTH;
  }
  if ((size_t)closure_op >= e->w->op_count) {
    return BS_ERR_MALFORMED;
  }
  op = &e->w->ops[closure_op];
  if (op->tag != (uint8_t)BS_OP_CLOSURE) {
    return BS_ERR_MALFORMED;
  }

  if (arg != NULL) {
    uint64_t sym;
    size_t i;
    if (op->as.closure.count != 1U) {
      return BS_ERR_MALFORMED; /* all and any pass exactly one element */
    }
    if ((size_t)op->as.closure.at >= e->w->sym_count) {
      return BS_ERR_MALFORMED;
    }
    if (m->bind_count >= (size_t)BS_MAX_BINDINGS) {
      return BS_ERR_LIMIT;
    }
    sym = e->w->syms[op->as.closure.at];
    /* "Shadowing (defining a parameter with the same name as a variable
     * already in scope) is not allowed and should be rejected before starting
     * the evaluation." */
    for (i = 0; i < m->bind_count; i++) {
      if (m->binds[i].sym == sym) {
        return BS_ERR_SHADOWED;
      }
    }
    m->binds[m->bind_count].sym = sym;
    m->binds[m->bind_count].value = *arg;
    m->bind_count++;
  } else if (op->as.closure.count != 0U) {
    /* A short-circuiting operator's right-hand side takes no parameters. */
    return BS_ERR_MALFORMED;
  }

  m->frames[m->depth].expr = op->as.closure.body;
  m->frames[m->depth].pc = 0;
  m->frames[m->depth].bind_base = base;
  m->frames[m->depth].pending = (uint8_t)BS_PEND_NONE;
  m->frames[m->depth].index = 0;
  m->frames[m->depth].closure = 0;
  m->depth++;
  e->bindings = m->binds;
  e->binding_count = m->bind_count;
  return BS_OK;
}

/* Evaluate one expression to a boolean. */
static bs_status bs_expr_eval(bs_eval *e, bs_expr expr, int *out) {
  bs_machine m;
  size_t i;
  bs_status st;

  if (e->binding_count > (size_t)BS_MAX_BINDINGS) {
    st = BS_ERR_LIMIT;
    goto failed;
  }
  /* The caller's bindings sit at the bottom, visible to every frame. */
  for (i = 0; i < e->binding_count; i++) {
    m.binds[i] = e->bindings[i];
  }
  m.bind_count = e->binding_count;
  m.depth = 1;
  e->sp = 0;
  e->bindings = m.binds;
  e->binding_count = m.bind_count;

  m.frames[0].expr = expr;
  m.frames[0].pc = 0;
  m.frames[0].bind_base = m.bind_count;
  m.frames[0].pending = (uint8_t)BS_PEND_NONE;
  m.frames[0].sp_base = 0;
  m.frames[0].index = 0;
  m.frames[0].closure = 0;

again:
  while (m.depth > 0U) {
    bs_frame *f = &m.frames[m.depth - 1U];
    const bs_op *op;
    bs_term a;
    bs_term b;
    bs_term result;
    int flag = 0;
    int cmp = 0;
    int64_t n = 0;

    /* One step per opcode dispatched.
     *
     * This is what bounds closures. A closure body re-runs its opcodes once
     * per element, so `.all()` nested d deep over containers of width w
     * executes on the order of w^d opcodes -- and both w and d come from the
     * token. Charging only the Datalog join, as the first version of this
     * budget did, left that entire path free: a token under a kilobyte could
     * spin for as long as it liked with every configured limit respected. */
    bs_spend(e->w, 1U);
    if (bs_exhausted(e->w)) {
      st = BS_ERR_LIMIT;
      goto failed;
    }

    /* A closure body has finished; its value is on the stack, and the
     * operator that asked for it decides what that means. */
    if (f->pending != (uint8_t)BS_PEND_NONE) {
      uint8_t pend = f->pending;
      st = bs_pop(e, &a);
      if (st != BS_OK) {
        goto failed;
      }
      m.bind_count = f->bind_base;
      e->binding_count = m.bind_count;

      if (pend == (uint8_t)BS_PEND_LAZY || pend == (uint8_t)BS_PEND_TRY) {
        if (pend == (uint8_t)BS_PEND_LAZY && a.kind != (uint8_t)BS_T_BOOL) {
          st = BS_ERR_TYPE;
          goto failed;
        }
        f->pending = (uint8_t)BS_PEND_NONE;
        st = bs_push(e, a);
        if (st != BS_OK) {
          goto failed;
        }
        continue;
      }

      if (a.kind != (uint8_t)BS_T_BOOL) {
        st = BS_ERR_TYPE;
        goto failed;
      }
      if ((pend == (uint8_t)BS_PEND_ALL && !a.as.boolean) ||
          (pend == (uint8_t)BS_PEND_ANY && a.as.boolean)) {
        /* Decided: the rest of the container cannot change the answer. */
        f->pending = (uint8_t)BS_PEND_NONE;
        st = bs_push(e, bs_bool(pend == (uint8_t)BS_PEND_ANY));
        if (st != BS_OK) {
          goto failed;
        }
        continue;
      }
      f->index++;
      if (f->index >= bs_iter_count(f->subject)) {
        f->pending = (uint8_t)BS_PEND_NONE;
        st = bs_push(e, bs_bool(pend == (uint8_t)BS_PEND_ALL));
        if (st != BS_OK) {
          goto failed;
        }
        continue;
      }
      {
        bs_term item = bs_iter_at(e->w, f->subject, f->index);
        st = bs_enter_closure(e, &m, f->closure, &item);
      }
      if (st != BS_OK) {
        goto failed;
      }
      continue;
    }

    if (f->pc >= f->expr.count) {
      m.depth--;
      continue;
    }
    if ((size_t)f->expr.at + (size_t)f->pc >= e->w->op_count) {
      st = BS_ERR_MALFORMED;
      goto failed;
    }
    op = &e->w->ops[f->expr.at + f->pc];
    f->pc++;

    if (op->tag == (uint8_t)BS_OP_VALUE) {
      if ((size_t)op->as.term >= e->w->term_count) {
        st = BS_ERR_MALFORMED;
        goto failed;
      }
      st = bs_resolve(e, e->w->terms[op->as.term], &a);
      if (st != BS_OK) {
        goto failed;
      }
      st = bs_push(e, a);
      if (st != BS_OK) {
        goto failed;
      }
      continue;
    }

    if (op->tag == (uint8_t)BS_OP_CLOSURE) {
      /* A closure is a value until an operator decides what to do with it. */
      result.kind = (uint8_t)BS_T_CLOSURE;
      result.as.list.at = (uint32_t)((size_t)f->expr.at + (size_t)f->pc - 1U);
      result.as.list.count = op->as.closure.count;
      st = bs_push(e, result);
      if (st != BS_OK) {
        goto failed;
      }
      continue;
    }

    if (op->tag == (uint8_t)BS_OP_UNARY) {
      st = bs_pop(e, &a);
      if (st != BS_OK) {
        goto failed;
      }
      switch (op->kind) {
      case BS_U_NEGATE:
        if (a.kind != (uint8_t)BS_T_BOOL) {
          st = BS_ERR_TYPE;
          goto failed;
        }
        st = bs_push(e, bs_bool(!a.as.boolean));
        break;
      case BS_U_PARENS:
        st = bs_push(e, a);
        break;
      case BS_U_LENGTH:
        st = bs_length(e, a, &n);
        if (st == BS_OK) {
          st = bs_push(e, bs_int(n));
        }
        break;
      case BS_U_TYPEOF:
        st = bs_typeof(e, a, &result);
        if (st == BS_OK) {
          st = bs_push(e, result);
        }
        break;
      case BS_U_FFI:
        st = bs_call_extern(e, op->as.ffi, a, NULL, &result);
        if (st == BS_OK) {
          st = bs_push(e, result);
        }
        break;
      default:
        st = BS_ERR_UNSUPPORTED;
        goto failed;
      }
      if (st != BS_OK) {
        goto failed;
      }
      continue;
    }

    /* Binary. The right-hand side was pushed last. */
    st = bs_pop(e, &b);
    if (st != BS_OK) {
      goto failed;
    }
    st = bs_pop(e, &a);
    if (st != BS_OK) {
      goto failed;
    }

    switch (op->kind) {
    case 0U:
    case 1U:
    case 2U:
    case 3U:
      st = bs_compare(a, b, &cmp);
      if (st != BS_OK) {
        goto failed;
      }
      flag = (op->kind == 0U)   ? (cmp < 0)
             : (op->kind == 1U) ? (cmp > 0)
             : (op->kind == 2U) ? (cmp <= 0)
                                : (cmp >= 0);
      st = bs_push(e, bs_bool(flag));
      break;

    case 4U:
    case 20U:
      /* Strict: comparing different types is an error, not false. */
      if (a.kind != b.kind) {
        st = BS_ERR_TYPE;
        goto failed;
      }
      flag = bs_term_eq(e->w, a, b);
      st = bs_push(e, bs_bool((op->kind == 4U) ? flag : !flag));
      break;

    case 21U:
    case 22U:
      /* Lenient: different types are simply unequal. */
      flag = (a.kind == b.kind) && bs_term_eq(e->w, a, b);
      st = bs_push(e, bs_bool((op->kind == 21U) ? flag : !flag));
      break;

    case 5U:
      st = bs_contains(e, a, b, &flag);
      if (st == BS_OK) {
        st = bs_push(e, bs_bool(flag));
      }
      break;

    case 8U: /* .matches() */
      if (a.kind != (uint8_t)BS_T_STRING || b.kind != (uint8_t)BS_T_STRING) {
        st = BS_ERR_TYPE;
        goto failed;
      }
      st = bs_re_match(e->w, e->syms, e->arena, a, b, &flag);
      if (st == BS_OK) {
        st = bs_push(e, bs_bool(flag));
      }
      break;

    case 6U: /* .starts_with() */
    case 7U: /* .ends_with() */
      st = bs_affix(e, a, b, (op->kind == 7U), &flag);
      if (st == BS_OK) {
        st = bs_push(e, bs_bool(flag));
      }
      break;

    case 15U: /* .intersection() */
    case 16U: /* .union() */
      st = bs_set_op(e, a, b, (op->kind == 16U), &result);
      if (st == BS_OK) {
        st = bs_push(e, result);
      }
      break;

    case 9U:
    case 10U:
    case 11U:
    case 12U:
      if (op->kind == 9U && a.kind == (uint8_t)BS_T_STRING) {
        /* `+` joins strings as well as adding integers. */
        st = bs_str_concat(e, a, b, &result);
        if (st == BS_OK) {
          st = bs_push(e, result);
        }
        break;
      }
      if (a.kind != (uint8_t)BS_T_INTEGER || b.kind != (uint8_t)BS_T_INTEGER) {
        /* A plain `return` here would step around the try_or unwinding
         * below, which is exactly what an error inside a try_or must not do. */
        st = BS_ERR_TYPE;
        goto failed;
      }
      st = bs_arith(op->kind, a.as.integer, b.as.integer, &n);
      if (st == BS_OK) {
        st = bs_push(e, bs_int(n));
      }
      break;

    case 13U:
    case 14U:
      if (a.kind != (uint8_t)BS_T_BOOL || b.kind != (uint8_t)BS_T_BOOL) {
        st = BS_ERR_TYPE;
        goto failed;
      }
      flag = (op->kind == 13U) ? (a.as.boolean && b.as.boolean)
                               : (a.as.boolean || b.as.boolean);
      st = bs_push(e, bs_bool(flag));
      break;

    case 17U:
    case 18U:
    case 19U:
      if (a.kind != (uint8_t)BS_T_INTEGER || b.kind != (uint8_t)BS_T_INTEGER) {
        st = BS_ERR_TYPE;
        goto failed;
      }
      {
        uint64_t x = (uint64_t)a.as.integer;
        uint64_t y = (uint64_t)b.as.integer;
        uint64_t r = (op->kind == 17U)   ? (x & y)
                     : (op->kind == 18U) ? (x | y)
                                         : (x ^ y);
        st = bs_push(e, bs_int((int64_t)r));
      }
      break;

    case 23U: /* && short-circuiting */
    case 24U: /* || short-circuiting */
      if (a.kind != (uint8_t)BS_T_BOOL || b.kind != (uint8_t)BS_T_CLOSURE) {
        st = BS_ERR_TYPE;
        goto failed;
      }
      /* The whole point: the right-hand side is not evaluated when the left
       * already decides the answer. */
      if ((op->kind == 23U && !a.as.boolean) ||
          (op->kind == 24U && a.as.boolean)) {
        st = bs_push(e, a);
        break;
      }
      f->pending = (uint8_t)BS_PEND_LAZY;
      f->bind_base = m.bind_count;
      f->sp_base = e->sp;
      st = bs_enter_closure(e, &m, b.as.list.at, NULL);
      break;

    case 25U: /* .all() */
    case 26U: /* .any() */
      if (b.kind != (uint8_t)BS_T_CLOSURE) {
        st = BS_ERR_TYPE;
        goto failed;
      }
      if (a.kind != (uint8_t)BS_T_SET && a.kind != (uint8_t)BS_T_ARRAY &&
          a.kind != (uint8_t)BS_T_MAP) {
        st = BS_ERR_TYPE;
        goto failed;
      }
      if (bs_iter_count(a) == 0U) {
        /* Vacuously true for all, vacuously false for any. */
        st = bs_push(e, bs_bool(op->kind == 25U));
        break;
      }
      f->pending =
          (op->kind == 25U) ? (uint8_t)BS_PEND_ALL : (uint8_t)BS_PEND_ANY;
      f->subject = a;
      f->index = 0;
      f->closure = b.as.list.at;
      f->bind_base = m.bind_count;
      f->sp_base = e->sp;
      {
        bs_term item = bs_iter_at(e->w, a, 0U);
        st = bs_enter_closure(e, &m, b.as.list.at, &item);
      }
      break;

    case 27U:
      st = bs_get(e, a, b, &result);
      if (st == BS_OK) {
        st = bs_push(e, result);
      }
      break;

    case 29U: /* .try_or() */
      /* The closure is the left operand and the fallback the right, so the
       * fallback is already evaluated when we get here -- which is fine,
       * since it is a value and cannot fail. */
      if (a.kind != (uint8_t)BS_T_CLOSURE) {
        st = BS_ERR_TYPE;
        goto failed;
      }
      f->pending = (uint8_t)BS_PEND_TRY;
      f->fallback = b;
      f->bind_base = m.bind_count;
      f->sp_base = e->sp;
      st = bs_enter_closure(e, &m, a.as.list.at, NULL);
      break;

    case BS_B_FFI: {
      bs_term called;
      st = bs_call_extern(e, op->as.ffi, a, &b, &called);
      if (st == BS_OK) {
        st = bs_push(e, called);
      }
      break;
    }

    default:
      /* Refused rather than approximated: an operator that silently returns
       * false is a check that silently passes. */
      st = BS_ERR_UNSUPPORTED;
      goto failed;
    }
    if (st != BS_OK) {
      goto failed;
    }
  }

  if (e->sp != 1U) {
    st = BS_ERR_MALFORMED;
    goto failed;
  }
  if (e->stack[0].kind != (uint8_t)BS_T_BOOL) {
    /* "After executing, the stack must contain only one value, of the boolean
     * type." An expression that leaves an integer is not false; it is wrong. */
    st = BS_ERR_TYPE;
    goto failed;
  }
  *out = e->stack[0].as.boolean;
  return BS_OK;

failed:
  /* `try_or` is the one operator that turns a failure into a value. Unwind to
   * the nearest frame waiting on one, restore the stack to where that frame
   * left it, and hand it the fallback -- the closure's own error goes no
   * further. Without a try_or in scope the failure is the answer. */
  while (m.depth > 0U) {
    bs_frame *g = &m.frames[m.depth - 1U];
    if (g->pending == (uint8_t)BS_PEND_TRY) {
      g->pending = (uint8_t)BS_PEND_NONE;
      m.bind_count = g->bind_base;
      e->binding_count = m.bind_count;
      e->sp = g->sp_base;
      if (bs_push(e, g->fallback) != BS_OK) {
        return BS_ERR_LIMIT;
      }
      goto again;
    }
    m.depth--;
  }
  return st;
}

/* Evaluate one expression of the world, with the given variable bindings. */
BS_API bs_status bs_expr_evaluate(bs_world *w, bs_symtab *syms, bs_arena *a,
                                  bs_expr expr, const bs_binding *bindings,
                                  size_t binding_count, int *out) {
  bs_eval e;
  size_t term_mark;
  size_t sym_mark;
  size_t arena_mark;
  bs_status st;

  if (w == NULL || syms == NULL || a == NULL || out == NULL) {
    return BS_ERR_ARGUMENT;
  }
  e.w = w;
  e.syms = syms;
  e.arena = a;
  e.bindings = bindings;
  e.binding_count = binding_count;
  e.sp = 0;

  /* An expression leaves exactly one boolean behind, so every value it built
   * on the way -- a joined string, an intersected set, the symbol either of
   * them needed -- is unreachable the moment it returns. Giving all of it
   * back here is what stops a block with twenty expressions from costing
   * twenty times what one costs.
   *
   * The symbol table is rewound with the rest, and it has to be: its entries
   * are spans, and a symbol interned from arena scratch would otherwise
   * outlive the bytes it points at. */
  term_mark = w->term_count;
  sym_mark = syms->count;
  arena_mark = bs_arena_mark(a);

  st = bs_expr_eval(&e, expr, out);

  /* cppcheck-suppress redundantAssignment ; only redundant for an expression
   * that built nothing. One that intersects two sets or joins two strings
   * moves both counters, and cppcheck cannot see that path from here. */
  w->term_count = term_mark;
  /* cppcheck-suppress redundantAssignment ; as above */
  syms->count = sym_mark;
  bs_arena_rewind(a, arena_mark);
  return st;
}

/* ===========================================================================
 * 130_engine.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Datalog evaluation
 *
 * Repeatedly apply every rule to every combination of facts it can match,
 * until a round produces nothing new. That is the whole algorithm; what makes
 * it worth explaining is the two constraints around it.
 *
 * The first is origin. Every fact carries the set of blocks that allowed it to
 * exist, and a derived fact's origin is the union of the rule's own block and
 * the origins of every fact it matched. A rule only sees facts whose origin is
 * a *subset* of what it trusts -- not merely overlapping. A fact derived from
 * blocks {0, 2} is invisible to a rule trusting only {0}, even though part of
 * it came from a block that rule accepts. This is the whole mechanism that
 * stops an appended block from granting itself rights, and getting it wrong
 * does not fail: it silently authorizes.
 *
 * The second is that matching N body predicates is N nested loops, and the
 * depth is a property of the rule rather than of this code -- so it cannot be
 * written as nested loops, and invariant 2 forbids writing it as recursion.
 * It is an explicit backtracking walk instead: one frame per body position,
 * each remembering which fact it is trying and how many bindings it made, so
 * undoing a choice is truncating a list.
 * ------------------------------------------------------------------------ */

/* Predicates in one rule body. Thirty-two rather than sixteen because
 * test022 writes a check naming all twenty-eight default symbols in a single
 * body, and a limit the specification's own samples exceed is a bug rather
 * than a bound. */
#ifndef BS_MAX_BODY
#define BS_MAX_BODY 32
#endif

typedef struct bs_matchframe {
  size_t fact;      /* the candidate being tried at this body position */
  size_t bind_mark; /* how many bindings existed before it bound any */
  bs_origin origin; /* origins accumulated through this position */
} bs_matchframe;

/* Do two facts state the same thing? Origins are compared too: the same
 * sentence derived through different blocks is a different fact, because
 * scoping asks where it came from. */
static int bs_fact_same(bs_world *w, const bs_fact *a, const bs_fact *b) {
  uint32_t i;
  if (a->pred.name != b->pred.name || a->pred.count != b->pred.count ||
      a->origin != b->origin) {
    return 0;
  }
  for (i = 0; i < a->pred.count; i++) {
    if (!bs_term_eq(w, w->terms[a->pred.at + i], w->terms[b->pred.at + i])) {
      return 0;
    }
  }
  return 1;
}

/* Match one predicate against one fact, extending `binds`.
 *
 * A variable already bound must match what it is bound to; an unbound one
 * takes the fact's value. Anything else must be equal outright. On failure
 * the caller truncates the binding list back to its mark, which is why
 * nothing needs undoing here. */
/* Return a negative result on exhaustion. A limit is never a non-match. */
static int bs_unify(bs_world *w, const bs_predicate *p, const bs_fact *f,
                    bs_binding *binds, size_t *count, size_t cap) {
  uint32_t i;

  if (p->name != f->pred.name || p->count != f->pred.count) {
    return 0;
  }
  for (i = 0; i < p->count; i++) {
    bs_term pt = w->terms[p->at + i];
    bs_term ft = w->terms[f->pred.at + i];

    if (pt.kind == (uint8_t)BS_T_VARIABLE) {
      size_t k;
      int bound = 0;
      for (k = 0; k < *count; k++) {
        if (binds[k].sym == pt.as.sym) {
          if (!bs_term_eq(w, binds[k].value, ft)) {
            return 0;
          }
          bound = 1;
          break;
        }
      }
      if (!bound) {
        if (*count >= cap) {
          return -1; /* more distinct variables than this build will bind */
        }
        binds[*count].sym = pt.as.sym;
        binds[*count].value = ft;
        (*count)++;
      }
      continue;
    }
    if (!bs_term_eq(w, pt, ft)) {
      return 0;
    }
  }
  return 1;
}

/* Build the fact a rule's head states, substituting the bindings. */
static bs_status bs_head_instantiate(bs_world *w, const bs_rule *r,
                                     const bs_binding *binds, size_t count,
                                     bs_origin origin, bs_fact *out) {
  uint32_t at;
  uint32_t i;
  bs_status st = bs_pool_reserve_terms(w, r->head.count, &at);

  if (st != BS_OK) {
    return st;
  }
  for (i = 0; i < r->head.count; i++) {
    bs_term t = w->terms[r->head.at + i];
    if (t.kind == (uint8_t)BS_T_VARIABLE) {
      size_t k;
      int bound = 0;
      for (k = 0; k < count; k++) {
        if (binds[k].sym == t.as.sym) {
          t = binds[k].value;
          bound = 1;
          break;
        }
      }
      if (!bound) {
        /* Unreachable in practice: bs_rule_bound rejects such a rule when it
         * is loaded, which is what the specification asks for -- an invalid
         * rule is invalid whether or not its body happens to match. Kept as
         * a guard because a fact with a hole in it is not a fact. */
        return BS_ERR_UNBOUND;
      }
    }
    w->terms[at + i] = t;
  }
  out->pred.name = r->head.name;
  out->pred.at = at;
  out->pred.count = r->head.count;
  out->origin = origin;
  return BS_OK;
}

/* A set is a set.
 *
 * "A _set_ is a deduplicated list of terms of the same type. It cannot contain
 * variables or other sets." The wire format cannot express that constraint, so
 * nothing stops a block from encoding {1, 1} or {1, "a"} or a set of sets --
 * and a restriction written over a set is then defeated by spelling the set
 * differently. `{1,1}.length()` answering 2 is the mild version; a check
 * comparing two sets for equality that disagrees with the reference on which
 * sets are equal is the sharp one.
 *
 * Checked once over the whole world rather than at each load site, so the
 * text parser and the wire loader are held to it identically. */
static bs_status bs_world_check_sets(bs_world *w) {
  size_t i;

  for (i = 0; i < w->term_count; i++) {
    bs_term set = w->terms[i];
    uint32_t a;

    if (set.kind != (uint8_t)BS_T_SET) {
      continue;
    }
    for (a = 0; a < set.as.list.count; a++) {
      bs_term x = w->terms[set.as.list.at + a];
      uint32_t b;

      if (x.kind == (uint8_t)BS_T_VARIABLE || x.kind == (uint8_t)BS_T_SET) {
        return BS_ERR_MALFORMED;
      }
      if (x.kind != w->terms[set.as.list.at].kind) {
        return BS_ERR_MALFORMED; /* not all of one type */
      }
      for (b = a + 1U; b < set.as.list.count; b++) {
        bs_spend(w, 1U);
        if (bs_exhausted(w)) {
          return BS_ERR_LIMIT;
        }
        if (bs_term_eq(w, x, w->terms[set.as.list.at + b])) {
          return BS_ERR_MALFORMED; /* not deduplicated */
        }
      }
    }
  }
  return BS_OK;
}

/* The origin bit a rule's own block stands for. The authorizer has a bit
 * reserved rather than a position, so its index is never shifted. */
static bs_origin bs_rule_origin(const bs_rule *r) {
  return ((size_t)r->block >= (size_t)BS_MAX_BLOCKS) ? BS_ORIGIN_AUTHORIZER
                                                     : BS_ORIGIN_ONE(r->block);
}

/* The backtracking walk, as a resumable iterator.
 *
 * A rule and a query ask the same question -- which combinations of facts
 * match this body -- and differ only in what they do with each answer. One
 * machine yields the answers; the callers decide. Written as a callback it
 * would be an indirect call, which the stack measurement cannot follow, so it
 * is resumable state instead: `bs_solver_next` picks up exactly where the
 * previous answer left off. */
typedef struct bs_solver {
  bs_matchframe frames[BS_MAX_BODY];
  bs_binding binds[BS_MAX_BINDINGS];
  size_t bind_count;
  size_t level;
  size_t base_facts; /* facts that existed when the walk started */
  int started;
  int done;
} bs_solver;

static bs_status bs_solver_init(bs_solver *s, const bs_world *w,
                                const bs_rule *r) {
  if (r->body_count > (size_t)BS_MAX_BODY) {
    return BS_ERR_LIMIT;
  }
  s->bind_count = 0;
  s->level = 0;
  /* Only facts that existed when this walk started are candidates: a rule
   * must not consume what it produced in the same pass, or a recursive rule
   * would run away inside one round instead of converging over several. */
  s->base_facts = w->fact_count;
  s->started = 0;
  s->done = 0;
  s->frames[0].fact = 0;
  s->frames[0].bind_mark = 0;
  s->frames[0].origin = bs_rule_origin(r);
  return BS_OK;
}

/* Advance to the next combination matching the body. `*found` is 0 when
 * there are none left; the bindings are then meaningless.
 *
 * Every candidate examined spends one step from the world's budget. Without
 * that, the only bound on this walk is base_facts raised to the number of
 * body predicates, and both are the token's to choose. */
static bs_status bs_solver_next(bs_world *w, const bs_rule *r, bs_solver *s,
                                int *found) {
  *found = 0;
  if (s->done) {
    return BS_OK;
  }
  if (s->started) {
    /* Resume by undoing the last answer's final choice. */
    if (s->level == 0U) {
      s->done = 1;
      return BS_OK;
    }
    s->level--;
    s->bind_count = s->frames[s->level].bind_mark;
    s->frames[s->level].fact++;
  }
  s->started = 1;

  for (;;) {
    const bs_predicate *p;
    bs_origin prev;
    int matched = 0;

    if (s->level == r->body_count) {
      *found = 1;
      return BS_OK;
    }

    p = &w->preds[r->body_at + s->level];
    prev =
        (s->level == 0U) ? bs_rule_origin(r) : s->frames[s->level - 1U].origin;

    while (s->frames[s->level].fact < s->base_facts) {
      const bs_fact *f = &w->facts[s->frames[s->level].fact];
      size_t mark = s->bind_count;

      if (w->steps == 0U) {
        s->done = 1;
        return BS_ERR_LIMIT;
      }
      w->steps--;

      /* "Only facts whose origin is a subset of these trusted origins are
       * matched." A subset, not an overlap. */
      if ((f->origin & ~r->trust) != BS_ORIGIN_NONE) {
        s->frames[s->level].fact++;
        continue;
      }
      {
        int match = bs_unify(w, p, f, s->binds, &s->bind_count,
                             (size_t)BS_MAX_BINDINGS);
        if (match < 0) {
          s->done = 1;
          return BS_ERR_LIMIT;
        }
        if (!match) {
          s->bind_count = mark;
          s->frames[s->level].fact++;
          continue;
        }
      }
      s->frames[s->level].bind_mark = mark;
      s->frames[s->level].origin = prev | f->origin;
      matched = 1;
      break;
    }

    if (!matched) {
      if (s->level == 0U) {
        s->done = 1;
        return BS_OK;
      }
      s->level--;
      s->bind_count = s->frames[s->level].bind_mark;
      s->frames[s->level].fact++;
      continue;
    }

    s->level++;
    if (s->level < r->body_count) {
      s->frames[s->level].fact = 0;
      s->frames[s->level].bind_mark = s->bind_count;
    }
  }
}

/* The origin of the answer the solver is currently sitting on. */
static bs_origin bs_solver_origin(const bs_solver *s, const bs_rule *r) {
  return (r->body_count == 0U) ? bs_rule_origin(r)
                               : s->frames[r->body_count - 1U].origin;
}

/* Do this answer's expressions all hold? */
static bs_status bs_solver_expressions(bs_world *w, bs_symtab *syms,
                                       bs_arena *a, const bs_rule *r,
                                       const bs_solver *s, int *keep) {
  uint32_t k;

  *keep = 1;
  for (k = 0; k < r->expr_count && *keep; k++) {
    int v = 0;
    /* An expression that errors is not a failed match: the specification
     * reports overflow, type errors and shadowing as execution failures of
     * the whole evaluation. */
    bs_status st = bs_expr_evaluate(w, syms, a, w->exprs[r->expr_at + k],
                                    s->binds, s->bind_count, &v);
    if (st != BS_OK) {
      return st;
    }
    *keep = v;
  }
  return BS_OK;
}

/* Apply one rule to everything currently known, appending what it derives.
 *
 * `produced` counts the facts that were not already present, which is what
 * tells the fixpoint loop whether anything changed. */
static bs_status bs_rule_apply(bs_world *w, bs_symtab *syms, bs_arena *a,
                               const bs_rule *r, bs_solver *sv,
                               size_t *produced) {
  bs_status st = bs_solver_init(sv, w, r);

  if (st != BS_OK) {
    return st;
  }
  for (;;) {
    int found = 0;
    int keep = 0;
    bs_fact candidate;
    size_t term_mark;
    size_t i;
    int seen = 0;

    st = bs_solver_next(w, r, sv, &found);
    if (st != BS_OK) {
      return st;
    }
    if (!found) {
      return BS_OK;
    }
    st = bs_solver_expressions(w, syms, a, r, sv, &keep);
    if (st != BS_OK) {
      return st;
    }
    if (!keep) {
      continue;
    }

    term_mark = w->term_count;
    st = bs_head_instantiate(w, r, sv->binds, sv->bind_count,
                             bs_solver_origin(sv, r), &candidate);
    if (st != BS_OK) {
      return st;
    }
    /* Every derived fact is compared against everything already known, so
     * this scan is O(fact_count) per accepted answer -- work that scales with
     * the token and has to be charged like any other. */
    for (i = 0; i < w->fact_count; i++) {
      bs_spend(w, 1U);
      if (bs_fact_same(w, &w->facts[i], &candidate)) {
        seen = 1;
        break;
      }
    }
    if (bs_exhausted(w)) {
      return BS_ERR_LIMIT;
    }
    if (seen) {
      /* Already known. Give back the terms the instantiation reserved, or a
       * rule that fires a thousand times costs a thousand copies of the same
       * fact. */
      w->term_count = term_mark;
      continue;
    }
    if (w->fact_count >= w->fact_cap) {
      bs_pool_full(w, BS_RESOURCE_FACTS, w->fact_cap, w->fact_count, 1U);
      return BS_ERR_NOMEM;
    }
    w->facts[w->fact_count] = candidate;
    w->fact_count++;
    (*produced)++;
  }
}

/* Run every rule to a fixpoint, with a solver the caller owns.
 *
 * The solver holds one frame per body position and one slot per binding --
 * something over a kilobyte -- so it lives in the arena and is passed down
 * rather than declared at each level. Two of them on one call path was most
 * of a stack budget for no reason: they are never live at the same time.
 *
 * Bounded by iterations rather than by time, which is what the specification's
 * own run limits do: a token cannot buy itself an unbounded evaluation, and
 * hitting the bound is a clean error rather than a hang. */
static bs_status bs_world_run_with(bs_world *w, bs_symtab *syms, bs_arena *a,
                                   size_t max_iterations, bs_solver *sv) {
  size_t round;

  if (max_iterations == 0U) {
    max_iterations = bs_limits_default().max_iterations;
  }

  for (round = 0; round < max_iterations; round++) {
    size_t produced = 0;
    size_t i;

    for (i = 0; i < w->rule_count; i++) {
      bs_status st;
      if (w->rules[i].is_query) {
        continue; /* a check's query is asked later, not derived from */
      }
      st = bs_rule_apply(w, syms, a, &w->rules[i], sv, &produced);
      if (st != BS_OK) {
        return st;
      }
    }
    if (produced == 0U) {
      return BS_OK; /* nothing changed: the fixpoint */
    }
  }
  return BS_ERR_LIMIT;
}

static bs_solver *bs_solver_new(bs_arena *a) {
  return (bs_solver *)bs_arena_alloc(a, sizeof(bs_solver), BS_ALIGN_MAX);
}

BS_API bs_status bs_world_run(bs_world *w, bs_symtab *syms, bs_arena *a,
                              size_t max_iterations) {
  bs_solver *sv;

  if (w == NULL || syms == NULL || a == NULL) {
    return BS_ERR_ARGUMENT;
  }
  sv = bs_solver_new(a);
  if (sv == NULL) {
    return BS_ERR_NOMEM;
  }
  {
    bs_status st = bs_world_check_sets(w);
    if (st != BS_OK) {
      return st;
    }
  }
  return bs_world_run_with(w, syms, a, max_iterations, sv);
}

/* ===========================================================================
 * 135_lex.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Lexing Datalog source
 *
 * The authorizer's rules, checks and policies arrive as text -- from a
 * configuration file, a request handler, or whatever the embedding decides.
 * That text is trusted rather more than a token is, but only rather: it is
 * still the last thing between a caller's intent and an authorization
 * decision, so it is read strictly and refused loudly.
 *
 * The lexer produces one pass of tokens over a caller-owned buffer. Nothing
 * is copied: every identifier and string is a span into the source, which is
 * why the source has to outlive the parse.
 * ------------------------------------------------------------------------ */

#define BS_TK_EOF 0U
#define BS_TK_IDENT 1U    /* a name, possibly with a `::` namespace */
#define BS_TK_VARIABLE 2U /* `$name` */
#define BS_TK_STRING 3U
#define BS_TK_INTEGER 4U
#define BS_TK_DATE 5U
#define BS_TK_BYTES 6U /* `hex:...` */
#define BS_TK_KEY 7U   /* `ed25519/...` */
#define BS_TK_PUNCT 8U /* everything spelled with symbols */

/* Punctuation and operators, as one enumeration so the parser can switch on
 * a single value rather than re-examining text. */
#define BS_P_LPAREN 1U
#define BS_P_RPAREN 2U
#define BS_P_LBRACKET 3U
#define BS_P_RBRACKET 4U
#define BS_P_LBRACE 5U
#define BS_P_RBRACE 6U
#define BS_P_COMMA 7U
#define BS_P_SEMI 8U
#define BS_P_COLON 9U
#define BS_P_DOT 10U
#define BS_P_ARROW 11U
#define BS_P_LEFTARROW 12U /* `<-` */
#define BS_P_BANG 13U
#define BS_P_LT 14U
#define BS_P_GT 15U
#define BS_P_LE 16U
#define BS_P_GE 17U
#define BS_P_EQ3 18U  /* === */
#define BS_P_NEQ3 19U /* !== */
#define BS_P_EQ2 20U  /* == */
#define BS_P_NEQ2 21U /* != */
#define BS_P_PLUS 22U
#define BS_P_MINUS 23U
#define BS_P_STAR 24U
#define BS_P_SLASH 25U
#define BS_P_AND2 26U  /* && */
#define BS_P_OR2 27U   /* || */
#define BS_P_AND2E 28U /* &&! eager */
#define BS_P_OR2E 29U  /* ||! eager */
#define BS_P_AMP 30U
#define BS_P_PIPE 31U
#define BS_P_CARET 32U

typedef struct bs_token_t {
  uint8_t kind;
  uint8_t punct;   /* BS_P_*, when kind is BS_TK_PUNCT */
  bs_span text;    /* identifiers, variables, strings: the bytes themselves */
  int64_t integer; /* BS_TK_INTEGER */
  uint64_t date;   /* BS_TK_DATE, seconds since the epoch */
  int escaped;     /* BS_TK_STRING: `text` still holds an escape to decode */
  size_t at;       /* offset in the source, for reporting */
} bs_token_t;

typedef struct bs_lexer {
  bs_span src;
  size_t pos;
  /* Whether the token just consumed was an operand. `-` is the sign of a
   * number literal or the subtraction operator, and nothing about the
   * character says which: the grammar makes the space optional, so `3-2` is
   * a subtraction while `f(-2)` is a negative literal. Only the parser knows
   * which it is expecting, so it says. */
  int after_operand;
} bs_lexer;

static int bs_is_space(uint8_t c) {
  return c == (uint8_t)' ' || c == (uint8_t)'\t' || c == (uint8_t)'\n' ||
         c == (uint8_t)'\r';
}

static int bs_is_digit(uint8_t c) {
  return c >= (uint8_t)'0' && c <= (uint8_t)'9';
}

static int bs_is_name_start(uint8_t c) {
  return (c >= (uint8_t)'a' && c <= (uint8_t)'z') ||
         (c >= (uint8_t)'A' && c <= (uint8_t)'Z') || c == (uint8_t)'_';
}

static int bs_is_name(uint8_t c) {
  return bs_is_name_start(c) || bs_is_digit(c);
}

static int bs_hex_digit(uint8_t c, uint8_t *out) {
  if (bs_is_digit(c)) {
    *out = (uint8_t)(c - (uint8_t)'0');
    return 1;
  }
  if (c >= (uint8_t)'a' && c <= (uint8_t)'f') {
    *out = (uint8_t)(c - (uint8_t)'a' + 10U);
    return 1;
  }
  if (c >= (uint8_t)'A' && c <= (uint8_t)'F') {
    *out = (uint8_t)(c - (uint8_t)'A' + 10U);
    return 1;
  }
  return 0;
}

/* Skip whitespace and `//` comments. */
static void bs_lex_skip(bs_lexer *l) {
  for (;;) {
    uint8_t c = 0;
    if (!bs_span_at(l->src, l->pos, &c)) {
      return;
    }
    if (bs_is_space(c)) {
      l->pos++;
      continue;
    }
    if (c == (uint8_t)'/') {
      uint8_t d = 0;
      if (bs_span_at(l->src, l->pos + 1U, &d) && d == (uint8_t)'/') {
        while (bs_span_at(l->src, l->pos, &c) && c != (uint8_t)'\n') {
          l->pos++;
        }
        continue;
      }
    }
    return;
  }
}

/* An RFC 3339 timestamp, which is what a date looks like in the source.
 *
 * Only the UTC form the printer emits is accepted. Offsets would need a
 * timezone conversion, and a library that never links a time function has no
 * business inventing one. */
static bs_status bs_lex_date(const bs_lexer *l, size_t start, uint64_t *out,
                             size_t *end) {
  uint64_t part[6];
  size_t widths[6];
  size_t k;
  size_t p = start;
  uint64_t days;
  uint64_t y;
  uint64_t m;
  uint64_t era;
  uint64_t yoe;
  uint64_t doy;

  widths[0] = 4U;
  widths[1] = 2U;
  widths[2] = 2U;
  widths[3] = 2U;
  widths[4] = 2U;
  widths[5] = 2U;

  for (k = 0; k < 6U; k++) {
    size_t d;
    part[k] = 0;
    for (d = 0; d < widths[k]; d++) {
      uint8_t c = 0;
      if (!bs_span_at(l->src, p, &c) || !bs_is_digit(c)) {
        return BS_ERR_MALFORMED;
      }
      part[k] = (part[k] * 10U) + (uint64_t)(c - (uint8_t)'0');
      p++;
    }
    if (k < 5U) {
      uint8_t sep = 0;
      uint8_t want = (k < 2U)    ? (uint8_t)'-'
                     : (k == 2U) ? (uint8_t)'T'
                                 : (uint8_t)':';
      if (!bs_span_at(l->src, p, &sep) || sep != want) {
        return BS_ERR_MALFORMED;
      }
      p++;
    }
  }
  {
    uint8_t z = 0;
    if (!bs_span_at(l->src, p, &z) ||
        (z != (uint8_t)'Z' && z != (uint8_t)'z')) {
      return BS_ERR_MALFORMED;
    }
    p++;
  }

  if (part[1] < 1U || part[1] > 12U || part[2] < 1U || part[3] > 23U ||
      part[4] > 59U || part[5] > 60U) {
    return BS_ERR_MALFORMED;
  }
  {
    /* Days per month, with February decided by the year. A flat 1..31 bound
     * would accept the 31st of February, and the conversion below would then
     * silently normalise it into a different instant rather than refusing --
     * two spellings for one moment, one of which nobody wrote on purpose. */
    static const uint64_t DAYS[12] = {
        31U, 28U, 31U, 30U, 31U, 30U, 31U, 31U, 30U, 31U, 30U, 31U,
    };
    uint64_t limit = DAYS[part[1] - 1U];
    if (part[1] == 2U && (part[0] % 4U) == 0U &&
        ((part[0] % 100U) != 0U || (part[0] % 400U) == 0U)) {
      limit = 29U;
    }
    if (part[2] > limit) {
      return BS_ERR_MALFORMED;
    }
  }
  /* Dates are unsigned seconds since the epoch, so nothing before 1970 is
   * expressible and refusing is the only honest answer. */
  if (part[0] < 1970U) {
    return BS_ERR_MALFORMED;
  }

  /* The inverse of the printer's conversion: shift the year to start in
   * March so the leap day is the last day of the year. */
  y = part[0];
  m = part[1];
  y -= (m <= 2U) ? 1U : 0U;
  era = y / 400U;
  yoe = y - (era * 400U);
  doy = (((153U * ((m > 2U) ? (m - 3U) : (m + 9U))) + 2U) / 5U) + part[2] - 1U;
  days = (era * 146097U) + ((yoe * 365U) + (yoe / 4U) - (yoe / 100U)) + doy;
  days -= 719468U;

  *out = (days * 86400U) + (part[3] * 3600U) + (part[4] * 60U) + part[5];
  *end = p;
  return BS_OK;
}

/* A missing lookahead byte never matches an operator suffix. */
static uint8_t bs_lex_peek(const bs_lexer *l, size_t ahead) {
  uint8_t byte;
  if (l->pos >= l->src.n || ahead >= l->src.n - l->pos ||
      !bs_span_at(l->src, l->pos + ahead, &byte)) {
    return 0;
  }
  return byte;
}

static bs_status bs_lex_next(bs_lexer *l, bs_token_t *t) {
  uint8_t c = 0;
  uint8_t d = 0;
  size_t start;

  bs_lex_skip(l);
  t->kind = (uint8_t)BS_TK_EOF;
  t->punct = 0;
  t->text = bs_span_make(NULL, 0);
  t->integer = 0;
  t->date = 0;
  t->at = l->pos;

  if (!bs_span_at(l->src, l->pos, &c)) {
    return BS_OK;
  }
  start = l->pos;

  /* A variable. */
  if (c == (uint8_t)'$') {
    l->pos++;
    while (bs_span_at(l->src, l->pos, &c) && bs_is_name(c)) {
      l->pos++;
    }
    if (l->pos == start + 1U) {
      return BS_ERR_MALFORMED; /* `$` with no name */
    }
    t->kind = (uint8_t)BS_TK_VARIABLE;
    return bs_span_slice(l->src, start + 1U, l->pos - start - 1U, &t->text)
               ? BS_OK
               : BS_ERR_MALFORMED;
  }

  /* A string.
   *
   * The specification's grammar allows "any printable UTF-8 character except
   * `\"` which must be escaped as `\\\"`" -- so an escaped quote is not an
   * exotic input, it is the only way to write a quote at all. The span
   * recorded here is the raw source; `escaped` tells the parser it has to
   * decode before interning, because a symbol table holding the two bytes
   * `\\"` is a different string from one holding `"`. */
  if (c == (uint8_t)'"') {
    l->pos++;
    start = l->pos;
    t->escaped = 0;
    while (bs_span_at(l->src, l->pos, &c)) {
      if (c == (uint8_t)'"') {
        t->kind = (uint8_t)BS_TK_STRING;
        if (!bs_span_slice(l->src, start, l->pos - start, &t->text)) {
          return BS_ERR_MALFORMED;
        }
        l->pos++;
        return BS_OK;
      }
      if (c == (uint8_t)'\\') {
        l->pos++;
        if (!bs_span_at(l->src, l->pos, &c)) {
          return BS_ERR_MALFORMED;
        }
        if (c == (uint8_t)'"') {
          t->escaped = 1;
        }
      }
      l->pos++;
    }
    return BS_ERR_MALFORMED; /* unterminated */
  }

  /* A number, or a date, which starts like one. A leading `-` is part of the
   * number only where an operand is expected; after one it is subtraction. */
  if (bs_is_digit(c) ||
      (c == (uint8_t)'-' && !l->after_operand &&
       bs_span_at(l->src, l->pos + 1U, &d) && bs_is_digit(d))) {
    int negative = (c == (uint8_t)'-');
    size_t digits = 0;
    uint64_t value = 0;
    size_t probe = l->pos + (negative ? 1U : 0U);

    /* Four digits then a dash is a date, not a subtraction. */
    if (!negative) {
      uint8_t sep = 0;
      if (bs_span_at(l->src, l->pos + 4U, &sep) && sep == (uint8_t)'-') {
        size_t end = l->pos;
        bs_status st = bs_lex_date(l, l->pos, &t->date, &end);
        if (st == BS_OK) {
          t->kind = (uint8_t)BS_TK_DATE;
          /* bs_lex_date reads without advancing, and reports where it
           * stopped: the length of a date is its business, not the caller's,
           * and two places agreeing on 20 is one place too many. */
          l->pos = end;
          return BS_OK;
        }
      }
    }

    while (bs_span_at(l->src, probe, &c) && bs_is_digit(c)) {
      uint64_t digit = (uint64_t)(c - (uint8_t)'0');
      /* Checked before the multiply rather than after. Comparing the product
       * against what it came from catches most wraps and not all of them,
       * and "most" is not a bound. */
      if (value > (UINT64_MAX - digit) / 10U) {
        return BS_ERR_OVERFLOW;
      }
      value = (value * 10U) + digit;
      probe++;
      digits++;
    }
    if (digits == 0U) {
      return BS_ERR_MALFORMED;
    }
    /* INT64_MIN is one past what the positive range holds, so it is built on
     * the negative side rather than negated. */
    if (negative) {
      if (value > (uint64_t)INT64_MAX + 1U) {
        return BS_ERR_OVERFLOW;
      }
      t->integer =
          (value == (uint64_t)INT64_MAX + 1U) ? INT64_MIN : -(int64_t)value;
    } else {
      if (value > (uint64_t)INT64_MAX) {
        return BS_ERR_OVERFLOW;
      }
      t->integer = (int64_t)value;
    }
    l->pos = probe;
    t->kind = (uint8_t)BS_TK_INTEGER;
    return BS_OK;
  }

  /* A name, which may turn out to be `hex:`, a key, or a namespaced
   * predicate. */
  if (bs_is_name_start(c)) {
    size_t name_end;
    while (bs_span_at(l->src, l->pos, &c) && bs_is_name(c)) {
      l->pos++;
    }
    name_end = l->pos;

    if (bs_span_at(l->src, l->pos, &c) && c == (uint8_t)':') {
      uint8_t next = 0;
      if (bs_span_at(l->src, l->pos + 1U, &next) && next == (uint8_t)':') {
        /* A namespace: keep reading, the whole thing is one name. */
        l->pos += 2U;
        while (bs_span_at(l->src, l->pos, &c) && bs_is_name(c)) {
          l->pos++;
        }
        t->kind = (uint8_t)BS_TK_IDENT;
        return bs_span_slice(l->src, start, l->pos - start, &t->text)
                   ? BS_OK
                   : BS_ERR_MALFORMED;
      }
      /* `hex:` introduces a byte string. */
      {
        bs_span word;
        if (bs_span_slice(l->src, start, name_end - start, &word) &&
            bs_span_eq(word, bs_span_make("hex", 3U))) {
          size_t digits_start;
          l->pos++;
          digits_start = l->pos;
          while (bs_span_at(l->src, l->pos, &c) && bs_hex_digit(c, &d)) {
            l->pos++;
          }
          if (((l->pos - digits_start) % 2U) != 0U) {
            return BS_ERR_MALFORMED; /* half a byte */
          }
          t->kind = (uint8_t)BS_TK_BYTES;
          return bs_span_slice(l->src, digits_start, l->pos - digits_start,
                               &t->text)
                     ? BS_OK
                     : BS_ERR_MALFORMED;
        }
      }
    }

    if (bs_span_at(l->src, l->pos, &c) && c == (uint8_t)'/') {
      /* An algorithm followed by a slash is a public key. */
      bs_span word;
      if (bs_span_slice(l->src, start, name_end - start, &word) &&
          (bs_span_eq(word, bs_span_make("ed25519", 7U)) ||
           bs_span_eq(word, bs_span_make("secp256r1", 9U)) ||
           bs_span_eq(word, bs_span_make("secp384r1", 9U)))) {
        l->pos++;
        while (bs_span_at(l->src, l->pos, &c) && bs_hex_digit(c, &d)) {
          l->pos++;
        }
        t->kind = (uint8_t)BS_TK_KEY;
        return bs_span_slice(l->src, start, l->pos - start, &t->text)
                   ? BS_OK
                   : BS_ERR_MALFORMED;
      }
    }

    t->kind = (uint8_t)BS_TK_IDENT;
    return bs_span_slice(l->src, start, l->pos - start, &t->text)
               ? BS_OK
               : BS_ERR_MALFORMED;
  }

  /* Punctuation. The longest match wins, so `===` is never read as `==`
   * followed by `=`. */
  t->kind = (uint8_t)BS_TK_PUNCT;
  d = bs_lex_peek(l, 1U);
  switch (c) {
  case (uint8_t)'(':
    t->punct = (uint8_t)BS_P_LPAREN;
    l->pos++;
    return BS_OK;
  case (uint8_t)')':
    t->punct = (uint8_t)BS_P_RPAREN;
    l->pos++;
    return BS_OK;
  case (uint8_t)'[':
    t->punct = (uint8_t)BS_P_LBRACKET;
    l->pos++;
    return BS_OK;
  case (uint8_t)']':
    t->punct = (uint8_t)BS_P_RBRACKET;
    l->pos++;
    return BS_OK;
  case (uint8_t)'{':
    t->punct = (uint8_t)BS_P_LBRACE;
    l->pos++;
    return BS_OK;
  case (uint8_t)'}':
    t->punct = (uint8_t)BS_P_RBRACE;
    l->pos++;
    return BS_OK;
  case (uint8_t)',':
    t->punct = (uint8_t)BS_P_COMMA;
    l->pos++;
    return BS_OK;
  case (uint8_t)';':
    t->punct = (uint8_t)BS_P_SEMI;
    l->pos++;
    return BS_OK;
  case (uint8_t)':':
    t->punct = (uint8_t)BS_P_COLON;
    l->pos++;
    return BS_OK;
  case (uint8_t)'.':
    t->punct = (uint8_t)BS_P_DOT;
    l->pos++;
    return BS_OK;
  case (uint8_t)'^':
    t->punct = (uint8_t)BS_P_CARET;
    l->pos++;
    return BS_OK;
  case (uint8_t)'*':
    t->punct = (uint8_t)BS_P_STAR;
    l->pos++;
    return BS_OK;
  case (uint8_t)'/':
    t->punct = (uint8_t)BS_P_SLASH;
    l->pos++;
    return BS_OK;
  case (uint8_t)'+':
    t->punct = (uint8_t)BS_P_PLUS;
    l->pos++;
    return BS_OK;
  case (uint8_t)'-':
    if (d == (uint8_t)'>') {
      t->punct = (uint8_t)BS_P_ARROW;
      l->pos += 2U;
      return BS_OK;
    }
    t->punct = (uint8_t)BS_P_MINUS;
    l->pos++;
    return BS_OK;
  case (uint8_t)'<':
    if (d == (uint8_t)'-') {
      t->punct = (uint8_t)BS_P_LEFTARROW;
      l->pos += 2U;
      return BS_OK;
    }
    if (d == (uint8_t)'=') {
      t->punct = (uint8_t)BS_P_LE;
      l->pos += 2U;
      return BS_OK;
    }
    t->punct = (uint8_t)BS_P_LT;
    l->pos++;
    return BS_OK;
  case (uint8_t)'>':
    if (d == (uint8_t)'=') {
      t->punct = (uint8_t)BS_P_GE;
      l->pos += 2U;
      return BS_OK;
    }
    t->punct = (uint8_t)BS_P_GT;
    l->pos++;
    return BS_OK;
  case (uint8_t)'=': {
    uint8_t e = bs_lex_peek(l, 2U);
    if (d == (uint8_t)'=' && e == (uint8_t)'=') {
      t->punct = (uint8_t)BS_P_EQ3;
      l->pos += 3U;
      return BS_OK;
    }
    if (d == (uint8_t)'=') {
      t->punct = (uint8_t)BS_P_EQ2;
      l->pos += 2U;
      return BS_OK;
    }
    return BS_ERR_MALFORMED; /* a lone `=` means nothing */
  }
  case (uint8_t)'!': {
    uint8_t e = bs_lex_peek(l, 2U);
    if (d == (uint8_t)'=' && e == (uint8_t)'=') {
      t->punct = (uint8_t)BS_P_NEQ3;
      l->pos += 3U;
      return BS_OK;
    }
    if (d == (uint8_t)'=') {
      t->punct = (uint8_t)BS_P_NEQ2;
      l->pos += 2U;
      return BS_OK;
    }
    t->punct = (uint8_t)BS_P_BANG;
    l->pos++;
    return BS_OK;
  }
  case (uint8_t)'&': {
    uint8_t e = bs_lex_peek(l, 2U);
    if (d == (uint8_t)'&') {
      /* `&&!` is the eager form: it evaluates both sides. */
      t->punct = (e == (uint8_t)'!') ? (uint8_t)BS_P_AND2E : (uint8_t)BS_P_AND2;
      l->pos += (e == (uint8_t)'!') ? 3U : 2U;
      return BS_OK;
    }
    t->punct = (uint8_t)BS_P_AMP;
    l->pos++;
    return BS_OK;
  }
  case (uint8_t)'|': {
    uint8_t e = bs_lex_peek(l, 2U);
    if (d == (uint8_t)'|') {
      t->punct = (e == (uint8_t)'!') ? (uint8_t)BS_P_OR2E : (uint8_t)BS_P_OR2;
      l->pos += (e == (uint8_t)'!') ? 3U : 2U;
      return BS_OK;
    }
    t->punct = (uint8_t)BS_P_PIPE;
    l->pos++;
    return BS_OK;
  }
  default:
    return BS_ERR_MALFORMED;
  }
}

/* ===========================================================================
 * 140_parse.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Parsing Datalog source
 *
 * Facts, rules, checks and policies, from text into the same pools the wire
 * format loads into. One representation, two front ends: the evaluator never
 * learns where anything came from.
 *
 * This is written without recursion, and the first draft was not. A parser is
 * the place where recursive descent is so natural that it takes an effort of
 * will to write anything else -- which is exactly why the invariant is worth
 * having, and why an exception "just for the parser" would have been the
 * beginning of the end of it. Nesting here comes from the source text, and
 * while that text is the application's rather than the token's, a stack bound
 * that holds for one input and not another is not a bound.
 *
 * Two explicit stacks do the work:
 *
 *   - Terms: a stack of container frames. A `[` or `{` opens one; the closing
 *     bracket pops it, assembles the run in the term pool, and hands the
 *     finished container back as the value the enclosing frame was waiting
 *     for.
 *
 *   - Expressions: shunting-yard, with `(`, method calls and closures pushed
 *     onto the operator stack as markers rather than becoming calls. Output
 *     is postfix, which is the order the opcode pool already wants.
 *
 * A closure's body has to be a contiguous run of its own. At the `)` that
 * closes it, its opcodes are exactly the suffix of the output buffer since the
 * marker, so they move to the pool in one copy and the buffer truncates back.
 * Nested closures work out because the inner one closes first.
 *
 * The precedence table is the reference implementation's, read rather than
 * guessed, and it is not C's: `&` binds tighter than `|`, which binds tighter
 * than `^`, and comparisons do not chain.
 * ------------------------------------------------------------------------ */

#ifndef BS_PARSE_SCRATCH
#define BS_PARSE_SCRATCH 128
#endif

typedef struct bs_parser {
  bs_lexer lex;
  bs_token_t tok; /* one token of lookahead */
  bs_world *w;
  bs_symtab *syms;
  const bs_token *token; /* for a scope naming a public key */
  const bs_tables *tables;
  bs_arena *arena; /* for byte literals */
  bs_op *scratch;  /* the expression under construction */
  /* Two term buffers, because a predicate's argument list and a container
   * literal inside it fill at the same moment. They live in the arena rather
   * than on the stack: at a hundred-odd terms each they would otherwise be
   * most of this build's stack budget. */
  bs_term *tscratch; /* bs_p_term */
  bs_term *pscratch; /* bs_p_predicate */
  size_t scratch_cap;
  size_t block;            /* which block these statements belong to */
  bs_origin default_trust; /* what a statement with no annotation trusts */
} bs_parser;

/* Fetch the next token. What follows is expected to be an operand, which is
 * the common case: after an operator, a comma, an opening bracket. */
static bs_status bs_p_advance(bs_parser *p) {
  p->lex.after_operand = 0;
  return bs_lex_next(&p->lex, &p->tok);
}

/* Fetch the next token knowing an operand has just been consumed, so a `-`
 * ahead is subtraction rather than the sign of a literal. */
static bs_status bs_p_advance_after_operand(bs_parser *p) {
  p->lex.after_operand = 1;
  return bs_lex_next(&p->lex, &p->tok);
}

static int bs_p_is_punct(const bs_parser *p, uint8_t punct) {
  return p->tok.kind == (uint8_t)BS_TK_PUNCT && p->tok.punct == punct;
}

static int bs_p_is_word(const bs_parser *p, const char *word, size_t n) {
  return p->tok.kind == (uint8_t)BS_TK_IDENT &&
         bs_span_eq(p->tok.text, bs_span_make(word, n));
}

#define BS_WORD(p, lit) bs_p_is_word((p), "" lit, sizeof(lit) - 1U)

static bs_status bs_p_expect(bs_parser *p, uint8_t punct) {
  if (!bs_p_is_punct(p, punct)) {
    return BS_ERR_MALFORMED;
  }
  return bs_p_advance(p);
}

/* --------------------------------------------------------------------------
 * Terms
 * ----------------------------------------------------------------------- */

/* Hex digit pairs into bytes. The lexer has already checked that every
 * character is a digit and that there is an even number of them, so this
 * only has to pack them. */
static int bs_p_unhex(bs_span text, uint8_t *out, size_t cap) {
  size_t n = text.n / 2U;
  size_t i;
  if (n > cap) {
    return 0;
  }
  for (i = 0; i < n; i++) {
    uint8_t hi = 0;
    uint8_t lo = 0;
    (void)bs_hex_digit(text.p[2U * i], &hi);
    (void)bs_hex_digit(text.p[(2U * i) + 1U], &lo);
    out[i] = (uint8_t)(((unsigned int)hi << 4U) | (unsigned int)lo);
  }
  return 1;
}

/* Decode the escapes a string literal carries, into the arena.
 *
 * The specification mandates exactly one: `\"` for a quote. A backslash
 * before anything else is a literal backslash, which is what the grammar's
 * "any printable UTF-8 character except `"`" leaves it as. Decoding more than
 * the specification defines would make this dialect reject sources the
 * reference accepts. */
static bs_status bs_p_unescape(bs_parser *p, bs_span in, bs_span *out) {
  uint8_t *buf =
      (uint8_t *)bs_arena_alloc(p->arena, (in.n == 0U) ? 1U : in.n, 1U);
  size_t n = 0;
  size_t i = 0;

  if (buf == NULL) {
    return BS_ERR_NOMEM;
  }
  while (i < in.n) {
    uint8_t c = 0;
    uint8_t next = 0;
    if (!bs_span_at(in, i, &c)) {
      return BS_ERR_MALFORMED;
    }
    if (c == (uint8_t)'\\' && bs_span_at(in, i + 1U, &next) &&
        next == (uint8_t)'"') {
      buf[n] = (uint8_t)'"';
      i += 2U;
    } else {
      buf[n] = c;
      i++;
    }
    n++;
  }
  *out = bs_span_make(buf, n);
  return BS_OK;
}

/* A scalar: everything that is not a container. */
static bs_status bs_p_scalar(bs_parser *p, bs_term *out) {
  bs_status st;

  switch (p->tok.kind) {
  case BS_TK_STRING: {
    bs_span text = p->tok.text;
    out->kind = (uint8_t)BS_T_STRING;
    if (p->tok.escaped) {
      /* `\"` denotes one quote. Interning the two source bytes instead
       * makes the literal name a different string than the one it means --
       * and since a token's symbol table is attacker-chosen, a block could
       * then satisfy a policy naming a string it does not contain. */
      st = bs_p_unescape(p, text, &text);
      if (st != BS_OK) {
        return st;
      }
    }
    st = bs_symtab_intern(p->syms, text, &out->as.sym);
    return (st == BS_OK) ? bs_p_advance_after_operand(p) : st;
  }
  case BS_TK_VARIABLE:
    out->kind = (uint8_t)BS_T_VARIABLE;
    st = bs_symtab_intern(p->syms, p->tok.text, &out->as.sym);
    return (st == BS_OK) ? bs_p_advance_after_operand(p) : st;
  case BS_TK_INTEGER:
    out->kind = (uint8_t)BS_T_INTEGER;
    out->as.integer = p->tok.integer;
    return bs_p_advance_after_operand(p);
  case BS_TK_DATE:
    out->kind = (uint8_t)BS_T_DATE;
    out->as.date = p->tok.date;
    return bs_p_advance_after_operand(p);
  case BS_TK_BYTES: {
    size_t n = p->tok.text.n / 2U;
    uint8_t *buf = (uint8_t *)bs_arena_alloc(p->arena, (n == 0U) ? 1U : n, 1U);
    if (buf == NULL) {
      return BS_ERR_NOMEM;
    }
    if (!bs_p_unhex(p->tok.text, buf, n)) {
      return BS_ERR_MALFORMED;
    }
    out->kind = (uint8_t)BS_T_BYTES;
    out->as.bytes = bs_span_make(buf, n);
    return bs_p_advance_after_operand(p);
  }
  case BS_TK_IDENT:
    if (BS_WORD(p, "true")) {
      out->kind = (uint8_t)BS_T_BOOL;
      out->as.boolean = 1;
      return bs_p_advance_after_operand(p);
    }
    if (BS_WORD(p, "false")) {
      out->kind = (uint8_t)BS_T_BOOL;
      out->as.boolean = 0;
      return bs_p_advance_after_operand(p);
    }
    if (BS_WORD(p, "null")) {
      out->kind = (uint8_t)BS_T_NULL;
      return bs_p_advance_after_operand(p);
    }
    return BS_ERR_MALFORMED;
  default:
    return BS_ERR_MALFORMED;
  }
}

/* A container kind that is not yet known: `{` opens either a set or a map,
 * and only the colon after the first element tells them apart. */
#define BS_T_UNKNOWN 0xFEU

typedef struct bs_termframe {
  uint8_t kind;  /* BS_T_ARRAY, BS_T_SET, BS_T_MAP, or BS_T_UNKNOWN */
  uint8_t close; /* the punctuation that ends it */
  size_t base;   /* where this frame's elements start in the shared buffer */
} bs_termframe;

/* One term, containers and all. */
static bs_status bs_p_term(bs_parser *p, bs_term *out) {
  bs_termframe frames[BS_MAX_DEPTH];
  bs_term *items = p->tscratch;
  size_t nitems = 0;
  size_t depth = 0;
  bs_term value;
  bs_status st;

  for (;;) {
    /* Open as many containers as the source opens, then read one scalar. */
    for (;;) {
      uint8_t close;
      uint8_t kind;
      if (bs_p_is_punct(p, (uint8_t)BS_P_LBRACKET)) {
        close = (uint8_t)BS_P_RBRACKET;
        kind = (uint8_t)BS_T_ARRAY;
      } else if (bs_p_is_punct(p, (uint8_t)BS_P_LBRACE)) {
        close = (uint8_t)BS_P_RBRACE;
        kind = (uint8_t)BS_T_UNKNOWN;
      } else {
        break;
      }
      if (depth >= (size_t)BS_MAX_DEPTH) {
        return BS_ERR_DEPTH;
      }
      st = bs_p_advance(p);
      if (st != BS_OK) {
        return st;
      }
      frames[depth].kind = kind;
      frames[depth].close = close;
      frames[depth].base = nitems;
      depth++;

      /* The empty spellings. `{}` is a map and `{,}` is a set: with no
       * element to disambiguate them, the comma is the whole difference. */
      if (kind == (uint8_t)BS_T_UNKNOWN &&
          bs_p_is_punct(p, (uint8_t)BS_P_COMMA)) {
        st = bs_p_advance(p);
        if (st != BS_OK) {
          return st;
        }
        if (!bs_p_is_punct(p, close)) {
          return BS_ERR_MALFORMED;
        }
        kind = (uint8_t)BS_T_SET;
      } else if (kind == (uint8_t)BS_T_UNKNOWN && bs_p_is_punct(p, close)) {
        kind = (uint8_t)BS_T_MAP;
      } else if (!bs_p_is_punct(p, close)) {
        continue;
      }
      value.kind = kind;
      value.as.list.at = (uint32_t)p->w->term_count;
      value.as.list.count = 0;
      st = bs_p_advance_after_operand(p);
      if (st != BS_OK) {
        return st;
      }
      depth--;
      goto have_value;
    }

    st = bs_p_scalar(p, &value);
    if (st != BS_OK) {
      return st;
    }

  have_value:
    if (depth == 0U) {
      *out = value;
      return BS_OK;
    }

    if (nitems >= (size_t)BS_PARSE_SCRATCH) {
      return BS_ERR_LIMIT;
    }
    items[nitems] = value;
    nitems++;

    {
      bs_termframe *f = &frames[depth - 1U];
      size_t placed = nitems - f->base;

      if (f->kind == (uint8_t)BS_T_UNKNOWN) {
        /* Decided by what follows the first element. */
        f->kind = bs_p_is_punct(p, (uint8_t)BS_P_COLON) ? (uint8_t)BS_T_MAP
                                                        : (uint8_t)BS_T_SET;
      }

      if (f->kind == (uint8_t)BS_T_MAP && (placed % 2U) == 1U) {
        /* A key was just placed; its value follows the colon, and keys and
         * values sit adjacently in the run. */
        st = bs_p_expect(p, (uint8_t)BS_P_COLON);
        if (st != BS_OK) {
          return st;
        }
        continue;
      }

      if (bs_p_is_punct(p, (uint8_t)BS_P_COMMA)) {
        st = bs_p_advance(p);
        if (st != BS_OK) {
          return st;
        }
        if (!bs_p_is_punct(p, f->close)) {
          continue;
        }
        /* A trailing comma. `{,}` is how an empty set is written, and it has
         * already placed no elements, so the frame closes as a set. */
        if (placed == 0U) {
          f->kind = (uint8_t)BS_T_SET;
        }
      }
    }

    /* Close the innermost frame and hand its container to the frame outside,
     * or to the caller. */
    {
      const bs_termframe *f = &frames[depth - 1U];
      size_t n = nitems - f->base;
      uint32_t at;
      size_t i;

      if (!bs_p_is_punct(p, f->close)) {
        return BS_ERR_MALFORMED;
      }
      st = bs_p_advance_after_operand(p);
      if (st != BS_OK) {
        return st;
      }
      if (f->kind == (uint8_t)BS_T_MAP && (n % 2U) != 0U) {
        return BS_ERR_MALFORMED; /* a key with no value */
      }
      st = bs_pool_reserve_terms(p->w, n, &at);
      if (st != BS_OK) {
        return st;
      }
      for (i = 0; i < n; i++) {
        p->w->terms[at + i] = items[f->base + i];
      }
      value.kind = f->kind;
      value.as.list.at = at;
      value.as.list.count = (uint32_t)n;
      nitems = f->base;
      depth--;
      goto have_value;
    }
  }
}

/* --------------------------------------------------------------------------
 * Expressions
 * ----------------------------------------------------------------------- */

/* Lowest binds loosest; 0 means "not a binary operator". Prefix `!` sits
 * above every binary so that `!a && b` negates `a` and not the conjunction,
 * while method calls, which bind tighter still, are applied inline. */
#define BS_PREC_UNARY 9U

static unsigned int bs_p_prec(uint8_t punct) {
  switch (punct) {
  case BS_P_OR2:
  case BS_P_OR2E:
    return 1U;
  case BS_P_AND2:
  case BS_P_AND2E:
    return 2U;
  case BS_P_LT:
  case BS_P_GT:
  case BS_P_LE:
  case BS_P_GE:
  case BS_P_EQ3:
  case BS_P_NEQ3:
  case BS_P_EQ2:
  case BS_P_NEQ2:
    return 3U;
  case BS_P_CARET:
    return 4U;
  case BS_P_PIPE:
    return 5U;
  case BS_P_AMP:
    return 6U;
  case BS_P_PLUS:
  case BS_P_MINUS:
    return 7U;
  case BS_P_STAR:
  case BS_P_SLASH:
    return 8U;
  default:
    return 0U;
  }
}

static uint32_t bs_p_binop(uint8_t punct) {
  switch (punct) {
  case BS_P_LT:
    return 0U;
  case BS_P_GT:
    return 1U;
  case BS_P_LE:
    return 2U;
  case BS_P_GE:
    return 3U;
  case BS_P_EQ3:
    return 4U;
  case BS_P_PLUS:
    return 9U;
  case BS_P_MINUS:
    return 10U;
  case BS_P_STAR:
    return 11U;
  case BS_P_SLASH:
    return 12U;
  case BS_P_AND2E:
    return 13U;
  case BS_P_OR2E:
    return 14U;
  case BS_P_AMP:
    return 17U;
  case BS_P_PIPE:
    return 18U;
  case BS_P_CARET:
    return 19U;
  case BS_P_NEQ3:
    return 20U;
  case BS_P_EQ2:
    return 21U;
  case BS_P_NEQ2:
    return 22U;
  case BS_P_AND2:
    return 23U;
  default:
    return 24U; /* BS_P_OR2 */
  }
}

/* The methods this build knows, and which of them take no argument. */
static int bs_p_method(bs_span name, uint32_t *kind, int *nullary) {
  static const struct {
    const char *text;
    size_t len;
    uint32_t kind;
    int nullary;
  } METHODS[] = {
      {"contains", 8U, 5U, 0},
      {"starts_with", 11U, 6U, 0},
      {"ends_with", 9U, 7U, 0},
      {"matches", 7U, 8U, 0},
      {"intersection", 12U, 15U, 0},
      {"union", 5U, 16U, 0},
      {"all", 3U, 25U, 0},
      {"any", 3U, 26U, 0},
      {"get", 3U, 27U, 0},
      {"try_or", 6U, 29U, 0},
      {"length", 6U, BS_U_LENGTH, 1},
      {"type", 4U, BS_U_TYPEOF, 1},
  };
  size_t i;
  for (i = 0; i < sizeof METHODS / sizeof METHODS[0]; i++) {
    if (bs_span_eq(name, bs_span_make(METHODS[i].text, METHODS[i].len))) {
      *kind = METHODS[i].kind;
      *nullary = METHODS[i].nullary;
      return 1;
    }
  }
  return 0;
}

/* What sits on the operator stack. Three of the five are not operators at
 * all but the open brackets of a construct, kept here so that closing one is
 * a pop rather than a return. */
#define BS_S_BINARY 0U
#define BS_S_UNARY 1U
#define BS_S_PAREN 2U
#define BS_S_METHOD 3U
#define BS_S_CLOSURE 4U

typedef struct bs_opstack {
  uint8_t what;
  uint8_t punct; /* BS_S_BINARY */
  uint32_t kind; /* BS_S_METHOD */
  /* Where in the output this entry's operand begins. Three constructs need
   * it: a lazy connective, whose right-hand side becomes a closure so that it
   * can go unevaluated; `try_or`, whose receiver becomes one for the same
   * reason; and a closure written as such. */
  size_t out;
  uint64_t param; /* BS_S_CLOSURE: the bound variable, BS_S_METHOD: the
                   * external call's name */
} bs_opstack;

/* Is this connective one that must not evaluate its right-hand side unless
 * the left fails to decide? */
static int bs_p_is_lazy(uint8_t punct) {
  return punct == (uint8_t)BS_P_AND2 || punct == (uint8_t)BS_P_OR2;
}

/* Move ops[from..*n) into the pool as a closure body, and put a closure in
 * their place. `param` is the bound variable, or `count` 0 for the anonymous
 * closures the lazy connectives and `try_or` are built from. */
static bs_status bs_p_close_over(bs_parser *p, bs_op *out, size_t *n,
                                 size_t cap, size_t from, uint32_t count,
                                 uint64_t param);

static bs_status bs_p_emit(bs_op *out, size_t *n, size_t cap, bs_op op) {
  if (*n >= cap) {
    return BS_ERR_LIMIT;
  }
  out[*n] = op;
  (*n)++;
  return BS_OK;
}

static bs_status bs_p_emit_op(bs_op *out, size_t *n, size_t cap, uint8_t tag,
                              uint32_t kind) {
  bs_op op;
  op.tag = tag;
  op.kind = kind;
  op.as.ffi = 0;
  return bs_p_emit(out, n, cap, op);
}

/* An external call carries the name it reaches, which an ordinary operator
 * does not have. */
static bs_status bs_p_emit_ffi(bs_op *out, size_t *n, size_t cap, uint8_t tag,
                               uint32_t kind, uint64_t name) {
  bs_op op;
  op.tag = tag;
  op.kind = kind;
  op.as.ffi = name;
  return bs_p_emit(out, n, cap, op);
}

static bs_status bs_p_close_over(bs_parser *p, bs_op *out, size_t *n,
                                 size_t cap, size_t from, uint32_t count,
                                 uint64_t param) {
  size_t body_n = *n - from;
  uint32_t at;
  size_t i;
  bs_op op;
  bs_status st;

  st = bs_pool_reserve_ops(p->w, body_n, &at);
  if (st != BS_OK) {
    return st;
  }
  for (i = 0; i < body_n; i++) {
    p->w->ops[at + i] = out[from + i];
  }
  *n = from;
  op.tag = (uint8_t)BS_OP_CLOSURE;
  op.kind = 0;
  op.as.closure.count = count;
  op.as.closure.body.at = at;
  op.as.closure.body.count = (uint32_t)body_n;
  op.as.closure.src = bs_span_make(NULL, 0);
  op.as.closure.at = (uint32_t)p->w->sym_count;
  if (count > 0U) {
    if (p->w->sym_count >= p->w->sym_cap) {
      bs_pool_full(p->w, BS_RESOURCE_PARAMS, p->w->sym_cap, p->w->sym_count,
                   1U);
      return BS_ERR_NOMEM;
    }
    p->w->syms[p->w->sym_count] = param;
    p->w->sym_count++;
  }
  return bs_p_emit(out, n, cap, op);
}

/* Apply one stack entry, turning it into the opcode it stands for. */
static bs_status bs_p_apply(bs_parser *p, const bs_opstack *e, bs_op *out,
                            size_t *n, size_t cap) {
  if (e->what == (uint8_t)BS_S_UNARY) {
    return bs_p_emit_op(out, n, cap, (uint8_t)BS_OP_UNARY, BS_U_NEGATE);
  }
  if (bs_p_is_lazy(e->punct)) {
    /* `a && b` is stored as `a` and a closure over `b`, which is what lets
     * the evaluator skip `b` when `a` already decides the answer. */
    bs_status st = bs_p_close_over(p, out, n, cap, e->out, 0U, 0U);
    if (st != BS_OK) {
      return st;
    }
  }
  return bs_p_emit_op(out, n, cap, (uint8_t)BS_OP_BINARY, bs_p_binop(e->punct));
}

/* One expression, from the current token up to whatever does not continue it.
 *
 * `out` is the caller's buffer; the finished run is copied into the op pool
 * at the end, so that closure bodies -- which reach the pool first, as they
 * complete -- stay contiguous runs of their own. */
static bs_status bs_p_expression(bs_parser *p, bs_op *out, size_t cap,
                                 bs_expr *result) {
  bs_opstack stack[BS_MAX_DEPTH];
  size_t depth = 0;
  size_t n = 0;
  /* Where the operand a method call would attach to begins. `try_or` needs
   * it, because the receiver rather than the argument is what must not be
   * evaluated eagerly. */
  size_t operand_at = 0;
  unsigned int last_prec = 0;
  int want_operand = 1;
  bs_status st;

  for (;;) {
    if (want_operand) {
      if (bs_p_is_punct(p, (uint8_t)BS_P_BANG)) {
        if (depth >= (size_t)BS_MAX_DEPTH) {
          return BS_ERR_DEPTH;
        }
        stack[depth].what = (uint8_t)BS_S_UNARY;
        depth++;
        st = bs_p_advance(p);
        if (st != BS_OK) {
          return st;
        }
        continue;
      }
      if (bs_p_is_punct(p, (uint8_t)BS_P_LPAREN)) {
        if (depth >= (size_t)BS_MAX_DEPTH) {
          return BS_ERR_DEPTH;
        }
        stack[depth].what = (uint8_t)BS_S_PAREN;
        stack[depth].out = n;
        depth++;
        last_prec = 0;
        st = bs_p_advance(p);
        if (st != BS_OK) {
          return st;
        }
        continue;
      }
      /* A closure, if the variable is followed by an arrow. Deciding needs
       * one token more than the lexer holds, so the lexer's position is
       * saved and put back when it turns out to be an ordinary variable. */
      if (p->tok.kind == (uint8_t)BS_TK_VARIABLE) {
        bs_lexer save_lex = p->lex;
        bs_token_t save_tok = p->tok;
        bs_span param = p->tok.text;
        st = bs_p_advance(p);
        if (st != BS_OK) {
          return st;
        }
        if (bs_p_is_punct(p, (uint8_t)BS_P_ARROW)) {
          uint64_t sym = 0;
          if (depth >= (size_t)BS_MAX_DEPTH) {
            return BS_ERR_DEPTH;
          }
          st = bs_symtab_intern(p->syms, param, &sym);
          if (st != BS_OK) {
            return st;
          }
          stack[depth].what = (uint8_t)BS_S_CLOSURE;
          stack[depth].out = n;
          stack[depth].param = sym;
          depth++;
          last_prec = 0;
          st = bs_p_advance(p);
          if (st != BS_OK) {
            return st;
          }
          continue;
        }
        p->lex = save_lex;
        p->tok = save_tok;
      }
      {
        bs_term t;
        uint32_t at;
        bs_op op;
        operand_at = n;
        st = bs_p_term(p, &t);
        if (st != BS_OK) {
          return st;
        }
        st = bs_pool_reserve_terms(p->w, 1U, &at);
        if (st != BS_OK) {
          return st;
        }
        p->w->terms[at] = t;
        op.tag = (uint8_t)BS_OP_VALUE;
        op.kind = 0;
        op.as.term = at;
        st = bs_p_emit(out, &n, cap, op);
        if (st != BS_OK) {
          return st;
        }
      }
      want_operand = 0;
      continue;
    }

    /* A method call binds to the operand just produced. */
    if (bs_p_is_punct(p, (uint8_t)BS_P_DOT)) {
      uint32_t kind = 0;
      int nullary = 0;
      int is_extern = 0;
      uint64_t ffi = 0;
      bs_span name;
      bs_span prefix;

      st = bs_p_advance(p);
      if (st != BS_OK) {
        return st;
      }
      if (p->tok.kind != (uint8_t)BS_TK_IDENT) {
        return BS_ERR_MALFORMED;
      }
      name = p->tok.text;
      if (bs_span_slice(name, 0U, 8U, &prefix) &&
          bs_span_eq(prefix, bs_span_make("extern::", 8U))) {
        /* An external call reaches a function the host registered. Its name
         * is interned like any other symbol; whether anything answers to it
         * is settled at evaluation, not here. */
        if (!bs_span_slice(name, 8U, name.n - 8U, &prefix) || prefix.n == 0U) {
          return BS_ERR_MALFORMED;
        }
        st = bs_symtab_intern(p->syms, prefix, &ffi);
        if (st != BS_OK) {
          return st;
        }
        kind = BS_U_FFI; /* replaced by BS_B_FFI if an argument follows */
        nullary = 0;
        is_extern = 1;
      } else if (!bs_p_method(name, &kind, &nullary)) {
        return BS_ERR_MALFORMED;
      }
      st = bs_p_advance(p);
      if (st != BS_OK) {
        return st;
      }
      st = bs_p_expect(p, (uint8_t)BS_P_LPAREN);
      if (st != BS_OK) {
        return st;
      }
      if (is_extern && bs_p_is_punct(p, (uint8_t)BS_P_RPAREN)) {
        st = bs_p_advance_after_operand(p);
        if (st != BS_OK) {
          return st;
        }
        st = bs_p_emit_ffi(out, &n, cap, (uint8_t)BS_OP_UNARY, BS_U_FFI, ffi);
        if (st != BS_OK) {
          return st;
        }
        continue;
      }
      if (nullary) {
        if (!bs_p_is_punct(p, (uint8_t)BS_P_RPAREN)) {
          return BS_ERR_MALFORMED;
        }
        st = bs_p_advance_after_operand(p);
        if (st != BS_OK) {
          return st;
        }
        st = bs_p_emit_op(out, &n, cap, (uint8_t)BS_OP_UNARY, kind);
        if (st != BS_OK) {
          return st;
        }
        continue;
      }
      if (depth >= (size_t)BS_MAX_DEPTH) {
        return BS_ERR_DEPTH;
      }
      if (kind == 29U) {
        /* `x.try_or(y)` catches a failure in `x`, so it is `x` that must be
         * held back unevaluated -- the receiver, not the argument. */
        st = bs_p_close_over(p, out, &n, cap, operand_at, 0U, 0U);
        if (st != BS_OK) {
          return st;
        }
      }
      stack[depth].what = (uint8_t)BS_S_METHOD;
      stack[depth].kind = is_extern ? BS_B_FFI : kind;
      stack[depth].param = ffi;
      stack[depth].out = operand_at;
      depth++;
      want_operand = 1;
      last_prec = 0;
      continue;
    }

    if (bs_p_is_punct(p, (uint8_t)BS_P_RPAREN)) {
      /* Close whatever the innermost bracket was. A closure and the method
       * call holding it are closed by the same `)`, which is why this pops
       * more than once. */
      int closed = 0;
      while (!closed) {
        while (depth > 0U && stack[depth - 1U].what <= (uint8_t)BS_S_UNARY) {
          depth--;
          st = bs_p_apply(p, &stack[depth], out, &n, cap);
          if (st != BS_OK) {
            return st;
          }
        }
        if (depth == 0U) {
          return BS_ERR_MALFORMED; /* a `)` that opens nothing */
        }
        depth--;
        operand_at = stack[depth].out;
        if (stack[depth].what == (uint8_t)BS_S_PAREN) {
          st = bs_p_emit_op(out, &n, cap, (uint8_t)BS_OP_UNARY, BS_U_PARENS);
          if (st != BS_OK) {
            return st;
          }
          closed = 1;
        } else if (stack[depth].what == (uint8_t)BS_S_METHOD) {
          st = bs_p_emit_ffi(out, &n, cap, (uint8_t)BS_OP_BINARY,
                             stack[depth].kind, stack[depth].param);
          if (st != BS_OK) {
            return st;
          }
          closed = 1;
        } else {
          /* A closure. Its opcodes are exactly the suffix produced since the
           * marker, so they move to the pool in one copy. Round again after
           * it, to close the method call it was an argument to. */
          st = bs_p_close_over(p, out, &n, cap, stack[depth].out, 1U,
                               stack[depth].param);
          if (st != BS_OK) {
            return st;
          }
        }
      }
      st = bs_p_advance_after_operand(p);
      if (st != BS_OK) {
        return st;
      }
      last_prec = 0;
      continue;
    }

    {
      unsigned int prec;
      if (p->tok.kind != (uint8_t)BS_TK_PUNCT) {
        break;
      }
      prec = bs_p_prec(p->tok.punct);
      if (prec == 0U) {
        break;
      }
      /* Comparisons do not chain: `a < b < c` is refused rather than read as
       * something its author did not mean. */
      if (prec == 3U && last_prec == 3U) {
        return BS_ERR_MALFORMED;
      }
      while (depth > 0U && stack[depth - 1U].what <= (uint8_t)BS_S_UNARY) {
        unsigned int top = (stack[depth - 1U].what == (uint8_t)BS_S_UNARY)
                               ? BS_PREC_UNARY
                               : bs_p_prec(stack[depth - 1U].punct);
        if (top < prec) {
          break;
        }
        depth--;
        st = bs_p_apply(p, &stack[depth], out, &n, cap);
        if (st != BS_OK) {
          return st;
        }
      }
      if (depth >= (size_t)BS_MAX_DEPTH) {
        return BS_ERR_DEPTH;
      }
      stack[depth].what = (uint8_t)BS_S_BINARY;
      stack[depth].punct = p->tok.punct;
      stack[depth].out = n;
      depth++;
      last_prec = prec;
      want_operand = 1;
      st = bs_p_advance(p);
      if (st != BS_OK) {
        return st;
      }
    }
  }

  while (depth > 0U) {
    depth--;
    if (stack[depth].what > (uint8_t)BS_S_UNARY) {
      return BS_ERR_MALFORMED; /* a bracket nothing closed */
    }
    st = bs_p_apply(p, &stack[depth], out, &n, cap);
    if (st != BS_OK) {
      return st;
    }
  }

  {
    uint32_t at;
    size_t i;
    st = bs_pool_reserve_ops(p->w, n, &at);
    if (st != BS_OK) {
      return st;
    }
    for (i = 0; i < n; i++) {
      p->w->ops[at + i] = out[i];
    }
    result->at = at;
    result->count = (uint32_t)n;
  }
  return BS_OK;
}

/* --------------------------------------------------------------------------
 * Predicates, scopes and statements
 * ----------------------------------------------------------------------- */

static bs_status bs_p_predicate(bs_parser *p, bs_predicate *out) {
  bs_term *items = p->pscratch;
  size_t n = 0;
  uint64_t name = 0;
  uint32_t at;
  size_t i;
  bs_status st;

  if (p->tok.kind != (uint8_t)BS_TK_IDENT) {
    return BS_ERR_MALFORMED;
  }
  st = bs_symtab_intern(p->syms, p->tok.text, &name);
  if (st != BS_OK) {
    return st;
  }
  st = bs_p_advance(p);
  if (st != BS_OK) {
    return st;
  }
  st = bs_p_expect(p, (uint8_t)BS_P_LPAREN);
  if (st != BS_OK) {
    return st;
  }
  if (!bs_p_is_punct(p, (uint8_t)BS_P_RPAREN)) {
    for (;;) {
      if (n >= (size_t)BS_PARSE_SCRATCH) {
        return BS_ERR_LIMIT;
      }
      st = bs_p_term(p, &items[n]);
      if (st != BS_OK) {
        return st;
      }
      n++;
      if (!bs_p_is_punct(p, (uint8_t)BS_P_COMMA)) {
        break;
      }
      st = bs_p_advance(p);
      if (st != BS_OK) {
        return st;
      }
    }
  }
  st = bs_p_expect(p, (uint8_t)BS_P_RPAREN);
  if (st != BS_OK) {
    return st;
  }
  st = bs_pool_reserve_terms(p->w, n, &at);
  if (st != BS_OK) {
    return st;
  }
  for (i = 0; i < n; i++) {
    p->w->terms[at + i] = items[i];
  }
  out->name = name;
  out->at = at;
  out->count = (uint32_t)n;
  return BS_OK;
}

/* The origin bit a statement's own position stands for. The authorizer sits
 * outside the chain and has a bit reserved for it rather than a position, so
 * its index is never shifted. */
static bs_origin bs_p_self(const bs_parser *p) {
  return (p->block >= (size_t)BS_MAX_BLOCKS) ? BS_ORIGIN_AUTHORIZER
                                             : BS_ORIGIN_ONE(p->block);
}

/* One scope annotation: `authority`, `previous`, or a public key. */
static bs_status bs_p_scope(bs_parser *p, bs_origin *add) {
  size_t i;

  *add = BS_ORIGIN_NONE;

  if (BS_WORD(p, "authority")) {
    *add = BS_ORIGIN_ONE(0U);
    return bs_p_advance(p);
  }
  if (BS_WORD(p, "previous")) {
    /* Every block up to and including the one that said this.
     *
     * In the authorizer it names nothing at all. The specification is explicit
     * -- "`previous` is only available in blocks, and is ignored when used in
     * the authorizer" -- and reading it as "every block there is" instead, on
     * the reasoning that the authorizer sits at the end of the chain, inverts
     * the annotation: one that should narrow the trusted set to nothing would
     * widen it to include every block an attacker appended. */
    if (p->block < (size_t)BS_MAX_BLOCKS) {
      for (i = 0; i <= p->block && i < (size_t)BS_MAX_BLOCKS; i++) {
        *add |= BS_ORIGIN_ONE(i);
      }
    }
    return bs_p_advance(p);
  }
  if (p->tok.kind == (uint8_t)BS_TK_KEY) {
    uint8_t key[BS_SECP384R1_PUBKEY_LEN];
    bs_span hex;
    bs_alg alg;
    size_t width;
    size_t prefix;
    if (bs_span_slice(p->tok.text, 0U, 8U, &hex) &&
        bs_span_eq(hex, bs_span_make("ed25519/", 8U))) {
      alg = BS_ALG_ED25519;
      width = BS_ED25519_PUBKEY_LEN;
      prefix = 8U;
    } else if (bs_span_slice(p->tok.text, 0U, 10U, &hex) &&
               bs_span_eq(hex, bs_span_make("secp256r1/", 10U))) {
      alg = BS_ALG_SECP256R1;
      width = BS_SECP256R1_PUBKEY_LEN;
      prefix = 10U;
    } else if (bs_span_slice(p->tok.text, 0U, 10U, &hex) &&
               bs_span_eq(hex, bs_span_make("secp384r1/", 10U))) {
      alg = BS_ALG_SECP384R1;
      width = BS_SECP384R1_PUBKEY_LEN;
      prefix = 10U;
    } else {
      return BS_ERR_UNSUPPORTED;
    }
    if (bs_algorithm_status(alg, BS_KNOWN_ALGORITHMS) != BS_OK) {
      return BS_ERR_UNSUPPORTED;
    }
    if (!bs_span_slice(p->tok.text, prefix, p->tok.text.n - prefix, &hex) ||
        hex.n != 2U * width || !bs_p_unhex(hex, key, sizeof key)) {
      return BS_ERR_MALFORMED;
    }
    /* A key names every block carrying an external signature by it. Naming
     * one nobody signed with trusts nothing, which is the honest reading
     * rather than an error. */
    if (p->token != NULL) {
      for (i = 0; i < p->token->block_count; i++) {
        if (p->token->blocks[i].has_external &&
            p->token->blocks[i].external_key.alg == alg &&
            bs_span_eq(p->token->blocks[i].external_key.key,
                       bs_span_make(key, width))) {
          *add |= BS_ORIGIN_ONE(i);
        }
      }
    }
    return bs_p_advance(p);
  }
  return BS_ERR_MALFORMED;
}

/* An optional `trusting` clause. Without one, a statement trusts what its
 * position in the chain implies and nothing more. */
static bs_status bs_p_trusting(bs_parser *p, bs_origin *trust) {
  bs_status st;

  *trust = p->default_trust;
  if (!BS_WORD(p, "trusting")) {
    return BS_OK;
  }
  st = bs_p_advance(p);
  if (st != BS_OK) {
    return st;
  }
  /* An annotation replaces the default rather than adding to it, and the
   * authority is part of the default. Only the current block and the
   * authorizer are always trusted -- so `trusting ed25519/...` does *not*
   * keep seeing the authority, which is the difference between denying a
   * policy and granting it. */
  *trust = BS_ORIGIN_AUTHORIZER | bs_p_self(p);
  for (;;) {
    bs_origin add = BS_ORIGIN_NONE;
    st = bs_p_scope(p, &add);
    if (st != BS_OK) {
      return st;
    }
    *trust |= add;
    if (!bs_p_is_punct(p, (uint8_t)BS_P_COMMA)) {
      return BS_OK;
    }
    st = bs_p_advance(p);
    if (st != BS_OK) {
      return st;
    }
  }
}

/* Does an identifier here open a predicate rather than a term? Only a name
 * immediately followed by `(` does, which is one token further than the
 * lexer holds -- so the position is saved and put back. */
static bs_status bs_p_starts_predicate(bs_parser *p, int *yes) {
  bs_lexer save_lex;
  bs_token_t save_tok;
  bs_status st;

  *yes = 0;
  if (p->tok.kind != (uint8_t)BS_TK_IDENT) {
    return BS_OK;
  }
  if (BS_WORD(p, "true") || BS_WORD(p, "false") || BS_WORD(p, "null")) {
    return BS_OK;
  }
  save_lex = p->lex;
  save_tok = p->tok;
  st = bs_p_advance(p);
  if (st != BS_OK) {
    return st;
  }
  *yes = bs_p_is_punct(p, (uint8_t)BS_P_LPAREN);
  p->lex = save_lex;
  p->tok = save_tok;
  return BS_OK;
}

/* A rule body: predicates and expressions, comma-separated, with an optional
 * trust annotation at the end. Used for rules, for a check's queries and for
 * a policy's. */
static bs_status bs_p_body(bs_parser *p, bs_rule *out) {
  bs_predicate preds[BS_MAX_BODY];
  bs_expr exprs[BS_MAX_BODY];
  size_t npred = 0;
  size_t nexpr = 0;
  uint32_t at;
  size_t i;
  bs_status st;

  for (;;) {
    int is_pred = 0;
    st = bs_p_starts_predicate(p, &is_pred);
    if (st != BS_OK) {
      return st;
    }
    if (is_pred) {
      if (npred >= (size_t)BS_MAX_BODY) {
        return BS_ERR_LIMIT;
      }
      st = bs_p_predicate(p, &preds[npred]);
      if (st != BS_OK) {
        return st;
      }
      npred++;
    } else {
      if (nexpr >= (size_t)BS_MAX_BODY) {
        return BS_ERR_LIMIT;
      }
      st = bs_p_expression(p, p->scratch, p->scratch_cap, &exprs[nexpr]);
      if (st != BS_OK) {
        return st;
      }
      nexpr++;
    }
    if (!bs_p_is_punct(p, (uint8_t)BS_P_COMMA)) {
      break;
    }
    st = bs_p_advance(p);
    if (st != BS_OK) {
      return st;
    }
  }

  st = bs_p_trusting(p, &out->trust);
  if (st != BS_OK) {
    return st;
  }
  st = bs_pool_reserve_preds(p->w, npred, &at);
  if (st != BS_OK) {
    return st;
  }
  for (i = 0; i < npred; i++) {
    p->w->preds[at + i] = preds[i];
  }
  out->body_at = at;
  out->body_count = (uint32_t)npred;

  st = bs_pool_reserve_exprs(p->w, nexpr, &at);
  if (st != BS_OK) {
    return st;
  }
  for (i = 0; i < nexpr; i++) {
    p->w->exprs[at + i] = exprs[i];
  }
  out->expr_at = at;
  out->expr_count = (uint32_t)nexpr;
  out->block = (uint32_t)p->block;
  return BS_OK;
}

/* One or more queries joined by `or`, appended to the rule pool as one run.
 * A query is a rule with no head: it is asked, never fired. */
static bs_status bs_p_queries(bs_parser *p, uint32_t *at, uint32_t *count) {
  size_t n = 0;

  *at = (uint32_t)p->w->rule_count;
  for (;;) {
    bs_rule r;
    uint32_t slot;
    bs_status st;

    memset(&r, 0, sizeof r);
    r.is_query = 1;
    r.head.name = 0;
    r.head.at = 0;
    r.head.count = 0;
    st = bs_p_body(p, &r);
    if (st != BS_OK) {
      return st;
    }
    if (p->w->rule_count >= p->w->rule_cap) {
      bs_pool_full(p->w, BS_RESOURCE_RULES, p->w->rule_cap, p->w->rule_count,
                   1U);
      return BS_ERR_NOMEM;
    }
    slot = (uint32_t)p->w->rule_count;
    p->w->rules[slot] = r;
    p->w->rule_count++;
    n++;

    if (!BS_WORD(p, "or")) {
      break;
    }
    st = bs_p_advance(p);
    if (st != BS_OK) {
      return st;
    }
  }
  *count = (uint32_t)n;
  return BS_OK;
}

/* The source a statement occupies, without the whitespace that followed it.
 * The check printer works from an encoding; the authorizer has none, so a
 * failing check is reported in the words its author wrote. */
static int bs_p_since(const bs_parser *p, size_t start, bs_span *out) {
  size_t end = p->tok.at;

  while (end > start) {
    uint8_t c = 0;
    if (!bs_span_at(p->lex.src, end - 1U, &c) || !bs_is_space(c)) {
      break;
    }
    end--;
  }
  return end >= start && bs_span_slice(p->lex.src, start, end - start, out);
}

static bs_status bs_p_statement(bs_parser *p) {
  size_t start = p->tok.at;
  bs_status st;

  /* check if ... / check all ... / reject if ... */
  if (BS_WORD(p, "check") || BS_WORD(p, "reject")) {
    uint8_t kind = (uint8_t)BS_CHECK_KIND_ONE;
    int is_reject = BS_WORD(p, "reject");

    st = bs_p_advance(p);
    if (st != BS_OK) {
      return st;
    }
    if (is_reject) {
      if (!BS_WORD(p, "if")) {
        return BS_ERR_MALFORMED;
      }
      kind = (uint8_t)BS_CHECK_KIND_REJECT;
    } else if (BS_WORD(p, "if")) {
      kind = (uint8_t)BS_CHECK_KIND_ONE;
    } else if (BS_WORD(p, "all")) {
      kind = (uint8_t)BS_CHECK_KIND_ALL;
    } else {
      return BS_ERR_MALFORMED;
    }
    st = bs_p_advance(p);
    if (st != BS_OK) {
      return st;
    }
    {
      bs_check c;
      st = bs_p_queries(p, &c.query_at, &c.query_count);
      if (st != BS_OK) {
        return st;
      }
      c.kind = kind;
      c.block = (uint32_t)p->block;
      if (!bs_p_since(p, start, &c.src)) {
        return BS_ERR_MALFORMED;
      }
      c.from_text = 1;
      if (p->w->check_count >= p->w->check_cap) {
        bs_pool_full(p->w, BS_RESOURCE_CHECKS, p->w->check_cap,
                     p->w->check_count, 1U);
        return BS_ERR_NOMEM;
      }
      p->w->checks[p->w->check_count] = c;
      p->w->check_count++;
    }
    return BS_OK;
  }

  /* allow if ... / deny if ... */
  if (BS_WORD(p, "allow") || BS_WORD(p, "deny")) {
    uint8_t kind = BS_WORD(p, "allow") ? (uint8_t)BS_POLICY_ALLOW
                                       : (uint8_t)BS_POLICY_DENY;
    bs_policy pol;

    st = bs_p_advance(p);
    if (st != BS_OK) {
      return st;
    }
    if (!BS_WORD(p, "if")) {
      return BS_ERR_MALFORMED;
    }
    st = bs_p_advance(p);
    if (st != BS_OK) {
      return st;
    }
    st = bs_p_queries(p, &pol.query_at, &pol.query_count);
    if (st != BS_OK) {
      return st;
    }
    pol.kind = kind;
    if (p->w->policy_count >= p->w->policy_cap) {
      bs_pool_full(p->w, BS_RESOURCE_POLICIES, p->w->policy_cap,
                   p->w->policy_count, 1U);
      return BS_ERR_NOMEM;
    }
    p->w->policies[p->w->policy_count] = pol;
    p->w->policy_count++;
    return BS_OK;
  }

  /* Otherwise a head: a fact on its own, or a rule if an arrow follows. */
  {
    bs_predicate head;
    st = bs_p_predicate(p, &head);
    if (st != BS_OK) {
      return st;
    }
    if (bs_p_is_punct(p, (uint8_t)BS_P_LEFTARROW)) {
      bs_rule r;
      st = bs_p_advance(p);
      if (st != BS_OK) {
        return st;
      }
      memset(&r, 0, sizeof r);
      r.head = head;
      r.is_query = 0;
      st = bs_p_body(p, &r);
      if (st != BS_OK) {
        return st;
      }
      if (p->w->rule_count >= p->w->rule_cap) {
        bs_pool_full(p->w, BS_RESOURCE_RULES, p->w->rule_cap, p->w->rule_count,
                     1U);
        return BS_ERR_NOMEM;
      }
      p->w->rules[p->w->rule_count] = r;
      st = bs_rule_bound(p->w, &p->w->rules[p->w->rule_count]);
      if (st != BS_OK) {
        return st;
      }
      p->w->rule_count++;
      return BS_OK;
    }
    {
      bs_fact f;
      uint32_t i;
      /* A fact states something outright, so nothing in it may be a
       * variable: there would be nothing to bind it to. */
      for (i = 0; i < head.count; i++) {
        if (p->w->terms[head.at + i].kind == (uint8_t)BS_T_VARIABLE) {
          return BS_ERR_MALFORMED;
        }
      }
      f.pred = head;
      f.origin = bs_p_self(p);
      if (p->w->fact_count >= p->w->fact_cap) {
        bs_pool_full(p->w, BS_RESOURCE_FACTS, p->w->fact_cap, p->w->fact_count,
                     1U);
        return BS_ERR_NOMEM;
      }
      p->w->facts[p->w->fact_count] = f;
      p->w->fact_count++;
      return BS_OK;
    }
  }
}

/* Parse a whole source into the world.
 *
 * `block` is the block these statements belong to, or BS_MAX_BLOCKS for the
 * authorizer, which sits outside the chain and trusts only the authority and
 * itself. */
BS_API bs_status bs_world_parse(bs_world *w, bs_symtab *syms, bs_arena *a,
                                bs_span source, size_t block,
                                const bs_token *token, const bs_tables *tab) {
  bs_parser p;
  bs_status st;

  if (w == NULL || syms == NULL || a == NULL || source.p == NULL) {
    return BS_ERR_ARGUMENT;
  }
  if (block > (size_t)BS_MAX_BLOCKS) {
    return BS_ERR_ARGUMENT;
  }

  memset(&p, 0, sizeof p);
  p.w = w;
  p.syms = syms;
  p.arena = a;
  p.token = token;
  p.tables = tab;
  p.block = block;
  p.default_trust = BS_ORIGIN_AUTHORIZER | BS_ORIGIN_ONE(0U) | bs_p_self(&p);
  p.scratch_cap = (size_t)BS_PARSE_SCRATCH;
  p.scratch =
      (bs_op *)bs_arena_array(a, p.scratch_cap, sizeof(bs_op), BS_ALIGN_MAX);
  p.tscratch = (bs_term *)bs_arena_array(a, p.scratch_cap, sizeof(bs_term),
                                         BS_ALIGN_MAX);
  p.pscratch = (bs_term *)bs_arena_array(a, p.scratch_cap, sizeof(bs_term),
                                         BS_ALIGN_MAX);
  if (p.scratch == NULL || p.tscratch == NULL || p.pscratch == NULL) {
    return BS_ERR_NOMEM;
  }

  p.lex.src = source;
  p.lex.pos = 0;
  st = bs_p_advance(&p);
  if (st != BS_OK) {
    return st;
  }

  /* A block may open with a trust annotation that applies to everything in
   * it: `<block> ::= (<origin_clause> ";" <sp>?)? ...`. A statement of its own
   * still overrides it. The authorizer has no such clause -- it is not a
   * block -- so one there is a syntax error rather than a wider default. */
  if (BS_WORD(&p, "trusting")) {
    /* `trusting` opens the clause only when it is not a predicate name. The
     * language has no reserved words -- `trusting(1);` is a perfectly good
     * fact -- so what distinguishes them is the parenthesis, which is one
     * token further than the lexer holds. */
    int is_predicate = 0;
    st = bs_p_starts_predicate(&p, &is_predicate);
    if (st != BS_OK) {
      return st;
    }
    if (!is_predicate) {
      if (block >= (size_t)BS_MAX_BLOCKS) {
        return BS_ERR_MALFORMED; /* the authorizer is not a block */
      }
      st = bs_p_trusting(&p, &p.default_trust);
      if (st != BS_OK) {
        return st;
      }
      st = bs_p_expect(&p, (uint8_t)BS_P_SEMI);
      if (st != BS_OK) {
        return st;
      }
    }
  }

  while (p.tok.kind != (uint8_t)BS_TK_EOF) {
    st = bs_p_statement(&p);
    if (st != BS_OK) {
      return st;
    }
    /* A semicolon ends a statement. The last one may leave it out. */
    if (bs_p_is_punct(&p, (uint8_t)BS_P_SEMI)) {
      st = bs_p_advance(&p);
      if (st != BS_OK) {
        return st;
      }
      continue;
    }
    if (p.tok.kind != (uint8_t)BS_TK_EOF) {
      return BS_ERR_MALFORMED;
    }
  }
  return BS_OK;
}

/* ===========================================================================
 * 145_authorize.inc
 * ======================================================================== */

/* ---------------------------------------------------------------------------
 * Authorization
 *
 * Everything above produces facts; this decides what they mean. Run the world
 * to a fixpoint, ask every check whether it holds, then walk the policies in
 * order until one matches.
 *
 * The part worth stating plainly is that a policy and a check answer
 * different questions. A policy says what the application will allow; a check
 * says what the token's own blocks insisted on. An implementation that
 * consults only the policy authorizes a token whose every check failed --
 * which is to say it ignores attenuation entirely, silently, while appearing
 * to work. So both are evaluated, always, and both are reported.
 * ------------------------------------------------------------------------ */

/* Does this query have at least one answer that satisfies its expressions? */
static bs_status bs_query_any(bs_world *w, bs_symtab *syms, bs_arena *a,
                              const bs_rule *r, bs_solver *sv, int *yes) {
  bs_status st = bs_solver_init(sv, w, r);

  *yes = 0;
  if (st != BS_OK) {
    return st;
  }
  for (;;) {
    int found = 0;
    int keep = 0;

    st = bs_solver_next(w, r, sv, &found);
    if (st != BS_OK) {
      return st;
    }
    if (!found) {
      return BS_OK;
    }
    st = bs_solver_expressions(w, syms, a, r, sv, &keep);
    if (st != BS_OK) {
      return st;
    }
    if (keep) {
      *yes = 1;
      return BS_OK;
    }
  }
}

/* Do *all* of this query's answers satisfy its expressions?
 *
 * And is there at least one. The specification's wording -- "all the sets of
 * facts that match the body also succeed the expression" -- reads as
 * vacuously true when the body matches nothing, but test025's "no matches"
 * case expects a failure, so an empty body is a failure here. The samples
 * settle what the prose leaves open. */
static bs_status bs_query_all(bs_world *w, bs_symtab *syms, bs_arena *a,
                              const bs_rule *r, bs_solver *sv, int *yes) {
  bs_status st = bs_solver_init(sv, w, r);
  int any = 0;

  *yes = 0;
  if (st != BS_OK) {
    return st;
  }
  for (;;) {
    int found = 0;
    int keep = 0;

    st = bs_solver_next(w, r, sv, &found);
    if (st != BS_OK) {
      return st;
    }
    if (!found) {
      *yes = any;
      return BS_OK;
    }
    any = 1;
    st = bs_solver_expressions(w, syms, a, r, sv, &keep);
    if (st != BS_OK) {
      return st;
    }
    if (!keep) {
      *yes = 0;
      return BS_OK;
    }
  }
}

/* Does a check hold?
 *
 * A check carries several queries joined by `or` and succeeds if any of them
 * succeeds -- except `reject if`, which fails if any of them matches. What
 * "succeeds" means for one query is the check's kind. */
static bs_status bs_check_holds(bs_world *w, bs_symtab *syms, bs_arena *a,
                                const bs_check *c, bs_solver *sv, int *holds) {
  uint32_t i;

  *holds = (c->kind == (uint8_t)BS_CHECK_KIND_REJECT) ? 1 : 0;

  for (i = 0; i < c->query_count; i++) {
    const bs_rule *r = &w->rules[c->query_at + i];
    int yes = 0;
    bs_status st;

    if (c->kind == (uint8_t)BS_CHECK_KIND_ALL) {
      st = bs_query_all(w, syms, a, r, sv, &yes);
    } else {
      st = bs_query_any(w, syms, a, r, sv, &yes);
    }
    if (st != BS_OK) {
      return st;
    }
    if (c->kind == (uint8_t)BS_CHECK_KIND_REJECT) {
      if (yes) {
        *holds = 0; /* something matched, and matching is the rejection */
        return BS_OK;
      }
      continue;
    }
    if (yes) {
      *holds = 1;
      return BS_OK;
    }
  }
  return BS_OK;
}

/* Does a policy's condition match? Its queries are joined by `or` too. */
static bs_status bs_policy_matches(bs_world *w, bs_symtab *syms, bs_arena *a,
                                   const bs_policy *pol, bs_solver *sv,
                                   int *yes) {
  uint32_t i;

  *yes = 0;
  for (i = 0; i < pol->query_count; i++) {
    bs_status st =
        bs_query_any(w, syms, a, &w->rules[pol->query_at + i], sv, yes);
    if (st != BS_OK) {
      return st;
    }
    if (*yes) {
      return BS_OK;
    }
  }
  return BS_OK;
}

BS_API bs_status bs_authorize(bs_world *w, bs_symtab *syms, bs_arena *a,
                              size_t max_iterations, bs_verdict *out) {
  bs_failed_check *failed;
  bs_solver *sv;
  size_t nfailed = 0;
  size_t i;
  bs_status st;

  if (w == NULL || syms == NULL || a == NULL || out == NULL) {
    return BS_ERR_ARGUMENT;
  }

  memset(out, 0, sizeof *out);
  out->kind = (uint8_t)BS_VERDICT_NO_POLICY;

  /* One solver for the whole decision: the fixpoint finishes before any
   * check is asked, so nothing here is ever using two at once. */
  sv = bs_solver_new(a);
  if (sv == NULL) {
    return BS_ERR_NOMEM;
  }
  st = bs_world_check_sets(w);
  if (st != BS_OK) {
    return st;
  }
  st = bs_world_run_with(w, syms, a, max_iterations, sv);
  if (st != BS_OK) {
    return st;
  }

  failed = (bs_failed_check *)bs_arena_array(
      a, (w->check_count == 0U) ? 1U : w->check_count, sizeof(bs_failed_check),
      BS_ALIGN_MAX);
  if (failed == NULL) {
    return BS_ERR_NOMEM;
  }

  /* Every check is evaluated, not just up to the first failure: an
   * application that logs why a token was refused wants all the reasons, and
   * stopping early would make the report depend on evaluation order. */
  {
    uint32_t per_block = 0;
    uint32_t block = 0xFFFFFFFFU;

    for (i = 0; i < w->check_count; i++) {
      int holds = 0;

      if (w->checks[i].block != block) {
        block = w->checks[i].block;
        per_block = 0;
      }
      st = bs_check_holds(w, syms, a, &w->checks[i], sv, &holds);
      if (st != BS_OK) {
        return st;
      }
      if (!holds) {
        failed[nfailed].block = w->checks[i].block;
        failed[nfailed].index = per_block;
        failed[nfailed].src = w->checks[i].src;
        failed[nfailed].from_text = w->checks[i].from_text;
        nfailed++;
      }
      per_block++;
    }
  }

  for (i = 0; i < w->policy_count; i++) {
    int matched = 0;
    st = bs_policy_matches(w, syms, a, &w->policies[i], sv, &matched);
    if (st != BS_OK) {
      return st;
    }
    if (!matched) {
      continue;
    }
    out->policy = (uint32_t)i;
    out->has_policy = 1;
    /* A deny that matches denies; an allow that matches only allows if
     * nothing the token itself demanded went unmet. */
    out->kind = (w->policies[i].kind == (uint8_t)BS_POLICY_DENY || nfailed > 0U)
                    ? (uint8_t)BS_VERDICT_DENY
                    : (uint8_t)BS_VERDICT_ALLOW;
    break;
  }

  out->failed_count = nfailed;
  out->failed = failed;
  return BS_OK;
}

BS_API bs_status bs_failed_check_print(bs_writer *wr, bs_arena *a,
                                       const bs_tables *tab,
                                       const bs_failed_check *f) {
  if (wr == NULL || f == NULL) {
    return BS_ERR_ARGUMENT;
  }
  if (f->from_text) {
    bs_put_span(wr, f->src);
    return bs_writer_overflow(wr) ? BS_ERR_NOMEM : BS_OK;
  }
  return bs_check_print(wr, a, tab, f->src);
}

/* ===========================================================================
 * 150_request.inc
 * ======================================================================== */

BS_API int bs_decision_allows(bs_decision decision) {
  return decision.status == BS_OK && decision.kind == BS_DECISION_ALLOW;
}

BS_API size_t bs_pressure_shortfall(bs_pressure pressure) {
  if (pressure.resource == BS_RESOURCE_NONE ||
      pressure.required <= pressure.capacity) {
    return 0U;
  }
  return pressure.required - pressure.capacity;
}

BS_API const char *bs_strstage(bs_stage value) {
  switch (value) {
  case BS_STAGE_INPUT:
    return "input";
  case BS_STAGE_PARSE:
    return "parse";
  case BS_STAGE_VERIFY:
    return "verify";
  case BS_STAGE_REVOCATION:
    return "revocation";
  case BS_STAGE_TABLES:
    return "tables";
  case BS_STAGE_POOLS:
    return "pools";
  case BS_STAGE_FACTS:
    return "facts";
  case BS_STAGE_LOGIC:
    return "logic";
  case BS_STAGE_CONTEXT:
    return "context";
  case BS_STAGE_POLICY:
    return "policy";
  case BS_STAGE_EVALUATE:
    return "evaluate";
  case BS_STAGE_COMPLETE:
    return "complete";
  }
  return "unknown";
}

BS_API const char *bs_strresource(bs_resource value) {
  switch (value) {
  case BS_RESOURCE_NONE:
    return "none";
  case BS_RESOURCE_ARENA:
    return "arena";
  case BS_RESOURCE_TERMS:
    return "terms";
  case BS_RESOURCE_OPS:
    return "ops";
  case BS_RESOURCE_EXPRS:
    return "exprs";
  case BS_RESOURCE_PREDS:
    return "preds";
  case BS_RESOURCE_PARAMS:
    return "params";
  case BS_RESOURCE_FACTS:
    return "facts";
  case BS_RESOURCE_RULES:
    return "rules";
  case BS_RESOURCE_CHECKS:
    return "checks";
  case BS_RESOURCE_POLICIES:
    return "policies";
  case BS_RESOURCE_SYMBOLS:
    return "symbols";
  }
  return "unknown";
}

/* One request owns its entire arena. No view escapes this call. */
BS_API bs_request bs_request_default(void) {
  bs_request r = {0};
  r.limits = bs_limits_default();
  r.algorithms = BS_ALLOW_ED25519;
  r.external_algorithms = BS_KNOWN_ALGORITHMS;
  r.max_blocks = BS_MAX_BLOCKS;
  r.max_token_bytes = SIZE_MAX;
  return r;
}

static bs_status bs_request_externs(const bs_request *r, bs_world *w,
                                    bs_symtab *syms, bs_arena *a) {
  bs_extern *entries;
  size_t i;
  if (r->function_count == 0U) {
    return BS_OK;
  }
  entries = (bs_extern *)bs_arena_array(a, r->function_count, sizeof(bs_extern),
                                        BS_ALIGN_MAX);
  if (entries == NULL) {
    return BS_ERR_NOMEM;
  }
  for (i = 0; i < r->function_count; i++) {
    const bs_function *fn = &r->functions[i];
    bs_status st;
    if (fn->name.p == NULL || fn->name.n == 0U || fn->fn == NULL) {
      return BS_ERR_ARGUMENT;
    }
    st = bs_symtab_intern(syms, fn->name, &entries[i].name);
    if (st != BS_OK) {
      return st;
    }
    entries[i].fn = fn->fn;
    entries[i].ctx = fn->ctx;
  }
  return bs_world_set_externs(w, entries, r->function_count);
}

static int bs_record_size(size_t n) {
#ifdef BISCUIT_WITH_P384
  return n >= 8U && n <= BS_EC_MAX_DER;
#else
  return n == BS_ED25519_SIG_LEN;
#endif
}

static bs_status bs_request_chain(const bs_request *r, bs_arena *a,
                                  bs_token *token, bs_diagnostics *info) {
  bs_status st;
  if (r == NULL || r->token.p == NULL || r->root.key.p == NULL) {
    return BS_ERR_ARGUMENT;
  }
  if (((r->algorithms | r->external_algorithms) & ~BS_KNOWN_ALGORITHMS) != 0U) {
    return BS_ERR_ARGUMENT;
  }
  if (r->token.n > r->max_token_bytes || r->max_blocks == 0U) {
    return BS_ERR_LIMIT;
  }
  st = bs_algorithm_status(r->root.alg, r->algorithms);
  if (st != BS_OK) {
    return st;
  }
  if (r->root.key.n != (r->root.alg == BS_ALG_ED25519
                            ? BS_ED25519_PUBKEY_LEN
                            : bs_secret_width(r->root.alg) + 1U)) {
    return BS_ERR_ARGUMENT;
  }
  info->stage = BS_STAGE_PARSE;
  st = bs_parse_limited(a, r->token, token, r->algorithms,
                        r->external_algorithms, r->max_blocks, r->root.alg);
  if (st != BS_OK) {
    return st;
  }
  info->stage = BS_STAGE_VERIFY;
  return bs_verify_chain(token, r->root);
}

BS_API bs_status bs_verified_revocation_id(const bs_request *r, size_t block,
                                           void *storage, size_t capacity,
                                           bs_revocation_id *out) {
  bs_arena arena;
  bs_diagnostics info = {0};
  bs_token token;
  bs_span id;
  bs_status st;
  if (out == NULL) {
    return BS_ERR_ARGUMENT;
  }
  memset(out, 0, sizeof *out);
  st = bs_arena_init(&arena, storage, capacity);
  if (st != BS_OK) {
    return st;
  }
  st = bs_request_chain(r, &arena, &token, &info);
  if (st != BS_OK) {
    return st;
  }
  if (block >= token.block_count) {
    return BS_ERR_ARGUMENT;
  }
  id = bs_token_revocation_id(&token, block);
  if (!id.p || !bs_record_size(id.n) || id.n > sizeof out->bytes) {
    return BS_ERR_MALFORMED;
  }
  memcpy(out->bytes, id.p, id.n);
  out->length = id.n;
  return BS_OK;
}

static bs_status bs_context_value(bs_symtab *syms, const bs_value *value,
                                  bs_term *out) {
  out->kind = value->kind;
  switch (value->kind) {
  case BS_T_STRING:
  case BS_T_BYTES:
    if (value->as.data.n != 0U && !value->as.data.p) {
      return BS_ERR_ARGUMENT;
    }
    if (value->kind == BS_T_STRING) {
      return bs_symtab_intern(syms, value->as.data, &out->as.sym);
    }
    out->as.bytes = value->as.data;
    break;
  case BS_T_BOOL:
    if (value->as.boolean != 0 && value->as.boolean != 1) {
      return BS_ERR_ARGUMENT;
    }
    out->as.boolean = value->as.boolean;
    break;
  case BS_T_INTEGER:
    out->as.integer = value->as.integer;
    break;
  case BS_T_DATE:
    out->as.date = value->as.date;
    break;
  case BS_T_NULL:
    break;
  default:
    return BS_ERR_ARGUMENT;
  }
  return BS_OK;
}

static bs_status bs_request_context(const bs_request *r, bs_world *w,
                                    bs_symtab *syms) {
  size_t i;
  for (i = 0; i < r->context_count; i++) {
    const bs_context_fact *c = &r->context[i];
    bs_fact fact = {0};
    size_t j;
    bs_status st;
    if (!c->name.p || !c->name.n || (c->count && !c->values)) {
      return BS_ERR_ARGUMENT;
    }
    if (w->fact_count >= w->fact_cap) {
      bs_pool_full(w, BS_RESOURCE_FACTS, w->fact_cap, w->fact_count, 1U);
      return BS_ERR_NOMEM;
    }
    st = bs_symtab_intern(syms, c->name, &fact.pred.name);
    if (st != BS_OK) {
      return st;
    }
    st = bs_pool_reserve_terms(w, c->count, &fact.pred.at);
    if (st != BS_OK) {
      return st;
    }
    fact.pred.count = (uint32_t)c->count;
    for (j = 0; j < c->count; ++j) {
      st = bs_context_value(syms, &c->values[j], &w->terms[fact.pred.at + j]);
      if (st != BS_OK) {
        return st;
      }
    }
    fact.origin = BS_ORIGIN_AUTHORIZER;
    w->facts[w->fact_count++] = fact;
  }
  return BS_OK;
}

static bs_status bs_request_evaluate(const bs_request *r, bs_arena *a,
                                     bs_decision *out, bs_diagnostics *info) {
  bs_token token;
  bs_tables tables;
  bs_tables *per_block;
  bs_symtab syms;
  bs_world world = {0};
  bs_verdict v;
  size_t i;
  bs_status st;
  if (r == NULL || r->authorizer.p == NULL ||
      (r->revoked_count > 0U && r->revoked == NULL) ||
      (r->context_count > 0U && r->context == NULL) ||
      (r->function_count > 0U && r->functions == NULL)) {
    return BS_ERR_ARGUMENT;
  }
  st = bs_request_chain(r, a, &token, info);
  if (st != BS_OK) {
    return st;
  }
  info->stage = BS_STAGE_REVOCATION;
  for (i = 0; i < r->revoked_count; i++) {
    if (r->revoked[i].p == NULL || !bs_record_size(r->revoked[i].n)) {
      return BS_ERR_ARGUMENT;
    }
  }
  for (i = 0; r->revoked_count > 0U && i < token.block_count; i++) {
    bs_span id = bs_token_revocation_id(&token, i);
    size_t entry;
    for (entry = 0; entry < r->revoked_count; entry++) {
      if (bs_span_eq(r->revoked[entry], id)) {
        info->has_block = 1;
        info->block = i;
        out->kind = BS_DECISION_REVOKED;
        return BS_OK;
      }
    }
#ifdef BISCUIT_WITH_P384
    {
      bs_public_key signer = i == 0U ? r->root : token.blocks[i - 1U].next_key;
      if (signer.alg != BS_ALG_ED25519) {
        int match = 0;
        st = bs_ec_revoked(signer, id, r->revoked, r->revoked_count, &match);
        if (st != BS_OK) {
          return st;
        }
        if (match) {
          info->has_block = 1;
          info->block = i;
          out->kind = BS_DECISION_REVOKED;
          return BS_OK;
        }
      }
    }
#endif
  }

  info->stage = BS_STAGE_TABLES;
  st = bs_tables_build(a, &token, &tables);
  if (st != BS_OK) {
    return st;
  }
  per_block = (bs_tables *)bs_arena_array(a, token.block_count,
                                          sizeof(bs_tables), BS_ALIGN_MAX);
  if (per_block == NULL) {
    return BS_ERR_NOMEM;
  }
  for (i = 0; i < token.block_count; i++) {
    if (token.blocks[i].has_external) {
      st = bs_tables_build_block(a, token.blocks[i].block, &per_block[i]);
      if (st != BS_OK) {
        return st;
      }
    } else {
      per_block[i] = tables;
    }
  }
  info->stage = BS_STAGE_POOLS;
  st = bs_symtab_init(&syms, a, &tables.symbols, r->limits.max_syms);
  if (st == BS_OK) {
    st = bs_world_init(&world, a, &tables, token.block_count, &r->limits);
  }
  if (st == BS_OK) {
    st = bs_request_externs(r, &world, &syms, a);
  }
  for (i = 0; st == BS_OK && i < token.block_count; i++) {
    info->stage = BS_STAGE_FACTS;
    info->has_block = 1;
    info->block = i;
    st = bs_world_load_facts(&world, &syms, &per_block[i].symbols,
                             token.blocks[i].block, i);
  }
  for (i = 0; st == BS_OK && i < token.block_count; i++) {
    info->stage = BS_STAGE_LOGIC;
    info->has_block = 1;
    info->block = i;
    st = bs_world_load_logic(&world, &syms, &per_block[i].symbols, &token,
                             &per_block[i], token.blocks[i].block, i);
  }
  if (st == BS_OK && r->context_count) {
    info->stage = BS_STAGE_CONTEXT;
    info->has_block = 0;
    st = bs_request_context(r, &world, &syms);
  }
  if (st == BS_OK) {
    info->stage = BS_STAGE_POLICY;
    info->has_block = 0;
    st = bs_world_parse(&world, &syms, a, r->authorizer, BS_MAX_BLOCKS, &token,
                        &tables);
  }
  if (st == BS_OK) {
    info->stage = BS_STAGE_EVALUATE;
    info->has_block = 0;
    st = bs_authorize(&world, &syms, a, r->limits.max_iterations, &v);
  }
  if (st != BS_OK) {
    if (st == BS_ERR_NOMEM) {
      info->pressure = world.pressure;
      if (syms.exhausted && info->pressure.resource == BS_RESOURCE_NONE) {
        info->pressure.resource = BS_RESOURCE_SYMBOLS;
        info->pressure.capacity = syms.cap;
        info->pressure.required =
            syms.cap == SIZE_MAX ? SIZE_MAX : syms.cap + 1U;
      }
    }
    return st;
  }
  info->stage = BS_STAGE_COMPLETE;
  out->kind = BS_DECISION_DENY;
  if (v.kind == BS_VERDICT_ALLOW && v.has_policy && v.failed_count == 0U) {
    out->kind = BS_DECISION_ALLOW;
  } else if (v.kind == BS_VERDICT_NO_POLICY) {
    out->kind = BS_DECISION_NO_POLICY;
  }
  out->failed_count = v.failed_count;
  out->has_policy = v.has_policy;
  if (v.has_policy) {
    out->policy = v.policy;
  }
  return BS_OK;
}

BS_API bs_decision bs_verify_and_authorize_ex(const bs_request *r,
                                              void *storage, size_t capacity,
                                              bs_diagnostics *diagnostics) {
  bs_arena arena;
  bs_diagnostics info = {0};
  bs_decision result = {0};
  result.status = bs_arena_init(&arena, storage, capacity);
  if (result.status == BS_OK) {
    info.arena_capacity = arena.cap;
    result.status = bs_request_evaluate(r, &arena, &result, &info);
    result.arena_peak = bs_arena_peak(&arena);
    if (result.status == BS_ERR_NOMEM && arena.failed) {
      info.pressure.resource = BS_RESOURCE_ARENA;
      info.pressure.capacity = arena.cap;
      info.pressure.required = arena.failed_end;
    }
  }
  if (diagnostics != NULL) {
    *diagnostics = info;
  }
  return result;
}

BS_API bs_decision bs_verify_and_authorize(const bs_request *r, void *storage,
                                           size_t capacity) {
  return bs_verify_and_authorize_ex(r, storage, capacity, NULL);
}

/* ===========================================================================
 * 155_delegate.inc
 * ======================================================================== */

#ifdef BISCUIT_ATTENUATION
#ifndef UINTPTR_MAX
#error "BISCUIT_ATTENUATION requires uintptr_t for buffer overlap checks"
#endif

static int bs_intersects(bs_span x, bs_span y) {
  uintptr_t a = (uintptr_t)x.p, b = (uintptr_t)y.p;
  if (x.n == 0U || y.n == 0U)
    return 0;
  return a <= b ? b - a < x.n : a - b < y.n;
}

static int bs_delegation_blocked(bs_span sig, const bs_revocation_id *ids,
                                 size_t count) {
  size_t i;
  for (i = 0; i < count; i++) {
    if (bs_span_eq(sig, bs_span_make(ids[i].bytes, 64U)))
      return 1;
  }
  return 0;
}

/* Require the authority, first-party blocks and one canonical trailing
 * nextSecret. No part of the proof may enter the prefix copied to output. */
static bs_status bs_open_prefix(bs_span parent, const bs_token *t,
                                bs_span *out) {
  bs_cursor c = bs_cursor_make(parent);
  bs_pb_field field;
  uint8_t tag, len;
  size_t i;
  if (t->sealed || t->has_root_key_id)
    return BS_ERR_UNSUPPORTED;
  for (i = 0; i < t->block_count; i++) {
    if (t->blocks[i].has_external || !bs_pb_next(&c, &field) ||
        field.number !=
            (i == 0U ? BS_F_BISCUIT_AUTHORITY : BS_F_BISCUIT_BLOCKS) ||
        field.wire != BS_PB_BYTES)
      return BS_ERR_UNSUPPORTED;
  }
  if (bs_cursor_left(&c) != 36U || !bs_span_slice(parent, 0, c.off, out) ||
      !bs_pb_next(&c, &field) || field.number != BS_F_BISCUIT_PROOF ||
      field.wire != BS_PB_BYTES || !bs_cursor_done(&c) || t->proof.n != 32U ||
      field.bytes.n != 34U || !bs_span_at(field.bytes, 0, &tag) ||
      !bs_span_at(field.bytes, 1, &len) || tag != 10U || len != 32U)
    return BS_ERR_MALFORMED;
  return BS_OK;
}

static bs_status bs_make_child(const bs_token *chain, bs_span root,
                               const bs_revocation_id *revoked, size_t count,
                               bs_span fresh, bs_sign_fn sign, bs_writer *w,
                               bs_span prefix) {
  /* biscuit-auth 7: block version 3, query(27), operation(3), read(0).
   * SignedBlock is 126 bytes. The following Proof is 66 bytes. */
  static const uint8_t read_check[] = {24, 3,  50, 14, 10, 12, 10, 2,  8,
                                       27, 18, 6,  8,  3,  18, 2,  24, 0};
  uint8_t pub[32] = {0}, signature[64] = {0}, seal[64] = {0}, alg[4], ver[4];
  bs_span parts[BS_MAX_SIG_PARTS];
  bs_signed_block child = {0};
  size_t n = 0, i;
  bs_status st;
  for (i = 0; i < chain->block_count; i++) {
    if (bs_delegation_blocked(chain->blocks[i].signature, revoked, count))
      return BS_ERR_DISABLED;
  }
  st = bs_ed25519_public_from_secret(fresh, pub);
  if (st != BS_OK)
    return st;
  child.next_key.alg = BS_ALG_ED25519;
  child.next_key.key = bs_span_make(pub, sizeof pub);
  if (bs_span_eq(root, child.next_key.key))
    return BS_ERR_ARGUMENT;
  for (i = 0; i < chain->block_count; i++) {
    if (bs_span_eq(chain->blocks[i].next_key.key, child.next_key.key))
      return BS_ERR_ARGUMENT;
  }
  child.version = 1U;
  child.block = bs_span_make(read_check, sizeof read_check);
  st =
      bs_block_payload(&child, chain->blocks[chain->block_count - 1U].signature,
                       0, ver, alg, parts, &n);
  if (st != BS_OK)
    return st;
  if (sign(chain->proof, parts, n, signature) != BS_OK)
    return BS_ERR_PROVIDER;
  child.signature = bs_span_make(signature, sizeof signature);
  if (bs_delegation_blocked(child.signature, revoked, count))
    return BS_ERR_DISABLED;
  parts[0] = child.block;
  parts[1] = bs_span_make(alg, sizeof alg);
  parts[2] = child.next_key.key;
  parts[3] = child.signature;
  if (sign(fresh, parts, 4U, seal) != BS_OK)
    return BS_ERR_PROVIDER;
  bs_put_span(w, prefix);
  bs_put_span(w, bs_span_make("\x1a\x7e\x0a\x12", 4U));
  bs_put_span(w, child.block);
  bs_put_span(w, bs_span_make("\x12\x24\x08\x00\x12\x20", 6U));
  bs_put_span(w, child.next_key.key);
  bs_put_span(w, bs_span_make("\x1a\x40", 2U));
  bs_put_span(w, child.signature);
  bs_put_span(w, bs_span_make("\x28\x01\x22\x42\x12\x40", 6U));
  bs_put_span(w, bs_span_make(seal, sizeof seal));
  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

BS_API bs_delegation bs_seal_for_read(bs_span parent, bs_span root,
                                      const bs_revocation_id *revoked,
                                      size_t count, bs_span fresh,
                                      bs_sign_fn sign, void *storage,
                                      size_t capacity, void *out,
                                      size_t out_capacity) {
  bs_delegation result = {BS_ERR_ARGUMENT, 0U};
  bs_arena arena;
  bs_token token;
  bs_writer writer;
  bs_span prefix, inputs[4], buffer, output;
  bs_request req = bs_request_default();
  bs_diagnostics info = {0};
  size_t i, blocks;
  if (parent.p == NULL || root.p == NULL || root.n != 32U || fresh.p == NULL ||
      fresh.n != 32U || storage == NULL || out == NULL || sign == NULL ||
      (count != 0U && revoked == NULL))
    return result;
  if (count > 256U || parent.n > 8192U - 160U) {
    result.status = BS_ERR_LIMIT;
    return result;
  }
  if (out_capacity < parent.n + 160U) {
    result.status = BS_ERR_NOMEM;
    return result;
  }
  buffer = bs_span_make(storage, capacity);
  output = bs_span_make(out, out_capacity);
  if (bs_intersects(buffer, output))
    return result;
  inputs[0] = parent;
  inputs[1] = root;
  inputs[2] = fresh;
  inputs[3] = bs_span_make(revoked, count * sizeof *revoked);
  for (i = 0; i < 4U; i++) {
    if (bs_intersects(buffer, inputs[i]) || bs_intersects(output, inputs[i]))
      return result;
  }
  for (i = 0; i < count; i++)
    if (revoked[i].length != 64U)
      return result;
  result.status = bs_arena_init(&arena, storage, capacity);
  if (result.status != BS_OK)
    return result;
  req.root.alg = BS_ALG_ED25519;
  req.root.key = root;
  req.token = parent;
  req.external_algorithms = 0U;
  req.max_blocks = BS_MAX_BLOCKS < 8U ? BS_MAX_BLOCKS : 8U;
  result.status = bs_request_chain(&req, &arena, &token, &info);
  if (result.status != BS_OK)
    return result;
  blocks = token.block_count;
  if (blocks >= req.max_blocks) {
    result.status = BS_ERR_LIMIT;
    return result;
  }
  result.status = bs_open_prefix(parent, &token, &prefix);
  if (result.status != BS_OK)
    return result;
  result.status = bs_writer_init(&writer, out, out_capacity);
  if (result.status != BS_OK)
    return result;
  result.status =
      bs_make_child(&token, root, revoked, count, fresh, sign, &writer, prefix);
  if (result.status == BS_OK) {
    bs_arena_reset(&arena);
    req.token = bs_span_make(out, bs_writer_len(&writer));
    result.status = bs_request_chain(&req, &arena, &token, &info);
    if (result.status == BS_OK &&
        (!token.sealed || token.block_count != blocks + 1U ||
         req.token.n != parent.n + 160U))
      result.status = BS_ERR_MALFORMED;
  }
  if (result.status == BS_OK)
    result.length = bs_writer_len(&writer);
  else if (bs_writer_len(&writer) > 0U)
    memset(out, 0, bs_writer_len(&writer));
  return result;
}
#endif

/* ===========================================================================
 * 99_epilogue.inc
 * ======================================================================== */

#endif /* BISCUIT_IMPLEMENTATION */

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* BISCUIT_H_INCLUDED */
