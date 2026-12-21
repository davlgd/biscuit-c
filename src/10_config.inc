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
