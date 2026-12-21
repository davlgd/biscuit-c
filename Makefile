# biscuit.h -- build, test and analysis driver.
#
# Every target here is also a CI job. If it is not in this file, it does not
# run anywhere, and if it fails locally it fails in CI. There is no second
# source of truth.

.POSIX:
.SUFFIXES:

# ---------------------------------------------------------------------------
# Toolchain
# ---------------------------------------------------------------------------
# Prefer a real LLVM over Apple clang: we need clang-tidy, scan-build,
# libFuzzer and llvm-cov, none of which ship with the Apple toolchain.
BREW_LLVM  := $(shell brew --prefix llvm 2>/dev/null)
ifneq ($(wildcard $(BREW_LLVM)/bin/clang),)
  LLVM_BIN := $(BREW_LLVM)/bin/
else
  LLVM_BIN :=
endif

# clang-format output differs between major versions, so the version is pinned
# rather than "whatever the machine has": otherwise the formatting gate passes
# locally and fails in CI, which teaches everyone to ignore it.
CLANG_FORMAT_VERSION := 23.1.0
ifeq ($(shell command -v uvx >/dev/null 2>&1 && echo yes),yes)
  CLANG_FORMAT ?= uvx clang-format@$(CLANG_FORMAT_VERSION)
else
  CLANG_FORMAT ?= clang-format
endif

CC        ?= cc
CLANG     := $(LLVM_BIN)clang
CLANG_TIDY:= $(LLVM_BIN)clang-tidy
SCAN_BUILD:= $(LLVM_BIN)scan-build
LLVM_COV  := $(LLVM_BIN)llvm-cov
LLVM_PROF := $(LLVM_BIN)llvm-profdata
PYTHON    ?= python3

UNAME_S   := $(shell uname -s)

# ---------------------------------------------------------------------------
# Flags
# ---------------------------------------------------------------------------
# Rationale for the non-obvious ones:
#   -fwrapv            signed overflow becomes defined wrapping instead of UB,
#                      so the compiler cannot "optimise away" our own checks.
#                      Datalog arithmetic still uses __builtin_*_overflow to
#                      *detect* overflow, as the spec requires the expression
#                      to fail rather than wrap. See docs/SAFETY.md.
#   -fno-strict-aliasing  we decode wire formats; type-punning must be sane.
#   -Wconversion       catches the silent narrowing that turns a length check
#                      into a no-op. Noisy, and worth every line of it.
CSTD    := -std=c99
WARN    := -Wall -Wextra -Werror -pedantic \
           -Wshadow -Wconversion -Wsign-conversion -Wwrite-strings \
           -Wcast-qual -Wcast-align -Wvla -Wpointer-arith -Wundef \
           -Wstrict-prototypes -Wmissing-prototypes -Wredundant-decls \
           -Wswitch-enum -Wformat=2 -Wnull-dereference -Wstrict-overflow=2
SEMANT  := -fwrapv -fno-strict-aliasing
INCLUDE := -I. -Isrc

CFLAGS_COMMON := $(CSTD) $(WARN) $(SEMANT) $(INCLUDE)

# Release: hardened, but the hardening must never be load-bearing. The code is
# correct without it; these are a second line of defence.
HARDEN  := -fstack-protector-strong -ftrivial-auto-var-init=zero
ifeq ($(UNAME_S),Linux)
  HARDEN += -D_FORTIFY_SOURCE=3
endif
CFLAGS_RELEASE := $(CFLAGS_COMMON) -O2 $(HARDEN)
CFLAGS_SIZE    := $(CFLAGS_COMMON) -Os $(HARDEN)
CFLAGS_DEBUG   := $(CFLAGS_COMMON) -O0 -g

# Sanitizers run at two optimisation levels. -O1 is the fast pass; -O0 exists
# because the optimiser can fold an over-read into a wider load, or delete it
# entirely, before the sanitizer ever sees it -- so a clean -O1 run is not
# evidence of a clean -O0 one.
SAN_COMMON := -g -fno-omit-frame-pointer -fno-sanitize-recover=all
# Clang's -fwrapv masks UBSan diagnostics for negative signed left shifts.
CFLAGS_ASAN := $(filter-out -fwrapv,$(CFLAGS_COMMON)) $(SAN_COMMON) -fsanitize=address,undefined
CFLAGS_MSAN := $(CFLAGS_COMMON) $(SAN_COMMON) -fsanitize=memory \
               -fsanitize-memory-track-origins=2
CFLAGS_COV  := $(CFLAGS_COMMON) -O0 -g \
               -fprofile-instr-generate -fcoverage-mapping

BUILD := build

# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------
HEADER      := biscuit.h
SRC_PARTS   := $(shell $(PYTHON) tools/amalgamate.py --list 2>/dev/null)
UNIT_SRCS   := $(wildcard tests/unit/*.c)
UNIT_BINS   := $(patsubst tests/unit/%.c,$(BUILD)/unit_%,$(UNIT_SRCS))
SHIM_SRC    := tests/conformance/shim.c
FUZZ_SRCS   := $(wildcard fuzz/*.c)
FUZZ_BINS   := $(patsubst fuzz/%.c,$(BUILD)/%,$(FUZZ_SRCS))
# Everything written by hand, for the formatters and linters. The generated
# header is covered through the fragments it is built from.
ALL_C       := $(UNIT_SRCS) $(SHIM_SRC) examples/authorize.c tests/build/consumer.c tests/build/no_bundled_crypto.c \
               $(FUZZ_SRCS)

.PHONY: all
all: $(HEADER) test invariants

# ---------------------------------------------------------------------------
# Amalgamation
# ---------------------------------------------------------------------------
# We develop in src/*.inc and ship one file. CI enforces that the shipped file
# matches the sources, so the two can never drift.
$(HEADER): $(SRC_PARTS) tools/amalgamate.py
	@$(PYTHON) tools/amalgamate.py --out $@
	@echo "  AMALGAMATE  $@ ($$(wc -l < $@ | tr -d ' ') lines)"

.PHONY: amalgamate
amalgamate:
	@$(PYTHON) tools/amalgamate.py --out $(HEADER)
	@echo "  AMALGAMATE  $(HEADER) ($$(wc -l < $(HEADER) | tr -d ' ') lines)"

# Maintainer-only provenance check. No downloads in the consumer build.
REF10_ARCHIVE := $(BUILD)/libsodium-1.0.22.tar.gz
$(REF10_ARCHIVE): | $(BUILD)
	@curl -fsSL "https://download.libsodium.org/libsodium/releases/libsodium-1.0.22.tar.gz" -o $@.tmp
	@mv $@.tmp $@

.PHONY: check-ref10
check-ref10: $(REF10_ARCHIVE)
	@$(PYTHON) tools/import_ref10.py $<

.PHONY: check-amalgamation
check-amalgamation:
	@$(PYTHON) tools/amalgamate.py --check $(HEADER)

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
.PHONY: test
test: unit conformance portable unbundled consumer

# Compile the implementation and the consuming application independently.
.PHONY: consumer
consumer: $(HEADER) | $(BUILD)
	@printf '%s\n' '#define BISCUIT_IMPLEMENTATION' '#include "biscuit.h"' > $(BUILD)/implementation.c
	@$(CC) $(CFLAGS_RELEASE) -c $(BUILD)/implementation.c -o $(BUILD)/implementation.o
	@$(CC) $(CFLAGS_DEBUG) tests/build/consumer.c $(BUILD)/implementation.o -o $(BUILD)/consumer
	@$(BUILD)/consumer
	@set -e; for flag in BS_MAX_BLOCKS=0 BS_MAX_BLOCKS=64 BS_MAX_DEPTH=0 BISCUIT_WITH_P256; do \
	    if $(CC) $(CSTD) $(INCLUDE) -D$$flag -fsyntax-only tests/build/consumer.c >$(BUILD)/config.log 2>&1; then \
	        echo "Unexpected configuration accepted: $$flag"; exit 1; \
	    fi; \
	    grep -q "$${flag%=*}" $(BUILD)/config.log; \
	done

.PHONY: unit
unit: $(UNIT_BINS)
	@fail=0; for t in $(UNIT_BINS); do \
	    if ./$$t; then :; else fail=1; fi; \
	done; exit $$fail

# -MMD emits the header dependencies the compiler actually saw. Listing them
# by hand is how a test stops being rebuilt after its harness changes -- which
# happened here, and showed up only as an assertion count that quietly dropped.
$(BUILD)/unit_%: tests/unit/%.c $(HEADER) | $(BUILD)
	@$(CC) $(CFLAGS_DEBUG) -MMD -MF $(BUILD)/unit_$*.d $< -o $@

$(BUILD):
	@mkdir -p $(BUILD)

# ---------------------------------------------------------------------------
# Conformance
# ---------------------------------------------------------------------------
# The official suite, driven through a shim. See tests/conformance/README.md.
CONFORMANCE_SHIM := $(BUILD)/conformance_shim

$(CONFORMANCE_SHIM): $(SHIM_SRC) $(HEADER) | $(BUILD)
	@$(CC) $(CFLAGS_DEBUG) -MMD -MF $(BUILD)/shim.d $< -o $@

.PHONY: conformance
conformance: $(CONFORMANCE_SHIM)
	@$(PYTHON) tests/conformance/run.py --shim $(CONFORMANCE_SHIM) --ed25519-only

# Independent of the pinned specification. Only this opt-in target needs
# network access on the first run. Verify the crates.io checksum before use.
V7_PACKAGE := biscuit-auth-7.0.0
V7_ARCHIVE := $(BUILD)/$(V7_PACKAGE).crate
V7_SHA256 := b98389a2e862dbf5439960e340fe708aee319e6eacaa360b4426afb1cc859f6e

$(V7_ARCHIVE): | $(BUILD)
	@curl -fsSL "https://static.crates.io/crates/biscuit-auth/$(V7_PACKAGE).crate" -o $@.tmp
	@mv $@.tmp $@

.PHONY: samples-v7 conformance-v7
samples-v7: $(V7_ARCHIVE)
	@echo "$(V7_SHA256)  $(V7_ARCHIVE)" | shasum -a 256 -c -
	@tar -xzf $(V7_ARCHIVE) -C $(BUILD) $(V7_PACKAGE)/samples

conformance-v7: $(CONFORMANCE_SHIM) samples-v7
	@$(PYTHON) tests/conformance/run.py --shim $(CONFORMANCE_SHIM) --ed25519-only \
	    --samples $(BUILD)/$(V7_PACKAGE)/samples


# Optional bounded Ed25519 provider. Dependencies are resolved only here.
SODIUM_FLAGS = -DBISCUIT_NO_BUNDLED_CRYPTO $(shell pkg-config --cflags libsodium)
SODIUM_LIBS = $(shell pkg-config --libs libsodium)
SODIUM_CFLAGS ?= $(CFLAGS_RELEASE)

.PHONY: sodium
sodium: $(HEADER) samples-v7
	@pkg-config --modversion libsodium
	@$(CC) $(SODIUM_CFLAGS) $(SODIUM_FLAGS) tests/build/sodium.c $(SODIUM_LIBS) -o $(BUILD)/sodium-bounds
	@$(BUILD)/sodium-bounds
	@$(CC) $(SODIUM_CFLAGS) $(SODIUM_FLAGS) -DBS_SODIUM_MAX_MESSAGE=1 tests/build/sodium.c $(SODIUM_LIBS) -o $(BUILD)/sodium-cap
	@$(BUILD)/sodium-cap
	@$(CC) $(SODIUM_CFLAGS) $(SODIUM_FLAGS) $(TINY_FLAGS) tests/unit/test_request.c providers/sodium.c $(SODIUM_LIBS) -o $(BUILD)/sodium-tiny-request
	@$(BUILD)/sodium-tiny-request
	@set -e; for test in crypto request; do \
	    $(CC) $(SODIUM_CFLAGS) $(SODIUM_FLAGS) tests/unit/test_$$test.c providers/sodium.c $(SODIUM_LIBS) -o $(BUILD)/sodium-$$test; \
	    $(BUILD)/sodium-$$test; \
	done
	@set -e; for profile in default small tiny; do \
	    flags=""; case $$profile in small) flags=-DBS_TEST_SMALL;; tiny) flags="$(TINY_FLAGS)";; esac; \
	    echo "  SODIUM   $$profile"; \
	    $(CC) $(SODIUM_CFLAGS) $(SODIUM_FLAGS) $$flags $(SHIM_SRC) providers/sodium.c $(SODIUM_LIBS) -o $(BUILD)/sodium-$$profile; \
	    for suite in $(SAMPLES) $(BUILD)/$(V7_PACKAGE)/samples; do \
	        SHIM_TRACE=1 $(PYTHON) tests/conformance/run.py --ed25519-only --shim $(BUILD)/sodium-$$profile --samples $$suite; \
	    done; \
	done

# Optional OpenSSL 3 provider. The library remains dependency-free by default.
EC_FLAGS = -DBISCUIT_WITH_P384 $(shell pkg-config --cflags libcrypto)
EC_LIBS = $(shell pkg-config --libs libcrypto)
EC_SRC := $(SHIM_SRC) providers/openssl.c
EC_CFLAGS ?= $(CFLAGS_RELEASE)

.PHONY: provider provider-full provider-reference
provider: $(HEADER) samples-v7
	@pkg-config --modversion libcrypto
	@$(CC) $(EC_CFLAGS) $(EC_FLAGS) -c providers/openssl.c -o $(BUILD)/crypto.o
	@$(CC) $(filter-out $(WARN),$(EC_CFLAGS)) $(EC_FLAGS) -DBISCUIT_STATIC examples/authorize.c $(BUILD)/crypto.o $(EC_LIBS) -o $(BUILD)/static-provider
	@$(BUILD)/static-provider
	@$(CC) $(EC_CFLAGS) $(EC_FLAGS) $(EC_SRC) $(EC_LIBS) -o $(BUILD)/provider
	@$(PYTHON) tests/conformance/run.py --shim $(BUILD)/provider --p384
	@$(PYTHON) tests/conformance/run.py --shim $(BUILD)/provider --p384 --samples $(BUILD)/$(V7_PACKAGE)/samples

provider-full: provider
	@$(CC) $(EC_CFLAGS) $(EC_FLAGS) -DBISCUIT_WITH_P256 $(EC_SRC) $(EC_LIBS) -o $(BUILD)/provider-full
	@$(PYTHON) tests/conformance/run.py --shim $(BUILD)/provider-full
	@$(PYTHON) tests/conformance/run.py --shim $(BUILD)/provider-full --samples $(BUILD)/$(V7_PACKAGE)/samples

.PHONY: embedded-ecdsa
embedded-ecdsa: $(HEADER) samples-v7
	@$(CC) $(EC_CFLAGS) -DBISCUIT_BUNDLED_ECDSA $(SHIM_SRC) -o $(BUILD)/embedded384
	@$(PYTHON) tests/conformance/run.py --shim $(BUILD)/embedded384 --p384 --samples $(BUILD)/$(V7_PACKAGE)/samples
	@$(CC) $(EC_CFLAGS) -DBISCUIT_BUNDLED_ECDSA -DBISCUIT_WITH_P256 $(SHIM_SRC) -o $(BUILD)/embedded-full
	@$(PYTHON) tests/conformance/run.py --shim $(BUILD)/embedded-full --samples $(BUILD)/$(V7_PACKAGE)/samples

# Build from the same checked archive and its own Cargo.lock.
REF_DIR := $(BUILD)/reference/$(V7_PACKAGE)
provider-reference: provider-full embedded-ecdsa
	@mkdir -p $(BUILD)/reference
	@tar -xzf $(V7_ARCHIVE) -C $(BUILD)/reference
	@cp tests/conformance/provider.rs $(REF_DIR)/provider.rs
	@printf '\n[[bin]]\nname="provider-ref"\npath="provider.rs"\n' >> $(REF_DIR)/Cargo.toml
	@cargo build --locked --manifest-path $(REF_DIR)/Cargo.toml --bin provider-ref
	@$(PYTHON) tests/conformance/provider.py $(BUILD)/provider-full $(REF_DIR)/target/debug/provider-ref
	@$(PYTHON) tests/conformance/provider.py $(BUILD)/embedded-full $(REF_DIR)/target/debug/provider-ref

# Evaluate the same bytes and Datalog live with the locked Rust reference.
.PHONY: differential
differential: provider-reference profiles ref10-shims
	@cp tests/conformance/differential.rs $(REF_DIR)/differential.rs
	@printf '\n[[bin]]\nname="compare-ref"\npath="differential.rs"\n' >> $(REF_DIR)/Cargo.toml
	@cargo build --locked --manifest-path $(REF_DIR)/Cargo.toml --features serde-types --bin compare-ref
	@$(PYTHON) tests/conformance/differential.py $(REF_DIR)/target/debug/compare-ref $(BUILD) $(SAMPLES) $(BUILD)/$(V7_PACKAGE)/samples

# The tiny profile also changes scratch limits for the whole implementation.
TINY_FLAGS := -DBS_TEST_TINY -DBS_PARSE_SCRATCH=32 -DBS_RE_MAX_INSTS=64
# Optional ref10 builds. All four combinations run on 64-bit build hosts.
REF10_CFLAGS ?= $(CFLAGS_RELEASE)
REF10_TEST := $(PYTHON) tests/build/ref10.py
.PHONY: ref10 ref10-shims ref10-memory ref10-modes
ref10: $(HEADER) samples-v7
	@$(REF10_TEST) test --cc $(CC) --flags="$(REF10_CFLAGS)" --tiny="$(TINY_FLAGS)"

ref10-shims: $(HEADER) | $(BUILD)
	@$(REF10_TEST) shims --cc $(CC) --flags="$(PROFILE_CFLAGS)"

ref10-memory: $(HEADER) | $(BUILD)
	@$(REF10_TEST) memory --clang $(CLANG)

ref10-modes: $(HEADER) | $(BUILD)
	@$(REF10_TEST) modes --cc $(CC)

.PHONY: tiny
tiny: $(HEADER) samples-v7
	@$(CC) $(PROFILE_CFLAGS) $(TINY_FLAGS) -DBS_TEST_REPORT examples/authorize.c -o $(BUILD)/tiny-example
	@$(BUILD)/tiny-example
	@$(CC) $(PROFILE_CFLAGS) $(TINY_FLAGS) tests/unit/test_request.c -o $(BUILD)/tiny-request
	@$(BUILD)/tiny-request
	@$(CC) $(PROFILE_CFLAGS) $(TINY_FLAGS) $(SHIM_SRC) -o $(BUILD)/profile-tiny
	@set -e; for suite in $(SAMPLES) $(BUILD)/$(V7_PACKAGE)/samples; do \
	    SHIM_TRACE=1 $(PYTHON) tests/conformance/run.py --ed25519-only --shim $(BUILD)/profile-tiny --samples $$suite; \
	done

# Replay both suites with the default scratch limits.
PROFILE_CFLAGS ?= $(CFLAGS_RELEASE)
.PHONY: profiles example32 example-wasm
.PHONY: micro
MICRO_FLAGS := -DBS_TEST_MICRO -DBS_PARSE_SCRATCH=16 -DBS_RE_MAX_INSTS=48 -DBS_MAX_BINDINGS=16
micro: $(HEADER) samples-v7
	@$(CC) $(PROFILE_CFLAGS) $(MICRO_FLAGS) tests/unit/test_request.c -o $(BUILD)/micro-request
	@$(BUILD)/micro-request
	@$(CC) $(PROFILE_CFLAGS) $(MICRO_FLAGS) $(SHIM_SRC) -o $(BUILD)/profile-micro
	@set -e; for suite in $(SAMPLES) $(BUILD)/$(V7_PACKAGE)/samples; do \
	    SHIM_TRACE=1 $(PYTHON) tests/conformance/run.py --ed25519-only --shim $(BUILD)/profile-micro --samples $$suite; \
	done

profiles: $(HEADER) samples-v7 tiny micro
	@set -e; for profile in default small; do \
	    flags=""; if test "$$profile" = small; then flags=-DBS_TEST_SMALL; fi; \
	    echo "  PROFILE  $$profile"; \
	    $(CC) $(PROFILE_CFLAGS) $$flags $(SHIM_SRC) -o $(BUILD)/profile-$$profile; \
	    for suite in $(SAMPLES) $(BUILD)/$(V7_PACKAGE)/samples; do \
	        SHIM_TRACE=1 $(PYTHON) tests/conformance/run.py --ed25519-only --shim $(BUILD)/profile-$$profile --samples $$suite; \
	    done; \
	done

ZIG ?= zig
WASMTIME ?= wasmtime
example32: $(HEADER) | $(BUILD)
	@$(CC) --version
	@set -e; for flags in "" "-DBS_TEST_SMALL" "-DBISCUIT_TWEETNACL" "-DBISCUIT_REF10 -DBISCUIT_REF10_COMPACT"; do \
	    $(CC) -m32 -std=c99 -O2 -I. -DBS_TEST_REPORT -DBS_REQUIRE_32 $$flags examples/authorize.c -o $(BUILD)/example32; \
	    $(BUILD)/example32; \
	done
	@set -e; for compact in "" "-DBISCUIT_REF10_COMPACT"; do \
	    $(CC) -m32 -std=c99 -O2 -I. -DBISCUIT_REF10 $$compact tests/unit/test_crypto.c -o $(BUILD)/crypto32; \
	    $(BUILD)/crypto32; \
	done

example-wasm: $(HEADER) | $(BUILD)
	@$(ZIG) version
	@$(WASMTIME) --version
	@set -e; for flags in "" "-DBS_TEST_SMALL" "-DBISCUIT_TWEETNACL" "-DBISCUIT_REF10 -DBISCUIT_REF10_COMPACT"; do \
	    $(ZIG) cc -target wasm32-wasi -std=c99 -O2 -I. -DBS_TEST_REPORT -DBS_REQUIRE_32 $$flags examples/authorize.c -o $(BUILD)/example.wasm; \
	    $(WASMTIME) --dir $(SAMPLES) $(BUILD)/example.wasm; \
	done
	@set -e; for compact in "" "-DBISCUIT_REF10_COMPACT"; do \
	    $(ZIG) cc -target wasm32-wasi -std=c99 -O2 -I. -DBISCUIT_REF10 $$compact tests/unit/test_crypto.c -o $(BUILD)/crypto.wasm; \
	    $(WASMTIME) $(BUILD)/crypto.wasm; \
	done

# Optional board qualification. These commands do not open serial ports.
.PHONY: esp32c5 esp32c5-report-test
esp32c5-report-test:
	@$(PYTHON) examples/esp32c5/test_report.py

esp32c5: check-amalgamation esp32c5-report-test
	@$(PYTHON) examples/esp32c5/build.py
	@$(PYTHON) examples/esp32c5/report.py

.PHONY: station station-rgb station-test
station station-rgb: check-amalgamation
	@mkdir -p $(BUILD)/station
	@idf.py -C examples/station -B "$(CURDIR)/$(BUILD)/station/$(if $(filter station-rgb,$@),rgb,idf)" \
	    -D SDKCONFIG="$(CURDIR)/$(BUILD)/station/sdkconfig$(if $(filter station-rgb,$@),-rgb)" \
	    -D IDF_TARGET=esp32c5 -D STATION_RGB=$(if $(filter station-rgb,$@),ON,OFF) build

station-test: check-amalgamation
	@mkdir -p $(BUILD)/station
	@$(CC) $(CFLAGS_ASAN) -O1 examples/station/main/station.c -o $(BUILD)/station/host
	@$(PYTHON) -B examples/station/check.py --host $(BUILD)/station/host

# Independent consumer with no project-specific arithmetic or aliasing flags.
.PHONY: example
example: $(HEADER) | $(BUILD)
	@set -e; for std in c99 c17 c23; do \
	    if test "$$std" = c23 && ! printf 'int main(void){return 0;}\n' | \
	        $(CC) -std=c23 -x c -fsyntax-only - >/dev/null 2>&1; then \
	        echo "SKIP c23: compiler does not accept -std=c23"; continue; \
	    fi; \
	    for opt in -O0 -O2; do \
	        echo "  EXAMPLE  $$std $$opt"; \
	        $(CC) -std=$$std $$opt -Wall -Wextra -Werror -pedantic -I. \
	            examples/authorize.c -o $(BUILD)/authorize; \
	        ./$(BUILD)/authorize; \
	    done; \
	done

.PHONY: conformance-asan
conformance-asan: $(HEADER) samples-v7
	@$(CC) $(CSTD) $(INCLUDE) $(SAN_COMMON) -O1 -fsanitize=address,undefined \
	    $(SHIM_SRC) -o $(BUILD)/asan_shim
	@$(PYTHON) tests/conformance/run.py --shim $(BUILD)/asan_shim --ed25519-only
	@$(PYTHON) tests/conformance/run.py --shim $(BUILD)/asan_shim --ed25519-only \
	    --samples $(BUILD)/$(V7_PACKAGE)/samples

# ---------------------------------------------------------------------------
# Sanitizers
# ---------------------------------------------------------------------------
.PHONY: asan
asan: $(HEADER) | $(BUILD)
	@fail=0; for o in -O0 -O1; do \
	  for s in $(UNIT_SRCS); do \
	    b=$(BUILD)/asan$$o_$$(basename $$s .c); \
	    $(CC) $(CFLAGS_ASAN) $$o $$s -o $$b || exit 1; \
	    ./$$b >/dev/null || fail=1; \
	  done; \
	done; exit $$fail

# MSan needs a real libclang_rt and a Linux target: it is unsupported on
# macOS/arm64. This target is Linux-only by design, not by oversight.
.PHONY: msan
msan: $(HEADER) | $(BUILD)
ifeq ($(UNAME_S),Linux)
	@fail=0; for s in $(UNIT_SRCS); do \
	    b=$(BUILD)/msan_$$(basename $$s .c); \
	    $(CLANG) $(CFLAGS_MSAN) -O1 $$s -o $$b || exit 1; \
	    ./$$b || fail=1; \
	done; exit $$fail
else
	@echo "  SKIP  msan: unsupported on $(UNAME_S) (Linux CI job covers it)"
endif

# The bring-your-own-crypto seam, compiled so the claim cannot decay.
.PHONY: unbundled
unbundled: $(HEADER) | $(BUILD)
	@$(CC) $(CFLAGS_DEBUG) tests/build/no_bundled_crypto.c \
	    -o $(BUILD)/no_bundled_crypto
	@./$(BUILD)/no_bundled_crypto

# The portable arithmetic path is dead code on every compiler we test with,
# which is exactly how it rots. This builds the whole suite against it.
.PHONY: portable
portable: $(HEADER) | $(BUILD)
	@fail=0; for s in $(UNIT_SRCS); do \
	    b=$(BUILD)/portable_$$(basename $$s .c); \
	    $(CC) $(CFLAGS_DEBUG) -DBS_NO_OVERFLOW_BUILTINS $$s -o $$b || exit 1; \
	    ./$$b >/dev/null || fail=1; \
	done; exit $$fail

# ---------------------------------------------------------------------------
# Fuzzing
# ---------------------------------------------------------------------------
# libFuzzer, with the sanitizers on and BS_ASSERT compiled in, so the fuzzer
# hunts violated invariants and not only crashes.
#
# The seed corpus is the specification's own sample tokens. Starting from
# valid, signed tokens is what gets the fuzzer past the signature check and
# into the Datalog; starting from random bytes would spend the whole budget
# in the first hundred lines of the decoder.
CFLAGS_FUZZ := $(CFLAGS_COMMON) -O1 -g -fno-omit-frame-pointer \
               -fno-sanitize-recover=all \
               -fsanitize=fuzzer,address,undefined
CORPUS := $(BUILD)/corpus
SAMPLES := vendor/biscuit-spec/samples/current

$(BUILD)/fuzz_%: fuzz/fuzz_%.c $(HEADER) | $(BUILD)
	@$(CLANG) $(CFLAGS_FUZZ) -Ifuzz $< -o $@

.PHONY: fuzz
fuzz: $(FUZZ_BINS)

$(CORPUS): | $(BUILD)
	@mkdir -p $(CORPUS)
	@cp $(SAMPLES)/*.bc $(CORPUS)/ 2>/dev/null || true

# A short run of every target, seeded, as a regression gate. Not a substitute
# for continuous fuzzing -- that is what OSS-Fuzz is for -- but enough that a
# crash reachable from a sample token cannot be committed.
FUZZ_SECONDS ?= 20

.PHONY: fuzz-smoke
fuzz-smoke: fuzz $(CORPUS)
	@fail=0; for b in $(FUZZ_BINS); do \
	    printf "  FUZZ  %-24s " "$$(basename $$b)"; \
	    if $$b $(CORPUS) -dict=fuzz/biscuits.dict -max_total_time=$(FUZZ_SECONDS) \
	         -print_final_stats=0 -detect_leaks=0 >$(BUILD)/$$(basename $$b).log 2>&1; \
	    then echo "ok"; else echo "CRASH"; tail -30 $(BUILD)/$$(basename $$b).log; fail=1; fi; \
	done; exit $$fail

# ---------------------------------------------------------------------------
# Static analysis
# ---------------------------------------------------------------------------
.PHONY: tidy
tidy: $(HEADER)
	@$(CLANG_TIDY) --quiet $(ALL_C) -- $(CFLAGS_COMMON)

.PHONY: cppcheck
cppcheck: $(HEADER)
# --language=c is required: cppcheck does not recognise the .inc extension and
# would otherwise analyse zero files from src/ while still exiting 0.
#
# tests/build contains separate link checks, including a stub verifier that
# always fails, so every status check downstream of it is constant and
# cppcheck reports the whole call chain as dead. The file exists to prove the
# seam compiles, not to be analysed.
# Pin the legacy profile for the broad pass, then check every ref10 build
# explicitly. Otherwise the automatic configuration limit skips profiles.
	@cppcheck $(CPPCHECK_FLAGS) -DBISCUIT_TWEETNACL -UBISCUIT_REF10 -UBISCUIT_REF10_COMPACT \
	    -UBISCUIT_REF10_25 -UBISCUIT_REF10_51 -i tests/build $(INCLUDE) src tests
	@set -e; for width in 25 51; do \
	    for compact in "" "-DBISCUIT_REF10_COMPACT"; do \
	        cppcheck $(CPPCHECK_FLAGS) $(INCLUDE) -DBISCUIT_IMPLEMENTATION \
	            -DBISCUIT_REF10 -DBISCUIT_REF10_$$width -D__SIZEOF_INT128__=16 \
	            $$compact tests/build/consumer.c; \
	    done; \
	done

CPPCHECK_FLAGS := --std=c99 --enable=all --inconclusive --error-exitcode=1 \
    --check-level=exhaustive --inline-suppr --language=c \
    --suppress=missingIncludeSystem --suppress=unusedFunction \
    --suppress=unmatchedSuppression --suppress=checkersReport

.PHONY: analyze
analyze: $(HEADER) | $(BUILD)
	@for f in $(ALL_C); do \
	    $(SCAN_BUILD) --status-bugs $(CC) $(CFLAGS_DEBUG) \
	        -c $$f -o $(BUILD)/$$(basename $$f .c).analyze.o || exit 1; \
	done

# The five invariants, checked on the compiled artifact rather than asserted
# in the README. See tools/check_invariants.py for what is and is not proved.
.PHONY: invariants
invariants: $(HEADER)
	@$(PYTHON) tools/check_invariants.py --cc $(CLANG)

# Worst-case stack, computed from the compiler's own frame sizes and call
# graph. A ratchet, not a target: the bound is above today's measurement so
# that growth is visible, and the documented figure must be the measured one.
.PHONY: stack
stack: $(HEADER)
	@$(PYTHON) tools/stack_usage.py --cc $(CLANG) --max-bytes 8192

.PHONY: lint
lint: check-amalgamation format-check tidy cppcheck invariants check-metrics \
      stack

.PHONY: format
format:
	@$(CLANG_FORMAT) -i src/*.inc $(ALL_C) providers/*.c tests/build/sodium.c tests/build/delegate.c examples/esp32c5/probe.c examples/station/main/station.c examples/station/main/pixel.h examples/atelier/host.c examples/atelier/main/main.c examples/atelier/main/core.h

.PHONY: format-check
format-check:
	@$(CLANG_FORMAT) --dry-run --Werror src/*.inc $(ALL_C) providers/*.c tests/build/sodium.c tests/build/delegate.c examples/esp32c5/probe.c examples/station/main/station.c examples/station/main/pixel.h examples/atelier/host.c examples/atelier/main/main.c examples/atelier/main/core.h

# ---------------------------------------------------------------------------
# Measurements
# ---------------------------------------------------------------------------
# One measurement path, so the figure in README.md and the figure a developer
# sees are the same number. Plain -Os without the hardening flags: that is what
# a project embedding the header gets by default.
.PHONY: size
size: $(HEADER)
	@$(PYTHON) tools/metrics.py --cc $(CC)

# Pin the generated header size. Object size is target-specific (make size).
.PHONY: metrics
metrics: $(HEADER)
	@$(PYTHON) tools/metrics.py --cc $(CC) --write

.PHONY: check-metrics
check-metrics: $(HEADER)
	@$(PYTHON) tools/metrics.py --cc $(CC) --check

-include $(wildcard $(BUILD)/*.d)

.PHONY: clean
clean:
	@rm -rf $(BUILD)

.PHONY: delegation
delegation: $(HEADER) samples-v7
	@$(CC) $(SODIUM_CFLAGS) $(shell pkg-config --cflags libsodium) tests/build/delegate.c $(SODIUM_LIBS) -o $(BUILD)/delegate
	@$(PYTHON) -c 'from pathlib import Path;import json,sys;p=Path("$(BUILD)/$(V7_PACKAGE)/samples"); s=json.loads((p/"samples.json").read_text()); sys.stdout.buffer.write(bytes.fromhex(s["root_public_key"])+(p/s["testcases"][0]["filename"]).read_bytes())' | $(BUILD)/delegate --check
