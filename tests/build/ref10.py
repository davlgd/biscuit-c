"""Check standalone profiles against the shipped header, including linkage."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys

BUILD = Path("build/ref10")
LEGACY = "-DBISCUIT_TWEETNACL"
ENABLE = "-DBISCUIT_REF10"
COMPACT = "-DBISCUIT_REF10_COMPACT"
LIMBS = ["-DBISCUIT_REF10_25", "-DBISCUIT_REF10_51"]


def run(*cmd, **kwargs):
    subprocess.run(cmd, check=True, **kwargs)


def config(cc):
    def probe(flags, source=""):
        return subprocess.run(
            [cc, "-I.", "-std=c99", *flags, "-x", "c", "-fsyntax-only", "-"],
            input='#include "biscuit.h"\n' + source, text=True,
            capture_output=True)

    for flags, diagnostic in [
        *[([f"-DBISCUITS_{name}"], "obsolete BISCUITS_") for name in
          "IMPLEMENTATION STATIC TWEETNACL NO_BUNDLED_CRYPTO REF10 REF10_COMPACT REF10_25 REF10_51 WITH_P256 WITH_P384 H_INCLUDED".split()],
        ([ENABLE, "-DBISCUIT_NO_BUNDLED_CRYPTO"], "requires bundled"),
        ([ENABLE, *LIMBS], "at most one"),
        ([ENABLE, LIMBS[1], "-U__SIZEOF_INT128__"], "requires a 128-bit"),
        *[([LEGACY, other], "conflicts") for other in
          [ENABLE, COMPACT, *LIMBS, "-DBISCUIT_NO_BUNDLED_CRYPTO"]],
    ]:
        result = probe(flags)
        if not result.returncode or diagnostic not in result.stderr:
            sys.exit(f"unexpected configuration result for {flags}: {result.stderr}")

    for flags, symbol in [([], "BS_REF10_FULL"), ([COMPACT], "BISCUIT_REF10")]:
        result = probe(flags, f"#ifndef {symbol}\n#error missing profile\n#endif\n")
        if result.returncode:
            sys.exit(result.stderr)
    for flags, wide in [([ENABLE], True), ([ENABLE, "-U__SIZEOF_INT128__"], False),
                        ([ENABLE, LIMBS[0]], False), ([ENABLE, LIMBS[1]], True)]:
        check = "#ifndef" if wide else "#ifdef"
        result = probe(flags, f"{check} BS_REF10_WIDE\n#error incorrect width\n#endif\n")
        if result.returncode:
            sys.exit(result.stderr)


def check_memory(name, flags, clang):
    # The existing checks accept a header. Wrap the actual header to apply
    # the same profile to both object builds and the LLVM call graphs.
    wrapper = BUILD / (name + ".h")
    wrapper.write_text("".join(f"#define {flag[2:]} 1\n" for flag in flags) +
                       '#include "../../biscuit.h"\n')
    for tool, extra in [("check_invariants", []), ("stack_usage", ["--max-bytes", "8192"])]:
        run(sys.executable, f"tools/{tool}.py", "--header", wrapper, "--cc", clang, *extra)


def check_modes(cc, flags):
    for standard in ("c99", "c17", "c23"):
        if standard == "c23" and subprocess.run(
                [cc, "-std=c23", "-x", "c", "-fsyntax-only", "-"],
                input=b"int main(void){return 0;}\n", capture_output=True).returncode:
            print("SKIP c23: compiler does not support -std=c23", flush=True)
            continue
        for opt in ("-O0", "-O2"):
            run(cc, *flags, "-I.", "-std=" + standard, opt, "-Wall", "-Wextra",
                "-Werror", "-pedantic", "tests/unit/test_crypto.c", "-o", BUILD / "modes")
            run(BUILD / "modes", stdout=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("task", choices=("memory", "modes", "test", "shims"))
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--flags", default="")
    parser.add_argument("--tiny", default="")
    args = parser.parse_args()
    BUILD.mkdir(parents=True, exist_ok=True)
    if args.task == "modes":
        config(args.cc)
    impl = BUILD / "implementation.c"
    impl.write_text('#define BISCUIT_IMPLEMENTATION\n#include <biscuit.h>\n')
    profiles = [("legacy", [LEGACY])]
    for width in LIMBS:
        for compact in (False, True):
            flags = [ENABLE, width] + ([COMPACT] if compact else [])
            name = width[-2:] + ("-compact" if compact else "-full")
            profiles.append((name, flags))
    for name, flags in profiles:
        print("  REF10", args.task, name, flush=True)
        if args.task == "memory":
            check_memory(name, flags, args.clang)
            continue
        if args.task == "modes":
            check_modes(args.cc, flags)
            continue
        cmd = [args.cc, *shlex.split(args.flags), *flags]
        if args.task == "shims":
            run(*cmd, "tests/conformance/shim.c", "-o", "build/profile-ref10-" + name)
            continue
        run(*cmd, "-c", impl, "-o", BUILD / (name + ".o"))
        run(*cmd, "tests/build/consumer.c", BUILD / (name + ".o"), "-o", BUILD / "consumer")
        run(BUILD / "consumer")
        for suite in ("crypto", "request"):
            extra = shlex.split(args.tiny) if suite == "request" else []
            run(*cmd, *extra, f"tests/unit/test_{suite}.c", "-o", BUILD / suite)
            run(BUILD / suite)
        for profile in ([], shlex.split(args.tiny)):
            run(*cmd, *profile, "tests/conformance/shim.c", "-o", BUILD / "shim")
            for samples in ("vendor/biscuit-spec/samples/current", "build/biscuit-auth-7.0.0/samples"):
                run(sys.executable, "tests/conformance/run.py", "--ed25519-only",
                    "--shim", BUILD / "shim", "--samples", samples,
                    env=dict(os.environ, SHIM_TRACE="1"))



if __name__ == "__main__":
    main()
