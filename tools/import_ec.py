"""Generate private C99 code from two checksum-pinned upstream archives.

Usage: python3 tools/import_ec.py DIRECTORY_WITH_TARBALLS > src/46_import.inc
Requires Python >=3.12, clang and clang-format 23.1.0 on PATH.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

REV = "13d27b5c093ff99246b87bad0b4e496afcd5fa41"
PINS = {
    # https://codeload.github.com/kmackay/micro-ecc/tar.gz/<REV>
    "micro.tar.gz": "c2a524c3d5cb5b66425e73004da05a5e24b3b96b1ede91e2be4859e8d23691c2",
    # https://bearssl.org/bearssl-0.6.tar.gz
    "bearssl.tar.gz": "6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14",
}
ROOTS = """uECC_secp256r1 uECC_secp384r1 uECC_verify uECC_compute_public_key
uECC_compress uECC_decompress uECC_normalize_signature br_ecdsa_asn1_to_raw
br_ecdsa_raw_to_asn1 br_sha256_init br_sha224_update br_sha256_out
br_sha384_init br_sha384_update br_sha384_out""".split()
CONFIG = """
#define uECC_PLATFORM 0
#define uECC_WORD_SIZE 4
#define uECC_CONSTANT_TIME 1
#define uECC_CACHE_SAFE 1
#define uECC_SUPPORT_NORMALIZE_SIGNATURE 1
#define uECC_SUPPORTS_secp160r1 0
#define uECC_SUPPORTS_secp192r1 0
#define uECC_SUPPORTS_secp224r1 0
#define uECC_SUPPORTS_secp256k1 0
#define uECC_SUPPORTS_secp256r1 1
#define uECC_SUPPORTS_secp384r1 1
#include "uECC.c"
"""


def run(*args, source):
    return subprocess.check_output(args, input=source.encode()).decode()


def preprocess(root):
    # Resolve conditional compilation without incorporating a host libc.
    for name in "stddef stdint string limits stdlib stdio time".split():
        (root / (name + ".h")).touch()
    bear = root / "bearssl-0.6"
    source = CONFIG
    for part in "dec32be dec64be enc32be enc64be sha2big sha2small ecdsa_atr ecdsa_rta".split():
        path, = (bear / "src").glob("*/" + part + ".c")
        if part == "sha2big":
            source += "#define K K_big\n"
        source += f'#include "{path}"\n'
        for name in re.findall(r"^#define\s+(\w+)", path.read_text(), re.M):
            source += f"#undef {name}\n"
        source += "#undef K\n"
    return run("clang", "-E", "-P", "-undef", "-nostdinc", "-I", str(root),
               "-I", str(root / ("micro-ecc-" + REV)), "-I", str(bear / "inc"),
               "-I", str(bear / "src"), "-x", "c", "-", source=source)


def select(source):
    # Ask Clang for declaration boundaries, including nested initializers.
    prefix = "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n"
    source = prefix + source
    ast = json.loads(run("clang", "-std=c99", "-Xclang", "-ast-dump=json",
                         "-fsyntax-only", "-x", "c", "-", source=source))
    pieces = []
    for node in ast["inner"]:
        loc = node.get("loc", {})
        if "includedFrom" in loc or loc.get("offset", 0) < len(prefix):
            continue
        a, b = (node["range"][key] for key in ("begin", "end"))
        start, end = a["offset"], b["offset"] + b["tokLen"]
        names = {node.get("name", "")} - {""}
        if node["kind"] == "EnumDecl":
            names.update(child["name"] for child in node["inner"])
        if pieces and pieces[-1][1] > start:
            left, right, prev = pieces.pop()
            start, end, names = min(start, left), max(end, right), names | prev
        pieces.append((start, end, names))
    decl = []
    for start, end, names in pieces:
        code = source[start:end]
        if source[end:end+1] == ";":
            code += ";"
        decl.append((names, code))
    needed = set(ROOTS)
    while True:
        before = len(needed)
        for names, code in decl:
            if names & needed:
                needed.update(re.findall(r"\b\w+\b", code))
        if before == len(needed):
            break
    symbols = set()
    body = []
    for names, code in decl:
        if not names & needed:
            continue
        symbols.update(names)
        if not re.match(r"(typedef|static|struct|enum)\b", code):
            code = "static " + re.sub(r"^extern\s+", "", code)
        # No process-wide mutable RNG. Both secret-operation flags are on.
        if code.startswith("static uECC_RNG_Function g_rng_function"):
            code = code.replace("static ", "static const ")
        if "br_sha256_IV[];" in code:
            continue  # The definition already precedes first use.
        # Clear the local scalar and its regularized copies on all exits.
        if "{" in code:
            for fn, arrays in (("uECC_compute_public_key", ["_private", "_public"]),
                               ("EccPoint_compute_public_key", ["tmp1", "tmp2"])):
                if fn in names:
                    if fn == "EccPoint_compute_public_key":
                        # GCC considers a possible read of word 12 in the
                        # generic partial-word branch, even for word-aligned
                        # 256/384-bit orders. Reserve one initialized guard.
                        code, count = re.subn(r"tmp1\s*\[12\];",
                                              "tmp1[13] = {0};", code)
                        if count != 1:
                            raise ValueError("unexpected scalar storage")
                    wipe = "".join(f"bse_clear({v}, sizeof {v});" for v in arrays)
                    code = code.replace("return ", wipe + "return ")
        body.append(code)
    if not set(ROOTS) <= symbols:
        raise ValueError(set(ROOTS) - symbols)
    return re.sub(r"\b\w+\b", lambda m: ("bse_" if m[0] in symbols else "") + m[0],
                  "\n".join(body))


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    for name, digest in PINS.items():
        path = Path(sys.argv[1]) / name
        with path.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                sys.exit("checksum mismatch: " + name)
            f.seek(0)
            with tarfile.open(fileobj=f) as archive:
                archive.extractall(root, filter="data")
    code = select(preprocess(root))
    parts = []
    def emit(text):
        parts.append(text)
    emit("/* Generated by tools/import_ec.py. micro-ecc " + REV + " and BearSSL 0.6.")
    for sub in ("micro-ecc-" + REV, "bearssl-0.6"):
        emit((root / sub / "LICENSE.txt").read_text().rstrip())
    emit("*/\n#ifdef BISCUIT_BUNDLED_ECDSA")
    emit("""#if defined(__GNUC__) || defined(__clang__)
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
""")
    emit(code)
    emit("""#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
#endif""")
    print(run("clang-format", "--assume-filename=src/46_import.inc",
              source="\n".join(parts)).rstrip())
