#!/usr/bin/env python3
"""Import the portable C subset of a single, digest-pinned libsodium release.

Only maintainers need the archive. Read named members in memory, never extract
paths to disk or use the host C preprocessor. The templates and function
boundaries below are specific to this revision. Review them on every upgrade.
"""
import argparse
import hashlib
from pathlib import Path
import re
import tarfile

SHA256 = "adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349"
TARGET = Path(__file__).resolve().parents[1] / "src/45_ref10.inc"
VERIFY = {
    "ge25519_double_scalarmult_vartime", "ge25519_frombytes_negate_vartime",
    "ge25519_is_canonical", "ge25519_has_small_order", "ge25519_tobytes",
    "sc25519_reduce", "sc25519_is_canonical",
}
DERIVE = {"ge25519_scalarmult_base", "ge25519_p3_tobytes"}
FUNCTION = re.compile(
    r"^(?:static )?(?:inline )?(?:int|unsigned int|unsigned char|uint64_t|void)"
    r"\s+(\w+)\([^;{}]*?\)\s*\{.*?^\}", re.M | re.S)
WIDE = "BS_REF10_WIDE"


def functions(text):
    return {m[1]: "static " + re.sub("^static ", "", m[0])
            for m in FUNCTION.finditer(text)}


def closure(funcs, roots):
    selected, pending = set(), roots.copy()
    while pending:
        name = pending.pop()
        selected.add(name)
        calls = set(re.findall(r"\b(\w+)\s*\(", funcs[name]))
        pending.update((calls & funcs.keys()) - selected)
    return selected


def portable(text):
    # Use upstream's C fallback for inline assembly and unaligned loads.
    text = re.sub(r"^#if(?:def NATIVE_LITTLE_ENDIAN| defined\(HAVE_INLINE_ASM\)).*?"
                  r"^#else\n(.*?)^#endif\n", r"\1", text, flags=re.M | re.S)
    text = text.replace("LOAD64_LE(", "load64_le(").replace("STORE64_LE(", "store64_le(")
    text = text.replace("    CRYPTO_ALIGN(16)\n", "")
    return text.replace("COMPILER_ASSERT(7 == sizeof blacklist / sizeof blacklist[0]);",
                        "(void) sizeof(char[7 == sizeof blacklist / sizeof blacklist[0] ? 1 : -1]);")


def render(tar):
    def read(name):
        return tar.extractfile("libsodium-1.0.22/" + name).read().decode()

    def private(name):
        return read("src/libsodium/include/sodium/private/" + name)

    def field(name):
        return read("src/libsodium/crypto_core/ed25519/ref10/" + name)

    types = private("ed25519_ref10.h")
    groups = types[types.index("typedef struct"):types.index("void ge25519_tobytes")]
    shared = functions(field("ed25519_ref10.c"))
    shared["sodium_is_zero"] = functions(read("src/libsodium/sodium/utils.c"))["sodium_is_zero"]
    # Avoid shadowing the field constant d in two independent helpers.
    for name in ("ge25519_is_canonical", "sodium_is_zero"):
        shared[name] = re.sub(r"\bd\b", "bs_r10_byte", shared[name])
    # Preserve upstream scopes and the arithmetic right shift. The latter is
    # implementation-defined in C99 and checked in the build configuration.
    shared["sodium_is_zero"] = shared["sodium_is_zero"].replace(
        "    return 1 &", "    /* cppcheck-suppress shiftNegativeLHS */\n    return 1 &")
    decode = "ge25519_frombytes_negate_vartime"
    shared[decode] = shared[decode].replace(
        "    fe25519 m_root_check,", "    /* cppcheck-suppress variableScope */\n    fe25519 m_root_check,")
    # Preserve the table dimensions and the representation conditional.
    for name in ("ge25519_cmov8_base", "ge25519_double_scalarmult_vartime"):
        shared[name] = re.sub(r'^# include "(fe_\w+/base2?\.h)"',
                              lambda m: field(m[1]).rstrip(),
                              shared[name].replace("#ifdef HAVE_TI_MODE", "#ifdef " + WIDE),
                              flags=re.M)

    def variant(rep):
        folder = "fe_" + rep + "/"
        local = functions(private("ed25519_ref10_fe_" + rep + ".h") + "\n" +
                          field(folder + "fe.h"))
        if rep == "51":
            helpers = functions(private("common.h"))
            for key in ("load64_le", "store64_le"):
                local[key] = helpers[key]
        funcs = {k: portable(v) for k, v in {**shared, **local}.items()}
        core = closure(funcs, VERIFY)
        all_used = core | closure(funcs, DERIVE)
        consts = re.findall(r"^static const fe25519 (?:d|d2|sqrtm1) = \{[^}]+\};",
                            field(folder + "constants.h"), re.M)
        if len(consts) != 3:
            raise ValueError("unexpected constants")
        decl = ("typedef __uint128_t uint128_t;\ntypedef uint64_t fe25519[5];"
                if rep == "51" else "typedef int32_t fe25519[10];")
        return decl + "\n" + "\n".join(consts), {
            k: (v, k not in core) for k, v in funcs.items() if k in all_used}

    wide_types, wide = variant("51")
    narrow_types, narrow = variant("25_5")
    common = {k: v for k, v in wide.items() if v == narrow.get(k)}
    names = wide.keys() | narrow.keys() | {
        "uint128_t", "fe25519", "ge25519_p1p1", "ge25519_p2", "ge25519_p3",
        "ge25519_cached", "ge25519_precomp", "optblocker_u8", "d", "d2", "sqrtm1",
        "X", "Y", "Z", "T", "A", "B", "L",
    }

    def emit(items, prototype):
        blocks = []
        for source, full_only in items.values():
            if prototype:
                source = source.split("{", 1)[0].rstrip() + ";"
            if full_only:
                source = f"#ifndef BISCUITS_REF10_COMPACT\n{source}\n#endif"
            blocks.append(source)
        return "\n\n".join(blocks)

    def choose(a, b):
        return f"#ifdef {WIDE}\n{a}\n#else\n{b}\n#endif"

    chunks = [choose(wide_types, narrow_types), groups.strip(),
              "#ifndef BISCUITS_REF10_COMPACT\nstatic volatile unsigned char optblocker_u8;\n#endif"]
    for prototype in (True, False):
        chunks.append(choose(*(emit({k: v for k, v in branch.items() if k not in common},
                                    prototype) for branch in (wide, narrow))))
        chunks.append(emit(common, prototype))
    code = "\n\n".join(chunks)
    if re.search(r"^#(?!ifdef BS_REF10_WIDE|ifndef BISCUITS_REF10_COMPACT|else|endif)",
                 code, re.M):
        raise ValueError("unexpected preprocessor directive")
    code = re.sub(r"\b\w+\b", lambda m: "bs_r10_" + m[0] if m[0] in names else m[0], code)
    code = "\n".join(line.rstrip() for line in code.splitlines())
    return f"""/* Generated by tools/import_ref10.py from libsodium 1.0.22.
 * SHA-256 {SHA256}
 * Portable C functions and tables. See SECURITY.md for adaptations. */
{read("LICENSE").strip()}
#ifdef BISCUITS_REF10
/* clang-format off */
/* NOLINTBEGIN */
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif

{code}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
/* NOLINTEND */
/* clang-format on */
#endif /* BISCUITS_REF10 */
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--write", action="store_true", help="replace the vendored fragment")
    args = parser.parse_args()
    with args.archive.open("rb") as stream:
        if hashlib.sha256(stream.read()).hexdigest() != SHA256:
            raise SystemExit("unexpected libsodium archive digest")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            data = render(archive).encode()
    if args.write:
        TARGET.write_bytes(data)
    elif data != TARGET.read_bytes():
        raise SystemExit("ref10 fragment differs from the pinned import")
    print("ref10", hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main()
