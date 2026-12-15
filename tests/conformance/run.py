#!/usr/bin/env python3
"""Run the official Biscuit conformance suite against any implementation.

Each suite ships binary tokens and expected outcomes. This runner drives
it through a *shim* -- a small program that speaks the protocol described in
tests/conformance/README.md. The shim is the only implementation-specific
part, so the same runner scores biscuits.h, biscuit-rust, or anything else.

Scoring is tiered. An implementation that decodes tokens but cannot yet
authorize them scores on the decode and signature tiers rather than reporting
a flat zero, which is what makes this usable as a development signal instead
of a release gate that only turns green on the last day.

  run.py --ed25519-only --shim build/conformance_shim
  run.py --shim ./my_shim --filter expressions --verbose
"""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "vendor" / "biscuit-spec" / "samples" / "current"

# Only tiers with an expected result and shim support can be compared.
TIERS = ("decode", "revocation_ids", "signatures", "blocks", "authorize")

# The Ed25519 build must explicitly reject these algorithms.
KNOWN_UNSUPPORTED = {
    "test036_secp256r1.bc",
    "test037_secp256r1_third_party.bc",
    "test040_secp384r1.bc",
    "test041_secp384r1_third_party.bc",
}

# Only these error kinds mean the token never decoded. A `signature` error is
# the opposite: the token decoded perfectly and then failed verification.
DECODE_FAILURE_KINDS = frozenset({"format"})

# The sample file records Rust's error enum. A C implementation should not be
# forced to reproduce another language's struct shapes, so both sides speak
# this canonical vocabulary instead. It is derived from the specification, not
# from any implementation.
class UnknownExpectation(Exception):
    """The sample file used an error the runner has no canonical name for."""


# Derived from the specification's error taxonomy, not from any one
# implementation's enum. Adding a row is a deliberate act; meeting a pair that
# is not here is a runner failure, never a silently-scored pass.
ERROR_KINDS = {
    ("Format", "Signature"): "signature",
    ("Format", "InvalidSignatureSize"): "format",
    ("Format", "BlockSignatureDeserializationError"): "format",
    ("Format", "BlockDeserializationError"): "format",
    ("Format", "DeserializationError"): "format",
    ("Format", "InvalidKeySize"): "format",
    ("Format", "InvalidKey"): "format",
    ("Format", "UnknownPublicKey"): "format",
    ("Format", "UnknownSymbol"): "format",
    ("Format", "Version"): "format",
    ("FailedLogic", "Unauthorized"): "unauthorized",
    ("FailedLogic", "InvalidBlockRule"): "invalid_block_rule",
    ("FailedLogic", "NoMatchingPolicy"): "no_matching_policy",
    ("Execution", "Overflow"): "overflow",
    ("Execution", "ShadowedVariable"): "shadowed_variable",
    ("Execution", "InvalidType"): "invalid_type",
    ("Execution", "Timeout"): "timeout",
    ("Execution", "TooManyFacts"): "too_many_facts",
    ("Execution", "TooManyIterations"): "too_many_iterations",
}


def snake_case(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


TAGGED_ERRORS = {
    (snake_case(family), snake_case(kind)): outcome
    for (family, kind), outcome in ERROR_KINDS.items()
}


def canonical_error(err: dict) -> str:
    """Map one `result.Err` object from samples.json to a canonical kind."""
    if not isinstance(err, dict) or len(err) != 1:
        raise UnknownExpectation(repr(err)[:80])
    family, body = next(iter(err.items()))
    inner = next(iter(body)) if isinstance(body, dict) and body else body

    kind = ERROR_KINDS.get((family, inner))
    if kind is None:
        raise UnknownExpectation(f"{family}/{inner}")
    return kind


def expected_outcome(validation: dict) -> dict:
    """Reduce an expected result to what an implementation must agree on."""
    result = validation["result"]
    # biscuit-auth 7 uses adjacently tagged enums, including for failed
    # checks. Keep the old format for the independent specification suite.
    if "type" in result:
        if result["type"] == "ok":
            return {"ok": True, "policy": result["value"]}
        if result["type"] != "err":
            raise UnknownExpectation(result["type"])
        err = result["value"]
        body = err["value"]
        key = (err["type"], body["type"])
        if key not in TAGGED_ERRORS:
            raise UnknownExpectation("/".join(key))
        out = {"ok": False, "kind": TAGGED_ERRORS[key]}
        if out["kind"] == "unauthorized":
            out["failed_checks"] = sorted(
                check["value"]["rule"] for check in body["value"]["checks"]
            )
        return out

    if "Ok" in result:
        return {"ok": True, "policy": result["Ok"]}

    err = result["Err"]
    out = {"ok": False, "kind": canonical_error(err)}
    # For an unauthorized token, which checks failed is the interesting part:
    # agreeing on "denied" while disagreeing on why means the Datalog engine
    # is wrong in a way that will bite on a token nobody tested.
    body = err.get("FailedLogic", {})
    if isinstance(body, dict) and "Unauthorized" in body:
        checks = body["Unauthorized"].get("checks", [])
        out["failed_checks"] = sorted(
            rule
            for c in checks
            for kind in c.values()
            if isinstance(kind, dict)
            for key, rule in kind.items()
            if key == "rule"
        )
    return out


class Shim:
    """A subprocess that answers the conformance protocol."""

    def __init__(self, path: pathlib.Path):
        self.path = path
        self.peak = 0
        self.capabilities = frozenset()

    def probe(self) -> None:
        out = self._run(["--capabilities"])
        self.capabilities = frozenset(out.get("capabilities", []))

    def evaluate(self, token: pathlib.Path, root_key: str,
                 authorizer: str) -> dict:
        return self._run(
            ["--token", str(token), "--root-key", root_key,
             "--authorizer-stdin"],
            stdin=authorizer,
        )

    def expect(self, token, root_key, authorizer, flags, expected):
        command = [str(self.path), "--token", str(token), "--root-key", root_key,
                   "--authorizer-stdin", *flags]
        proc = subprocess.run(command, input=authorizer, text=True,
                              capture_output=True, timeout=15, check=True)
        if proc.stdout.strip() != expected:
            raise ValueError(f"{token.name}: expected {expected}, got {proc.stdout.strip()}")

    def _run(self, args, stdin: str = "") -> dict:
        try:
            proc = subprocess.run(
                [str(self.path), *args],
                input=stdin,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except FileNotFoundError:
            sys.exit(f"conformance: no shim at {self.path} (run 'make conformance')")
        except subprocess.TimeoutExpired:
            return {"_shim_error": "timeout"}

        if proc.returncode != 0:
            return {"_shim_error": f"exit {proc.returncode}: {proc.stderr.strip()[:200]}"}
        try:
            if os.environ.get("SHIM_TRACE") and "--token" in args:
                hit = re.search(r"^arena_peak=(\d+)$", proc.stderr, re.MULTILINE)
                if hit is None:
                    return {"_shim_error": "missing arena measurement"}
                self.peak = max(self.peak, int(hit.group(1)))
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            return {"_shim_error": f"invalid JSON: {exc}"}


def compare(tier: str, expected, actual) -> tuple:
    """Return (passed, detail). detail is only meaningful on failure."""
    if tier == "decode":
        want_ok = expected["ok"] or expected.get("kind") not in DECODE_FAILURE_KINDS
        got_ok = actual.get("decode") == "ok"
        if want_ok != got_ok:
            return False, f"expected decode {'ok' if want_ok else 'failure'}, got {actual.get('decode')!r}"
        return True, ""

    if tier == "revocation_ids":
        # The sample file records revocation identifiers only for tokens that
        # got past signature verification; for the rest the list is empty and
        # carries no information, so there is nothing to compare against.
        if not expected["revocation_ids"]:
            return None, "sample records no revocation ids for this case"
        want = [i.lower() for i in expected["revocation_ids"]]
        got = [str(i).lower() for i in actual.get("revocation_ids", [])]
        if want != got:
            return False, f"expected {want}, got {got}"
        return True, ""

    if tier == "signatures":
        # A token that never decoded has no chain to check.
        if not expected["ok"] and expected.get("kind") in DECODE_FAILURE_KINDS:
            return None, "the token does not decode, so there is no chain"
        want_ok = expected["ok"] or expected.get("kind") != "signature"
        got = actual.get("signatures")
        got_ok = got == "ok"
        if want_ok != got_ok:
            return False, (f"expected the signature chain to "
                           f"{'verify' if want_ok else 'fail'}, got {got!r}")
        return True, ""

    if tier == "blocks":
        # For a token the sample expects to fail at the format or signature
        # level, `token[].code` describes the block contents as minted, not as
        # transmitted: test006 reorders the blocks and test003 truncates a
        # signature, so the bytes on the wire no longer match the listing.
        # Comparing against it there would score a correct reader as wrong.
        if not expected["ok"] and expected.get("kind") in DECODE_FAILURE_KINDS | {"signature"}:
            return None, "sample lists the token as minted, not as transmitted"
        want = expected["blocks"]
        got = actual.get("blocks", [])
        if len(want) != len(got):
            return False, f"expected {len(want)} blocks, got {len(got)}"
        for i, (w, g) in enumerate(zip(want, got)):
            if w.strip() != str(g).strip():
                return False, f"block {i} datalog differs:\n  want: {w.strip()!r}\n  got:  {g.strip()!r}"
        return True, ""

    if tier == "authorize":
        want, got = expected["outcome"], actual.get("result")
        if not isinstance(got, dict):
            return False, f"no result reported (got {got!r})"
        if want["ok"] != bool(got.get("ok")):
            return False, f"expected ok={want['ok']}, got ok={got.get('ok')}"
        if want["ok"]:
            if want["policy"] != got.get("policy"):
                return False, f"expected policy {want['policy']}, got {got.get('policy')}"
        else:
            if want["kind"] != got.get("kind"):
                return False, f"expected error {want['kind']!r}, got {got.get('kind')!r}"
            if "failed_checks" in want:
                g = sorted(str(c) for c in got.get("failed_checks", []))
                if want["failed_checks"] != g:
                    return False, f"failed checks differ:\n  want: {want['failed_checks']}\n  got:  {g}"
        return True, ""

    raise AssertionError(f"unknown tier {tier}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--shim", default=str(ROOT / "build" / "conformance_shim"))
    ap.add_argument("--samples", type=pathlib.Path, default=SAMPLES,
                    help="directory containing samples.json and .bc files")
    ap.add_argument("--p384", action="store_true",
                    help="compare P-384 and require P-256 rejection")
    ap.add_argument("--ed25519-only", action="store_true",
                    help="require explicit unsupported results for ECDSA")
    ap.add_argument("--filter", default="", help="substring match on the test title or filename")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--json", metavar="FILE", help="write a machine-readable report")
    args = ap.parse_args()

    samples_file = args.samples / "samples.json"
    if not samples_file.is_file():
        hint = "\n  Run: git submodule update --init --depth 1" if args.samples == SAMPLES else ""
        sys.exit(f"conformance: missing {samples_file}{hint}")
    suite = json.loads(samples_file.read_text())
    root_key = suite["root_public_key"]

    shim = Shim(pathlib.Path(args.shim))
    shim.probe()
    missing = set(TIERS) - shim.capabilities
    if missing:
        sys.exit(f"conformance: missing shim capabilities: {sorted(missing)}")

    cases, report = [], []
    for tc in suite["testcases"]:
        if args.filter and args.filter not in tc["title"] and args.filter not in tc["filename"]:
            continue
        for name, validation in tc["validations"].items():
            cases.append((tc, name, validation))

    if not cases:
        sys.exit("conformance: no matching validations")
    n = 0
    tally = {t: [0, 0, 0, 0] for t in TIERS}  # pass, fail, skip, unsupported
    for tc, vname, validation in cases:
        token = args.samples / tc["filename"]
        actual = shim.evaluate(token, root_key, validation["authorizer_code"])
        label = f"{tc['filename']}[{vname or 'default'}]"

        try:
            outcome = expected_outcome(validation)
        except UnknownExpectation as exc:
            n += 1
            print(f"not ok {n} - {label} # runner does not know the expected "
                  f"error {exc}; add it to ERROR_KINDS")
            for t in TIERS:
                tally[t][1] += 1
            continue

        expected = {
            "outcome": outcome,
            "revocation_ids": validation["revocation_ids"],
            "blocks": [b.get("code", "") for b in tc["token"]],
        }
        expected.update(expected["outcome"])

        unsupported = (args.ed25519_only or (args.p384 and "secp256r1" in tc["filename"])) and tc["filename"] in KNOWN_UNSUPPORTED

        if "_shim_error" in actual:
            n += 1
            print(f"not ok {n} - {label} # shim error: {actual['_shim_error']}")
            for t in TIERS:
                tally[t][1] += 1
            continue

        if not unsupported and tc["filename"] in KNOWN_UNSUPPORTED:
            # Compare the exact primary IDs, then test each Rust alias
            # through the revocation API. Older fixtures only list primaries.
            ids = validation["revocation_ids"]
            primary_count = len(tc["token"])
            tagged = "type" in validation["result"]
            expected_count = primary_count + int(tagged)
            if len(ids) != expected_count or len(set(ids)) != expected_count:
                raise ValueError(f"{label}: unexpected identifier count")
            expected["revocation_ids"] = ids[:primary_count]
            for record in ids:
                shim.expect(token, root_key, validation["authorizer_code"],
                            ["--revoked", record], "revoked")
            shim.expect(token, root_key, validation["authorizer_code"],
                        ["--restrict-ed"], "disabled")
            third = tc["token"][-1].get("external_key")
            if third:
                # The policy can see the third-party fact only through the
                # precise signing key. Use the other compressed point as a control.
                scheme, point = third.split("/")
                other = scheme + "/" + ("03" if point[:2] == "02" else "02") + point[2:]
                facts = 'resource("file1"); operation("read"); '
                for key, decision in ((third, "allow 0"), (other, "deny")):
                    source = facts + f"allow if from_third(true) trusting {key};"
                    shim.expect(token, root_key, source, ["--probe"], decision)

        if unsupported:
            n += 1
            rejected = (isinstance(actual.get("decode"), dict) and
                        actual.get("result") == {"ok": False, "kind": "unsupported"})
            print(f"{'ok' if rejected else 'not ok'} {n} - {label} explicit ECDSA rejection")
            report.append({"case": label, "tier": "unsupported", "passed": rejected,
                           "detail": "" if rejected else "expected explicit ECDSA rejection"})
            for tier in TIERS:
                tally[tier][3 if rejected else 1] += 1
            continue

        for tier in TIERS:
            n += 1
            if tier not in shim.capabilities:
                tally[tier][2] += 1
                print(f"ok {n} - {label} {tier} # SKIP not implemented")
                continue

            passed, detail = compare(tier, expected, actual)
            if passed is None:  # the sample carries nothing to compare
                tally[tier][2] += 1
                print(f"ok {n} - {label} {tier} # SKIP {detail}")
                continue

            tally[tier][0 if passed else 1] += 1
            print(f"{'ok' if passed else 'not ok'} {n} - {label} {tier}")
            if not passed:
                for line in detail.splitlines():
                    print(f"#   {line}")
            report.append({"case": label, "tier": tier,
                           "passed": passed, "detail": detail})

    if os.environ.get("SHIM_TRACE"):
        print(f"# one-call arena peak {shim.peak} bytes")
        print(f"# largest token {max((args.samples / t['filename']).stat().st_size for t, _, _ in cases)} bytes")
        print(f"# longest authorizer {max(len(v['authorizer_code'].encode()) for _, _, v in cases)} bytes")
    print(f"1..{n}")
    print("#")
    print("# tier              pass  fail  skip  unsupported")
    for t in TIERS:
        p, f, s, d = tally[t]
        print(f"# {t:<17} {p:>4}  {f:>4}  {s:>4}  {d:>4}")

    full = sum(1 for tc in suite["testcases"]) if not args.filter else len(
        {c[0]["filename"] for c in cases})
    scored = tally["authorize"][0]
    excluded = tally["authorize"][3]
    print(f"#\n# conformance: {scored}/{len(cases) - excluded} authorization outcomes matched "
          f"across {full} sample tokens ({excluded} unsupported validations)")

    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(
            {"tally": tally, "results": report}, indent=2))

    return 1 if any(tally[t][1] for t in TIERS) else 0


if __name__ == "__main__":
    sys.exit(main())
