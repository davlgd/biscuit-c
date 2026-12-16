"""Compare live Rust decisions with the C adapter on verified public fixtures."""
import collections
import json
import pathlib
import subprocess
import sys

from run import KNOWN_UNSUPPORTED, Shim, compare, expected_outcome


def main():
    reference, build, *suites = map(pathlib.Path, sys.argv[1:])
    shims = {name: Shim(build / name) for name in
             ("profile-default", "profile-small", "profile-ref10-legacy", "provider", "provider-full")}
    for width in ("25", "51"):
        for derivation in ("full", "compact"):
            name = f"profile-ref10-{width}-{derivation}"
            shims[name] = Shim(build / name)
    if len(suites) != 2:
        raise ValueError("Both pinned suites are required")
    for suite, expected in zip(suites, (50, 54)):
        counts = collections.Counter()
        cases = json.loads((suite / "samples.json").read_text())
        key = cases["root_public_key"]
        for case in cases["testcases"]:
            token = suite / case["filename"]
            for name, validation in case["validations"].items():
                label = f"{token.name}[{name}]"
                code = validation["authorizer_code"]
                proc = subprocess.run([reference, token, key], text=True,
                                      input=code, capture_output=True,
                                      timeout=15, check=True)
                rust = json.loads(proc.stdout)
                outcome = expected_outcome(rust)
                if outcome != expected_outcome(validation):
                    raise ValueError(f"{label}: Rust differs from recorded result {outcome}")
                if rust["stage"] not in ("verify", "authorize"):
                    raise ValueError(f"{label}: unknown reference stage")
                counts[rust["stage"]] += 1
                policy = None
                if outcome.get("kind") in ("unauthorized", "no_matching_policy"):
                    logic = rust["result"]["value"]["value"]["value"]
                    policy = logic.get("policy")
                    outcome["failed_checks"] = sorted(
                        item["value"]["rule"] for item in logic["checks"]
                    )
                for profile, shim in shims.items():
                    actual = shim.evaluate(token, key, code)
                    ec = token.name in KNOWN_UNSUPPORTED
                    excluded = ec and (profile.startswith("profile-") or
                                       (profile == "provider" and "secp256" in token.name))
                    if excluded:
                        if actual.get("result") != {"ok": False, "kind": "unsupported"}:
                            raise ValueError(f"{label} {profile}: expected unsupported")
                        counts["excluded"] += 1
                        continue
                    ok, detail = compare("authorize", {"outcome": outcome}, actual)
                    if not ok:
                        raise ValueError(f"{label} {profile}: {detail}")
                    if actual["result"].get("matched") != policy:
                        raise ValueError(f"{label} {profile}: matched policy differs")
                    verified = actual.get("signatures") == "ok"
                    if verified != (rust["stage"] == "authorize"):
                        raise ValueError(f"{label} {profile}: verification stage differs")
                    if verified:
                        if actual.get("sealed") != rust["sealed"]:
                            raise ValueError(f"{label} {profile}: proof form differs")
                        n = len(case["token"])
                        if len(rust["ids"]) != n + int(ec):
                            raise ValueError(f"{label}: unexpected identifier count")
                        if rust["ids"][:n] != actual.get("revocation_ids"):
                            raise ValueError(f"{label} {profile}: primary identifiers differ")
                        for record in rust["ids"][n:]:
                            shim.expect(token, key, code, ["--revoked", record], "revoked")
                        counts["aliases"] += len(rust["ids"]) - n
                    counts[profile] += 1
        if counts["provider-full"] != expected:
            raise ValueError(f"Expected {expected} cases in {suite}")
        print("  DIFFERENTIAL", suite, dict(counts))


if __name__ == "__main__":
    main()
