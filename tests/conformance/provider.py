"""Check ephemeral Rust tokens using the C request API. The temporary directory is removed on exit."""
import pathlib
import subprocess
import sys
import tempfile
from run import Shim


def main():
    shim = Shim(pathlib.Path(sys.argv[1]))
    seen = set()
    with tempfile.TemporaryDirectory() as work:
        path = pathlib.Path(work) / "provider.bc"
        reference = subprocess.run([sys.argv[2]], check=True, text=True, capture_output=True)
        for line in reference.stdout.splitlines():
            name, key, data, policy, identifiers, other = line.strip().split("\t")
            path.write_bytes(bytes.fromhex(data))
            alg = {98: "384", 66: "256"}[len(key)]
            flags = ["--root-p" + alg]
            code = "allow if true;"
            shim.expect(path, key, code, flags, "allow " + policy)
            shim.expect(path, other, code, flags, "signature")
            shim.expect(path, key, f"allow if true trusting secp{alg}r1/{key};",
                        flags, "allow " + policy)
            shim.expect(path, key, code, flags + ["--restrict-ed"], "disabled")
            shim.expect(path, key, code, flags + ["--revoked", "30" + "00" * 63], "allow " + policy)
            records = identifiers.split(",")
            count = 4 if name.startswith("mixed") else 2
            if len(records) != count or len(set(records)) != count:
                raise ValueError(f"{name}: unexpected revocation identifiers")
            for record in records:
                shim.expect(path, key, code, flags + ["--revoked", record], "revoked")
            print("  REFERENCE", alg, name, "decision and revocation matched")
            if name == "open":
                # In these reference tokens the final field is the open proof.
                wrong = bytearray(path.read_bytes())
                wrong[-1] ^= 1
                path.write_bytes(wrong)
                shim.expect(path, key, code, flags, "signature")
            seen.add((alg, name))
    names = ("open", "sealed", "mixed", "mixed-sealed")
    if seen != {(alg, name) for alg in ("384", "256") for name in names}:
        sys.exit("Missing reference cases")


if __name__ == "__main__":
    main()
