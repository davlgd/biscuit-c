"""Build a test application under build/. Never open a serial port."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "build/esp32c5"
SAMPLES = ROOT / "vendor/biscuit-spec/samples/current"
PROFILES = {
    "legacy": ["BISCUITS_TWEETNACL"],
    "full": [],
    "compact": ["BISCUITS_REF10", "BISCUITS_REF10_COMPACT"],
}
EXPECTED = {
    "test020_sealed.bc": "5e082ea00d18d2c2a03a13456b3bf30f4da2f1953c42cf450b81e7cfc9b7a67c",
    "test001_basic.bc": "b5a57cecae570137304ab5e01574c51fcc7beafc03019b0ae6de33a9810c41dd",
}
KEY = "1055c750b1a1505937af1537c626ba3263995c33a64758aaafb1275b0312e284"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def put(path, data):
    if not path.exists() or path.read_bytes() != data:
        path.write_bytes(data)


def prepare(profile):
    project = OUT / profile
    main = project / "main"
    main.mkdir(parents=True, exist_ok=True)
    for name in ("CMakeLists.txt", "sdkconfig.defaults"):
        put(project / name, (HERE / name).read_bytes())
    for path in (ROOT / "biscuits.h", HERE / "probe.c"):
        put(main / path.name, path.read_bytes())
    put(main / "CMakeLists.txt", (HERE / "main.cmake").read_bytes())
    lines = [f'#define PROFILE "{profile}"',
             "#define BS_PARSE_SCRATCH 32", "#define BS_RE_MAX_INSTS 64"]
    lines.extend("#define " + flag for flag in PROFILES[profile])
    data = {"root_key": bytes.fromhex(KEY)}
    for name, file in zip(("sealed", "open_proof"), EXPECTED):
        token = (SAMPLES / file).read_bytes()
        if hashlib.sha256(token).hexdigest() != EXPECTED[file]:
            raise ValueError(f"Unexpected sample {file}")
        data[name] = token
    for name, blob in data.items():
        values = ",".join(str(byte) for byte in blob)
        lines.append(f"static const uint8_t {name}[] = {{{values}}};")
    put(main / "fixtures.h", ("\n".join(lines) + "\n").encode())
    return project


def build(profile):
    project = prepare(profile)
    manifest = project / "manifest.json"
    manifest.unlink(missing_ok=True)
    env = dict(os.environ, IDF_TARGET="esp32c5")
    subprocess.run(["idf.py", "build"], cwd=project, env=env, check=True)
    image = project / "build/bs09.bin"
    info = {
        "profile": profile,
        "samples": EXPECTED,
        "header": digest(project / "main/biscuits.h"),
        "config": digest(project / "sdkconfig"),
        "elf": digest(project / "build/bs09.elf"),
        "image": digest(image),
        "loader": digest(project / "build/bootloader/bootloader.bin"),
        "partitions": digest(project / "build/partition_table/partition-table.bin"),
        "source": digest(project / "main/probe.c"),
        "fixtures": digest(project / "main/fixtures.h"),
        "bytes": image.stat().st_size,
    }
    manifest.write_text(json.dumps(info, indent=2) + "\n")
    print(json.dumps(info), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES)
    args = parser.parse_args()
    version = subprocess.check_output(["idf.py", "--version"], text=True).strip()
    if version != "ESP-IDF v6.1.1":
        raise SystemExit(f"Use ESP-IDF v6.1.1, found {version}")
    for selected in ([args.profile] if args.profile else PROFILES):
        build(selected)
