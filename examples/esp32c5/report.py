"""Verify three local firmware manifests and decode complete BS09 serial reports."""
import argparse
import json
from pathlib import Path
import re
import statistics
import zlib

from build import EXPECTED, HERE, OUT, PROFILES, ROOT, digest

VERSION, = re.findall(r'^#define BS_VERSION_STRING "([0-9]+[.][0-9]+[.][0-9]+)"$',
                      (ROOT / "biscuit.h").read_text(), re.MULTILINE)
ORDER = ((0, 0), (0, 1), (1, 1), (1, 0), (2, 0), (2, 1))
PHASE = ("offline", "station", "loopback")
FIELDS = ("before", "reserved", "minimum", "largest", "after", "peak",
          "stack_free", "udp", "overlap", "elapsed_us")


def manifests():
    result = {}
    for profile in PROFILES:
        project = OUT / profile
        info = json.loads((project / "manifest.json").read_text())
        paths = {
            "header": ROOT / "biscuit.h",
            "source": HERE / "probe.c",
            "fixtures": project / "main/fixtures.h",
            "config": project / "sdkconfig",
            "elf": project / "build/bs09.elf",
            "image": project / "build/bs09.bin",
            "loader": project / "build/bootloader/bootloader.bin",
            "partitions": project / "build/partition_table/partition-table.bin",
        }
        if (info["profile"] != profile or info["samples"] != EXPECTED or
                info["bytes"] != paths["image"].stat().st_size or
                any(info[key] != digest(path) for key, path in paths.items()) or
                bytes.fromhex(info["elf"]) not in paths["image"].read_bytes() or
                digest(project / "main/biscuit.h") != info["header"] or
                digest(project / "main/probe.c") != info["source"]):
            raise ValueError(f"{profile}: stale build or mismatched manifest")
        result[profile] = info
    for field in ("elf", "image", "fixtures", "config", "partitions"):
        distinct = len({item[field] for item in result.values()})
        if distinct != (1 if field in ("config", "partitions") else len(PROFILES)):
            raise ValueError(f"unexpected {field} across profiles")
    return result


def summarize(values):
    ordered = sorted(values)
    return {"median_us": statistics.median(values),
            "p95_us": ordered[(95 * len(values) - 1) // 100],
            "max_us": max(values)}


def decode_case(line, expected):
    body, separator, checksum = line.rpartition(" ")
    if not separator or checksum != f"{zlib.crc32(body.encode()):08x}":
        raise ValueError("case checksum mismatch")
    words = body.split()
    if (len(words) != 4 + len(FIELDS) + 80 or words[:2] != ["BS09", "CASE"]
            or any(not w.isascii() or not w.isdecimal() or len(w) > 12
                   for w in words[2:])):
        raise ValueError("invalid case record")
    phase, token, *data = map(int, words[2:])
    if (phase, token) != expected:
        raise ValueError("unexpected phase or input")
    metrics = dict(zip(FIELDS, data))
    times = data[len(FIELDS):]
    if (min(times) <= 0 or max(times) > 0xffffffff or
            not sum(times) <= metrics["elapsed_us"] <= 180_000_000 or
            not 0 < metrics["peak"] <= 32768 or
            not 0 < metrics["stack_free"] < 16384 or
            not 0 < metrics["largest"] <= metrics["reserved"] or
            not 0 < metrics["minimum"] <= metrics["reserved"] or
            not all(0 < metrics[key] <= 1024 * 1024 for key in FIELDS[:5]) or
            metrics["overlap"] > min(80, metrics["udp"]) or
            (phase == 2) != (metrics["udp"] > 0)):
        raise ValueError("inconsistent time, memory or traffic report")
    return dict(metrics, phase=PHASE[phase], token=("sealed", "open")[token],
                read=summarize(times[::2]), write=summarize(times[1::2]),
                series_per_second=round(80_000_000 / metrics["elapsed_us"], 2))


def decode(lines, info):
    expected = f"BS09 BEGIN {info['profile']} {VERSION} {info['elf']}"
    started = False
    done = False
    cases = []
    for line in lines:
        if not line.startswith("BS09 "):
            if started and line.strip():
                raise ValueError("unexpected console output after start")
            continue
        if not started and line == expected:
            started = True
        elif started and not done and len(cases) < len(ORDER):
            cases.append(decode_case(line, ORDER[len(cases)]))
        elif started and not done and line == "BS09 END":
            done = True
        else:
            raise ValueError("wrong binary, duplicate or incomplete report")
    if not done:
        raise ValueError("missing report or end marker")
    return {"build": info, "cases": cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, help="directory with one PROFILE.log per image")
    args = parser.parse_args()
    builds = manifests()
    if args.logs:
        result = {}
        for profile, info in builds.items():
            log = args.logs / f"{profile}.log"
            if log.stat().st_size > 256 * 1024:
                raise ValueError("oversized log")
            result[profile] = decode(log.read_text(errors="replace").splitlines(), info)
    else:
        result = builds
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
