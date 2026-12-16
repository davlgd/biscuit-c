"""Exercise the same station protocol on a host test process or a fresh C5."""
import argparse
import contextlib
import select
import subprocess
import time

from demo import ACTIONS, call, connect


class Host:
    def __init__(self, process):
        self.write = process.stdin.write
        self.output = process.stdout

    def readline(self, limit):
        if not select.select([self.output], [], [], 2)[0]:
            raise TimeoutError("host test process stopped replying")
        return self.output.readline(limit)


def run(link, physical):
    assert not call(link)["revoked"], "reset the station before the walkthrough"
    samples = []

    def expect(role, op, status):
        result = call(link, op, role)
        assert result["status"] == status, (role, op, result, status)
        assert 0 < result["peak"] <= 32768
        if physical:
            assert 0 < result["stack"] < 16384 and result["us"] > 0
        if status != "allow" or op not in ("read", "record"):
            assert result["count"] == result["last"] == result["temp"] == 0
        if status == "deny":
            assert result["failed"] > 0
        samples.append(result)
        return result

    # A discarded frame cannot consume the next one.
    if not physical:
        link.write(b"!" * 1600 + b"\n" + b"C5 12345678 ping\x00\n")
    assert call(link)["window"] == 0
    assert expect("owner", "read", "allow")["count"] == 0
    for role, grants in [("visitor", ()), ("reader", ("read",)),
                         ("team", ("read", "record"))]:
        for op in ACTIONS:
            expect(role, op, "allow" if op in grants else "deny")
    saved = expect("owner", "record", "allow")
    assert saved["count"] == 2 and saved["last"] == saved["temp"]
    expect("reader", "record", "deny")
    if not physical:
        link.write(b"TEST sensor\n")
        expect("owner", "record", "sensor")
        link.write(b"TEST sensor\n")
    current = expect("reader", "read", "allow")
    assert current["count"] == 2 and current["last"] == saved["last"]
    assert expect("owner", "open", "allow")["window"] > 29000
    for op in ACTIONS:
        expect("visitor", op, "allow" if op == "read" else "deny")
    if physical:
        print("Waiting for the on-board access window to close", flush=True)
        time.sleep(30.1)
    else:
        link.write(b"TEST near\n")
        assert expect("visitor", "read", "allow")["window"] == 1
        link.write(b"TEST expire\n")
    assert expect("visitor", "read", "deny")["window"] == 0
    expect("owner", "open", "allow")
    expect("visitor", "read", "allow")
    assert expect("owner", "revoke", "allow")["revoked"]
    expect("owner", "open", "allow")
    for role in ("team", "reader", "visitor"):
        for op in ACTIONS:
            expect(role, op, "revoked")
    assert expect("owner", "read", "allow")["count"] == 2
    print(len(samples), "decisions, peak", max(x["peak"] for x in samples),
          "stack free", min(x["stack"] for x in samples), "bytes")


def main():
    if not __debug__:
        raise RuntimeError("run without -O so test assertions are active")
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--host")
    source.add_argument("--port", help="dedicated board, reset before and after the test")
    args = parser.parse_args()
    if args.port:
        with connect(args.port) as usb:
            run(usb, True)
    else:
        with subprocess.Popen([args.host], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              bufsize=0) as process:
            with contextlib.closing(process.stdin):
                run(Host(process), False)
            assert process.wait(timeout=3) == 0


if __name__ == "__main__":
    main()
