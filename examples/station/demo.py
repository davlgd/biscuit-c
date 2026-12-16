"""Local station dashboard. Only the ESP32 decides and samples its sensor."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
from threading import Lock
import time

WEB = Path(__file__).resolve().parent / "web"
TOKENS = json.loads((WEB / "tokens.json").read_text())
ACTIONS = ("read", "record", "open", "revoke")
HOST = "127.0.0.1"
PORT = 8765
ADDRESS = f"{HOST}:{PORT}"
FIELDS = ("us", "peak", "failed", "stack", "window", "revoked", "temp", "count", "last")


def connect(port):
    import serial
    usb = serial.Serial(port=None, baudrate=115200, timeout=0.25, write_timeout=2)
    usb.dtr = usb.rts = False
    usb.port = port
    usb.open()
    return usb


def call(link, op="ping", role=None):
    """Single request in flight. Never retry a write with unknown outcome."""
    nonce = secrets.token_hex(4)
    if op == "ping":
        payload = ""
    else:
        if role not in TOKENS or op not in ACTIONS:
            raise ValueError("unknown fixture or action")
        payload = " " + TOKENS[role]["hex"]
    frame = f"C5 {nonce} {op}{payload}\n".encode("ascii")
    if len(frame) > 1568 or link.write(frame) != len(frame):
        raise OSError("incomplete frame")
    deadline = time.monotonic() + 3
    data = b""
    while time.monotonic() < deadline:
        data += link.readline(256)
        if len(data) > 512:
            raise OSError("oversize response")
        if not data.endswith(b"\n"):
            continue
        row = data.split()
        data = b""
        if row[:2] != [b"C5", nonce.encode("ascii")]:
            continue
        if len(row) != 3 + len(FIELDS):
            raise OSError("incomplete response")
        status = row[2].decode("ascii")
        if status not in ("ready", "allow", "deny", "revoked", "error", "sensor", "full"):
            raise OSError("unknown status")
        if (op == "ping") != (status == "ready"):
            raise OSError("mismatched reply")
        metrics = dict(zip(FIELDS, map(int, row[3:])))
        return {"status": status, **metrics}
    raise TimeoutError("no response from station")


class Dashboard(BaseHTTPRequestHandler):
    def answer(self, code, body=b"", mime="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        files = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
                 "/app.js": ("app.js", "text/javascript"), "/tokens.json": ("tokens.json", "application/json")}
        if self.headers.get("Host") != ADDRESS or self.path not in files:
            return self.answer(404)
        name, mime = files[self.path]
        self.answer(200, (WEB / name).read_bytes(), mime)

    def do_POST(self):
        if (self.headers.get("Host") != ADDRESS or
                self.headers.get("Origin") != f"http://{ADDRESS}" or
                self.headers.get("X-Station") != "1" or
                self.headers.get("Content-Length", "0") != "0"):
            return self.answer(403)
        parts = self.path.split("/")
        if parts == ["", "ping"]:
            op, role = "ping", None
        elif (len(parts) == 3 and parts[0] == "" and
              parts[1] in TOKENS and parts[2] in ACTIONS):
            _, role, op = parts
        else:
            return self.answer(404)
        # A browser can pre-open extra connections. Never queue another action
        # behind a possibly timed-out USB write.
        if not self.server.gate.acquire(blocking=False):
            return self.answer(409)
        try:
            result = call(self.server.link, op, role)
        except (OSError, ValueError):
            return self.answer(503)
        finally:
            self.server.gate.release()
        self.answer(200, json.dumps(result).encode(), "application/json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="USB Serial/JTAG device")
    args = parser.parse_args()
    with connect(args.port) as usb, ThreadingHTTPServer((HOST, PORT), Dashboard) as server:
        server.link = usb
        server.gate = Lock()
        call(usb)
        print(f"ESP32-C5 ready at http://{ADDRESS}/  (Ctrl-C to quit)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
