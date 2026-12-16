"""Offline end-to-end examples. The two C processes use scripted peripherals."""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from demo import OUT, issue, transfer


class Workshop(unittest.TestCase):
    def setUp(self):
        self.boards = {}
        for name in "AB":
            p = subprocess.Popen(
                [OUT / ("host-" + name)],
                text=True,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            )
            self.boards[name] = p
            self.addCleanup(self.stop, p)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.public = Path(tmp.name)
        shutil.copyfile(OUT / "public.bin", self.public / "public.bin")
        self.root = issue({"action": "issue", "rights": ["read", "record", "open"]})

    def stop(self, p):
        p.stdin.close()
        p.stdout.close()
        self.assertEqual(p.wait(timeout=3), 0)

    def send(self, line, board="A"):
        p = self.boards[board]
        p.stdin.write(line + "\n")
        p.stdin.flush()

    def expect(self, op, token, status, board="A"):
        self.send(
            op + " " + (token["share"] if isinstance(token, dict) else token), board
        )
        result = json.loads(self.boards[board].stdout.readline())
        self.assertEqual((result["station"], result["status"]), (board, status))
        if status != "allow":
            self.assertEqual(
                (result["temp"], result["count"], result["last"]), (0, 0, 0)
            )
        return result

    def child(self, parent, rule):
        child = issue(
            {"action": "append", "token": parent["token"], "rule": rule}, self.public
        )
        self.assertEqual(child["blocks"][:-1], parent["blocks"])
        return child

    def test_roundtrip(self):
        child = self.child(self.root, "reader")
        self.expect("read", child["token"], "invalid")
        self.expect("read", "a" * 2049, "invalid")
        self.expect("read", "", "invalid")
        for key in ("token", "share"):
            file = self.public / "demo.biscuit"
            file.write_text(child[key])
            copy = issue({"action": "inspect", "token": file.read_text()}, self.public)
            self.assertEqual(copy["blocks"], child["blocks"])
            self.assertEqual(copy["sealed"], key == "share")
        sealed = issue({"action": "seal", "token": child["token"]}, self.public)
        self.assertTrue(sealed["sealed"])
        self.expect("read", sealed, "allow")
        with self.assertRaises(ValueError):
            self.child(sealed, "A")
        with self.assertRaises(ValueError):
            transfer(child["token"])
        settings = self.public / "network.json"
        settings.write_text(json.dumps({"ssid": "Demo", "password": "fixture"}))
        self.assertTrue(
            transfer(sealed["share"], settings)["url"].startswith("data:image/png;")
        )
        with self.assertRaises(ValueError):
            issue({"action": "issue", "rights": ["open"]}, self.public)

    def test_context(self):
        root = self.root
        read = issue({"action": "issue", "rights": ["read"]})
        self.expect("open", read, "deny")
        self.expect("record", self.child(read, "team"), "deny")
        team = self.child(root, "team")
        self.expect("open", team, "deny")
        reader = self.child(team, "reader")
        visitor = self.child(reader, "window")
        saved = self.child(visitor, "saved")
        local = self.child(saved, "A")
        with self.assertRaises(ValueError):
            self.child(local, "A")
        self.expect("record", reader, "deny")
        self.assertEqual(self.expect("read", root, "allow")["count"], 0)
        self.expect("read", visitor, "deny")
        for board in "AB":
            self.expect("open", root, "allow", board)
            self.expect("read", saved, "deny", board)
            self.expect("record", team, "allow", board)
            self.expect("read", saved, "allow", board)
        self.expect("read", local, "deny", "B")
        remote = self.child(saved, "B")
        self.expect("read", remote, "deny")
        self.expect("read", remote, "allow", "B")
        result = self.expect("read", local, "allow")
        self.assertEqual((result["count"], result["last"]), (1, 234))
        self.send("EXPIRE")
        self.expect("read", visitor, "deny")
        self.send("REBOOT")
        self.expect("read", visitor, "deny")
        self.assertEqual(self.expect("read", reader, "allow")["count"], 0)

    def test_sensor(self):
        self.send("SENSOR")
        self.expect("record", self.root, "sensor")
        self.send("SENSOR")
        self.assertEqual(self.expect("read", self.root, "allow")["count"], 0)

    def test_storage(self):
        team = self.child(self.root, "team")
        reader = self.child(team, "reader")
        other = self.child(self.root, "reader")
        self.expect("revoke", team, "invalid")
        self.expect("+revoke", team, "stored")
        self.expect("+revoke", team, "duplicate")
        self.expect("clear", "CLEAR", "invalid")
        self.expect("+clear", "no", "invalid")
        self.send("REBOOT")
        for token in (team, reader):
            self.expect("read", token, "revoked")
        self.expect("read", other, "allow")
        self.expect("read", self.root, "allow")
        self.expect("read", reader, "allow", "B")
        for i in range(15):
            self.expect("+revoke", self.child(self.root, "reader"), "stored")
        self.expect("+revoke", other, "full")
        self.expect("+revoke", team, "duplicate")
        self.expect("read", other, "allow")
        self.send("FAIL")
        self.expect("+clear", "CLEAR", "storage")
        self.expect("read", other, "storage")
        self.send("REBOOT")
        self.expect("read", reader, "revoked")
        self.expect("+clear", "CLEAR", "cleared")
        self.send("REBOOT")
        self.expect("read", reader, "allow")
        self.send("FAIL")
        self.expect("+revoke", other, "storage")
        self.expect("read", self.root, "storage")


if __name__ == "__main__":
    unittest.main()
