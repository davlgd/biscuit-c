"""Synthetic framing tests. These do not simulate ESP32 performance."""
import unittest
import zlib

from report import ORDER, VERSION, decode


INFO = {"profile": "full", "elf": "a" * 64}
BEGIN = f"BS09 BEGIN full {VERSION} " + INFO["elf"]


def record(phase, token, *, count=80, peak=22400, udp=None, overlap=None):
    if udp is None:
        udp = 100 if phase == 2 else 0
    if overlap is None:
        overlap = 15 if phase == 2 else 0
    text = (f"BS09 CASE {phase} {token} 200000 167200 166000 140000 "
            f"200000 {peak} 9000 {udp} {overlap} 1000000")
    text += "".join(f" {i + 1}" for i in range(count))
    return f"{text} {zlib.crc32(text.encode()):08x}"


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.lines = [BEGIN, *(record(*pair) for pair in ORDER), "BS09 END"]

    def test_complete(self):
        result = decode(["startup"] + self.lines, INFO)
        self.assertEqual(len(result["cases"]), 6)
        self.assertEqual(result["cases"][0]["read"]["median_us"], 40)
        self.assertEqual(result["cases"][1]["write"]["p95_us"], 76)
        self.assertEqual(result["cases"][-1]["overlap"], 15)

    def test_session(self):
        for lines in (self.lines[1:], self.lines[:-1], self.lines + self.lines,
                      self.lines[:2] + ["ESP-ROM:esp32c5"] + self.lines[2:],
                      [BEGIN.replace(VERSION, "0.10.0")] + self.lines[1:],
                      [BEGIN.replace("full", "compact")] + self.lines[1:],
                      [BEGIN[:-1] + "b"] + self.lines[1:]):
            with self.assertRaises(ValueError):
                decode(lines, INFO)

    def test_cases(self):
        for line in (record(0, 0, count=79), record(0, 0, count=81),
                     record(0, 0, peak=32769), record(0, 1),
                     record(0, 0, udp=4), record(0, 0)[:-1],
                     record(0, 0).replace("22400", "22401")):
            with self.assertRaises(ValueError):
                decode([BEGIN, line] + self.lines[2:], INFO)
        for line in (record(2, 1, udp=0, overlap=0), record(2, 1, overlap=81)):
            with self.assertRaises(ValueError):
                decode(self.lines[:-2] + [line, "BS09 END"], INFO)


if __name__ == "__main__":
    unittest.main()
