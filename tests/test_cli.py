"""Every test invokes the public CLI on synthetic data."""
import concurrent.futures
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
CLI = HERE.parent / "tracesafe.py"
FIX = HERE / "fixtures"


class EntryPoint(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.src = self.root / "PRIVATE.json"
        self.out = self.root / "new.json"
        self.policy = self.root / "policy"
        self.src.write_text('{"password":"PRIVATE"}')

    def invoke(self, *args, code=0):
        result = subprocess.run([sys.executable, "-I", CLI, *args],
                                cwd=self.root, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertNotIn(b"PRIVATE", result.stdout + result.stderr)
        if code:
            self.assertEqual(result.stdout, b"")
            self.assertTrue(result.stderr)
        else:
            self.assertEqual(result.stderr, b"")
            return json.loads(result.stdout)

    def test_demo(self):
        args = [FIX / "demo.jsonl", "--rules", FIX / "rules.json", "--link"]
        dry = self.invoke(*args, "--dry-run")
        self.assertEqual(list(self.root.iterdir()), [self.src])
        self.assertEqual(dry, self.invoke(*args, "--out", self.out))
        self.assertEqual(dry["counts"], dict(credential=1, payload=1, literal=1,
                                              email_text=1, path=3))
        self.assertEqual(dry["first_record"]["literal"], 2)
        a, b = map(json.loads, self.out.read_text().splitlines())
        self.assertEqual(a["events"][0]["memo"], b["events"][0]["memo"])
        self.assertNotEqual(b["events"][0]["memo"], b["events"][1]["memo"])
        self.assertEqual(b["events"][1]["ms"], 5)
        self.assertEqual(b["note"], "[MASKED-6]")
        second = self.root / "second"
        self.invoke(*args, "--out", second)
        self.assertEqual(second.read_bytes(), self.out.read_bytes())

    def test_report_closed_schema(self):
        self.src.write_text('{"PRIVATE":{"x-api_key":"PRIVATE","input":["PRIVATE"]}}')
        original = self.src.read_bytes()
        report = self.invoke(self.src, "--out", self.out)
        self.assertEqual(report, {"records": 1, "counts": {"credential": 1, "payload": 1},
                                  "first_record": {"credential": 1, "payload": 1}})
        self.assertEqual(self.src.read_bytes(), original)
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.out.read_bytes())["PRIVATE"],
                         {"input": "[MASKED]", "x-api_key": "[MASKED]"})

    def test_pointer_and_unicode(self):
        self.src.write_text('[{"a/b~c":"PRIVATE","nested":{"x":"PRIVATE"}},"雪"]')
        self.policy.write_text('{"paths":["/0/a~1b~0c","/0/nested/*"]}')
        self.invoke(self.src, "--rules", self.policy, "--out", self.out)
        self.assertNotIn("PRIVATE", self.out.read_text())
        self.assertEqual(json.loads(self.out.read_text())[1], "雪")

    def test_signals(self):
        self.src.write_text(json.dumps(["Bearer PRIVATE", "Basic PRIVATE",
                                        "token=PRIVATE more", "PRIVATE@example.invalid",
                                        "-----BEGIN PRIVATE KEY-----\nTEST", "ok"]))
        self.invoke(self.src, "--out", self.out)
        self.assertEqual(json.loads(self.out.read_text()), ["[MASKED]"] * 5 + ["ok"])

    def test_header_pairs(self):
        self.src.write_text('[{"value":"PRIVATE","name":"X-API-Key"},'
                            '{"key":"cookie","value":["PRIVATE"]}]')
        self.invoke(self.src, "--out", self.out)
        self.assertNotIn("PRIVATE", self.out.read_text())

    def test_limits(self):
        self.policy.write_bytes(b" " * 65536 + b"{}")
        self.invoke(self.src, "--rules", self.policy, "--dry-run", code=3)
        self.src.write_bytes(b" " * (8 * 1024 * 1024) + b"[]")
        self.invoke(self.src, "--out", self.out, code=3)
        self.assertFalse(self.out.exists())

    def test_numbers(self):
        self.src.write_text('[1e999,0.123456789012345678901,-0,true,null,{"token":123}]')
        self.invoke(self.src, "--out", self.out)
        self.assertEqual(self.out.read_text(),
                         '[1e999,0.123456789012345678901,-0,true,null,{"token":"[MASKED]"}]\n')

    def test_invalid(self):
        for raw in (b'', b'{"PRIVATE":0,"PRIVATE":1}', b'[NaN]', b'[Infinity]',
                    b'["\xff"]', b'"PRIVATE"', b'[' * 110 + b']' * 110):
            self.src.write_bytes(raw)
            self.invoke(self.src, "--out", self.out, code=3)
            self.assertFalse(self.out.exists())

    def test_late_failure(self):
        src = self.src.with_suffix(".jsonl")
        for tail in ("\n", "PRIVATE", "null"):
            src.write_text('{"a":1}\r\n' + tail)
            self.invoke(src, "--out", self.out, code=3)
            self.assertFalse(self.out.exists())

    def test_bad_policy(self):
        for policy in ({"paths": ["PRIVATE"]}, {"paths": ["/PRIVATE"]},
                       {"paths": ["/~3"]}, {"paths": ["/password/child"]},
                       {"paths": [1]}, {"literals": [""]}, {"literal": ["PRIVATE"]}):
            self.policy.write_text(json.dumps(policy))
            self.invoke(self.src, "--rules", self.policy, "--out", self.out, code=3)
            self.assertFalse(self.out.exists())

    def test_usage(self):
        for args in ([], ["--dry-run", "--out", self.out], ["--PRIVATE"]):
            self.invoke(self.src, *args, code=2)

    def test_exclusive(self):
        self.out.write_text("unchanged")
        self.invoke(self.src, "--out", self.src, code=4)
        self.invoke(self.src, "--out", self.out, code=4)
        self.assertEqual(self.out.read_text(), "unchanged")
        self.assertIn("PRIVATE", self.src.read_text())
        self.assertEqual(set(self.root.iterdir()), {self.src, self.out})

    def test_symlinks(self):
        link = self.root / "alias.json"
        link.symlink_to(self.src)
        self.invoke(link, "--dry-run", code=4)
        self.out.symlink_to(self.policy)
        self.invoke(self.src, "--out", self.out, code=4)
        self.assertFalse(self.policy.exists())

    def test_race(self):
        def write(_):
            return subprocess.run([sys.executable, "-I", CLI, self.src, "--out", self.out],
                                  capture_output=True, timeout=10).returncode
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            self.assertEqual(sorted(pool.map(write, range(4))), [0, 4, 4, 4])
        self.assertEqual(self.out.read_bytes(), b'{"password":"[MASKED]"}\n')
        self.assertEqual(set(self.root.iterdir()), {self.src, self.out})


if __name__ == "__main__":
    unittest.main()
