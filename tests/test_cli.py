"""Every test invokes the public CLI on synthetic data."""
import concurrent.futures
import json
from pathlib import Path
import random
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


class MetricsPolicy(unittest.TestCase):
    """Exercise projection and the read-only release gate as separate processes."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.src = self.root / "PRIVATE.json"
        self.out = self.root / "export.json"
        self.src.write_bytes(b'{"ms":1,"PRIVATE":"PRIVATE"}\n')

    def invoke(self, *args, code=0):
        run = subprocess.run([sys.executable, "-I", CLI, *args], cwd=self.root,
                             capture_output=True, timeout=20)
        self.assertEqual(run.returncode, code, (run.stdout, run.stderr))
        for marker in (b"PRIVATE", b"Traceback", b"\x1b", bytes(self.root)):
            self.assertNotIn(marker, run.stdout + run.stderr)
        if code not in (0, 5):
            self.assertFalse(run.stdout)
            self.assertTrue(run.stderr)
            return
        self.assertFalse(run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(set(report), {"policy", "result", "records", "counts", "first_record"})
        self.assertEqual(report["policy"], "metrics-v1")
        expected = "blocked" if code else ("conforms" if "--check" in args else "projectable")
        self.assertEqual(report["result"], expected)
        self.assertEqual(set(report["counts"]), set(report["first_record"]))
        self.assertTrue(set(report["counts"]) <= {
            "omitted_field", "selection_miss", "depth", "invalid_container", "empty_event",
            "unknown_field", "invalid_metric", "byte_mismatch"})
        for group in ("counts", "first_record"):
            for n in report[group].values():
                self.assertIs(type(n), int)
                self.assertGreater(n, 0)
        return report

    def project(self, *args, code=0):
        source = self.src.read_bytes()
        report = self.invoke(self.src, "--strict", "--out", self.out, *args, code=code)
        self.assertEqual(self.src.read_bytes(), source)
        if code:
            self.assertFalse(self.out.exists())
            self.assertFalse(list(self.root.glob(".tracesafe-*")))
        return report

    def jsonl(self, data):
        self.src = self.src.with_suffix(".jsonl")
        self.out = self.out.with_suffix(".jsonl")
        self.src.write_bytes(data)

    def test_projection_and_gate(self):
        self.jsonl((FIX / "demo.jsonl").read_bytes())
        before = set(self.root.iterdir())
        dry = self.invoke(self.src, "--strict", "--dry-run")
        self.assertEqual(dry["counts"], {"omitted_field": 7})
        self.assertEqual(self.invoke(self.src, "--check", code=5)["counts"],
                         {"unknown_field": 7, "byte_mismatch": 2})
        self.assertEqual(before, set(self.root.iterdir()))
        self.assertEqual(self.project(), dry)
        expected = (b'{"events":[{"ms":12}],"step":1}\n'
                    b'{"events":[{"ms":41},{"ms":5}],"status":"ok","step":2}\n')
        self.assertEqual(self.out.read_bytes(), expected)
        self.assertEqual(self.invoke(self.out, "--check")["counts"], {})
        self.assertEqual(self.out.read_bytes(), expected)

    def test_selection_across_arrays(self):
        raw = '{"包":[{"x/y~":[{"ms":1}]},{"x/y~":[{"ms":2}]}],"status":"PRIVATE"}'
        self.jsonl((raw + "\r\n" + raw).encode())
        self.project("--select", "/包/*/x~1y~0/0")
        self.assertEqual(self.out.read_bytes(), b'[{"ms":1},{"ms":2}]\n' * 2)
        self.invoke(self.out, "--check")

    def test_selection_must_match_every_branch(self):
        ok = b'{"batch":[{"PRIVATE":{"ms":1}}]}\n'
        for bad in (b'{"batch":[]}', b'{"batch":{"k":{"PRIVATE":{"ms":1}}}}',
                    b'{"batch":[{"PRIVATE":{"ms":1}},{}]}', b'{"step":1}'):
            self.jsonl(ok + bad)
            r = self.project("--select", "/batch/*/PRIVATE", code=5)
            self.assertEqual(r["first_record"], {"selection_miss": 2})
        self.project("--select", "/batch/01", code=5)
        self.project("--select", "/PRIVATE~9", code=3)
        self.project("--select", "/PRIVATE" * 41, code=3)

    def test_nested_limits(self):
        self.src.write_bytes(b"[" * 40 + b'{"ms":1}' + b"]" * 40)
        self.invoke(self.src, "--strict", "--dry-run")
        self.src.write_bytes(b"[" * 41 + b'{"ms":1}' + b"]" * 41)
        self.assertEqual(self.project(code=5)["counts"], {"depth": 1})

    def test_numeric_bounds_and_types(self):
        row = {"step": 1000000, "duration_ms": 86400000, "ms": 0, "http_status": 599,
               "status": "retry", "ok": False, "spans": [[{"http_status": 100}]]}
        self.src.write_text(json.dumps(row))
        self.project()
        self.assertEqual(json.loads(self.out.read_bytes()), row)
        self.invoke(self.out, "--check")

    def test_reject_metric_confusion(self):
        bad = ["true", "null", '"123"', "-0", "1.0", "1e3", "1e999",
               "86400001", "1" * 5000, '["PRIVATE"]', '{"ms":10}']
        rows = ['{"ms":' + item + '}' for item in bad]
        rows.extend(['{"status":"ok\\u0000PRIVATE"}', '{"status":"OK"}',
                     '{"status":"\\ud800"}', '{"status":false}', '{"ok":1}',
                     '{"step":1000001}', '{"http_status":99}', '{"http_status":600}'])
        self.jsonl(("\n".join(rows) + "\n").encode())
        self.assertEqual(self.project(code=5)["counts"], {"invalid_metric": len(rows)})
        self.assertEqual(self.invoke(self.src, "--check", code=5)["counts"]["invalid_metric"],
                         len(rows))

    def test_reject_empty_and_bad_structure(self):
        for raw in (b'[]', b'{}', b'{"PRIVATE":1}', b'{"events":[],"ms":42}',
                    b'{"spans":{"ms":1}}', b'[{"status":"ok"},null]', b'[[]]'):
            self.src.write_bytes(raw)
            self.project(code=5)
            self.invoke(self.src, "--check", code=5)

    def test_byte_level_gate(self):
        for modified in (b'{"ms":1}', b'{"ms":1}\r\n', b' {"ms":1}\n',
                         b'{"ms":1} \n', b'{"ok":false,"ms":1}\n',
                         b'{"\\u006ds":1}\n', b'{"status":"\\u006fk"}\n'):
            self.src.write_bytes(modified)
            r = self.invoke(self.src, "--check", code=5)
            self.assertEqual(r["counts"], {"byte_mismatch": 1})
            self.assertEqual(self.src.read_bytes(), modified)

    def test_gate_rejects_nested_additions(self):
        self.jsonl(b'{"ms":1}\n{"events":[{"ms":2,"PRIVATE":"[MASKED-1]"}]}\n')
        r = self.invoke(self.src, "--check", code=5)
        self.assertEqual(r["first_record"], {"unknown_field": 2, "byte_mismatch": 2})
        self.assertFalse(self.out.exists())

    def test_parse_errors_override_earlier_policy_failures(self):
        for raw in (b'{"ms":1,"\\u006ds":2}', b'{"PRIVATE":{"a":1,"a":2}}',
                    b'["\xff"]', b'{"ms":NaN}', b'"PRIVATE"', b'\n', b'{PRIVATE'):
            self.jsonl(b'{"ms":1}\n{"status":"PRIVATE"}\n' + raw)
            self.project(code=3)
            self.invoke(self.src, "--check", code=3)

    def test_flag_separation(self):
        for flags in (["--strict", "--check"], ["--check", "--rules", "PRIVATE"],
                      ["--check", "--out", self.out], ["--check", "--link"],
                      ["--check", "--select", "/PRIVATE"], ["--strict", "--dry-run", "--link"],
                      ["--strict", "--out", "PRIVATE.jsonl"], ["--dry-run", "--select", "/x"],
                      ["--strict", "--dry-run", "--rules", "PRIVATE"],
                      ["--strict", "--dry-run", "--select", "/x", "--select", "/y"]):
            self.invoke(self.src, *flags, code=2)
        self.assertEqual(list(self.root.iterdir()), [self.src])

    def test_duplicate_options_fail_closed(self):
        self.invoke(self.src, "--out", self.out, "--out", "other.json", code=2)
        self.invoke(self.src, "--dry-run", "--rules", "PRIVATE", "--rules", "other", code=2)
        self.project("--select", "", code=3)
        self.assertEqual(list(self.root.iterdir()), [self.src])

    def test_check_refuses_symlink_and_missing_file(self):
        alias = self.root / "PRIVATE-alias.json"
        self.invoke(alias, "--check", code=4)
        alias.symlink_to(self.src)
        self.invoke(alias, "--check", code=4)
        self.invoke(self.src, "--strict", "--out", alias, code=4)
        self.assertTrue(alias.is_symlink())
        self.assertEqual(self.src.read_bytes(), b'{"ms":1,"PRIVATE":"PRIVATE"}\n')

    def test_size_and_record_limits(self):
        raw = b'{"ms":1}'
        full = raw.ljust(1024 * 1024)
        self.src.write_bytes(full)
        self.invoke(self.src, "--strict", "--dry-run")
        self.src.write_bytes(full + b" ")
        self.project(code=3)
        self.jsonl((raw + b"\n") * 100001)
        self.project(code=3)
        self.invoke(self.src, "--check", code=3)
        self.jsonl((full + b"\n") * 8)
        self.project(code=3)

    def test_noninterference_and_idempotence(self):
        # For fixed allowed metrics, varying arbitrary unknown keys, subtrees,
        # field order and escape spellings must not change exported bytes.
        rng = random.Random(312)
        rows, expected = [], []
        for i in range(128):
            marker = rng.choice(["\x00", "\x1b[32m", "\u202e", "\n", "\t", "雪", "🧪",
                                 "\u200d", "\u2028", '"', "\\", "/", "~", "\ud800"])
            key = marker + "PRIVATE" + str(i)
            hidden = {key: [{"status": "PRIVATE", "ms": 9999}, marker], "m\u0455": 55}
            clean = {"events": [{"ok": bool(i % 2), "ms": i}], "status": "ok"}
            event = dict(clean["events"][0], **hidden)
            mixed = {"status": "ok", key: marker, "events": [event], "token": "PRIVATE"}
            rows.append(json.dumps(mixed))
            expected.append(json.dumps(clean, sort_keys=True, separators=(",", ":")))
        self.jsonl(("\n".join(rows) + "\n").encode())
        self.project()
        reference = ("\n".join(expected) + "\n").encode()
        self.assertEqual(self.out.read_bytes(), reference)
        self.invoke(self.out, "--check")
        self.src, self.out = self.out, self.root / "again.jsonl"
        self.project()
        self.assertEqual(self.out.read_bytes(), reference)

    def test_concurrent_publication(self):
        def run(i):
            path = self.root / f"PRIVATE{i}.json"
            path.write_text(json.dumps({"step": i, "PRIVATE": i}))
            r = subprocess.run([sys.executable, "-I", CLI, path, "--strict", "--out", self.out],
                               capture_output=True, timeout=15)
            self.assertNotIn(b"PRIVATE", r.stdout + r.stderr)
            return r.returncode
        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            codes = list(pool.map(run, range(6)))
        self.assertEqual(sorted(codes), [0] + [4] * 5)
        self.assertEqual(self.out.read_bytes(), ('{"step":%d}\n' % codes.index(0)).encode())
        self.invoke(self.out, "--check")
        self.assertFalse(list(self.root.glob(".tracesafe-*")))


if __name__ == "__main__":
    unittest.main()
