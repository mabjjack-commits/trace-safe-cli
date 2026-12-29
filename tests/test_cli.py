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

    def test_signals_after_unspaced_text(self):
        # Literal and escaped prefixes must behave alike, including inside arrays.
        src = self.src.with_suffix(".jsonl")
        rows = [{"note": "使用Bearer PRIVATE"},
                {"nested": [{"note": "認証はbAsIc\u3000PRIVATE"}]},
                {"details": ["响应中token=PRIVATE", "返回password: PRIVATE"]}]
        data = "\r\n".join(json.dumps(row, ensure_ascii=bool(i % 2))
                           for i, row in enumerate(rows)).encode("utf-8")
        src.write_bytes(data)
        dry = self.invoke(src, "--dry-run")
        self.assertEqual(dry, self.invoke(src, "--out", self.out))
        self.assertEqual(dry, {"records": 3, "counts": {"auth_text": 2, "assignment": 2},
                               "first_record": {"auth_text": 1, "assignment": 3}})
        self.assertEqual(src.read_bytes(), data)
        self.assertEqual([json.loads(row) for row in self.out.read_bytes().splitlines()],
                         [{"note": "[MASKED]"}, {"nested": [{"note": "[MASKED]"}]},
                          {"details": ["[MASKED]", "[MASKED]"]}])

    def test_signal_identifier_boundaries(self):
        keep = ["notBearer sample", "myBasic example", "7Bearer demo", "_token=demo",
                "mytoken=demo", "mySecret: demo", "Bearer", "BasicPlan"]
        sample = "使用Bearer PRIVATE"
        self.src.write_text(json.dumps([sample, *keep, sample]))
        report = self.invoke(self.src, "--link", "--out", self.out)
        self.assertEqual(report["counts"], {"auth_text": 2})
        self.assertEqual(json.loads(self.out.read_bytes()), ["[MASKED-1]", *keep, "[MASKED-1]"])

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
        keys = {"policy", "result", "records", "counts", "first_record"}
        if "--coverage" in args and code == 0:
            keys.add("coverage")
        self.assertEqual(set(report), keys)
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

    def test_coverage_demo_matches_export_and_dry_run(self):
        self.jsonl((FIX / "demo.jsonl").read_bytes())
        plain = self.invoke(self.src, "--strict", "--dry-run")
        dry = self.invoke(self.src, "--strict", "--coverage", "--dry-run")
        self.assertEqual(self.project("--coverage"), dry)
        self.assertEqual(dry.pop("coverage"), {
            "excluded_fields": 0, "excluded_items": 0, "events": 5, "timed_events": 3,
            "records_without_timing": 0,
            "retained_fields": {"duration_ms": 0, "events": 2, "http_status": 0, "ms": 3,
                                "ok": 0, "spans": 0, "status": 1, "step": 2}})
        self.assertEqual(dry, plain)
        self.assertEqual(plain["counts"], {"omitted_field": 7})
        self.invoke(self.out, "--check")
        first = self.out.read_bytes()
        self.out = self.root / "ordinary.jsonl"
        self.project()
        self.assertEqual(first, self.out.read_bytes())

    def test_coverage_separates_selection_from_projection(self):
        # Each skipped subtree counts once, even if it contains valid metric names.
        child = {"step": 876543, "spans": [[{"duration_ms": 720123, "ms": 720123}]],
                 "PRIVATE": {"ms": 5, "nested": "PRIVATE"}}
        wrapper = {"PRIVATE": True, "a/b~": [child, {"ms": 1}, {"ms": 2}]}
        row = {"batch": [wrapper, wrapper], "skip": {"ms": 6}, "PRIVATE": 2}
        self.src.write_text(json.dumps(row))
        report = self.project("--select", "/batch/*/a~1b~0/0", "--coverage")
        self.assertEqual(report["counts"], {"omitted_field": 2})
        cov = report["coverage"]
        self.assertEqual((cov["excluded_fields"], cov["excluded_items"]), (4, 4))
        self.assertEqual((cov["events"], cov["timed_events"], cov["records_without_timing"]),
                         (4, 2, 0))
        self.assertEqual(cov["retained_fields"], {
            "duration_ms": 2, "ms": 2, "step": 2, "spans": 2, "events": 0,
            "http_status": 0, "ok": 0, "status": 0})
        for private in ("876543", "720123", "a/b~", "batch", "skip"):
            self.assertNotIn(private, json.dumps(report))
        self.invoke(self.out, "--check")

    def test_coverage_can_explain_empty_counts(self):
        self.jsonl(b'{"box":[{"trace":{"step":99,"spans":[{"ms":8}]},"PRIVATE":5}],"x":1}\r\n'
                   b'{"box":[{"trace":{"step":5,"spans":[{"ok":false}]}}],"x":{"ms":7}}')
        report = self.project("--select", "/box/*/trace", "--coverage")
        self.assertEqual(report["counts"], {})
        cov = report["coverage"]
        self.assertEqual(cov["excluded_fields"], 3)
        self.assertEqual(cov["excluded_items"], 0)
        self.assertEqual(cov["events"], 4)
        self.assertEqual(cov["timed_events"], 1)
        self.assertEqual(cov["records_without_timing"], 1)
        self.assertNotIn(b"PRIVATE", self.out.read_bytes())

    def test_coverage_is_about_presence_only(self):
        rows = [b'[{"ms":0,"duration_ms":1},{"ms":0}]', b'{"status":"timeout"}',
                b'{"events":[{"duration_ms":0}],"ms":0}', b'{"step":0}']
        self.jsonl(b"\n".join(rows))
        cov = self.project("--coverage")["coverage"]
        self.assertEqual((cov["events"], cov["timed_events"], cov["records_without_timing"]),
                         (6, 4, 2))
        self.assertEqual(cov["retained_fields"]["ms"], 3)
        self.assertEqual(cov["retained_fields"]["duration_ms"], 2)

    def test_coverage_ignores_private_contents_and_metric_values(self):
        reports = []
        for i, key in enumerate(("PRIVATE", "\u202ePRIVATE", "私人", "\x00PRIVATE")):
            omitted = {key: [{"ms": i}] * (i + 1)}
            event = {"ms": 10000 + i, "ok": bool(i % 2), key: omitted}
            row = {key: omitted, "trace": [event, omitted]}
            self.src.write_text(json.dumps(row, sort_keys=bool(i % 2)))
            reports.append(self.invoke(self.src, "--strict", "--select", "/trace/0",
                                       "--coverage", "--dry-run"))
        self.assertEqual(reports, [reports[0]] * len(reports))
        self.assertEqual(reports[0]["counts"], {"omitted_field": 1})
        self.assertEqual(reports[0]["coverage"]["excluded_fields"], 1)
        self.assertEqual(reports[0]["coverage"]["excluded_items"], 1)

    def test_coverage_has_no_partial_results(self):
        for bad, code in [(b'{"batch":[{"ms":1},{}]}', 5), (b'{"PRIVATE":1}', 5),
                          (b'{"batch":[{"ok":0}]}', 5), (b'{"x":1,"x":2}', 3),
                          (b'{"batch":', 3)]:
            self.jsonl(b'{"batch":[{"ms":11}]}\n' + bad)
            self.project("--coverage", "--select", "/batch/*", code=code)
        self.out.write_bytes(b"PRIVATE")
        self.jsonl(b'{"ms":22}\n')
        self.invoke(self.src, "--strict", "--coverage", "--out", self.out, code=4)
        self.assertEqual(self.out.read_bytes(), b"PRIVATE")
        self.assertFalse(list(self.root.glob(".tracesafe-*")))

    def test_coverage_only_for_strict_source(self):
        for flags in (["--check"], ["--check-aggregate"], ["--dry-run"],
                      ["--aggregate", "--dry-run"], ["--aggregate", "--out", self.out],
                      ["--out", self.out], ["--strict", "--check"]):
            self.invoke(self.root / "missing.json", "--coverage", *flags, code=2)
        self.assertFalse(self.out.exists())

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


class LatencyCLI(unittest.TestCase):
    """Independent black-box checks. Never import the CLI's schema or encoder."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.src = self.root / "PRIVATE.json"
        self.out = self.root / "summary.json"
        self.src.write_bytes(b'[{"ms":1},{"ms":2},{"ms":3},{"ms":4},{"ms":5}]\n')

    def invoke(self, *args, code=0, result="ready"):
        run = subprocess.run([sys.executable, "-I", CLI, *args], cwd=self.root,
                             capture_output=True, timeout=45)
        self.assertEqual(run.returncode, code, (run.stdout, run.stderr))
        if code in (0, 5):
            self.assertEqual(run.stderr, b"")
            self.assertEqual(json.loads(run.stdout), {"policy": "latency-v1", "result": result})
        else:
            self.assertEqual(run.stdout, b"")
            self.assertEqual(run.stderr, {
                2: b"Invalid arguments. See --help.\n",
                3: b"Invalid input or rules.\n",
                4: b"I/O failure. Check source and destination.\n",
            }[code])

    def export(self, *args, code=0, result="ready"):
        original = self.src.read_bytes()
        before = set(self.root.iterdir())
        self.invoke(self.src, "--aggregate", "--out", self.out, *args, code=code, result=result)
        self.assertEqual(self.src.read_bytes(), original)
        self.assertEqual(set(self.root.iterdir()), before if code else before | {self.out})
        if not code:
            self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o600)
            return self.out.read_bytes()

    def check(self, *args, code=0):
        before = self.out.read_bytes()
        names = set(self.root.iterdir())
        self.invoke(self.out, "--check-aggregate", *args, code=code,
                    result="blocked" if code else "format_only")
        self.assertEqual(self.out.read_bytes(), before)
        self.assertEqual(set(self.root.iterdir()), names)

    @staticmethod
    def canonical(obj):
        return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()

    @classmethod
    def expected(cls, durations, step=5):
        ranges = {"ms_0_9": (0, 10), "ms_10_99": (10, 100), "ms_100_999": (100, 1000),
                  "ms_1000_9999": (1000, 10000), "ms_10000_plus": (10000, 86400001)}
        bins = {}
        for key, (low, high) in ranges.items():
            count = sum(low <= d < high for d in durations)
            bins[key] = count - count % step if count >= step else None
        return cls.canonical({"policy": "latency-v1", "min_count": step,
                              "visible_floor": sum(x or 0 for x in bins.values()),
                              "bucket_counts": bins})

    def test_documented_histogram_and_dry_run(self):
        self.src = FIX / "timings.jsonl"
        self.invoke(self.src, "--aggregate", "--dry-run")
        self.assertFalse(self.out.exists())
        expected = (b'{"bucket_counts":{"ms_0_9":5,"ms_10000_plus":null,"ms_1000_9999":null,'
                    b'"ms_100_999":10,"ms_10_99":null},"min_count":5,"policy":"latency-v1",'
                    b'"visible_floor":15}\n')
        self.assertEqual(self.export(), expected)
        self.check("--min-count", "5")
        self.check("--min-count", "10", code=5)

    def test_inclusive_edges(self):
        # Each bucket lands on a rounding boundary. Moving a single edge matters.
        values = []
        for count, (low, high) in enumerate([(0, 9), (10, 99), (100, 999),
                                              (1000, 9999), (10000, 86400000)], 1):
            values.extend([low] + [high] * (count * 5 - 1))
        self.src.write_text(json.dumps([{"duration_ms": d} for d in values]))
        self.assertEqual(self.export(), self.expected(values))
        self.check()

    def test_permutations_and_jsonl_partition(self):
        rng = random.Random(510)
        values = [rng.randrange(10 ** rng.randrange(1, 8)) for _ in range(750)]
        rows = [{"ms": d, "status": "ok", "step": i, "PRIVATE\n": "PRIVATE",
                 "unknown": {"ms": 7, "status": "PRIVATE"}} for i, d in enumerate(values)]
        for i in range(4):
            rng.shuffle(rows)
            self.out = self.root / f"out{i}.json"
            if i % 2:
                self.src = self.root / "PRIVATE.jsonl"
                self.src.write_bytes(b"\r\n".join(json.dumps(o).encode() for o in rows))
            else:
                self.src = self.root / "PRIVATE.json"
                self.src.write_text(json.dumps({"events": [rows[:200], rows[200:]]}))
            self.assertEqual(self.export(), self.expected(values))
            self.check()

    def test_rare_bins_and_remainders_do_not_change_bytes(self):
        for i in range(5):
            self.out = self.root / f"out{i}.json"
            durations = [8] * (5 + i) + [11, 110, 1001, 712345] * i
            self.src.write_text(json.dumps([{"ms": d} for d in durations]))
            self.assertEqual(self.export(), self.expected([0] * 5))

    def test_minimums(self):
        for threshold in (5, 10, 20):
            values = [7] * (threshold - 1) + [50] * threshold + [302] * (3 * threshold - 1)
            self.src.write_text(json.dumps([{"ms": v} for v in values]))
            self.out = self.root / f"out{threshold}.json"
            self.assertEqual(self.export("--min-count", str(threshold)),
                             self.expected(values, threshold))
            self.check()
            self.check("--min-count", str(threshold))

    def test_small_or_untimed(self):
        for rows in ([{"ok": True}], [{"ms": 55}] * 4,
                     [{"ms": v} for v in [1, 10, 100, 1000, 10000] * 4]):
            self.src.write_text(json.dumps(rows))
            self.export(code=5, result="insufficient_data")

    def test_nested_selection_and_timing_aliases(self):
        event = {"ms": 45, "duration_ms": 45, "events": [{"ok": True}],
                 "spans": [[{"duration_ms": 123}]], "PRIVATE": {"ms": 0}}
        self.src.write_text(json.dumps({"batch": [{"slice": event, "ms": 2}] * 5}))
        self.assertEqual(self.export("--select", "/batch/*/slice"),
                         self.expected([45, 123] * 5))

    def test_conflicting_aliases_and_compatibility(self):
        self.src.write_text(json.dumps([{"ms": 45, "duration_ms": 46}] * 10))
        self.export(code=5, result="conflicting_timing")
        # metrics-v1 still accepts two valid fields independently.
        run = subprocess.run([sys.executable, "-I", CLI, self.src, "--strict", "--out", self.out],
                             capture_output=True, timeout=10, check=True)
        self.assertEqual(json.loads(run.stdout)["result"], "projectable")
        self.assertEqual(json.loads(self.out.read_bytes()), json.loads(self.src.read_bytes()))

    def test_late_failure_and_selection(self):
        self.src = self.root / "PRIVATE.jsonl"
        valid = b'{"slice":{"ms":8}}\n' * 10
        for tail in (b'{"ms":2}', b'{"slice":{"status":"PRIVATE"}}', b'{"slice":[]}'):
            self.src.write_bytes(valid + tail)
            self.export("--select", "/slice", code=5, result="invalid_metrics")
        self.src.write_bytes(valid + b'{"ms":2}\nPRIVATE')
        self.export("--select", "/slice", code=3)

    def test_malformed_and_duplicate_keys(self):
        for raw in (b"", b"[NaN]", b'{"ms":1,"\\u006ds":2}', b'{"PRIVATE":{"x":1,"x":2}}',
                    b'{"ms":1,"note":"\xff"}', b'{"PRIVATE":'):
            self.src.write_bytes(raw)
            self.export(code=3)

    def test_invalid_fields_even_if_ignored_by_histogram(self):
        for raw in (b'{"ms":1.0}', b'{"ms":true}', b'{"ms":-0}', b'{"ms":"0"}',
                    b'{"ms":86400001}', b'{"ms":8,"ok":0}', b'{"ms":4,"status":"PRIVATE"}',
                    b'{"ms":0,"step":1000001}', b'{"ms":3,"http_status":99}', b'[]', b'{}'):
            self.src.write_bytes(b'[{"ms":1},' + raw + b']')
            self.export(code=5, result="invalid_metrics")

    def test_invalid_options(self):
        for flags in (["--strict"], ["--rules", "PRIVATE"], ["--link"],
                      ["--min-count", "4"], ["--min-count", "05"], ["--min-count", "PRIVATE"],
                      ["--min-count", "10", "--min-count", "10"],
                      ["--min-count", "20", "--min-count=5"]):
            self.export(*flags, code=2)
        for flags in (["--check-aggregate", "--aggregate"], ["--check-aggregate", "--link"],
                      ["--check-aggregate", "--select", "/PRIVATE"],
                      ["--check-aggregate", "--min-count", "5", "--min-count", "20"],
                      ["--check-aggregate", "--out", self.out], ["--check", "--aggregate"],
                      ["--dry-run", "--min-count", "5"], ["--check", "--min-count", "5"],
                      ["--aggregate", "--out", "PRIVATE.jsonl"]):
            self.invoke(self.src, *flags, code=2)
        self.assertEqual(list(self.root.iterdir()), [self.src])

    def test_size_and_depth(self):
        self.src.write_bytes(b"[" * 41 + b'{"ms":1}' + b"]" * 41)
        self.export(code=5, result="invalid_metrics")
        self.src.write_bytes(b'{"ms":1}'.ljust(1024 * 1024 + 1))
        self.export(code=3)
        self.src = self.root / "PRIVATE.jsonl"
        self.src.write_bytes(b'{"ms":2}\n' * 100001)
        self.export(code=3)
        self.src.write_bytes(b'{"ms":2}\n'.ljust(8 * 1024 * 1024 + 1))
        self.export(code=3)
        self.out.write_bytes(self.expected([1] * 5).ljust(1025))
        self.check(code=3)

    def test_timing_cap(self):
        # 500,000 timed objects, spread across records below the per-record limit.
        self.src = self.root / "PRIVATE.jsonl"
        block = b"[" + b'{"ms":0},' * 9999 + b'{"ms":0}]\n'
        self.src.write_bytes(block * 50)
        self.assertEqual(json.loads(self.export())["visible_floor"], 500000)
        self.check()
        self.out = self.root / "overflow.json"
        self.src.write_bytes(block * 50 + b'{"ms":0}\n')
        self.export(code=3)

    def test_no_overwrite(self):
        self.out.write_bytes(b"PRIVATE")
        self.export(code=4)
        self.assertEqual(self.out.read_bytes(), b"PRIVATE")
        self.out = self.src
        self.export(code=4)
        self.out = self.root / "link.json"
        self.out.symlink_to(self.src)
        self.export(code=4)
        self.assertTrue(self.out.is_symlink())
        self.check(code=4)

    def test_checker_rejects_inconsistent_or_noncanonical_files(self):
        sample = self.expected([44] * 10)
        obj = json.loads(sample)
        bad = [sample[:-1], b" " + sample, sample.replace(b'\n', b'\r\n'),
               sample.replace(b'"ms_0_9":null,', b""), sample.replace(b'"ms_0_9"', b'"PRIVATE"'),
               sample.replace(b'"ms_0_9"', b'"ms_0_\\u0039"'), sample.replace(b'10}', b'1e1}'),
               sample.replace(b'"ms_0_9":null', b'"ms_0_9":0'),
               self.canonical(dict(obj, PRIVATE="PRIVATE")), self.canonical(dict(obj, policy="x")),
               self.canonical(dict(obj, visible_floor=15)), self.canonical(dict(obj, min_count="5")),
               self.canonical(dict(obj, min_count=1)), self.canonical(dict(obj, min_count=True)),
               self.expected([])]
        for v in (1, 6, "10", True, 10.0, 500005):
            bins = dict(obj["bucket_counts"], ms_10_99=v)
            bad.append(self.canonical(dict(obj, bucket_counts=bins, visible_floor=v)))
        for data in bad:
            self.out.write_bytes(data)
            self.check(code=5)
        self.out.write_bytes(sample.replace(b'"min_count":5', b'"min_count":5,"min_count":5'))
        self.check(code=3)

    def test_checker_cannot_prove_provenance(self):
        # Handwritten but consistent. A zero exit conveys format only.
        self.out.write_bytes(self.expected([123] * 25))
        self.check()


if __name__ == "__main__":
    unittest.main()
