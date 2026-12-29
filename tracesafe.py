"""TraceSafe: local JSON redaction using only the Python standard library."""
import argparse
import collections
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


class Invalid(ValueError):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. See --help.\n")


class Once(argparse.Action):
    """Never silently replace a policy, selection or destination."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("")
        setattr(namespace, self.dest, values)


def read_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Invalid
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise Invalid
        return data.decode("utf-8")


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Invalid
    return result


class Number(str):
    """Preserve exact source spelling, including large decimal exponents."""


def reject(value):
    raise Invalid


def decode(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=reject,
                      parse_float=Number, parse_int=Number)


def encode(value):
    if isinstance(value, Number):
        return str(value)
    if isinstance(value, list):
        return "[" + ",".join(map(encode, value)) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k) + ":" + encode(v)
                              for k, v in value.items()) + "}"
    return json.dumps(value)


def pointer(path):
    if not path.startswith("/") or re.search(r"~(?![01])", path):
        raise Invalid
    return tuple(s.replace("~1", "/").replace("~0", "~")
                 for s in path[1:].split("/"))


def rules(path):
    config = decode(read_file(path, 65536)) if path else {}
    if not isinstance(config, dict) or config.keys() - {"paths", "literals"}:
        raise Invalid
    groups = [config.get(k, []) for k in ("paths", "literals")]
    for group in groups:
        if (not isinstance(group, list) or len(group) > 128
                or any(type(s) is not str or not s for s in group)
                or len(set(group)) != len(group)):
            raise Invalid
    return [pointer(p) for p in groups[0]], groups[1]


FIELDS = {}
for group_name, names in {
    "credential": "authorization proxyauthorization cookie setcookie password passwd "
                  "secret clientsecret apikey xapikey token accesstoken refreshtoken "
                  "idtoken privatekey sessionid credentials",
    "identity": "email phone phonenumber userid username fullname address ip ipaddress",
    "payload": "prompt systemprompt input userinput content message messages arguments body "
               "output completion responsebody requestbody",
}.items():
    FIELDS.update(dict.fromkeys(names.split(), group_name))

# A Unicode word boundary misses "使用Bearer ..." because both sides are letters.
# Limit only the preceding identifier check to ASCII, preserving Unicode whitespace.
SIGNAL_START = r"(?<!(?a:\w))"

# Match a signal, then suppress the entire value to avoid leaking suffixes.
SIGNALS = [
    ("auth_text", re.compile(SIGNAL_START + r"(?:bearer|basic)\s+\S", re.I)),
    ("assignment", re.compile(
        SIGNAL_START + r"""(?:password|passwd|(?:x[-_ ]?)?api[-_ ]?key|(?:access[-_ ]?|refresh[-_ ]?)?token|secret|authorization|cookie)["']?\s*[:=]""",
        re.I)),
    ("private_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("email_text", re.compile(r"[\w.+%-]@[\w-]+\.[\w-]")),
]


def category(name):
    if type(name) is str:
        return FIELDS.get(re.sub(r"[-_.\s]", "", name.casefold()))
    return None


class Redactor:
    def __init__(self, paths, literals, link):
        self.paths = paths
        self.literals = literals
        self.link = link
        self.used = set()
        self.aliases = {}
        self.counts = collections.Counter()
        self.first = {}

    def mask(self, value, reason, record):
        self.counts[reason] += 1
        self.first.setdefault(reason, record)
        if self.link and type(value) is str:
            index = self.aliases.setdefault(value, len(self.aliases) + 1)
            return f"[MASKED-{index}]"
        return "[MASKED]"

    def visit(self, value, record, candidates, reason=None, depth=0):
        if depth > 100:
            raise Invalid
        hits = [i for i in candidates if depth == len(self.paths[i])]
        if hits:
            self.used.update(hits)
            return self.mask(value, "path", record)
        if reason:
            return self.mask(value, reason, record)
        if isinstance(value, (dict, list)):
            obj = isinstance(value, dict)
            # Resolve the label before visiting siblings, regardless of key order.
            label = None
            if obj:
                label = category(value.get("name")) or category(value.get("key"))
            for key in value if obj else range(len(value)):
                child = [i for i in candidates
                         if self.paths[i][depth] in ("*", str(key))]
                rule = label if key == "value" else category(key)
                value[key] = self.visit(value[key], record, child, rule, depth + 1)
        elif type(value) is str:
            if any(s in value for s in self.literals):
                return self.mask(value, "literal", record)
            for reason, pattern in SIGNALS:
                if pattern.search(value):
                    return self.mask(value, reason, record)
        return value


def transform(data, lines, redactor):
    records = data.removesuffix("\n").split("\n") if lines else [data]
    result = []
    for index, raw in enumerate(records, 1):
        try:
            value = decode(raw)
            if not isinstance(value, (dict, list)):
                raise Invalid
            clean = redactor.visit(value, index, range(len(redactor.paths)))
            result.append(encode(clean))
        except (ValueError, RecursionError):
            raise Invalid(f"Invalid record {index}.") from None
    if len(redactor.used) != len(redactor.paths):
        raise Invalid("Configured path unmatched or hidden by a parent mask.")
    report = {"records": len(records), "counts": redactor.counts,
              "first_record": redactor.first}
    return "\n".join(result) + "\n", json.dumps(report, sort_keys=True)


MAX_BYTES = 8 * 1024 * 1024
MAX_RECORD_BYTES = 1024 * 1024
MAX_RECORDS = 100_000

# Closed schema. Only bounded integers, booleans and enumerated statuses.
BOUNDS = {"ms": (0, 86_400_000), "duration_ms": (0, 86_400_000),
          "step": (0, 1_000_000), "http_status": (100, 599)}
STATUSES = frozenset({"ok", "error", "timeout", "cancelled", "retry", "skipped"})
SCHEMA = set(BOUNDS) | {"status", "ok", "events", "spans"}


class Coverage:
    """Local totals only. Count fixed schema keys, never paths, user labels or values."""

    def __init__(self):
        self.excluded_fields = 0
        self.excluded_items = 0
        self.fields = collections.Counter(dict.fromkeys(SCHEMA, 0))
        self.events = 0
        self.timed_events = 0
        self.timed_records = 0
        self.last_timed = 0

    def event(self, projected, record):
        self.events += 1
        self.fields.update(projected.keys())
        if "ms" in projected or "duration_ms" in projected:
            self.timed_events += 1
            if self.last_timed != record:
                self.timed_records += 1
                self.last_timed = record

    def report(self, records):
        return {"excluded_fields": self.excluded_fields, "excluded_items": self.excluded_items,
                "retained_fields": self.fields, "events": self.events,
                "timed_events": self.timed_events,
                "records_without_timing": records - self.timed_records}


def select(value, parts, coverage=None):
    """Follow one path in every record. Array fan-out requires every branch."""
    if not parts:
        return value
    key, rest = parts[0], parts[1:]
    if isinstance(value, list):
        if key == "*" and value:
            return [select(child, rest, coverage) for child in value]
        if re.fullmatch(r"0|[1-9][0-9]{0,8}", key) and int(key) < len(value):
            if coverage is not None:
                coverage.excluded_items += len(value) - 1
            return select(value[int(key)], rest, coverage)
    elif isinstance(value, dict) and key != "*" and key in value:
        if coverage is not None:
            coverage.excluded_fields += len(value) - 1
        return select(value[key], rest, coverage)
    raise Invalid


def metric(key, value):
    if key in BOUNDS and type(value) is Number and re.fullmatch(r"[0-9]{1,8}", value):
        low, high = BOUNDS[key]
        if low <= int(value) <= high:
            return int(value)
    if key == "status" and type(value) is str and value in STATUSES:
        return value
    if key == "ok" and type(value) is bool:
        return value
    raise Invalid


class Strict:
    """Build a fresh candidate. Any policy violation vetoes the entire batch."""

    def __init__(self, checking, coverage=False):
        self.coverage = Coverage() if coverage else None
        self.checking = checking
        self.counts = collections.Counter()
        self.first = {}
        self.blocked = False
        self.record = 0

    def note(self, reason, count=1):
        self.counts[reason] += count
        self.first.setdefault(reason, self.record)
        if reason != "omitted_field":
            self.blocked = True

    def project(self, value, depth=0):
        if depth > 40:
            self.note("depth")
            return None
        if isinstance(value, list) and value:
            return [self.project(item, depth + 1) for item in value]
        if not isinstance(value, dict):
            self.note("invalid_container")
            return None
        result = {}
        extra = len(value) - len(SCHEMA.intersection(value))
        if extra:
            self.note("unknown_field" if self.checking else "omitted_field", extra)
        if extra == len(value):
            self.note("empty_event")
        for name in SCHEMA:
            if name not in value:
                continue
            item = value[name]
            if name in ("events", "spans"):
                if isinstance(item, list):
                    result[name] = self.project(item, depth + 1)
                else:
                    self.note("invalid_container")
            else:
                try:
                    result[name] = metric(name, item)
                except Invalid:
                    self.note("invalid_metric")
        if self.coverage is not None and not self.blocked:
            self.coverage.event(result, self.record)
        return result

    def projected_records(self, data, lines, parts):
        body = data.removesuffix("\n")
        if lines and body.count("\n") >= MAX_RECORDS:
            raise Invalid
        records = body.split("\n") if lines else [body]
        for self.record, raw in enumerate(records, 1):
            try:
                if len(raw.encode("utf-8")) > MAX_RECORD_BYTES:
                    raise Invalid
                value = decode(raw)
                if not isinstance(value, (dict, list)):
                    raise Invalid
            except (ValueError, RecursionError):
                raise Invalid(f"Invalid record {self.record}.") from None
            try:
                selected = select(value, parts, self.coverage)
            except Invalid:
                self.note("selection_miss")
                continue
            yield raw, self.project(selected), self.record == len(records)

    def process(self, data, lines, parts):
        result = []
        for raw, clean, last in self.projected_records(data, lines, parts):
            encoded = json.dumps(clean, sort_keys=True, separators=(",", ":"))
            if self.checking:
                if raw != encoded or (last and not data.endswith("\n")):
                    self.note("byte_mismatch")
            else:
                result.append(encoded)
        output = "\n".join(result) + "\n" if result else ""
        if len(output) > MAX_BYTES:
            raise Invalid
        success = "conforms" if self.checking else "projectable"
        report = {"policy": "metrics-v1", "records": self.record,
                  "result": "blocked" if self.blocked else success,
                  "counts": self.counts, "first_record": self.first}
        if self.coverage is not None and not self.blocked:
            report["coverage"] = self.coverage.report(self.record)
        candidate = None if self.blocked or self.checking else output
        return candidate, json.dumps(report, sort_keys=True)


LATENCY_POLICY = "latency-v1"
# Inclusive upper bounds in milliseconds. The last includes exactly 24 hours.
BUCKETS = (("ms_0_9", 9), ("ms_10_99", 99), ("ms_100_999", 999),
           ("ms_1000_9999", 9999), ("ms_10000_plus", 86_400_000))
MIN_COUNTS = ("5", "10", "20")
MAX_TIMINGS = 500_000
MAX_SUMMARY_BYTES = 1024


def timings(value):
    """Visit only validated events. Equal timing aliases count once."""
    if isinstance(value, list):
        for item in value:
            yield from timings(item)
        return
    if "ms" in value and "duration_ms" in value and value["ms"] != value["duration_ms"]:
        yield None  # Distinct from a valid zero-millisecond duration.
    elif "ms" in value or "duration_ms" in value:
        yield value.get("ms", value.get("duration_ms"))
    for key in ("events", "spans"):
        if key in value:
            yield from timings(value[key])


def encode_summary(counts, minimum):
    """Only fixed keys and rounded, non-suppressed counts reach this encoder."""
    visible = {name: count // minimum * minimum or None
               for (name, _), count in zip(BUCKETS, counts)}
    total = sum(n for n in visible.values() if n is not None)
    if not total or total > MAX_TIMINGS:
        return None
    doc = {"policy": LATENCY_POLICY, "min_count": minimum,
           "bucket_counts": visible, "visible_floor": total}
    return json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n"


def aggregate(data, lines, parts, minimum):
    policy = Strict(False)
    counts = [0] * len(BUCKETS)
    seen = 0
    conflict = False
    for _raw, event, _last in policy.projected_records(data, lines, parts):
        # Continue parsing after a violation so malformed records always fail.
        if policy.blocked or conflict:
            continue
        for duration in timings(event):
            if duration is None:
                conflict = True
                break
            seen += 1
            if seen > MAX_TIMINGS:
                raise Invalid
            for i, (_, upper) in enumerate(BUCKETS):
                if duration <= upper:
                    counts[i] += 1
                    break
    if policy.blocked:
        return None, "invalid_metrics"
    if conflict:
        return None, "conflicting_timing"
    output = encode_summary(counts, minimum)
    return output, "ready" if output else "insufficient_data"


def check_summary(data, required):
    """Check a canonical representation only. There is no source attestation."""
    doc = decode(data)
    if not isinstance(doc, dict):
        return False
    minimum = doc.get("min_count")
    counts = doc.get("bucket_counts")
    if (type(minimum) is not Number or minimum not in MIN_COUNTS
            or (required and minimum != required) or not isinstance(counts, dict)):
        return False
    values = []
    for name, _ in BUCKETS:
        number = counts.get(name)
        if number is None:
            values.append(0)
        elif type(number) is Number and re.fullmatch(r"[1-9][0-9]{0,5}", number):
            values.append(int(number))
        else:
            return False
    # Rebuilding also rejects missing/extra fields, wrong totals, unrounded
    # counts, alternative numeric spellings, whitespace and a missing final LF.
    return data == encode_summary(values, int(minimum))


def latency_report(result):
    # Never expose counts, record positions, field names or caller data here.
    return json.dumps({"policy": LATENCY_POLICY, "result": result}, sort_keys=True)


def publish(path, text):
    # Both names reside on the same filesystem. link fails if path exists.
    fd, stage = tempfile.mkstemp(dir=path.parent, prefix=".tracesafe-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(text.encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        os.link(stage, path)
    finally:
        os.unlink(stage)


def main():
    parser = Parser(prog="tracesafe.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("source", type=Path, help="explicit .json or .jsonl file")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, action=Once, help="new destination, must not exist")
    mode.add_argument("--dry-run", action="store_true", help="report only")
    mode.add_argument("--check", action="store_true",
                      help="read-only check of a finished metrics-v1 export (5 if blocked)")
    mode.add_argument("--check-aggregate", action="store_true",
                      help="read-only latency-v1 format check, no proof of origin")
    export = parser.add_mutually_exclusive_group()
    export.add_argument("--strict", action="store_true",
                        help="export only validated metrics-v1 fields")
    export.add_argument("--aggregate", action="store_true",
                        help="write a coarse latency-v1 histogram to a new .json file")
    parser.add_argument("--min-count", action=Once, choices=MIN_COUNTS,
                        help="bucket threshold and rounding step (export default 5), "
                             "or require that exact threshold when checking")
    parser.add_argument("--select", action=Once, metavar="POINTER",
                        help="one strict or aggregate input path, e.g. /runs/*/trace")
    parser.add_argument("--coverage", action="store_true",
                        help="local selection and retained field counts on successful --strict "
                             "runs only. Counts may disclose activity")
    parser.add_argument("--rules", type=Path, action=Once, help="local JSON policy")
    parser.add_argument("--link", action="store_true", help="number equal masked strings alike")
    args = parser.parse_args()
    suffix = args.source.suffix.lower()
    exporting = args.strict or args.aggregate
    checking = args.check or args.check_aggregate
    latency = args.aggregate or args.check_aggregate
    if (suffix not in (".json", ".jsonl")
            or (exporting and checking)
            or (args.coverage and not args.strict)
            or ((exporting or checking) and (args.rules or args.link))
            or (args.select is not None and not exporting)
            or (args.min_count and not latency)
            or (args.check_aggregate and suffix != ".json")
            or (args.aggregate and args.out and args.out.suffix.lower() != ".json")
            or (args.strict and args.out and args.out.suffix.lower() != suffix)):
        parser.error("")
    try:
        parts = pointer(args.select) if args.select is not None else ()
        if len(parts) > 40:
            raise Invalid
        if args.check_aggregate:
            valid = check_summary(read_file(args.source, MAX_SUMMARY_BYTES), args.min_count)
            print(latency_report("format_only" if valid else "blocked"), flush=True)
            return 0 if valid else 5
        if args.aggregate:
            output, result = aggregate(read_file(args.source, MAX_BYTES), suffix == ".jsonl",
                                       parts, int(args.min_count or MIN_COUNTS[0]))
            report = latency_report(result)
            if output is None:
                print(report, flush=True)
                return 5
        elif args.strict or args.check:
            policy = Strict(args.check, args.coverage)
            output, report = policy.process(read_file(args.source, MAX_BYTES),
                                            suffix == ".jsonl", parts)
            if policy.blocked:
                print(report, flush=True)
                return 5
        else:
            redactor = Redactor(*rules(args.rules), args.link)
            output, report = transform(read_file(args.source, MAX_BYTES),
                                       suffix == ".jsonl", redactor)
        if args.out:
            publish(args.out, output)
        print(report, flush=True)
        return 0
    except (ValueError, RecursionError) as error:
        message = str(error) if isinstance(error, Invalid) and not latency else ""
        print(message or "Invalid input or rules.", file=sys.stderr)
        return 3
    except OSError:
        print("I/O failure. Check source and destination.", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
