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

# Match a signal, then suppress the entire value to avoid leaking suffixes.
SIGNALS = [
    ("auth_text", re.compile(r"\b(?:bearer|basic)\s+\S", re.I)),
    ("assignment", re.compile(
        r"""\b(?:password|passwd|(?:x[-_ ]?)?api[-_ ]?key|(?:access[-_ ]?|refresh[-_ ]?)?token|secret|authorization|cookie)["']?\s*[:=]""",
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


def select(value, parts):
    """Follow one path in every record. Array fan-out requires every branch."""
    if not parts:
        return value
    key, rest = parts[0], parts[1:]
    if isinstance(value, list):
        if key == "*" and value:
            return [select(child, rest) for child in value]
        if re.fullmatch(r"0|[1-9][0-9]{0,8}", key) and int(key) < len(value):
            return select(value[int(key)], rest)
    elif isinstance(value, dict) and key != "*" and key in value:
        return select(value[key], rest)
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

    def __init__(self, checking):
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
        return result

    def process(self, data, lines, parts):
        body = data.removesuffix("\n")
        if lines and body.count("\n") >= MAX_RECORDS:
            raise Invalid
        records = body.split("\n") if lines else [body]
        result = []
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
                selected = select(value, parts)
            except Invalid:
                self.note("selection_miss")
                continue
            clean = self.project(selected)
            encoded = json.dumps(clean, sort_keys=True, separators=(",", ":"))
            if self.checking:
                if raw != encoded or (self.record == len(records) and not data.endswith("\n")):
                    self.note("byte_mismatch")
            else:
                result.append(encoded)
        output = "\n".join(result) + "\n" if result else ""
        if len(output) > MAX_BYTES:
            raise Invalid
        success = "conforms" if self.checking else "projectable"
        report = {"policy": "metrics-v1", "records": len(records),
                  "result": "blocked" if self.blocked else success,
                  "counts": self.counts, "first_record": self.first}
        candidate = None if self.blocked or self.checking else output
        return candidate, json.dumps(report, sort_keys=True)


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
    parser.add_argument("--strict", action="store_true",
                        help="export only validated metrics-v1 fields")
    parser.add_argument("--select", action=Once, metavar="POINTER",
                        help="one strict source path, e.g. /runs/*/trace")
    parser.add_argument("--rules", type=Path, action=Once, help="local JSON policy")
    parser.add_argument("--link", action="store_true", help="number equal masked strings alike")
    args = parser.parse_args()
    suffix = args.source.suffix.lower()
    if (suffix not in (".json", ".jsonl")
            or (args.strict and args.check)
            or ((args.strict or args.check) and (args.rules or args.link))
            or (args.select is not None and not args.strict)
            or (args.strict and args.out and args.out.suffix.lower() != suffix)):
        parser.error("")
    try:
        if args.strict or args.check:
            parts = pointer(args.select) if args.select is not None else ()
            if len(parts) > 40:
                raise Invalid
            policy = Strict(args.check)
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
        message = str(error) if isinstance(error, Invalid) else ""
        print(message or "Invalid input or rules.", file=sys.stderr)
        return 3
    except OSError:
        print("I/O failure. Check source and destination.", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
