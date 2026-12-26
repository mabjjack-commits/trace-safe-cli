# TraceSafe

Prepare small JSON traces for manual review before sharing a bug report. Keep timings, status codes and event order while suppressing selected values. Runs offline with Python 3.9+ on macOS and Linux. No dependencies, telemetry, file discovery or remote checks.

[中文简述](#中文简述) · [Synthetic trace](tests/fixtures/demo.jsonl) · [MIT](LICENSE)

## Choose what to keep

| Goal | Command | What survives |
| --- | --- | --- |
| Prepare a small performance example | `--strict --out metrics.jsonl` | Only validated fields from the fixed metrics-v1 schema |
| Check the exact file you plan to share | `--check` | Read-only policy result on stdout |
| Keep context for local debugging | `--rules policy.json --out review.jsonl` | Original keys and all values outside the masking rules |

**Review the final file locally.** These modes reduce exposure. None establishes anonymity, verifies the meaning of a field or guarantees that a file is safe to publish. Share only the minimum necessary.

## Export and check a metrics trace

Run from the repository root. Use a new destination for each export.

```sh
python3 -I tracesafe.py tests/fixtures/demo.jsonl --strict --dry-run
python3 -I tracesafe.py tests/fixtures/demo.jsonl --strict --out metrics.jsonl
python3 -I tracesafe.py metrics.jsonl --check
```

The first command counts seven omitted fields. The second writes the following two records, with no original notes, header names or placeholder aliases.

```jsonl
{"events":[{"ms":12}],"step":1}
{"events":[{"ms":41},{"ms":5}],"status":"ok","step":2}
```

The last command reads only the finished export. It needs neither the source trace nor a rules file.

```json
{"counts": {}, "first_record": {}, "policy": "metrics-v1", "records": 2, "result": "conforms"}
```

To exercise a rejection, run `python3 -I tracesafe.py tests/fixtures/demo.jsonl --check`. It exits 5 because the original contains unknown fields. In scripts, stop on **any nonzero exit**. Run the check on the exact file after all edits. It cannot detect later changes or attest who created the file.

### What metrics-v1 accepts

The selected root must be an event object or a nonempty array of events. Arrays may nest. Each event needs at least one exact, case-sensitive schema key. All matching fields are validated. An invalid value, empty event, empty array or missing selection anywhere blocks the entire export. Unknown fields are dropped with their subtrees during export and rejected during checking.

| Field | Allowed value |
| --- | --- |
| `step` | Integer from 0 through 1,000,000 |
| `ms`, `duration_ms` | Integer from 0 through 86,400,000 |
| `http_status` | Integer from 100 through 599 |
| `ok` | JSON boolean |
| `status` | Exactly `ok`, `error`, `timeout`, `cancelled`, `retry` or `skipped` |
| `events`, `spans` | Nonempty arrays following the same event schema |

Integers use unsigned JSON decimal digits only. Strings, fractions, exponents, booleans in numeric fields and negative zero fail. This keeps a timing field from carrying arbitrary text. **A numeric identifier disguised as a valid timing can still pass.** Timings, event order, array sizes, status patterns and counts can identify activity or encode information. Use only when you understand the source schema and can disclose those metrics.

### Select nested events

To extract only event timings from the example, use the following command.

```sh
python3 -I tracesafe.py tests/fixtures/demo.jsonl --strict --select '/events/*' --out events.jsonl
python3 -I tracesafe.py events.jsonl --check
```

Selection starts at each record. Use exact keys, zero-based array indices, `~1` for slash and `~0` for tilde. A whole `*` segment matches every element of a **nonempty array only** and preserves nesting. For example, `/runs/*/trace` requires a trace in every run in every record. A literal star key cannot be selected. Omit `--select` to start at the root. Never put private values in command arguments, which may appear in shell history or process listings.

Only the selected subtree is projected. Each discarded field inside that subtree counts once as `omitted_field`, regardless of its size. Siblings outside the selection are excluded from counts. A successful dry run reports `projectable`. Incompatible flags fail before reading input. Use `--select` only with `--strict` and keep `--rules` and `--link` for the original masking mode.

### What the check enforces

`--check` rebuilds the allowed representation and compares the supplied text exactly. A conforming file uses sorted keys, compact ASCII JSON, one record per line and a final LF. Even reordering keys, adding whitespace, escaping a letter or converting LF to CRLF can produce `byte_mismatch`. This strict format removes extra room for hidden text. A check failure may include both a mismatch and a structural reason such as `unknown_field` or `invalid_metric`. Counts cover visited fields and records, not every nested issue in discarded branches. Reports contain fixed labels, counts and first affected 1-based record numbers. They can reveal activity.

Strict export requires matching input and output suffixes. Both strict operations accept up to 8 MiB total, at most 100,000 records and up to 1 MiB per record excluding the final LF. Selection accepts 40 segments. Projected objects and arrays allow 40 nested edges below the selected root. Input parsing still checks discarded data for malformed JSON and duplicate keys. Invalid input aborts without a partial report or output.

## Original masking mode

Run from the repository root. Choose a fresh output name on each run.

```sh
python3 -I tracesafe.py tests/fixtures/demo.jsonl --rules tests/fixtures/rules.json --dry-run
python3 -I tracesafe.py tests/fixtures/demo.jsonl --rules tests/fixtures/rules.json --out review.jsonl
python3 -I tests/test_cli.py -v
```

The second record of `review.jsonl` keeps both durations.

```json
{"step":2,"events":[{"memo":"[MASKED]","ms":41},{"memo":"[MASKED]","ms":5}],"note":"[MASKED]","status":"ok"}
```

Both commands print the same JSON report to stdout. It contains only record totals, replacement counts by fixed category and the first 1-based record for each category. No values, key names, configured patterns, paths or aliases appear in the report. Counts and positions can still reveal activity. Dry runs create no output and do not check destination availability. Avoid shell redirection onto the source, which can truncate it before Python starts.

### Adapt masking to a schema

Pass an explicit local JSON file with `--rules`. Both lists are optional. Keep policies private and outside version control.

```json
{"paths":["/events/*/memo","/sessions/0/contact"],"literals":["FAKE-712"]}
```

* Paths start at each record. Match exact case-sensitive object keys or zero-based array indices. A whole segment `*` matches any one child, including object members. Use `~1` for slash and `~0` for tilde. No recursive descent or literal star selector. Each path must match at least once across the file. A parent mask stops traversal, so remove redundant child rules. A match in one record cannot guarantee coverage elsewhere.
* Rules only add masks. A path replaces the entire selected subtree. Next, built-in field names ignore case, dots, whitespace, underscores and hyphens. Examples include `Authorization`, `X-API-Key`, `user_id`, `email`, `input`, `messages` and `body`. An exact lowercase `name` or `key` identifying such a field also protects its sibling `value`. See `FIELDS` in [tracesafe.py](tracesafe.py) for all names.
* Remaining string values containing a configured case-sensitive literal are replaced in full. Unmatched literals are allowed. Then `SIGNALS` checks for Bearer/Basic text, common credential assignments, private key headers and email-like fragments. The first match masks the whole string and counts once. Broad matches like “basic example” can remove useful text.
* By default every mask becomes the string `[MASKED]`, even for objects and numbers. Optional `--link` numbers equal masked strings alike in first-seen order across records. Mapping lives in process memory. Identical runs reproduce the same output. This reveals equality and frequency, existing text may resemble aliases, and unmasked copies remain unchanged. Never treat aliases as anonymous or stable IDs across files.

## Boundaries

**Original masking mode retains keys verbatim.** Unknown credentials, names, unstructured prompts, encoded or split values and uncommon schema variants can survive. Mask their enclosing fields explicitly. Zero counts do not establish safety. Never submit real traces or private rules to issues or CI.

Use trusted local directories and regular UTF-8 files. Final symlinks are refused. The suffix selects one object or array (`.json`) or one per line (`.jsonl`, LF or CRLF). Blank records, duplicate keys and nonstandard numeric constants fail. Original masking mode preserves numeric spelling. Strings are JSON escaped and output is compact with a final LF. Input is limited to 8 MiB, policy to 64 KiB and each list to 128 distinct nonempty strings. In original masking mode traversal stops with an error beyond depth 100. Duplicate destination, rules and selection options fail to prevent silent overrides. Processing is in memory and can require much more than the file size. Avoid hostile workloads.

Publication requires a filesystem supporting hard links. The CLI stages a private file in the destination directory, flushes and syncs it, then links it atomically under a new name. Existing destinations always fail. A crash may leave a private staging file. This provides no secure deletion or power-loss guarantee. After a cleanup or stdout failure the complete output may already exist.

| Exit | Meaning |
| --- | --- |
| 0 | Operation succeeded |
| 2 | Invalid invocation or source suffix |
| 3 | Invalid data, size limits, invalid selector syntax or unmatched masking rule |
| 4 | I/O failure, including occupied destination |
| 5 | Strict policy blocked export or check, including missing selections. JSON report on stdout |

## 中文简述

TraceSafe 在本机处理显式指定的 JSON 或 JSONL 文件。分享性能问题时，优先用 `--strict --dry-run` 预检，再用 `--strict --out metrics.jsonl` 导出。严格模式只保留经过校验的计时、步骤、状态和事件结构。可用 `--select '/events/*'` 提取嵌套数组。任一记录或数组分支缺少指定路径，整批不写出。

对准备分享的文件单独执行 `python3 -I tracesafe.py metrics.jsonl --check`。只读检查同时核对字段、类型和文件格式。退出码 5 表示策略拦截，其他非零退出码也应停止分享。通过检查仍需人工确认，合规的数字可能是标识符，时间、顺序和次数也可能暴露身份或活动。

需要保留更多上下文时，使用原有遮盖模式。先用上方合成样例运行 `--dry-run`，查看各类替换次数和首次命中的记录编号。用 `--out` 指定新文件，已有文件不会被覆盖。可通过 `--rules` 指定嵌套字段路径和字面量，命中后替换整个字段值。可选的 `--link` 方便在一次运行中关联相同字符串，也会暴露重复关系。

请在分享前逐项人工复核。原有遮盖模式保留字段名，可能误删正常文本，也可能漏掉未知密钥、用户输入和编码内容。请勿将真实日志、私密规则或未核查的输出提交到仓库。
