# TraceSafe

Prepare small JSON traces for manual review before sharing a bug report. Keep timings, status codes and event order while suppressing selected values. Runs offline with Python 3.9+ on macOS and Linux. No dependencies, telemetry, file discovery or remote checks.

[中文简述](#中文简述) · [Synthetic trace](tests/fixtures/demo.jsonl) · [MIT](LICENSE)

## Try the synthetic example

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

## Adapt to a schema

Pass an explicit local JSON file with `--rules`. Both lists are optional. Keep policies private and outside version control.

```json
{"paths":["/events/*/memo","/sessions/0/contact"],"literals":["FAKE-712"]}
```

* Paths start at each record. Match exact case-sensitive object keys or zero-based array indices. A whole segment `*` matches any one child, including object members. Use `~1` for slash and `~0` for tilde. No recursive descent or literal star selector. Each path must match at least once across the file. A parent mask stops traversal, so remove redundant child rules. A match in one record cannot guarantee coverage elsewhere.
* Rules only add masks. A path replaces the entire selected subtree. Next, built-in field names ignore case, dots, whitespace, underscores and hyphens. Examples include `Authorization`, `X-API-Key`, `user_id`, `email`, `input`, `messages` and `body`. An exact lowercase `name` or `key` identifying such a field also protects its sibling `value`. See `FIELDS` in [tracesafe.py](tracesafe.py) for all names.
* Remaining string values containing a configured case-sensitive literal are replaced in full. Unmatched literals are allowed. Then `SIGNALS` checks for Bearer/Basic text, common credential assignments, private key headers and email-like fragments. The first match masks the whole string and counts once. Broad matches like “basic example” can remove useful text.
* By default every mask becomes the string `[MASKED]`, even for objects and numbers. Optional `--link` numbers equal masked strings alike in first-seen order across records. Mapping lives in process memory. Identical runs reproduce the same output. This reveals equality and frequency, existing text may resemble aliases, and unmasked copies remain unchanged. Never treat aliases as anonymous or stable IDs across files.

## Boundaries

**Review every output locally before sharing.** Keys are retained verbatim. Unknown credentials, names, unstructured prompts, encoded or split values and uncommon schema variants can survive. Mask their enclosing fields explicitly. Zero counts do not establish safety. Never submit real traces or private rules to issues or CI.

Use trusted local directories and regular UTF-8 files. Final symlinks are refused. The suffix selects one object or array (`.json`) or one per line (`.jsonl`, LF or CRLF). Blank records, duplicate keys and nonstandard numeric constants fail. Numeric spelling is preserved. Strings are JSON escaped and output is compact with a final LF. Input is limited to 8 MiB, policy to 64 KiB and each list to 128 distinct nonempty strings. Traversal stops with an error beyond depth 100. Processing is in memory and can require much more than the file size. Avoid hostile workloads.

Publication requires a filesystem supporting hard links. The CLI stages a private file in the destination directory, flushes and syncs it, then links it atomically under a new name. Existing destinations always fail. A crash may leave a private staging file. This provides no secure deletion or power-loss guarantee. After a cleanup or stdout failure the complete output may already exist.

| Exit | Meaning |
| --- | --- |
| 0 | Report generated |
| 2 | Invalid invocation or source suffix |
| 3 | Invalid data, limits, policy or unmatched path |
| 4 | I/O failure, including occupied destination |

## 中文简述

TraceSafe 在本机处理显式指定的 JSON 或 JSONL 文件。先用上方合成样例运行 `--dry-run`，查看各类替换次数和首次命中的记录编号。用 `--out` 指定新文件，已有文件不会被覆盖。可通过 `--rules` 指定嵌套字段路径和字面量，命中后替换整个字段值。可选的 `--link` 方便在一次运行中关联相同字符串，也会暴露重复关系。

请在分享前逐项人工复核。工具保留字段名，可能误删正常文本，也可能漏掉未知密钥、用户输入和编码内容。请勿将真实日志、私密规则或未核查的输出提交到仓库。
