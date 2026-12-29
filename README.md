# TraceSafe

Prepare small JSON traces for manual review before sharing a bug report. Choose a coarse latency histogram, validated event metrics or targeted value masking. Runs offline with Python 3.9+ on macOS and Linux. No dependencies, telemetry, file discovery or remote checks.

[中文简述](#中文简述) · [Synthetic trace](tests/fixtures/demo.jsonl) · [MIT](LICENSE)

## Choose what to keep

| Goal | Command | What survives |
| --- | --- | --- |
| Share a latency distribution | `--aggregate --out latency.json` | Fixed buckets with rounded counts meeting a minimum |
| Check a summary | `--check-aggregate` | Read-only format check |
| Prepare a small performance example | `--strict --out metrics.jsonl` | Only validated fields from the fixed metrics-v1 schema |
| Check the exact file you plan to share | `--check` | Read-only policy result on stdout |
| Keep context for local debugging | `--rules policy.json --out review.jsonl` | Original keys and all values outside the masking rules |

**Review the final file locally.** These modes reduce exposure. None establishes anonymity, verifies the meaning of a field or guarantees that a file is safe to publish. Share only the minimum necessary.

## Publish a coarse latency summary

Use this mode when a bug report needs the scale of slowdowns without individual timings or event order. Start with the [synthetic timing fixture](tests/fixtures/timings.jsonl). Run from the repository root and choose a fresh output path.

```sh
python3 -I tracesafe.py tests/fixtures/timings.jsonl --aggregate --dry-run
python3 -I tracesafe.py tests/fixtures/timings.jsonl --aggregate --out latency.json
python3 -I tracesafe.py latency.json --check-aggregate --min-count 5
```

The fixture has 22 timed events. Its five raw counts in ascending latency order are 6, 3, 11, 1 and 1. Only the first and third reach the default threshold. The resulting file contains one compact JSON object with alphabetically sorted keys and a final LF.

```json
{"bucket_counts":{"ms_0_9":5,"ms_10000_plus":null,"ms_1000_9999":null,"ms_100_999":10,"ms_10_99":null},"min_count":5,"policy":"latency-v1","visible_floor":15}
```

### Counting and suppression

1. `--aggregate` applies the same [metrics-v1](#what-metrics-v1-accepts) selection, type checks, size limits and depth limits as strict export. Unknown fields and their descendants are omitted. A missing selection or malformed event blocks the whole run. You can narrow the population with `--select '/events/*'`.
2. Each selected object with `ms` or `duration_ms` contributes one measurement. Both keys in one event must agree and count once. Objects without a timing still undergo validation. Timed parents and timed children count separately, so durations can overlap. Choose comparable events before interpreting this histogram.
3. The fixed inclusive ranges in milliseconds are 0–9, 10–99, 100–999, 1,000–9,999 and 10,000–86,400,000. Labels, status values, exact measurements, identifiers, original keys and event ordering are never carried into the summary.
4. Choose `--min-count` once from 5 (default), 10 or 20. For threshold **k**, counts below **k**, including zero, become `null`. Larger counts round down to a multiple of **k**. A visible 10 at threshold 5 represents 10 to 14 events. `visible_floor` sums the visible rounded counts. It is a lower bound on timed events. No separate raw total, count of hidden events or percentage is emitted.
5. If no bucket qualifies, the CLI returns exit 5 with `insufficient_data` and creates no file. Try the smaller `tests/fixtures/demo.jsonl` to see this. Other policy failures include `invalid_metrics` and `conflicting_timing`. The input limit is 500,000 timed events in addition to the strict limits. Aggregate output always uses a new `.json` file, even for JSONL input. Stdout reports only the policy and a fixed result label.

### Verify the file before sharing

`--check-aggregate` reads a single `.json` file of up to 1,024 bytes. It checks exact fields, policy, threshold, five buckets, integer multiples, sum, bounds and canonical bytes. Without `--min-count` it accepts any supported threshold. Supply one to require that exact value. The checker never opens the original trace. Stop on **any nonzero exit**.

```json
{"policy": "latency-v1", "result": "format_only"}
```

**A successful check confirms format only.** A fabricated but internally consistent summary can pass. The tool cannot certify provenance, accuracy, anonymity or differential privacy. A single person or request may contribute many events. Bucket counts, visible totals and comparisons between overlapping exports can disclose sensitive activity. Rounded values can even equal true counts. Avoid sharing overlapping subsets or multiple thresholds for the same data. Review the final file and its filename locally.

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

Only the selected subtree is projected. Each discarded field inside that subtree counts once as `omitted_field`, regardless of its size. Siblings outside the selection are excluded from counts. A successful dry run reports `projectable`. Incompatible flags fail before reading input. Use `--select` only with `--strict` or `--aggregate` and keep `--rules` and `--link` for the original masking mode.

### Review selection coverage locally

An empty `counts` object can still mean that entire branches were skipped by `--select`. Before sharing, check which metrics survived and whether any projected record lacks timings. Add `--coverage` to a strict dry run or export.

```sh
python3 -I tracesafe.py tests/fixtures/demo.jsonl --strict --select '/events/*' --coverage --dry-run
```

Here `coverage.excluded_fields` is 7. These are siblings of the two selected `events` fields, including valid metrics such as `step`. Inside the selected arrays, `counts.omitted_field` is 3. All three projected events carry `ms` and both records have timings.

| Field in `coverage` | How to read it |
| --- | --- |
| `excluded_fields`, `excluded_items` | Object siblings and array elements skipped along the selector. Each skipped subtree counts once. A wildcard visits every item. |
| `retained_fields` | Number of occurrences of each of the eight public schema keys in the output, including zeros. |
| `events`, `timed_events` | Projected objects including parent events, and how many have either timing key. Two keys on one event count once here, even when their values differ. |
| `records_without_timing` | Records with no retained timing anywhere in their projected structure. Zero milliseconds counts as present. |

The extra object appears only on successful `--strict` runs that requested it. It never changes the exported file. Checking a finished file cannot reconstruct exclusions. Masking, checks and aggregation reject this flag.

**Keep coverage reports local.** Even when two exports are byte-for-byte identical, counts and changes in counts can reveal the structure, size and activity of data left out of the export. For example, start with an object whose `events` array contains 25 synthetic events. Select `/events/0`, append 12 events to the array and repeat the export. Both exports contain the same first event, but `coverage.excluded_items` rises from 24 to 36.

Coverage cannot tell if the right path was selected, whether a number is an identifier or whether sharing is safe. Verify the final bytes separately with `--check`.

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
* Remaining string values containing a configured case-sensitive literal are replaced in full. Unmatched literals are allowed. Then `SIGNALS` checks for Bearer/Basic text, common credential assignments, private key headers and email-like fragments. The first match masks the whole string and counts once. Bearer/Basic and assignment signals now match directly after non-ASCII text, as in `使用Bearer SYNTHETIC`. A preceding ASCII letter, digit or underscore still blocks that match.
* By default every mask becomes the string `[MASKED]`, even for objects and numbers. Optional `--link` numbers equal masked strings alike in first-seen order across records. Mapping lives in process memory. Identical runs reproduce the same output. This reveals equality and frequency, existing text may resemble aliases, and unmasked copies remain unchanged. Never treat aliases as anonymous or stable IDs across files.

## Boundaries

**Review masked values locally.** Ordinary text such as `选择Basic 模式` or `每token=7毫秒` can be masked in full. A fullwidth equals sign (`＝`), a fullwidth keyword or a zero-width space inside a keyword can prevent detection. Masking cannot guarantee anonymity or catch every sensitive value.

**Original masking mode retains keys verbatim.** Unknown credentials, names, unstructured prompts, encoded or split values and uncommon schema variants can survive. Mask their enclosing fields explicitly. Zero counts do not establish safety. Never submit real traces or private rules to issues or CI.

Use trusted local directories and regular UTF-8 files. Final symlinks are refused. The suffix selects one object or array (`.json`) or one per line (`.jsonl`, LF or CRLF). Blank records, duplicate keys and nonstandard numeric constants fail. Original masking mode preserves numeric spelling. Strings are JSON escaped and output is compact with a final LF. Input is limited to 8 MiB, policy to 64 KiB and each list to 128 distinct nonempty strings. In original masking mode traversal stops with an error beyond depth 100. Duplicate destination, rules and selection options fail to prevent silent overrides. Processing is in memory and can require much more than the file size. Avoid hostile workloads.

Publication requires a filesystem supporting hard links. The CLI stages a private file in the destination directory, flushes and syncs it, then links it atomically under a new name. Existing destinations always fail. A crash may leave a private staging file. This provides no secure deletion or power-loss guarantee. After a cleanup or stdout failure the complete output may already exist.

| Exit | Meaning |
| --- | --- |
| 0 | Operation succeeded |
| 2 | Invalid invocation or source suffix |
| 3 | Invalid data, size limits, invalid selector syntax or unmatched masking rule |
| 4 | I/O failure, including occupied destination |
| 5 | Strict or aggregate policy blocked export or check, including missing selections and insufficient samples. JSON report on stdout |

## 中文简述

TraceSafe 在本机处理显式指定的 JSON 或 JSONL 文件。如果只想说明性能分布，优先用汇总模式。下面的合成样例可以直接复验。

```sh
python3 -I tracesafe.py tests/fixtures/timings.jsonl --aggregate --out summary.json
python3 -I tracesafe.py summary.json --check-aggregate --min-count 5
```

汇总模式复用严格校验，只对选中结构中的 `ms` 和 `duration_ms` 计数。同一事件两者相同时只计一次，不同则整批拦截。父子事件有各自的耗时时分别计数，可能重叠。支持用 `--select '/events/*'` 缩小范围。未知字段及其子树会被移除。最多处理 50 万条计时。

五个固定区间按毫秒划分，分别为 0–9、10–99、100–999、1,000–9,999 和 10,000–86,400,000。门槛 `--min-count` 只能指定一次，可选 5、10、20，默认 5。空桶和低于门槛的桶都写为 `null`，其余计数向下取整为门槛的倍数。样例有 22 条计时，原始桶计数依次为 6、3、11、1、1。默认只显示 5 和 10，`visible_floor` 为 15，仅表示可见计数下界。所有桶都未达标时返回退出码 5，不生成文件。

`--check-aggregate` 只读核验 1,024 字节以内的汇总 JSON。指定门槛时必须完全匹配。返回 `format_only` 仅说明格式和计数关系符合规则，手工编造的合规数据也能通过。门槛按事件计算，一人可能产生很多事件。可见计数、下界和多次发布的差异都可能泄露活动信息。该模式不提供匿名或差分隐私保证，避免分享同一批数据的多个门槛或重叠子集。

如果确实需要保留逐条指标，用 `--strict --dry-run` 预检，再用 `--strict --out metrics.jsonl` 导出。严格模式只保留经过校验的计时、步骤、状态和事件结构。可用 `--select '/events/*'` 提取嵌套数组。任一记录或数组分支缺少指定路径，整批不写出。

需要知道选取路径跳过了什么，可以执行 `python3 -I tracesafe.py tests/fixtures/demo.jsonl --strict --select '/events/*' --coverage --dry-run`。示例中选区外跳过 7 个同级字段，选区内另有 3 个字段被移除。即使原报告的 `counts` 为空，选区外也可能跳过整棵子树。

仅在成功的严格预检或导出中，`--coverage` 会额外统计选区外跳过的字段与数组元素、保留的各类指标、事件数、含计时的事件数和完全没有计时的记录数。父子事件分别计数，同一事件有两个计时字段只算一次，不判断两者是否相符。报告不含原始值、路径或自定义字段名。统计不能确认选对了路径或可以安全分享。

**覆盖报告仅供本地查看。** 即使两次导出的文件逐字节相同，计数及其变化仍可能暴露未导出部分的结构、规模和活动。例如，在包含 25 个合成事件的 `events` 数组中，用 `/events/0` 选取第一个事件，再向数组末尾追加 12 个事件后重新导出。两次导出的都是同一个事件，但 `coverage.excluded_items` 从 24 增至 36。

对准备分享的文件单独执行 `python3 -I tracesafe.py metrics.jsonl --check`。只读检查同时核对字段、类型和文件格式。退出码 5 表示策略拦截，其他非零退出码也应停止分享。通过检查仍需人工确认，合规的数字可能是标识符，时间、顺序和次数也可能暴露身份或活动。

需要保留更多上下文时，使用原有遮盖模式。先用上方合成样例运行 `--dry-run`，查看各类替换次数和首次命中的记录编号。用 `--out` 指定新文件，已有文件不会被覆盖。可通过 `--rules` 指定嵌套字段路径和字面量，命中后替换整个字段值。可选的 `--link` 方便在一次运行中关联相同字符串，也会暴露重复关系。

请在分享前逐项人工复核。原有遮盖模式现在能识别紧接中文的 Bearer、Basic 和赋值信号，如 `使用Bearer SYNTHETIC`，也可能整段误遮盖 `选择Basic 模式` 或 `每token=7毫秒`。全角等号（`＝`）、全角关键词或关键词内的零宽空格仍可能导致漏遮。该模式保留字段名，仍可能漏掉未知密钥、用户输入和编码内容，不能保证匿名或零遗漏。请勿将真实日志、私密规则或未核查的输出提交到仓库。
