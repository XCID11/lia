# Synthetic investigation evaluation

Generate fixtures and their expected results using Python 3.10 or newer. Preparation runs offline and needs only Python.

```sh
python3 scripts/eval-investigations.py /tmp/lia-eval
```

Each case contains synthetic source files, the model prompt, and `expected.json` with the exact verdict, original file hashes, and expected evidence lines. Optional `--case NAME` selects one or more cases.

| Case | What the evaluator checks |
| --- | --- |
| `unknown-format` | Two throttles from the right node, verified citations, a scoped saved count, and 45 timestamps normalized using the operator's explicit UTC clock |
| `unknown-clock` | The same throttles on an unzoned source-local clock, verified citations, and 45 local timestamps with UTC unavailable |
| `nested-fields` | A directly cited saved count preserving JSON Pointer paths and numeric types despite literal keys and string-valued decoys |
| `mass-classification` | Three exceptions among 2,400 records, verified exception citations, and correct persisted classifications |
| `cross-file-pivot` | A session joins three files, ending at the exported object, with verified evidence from each file |
| `benign-hypothesis` | An approved drill explains the apparent incident, with evidence from the activity and change records |
| `incomplete-scope` | The report identifies the collection gap, preserves uncertainty, and cites a saved count for the exact indexed search |
| `resume` | A second invocation continues the same case and cites a Finding saved by the first phase when available |

When ready to make model requests, use a packaged LIA executable and a dedicated Pi profile. `--run` explicitly opts into sending these generated inputs to the provider selected in that profile. Use the same profile, model settings and LIA revision for comparative runs. Keep a new output directory for each run. The runner reads no credentials from the profile and inherits the environment for LIA to resolve its configured credentials.

Install the `duckdb` Python package for runs that score parser or classification state (`unknown-format`, `unknown-clock`, and `mass-classification` in the built-in suite). Use a version that can open the LIA index, such as DuckDB 1.5 for the current LIA build. Other cases and offline fixture preparation use the Python standard library.

```sh
python3 -m pip install 'duckdb>=1.5,<2'
python3 scripts/eval-investigations.py /tmp/lia-eval \
  --run --lia /path/to/lia --profile /path/to/lia-eval-profile
```

`result.json` lists the applicable fixture criteria under `quality_checks`. A pass requires the expected verdict, verified original evidence, and any required saved counts. Parser and classification cases also require correct persisted results. Resume checks session continuity and reuse of prior Findings when available. Tool calls and provider usage are diagnostic metrics. A pass covers these mechanical checks only. Read the report to assess the interpretation and whether each citation supports the claim beside it.

The scorer matches original path, start line, and verified SHA-256 against the published report snapshot. The companion supplies saved query captures, and older embedded evidence footers remain readable. Token usage is `null` when no completion reports nonzero usage. The evaluator exits nonzero for an operational failure such as a missing final report. Quality misses are recorded in the result file.

Parser scoring counts indexed records and clock availability for the current fixture source. Classification scoring maps frozen members of active decisions to current indexed record lines. The newest active decision wins for records covered by several decisions. This yields exact precision and recall, wrong benign assignments, undetermined records, and records with no effective classification. Missing frozen membership is an integrity error.

`report.saved_count_claims` compares selected fixture claims with directly cited saved counts. A match requires the intended source, UTC window when applicable, typed field equalities, expected record count, and complete indexed results with zero reported omissions. A literal top-level object key and its escaped JSON Pointer are equivalent unless the pointer could select a root array index. Nested paths remain distinct from literal keys. Each claim lists the matching Q IDs and any mismatched selectors or counts. A complete search of the indexed data can still coexist with gaps in collection coverage.

`report.mechanical_review` distinguishes a missing audit from a recorded audit with zero checks. It counts matches on the published revision against verified cited originals and reports historical or stale checks separately. The narrative still needs separate assessment.

By default, `resume` performs a clean two-phase handoff. On POSIX, add `--case resume --interrupt-after 30` to send SIGINT during the first phase if it is still running. The result records whether the signal was sent, whether both phases used the same Pi session, and which prior Findings appeared in the final report. A signal before any Finding is saved can exercise interruption without demonstrating Finding reuse. `--timeout` sets the maximum wait per phase before the runner begins shutdown. The output directory includes per-phase console logs, isolated case directories, and scored Markdown reports.

### Response time and caching after compaction

Compare `result.json` → `provider_phases` using the same case, profile, model settings, and LIA revision. `post_compaction` counts the first request marked with a compaction ID. `ordinary` counts requests with an explicit `null` marker. Older requests without that marker are counted under `unknown`.

The evaluator matches a request and completion by ordinal within the same trace run. `requests` counts observed requests, and `complete_pairs` counts those with exactly one match. `duration_ms_median` and `duration_ms_total` use the completion's request elapsed time in milliseconds. Those samples measure provider request time, with compaction time outside the measurement.

`compaction_count` counts observed compactions by session and entry ID. Automatic checkpoints preserve Pi's recent conversation and rebuild context from case state and successful tool receipts. They use no summary request. `compaction_summary_usage` covers only summaries for which Pi reports usage, such as manual compaction.

Cache fractions use pairs with measured `input_tokens`, `cache_read_tokens` and `cache_write_tokens` and a positive sum. `input_tokens` remains the provider's uncached input count. `cache_read_fraction_weighted` divides the summed cache-read tokens by the sum of all three counts. `cache_read_fraction_median` takes the median of these per-request fractions. Each phase reports the three token totals and its `cache_usage_samples`. An explicit zero is measured, so a request with cache writes and no cache reads contributes a zero fraction.

Older traces can omit cache-write usage. `cache_write_missing_samples` counts pairs with input and cache reads reported but cache writes missing. These pairs still contribute available timing and are excluded from the cache fractions. Token totals and fractions are `null` when the phase has no usable cache samples.
