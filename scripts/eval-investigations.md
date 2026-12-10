# Synthetic investigation evaluation

Generate fixtures and their expected results using Python 3.10 or newer. Preparation runs offline and needs only Python.

```sh
python3 scripts/eval-investigations.py /tmp/lia-eval
```

Each case contains synthetic source files, the model prompt, and `expected.json` with the exact verdict, original file hashes, and expected evidence lines. Optional `--case NAME` selects one or more cases.

| Case | What the evaluator checks |
| --- | --- |
| `unknown-format` | Two throttles from the right node, verified citations, successful parser preview and indexing, 45 indexed records with known times |
| `mass-classification` | Three exceptions among 2,400 records, verified exception citations, a grouping and classification operation, and correct persisted classifications |
| `cross-file-pivot` | A session joins three files, ending at the exported object, with verified evidence from each file |
| `benign-hypothesis` | An approved drill explains the apparent incident, with evidence from the activity and change records |
| `incomplete-scope` | The report identifies the collection gap and preserves uncertainty about the unobserved window |
| `resume` | A second invocation continues the same case and cites a Finding saved by the first phase when available |

When ready to make model requests, use a packaged LIA executable and a dedicated Pi profile. `--run` explicitly opts into sending these generated inputs to the provider selected in that profile. Use the same profile, model settings and LIA revision for comparative runs. Keep a new output directory for each run. The runner reads no credentials from the profile and inherits the environment for LIA to resolve its configured credentials.

```sh
python3 scripts/eval-investigations.py /tmp/lia-eval \
  --run --lia /path/to/lia --profile /path/to/lia-eval-profile
```

`result.json` records the verdict match, evidence verification rate, expected evidence recall, elapsed seconds, and trace-observed core tool calls and provider usage. The scorer matches original path, record start line, and verified SHA-256 from the saved report. It separately measures observed classification precision and recall, wrong benign assignments, undetermined records, and records with no effective classification. Token usage is `null` when no completion reports nonzero usage. The evaluator exits nonzero for an operational failure such as a missing final report. The result file records quality misses separately.

By default, `resume` performs a clean two-phase handoff. On POSIX, add `--case resume --interrupt-after 30` to send SIGINT during the first phase if it is still running. The result records whether the signal was sent, whether both phases used the same Pi session, and which prior Findings appeared in the final report. A signal before any Finding is saved can exercise interruption without demonstrating Finding reuse. `--timeout` sets the maximum wait per phase before the runner begins shutdown. The output directory includes per-phase console logs, isolated case directories, and scored Markdown reports.
