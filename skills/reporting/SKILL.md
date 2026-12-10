---
name: reporting
description: Read before drafting a cited Markdown report. Save a draft and validate and register the report from the case work area.
---

# Write the report

Use these sections when they add information:

- **Objective and scope**. Summarize the question, reviewed time bounds, sources, and case constraints.
- **Findings**. State observed facts and cite record IDs. Explain interpretations, confidence, and conflicting evidence.
- **Timeline**. Include relevant events with verified offsets. Use original timestamps and identify unresolved offsets when the source clock is unknown.
- **Coverage**. Give imported, filtered, searched, and classified scopes separately. Identify parser provenance, unknown times, and unavailable sources. Distinguish Found, Not found in the checked scope, Not observable in this collection, and Unknown.
- **Open questions**. Record unresolved hypotheses and next investigative tasks.

1. Check each material claim against saved Findings, original evidence, or saved measurements. Reopen relevant `query_id` entries and verify exact selectors, counts, and observability before reporting a material count or zero match. Cite actual IDs in visible prose, such as [F12] for a Finding, [E42] for a record, and [Q3] for a saved query, count, or group. Put literal log text in code spans or fences.
2. Write a concise draft with `lia_work_write` using a relative `.md` `path` and Markdown `content`. For a longer report, save an initial section, then append one section at a time with `append: true` and the latest `expected_sha256`. If finishing later, record the draft path in the open reporting task.
3. Call `lia_finalize_report` with the draft `path` and a `title`. Finalization reads and verifies citations from the Markdown. Set `no_findings` to true for an explicit no-finding outcome and explain the checked scope and limits.
4. If validation fails, correct the saved draft with `lia_work_write` and its current hash as `expected_sha256`. Retrieve the hash with `lia_work_read` at offset zero if needed. Retry finalization with the corrected draft. Give the investigator the registered report destination after a successful receipt.
