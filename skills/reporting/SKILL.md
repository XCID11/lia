---
name: reporting
description: Read before drafting a cited Markdown report. Save a draft and validate and register the report from the case work area.
---

# Write the report

Use these sections when they add information:

- **Objective and scope**. Summarize the question, reviewed time bounds, sources, and case constraints.
- **Findings**. State observed facts and cite record IDs. Explain interpretations, confidence, and conflicting evidence.
- **Timeline**. State the clock basis. Use parsed local time for ordering within one source and matched UTC offsets for comparison across sources. Verify the indexed time extrema independently from the first and last file positions.
- **Coverage**. Give imported, filtered, searched, and classified scopes separately. Identify parser provenance, unknown times, and unavailable sources. Distinguish Found, Not found in the checked scope, Not observable in this collection, and Unknown.
- **Open questions**. Record unresolved hypotheses and next investigative tasks.

1. Draft from saved Findings and previously verified evidence. Preserve analyst review status and scope. For a count or zero match, check the exact saved selector, count, and observability. Cite actual IDs in visible prose. Use [F12] for Finding ID 12, [Q3] for saved measurement ID 3, and [E42] when a query or read returned LIA record ID 42. Put literal log text in code spans or fences.
2. Write a concise draft with `lia_work_write` using a relative `.md` `path` and Markdown `content`. For a longer report, save an initial section, then append one section at a time with `append: true` and the latest `expected_sha256`. If finishing later, record the draft path in the open reporting task.
3. Review the saved draft with `lia_case_state` using `report_review` and its `path`. Include `fields` for case-specific evidence needed to check a claim. Compare claims with the cited evidence, Findings, and saved selectors in the recap. Follow `next_offset` if more entries are needed. Use a targeted `lia_read` for any material field still missing or disputed.
4. Call `lia_finalize_report` with the draft `path` and `title`. For a reviewed, unchanged draft, pass its `draft_sha256` as `expected_sha256`. Set `no_findings` to true for an explicit no-finding outcome and explain the checked scope and limits.
5. For a local correction, use `lia_work_write` with `path`, the current `expected_sha256`, and `replace` containing `old` and `new`. Choose `old` to match exactly once. Use an empty `new` to remove that text. Retrieve the hash with `lia_work_read` at offset zero if needed. Review changed citations and retry finalization. After success, close the objective with the report destination, brief outcome, checked scope, and any remaining steps.
