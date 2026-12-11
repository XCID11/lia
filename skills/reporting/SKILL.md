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

1. Draft from saved Findings and verified evidence. Preserve review status and scope. Cite a saved `[Q#]` for each material count or negative search and check its selector, result, omissions, and observability. Use bracketed citations with actual case IDs. Put literal log text and identifiers in code spans or fences. Evaluate warnings about bare citation-like tokens in context. Resolve explicit malformed or out-of-range citations using actual records, Findings, or saved measurements.
2. Write a concise draft with `lia_work_write` using a relative `.md` `path` and Markdown `content`. For a longer report, save an initial section, then append one section at a time with `append: true` and the latest `expected_sha256`. If finishing later, record the draft path in the open reporting task.
3. Start `report_review` in `lia_case_state` with the draft `path`. Select `fields` and use `checks` with `evidence_id`, exact `field`, and typed `equals` for claims suited to equality checks. For a JSON-encoded string, add its JSON Pointer to `decode_json`. Compare every citation occurrence with its record, Finding, or saved measurement. Use `detail` to expand a Finding or measurement. Check original availability, selector, count basis, and omissions where relevant. Continue with the same `path`, `snapshot`, and `offset` from `next_offset` until you receive `review_token`. Correct missing references or failed checks. Use targeted evidence reads for disputed facts.
4. For a local correction, use `lia_work_write` with `path`, current `expected_sha256`, and `replace` containing `old` and `new`. Choose `old` to match exactly once. Use an empty `new` to remove the text. Retrieve the hash with `lia_work_read` at offset zero if needed. Start a new review at offset zero after editing the draft or its cited Findings.
5. Call `lia_finalize_report` with `path`, `title`, and the completed `review_token`. Set `no_findings` to true for an explicit no-finding outcome and explain the checked scope. The evidence receipt preserves explicit checks and their results, including a zero count, original availability at review and publication, and cited Findings as published. After success, give the report destination, brief outcome, and material limits. Include publication warnings about unavailable originals or changes in availability.
