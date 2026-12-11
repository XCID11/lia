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

1. Before drafting, reopen relevant saved Findings and measurements with `lia_case_state` using `finding_id` and `query_id`. Use the saved Finding's kind, claim, and review status. Correct it in the case if new evidence changes the claim. Cite saved measurements for material counts and negative searches. Check their selectors, capture windows, count basis, omissions, and observability. Use actual `[F#]`, `[E#]`, and `[Q#]` citations and code for literal IDs. Check bare-token warnings in context. Resolve malformed citations from actual case references.
2. Write a concise draft with `lia_work_write` using a relative `.md` `path` and Markdown `content`. For a longer report, save an initial section, then append one section at a time with `append: true` and the latest `expected_sha256`. If finishing later, record the draft path in the open reporting task.

   Use saved values directly in the draft. Put each insert on its own line, with blank lines around it. `{{lia:count Q3}}` inserts the saved matching-record count and its citation. `{{lia:table Q8 rows=2,5}}` inserts selected saved group or keyword-count rows with scope and capture limits. Choose 1–20 distinct row numbers relative to the saved window, starting at 1. Select captured rows only. Ordinary Markdown remains available.

3. Start `report_review` in `lia_case_state` with the draft `path`. Review the rendered text, including expanded inserts. Compare each claim with the bounded evidence preview, saved Finding, or exact measurement. Check the preview's original availability and use `detail` for a full Finding or measurement. Choose `fields` from the actual schema and use `checks` with `evidence_id`, exact `field`, and typed `equals` for material values such as times, identifiers, and states. Use `decode_json` for JSON-encoded string fields when needed. Continue with the same `path`, `snapshot`, and `offset` from `next_offset` until you receive `review_token`. Correct missing references or failed checks. Use targeted reads for disputed facts.

   When you omit `fields`, use the bounded `raw_preview` when available. For additional comparisons after a completed review, send the same `path` and `snapshot` with `add_checks: true`, the new `checks`, and any needed `decode_json` paths. Omit `fields` and `offset`. Prior comparisons stay in the receipt. Restart review if the draft, cited scope, or reviewed original changed. Use the resulting completed `review_token`.

4. For a local correction, use `lia_work_write` with `path`, current `expected_sha256`, and `replace` containing `old` and `new`. Choose `old` to match exactly once. Use an empty `new` to remove the text. Retrieve the hash with `lia_work_read` at offset zero if needed. Start a new review at offset zero after editing the draft or its cited Findings.
5. Call `lia_finalize_report` with `path`, `title`, and the completed `review_token`. Set `no_findings` to true for an explicit no-finding outcome and explain the checked scope. The evidence receipt preserves explicit checks and their results, including a zero count, original availability at review and publication, and cited Findings as published. After success, give the report destination, brief outcome, and material limits. Include publication warnings about unavailable originals or changes in availability.
