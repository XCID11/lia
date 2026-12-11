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

1. Draft from saved Findings and verified evidence. Preserve review status and scope. Cite a saved `[Q#]` for each material count or negative search. Check its selector, result, omissions, and source observability. Use actual IDs in visible prose, such as [F12] for Finding 12, [Q3] for saved measurement 3, and [E42] for returned record 42. Put literal log text in code spans or fences.
2. Write a concise draft with `lia_work_write` using a relative `.md` `path` and Markdown `content`. For a longer report, save an initial section, then append one section at a time with `append: true` and the latest `expected_sha256`. If finishing later, record the draft path in the open reporting task.
3. Start `report_review` in `lia_case_state` with the draft `path`. Choose `fields` from the source schema and optional `checks` with the cited `evidence_id`, exact `field`, and typed `equals` value. Compare each citation occurrence with the record values, saved Finding kind and body, or saved measurement. Use `detail` to expand an F or Q card. For Q, check source, time bounds, selector, the basis of the count, and omissions. A returned page supports claims about that page. Continue with the same `path`, returned `snapshot`, and `offset` from `next_offset` until you receive `review_token`. Correct missing references or failed checks before finalizing. Use targeted evidence reads for disputed or missing facts.
4. For a local correction, use `lia_work_write` with `path`, current `expected_sha256`, and `replace` containing `old` and `new`. Choose `old` to match exactly once. Use an empty `new` to remove the text. Retrieve the hash with `lia_work_read` at offset zero if needed. Start a new review at offset zero after editing the draft or its cited Findings.
5. Call `lia_finalize_report` with `path`, `title`, and the completed `review_token` for the current draft. Set `no_findings` to true for an explicit no-finding outcome and explain the checked scope and limits. After success, give the report destination, brief outcome, checked scope, and any remaining steps.
