---
name: reporting
description: Write a cited Markdown incident or investigation report with a 5W1H summary. Save, review, and publish from the case work area.
---

# Write the report

## Incident report format

Use a descriptive title and begin with **Summary**. Give the reader the current outcome and answer these six questions in short bullets. Cite the principal evidence and say when an answer is unknown, unverified, or outside the collection's visibility.

- **What** happened or was investigated, and what outcome did the available evidence establish?
- **When** was the activity first and last observed, and what clock or time zone applies? Distinguish event, detection, and response times when known.
- **Where** was the activity observed, and which systems, services, locations, or data were affected?
- **Who** or what was observed? Identify the recorded accounts, processes, or other actors and their roles. Establish attribution only when supported independently.
- **Why** did it happen? Give an established cause or contributing factors, or state that the cause is unknown. Label any proposed cause or motive as a hypothesis.
- **How** did it unfold? Summarize the supported sequence or mechanism and identify any missing links.

Use the following headings for the body and keep each section proportional to the available evidence and the reader's needs:

- **Scope and coverage**. State the objective, reviewed time bounds, sources, methods, parser or clock assumptions, and collection gaps. Give imported, filtered, searched, and classified scopes separately when relevant. Distinguish Found, Not found in the checked scope, Not observable in this collection, and Unknown.
- **Timeline**. List significant events with time, event description, and citations. State the clock basis. Use parsed local time within one source and verified time offsets for comparison across sources. Use timestamp extrema for time bounds. Label the earliest or latest event observed without assuming it marks the incident's beginning or end.
- **Findings and assessment**. Cite observed facts and distinguish hypotheses, possible intent, verified outcomes, and conflicting evidence. Explain the basis for confidence and consider credible alternative explanations when they would change the conclusion.
- **Impact and response**. Describe verified effects, observed extent, and remaining exposure. Give scoped measurements when available. Separate completed response or recovery actions and their verified effects from actions still in progress or proposed. State when impact or response status could not be assessed.
- **Open questions and next steps**. Say what remains unresolved and what evidence or action could resolve it. Include an owner, priority, or due date when provided, and refer to saved case tasks where applicable.

For a triage report, partial investigation, or scoped no-finding result, use the same questions and keep the body brief. State what was checked and the limits of each conclusion.

## Draft, review, and publish

1. Before drafting, reopen relevant saved Findings and measurements with `lia_case_state` using `finding_id` and `query_id`. Use the saved Finding's kind, claim, and review status. Correct it in the case if new evidence changes the claim. Cite saved measurements for material counts and negative searches. Check their selectors, capture windows, count basis, omissions, and observability. Use actual `[F#]`, `[E#]`, and `[Q#]` citations and code for literal IDs. Check bare-token warnings in context. Resolve malformed citations from actual case references.
2. Write a concise draft with `lia_work_write` using a relative `.md` `path` and Markdown `content`. For a longer report, save an initial section, then append one section at a time with `append: true` and the latest `expected_sha256`. If finishing later, record the draft path in the open reporting task.

   Use saved values directly in the draft. Put each insert on its own line, with blank lines around it. `{{lia:count Q3}}` inserts the saved matching-record count and its citation. `{{lia:table Q8 rows=2,5}}` inserts selected saved group or keyword-count rows with scope and capture limits. Choose 1–20 distinct row numbers relative to the saved window, starting at 1. Select captured rows only. Ordinary Markdown remains available.

3. Call `lia_report_review` with the draft `path` to start or resume. Follow its `review_state` and copy `next_args` for pages. Check that the summary addresses all six questions and that the evidence supports each material claim about attribution, cause, impact, or response. Use `detail` for a full Finding or measurement. Choose `fields` from the actual schema and use typed `checks` for material values. Core's review records mechanical comparisons. You evaluate meaning, causal links, and uncertainty.
4. For a failed check, inspect its actual value or the suggested schema lookup. Use `add_checks: true` with the current `snapshot` and that check's `check_id` to correct the field or expectation. Correct any affected draft claim using `lia_work_write` with the current `expected_sha256` and an exact `replace: {old, new}`. Resume `lia_report_review` by path after an edit. For an unsupported claim, explain the uncertainty in the draft and copy that statement as the `reason` in `resolve_checks`. Failed attempts remain in the audit record.
5. When the review is publishable, call `lia_finalize_report` with its `next_args` and a title. Set `no_findings: true` for an explicit no-finding outcome and describe the checked scope. After success, give the destination, main outcome, and material limits. When more checks add no evidence and the draft remains blocked, save the unresolved questions and draft path for a later continuation.
