---
name: log-investigation
description: Follow a lead through nearby events and related sources, build a timeline, and test competing explanations using record evidence.
---

# Investigate a lead

1. Form a testable hypothesis from a specific observation. Save the supported observation promptly with `lia_finding`, its record IDs, and the relevant uncertainty. Save the next concrete checks with `lia_todo` and link them to the Finding when useful.
2. Search a bounded scope before and after a verified time or near the record in source order. Use `lia_count` for totals and `lia_group` for distributions. Select only needed fields with `fields` in `lia_query` or `lia_read`. Use an ordinary `lia_read` when you need raw evidence text.
3. Pivot using identifiers such as user, host, session, or path. Check whether identifiers are shared, reassigned, or scoped to one source. Seek independent evidence and a plausible competing explanation.
4. Record source and provider changes, coverage boundaries, and the direction of any gap. Describe execution, outcome, and any inferred impact separately. Check statements against their citations before updating a Finding or closing its task.

On resume, compaction, or a branch change, start from the supplied case-state summary. Use `lia_case_state` for missing Finding details and open tasks. Keep the active handoff to the objective, saved IDs, key evidence references, and next action. Check interrupted operation IDs with `lia_operation` before retrying a mutation.

## Check counts and negative conclusions

Use exact selectors for material results. Include relevant sources, channels or providers, time bounds and basis, and typed field predicates. Use `lia_count` for totals and `lia_query` for supporting examples. Set `save: true` to retain a query, count, or group measurement. Reopen its `query_id` in `lia_case_state` and check the saved selector, measurement, and omissions. Attach the applicable IDs as `query_ids` in `lia_finding`. Include `evidence` when the claim relies on specific records.

- **Found** when a verified match supports the claim. Cite evidence and state its scope.
- **Not found** when the exact search returned zero matches in a verified, observable scope. Cite the saved query and state the bounds of that result.
- **Not observable** when the collection is known to exclude the required source, event, channel, or field. State the coverage limit and the additional evidence that would help.
- **Unknown** when the available evidence cannot establish the conclusion or its prerequisites. Identify uncertainty from gaps, parser provenance, field meaning, or the time basis.

## Persist useful pivots

- Reuse a matching entity or save one with `lia_entity` when an account, host, session, or similar identifier will guide later searches. Include its source or namespace and evidence where available. Keep identities with ambiguous or reused identifiers separate until the evidence connects them.
- Link saved entity or Finding IDs with `lia_relate` when the relationship matters. Use `observed` for links directly supported by cited records. Explain the evidence and uncertainty for `inferred` links. Retrieve a known `id` with `lia_graph` and `category` set to `entities` or `relations`. Page only as needed with `next_before`.
- Put material unfinished checks in `lia_todo`. Specify what to check, what would resolve it, and a `finding_id` when relevant. Recover the task with `lia_case_state` and its `todo_id`. Update the existing task as work progresses and give a reason when marking it `completed` or `skipped`.

In a field projection, use exact top-level keys or JSON Pointer paths from the source schema. Distinguish explicit `null`, missing paths, and unavailable values. Continue a result page only when it serves the current question. Reuse the selector and sort with `next_after_id`. When a long record matters, continue `lia_read` with its `next_offset` and the same snapshot. Use `lia_export_records` for bounded work-file exports that another investigator needs.
