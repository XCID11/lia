---
name: log-investigation
description: Follow a lead through nearby events and related sources, build a timeline, and test competing explanations using record evidence.
---

# Investigate a lead

1. Before pivoting, save or update a Finding for any material observation that helps answer the objective. Cite the supporting evidence and preserve the observed fact while its explanation is unresolved. Record a testable hypothesis separately when useful. Save the next concrete check with `lia_todo` and link the Finding when available.
2. When answering requested facts for known records, batch `ids` and needed `fields` in a projected `lia_read`. Check `original_status` and field availability. Read raw evidence for ambiguous, disputed, or unavailable values when useful.
3. Search a bounded window or neighboring records as needed. Combine related conditions with `and` and `or` when the results can distinguish them. Reuse returned evidence IDs, grouped pages, and verified fields. Pivot by independent identifiers and keep material unresolved leads as specific ToDos.
4. Record source and provider changes, coverage boundaries, and the direction of any gap. Describe execution, outcome, and any inferred impact separately. Check statements against their citations before updating a Finding or closing its task.

On resume, compaction, or a branch change, start from the supplied case-state summary. Follow the current report phase when a relevant draft exists. Recover a relevant open check with `lia_case_state` and its `todo_id`, then use its linked `finding_id` and saved Q results for context. Keep the handoff to the objective, unresolved checks, saved IDs, key evidence references, and next action. Check interrupted operation IDs with `lia_operation` before retrying a mutation.

Before `lia_finding`, check recent Findings or search a distinctive title fragment with `lia_case_state` and `text`. Use plain titles and copy the ID assigned by Core for citations. Correct an existing Finding with `lia_edit_node` using its current ID. Identify the exact assertion that changed and the evidence for the correction. Update its title, body, and kind to convey the resulting level of certainty. Add supporting links with `evidence` or `query_ids`. Use `replace_evidence` or `remove_evidence` for corrections to log references and `replace_query_ids` or `remove_query_ids` for saved searches. Correct visible `[Q#]` citations in the body at the same time. The correction preserves prior history and reopens review. Use `lia_relate` for distinct supporting or conflicting Findings.

Use `kind: "fact"` for a directly observed event or verified scoped measurement. Use `hypothesis` for an unverified explanation and record what would distinguish it from plausible alternatives. State the observed action, inferred intent, and evidenced outcome separately.

Before asserting direct process ancestry, match the parent process ID to the child's recorded parent ID. Check host, PID namespace or boot, and process lifetime or PID reuse. Session IDs and time proximity can guide the search for intermediate processes. Establish each link and verify the event that records the outcome before stating causation.

## Check counts and negative conclusions

Use exact source, channel, time, and typed field selectors. `lia_count` and `lia_group` save measurements by default. Use `save: false` for temporary measurements and `save: true` when retaining a `lia_query` page. Verify the returned `query_id` before citing a result. `persistence.status: "unsaved"` leaves the measurement temporary. Reopen saved results before repeating measurements and check selector, count basis, omissions, and observability. Cite relevant `[Q#]` receipts and include `evidence` for record-specific claims.

Check collection health by stream, source, or channel and by the relevant time window. Gap and recovery events may have a collector identifier only. If a result page contains routine health events, group by event or status and inspect rare entries or filter for coverage changes. Look for gaps that overlap the window, including gaps that began before it. Cite records that establish a gap's boundaries and leave unsupported boundaries unknown. A field diagnostic samples individual field values. Use the saved exact measurement for counts and inspect the source schema when a diagnostic suggests a missing field or an incompatible type.

For a count within a requested time window, include the inclusive `from` and exclusive `to` even if all indexed rows currently fall within it. Use `local_from` and `local_to` for a comparable window on one source's unzoned clock. Check whether the source actually covers the window and account for undated rows. Use interval grouping for time buckets and `local_interval` for a source whose clock lacks a verified offset. A literal clock string in `text` counts matches anywhere in the record. Read `lia_sources` with `timeline: true` for time extrema and order reversals. The first indexed record can have a later timestamp than other records.

- **Found** when a verified match supports the claim. Cite evidence and state its scope.
- **Not found** when the exact search returned zero matches in a verified, observable scope. Cite the saved query and state the bounds of that result.
- **Not observable** when the collection is known to exclude the required source, event, channel, or field. State the coverage limit and the additional evidence that would help.
- **Unknown** when the available evidence cannot establish the conclusion or its prerequisites. Identify uncertainty from gaps, parser provenance, field meaning, or the time basis.

## Persist useful pivots

- Save or reuse separate IP, host, account, and session entities. Include namespace, time range, and evidence. Record shared IP observations with their scope. Confirm a host or account link with independent identifiers such as a host ID, lease history, or matching session evidence. Account for NAT, address reuse, and missing client identifiers.
- Link saved entity or Finding IDs with `lia_relate` when the relationship matters. Use `observed` for links directly supported by cited records. Explain the evidence and uncertainty for `inferred` links. Retrieve a known `id` with `lia_graph` and `category` set to `entities` or `relations`. Page only as needed with `next_before`.
- Put material unfinished checks in `lia_todo`. Specify what to check, what would resolve it, and a `finding_id` when relevant. Recover the task with `lia_case_state` and its `todo_id`. Update the existing task as work progresses and give a reason when marking it `completed` or `skipped`.

In a field projection, use exact top-level keys or JSON Pointer paths from the source schema. Distinguish explicit `null`, missing paths, and unavailable values. Continue a result page only when it serves the current question. Reuse the selector and sort with `next_after_id`. When a long record matters, continue `lia_read` with its `next_offset` and the same snapshot. Use `lia_export_records` for bounded work-file exports that another investigator needs.
