---
name: log-investigation
description: Follow a lead through nearby events and related sources, build a timeline, and test competing explanations using record evidence.
---

# Investigate a lead

1. Form a testable hypothesis from a specific observation. Save the supported observation promptly with `lia_finding`, its record IDs, and the relevant uncertainty. Save the next concrete checks with `lia_todo` and link them to the Finding when useful.
2. Search a bounded scope before and after a verified time or near the record in source order. Use `lia_count` for totals and `lia_group` for distributions. Query a narrow page and read the records needed to support or challenge the lead.
3. Pivot using identifiers such as user, host, session, or path. Check whether identifiers are shared, reassigned, or scoped to one source. Seek independent evidence and a plausible competing explanation.
4. Record source and provider changes, coverage boundaries, and the direction of any gap. Describe execution, outcome, and any inferred impact separately. Check statements against their citations before updating a Finding or closing its task.

On resume, compaction, or a branch change, start from the supplied case-state summary. Use `lia_case_state` for missing Finding details and open tasks. Keep the active handoff to the objective, saved IDs, key evidence references, and next action. Check interrupted operation IDs with `lia_operation` before retrying a mutation.

Continue a result page only when it answers a specific question. Reuse the selector and order with `next_after_id`. When a long record matters, continue `lia_read` with its `next_offset` and the same snapshot. Use `lia_export_records` for bounded work-file exports that another investigator needs.
