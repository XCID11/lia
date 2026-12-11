---
name: log-classification
description: Group recurring events, review variation within groups, and classify bounded sets of records with a reason and evidence.
---

# Classify records

1. When triage serves the objective, rank relevant groups by volume. Choose available fields that distinguish behaviors, such as provider, event type, or status. Use UTC groups for normalized timestamps or source-local groups for one source's recorded clock when timing helps.
2. Check how the selection varies across sources, time ranges, and subgroups. Regroup by fields that may expose exceptions, such as user, host, direction, outcome, or destination. Inspect variants that could change the decision.
3. Build the exact `selector`. Select a bucket by putting its `bucket_scope` and `key_sha256` into `within`. Use `where` to test exceptions and `classification` to focus on unreviewed or undetermined records. For at most three known exact matches, use `lia_classify` with `action: "set"`, every matched `evidence` ID, and a reason. Otherwise call `action: "preview"` and use its count and representative previews.
4. Inspect preview omissions and use sampled records as spot checks. Apply a broad decision only when the evidence and exception checks support the same reason across the selected scope. Narrow and preview again if variants remain unresolved. Set the same selector with the returned `review`, supporting `evidence` IDs, and a reason. Leave unexamined records unreviewed.
5. Check the affected count, import boundary, and omitted scope. Track exceptions separately. Review new imports and revise a prior decision when evidence changes.

Preserve the exact selector and evidence behind each decision so another investigator can reconstruct its coverage.

Use a saved `lia_count` or `lia_group` measurement only for a material claim. Recover it with `lia_case_state` and its `query_id`, or list with `queries: true`. Page saved group rows using the returned offset as `query_offset`. A saved group covers its captured window.
