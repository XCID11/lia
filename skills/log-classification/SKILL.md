---
name: log-classification
description: Group recurring events, review variation within groups, and classify bounded sets of records with a reason and evidence.
---

# Classify records

1. Rank recurring groups by volume and relevance. For structured logs, start with stable fields such as provider, event type, and status. Use time groups only for records with normalized timestamps.
2. Review representative records across relevant sources, time ranges, and subgroups. Regroup by fields that may expose exceptions, such as user, host, direction, outcome, or destination. A common event ID can contain different behaviors.
3. Count the proposed scope and test exceptions with `where`. To select a bucket, carry its `bucket_scope` and row `key_sha256` into `within`. Use `classification` with `unreviewed` or `undetermined` to focus later passes.
4. Classify the bounded subset only where the same reasoning applies throughout. Give a reason and cite representative evidence. Leave unexamined records unreviewed and use undetermined for an explicit unresolved decision.
5. Check the affected count, import boundary, and omitted scope. Track exceptions separately. Review new imports and revise a prior decision when evidence changes.

Preserve the exact selector and evidence behind each decision so another investigator can reconstruct its coverage.

For a count or group result worth carrying forward, use `save: true` with `lia_count` or `lia_group`. List saved measurements with `lia_case_state` and `queries: true`, or request the returned `query_id`. Page its saved rows using the returned offset as `query_offset`. A saved group covers its captured window. Check scope and omissions and read evidence records before applying the same decision to a subset.
