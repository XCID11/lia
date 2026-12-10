---
name: log-classification
description: Group recurring events, review variation within groups, and classify bounded sets of records with a reason and evidence.
---

# Classify records

1. Use the group modes to identify recurring messages, joint field values, or changes over UTC time intervals.
2. Examine counts, representative records, and differences in source, time, user, or status. To regroup a bucket, copy its `bucket_scope` with the row's `key_sha256` into `within`. Add `where` to test exceptions.
   Use `classification: [unreviewed, undetermined]` to focus on records that need another decision. `unreviewed` means no active decision applies, and `undetermined` is an explicit decision that can be revisited.
3. Classify a matched set together only when the same reasoning applies throughout that set. A benign example alone is insufficient evidence about a group.
4. Use benign, suspicious, or undetermined for records evaluated within the recorded scope. Leave records outside that scope unreviewed. Give the reason and cite record IDs.
5. Check the affected count and the import boundary. Review newly imported records separately. Revise earlier judgments when new evidence changes the interpretation.

When applying a group decision, carry over its exact selector and scope from the returned group. Record partial coverage, including excluded or unavailable records. Preserve the actual batch and record boundaries of the decision.
