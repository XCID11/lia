---
name: log-discovery
description: Inventory unfamiliar log sources, assess their coverage, and identify a useful starting point for forensic triage.
---

# Discover sources

1. Filter inventory by a known path fragment and inspect source names, sizes, formats, encodings, and a small sample. Identify available timestamps and candidate event identifiers.
2. Record likely source roles, timestamp ranges, and any explicit clock metadata. Label ranges estimated from samples as estimates. Files may contain out-of-order records.
3. Treat the user-reported event and time as leads to corroborate. Start with a bounded window around a lead and include surrounding events. Without a lead, summarize recurring patterns and unusual distributions to decide where to look.
4. Expand the window or consult other supplied sources when a lead sits at a boundary or lacks context.
5. Record sources that could not be inspected, gaps in coverage, and the starting scope.

Use inventory IDs to inspect tiny files or to sample selected positions in large files before indexing. Read `log-parsing` when the format, fields, or time mapping need custom settings. Index larger sources when record queries are necessary. Record each sample's byte position and scope. A sample with no match leaves the rest of the file unexamined.

Use `lia_preview_import` with an inventory `id` to see fields before indexing. For an indexed file, use `lia_sources` with its `source` ID and `schema: true`. Continue with `offset` set to the returned `next_offset` when needed. The schema reports paths, types, and presence within a bounded live parser sample. Use it to choose field projections. Verify actual record contents and revisions through evidence reads.

Use source metadata and the observed layout to select an applicable format-specific skill. Check provenance and coverage for the specific file.

To record that a small source contains no relevant finding for one lead, give `lia_inspect_source` a concrete `objective`. Use the same objective and the returned SHA-256 with `lia_source_no_finding`. Inspect again for a different lead.
