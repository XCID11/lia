---
name: log-parsing
description: Identify record boundaries, extract searchable fields, and normalize timestamps while retaining uncertainty and source references.
---

# Parse logs

1. Determine what constitutes one record. Quoted fields can span lines, and several records can describe the same event. Preserve shared identifiers for correlation.
2. Compare samples across each source. Give fields descriptive names where their role is supported and neutral names where their meaning is unclear.
3. Keep original timestamps and use embedded offsets where present. Documented export settings, trusted source metadata, or independently dated matches can support a fixed `timestamp_offset` in the parser options. Use `Z` only with evidence of UTC. Treat consistent clock differences as clues to verify. Keep unknown offsets and ambiguous dates unresolved. Check parser provenance before relying on normalized times from an earlier run.
4. Use the supported declarative parser settings. Test representative and malformed inputs and track invalid records, unknown timestamps, and records excluded by filters.
5. Compare imported counts and representative evidence references with the original. Keep raw evidence available when the parser is incomplete.

Use `lia_preview_import` with `options.parser` to check a proposed or operator-supplied configuration for its intended source. After validation, pass the same options to `lia_index_source`. Check `original_timestamp`, `timestamp_basis`, parse failures, unknown timestamps, and exclusions. Document the import settings and preserve source references for derived files.

When an inspected field contains JSON encoded inside a string, give its JSON Pointer in `decode_json` and select exact decoded paths in `fields` on `lia_query`, `lia_read`, or `lia_case_state` with `report_review`. Review `checks` may use those decoded paths as well. For example, select `/details/status` with `/details` in `decode_json` after confirming that field's format. Check `decode_json_status` and distinguish decoded values, missing fields, explicit nulls, and invalid or oversized JSON. Treat decoding as a projection of the cited original record.

To search as-recorded clock times for one indexed `source`, use `local_from` inclusive and `local_to` exclusive with offset-free ISO timestamps such as `2025-01-02T03:04:05`. Use `sort: "local_timestamp"` for that source's clock order. Keep these separate from UTC `from` and `to`. Check `unknown_local_timestamps` for omissions. Use source order and independent identifiers to confirm chronology when a clock hour repeats. Establish UTC offsets or cross-source alignment with independent timestamp evidence.
