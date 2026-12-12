---
name: log-parsing
description: Identify record boundaries, extract searchable fields, and normalize timestamps while retaining uncertainty and source references.
---

# Parse logs

- Identify record boundaries and fields in actual samples. Check multiline data, data types and shared identifiers that may connect records describing the same event. Leave uncertain field meanings open.
- Prefer native parsing when it preserves the observed structure and clock. Preview custom rules on representative records, including boundary or malformed examples where available. Verify the indexed results against original evidence and account for parse failures, unknown times and filtered records.
- Preserve original clock text, precision and any embedded offset. Keep offsetless times source-local until trustworthy metadata or independent evidence establishes the applicable offset. Check timestamp extrema separately from file order, especially with repeated or out-of-order times.
- Confirm the format before decoding a structured string. Distinguish missing fields, explicit nulls, failed decoding and omitted values. Retain links to originals when relying on extracted or derived data.
