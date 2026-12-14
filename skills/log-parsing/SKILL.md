---
name: log-parsing
description: Identify record boundaries, extract searchable fields, and normalize timestamps while retaining uncertainty and source references.
---

# Parse logs

- Identify record boundaries and fields in actual samples. Check multiline data, data types and shared identifiers that may connect records describing the same event. Leave uncertain field meanings open.
- Prefer native parsing when it preserves the observed structure and clock. Preview custom rules on representative records, including boundary or malformed examples where available. Verify the indexed results against original evidence and account for parse failures, unknown times and filtered records.
- If important records remain unparsed, inspect examples from the missed subset and revise the parser where the structure permits. Preserve filters and compare the new coverage with the old. Plain text can index every line without extracting a single field.
- Preserve original clock text, precision and embedded offsets. Apply a known fixed offset only where the operator explicitly supplies it for the source. Keep inferred or unknown clocks source-local and state any alignment hypothesis separately. Check timestamp extrema separately from file order, especially with repeated or out-of-order times.
- Compare the exact fractional digits in several raw timestamps against the preview and the indexed values. A successful parse can still change the instant. Validate early, late and out-of-order records on the same clock before claiming event order. Equal timestamps leave order unresolved.
- Confirm the format before decoding a structured string. In arrays of named values, select by unique name as positions can vary across records. Distinguish ambiguous or missing fields, explicit nulls, failed decoding and omitted values. Compare derived labels with their underlying values on the same record. If roles or values conflict, preserve both readings and establish which is authoritative before attributing an action.
