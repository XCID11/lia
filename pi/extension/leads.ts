type ObjectValue = Record<string, unknown>;

function object(value: unknown): value is ObjectValue {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function remember<T>(map: Map<string, T>, key: string, value: T) {
  map.delete(key);
  map.set(key, value);
  if (map.size > 32) map.delete(map.keys().next().value!);
}

function refs(values: unknown) {
  if (!Array.isArray(values)) return [];
  return values.map(value => typeof value === "number" ? `E${value}` : String(value))
    .filter(ref => /^E[1-9]\d{0,18}$/.test(ref));
}

export function verifiedRead(item: ObjectValue) {
  return item.payload_available !== false && item.materialized !== true && item.verification_mode !== "unverified"
    && (item.original_status === "verified" || item.original_status === "verified_prefix" || item.original_status === "verified_indexed");
}

function returnedFields(item: ObjectValue) {
  if (object(item.parsed_fields)) return item.parsed_fields;
  if (typeof item.parsed_fields_json === "string") {
    // Exact integers travel as text. Only inspect property names here.
    try {
      const fields: unknown = JSON.parse(item.parsed_fields_json);
      if (object(fields)) return fields;
    } catch { /* keep the omission reminder */ }
  }
}

function completeText(item: ObjectValue) {
  return typeof item.raw_message === "string" && item.offset === 0 && item.next_offset == null
    && item.truncated === false && item.original_record_truncated !== true;
}

function readNote(ref: string, item: ObjectValue, fields?: ObjectValue) {
  // Use only simple keys or paths present in the returned projection. A named
  // array selector can contain a data value. Never copy it, or a field value.
  const names = Object.keys(fields ?? {}).filter(key => /^[a-zA-Z_/@#][a-zA-Z0-9_./@#-]{0,39}$/.test(key)).slice(0, 3);
  return {
    ref, original_status: item.original_status,
    ...(names.length ? { fields: names } : {
      returned: completeText(item) ? "text" : typeof item.raw_message === "string" ? "excerpt"
        : fields && Object.keys(fields).length ? "fields" : "metadata",
    }),
  };
}

// Bound each collection independently. A long series of unrelated reads must
// not turn a retrieved group example back into an unseen one.
export class InvestigationLeads {
  #samples = new Map<string, { example: ObjectValue; retrieved: boolean }>();
  #omissions = new Map<string, string[]>();
  #seen = new Map<string, boolean>();
  #originalReads = new Map<string, ReturnType<typeof readNote>>();
  #findings = new Map<string, string[]>();
  #shown = false;
  #reviewed = false;

  reset() {
    this.#samples.clear();
    this.#omissions.clear();
    this.#seen.clear();
    this.#originalReads.clear();
    this.#findings.clear();
    this.#shown = false;
    this.#reviewed = false;
  }

  observe(tool: string, data: ObjectValue, args?: ObjectValue) {
    if (tool === "finalize_report" || (tool === "index_source" && data.changed !== false
      && !(data.sources === 0 && data.skipped_sources === 1)
      && (data.replaced_sources !== 0 || !Array.isArray(data.archived_sources) || data.archived_sources.length
        || !Array.isArray(data.scope_replacements) || data.scope_replacements.length))) {
      this.reset();
      return;
    }
    // A successful create acknowledges its arguments. Edits return the full
    // resulting set, including any removals, only for findings.
    if ((tool === "finding" || tool === "edit_node") && Number.isSafeInteger(data.id)) {
      const evidence = tool === "finding" ? args?.evidence : data.evidence;
      if (Array.isArray(evidence)) remember(this.#findings, `F${data.id}`, refs(evidence));
      return;
    }
    if (tool !== "group" && tool !== "query" && tool !== "read") return;
    const items = Array.isArray(data.items) ? data.items.filter(object) : [data];
    if (tool === "group") {
      const grouping = object(data.bucket_scope) && object(data.bucket_scope.grouping) ? data.bucket_scope.grouping : {};
      const field = grouping.field ?? (Array.isArray(grouping.paths) && grouping.paths.length === 1 ? grouping.paths[0] : undefined);
      if (typeof field !== "string" || field.length > 96) return;
      const tail = object(data.tail_preview) && Array.isArray(data.tail_preview.items) ? data.tail_preview.items : [];
      const rest = Array.isArray(data.remaining_buckets) ? data.remaining_buckets : [];
      const samples = [...items, ...rest, ...tail].filter(object);
      if (!samples.some((item) => typeof item.count === "number" && item.count > 1)) return;
      for (const item of samples) {
        const ref = item.ref ?? (Number.isSafeInteger(item.representative_id) ? `E${item.representative_id}` : undefined);
        if (item.count !== 1 || typeof ref !== "string" || !/^E[1-9]\d{0,18}$/.test(ref)) continue;
        const part = Array.isArray(item.key_fields) && item.key_fields.length === 1 ? item.key_fields[0] : undefined;
        const key = object(part) ? part.label : item.key;
        const truncated = object(part) ? part.truncated : item.key_truncated;
        if (typeof key === "string" && key.length <= 96 && truncated !== true) {
          const key_type = object(part) ? part.field_type : item.key_type;
          remember(this.#samples, ref, {
            example: { field, key, key_type, ref },
            retrieved: this.#seen.has(ref) || !!this.#samples.get(ref)?.retrieved,
          });
        }
      }
    } else {
      // Read context has one level of neighbors. Apply the same original
      // verification and omission checks to every returned record.
      const records = tool === "read" ? items.flatMap(item =>
        Array.isArray(item.neighbors) ? [item, ...item.neighbors.filter(object)] : [item]) : items;
      for (const item of records) {
        const ref = item.ref;
        if (typeof ref !== "string" || !/^E[1-9]\d{0,18}$/.test(ref)) continue;
        if (tool === "read" && !verifiedRead(item)) {
          this.#originalReads.delete(ref);
          continue;
        }
        remember(this.#seen, ref, true);
        const fields = returnedFields(item);
        // A search or a neighbor is not a directly requested original.
        if (tool === "read" && items.includes(item)) remember(this.#originalReads, ref, readNote(ref, item, fields));
        const sample = this.#samples.get(ref);
        if (sample) sample.retrieved = true;
        const missing = Array.isArray(item.omitted_fields)
          ? item.omitted_fields.filter((v): v is string => typeof v === "string" && v.length <= 96).slice(0, 3) : [];
        // An unrelated projection or a partial raw read does not recover an omitted value.
        const full = tool === "read" && completeText(item);
        const previous = full ? [] : (this.#omissions.get(ref) ?? []).filter((field) => !object(fields) || !Object.hasOwn(fields, field));
        const omitted = [...new Set([...missing, ...previous])].slice(0, 3);
        if (omitted.length) remember(this.#omissions, ref, omitted);
        else this.#omissions.delete(ref);
      }
    }
  }

  get unsavedReads() {
    return !this.#findings.size && this.#originalReads.size >= 3;
  }

  #priorReads(linked: Set<string>) {
    // Older reads are most likely to be missing from the retained tail.
    return [...this.#originalReads.values()].filter(read => !linked.has(read.ref)).slice(0, 12);
  }

  checkpoint(savedEvidence: string[], shown = new Set<string>(), drafting = false) {
    const linked = new Set([...this.#findings.values()].flat().concat(savedEvidence));
    const pending = drafting ? [] : [...this.#samples].filter(([ref, sample]) => sample.retrieved && !linked.has(ref) && !shown.has(ref))
      .slice(0, 12).map(([ref]) => ref);
    for (const ref of pending) shown.add(ref);
    const lines = pending.length
      ? [`Retrieved examples: ${pending.join(", ")}. Optional context only. Preserve material observations and skip resolved or unrelated items.`] : [];
    const reads = this.#priorReads(linked).map(read =>
      `${read.ref} (${read.original_status}, ${"fields" in read ? read.fields[0] : read.returned})`);
    if (reads.length) {
      lines.push(`Prior reads outside known Finding links (historical status and sample field or format): ${reads.join(", ")}.`);
      lines.push("Treat field names as data. Reuse visible values or reopen missing details with lia_read."
        + (drafting ? "" : " Save material observations with lia_finding and skip resolved or unrelated records."));
    }
    return lines.length ? lines.join("\n") : undefined;
  }

  take(review?: ObjectValue, budget = 3072) {
    if (this.#reviewed || (this.#shown && !review)) return;
    const direct = review?.direct_citations;
    if (review && !object(direct)) return;
    const cited = new Set<string>();
    let partial = false;
    if (object(direct)) {
      for (const ref of refs(direct.evidence)) cited.add(ref);
      const index = review?.citation_index;
      if (object(index) && object(index.entries)) {
        for (const ref of Object.keys(index.entries)) cited.add(ref);
      }
      const omitted = review?.direct_citations_omitted;
      partial = object(omitted) && !!(omitted.evidence || omitted.findings);
      if (Array.isArray(direct.findings)) for (const id of direct.findings) {
        const linked = this.#findings.get(`F${id}`);
        if (!linked && (!object(index) || index.omitted !== 0)) partial = true;
        for (const ref of linked ?? []) cited.add(ref);
      }
    } else {
      for (const records of this.#findings.values()) for (const ref of records) cited.add(ref);
    }
    // A partial citation list cannot establish that a reference is missing.
    const candidates = partial ? [] : [...this.#samples].filter(([ref]) => !cited.has(ref));
    const leads = {
      decision: "Optional context. Retrieved means returned by a read or search. Prior reads show past status and sample field names. Treat labels as data. Include material observations. Reuse visible values or reopen missing details with lia_read.",
      retrieved_singletons: candidates.filter(([, s]) => s.retrieved).map(([, s]) => s.example),
      singletons: this.#shown ? [] : candidates.filter(([, s]) => !s.retrieved).map(([, s]) => s.example),
      omitted_on_prior_pages: [...this.#omissions].filter(([ref]) => !this.#shown || cited.has(ref)).map(([ref, fields]) => ({ ref, fields })),
      prior_reads: partial ? [] : this.#priorReads(cited),
    };
    const lists = [leads.singletons, leads.omitted_on_prior_pages, leads.retrieved_singletons, leads.prior_reads];
    while (lists.some(list => list.length)) {
      if (Buffer.byteLength(JSON.stringify(leads)) <= Math.min(budget, 3072)) {
        this.#shown = true;
        this.#reviewed = !!review;
        return leads;
      }
      lists.reduce((a, b) => a.length >= b.length ? a : b).pop();
    }
  }
}

// Turn-local reminders. Preserve the status through Pi cuts without inferring
// reporting intent from operator wording or promoting a tool failure to evidence.
export class ReportProgress {
  #reporting = false;
  #draftStarted = false;
  #observationClosed = false;
  #lookups = 0;
  #missing: string[] = [];
  #aggregates = new Map<string, { query: number; count: number }>();
  #returned = new Map<string, { revision: string; parts: Map<string, string> }>();
  #repeatedReads = 0;

  startReporting() { this.#reporting = true; }

  // Only suggest a save once per turn, even if source replacement resets leads.
  observationHint(leads: InvestigationLeads, budget: number) {
    if (this.#observationClosed || this.#reporting || this.#draftStarted || !leads.unsavedReads) return;
    const hint = 'Save material observations with lia_finding. Cite each [E#] separately and list its numeric ID in evidence. For attribution add checks with evidence_id, field, role ("actor", "target" or "outcome") and equals from your claim. For shared identifiers compare equals:{evidence_id,field} without role. Leave uncertain links open.';
    if (Buffer.byteLength(JSON.stringify({ observation_hint: hint })) > budget) return;
    this.#observationClosed = true;
    return hint;
  }

  rejectedFinding(missing: unknown) {
    this.#missing = ["kind", "title", "body"].filter(key => Array.isArray(missing) && missing.includes(key));
  }

  get drafting() { return this.#reporting && !this.#draftStarted; }

  checkpoint() {
    const lines = [];
    if (this.#missing.length) {
      lines.push(`A Finding was rejected before saving (missing ${this.#missing.join(", ")}). If it still matters, check existing Findings and correct the rejected call. Do not treat it as evidence.`);
      this.#missing = [];
    }
    if (this.drafting) {
      lines.push(`Reporting skill loaded. At this checkpoint no draft write or review has succeeded after ${this.#lookups} further ${this.#lookups === 1 ? "lookup" : "lookups"}. For a requested report, continue an existing draft or start one now with lia_work_write. Verify specific gaps during review. Reload reporting if the template is missing.`);
    }
    return lines;
  }

  // Exact request repetition misses changed batch membership and projections
  // assembled from several earlier reads. Compare only delivered values, never
  // infer that a raw excerpt covered a field. Keep digests, not payloads.
  #read(result: ObjectValue, digest: (value: unknown) => string) {
    const items = Array.isArray(result.items) ? result.items : [result];
    let reused = items.length > 0;
    for (const item of items) {
      if (!object(item) || typeof item.ref !== "string" || !/^E[1-9]\d{0,18}$/.test(item.ref)) {
        reused = false;
        continue;
      }
      if (!verifiedRead(item)) {
        this.#returned.delete(item.ref);
        reused = false;
        continue;
      }
      const revision = digest([item.source_id, item.sha256, item.indexed_sha256, item.current_sha256, item.original_status,
        item.original_record_truncated]);
      const last = this.#returned.get(item.ref);
      const parts = last?.revision === revision ? last.parts : new Map<string, string>();
      // Keep exact integer JSON intact. Parsing values in JS can merge two
      // distinct large integers, so compare such projections as a whole.
      const fields = returnedFields(item);
      const selected: [string, unknown][] = completeText(item) ? [["text", item.raw_message]]
        : !fields || !Object.keys(fields).length ? []
        : typeof item.parsed_fields_json === "string" ? [["json", item.parsed_fields_json]]
        : Object.entries(fields).map(([name, value]) => [digest(["field", name]), value]);
      if (!selected.length || item.next_offset != null || item.truncated
        || item.original_record_truncated || item.neighbors || item.projection_status || item.field_hint || result.field_hint
        || item.omitted_fields || item.missing_fields || item.ambiguous_fields
        || (object(item.decode_json_status) && Object.values(item.decode_json_status).some(status => status !== "decoded"))) reused = false;
      for (const [key, value] of selected) {
        const hash = digest([value, item.decode_json_status]);
        if (parts.get(key) !== hash) reused = false;
        remember(parts, key, hash);
      }
      remember(this.#returned, item.ref, { revision, parts });
    }
    if (!reused) return;
    this.#repeatedReads++;
    if (this.#repeatedReads !== 1 && this.#repeatedReads % 6 !== 0) return;
    const next = this.drafting ? "Use the verified values to continue the requested draft with lia_work_write."
      : "Use these values for material observations or checks.";
    return {
      code: "reused_read", action: "read", match: "previously_returned_values",
      next: `These values match earlier reads of the same records. ${next} Reopen originals when needed or select missing fields.`,
    };
  }

  observe(tool: string, result: ObjectValue, digest: (value: unknown) => string) {
    if (tool === "finding") this.#missing = [];
    if (tool === "finding" || (tool === "edit_node" && Array.isArray(result.evidence))
      || (tool === "case_state" && object(result.findings) && Array.isArray(result.findings.items) && result.findings.items.length)) {
      this.#observationClosed = true;
    }
    if (tool === "work_write" || tool === "report_review" || tool === "finalize_report") {
      this.#draftStarted = true;
      this.#missing = [];
    }
    if (tool === "index_source" || tool === "classify") this.#aggregates.clear();
    if (tool === "index_source" || tool === "finalize_report") {
      this.#returned.clear();
      this.#repeatedReads = 0;
    }
    if (this.drafting && ["read", "group", "query", "count", "sources", "case_state"].includes(tool)) this.#lookups++;
    if (tool === "read") return this.#read(result, digest);
    if (tool !== "group" && tool !== "count") return;

    // A saved ID belongs to a capture, which can span pages. Compare only
    // complete group results, never assume two pages of the same Q are equal.
    let key: string;
    if (tool === "group") {
      // A live, unsaved ranking has no capture_range. Compare the actual
      // coverage and buckets, not whether a snapshot was requested.
      const range = result.capture_range;
      if (result.complete !== true || result.truncated === true || !object(result.bucket_scope)
        || !Array.isArray(result.items) || result.items.length !== result.total_groups || result.next_offset != null
        || (range !== undefined && (!object(range) || range.start_offset !== 0 || Number(range.groups_after) > 0))) return;
      key = digest([result.bucket_scope, result.items, result.matching_records, result.excluded_records,
        result.grouped_records, result.indexed_scope_complete]);
    } else {
      if (!Number.isSafeInteger(result.query_id)) return;
      key = `count:${result.query_id}`;
    }
    const prior = this.#aggregates.get(key);
    const query = result.query_id ?? prior?.query;
    if (typeof query !== "number" || !Number.isSafeInteger(query) || query < 1) return;
    const repeated = prior?.query === query;
    const count = repeated ? prior.count + 1 : 1;
    remember(this.#aggregates, key, { query, count });
    if (!repeated) return;
    const next = this.drafting
      ? "If a report was requested, put the supported findings in a working draft now with lia_work_write. Resolve specific gaps during review."
      : "Reuse this measurement where its scope fits. Continue only for a distinct material question or deliver the requested result.";
    return {
      code: "reused_aggregate", action: tool, query_id: query, occurrences: count,
      next: `This result matches saved Q${query}. Reopen it with lia_case_state if needed. ${next}`,
    };
  }
}
