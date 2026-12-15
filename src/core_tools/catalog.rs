use super::{
    EXPORT_MAX_RECORDS, GROUP_CAPTURE_ROWS, MAX_CITATION_FIX_REFERENCES, QUERY_MAX_PAGE_SIZE,
};
use crate::{
    case_files::{
        WORK_ANCHOR_BYTES, WORK_LINE_EDITS, WORK_LINE_READ_BYTES, WORK_LINE_READ_COUNT,
        WORK_SPAN_EDITS,
    },
    ingest, materialize, projection,
    state::{MAX_EVIDENCE, MAX_QUERY_EVIDENCE},
};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Serialize)]
pub(crate) struct Tool {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) parameters: Value,
    pub(crate) mutating: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mutating_if: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mutating_unless: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) read_only_if_string: Option<&'static str>,
}

impl Tool {
    pub(crate) fn mutates(&self, arguments: &Value) -> bool {
        if self
            .read_only_if_string
            .and_then(|field| arguments.get(field))
            .is_some_and(Value::is_string)
        {
            return false;
        }
        self.mutating
            || self
                .mutating_if
                .is_some_and(|field| arguments.get(field) == Some(&Value::Bool(true)))
            || self
                .mutating_unless
                .is_some_and(|field| arguments.get(field) != Some(&Value::Bool(false)))
    }
}

pub(crate) fn tools() -> Vec<Tool> {
    let evidence_ids = json!({"type":"array","maxItems":20,"items":{"type":"integer","minimum":1}});
    let query_ids = json!({"type":"array","maxItems":MAX_QUERY_EVIDENCE,"items":{"type":"integer","minimum":1},
        "description":"Saved query IDs (Q citations) from a query, count or group capture."});
    let compound = json!({
        "type":"object","additionalProperties":false,"required":["op"],
        "description":"Use one shape per node. field matches an exact field or path against value or value_json. Whole-record text takes text, regex takes pattern. and/or take terms (child nodes), not takes term (one child node).",
        "properties":{
            "op":{"type":"string","enum":["text","regex","field","and","or","not"]},
            "text":{"type":"string"},"pattern":{"type":"string"},
            "field":{"type":"string","description":"Literal top-level field name, including any dots or slashes."},
            "path":{"type":"string","description":"JSON Pointer to a field or array element, e.g. /event/action or /entries/0/id. Use a tilde followed by 0 for tilde and 1 for slash inside a key."},
            "value":{"description":"Typed JSON. Null matches an explicit null, while a missing value does not match."},
            "value_json":{"type":"string","maxLength":4096,"description":"JSON text preserves large integers, including inside arrays and objects."},
            "terms":{"type":"array","minItems":1,"maxItems":16,"items":{"type":"object"}},
            "term":{"type":"object"}
        }
    });
    let within = json!({
        "type":"object","additionalProperties":false,"required":["key_sha256","scope","grouping"],
        "description":"Copy scope, grouping and optional canonical_where from bucket_scope. Add the selected row's key_sha256.",
        "properties":{
            "key_sha256":{"type":"string"},"scope":{"type":"object"},"grouping":{"type":"object"},
            "canonical_where":{"type":"object"}
        }
    });
    let classification = json!({"type":"array","minItems":1,"maxItems":4,"uniqueItems":true,
        "items":{"type":"string","enum":["benign","suspicious","undetermined","unreviewed"]}});
    // The model sees the complete predicate and bucket contract on lia_query.
    // Rust validates those same nested objects for every receiving tool.
    let search_filters = json!({
        "text":{"type":"string","minLength":1},
        "where":{"type":"object","description":"As in lia_query. For multiple conditions use op=and with terms containing one op=field predicate per typed field or path and value."},
        "within":{"type":"object"},
        "classification":classification,
        "source":{"type":"integer","minimum":1,"description":"Indexed source ID from lia_sources. Use this to search a file."},
        "from":{"type":"string","description":"Inclusive RFC3339 start with known offset or Z."},
        "to":{"type":"string","description":"Exclusive RFC3339 end with known offset or Z."},
        "local_from":{"type":"string","description":"Inclusive offsetless YYYY-MM-DDTHH:MM:SS[.fraction]. Requires source and no UTC bounds."},
        "local_to":{"type":"string","description":"Exclusive offsetless local bound for the same indexed source."}
    });
    let mut group_properties = search_filters.clone();
    group_properties["field"] = json!({"type":"string","description":"One top-level JSON field."});
    group_properties["fields"] = json!({"type":"array","minItems":2,"maxItems":4,"items":{"type":"string"},"description":"Ordered top-level fields."});
    group_properties["paths"] = json!({"type":"array","minItems":1,"maxItems":4,"items":{"type":"string"},"description":"Ordered JSON Pointers from source schema."});
    group_properties["interval"] =
        json!({"type":"string","enum":["minute","hour","day"],"description":"UTC buckets."});
    group_properties["local_interval"] = json!({"type":"string","enum":["minute","hour","day"],"description":"Buckets on one indexed source's clock; requires source, with no UTC bounds."});
    group_properties["pattern"] = json!({"type":"string","description":"Group by the first nonempty regex match in each raw record. Omit field, fields and paths."});
    group_properties["exact"] = json!({"type":"boolean","description":"Group by exact message."});
    group_properties["offset"] = json!({"type":"integer","minimum":0,"description":"Copy next_args alone for the next page. next_page_scope=current_index reruns the ranking beyond a snapshot."});
    group_properties["limit"] = json!({"type":"integer","minimum":1,"maximum":GROUP_CAPTURE_ROWS,
        "description":"Buckets per page, default 10. The last page of a 40-bucket capture may be shorter."});
    group_properties["capture"] =
        json!({"type":"boolean","description":"Keep up to 40 ranked buckets for paging."});
    group_properties["snapshot"] = json!({"type":"string","description":"Continue the same capture using only snapshot and its next_offset as offset. For an expired saved capture, read its query_id and query_offset in case_state."});
    let details = json!({"type":"boolean","description":"Expand metadata and coverage."});
    let save = json!({"type":"boolean","description":"Save the returned page for a Q citation. Use lia_count for a record total."});
    let automatic_save = json!({"type":"boolean","description":"Save by default. Cite only a returned query_id. Set false for a temporary measurement."});
    group_properties["details"] = details.clone();
    group_properties["save"] = automatic_save.clone();
    let options = json!({
        "type":"object","additionalProperties":false,"description":"Complete import options. Omit to use the registered defaults.","properties":{
            "format":{"type":"string","enum":["text","csv","tsv","jsonl","json"]},
            "contains":{"type":"string","description":"Keep records containing this case-sensitive literal."},
            "regex":{"type":"string","description":"Keep records matching this Rust regular expression."},
            "since":{"type":"string","description":"Inclusive RFC3339 timestamp."},
            "until":{"type":"string","description":"Exclusive RFC3339 timestamp."},
            "max_record_bytes":{"type":"integer","minimum":1,"maximum":16_777_216},
            "group_index":{"type":"boolean","description":"Build an optional index for repeated normalized grouping."},
            "parser":{"type":"object","additionalProperties":false,"properties":{
                "type":{"type":"string","enum":["native","regex","delimited","key_value","web_access"],"description":"For headered CSV/TSV, native reads column names. Set timestamp_field and timestamp_format as needed. Only delimited requires delimiter and fields. Use web_access alone for Common or Combined HTTP access logs."},
                "pattern":{"type":"string","description":"Regex with named captures for a regex parser."},
                "delimiter":{"type":"string","minLength":1,"maxLength":1,"description":"ASCII delimiter for a delimited parser."},
                "fields":{"type":"array","items":{"type":"string"},"description":"Column names for a delimited parser."},
                "timestamp_field":{"type":"string"},
                "timestamp_format":{"type":"string","description":"Chrono strftime layout. Use an offset directive when present in the source. Local times without a trusted offset remain unknown."},
                "timestamp_offset":{"type":"string","description":"Operator-stated UTC (Z) or a fixed offset such as +09:00 for this source. Requires timestamp_offset_quote. Embedded offsets take precedence."},
                "timestamp_offset_quote":{"type":"string","maxLength":512,"description":"Copy the operator's complete sentence or configuration line assigning this source's offset."},
                "record_start":{"type":"string","description":"Text-only regex for the first physical line of a multiline record."}
            },"required":["type"]}
        }
    });
    let selector = json!({"type":"object","description":"Use lia_query filters only. Omit order, paging and output options."});
    let record_id = json!({"type":"integer","minimum":1,
        "description":"Restrict to one evidence record by numeric ID. Omit id for a source-wide search."});
    let mut count_properties = search_filters.clone();
    count_properties["id"] = record_id.clone();
    count_properties["patterns"] = json!({"type":"array","minItems":1,"maxItems":crate::reference::MAX_LITERAL_PATTERNS,
        "items":{"type":"string","minLength":1,"maxLength":crate::reference::MAX_LITERAL_PATTERN_BYTES},
        "description":"Case-insensitive literals. Return each record count and a representative ref; matches can overlap."});
    count_properties["details"] = details.clone();
    count_properties["save"] = automatic_save;
    let mut query_properties = search_filters;
    query_properties["id"] = record_id;
    query_properties["text"]["description"] =
        json!("Case-insensitive literal substring. Use where for structured predicates.");
    query_properties["where"] = compound;
    query_properties["within"] = within;
    query_properties["classification"]["description"] =
        json!("Match any listed effective review state.");
    let cache_window = json!({
        "source_id":{"type":"integer","minimum":1,"description":"Indexed source ID."},
        "day":{"type":"string","description":"Select one UTC calendar day in YYYY-MM-DD, or use from and to."},
        "from":{"type":"string","description":"Inclusive RFC3339 start."},
        "to":{"type":"string","description":"Exclusive RFC3339 end."},
    });
    let mut cache_write = cache_window.clone();
    cache_write["max_bytes"] = json!({"type":"integer","minimum":0,"maximum":materialize::DEFAULT_MAX_BYTES,
        "description":"Optional lower cache allowance for this operation."});
    cache_write["max_total_bytes"] = json!({"type":"integer","minimum":0,"maximum":materialize::DEFAULT_MAX_TOTAL_BYTES,
        "description":"Optional lower total case cache allowance."});
    query_properties["offset"] = json!({"type":"integer","minimum":0,"description":"Record position. Use after_id for continuation and omit offset."});
    query_properties["sort"] = json!({"type":"string","enum":["id","timestamp","local_timestamp"],"description":"Ascending by id (default), timestamp (UTC) or local_timestamp (requires source). Check unknown_local_timestamps for omissions."});
    query_properties["after_id"] = json!({"type":"integer","minimum":1,"description":"Use the previous result's next_after_id with the same scope and ordering."});
    query_properties["limit"] = json!({"type":"integer","minimum":1,"maximum":QUERY_MAX_PAGE_SIZE,"description":format!("Return 1–{QUERY_MAX_PAGE_SIZE} records (default 5). For more rows, pass next_after_id as after_id with the same filters and sort.")});
    query_properties["details"] = details.clone();
    query_properties["save"] = save;
    let selected_fields = json!({
        "type":"array","minItems":1,"maxItems":projection::MAX_FIELDS,"uniqueItems":true,
        "items":{"type":"string","minLength":1,"maxLength":256},
        "description":"Exact keys or JSON Pointers. For array output use an index or a unique string match like /items/label=owner/value. Filters and groups use standard pointers. Inspect field_hint. Narrow omitted_fields. Resolve ambiguous_fields against the original."
    });
    let decode_path = json!({"type":"string","minLength":1,"maxLength":256,"pattern":"^/"});
    let decode_json = json!({
        "type":"array","minItems":1,"maxItems":projection::MAX_DECODE_JSON_PATHS,"uniqueItems":true,
        "items":decode_path,
        "description":"Omit for plain fields. List JSON Pointers to encoded strings. For two levels use fields [\"/data/body/id\"] and decode_json [\"/data\",\"/data/body\"]. Check decode_json_status."
    });
    let check_decoders = json!({
        "type":"array","maxItems":projection::MAX_DECODE_JSON_PATHS,"items":decode_path,
        "description":"Omit unless decoding JSON strings. Repeat the array of JSON Pointers used by read on either side of a check."
    });
    let finding_checks = json!({
        "type":"array","maxItems":crate::report_review::MAX_CHECKS,
        "description":"Optional on Findings. Check roles against literal values and links against another field before saving. A failed check cancels the write.",
        "items":{"type":"object","additionalProperties":false,"required":["evidence_id","field","equals"],"properties":{
            "evidence_id":{"type":"integer","minimum":1},
            "field":{"type":"string","minLength":1,"description":"Exact key or pointer as in lia_read."},
            "role":{"type":"string","enum":["actor","target","outcome"],"description":"Role asserted for a nonempty literal. Omit for other checks."},
            "equals":{"description":"Claimed scalar or {evidence_id,field} for a linked value.","anyOf":[{"type":"string"},{"type":"number"},{"type":"boolean"},{"type":"null"},
                {"type":"object","additionalProperties":false,"required":["evidence_id","field"],"properties":{
                    "evidence_id":{"type":"integer","minimum":1},"field":{"type":"string","minLength":1}
                }}
            ]}
        }}
    });
    let mut review_checks = finding_checks.clone();
    review_checks["description"] = json!(
        "Check decisive role values from the draft and compare linked identifiers. Up to eight per call. Supply field or clock."
    );
    review_checks["items"]["required"] = json!(["evidence_id", "equals"]);
    review_checks["items"]["properties"]["check_id"] = json!({"type":"integer","minimum":1,"description":"Only for repairs. Keep records, clock and role. Correct the field OR equals, retaining the other original operand. Omit check_id for a different claim."});
    review_checks["items"]["properties"]["clock"] = json!({"type":"string","enum":["original_timestamp","local_timestamp","normalized_timestamp","timestamp_basis"]});
    query_properties["fields"] = selected_fields.clone();
    query_properties["decode_json"] = decode_json.clone();
    let read_id = json!({"description":"One E ref or positive integer ID.","anyOf":[{"type":"integer","minimum":1},
        {"type":"string","pattern":"^E[1-9][0-9]{0,18}$"}]});
    [
        ("overview", "Get the current case's inventory and indexed totals, recent findings, open tasks and operations.", json!({
            "objective":{"type":"string","description":"Optional exact investigation objective for counting no-finding reviews."}
        }), json!([])),
        ("inventory", "List discovered files, including files without a record index. Use inventory_id to inspect or index a file.", json!({
            "path":{"type":"string","description":"Case-insensitive literal fragment of the file path. Use this to locate relevant files before paging."},
            "objective":{"type":"string","description":"Optional exact investigation objective for displaying no-finding reviews."},
            "offset":{"type":"integer","minimum":0,"description":"Continue with next_offset and the same filters."}
        }), json!([])),
        ("inspect_source", "Inspect a file up to 2 KiB, or metadata for larger files. To cite content, index it and copy E refs from a query.", json!({
            "id":{"type":"integer","minimum":1},
            "objective":{"type":"string","description":"Supply the exact objective to use this complete inspection for a no-finding decision."}
        }), json!(["id"])),
        ("sample_source", "Read a bounded byte sample of an original by inventory ID before indexing. A sample is unverified data. For gzip use offset 0.", json!({
            "id":{"type":"integer","minimum":1},"offset":{"type":"integer","minimum":0},
            "max_bytes":{"type":"integer","minimum":1,"maximum":4096}
        }), json!(["id"])),
        ("preview_import", "Test structure and clock on a bounded prefix. If suggested_parser fits, preview it in options.parser. Check timestamp_validation before using index_args. Verify coverage after indexing.", json!({
            "id":{"type":"integer","minimum":1}, "options":options
        }), json!(["id"])),
        ("index_source", "Index or refresh a registered file. Check parse_recovery and timestamp_status_counts. Preview corrections before reindexing and verify the new coverage.", json!({
            "id":{"type":"integer","minimum":1},
            "options":{"type":"object","description":"Copy index_args after verifying the preview. Set optional group_index directly under options."},
            "replace_scope":{"type":"boolean","description":"Replace the current index scope and retain the previous one for exact historical citations."}
        }), json!(["id"])),
        ("source_no_finding", "Optional for irrelevant files only. Requires a complete inspect_source with the same objective and SHA-256 in this session. Index sources that establish scope or limitations for citation.", json!({
            "id":{"type":"integer","minimum":1},"objective":{"type":"string"},"sha256":{"type":"string"},"note":{"type":"string"}
        }), json!(["id","objective","sha256","note"])),
        ("sources", "List indexed revisions and import scopes, sample parsed fields, or summarize source clocks.", json!({
            "source":{"type":"integer","minimum":1,"description":"Select one indexed source ID."},
            "schema":{"type":"boolean","description":"Get paths and types from a bounded live parser sample. Without source, list choices with detail_args."},
            "timeline":{"type":"boolean","description":"Summarize UTC and local clocks for source. May be combined with schema on its first page. Inversions follow source byte order."},
            "offset":{"type":"integer","minimum":0,"description":"Use next_offset to page the current source list, import scopes or schema fields."}
        }), json!([])),
        ("case_state", "Read saved findings, open tasks and recent queries. Use finding_id, todo_id or query_id for details. Set queries to list saved searches, counts and groups, and todo_offset to include a page of open tasks.", json!({
            "source":{"type":"integer","description":"Optional indexed source ID filtering findings."},
            "finding_id":{"type":"integer","minimum":1},
            "todo_id":{"type":"integer","minimum":1,"description":"Read one task's description, status, and resolution without other filters."},
            "query_id":{"type":"integer","minimum":1,"description":"Read the saved Q with optional query_offset. Put any chosen measurement_insert on its own line with blank lines around it."},
            "query_offset":{"type":"integer","minimum":0,"description":"For a saved group, read its next_offset within the saved window."},
            "queries":{"type":"boolean","description":"List saved searches, counts and groups. Use next_before as before to continue that list."},
            "text":{"type":"string","description":"Literal search for findings by title and body."},
            "offset":{"type":"integer","minimum":0,"description":"Finding list offset."},
            "before":{"type":"integer","minimum":1,"description":"Use the finding list's next_before to continue with the same filters."},
            "todo_offset":{"type":"integer","minimum":0,"description":"Open task list offset."},
            "body_offset":{"type":"integer","minimum":0,"description":"For one finding, pass its body_next_offset to continue."},
            "limit":{"type":"integer","minimum":1,"maximum":10}
        }), json!([])),
        ("report_review", "Start with path and checks. Omit detail and warning_offset. Compare key fields, timeline, Findings, Q filters and source bounds with the draft. Resolve issues before publication.", json!({
            "path":{"type":"string","description":"Relative .md draft path under work/. Verification covers all cited IDs. Page previews with preview_next_args."},
            "restart":{"type":"boolean","description":"Rerun verification without snapshot, offset or check IDs. Restarting or editing does not clear mismatches."},
            "fields":{"type":"array","maxItems":8,"items":{"type":"string"},"description":"Initial preview only. Exact source fields or JSON Pointers. Omit when updating checks."},
            "no_field_checks_reason":{"type":"string","minLength":1,"maxLength":512,"description":"For a fresh review only, explain why no field check applies to the cited records (up to 512 UTF-8 bytes). Cannot waive mismatches."},
            "decode_json":check_decoders,
            "checks":review_checks,
            "offset":{"type":"integer","minimum":0,"description":"Copy preview_next_args or detail next_args one page at a time. Page sizes vary."},
            "snapshot":{"type":"string","description":"Copy preview_next_args to continue optional citation previews. If lost, send only path to recover progress."},
            "add_checks":{"type":"boolean","description":"Use true with check_id to replace failed checks on an active review. Omit for new checks."},
            "recheck":{"type":"boolean","description":"Copy recheck_args alone after edits to rerun prior matches on originals still cited. Review new results and changed claims."},
            "retry_decode":{"type":"array","minItems":1,"maxItems":crate::report_review::MAX_CHECKS,"uniqueItems":true,"items":{"type":"integer","minimum":1},"description":"Copy next_args alone to recheck these IDs with the suggested JSON boundaries and original expectations."},
            "resolve_checks":{"type":"array","maxItems":crate::report_receipt::MAX_RESOLVE_CHECKS,"description":"After withdrawing or qualifying a claim, review the edit. Copy its failed check ID, record as evidence_id and field or clock, then explain the change.","items":{
                "type":"object","additionalProperties":false,"required":["check_id","evidence_id","reason"],"properties":{
                    "check_id":{"type":"integer","minimum":1},
                    "evidence_id":{"type":"integer","minimum":1},
                    "field":{"type":"string","minLength":1},
                    "clock":review_checks["items"]["properties"]["clock"],
                    "reason":{"type":"string","description":"Explain how the report addresses the unsupported claim in 1–512 UTF-8 bytes."}
                }
            }},
            "detail":{"type":"string","description":"Separate request with path and one F or Q ID only. Omit detail for checks and fields."},
            "expected_detail_sha256":{"type":"string","description":"Copy from next_args when continuing citation details."},
            "warning_offset":{"type":"integer","minimum":0,"description":"List citation warnings only. Copy citation_warning_next_args for unseen candidates. Batch confirmed edits with lia_work_write."},
            "expected_sha256":{"type":"string","description":"Optional raw draft revision guard. Required when paging warnings past offset zero."}
        }), json!(["path"])),
        ("query", "Search indexed records. Returns evidence refs, excerpts or selected fields, and coverage omissions.", query_properties, json!([])),
        ("count", "Count with lia_query filters. Include every requested condition. Check complete and omitted. Without patterns, time_bounds gives min/max known times and E refs for UTC and single-source local clocks.", count_properties, json!([])),
        ("group", "Pick one grouping key (field, fields, paths, pattern, interval, local_interval or exact) with lia_query filters. Check time_basis and local_only_records before comparing group times. Check total_groups and capture_range. tail_preview samples outside the capture. Copy next_args alone for pages. Use within to regroup a bucket.", group_properties, json!([])),
        ("read", "Read one original or up to 16 E refs. Batch reads omit offset and snapshot. Check original_status. Prefer fields for typed values. Adapt field_hint.read_args for long records. Use next_args for raw continuation.", json!({
            "id":read_id,
            "ids":{"type":"array","minItems":1,"maxItems":ingest::MAX_EVIDENCE_IDS,"items":read_id,
                   "description":"Send a JSON array of separate E refs or integer IDs. Split longer lists. Continue each truncated item with its next_args."},
            "offset":{"type":"integer","minimum":0,"description":"For a single raw record, copy next_args as returned. The offset counts Unicode scalar values."},
            "context":{"type":"integer","minimum":0,"maximum":4,"description":"Indexed neighbors per side in byte order. 0 or omitted for none. Up to 16 distinct records, 32 including repeats. Use separately from paging."},
            "snapshot":{"type":"string","description":"Copy the token from that record's previous page in this run. For fresh verification, omit it and start at offset 0."},
            "fields":selected_fields,
            "decode_json":decode_json
        }), json!([])),
        ("finding", "Save a material observation. Cite each [E#] separately in body and include its numeric ID in evidence. Use [Q#] for saved results. Check attributions and links.", json!({
            "kind":{"type":"string","enum":["fact","hypothesis","finding","evidence"],
                "description":"Use fact for direct observations, hypothesis for untested explanations, finding for supported interpretations, evidence for supporting details."},
            "title":{"type":"string"}, "body":{"type":"string"},
            "evidence":evidence_ids, "query_ids":query_ids, "checks":finding_checks, "decode_json":check_decoders,
        }), json!(["kind","title","body"])),
        ("entity", "Save a distinct entity. Use the identifier as title, its type as kind, optional context in body and supporting record IDs in evidence.", json!({
            "kind":{"type":"string"}, "title":{"type":"string"}, "body":{"type":"string"}, "evidence":evidence_ids
        }), json!(["kind","title"])),
        ("relate", "Save a relationship between existing Finding or entity IDs. Observed relationships require evidence.", json!({
            "from_id":{"type":"integer","minimum":1}, "to_id":{"type":"integer","minimum":1},
            "kind":{"type":"string","enum":["supports","contradicts","derived_from","related_to"]},
            "basis":{"type":"string","enum":["observed","inferred"]}, "note":{"type":"string"}, "evidence":evidence_ids
        }), json!(["from_id","to_id","kind","basis"])),
        ("edit_node", "Correct a Finding in place or update an entity's title, body or supporting evidence. A Finding change reopens its review. Update the body when dropping a citation it still shows.", json!({
            "id":{"type":"integer","minimum":1}, "category":{"type":"string","enum":["finding","entity"],"description":"Optional category check. The node ID already identifies the saved category."},
            "kind":{"type":"string","enum":["fact","hypothesis","finding","evidence"],"description":"New Finding kind."},
            "title":{"type":"string"}, "body":{"type":"string"}, "evidence":evidence_ids, "query_ids":query_ids,
            "checks":finding_checks, "decode_json":check_decoders,
            "replace_evidence":{"type":"array","maxItems":MAX_EVIDENCE,"items":{"type":"integer","minimum":1},"description":"Replace all linked Finding records. Omit evidence and remove_evidence."},
            "remove_evidence":{"type":"array","maxItems":MAX_EVIDENCE,"items":{"type":"integer","minimum":1},"description":"Remove specific linked Finding records."},
            "replace_query_ids":{"type":"array","maxItems":MAX_QUERY_EVIDENCE,"items":{"type":"integer","minimum":1},"description":"Replace all linked saved queries. Omit query_ids and remove_query_ids."},
            "remove_query_ids":{"type":"array","maxItems":MAX_QUERY_EVIDENCE,"items":{"type":"integer","minimum":1},"description":"Remove specific linked saved queries."}
        }), json!(["id"])),
        ("edit_relation", "Update a relationship's note or attach additional evidence.", json!({
            "id":{"type":"integer","minimum":1}, "note":{"type":"string"}, "evidence":evidence_ids
        }), json!(["id"])),
        ("graph", "Read saved entities or relationships. Supply an ID for details or use next_before to continue listing.", json!({
            "category":{"type":"string","enum":["entities","relations"]},
            "id":{"type":"integer","minimum":1},"before":{"type":"integer","minimum":1},
            "limit":{"type":"integer","minimum":1,"maximum":10}
        }), json!(["category"])),
        ("todo", "Add an investigation task, edit its description, or set its status. completed and skipped require a reason.", json!({
            "action":{"type":"string","enum":["add","edit","set"]}, "id":{"type":"integer","minimum":1},
            "title":{"type":"string"}, "description":{"type":"string"}, "finding_id":{"type":"integer","minimum":1,"description":"Link a Finding when adding a task, or assert its existing link when editing."},
            "status":{"type":"string","enum":["pending","in_progress","completed","skipped"]}, "reason":{"type":"string"}
        }), json!(["action"])),
        ("classify", "Preview the matching count, omissions and evidence samples. For a group use selector.within as described by lia_query. Set with the same selector, review and required_evidence_ids as evidence. For up to three exact matches, cite every member to set directly. Revise or undo by decision ID.", json!({
            "action":{"type":"string","enum":["preview","set","revise","undo"]}, "id":{"type":"integer","minimum":1},
            "status":{"type":"string","enum":["suspicious","benign","undetermined"]},
            "reason":{"type":"string"}, "evidence":evidence_ids, "selector":selector,
            "review":{"type":"string","description":"Token from preview of the same scope."},
            "all":{"type":"boolean","description":"Use for the entire indexed case without selector."}
        }), json!(["action"])),
        ("coverage", "Count suspicious, benign, undetermined and unreviewed records in the indexed case and disclose omissions.", json!({"details":details}), json!([])),
        ("activity", "Read the case's actual operation history, most recent first.", json!({
            "before":{"type":"integer","minimum":1,"description":"Use next_before to continue."},
            "limit":{"type":"integer","minimum":1,"maximum":10}
        }), json!([])),
        ("work_list", "List safe case work files and directories. A blank path lists the work root.", json!({
            "path":{"type":"string"}, "after":{"type":"string","description":"Use the previous next_after to continue."},
            "limit":{"type":"integer","minimum":1,"maximum":20}
        }), json!([])),
        ("work_read", "Before editing read physical lines with start_line and line_count. Omit offset and anchor in line mode. Copy next_args to continue the same revision.", json!({
            "path":{"type":"string"},
            "offset":{"type":"integer","minimum":0,"description":"Start at 0 or copy the UTF-8 byte offset returned in next_args."},
            "limit":{"type":"integer","minimum":4,"maximum":WORK_LINE_READ_BYTES,"description":"UTF-8 byte budget. Default 4096."},
            "expected_sha256":{"type":"string","description":"Use the SHA-256 in next_args, or use a known SHA-256 when requesting an anchor in that revision."},
            "start_line":{"type":"integer","minimum":1,"description":"First 1-based physical work-file line. Omit offset and anchor."},
            "line_count":{"type":"integer","minimum":1,"maximum":WORK_LINE_READ_COUNT,"description":"Maximum complete lines to return. Defaults to 32 in line mode."},
            "anchor":{"type":"string","minLength":1,"maxLength":WORK_ANCHOR_BYTES,"description":"Exact unique literal to locate, up to 512 UTF-8 bytes. Omit offset."}
        }), json!(["path"])),
        ("work_write", "Supply path first and exactly one of content, replace_lines, replace or citation_fixes. Existing files require the latest expected_sha256. Prefer replace_lines for draft edits. In the opening Investigation time range cell, {{lia:range}} renders one indexed source. Specify S or Q inside the marker for a source or saved count.", json!({
            "path":{"type":"string","description":"Relative to work/. Use .md for a report draft."}, "content":{"type":"string","description":"Full text or append only. Omit this field entirely for partial edits."},
            "expected_sha256":{"type":"string","description":"Current digest from work_read or the last successful edit."},
            "append":{"type":"boolean","description":"Append content verbatim to the current revision."},
            "replace":{"type":"object","additionalProperties":false,"required":["old","new"],"description":"Copy a literal passage that occurs exactly once. Use work_read with anchor to locate it. Omit content and append.",
                "properties":{"old":{"type":"string","minLength":1},"new":{"type":"string"}}},
            "replace_lines":{"type":"array","minItems":1,"maxItems":WORK_LINE_EDITS,"description":"Replace non-overlapping inclusive physical ranges in one revision. Empty content deletes a range.","items":{
                "type":"object","additionalProperties":false,"required":["start_line","end_line","content"],"properties":{
                    "start_line":{"type":"integer","minimum":1},"end_line":{"type":"integer","minimum":1},"content":{"type":"string"}
                }
            }},
            "citation_fixes":{"type":"array","minItems":1,"maxItems":WORK_SPAN_EDITS,"description":"Repair an editable draft citation with the intended existing IDs.","items":{
                "type":"object","additionalProperties":false,"required":["byte_offset","references"],"properties":{
                    "byte_offset":{"type":"integer","minimum":0,"description":"Copy the editable warning's byte_offset."},
                    "references":{"type":"array","minItems":1,"maxItems":MAX_CITATION_FIX_REFERENCES,"description":"Explicit IDs such as E12 or Q3 without brackets.","items":{"type":"string","pattern":"^[EFQ][1-9][0-9]*$"}}
                }
            }}
        }), json!(["path"])),
        ("export_records", "Write one bounded page of indexed excerpts as a new case work JSONL file with evidence IDs, hashes, and original coordinates. Use next_after_id with the same filters and order for the next file.", json!({
            "path":{"type":"string","description":"Relative .jsonl path for a new work file."},
            "selector":selector,
            "after_id":{"type":"integer","minimum":1},"timeline":{"type":"boolean"},
            "limit":{"type":"integer","minimum":1,"maximum":EXPORT_MAX_RECORDS}
        }), json!(["path"])),
        ("materialize", "Cache indexed log text for a selected window of one source. Evidence IDs remain stable. Returns counts and byte totals.", cache_write, json!(["source_id"])),
        ("unmaterialize", "Evict cached log text for a selected window after verifying the original. Returns counts and byte totals.", cache_window, json!(["source_id"])),
        ("finalize_report", "Publish after assessing coverage and conclusions. publishable confirms mechanical checks only. Copy next_args from report_review and add title. Call alone. Success ends this turn.", json!({
            "path":{"type":"string","description":"Relative .md path under work/. Publishes at the same relative path under reports/."},
            "title":{"type":"string"}, "scope":selector,
            "expected_sha256":{"type":"string","description":"Optional additional check against the current draft hash."},
            "no_findings":{"type":"boolean","description":"Required for a report without E, F or Q citations. Omit when citing Findings."}
        }), json!(["path","title"])),
    ].into_iter().map(|(name, description, mut properties, required)| {
        if name == "work_write" && crate::architecture::enabled("assembly") {
            properties["content"]["description"] = json!(crate::report_measurement::WRITE_GUIDANCE);
        }
        if name == "case_state" && crate::architecture::enabled("state") {
            properties["answers_for"] = json!({"type":"string","description":"Supply a .md draft path alone to recover prior unverified JSON blocks and cited observations after edits. Recheck before reuse."});
            properties["expected_sha256"] = json!({"type":"string","description":"Only with answers_for. Copy next_args to read another page."});
        }
        let description = if name == "index_source" && crate::architecture::enabled("timestamps") {
            "Index a registered file. Start with native parsing unless a preview shows better results. A parser that loses usable timestamps can be rejected. Check timestamp_coverage before inferring order or absence."
        } else {
            description
        };
        if name == "report_review" && crate::architecture::enabled("checks") {
            let resolve = &mut properties["resolve_checks"];
            resolve["description"] = json!("Explain a withdrawn or qualified claim after reviewing the edit. For a unique original quote, copy offered next_args only after checking the text and scope.");
            resolve["items"]["properties"]["scope"] = json!({"type":"string","enum":["original_quote_only"],"description":"Only in returned next_args. Accepts a literal quote, leaves the field unverified."});
        }
        let mutating_if = (name == "query").then_some("save");
        let mutating_unless = matches!(name, "count" | "group").then_some("save");
        Tool {
            name: name.into(), description: description.into(),
            mutating: matches!(name, "inspect_source" | "index_source" | "source_no_finding" | "work_write" | "finalize_report" | "export_records" | "materialize" | "unmaterialize")
                || (mutating_if.is_none() && mutating_unless.is_none() && sqlite_mutation(name)),
            mutating_if,
            mutating_unless,
            read_only_if_string: (name == "group").then_some("snapshot"),
            parameters: json!({"type":"object","additionalProperties":false,"properties":properties,"required":required}),
        }
    }).collect()
}

pub(crate) fn sqlite_mutation(name: &str) -> bool {
    matches!(
        name,
        "finding"
            | "entity"
            | "relate"
            | "todo"
            | "classify"
            | "edit_node"
            | "edit_relation"
            | "query"
            | "count"
            | "group"
    )
}
