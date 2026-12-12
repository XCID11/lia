use crate::{
    case_files::{
        CaseFiles, WORK_ANCHOR_BYTES, WORK_LINE_EDITS, WORK_LINE_READ_BYTES, WORK_LINE_READ_COUNT,
        WORK_SPAN_EDITS, WorkEdit, WorkEditError, WorkLineReplacement, WorkReadTarget,
        WorkSpanReplacement, report_evidence_name,
    },
    core::tool_arguments,
    coverage,
    ingest::{self, ImportOptions, LogFormat, OperatorClock, ParserDefinition, ParserRule},
    inventory, materialize, projection,
    query::{
        self, BucketSelection, GroupMode, GroupScope, Predicate, RecordOrder, RecordStatus, Search,
        TimeInterval,
    },
    report::{
        self, Citations, FOOTER_PREFIX, FOOTER_SUFFIX, FOOTER_VERSION, MAX_REPORT_SAVED_QUERIES,
    },
    report_measurement::{self, ReportPosition},
    report_receipt::{Receipt, Reviews},
    runtime::{
        EvidencePager, evidence_page, finding_scope, utc_day_window, with_inventory_coverage,
    },
    state::{
        CaseStateQuery, CitationEdit, MAX_EVIDENCE, MAX_QUERY_EVIDENCE, MAX_REPORT_BYTES,
        MAX_STORED_REPORT_BYTES, NodeCitations, NodeEdit, OperationUncertain, State,
    },
};
use anyhow::{Context as _, Result, bail, ensure};
use chrono::{DateTime, NaiveDate, Utc};
use duckdb::{Connection, OptionalExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const EXPORT_MAX_RECORDS: usize = 100;
const EXPORT_MAX_BYTES: usize = 512 * 1024;
const QUERY_PAGE_SIZE: usize = 5;
const QUERY_MAX_PAGE_SIZE: usize = 10;
const SOURCE_SCHEMA_PAGE_SIZE: usize = 5;
const GROUP_PAGE_SIZE: usize = 10;
const GROUP_CAPTURE_ROWS: usize = 40;
const GROUP_CAPTURE_TTL: Duration = Duration::from_secs(300);
const MAX_CITATION_FIX_REFERENCES: usize = 20;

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

pub(crate) struct Context<'a> {
    pub(crate) conn: &'a Connection,
    pub(crate) state: &'a State,
    pub(crate) scope: &'a inventory::ReviewScope<'a>,
    pub(crate) cancelled: &'a AtomicBool,
    pub(crate) evidence: &'a mut EvidencePager,
    pub(crate) groups: &'a mut GroupPager,
    pub(crate) reviews: &'a mut Reviews,
    pub(crate) files: &'a CaseFiles,
    pub(crate) case_id: &'a str,
}

impl Context<'_> {
    pub(crate) fn execute(&mut self, name: &str, args: &Value) -> Result<Value> {
        self.execute_with_clock(name, args, None)
    }

    pub(crate) fn execute_with_clock(
        &mut self,
        name: &str,
        args: &Value,
        operator_message_id: Option<&str>,
    ) -> Result<Value> {
        let protected =
            |path: &Path, include_roots| inventory::protected_path(self.conn, path, include_roots);
        match name {
            "work_list" => {
                let input: WorkListArgs = tool_arguments(args.clone())?;
                let limit = input.limit.unwrap_or(15);
                ensure!((1..=20).contains(&limit), "Work list limit must be 1–20");
                return self.files.list_work(
                    &input.path,
                    input.after.as_deref(),
                    limit,
                    &protected,
                );
            }
            "work_read" => {
                let input: WorkReadArgs = tool_arguments(args.clone())?;
                let limit = input.limit.unwrap_or(4096);
                let line_mode = input.start_line.is_some() || input.line_count.is_some();
                let max_limit = if line_mode {
                    WORK_LINE_READ_BYTES
                } else {
                    4096
                };
                ensure!(
                    (4..=max_limit).contains(&limit),
                    "Work read limit must be 4–{max_limit} bytes"
                );
                let target = match (line_mode, input.offset, input.anchor.as_deref()) {
                    (true, None, None) => WorkReadTarget::Lines {
                        start_line: input.start_line.unwrap_or(1),
                        line_count: input.line_count.unwrap_or(32),
                    },
                    (false, None, Some(anchor)) => WorkReadTarget::Anchor(anchor),
                    (false, offset, None) => WorkReadTarget::Offset(offset.unwrap_or_default()),
                    _ => bail!("Choose physical lines, a UTF-8 byte offset, or an anchor."),
                };
                return self.files.read_work(
                    &input.path,
                    target,
                    limit,
                    input.expected_sha256.as_deref(),
                    &protected,
                );
            }
            "work_write" => {
                let input: WorkWriteArgs = tool_arguments(args.clone())?;
                return self.write_work(input, &protected);
            }
            "finalize_report" => {
                let input: FinalizeReportArgs = tool_arguments(args.clone())?;
                let draft = self.files.read_report_draft(&input.path, &protected)?;
                report::validate_summary_table(&draft)?;
                let markdown = crate::report_measurement::render(self.state, &draft)?;
                let citations = Citations::parse(&markdown)?;
                let draft_sha256 = crate::report_review::draft_sha256(&draft);
                let rendered_sha256 = crate::report_review::draft_sha256(&markdown);
                let scope_sha256 = crate::report_review::scope_sha256(self.state, &markdown)?;
                if let Some(expected) = input.expected_sha256.as_deref() {
                    ensure!(
                        draft_sha256 == expected,
                        "The report draft changed since review. Review the current draft again."
                    );
                }
                let receipt = self.reviews.completed(
                    self.state,
                    self.scope.session,
                    &input.path,
                    input.review_token.as_deref(),
                    crate::report_receipt::ReviewRevision {
                        draft_sha256: &draft_sha256,
                        scope_sha256: &scope_sha256,
                        rendered_sha256: &rendered_sha256,
                    },
                )?;
                return self.publish_report(input, &markdown, citations, receipt, &protected);
            }
            "report_review" => return self.review_report(args, &protected),
            "case_state" if args.get("report_review").is_some() => {
                ensure!(
                    args.as_object().is_some_and(|fields| fields.len() == 1),
                    "Use report_review without other case filters"
                );
                return self.review_report(&args["report_review"], &protected);
            }
            "export_records" => {
                return self.export_records(tool_arguments(args.clone())?, &protected);
            }
            "group" => return self.group(args),
            _ => {}
        }
        let mut result = if operator_message_id.is_some() {
            import_tool(
                self.conn,
                name,
                args,
                self.scope.session,
                operator_message_id,
                self.cancelled,
            )
        } else {
            execute(
                self.conn,
                self.state,
                self.scope,
                name,
                args,
                self.cancelled,
                self.evidence,
            )
        }?;
        if matches!(
            name,
            "inspect_source" | "index_source" | "materialize" | "unmaterialize"
        ) || name == "classify" && args["action"] != "preview"
        {
            self.groups
                .retire("The source or classification state changed.");
        }
        if name == "overview" {
            result["case_id"] = json!(self.case_id);
        }
        Ok(result)
    }

    fn write_work(
        &mut self,
        input: WorkWriteArgs,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        let expected = input.expected_sha256.as_deref();
        let apply = |edit| self.files.edit_work(&input.path, edit, expected, protected);
        let mut result = match (
            input.content.as_deref(),
            input.append,
            input.replace.as_ref(),
            input.replace_lines.as_deref(),
            input.citation_fixes.as_deref(),
        ) {
            (Some(text), false, None, None, None) => apply(WorkEdit::Write(text)),
            (Some(text), true, None, None, None) => apply(WorkEdit::Append(text)),
            (None, false, Some(replace), None, None) => apply(WorkEdit::Replace {
                old: &replace.old,
                new: &replace.new,
            }),
            (None, false, None, Some(lines), None) => {
                let replacements = lines
                    .iter()
                    .map(|line| WorkLineReplacement {
                        start_line: line.start_line,
                        end_line: line.end_line,
                        content: &line.content,
                    })
                    .collect::<Vec<_>>();
                apply(WorkEdit::ReplaceLines(&replacements))
            }
            (None, false, None, None, Some(fixes)) => {
                let expected =
                    expected.ok_or_else(|| WorkEditError::required_revision(&input.path))?;
                let replacements =
                    self.citation_replacements(&input.path, expected, fixes, protected)?;
                let spans = replacements
                    .iter()
                    .map(|(start, end, text)| WorkSpanReplacement {
                        start: *start,
                        end: *end,
                        content: text,
                    })
                    .collect::<Vec<_>>();
                apply(WorkEdit::ReplaceSpans(&spans))
            }
            _ => bail!(
                "Choose one of content, replace, replace_lines, or citation_fixes. Use append only with content."
            ),
        }?;
        if let Some(digest) = result["sha256"].as_str() {
            self.reviews.changed(&input.path, digest);
        }
        if let Some(fixes) = input.citation_fixes {
            result["citation_fixes_applied"] = json!(fixes.len());
        }
        Ok(result)
    }

    fn citation_replacements(
        &self,
        path: &str,
        expected: &str,
        fixes: &[CitationFix],
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Vec<(usize, usize, String)>> {
        ensure!(
            (1..=WORK_SPAN_EDITS).contains(&fixes.len()),
            "Supply 1–{WORK_SPAN_EDITS} citation fixes"
        );
        crate::case_files::validate_work_sha256(expected)?;
        let draft = self.files.read_report_draft(path, protected)?;
        ensure!(
            crate::report_review::draft_sha256(&draft).eq_ignore_ascii_case(expected),
            WorkEditError::changed_revision(path)
        );
        let rendered = report_measurement::render_with_map(self.state, &draft)?;
        let candidates = Citations::scan(&rendered.markdown);
        let spans: BTreeMap<usize, usize> = candidates
            .warnings()
            .iter()
            .filter_map(
                |warning| match rendered.position(warning.byte_start..warning.byte_end) {
                    Some(ReportPosition::Draft {
                        byte_start,
                        byte_end,
                        ..
                    }) => Some((byte_start, byte_end)),
                    _ => None,
                },
            )
            .collect();
        let mut replacements = Vec::with_capacity(fixes.len());
        let mut seen = BTreeSet::new();
        let mut evidence = BTreeSet::new();
        let mut findings = BTreeSet::new();
        let mut queries = BTreeSet::new();
        for fix in fixes {
            let start = fix.byte_offset;
            ensure!(
                seen.insert(start),
                "Two citation fixes select the same draft location"
            );
            let end = *spans.get(&start).with_context(|| {
                format!("No editable citation candidate at draft byte offset {start}. Read the warning page for this revision.")
            })?;
            ensure!(
                (1..=MAX_CITATION_FIX_REFERENCES).contains(&fix.references.len()),
                "Supply 1–{MAX_CITATION_FIX_REFERENCES} explicit E, F or Q references for each fix"
            );
            let mut references = Vec::with_capacity(fix.references.len());
            let mut unique = BTreeSet::new();
            for reference in &fix.references {
                let (kind, id) = report::parse_reference(reference).context(
                    "Use explicit references like E12, F2 or Q3 without brackets or a range",
                )?;
                ensure!(
                    unique.insert((kind, id)),
                    "Repeat a reference only at a different citation location"
                );
                match kind {
                    'E' => evidence.insert(id),
                    'F' => findings.insert(id),
                    _ => queries.insert(id),
                };
                references.push(format!("[{kind}{id}]"));
            }
            replacements.push((start, end, references.join(" ")));
        }
        for ids in evidence.into_iter().collect::<Vec<_>>().chunks(100) {
            query::validate_evidence(self.conn, ids)?;
        }
        for id in findings {
            let page = self.state.finding_page_by_id(id)?;
            ensure!(
                page["items"]
                    .as_array()
                    .is_some_and(|items| !items.is_empty()),
                "Finding F{id} does not exist"
            );
        }
        for id in queries {
            self.state.saved_query(id)?;
        }
        Ok(replacements)
    }

    fn review_report(
        &mut self,
        args: &Value,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        let mut request: crate::report_review::Request = tool_arguments(args.clone())?;
        let options = args
            .as_object()
            .context("Review arguments must be an object")?;
        let only = |allowed: &[&str]| options.keys().all(|key| allowed.contains(&key.as_str()));
        if request.warning_offset.is_some() {
            ensure!(
                only(&["path", "warning_offset", "expected_sha256"]),
                "List citation warnings using path and warning_offset. Copy citation_warning_next_args for the same revision."
            );
        } else if request.detail.is_some() {
            ensure!(
                only(&[
                    "path",
                    "detail",
                    "offset",
                    "expected_detail_sha256",
                    "expected_sha256"
                ]),
                "Read a citation detail with path and detail, then use its next_args."
            );
        } else if request.restart && request.add_checks {
            // A fresh review already appends new checks to the same durable journal.
            // Existing check IDs can only be replaced against an active capture.
            ensure!(
                request.snapshot.is_none()
                    && request.offset.is_none()
                    && request.resolve_checks.is_empty()
                    && !request.checks.is_empty()
                    && request.checks.iter().all(|check| check.check_id.is_none()),
                "Restart with new checks only. To replace or resolve a check, omit restart and use the current review."
            );
            request.add_checks = false;
        } else if request.snapshot.is_some() && !request.checks.is_empty() && !request.add_checks {
            bail!(
                "To update an existing review, copy field_check_args or replace_check, then supply equals from the draft. The request needs add_checks: true."
            );
        } else if request.add_checks || !request.resolve_checks.is_empty() {
            ensure!(
                only(&[
                    "path",
                    "snapshot",
                    "add_checks",
                    "checks",
                    "decode_json",
                    "resolve_checks",
                    "expected_sha256"
                ]),
                "Omit restart and offset when updating checks. For a fresh review send path and checks without add_checks."
            );
        } else if request.snapshot.is_some() {
            ensure!(
                only(&["path", "snapshot", "offset", "expected_sha256"]),
                "For a fresh review, send path and any fields or restart without snapshot. For another preview, copy preview_next_args."
            );
        }
        let draft = self.files.read_report_draft(&request.path, protected)?;
        let draft_sha256 = crate::report_review::draft_sha256(&draft);
        request.validate_draft_sha256(&draft_sha256)?;
        report::validate_summary_table(&draft)?;
        let rendered = report_measurement::render_with_map(self.state, &draft)?;
        let markdown = rendered.markdown.as_ref();
        let rendered_sha256 = crate::report_review::draft_sha256(markdown);
        let read = |request| {
            let mut page = crate::report_review::read(
                self.conn,
                self.state,
                request,
                &draft,
                &rendered,
                self.cancelled,
            )?;
            page["draft_sha256"] = json!(draft_sha256);
            page["reviewed_markdown_sha256"] = json!(rendered_sha256);
            Ok(page)
        };
        if request.warning_offset.is_some() {
            return read(request);
        }
        if let Some(detail) = request.detail.clone() {
            let path = request.path.clone();
            let mut page = read(request)?;
            if let Some(offset) = page["next_offset"].as_u64() {
                page["next_args"] = json!({"path":path,"detail":detail,
                    "offset":offset,"expected_detail_sha256":page["detail_sha256"]});
            }
            return Ok(page);
        }
        let scope_sha256 = crate::report_review::scope_sha256(self.state, markdown)?;
        self.reviews.page(
            self.state,
            self.scope.session,
            request,
            crate::report_receipt::ReviewRevision {
                draft_sha256: &draft_sha256,
                scope_sha256: &scope_sha256,
                rendered_sha256: &rendered_sha256,
            },
            read,
        )
    }

    fn group(&mut self, args: &Value) -> Result<Value> {
        let group: GroupArgs = tool_arguments(args.clone())?;
        if let Some(token) = group.snapshot {
            // Accept an echoed selector only if it describes the entire original scope.
            // A continuation must never silently ignore a different filter or save setting.
            if let Some(original) = self
                .groups
                .captures
                .iter()
                .find(|c| c.token == token && c.session == self.scope.session)
            {
                let echoed = group_scope(args);
                ensure!(
                    (echoed.as_object().is_some_and(|m| m.is_empty())
                        || echoed == group_scope(&original.args))
                        && group.limit.is_none_or(|n| n == original.page_size)
                        && group.details.is_none_or(|v| v == original.details)
                        && group
                            .save
                            .is_none_or(|v| v == original.persistence.is_some())
                        && group
                            .capture
                            .is_none_or(|v| v == (original.args["capture"] == true)),
                    "Snapshot scope or settings differ. Copy next_args alone, or omit snapshot for a new grouping."
                );
            }
            let offset = group
                .offset
                .context("Pass next_offset as offset with the snapshot")?;
            return self
                .groups
                .page(self.conn, self.scope.session, &token, offset);
        }
        let offset = group.offset.unwrap_or_default();
        let page_size = group.limit.unwrap_or(GROUP_PAGE_SIZE);
        ensure!(
            (1..=GROUP_CAPTURE_ROWS).contains(&page_size),
            "Group limit must be 1–{GROUP_CAPTURE_ROWS}"
        );
        let capture = group.capture.unwrap_or_default();
        let save = group.save.unwrap_or(true);
        let details = group.details.unwrap_or_default();
        let (mut search, mode) = group.selector()?;
        let _filter = coverage::prepare_filter(self.conn, self.state, &mut search)?;
        let order = if matches!(mode, GroupMode::LocalTime { .. })
            || search.local_from.is_some()
            || search.local_to.is_some()
        {
            RecordOrder::Local
        } else {
            RecordOrder::Id
        };
        let explain = |grouping: &GroupMode, result: &mut Value| {
            let exact_no_matches = result["complete"] == true && result["matching_records"] == 0;
            explain_fields(
                self.conn,
                &search,
                Some(grouping),
                order,
                exact_no_matches,
                self.cancelled,
                result,
            );
        };
        if !capture && !save {
            let result = query::groups(self.conn, &search, &mode, page_size, offset)?;
            let mut result = model_group_page(
                with_inventory_coverage(self.conn, &search, result)?,
                args,
                details,
                None,
            );
            explain(&mode, &mut result);
            return Ok(result);
        }

        let ranked = query::ranked_groups(self.conn, &search, &mode, GROUP_CAPTURE_ROWS, offset)?;
        let coverage = ranked.coverage(self.conn, &search, &mode)?;
        let coverage = with_inventory_coverage(self.conn, &search, coverage)?;
        let mut capture = GroupCapture {
            token: crate::core::secret()?,
            session: self.scope.session.to_owned(),
            captured_at: Utc::now(),
            expires_at: Instant::now() + GROUP_CAPTURE_TTL,
            start: offset,
            mode,
            rows: ranked.rows,
            page_size,
            coverage,
            args: args.clone(),
            details,
            persistence: None,
            field_diagnostics: None,
        };
        let mut first = capture.page(self.conn, offset)?;
        if save {
            ensure!(
                !self.cancelled.load(Ordering::Relaxed),
                "Aggregate capture cancelled"
            );
            let persistence = match capture.measurement(self.conn) {
                Ok(measurement) => {
                    if matches!(
                        capture.mode,
                        GroupMode::Field { .. } | GroupMode::FieldPaths { .. }
                    ) {
                        add_field_overview(&measurement, page_size, &mut first);
                    }
                    let count = i64::try_from(capture.rows.len().min(GROUP_CAPTURE_ROWS))?;
                    let revision =
                        aggregate_revision(self.conn, self.state, search.classification.is_some())?;
                    ensure!(
                        !self.cancelled.load(Ordering::Relaxed),
                        "Aggregate capture cancelled"
                    );
                    AggregatePersistence::from_save(self.state.save_aggregate(
                        "group",
                        capture.captured_at,
                        count,
                        measurement["complete"] == true,
                        &json!({"selector":group_scope(args),"revision":revision,"measurement":measurement}),
                    ))?
                }
                Err(_) => {
                    ensure!(
                        !self.cancelled.load(Ordering::Relaxed),
                        "Aggregate capture cancelled"
                    );
                    AggregatePersistence::Unsaved("capture_unavailable")
                }
            };
            persistence.describe(&mut first);
            capture.persistence = Some(persistence);
        }
        explain(&capture.mode, &mut first);
        if first["snapshot"].is_string() {
            capture.field_diagnostics = first.get("field_diagnostics").cloned();
            self.groups.remember(capture);
        }
        Ok(first)
    }

    fn export_records(
        &self,
        args: ExportArgs,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        ensure!(
            Path::new(&args.path)
                .extension()
                .is_some_and(|ext| ext == "jsonl"),
            "Record export name must end in .jsonl"
        );
        let limit = args.limit.unwrap_or(40);
        ensure!(
            (1..=EXPORT_MAX_RECORDS).contains(&limit),
            "Export limit must be 1–100 records"
        );
        let mut search = args
            .selector
            .map(QueryArgs::unpaged_selector)
            .transpose()?
            .unwrap_or_default();
        let _filter = coverage::prepare_filter(self.conn, self.state, &mut search)?;
        let timeline = args.timeline.unwrap_or_default();
        let mut page = with_inventory_coverage(
            self.conn,
            &search,
            query::records_page(self.conn, &search, limit, 0, timeline, args.after_id)?,
        )?;
        let items = page
            .get_mut("items")
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .context("Export query did not return record items")?;
        let ids = items
            .iter()
            .map(|item| {
                item["id"]
                    .as_i64()
                    .context("Export record is missing its ID")
            })
            .collect::<Result<Vec<_>>>()?;
        let mut positions = export_positions(self.conn, &ids)?;
        let mut text = String::new();
        let mut capture = ExportCapture::default();
        for (id, mut item) in ids.iter().copied().zip(items) {
            let (metadata, cached) = positions
                .remove(&id)
                .context("Indexed record location disappeared before export")?;
            let status = match (item["raw_available"].as_bool().unwrap_or(false), cached) {
                (true, true) => "cached_excerpt",
                (true, false) => "original_excerpt",
                (false, _) => "unavailable",
            };
            item["case_id"] = json!(self.case_id);
            item["evidence"] = metadata;
            item["capture_status"] = json!(status);
            let line = serde_json::to_string(&item)?;
            if text.len() + line.len() + 1 > EXPORT_MAX_BYTES {
                break;
            }
            text.push_str(&line);
            text.push('\n');
            capture.record(id, &item, status);
        }
        let bytes_limited = capture.records < ids.len();
        ensure!(
            capture.records > 0 || !bytes_limited,
            "The first selected record exceeds the export byte limit"
        );
        let truncated = bytes_limited || page["truncated"] == true;
        let next = if truncated { capture.last_id } else { None };
        let scope = search.audit_scope()?;
        ensure!(
            !self.cancelled.load(Ordering::Relaxed),
            "Record export cancelled before writing"
        );
        let stored = self
            .files
            .write_work(&args.path, &text, None, false, protected)?;
        Ok(json!({
            "file":stored, "scope_basis":"indexed_record_excerpts","scope":scope,
            "timeline":timeline,"records":capture.records,"first_record_id":capture.first_id,"last_record_id":capture.last_id,
            "earliest_timestamp":capture.first_timestamp,"latest_timestamp":capture.last_timestamp,
            "capture":{
                "original_excerpts":capture.original, "cached_excerpts":capture.cached,
                "unavailable_excerpts":capture.unavailable, "clipped_excerpts":capture.clipped,
            },
            "byte_limit":EXPORT_MAX_BYTES,"byte_limit_reached":bytes_limited,"truncated":truncated,"next_after_id":next,
            "complete":page["complete"],"omitted":page["omitted"],"source_scope":page["source_scope"],"inventory_scope":page["inventory_scope"],
        }))
    }

    fn publish_report(
        &self,
        args: FinalizeReportArgs,
        draft: &str,
        citations: Citations,
        review: Receipt<'_>,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        ensure!(
            !args.title.trim().is_empty() && args.title.len() <= 512,
            "Report title must be 1–512 bytes"
        );
        ensure!(
            !draft.trim().is_empty() && draft.len() <= MAX_REPORT_BYTES,
            "Report Markdown is empty or exceeds its size limit"
        );
        let markdown = draft;
        citations.validate_publication(args.no_findings)?;
        let direct_evidence = &citations.ids.evidence;
        let search = args
            .scope
            .map(QueryArgs::unpaged_selector)
            .transpose()?
            .unwrap_or_default();
        let mut ids = direct_evidence.clone();
        let mut query_ids = citations.ids.queries.clone();
        let mut findings = Vec::new();
        for &id in &citations.ids.findings {
            let page = self.state.finding_page_by_id(id)?;
            let found = page["items"]
                .as_array()
                .and_then(|items| items.first())
                .with_context(|| format!("Finding {id} does not exist"))?;
            let evidence: Vec<i64> = serde_json::from_value(found["evidence"].clone())?;
            ids.extend(evidence.iter().copied());
            let linked_queries = found
                .get("query_ids")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_i64)
                .collect::<Vec<_>>();
            query_ids.extend(linked_queries.iter().copied());
            findings.push(json!({
                "finding_id":id,"title":found["title"],"kind":found["kind"],"body":found["body"],
                "review_status":found["review_status"],"evidence":evidence,"query_ids":linked_queries,
            }));
        }
        ensure!(
            query_ids.len() <= MAX_REPORT_SAVED_QUERIES,
            "A report accepts up to {MAX_REPORT_SAVED_QUERIES} saved queries including Finding references"
        );
        let queries = query_ids
            .into_iter()
            .map(|id| report::saved_query_evidence(self.state, id))
            .collect::<Result<Vec<_>>>()?;
        let query_count = queries.len();
        let mut evidence = Vec::new();
        let mut verified = 0;
        let mut verified_sources = BTreeSet::new();
        let mut changed_evidence_ids = Vec::new();
        let mut unverified_evidence_ids = Vec::new();
        if !ids.is_empty() {
            for citation in ingest::read_citation_metadata(
                self.conn,
                &ids.into_iter().collect::<Vec<_>>(),
                self.cancelled,
            )? {
                let reviewed = review.reviewed_original(citation.record_id)?;
                let current = crate::report_review::evidence_audit(&citation);
                let changed = reviewed != &current;
                if changed {
                    changed_evidence_ids.push(citation.record_id);
                }
                let authentic = current.is_verified();
                verified += usize::from(authentic);
                if authentic {
                    verified_sources.insert(citation.source_id);
                } else {
                    unverified_evidence_ids.push(citation.record_id);
                }
                evidence.push(json!({
                    "record_id": citation.record_id,"source_id":citation.source_id,"path":citation.path,
                    "indexed_sha256":current.indexed_sha256,"verified_sha256":current.verified_sha256,
                    "original_status":current.original_status,"materialized":current.materialized,
                    "offset_space":citation.offset_space,"byte_offset":citation.byte_offset,"byte_length":citation.byte_length,
                    "start_line":citation.start_line,"end_line":citation.end_line,
                    "reviewed_original":reviewed,"original_state_changed_since_review":changed,
                }));
            }
        }
        let case_name = self
            .files
            .case_root()
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("case");
        let mut details = json!({
            "version":FOOTER_VERSION, "evidence_file":report_evidence_name(&args.path)?,
            "case":case_name, "case_id":self.case_id, "recorded_at":Utc::now(), "scope":search.audit_scope()?,
            "source_scope":query::source_scope(self.conn,&search)?,
            "inventory_scope":inventory::coverage(self.conn,search.source)?,
            "no_findings":args.no_findings,"citations":citations.ids,
            "direct_evidence":direct_evidence,"direct_queries":citations.ids.queries,"findings":findings,"evidence":evidence,
        });
        details["queries"] = Value::Array(queries);
        details["published_body_sha256"] = json!(crate::report_review::draft_sha256(markdown));
        let mut audit = serde_json::to_value(review)?;
        if let Some(checks) = audit["checks"].as_array_mut() {
            let mut current = 0;
            let mut passed = 0;
            for check in checks {
                let at_review = check["checked_current_revision"] == true;
                let changed = [&check["record_id"], &check["expected"]["evidence_id"]]
                    .into_iter()
                    .filter_map(Value::as_i64)
                    .any(|id| changed_evidence_ids.contains(&id));
                let at_publication = at_review && !changed;
                check["checked_current_original_at_publication"] = json!(at_publication);
                current += usize::from(at_publication);
                passed += usize::from(at_publication && check["status"] == "match");
            }
            audit["current_check_count_at_publication"] = json!(current);
            audit["current_passed_checks_at_publication"] = json!(passed);
        }
        audit["evidence_state_changes"] = json!(changed_evidence_ids.len());
        audit["unverified_at_publication"] = json!(unverified_evidence_ids.len());
        details["mechanical_review"] = audit;
        let evidence_json = report::encode_evidence(&details)?;
        report::retain_query_references(&mut details);
        let footer = serde_json::to_string(&details)?;
        let full_report = format!("{markdown}{FOOTER_PREFIX}{footer}{FOOTER_SUFFIX}");
        ensure!(
            full_report.len() <= MAX_STORED_REPORT_BYTES,
            "Report and evidence metadata exceed the size limit"
        );
        let rendered = report::published_markdown(&full_report);
        let mut receipt =
            self.files
                .write_report(&args.path, &rendered, &evidence_json, protected)?;
        let report_id = self
            .state
            .record_report(&args.title, &full_report)
            .map_err(OperationUncertain)?;
        receipt["id"] = json!(report_id);
        receipt["evidence_count"] = json!(evidence.len());
        receipt["verified_originals"] = json!(verified_sources.len());
        receipt["verified_evidence"] = json!(verified);
        for field in [
            "evidence_state_changes",
            "unverified_at_review",
            "unverified_at_publication",
        ] {
            receipt[field] = details["mechanical_review"][field].clone();
        }
        receipt["changed_evidence_ids"] = json!(changed_evidence_ids);
        receipt["unverified_evidence_ids"] = json!(unverified_evidence_ids);
        receipt["query_count"] = json!(query_count);
        receipt["cited_finding_count"] = json!(details["findings"].as_array().map_or(0, Vec::len));
        receipt["no_findings"] = json!(args.no_findings);
        Ok(receipt)
    }
}

const MAX_GROUP_SNAPSHOTS: usize = 4;

#[derive(Default)]
pub(crate) struct GroupPager {
    captures: VecDeque<GroupCapture>,
    retired: VecDeque<RetiredGroupCapture>,
}

struct RetiredGroupCapture {
    token: String,
    session: String,
    persistence: Option<AggregatePersistence>,
    reason: &'static str,
}

impl GroupPager {
    fn remember(&mut self, capture: GroupCapture) {
        // Parallel group calls in one Pi turn must not invalidate one another.
        if self.captures.len() >= MAX_GROUP_SNAPSHOTS {
            self.retire_oldest("Newer group snapshots replaced this snapshot.");
        }
        self.captures.push_back(capture);
    }

    fn retire(&mut self, reason: &'static str) {
        while !self.captures.is_empty() {
            self.retire_oldest(reason);
        }
    }

    fn retire_oldest(&mut self, reason: &'static str) {
        if let Some(capture) = self.captures.pop_front() {
            if self.retired.len() >= MAX_GROUP_SNAPSHOTS {
                self.retired.pop_front();
            }
            self.retired.push_back(RetiredGroupCapture {
                token: capture.token,
                session: capture.session,
                persistence: capture.persistence,
                reason,
            });
        }
    }

    fn page(
        &mut self,
        conn: &Connection,
        session: &str,
        token: &str,
        offset: usize,
    ) -> Result<Value> {
        while self
            .captures
            .front()
            .is_some_and(|capture| Instant::now() >= capture.expires_at)
        {
            self.retire_oldest("The group snapshot expired.");
        }
        if let Some(capture) = self.captures.iter().find(|capture| capture.token == token) {
            ensure!(
                capture.session == session,
                "The group snapshot belongs to another session."
            );
            return capture.page(conn, offset);
        }
        if let Some(retired) = self.retired.iter().find(|capture| capture.token == token) {
            ensure!(
                retired.session == session,
                "The group snapshot belongs to another session."
            );
            if let Some(AggregatePersistence::Saved { id, .. }) = retired.persistence {
                bail!(
                    "{} Recover Q{id} with lia_case_state using query_id and query_offset.",
                    retired.reason
                );
            }
            bail!(
                "{} Repeat the group request with the original filters.",
                retired.reason
            );
        }
        bail!(
            "Unknown group snapshot. Recover the prior query_id with lia_case_state, or repeat the group request with the original filters."
        )
    }
}

enum AggregatePersistence {
    Saved { id: i64, captured_at: DateTime<Utc> },
    Unsaved(&'static str),
}

impl AggregatePersistence {
    fn from_save(saved: Result<(i64, DateTime<Utc>)>) -> Result<Self> {
        use crate::state::SavedQueryLimit;
        match saved {
            Ok((id, captured_at)) => Ok(Self::Saved { id, captured_at }),
            Err(error) => match error.downcast_ref::<SavedQueryLimit>() {
                Some(SavedQueryLimit::CaptureBytes) => Ok(Self::Unsaved("capture_size_limit")),
                Some(SavedQueryLimit::Capacity) => Ok(Self::Unsaved("case_storage_full")),
                None => Err(error.context("Measurement could not be saved")),
            },
        }
    }

    fn describe(&self, result: &mut Value) {
        match self {
            Self::Saved { id, captured_at } => {
                result["query_id"] = json!(id);
                result["saved_captured_at"] = json!(captured_at);
                if result["next_page_scope"] == "snapshot" {
                    result["saved_page"] = json!({"tool":"lia_case_state","args":{
                        "query_id":id, "query_offset":result["next_offset"]
                    }});
                }
            }
            Self::Unsaved(reason) => {
                result["persistence"] = json!({"status":"unsaved","reason":reason});
            }
        }
    }
}

struct GroupCapture {
    token: String,
    session: String,
    captured_at: DateTime<Utc>,
    expires_at: Instant,
    start: usize,
    page_size: usize,
    mode: GroupMode,
    rows: Vec<Value>,
    coverage: Value,
    args: Value,
    details: bool,
    persistence: Option<AggregatePersistence>,
    field_diagnostics: Option<Value>,
}

impl GroupCapture {
    fn capture_range(&self) -> Value {
        query::group_capture_range(
            self.start as u64,
            self.rows.len().min(GROUP_CAPTURE_ROWS) as u64,
            self.coverage["total_groups"].as_u64(),
        )
    }

    fn measurement(&self, conn: &Connection) -> Result<Value> {
        let captured = self.rows.len().min(GROUP_CAPTURE_ROWS);
        let include_labels = matches!(
            self.mode,
            GroupMode::Field { .. }
                | GroupMode::Fields { .. }
                | GroupMode::FieldPaths { .. }
                | GroupMode::Time { .. }
                | GroupMode::LocalTime { .. }
        );
        let mut value = if include_labels {
            let mut value = query::group_page(
                conn,
                &self.mode,
                self.rows.clone(),
                GROUP_CAPTURE_ROWS,
                self.start,
                self.coverage.clone(),
            )?;
            let items = value["items"]
                .as_array_mut()
                .context("Saved group has no items")?;
            for item in items {
                shorten(item, "key", "key_truncated", 64);
                if let Some(fields) = item["key_fields"].as_array_mut() {
                    for field in fields {
                        shorten(field, "label", "truncated", 64);
                    }
                }
            }
            value["labels"] = json!("bounded_typed_previews");
            value
        } else {
            let mut value = self.coverage.clone();
            value["items"] = json!(&self.rows[..captured]);
            value["labels"] = json!("digest_and_representative_id");
            value
        };
        let fields = value
            .as_object_mut()
            .context("Invalid saved group measurement")?;
        for key in ["offset", "next_offset", "truncated", "scope"] {
            fields.remove(key);
        }
        value["start_offset"] = json!(self.start);
        value["capture_range"] = self.capture_range();
        value["more_uncaptured_buckets"] = json!(self.rows.len() > captured);
        Ok(value)
    }

    fn page(&self, conn: &Connection, offset: usize) -> Result<Value> {
        let captured = self.rows.len().min(GROUP_CAPTURE_ROWS);
        let relative = offset
            .checked_sub(self.start)
            .filter(|&relative| {
                relative.is_multiple_of(self.page_size) && (relative == 0 || relative < captured)
            })
            .context(
                "Group offset is outside this capture. Copy next_args from the last page you read.",
            )?;
        // A non-divisor page size must stop at the capture boundary. The extra
        // ranked row is only a sentinel for a new live page, never a captured item.
        let limit = self.page_size.min(GROUP_CAPTURE_ROWS - relative);
        let end = self.rows.len().min(relative + limit + 1);
        let rows = self.rows[relative..end].to_vec();
        let data = query::group_page(conn, &self.mode, rows, limit, offset, self.coverage.clone())?;
        let snapshot = (relative + limit < captured).then_some(self.token.as_str());
        let mut data = model_group_page(data, &self.args, self.details, snapshot);
        data["captured_at"] = json!(self.captured_at);
        data["captured_buckets"] = json!(captured);
        data["capture_start_offset"] = json!(self.start);
        data["capture_range"] = self.capture_range();
        if self.rows.len() > captured {
            data["more_uncaptured_buckets"] = json!(true);
        }
        if let Some(persistence) = &self.persistence {
            persistence.describe(&mut data);
        }
        if let Some(diagnostics) = &self.field_diagnostics {
            data["field_diagnostics"] = diagnostics.clone();
        }
        Ok(data)
    }
}

fn aggregate_revision(conn: &Connection, state: &State, classified: bool) -> Result<Value> {
    let batch: i64 = conn.query_row(
        "SELECT coalesce(max(id),0) FROM import_batches",
        [],
        |row| row.get(0),
    )?;
    let mut revision = state.aggregation_revision(classified)?;
    revision["max_batch_id"] = json!(batch);
    Ok(revision)
}

fn saved_query(conn: &Connection, state: &State, id: i64, offset: Option<usize>) -> Result<Value> {
    let mut saved = state.saved_query(id)?;
    let payload = saved
        .as_object_mut()
        .context("Invalid saved query")?
        .remove("payload")
        .context("Missing query payload")?;
    let Value::Object(mut payload) = payload else {
        bail!("Invalid saved query payload")
    };
    let revision = payload.get("revision").context("Missing query revision")?;
    let current = aggregate_revision(conn, state, !revision["classifications"].is_null())?;
    let changed = revision != &current;
    saved["freshness"] = json!({
        "indexed_state": if changed {"changed"} else {"unchanged"},
        "originals_revalidated": false,
    });
    saved["replay_recalculates_current_index"] = json!(true);

    let measurement = payload
        .get_mut("measurement")
        .context("Missing aggregate measurement")?;
    if let Some(hint) = crate::report_measurement::annotate_saved_measurement(
        id,
        saved["kind"].as_str().unwrap_or_default(),
        measurement,
    ) {
        saved["measurement_insert"] = hint;
    }
    if saved["kind"] == "group" {
        let start = usize::try_from(
            measurement["start_offset"]
                .as_u64()
                .context("Invalid aggregate window")?,
        )?;
        let offset = offset.unwrap_or(start);
        let rows = measurement["items"]
            .as_array_mut()
            .context("Invalid aggregate rows")?;
        let captured = rows.len();
        let relative = offset
            .checked_sub(start)
            .filter(|&relative| relative == 0 || relative < captured)
            .context("Aggregate offset is outside the saved window. Use its next_offset.")?;
        let end = (relative + GROUP_PAGE_SIZE).min(captured);
        let items = rows.drain(relative..end).collect::<Vec<_>>();
        measurement["items"] = json!(items);
        measurement["captured_buckets"] = json!(captured);
        measurement["offset"] = json!(offset);
        measurement["next_offset"] = json!((end < captured).then_some(start + end));
        if end < captured {
            measurement["next_args"] = json!({"query_id":id,"query_offset":start + end});
        }
    } else {
        ensure!(
            offset.is_none(),
            "Only a saved group accepts a query offset"
        );
    }
    saved
        .as_object_mut()
        .expect("saved query is an object")
        .extend(payload);
    Ok(json!({"saved_query":saved}))
}

fn query_list_preview(state: &State, limit: usize, before: Option<i64>) -> Result<Value> {
    let mut page = state.saved_queries(limit, before)?;
    let rows = page["items"]
        .as_array_mut()
        .context("Missing saved query list")?;
    for row in rows {
        let id = row["id"].as_i64().context("Missing saved query ID")?;
        *row = crate::report_measurement::summarize(&state.saved_query(id)?);
    }
    Ok(page)
}

fn checkpoint_query_previews(state: &State, case: &Value) -> Result<Vec<Value>> {
    const LIMIT: usize = 4;
    let mut findings = BTreeMap::new();
    for finding in case["findings"]["items"].as_array().into_iter().flatten() {
        if let Some(id) = finding["id"].as_i64() {
            findings.insert(id, (finding["query_ids"].clone(), Vec::new()));
        }
    }
    for task in case["open_todos"].as_array().into_iter().flatten() {
        if let (Some(finding), Some(task)) = (task["finding_id"].as_i64(), task["id"].as_i64()) {
            let (_, tasks) = match findings.entry(finding) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let saved = state.finding_page_by_id(finding)?;
                    entry.insert((saved["items"][0]["query_ids"].clone(), Vec::new()))
                }
            };
            tasks.push(task);
        }
    }
    let mut links = BTreeMap::<i64, (Vec<i64>, Vec<i64>)>::new();
    for (finding, (queries, tasks)) in findings {
        for id in queries
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_i64)
        {
            let (related_findings, related_todos) = links.entry(id).or_default();
            related_findings.push(finding);
            related_todos.extend_from_slice(&tasks);
        }
    }
    let mut linked: Vec<_> = links.into_iter().collect();
    linked.sort_by_key(|(id, (_, todos))| (todos.is_empty(), std::cmp::Reverse(*id)));
    let mut previews = Vec::new();
    for (id, (findings, tasks)) in linked.into_iter().take(LIMIT) {
        let mut summary = crate::report_measurement::summarize(&state.saved_query(id)?);
        summary["related_findings"] = json!(findings);
        summary["related_todos"] = json!(tasks);
        previews.push(summary);
    }
    if previews.len() < LIMIT {
        let page = query_list_preview(state, LIMIT, None)?;
        for summary in page["items"].as_array().into_iter().flatten() {
            if !previews.iter().any(|item| item["id"] == summary["id"]) {
                previews.push(summary.clone());
            }
            if previews.len() == LIMIT {
                break;
            }
        }
    }
    Ok(previews)
}

fn save_selection(args: &Value, default: bool) -> Result<(Value, bool)> {
    let mut replay = args.clone();
    let save = replay
        .as_object_mut()
        .context("Query arguments must be an object")?
        .remove("save")
        .map(tool_arguments::<Option<bool>>)
        .transpose()?
        .flatten()
        .unwrap_or(default);
    Ok((replay, save))
}

fn count_replay(mut replay: Value) -> Result<Value> {
    let filters = replay
        .as_object_mut()
        .context("Count arguments must be an object")?;
    filters.remove("details");
    if let Some(selector) = filters.remove("selector") {
        let mut selector = match selector {
            Value::Null => serde_json::Map::new(),
            Value::Object(selector) => selector,
            _ => bail!("Count selector must be an object"),
        };
        selector.append(filters);
        *filters = selector;
    }
    filters.retain(|_, value| !value.is_null());
    Ok(replay)
}

// A small complete field distribution often fits in the already saved window.
// Surface the tail without another scan or losing the full, replayable pages.
fn add_field_overview(measurement: &Value, shown: usize, first: &mut Value) {
    let range = &measurement["capture_range"];
    if range["groups_before"] != 0 || range["groups_after"] != 0 {
        return;
    }
    let Some(rows) = measurement["items"].as_array() else {
        return;
    };
    let mut rest = Vec::new();
    let mut singles = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let (key, kind) = if let Some([part]) = row["key_fields"].as_array().map(Vec::as_slice) {
            (part["label"].as_str(), part["field_type"].as_str())
        } else {
            (row["key"].as_str(), row["key_type"].as_str())
        };
        let (Some(key), Some(kind), Some(id)) = (key, kind, row["representative_id"].as_i64())
        else {
            return;
        };
        if key.len() > 48 || row["key_truncated"] == true {
            return;
        }
        let reference = format!("E{id}");
        if index >= shown {
            rest.push(json!({"key":key,"key_type":kind,"count":row["count"],"ref":reference}));
        }
        if row["count"] == 1 {
            singles.push(reference);
        }
    }
    if !rest.is_empty() {
        first["remaining_buckets"] = json!(rest);
    }
    // These are leads in this measurement only. Do not assign a risk label.
    if !singles.is_empty() && singles.len() < rows.len() {
        let total = singles.len();
        singles.truncate(8);
        first["single_record_groups"] = json!({
            "in_grouped_scope":total, "omitted":total-singles.len(), "read_args":{"ids":singles}
        });
    }
}

fn group_scope(args: &Value) -> Value {
    let mut scope = args.clone();
    scope
        .as_object_mut()
        .expect("validated group arguments")
        .retain(|name, value| {
            !matches!(
                name.as_str(),
                "offset" | "capture" | "snapshot" | "details" | "save" | "limit"
            ) && !value.is_null()
        });
    scope
}

fn model_group_page(mut data: Value, args: &Value, details: bool, snapshot: Option<&str>) -> Value {
    if let Some(next) = data["next_offset"].as_u64() {
        if let Some(token) = snapshot {
            data["snapshot"] = json!(token);
            data["next_page_scope"] = json!("snapshot");
            data["next_args"] = json!({"snapshot":token,"offset":next});
        } else if next > query::MAX_OFFSET as u64 {
            data["next_offset"] = Value::Null;
            data["pagination_limit"] = json!(
                "More groups exist beyond the live offset limit. Narrow the filters and regroup."
            );
        } else {
            // Past a capture boundary, carry the complete original request into a new live ranking.
            data["next_page_scope"] = json!("current_index");
            data["next_args"] = args.clone();
            data["next_args"]["offset"] = json!(next);
        }
    }
    if let Some(items) = data["items"].as_array_mut() {
        for item in items {
            shorten(item, "key", "key_truncated", if details { 128 } else { 96 });
            if let Some(fields) = item["key_fields"].as_array_mut() {
                for field in fields {
                    shorten(field, "label", "truncated", 128);
                    if !details && field["truncated"] == false {
                        field
                            .as_object_mut()
                            .expect("tuple field is an object")
                            .remove("truncated");
                    }
                }
            }
            if !details && let Some(fields) = item.as_object_mut() {
                if fields.get("first_seen") == fields.get("last_seen") {
                    fields.remove("last_seen");
                }
                if fields.get("key_fields").is_some_and(Value::is_array) {
                    fields.remove("key");
                    fields.remove("key_truncated");
                }
                fields.retain(|name, value| match name.as_str() {
                    "key_available" => *value == false,
                    "key_truncated" => *value == true,
                    "source_count" => value.as_u64().is_some_and(|count| count > 1),
                    "undated_records" | "microsecond_only_records" => {
                        value.as_u64().is_some_and(|count| count > 0)
                    }
                    _ => !value.is_null(),
                });
            }
        }
    }
    let result = data.as_object_mut().expect("group result is a JSON object");
    result.remove("scope");
    if details {
        result.insert("group_scope".into(), group_scope(args));
    } else {
        result.remove("grouping");
        if let Some(bucket_scope) = result.get_mut("bucket_scope")
            && let Some(scope) = bucket_scope["scope"].as_object_mut()
        {
            scope.retain(|_, value| !value.is_null());
        }
        compact_model_coverage(&mut data);
    }
    data
}

fn model_query_page(mut data: Value, details: bool, projected: bool) -> Value {
    if let Some(items) = data["items"].as_array_mut() {
        for item in items {
            add_record_ref(item, "id");
            shorten(
                item,
                "original_timestamp",
                "original_timestamp_truncated",
                256,
            );
            if !projected {
                shorten(
                    item,
                    "raw",
                    "raw_truncated",
                    if details { 256 } else { 160 },
                );
            }
            if !projected
                && item
                    .get("parsed_fields")
                    .is_some_and(|fields| fields.to_string().len() > 256)
            {
                item["parsed_fields"] = Value::Null;
                item["parsed_fields_truncated"] = json!(true);
            } else {
                preserve_model_integers(item, "parsed_fields", "parsed_fields_json");
            }
            if !details && let Some(fields) = item.as_object_mut() {
                if fields.get("start_line") == fields.get("end_line") {
                    fields.remove("end_line");
                }
                if fields.get("original_timestamp") == fields.get("timestamp") {
                    fields.remove("original_timestamp");
                }
                fields.retain(|name, value| match name.as_str() {
                    "path" | "batch_id" => false,
                    "raw_available" => *value == false,
                    "raw_truncated"
                    | "parsed_fields_truncated"
                    | "parsed_fields_deferred"
                    | "timestamp_microsecond_only" => *value == true,
                    "parse_failed" => *value != false,
                    "original_timestamp" => !value.is_null(),
                    _ => true,
                });
            }
        }
    }
    if !details {
        compact_model_coverage(&mut data);
    }
    data
}

fn add_record_ref(item: &mut Value, id_key: &str) {
    if let Some(id) = item.get(id_key).and_then(Value::as_i64) {
        item["ref"] = json!(format!("E{id}"));
    }
}

fn add_read_refs(result: &mut Value) {
    add_record_ref(result, "record_id");
    if result.get("offset").is_some() {
        result["offset_unit"] = json!("unicode_scalars");
        if let Some(next) = result["next_offset"].as_u64() {
            let mut args = json!({"id": result["ref"], "offset":next});
            if let Some(token) = result["snapshot"].as_str() {
                args["snapshot"] = json!(token);
            }
            result["next_args"] = args;
        }
    }
    for key in ["items", "neighbors"] {
        if let Some(items) = result.get_mut(key).and_then(Value::as_array_mut) {
            for item in items {
                add_read_refs(item);
            }
        }
    }
}

fn compact_model_coverage(data: &mut Value) {
    let result = data.as_object_mut().expect("coverage result is an object");
    if result
        .get("source_scope")
        .is_some_and(|scope| scope["complete"] == true)
    {
        result.remove("source_scope");
    } else if let Some(Value::Object(scope)) = result.get_mut("source_scope") {
        scope.remove("sources");
    }
    if let Some(Value::Object(scope)) = result.get_mut("inventory_scope") {
        scope.retain(|key, value| match key.as_str() {
            "complete" => *value == false,
            "historical" | "archived" => *value == true,
            "original_status" => value.as_str().is_some_and(|status| status != "indexed"),
            "missing"
            | "unavailable"
            | "stale"
            | "unindexed"
            | "archived_excluded"
            | "relocated_excluded"
            | "stale_or_unavailable_current_indexes" => {
                value.as_u64().is_some_and(|count| count > 0)
            }
            _ => false,
        });
        if scope.is_empty() {
            result.remove("inventory_scope");
        }
    }
    if let Some(Value::Object(omitted)) = result.get_mut("omitted") {
        omitted.retain(|_, value| value.as_u64().is_some_and(|count| count > 0));
        if omitted.is_empty() {
            result.remove("omitted");
        }
    }
    if result
        .get("preview_coverage")
        .is_some_and(|scope| scope["complete"] == true)
    {
        result.remove("preview_coverage");
    }
    result.remove("unindexed_inventory_files");
    result.retain(|key, value| {
        !matches!(key.as_str(), "next_offset" | "next_after_id") || !value.is_null()
    });
}

fn explain_fields(
    conn: &Connection,
    search: &Search,
    grouping: Option<&GroupMode>,
    order: RecordOrder,
    exact_no_matches: bool,
    cancelled: &AtomicBool,
    result: &mut Value,
) {
    if cancelled.load(Ordering::Relaxed) {
        return;
    }
    match query::field_diagnostics(conn, search, grouping, order, exact_no_matches) {
        Ok(Some(diagnostic)) => result["field_diagnostics"] = diagnostic,
        Ok(None) => {}
        Err(_) => {
            // Diagnostic sampling is advisory; an unavailable sample leaves the measured result usable.
            result["field_diagnostics"] = json!({"status":"diagnostic_unavailable",
                "next_action":"Use lia_sources with source and schema:true to inspect the indexed source."});
        }
    }
}

pub(crate) fn tools() -> Vec<Tool> {
    let evidence_ids = json!({"type":"array","maxItems":20,"items":{"type":"integer","minimum":1}});
    let query_ids = json!({"type":"array","maxItems":MAX_QUERY_EVIDENCE,"items":{"type":"integer","minimum":1},
        "description":"Saved query IDs (Q citations) from a query, count or group capture."});
    let compound = json!({
        "type":"object","additionalProperties":false,"required":["op"],
        "description":"Predicate node. For op:field choose field or path, and value or value_json. Use text for a literal, pattern for regex, terms for and/or, or term for not.",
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
        "source":{"type":"integer","minimum":1},
        "from":{"type":"string","description":"Inclusive RFC3339 start of the searched window."},
        "to":{"type":"string","description":"Exclusive RFC3339 end of the searched window."},
        "local_from":{"type":"string","description":"Inclusive offsetless YYYY-MM-DDTHH:MM:SS[.fraction]; requires one source and no UTC bounds."},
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
                "type":{"type":"string","enum":["native","regex","delimited","key_value","web_access"],"description":"web_access handles Common and Combined HTTP access logs including explicit offsets. Use it alone."},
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
    let mut count_properties = search_filters.clone();
    count_properties["id"] = json!({"type":"integer","minimum":1});
    count_properties["patterns"] = json!({"type":"array","minItems":1,"maxItems":crate::reference::MAX_LITERAL_PATTERNS,
        "items":{"type":"string","minLength":1,"maxLength":crate::reference::MAX_LITERAL_PATTERN_BYTES},
        "description":"Case-insensitive literals. Return each record count and a representative ref; matches can overlap."});
    count_properties["details"] = details.clone();
    count_properties["save"] = automatic_save;
    let mut query_properties = search_filters;
    query_properties["id"] = json!({"type":"integer","minimum":1});
    query_properties["text"]["description"] =
        json!("Case-insensitive literal substring. Use where for structured predicates.");
    query_properties["where"] = compound;
    query_properties["within"] = within;
    query_properties["source"]["description"] = json!("Indexed source ID.");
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
    query_properties["sort"] = json!({"type":"string","enum":["id","timestamp","local_timestamp"],"description":"Order by ID (default), known UTC time or one source's offsetless local time. Check unknown_local_timestamps for local omissions."});
    query_properties["after_id"] = json!({"type":"integer","minimum":1,"description":"Use the previous result's next_after_id with the same scope and ordering."});
    query_properties["limit"] = json!({"type":"integer","minimum":1,"maximum":QUERY_MAX_PAGE_SIZE,"description":"Records per page. Defaults to 5."});
    query_properties["details"] = details.clone();
    query_properties["save"] = save;
    let selected_fields = json!({
        "type":"array","minItems":1,"maxItems":projection::MAX_FIELDS,"uniqueItems":true,
        "items":{"type":"string","minLength":1,"maxLength":256},
        "description":"Exact keys or JSON Pointers, e.g. /event/action. omitted_fields exist but exceed display limits. Request child paths or read the raw record. Distinguish missing_fields from explicit nulls."
    });
    let decode_json = json!({
        "type":"array","minItems":1,"maxItems":projection::MAX_DECODE_JSON_PATHS,"uniqueItems":true,
        "items":{"type":"string","minLength":1,"maxLength":256,"pattern":"^/"},
        "description":"Decode inspected JSON strings at these pointers. Requires fields, e.g. decode_json [\"/payload\"] with fields [\"/payload/status\"]. Check decode_json_status."
    });
    query_properties["fields"] = selected_fields.clone();
    query_properties["decode_json"] = decode_json.clone();
    let read_id = json!({"anyOf":[{"type":"integer","minimum":1},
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
        ("preview_import", "Test structure and clock on a bounded prefix. If suggested_parser fits, preview it in options.parser. Check timestamp_validation and verify coverage after indexing.", json!({
            "id":{"type":"integer","minimum":1}, "options":options
        }), json!(["id"])),
        ("index_source", "Index or refresh a registered file. Check parse_recovery and timestamp_status_counts. Preview corrections before reindexing and verify the new coverage.", json!({
            "id":{"type":"integer","minimum":1},
            "options":{"type":"object","description":"Use the same options as lia_preview_import, or omit for registered defaults."},
            "replace_scope":{"type":"boolean","description":"Replace the current index scope and retain the previous one for exact historical citations."}
        }), json!(["id"])),
        ("source_no_finding", "Optional for irrelevant files only. Requires a complete inspect_source with the same objective and SHA-256 in this session. Index sources that establish scope or limitations for citation.", json!({
            "id":{"type":"integer","minimum":1},"objective":{"type":"string"},"sha256":{"type":"string"},"note":{"type":"string"}
        }), json!(["id","objective","sha256","note"])),
        ("sources", "List indexed revisions and import scopes, sample parsed fields, or summarize source clocks.", json!({
            "source":{"type":"integer","minimum":1,"description":"Select one indexed source ID."},
            "id":{"type":"integer","minimum":1,"description":"Alias for source. Supply only one of the two."},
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
        ("report_review", "Verify citations by draft path. Supply checks for key field claims. Compare citation_index to your draft before publishing, including each record's source and each count's filters.", json!({
            "path":{"type":"string","description":"Relative .md draft path under work/."},
            "restart":{"type":"boolean","description":"Fresh verification with optional new checks. Omit snapshot, offset and check IDs. Check history is preserved."},
            "fields":{"type":"array","maxItems":8,"items":{"type":"string"},"description":"Exact source fields or JSON Pointers. Defaults to a short evidence excerpt."},
            "decode_json":{"type":"array","maxItems":projection::MAX_DECODE_JSON_PATHS,"items":{"type":"string"},"description":"Decode inspected JSON strings at these pointers before selecting fields or checking decoded paths."},
            "checks":{"type":"array","maxItems":8,"description":"Check claimed values or compare two cited fields with equals={evidence_id,field}. Use numeric evidence IDs.","items":{
                "type":"object","additionalProperties":false,"required":["evidence_id","equals"],"properties":{
                    "check_id":{"type":"integer","minimum":1,"description":"Copy one unresolved check ID when correcting that check."},
                    "evidence_id":{"type":"integer","minimum":1},
                    "field":{"type":"string","description":"Exact field name or JSON Pointer. Supply field or clock."},
                    "clock":{"type":"string","enum":["original_timestamp","local_timestamp","normalized_timestamp","timestamp_basis"],"description":"Select one indexed clock attribute instead of a field."},
                    "equals":{"description":"Claimed scalar, or another cited record's field for a direct equality check.","anyOf":[{"type":"string"},{"type":"number"},{"type":"boolean"},{"type":"null"},
                        {"type":"object","additionalProperties":false,"required":["evidence_id","field"],"properties":{
                            "evidence_id":{"type":"integer","minimum":1},"field":{"type":"string","minLength":1}
                        }}
                    ]}
                }
            }},
            "offset":{"type":"integer","minimum":0,"description":"Copy from preview_next_args or the detail response's next_args."},
            "snapshot":{"type":"string","description":"Copy from preview_next_args or field_check_args. Omit for a fresh review."},
            "add_checks":{"type":"boolean","description":"Use field_check_args or replace_check to add or replace up to four checks on the reviewed draft. Omit restart and offset."},
            "resolve_checks":{"type":"array","maxItems":4,"description":"Keep unresolved evidence in the audit after revising the draft to explain the uncertainty.","items":{
                "type":"object","additionalProperties":false,"required":["check_id","reason"],"properties":{
                    "check_id":{"type":"integer","minimum":1},
                    "reason":{"type":"string","description":"Explain the uncertainty or how the revised draft addressed the unsupported claim."}
                }
            }},
            "detail":{"type":"string","description":"Read saved Finding or Q details by citation. Does not advance review."},
            "expected_detail_sha256":{"type":"string","description":"Copy from next_args when continuing citation details."},
            "warning_offset":{"type":"integer","minimum":0,"description":"List citation warnings only. Start at 0 or copy citation_warning_next_args."},
            "expected_sha256":{"type":"string","description":"Optional raw draft revision guard. Required when paging warnings past offset zero."}
        }), json!(["path"])),
        ("query", "Search indexed records. Returns evidence refs, excerpts or selected fields, and coverage omissions.", query_properties, json!([])),
        ("count", "Count with lia_query filters. Include every requested condition, even if a file appears uniform. Set explicit time bounds when applicable. Check complete and omitted.", count_properties, json!([])),
        ("group", "Choose one grouping with lia_query filters. Check total_groups and remaining_buckets. For rare values, use single_record_groups.read_args with lia_read and select fields. Copy next_args alone for full pages. Replay via within using bucket_scope and key_sha256.", group_properties, json!([])),
        ("read", "Read original evidence by ID or copied E ref. Check original_status. Set fields for typed values without raw text.", json!({
            "id":read_id,
            "ids":{"type":"array","minItems":1,"maxItems":ingest::MAX_EVIDENCE_IDS,"items":read_id,
                   "description":"Batch up to 16 refs or IDs. For longer lists split the input. Continue each truncated item separately with its next_args."},
            "offset":{"type":"integer","minimum":0,"description":"For a single raw record, copy next_args as returned. The offset counts Unicode scalar values."},
            "context":{"type":"integer","minimum":0,"maximum":4,"description":"Indexed neighbors per side in byte order. 0 or omitted for none. Up to 16 distinct records, 32 including repeats. Use separately from paging."},
            "snapshot":{"type":"string","description":"Copy the token from that record's previous page in this run. For fresh verification, omit it and start at offset 0."},
            "fields":selected_fields,
            "decode_json":decode_json
        }), json!([])),
        ("finding", "Save a supported observation or hypothesis and cite evidence IDs or saved queries. Use a plain title; Core assigns the Finding ID. Visible Q citations also link saved queries.", json!({
            "kind":{"type":"string","enum":["fact","hypothesis","finding","evidence"]},
            "title":{"type":"string"}, "body":{"type":"string"},
            "evidence":evidence_ids, "query_ids":query_ids,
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
        ("work_read", "Read a UTF-8 work file. Use start_line for physical lines before editing. Copy next_args to continue the same revision.", json!({
            "path":{"type":"string"},
            "offset":{"type":"integer","minimum":0,"description":"Start at 0 or copy the UTF-8 byte offset returned in next_args."},
            "limit":{"type":"integer","minimum":4,"maximum":WORK_LINE_READ_BYTES,"description":"UTF-8 byte budget. Up to 4096 for offset or anchor reads."},
            "expected_sha256":{"type":"string","description":"Use the SHA-256 in next_args, or use a known SHA-256 when requesting an anchor in that revision."},
            "start_line":{"type":"integer","minimum":1,"description":"First 1-based physical work-file line. Omit offset and anchor."},
            "line_count":{"type":"integer","minimum":1,"maximum":WORK_LINE_READ_COUNT,"description":"Maximum complete lines to return. Defaults to 32 in line mode."},
            "anchor":{"type":"string","minLength":1,"maxLength":WORK_ANCHOR_BYTES,"description":"Exact unique literal to locate, up to 512 UTF-8 bytes. Omit offset."}
        }), json!(["path"])),
        ("work_write", "Create or revise a work file. For an existing path, read it first and pass expected_sha256 even for a full rewrite.", json!({
            "path":{"type":"string","description":"Relative to work/. Use .md for a report draft."}, "content":{"type":"string"},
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
        ("finalize_report", "Publish the reviewed revision. Copy next_args from a publishable report_review and add title.", json!({
            "path":{"type":"string","description":"Relative .md path under work/. Publishes at the same relative path under reports/."},
            "title":{"type":"string"}, "scope":selector,
            "expected_sha256":{"type":"string","description":"Optional additional check against the current draft hash."},
            "review_token":{"type":"string","description":"Optional legacy review token. By default use the current review for this path."},
            "no_findings":{"type":"boolean","description":"Acknowledge that this report cites no saved Findings. Required only for a report without any E, F or Q citations. A negative or undetermined conclusion may cite Findings."}
        }), json!(["path","title"])),
    ].into_iter().map(|(name, description, properties, required)| {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectArgs {
    id: i64,
    objective: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetailsArgs {
    details: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OverviewArgs {
    objective: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SampleArgs {
    id: i64,
    offset: Option<u64>,
    max_bytes: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportArgs {
    id: i64,
    options: Option<ImportConfig>,
    #[serde(default)]
    replace_scope: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportConfig {
    format: Option<LogFormat>,
    contains: Option<String>,
    regex: Option<String>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    parser: Option<ImportParserConfig>,
    max_record_bytes: Option<usize>,
    group_index: Option<bool>,
}

impl ImportConfig {
    fn into_options(self, session: &str, message_id: Option<&str>) -> Result<ImportOptions> {
        Ok(ImportOptions {
            format: self.format,
            contains: self.contains,
            regex: self.regex,
            since: self.since,
            until: self.until,
            parser: self
                .parser
                .map(|parser| parser.into_parser(session, message_id))
                .transpose()?,
            max_record_bytes: self
                .max_record_bytes
                .unwrap_or(ImportOptions::default().max_record_bytes),
            group_index: self.group_index.unwrap_or_default(),
            ..ImportOptions::default()
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportParserConfig {
    #[serde(rename = "type")]
    kind: ImportParserKind,
    pattern: Option<String>,
    delimiter: Option<char>,
    fields: Option<Vec<String>>,
    timestamp_field: Option<String>,
    timestamp_format: Option<String>,
    timestamp_offset: Option<String>,
    timestamp_offset_quote: Option<String>,
    record_start: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ImportParserKind {
    Native,
    WebAccess,
    Regex,
    Delimited,
    KeyValue,
}

impl ImportParserConfig {
    fn into_parser(self, session: &str, message_id: Option<&str>) -> Result<ParserDefinition> {
        let input = self;
        let clock = operator_clock(
            input.timestamp_offset.as_deref(),
            input.timestamp_offset_quote,
            session,
            message_id,
        )?;
        let rule = match (input.kind, input.pattern, input.delimiter, input.fields) {
            (ImportParserKind::WebAccess, None, None, None) => {
                ensure!(
                    input.timestamp_field.is_none()
                        && input.timestamp_format.is_none()
                        && clock.is_none()
                        && input.record_start.is_none(),
                    "web_access reads the record's embedded offset. Omit custom clock and boundary options."
                );
                return Ok(crate::access_log::parser());
            }
            (ImportParserKind::Native, None, None, None) => ParserRule::Native,
            (ImportParserKind::KeyValue, None, None, None) => ParserRule::KeyValue,
            (ImportParserKind::Regex, Some(pattern), None, None) => ParserRule::Regex { pattern },
            (ImportParserKind::Delimited, None, Some(delimiter), Some(fields)) => {
                ParserRule::Delimited { delimiter, fields }
            }
            _ => bail!(
                "Supply only the selected parser's required options: pattern for regex, or delimiter and fields for delimited"
            ),
        };
        Ok(ParserDefinition {
            rule,
            timestamp_field: input.timestamp_field,
            timestamp_format: input.timestamp_format,
            timestamp_offset: clock.as_ref().map(|(offset, _)| offset.clone()),
            timestamp_offset_provenance: clock.map(|(_, provenance)| provenance),
            record_start: input.record_start,
        })
    }
}

fn operator_offset(value: &str) -> Result<chrono::FixedOffset> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("Z") {
        return ingest::timestamp_offset("Z");
    }
    if let Some((zone, suffix)) = value.split_at_checked(3)
        && (zone.eq_ignore_ascii_case("UTC") || zone.eq_ignore_ascii_case("GMT"))
    {
        return ingest::timestamp_offset(if suffix.is_empty() {
            "Z"
        } else {
            suffix.trim()
        });
    }
    ingest::timestamp_offset(value)
}

fn operator_clock(
    offset: Option<&str>,
    quote: Option<String>,
    session: &str,
    message_id: Option<&str>,
) -> Result<Option<(String, OperatorClock)>> {
    let Some(offset) = offset else {
        ensure!(
            quote.is_none(),
            "Use timestamp_offset_quote together with timestamp_offset."
        );
        return Ok(None);
    };
    let quote = quote.filter(|quote| !quote.trim().is_empty() && quote.len() <= 512)
        .context("A model cannot set timestamp_offset without an exact operator quote of at most 512 UTF-8 bytes. Keep UTC unknown until an offset is established.")?;
    let message_id = message_id.context(
        "A model cannot set timestamp_offset without a matching quote from an operator message in this conversation branch.",
    )?;
    let requested = operator_offset(offset)?;
    static AMBIGUOUS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
        r"(?i)\b(?:not|never|unknown|unavailable|unconfirmed|uncertain|undetermined|unspecified|assume|assumed|guess|maybe|perhaps)\b|[?\x{ff1f}]|\x{4e0d}\x{660e}|\x{672a}\x{78ba}\x{8a8d}|\x{3067}\x{306f}\x{306a}\x{3044}"
    ).expect("valid ambiguous clock pattern")
    });
    static CONFIG: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?i-u:\btimestamp_offset\b)["']?\s*[:=]\s*["']?(?P<offset>[^"'\r\n,;}\]]*)"#,
        )
        .expect("explicit parser clock setting")
    });
    static CLOCKS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i-u:\b(?:UTC|GMT|Z)\b)(?:[ \t]*[+-][0-9:]+)?|[+-][0-9]{2}:[0-9]{2}")
            .expect("valid explicit clock pattern")
    });
    static TIME_BEFORE_ZONE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:[.,][0-9]+)?)?\s*$")
            .expect("valid time-of-day pattern")
    });
    // A parser supplied as JSON may contain regular expression operators
    // or literal field names that would be ambiguous in ordinary prose.
    let mut declarations = CONFIG.captures_iter(&quote).peekable();
    let matches = if let Ok(config) = serde_json::from_str::<Value>(&quote)
        && config.is_object()
    {
        let mut offsets = [
            "/timestamp_offset",
            "/parser/timestamp_offset",
            "/options/parser/timestamp_offset",
        ]
        .into_iter()
        .filter_map(|path| config.pointer(path))
        .peekable();
        offsets.peek().is_some()
            && offsets.all(|value| {
                value.as_str().and_then(|s| operator_offset(s).ok()) == Some(requested)
            })
    } else if AMBIGUOUS.is_match(&quote) {
        bail!(
            "The operator quote does not establish an offset. Keep UTC unknown until the operator supplies it."
        );
    } else if declarations.peek().is_some() {
        declarations.all(|capture| operator_offset(&capture["offset"]).ok() == Some(requested))
    } else {
        let mut previous_end = 0;
        let mut quoted = CLOCKS
            .find_iter(&quote)
            .filter(|token| {
                // A timestamp in a search window or a strftime directive does
                // not establish the source clock. Leave separators available
                // for a second offset so conflicting declarations are rejected.
                let prefix = &quote[previous_end..token.start()];
                if prefix.trim_end_matches(':').ends_with('%') || TIME_BEFORE_ZONE.is_match(prefix)
                {
                    return false;
                }
                previous_end = token.end();
                true
            })
            .map(|token| operator_offset(token.as_str()).ok());
        quoted.next() == Some(Some(requested)) && quoted.all(|value| value == Some(requested))
    };
    ensure!(
        matches,
        "Use an operator quote with one explicit clock setting matching timestamp_offset."
    );
    Ok(Some((
        requested.to_string(),
        OperatorClock {
            session: session.to_owned(),
            message_id: message_id.to_owned(),
            quote,
        },
    )))
}

fn model_import_options(
    conn: &Connection,
    id: i64,
    options: Option<ImportConfig>,
    session: &str,
    operator_message_id: Option<&str>,
) -> Result<Option<ImportOptions>> {
    if let Some(options) = options {
        let mut requested = options.into_options(session, operator_message_id)?;
        if let Some(parser) = requested.parser.as_mut()
            && parser.timestamp_offset_provenance.is_some()
        {
            let (_, stored) = inventory::file_entry(conn, id)?;
            let stored: ImportOptions = serde_json::from_str(&stored)?;
            if let Some(previous) = stored.parser
                && previous.timestamp_offset_provenance.is_some()
                && previous
                    .timestamp_offset
                    .as_deref()
                    .map(ingest::timestamp_offset)
                    .transpose()?
                    == parser
                        .timestamp_offset
                        .as_deref()
                        .map(ingest::timestamp_offset)
                        .transpose()?
            {
                // Keep the original proof for existing indexed records. The new quote
                // and journal entry still appear in the current operation's audit.
                parser.timestamp_offset = previous.timestamp_offset;
                parser.timestamp_offset_provenance = previous.timestamp_offset_provenance;
            }
        }
        return Ok(Some(requested));
    }
    let previously_assumed: bool = conn
        .query_row(
            "SELECT coalesce(options_overridden,FALSE)
            AND json_extract_string(options,'$.parser.timestamp_offset') IS NOT NULL
            AND json_extract_string(options,'$.parser.timestamp_offset_provenance.message_id') IS NULL
         FROM inventory_files WHERE id=?",
            [id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(false);
    ensure!(
        !previously_assumed,
        "The registered parser has a fixed timezone from earlier agent settings. Preview explicit parser options that omit timestamp_offset and review the clock interpretation before reindexing."
    );
    Ok(None)
}

fn import_tool(
    conn: &Connection,
    tool: &str,
    args: &Value,
    session: &str,
    operator_message_id: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let input: ImportArgs = tool_arguments(args.clone())?;
    let options =
        model_import_options(conn, input.id, input.options, session, operator_message_id)?;
    match tool {
        "preview_import" => {
            ensure!(
                !input.replace_scope,
                "replace_scope applies only to index_source"
            );
            let (path, stored) = inventory::file_entry(conn, input.id)?;
            let options = options.map_or_else(|| serde_json::from_str(&stored), Ok)?;
            let mut preview = ingest::preview_import(&path, &options, cancelled)?;
            if let Some(samples) = preview["samples"].as_array_mut() {
                for sample in samples {
                    preserve_model_integers(sample, "fields", "fields_json");
                }
            }
            preview["inventory_id"] = json!(input.id);
            Ok(preview)
        }
        "index_source" => {
            inventory::index_with_options(conn, input.id, options, input.replace_scope, cancelled)
        }
        _ => bail!("Operator clock provenance applies only to import tools."),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryArgs {
    path: Option<String>,
    offset: Option<usize>,
    objective: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    id: Option<EvidenceIdentifier>,
    ids: Option<Vec<EvidenceIdentifier>>,
    offset: Option<usize>,
    snapshot: Option<String>,
    context: Option<i64>,
    fields: Option<Vec<String>>,
    decode_json: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum EvidenceIdentifier {
    Id(i64),
    Reference(String),
}

impl EvidenceIdentifier {
    fn id(self) -> Result<i64> {
        let id = match self {
            Self::Id(id) => id,
            Self::Reference(reference) => {
                let digits = reference
                    .strip_prefix('E')
                    .context("Use an evidence ref such as E12.")?;
                ensure!(
                    !digits.is_empty()
                        && digits.len() <= 19
                        && !digits.starts_with('0')
                        && digits.bytes().all(|digit| digit.is_ascii_digit()),
                    "Use an evidence ref such as E12."
                );
                digits
                    .parse()
                    .context("Evidence ref is outside the supported ID range.")?
            }
        };
        ensure!(id > 0, "Evidence ID must be positive.");
        Ok(id)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingArgs {
    kind: String,
    title: String,
    body: String,
    #[serde(default)]
    evidence: Vec<i64>,
    #[serde(default)]
    query_ids: Vec<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntityArgs {
    kind: String,
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    evidence: Vec<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationArgs {
    from_id: i64,
    to_id: i64,
    kind: String,
    basis: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    evidence: Vec<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditNodeArgs {
    id: i64,
    category: Option<String>,
    kind: Option<String>,
    title: Option<String>,
    body: Option<String>,
    #[serde(default)]
    evidence: Vec<i64>,
    #[serde(default)]
    query_ids: Vec<i64>,
    replace_evidence: Option<Vec<i64>>,
    #[serde(default)]
    remove_evidence: Vec<i64>,
    replace_query_ids: Option<Vec<i64>>,
    #[serde(default)]
    remove_query_ids: Vec<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditRelationArgs {
    id: i64,
    note: Option<String>,
    #[serde(default)]
    evidence: Vec<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphArgs {
    category: String,
    id: Option<i64>,
    before: Option<i64>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum TodoArgs {
    Add {
        title: String,
        #[serde(default)]
        description: String,
        finding_id: Option<i64>,
    },
    Edit {
        id: i64,
        title: Option<String>,
        description: Option<String>,
        finding_id: Option<i64>,
    },
    Set {
        id: i64,
        status: String,
        reason: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ClassificationArgs {
    Preview {
        selector: Option<Box<QueryArgs>>,
        #[serde(default)]
        all: bool,
    },
    Set {
        status: String,
        reason: String,
        evidence: Vec<i64>,
        selector: Option<Box<QueryArgs>>,
        #[serde(default)]
        all: bool,
        review: Option<String>,
    },
    Revise {
        id: i64,
        status: String,
        reason: String,
        evidence: Vec<i64>,
    },
    Undo {
        id: i64,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivityArgs {
    before: Option<i64>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkListArgs {
    #[serde(default)]
    path: String,
    after: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkReadArgs {
    path: String,
    offset: Option<u64>,
    limit: Option<usize>,
    expected_sha256: Option<String>,
    anchor: Option<String>,
    start_line: Option<usize>,
    line_count: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkWriteArgs {
    path: String,
    content: Option<String>,
    expected_sha256: Option<String>,
    replace: Option<WorkReplacement>,
    replace_lines: Option<Vec<LineReplacement>>,
    citation_fixes: Option<Vec<CitationFix>>,
    #[serde(default)]
    append: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkReplacement {
    old: String,
    new: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LineReplacement {
    start_line: usize,
    end_line: usize,
    content: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CitationFix {
    byte_offset: usize,
    references: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportArgs {
    path: String,
    selector: Option<QueryArgs>,
    limit: Option<usize>,
    after_id: Option<i64>,
    timeline: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheWindowArgs {
    source_id: i64,
    day: Option<NaiveDate>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    max_bytes: Option<u64>,
    max_total_bytes: Option<u64>,
}

impl CacheWindowArgs {
    fn window(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        match (self.day, self.from, self.to) {
            (Some(day), None, None) => utc_day_window(day),
            (None, Some(from), Some(to)) => {
                ensure!(from < to, "Cache window start must precede its end");
                Ok((from, to))
            }
            _ => bail!("Choose one UTC day or provide both from and to"),
        }
    }
}

#[derive(Default)]
struct ExportCapture {
    records: usize,
    first_id: Option<i64>,
    last_id: Option<i64>,
    first_timestamp: Option<DateTime<Utc>>,
    last_timestamp: Option<DateTime<Utc>>,
    original: usize,
    cached: usize,
    unavailable: usize,
    clipped: usize,
}

impl ExportCapture {
    fn record(&mut self, id: i64, item: &Value, status: &str) {
        self.records += 1;
        self.first_id.get_or_insert(id);
        self.last_id = Some(id);
        if let Some(timestamp) = item["timestamp"]
            .as_str()
            .and_then(|value| value.parse::<DateTime<Utc>>().ok())
        {
            self.first_timestamp = Some(
                self.first_timestamp
                    .map_or(timestamp, |old| old.min(timestamp)),
            );
            self.last_timestamp = Some(
                self.last_timestamp
                    .map_or(timestamp, |old| old.max(timestamp)),
            );
        }
        match status {
            "original_excerpt" => self.original += 1,
            "cached_excerpt" => self.cached += 1,
            _ => self.unavailable += 1,
        }
        self.clipped += usize::from(item["raw_truncated"] == true);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalizeReportArgs {
    title: String,
    path: String,
    scope: Option<QueryArgs>,
    expected_sha256: Option<String>,
    review_token: Option<String>,
    #[serde(default)]
    no_findings: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldMatch {
    field: String,
    value: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CountArgs {
    selector: Option<QueryArgs>,
    details: Option<bool>,
}

impl CountArgs {
    fn read(input: &Value) -> Result<(Search, bool, Option<Vec<String>>)> {
        let mut input = input.clone();
        let patterns = input
            .as_object_mut()
            .context("Count arguments must be an object")?
            .remove("patterns")
            .filter(|value| !value.is_null())
            .map(serde_json::from_value)
            .transpose()?;
        let (selector, details) = if input.get("selector").is_some() {
            let input: Self = tool_arguments(input)?;
            (input.selector.unwrap_or_default(), input.details)
        } else {
            let mut input: QueryArgs = tool_arguments(input)?;
            let details = input.details.take();
            (input, details)
        };
        Ok((
            selector.unpaged_selector()?,
            details.unwrap_or_default(),
            patterns,
        ))
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryArgs {
    text: Option<String>,
    #[serde(rename = "where")]
    predicate: Option<Predicate>,
    within: Option<BucketSelection>,
    classification: Option<Vec<RecordStatus>>,
    source: Option<i64>,
    id: Option<i64>,
    from: Option<String>,
    to: Option<String>,
    local_from: Option<String>,
    local_to: Option<String>,
    group: Option<String>,
    group_scope: Option<GroupArgs>,
    field_match: Option<FieldMatch>,
    offset: Option<usize>,
    after_id: Option<i64>,
    sort: Option<QuerySort>,
    timeline: Option<bool>,
    limit: Option<usize>,
    details: Option<bool>,
    fields: Option<Vec<String>>,
    decode_json: Option<Vec<String>>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum QuerySort {
    Id,
    Timestamp,
    LocalTimestamp,
}

impl QueryArgs {
    fn record_order(&self) -> Result<RecordOrder> {
        ensure!(
            self.timeline.is_none() || self.sort.is_none(),
            "Use sort alone for query order. Choose id, timestamp or local_timestamp."
        );
        Ok(match self.sort {
            Some(QuerySort::Timestamp) => RecordOrder::Utc,
            Some(QuerySort::LocalTimestamp) => RecordOrder::Local,
            None if self.timeline.unwrap_or_default() => RecordOrder::Utc,
            _ => RecordOrder::Id,
        })
    }

    fn unpaged_selector(self) -> Result<Search> {
        ensure!(
            self.fields.is_none() && self.decode_json.is_none(),
            "Use fields and decode_json on lia_query or lia_read. Omit output options from this selector."
        );
        ensure!(
            self.offset.is_none()
                && self.after_id.is_none()
                && self.sort.is_none()
                && self.timeline.is_none()
                && self.limit.is_none()
                && self.details.is_none(),
            "This selector does not accept pagination, details or sort settings"
        );
        self.selector()
    }

    fn selector(self) -> Result<Search> {
        ensure!(
            self.text.as_ref().is_none_or(|text| !text.is_empty()),
            "Omit text for no literal filter, or supply a non-empty literal substring."
        );
        if let Some(within) = self.within {
            ensure!(
                self.text.is_none()
                    && self.id.is_none()
                    && self.from.is_none()
                    && self.to.is_none()
                    && self.local_from.is_none()
                    && self.local_to.is_none()
                    && self.group.is_none()
                    && self.group_scope.is_none()
                    && self.field_match.is_none(),
                "Use within to inherit source, time and group conditions, then add where or classification filters if needed"
            );
            let mut search = within.selector(self.predicate)?;
            ensure!(
                self.source
                    .is_none_or(|source| search.source == Some(source)),
                "The source must match the source inherited from within. Omit source to use the bucket's scope."
            );
            search.restrict_classification(self.classification)?;
            return Ok(search);
        }
        ensure!(
            self.group.is_none() || self.field_match.is_none(),
            "Use group or field_match, not both"
        );
        let (mut search, mode) = if let Some(scope) = self.group_scope {
            ensure!(
                self.group.is_some(),
                "group_scope requires a group key_sha256"
            );
            ensure!(
                self.text.is_none()
                    && self.source.is_none()
                    && self.id.is_none()
                    && self.from.is_none()
                    && self.to.is_none()
                    && self.local_from.is_none()
                    && self.local_to.is_none()
                    && scope.offset.is_none()
                    && scope.limit.is_none()
                    && scope.capture.is_none()
                    && scope.snapshot.is_none()
                    && scope.details.is_none(),
                "Use group_scope for the original mode and filters. Set only the group key and pagination alongside it."
            );
            scope.selector()?
        } else {
            (
                Search {
                    text: self.text,
                    source: self.source,
                    id: self.id,
                    from: self.from,
                    to: self.to,
                    local_from: self.local_from,
                    local_to: self.local_to,
                    ..Default::default()
                },
                GroupMode::Normalized,
            )
        };
        if let Some(key_sha256) = self.group {
            search = search.within_bucket(GroupScope { mode, key_sha256 })?;
        }
        if let Some(FieldMatch { field, value }) = self.field_match {
            ensure!(
                serde_json::to_vec(&value)?.len() <= 4096,
                "field_match value exceeds 4096 bytes"
            );
            search.group = Some(GroupScope {
                mode: GroupMode::Field { field },
                key_sha256: crate::reference::field_key(&value)?,
            });
        }
        search.add_predicate(self.predicate);
        search.restrict_classification(self.classification)?;
        Ok(search)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupArgs {
    text: Option<String>,
    #[serde(rename = "where")]
    predicate: Option<Predicate>,
    within: Option<BucketSelection>,
    classification: Option<Vec<RecordStatus>>,
    source: Option<i64>,
    from: Option<String>,
    to: Option<String>,
    local_from: Option<String>,
    local_to: Option<String>,
    field: Option<String>,
    fields: Option<Vec<String>>,
    paths: Option<Vec<String>>,
    interval: Option<TimeInterval>,
    local_interval: Option<TimeInterval>,
    pattern: Option<String>,
    exact: Option<bool>,
    offset: Option<usize>,
    limit: Option<usize>,
    capture: Option<bool>,
    snapshot: Option<String>,
    details: Option<bool>,
    save: Option<bool>,
}

impl GroupArgs {
    fn selector(self) -> Result<(Search, GroupMode)> {
        ensure!(
            self.interval.is_none() || self.local_interval.is_none(),
            "Choose interval for UTC or local_interval for one source's clock"
        );
        let time_group = self
            .interval
            .map(|interval| GroupMode::Time { interval })
            .or_else(|| {
                self.local_interval
                    .map(|interval| GroupMode::LocalTime { interval })
            });
        let mode = match (
            self.field,
            self.fields,
            self.paths,
            self.pattern,
            time_group,
            self.exact.unwrap_or_default(),
        ) {
            (Some(field), None, None, None, None, false) => GroupMode::Field { field },
            (None, Some(fields), None, None, None, false) => {
                crate::reference::validate_group_fields(&fields)?;
                GroupMode::Fields { fields }
            }
            (None, None, Some(paths), None, None, false) => {
                crate::reference::validate_group_field_paths(&paths)?;
                GroupMode::FieldPaths { paths }
            }
            (None, None, None, Some(pattern), None, false) => GroupMode::Pattern { pattern },
            (None, None, None, None, Some(mode), false) => mode,
            (None, None, None, None, None, true) => GroupMode::Exact,
            (None, None, None, None, None, false) => GroupMode::Normalized,
            (_, _, _, Some(_), _, _) => bail!(
                "Pattern groups matches in the raw record. Omit other grouping keys, or omit pattern to group by a field."
            ),
            _ => {
                bail!("Use one of field, fields, paths, pattern, interval, local_interval or exact")
            }
        };
        if let Some(within) = self.within {
            ensure!(
                self.text.is_none()
                    && self.source.is_none()
                    && self.from.is_none()
                    && self.to.is_none()
                    && self.local_from.is_none()
                    && self.local_to.is_none(),
                "Use within to inherit source, time and group conditions, then add where or classification filters if needed"
            );
            let mut search = within.selector(self.predicate)?;
            search.restrict_classification(self.classification)?;
            return Ok((search, mode));
        }
        let mut search = Search {
            text: self.text,
            predicate: self.predicate,
            source: self.source,
            from: self.from,
            to: self.to,
            local_from: self.local_from,
            local_to: self.local_to,
            ..Default::default()
        };
        search.restrict_classification(self.classification)?;
        Ok((search, mode))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcesArgs {
    offset: Option<usize>,
    #[serde(alias = "id")]
    source: Option<i64>,
    #[serde(default)]
    schema: bool,
    #[serde(default)]
    timeline: bool,
}

fn source_schema(
    conn: &Connection,
    source: i64,
    offset: usize,
    cancelled: &AtomicBool,
) -> Result<Value> {
    ensure!(source > 0, "source must be positive");
    let (path, format, options, batch, records): (String, String, String, i64, i64) = conn
        .query_row(
            "SELECT path, format, options, batch_id, records FROM sources WHERE id = ?",
            [source],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?
        .with_context(|| format!("Unknown source {source}"))?;
    let mut options: ImportOptions =
        serde_json::from_str(&options).context("Reading stored import options")?;
    options.format = Some(format.parse().context("Reading indexed source format")?);
    let mut sample = ingest::sample_field_schema(Path::new(&path), &options, cancelled)
        .with_context(|| format!("Sampling the live original for source {source}"))?;
    // Each page observes the live original; the indexed revision's hash is not verified.
    sample["source_id"] = json!(source);
    sample["sample_origin"] = json!("live_original");
    sample["indexed_revision_verified"] = json!(false);
    sample["indexed_revision_batch"] = json!(batch);
    sample["indexed_records"] = json!(records);
    shorten(&mut sample, "path", "path_truncated", 256);

    let contents = sample.as_object_mut().context("Invalid field schema")?;
    // CSV headers are already carried by their declared field entries.
    contents.remove("headers");
    let fields = std::mem::take(
        contents
            .get_mut("fields")
            .and_then(Value::as_array_mut)
            .context("Field schema has no fields array")?,
    );
    let total = fields.len();
    let mut page: Vec<_> = fields
        .into_iter()
        .skip(offset)
        .take(SOURCE_SCHEMA_PAGE_SIZE)
        .collect();
    for field in &mut page {
        if let Some(values) = field.get_mut("sample_values").and_then(Value::as_array_mut) {
            for value in values {
                preserve_model_integers(value, "value", "value_json");
            }
        }
    }
    let next = offset.min(total) + page.len();
    sample["fields"] = Value::Array(page);
    sample["next_offset"] = json!((next < total).then_some(next));
    Ok(sample)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeArgs {
    source: Option<i64>,
    finding_id: Option<i64>,
    todo_id: Option<i64>,
    query_id: Option<i64>,
    query_offset: Option<usize>,
    queries: Option<bool>,
    text: Option<String>,
    offset: Option<usize>,
    before: Option<i64>,
    todo_offset: Option<usize>,
    body_offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceReviewArgs {
    id: i64,
    objective: String,
    sha256: String,
    note: String,
}

#[allow(clippy::too_many_arguments)]
fn execute(
    conn: &Connection,
    state: &State,
    scope: &inventory::ReviewScope<'_>,
    tool: &str,
    args: &Value,
    cancelled: &AtomicBool,
    evidence: &mut EvidencePager,
) -> Result<Value> {
    evidence.expire();
    match tool {
        "overview" => {
            let input: OverviewArgs = tool_arguments(args.clone())?;
            let mut data = query::overview(conn)?;
            data["inventory"] = with_review_scope(
                scope.session,
                input.objective.as_deref(),
                |review| match review {
                    Some(review) => inventory::scoped_stats(conn, review),
                    None => inventory::stats(conn),
                },
            )?;
            data["case"] = state.case_state(
                None,
                CaseStateQuery {
                    limit: 3,
                    ..Default::default()
                },
            )?;
            data["recent_activity"] = activity(
                state,
                ActivityArgs {
                    before: None,
                    limit: Some(3),
                },
            )?;
            Ok(data)
        }
        "inventory" => {
            let input: InventoryArgs = tool_arguments(args.clone())?;
            with_review_scope(scope.session, input.objective.as_deref(), |review| {
                inventory::search(
                    conn,
                    20,
                    input.offset.unwrap_or_default(),
                    input.path.as_deref(),
                    review,
                )
            })
        }
        "sources" => {
            let input: SourcesArgs = tool_arguments(args.clone())?;
            let offset = input.offset.unwrap_or_default();
            if input.schema || input.timeline {
                let Some(source) = input.source else {
                    let mut page = query::sources(conn, 10, offset)?;
                    let sources = page["items"]
                        .as_array_mut()
                        .context("Missing source list")?;
                    for item in sources {
                        item["detail_args"] = json!({"source":item["id"],"schema":input.schema,"timeline":input.timeline});
                    }
                    page["select_source"] = json!(true);
                    return Ok(page);
                };
                ensure!(
                    input.schema || offset == 0,
                    "Omit offset for a timeline. When paging fields, use schema and its next_offset."
                );
                if !input.schema {
                    return query::source_clock_stats(conn, source);
                }
                let mut page = source_schema(conn, source, offset, cancelled)?;
                if input.timeline && offset == 0 {
                    page["timeline"] = query::source_clock_stats(conn, source)?;
                }
                return Ok(page);
            }
            match input.source {
                Some(source) => ingest::source_import_scope_details(conn, source, 20, offset),
                None => query::sources(conn, 20, offset),
            }
        }
        "inspect_source" => {
            let input: InspectArgs = tool_arguments(args.clone())?;
            with_review_scope(
                scope.session,
                input.objective.as_deref(),
                |review| match review {
                    Some(review) => inventory::inspect_scoped(conn, input.id, review),
                    None => inventory::inspect_small(conn, input.id),
                },
            )
        }
        "sample_source" => {
            let input: SampleArgs = tool_arguments(args.clone())?;
            let (path, stored) = inventory::file_entry(conn, input.id)?;
            let mut sample = ingest::sample_source(
                &path,
                &serde_json::from_str(&stored)?,
                input.offset.unwrap_or_default(),
                input.max_bytes.unwrap_or(1024),
                cancelled,
            )?;
            sample["inventory_id"] = json!(input.id);
            Ok(sample)
        }
        "preview_import" | "index_source" => {
            import_tool(conn, tool, args, scope.session, None, cancelled)
        }
        "source_no_finding" => {
            let input: SourceReviewArgs = tool_arguments(args.clone())?;
            let objective_sha256 = review_objective_sha256(&input.objective)?;
            let review = inventory::ReviewScope {
                session: scope.session,
                objective_sha256: &objective_sha256,
            };
            inventory::no_finding(conn, input.id, &review, &input.sha256, &input.note)
        }
        "case_state" => {
            let input: ScopeArgs = tool_arguments(args.clone())?;
            let fields = args
                .as_object()
                .context("Case state arguments must be an object")?;
            if let Some(id) = input.query_id {
                ensure!(
                    fields.keys().all(|field| matches!(
                        field.as_str(),
                        "query_id" | "query_offset" | "queries"
                    )),
                    "Reopen a saved query with query_id and optional query_offset only. Read Findings in a separate call."
                );
                return saved_query(conn, state, id, input.query_offset);
            }
            ensure!(
                input.query_offset.is_none(),
                "query_offset requires query_id"
            );
            if input.queries == Some(true) {
                ensure!(
                    fields.keys().all(|field| matches!(
                        field.as_str(),
                        "queries" | "before" | "limit" | "todo_offset"
                    )),
                    "List saved queries with queries, before and limit. Use todo_offset to include open tasks."
                );
                let limit = input.limit.unwrap_or(5);
                ensure!(
                    (1..=10).contains(&limit),
                    "Saved query page size must be 1–10"
                );
                let mut page = query_list_preview(state, limit, input.before)?;
                if let Some(offset) = input.todo_offset {
                    let (tasks, next_offset) = state.open_todos(limit, offset)?;
                    page["open_todos"] = json!(tasks);
                    page["open_todos_next_offset"] = json!(next_offset);
                }
                return Ok(page);
            }
            let evidence = finding_scope(conn, state, input.source)?;
            let recent_queries = fields.keys().all(|key| key == "limit");
            let mut result = state.case_state(
                evidence.as_deref(),
                CaseStateQuery {
                    finding_id: input.finding_id,
                    todo_id: input.todo_id,
                    text: input.text.as_deref(),
                    offset: input.offset.unwrap_or_default(),
                    before: input.before,
                    todo_offset: input.todo_offset.unwrap_or_default(),
                    body_offset: input.body_offset.unwrap_or_default(),
                    limit: input.limit.unwrap_or(CaseStateQuery::default().limit),
                },
            )?;
            if recent_queries {
                let queries = checkpoint_query_previews(state, &result)?;
                if !queries.is_empty() {
                    result["recent_queries"] = json!(queries);
                }
            }
            Ok(result)
        }
        "query" => {
            ensure!(
                args.get("term").is_none(),
                "Use text for a literal substring. Inside where, term is the child of a not rule."
            );
            ensure!(
                args.get("timeline")
                    .is_none_or(|value| value.is_null() || value.is_boolean()),
                "Use sort with id or timestamp for order. Put RFC3339 bounds in from or to."
            );
            let (replay, save) = save_selection(args, false)?;
            let mut query: QueryArgs = tool_arguments(replay.clone())?;
            let offset = query.offset.unwrap_or_default();
            let after_id = query.after_id;
            let sort = query.record_order()?;
            let limit = query.limit.unwrap_or(QUERY_PAGE_SIZE);
            ensure!(
                (1..=QUERY_MAX_PAGE_SIZE).contains(&limit),
                "Query limit must be 1–{QUERY_MAX_PAGE_SIZE}"
            );
            let details = query.details.unwrap_or_default();
            let selection = field_selection(query.fields.take(), query.decode_json.take())?;
            let mut search = query.selector()?;
            let _filter = coverage::prepare_filter(conn, state, &mut search)?;
            let mut result = with_inventory_coverage(
                conn,
                &search,
                query::records_page_projected(
                    conn,
                    &search,
                    limit,
                    offset,
                    sort,
                    after_id,
                    selection.as_ref(),
                )?,
            )?;
            if save {
                ensure!(
                    !cancelled.load(Ordering::Relaxed),
                    "Query capture cancelled"
                );
                let mut measurement = result.clone();
                let items = measurement["items"]
                    .as_array_mut()
                    .context("Query did not return a record page")?;
                for item in items.iter_mut() {
                    item.as_object_mut()
                        .context("Query row is not an object")?
                        .retain(|key, _| {
                            matches!(
                                key.as_str(),
                                "id" | "source_id" | "batch_id" | "timestamp" | "local_timestamp"
                            )
                        });
                }
                let count = i64::try_from(items.len())?;
                let revision = aggregate_revision(conn, state, search.classification.is_some())?;
                let captured_at = Utc::now();
                AggregatePersistence::from_save(state.save_query(
                    "query",
                    captured_at,
                    count,
                    measurement["complete"] == true,
                    &json!({"selector":replay,"revision":revision,"measurement":measurement}),
                ).map(|id| (id, captured_at)))?.describe(&mut result);
                result["measurement_basis"] = json!("page_rows");
                result["count_guidance"] = json!(
                    "This Q saves a page of record references. For a total including zero, use lia_count with the same filters and cite its Q."
                );
            }
            let first_page_empty = offset == 0
                && after_id.is_none()
                && result["complete"] == true
                && result["items"].as_array().is_some_and(Vec::is_empty);
            let mut result = model_query_page(result, details, selection.is_some());
            explain_fields(
                conn,
                &search,
                None,
                sort,
                first_page_empty,
                cancelled,
                &mut result,
            );
            Ok(result)
        }
        "count" => {
            let (replay, save) = save_selection(args, true)?;
            let (mut search, details, patterns) = CountArgs::read(&replay)?;
            let _filter = coverage::prepare_filter(conn, state, &mut search)?;
            let measured = match patterns {
                Some(patterns) => query::count_literal_patterns(conn, &search, &patterns)?,
                None => query::count_records(conn, &search)?,
            };
            let mut result = with_inventory_coverage(conn, &search, measured)?;
            if save {
                ensure!(
                    !cancelled.load(Ordering::Relaxed),
                    "Count capture cancelled"
                );
                let count = result["records"].as_i64().context("Missing record count")?;
                let revision = aggregate_revision(conn, state, search.classification.is_some())?;
                let selector = count_replay(replay)?;
                AggregatePersistence::from_save(state.save_aggregate(
                    "count",
                    Utc::now(),
                    count,
                    result["complete"] == true,
                    &json!({"selector":selector,"revision":revision,"measurement":result}),
                ))?
                .describe(&mut result);
            }
            if !details {
                compact_model_coverage(&mut result);
            }
            let exact_no_matches = result["records"] == 0 && result["complete"] == true;
            explain_fields(
                conn,
                &search,
                None,
                RecordOrder::Id,
                exact_no_matches,
                cancelled,
                &mut result,
            );
            Ok(result)
        }
        "read" => {
            let input: ReadArgs = tool_arguments(args.clone())?;
            let mut result = read_records(conn, input, evidence, cancelled)?;
            add_read_refs(&mut result);
            Ok(result)
        }
        "finding" => {
            let input: FindingArgs = tool_arguments(args.clone())?;
            validate_evidence(conn, &input.evidence)?;
            let id = state.record_model_finding(
                &input.kind,
                &input.title,
                &input.body,
                NodeCitations {
                    records: &input.evidence,
                    queries: &input.query_ids,
                },
                scope.session,
            )?;
            Ok(json!({"id": id, "review_status": "unreviewed"}))
        }
        "entity" => {
            let input: EntityArgs = tool_arguments(args.clone())?;
            validate_evidence(conn, &input.evidence)?;
            let id = state.record_model_entity(
                &input.kind,
                &input.title,
                &input.body,
                &input.evidence,
                scope.session,
            )?;
            Ok(json!({"id":id,"provenance":"model","review_status":"unreviewed"}))
        }
        "relate" => {
            let input: RelationArgs = tool_arguments(args.clone())?;
            validate_evidence(conn, &input.evidence)?;
            let id = state.record_model_relation(
                input.from_id,
                input.to_id,
                &input.kind,
                &input.basis,
                &input.note,
                &input.evidence,
                scope.session,
            )?;
            Ok(json!({"id":id,"provenance":"model"}))
        }
        "edit_node" => {
            let input: EditNodeArgs = tool_arguments(args.clone())?;
            ensure!(
                input.evidence.len() <= 20,
                "At most 20 evidence IDs may be added"
            );
            let category = match input.category {
                Some(category) => category,
                None => state.node_category(input.id)?,
            };
            state.edit_node(
                input.id,
                &category,
                NodeEdit {
                    kind: input.kind.as_deref(),
                    title: input.title.as_deref(),
                    body: input.body.as_deref(),
                    records: CitationEdit {
                        add: &input.evidence,
                        replace: input.replace_evidence.as_deref(),
                        remove: &input.remove_evidence,
                    },
                    queries: CitationEdit {
                        add: &input.query_ids,
                        replace: input.replace_query_ids.as_deref(),
                        remove: &input.remove_query_ids,
                    },
                },
                &pi_actor(scope),
                |records| query::validate_evidence(conn, records),
            )
        }
        "edit_relation" => {
            let input: EditRelationArgs = tool_arguments(args.clone())?;
            validate_evidence(conn, &input.evidence)?;
            state.edit_relation(
                input.id,
                input.note.as_deref(),
                &input.evidence,
                &pi_actor(scope),
            )
        }
        "graph" => {
            let input: GraphArgs = tool_arguments(args.clone())?;
            state.graph_page(
                &input.category,
                input.id,
                input.limit.unwrap_or(5),
                input.before,
            )
        }
        "todo" => {
            let input: TodoArgs = tool_arguments(args.clone())?;
            match input {
                TodoArgs::Add {
                    title,
                    description,
                    finding_id,
                } => {
                    let id =
                        state.record_model_todo(&title, &description, finding_id, scope.session)?;
                    Ok(json!({"id":id,"provenance":"model"}))
                }
                TodoArgs::Set { id, status, reason } => {
                    state.set_todo_status(id, &status, reason.as_deref())?;
                    Ok(json!({"id":id, "status":status}))
                }
                TodoArgs::Edit {
                    id,
                    title,
                    description,
                    finding_id,
                } => {
                    if let Some(finding) = finding_id {
                        let task = state.todo_page(Some(id), None, 1, None)?;
                        ensure!(
                            task["items"][0]["finding_id"].as_i64() == Some(finding),
                            "The supplied finding_id must match the task's current link. Omit it to edit the title or description only."
                        );
                    }
                    state.edit_todo(
                        id,
                        title.as_deref(),
                        description.as_deref(),
                        &pi_actor(scope),
                    )
                }
            }
        }
        "classify" => classify(conn, state, scope, tool_arguments(args.clone())?, cancelled),
        "coverage" => {
            let input: DetailsArgs = tool_arguments(args.clone())?;
            let mut result = crate::coverage::summary(conn, state)?;
            if !input.details.unwrap_or_default() {
                compact_model_coverage(&mut result);
            }
            Ok(result)
        }
        "materialize" | "unmaterialize" => cache_window(
            conn,
            tool_arguments(args.clone())?,
            tool == "unmaterialize",
            cancelled,
        ),
        "activity" => activity(state, tool_arguments(args.clone())?),
        _ => bail!("tool is unavailable"),
    }
}

fn review_objective_sha256(objective: &str) -> Result<String> {
    let objective = objective.trim();
    ensure!(!objective.is_empty(), "Objective cannot be blank");
    Ok(inventory::objective_sha256(objective))
}

fn with_review_scope<T>(
    session: &str,
    objective: Option<&str>,
    run: impl FnOnce(Option<&inventory::ReviewScope<'_>>) -> Result<T>,
) -> Result<T> {
    let digest = objective.map(review_objective_sha256).transpose()?;
    let review = digest
        .as_deref()
        .map(|objective_sha256| inventory::ReviewScope {
            session,
            objective_sha256,
        });
    run(review.as_ref())
}

fn field_selection(
    fields: Option<Vec<String>>,
    decode_json: Option<Vec<String>>,
) -> Result<Option<projection::Selection>> {
    match (fields, decode_json) {
        (Some(fields), Some(paths)) => {
            ensure!(
                !paths.is_empty(),
                "Select at least one decode_json pointer."
            );
            Ok(Some(projection::Selection::with_decode_json(
                fields, paths,
            )?))
        }
        (Some(fields), None) => Ok(Some(projection::Selection::new(fields)?)),
        (None, Some(_)) => bail!(
            "decode_json requires fields. Select the decoded values with JSON Pointers in fields."
        ),
        (None, None) => Ok(None),
    }
}

fn read_records(
    conn: &Connection,
    input: ReadArgs,
    evidence: &mut EvidencePager,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let list = input.ids.is_some();
    let ids = match (input.id, input.ids) {
        (Some(id), None) => vec![id],
        (None, Some(ids)) => ids,
        _ => bail!("Supply either id for one record or ids for a list."),
    };
    ensure!(
        (1..=ingest::MAX_EVIDENCE_IDS).contains(&ids.len()),
        "Use 1–{} evidence IDs or refs.",
        ingest::MAX_EVIDENCE_IDS
    );
    let mut ids = ids
        .into_iter()
        .map(EvidenceIdentifier::id)
        .collect::<Result<Vec<_>>>()?;
    let offset = input.offset.unwrap_or_default();
    let selection = field_selection(input.fields, input.decode_json)?;
    let context = input.context.filter(|&radius| radius != 0);
    if selection.is_some() || ids.len() > 1 {
        ensure!(
            offset == 0 && input.snapshot.is_none(),
            "Omit offset and snapshot for fields or multiple IDs. Use one ID without fields for text continuation. Copy each item's next_args separately."
        );
        // Read overlapping windows in a single verified batch, preserving each center's order.
        let centers = ids.len();
        let mut windows = Vec::new();
        if let Some(radius) = context {
            let mut returned = centers;
            for index in 0..centers {
                let mut window = Vec::new();
                for neighbor in evidence_neighbors(conn, ids[index], radius)? {
                    let position = ids
                        .iter()
                        .position(|&id| id == neighbor)
                        .unwrap_or_else(|| {
                            ids.push(neighbor);
                            ids.len() - 1
                        });
                    window.push(position);
                }
                returned += window.len();
                ensure!(
                    ids.len() <= ingest::MAX_EVIDENCE_IDS
                        && returned <= 2 * ingest::MAX_EVIDENCE_IDS,
                    "Context exceeds the read budget. Omit context or reduce context. With context {radius}, split ids into batches of at most {}.",
                    ingest::MAX_EVIDENCE_IDS / (1 + 2 * radius as usize)
                );
                windows.push(window);
            }
        }
        let mut items = if let Some(selection) = selection {
            let mut items = projection::read(conn, &ids, &selection, cancelled)?;
            for item in &mut items {
                preserve_model_integers(item, "parsed_fields", "parsed_fields_json");
            }
            items
        } else {
            let records = ingest::read_evidence_many(conn, &ids, cancelled)?;
            // Avoid a separate continuation for every row in a small batch.
            // Bound the serialized payload, including escaped characters.
            const BATCH_TEXT_BYTES: usize = 6 * 1024;
            let complete = windows.is_empty()
                && records.iter().map(|r| r.raw_message.len()).sum::<usize>() <= BATCH_TEXT_BYTES
                && serde_json::to_vec(&records.iter().map(|r| &r.raw_message).collect::<Vec<_>>())?
                    .len()
                    <= BATCH_TEXT_BYTES;
            let primary_limit = if complete { BATCH_TEXT_BYTES } else { 256 };
            records
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    evidence_page(item, 0, if i < centers { primary_limit } else { 192 })
                })
                .collect::<Result<Vec<_>>>()?
        };
        if !windows.is_empty() {
            // Clone flat previews before attaching windows. Adjacent centers can
            // be each other's neighbors and must never nest their own context.
            let mut primary: Vec<_> = items[..centers].to_vec();
            for (item, window) in primary.iter_mut().zip(windows) {
                let neighbors = window.into_iter().map(|i| items[i].clone()).collect();
                set_evidence_neighbors(item, neighbors);
            }
            items = primary;
        }
        return if list {
            Ok(json!({"items":items}))
        } else {
            Ok(items.remove(0))
        };
    }
    let id = ids[0];
    let page = if let Some(radius) = context {
        ensure!(
            offset == 0 && input.snapshot.is_none(),
            "Request nearby records without a continuation. To continue a long record, omit context and pass its next_offset and snapshot."
        );
        let neighbors = evidence_neighbors(conn, id, radius)?;
        let (primary, adjacent) =
            ingest::read_evidence_with_neighbors(conn, id, &neighbors, cancelled)?;
        let mut page = evidence_page(&primary, 0, 1024)?;
        set_evidence_neighbors(
            &mut page,
            adjacent
                .iter()
                .map(|item| evidence_page(item, 0, 192))
                .collect::<Result<Vec<_>>>()?,
        );
        page
    } else {
        evidence.page(conn, id, offset, 1024, input.snapshot.as_deref(), cancelled)?
    };
    if list {
        Ok(json!({"items":[page]}))
    } else {
        Ok(page)
    }
}

fn set_evidence_neighbors(page: &mut Value, neighbors: Vec<Value>) {
    page["neighbors"] = json!(neighbors);
    page["neighbor_scope"] = json!({"records":"indexed_only","order":"source_byte_offset"});
}

fn evidence_neighbors(conn: &Connection, id: i64, radius: i64) -> Result<Vec<i64>> {
    ensure!(
        (1..=4).contains(&radius),
        "Evidence context must be 1–4 records per side."
    );
    query::neighbor_ids(conn, id, radius)
}

#[derive(Debug)]
pub(crate) struct ClassificationDiagnosticFailure {
    cause: anyhow::Error,
    pub(crate) fields: Value,
}

impl std::fmt::Display for ClassificationDiagnosticFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:#}", self.cause)
    }
}

impl std::error::Error for ClassificationDiagnosticFailure {}

fn classify(
    conn: &Connection,
    state: &State,
    context: &inventory::ReviewScope<'_>,
    args: ClassificationArgs,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let actor = pi_actor(context);
    let (selector, all, decision) = match args {
        ClassificationArgs::Preview { selector, all } => (selector, all, None),
        ClassificationArgs::Set {
            status,
            reason,
            evidence,
            selector,
            all,
            review,
        } => (selector, all, Some((status, reason, evidence, review))),
        ClassificationArgs::Revise {
            id,
            status,
            reason,
            evidence,
        } => {
            validate_evidence(conn, &evidence)?;
            return Ok(
                json!({"id":state.revise_classification(id, &status, &reason, &evidence, &actor)?}),
            );
        }
        ClassificationArgs::Undo { id } => {
            state.undo_classification(id, &actor)?;
            return Ok(json!({"id":id, "revoked":true}));
        }
    };
    let mut search = selector.unwrap_or_default().unpaged_selector()?;
    ensure!(
        all || !search.is_empty(),
        "Supply a selector with the reviewed filters. Use the same selector for preview and set. Use all only for the entire indexed case."
    );
    let _filter = coverage::prepare_filter(conn, state, &mut search)?;
    let selection = match query::classification_scope(conn, &search, all) {
        Ok(selection) => selection,
        Err(error) => {
            if decision.is_some() {
                return Err(error);
            }
            let empty = error.downcast_ref::<query::EmptyClassificationScope>();
            let exact_zero = empty.is_some_and(|empty| empty.0["complete"] == true);
            let mut preview = json!({});
            explain_fields(
                conn,
                &search,
                None,
                RecordOrder::Id,
                exact_zero,
                cancelled,
                &mut preview,
            );
            if let Some(fields) = preview.get_mut("field_diagnostics") {
                if let Some(empty) = empty {
                    preview["review"] = Value::Null;
                    preview["records"] = json!(0);
                    preview["complete"] = empty.0["complete"].clone();
                    preview["omitted"] = empty.0["omitted"].clone();
                    preview["representatives"] = json!([]);
                    return Ok(preview);
                }
                return Err(ClassificationDiagnosticFailure {
                    cause: error,
                    fields: fields.take(),
                }
                .into());
            }
            return Err(error);
        }
    };
    let mut scope = search.audit_scope()?;
    let representative_ids = classification_representatives(&selection);
    let review_token = || -> Result<String> {
        let reviewed = serde_json::to_vec(&(
            context.session,
            &scope,
            selection.max_batch_id,
            &selection.members,
        ))?;
        Ok(format!("{:x}", Sha256::digest(reviewed)))
    };

    if let Some((status, reason, evidence, review)) = decision {
        let reviewed_members = representative_ids.iter().all(|id| evidence.contains(id));
        if selection.records > 3 || !reviewed_members || review.is_some() {
            ensure!(
                review.as_deref() == Some(&review_token()?),
                "Preview this classification scope first. Confirm its count and representative records, then use the returned review token with the same selector."
            );
            ensure!(
                reviewed_members,
                "Cite all preview representative IDs {representative_ids:?} in evidence after checking them. Narrow and preview again if they do not support the same decision."
            );
        }
        validate_evidence(conn, &evidence)?;
        scope["selection_coverage"] = selection.coverage.clone();
        scope["representative_ids"] = json!(representative_ids);
        let id = state.record_classification(
            &scope,
            selection.max_batch_id,
            selection.records,
            &status,
            &reason,
            &evidence,
            &actor,
            &selection.members,
        )?;
        let mut result = json!({
            "id":id, "max_batch_id":selection.max_batch_id, "records":selection.records,
            "selection_coverage":selection.coverage,
        });
        explain_fields(
            conn,
            &search,
            None,
            RecordOrder::Id,
            false,
            cancelled,
            &mut result,
        );
        return Ok(result);
    }

    let representatives = ingest::read_evidence_many(conn, &representative_ids, cancelled)?
        .into_iter()
        .map(|record| {
            let page = evidence_page(&record, 0, 192)?;
            Ok(json!({
                "id":record.record_id, "source_id":record.source_id, "line":record.start_line,
                "original_status":record.original_status, "excerpt_truncated":page["truncated"],
                "excerpt":record.payload_available.then(|| page["raw_message"].clone()),
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut preview = json!({
        "review":review_token()?, "records":selection.records,
        "complete":selection.coverage["complete"], "omitted":selection.coverage["omitted"],
        "representatives":representatives, "required_evidence_ids":representative_ids,
    });
    explain_fields(
        conn,
        &search,
        None,
        RecordOrder::Id,
        false,
        cancelled,
        &mut preview,
    );
    Ok(preview)
}

fn classification_representatives(selection: &query::ClassificationSelection) -> Vec<i64> {
    let ranks = [0, selection.records / 2, selection.records - 1];
    let mut ids = Vec::new();
    let mut start = 0;
    for &(first, last) in &selection.members {
        let end = start + (last - first + 1);
        for rank in ranks {
            if (start..end).contains(&rank) {
                ids.push(first + rank - start);
            }
        }
        start = end;
    }
    ids.dedup();
    ids
}

fn pi_actor(context: &inventory::ReviewScope<'_>) -> String {
    if context.session.len() > 125 {
        format!("pi:sha256:{}", inventory::objective_sha256(context.session))
    } else {
        format!("pi:{}", context.session)
    }
}

fn cache_window(
    conn: &Connection,
    args: CacheWindowArgs,
    evict: bool,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let (from, to) = args.window()?;
    if evict {
        ensure!(
            args.max_bytes.is_none() && args.max_total_bytes.is_none(),
            "Cache byte budgets apply to materialize"
        );
        return materialize::unmaterialize(
            &mut conn.try_clone()?,
            args.source_id,
            from,
            to,
            cancelled,
        );
    }
    let max_bytes = args.max_bytes.unwrap_or(materialize::DEFAULT_MAX_BYTES);
    let max_total_bytes = args
        .max_total_bytes
        .unwrap_or(materialize::DEFAULT_MAX_TOTAL_BYTES);
    ensure!(
        max_bytes <= materialize::DEFAULT_MAX_BYTES
            && max_total_bytes <= materialize::DEFAULT_MAX_TOTAL_BYTES,
        "Pi cache ceilings are {} bytes per operation and {} bytes for the case",
        materialize::DEFAULT_MAX_BYTES,
        materialize::DEFAULT_MAX_TOTAL_BYTES
    );
    materialize::materialize(
        &mut conn.try_clone()?,
        args.source_id,
        from,
        to,
        max_bytes,
        max_total_bytes,
        cancelled,
    )
}

fn export_positions(conn: &Connection, ids: &[i64]) -> Result<BTreeMap<i64, (Value, bool)>> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let parameters = vec!["?"; ids.len()].join(", ");
    let mut query = conn.prepare(&format!(
        "SELECT r.id, r.byte_offset, r.byte_length, s.compressed, r.truncated, r.raw_message IS NOT NULL,
                coalesce(revision.sha256, s.sha256), coalesce(revision.byte_size, s.byte_size)
         FROM records r JOIN sources s ON s.id=r.source_id
         LEFT JOIN source_revisions revision ON revision.source_id=r.source_id AND revision.batch_id=r.batch_id
         WHERE r.id IN ({parameters})"
    ))?;
    Ok(query.query_map(duckdb::params_from_iter(ids.iter().copied()), |row| {
        let id = row.get::<_, i64>(0)?;
        let position = json!({
            "byte_offset":row.get::<_, i64>(1)?, "byte_length":row.get::<_, i64>(2)?,
            "offset_space":if row.get::<_, bool>(3)? {"decompressed"} else {"original"},
            "original_record_truncated":row.get::<_, bool>(4)?, "indexed_sha256":row.get::<_, String>(6)?,
            "indexed_byte_size":row.get::<_, i64>(7)?,
        });
        Ok((id, (position, row.get::<_, bool>(5)?)))
    })?.collect::<duckdb::Result<_>>()?)
}

fn validate_evidence(conn: &Connection, evidence: &[i64]) -> Result<()> {
    ensure!(
        evidence.len() <= 20,
        "At most 20 evidence IDs may be provided"
    );
    query::validate_evidence(conn, evidence)
}

fn activity(state: &State, input: ActivityArgs) -> Result<Value> {
    let limit = input.limit.unwrap_or(5);
    ensure!(
        (1..=10).contains(&limit),
        "Operation history limit must be 1–10"
    );
    let mut page = state.activity_page(limit, input.before)?;
    if let Some(items) = page["items"].as_array_mut() {
        for item in items {
            shorten(item, "error", "error_truncated", 256);
            let size = serde_json::to_vec(&item["arguments"])?.len();
            if size > 512 {
                item["arguments"] = json!({"omitted":true,"bytes":size});
            }
        }
    }
    Ok(page)
}

fn shorten(value: &mut Value, field: &str, flag: &str, max_chars: usize) {
    if let Some(text) = value[field].as_str()
        && let Some((end, _)) = text.char_indices().nth(max_chars)
    {
        value[field] = json!(&text[..end]);
        value[flag] = json!(true);
    }
}

// Call after the response field's existing size check. Pi reads JSON numbers as JavaScript Numbers.
fn preserve_model_integers(item: &mut Value, field: &str, exact_field: &str) {
    if let Some(fields) = item.get(field)
        && query::has_unsafe_json_integer(fields)
    {
        item[exact_field] = Value::String(fields.to_string());
        item[field] = Value::Null;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete_report_review(context: &mut Context<'_>, path: &str) -> Result<Value> {
        let page = context.execute("case_state", &json!({"report_review":{"path":path}}))?;
        ensure!(
            page["publishable"] == true,
            "Fixture review did not complete: {page}"
        );
        Ok(page)
    }
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::{Seek, SeekFrom, Write},
    };

    #[test]
    fn field_diagnostics_follow_count_query_group_and_classification_condition_semantics()
    -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let input = root.join("typed.csv");
        fs::write(
            &input,
            "status,message\n200,fixture match\n404,other sample\n",
        )?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancelled = AtomicBool::new(false);
        inventory::refresh(
            &conn,
            std::slice::from_ref(&input),
            &ImportOptions::default(),
            &cancelled,
        )?;
        let state = State::open(&root.join("case.sqlite"))?;
        let files = CaseFiles::new(root, None)?;
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        assert_eq!(
            context.execute("index_source", &json!({"id":1}))?["records"],
            2
        );
        let source = 1;
        let wrong_type = json!({"op":"field","field":"status","value":200});
        let missing = json!({"op":"field","field":"Status","value":"200"});
        let same_type = json!({"op":"field","field":"status","value":"201"});
        for (condition, expected) in [
            (&wrong_type, "type_mismatch"),
            (&missing, "field_missing"),
            (&same_type, "no_matching_value"),
        ] {
            let count = context.execute(
                "count",
                &json!({"source":source,"where":condition,"save":false}),
            )?;
            assert_eq!(count["records"], 0, "{count}");
            assert_eq!(
                count["field_diagnostics"]["items"][0]["status"], expected,
                "{count}"
            );
            let rows = context.execute("query", &json!({"source":source,"where":condition}))?;
            assert_eq!(rows["items"], json!([]));
            assert_eq!(
                rows["field_diagnostics"]["items"][0]["status"], expected,
                "{rows}"
            );
        }
        let selector = json!({"source":source,"where":wrong_type});
        let classify =
            context.execute("classify", &json!({"action":"preview","selector":selector}))?;
        assert_eq!(classify["records"], 0, "{classify}");
        assert!(classify["review"].is_null());
        assert_eq!(
            classify["field_diagnostics"]["items"][0]["status"], "type_mismatch",
            "{classify}"
        );
        assert!(context.execute("classify", &json!({"action":"set","selector":selector,"status":"suspicious","reason":"Fixture","evidence":[]})).is_err());
        let group = context.execute(
            "group",
            &json!({"source":source,"field":"Status","save":false}),
        )?;
        assert_eq!(group["matching_records"], 2);
        assert_eq!(group["total_groups"], 0);
        assert_eq!(
            group["field_diagnostics"]["items"][0]["status"], "field_missing",
            "{group}"
        );
        let text = json!({"op":"text","text":"fixture match"});
        let count = context.execute(
            "count",
            &json!({"source":source,"where":{"op":"or","terms":[wrong_type,text]},"save":false}),
        )?;
        assert_eq!(count["records"], 1);
        assert_eq!(
            count["field_diagnostics"]["items"][0]["status"],
            "type_mismatch"
        );
        let count = context.execute(
            "count",
            &json!({"source":source,"where":{"op":"not","term":wrong_type},"save":false}),
        )?;
        assert_eq!(count["records"], 2);
        Ok(())
    }

    #[test]
    fn preview_and_index_agree_on_fractional_timestamp_conflicts() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let input = root.join("clock.csv");
        fs::write(
            &input,
            concat!(
                "clock,message\n",
                "2026-06-02T10:22:13.51+09:00,first sample\n",
                "2026-06-02T10:22:14.509504+09:00,second sample\n"
            ),
        )?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancelled = AtomicBool::new(false);
        inventory::refresh(
            &conn,
            std::slice::from_ref(&input),
            &ImportOptions::default(),
            &cancelled,
        )?;
        let state = State::open(&root.join("case.sqlite"))?;
        let files = CaseFiles::new(root, None)?;
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        let request = |format| {
            json!({"id":1,"options":{"parser":{
                "type":"native","timestamp_field":"clock","timestamp_format":format,
            }}})
        };
        let unsafe_options = request("%Y-%m-%dT%H:%M:%S.%f%:z");
        let preview = context.execute("preview_import", &unsafe_options)?;
        assert_eq!(
            preview["timestamp_validation"]["blocking"], true,
            "{preview}"
        );
        let error = context
            .execute("index_source", &unsafe_options)
            .unwrap_err();
        assert!(format!("{error:#}").contains("Timestamp format conflict"));
        assert_eq!(query::overview(&conn)?["records"], 0);
        let fixed = request("%Y-%m-%dT%H:%M:%S%.f%:z");
        let preview = context.execute("preview_import", &fixed)?;
        assert_eq!(
            preview["timestamp_validation"]["blocking"], false,
            "{preview}"
        );
        assert_eq!(context.execute("index_source", &fixed)?["records"], 2);
        let before = context.execute("query", &json!({"id":1}))?;
        let time = before["items"][0]["timestamp"]
            .as_str()
            .context("Expected indexed timestamp")?;
        assert_eq!(
            DateTime::parse_from_rfc3339(time)?.timestamp_subsec_nanos(),
            510_000_000
        );
        // Replacing an existing index with a conflicting formatter cannot retire its evidence.
        let mut replacement = unsafe_options;
        replacement["replace_scope"] = json!(true);
        assert!(context.execute("index_source", &replacement).is_err());
        assert_eq!(
            context.execute("query", &json!({"id":1}))?["items"][0]["timestamp"],
            time
        );
        Ok(())
    }

    #[test]
    fn source_schema_pages_bounded_current_samples_with_exact_integer_examples() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let original = fixture.path().join("events.jsonl");
        fs::write(
            &original,
            concat!(
                "{\"a\":true,\"b\":2,\"c\":\"event\",\"d\":null,\"ts\":\"2026-07-01T12:00:00Z\",",
                "\"event\":{\"a/b\":9007199254740993,\"~key\":null}}\n",
                "{\"event\":{},\"ts\":\"unknown\"}\n",
                "broken\n",
            ),
        )?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        let cancelled = AtomicBool::new(false);
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&original),
            &ImportOptions::default(),
            &cancelled,
        )?;
        let args: SourcesArgs = serde_json::from_value(json!({"id":1,"schema":true}))?;
        assert_eq!(args.source, Some(1));
        assert!(args.schema);
        let first = source_schema(&conn, 1, 0, &cancelled)?;
        assert_eq!(first["scope_basis"], "parser_sample");
        assert_eq!(first["sample_origin"], "live_original");
        assert_eq!(first["indexed_revision_verified"], false);
        assert_eq!(first["sampled_parsed_records"], 2);
        assert_eq!(first["sampled_unknown_timestamps"], 2);
        assert_eq!(first["sampled_parse_failures"], 1);
        assert_eq!(first["next_offset"], SOURCE_SCHEMA_PAGE_SIZE);
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut evidence = EvidencePager::default();
        let both = execute(
            &conn,
            &state,
            &scope,
            "sources",
            &json!({"source":1,"schema":true,"timeline":true}),
            &cancelled,
            &mut evidence,
        )?;
        assert_eq!(both["fields"], first["fields"]);
        assert_eq!(both["timeline"], query::source_clock_stats(&conn, 1)?);
        let choices = execute(
            &conn,
            &state,
            &scope,
            "sources",
            &json!({"schema":true,"timeline":true}),
            &cancelled,
            &mut evidence,
        )?;
        assert_eq!(choices["select_source"], true);
        assert_eq!(
            execute(
                &conn,
                &state,
                &scope,
                "sources",
                &choices["items"][0]["detail_args"],
                &cancelled,
                &mut evidence
            )?,
            both
        );
        let following = execute(
            &conn,
            &state,
            &scope,
            "sources",
            &json!({"source":1,"schema":true,"timeline":true,"offset":SOURCE_SCHEMA_PAGE_SIZE}),
            &cancelled,
            &mut evidence,
        )?;
        assert!(following.get("timeline").is_none());
        let second = source_schema(&conn, 1, SOURCE_SCHEMA_PAGE_SIZE, &cancelled)?;
        assert_eq!(second["next_offset"], Value::Null);
        assert_eq!(following, second);
        let fields: Vec<_> = [first, second]
            .into_iter()
            .flat_map(|page| page["fields"].as_array().cloned().unwrap_or_default())
            .collect();
        let nested = fields
            .iter()
            .find(|field| field["path"] == "/event/a~1b")
            .context("Nested field sample missing")?;
        assert_eq!(nested["types"], json!(["integer"]));
        assert_eq!(nested["sampled_present"], 1);
        assert_eq!(nested["sampled_missing"], 1);
        assert_eq!(nested["sample_values"][0]["value"], Value::Null);
        assert_eq!(nested["sample_values"][0]["value_json"], "9007199254740993");
        let nullable = fields
            .iter()
            .find(|field| field["path"] == "/event/~0key")
            .context("Nullable field sample missing")?;
        assert_eq!(nullable["types"], json!(["null"]));
        assert_eq!(nullable["sampled_present"], 1);

        fs::write(&original, "{\"replacement\":true}\n")?;
        let updated = source_schema(&conn, 1, 0, &cancelled)?;
        assert_eq!(updated["fields"][0]["path"], "/replacement");
        assert_eq!(updated["indexed_revision_verified"], false);
        fs::remove_file(&original)?;
        let unavailable = source_schema(&conn, 1, 0, &cancelled).unwrap_err();
        assert!(format!("{unavailable:#}").contains("Original is missing"));
        Ok(())
    }

    #[test]
    fn broad_classification_binds_review_to_exact_members_and_requires_sample_evidence()
    -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("events.log");
        let original = "match marker\nother\n".repeat(5);
        fs::write(&source, &original)?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancelled = AtomicBool::new(false);
        let options = ImportOptions::default();
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&source),
            &options,
            &cancelled,
        )?;
        let state = State::open(&fixture.path().join("investigation.sqlite"))?;
        let files = CaseFiles::new(fixture.path(), None)?;
        let mut pager = EvidencePager::default();
        let mut groups = GroupPager::default();
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut pager,
            groups: &mut groups,
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        let selector = json!({"source":1,"text":"marker"});
        let mut set = json!({
            "action":"set","status":"undetermined","selector":selector,
            "reason":"Representative fixture records need follow-up", "evidence":[1,5,9],
        });
        assert!(
            context
                .execute("classify", &set)
                .unwrap_err()
                .to_string()
                .contains("Preview")
        );
        let preview_args = json!({"action":"preview","selector":selector});
        let preview = context.execute("classify", &preview_args)?;
        assert_eq!(preview["records"], 5);
        assert_eq!(preview["required_evidence_ids"], json!([1, 5, 9]));
        let representatives = preview["representatives"].as_array().unwrap();
        assert_eq!(
            representatives
                .iter()
                .map(|item| item["id"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            [1, 5, 9]
        );
        assert_eq!(representatives[1]["excerpt"], "match marker");
        set["review"] = preview["review"].clone();
        set["evidence"] = json!([1, 9]);
        assert!(
            context
                .execute("classify", &set)
                .unwrap_err()
                .to_string()
                .contains("representative IDs [1, 5, 9]")
        );
        set["evidence"] = json!([1, 5, 9]);
        set["selector"]["text"] = json!("match marker");
        assert!(
            context
                .execute("classify", &set)
                .unwrap_err()
                .to_string()
                .contains("Preview")
        );
        assert!(state.classifications()?.is_empty());
        set["selector"] = selector;
        assert_eq!(context.execute("classify", &set)?["records"], 5);
        assert_eq!(state.classifications()?.len(), 1);
        fs::write(&source, format!("{original}match marker\n"))?;
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&source),
            &options,
            &cancelled,
        )?;
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut pager,
            groups: &mut groups,
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        assert!(
            context
                .execute("classify", &set)
                .unwrap_err()
                .to_string()
                .contains("Preview")
        );
        assert_eq!(context.execute("classify", &preview_args)?["records"], 6);
        assert_eq!(state.classifications()?.len(), 1);
        Ok(())
    }

    #[test]
    fn saved_query_evidence_is_idempotent_paged_and_stable_after_import() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("case");
        fs::create_dir(&root)?;
        let source = fixture.path().join("events.jsonl");
        let label = "가".repeat(61);
        let contents = (0..45)
            .map(|code| {
                let event = json!({"event":{"code":code},"message":"RAW_LOG_SENTINEL",
                    "a":format!("{label}{code}"),"b":label,"c":label,"d":label});
                format!("{event}\n")
            })
            .collect::<String>();
        fs::write(&source, &contents)?;
        let path = root.join("investigation.sqlite");
        let state = State::open(&path)?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        ingest::import(
            &mut conn,
            std::slice::from_ref(&source),
            &ImportOptions::default(),
        )?;
        let cancelled = AtomicBool::new(false);
        let files = CaseFiles::new(&root, None)?;
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let group = json!({"source":1,"paths":["/event/code"]});
        let catalog = tools();
        for name in ["count", "group", "query"] {
            let tool = catalog.iter().find(|tool| tool.name == name).unwrap();
            assert_eq!(tool.mutates(&json!({})), name != "query");
            assert!(tool.mutates(&json!({"save":true})));
            assert!(!tool.mutates(&json!({"save":false})));
        }
        let group_tool = catalog.iter().find(|tool| tool.name == "group").unwrap();
        assert!(!group_tool.mutates(&json!({"snapshot":"token","offset":10})));
        {
            let mut evidence = EvidencePager::default();
            let mut groups = GroupPager::default();
            let mut context = Context {
                conn: &conn,
                state: &state,
                scope: &scope,
                cancelled: &cancelled,
                evidence: &mut evidence,
                groups: &mut groups,
                reviews: &mut Reviews::default(),
                files: &files,
                case_id: "case",
            };
            let saved = state.run_operation(
                "fixture-group-save",
                "group",
                &group,
                crate::state::OperationKind::Sqlite,
                || context.execute("group", &group),
            )?;
            let repeated = state.run_operation(
                "fixture-group-save",
                "group",
                &group,
                crate::state::OperationKind::Sqlite,
                || panic!("The saved aggregate must not rerun"),
            )?;
            let receipt = saved
                .result
                .as_ref()
                .with_context(|| format!("Saved group receipt failed: {:?}", saved.error))?;
            assert_eq!(receipt["query_id"], 1);
            assert_eq!(repeated.result, saved.result);
            assert_eq!(
                state.activity_page(5, None)?["items"][0]["result"]["query_id"],
                1
            );
            let continuation = context.execute(
                "group",
                &json!({"snapshot":receipt["snapshot"],"offset":receipt["next_offset"]}),
            )?;
            assert_eq!(continuation["query_id"], receipt["query_id"]);
            assert_eq!(
                continuation["saved_captured_at"],
                receipt["saved_captured_at"]
            );
            assert_eq!(continuation["items"][0]["representative_id"], 11);
            assert_eq!(context.execute("group", &group)?["query_id"], 1);
            assert!(
                context.execute(
                    "group",
                    &json!({"source":1,"paths":["/event/code"],"save":false})
                )?["query_id"]
                    .is_null()
            );
            let count = json!({"source":1,"patterns":["CODE","absent-fixture"]});
            assert_eq!(context.execute("count", &count)?["query_id"], 2);
            let repeat_count = json!({"selector":{"source":1},"patterns":count["patterns"],"details":true,"save":true});
            assert_eq!(context.execute("count", &repeat_count)?["query_id"], 2);
            assert!(
                context.execute("count", &json!({"source":1,"save":false}))?["query_id"].is_null()
            );
            assert!(
                context.execute("query", &json!({"source":1,"limit":2}))?["query_id"].is_null()
            );
            assert_eq!(
                context.execute("query", &json!({"source":1,"save":true,"limit":2}))?["query_id"],
                3
            );
            let status = context.execute("case_state", &json!({"query_id":1}))?;
            let saved_args = &status["saved_query"]["measurement"]["next_args"];
            assert_eq!(&receipt["saved_page"]["args"], saved_args);
            assert_eq!(saved_args, &json!({"query_id":1,"query_offset":10}));
            let saved_next = context.execute("case_state", saved_args)?;
            assert_eq!(
                saved_next["saved_query"]["measurement"]["items"][0]["representative_id"],
                11
            );
            assert_eq!(
                status["saved_query"]["freshness"]["indexed_state"],
                "unchanged"
            );
            assert_eq!(
                context.execute("case_state", &json!({"limit":4}))?["recent_queries"][0]["id"],
                3
            );
            let list = context.execute("case_state", &json!({"queries":true,"limit":2}))?;
            assert_eq!(list["next_before"], 2);
            assert_eq!(
                context.execute("case_state", &json!({"queries":true,"before":2}))?["items"][0]["id"],
                1
            );
            assert!(
                context
                    .execute("case_state", &json!({"query_id":2,"query_offset":2}))
                    .is_err()
            );

            let large_capture = context.execute(
                "group",
                &json!({"source":1,"fields":["a","b","c","d"],"save":true}),
            )?;
            let group_id = large_capture["query_id"]
                .as_i64()
                .context("Missing group capture ID")?;
            let capture = state.saved_query(group_id)?;
            let mut direct_queries = vec![1, 3, group_id];
            for _ in 0..7 {
                direct_queries.push(state.save_query(
                    "group",
                    Utc::now(),
                    40,
                    true,
                    &capture["payload"],
                )?);
            }
            let linked = context.execute(
                "finding",
                &json!({"kind":"fact","title":"Synthetic count",
                "body":"A count was captured.","query_ids":[2]}),
            )?;
            let q_refs = direct_queries
                .iter()
                .map(|id| format!("[Q{id}]"))
                .collect::<Vec<_>>()
                .join(", ");
            let body = format!(
                "# Capture proof\n\nCaptured groups and query {q_refs}. Finding [F{}].",
                linked["id"]
            );
            fs::remove_file(&source)?;
            context.execute("work_write", &json!({"path":"capture.md","content":body}))?;
            let review = complete_report_review(&mut context, "capture.md")?;
            let published = context.execute(
                "finalize_report",
                &json!({"path":"capture.md","title":"Capture proof","review_token":review["review_token"]}),
            )?;
            assert_eq!(published["query_count"], direct_queries.len() + 1);
            let report_id = published["id"].as_i64().context("Missing report ID")?;
            let stored = state.report_markdown(report_id)?;
            let markdown = fs::read_to_string(root.join("reports/capture.md"))?;
            assert_eq!(markdown, report::published_markdown(&stored));
            assert!(!stored.contains("\"measurement\":"));
            assert!(stored.len() < 16 * 1024);
            let bytes = fs::read(root.join("reports/capture.evidence.json"))?;
            assert!(bytes.len() > MAX_REPORT_BYTES);
            let sidecar: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(sidecar["direct_queries"], json!(direct_queries));
            assert_eq!(sidecar["findings"][0]["query_ids"], json!([2]));
            assert_eq!(report::report_evidence(&state, &stored)?.unwrap(), sidecar);
            for query in sidecar["queries"].as_array().unwrap() {
                let saved = state.saved_query(query["query_id"].as_i64().unwrap())?;
                assert_eq!(query["revision"], saved["payload"]["revision"]);
                assert_eq!(query["measurement"], saved["payload"]["measurement"]);
            }
            assert_eq!(
                sidecar["queries"][0]["measurement"]["items"]
                    .as_array()
                    .unwrap()
                    .len(),
                40
            );
            assert_eq!(
                sidecar["queries"][1]["measurement"]["patterns"][0]["ref"],
                "E1"
            );
            assert_eq!(sidecar["queries"][2]["measurement"]["items"][1]["id"], 2);

            let sqlite = rusqlite::Connection::open(&path)?;
            sqlite.execute(
                "INSERT INTO saved_queries(kind,captured_at,result_count,complete,payload,payload_bytes)
                 VALUES ('count','2026-12-01T00:00:00Z',0,1,'{}',32*1024*1024)",
                [],
            )?;
            let capacity = context.execute("count", &json!({"id":1}))?;
            assert_eq!(capacity["records"], 1);
            assert!(capacity.get("query_id").is_none());
            assert_eq!(
                capacity["persistence"],
                json!({"status":"unsaved","reason":"case_storage_full"})
            );
        }
        drop(state);
        let state = State::open_read_only(&path)?;
        let result = state.saved_query(3)?;
        assert_eq!(result["payload"]["measurement"]["items"][1]["id"], 2);
        assert!(!result.to_string().contains("RAW_LOG_SENTINEL"));
        assert_eq!(
            state.saved_query(2)?["payload"]["measurement"]["records"],
            45
        );
        assert_eq!(
            state.saved_query(2)?["payload"]["measurement"]["patterns"][0],
            json!({"pattern":"CODE","records":45,"representative_id":1,"ref":"E1"})
        );
        fs::write(
            &source,
            format!("{contents}{{\"event\":{{\"code\":47}}}}\n"),
        )?;
        ingest::import(
            &mut conn,
            std::slice::from_ref(&source),
            &ImportOptions::default(),
        )?;
        fs::remove_file(&source)?;
        let captured = saved_query(&conn, &state, 1, Some(30))?;
        let group = &captured["saved_query"];
        assert_eq!(group["result_count"], 40);
        assert_eq!(
            group["freshness"],
            json!({"indexed_state":"changed","originals_revalidated":false})
        );
        let measurement = &group["measurement"];
        assert_eq!(measurement["items"][0]["representative_id"], 31);
        assert_eq!(measurement["items"][0]["key_fields"][0]["label"], "30");
        assert_eq!(measurement["labels"], "bounded_typed_previews");
        assert_eq!(measurement["more_uncaptured_buckets"], true);
        assert_eq!(measurement["next_offset"], Value::Null);
        assert_eq!(
            saved_query(&conn, &state, 2, None)?["saved_query"]["measurement"]["records"],
            45
        );
        Ok(())
    }

    #[test]
    fn access_parser_is_optional_and_shared_by_queries_and_verified_reads() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("gateway.txt");
        let raw = r#"node - staff [03/Jan/2025:01:23:45 -0330] "GET /news HTTP/2" 304 -"#;
        fs::write(
            &source,
            format!("\"{raw}\"\r\n{raw} \"-\" \"Browser\"\n\"{raw}"),
        )?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancel = AtomicBool::new(false);
        inventory::refresh(
            &conn,
            std::slice::from_ref(&source),
            &ImportOptions::default(),
            &cancel,
        )?;
        let call = |name, args| import_tool(&conn, name, &args, "case", None, &cancel);
        let preview = call("preview_import", json!({"id":1}))?;
        assert!(
            preview.get("suggested_parser").is_none(),
            "A malformed wrapper must not be accepted"
        );
        fs::write(&source, format!("\"{raw}\"\r\n{raw} \"-\" \"Browser\""))?;
        inventory::refresh(&conn, &[source], &ImportOptions::default(), &cancel)?;
        let preview = call("preview_import", json!({"id":1}))?;
        assert_eq!(preview["parser_rule"], "native");
        assert_eq!(preview["suggested_parser"], json!({"type":"web_access"}));
        let args = json!({"id":1,"options":{"parser":preview["suggested_parser"]}});
        let parsed = call("preview_import", args.clone())?;
        assert_eq!(parsed["sampled_parse_failures"], 0);
        assert_eq!(parsed["timestamp_status_counts"]["normalized"], 2);
        assert_eq!(parsed["samples"][0]["fields"]["user"], "staff");
        assert!(
            call(
                "preview_import",
                json!({"id":1,"options":{"parser":{"type":"web_access","timestamp_field":"other"}}})
            )
            .is_err()
        );
        let indexed = call("index_source", args)?;
        assert_eq!(indexed["timestamp_status_counts"]["normalized"], 2);
        let groups = query::groups(
            &conn,
            &Search::default(),
            &GroupMode::Field {
                field: "status".into(),
            },
            10,
            0,
        )?;
        assert_eq!(groups["items"][0]["key"], "304");
        assert_eq!(groups["items"][0]["count"], 2);
        let selected = read_records(
            &conn,
            tool_arguments(json!({"id":"E2","fields":["user_agent","method"],"context":0}))?,
            &mut EvidencePager::default(),
            &cancel,
        )?;
        assert_eq!(selected["original_status"], "verified");
        assert_eq!(selected["parsed_fields"]["user_agent"], "Browser");
        Ok(())
    }

    #[test]
    fn group_limit_only_restricts_new_live_rankings() {
        let page = json!({"truncated":true,"next_offset":query::MAX_OFFSET+1});
        let snapshot = model_group_page(page.clone(), &json!({}), true, Some("token"));
        assert_eq!(snapshot["next_args"]["offset"], query::MAX_OFFSET + 1);
        let live = model_group_page(page, &json!({}), true, None);
        assert_eq!(live["truncated"], true);
        assert!(live["next_offset"].is_null() && live.get("next_args").is_none());
        assert!(live["pagination_limit"].is_string());
    }

    #[test]
    fn field_overview_limits_single_record_examples_to_a_complete_distribution() {
        let mut rows =
            vec![json!({"key":"common","key_type":"VARCHAR","count":5,"representative_id":1})];
        for id in 6..16 {
            rows.push(json!({"key_fields":[{"label":format!("value-{id}"),"field_type":"VARCHAR"}],"count":1,"representative_id":id}));
        }
        let mut measurement =
            json!({"capture_range":{"groups_before":0,"groups_after":0},"items":rows});
        let mut first = json!({});
        add_field_overview(&measurement, 10, &mut first);
        assert_eq!(first["remaining_buckets"][0]["ref"], "E15");
        let sample = &first["single_record_groups"];
        assert_eq!(sample["in_grouped_scope"], 10);
        assert_eq!(sample["omitted"], 2);
        assert_eq!(
            sample["read_args"],
            json!({"ids":["E6","E7","E8","E9","E10","E11","E12","E13"]})
        );
        measurement["capture_range"]["groups_after"] = json!(1);
        let mut partial = json!({});
        add_field_overview(&measurement, 1, &mut partial);
        assert_eq!(partial, json!({}));
    }

    #[test]
    fn group_capture_pages_reuse_ranks_and_disclose_live_preview_loss() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("case");
        fs::create_dir(&root)?;
        let source = fixture.path().join("events.jsonl");
        let content = (0..45)
            .map(|index| format!("{{\"action\":\"event-{index}\"}}\n"))
            .collect::<String>();
        fs::write(&source, &content)?;
        let inputs = std::slice::from_ref(&source);
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancelled = AtomicBool::new(false);
        inventory::refresh(&conn, inputs, &ImportOptions::default(), &cancelled)?;
        ingest::import_with_cancel(&mut conn, inputs, &ImportOptions::default(), &cancelled)?;
        let state = State::open(&root.join("investigation.sqlite"))?;
        let files = CaseFiles::new(&root, None)?;
        let mut evidence = EvidencePager::default();
        let mut groups = GroupPager::default();
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut evidence,
            groups: &mut groups,
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        let full_query =
            context.execute("query", &json!({"source":1,"limit":10,"details":true}))?;
        let compact_query = context.execute("query", &json!({"source":1,"limit":10}))?;
        assert_eq!(
            compact_query["items"][0]["id"],
            full_query["items"][0]["id"]
        );
        assert_eq!(compact_query["next_after_id"], full_query["next_after_id"]);
        assert_eq!(
            compact_query["items"][0]["parsed_fields"],
            full_query["items"][0]["parsed_fields"]
        );
        assert!(compact_query["items"][0].get("path").is_none());
        let full_bytes = serde_json::to_vec(&full_query)?.len();
        let compact_bytes = serde_json::to_vec(&compact_query)?.len();
        eprintln!(
            "Pi query/10 rows: {full_bytes} bytes with details, {compact_bytes} bytes compact"
        );
        assert!(compact_bytes * 2 < full_bytes);
        let default_query = context.execute("query", &json!({}))?;
        assert_eq!(default_query["items"].as_array().unwrap().len(), 5);
        assert_eq!(default_query["next_after_id"], 5);
        let after =
            context.execute("query", &json!({"after_id":default_query["next_after_id"]}))?;
        assert_eq!(after["items"][0]["id"], 6);
        let full_group = context.execute(
            "group",
            &json!({"field":"action","source":1,"details":true}),
        )?;
        let first = context.execute(
            "group",
            &json!({"field":"action","source":1,"capture":true}),
        )?;
        let token = first["snapshot"].as_str().context("first capture token")?;
        assert_eq!(first["captured_buckets"], 40);
        assert_eq!(first["more_uncaptured_buckets"], true);
        assert_eq!(first["total_groups"], 45);
        assert_eq!(first["matching_records"], 45);
        assert_eq!(first["grouped_records"], 45);
        assert_eq!(first["excluded_records"], 0);
        assert_eq!(
            first["capture_range"],
            json!({"start_offset":0,"end_offset":40,
            "captured_buckets":40,"groups_before":0,"groups_after":5})
        );
        assert_eq!(first["next_offset"], 10);
        assert_eq!(first["next_page_scope"], "snapshot");
        assert_eq!(first["next_args"], json!({"snapshot":token,"offset":10}));
        assert_eq!(first["query_id"], full_group["query_id"]);
        assert!(first.get("group_scope").is_none());
        assert_eq!(
            full_group["group_scope"],
            json!({"field":"action","source":1})
        );
        assert_eq!(first["complete"], true);
        assert_eq!(
            first["items"][0]["key_sha256"],
            full_group["items"][0]["key_sha256"]
        );
        let full_bytes = serde_json::to_vec(&full_group)?.len();
        let compact_bytes = serde_json::to_vec(&first)?.len();
        eprintln!(
            "Pi group/10 buckets: {full_bytes} bytes with details, {compact_bytes} bytes compact with snapshot"
        );
        assert!(compact_bytes * 4 < full_bytes * 3);
        let paged = context.execute("group", &json!({"field":"action","source":1,"limit":17}))?;
        assert_eq!(paged["query_id"], first["query_id"]);
        assert_eq!(paged["items"].as_array().unwrap().len(), 17);
        let middle = context.execute("group", &paged["next_args"])?;
        let end = context.execute("group", &middle["next_args"])?;
        assert_eq!(end["items"].as_array().unwrap().len(), 6);
        assert_eq!(end["next_args"]["offset"], 40);
        assert_eq!(end["next_args"]["limit"], 17);
        assert!(end["next_args"].get("snapshot").is_none());
        assert!(
            context
                .execute("group", &json!({"source":1,"limit":0}))
                .is_err()
        );
        assert!(
            context
                .execute("group", &json!({"source":1,"limit":41}))
                .is_err()
        );
        let repeated = context.execute(
            "group",
            &json!({"source":1,"field":"action","capture":true,"save":true,
            "limit":10,"offset":10,"snapshot":token}),
        )?;
        assert_eq!(repeated["query_id"], first["query_id"]);
        assert!(
            context
                .execute(
                    "group",
                    &json!({"source":1,"field":"different","offset":10,"snapshot":token})
                )
                .is_err()
        );
        let subset = context.execute("group", &json!({"field":"action","text":"event-1"}))?;
        assert_eq!(subset["total_groups"], 11);
        let last_bucket = context.execute("group", &subset["next_args"])?;
        let summary = &subset["remaining_buckets"][0];
        assert_eq!(summary["key"], last_bucket["items"][0]["key"]);
        assert_eq!(summary["count"], last_bucket["items"][0]["count"]);
        assert!(first.get("remaining_buckets").is_none());
        let wrong_session = context
            .groups
            .page(&conn, "different-session", token, 10)
            .unwrap_err();
        assert!(wrong_session.to_string().contains("another session"));
        assert!(
            context
                .execute("group", &json!({"snapshot":token}))
                .unwrap_err()
                .to_string()
                .contains("next_offset")
        );
        assert!(
            context
                .execute("group", &json!({"snapshot":token,"offset":10,"source":1}))
                .is_err()
        );
        assert!(
            context
                .execute("group", &json!({"snapshot":token,"offset":40}))
                .is_err()
        );
        assert!(context.execute("index_source", &json!({"id":999})).is_err());

        fs::remove_file(&source)?;
        let next = context.execute("group", &first["next_args"])?;
        assert_eq!(next["captured_at"], first["captured_at"]);
        assert_eq!(next["query_id"], first["query_id"]);
        assert_eq!(next["capture_range"], first["capture_range"]);
        assert_eq!(next["inventory_scope"], first["inventory_scope"]);
        assert_eq!(next["bucket_scope"], first["bucket_scope"]);
        assert_eq!(next["items"][0]["representative_id"], 11);
        assert_eq!(next["items"][0]["count"], 1);
        assert_eq!(next["items"][0]["key_available"], false);
        assert_eq!(next["preview_coverage"]["available"], 0);
        let live = context.execute("group", &json!({"field":"action","source":1,"offset":10}))?;
        assert_eq!(live["items"], json!([]));
        assert_eq!(live["complete"], false);
        let count = context.execute("count", &json!({"source":1,"text":"event"}))?;
        assert_eq!(count["records"], 0);
        assert_eq!(count["complete"], false);
        assert_eq!(count["omitted"]["unavailable_records"], 45);
        assert_eq!(count["inventory_scope"]["missing"], 1);
        let coverage = context.execute("coverage", &json!({}))?;
        assert_eq!(coverage["unreviewed"], 45);
        assert_eq!(coverage["complete"], false);
        assert_eq!(coverage["inventory_scope"]["missing"], 1);
        let last = context.execute("group", &json!({"snapshot":token,"offset":30}))?;
        assert_eq!(last["items"].as_array().unwrap().len(), 10);
        assert_eq!(last["next_offset"], 40);
        assert_eq!(last["next_page_scope"], "current_index");
        assert_eq!(
            last["next_args"],
            json!({"field":"action","source":1,"capture":true,"offset":40})
        );
        assert!(last.get("snapshot").is_none());
        assert_eq!(last["query_id"], first["query_id"]);

        fs::write(&source, &content)?;
        context.execute("index_source", &json!({"id":1}))?;
        let changed = context
            .execute("group", &json!({"snapshot":token,"offset":10}))
            .unwrap_err();
        assert!(changed.to_string().contains("state changed"));
        assert!(changed.to_string().contains("Recover Q"));
        let tail = context.execute("group", &last["next_args"])?;
        assert_eq!(tail["items"].as_array().unwrap().len(), 5);
        assert!(tail["next_offset"].is_null());
        assert!(tail.get("next_args").is_none());
        let mut live = json!({"field":"action","source":1,"save":false,"details":true});
        let page = context.execute("group", &live)?;
        live["offset"] = json!(10);
        assert_eq!(page["next_args"], live);
        assert_eq!(page["next_page_scope"], "current_index");
        assert!(context.execute("group", &live)?["query_id"].is_null());
        assert_ne!(tail["query_id"], first["query_id"]);
        let tail_id = tail["query_id"].as_i64().context("Missing tail Q")?;
        let saved = context.execute("case_state", &json!({"query_id":tail_id}))?;
        let saved = &saved["saved_query"]["measurement"];
        assert_eq!(saved["total_groups"], 45);
        assert_eq!(saved["more_uncaptured_buckets"], false);
        assert_eq!(
            saved["capture_range"],
            json!({"start_offset":40,"end_offset":45,
            "captured_buckets":5,"groups_before":40,"groups_after":0})
        );
        assert_eq!(saved["capture_range"], tail["capture_range"]);

        let mut legacy = state.saved_query(tail_id)?["payload"].clone();
        let measurement = legacy["measurement"]
            .as_object_mut()
            .context("Missing test measurement")?;
        for name in [
            "capture_range",
            "matching_records",
            "grouped_records",
            "excluded_records",
            "total_groups",
        ] {
            measurement.remove(name);
        }
        let legacy_id = state.save_query("group", Utc::now(), 5, true, &legacy)?;
        let legacy = context.execute("case_state", &json!({"query_id":legacy_id}))?;
        let legacy = &legacy["saved_query"]["measurement"];
        assert_eq!(legacy["total_groups"], Value::Null);
        assert_eq!(
            legacy["capture_range"],
            json!({"start_offset":40,"end_offset":45,
            "captured_buckets":5,"groups_before":null,"groups_after":null})
        );
        let first = context.execute("group", &json!({"field":"action","capture":true}))?;
        for capture in &mut context.groups.captures {
            capture.expires_at = Instant::now();
        }
        let expired = context
            .execute("group", &json!({"snapshot":first["snapshot"],"offset":10}))
            .unwrap_err();
        assert!(expired.to_string().contains("expired"));
        assert!(expired.to_string().contains("Recover Q"));
        Ok(())
    }

    #[test]
    fn checkpoint_prioritizes_measurements_linked_through_open_tasks() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let checked = state.save_query("count", Utc::now(), 6, true, &json!({
            "selector":{"source":1,"text":"scoped sample"},"revision":{},"measurement":{"records":6},
        }))?;
        let prior_finding = state.record_model_finding(
            "fact",
            "Saved measurement",
            "Uses a scoped result.",
            NodeCitations {
                records: &[],
                queries: &[checked],
            },
            "fixture",
        )?;
        let todo = state.record_todo(
            "Revisit the saved scope",
            "Inspect the linked count.",
            Some(prior_finding),
        )?;
        let recent = state.save_query("query", Utc::now(), 3, true, &json!({
            "selector":{"source":2},"revision":{},"measurement":{"items":[{},{},{}],"offset":10,"truncated":true},
        }))?;
        let case =
            json!({"findings":{"items":[]},"open_todos":[{"finding_id":prior_finding,"id":todo}]});
        let items = checkpoint_query_previews(&state, &case)?;
        assert_eq!(items[0]["id"], checked);
        assert_eq!(items[0]["related_findings"], json!([prior_finding]));
        assert_eq!(items[0]["related_todos"], json!([todo]));
        assert_eq!(items[0]["measurement_basis"], "matching_records");
        assert!(
            items[0]["selector_preview"]
                .as_str()
                .unwrap()
                .contains("scoped sample")
        );
        assert_eq!(items[1]["id"], recent);
        assert_eq!(items[1]["measurement_basis"], "page_rows");
        assert!(
            items[1]["scope_preview"]
                .as_str()
                .unwrap()
                .contains("offset 10")
        );
        let newer_todo = state.record_todo("Another task", "Check the source.", None)?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let cancelled = AtomicBool::new(false);
        let mut evidence = EvidencePager::default();
        let mut case_state = |args| {
            execute(
                &conn,
                &state,
                &scope,
                "case_state",
                &args,
                &cancelled,
                &mut evidence,
            )
        };
        let queries = case_state(json!({"queries":true,"limit":1}))?;
        assert!(queries.get("open_todos").is_none());
        assert_eq!(
            case_state(json!({"queries":true,"query_id":checked}))?,
            case_state(json!({"query_id":checked}))?
        );
        let combined = case_state(json!({"queries":true,"todo_offset":0,"limit":1}))?;
        assert_eq!(combined["items"], queries["items"]);
        assert_eq!(combined["open_todos"][0]["id"], newer_todo);
        assert_eq!(combined["open_todos_next_offset"], 1);
        let next = case_state(json!({"queries":true,"todo_offset":1,"limit":1}))?;
        assert_eq!(next["open_todos"][0]["id"], todo);
        assert!(next["open_todos_next_offset"].is_null());
        Ok(())
    }

    #[test]
    fn repair_warning_pages_map_to_work_lines_after_expanding_a_measurement() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let source = root.join("events.log");
        fs::write(&source, "2024-01-01T00:00:00Z fixture observation\n")?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        ingest::import(&mut conn, &[source], &ImportOptions::default())?;
        let state = State::open(&root.join("case.sqlite"))?;
        let files = CaseFiles::new(root, None)?;
        let cancelled = AtomicBool::new(false);
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        let group = context.execute("group", &json!({"source":1}))?;
        let query = group["query_id"].as_i64().context("Missing saved group")?;
        let path = "warning-pages.md";
        let labels = (100..117)
            .map(|id| format!("E{id} is a label."))
            .collect::<Vec<_>>()
            .join(" ");
        let draft = format!(
            "# Investigation\n\n{{{{lia:table Q{query} rows=1}}}}\n\n{labels}\n\nEvidence — [E1–E8] and [E1/Q{query}]. \\path\\F2 and `Q7`.\n"
        );
        let initial = context.execute("work_write", &json!({"path":path,"content":draft}))?;
        let first = context.execute("report_review", &json!({"path":path}))?;
        assert_eq!(first["review_state"], "citations_pending", "{first}");
        assert_eq!(first["citation_warning_summary"]["total"], 19);
        assert_eq!(first["citation_warning_summary"]["shown"], 16);
        assert_eq!(first["citation_warning_summary"]["omitted"], 3);
        let tail = context.execute("report_review", &first["citation_warning_next_args"])?;
        let issue = &tail["citation_warnings"][1];
        assert_eq!(issue["kind"], "range", "{tail}");
        assert_eq!(issue["draft_line"], 7, "{issue}");
        assert!(issue["line"].as_u64().unwrap() > 7, "{issue}");
        let byte_offset = issue["byte_offset"].as_u64().unwrap();
        let group = &tail["citation_warnings"][2];
        assert_eq!(group["kind"], "group", "{group}");
        let group_offset = group["byte_offset"].as_u64().unwrap();
        assert_eq!(
            &draft.as_bytes()[byte_offset as usize..][.."[E1–E8]".len()],
            "[E1–E8]".as_bytes()
        );

        let request = |hash: &Value, references: Value| {
            json!({
                "path":path,"expected_sha256":hash,"citation_fixes":[
                    {"byte_offset":byte_offset,"references":["E1"]},
                    {"byte_offset":group_offset,"references":references},
                ],
            })
        };
        assert!(
            context
                .execute("work_write", &request(&initial["sha256"], json!(["E8"])))
                .is_err()
        );
        assert_eq!(fs::read_to_string(root.join("work").join(path))?, draft);
        assert!(
            context
                .execute(
                    "work_write",
                    &request(&json!("0".repeat(64)), json!(["E1"]))
                )
                .unwrap_err()
                .is::<WorkEditError>()
        );
        let fixed = context.execute(
            "work_write",
            &request(&initial["sha256"], json!(["E1", format!("Q{query}")])),
        )?;
        assert_eq!(fixed["citation_fixes_applied"], 2);
        assert!(
            context
                .execute("report_review", &first["citation_warning_next_args"])
                .is_err()
        );
        assert_eq!(
            fs::read_to_string(root.join("work").join(path))?,
            draft
                .replace("[E1–E8]", "[E1]")
                .replace(&format!("[E1/Q{query}]"), &format!("[E1] [Q{query}]"))
        );
        let reviewed = complete_report_review(&mut context, path)?;
        let published = context.execute(
            "finalize_report",
            &json!({
                "path":path,"title":"Warnings retained","review_token":reviewed["review_token"],
            }),
        )?;
        let saved = state.report_markdown(published["id"].as_i64().unwrap())?;
        let evidence = report::report_evidence(&state, &saved)?.unwrap();
        assert_eq!(
            evidence["mechanical_review"]["citation_warnings"]["total"], 17,
            "{evidence}"
        );
        Ok(())
    }

    #[test]
    fn mechanical_review_covers_hidden_references_without_preview_pages_or_tokens() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("case");
        fs::create_dir(&root)?;
        let source = fixture.path().join("decisions.jsonl");
        let records = (1..=20)
            .map(|id| format!("{{\"sequence\":{id},\"decision\":\"denied\"}}\n"))
            .collect::<String>();
        fs::write(&source, records)?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        ingest::import(&mut conn, &[source], &ImportOptions::default())?;
        let state = State::open(&root.join("investigation.sqlite"))?;
        let files = CaseFiles::new(&root, None)?;
        let cancelled = AtomicBool::new(false);
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        let finding = context.execute("finding", &json!({
            "kind":"fact","title":"Indexed decisions","body":"The previewed decisions were denied.",
            "evidence":[1,20],
        }))?;
        let query = context.execute("count", &json!({"source":1,"text":"denied"}))?;
        let refs = (1..=19)
            .map(|id| format!("[E{id}]"))
            .collect::<Vec<_>>()
            .join(" ");
        let path = "scope.md";
        let draft = format!(
            "# Undetermined outcome\n\nThe investigation remains undetermined in this scope [F{}] [Q{}].\n\n{refs} [E99]",
            finding["id"], query["query_id"]
        );
        let saved = context.execute("work_write", &json!({"path":path,"content":draft}))?;
        let missing = context.execute("report_review", &json!({"path":path}))?;
        assert_eq!(missing["review_state"], "citations_pending");
        assert_eq!(missing["missing_citations"], json!(["E99"]));
        let index = &missing["citation_index"];
        assert_eq!(index["omitted"], 0);
        assert_eq!(index["entries"]["E20"]["file"], "decisions.jsonl");
        assert_eq!(index["entries"]["E20"]["start_line"], 20);
        assert!(index["entries"].get("E99").is_none());
        let count = &index["entries"]["Q1"];
        assert_eq!(count["matching_records"], 20);
        let selector: Value = serde_json::from_str(count["selector_json"].as_str().unwrap())?;
        assert_eq!(selector["text"], "denied");
        assert_eq!(missing["unresolved_citations"], 1);
        assert!(missing["preview_next_args"].is_object());
        assert!(
            missing["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["citation"] != "E99")
        );
        context.execute("work_write", &json!({
            "path":path,"expected_sha256":saved["sha256"],"replace":{"old":"[E99]","new":"[E20]"}
        }))?;
        let checked = context.execute(
            "report_review",
            &json!({"path":path,"checks":[
                {"evidence_id":20,"field":"decision","equals":"allowed"}
            ]}),
        )?;
        assert_eq!(checked["review_state"], "checks_pending", "{checked}");
        assert_eq!(checked["failed_checks"][0]["record_id"], 20);
        assert_eq!(checked["unpassed_checks"], 1);
        assert!(
            checked["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["citation"] != "E20")
        );
        let id = checked["failed_checks"][0]["check_id"].as_u64().unwrap();
        let ready = context.execute(
            "report_review",
            &json!({"path":path,"add_checks":true,"checks":[
                {"check_id":id,"evidence_id":20,"field":"decision","equals":"denied"}
            ]}),
        )?;
        assert_eq!(ready["review_state"], "publishable", "{ready}");
        assert_eq!(ready["review_progress"]["all_pages_read"], false);
        assert_eq!(ready["review_progress"]["mechanical_review_complete"], true);
        assert_eq!(ready["narrative_assessed_by_core"], false);
        assert!(
            context
                .execute(
                    "finalize_report",
                    &json!({
                        "path":path,"title":"Undetermined outcome","no_findings":true
                    })
                )
                .unwrap_err()
                .to_string()
                .contains("cannot be combined with Finding citations")
        );
        let published = context.execute(
            "finalize_report",
            &json!({"path":path,"title":"Undetermined outcome"}),
        )?;
        assert_eq!(published["cited_finding_count"], 1);
        assert_eq!(published["verified_evidence"], 20);
        let stored = state.report_markdown(published["id"].as_i64().unwrap())?;
        let audit = report::report_evidence(&state, &stored)?.unwrap()["mechanical_review"].clone();
        assert_eq!(audit["current_passed_checks_at_publication"], 1);
        let attempt = &audit["checks"][0]["attempts"][0];
        assert_eq!(attempt["result"]["status"], "mismatch");
        assert_eq!(attempt["result"]["record_id"], 20);
        assert_eq!(attempt["scope_sha256"], ready["review_scope_sha256"]);
        assert_eq!(
            attempt["rendered_sha256"],
            ready["reviewed_markdown_sha256"]
        );
        Ok(())
    }

    #[test]
    fn standalone_review_recovers_current_failures_and_archives_revised_claims() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("case");
        fs::create_dir(&root)?;
        let source = fixture.path().join("review.jsonl");
        fs::write(&source, "{\"status\":200,\"phase\":\"complete\"}\n")?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        ingest::import(
            &mut conn,
            std::slice::from_ref(&source),
            &ImportOptions::default(),
        )?;
        let state = State::open(&root.join("investigation.sqlite"))?;
        let files = CaseFiles::new(&root, None)?;
        let cancelled = AtomicBool::new(false);
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        let path = "retry.md";
        let args = json!({"path":path});
        let staged = context.execute(
            "work_write",
            &json!({"path":path,"content":"Observed status 200 in [E1].\n"}),
        )?;
        let first = context.execute(
            "report_review",
            &json!({"path":path,"expected_sha256":staged["sha256"]}),
        )?;
        assert_eq!(first["review_state"], "publishable", "{first}");
        assert_ne!(first["draft_sha256"], first["reviewed_markdown_sha256"]);
        let initial_journal = state.report_review_checks(path)?;
        let checks = json!([
            {"evidence_id":1,"field":"status","equals":500},
        ]);
        let missing_mode = context
            .execute(
                "report_review",
                &json!({"path":path,"snapshot":first["snapshot"],"checks":checks}),
            )
            .unwrap_err();
        assert!(missing_mode.to_string().contains("add_checks: true"));
        let mut update = json!({"path":path,"add_checks":true,"checks":checks,
            "expected_sha256":first["reviewed_markdown_sha256"]});
        let bad_hash = context.execute("report_review", &update).unwrap_err();
        assert!(bad_hash.to_string().contains("The draft changed"));
        assert_eq!(state.report_review_checks(path)?, initial_journal);
        let unchanged = context.execute("report_review", &args)?;
        assert_eq!(unchanged["review_token"], first["review_token"]);
        assert_eq!(unchanged["review_state"], "publishable");
        update.as_object_mut().unwrap().remove("expected_sha256");
        let result = context.execute("report_review", &update)?;
        assert_eq!(result["review_state"], "checks_pending", "{result}");
        assert_eq!(result["review_progress"]["all_pages_read"], true);
        let id = result["failed_checks"][0]["check_id"]
            .as_u64()
            .context("Missing failed check ID")?;
        let extra = json!({"path":path,"restart":true,"add_checks":true,
            "checks":[{"evidence_id":1,"field":"phase","equals":"complete"}]});
        let fresh = context.execute("report_review", &extra)?;
        assert_ne!(fresh["snapshot"], result["snapshot"]);
        assert_eq!(fresh["review_progress"]["current_check_count"], 2);
        assert_eq!(fresh["failed_checks"][0]["check_id"], id);
        let mut replacement = extra.clone();
        replacement["checks"][0]["check_id"] = json!(id);
        assert!(context.execute("report_review", &replacement).is_err());
        let mut stale = extra;
        stale["snapshot"] = fresh["snapshot"].clone();
        assert!(context.execute("report_review", &stale).is_err());
        let denied = json!({"path":path,"title":"Audit"});
        assert!(context.execute("finalize_report", &denied).is_err());
        let same = context.execute("report_review", &args)?;
        assert_eq!(same["snapshot"], fresh["snapshot"]);
        assert_eq!(same["failed_checks"][0]["check_id"], id);

        *context.reviews = Reviews::default();
        let reopened = context.execute("report_review", &args)?;
        assert_eq!(reopened["review_state"], "checks_pending", "{reopened}");
        assert_eq!(reopened["failed_checks"][0]["check_id"], id);
        let repaired = context.execute(
            "report_review",
            &json!({"path":path,"add_checks":true,"checks":[
                {"check_id":id,"evidence_id":1,"field":"status","equals":200},
            ]}),
        )?;
        assert_eq!(repaired["review_state"], "publishable", "{repaired}");
        assert!(
            repaired["failed_checks"]
                .as_array()
                .is_none_or(Vec::is_empty)
        );
        let receipt = context.execute("finalize_report", &json!({"path":path,"title":"Audit"}))?;
        let report = state.report_markdown(receipt["id"].as_i64().unwrap())?;
        let sidecar = report::report_evidence(&state, &report)?.unwrap();
        let audit = &sidecar["mechanical_review"];
        assert_eq!(audit["check_count"], 2);
        assert_eq!(audit["current_passed_checks_at_publication"], 2);
        assert!(audit.to_string().contains("\"mismatch\""), "{audit}");

        let path = "uncertain.md";
        let draft = context.execute(
            "work_write",
            &json!({"path":path,"content":"Status 500 was reported [E1]."}),
        )?;
        let blocked = context.execute(
            "report_review",
            &json!({"path":path,"checks":[
                {"evidence_id":1,"field":"status","equals":500},
            ]}),
        )?;
        let reasons = json!([{"check_id":blocked["failed_checks"][0]["check_id"],
            "reason":"The revised text discloses that the observed status is unconfirmed."}]);
        assert!(
            context
                .execute(
                    "report_review",
                    &json!({"path":path,"snapshot":blocked["snapshot"],"resolve_checks":reasons})
                )
                .is_err()
        );
        context.execute(
            "work_write",
            &json!({"path":path,"expected_sha256":draft["sha256"],
            "replace":{"old":"Status 500 was reported","new":"Status 500 remains unverified"}}),
        )?;
        let stale = context
            .execute(
                "report_review",
                &json!({"path":path,"snapshot":blocked["snapshot"],
            "expected_sha256":draft["sha256"],"resolve_checks":reasons}),
            )
            .unwrap_err();
        assert!(stale.to_string().contains("The draft changed"));
        let changed = context.execute("report_review", &json!({"path":path}))?;
        assert_eq!(changed["review_state"], "publishable", "{changed}");
        assert_eq!(changed["review_progress"]["historical_check_count"], 1);
        assert_eq!(changed["review_progress"]["current_check_count"], 0);
        let resolved = context.execute(
            "report_review",
            &json!({"path":path,"resolve_checks":reasons}),
        )?;
        assert_eq!(resolved["review_state"], "publishable", "{resolved}");
        let receipt = context.execute(
            "finalize_report",
            &json!({"path":path,"title":"Limited audit"}),
        )?;
        let saved = state.report_markdown(receipt["id"].as_i64().unwrap())?;
        let sidecar = report::report_evidence(&state, &saved)?.unwrap();
        assert_eq!(
            sidecar["mechanical_review"]["resolved_unverified_checks"],
            1
        );
        assert_eq!(
            fs::read_to_string(source)?,
            "{\"status\":200,\"phase\":\"complete\"}\n"
        );
        Ok(())
    }

    #[test]
    fn publication_rechecks_both_sources_of_a_field_comparison() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("case");
        fs::create_dir(&root)?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let left = fixture.path().join("first.jsonl");
        let right = fixture.path().join("second.jsonl");
        fs::write(
            &left,
            json!({"request":"abc","body":"X".repeat(1500)}).to_string(),
        )?;
        fs::write(&right, json!({"parent":"abc"}).to_string())?;
        for path in [&left, &right] {
            ingest::import(
                &mut conn,
                std::slice::from_ref(path),
                &ImportOptions::default(),
            )?;
        }
        let state = State::open(&root.join("investigation.sqlite"))?;
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &inventory::ReviewScope {
                session: "test",
                objective_sha256: "test",
            },
            cancelled: &AtomicBool::new(false),
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &CaseFiles::new(&root, None)?,
            case_id: "test",
        };
        let page = context.execute("read", &json!({"id":"E1"}))?;
        assert_eq!(page["next_args"]["id"], "E1");
        assert_eq!(
            context.execute("read", &page["next_args"])?["verification_mode"],
            "snapshot"
        );
        let path = "audit.md";
        let bad = context.execute("work_write",&json!({"path":path,"content":"# Title\n\n| Field | Value |\n|---|---|\n| State | A |\n| State | B |"}))?;
        for tool in ["report_review", "finalize_report"] {
            let mut args = json!({"path":path});
            if tool == "finalize_report" {
                args["title"] = json!("Title");
            }
            assert!(
                context
                    .execute(tool, &args)
                    .unwrap_err()
                    .to_string()
                    .contains("Duplicate summary fields")
            );
        }
        context.execute("work_write",&json!({"path":path,"content":"[E1] and [E2] share a key.","expected_sha256":bad["sha256"]}))?;
        let review = context.execute(
            "report_review",
            &json!({"path":path,"checks":[
                {"evidence_id":1,"field":"request","equals":{"evidence_id":2,"field":"parent"}}
            ]}),
        )?;
        assert_eq!(review["publishable"], true, "{review}");
        fs::remove_file(right)?;
        let receipt = context.execute(
            "finalize_report",
            &json!({"path":path,"title":"Audit","review_token":review["review_token"]}),
        )?;
        assert_eq!(receipt["changed_evidence_ids"], json!([2]));
        let sidecar: Value =
            serde_json::from_slice(&fs::read(root.join("reports/audit.evidence.json"))?)?;
        let audit = &sidecar["mechanical_review"];
        assert_eq!(audit["current_passed_checks"], 1);
        assert_eq!(audit["checks"][0]["compared_actual"], "abc");
        assert_eq!(audit["current_passed_checks_at_publication"], 0);
        Ok(())
    }

    #[test]
    fn published_report_retains_checks_evidence_state_and_original_finding() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("case");
        fs::create_dir(&root)?;
        let source = fixture.path().join("records.jsonl");
        let record = json!({"detail":"{\"count\":12,\"note\":null}"});
        fs::write(&source, format!("{record}\n"))?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        ingest::import(
            &mut conn,
            std::slice::from_ref(&source),
            &ImportOptions::default(),
        )?;
        let state = State::open(&root.join("investigation.sqlite"))?;
        let files = CaseFiles::new(&root, None)?;
        let cancelled = AtomicBool::new(false);
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        let original_body = "Unconfirmed finding — ".repeat(200);
        let finding = context.execute(
            "finding",
            &json!({"kind":"hypothesis","title":"Possible issue",
            "body":original_body,"evidence":[1]}),
        )?["id"]
            .as_i64()
            .unwrap();
        let draft =
            format!("# Report\n\n[F{finding}] cites [E1]. Error E123 and F1 key are labels.");
        context.execute("work_write", &json!({"path":"audit.md","content":draft}))?;
        let reviewed = context.execute(
            "case_state",
            &json!({"report_review":{
                "path":"audit.md","decode_json":["/detail"],"checks":[
                    {"evidence_id":1,"field":"/detail/count","equals":12},
                    {"evidence_id":1,"field":"/detail/note","equals":null},
                ]
            }}),
        )?;
        assert!(reviewed["review_token"].is_string(), "{reviewed}");
        assert_eq!(reviewed["review_progress"]["check_count"], 2);
        assert_eq!(reviewed["citation_warnings"].as_array().unwrap().len(), 2);
        fs::remove_file(&source)?;
        let published = context.execute(
            "finalize_report",
            &json!({"path":"audit.md","title":"Archived audit",
            "review_token":reviewed["review_token"]}),
        )?;
        assert_eq!(published["changed_evidence_ids"], json!([1]));
        assert_eq!(published["unverified_at_review"], 0);
        assert_eq!(published["unverified_at_publication"], 1);

        context.execute(
            "edit_node",
            &json!({"id":finding,"kind":"fact","title":"Revised finding",
            "body":"The action was authorized."}),
        )?;
        let stored = state.report_markdown(published["id"].as_i64().unwrap())?;
        let archived = report::report_evidence(&state, &stored)?.unwrap();
        let companion: Value =
            serde_json::from_slice(&fs::read(root.join("reports/audit.evidence.json"))?)?;
        assert_eq!(archived, companion);
        assert_eq!(archived["findings"][0]["body"], original_body);
        assert_eq!(archived["findings"][0]["kind"], "hypothesis");
        assert_eq!(archived["evidence"][0]["original_status"], "missing");
        assert!(archived["evidence"][0]["verified_sha256"].is_null());
        assert_eq!(
            archived["evidence"][0]["reviewed_original"]["original_status"],
            "verified"
        );
        assert_eq!(
            archived["evidence"][0]["original_state_changed_since_review"],
            true
        );
        let audit = &archived["mechanical_review"];
        assert_eq!(audit["decode_json"], json!(["/detail"]));
        assert_eq!(audit["check_count"], 2);
        assert_eq!(audit["evidence_state_changes"], 1);
        assert_eq!(audit["current_passed_checks"], 2);
        assert_eq!(audit["current_passed_checks_at_publication"], 0);
        assert_eq!(audit["narrative_assessed_by_core"], false);
        assert_eq!(audit["checks"][0]["record_id"], 1);
        assert_eq!(audit["checks"][0]["field"], "/detail/count");
        assert_eq!(audit["checks"][0]["expected"], 12);
        assert_eq!(audit["checks"][0]["actual"], 12);
        assert_eq!(audit["checks"][0]["status"], "match");
        assert_eq!(
            audit["checks"][0]["checked_current_original_at_publication"],
            false
        );
        assert_eq!(audit["checks"][1].get("actual"), Some(&Value::Null));

        context.execute(
            "work_write",
            &json!({"path":"missing.md","content":"The index references [E1]."}),
        )?;
        let review = complete_report_review(&mut context, "missing.md")?;
        let published = context.execute(
            "finalize_report",
            &json!({"path":"missing.md","title":"Missing original",
            "review_token":review["review_token"]}),
        )?;
        let stored = state.report_markdown(published["id"].as_i64().unwrap())?;
        let evidence = report::report_evidence(&state, &stored)?.unwrap();
        assert_eq!(evidence["mechanical_review"]["checks"], json!([]));
        assert_eq!(evidence["mechanical_review"]["check_count"], 0);
        assert_eq!(evidence["mechanical_review"]["unverified_at_review"], 1);
        assert_eq!(published["evidence_state_changes"], 0);
        assert_eq!(published["unverified_evidence_ids"], json!([1]));
        Ok(())
    }

    #[test]
    fn core_tools_preview_import_classify_and_export_verified_citations() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("case");
        let inputs = fixture.path().join("inputs");
        fs::create_dir(&root)?;
        fs::create_dir(&inputs)?;
        let source = inputs.join("events.jsonl");
        let original = concat!(
            "{\"clock\":\"2026-10-01 01:00:01 +0000\",\"action\":\"sample action\",\"user\":\"alex\"}\n",
            "{\"clock\":\"2026-10-01 01:00:02 +0000\",\"action\":\"unrelated\",\"user\":\"alex\"}\n",
            "{\"action\":\"sample action\",\"user\":\"jamie\"}\n"
        );
        fs::write(&source, original)?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancelled = AtomicBool::new(false);
        let base_options = ImportOptions::default();
        inventory::refresh(
            &conn,
            std::slice::from_ref(&inputs),
            &base_options,
            &cancelled,
        )?;
        let state = State::open(&root.join("investigation.sqlite"))?;
        let files = CaseFiles::new(&root, None)?;
        let mut pager = EvidencePager::default();
        let mut groups = GroupPager::default();
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut pager,
            groups: &mut groups,
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture-id",
        };

        let prefix = "Review the full operator objective. ".repeat(24);
        let first_objective = format!("{prefix}Check the fixture for the first hypothesis");
        let second_objective = format!("{prefix}Check the fixture for a different hypothesis");
        let inspected = context.execute(
            "inspect_source",
            &json!({"id":1,"objective":first_objective}),
        )?;
        let sha256 = &inspected["sha256"];
        assert!(context.execute("source_no_finding", &json!({"id":1,"sha256":sha256,
            "objective":second_objective,"note":"An inspection for a different objective is insufficient."})).is_err());
        let review = context.execute("source_no_finding", &json!({"id":1,"sha256":sha256,
            "objective":first_objective,"note":"First hypothesis has no support in the small fixture."}))?;
        assert_eq!(review["outcome"], "reviewed_no_finding");
        let first = context.execute("overview", &json!({"objective":first_objective}))?;
        let second = context.execute("overview", &json!({"objective":second_objective}))?;
        let automatic = context.execute("overview", &json!({}))?;
        assert_eq!(first["inventory"]["reviewed_no_finding"], 1);
        assert_eq!(second["inventory"]["reviewed_no_finding"], 0);
        assert_ne!(automatic["inventory"]["reviewed_no_finding"], 1);

        let request = json!({"id":1,"options":{
            "contains":"sample action", "since":"2026-10-01T00:00:00Z",
            "parser":{"type":"native","timestamp_field":"clock","timestamp_format":"%Y-%m-%d %H:%M:%S %z"}
        }});
        let preview = context.execute("preview_import", &request)?;
        assert_eq!(preview["scope_basis"], "parser_sample");
        assert_eq!(preview["sampled_records"], 3);
        assert_eq!(preview["sampled_matching_records"], 1);
        assert_eq!(preview["sampled_unknown_timestamps"], 1);
        assert_eq!(query::overview(&conn)?["records"], 0);
        let import = context.execute("index_source", &request)?;
        assert_eq!(import["records"], 1);
        assert_eq!(import["filtered"], 2);
        assert_eq!(import["unknown_timestamps"], 1);

        // Rediscovery of the same path must preserve the selected parser/filter configuration.
        inventory::refresh(
            &conn,
            std::slice::from_ref(&inputs),
            &base_options,
            &cancelled,
        )?;
        assert_eq!(
            context.execute("index_source", &json!({"id":1}))?["skipped_sources"],
            1
        );
        let query = context.execute(
            "query",
            &json!({"field_match":{"field":"user","value":"alex"},"sort":"timestamp","limit":1}),
        )?;
        let legacy = context.execute(
            "query",
            &json!({"field_match":{"field":"user","value":"alex"},"timeline":true,"limit":1}),
        )?;
        assert_eq!(query, legacy);
        for (args, hint) in [
            (json!({"timeline":"2026-10-01T01:00:00Z"}), "RFC3339 bounds"),
            (
                json!({"sort":"timestamp","timeline":false}),
                "Use sort alone",
            ),
            (json!({"term":"sample action"}), "Use text"),
        ] {
            assert!(
                context
                    .execute("query", &args)
                    .unwrap_err()
                    .to_string()
                    .contains(hint)
            );
        }
        assert_eq!(query["items"][0]["id"], 1);
        assert_eq!(
            query["items"][0]["timestamp"],
            "2026-10-01T01:00:01.000000Z"
        );
        assert_eq!(query["complete"], false);
        let count = context.execute("count", &json!({"selector":{"text":"sample action"}}))?;
        assert_eq!(count["records"], 1);
        assert_eq!(count["with_timestamp"], 1);
        assert_eq!(count["complete"], false);
        let decision_args = json!({"action":"set","status":"undetermined","reason":"Synthetic indexed scope check","evidence":[1]});
        let missing_selector = context.execute("classify", &decision_args).unwrap_err();
        assert!(
            missing_selector
                .to_string()
                .contains("Supply a selector with the reviewed filters")
        );
        assert!(state.classifications()?.is_empty());
        let whole_case = context.execute(
            "classify",
            &json!({"action":"set","status":"undetermined",
            "reason":"Synthetic review of every indexed fixture record","evidence":[1],"all":true}),
        )?;
        assert_eq!(whole_case["records"], 1);

        let group = context.execute(
            "group",
            &json!({"field":"action","source":1,"details":true}),
        )?;
        let decision = context.execute("classify", &json!({"action":"set","status":"undetermined","reason":"Fixture hypothesis needs more evidence",
            "evidence":[1],"selector":{"group":group["items"][0]["key_sha256"],"group_scope":group["group_scope"]}}))?;
        assert_eq!(decision["records"], 1);
        let findings = context.execute("finding", &json!({"kind":"hypothesis","title":"Fixture hypothesis","body":"Synthetic record","evidence":[1]}))?;
        let finding_edit = context.execute(
            "edit_node",
            &json!({"id":findings["id"],"title":"Revised fixture hypothesis"}),
        )?;
        assert_eq!(finding_edit["id"], findings["id"]);
        assert!(
            context
                .execute(
                    "edit_node",
                    &json!({"id":findings["id"],"category":"entity",
            "title":"Mismatched category"})
                )
                .is_err()
        );
        let confirmed = context.execute("case_state", &json!({"finding_id":findings["id"]}))?;
        assert_eq!(
            confirmed["findings"]["items"][0]["title"],
            "Revised fixture hypothesis"
        );
        assert_eq!(confirmed["findings"]["items"][0]["evidence"], json!([1]));
        let entity = context.execute(
            "entity",
            &json!({"kind":"user","title":"Fixture user","evidence":[1]}),
        )?;
        assert_eq!(
            context.execute(
                "edit_node",
                &json!({"id":entity["id"],"body":"Synthetic context"})
            )?["changed"],
            true
        );
        let saved_entity =
            context.execute("graph", &json!({"category":"entities","id":entity["id"]}))?;
        assert_eq!(saved_entity["items"][0]["provenance"], "model");
        assert_eq!(saved_entity["items"][0]["review_status"], "unreviewed");
        assert_eq!(saved_entity["items"][0]["model_session"], scope.session);
        let relation = context.execute(
            "relate",
            &json!({"from_id":entity["id"],"to_id":findings["id"],
            "kind":"related_to","basis":"observed","evidence":[1]}),
        )?;
        context.execute(
            "edit_relation",
            &json!({"id":relation["id"],"note":"The fixture shows the relationship."}),
        )?;
        let revised = context.execute(
            "graph",
            &json!({"category":"relations","id":relation["id"]}),
        )?;
        assert_eq!(
            revised["items"][0]["note"],
            "The fixture shows the relationship."
        );
        assert_eq!(revised["items"][0]["evidence"], json!([1]));
        assert_eq!(revised["items"][0]["provenance"], "model");
        assert_eq!(revised["items"][0]["model_session"], scope.session);
        let task = context.execute(
            "todo",
            &json!({"action":"add","title":"Follow fixture","finding_id":findings["id"]}),
        )?;
        assert_eq!(
            context.execute("overview", &json!({}))?["case"]["open_todos"][0]["id"],
            task["id"]
        );
        let saved_task = context.execute("case_state", &json!({"todo_id":task["id"]}))?;
        assert_eq!(saved_task["todo"]["provenance"], "model");
        assert_eq!(saved_task["todo"]["model_session"], scope.session);
        let edit = |id: Value| json!({"action":"edit","id":task["id"],"finding_id":id,"description":"Reviewed fixture"});
        assert!(context.execute("todo", &edit(json!(999))).is_err());
        assert_eq!(
            context.execute("case_state", &json!({"todo_id":task["id"]}))?,
            saved_task
        );
        assert_eq!(
            context.execute("todo", &edit(findings["id"].clone()))?["changed"],
            true
        );
        let evidence = context.execute("read", &json!({"id":1,"context":1}))?;
        assert_eq!(evidence["original_status"], "verified");
        assert_eq!(evidence["start_line"], 1);
        let finding_id = findings["id"].as_i64().unwrap();
        context.execute(
            "work_write",
            &json!({"path":"rejected.md",
            "content":format!("Finding [F{finding_id}] cites [E99].")}),
        )?;
        let rejected = context.execute(
            "case_state",
            &json!({"report_review":{"path":"rejected.md"}}),
        )?;
        assert!(
            rejected["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["citation"] == "E99" && item["status"] == "not_found")
        );
        assert!(rejected["review_token"].is_null());
        assert!(!root.join("reports/rejected.md").exists());
        context.execute(
            "work_write",
            &json!({"path":"fixture.md",
            "content":format!("# Synthetic report\n\nFinding [F{finding_id}] cites [E1].")}),
        )?;
        let review = complete_report_review(&mut context, "fixture.md")?;
        let report = context.execute(
            "finalize_report",
            &json!({"title":"Fixture report",
            "path":"fixture.md","review_token":review["review_token"]}),
        )?;
        assert_eq!(report["evidence_count"], 1);
        assert_eq!(report["verified_originals"], 1);
        let written = fs::read_to_string(root.join("reports/fixture.md"))?;
        let stored = state.report_markdown(report["id"].as_i64().unwrap())?;
        assert_eq!(written, crate::report::published_markdown(&stored));
        let companion: Value = serde_json::from_str(&fs::read_to_string(
            root.join("reports/fixture.evidence.json"),
        )?)?;
        assert_eq!(
            companion,
            crate::report::evidence_metadata(&stored).unwrap()
        );
        assert_eq!(companion["case_id"], "fixture-id");
        assert_eq!(
            companion["evidence"][0]["verified_sha256"],
            evidence["sha256"]
        );
        assert!(!written.contains(evidence["sha256"].as_str().unwrap()));
        assert_eq!(crate::report::view_links(&written).len(), 2);
        context.execute(
            "work_write",
            &json!({"path":"no-findings.md",
            "content":"# No finding\n\nThe selected interval contained no matching records."}),
        )?;
        let empty_review = complete_report_review(&mut context, "no-findings.md")?;
        let empty_report = context.execute("finalize_report", &json!({"title":"No finding in this filter",
            "path":"no-findings.md","no_findings":true,"review_token":empty_review["review_token"]}))?;
        assert_eq!(empty_report["no_findings"], true);
        assert_eq!(empty_report["evidence_count"], 0);
        assert_eq!(fs::read_to_string(&source)?, original);

        let draft_path = "notes/staged.md";
        let draft = format!("# Staged\n\nFinding [F{finding_id}] cites (E99).");
        let staged = context.execute("work_write", &json!({"path":draft_path,"content":draft}))?;
        let args = json!({"path":draft_path,"title":"Staged report"});
        let error = context.execute("finalize_report", &args).unwrap_err();
        assert!(
            error
                .downcast_ref::<crate::report::InvalidCitation>()
                .is_some()
        );
        assert_eq!(
            fs::read_to_string(root.join("work").join(draft_path))?,
            draft
        );
        assert!(!root.join("reports").join(draft_path).exists());
        assert_eq!(
            state.report_page(10, None)?["items"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let corrected =
            format!("# Staged\n\nFinding [F{finding_id}] cites [E1]. `[E99]` is an example.");
        context.execute(
            "work_write",
            &json!({"path":draft_path,"content":corrected,"expected_sha256":staged["sha256"]}),
        )?;
        let review = complete_report_review(&mut context, draft_path)?;
        assert_eq!(review["items"][0]["citation"], format!("F{finding_id}"));
        let mut verified_args = args.clone();
        verified_args["review_token"] = review["review_token"].clone();
        verified_args["expected_sha256"] = json!("not-the-reviewed-draft");
        assert!(
            context
                .execute("finalize_report", &verified_args)
                .unwrap_err()
                .to_string()
                .contains("changed since review")
        );
        assert!(!root.join("reports").join(draft_path).exists());
        let updated = context.execute(
            "work_write",
            &json!({"path":draft_path,"content":"\n\nFollow-up remains open — investigation continues.","append":true,
                "expected_sha256":review["draft_sha256"]}),
        )?;
        verified_args["expected_sha256"] = updated["sha256"].clone();
        assert!(context.execute("finalize_report", &verified_args).is_err());
        let review = complete_report_review(&mut context, draft_path)?;
        verified_args["review_token"] = review["review_token"].clone();
        context.execute(
            "edit_node",
            &json!({"id":finding_id,"title":"Finding revised after draft review"}),
        )?;
        assert!(
            context
                .execute("finalize_report", &verified_args)
                .unwrap_err()
                .to_string()
                .contains("cited Findings changed")
        );
        let review = complete_report_review(&mut context, draft_path)?;
        verified_args["review_token"] = review["review_token"].clone();
        let published = context.execute("finalize_report", &verified_args)?;
        let exported = fs::read_to_string(root.join("reports").join(draft_path))?;
        assert_eq!(published["evidence_count"], 1);
        assert_eq!(published["verified_evidence"], 1);
        assert_eq!(crate::report::view_links(&exported).len(), 2);
        let stored = state.report_markdown(published["id"].as_i64().unwrap())?;
        assert_eq!(crate::report::published_markdown(&stored), exported);
        assert_eq!(
            fs::read_to_string(root.join("work").join(draft_path))?,
            format!("{corrected}\n\nFollow-up remains open — investigation continues.")
        );
        assert_eq!(
            crate::report::evidence_metadata(&stored).unwrap()["mechanical_review"]["draft_sha256"],
            updated["sha256"]
        );
        assert!(context.execute("finalize_report", &args).is_err());
        assert_eq!(
            state.report_page(10, None)?["items"]
                .as_array()
                .unwrap()
                .len(),
            3
        );

        context.execute("work_write", &json!({"path":"blocked.md","content":"# No"}))?;
        let blocked_review = complete_report_review(&mut context, "blocked.md")?;
        let external = CaseFiles::new(&root, Some(&inputs))?;
        context.files = &external;
        assert!(
            context
                .execute(
                    "finalize_report",
                    &json!({"title":"Under originals","path":"blocked.md",
            "review_token":blocked_review["review_token"], "no_findings":true})
                )
                .is_err()
        );
        assert!(!inputs.join("blocked.md").exists());

        let saved = context.execute("count", &json!({"text":"sample action","save":true}))?;
        let query_id = saved["query_id"]
            .as_i64()
            .context("Missing saved query ID")?;
        let before = state.findings(None, 10, 0, None)?;
        let invalid = json!({"kind":"fact","title":"Unknown query","body":"Synthetic citation","query_ids":[999]});
        assert!(matches!(
            context
                .execute("finding", &invalid)
                .unwrap_err()
                .downcast_ref::<crate::state::StateItemNotFound>(),
            Some(crate::state::StateItemNotFound::SavedQuery(999))
        ));
        assert_eq!(state.findings(None, 10, 0, None)?, before);
        let query_only = context.execute(
            "finding",
            &json!({"kind":"fact","title":"Saved result supports a count",
            "body":"A synthetic test produced a saved count.","query_ids":[query_id,query_id]}),
        )?;
        let exact = context.execute("case_state", &json!({"finding_id":query_only["id"]}))?;
        let found = &exact["findings"]["items"][0];
        assert_eq!(found["query_ids"], json!([query_id]));
        assert_eq!(found["evidence"], json!([]));
        let preview = context.execute("case_state", &json!({}))?;
        assert_eq!(
            preview["findings"]["items"][0]["query_ids"],
            json!([query_id])
        );

        let original_id = findings["id"].as_i64().unwrap();
        state.review_finding(original_id, "confirm", "analyst", "Checked the fixture")?;
        let edited = context.execute(
            "edit_node",
            &json!({"id":original_id,"query_ids":[query_id]}),
        )?;
        assert_eq!(edited["review_status"], "unreviewed");
        let exact = context.execute("case_state", &json!({"finding_id":original_id}))?;
        assert_eq!(
            exact["findings"]["items"][0]["query_ids"],
            json!([query_id])
        );
        assert_eq!(exact["findings"]["items"][0]["evidence"], json!([1]));

        let inferred = context.execute(
            "finding",
            &json!({"kind":"hypothesis","title":"Count linked from text",
                    "body":format!("The comparison uses [Q{query_id}]. `[Q999]` is literal.")}),
        )?;
        let inferred_id = inferred["id"].as_i64().unwrap();
        let exact = state.finding_page_by_id(inferred_id)?;
        assert_eq!(exact["items"][0]["query_ids"], json!([query_id]));
        assert!(
            context
                .execute(
                    "edit_node",
                    &json!({"id":inferred_id,"replace_query_ids":[],"replace_evidence":[999],
                    "body":"The corrected record was indexed."}),
                )
                .unwrap_err()
                .to_string()
                .contains("evidence record 999 does not exist")
        );
        assert_eq!(state.finding_page_by_id(inferred_id)?, exact);
        assert!(
            context
                .execute(
                    "edit_node",
                    &json!({"id":inferred_id,"replace_query_ids":[],"replace_evidence":[1]}),
                )
                .unwrap_err()
                .to_string()
                .contains("Finding body still cites")
        );
        let corrected = context.execute(
            "edit_node",
            &json!({"id":inferred_id,"kind":"fact","replace_query_ids":[],"replace_evidence":[1],
                    "body":"The corrected observation is in [E1]."}),
        )?;
        assert_eq!(corrected["id"], inferred_id);
        assert_eq!(corrected["kind"], "fact");
        assert_eq!(corrected["evidence"], json!([1]));
        assert_eq!(corrected["query_ids"], json!([]));
        let stale = state.record_finding("finding", "Old stale link", "Original body.", &[999])?;
        assert!(
            context
                .execute(
                    "edit_node",
                    &json!({"id":stale,"title":"An edit with stale evidence"})
                )
                .unwrap_err()
                .to_string()
                .contains("evidence record 999 does not exist")
        );
        let repaired = context.execute("edit_node", &json!({"id":stale,"replace_evidence":[1]}))?;
        assert_eq!(repaired["evidence"], json!([1]));
        Ok(())
    }

    #[test]
    fn before_index_sampling_reads_bounded_ranges_in_a_large_original() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("large.log");
        let mut handle = fs::File::create(&source)?;
        let middle = 1024 * 1024 * 1024;
        handle.set_len(2 * middle)?;
        handle.write_all(b"2026-10-01T00:00:00Z synthetic start\n")?;
        handle.seek(SeekFrom::Start(middle))?;
        handle.write_all(b"middle\n")?;
        drop(handle);
        let cancelled = AtomicBool::new(false);
        let options = ImportOptions::default();
        let sample = ingest::sample_source(&source, &options, middle, 7, &cancelled)?;
        assert_eq!(sample["text"], "middle\n");
        assert_eq!(sample["byte_size"], 2 * middle);
        assert_eq!(sample["next_offset"], middle + 7);
        assert_eq!(sample["complete"], false);
        let preview = ingest::preview_import(&source, &options, &cancelled)?;
        assert_eq!(preview["sampled_bytes"], 65536);
        assert_eq!(preview["sampled_records"], 1);
        assert_eq!(preview["sample_partial_frame_omitted"], true);
        assert_eq!(preview["complete"], false);
        Ok(())
    }

    #[test]
    fn projected_query_and_evidence_use_complete_records_and_preserve_typed_values() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let case = fixture.path().join("case");
        fs::create_dir(&case)?;
        let original = fixture.path().join("source.jsonl");
        let content = format!(
            concat!(
                "{{\"timestamp\":\"2026-10-01T00:00:00Z\",\"padding\":\"{}\",",
                "\"exact\":9007199254740993,\"nested\":{{\"slash/~\":[null,\"seen\"]}},",
                "\"literal.dot\":true,\"payload\":\"{{\\\"status\\\":503}}\"}}\n",
                "{{\"timestamp\":\"2026-10-01T00:01:00Z\",\"exact\":42}}\n",
                "not valid JSON\n{{\"padding\":\"{}\"}}\n{{\"timestamp\":\"{}\"}}\n"
            ),
            "q".repeat(10_000),
            "z".repeat(13_000),
            "u".repeat(4096)
        );
        fs::write(&original, &content)?;
        let cancelled = AtomicBool::new(false);
        let options = ImportOptions {
            max_record_bytes: 12_000,
            ..ImportOptions::default()
        };
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let originals = std::slice::from_ref(&original);
        inventory::refresh(&conn, originals, &options, &cancelled)?;
        ingest::import_with_cancel(&mut conn, originals, &options, &cancelled)?;
        let state = State::open(&case.join("investigation.sqlite"))?;
        let files = CaseFiles::new(&case, None)?;
        let mut pager = EvidencePager::default();
        let mut groups = GroupPager::default();
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut pager,
            groups: &mut groups,
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        let fields = json!([
            "exact",
            "/nested/slash~1~0/0",
            "/nested/slash~1~0/1",
            "literal.dot",
            "missing",
            "padding"
        ]);
        let page = context.execute("query", &json!({"text":"seen", "fields":fields}))?;
        let selected = &page["items"][0];
        let exact: Value = serde_json::from_str(selected["parsed_fields_json"].as_str().unwrap())?;
        assert_eq!(
            exact,
            json!({"exact":9_007_199_254_740_993u64, "/nested/slash~1~0/0":null,
            "/nested/slash~1~0/1":"seen", "literal.dot":true})
        );
        assert_eq!(selected["missing_fields"], json!(["missing"]));
        assert_eq!(selected["omitted_fields"], json!(["padding"]));
        assert!(selected.get("raw").is_none());
        assert_eq!(selected["id"], 1);
        assert_eq!(selected["ref"], "E1");

        let decoding = json!({"id":1,"fields":["/payload/status"],"decode_json":["/payload"]});
        let decoded = context.execute("query", &decoding)?;
        let decoded_read = context.execute("read", &decoding)?;
        for row in [&decoded["items"][0], &decoded_read] {
            assert_eq!(row["parsed_fields"], json!({"/payload/status":503}));
            assert_eq!(row["decode_json_status"], json!({"/payload":"decoded"}));
            assert!(row.get("raw").is_none());
        }
        for tool in ["query", "read"] {
            assert!(
                context
                    .execute(tool, &json!({"id":1,"decode_json":["/payload"]}))
                    .unwrap_err()
                    .to_string()
                    .contains("decode_json requires fields")
            );
        }
        assert!(context.execute("count", &decoding).is_err());

        let result = context.execute(
            "read",
            &json!({"ids":[selected["ref"]],"context":1,"fields":fields}),
        )?;
        let evidence = &result["items"][0];
        assert_eq!(evidence["record_id"], 1);
        assert_eq!(evidence["ref"], "E1");
        assert_eq!(evidence["verification_mode"], "fresh");
        assert_eq!(
            evidence["indexed_sha256"],
            format!("{:x}", Sha256::digest(content.as_bytes()))
        );
        assert_eq!(
            evidence["parsed_fields_json"],
            selected["parsed_fields_json"]
        );
        assert_eq!(evidence["neighbors"][0]["parsed_fields"]["exact"], 42);
        assert_eq!(evidence["neighbors"][0]["ref"], "E2");
        assert!(evidence.get("raw_message").is_none());
        assert!(evidence["neighbors"][0].get("raw_message").is_none());
        let unreadable = context.execute("read", &json!({"ids":[3,4],"fields":fields}))?;
        assert_eq!(unreadable["items"][0]["projection_status"], "parse_failed");
        assert_eq!(
            unreadable["items"][1]["projection_status"],
            "record_truncated"
        );
        assert!(
            context
                .execute("read", &json!({"id":1,"fields":fields,"offset":5}))
                .is_err()
        );
        assert!(
            context
                .execute("query", &json!({"fields":["/invalid~2escape"]}))
                .is_err()
        );
        assert!(
            context
                .execute("count", &json!({"fields":["exact"]}))
                .is_err()
        );
        let naive = context.execute("query", &json!({"id":5,"fields":["exact"]}))?;
        assert_eq!(naive["items"][0]["original_timestamp"], "u".repeat(256));
        assert_eq!(naive["items"][0]["original_timestamp_truncated"], true);

        context.execute("materialize", &json!({"source_id":1,"day":"2026-10-01"}))?;
        fs::remove_file(&original)?;
        let cached = context.execute("query", &json!({"id":1,"fields":fields}))?;
        assert_eq!(
            cached["items"][0]["parsed_fields_json"],
            selected["parsed_fields_json"]
        );
        let receipt = context.execute("read", &json!({"id":1,"fields":fields}))?;
        assert_eq!(
            context.execute("read", &decoding)?["parsed_fields"],
            decoded_read["parsed_fields"]
        );
        assert_eq!(receipt["original_status"], "missing");
        assert_eq!(receipt["verification_mode"], "unverified");
        assert_eq!(
            receipt["parsed_fields_json"],
            selected["parsed_fields_json"]
        );
        assert_eq!(
            context.execute("read", &json!({"id":3,"fields":fields}))?["projection_status"],
            "unavailable"
        );
        Ok(())
    }

    #[test]
    fn batch_reads_return_complete_short_text_or_per_record_continuations() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let original = fixture.path().join("events.log");
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        let text = "a".repeat(320);
        let escaped = "\\".repeat(1700);
        let short = format!("{text}\n").repeat(16);
        fs::write(&original, format!("{short}{escaped}\n{escaped}\n"))?;
        ingest::import(&mut conn, &[original], &ImportOptions::default())?;
        let read = |ids: Vec<usize>| -> Result<Value> {
            let mut page = read_records(
                &conn,
                tool_arguments(json!({"ids":ids}))?,
                &mut EvidencePager::default(),
                &AtomicBool::new(false),
            )?;
            add_read_refs(&mut page);
            Ok(page)
        };
        let all = read((1..=16).collect())?;
        assert_eq!(all["items"].as_array().unwrap().len(), 16);
        assert_eq!(all["items"][15]["raw_message"], text);
        assert!(all["items"][0].get("next_args").is_none());
        let long = read(vec![17, 18])?;
        assert_eq!(
            long["items"][1]["next_args"],
            json!({"id":"E18","offset":256})
        );
        assert!(read((1..=17).collect()).is_err());
        Ok(())
    }

    #[test]
    fn exported_records_are_bounded_cited_and_resume_without_duplicate_rows() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let case = fixture.path().join("case");
        fs::create_dir(&case)?;
        let original = fixture.path().join("source.log");
        let record = format!("2026-10-01T00:00:00Z {}\n", "가".repeat(2200));
        let text = record.repeat(100);
        let sha256 = format!("{:x}", Sha256::digest(text.as_bytes()));
        fs::write(&original, &text)?;
        let cancelled = AtomicBool::new(false);
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let input = std::slice::from_ref(&original);
        inventory::refresh(&conn, input, &ImportOptions::default(), &cancelled)?;
        ingest::import_with_cancel(&mut conn, input, &ImportOptions::default(), &cancelled)?;
        let state = State::open(&case.join("investigation.sqlite"))?;
        let files = CaseFiles::new(&case, None)?;
        let mut pager = EvidencePager::default();
        let mut groups = GroupPager::default();
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut pager,
            groups: &mut groups,
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture-id",
        };
        let read = context.execute("read", &json!({"ids":[1]}))?;
        let first_page = &read["items"][0];
        assert_eq!(first_page["record_id"], 1);
        assert_eq!(first_page["offset_unit"], "unicode_scalars");
        assert_eq!(first_page["next_offset"], 1024);
        let next = context.execute(
            "read",
            &json!({"ids":[first_page["ref"]],"offset":first_page["next_offset"],
            "snapshot":first_page["snapshot"]}),
        )?;
        assert_eq!(next["items"][0]["record_id"], 1);
        assert_eq!(next["items"][0]["offset"], 1024);
        assert_eq!(next["items"][0]["verification_mode"], "snapshot");
        assert_eq!(
            next["items"][0]["raw_message"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            1024
        );
        let stale = context
            .execute(
                "read",
                &json!({"ids":[1],"offset":1024,"snapshot":"expired"}),
            )
            .unwrap_err();
        assert!(matches!(
            stale.downcast_ref::<crate::runtime::EvidencePageError>(),
            Some(crate::runtime::EvidencePageError::SnapshotExpired)
        ));
        assert_eq!(
            context.execute("read", &json!({"ids":[1,"E2"],"offset":0}))?["items"][1]["record_id"],
            2
        );
        assert!(
            context
                .execute("read", &json!({"ids":[1,2],"offset":1024}))
                .unwrap_err()
                .to_string()
                .contains("Use one ID")
        );
        let first_args =
            json!({"path":"first.jsonl","limit":100,"timeline":true,"selector":{"source":1}});
        let first = context.execute("export_records", &first_args)?;
        let first_text = fs::read_to_string(case.join("work/first.jsonl"))?;
        assert!(first_text.len() <= EXPORT_MAX_BYTES);
        assert_eq!(first["byte_limit_reached"], true);
        assert_eq!(first["file"]["bytes"], first_text.len());
        let excerpt: Value = serde_json::from_str(first_text.lines().next().unwrap())?;
        assert_eq!(excerpt["id"], 1);
        assert_eq!(excerpt["case_id"], "fixture-id");
        assert_eq!(excerpt["evidence"]["byte_offset"], 0);
        assert_eq!(excerpt["evidence"]["byte_length"], record.len());
        assert_eq!(excerpt["evidence"]["indexed_sha256"], sha256);
        assert_eq!(excerpt["evidence"]["original_record_truncated"], false);
        assert_eq!(excerpt["capture_status"], "original_excerpt");
        assert_eq!(excerpt["raw_truncated"], true);
        assert!(first.get("items").is_none());
        assert!(context.execute("export_records", &first_args).is_err());
        assert_eq!(
            fs::read_to_string(case.join("work/first.jsonl"))?,
            first_text
        );

        let after = first["next_after_id"]
            .as_i64()
            .context("Missing byte-bound continuation")?;
        let second = context.execute("export_records", &json!({"path":"second.jsonl","limit":100,"timeline":true,"selector":{"source":1},"after_id":after}))?;
        assert_eq!(second["first_record_id"], after + 1);
        assert_eq!(second["last_record_id"], 100);
        assert_eq!(second["next_after_id"], Value::Null);
        assert_eq!(
            first["records"].as_i64().unwrap() + second["records"].as_i64().unwrap(),
            100
        );
        assert_eq!(fs::read_to_string(&original)?, text);

        fs::remove_file(&original)?;
        let unavailable = context.execute(
            "export_records",
            &json!({"path":"missing.jsonl","limit":1,"selector":{"source":1}}),
        )?;
        assert_eq!(unavailable["capture"]["unavailable_excerpts"], 1);
        assert_eq!(unavailable["complete"], false);
        let excerpt: Value =
            serde_json::from_str(&fs::read_to_string(case.join("work/missing.jsonl"))?)?;
        assert_eq!(excerpt["evidence"]["indexed_sha256"], sha256);
        assert_eq!(excerpt["capture_status"], "unavailable");
        assert_eq!(excerpt["raw"], Value::Null);
        Ok(())
    }

    #[test]
    fn materialization_tools_cache_verified_windows_and_keep_evidence_on_failed_eviction()
    -> Result<()> {
        use crate::state::{OperationKind, OperationStatus};

        let fixture = tempfile::tempdir()?;
        let case = fixture.path().join("case");
        fs::create_dir(&case)?;
        let source = fixture.path().join("case.log");
        let original = concat!(
            "2026-10-01T00:00:00Z first event\n",
            "2026-10-01T00:00:01.000000001Z second event\n",
            "2026-10-02T00:00:00Z next day\n",
        );
        fs::write(&source, original)?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancelled = AtomicBool::new(false);
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&source),
            &ImportOptions::default(),
            &cancelled,
        )?;
        let state = State::open(&case.join("investigation.sqlite"))?;
        let files = CaseFiles::new(&case, None)?;
        let mut pager = EvidencePager::default();
        let mut groups = GroupPager::default();
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut pager,
            groups: &mut groups,
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture-id",
        };
        let tools = tools();
        for name in ["materialize", "unmaterialize"] {
            assert!(tools.iter().any(|tool| tool.name == name && tool.mutating));
            assert!(!sqlite_mutation(name));
        }
        assert!(
            context
                .execute(
                    "materialize",
                    &json!({"source_id":1,"day":"2026-10-01","from":"2026-10-01T00:00:00Z"})
                )
                .is_err()
        );
        assert!(
            context
                .execute(
                    "materialize",
                    &json!({"source_id":1,"day":"2026-10-01","max_bytes":1})
                )
                .is_err()
        );
        assert_eq!(
            context.execute("read", &json!({"id":1}))?["materialized"],
            false
        );

        let args = json!({"source_id":1,"day":"2026-10-01"});
        let cached = state.run_operation(
            "cache-utc-day",
            "materialize",
            &args,
            OperationKind::External,
            || context.execute("materialize", &args),
        )?;
        assert_eq!(cached.status, OperationStatus::Completed);
        let cached = cached.result.unwrap();
        assert_eq!(cached["cached_now"], 2);
        assert!(cached["verified_revision"]["sha256"].is_string());
        assert!(cached.get("raw_message").is_none());
        let replay = state.run_operation(
            "cache-utc-day",
            "materialize",
            &args,
            OperationKind::External,
            || panic!("A repeated operation ID must not execute another cache write"),
        )?;
        assert!(replay.replayed);
        assert_eq!(replay.result.unwrap()["cached_now"], 2);
        assert_eq!(
            context.execute("read", &json!({"id":3}))?["materialized"],
            false
        );

        fs::remove_file(&source)?;
        let failed = state.run_operation(
            "evict-missing-original",
            "unmaterialize",
            &args,
            OperationKind::External,
            || context.execute("unmaterialize", &args),
        )?;
        assert_eq!(failed.status, OperationStatus::Failed);
        let retained = context.execute("read", &json!({"id":1}))?;
        assert_eq!(retained["materialized"], true);
        assert_eq!(retained["payload_available"], true);

        fs::write(&source, original)?;
        let evicted = context.execute(
            "unmaterialize",
            &json!({
                "source_id":1,"from":"2026-10-01T09:00:00+09:00","to":"2026-10-01T09:00:01+09:00"
            }),
        )?;
        assert_eq!(evicted["evicted_now"], 1);
        assert_eq!(evicted["source_cached_records"], 1);
        let first = context.execute("read", &json!({"id":1}))?;
        assert_eq!(first["record_id"], 1);
        assert_eq!(first["materialized"], false);
        assert_eq!(first["original_status"], "verified");
        assert_eq!(
            context.execute("read", &json!({"id":2}))?["materialized"],
            true
        );
        assert_eq!(fs::read_to_string(&source)?, original);
        Ok(())
    }

    #[test]
    fn import_options_reject_unknown_or_incompatible_parser_settings() -> Result<()> {
        for malformed in [
            json!({"parser":{"type":"regex","typo":"invalid"}}),
            json!({"parser":{"type":"native","pattern":"ignored"}}),
            json!({"parser":{"type":"delimited","delimiter":","}}),
        ] {
            let result = serde_json::from_value::<ImportConfig>(malformed)
                .map_err(anyhow::Error::from)
                .and_then(|config| config.into_options("fixture", None));
            assert!(result.is_err());
        }
        let valid: ImportConfig =
            serde_json::from_value(json!({"parser":{"type":"regex","pattern":"(?P<user>\\w+)"}}))?;
        assert!(valid.into_options("fixture", None).is_ok());
        Ok(())
    }

    #[test]
    fn agent_import_keeps_unconfirmed_local_time_unknown() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("events.csv");
        fs::write(&source, "clock,event\n2026-12-10 12:00:00,synthetic\n")?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        let state = State::open(&fixture.path().join("investigation.sqlite"))?;
        let cancel = AtomicBool::new(false);
        let mut evidence = EvidencePager::default();
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let operator_options = json!({"parser":{
            "type":"native","timestamp_field":"clock","timestamp_format":"%Y-%m-%d %H:%M:%S","timestamp_offset":"+09:00"
        }});
        inventory::refresh(
            &conn,
            &[source],
            &serde_json::from_value(operator_options.clone())?,
            &cancel,
        )?;
        let mut run = |tool, input: Value| {
            execute(&conn, &state, &scope, tool, &input, &cancel, &mut evidence)
        };
        let trusted = run("preview_import", json!({"id":1}))?;
        assert_eq!(trusted["sampled_unknown_timestamps"], 0);
        let attempted = json!({"id":1,"options":operator_options});
        for tool in ["preview_import", "index_source"] {
            assert!(
                run(tool, attempted.clone())
                    .unwrap_err()
                    .to_string()
                    .contains("cannot set timestamp_offset")
            );
        }
        conn.execute(
            "UPDATE inventory_files SET options_overridden=TRUE WHERE id=1",
            [],
        )?;
        for tool in ["preview_import", "index_source"] {
            assert!(
                run(tool, json!({"id":1}))
                    .unwrap_err()
                    .to_string()
                    .contains("earlier agent settings")
            );
        }
        let unconfirmed = run(
            "preview_import",
            json!({"id":1,"options":{"parser":{
                "type":"native","timestamp_field":"clock","timestamp_format":"%Y-%m-%d %H:%M:%S"
            }}}),
        )?;
        assert_eq!(unconfirmed["sampled_unknown_timestamps"], 1);
        assert_eq!(
            unconfirmed["samples"][0]["fields"]["clock"],
            "2026-12-10 12:00:00"
        );
        assert!(unconfirmed["samples"][0]["timestamp"].is_null());
        Ok(())
    }

    #[test]
    fn operator_clock_distinguishes_settings_from_search_times() -> Result<()> {
        let clock = |offset: &str, statement: &str| {
            operator_clock(
                Some(offset),
                Some(statement.into()),
                "session",
                Some("operator-entry"),
            )
        };
        let config = r#"{"type":"native","timestamp_field":"time","timestamp_offset":"UTC+09:00"}"#;
        assert!(clock("Z", config).is_err());
        assert_eq!(clock("+09:00", config)?.unwrap().0, "+09:00");
        assert_eq!(clock("UTC+09:00", config)?.unwrap().0, "+09:00");
        assert!(
            clock(
                "Z",
                r#"{"timestamp_offset":"UTC-08:00","timestamp_format":"%z"}"#
            )
            .is_err()
        );
        assert!(clock("Z", r#"{"timestamp_format":"%Y-%m-%d %H:%M:%S %z"}"#).is_err());
        assert!(clock("Z", "Investigate between 08:00 and 14:00 UTC.").is_err());
        assert!(clock("Z", "Investigate 08:00-14:00 UTC.").is_err());
        assert!(clock("Z", "Is this UTC? Use source-local time until confirmed.").is_err());
        assert!(clock("+09:00", "Filter after 14:00 UTC+09:00.").is_err());
        assert!(
            clock(
                "Z",
                "The file clock is UTC and the window ends at 14:00 UTC."
            )
            .is_ok()
        );
        assert!(clock("+09:00", "Offsets: +09:00,+08:00").is_err());
        assert!(clock("+09:00", "Offsets: +09:00 +08:00").is_err());
        assert!(clock("+09:00", "Source offset: +09:00.").is_ok());
        assert!(
            clock(
                "+09:00",
                r#"{"type":"regex","pattern":"(?P<time>.*)","timestamp_offset":"+09:00"}"#
            )
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn operator_clock_preserves_embedded_offsets_and_old_evidence() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("events.csv");
        fs::write(
            &source,
            concat!(
                "clock,event\n",
                "2026-12-10 12:00:00,source local\n",
                "2026-12-10T12:00:00+02:00,source offset\n",
            ),
        )?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        crate::reference::register(&conn)?;
        inventory::init(&conn)?;
        let cancel = AtomicBool::new(false);
        inventory::refresh(&conn, &[source], &ImportOptions::default(), &cancel)?;
        let state = State::open(&fixture.path().join("investigation.sqlite"))?;
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut evidence = EvidencePager::default();
        let mut call =
            |tool, args| execute(&conn, &state, &scope, tool, &args, &cancel, &mut evidence);
        let mut options = json!({"id":1,"options":{"parser":{
            "type":"native","timestamp_field":"clock","timestamp_format":"%Y-%m-%d %H:%M:%S"
        }}});
        let old = call("index_source", options.clone())?;
        assert_eq!(old["source_id"], 1);
        assert_eq!(old["unknown_timestamps"], 1);
        let page = call(
            "query",
            json!({"source":1,"sort":"local_timestamp","save":true}),
        )?;
        let saved = call("case_state", json!({"query_id":page["query_id"]}))?;
        let row = &saved["saved_query"]["measurement"]["items"][0];
        assert!(row["local_timestamp"].is_string());
        assert_eq!(row["local_timestamp"], page["items"][0]["local_timestamp"]);
        assert!(row["timestamp"].is_null());
        let zero = call(
            "count",
            json!({"from":"2026-12-10T03:00:00Z","to":"2026-12-10T03:01:00Z"}),
        )?;
        let query_id = zero["query_id"].as_i64().context("Expected saved count")?;
        let saved_before = state.saved_query(query_id)?;

        let parser = &mut options["options"]["parser"];
        parser["timestamp_offset"] = json!("+09:00");
        parser["timestamp_offset_quote"] = json!("The events.csv clock is UTC+09:00.");
        assert!(
            call("preview_import", options.clone())
                .unwrap_err()
                .to_string()
                .contains("operator message")
        );
        let proven = |tool: &str, args: &Value| {
            import_tool(
                &conn,
                tool,
                args,
                scope.session,
                Some("operator-entry"),
                &cancel,
            )
        };
        let preview = proven("preview_import", &options)?;
        let local = &preview["samples"][0];
        assert_eq!(local["timestamp"], "2026-12-10T03:00:00Z");
        assert_eq!(local["original_timestamp"], "2026-12-10 12:00:00");
        assert_eq!(local["timestamp_basis"], "operator_offset");
        let explicit = &preview["samples"][1];
        assert_eq!(explicit["timestamp"], "2026-12-10T10:00:00Z");
        assert_eq!(explicit["timestamp_basis"], "source");

        let replacement = proven("index_source", &options)?;
        assert_eq!(replacement["source_id"], 2);
        assert_eq!(
            replacement["scope_replacements"][0]["previous_source_id"],
            1
        );
        assert_eq!(
            replacement["scope_replacements"][0]["reason"],
            "parser_changed"
        );
        let receipt = call("sources", json!({"source":2}))?;
        assert_eq!(receipt["clock_override"]["offset"], "+09:00");
        assert_eq!(
            receipt["clock_override"]["provenance"],
            json!({
                "session":"fixture","message_id":"operator-entry","quote":"The events.csv clock is UTC+09:00."
            })
        );
        let reopened = call("preview_import", json!({"id":1}))?;
        assert_eq!(reopened["clock_override"], receipt["clock_override"]);
        options["options"]["parser"]["timestamp_offset_quote"] =
            json!("Use +09:00 for the events.csv clock.");
        let repeated = import_tool(
            &conn,
            "index_source",
            &options,
            "later-session",
            Some("later-entry"),
            &cancel,
        )?;
        assert_eq!(repeated["source_id"], 2);
        assert_eq!(repeated["skipped_sources"], 1);
        assert_eq!(
            repeated["options"]["parser"]["timestamp_offset_provenance"],
            receipt["clock_override"]["provenance"]
        );
        let old = call("read", json!({"id":"E1"}))?;
        assert_eq!(old["source_id"], 1);
        assert_eq!(old["original_status"], "verified");
        assert_eq!(state.saved_query(query_id)?, saved_before);

        for quote in [
            "The events.csv clock is not UTC.",
            "The UTC offset is unavailable.",
            "Is this UTC?",
        ] {
            assert!(
                operator_clock(
                    Some("Z"),
                    Some(quote.to_owned()),
                    "fixture",
                    Some("operator-entry")
                )
                .is_err()
            );
        }
        assert!(
            operator_clock(
                Some("Z"),
                Some("The events.csv clock is UTC+01:00.".into()),
                "fixture",
                Some("operator-entry")
            )
            .is_err()
        );
        assert!(
            operator_clock(
                Some("Z"),
                Some("The events.csv clock is UTC.".into()),
                "fixture",
                Some("operator-entry")
            )
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn regrouping_capsules_preserve_ancestor_keys_and_filters() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("case");
        fs::create_dir(&root)?;
        let source = fixture.path().join("events.jsonl");
        fs::write(
            &source,
            concat!(
                "{\"action\":\"login_failed\",\"username\":\"alex\",\"src_ip\":\"192.0.2.1\",\"environment\":\"test\"}\n",
                "{\"action\":\"login_failed\",\"username\":\"alex\",\"src_ip\":\"192.0.2.1\",\"environment\":\"test\"}\n",
                "{\"action\":\"login_failed\",\"username\":\"alex\",\"src_ip\":\"192.0.2.2\",\"environment\":\"test\"}\n",
                "{\"action\":\"login_ok\",\"username\":\"alex\",\"src_ip\":\"192.0.2.1\",\"environment\":\"test\"}\n",
                "{\"action\":\"login_failed\",\"username\":\"alex\",\"src_ip\":\"192.0.2.1\",\"environment\":\"other\"}\n"
            ),
        )?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancelled = AtomicBool::new(false);
        let input = std::slice::from_ref(&source);
        inventory::refresh(&conn, input, &ImportOptions::default(), &cancelled)?;
        ingest::import_with_cancel(&mut conn, input, &ImportOptions::default(), &cancelled)?;
        let state = State::open(&root.join("investigation.sqlite"))?;
        let files = CaseFiles::new(&root, None)?;
        let mut evidence = EvidencePager::default();
        let mut groups = GroupPager::default();
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut evidence,
            groups: &mut groups,
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture-id",
        };
        let by_action = context.execute(
            "group",
            &json!({"source":1,"field":"action","where":{"op":"field","field":"environment","value":"test"}}),
        )?;
        let mut action_bucket = by_action["bucket_scope"].clone();
        action_bucket["key_sha256"] = by_action["items"][0]["key_sha256"].clone();
        assert_eq!(by_action["items"][0]["key"], "login_failed");
        let group_args = json!({"within":action_bucket,"fields":["username","src_ip"]});
        let grouped = context.execute("group", &group_args)?;
        assert_eq!(grouped["items"][0]["count"], 2);
        assert_eq!(grouped["items"][1]["count"], 1);
        assert_eq!(grouped["items"][0]["key_fields"][1]["label"], "192.0.2.1");
        assert_eq!(grouped["membership_replayable"], true);
        let mut selected = grouped["bucket_scope"].clone();
        selected["key_sha256"] = grouped["items"][0]["key_sha256"].clone();
        let count = context.execute("count", &json!({"selector":{"within":selected}}))?;
        assert_eq!(count["records"], 2);
        let selected_records = context.execute("query", &json!({"within":selected}))?;
        assert_eq!(selected_records["items"].as_array().unwrap().len(), 2);
        assert_eq!(selected_records["items"][0]["id"], 1);
        assert_eq!(selected_records["items"][1]["id"], 2);
        assert_eq!(
            context.execute("query", &json!({"source":1,"within":selected}))?,
            selected_records
        );
        let conflict = context
            .execute("query", &json!({"source":2,"within":selected}))
            .unwrap_err();
        assert!(
            conflict
                .to_string()
                .contains("source inherited from within")
        );
        let mut unscoped = selected.clone();
        unscoped["scope"].as_object_mut().unwrap().remove("source");
        assert!(
            context
                .execute("query", &json!({"source":1,"within":unscoped}))
                .is_err()
        );
        let preview = context.execute(
            "classify",
            &json!({"action":"preview","selector":{"within":selected}}),
        )?;
        assert_eq!(preview["records"], 2);
        let through_legacy_shape = context.execute(
            "query",
            &json!({
                "group":grouped["items"][0]["key_sha256"],"group_scope":group_args
            }),
        )?;
        assert_eq!(through_legacy_shape, selected_records);
        Ok(())
    }

    #[test]
    fn read_context_uses_original_order_after_extending_both_sides_of_an_index() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let original = root.join("context.jsonl");
        fs::write(
            &original,
            concat!(
                "{\"timestamp\":\"2026-12-05T00:00:00Z\",\"event\":\"first\"}\n",
                "{\"timestamp\":\"2026-12-03T00:00:00Z\",\"event\":\"previous\"}\n",
                "{\"timestamp\":\"2026-12-01T00:00:00Z\",\"event\":\"center\",\"band\":\"middle\"}\n",
                "{\"timestamp\":\"2026-12-06T00:00:00Z\",\"event\":\"next\",\"band\":\"middle\"}\n",
                "{\"timestamp\":\"2026-12-02T00:00:00Z\",\"event\":\"later\"}\n",
                "{\"timestamp\":\"2026-12-04T00:00:00Z\",\"event\":\"last\"}\n",
            ),
        )?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancelled = AtomicBool::new(false);
        inventory::refresh(&conn, &[original], &ImportOptions::default(), &cancelled)?;
        let state = State::open(&root.join("case.sqlite"))?;
        let files = CaseFiles::new(root, None)?;
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        let middle = context.execute(
            "index_source",
            &json!({"id":1,"options":{"contains":"middle"}}),
        )?;
        assert_eq!(middle["records"], 2);
        assert_eq!(middle["filtered"], 4);
        let read = json!({"id":"E1","context":2});
        let partial = context.execute("read", &read)?;
        assert_eq!(partial["record_id"], 1);
        assert_eq!(partial["start_line"], 3);
        assert_eq!(partial["neighbors"].as_array().unwrap().len(), 1);
        assert_eq!(partial["neighbors"][0]["record_id"], 2);
        let scope = json!({"records":"indexed_only","order":"source_byte_offset"});
        assert_eq!(partial["neighbor_scope"], scope);

        let widened = context.execute("index_source", &json!({"id":1,"options":{}}))?;
        assert_eq!(widened["source_id"], middle["source_id"]);
        assert_eq!(widened["extended_sources"], 1);
        assert_eq!(widened["records"], 4);

        let raw = context.execute("read", &read)?;
        let projected =
            context.execute("read", &json!({"id":"E1","context":2,"fields":["event"]}))?;
        assert_eq!(raw["raw_message"], partial["raw_message"]);
        for result in [&raw, &projected] {
            assert_eq!(result["record_id"], 1);
            assert_eq!(result["neighbor_scope"], scope);
            let neighbors = result["neighbors"].as_array().unwrap();
            let positions: Vec<_> = neighbors
                .iter()
                .map(|neighbor| (&neighbor["record_id"], &neighbor["start_line"]))
                .collect();
            assert_eq!(json!(positions), json!([[3, 1], [4, 2], [2, 4], [5, 5]]));
        }
        assert_eq!(projected["neighbors"][0]["parsed_fields"]["event"], "first");
        for input in [
            json!({"ids":["E2","E1"],"context":1}),
            json!({"ids":["E2","E1"],"context":1,"fields":["event"]}),
        ] {
            let batch = context.execute("read", &input)?;
            let items = batch["items"].as_array().unwrap();
            assert_eq!(items.len(), 2);
            for (item, center, left, right) in [(&items[0], 2, 1, 5), (&items[1], 1, 4, 2)] {
                assert_eq!(item["record_id"], center);
                assert_eq!(item["neighbor_scope"], scope);
                assert_eq!(item["neighbors"][0]["record_id"], left);
                assert_eq!(item["neighbors"][1]["record_id"], right);
                assert_eq!(
                    item["neighbors"][0]["original_status"],
                    raw["original_status"]
                );
            }
        }
        let many = context.execute("read", &json!({"ids":[1,2,3,4],"context":4}))?;
        for item in many["items"].as_array().unwrap() {
            let neighbors = item["neighbors"].as_array().unwrap();
            assert_eq!(neighbors.len(), if item["start_line"] == 1 { 4 } else { 5 });
            assert!(neighbors.iter().all(|n| n.get("neighbors").is_none()));
        }
        let too_many = context
            .execute("read", &json!({"ids":[1,2,3,4,5,1,2],"context":4}))
            .unwrap_err();
        assert!(too_many.to_string().contains("reduce context"));
        assert_eq!(projected["neighbors"][3]["parsed_fields"]["event"], "later");
        Ok(())
    }

    #[test]
    fn nested_path_selector_is_shared_by_tools_and_kept_in_durable_captures() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("nested.jsonl");
        fs::write(
            &source,
            concat!(
                "{\"event\":{\"id\":9007199254740993,\"action\":\"open\"}}\n",
                "{\"event\":{\"id\":9007199254740992,\"action\":\"open\"}}\n",
                "{\"event\":{\"id\":\"9007199254740993\",\"action\":\"open\"}}\n",
                "{\"event\":{\"id\":9007199254740993,\"action\":\"close\"}}\n",
            ),
        )?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        crate::reference::register(&conn)?;
        let cancelled = AtomicBool::new(false);
        inventory::refresh(&conn, &[source], &ImportOptions::default(), &cancelled)?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let files = CaseFiles::new(fixture.path(), None)?;
        let scope = inventory::ReviewScope {
            session: "fixture",
            objective_sha256: "fixture",
        };
        let mut context = Context {
            conn: &conn,
            state: &state,
            scope: &scope,
            cancelled: &cancelled,
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "fixture",
        };
        context.execute("index_source", &json!({"id":1}))?;
        let predicate = json!({"op":"field","path":"/event/id","value_json":"9007199254740993"});
        let filtered = json!({"source":1,"where":predicate});
        let query = context.execute(
            "query",
            &json!({"source":1,"where":predicate,"save":true,"fields":["/event/action"]}),
        )?;
        assert_eq!(query["items"].as_array().unwrap().len(), 2);
        assert_eq!(query["items"][0]["id"], 1);
        assert_eq!(query["items"][1]["id"], 4);
        let count = context.execute("count", &filtered)?;
        assert_eq!(count["records"], 2);
        let group = context.execute(
            "group",
            &json!({"source":1,"where":predicate,"paths":["/event/action"]}),
        )?;
        assert_eq!(group["items"].as_array().unwrap().len(), 2);
        assert_eq!(group["items"][0]["count"], 1);
        let mut within = group["bucket_scope"].clone();
        assert_eq!(within["canonical_where"]["path"], "/event/id");
        within["key_sha256"] = group["items"][0]["key_sha256"].clone();
        assert_eq!(
            context.execute("count", &json!({"within":within,"save":false}))?["records"],
            1
        );
        let preview =
            context.execute("classify", &json!({"action":"preview","selector":filtered}))?;
        assert_eq!(preview["required_evidence_ids"], json!([1, 4]));
        let decision = context.execute("classify", &json!({"action":"set","selector":filtered,"status":"benign",
            "reason":"The selected fixture events were expected.","evidence":preview["required_evidence_ids"],"review":preview["review"]}))?;
        assert_eq!(decision["records"], 2);
        for (tool, measured, count) in [
            ("query", &query, 2),
            ("count", &count, 2),
            ("group", &group, 2),
        ] {
            let saved = context.execute("case_state", &json!({"query_id":measured["query_id"]}))?;
            assert_eq!(saved["saved_query"]["result_count"], count);
            let mut replay = saved["saved_query"]["selector"].clone();
            assert_eq!(replay["where"], predicate);
            replay["save"] = json!(false);
            let replayed = context.execute(tool, &replay)?;
            assert_eq!(
                replayed.get("items").or_else(|| replayed.get("records")),
                measured.get("items").or_else(|| measured.get("records"))
            );
        }
        Ok(())
    }

    #[test]
    fn group_replay_preserves_filters_and_rejects_ambiguous_modes() -> Result<()> {
        let scope = json!({
            "text": "sample", "source": 3,
            "from": "2026-10-01T00:00:00Z", "to": "2026-10-02T00:00:00Z",
            "field": "user"
        });
        let digest = "b".repeat(64);
        let request: QueryArgs = serde_json::from_value(json!({
            "group": digest, "group_scope": scope, "after_id": 7,
        }))?;
        assert_eq!(request.after_id, Some(7));
        let search = request.selector()?;
        assert_eq!(search.text.as_deref(), Some("sample"));
        assert_eq!(search.source, Some(3));
        assert_eq!(search.from.as_deref(), Some("2026-10-01T00:00:00Z"));
        assert_eq!(search.to.as_deref(), Some("2026-10-02T00:00:00Z"));
        let group = search.group.context("Group key was not preserved")?;
        assert_eq!(group.key_sha256, digest);
        assert!(matches!(group.mode, GroupMode::Field { field } if field == "user"));

        for args in [
            json!({"group_scope": scope}),
            json!({"group": digest, "group_scope": scope, "source": 4}),
            json!({"group": digest, "group_scope": {"field":"user", "exact":true}}),
        ] {
            let request: QueryArgs = serde_json::from_value(args)?;
            assert!(request.selector().is_err());
        }

        let legacy: QueryArgs = serde_json::from_value(json!({"group": digest}))?;
        assert!(matches!(
            legacy.selector()?.group.unwrap().mode,
            GroupMode::Normalized
        ));
        Ok(())
    }
}
