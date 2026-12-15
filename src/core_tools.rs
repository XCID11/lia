use crate::{
    case_files::{
        CaseFiles, WORK_LINE_READ_BYTES, WORK_SPAN_EDITS, WorkEdit, WorkEditError,
        WorkLineReplacement, WorkReadTarget, WorkSpanReplacement, report_evidence_name,
    },
    core::tool_arguments,
    coverage, ingest, inventory, materialize, projection,
    query::{
        self, BucketSelection, GroupMode, Predicate, RecordOrder, RecordStatus, Search,
        TimeInterval,
    },
    report::{
        self, Citations, FOOTER_PREFIX, FOOTER_SUFFIX, FOOTER_VERSION, MAX_CITATION_FIX_REFERENCES,
    },
    report_measurement::{self, ReportPosition},
    report_receipt::{Receipt, Reviews},
    report_review::ReviewScope,
    runtime::{
        EvidencePager, evidence_page, finding_scope, utc_day_window, with_inventory_coverage,
    },
    state::{
        CaseStateQuery, CitationEdit, MAX_REPORT_BYTES, MAX_STORED_REPORT_BYTES, NodeCitations,
        NodeEdit, OperationUncertain, State,
    },
};
use anyhow::{Context as _, Result, bail, ensure};
use chrono::{DateTime, NaiveDate, Utc};
use duckdb::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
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

mod catalog;
mod checkpoint;
mod import;
mod read_guidance;
mod report_format;

pub(crate) use catalog::{sqlite_mutation, tools};
use import::{import_tool, source_schema};

pub(crate) struct Context<'a> {
    pub(crate) conn: &'a Connection,
    pub(crate) state: &'a State,
    pub(crate) session: &'a str,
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
            "case_state"
                if crate::architecture::enabled("state") && args.get("answers_for").is_some() =>
            {
                return checkpoint::recover(self, args, &protected);
            }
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
                let max_limit = WORK_LINE_READ_BYTES;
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
                    _ => bail!(
                        "Invalid arguments: use start_line with line_count for lines. Use offset alone for UTF-8 bytes or anchor alone for a literal."
                    ),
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
                let rendered = report_measurement::render_for_review(
                    self.conn,
                    self.state,
                    &draft,
                    self.cancelled,
                )?;
                let markdown = rendered.markdown.as_ref();
                let citations = Citations::parse(markdown)?;
                let draft_sha256 = crate::report_review::draft_sha256(&draft);
                let rendered_sha256 = crate::report_review::draft_sha256(markdown);
                let scope = ReviewScope::read(self.state, &citations)?;
                let scope_sha256 = scope.sha256()?;
                if let Some(expected) = input.expected_sha256.as_deref() {
                    ensure!(
                        draft_sha256 == expected,
                        "The report draft changed since review. Review the current draft again."
                    );
                }
                let receipt = self.reviews.completed(
                    self.state,
                    self.session,
                    &input.path,
                    crate::report_receipt::ReviewRevision {
                        draft_sha256: &draft_sha256,
                        scope_sha256: &scope_sha256,
                        rendered_sha256: &rendered_sha256,
                        content_sha256: &citations.content_sha256(markdown),
                    },
                )?;
                let path = input.path.clone();
                let published =
                    self.publish_report(input, &rendered, citations, scope, receipt, &protected)?;
                checkpoint::partial(
                    self.files,
                    &path,
                    &draft,
                    checkpoint::Stage::Superseded,
                    &protected,
                );
                return Ok(published);
            }
            "report_review" => return self.review_report(args, &protected),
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
                self.session,
                operator_message_id,
                self.cancelled,
            )
        } else {
            execute(
                self.conn,
                self.state,
                self.session,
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
            (_, _, Some(_), None, None) => bail!(
                "Invalid arguments: for a literal edit send only path, expected_sha256 and replace (old, new). Remove content and append."
            ),
            _ => bail!(
                "Invalid arguments: choose one of content, replace, replace_lines or citation_fixes. Omit top-level content and append for partial edits."
            ),
        }?;
        if let Some(digest) = result["sha256"].as_str() {
            self.reviews.changed(&input.path, digest);
        }
        if let Some(fixes) = input.citation_fixes {
            result["citation_fixes_applied"] = json!(fixes.len());
        }
        checkpoint::after_write(self, &input.path, &mut result, protected);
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
        crate::case_files::validate_work_sha256(path, expected)?;
        let draft = self.files.read_report_draft(path, protected)?;
        ensure!(
            crate::report_review::draft_sha256(&draft).eq_ignore_ascii_case(expected),
            WorkEditError::changed_revision(path)
        );
        let rendered =
            report_measurement::render_for_review(self.conn, self.state, &draft, self.cancelled)?;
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
        // A check request already reports warnings from the start. An
        // explicit zero can accompany checks, never a warning continuation.
        let first_warnings = request.warning_offset == Some(0)
            && !request.checks.is_empty()
            && request.detail.is_none()
            && request.snapshot.is_none()
            && request.resolve_checks.is_empty();
        if first_warnings {
            request.warning_offset = None;
        }
        let only = |allowed: &[&str]| {
            options.keys().all(|key| {
                (first_warnings && key == "warning_offset") || allowed.contains(&key.as_str())
            })
        };
        ensure!(
            request.detail.is_some() || !options.contains_key("expected_detail_sha256"),
            "Omit expected_detail_sha256 except when paging one F or Q with detail. Use expected_sha256 for the draft."
        );
        if options.contains_key("recheck") {
            ensure!(
                request.recheck
                    && only(&["path", "snapshot", "expected_sha256", "recheck"])
                    && request.expected_sha256.is_some()
                    && request.snapshot.is_some(),
                "Copy recheck_args alone to repeat previous successful checks on this revision. Send only path to refresh."
            );
        } else if options.contains_key("retry_decode") {
            ensure!(
                only(&[
                    "path",
                    "snapshot",
                    "expected_sha256",
                    "retry_decode",
                    "decode_json"
                ]) && request.snapshot.is_some()
                    && request.expected_sha256.is_some()
                    && !request.retry_decode.is_empty()
                    && !request.decode_json.is_empty(),
                "Copy the complete retry_decode next_args alone. To refresh them, send only path."
            );
        } else if request.warning_offset.is_some() {
            ensure!(
                only(&["path", "warning_offset", "expected_sha256"]),
                "Invalid arguments: omit warning_offset when submitting checks. To page warnings, copy citation_warning_next_args alone."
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
                "Invalid arguments: remove detail and submit the checks first. To inspect one F or Q separately, send only path and detail, then copy next_args."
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
                "Invalid arguments: omit fields, restart and offset when updating checks. For a fresh review send path and checks without add_checks."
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
        let rendered =
            report_measurement::render_for_review(self.conn, self.state, &draft, self.cancelled)?;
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
        let citations = Citations::scan(markdown);
        let scope_sha256 = ReviewScope::read(self.state, &citations)?.sha256()?;
        // An edit invalidates the live review. Preserve a small, explicitly
        // revision-bound set of new checks for a fresh review on confirmation.
        // Replacements and resolutions must stay tied to their prior audit.
        let new_checks = request.add_checks
            && request.snapshot.is_none()
            && request.expected_sha256.is_some()
            && request.resolve_checks.is_empty()
            && (1..=crate::report_review::MAX_CHECKS).contains(&request.checks.len())
            && request.checks.iter().all(|check| check.check_id.is_none());
        let mut page = self.reviews.page(
            self.state,
            self.session,
            request,
            crate::report_receipt::ReviewRevision {
                draft_sha256: &draft_sha256,
                scope_sha256: &scope_sha256,
                rendered_sha256: &rendered_sha256,
                content_sha256: &citations.content_sha256(markdown),
            },
            read,
        )?;
        if new_checks
            && page["review_state"] == "restart_required"
            && page["recovery_reason"] == "snapshot_unavailable"
        {
            let mut retry = options.clone();
            retry.remove("add_checks");
            retry.insert("restart".into(), json!(true));
            page["field_check_guidance"] = json!(
                "No checks were applied. Confirm the claims still apply. Start a fresh review with checks and any decode_json paths, omitting add_checks."
            );
            if serde_json::to_vec(&retry)?.len() <= 2048 {
                page["next_args"] = Value::Object(retry);
            }
        }
        if page["publishable"] == true {
            page["fenced_blocks"] = report_format::fences(markdown);
        }
        if let Some(answers) = &rendered.answer_assembly {
            page["rendered_changes"]["answer_assembly"] = answers.audit.clone();
        }
        if let Some(path) = page["path"].as_str() {
            checkpoint::partial(
                self.files,
                path,
                &draft,
                checkpoint::Stage::Reviewed(&page),
                protected,
            );
        }
        Ok(page)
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
                .find(|c| c.token == token && c.session == self.session)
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
            return self.groups.page(self.conn, self.session, &token, offset);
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

        let ranked = query::ranked_groups(
            self.conn,
            &search,
            &mode,
            GROUP_CAPTURE_ROWS,
            offset,
            query::GroupReviewCounts::Unavailable,
            save,
        )?;
        let coverage = ranked.coverage(self.conn, &search, &mode)?;
        let coverage = with_inventory_coverage(self.conn, &search, coverage)?;
        let mut capture = GroupCapture {
            token: crate::core::secret()?,
            session: self.session.to_owned(),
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
            if matches!(persistence, AggregatePersistence::Saved { .. }) && !ranked.tail.is_empty()
            {
                let limit = ranked.tail.len();
                // Optional live labels cannot invalidate a saved measurement.
                if let Ok(page) =
                    query::group_page(self.conn, &capture.mode, ranked.tail, limit, 0, json!({}))
                {
                    add_tail_preview(&page, &mut first);
                }
            }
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
        rendered: &report_measurement::RenderedReport<'_>,
        citations: Citations,
        scope: ReviewScope,
        review: Receipt<'_>,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        ensure!(
            !args.title.trim().is_empty() && args.title.len() <= 512,
            "Report title must be 1–512 bytes"
        );
        let markdown = rendered.markdown.as_ref();
        ensure!(
            !markdown.trim().is_empty() && markdown.len() <= MAX_REPORT_BYTES,
            "Report Markdown is empty or exceeds its size limit"
        );
        citations.validate_publication(args.no_findings)?;
        let direct_evidence = &citations.ids.evidence;
        let search = args
            .scope
            .map(QueryArgs::unpaged_selector)
            .transpose()?
            .unwrap_or_default();
        let mut budget = report::CitationBudget::default();
        let mut findings = Vec::new();
        for (&id, found) in &scope.findings {
            ensure!(!found.is_null(), "Finding {id} does not exist");
            let snapshot = report::finding_snapshot(id, found);
            budget.stored(&snapshot)?;
            findings.push(snapshot);
        }
        let mut queries = Vec::new();
        for &id in &scope.queries {
            let query = report::saved_query_evidence(self.state, id)?;
            budget.capture(&query)?;
            queries.push(query);
        }
        let query_count = queries.len();
        let mut evidence = Vec::new();
        let mut verified = 0;
        let mut verified_sources = BTreeSet::new();
        let mut unchanged_originals = BTreeSet::new();
        let mut changed_evidence_ids = Vec::new();
        let mut unverified_evidence_ids = Vec::new();
        let ids = scope.evidence.iter().copied().collect::<Vec<_>>();
        let samples = if crate::report_claims::needs_samples(markdown) {
            ingest::read_citation_spans(
                self.conn,
                &ids,
                crate::report_claims::SAMPLE_BYTES,
                self.cancelled,
            )?
        } else {
            ingest::read_citation_metadata(self.conn, &ids, self.cancelled)?
        };
        for citation in &samples {
            let reviewed = review.reviewed_original(citation.record_id)?;
            let current = crate::report_review::evidence_audit(citation);
            let changed = reviewed != &current;
            if changed {
                changed_evidence_ids.push(citation.record_id);
            }
            let authentic = current.is_verified();
            verified += usize::from(authentic);
            if authentic {
                verified_sources.insert(citation.source_id);
                if !changed {
                    unchanged_originals.insert(citation.record_id);
                }
            } else {
                unverified_evidence_ids.push(citation.record_id);
            }
            let item = json!({
                "record_id": citation.record_id,"source_id":citation.source_id,"path":citation.path,
                "indexed_sha256":current.indexed_sha256,"verified_sha256":current.verified_sha256,
                "original_status":current.original_status,"materialized":current.materialized,
                "offset_space":citation.offset_space,"byte_offset":citation.byte_offset,"byte_length":citation.byte_length,
                "start_line":citation.start_line,"end_line":citation.end_line,
                "reviewed_original":reviewed,"original_state_changed_since_review":changed,
            });
            budget.stored(&item)?;
            evidence.push(item);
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
        if let Some(answers) = &rendered.answer_assembly {
            answers.validate_publication(&unchanged_originals)?;
            details["answer_assembly"] = answers.audit.clone();
        }
        details["published_body_sha256"] = json!(crate::report_review::draft_sha256(markdown));
        let mut audit = serde_json::to_value(review)?;
        let mut matched = crate::report_receipt::FieldMatches::default();
        if let Some(checks) = audit["checks"].as_array_mut() {
            let mut current = 0;
            let mut passed = 0;
            let mut cached_matches = 0;
            let mut indexed_clock_matches = 0;
            let verified = |id: &Value| {
                id.as_i64()
                    .is_some_and(|id| unchanged_originals.contains(&id))
            };
            for check in checks {
                let at_review = check["checked_current_revision"] == true;
                let clock = check["actual_origin"] == "indexed_clock";
                let matching = at_review && check["status"] == "match";
                // Identical missing-source states are not proof of an original.
                // A comparison needs both original records at both points in time.
                let at_publication = at_review
                    && !clock
                    && check["content_origin"] == "verified_original"
                    && verified(&check["record_id"])
                    && (check["expected"]["evidence_id"].is_null()
                        || verified(&check["expected"]["evidence_id"]));
                check["checked_current_original_at_publication"] = json!(at_publication);
                if check["resolution"]["scope"] == "original_quote_only" {
                    ensure!(
                        at_publication,
                        "Quoted original changed. Restart report_review and verify the quote again."
                    );
                }
                if at_publication && matching {
                    matched.include(check);
                }
                current += usize::from(at_publication);
                passed += usize::from(at_publication && matching);
                cached_matches +=
                    usize::from(matching && !clock && check["content_origin"] == "cached_excerpt");
                indexed_clock_matches += usize::from(matching && clock);
            }
            audit["current_check_count_at_publication"] = json!(current);
            audit["current_passed_checks_at_publication"] = json!(passed);
            audit["current_cached_matches"] = json!(cached_matches);
            audit["current_indexed_clock_matches"] = json!(indexed_clock_matches);
        }
        audit["evidence_state_changes"] = json!(changed_evidence_ids.len());
        details["verification_scope"] = matched.summary(ids.len(), verified);
        let claims = crate::report_claims::Ledger::inspect(
            self.conn,
            self.state,
            markdown,
            &citations,
            &scope,
            &samples,
            &changed_evidence_ids.iter().copied().collect(),
        )?;
        details["claim_ledger"] = serde_json::to_value(claims)?;
        details["verification_scope"]["claims"] = details["claim_ledger"]["summary"].clone();
        if let Some(warning) = audit.get("quote_warning") {
            details["verification_scope"]["quote_warning"] = warning.clone();
        }
        audit["unverified_at_publication"] = json!(unverified_evidence_ids.len());
        details["mechanical_review"] = audit;
        let evidence_json = report::encode_evidence(&details)?;
        report::retain_query_references(&mut details);
        let footer = serde_json::to_string(&details)?;
        let full_report = format!("{markdown}{FOOTER_PREFIX}{footer}{FOOTER_SUFFIX}");
        ensure!(
            full_report.len() <= MAX_STORED_REPORT_BYTES,
            report::REPORT_TOO_LARGE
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
        receipt["verification_scope"] = details["verification_scope"].clone();
        if let Some(totals) =
            details["mechanical_review"]["coverage"]["claim_checks_at_review"].get("totals")
        {
            receipt["claim_checks_at_review"] = totals.clone();
        }
        for field in [
            "evidence_state_changes",
            "unverified_at_review",
            "unverified_at_publication",
        ] {
            receipt[field] = details["mechanical_review"][field].clone();
        }
        for (field, mut ids) in [
            ("changed_evidence_ids", changed_evidence_ids),
            ("unverified_evidence_ids", unverified_evidence_ids),
        ] {
            if ids.len() > ingest::MAX_EVIDENCE_IDS {
                receipt[format!("{field}_omitted")] = json!(ids.len() - ingest::MAX_EVIDENCE_IDS);
                ids.truncate(ingest::MAX_EVIDENCE_IDS);
            }
            receipt[field] = json!(ids);
        }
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

pub(crate) fn aggregate_revision(
    conn: &Connection,
    state: &State,
    classified: bool,
) -> Result<Value> {
    let batch: i64 = conn.query_row(
        "SELECT coalesce(max(id),0) FROM import_batches",
        [],
        |row| row.get(0),
    )?;
    let mut revision = state.aggregation_revision(classified)?;
    revision["max_batch_id"] = json!(batch);
    Ok(revision)
}

// Keep display guidance out of the measurement and its deduplication key.
fn explain_count_scope(result: &mut Value, id: Option<i64>) {
    if let Some(id) = id {
        result["count_guidance"] = json!(format!(
            "The id filter limits this count to E{id} alone. For a whole file, omit id and set source to the indexed source ID."
        ));
    }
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
    if saved["kind"] == "count" {
        let record = saved["selector"]["id"].as_i64();
        explain_count_scope(&mut saved["measurement"], record);
    }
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
    filters.retain(|_, value| !value.is_null());
    Ok(replay)
}

fn field_label(row: &Value) -> (Option<&str>, Option<&str>) {
    if let Some([part]) = row["key_fields"].as_array().map(Vec::as_slice) {
        (part["label"].as_str(), part["field_type"].as_str())
    } else {
        (row["key"].as_str(), row["key_type"].as_str())
    }
}

fn add_tail_preview(page: &Value, first: &mut Value) {
    let Some(outside) = first["capture_range"]["groups_after"].as_u64() else {
        return;
    };
    // Reserve space for accounting and count escaped bytes, including separators.
    let mut budget = 3 * 1024 - 256;
    let mut items = Vec::new();
    for row in page["items"].as_array().into_iter().flatten() {
        let (Some(key), Some(kind)) = field_label(row) else {
            continue;
        };
        let Some(id) = row["representative_id"].as_i64() else {
            continue;
        };
        if row["key_truncated"] == true || key.len() > 96 {
            continue;
        }
        let item = json!({"key":key,"key_type":kind,"count":row["count"],"ref":format!("E{id}")});
        let bytes = item.to_string().len() + 1;
        if bytes <= budget {
            items.push(item);
            budget -= bytes;
        }
    }
    first["tail_preview"] = json!({
        "saved":false, "order":"count_asc_then_representative_id_desc",
        "groups_outside_capture":outside, "shown":items.len(),
        "omitted":outside - items.len() as u64, "items":items
    });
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
        let (key, kind) = field_label(row);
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
                    "undated_records" => value.as_u64().is_some_and(|count| count > 0),
                    _ => !value.is_null(),
                });
            }
        }
    }
    let result = data.as_object_mut().expect("group result is a JSON object");
    result.remove("scope");
    if !details {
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

// One observed schema example per page, outside the saved measurement.
// Strip per-record copies before attaching overlapping neighbor windows.
fn take_field_hint(items: &mut [Value]) -> Option<Value> {
    let mut first = None;
    for item in items {
        if let Some(mut hint) = item
            .as_object_mut()
            .and_then(|row| row.remove("field_hint"))
            && first.is_none()
            && let Some(id) = item
                .get("record_id")
                .or_else(|| item.get("id"))
                .and_then(Value::as_i64)
        {
            hint["ref"] = json!(format!("E{id}"));
            first = Some(hint);
        }
    }
    first
}

fn model_query_page(mut data: Value, details: bool, projected: bool) -> Value {
    if let Some(items) = data["items"].as_array_mut() {
        let hint = take_field_hint(items);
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
                    "raw_truncated" | "parsed_fields_truncated" | "parsed_fields_deferred" => {
                        *value == true
                    }
                    "parse_failed" => *value != false,
                    "original_timestamp" => !value.is_null(),
                    _ => true,
                });
            }
        }
        if let Some(hint) = hint {
            data["field_hint"] = hint;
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
    #[serde(default)]
    checks: Vec<crate::report_review::FieldCheck>,
    #[serde(default)]
    decode_json: Vec<String>,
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
    #[serde(default)]
    checks: Vec<crate::report_review::FieldCheck>,
    #[serde(default)]
    decode_json: Vec<String>,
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
    #[serde(default)]
    no_findings: bool,
}

pub(crate) fn count_args(mut input: Value) -> Result<(Search, bool, Option<Vec<String>>)> {
    let patterns = input
        .as_object_mut()
        .context("Count arguments must be an object")?
        .remove("patterns")
        .filter(|value| !value.is_null())
        .map(tool_arguments)
        .transpose()?;
    let mut query: QueryArgs = tool_arguments(input)?;
    let details = query.details.take().unwrap_or_default();
    Ok((query.unpaged_selector()?, details, patterns))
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
    offset: Option<usize>,
    after_id: Option<i64>,
    sort: Option<QuerySort>,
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
    fn record_order(&self) -> RecordOrder {
        match self.sort {
            Some(QuerySort::Timestamp) => RecordOrder::Utc,
            Some(QuerySort::LocalTimestamp) => RecordOrder::Local,
            Some(QuerySort::Id) | None => RecordOrder::Id,
        }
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
                    && self.local_to.is_none(),
                "Use within to inherit source, time and group conditions, then add where or classification filters if needed"
            );
            return bucket_search(within, self.source, self.predicate, self.classification);
        }
        let mut search = Search {
            text: self.text,
            source: self.source,
            id: self.id,
            from: self.from,
            to: self.to,
            local_from: self.local_from,
            local_to: self.local_to,
            predicate: self.predicate,
            ..Default::default()
        };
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

fn bucket_search(
    within: BucketSelection,
    source: Option<i64>,
    predicate: Option<Predicate>,
    classification: Option<Vec<RecordStatus>>,
) -> Result<Search> {
    let mut search = within.selector(predicate)?;
    ensure!(
        source.is_none_or(|id| search.source == Some(id)),
        "The source must match the source inherited from within. Omit source to use the bucket's scope."
    );
    search.restrict_classification(classification)?;
    Ok(search)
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
                    && self.from.is_none()
                    && self.to.is_none()
                    && self.local_from.is_none()
                    && self.local_to.is_none(),
                "Use within to inherit source, time and group conditions, then add where or classification filters if needed"
            );
            let search = bucket_search(within, self.source, self.predicate, self.classification)?;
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
    source: Option<i64>,
    #[serde(default)]
    schema: bool,
    #[serde(default)]
    timeline: bool,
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

fn execute(
    conn: &Connection,
    state: &State,
    session: &str,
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
            data["inventory"] =
                with_review_scope(session, input.objective.as_deref(), |review| match review {
                    Some(review) => inventory::scoped_stats(conn, review),
                    None => inventory::stats(conn),
                })?;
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
            with_review_scope(session, input.objective.as_deref(), |review| {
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
            with_review_scope(session, input.objective.as_deref(), |review| match review {
                Some(review) => inventory::inspect_scoped(conn, input.id, review),
                None => inventory::inspect_small(conn, input.id),
            })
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
            import_tool(conn, tool, args, session, None, cancelled)
        }
        "source_no_finding" => {
            let input: SourceReviewArgs = tool_arguments(args.clone())?;
            let objective_sha256 = review_objective_sha256(&input.objective)?;
            let review = inventory::ReviewScope {
                session,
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
                args.get("timeline").is_none(),
                "Use sort with id, timestamp or local_timestamp for order. Put RFC3339 bounds in from or to."
            );
            let (replay, save) = save_selection(args, false)?;
            let mut query: QueryArgs = tool_arguments(replay.clone())?;
            let offset = query.offset.unwrap_or_default();
            let after_id = query.after_id;
            let sort = query.record_order();
            let limit = query.limit.unwrap_or(QUERY_PAGE_SIZE);
            ensure!(
                (1..=QUERY_MAX_PAGE_SIZE).contains(&limit),
                "Invalid arguments: query limit must be 1–{QUERY_MAX_PAGE_SIZE}. For more rows pass next_after_id as after_id with the same filters and sort."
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
            let (mut search, details, patterns) = count_args(replay.clone())?;
            let _filter = coverage::prepare_filter(conn, state, &mut search)?;
            let measured = match patterns {
                Some(patterns) => query::count_literal_patterns(conn, &search, &patterns)?,
                None => query::count_records(conn, &search)?,
            };
            let mut result = with_inventory_coverage(conn, &search, measured)?;
            // Keep the field diagnostics that informed a zero count with its
            // saved selector. A missing column can also return no matches.
            let exact_no_matches = result["records"] == 0 && result["complete"] == true;
            if exact_no_matches {
                explain_fields(
                    conn,
                    &search,
                    None,
                    RecordOrder::Id,
                    true,
                    cancelled,
                    &mut result,
                );
            }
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
                if let Some(id) = result["query_id"].as_i64()
                    && crate::report_measurement::complete_zero(&result)
                {
                    result["measurement_insert"] =
                        json!({"zero":format!("{{{{lia:zero Q{id}}}}}")});
                }
            }
            if !details {
                compact_model_coverage(&mut result);
            }
            explain_count_scope(&mut result, search.id);
            if !exact_no_matches {
                explain_fields(
                    conn,
                    &search,
                    None,
                    RecordOrder::Id,
                    false,
                    cancelled,
                    &mut result,
                );
            }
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
            let verified = crate::report_review::check_observation(
                conn,
                &input.evidence,
                input.checks,
                &input.decode_json,
                cancelled,
            )?;
            let id = state.record_model_finding(
                &input.kind,
                &input.title,
                &input.body,
                NodeCitations {
                    records: &input.evidence,
                    queries: &input.query_ids,
                },
                session,
            )?;
            let mut saved = json!({"id": id, "review_status": "unreviewed",
                "evidence":input.evidence, "narrative_assessed_by_core":false});
            if verified.is_null() && !input.evidence.is_empty() {
                saved["check_guidance"] = json!(
                    "No field checks submitted. For an attribution, verify the actor, target and outcome separately. Check a shared identifier on both records for a link. Use checks in lia_edit_node when correcting this Finding or in lia_report_review before publication."
                );
            }
            attach_observation_checks(&mut saved, verified);
            Ok(saved)
        }
        "entity" => {
            let input: EntityArgs = tool_arguments(args.clone())?;
            validate_evidence(conn, &input.evidence)?;
            let id = state.record_model_entity(
                &input.kind,
                &input.title,
                &input.body,
                &input.evidence,
                session,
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
                session,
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
            ensure!(
                category == "finding" || (input.checks.is_empty() && input.decode_json.is_empty()),
                "Only Findings accept checks and decode_json."
            );
            let mut verified = Value::Null;
            let mut saved = state.edit_node(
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
                &pi_actor(session),
                |records| {
                    query::validate_evidence(conn, records)?;
                    verified = crate::report_review::check_observation(
                        conn,
                        records,
                        input.checks,
                        &input.decode_json,
                        cancelled,
                    )?;
                    Ok(())
                },
            )?;
            attach_observation_checks(&mut saved, verified);
            Ok(saved)
        }
        "edit_relation" => {
            let input: EditRelationArgs = tool_arguments(args.clone())?;
            validate_evidence(conn, &input.evidence)?;
            state.edit_relation(
                input.id,
                input.note.as_deref(),
                &input.evidence,
                &pi_actor(session),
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
                    let id = state.record_model_todo(&title, &description, finding_id, session)?;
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
                        &pi_actor(session),
                    )
                }
            }
        }
        "classify" => classify(
            conn,
            state,
            session,
            tool_arguments(args.clone())?,
            cancelled,
        ),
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

// Suggest an alternative to paging through a long raw record. Only inspect
// the verified capture already in memory. Parsing is optional and bounded,
// so a hint can never prevent the analyst from reading the original.
fn raw_read_hint(conn: &Connection, record: &ingest::Evidence) -> Option<Value> {
    if !crate::runtime::verified_payload(record) || record.raw_message.len() > 64 * 1024 {
        return None;
    }
    let parsed = projection::EvidenceProjection::default()
        .fields(conn, record)
        .ok()?
        .ok()?;
    let object = parsed.as_object()?;
    let hint = projection::object_hint(object, "")?;
    let candidates = hint["possible_json_strings"].as_array()?;
    let fields = candidates
        .iter()
        .chain(hint["available_paths"].as_array()?)
        .take(projection::MAX_FIELDS)
        .collect::<Vec<_>>();
    let mut args = json!({"id":format!("E{}", record.record_id),"fields":fields});
    if !candidates.is_empty() {
        args["decode_json"] =
            json!(&candidates[..candidates.len().min(projection::MAX_DECODE_JSON_PATHS)]);
    }
    Some(json!({"read_args":args,"omitted_keys":object.len()-fields.len()}))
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
            let mut pages = records
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    evidence_page(item, 0, if i < centers { primary_limit } else { 192 })
                })
                .collect::<Result<Vec<_>>>()?;
            if let Some(index) = pages[..centers]
                .iter()
                .position(|page| page["next_offset"].is_number())
                && let Some(hint) = raw_read_hint(conn, &records[index])
            {
                pages[index]["field_hint"] = hint;
            }
            pages
        };
        let hint = take_field_hint(&mut items);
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
        let result = if list {
            json!({"items":items})
        } else {
            items.remove(0)
        };
        return Ok(read_guidance::finish(result, hint));
    }
    let id = ids[0];
    let mut page = if let Some(radius) = context {
        ensure!(
            offset == 0 && input.snapshot.is_none(),
            "Request nearby records without a continuation. To continue a long record, omit context and pass its next_offset and snapshot."
        );
        let neighbors = evidence_neighbors(conn, id, radius)?;
        let (primary, adjacent) =
            ingest::read_evidence_with_neighbors(conn, id, &neighbors, cancelled)?;
        let mut page = evidence_page(&primary, 0, 1024)?;
        if page["next_offset"].is_number()
            && let Some(hint) = raw_read_hint(conn, &primary)
        {
            page["field_hint"] = hint;
        }
        set_evidence_neighbors(
            &mut page,
            adjacent
                .iter()
                .map(|item| evidence_page(item, 0, 192))
                .collect::<Result<Vec<_>>>()?,
        );
        page
    } else {
        let mut page =
            evidence.page(conn, id, offset, 1024, input.snapshot.as_deref(), cancelled)?;
        if offset == 0
            && input.snapshot.is_none()
            && let Some(record) = page["snapshot"]
                .as_str()
                .and_then(|token| evidence.fresh_capture(token))
            && let Some(hint) = raw_read_hint(conn, record)
        {
            page["field_hint"] = hint;
        }
        page
    };
    let hint = take_field_hint(std::slice::from_mut(&mut page));
    let result = if list { json!({"items":[page]}) } else { page };
    Ok(read_guidance::finish(result, hint))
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
    session: &str,
    args: ClassificationArgs,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let actor = pi_actor(session);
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
        let reviewed =
            serde_json::to_vec(&(session, &scope, selection.max_batch_id, &selection.members))?;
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

fn pi_actor(session: &str) -> String {
    if session.len() > 125 {
        format!("pi:sha256:{}", inventory::objective_sha256(session))
    } else {
        format!("pi:{session}")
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

fn attach_observation_checks(saved: &mut Value, verified: Value) {
    if !verified.is_null() {
        saved["verified_fields_at_save"] = verified;
        saved["narrative_assessed_by_core"] = json!(false);
    }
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
mod tests;
