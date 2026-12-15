// Per operator request. Keep only bounded digests, counts and known tool names.
// A repeated page or an empty search is a reason to change tactics, never a
// conclusion about the underlying events or a substitute for a scoped count.
type Fields = Record<string, unknown>;
type Issue = "failure" | "empty" | "unchanged";
type Digest = (value: unknown) => string;

const SEARCH = new Set(["query", "count", "group"]);
const REUSABLE = new Set([
  ...SEARCH, "read", "sources", "case_state", "inventory", "work_read", "work_list", "work_write",
  "sample_source", "preview_import", "report_review", "skill", "operation", "clock",
]);
const REPAIR = new Set(["skill", "operation", "work_read", "work_write", "report_review", "finalize_report"]);
const MAX_STALLED_ATTEMPTS = 4;

function object(value: unknown): value is Fields {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// The empty add_checks flag is a copied argument stub, not an instruction
// to waive checks. Fetch the current review instead. Never discard a check,
// revision, resolution, decoder or other operation.
export function reviewRefresh(args: Fields) {
  if (args.add_checks !== true || typeof args.path !== "string"
    || Object.keys(args).some(k => !["path", "expected_sha256", "add_checks", "checks"].includes(k))
    || ("checks" in args && !(Array.isArray(args.checks) && !args.checks.length))) return;
  return { path: args.path, ...("expected_sha256" in args && { expected_sha256: args.expected_sha256 }) };
}

const FIELD_REPAIR = "Send path and 1–8 checks together. Start with one cited original. Each check needs a numeric evidence_id, the exact field or clock, and equals from the draft. Omit add_checks. Only if no cited field is checkable, send path and a specific no_field_checks_reason instead. This cannot waive a mismatch.";

export function reviewAdvice(result: Fields, refreshed: boolean) {
  if (result.review_state === "field_review_needed") {
    // The Core prefix is incomplete until the operator supplies real checks.
    if (object(result.field_check_args) && !result.field_check_args.checks) delete result.field_check_args;
    result.field_check_guidance = FIELD_REPAIR;
  }
  if (refreshed) {
    result.review_notice = "No checks supplied. Refreshed the review without adding any checks. "
      + (result.publishable === true ? "If the review is complete, call lia_finalize_report alone now."
        : result.review_state === "field_review_needed" ? FIELD_REPAIR : "Resolve the indicated review issue. Do not repeat empty add_checks.");
  }
}

export function editAdvice(args: Fields, error: Fields) {
  if (error.code === "invalid_arguments" && args.append === true && typeof args.content !== "string") {
    error.fix = "Nothing was appended. To append send path, expected_sha256, append:true and content together. To review an existing draft use lia_report_review with path.";
  }
  if (!["work_revision_required", "work_revision_changed", "work_revision_invalid"].includes(String(error.code))
    || !object(error.restart_args)) return;
  const first = Array.isArray(args.replace_lines) ? args.replace_lines[0] : undefined;
  if (object(first) && typeof first.start_line === "number" && Number.isSafeInteger(first.start_line) && first.start_line > 0) {
    error.restart_args = { ...error.restart_args, start_line: first.start_line, line_count: 8 };
  }
  error.next_tool = "lia_work_read";
  error.next_args = error.restart_args;
  error.fix = "No edit applied. Read next_args with lia_work_read. Verify the affected lines, then send path, expected_sha256 copied from that read's sha256 and one edit together. Never retry without the revision. Skip optional edits and review the existing draft if time is short.";
}

function empty(tool: string, result: Fields) {
  if (tool === "query") return Array.isArray(result.items) && result.items.length === 0;
  if (tool === "group") return result.matching_records === 0 || result.total_groups === 0;
  if (tool !== "count") return false;
  return result.records === 0 || (Array.isArray(result.patterns) && result.patterns.length > 0
    && result.patterns.every(item => object(item) && item.records === 0));
}

// Ignore transient capture and operation identifiers. Preserve the values
// actually returned, projections, cursor positions and coverage differences.
function observation(tool: string, result: Fields, args: Fields) {
  switch (tool) {
    case "query":
    case "group":
      return [result.items, result.complete, result.truncated, result.omitted,
        result.matching_records, result.total_groups, result.excluded_records,
        result.next_offset, result.next_after_id, result.remaining_buckets];
    case "count": {
      // Distinct selectors can establish very different facts with equal totals.
      const { save, details, ...selector } = args;
      return [selector, result.records, result.patterns, result.complete, result.omitted, result.time_bounds];
    }
    case "report_review":
      return [result.draft_sha256, result.review_state, result.offset, result.citation_warning_offset,
        result.failed_checks, result.claim_review, result.review_progress, result.detail];
    case "skill":
      return [result.name, result.sha256, result.offset];
    case "work_write":
      return [result.path, result.sha256];
    default:
      return result;
  }
}

function nextCheck(tool: string, issue: Issue) {
  if (issue === "empty") {
    return "Empty results can reflect the selector or missing coverage. Check lia_sources with source and schema:true, then compare one original. Verify the field type, clock and scope. Use a complete lia_count for any zero claim.";
  }
  if (tool === "work_write" || tool === "work_read") {
    return "Use lia_work_read for the affected lines. Apply replace_lines with the latest expected_sha256. Preserve existing drafts.";
  }
  if (tool === "report_review" || tool === "finalize_report") {
    return "Read the blocking issue, correct or withdraw the unsupported claim, then review the edited draft. If publishable and checked, call lia_finalize_report alone.";
  }
  if (issue === "unchanged") {
    return "Reuse the returned records and saved Qs. Select a missing field or another source only to answer a specific unresolved question.";
  }
  if (SEARCH.has(tool) || tool === "read") {
    return "Check the schema with lia_sources. Use one supported field or lia_read with one known E ref. Copy continuation arguments exactly. Avoid guessing new arguments.";
  }
  return "Read the error and tool schema. Try a different supported action. Check the status of any interrupted write before retrying.";
}

// Separate automatic report retries from exploration. An unrelated fresh
// search or a new draft hash does not establish that a blocker was resolved.
class ReportAttempts {
  verification = 0;
  repair = 0;
  #checked = false;
  #advanced = false;
  #attemptedEdit = false;
  #edited = false;
  #best = new Map<string, { blockers: number; covered: number }>();

  observe(tool: string, args: Fields, data: Fields | undefined, issue?: Issue) {
    // A successful subset read can repeat material from a larger page.
    // The general loop guard covers repeated reads. Only failed reads
    // consume a repair attempt.
    if (tool === "work_write" || (tool === "work_read" && issue === "failure")) {
      this.#attemptedEdit = true;
      if (tool === "work_write" && !issue) this.#edited = true;
    }
    if (tool !== "report_review" && tool !== "finalize_report") return;
    // Distinct pages of a preview, warning list or F/Q detail are reads.
    if (data && !issue && !args.checks && ("detail" in args || "warning_offset" in args
      || ("snapshot" in args && "offset" in args))) return;
    this.#checked = true;
    if (!data || typeof data.review_state !== "string" || data.review_state === "restart_required") return;
    const count = (n: unknown) => typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? n : 0;
    const progress = object(data.review_progress) ? data.review_progress : {};
    const failures = count(data.unpassed_checks);
    const blockers = failures + count(data.unresolved_citations) + count(progress.blocking_citation_warnings)
      + count(object(data.timeline) && data.timeline.mismatched) + count(object(data.claim_review) && data.claim_review.blocking);
    const scope = object(data.verification_scope) ? data.verification_scope : {};
    const covered = count(scope.records_with_field_matches) + count(scope.selectors_omitted)
      + (Array.isArray(scope.matched_selectors) ? scope.matched_selectors.length : 0);
    // Compare like stages. Before checks are supplied, zero mismatches says
    // nothing about progress resolving later failures. Cycling stages alone
    // cannot reset this guard once each Core state has been seen.
    const best = this.#best.get(data.review_state);
    if (!best || blockers < best.blockers || (blockers === best.blockers && covered > best.covered)) {
      this.#best.set(data.review_state, { blockers, covered });
      this.#advanced = true;
    }
  }

  endRound() {
    if (this.#checked) this.verification = this.#advanced ? 0 : this.verification + 1;
    if (this.#attemptedEdit) this.repair = this.#edited ? 0 : this.repair + 1;
    this.#checked = this.#advanced = this.#attemptedEdit = this.#edited = false;
  }

  limit() {
    if (this.verification >= MAX_STALLED_ATTEMPTS) return "verification_limit";
    if (this.repair >= MAX_STALLED_ATTEMPTS) return "repair_limit";
  }
}

export class InvestigationRecovery {
  #seen = new Set<string>();
  #stalled = 0;
  #sameTool = 0;
  #lastTool = "";
  #issue?: Issue;
  #productive = false;
  #rounds = 0;
  #calls = 0;
  #started = performance.now();
  #budgetMs?: number;
  #automatic: boolean;
  #digest: Digest;
  #draft = false;
  #published = false;
  #reviewState?: string;
  #attempts?: ReportAttempts;

  constructor(automatic: boolean, digest: Digest, seconds?: string, bounds = false) {
    this.#automatic = automatic;
    this.#digest = digest;
    if (automatic && bounds) this.#attempts = new ReportAttempts();
    if (automatic && seconds && /^\d{1,9}$/.test(seconds) && Number(seconds) > 0) {
      this.#budgetMs = Number(seconds) * 1000;
    }
  }

  // Count unsuccessful model rounds, not the number of calls in a single
  // parallel batch. A batch containing new evidence gets another chance.
  endRound() {
    this.#rounds = this.#productive ? 0 : this.#rounds + 1;
    this.#productive = false;
    this.#attempts?.endRound();
    return !this.#published && (!!this.limit() || this.#rounds >= 18 || (this.#rounds >= 10 && this.#sameTool >= 10));
  }

  limit() {
    if (!this.#published) return this.#attempts?.limit();
  }

  handoff(unsettled: boolean) {
    const limit = this.limit();
    if (!limit) return;
    const reason = limit === "repair_limit" ? "Repeated draft repairs stalled." : "Repeated verification attempts stalled.";
    const next = unsettled ? "Check unfinished writes with lia_operation first."
      : limit === "repair_limit" ? "Read the affected lines with lia_work_read and use that revision for the edit."
      : "Refresh lia_report_review by path and reconcile open checks with the originals.";
    return `${reason} ${next} Check work/ for a saved draft. Any snapshot in partials/ is unverified. Check reports/ for publication.`;
  }

  observe(tool: string, args: Fields, data?: Fields, reused = false) {
    this.#calls++;
    let issue: Issue | undefined;
    if (!data) issue = "failure";
    else if (empty(tool, data)) issue = "empty";
    else if (REUSABLE.has(tool)) {
      const key = this.#digest([tool, observation(tool, data, args)]);
      if (reused || this.#seen.has(key)) issue = "unchanged";
      this.#seen.delete(key);
      this.#seen.add(key);
      if (this.#seen.size > 48) this.#seen.delete(this.#seen.values().next().value!);
    } else if (tool === "index_source" || tool === "classify" || tool === "materialize" || tool === "unmaterialize") {
      if (data.changed === false || (data.sources === 0 && data.skipped_sources === 1)) issue = "unchanged";
      else if (tool !== "classify" || args.action !== "preview") this.#seen.clear();
    }

    this.#attempts?.observe(tool, args, data, issue);
    if (["index_source", "materialize", "unmaterialize", "classify", "edit_node", "finalize_report", "report_review"].includes(tool)) {
      this.#reviewState = undefined;
    }
    if (data && (tool === "work_write" || tool === "report_review")) {
      this.#draft = true;
      this.#reviewState = data.unchanged_since_review === true ? "publishable"
        : typeof data.review_state === "string" ? data.review_state : undefined;
    }
    if (data && tool === "finalize_report") this.#published = true;
    this.#issue = issue;
    this.#stalled = issue ? this.#stalled + 1 : 0;
    this.#sameTool = issue ? (tool === this.#lastTool ? this.#sameTool + 1 : 1) : 0;
    this.#lastTool = tool;
    if (!issue) this.#productive = true;
  }

  // Keep the review, repair and operation-status paths open. Release the
  // paused tool as soon as the model takes a different investigative step.
  paused(tool: string) {
    return this.#sameTool >= 5 && this.#lastTool === tool && !REPAIR.has(tool);
  }

  status(now = performance.now()) {
    if (this.#published) return;
    const elapsed = now - this.#started;
    const reserve = this.#budgetMs !== undefined && elapsed >= this.#budgetMs * 0.55;
    const checkpoint = this.#automatic && !this.#draft && this.#calls >= 14 && this.#calls % 7 === 0;
    const repeat = this.#issue === "unchanged" && ["read", "work_read", "skill", "report_review"].includes(this.#lastTool);
    const attempts = this.#attempts;
    const retry = attempts && (attempts.verification >= 2 || attempts.repair >= 2);
    if (this.#stalled < 3 && !repeat && !reserve && !checkpoint && !retry) return;
    const stage = reserve || this.#stalled >= 6 ? "finish" : this.paused(this.#lastTool) ? "switch" : "check";
    return {
      stage, consecutive: this.#stalled, issue: this.#issue, same_tool: this.#sameTool,
      ...(retry && { stalled_verifications: attempts.verification, stalled_repairs: attempts.repair }),
      ...(reserve && { remaining_seconds: Math.max(0, Math.floor((this.#budgetMs! - elapsed) / 1000)) }),
    };
  }

  guidance(unsettled: boolean, now = performance.now()) {
    const status = this.status(now);
    if (!status) return;
    if (unsettled) return "Use lia_operation to establish the status of unfinished writes before further changes or publication. Never repeat an uncertain write.";
    const parts: string[] = [];
    const remaining = (kind: string, stalled: number) => {
      const n = MAX_STALLED_ATTEMPTS - stalled;
      return `${n} ${kind} ${n === 1 ? "round remains" : "rounds remain"} without progress.`;
    };
    if (status.stalled_verifications) {
      parts.push(remaining("verification", status.stalled_verifications), "Resolve any reported blocker before retrying. Correct or withdraw unsupported claims.");
    }
    if (status.stalled_repairs) {
      parts.push(remaining("repair", status.stalled_repairs), "Use the current SHA-256 and a targeted edit or review the existing draft.");
    }
    if (this.#issue === "unchanged") {
      if (this.#lastTool === "skill") parts.push("This skill page was already loaded. Reuse it. Do not reload it.");
      if (this.#lastTool === "read" || this.#lastTool === "work_read") parts.push("Reuse this earlier read. Skip another pass through the same records or draft.");
    }
    if (status.remaining_seconds !== undefined) parts.push(`Reporting reserve, about ${status.remaining_seconds} seconds left in the investigation budget.`);
    if (this.#issue && this.#stalled >= 3) {
      parts.push(`${this.#stalled} consecutive failed, empty or repeated results. Stop repeating this approach.`);
      if (this.paused(this.#lastTool)) parts.push("The last tool is paused. Switch tools.");
      if (this.#reviewState !== "field_review_needed" && (status.stage !== "finish" || REPAIR.has(this.#lastTool))) {
        parts.push(nextCheck(this.#lastTool, this.#issue));
      }
    }
    if (status.stage === "finish") {
      parts.push("End exploration now. Deliver only supported results for this phase. Mark unanswered questions and coverage gaps explicitly. Preserve the requested output format.");
      if (this.#automatic && !this.#draft) parts.push("Reuse the reporting skill if loaded. Save a concise preliminary draft with citations using lia_work_write. Check it with lia_report_review, then publish with lia_finalize_report alone.");
      if (this.#automatic && this.#draft && !this.#reviewState) parts.push("Review the existing draft now with lia_report_review. Skip optional edits and extra reads.");
    } else if (this.#automatic && !this.#draft) {
      parts.push("Draft the supported answers now if the main evidence is in hand. Resolve only material gaps during review.");
    }
    if (this.#reviewState === "field_review_needed") parts.push(FIELD_REPAIR);
    if (this.#reviewState === "publishable" && this.#automatic) parts.push("If the claims are checked, call lia_finalize_report alone now. Do not reload a skill or rewrite a publishable report for optional formatting.");
    return parts.join(" ");
  }
}
