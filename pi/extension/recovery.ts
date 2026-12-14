// Per operator request. Keep bounded digests and one live Core review receipt.
// A repeated page or an empty search is a reason to change tactics, never a
// conclusion about the underlying events or a substitute for a scoped count.
type Fields = Record<string, unknown>;
type Issue = "failure" | "empty" | "unchanged";
type Digest = (value: unknown) => string;

const SEARCH = new Set(["query", "count", "group"]);
const REUSABLE = new Set([
  ...SEARCH, "read", "sources", "case_state", "inventory", "work_read", "work_list", "work_write",
  "sample_source", "preview_import", "report_review", "skill", "operation",
]);
const REPAIR = new Set(["skill", "operation", "work_read", "work_write", "report_review", "finalize_report"]);

export function affectsPublication(tool: string, args?: Fields) {
  return (tool === "classify" && args?.action !== "preview")
    || ["edit_node", "index_source", "materialize", "unmaterialize", "finalize_report"].includes(tool);
}

const PUBLISH = "If claims, coverage and warnings are assessed, call lia_finalize_report alone now. Copy path and expected_sha256 from next_args and add a nonempty title. Omit optional scope unless limiting coverage with a selector object. Skip cosmetic edits.";

function hash(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

// This receipt is a hint, never authority to publish. Core rechecks the
// draft, rendered Markdown and scope against its own session-bound receipt.
function receipt(data: Fields) {
  const { path, draft_sha256, reviewed_markdown_sha256, review_scope_sha256, review_state } = data;
  if (typeof path !== "string" || !path.endsWith(".md") || Buffer.byteLength(path) > 1024
    || !hash(draft_sha256) || !hash(reviewed_markdown_sha256) || !hash(review_scope_sha256)
    || typeof review_state !== "string" || review_state === "restart_required"
    || (review_state === "publishable" && (data.publishable !== true || data.next_tool !== "lia_finalize_report"
      || !object(data.next_args) || data.next_args.path !== path || data.next_args.expected_sha256 !== draft_sha256))) return;
  return { path, draft_sha256, reviewed_markdown_sha256, review_scope_sha256, review_state,
    recheck: object(data.recheck_args), format: object(data.output_format) };
}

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
    result.field_check_guidance = object(result.recheck_args)
      ? "Copy recheck_args alone to rerun the prior matches on this revision. Check any changed claims separately."
      : FIELD_REPAIR;
  }
  if (refreshed) {
    result.review_notice = "No checks supplied. Refreshed the review without adding any checks. "
      + (result.publishable === true ? PUBLISH
        : result.review_state === "field_review_needed" ? result.field_check_guidance : "Resolve the indicated review issue. Do not repeat empty add_checks.");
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
  #review?: ReturnType<typeof receipt>;
  #unchangedDraft = false;

  constructor(automatic: boolean, digest: Digest, seconds?: string) {
    this.#automatic = automatic;
    this.#digest = digest;
    if (automatic && seconds && /^\d{1,9}$/.test(seconds) && Number(seconds) > 0) {
      this.#budgetMs = Number(seconds) * 1000;
    }
  }

  // Count unsuccessful model rounds, not the number of calls in a single
  // parallel batch. A batch containing new evidence gets another chance.
  endRound() {
    this.#rounds = this.#productive ? 0 : this.#rounds + 1;
    this.#productive = false;
    return !this.#published && (this.#rounds >= 18 || (this.#rounds >= 10 && this.#sameTool >= 10));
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

    this.#unchangedDraft = false;
    if (affectsPublication(tool, args)) this.#review = undefined;
    if (tool === "report_review") {
      this.#review = data && !reused && data.path === args.path ? receipt(data) : undefined;
      if (data) this.#draft = true;
    }
    if (tool === "work_write" || tool === "work_read") {
      const review = this.#review;
      if (data && tool === "work_write" && typeof data.path === "string" && data.path.endsWith(".md")) this.#draft = true;
      if (review && (tool === "work_write" || args.path === review.path)) {
        if (!data || args.path !== review.path || data.path !== review.path || data.sha256 !== review.draft_sha256
          || (tool === "work_write" && (reused || args.expected_sha256 !== review.draft_sha256))) {
          this.#review = undefined;
        } else if (tool === "work_write") {
          this.#unchangedDraft = true;
          issue = "unchanged";
        }
      }
    }
    if (data && tool === "finalize_report") this.#published = true;
    this.#issue = issue;
    this.#stalled = issue ? this.#stalled + 1 : 0;
    this.#sameTool = issue ? (tool === this.#lastTool ? this.#sameTool + 1 : 1) : 0;
    this.#lastTool = tool;
    if (!issue) this.#productive = true;
  }

  unchangedReview() {
    if (!this.#unchangedDraft || !this.#review) return;
    const { path, draft_sha256, review_state, format } = this.#review;
    const ready = review_state === "publishable" && !format && this.#automatic;
    return {
      unchanged: true, review_state,
      ...(ready && { next_tool: "lia_finalize_report", next_args: { path, expected_sha256: draft_sha256 } }),
      guidance: "No bytes changed. The last review still applies. "
        + (ready ? PUBLISH : "Address only the outstanding review issue. Do not repeat the same edit."),
    };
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
    if (this.#stalled < 3 && !repeat && !reserve && !checkpoint && !this.#unchangedDraft
      && !(this.#automatic && this.#review && this.#lastTool === "report_review")) return;
    const stage = reserve || this.#stalled >= 6 ? "finish" : this.paused(this.#lastTool) ? "switch" : "check";
    return {
      stage, consecutive: this.#stalled, issue: this.#issue, same_tool: this.#sameTool,
      ...(reserve && { remaining_seconds: Math.max(0, Math.floor((this.#budgetMs! - elapsed) / 1000)) }),
    };
  }

  guidance(unsettled: boolean, now = performance.now()) {
    if (unsettled) return "Use lia_operation to establish the status of unfinished writes before further changes or publication. Never repeat an uncertain write.";
    const status = this.status(now);
    if (!status) return;
    const parts: string[] = [];
    const state = this.#review?.review_state;
    if (this.#unchangedDraft) parts.push("The edit changed no bytes. Keep the existing review and stop rewriting the same draft.");
    if (this.#issue === "unchanged") {
      if (this.#lastTool === "skill") parts.push("This skill page was already loaded. Reuse it. Do not reload it.");
      if (this.#lastTool === "read" || this.#lastTool === "work_read") parts.push("Reuse this earlier read. Skip another pass through the same records or draft.");
    }
    if (status.remaining_seconds !== undefined) parts.push(`Reporting reserve, about ${status.remaining_seconds} seconds left in the investigation budget.`);
    if (this.#issue && this.#stalled >= 3) {
      parts.push(`${this.#stalled} consecutive failed, empty or repeated results. Stop repeating this approach.`);
      if (this.paused(this.#lastTool)) parts.push("The last tool is paused. Switch tools.");
      if (!this.#review && (status.stage !== "finish" || REPAIR.has(this.#lastTool))) {
        parts.push(nextCheck(this.#lastTool, this.#issue));
      }
    }
    if (status.stage === "finish") {
      parts.push("End exploration now. Deliver only supported results for this phase. Mark unanswered questions and coverage gaps explicitly. Preserve the requested output format.");
      if (this.#automatic && !this.#draft) parts.push("Reuse the reporting skill if loaded. Save a concise preliminary draft with citations using lia_work_write. Check it with lia_report_review, then publish with lia_finalize_report alone.");
      if (this.#automatic && this.#draft && !state) parts.push("Review the existing draft now with lia_report_review. Skip optional edits and extra reads.");
    } else if (this.#automatic && !this.#draft) {
      parts.push("Draft the supported answers now if the main evidence is in hand. Resolve only material gaps during review.");
    }
    if (state === "field_review_needed") parts.push(this.#review?.recheck
      ? "Use lia_report_review with recheck_args alone to rerun prior matches on the current revision. Revalidate changed claims." : FIELD_REPAIR);
    else if (state === "publishable") {
      if (this.#review?.format) parts.push("Check output_format before publication. Review any correction.");
      else if (this.#automatic) parts.push(PUBLISH);
    } else if (state) parts.push("Follow the last review's next_tool and next_args. Resolve the specific blocker, then review the correction.");
    return parts.join(" ");
  }
}
