// Per operator request. Keep only bounded digests, counts and known tool names.
// A repeated page or an empty search is a reason to change tactics, never a
// conclusion about the underlying events or a substitute for a scoped count.
type Fields = Record<string, unknown>;
type Issue = "failure" | "empty" | "unchanged";
type Digest = (value: unknown) => string;

const SEARCH = new Set(["query", "count", "group"]);
const REUSABLE = new Set([
  ...SEARCH, "read", "sources", "case_state", "inventory", "work_read", "work_list",
  "sample_source", "preview_import", "report_review", "skill", "operation",
]);
const REPAIR = new Set(["skill", "operation", "work_read", "work_write", "report_review", "finalize_report"]);

function object(value: unknown): value is Fields {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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

    if (data && (tool === "work_write" || tool === "report_review")) this.#draft = true;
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
    const reserve = this.#budgetMs !== undefined && elapsed >= this.#budgetMs * 0.65;
    const checkpoint = this.#automatic && !this.#draft && this.#calls >= 20 && this.#calls % 10 === 0;
    if (this.#stalled < 3 && !reserve && !checkpoint) return;
    const stage = reserve || this.#stalled >= 7 ? "finish" : this.paused(this.#lastTool) ? "switch" : "check";
    return {
      stage, consecutive: this.#stalled, issue: this.#issue, same_tool: this.#sameTool,
      ...(reserve && { remaining_seconds: Math.max(0, Math.floor((this.#budgetMs! - elapsed) / 1000)) }),
    };
  }

  guidance(unsettled: boolean, now = performance.now()) {
    const status = this.status(now);
    if (!status) return;
    if (unsettled) return "Use lia_operation to establish the status of unfinished writes before further changes or publication. Never repeat an uncertain write.";
    const parts: string[] = [];
    if (status.remaining_seconds !== undefined) parts.push(`Reporting reserve, about ${status.remaining_seconds} seconds left in the investigation budget.`);
    if (this.#issue && this.#stalled >= 3) {
      parts.push(`${this.#stalled} consecutive failed, empty or repeated results. Stop repeating this approach.`);
      if (this.paused(this.#lastTool)) parts.push("The last tool is paused. Switch tools.");
      if (status.stage !== "finish" || REPAIR.has(this.#lastTool)) parts.push(nextCheck(this.#lastTool, this.#issue));
    }
    if (status.stage === "finish") {
      parts.push("End exploration now. Deliver only supported results for this phase. Mark unanswered questions and coverage gaps explicitly. Preserve the requested output format.");
      if (this.#automatic) parts.push("Use the reporting skill, save a concise preliminary draft with citations using lia_work_write, check it with lia_report_review and publish with lia_finalize_report alone. Reuse existing drafts and reviews. Never bypass a failed check.");
    } else if (this.#automatic && !this.#draft) {
      parts.push("Draft the supported answers now if the main evidence is in hand. Resolve only material gaps during review.");
    }
    return parts.join(" ");
  }
}
