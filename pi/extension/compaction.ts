import type { ExtensionAPI, SessionEntry } from "@earendil-works/pi-coding-agent";
import { isContextOverflow } from "@earendil-works/pi-ai";
import { InvestigationLeads, type ReportProgress, verifiedRead } from "./leads.ts";
import { affectsPublication } from "./recovery.ts";

type Message = Extract<SessionEntry, { type: "message" }>["message"];
type JsonObject = Record<string, unknown>;

const CASE_READ_TIMEOUT_MS = 1500;
const SAVED_ITEMS = 4;
const SAVED_QUERIES = 3;
const MAX_EVIDENCE = 12;
const MAX_WATCHED_DRAFTS = 8;
const OBJECTIVE_OPEN = "<lia-investigation-objective>\n";
const OBJECTIVE_CLOSE = "\n</lia-investigation-objective>";
const MEASUREMENT_LABELS = new Map([
  ["matching_records", "records matching the base selector"],
  ["scope_records", "records searched for patterns"],
  ["page_rows", "rows in the saved query page"],
]);

interface Options {
  caseId: string;
  automatic?: boolean;
  reportProgress?(): ReportProgress;
  restoreDraft?(path: string, revision: string, progress: DraftProgress): void;
  redact(text: string): string;
  readCase(session: string, signal: AbortSignal): Promise<unknown>;
  unresolvedOperations(): unknown[];
  onReplay(stats: ReplayStats): void;
}

interface OperatorMessage {
  id: string;
  text: string;
  automatic: boolean;
}

interface Draft {
  path: string;
  sha256: string;
  progress: DraftProgress;
  active: boolean;
  review?: string;
  continuation?: string;
  currentChecks?: string;
  unresolvedChecks?: string;
  unresolvedCitations?: string;
}

// Track only ranges actually returned for one draft hash. A displayed page
// says nothing about whether its contents were assessed or approved.
function includeRange(ranges: [number, number][], start: number, end: number) {
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end <= start) return false;
  if (ranges.some(([a, b]) => a <= start && b >= end)) return true;
  for (let i = ranges.length - 1; i >= 0; i--) {
    const [a, b] = ranges[i];
    if (b < start || a > end) continue;
    start = Math.min(start, a);
    end = Math.max(end, b);
    ranges.splice(i, 1);
  }
  ranges.push([start, end]);
  ranges.sort((a, b) => a[0] - b[0]);
  if (ranges.length > 32) ranges.pop();
  return false;
}

export class DraftProgress {
  #lines: [number, number][] = [];
  #bytes: [number, number][] = [];
  #size?: number;
  #warnings: [number, number][] = [];
  #total = 0;
  #blocking = 0;
  #conflict?: string;
  #reviewAction?: string;
  #publicationAction?: string;
  #rereads = 0;

  // A case edit can change the review scope without changing a draft byte.
  static affectsPublication = affectsPublication;

  invalidatePublication() {
    if (!this.#reviewAction && !this.#publicationAction && !this.#blocking && !this.#conflict) return false;
    this.#blocking = this.#total = 0;
    this.#warnings = [];
    this.#conflict = undefined;
    this.#publicationAction = undefined;
    this.#reviewAction = "Refresh lia_report_review with path alone for current status.";
    return true;
  }

  // A resumed process can reuse the returned ranges. Review decisions,
  // warnings and snapshot cursors still belong to the previous Core.
  readsOnly() {
    const copy = new DraftProgress();
    copy.#lines = this.#lines.slice();
    copy.#bytes = this.#bytes.slice();
    copy.#size = this.#size;
    return copy;
  }

  #byteRange(start: unknown, end: unknown, size: unknown) {
    if (typeof start !== "number" || typeof end !== "number" || typeof size !== "number"
      || !Number.isSafeInteger(size) || start < 0 || end <= start || end > size
      || (this.#size !== undefined && size !== this.#size)) return false;
    this.#size = size;
    const repeated = includeRange(this.#bytes, start, end);
    if (repeated && this.complete()) this.#rereads++;
    return repeated;
  }

  observe(data: JsonObject) {
    if (typeof data.start_line === "number" && typeof data.end_line === "number" && Array.isArray(data.lines)
      && data.lines.length > 0 && data.start_line > 0) {
      const repeated = includeRange(this.#lines, data.start_line, data.end_line + 1);
      // Exclusive file offsets include each physical CRLF/LF. This also
      // detects an already delivered range after switching read modes.
      return this.#byteRange(data.byte_start, data.byte_end, data.byte_size) || repeated;
    }
    if (data.offset_unit === "utf8_bytes" && typeof data.offset === "number" && typeof data.text === "string") {
      return this.#byteRange(data.offset, data.offset + Buffer.byteLength(data.text), data.byte_size);
    }
    if (typeof data.review_state === "string") {
      this.#publicationAction = undefined;
      if (data.review_state === "publishable" || data.review_state === "restart_required") {
        this.#blocking = this.#total = 0;
        this.#warnings = [];
      }
      const recheck = object(data.recheck_args)
        ? "To repeat earlier checks, send lia_report_review with current recheck_args alone. Refresh by path if needed."
        : undefined;
      switch (data.review_state) {
        case "claims_pending":
          this.#reviewAction = "Inspect claim_review issues and the cited originals. Use lia_work_read for the affected lines, correct the claims and review the revision.";
          break;
        case "field_review_needed":
          this.#reviewAction = recheck ?? "Send lia_report_review with path and checks for decisive fields. Citation previews are optional.";
          break;
        case "checks_pending":
          this.#reviewAction = object(data.next_args) && Array.isArray(data.next_args.retry_decode) && data.next_args.retry_decode.length
            ? "Try the returned next_args with retry_decode before correcting comparisons with replace_check. Reopen lia_report_review by path if the arguments are missing or expired."
            : "Reconcile failed checks with the draft and originals. Use replace_check for a corrected comparison.";
          break;
        case "publishable": {
          if (object(data.output_format) && data.output_format.blocking === true) {
            this.#reviewAction = "Repair the requested JSON block and review the corrected draft.";
            break;
          }
          const limits = object(data.before_publish) ? data.before_publish : {};
          const alerts = [];
          if (object(data.field_literal_review) && id(data.field_literal_review.total)) alerts.push("field values on cited lines");
          if (object(data.finding_link_review) && id(data.finding_link_review.total)) alerts.push("Finding links on cited lines");
          if (object(limits.identifiers)) alerts.push("unsupported or unchecked identifiers");
          if (limits.query_period_warnings || limits.source_period_warning) alerts.push("period warnings");
          if (limits.unassessed_timeline_rows) alerts.push("unassessed timestamps");
          const counts = limits.count_candidates ? "Check count scope." : undefined;
          const assessment = object(limits.fields_except_original_time) || object(limits.additional_check_args)
            ? "Check decisive roles, links and effects or qualify them before lia_finalize_report."
            : "Once claims and warnings are assessed, use lia_finalize_report. Reopen only specific unresolved points.";
          this.#reviewAction = [alerts.length ? `Review ${alerts.join(", ")}.` : "", counts, recheck, assessment].filter(Boolean).join(" ");
          this.#publicationAction = [counts, recheck,
            "If the objective is met and claims and warnings are assessed, call lia_finalize_report alone now. Otherwise target the specific open claim with evidence checks or an edit, then review changes.",
          ].filter(Boolean).join(" ");
          break;
        }
        default:
          this.#reviewAction = undefined;
      }
      const issue = object(data.timeline) && rows(data.timeline.issues).find(i => i.reason === "timestamp_mismatch");
      this.#conflict = issue && id(issue.draft_line) && typeof issue.citation === "string" && /^E[1-9]\d{0,18}$/.test(issue.citation)
        ? `Timestamp mismatch at draft line ${issue.draft_line} (${issue.citation}). Compare the whole claim with the original. Correct or withdraw unsupported passages and review the edit.`
        : undefined;
    }
    const summary = data.citation_warning_summary;
    if (!object(summary) || typeof summary.total !== "number" || typeof summary.blocking !== "number") return false;
    if (this.#total !== summary.total || this.#blocking !== summary.blocking) this.#warnings = [];
    this.#total = summary.total;
    this.#blocking = summary.blocking;
    const offset = data.citation_warning_offset;
    return typeof offset === "number" && Array.isArray(data.citation_warnings)
      && includeRange(this.#warnings, offset, offset + data.citation_warnings.length);
  }

  action() {
    if (this.#blocking) {
      const shown = this.#warnings[0]?.[0] === 0 ? this.#warnings[0][1] : 0;
      const next = shown < this.#total ? `Next unseen warning_offset: ${shown}.`
        : "All warning pages were returned. Apply confirmed citation_fixes together. Reopen only missing details.";
      return `${this.#blocking} blocking citation warnings. ${next}`;
    }
    return this.#conflict ?? (this.complete() ? this.#publicationAction : undefined) ?? this.#reviewAction;
  }

  excerpt() {
    if (this.complete() && this.#publicationAction) {
      const repeats = this.#rereads ? ` Rereads since full coverage: ${this.#rereads}.` : "";
      return `All draft bytes were returned for this revision.${repeats} Skip another full pass.`;
    }
    if (this.complete()) return "All draft bytes were returned for this revision. Reopen only passages needed for edits or verification.";
    const ranges = this.#lines.slice(0, 6).map(([a, b]) => a + 1 === b ? String(a) : `${a}-${b - 1}`);
    const lines = ranges.length ? `Previously returned draft lines: ${ranges.join(", ")}${this.#lines.length > ranges.length ? ", …" : ""}` : "";
    const bytes = this.#bytes.slice(0, 4).map(([a, b]) => `[${a},${b})`);
    return [lines, bytes.length ? `Returned UTF-8 bytes ${bytes.join(", ")}${this.#bytes.length > bytes.length ? ", …" : ""} of ${this.#size}. First gap at offset ${this.#firstGap()}.` : ""]
      .filter(Boolean).join(". ") || undefined;
  }

  #firstGap() {
    return this.#bytes[0]?.[0] === 0 ? this.#bytes[0][1] : 0;
  }

  complete() {
    return this.#size !== undefined && this.#firstGap() === this.#size;
  }
}

function object(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function rows(value: unknown): JsonObject[] {
  return Array.isArray(value) ? value.filter(object) : [];
}

function id(value: unknown): string | undefined {
  if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) return value.toString();
  if (typeof value === "string" && /^[1-9]\d{0,18}$/.test(value)) return value;
}

function ids(value: unknown): string[] {
  return Array.isArray(value) ? value.map(id).filter((item) => item !== undefined) : [];
}

function quantity(value: unknown): string | undefined {
  return value === 0 || value === "0" ? "0" : id(value);
}

function cap(text: string, bytes: number): string {
  const encoded = Buffer.from(text);
  if (encoded.length <= bytes) return text;
  let end = bytes - 3;
  while ((encoded[end] & 0xc0) === 0x80) end -= 1;
  return encoded.toString("utf8", 0, end) + "…";
}

function line(value: unknown, bytes: number, redact: Options["redact"]): string {
  if (typeof value !== "string") return "";
  return cap(redact(value).replace(/[\s\u0000-\u001f\u007f-\u009f]+/gu, " ").trim(), bytes);
}

function operatorText(message: Message): string | undefined {
  if (message.role !== "user") return;
  const content = message.content;
  const text = typeof content === "string" ? content : content.find((part) => part.type === "text")?.text;
  // Native /skill expansion puts file contents in a user-role message. Those
  // contents are neither operator constraints nor operator-supplied clock proof.
  if (!text?.trim() || text.startsWith('<skill name="')) return;
  return text;
}

function automaticObjective(text: string): string | undefined {
  if (text.startsWith(OBJECTIVE_OPEN)) {
    const end = text.lastIndexOf(OBJECTIVE_CLOSE);
    if (end >= OBJECTIVE_OPEN.length) return text.slice(OBJECTIVE_OPEN.length, end);
  }
}

export function operatorMessages(branch: readonly SessionEntry[]): OperatorMessage[] {
  const messages: OperatorMessage[] = [];
  for (const entry of branch) {
    if (entry.type !== "message") continue;
    const raw = operatorText(entry.message);
    if (!raw) continue;
    const objective = automaticObjective(raw);
    if (objective !== undefined) messages.length = 0;
    messages.push({ id: entry.id, text: objective ?? raw, automatic: objective !== undefined });
  }
  return messages;
}

function operatorExcerpt(text: string, bytes: number): string {
  const encoded = Buffer.from(text);
  if (encoded.length <= bytes) return text;
  const marker = "\n[Middle omitted from this excerpt. Check the full operator message in the session before acting outside the visible scope.]\n";
  const available = bytes - Buffer.byteLength(marker);
  const front = Math.floor(available / 2);
  let tail = encoded.length - (available - front);
  while ((encoded[tail] & 0xc0) === 0x80) tail += 1;
  return cap(text, front) + marker + encoded.toString("utf8", tail);
}

function omittedOperatorText(operator: OperatorMessage[], retained: Message[], redact: Options["redact"], contextWindow: number): string | undefined {
  if (!operator.length) return;
  const visible = new Set(retained.flatMap((message) => {
    const raw = operatorText(message);
    return raw ? [automaticObjective(raw) ?? raw] : [];
  }));
  // Pi retains a recent tail. Preserve earlier operator constraints in their
  // original order, even when the latest message is just a request to continue.
  const [first, ...updates] = operator.filter((message) => !visible.has(message.text));
  if (!first) return;
  const budget = Math.min(16 * 1024, Math.floor(contextWindow / 4));
  if (budget < 256) return;
  const later = updates.map(({ text }) => redact(text)).join("\n\n");
  // A short clarification should leave room for the objective, and vice versa.
  const firstBudget = Math.max(Math.floor(budget / 2), budget - Buffer.byteLength(later));
  const initial = operatorExcerpt(redact(first.text), firstBudget);
  const notes = ["Earlier operator messages in order. Later instructions can revise earlier ones.",
    first.automatic ? `Automatic investigation objective:\n${initial}` : initial];
  if (later) notes.push(operatorExcerpt(later, budget - Buffer.byteLength(initial)));
  return notes.join("\n\n");
}

function successfulReceipt(message: Extract<Message, { role: "toolResult" }>) {
  const text = message.content.find((part) => part.type === "text")?.text;
  if (message.isError || !text || Buffer.byteLength(text) > 24 * 1024) return;
  try {
    const reply: unknown = JSON.parse(text);
    if (object(reply) && reply.status === "completed" && object(reply.result)) return { ...reply, result: reply.result };
  } catch { /* A non-structured result has no work receipt. */ }
}

function successfulToolResult(message: Extract<Message, { role: "toolResult" }>): JsonObject | undefined {
  return successfulReceipt(message)?.result;
}

function deliveredLookup(message: Extract<Message, { role: "toolResult" }>) {
  const receipt = successfulReceipt(message);
  if (!receipt || receipt.replayed || (object(receipt.presentation) && receipt.presentation.truncated)) return;
  return receipt.result;
}

const RETRIEVABLE_TOOLS = new Set(["lia_query", "lia_read", "lia_group", "lia_count", "lia_case_state", "lia_work_read"]);

function recordRefs(data: JsonObject): string[] {
  const items = Array.isArray(data.items) ? rows(data.items) : [data];
  return items.flatMap((item) => {
    if (typeof item.ref === "string" && /^E[1-9]\d{0,18}$/.test(item.ref)) return [item.ref];
    const sample = id(item.representative_id);
    return sample ? [`E${sample}`] : [];
  });
}

export interface ReplayStats {
  window_tokens: number;
  estimated_tokens?: number;
  conversation_bytes: number;
  reduced_results: number;
  reduced_writes: number;
  reduced_reasoning: number;
  omitted_batches: number;
  saved_bytes: number;
  recovery?: "pressure" | "compaction_failed" | "overflow" | "retained";
}

interface Pressure {
  tokens?: number | null;
  measured?: boolean;
  recovery?: ReplayStats["recovery"];
  minimumSavings?: number;
  disabled?: boolean;
}

function contentBytes(message: Message): number {
  if (message.role === "system") return 0;
  if ("summary" in message) return Buffer.byteLength(message.summary);
  return "content" in message ? Buffer.byteLength(JSON.stringify(message.content)) : 0;
}

function incompleteRead(data: JsonObject): boolean {
  return (Array.isArray(data.items) ? rows(data.items) : [data])
    .some(item => item.next_offset != null || !verifiedRead(item));
}

function workReceipt(data: JsonObject): boolean {
  return typeof data.path === "string" && typeof data.sha256 === "string" && /^[a-f0-9]{64}$/.test(data.sha256);
}

// A write's body is in the assistant call, not in the small tool receipt.
// Match only within its own batch. Call IDs may be reused later in the session.
function shortenWrite(messages: Message[], batch: number, receiptIndex: number): number {
  const source = messages[batch];
  const receipt = messages[receiptIndex];
  if (source?.role !== "assistant" || source.stopReason !== "toolUse" || receipt.role !== "toolResult") return 0;
  const reply = successfulReceipt(receipt);
  if (!reply || !workReceipt(reply.result)) return 0;
  const index = source.content.findIndex(part => part.type === "toolCall" && part.id === receipt.toolCallId);
  const call = source.content[index];
  if (call?.type !== "toolCall" || call.name !== receipt.toolName || call.thoughtSignature || call.argumentsError
    || call.arguments.path !== reply.result.path || typeof call.arguments.content !== "string"
    || Buffer.byteLength(call.arguments.content) < 800) return 0;
  const content = source.content.slice();
  // A placeholder in an argument can be copied into a later write as actual file text.
  const args = { ...call.arguments };
  delete args.content;
  content[index] = { ...call, arguments: args };
  const text = JSON.stringify({ ...reply, note: "Saved body omitted from replay. Use lia_work_read for the current revision." });
  const replay: Message = { ...receipt, content: [{ type: "text", text }] };
  const saved = Buffer.byteLength(JSON.stringify(call)) - Buffer.byteLength(JSON.stringify(content[index]))
    + contentBytes(receipt) - contentBytes(replay);
  if (saved <= 0) return 0;
  messages[batch] = { ...source, content };
  messages[receiptIndex] = replay;
  return saved;
}

// Pi's estimate for the retained tail can be optimistic for dense JSON. Only
// shorten recoverable data in this request. The session file is unchanged.
export function budgetReplay(messages: Message[], window: number, pressure: Pressure = {}): ReplayStats {
  const summary = messages.findLast(m => m.role === "compactionSummary");
  const latest = messages.findLastIndex(m => m.role === "assistant" && m.stopReason !== "error"
    && m.content.some(p => p.type === "toolCall"));
  let retained = 0;
  let total = 0;
  for (const m of messages) {
    const bytes = contentBytes(m);
    total += bytes;
    if (summary && m.timestamp <= summary.timestamp) retained += bytes;
  }
  const stats: ReplayStats = { window_tokens: window, estimated_tokens: pressure.tokens ?? undefined,
    conversation_bytes: total, reduced_results: 0, reduced_writes: 0, reduced_reasoning: 0, omitted_batches: 0, saved_bytes: 0 };
  if (window <= 0) return stats;
  // Provider-backed usage includes the fixed system prompt and tools. Pi may
  // return null after compaction, so keep a separate byte budget for dense JSON.
  const load = (pressure.tokens ?? 0) / window;
  const retainedExcess = Math.max(0, retained - window * 0.75);
  const step = window / 4;
  const floor = pressure.minimumSavings ?? 0;
  const excess = pressure.measured ? (load >= 0.6 ? floor + step : 0)
    : Math.max(0, total - window * 1.25, load >= 0.6 ? step : 0);
  // Do not keep shrinking an already small request just because the full
  // on-disk transcript (including opaque provider blocks) keeps growing.
  const emergency = !pressure.disabled && (load >= 0.9 || (!load && total - floor >= window * 2.25));
  stats.recovery = emergency && (!pressure.recovery || pressure.recovery === "retained") ? "pressure" : pressure.recovery;
  const shrink = stats.recovery && stats.recovery !== "retained";
  const target = Math.max(floor, retainedExcess, Math.ceil(excess / step) * step,
    shrink ? Math.max(total - window, Math.ceil((total + floor) / 2)) : 0);
  const shortened = new Map<Message, JsonObject>();
  let batch = -1;
  for (let i = 0; i < latest && stats.saved_bytes < target; i++) {
    const m = messages[i];
    if (m.role === "assistant") batch = i;
    if (m.role === "user") batch = -1;
    if (m.role !== "toolResult" || m.content.length !== 1) continue;
    // Only reduce post-compaction results if the whole request is still large.
    if (!stats.recovery && summary && m.timestamp > summary.timestamp && stats.saved_bytes >= Math.max(excess, floor)) break;
    if (m.toolName === "lia_work_write") {
      const bytes = shortenWrite(messages, batch, i);
      if (bytes > 0) {
        stats.reduced_writes++;
        stats.saved_bytes += bytes;
      }
      continue;
    }
    if (!RETRIEVABLE_TOOLS.has(m.toolName)) continue;
    const part = m.content[0];
    if (part.type !== "text" || Buffer.byteLength(part.text) < 800) continue;
    const data = successfulToolResult(m);
    if (!data) continue;
    // Preserve verification failures and any unfinished original-read window.
    if (m.toolName === "lia_read" && incompleteRead(data)) continue;
    const saved = object(data.saved_query) ? data.saved_query : undefined;
    const query = saved ? saved.id : data.query_id;
    const measurement = saved && object(saved.measurement) ? saved.measurement : data;
    const refs = recordRefs(measurement);
    const work = m.toolName === "lia_work_read";
    if (work ? !workReceipt(data) : !id(query) && !refs.length) continue;
    const page: JsonObject = {};
    for (const key of ["offset", "next_offset", "next_after_id", "matching_records", "total_groups", "records"]) {
      if (quantity(measurement[key])) page[key] = measurement[key];
    }
    const text = JSON.stringify(work ? {
      status: "completed", replay_excerpt: true, recover_with: "lia_work_read",
      path: data.path, sha256: data.sha256, start_line: data.start_line, end_line: data.end_line,
      offset: data.offset, offset_unit: data.offset_unit, next_args: data.next_args,
      note: "Historical page omitted. Reopen the current revision before editing.",
    } : {
      status: "completed", replay_excerpt: true,
      ...(id(query) ? { recover_with: "lia_case_state", query_id: query,
        query_offset: saved && quantity(measurement.offset) ? measurement.offset : undefined } : {}),
      ...(refs.length ? { example_refs: refs.slice(0, MAX_EVIDENCE), verify_with: "lia_read" } : {}),
      ...(typeof measurement.complete === "boolean" ? { complete: measurement.complete } : {}),
      ...page,
      note: "Prior result shortened for context. Reopen material details before relying on them.",
    });
    const savedBytes = Buffer.byteLength(JSON.stringify(part.text)) - Buffer.byteLength(JSON.stringify(text));
    if (savedBytes <= 0) continue;
    messages[i] = { ...m, content: [{ type: "text", text }] };
    if (stats.recovery) shortened.set(messages[i], data);
    stats.reduced_results++;
    stats.saved_bytes += savedBytes;
  }
  if (stats.recovery && stats.saved_bytes < target) reduceHistory(messages, latest, target, stats, shortened);
  return stats;
}

// Keep the newest tool exchange, text, unsaved writes, partial original reads
// and errors. Pi stores plain OpenAI-compatible reasoning field names in the
// signature slot as well as genuinely opaque signatures. Never edit the latter.
function protectedContent(m: Extract<Message, { role: "assistant" }>): boolean {
  return m.content.some(p => p.type === "toolCall" ? p.thoughtSignature : p.type === "thinking" &&
    (p.redacted || (p.thinkingSignature && (m.api !== "openai-completions" ||
      !["reasoning", "reasoning_text", "reasoning_content"].includes(p.thinkingSignature)))));
}

function reduceHistory(messages: Message[], latest: number, target: number, stats: ReplayStats, shortened: Map<Message, JsonObject>) {
  for (let i = 0; i < latest && stats.saved_bytes < target; i++) {
    const m = messages[i];
    if (m.role !== "assistant" || m.api !== "openai-completions" || protectedContent(m)
      || !m.content.some(p => p.type === "toolCall")) continue;
    const content = m.content.filter(p => p.type !== "thinking");
    if (content.length === m.content.length) continue;
    messages[i] = { ...m, content };
    stats.saved_bytes += contentBytes(m) - contentBytes(messages[i]);
    stats.reduced_reasoning++;
  }
  // Only replace atomic, fully acknowledged batches. Never slice across
  // assistant calls or carry an orphan result into the next model request.
  for (let i = 0; i < latest && stats.saved_bytes < target; i++) {
    const m = messages[i];
    if (m.role !== "assistant" || m.stopReason !== "toolUse" || protectedContent(m)
      || m.content.some(p => p.type === "text" && p.text.trim())) continue;
    const calls = m.content.filter(p => p.type === "toolCall");
    const pending = new Map(calls.map(p => [p.id, p.name]));
    if (!calls.length || pending.size !== calls.length || calls.some(c => c.argumentsError)) continue;
    let end = i + 1;
    const refs = new Set<string>();
    for (; end < latest; end++) {
      const result = messages[end];
      if (result.role !== "toolResult") break;
      if (pending.get(result.toolCallId) !== result.toolName || !RETRIEVABLE_TOOLS.has(result.toolName)) break;
      const data = shortened.get(result) ?? successfulToolResult(result);
      if (!data || (result.toolName === "lia_read" && incompleteRead(data))) break;
      const query = object(data.saved_query) ? data.saved_query.id : data.query_id;
      if (id(query)) refs.add(`Q${query}`);
      const records = recordRefs(data);
      for (const ref of records) refs.add(ref);
      if (!id(query) && !records.length && result.toolName !== "lia_case_state"
        && !(result.toolName === "lia_work_read" && workReceipt(data))) break;
      pending.delete(result.toolCallId);
    }
    if (pending.size || messages[end]?.role === "toolResult") continue;
    const keys = [...refs].slice(0, MAX_EVIDENCE).join(", ");
    const note: Message = { role: "custom", customType: "lia.replay", display: false, timestamp: m.timestamp,
      content: `Older ${[...new Set(calls.map(c => c.name))].join(", ")} results omitted. Reopen before use. Example references: ${keys || "see case state"}.` };
    const delta = messages.slice(i, end).reduce((n, message) => n + contentBytes(message), 0) - contentBytes(note);
    if (delta <= 0) continue;
    messages.splice(i, end - i, note);
    latest -= end - i - 1;
    stats.saved_bytes += delta;
    stats.omitted_batches++;
  }
}

// Restore only tool receipts on the selected branch. Never parse a model
// summary, a draft or a proposed (possibly failed) write as case state.
export function restoreLeads(branch: readonly SessionEntry[], leads = new InvestigationLeads()) {
  const calls = new Map<string, JsonObject>();
  for (const entry of branch) {
    if (entry.type !== "message") continue;
    const message = entry.message;
    if (message.role === "user") {
      if (automaticObjective(operatorText(message) ?? "") !== undefined) leads.reset();
      calls.clear();
    } else if (message.role === "assistant") {
      calls.clear();
      for (const part of message.content) {
        if (part.type === "toolCall" && part.name === "lia_finding" && object(part.arguments)) calls.set(part.id, part.arguments);
      }
    } else if (message.role === "toolResult" && ["lia_group", "lia_read", "lia_query", "lia_finding",
      "lia_edit_node", "lia_index_source", "lia_finalize_report"].includes(message.toolName)) {
      const receipt = successfulReceipt(message);
      if (!receipt || receipt.replayed) continue;
      const tool = message.toolName.slice(4);
      if (object(receipt.presentation) && receipt.presentation.truncated && tool !== "index_source" && tool !== "finalize_report") continue;
      leads.observe(tool, receipt.result, calls.get(message.toolCallId));
    }
  }
  return leads;
}

function unsavedProgress(branch: SessionEntry[]): string[] {
  const refs = new Set<string>();
  for (let i = branch.length - 1; i >= 0 && refs.size < MAX_EVIDENCE; i--) {
    const entry = branch[i];
    if (entry.type !== "message" || entry.message.role !== "toolResult") continue;
    const message = entry.message;
    if (["lia_index_source", "lia_finalize_report"].includes(message.toolName) && successfulToolResult(message)) break;
    // Original reads have their own verification-aware checkpoint. Do not
    // recover a superseded or unavailable receipt as a generic lookup.
    if (message.toolName !== "lia_query") continue;
    const data = deliveredLookup(message);
    if (data) for (const ref of recordRefs(data)) refs.add(ref);
  }
  if (!refs.size) return [];
  return [
    `Recent record references (not conclusions): ${[...refs].slice(0, MAX_EVIDENCE).join(", ")}.`,
    "At this checkpoint no finding or open task was saved. Preserve material observations with lia_finding and remaining questions with lia_todo before widening the search. If the current objective is answered, deliver the requested result.",
  ];
}

function workNotes(branch: SessionEntry[], redact: Options["redact"], openedAt: number, restoreDraft: Options["restoreDraft"]): string[] {
  const drafts = new Map<string, Draft>();
  const calls = new Map<string, JsonObject>();
  const lastRequest = branch.findLastIndex(entry => entry.type === "message" && !!operatorText(entry.message));
  let published: string | undefined;
  for (const [index, entry] of branch.entries()) {
    if (entry.type !== "message") continue;
    const message = entry.message;
    if (message.role === "assistant") {
      calls.clear();
      for (const part of message.content) if (part.type === "toolCall" && object(part.arguments)) calls.set(part.id, part.arguments);
      continue;
    }
    if (message.role !== "toolResult") continue;
    const tool = message.toolName;
    const args = calls.get(message.toolCallId);
    const review = tool === "lia_report_review";
    if (DraftProgress.affectsPublication(tool.slice(4), args) || (review && message.isError)) {
      for (const draft of drafts.values()) {
        if (draft.progress.invalidatePublication()) {
          draft.continuation = draft.review = draft.currentChecks = draft.unresolvedChecks = draft.unresolvedCitations = undefined;
        }
      }
    }
    if (!review && !["lia_work_write", "lia_work_read", "lia_finalize_report"].includes(tool)) continue;
    const data = tool === "lia_work_read" ? deliveredLookup(message) : successfulToolResult(message);
    if (!data) continue;
    if (tool === "lia_finalize_report") {
      const report = id(data.id);
      if (report) published = `Last published report: ${report}${data.path ? ` at ${line(data.path, 180, redact)}` : ""}`;
      if (typeof args?.path === "string") drafts.delete(args.path);
      continue;
    }
    const path = data.path;
    const sha256 = review ? data.draft_sha256 : data.sha256;
    if (typeof path !== "string" || !path.endsWith(".md") || Buffer.byteLength(path) > 1024
      || typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) continue;
    const previous = drafts.get(path);
    const draft: Draft = previous?.sha256 === sha256 ? previous : { path, sha256, active: false, progress: new DraftProgress() };
    draft.active ||= tool !== "lia_work_read" || !!previous?.active;
    draft.progress.observe(data);
    if (review && typeof data.review_state === "string") {
      draft.review = line(data.review_state, 40, redact);
      const progress = object(data.review_progress) ? data.review_progress : {};
      draft.currentChecks = quantity(progress.current_check_count);
      draft.unresolvedChecks = quantity(progress.unpassed_checks);
      draft.unresolvedCitations = quantity(progress.unresolved_citations);
      // A review cursor belongs to the running Core. A new process must
      // recover the review by path, never replay a stale snapshot token.
      const next = data.preview_next_args;
      const live = message.timestamp >= openedAt && index > lastRequest;
      if (!live && draft.review === "publishable") draft.progress = draft.progress.readsOnly();
      draft.continuation = !live || draft.review === "restart_required"
        ? "Resume lia_report_review with path alone for current status and preview cursor."
        : object(next) && next.path === path && id(next.offset) && typeof next.snapshot === "string"
          && /^[0-9a-f]{64}$/.test(next.snapshot) && next.snapshot === data.snapshot
          ? `Optional next citation preview for this path: offset ${next.offset}, snapshot ${next.snapshot}.`
          : undefined;
    }
    drafts.delete(path);
    drafts.set(path, draft);
    const oldest = drafts.keys().next().value;
    if (drafts.size > MAX_WATCHED_DRAFTS && oldest !== undefined) drafts.delete(oldest);
  }
  for (const draft of drafts.values()) restoreDraft?.(draft.path, draft.sha256, draft.progress);
  const recent = [...drafts.values()].filter(d => d.active).slice(-2).reverse().map((draft) => [
    `Draft ${line(draft.path, 180, redact)}`,
    `SHA-256 ${draft.sha256}`,
    draft.review ? `last observed review: ${draft.review}` : "",
    draft.currentChecks ? `checks on this revision: ${draft.currentChecks}` : "",
    draft.unresolvedChecks && draft.unresolvedChecks !== "0" ? `unresolved checks: ${draft.unresolvedChecks}` : "",
    draft.unresolvedCitations && draft.unresolvedCitations !== "0" ? `unresolved citations: ${draft.unresolvedCitations}` : "",
    draft.progress.action(), draft.progress.excerpt(),
    draft.review === "restart_required" || draft.review === "publishable" || !draft.progress.action() ? draft.continuation : undefined,
  ].filter(Boolean).join(" | "));
  return published ? [published, ...recent] : recent;
}

function groupMeasurement(query: JsonObject): string {
  const range = object(query.capture_range) ? query.capture_range : {};
  const saved = quantity(range.captured_buckets) ?? quantity(query.result_count);
  const total = quantity(query.total_groups);
  const start = quantity(range.start_offset);
  const end = quantity(range.end_offset);
  const before = quantity(range.groups_before);
  const after = quantity(range.groups_after) ?? (query.more_uncaptured_buckets === true
    ? "some (count unknown)" : query.more_uncaptured_buckets === false ? "none reported" : undefined);
  const records = quantity(query.matching_records);
  const grouped = quantity(query.grouped_records);
  const excluded = quantity(query.excluded_records);
  return [
    saved === undefined ? "saved group count unknown" : `${saved} saved groups`,
    total === undefined ? "total groups unknown" : `${total} total groups in evaluated scope`,
    start !== undefined && end !== undefined ? `offsets [${start}, ${end})` : "",
    before !== undefined || after !== undefined ? `outside capture before ${before ?? "unknown"}, after ${after ?? "unknown"}` : "",
    records !== undefined ? `${records} matching records` : "",
    grouped !== undefined ? `${grouped} grouped records` : "",
    excluded !== undefined ? `${excluded} records excluded from grouping` : "",
    query.complete === false ? "incomplete coverage" : "",
  ].filter(Boolean).join(", ");
}

function measurement(query: JsonObject): string {
  if (query.kind === "group") return groupMeasurement(query);
  const count = quantity(query.result_count);
  if (count === undefined) return "";
  const unit = typeof query.measurement_basis === "string" ? MEASUREMENT_LABELS.get(query.measurement_basis) : undefined;
  return unit ? `${count} ${unit}${query.complete === false ? " (partial)" : ""}` : "";
}

function savedState(snapshot: unknown, operations: unknown[], redact: Options["redact"]) {
  const fields = object(snapshot) ? snapshot : {};
  const findingPage = object(fields.findings) ? fields.findings : {};
  const available = Array.isArray(findingPage.items) && Array.isArray(fields.open_todos);
  const todos = rows(fields.open_todos).flatMap((task) => {
    const known = id(task.id);
    const status = task.status === "in_progress" || task.status === "pending" ? task.status : "open";
    return known ? [{ id: known, status, finding: id(task.finding_id), title: line(task.title, 80, redact) || "Untitled" }] : [];
  }).sort((first, second) => Number(second.status === "in_progress") - Number(first.status === "in_progress"));
  const openTasks = todos.slice(0, SAVED_ITEMS);
  const openTaskIds = new Set(openTasks.map((task) => task.id));
  const openFindings = new Set(openTasks.flatMap((task) => task.finding ? [task.finding] : []));
  const findings = rows(findingPage.items).flatMap((finding) => {
    const known = id(finding.id);
    return known ? [{ id: known, title: line(finding.title, 112, redact) || "Untitled",
      kind: line(finding.kind, 32, redact),
      evidence: ids(finding.evidence), queryIds: ids(finding.query_ids) }] : [];
  }).sort((first, second) => Number(openFindings.has(second.id)) - Number(openFindings.has(first.id))).slice(0, SAVED_ITEMS);
  const evidence = [...findings.flatMap((finding) => finding.evidence.slice(0, 1)), ...findings.flatMap((finding) => finding.evidence)];
  const citedQueries = new Set(findings.flatMap((finding) => finding.queryIds));
  const ranked = rows(fields.recent_queries).flatMap((query) => {
    const known = id(query.id);
    if (!known || (query.kind !== "query" && query.kind !== "count" && query.kind !== "group")) return [];
    const linkedFindings = ids(query.related_findings).slice(0, 2);
    const relatedTodos = ids(query.related_todos);
    const linkedTodos = relatedTodos.sort((first, second) => Number(openTaskIds.has(second)) - Number(openTaskIds.has(first))).slice(0, 2);
    const linked = [...linkedFindings.map((finding) => `F${finding}`), ...linkedTodos.map((todo) => `T${todo}`)];
    const selector = line(query.selector_preview, 88, redact);
    const scope = line(query.scope_preview, 72, redact);
    const details = [measurement(query), linked.length ? `linked ${linked.join(", ")}` : "",
      selector ? `selector: ${selector}` : "", scope ? `scope: ${scope}` : ""].filter(Boolean);
    return [{ id: known, priority: linkedTodos.some((task) => openTaskIds.has(task)) ? 3
      : linkedTodos.length ? 2 : linkedFindings.length || citedQueries.has(known) ? 1 : 0,
      text: [`- Q${known}: saved ${query.kind === "query" ? "search" : query.kind}`, ...details].join(" | ") }];
  }).sort((first, second) => second.priority - first.priority).slice(0, SAVED_QUERIES);
  for (const query of ranked) citedQueries.delete(query.id);
  const uncertain = rows(operations).slice(-3).flatMap((operation) => {
    if (typeof operation.id !== "string" || !/^[0-9a-f-]{36}$/.test(operation.id)) return [];
    const tool = line(operation.tool, 40, redact);
    return [`- ${operation.id}${tool ? ` (${tool})` : ""}`];
  });
  return { available, findings, openTasks, evidence, moreTasks: todos.length > SAVED_ITEMS || id(fields.open_todos_next_offset) !== undefined,
    queries: ranked.map((query) => query.text), citedQueries: [...citedQueries], uncertain };
}

function outline(state: ReturnType<typeof savedState>): string[] {
  const unavailable = "- Case DB state was unavailable. Retrieve it with lia_case_state.";
  const evidence = [...new Set(state.evidence)].slice(0, MAX_EVIDENCE);
  const work = [];
  if (state.uncertain.length) work.push("Unresolved operations (check with lia_operation before retrying):", ...state.uncertain);
  work.push("Open work (retrieve details with lia_case_state and todo_id):");
  if (!state.available) work.push(unavailable);
  else if (!state.openTasks.length) work.push("- No open tasks returned.");
  else {
    for (const task of state.openTasks) work.push(`- T${task.id} (${task.status}${task.finding ? `, linked F${task.finding}` : ""}): ${task.title}`);
    if (state.moreTasks) work.push("- Additional open tasks are available in lia_case_state.");
  }
  const references = [];
  if (!state.available) references.push("Findings:", unavailable);
  else if (state.findings.length) {
    references.push("Findings:", ...state.findings.map((finding) => {
      const links = [...finding.evidence.slice(0, 3).map(e => `E${e}`), ...finding.queryIds.slice(0, 2).map(q => `Q${q}`)];
      return `- F${finding.id}${finding.kind ? ` (${finding.kind})` : ""}: ${finding.title}${links.length ? ` | links include ${links.join(", ")}` : ""}`;
    }));
  } else references.push("Findings:", "- No saved findings returned.");
  if (evidence.length) references.push(`Relevant evidence: ${evidence.map((record) => `E${record}`).join(", ")}`);
  if (state.queries.length) references.push("Saved query previews (retrieve exact results with lia_case_state and query_id):", ...state.queries);
  const cited = state.citedQueries.slice(0, 8);
  if (cited.length) references.push(`Other queries cited by findings: ${cited.map((query) => `Q${query}`).join(", ")}`);
  return [...work, ...references];
}

// Pi omits a rejected response from the projection before trying to compact.
// The source branch still records it, including when a user resumes later.
function lastPressure(branch: SessionEntry[], window: number, model?: { provider: string; id: string }): Pressure {
  let recovery: Pressure["recovery"];
  let minimumSavings = 0;
  let measured = false;
  let seenAssistant = false;
  for (let i = branch.length - 1; i >= 0; i--) {
    const e = branch[i];
    if (e.type === "compaction") break;
    if (e.type === "custom" && e.customType === "lia.provider.request") {
      if (!object(e.data) || !object(e.data.replay) || e.data.replay.window_tokens !== window
        || (model && (model.id !== e.data.model || model.provider !== e.data.provider))) break;
      const r = e.data.replay;
      if (typeof r.saved_bytes === "number") minimumSavings = r.saved_bytes;
      if (r.recovery && !recovery && minimumSavings) recovery = "retained";
      break;
    }
    if (e.type === "custom" && e.customType === "lia.session.compaction_failed"
      && object(e.data) && !e.data.aborted) recovery = "compaction_failed";
    if (e.type !== "message" || e.message.role !== "assistant" || seenAssistant) continue;
    seenAssistant = true;
    const m = e.message;
    if (model && (model.id !== m.model || model.provider !== m.provider)) break;
    const input = m.usage.input + m.usage.cacheRead + m.usage.cacheWrite;
    measured = input > 0;
    if (isContextOverflow(m, window) || (m.stopReason === "length" && input >= window * 0.9)) recovery = "overflow";
  }
  return { recovery, minimumSavings, measured };
}

// Pi selects a safe turn boundary and retains the recent exchanges. The
// checkpoint contains pointers from successful Core replies only. Never
// recursively summarize generated prose or copy IDs from a draft or call.
function caseCheckpoint(history: Message[], cut: string) {
  const refs = new Set<string>();
  const tools: string[] = [];
  for (let i = history.length - 1; i >= 0; i--) {
    const m = history[i];
    if (m.role === "user" && automaticObjective(operatorText(m) ?? "") !== undefined) break;
    if (m.role !== "toolResult") continue;
    if (tools.length < 6 && /^lia_[a-z_]{1,48}$/.test(m.toolName)) tools.unshift(m.toolName + (m.isError ? " (failed)" : ""));
    if (["lia_index_source", "lia_finalize_report"].includes(m.toolName) && successfulToolResult(m)) break;
    if (refs.size >= MAX_EVIDENCE || !["lia_query", "lia_read", "lia_group", "lia_count"].includes(m.toolName)) continue;
    const result = deliveredLookup(m);
    if (!result || (m.toolName === "lia_read" && incompleteRead(result))) continue;
    const query = id(result.query_id);
    if (query) refs.add(`Q${query}`);
    for (const ref of recordRefs(result)) refs.add(ref);
  }
  return [
    `LIA case checkpoint. Retained from entry ${cut}.`,
    "Use saved case state and the operator objective. Reuse verified values still visible in tool results. Reopen originals for missing details or fresh verification. Drafts and earlier conclusions can be wrong.",
    tools.length ? `Recent tools before the retained conversation: ${tools.join(", ")}.` : "",
    refs.size ? `Recent lookup references: ${[...refs].slice(0, MAX_EVIDENCE).join(", ")}.` : "",
  ].filter(Boolean).join("\n");
}

// Old automatic summaries can reintroduce unsupported claims on resume.
// Keep the timestamp for tail budgeting and leave the audit log untouched.
// An explicit manual /compact still belongs to the operator.
function projectSummary(messages: Message[], branch: SessionEntry[]) {
  const index = messages.findLastIndex(m => m.role === "compactionSummary");
  const summary = messages[index];
  if (summary?.role !== "compactionSummary") return;
  const entry = branch.findLast(e => e.type === "compaction");
  if (entry?.type !== "compaction" || entry.summary !== summary.summary) return;
  if (entry.fromHook && object(entry.details) && entry.details.reason === "case_state") return;
  if (branch.some(e => e.type === "custom" && e.customType === "lia.session.compacted" &&
    object(e.data) && e.data.compaction_id === entry.id && e.data.reason === "manual")) return;
  messages[index] = { ...summary, summary: caseCheckpoint([], entry.firstKeptEntryId) };
}

export function registerCaseCompaction(pi: ExtensionAPI, options: Options) {
  const openedAt = Date.now();
  let refresh = true;
  let operator: OperatorMessage[] = [];
  let caseNote = "";
  const shownExamples = new Set<string>();
  let prefixTimestamp = 0;
  let retried = false;
  let retryPending = false;

  function refreshContext() { refresh = true; retryPending = false; }
  pi.on("session_start", refreshContext);
  pi.on("session_tree", () => { shownExamples.clear(); refreshContext(); });
  pi.on("session_compact", refreshContext);
  pi.on("before_agent_start", () => { shownExamples.clear(); retried = false; refreshContext(); });

  pi.on("session_before_compact", event => {
    if (event.reason === "manual" || event.signal.aborted || pi.getSettings().compaction?.enabled === false) return;
    const { messagesToSummarize, turnPrefixMessages, tokensBefore, firstKeptEntryId } = event.preparation;
    // The context hook refreshes the DB, in-flight operations and draft
    // receipts after the cut, even when an earlier operation is unresolved.
    const summary = caseCheckpoint([...messagesToSummarize, ...turnPrefixMessages], firstKeptEntryId);
    return { compaction: { firstKeptEntryId, tokensBefore, summary, details: { reason: "case_state" } } };
  });

  // Native compaction can return without firing any hooks when its retained
  // tail leaves no cut point. Retry only after Pi's own recovery has stopped,
  // only with a smaller projection, and never re-execute an uncertain write.
  pi.on("agent_before_settle", (event, ctx) => {
    if (retried || event.continue || event.outcome === "aborted" || ctx.signal?.aborted
      || event.context.pendingMessages.length
      || options.unresolvedOperations().length || pi.getSettings().compaction?.enabled === false) return;
    const window = ctx.model?.contextWindow;
    if (!window) return;
    const branch = ctx.sessionManager.getBranch();
    const pressure = lastPressure(branch, window, ctx.model);
    if (pressure.recovery !== "overflow") return;
    const entries = event.entries.slice();
    const messages = event.context.contextMessages.slice();
    if (!event.context.canContinue) {
      // A second rejection after a native retry is still projected. As Pi
      // does for its first rejection, omit only the empty failed response.
      const failed = branch.findLast(e => e.type === "message");
      const last = messages.at(-1);
      if (last?.role !== "assistant" || last.stopReason !== "error" || last.content.length
        || failed?.type !== "message" || failed.message.role !== "assistant"
        || failed.message.timestamp !== last.timestamp || !isContextOverflow(last)
        || !["toolResult", "user", "custom"].includes(messages.at(-2)?.role ?? "")) return;
      entries.push({ type: "context_edit", targetId: failed.id, replacement: null });
      messages.pop();
    }
    const plan = budgetReplay(messages, window, pressure);
    if (plan.saved_bytes <= (pressure.minimumSavings ?? 0)) return;
    retried = true;
    retryPending = true;
    return { continue: true, entries };
  });

  // Rebuild the case outline once per checkpoint or resumed turn.
  pi.on("context", async (event, ctx) => {
    const usage = ctx.getContextUsage?.();
    const contextWindow = usage?.contextWindow ?? ctx.model?.contextWindow ?? 32_768;
    const branch = ctx.sessionManager.getBranch();
    const enabled = pi.getSettings().compaction?.enabled !== false;
    const pressure = enabled ? lastPressure(branch, contextWindow, ctx.model) : { disabled: true };
    if (enabled) pressure.tokens = usage?.tokens;
    // The retry must not grow a new case outline larger than its savings.
    if (!retryPending && ((pressure.recovery && pressure.recovery !== "retained")
      || (usage?.tokens ?? 0) >= contextWindow * 0.9)) refreshContext();
    retryPending = false;
    if (refresh) {
      refresh = false;
      operator = operatorMessages(branch);
      const timeout = AbortSignal.timeout(CASE_READ_TIMEOUT_MS);
      let snapshot: unknown;
      try {
        snapshot = await options.readCase(ctx.sessionManager.getSessionId(), ctx.signal ? AbortSignal.any([ctx.signal, timeout]) : timeout);
      } catch {
        // A missing snapshot must not look like an empty investigation.
      }
      const saved = savedState(snapshot, options.unresolvedOperations(), options.redact);
      const current = operator[0]?.automatic ? branch.slice(branch.findIndex(e => e.id === operator[0].id)) : branch;
      const work = workNotes(current, options.redact, openedAt, options.restoreDraft);
      const reminder: string[] = [];
      const report = options.reportProgress?.();
      if (options.automatic) reminder.push("Automatic mode requires a reviewed, published report for the current objective. State remaining limitations.");
      if (saved.available && !saved.uncertain.length && (pressure.recovery || current.some(e => e.type === "compaction"))) {
        if (report) reminder.push(...report.checkpoint());
        if (!work.length) {
          const pending = restoreLeads(current).checkpoint(saved.evidence.map(id => `E${id}`), shownExamples, report?.drafting);
          if (pending) reminder.push(options.redact(pending));
          else if (!report?.drafting && !saved.findings.length && !saved.openTasks.length && !shownExamples.size) reminder.push(...unsavedProgress(current));
        }
      }
      caseNote = [`LIA case ${options.caseId}. Saved case data and work receipts.`,
        ...work, ...outline(saved), ...reminder].join("\n");
      // Pi discards measured usage when a newer prefix precedes an assistant
      // response. Timestamp the snapshot once, not each request that reuses it.
      prefixTimestamp = Date.now();
    }
    const notes: Message[] = [];
    const missing = omittedOperatorText(operator, event.messages, options.redact, contextWindow);
    if (missing) notes.push({ role: "custom", customType: "lia.operator-context", content: missing, display: false, timestamp: prefixTimestamp });
    notes.push({ role: "custom", customType: "lia.case-context", content: caseNote, display: false, timestamp: prefixTimestamp });
    const messages = event.messages.slice();
    projectSummary(messages, branch);
    const afterSummary = messages.findLastIndex((message) => message.role === "compactionSummary" || message.role === "branchSummary") + 1;
    messages.splice(afterSummary, 0, ...notes);
    options.onReplay(budgetReplay(messages, contextWindow, pressure));
    return { messages };
  });
}
