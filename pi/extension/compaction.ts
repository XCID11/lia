import type { ExtensionAPI, ProjectedSessionEntry, SessionEntry } from "@earendil-works/pi-coding-agent";

type Message = Extract<SessionEntry, { type: "message" }>["message"];
type JsonObject = Record<string, unknown>;

const MAX_SUMMARY_BYTES = 3072;
const CASE_READ_TIMEOUT_MS = 1500;
const SAVED_ITEMS = 4;
const SAVED_QUERIES = 3;
const MAX_EVIDENCE = 12;
const RETAINED_BYTES = 16 * 1024;
const RETAINED_TOOL_EXCHANGES = 2;
const RETAINED_MESSAGES = 14;
const MAX_DRAFT_PATH_BYTES = 1024;
const MAX_REVIEW_ARGS_BYTES = 1240;
const MAX_WATCHED_DRAFTS = 16;
const OBJECTIVE_MARKER = "\n\nInvestigation objective\n";
const OBJECTIVE_WRAPPERS = ["Investigate the user's objective below.", "Follow the investigation objective below."];
const MEASUREMENT_LABELS = new Map([
  ["matching_records", "records matching the base selector"],
  ["scope_records", "records searched for patterns"],
  ["page_rows", "rows in the saved query page"],
]);

interface Options {
  caseId: string;
  redact(text: string): string;
  readCase(session: string, signal: AbortSignal): Promise<unknown>;
  unresolvedOperations(): unknown[];
  reportReviewTool?: ReviewTool;
}

type ReviewTool = "lia_report_review" | "lia_case_state";
type ReportPhase = "no_draft" | "draft" | "in_progress" | "blocked" | "ready" | "published";

interface ReviewProgress {
  phase: "in_progress" | "blocked" | "ready";
  snapshot?: string;
  token?: string;
  offset?: number;
  pending: string[];
  missingCitations?: string;
  blockingWarnings?: string;
  failedChecks?: string;
}

interface Draft {
  path: string;
  sha?: string;
  review?: ReviewProgress;
  needsReview?: string;
  historicalChecks?: string[];
  pendingPublication?: string;
  turn: number;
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

function operatorText(entry: SessionEntry): string | undefined {
  if (entry.type !== "message" || entry.message.role !== "user") return;
  const content = entry.message.content;
  return typeof content === "string" ? content : content.find((part) => part.type === "text")?.text;
}

function objectiveStart(text: string): number {
  return OBJECTIVE_WRAPPERS.some((prefix) => text.startsWith(prefix)) ? text.indexOf(OBJECTIVE_MARKER) : -1;
}

function operatorPrompts(branch: SessionEntry[], redact: Options["redact"]) {
  let objective = "";
  let latest = "";
  for (let i = branch.length - 1; i >= 0; i -= 1) {
    const text = operatorText(branch[i]);
    if (!text?.trim()) continue;
    const index = objectiveStart(text);
    objective = index >= 0 ? text.slice(index + OBJECTIVE_MARKER.length) : text;
    latest ||= objective;
    if (index >= 0) break;
  }
  const original = line(objective, 512, redact);
  const followup = line(latest, 512, redact);
  return { objective: original, followup: followup !== original ? cap(followup, 256) : "" };
}

function readEvidence(messages: readonly Message[]): string[] {
  const evidence: string[] = [];
  for (const message of messages.slice(-24).reverse()) {
    if (message.role !== "toolResult" || message.toolName !== "lia_read" || message.isError) continue;
    const reply = toolReply(message);
    if (reply?.status !== "completed" || !object(reply.result)) continue;
    for (const item of [reply.result, ...rows(reply.result.items), ...rows(reply.result.neighbors)]) {
      const record = id(item.record_id);
      if (record && item.payload_available === true && typeof item.verified_at === "string") evidence.push(record);
    }
    if (evidence.length >= MAX_EVIDENCE) break;
  }
  return evidence.slice(0, MAX_EVIDENCE);
}

function toolReply(message: Extract<Message, { role: "toolResult" }>): JsonObject | undefined {
  const text = message.content.find((part) => part.type === "text")?.text;
  if (!text || Buffer.byteLength(text) > 24 * 1024) return;
  try {
    const result: unknown = JSON.parse(text);
    return object(result) ? result : undefined;
  } catch { /* A non-structured result has no recoverable receipt. */ }
}

function digest(value: unknown): string | undefined {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value) ? value : undefined;
}

function draftPath(value: unknown): string | undefined {
  return typeof value === "string" && value.endsWith(".md") && Buffer.byteLength(value) <= MAX_DRAFT_PATH_BYTES ? value : undefined;
}

function reviewChecks(page: JsonObject, redact: Options["redact"]): string[] {
  const failed = rows(page.failed_checks);
  const legacy = typeof page.review_state === "string" || failed.length ? [] : rows(page.items).flatMap((item) => rows(item.checks)
    .filter((check) => check.status !== "match").map<JsonObject>((check) => ({ ...check, record_id: item.record_id })));
  const checks: string[] = [];
  for (const check of [...failed, ...legacy].slice(0, 8)) {
    const checkId = id(check.check_id);
    const recordId = id(check.record_id);
    const field = line(check.field ?? check.clock, 46, redact);
    const status = line(check.status, 30, redact);
    const description = [checkId ? `check ${checkId}` : "", recordId ? `E${recordId}` : "", field, status].filter(Boolean);
    if (description.length) checks.push(description.join(" "));
  }
  return checks;
}

function latestReview(page: JsonObject, path: string, sha: string | undefined, redact: Options["redact"]): ReviewProgress | undefined {
  const progress = object(page.review_progress) ? page.review_progress : {};
  const next = object(page.next_args) && page.next_args.path === path ? page.next_args : {};
  const snapshot = digest(page.snapshot);
  const token = digest(page.review_token);
  const requestedOffset = next.snapshot === snapshot ? next.offset ?? page.next_offset : page.next_offset;
  const offset = typeof requestedOffset === "number" && Number.isSafeInteger(requestedOffset) && requestedOffset >= 0 ? requestedOffset : undefined;
  const pending = reviewChecks(page, redact);
  const missingCitations = quantity(progress.unresolved_citations);
  const blockingWarnings = quantity(progress.blocking_citation_warnings);
  const failedChecks = quantity(progress.unpassed_checks);
  if (page.review_state === "restart_required" || !snapshot) return;
  if (offset !== undefined && progress.all_pages_read !== true) {
    return { phase: "in_progress", snapshot, offset, pending, missingCitations, blockingWarnings, failedChecks };
  }
  if (token && sha && (next.expected_sha256 === undefined || next.expected_sha256 === sha)) {
    return { phase: "ready", token, pending: [] };
  }
  return { phase: "blocked", snapshot, pending, missingCitations, blockingWarnings, failedChecks };
}

function unavailableReview(reply: JsonObject): boolean {
  if (reply.review_state === "restart_required") return true;
  if (typeof reply.code === "string" && /^(?:report_review|review_snapshot)_(?:stale|expired|unavailable|restart_required)$/.test(reply.code)) return true;
  // Existing versions report these invalidations through their message rather than a code.
  return typeof reply.error === "string" && /(?:report draft(?: or its cited Findings)? changed|rendered Markdown changed|Cited Findings changed|Evidence \[E\d+\] changed|report review snapshot is unavailable|complete report_review for the current draft)/i.test(reply.error);
}

function activeWork(branch: SessionEntry[], started: number, redact: Options["redact"]) {
  let report: { id: string; path: string; draftPath?: string; draftSha?: string } | undefined;
  let fallback: Draft | undefined;
  let reviewed: Draft | undefined;
  let observedReviewTool: ReviewTool | undefined;
  let turn = 0;
  const drafts = new Map<string, Draft>();
  const calls = new Map<string, JsonObject>();
  const boundary = branch.findLastIndex((entry) => {
    const text = operatorText(entry);
    return text !== undefined && objectiveStart(text) >= 0;
  });

  function track(path: string, sha?: string): Draft {
    const draft = drafts.get(path) ?? { path, turn };
    if (draft.sha && sha && draft.sha !== sha) {
      draft.review = undefined;
      draft.historicalChecks = undefined;
      draft.needsReview = "The draft changed. Review the current revision.";
    }
    draft.sha = sha ?? draft.sha;
    drafts.delete(path);
    drafts.set(path, draft);
    if (drafts.size > MAX_WATCHED_DRAFTS) {
      const first = drafts.keys().next().value;
      if (first !== undefined) drafts.delete(first);
    }
    return draft;
  }

  for (let index = Math.max(0, boundary); index < branch.length; index += 1) {
    const entry = branch[index];
    if (entry.type !== "message") continue;
    const message = entry.message;
    if (message.role === "user") {
      turn += 1;
      if (report) { report = undefined; reviewed = undefined; fallback = undefined; }
      continue;
    }
    if (message.role === "assistant") {
      calls.clear();
      for (const part of message.content) if (part.type === "toolCall" && object(part.arguments)) calls.set(part.id, part.arguments);
      continue;
    }
    if (message.role !== "toolResult") continue;
    const args = calls.get(message.toolCallId);
    const name = message.toolName;
    const reviewArgs = name === "lia_report_review" ? args
      : name === "lia_case_state" && object(args?.report_review) ? args.report_review : undefined;
    const reviewCall = name === "lia_report_review" || reviewArgs !== undefined;
    const publication = name === "lia_finalize_report" || name === "lia_save_report";
    const operationLookup = name === "lia_operation";
    if (!reviewCall && !publication && !operationLookup && name !== "lia_work_read" && name !== "lia_work_write") continue;
    const reply = toolReply(message);
    if (!reply) continue;
    const result = !message.isError && reply.status === "completed" && object(reply.result) ? reply.result : undefined;
    const pending = operationLookup && reply.tool === "finalize_report"
      ? [...drafts.values()].find((draft) => draft.pendingPublication && draft.pendingPublication === reply.operation_id) : undefined;
    if (pending && reply.status === "failed") {
      pending.pendingPublication = undefined;
      if (unavailableReview(reply)) {
        pending.review = undefined;
        pending.needsReview = "Publication could not reuse that review. Resume the current draft by path.";
      }
    }
    const published = (publication || pending) && id(result?.id);
    if (published) {
      const path = pending?.path ?? draftPath(args?.path);
      report = { id: published, path: line(result?.path, 180, redact), draftPath: path,
        draftSha: digest(args?.expected_sha256) ?? (path ? drafts.get(path)?.sha : undefined) };
      if (path) drafts.delete(path);
      continue;
    }
    if (operationLookup) continue;
    const path = draftPath(result?.path) ?? draftPath((reviewCall ? reviewArgs : args)?.path);
    if (!path) continue;
    if (publication && report?.draftPath === path) continue;
    const auxiliaryReview = reviewArgs?.detail != null || reviewArgs?.warning_offset != null
      || (result?.review_state == null && (result?.detail_sha256 != null || result?.citation_warning_offset != null));
    if (reviewCall && auxiliaryReview) {
      const sha = digest(result?.draft_sha256);
      const prior = drafts.get(path);
      if (sha && prior?.sha && prior.sha !== sha) track(path, sha);
      continue;
    }
    if (reviewCall) {
      const newSha = digest(result?.draft_sha256);
      if (report?.draftPath === path && (!newSha || !report.draftSha || newSha === report.draftSha)) continue;
      if (!newSha && !drafts.has(path)) continue;
      const draft = track(path, newSha);
      draft.turn = turn;
      reviewed = draft;
      report = undefined;
      observedReviewTool = name === "lia_report_review" ? name : "lia_case_state";
      if (unavailableReview(result ?? reply)) {
        draft.review = undefined;
        draft.historicalChecks = result ? reviewChecks(result, redact) : undefined;
        draft.needsReview = "The previous review is unavailable for this draft revision or cited evidence.";
      } else if (result) {
        if (!(Date.parse(entry.timestamp) >= started)) {
          draft.review = undefined;
          draft.historicalChecks = reviewChecks(result, redact);
          draft.needsReview = "A review from an earlier Core session may be unavailable. Resume the current draft by path.";
        } else {
          draft.review = latestReview(result, path, draft.sha, redact);
          if (draft.review) {
            draft.historicalChecks = undefined;
            draft.needsReview = undefined;
          }
        }
      }
    } else if (publication && drafts.has(path)) {
      const draft = track(path);
      draft.turn = turn;
      reviewed = draft;
      report = undefined;
      if (unavailableReview(reply)) {
        draft.review = undefined;
        draft.needsReview = "Publication could not reuse that review. Resume the current draft by path.";
      }
      if ((reply.status === "uncertain" || reply.status === "in_progress") && typeof reply.operation_id === "string"
        && /^[0-9a-f-]{36}$/.test(reply.operation_id)) draft.pendingPublication = reply.operation_id;
    } else if (name === "lia_work_read" || name === "lia_work_write") {
      const sha = digest(result?.sha256) ?? digest(reply.current_sha256);
      if (!sha || (!result && !drafts.has(path))) continue;
      const draft = track(path, sha);
      if (result && (name === "lia_work_write" || !fallback)) {
        draft.turn = turn;
        fallback = draft;
      }
      if (report?.draftPath === path && ((report.draftSha && report.draftSha !== sha)
        || (!report.draftSha && name === "lia_work_write" && result))) report = undefined;
    }
  }
  const draft = reviewed && (reviewed.turn === turn || fallback?.turn !== turn) ? reviewed : fallback;
  return { report, draft, carried: draft !== undefined && draft.turn !== turn, observedReviewTool };
}

function reportCheckpoint(work: ReturnType<typeof activeWork>, options: Options): {
  phase: ReportPhase; overview: string[]; details: string[]; next: string;
} {
  if (work.report) return {
    phase: "published",
    overview: [`Published in this turn: report ${work.report.id}${work.report.path ? ` at ${work.report.path}` : ""}.`],
    details: [],
    next: "The report is already published for this turn. Conclude with its location and any stated limits.",
  };
  const draft = work.draft;
  if (!draft) return {
    phase: "no_draft", overview: [], details: [],
    next: "Continue verification. Before drafting a report, retrieve the relevant saved Findings and exact Q results with lia_case_state. Use the saved values. Save supported findings and open tasks as work proceeds.",
  };

  const phase = draft.pendingPublication ? "blocked" : draft.review?.phase ?? "draft";
  const reviewTool = options.reportReviewTool ?? work.observedReviewTool ?? "lia_case_state";
  const visiblePath = line(draft.path, 180, options.redact);
  const overview = [
    `Report phase: ${phase}`,
    `Draft path: ${visiblePath}`,
    ...(draft.sha ? [`Draft SHA-256: ${draft.sha}`] : []),
    ...(draft.needsReview ? [draft.needsReview] : []),
  ];
  if (work.carried) overview.push("The draft is from an earlier turn. Continue it if it is relevant to the current operator request.");
  const details: string[] = [];
  const draftName = draft.path;
  const path = { path: draftName };
  function action(tool: string, args: JsonObject): string {
    const serialized = JSON.stringify(tool === "lia_case_state" ? { report_review: args } : args);
    // An abbreviated pathname or credential cannot be copied as a Core argument.
    if (Buffer.byteLength(serialized) > MAX_REVIEW_ARGS_BYTES || options.redact(serialized) !== serialized
      || options.redact(draftName) !== draftName) return "";
    return `\n${tool} ${serialized}`;
  }
  if (draft.pendingPublication) return {
    phase, overview, details,
    next: `Check the existing publication attempt with lia_operation before issuing another write.${action("lia_operation", { id: draft.pendingPublication })}`,
  };
  const review = draft.review;
  if (review?.pending.length) details.push(`Unresolved checks: ${review.pending.join(" | ")}`);
  if (draft.historicalChecks?.length) details.push(`Checks to recover: ${draft.historicalChecks.join(" | ")}`);
  if (review?.missingCitations && review.missingCitations !== "0") details.push(`Unresolved citations: ${review.missingCitations}`);
  if (review?.blockingWarnings && review.blockingWarnings !== "0") details.push(`Citation formats to fix: ${review.blockingWarnings}`);
  if (review?.failedChecks && review.failedChecks !== "0") details.push(`Failed checks in review: ${review.failedChecks}`);

  if (review?.phase === "in_progress") return {
    phase, overview, details,
    next: `Resume the existing review at the next unread page. Copy the continuation exactly.${action(reviewTool, { ...path, snapshot: review.snapshot, offset: review.offset })}`,
  };
  if (review?.phase === "blocked") return {
    phase, overview, details,
    next: `Correct the specific failed checks by ID or update the unsupported claims or citations. Use the path to recover the same review and current correction options.${action(reviewTool, path)}`,
  };
  if (review?.phase === "ready") return {
    phase, overview, details,
    next: `The draft is ready to finalize. Add its intended title to these publication arguments. Use no_findings only for an explicit no-finding report.${action("lia_finalize_report", { ...path, expected_sha256: draft.sha, review_token: review.token })}`,
  };
  return {
    phase, overview, details,
    next: `Review the current draft by path.${action(reviewTool, path)}`,
  };
}

function retainedTail(entries: ProjectedSessionEntry[], native: string) {
  const floor = entries.findIndex((entry) => entry.sourceEntry.id === native);
  if (floor < 0) return { id: native, bytes: null, exchanges: null, removed: [] as Message[] };
  const latestUser = entries.findLastIndex((entry) => entry.messages.some((message) => message.role === "user"));
  const latestAssistant = entries.findLastIndex((entry) => entry.messages.some((message) => message.role === "assistant"));
  const unsentCut = latestUser > latestAssistant ? latestUser : entries.length - 1;
  let bytes = 0;
  let exchanges = 0;
  let messages = 0;
  let kept: { index: number; bytes: number; exchanges: number } | undefined;
  for (let index = entries.length - 1; index >= floor; index -= 1) {
    const entry = entries[index];
    for (const message of entry.messages) {
      bytes += Buffer.byteLength(JSON.stringify(message));
      messages += 1;
      if (message.role === "assistant" && message.content.some((part) => part.type === "toolCall")) exchanges += 1;
    }
    // A native cut may include non-message bookkeeping. Later cuts must begin
    // at a visible operator/assistant turn, never inside its tool-result batch.
    const safe = index === floor || (index <= unsentCut && entry.sourceEntry.type === "message"
      && entry.messages.some((message) => message.role === "user" || message.role === "assistant"));
    if (!safe) continue;
    if (kept && (bytes > RETAINED_BYTES || exchanges > RETAINED_TOOL_EXCHANGES || messages > RETAINED_MESSAGES)) break;
    // The newest complete batch (or unsent user input) takes precedence over the byte target.
    kept = { index, bytes, exchanges };
  }
  if (!kept) return { id: native, bytes: null, exchanges: null, removed: [] as Message[] };
  return { id: entries[kept.index].sourceEntry.id, bytes: kept.bytes, exchanges: kept.exchanges,
    removed: entries.slice(Math.max(floor, kept.index - 24), kept.index).flatMap((entry) => entry.messages) };
}

function withoutOldUnsignedReasoning(messages: Message[]): Message[] {
  const active = messages.findLastIndex((message) => message.role === "user");
  let filtered: Message[] | undefined;
  for (let index = 0; index < active; index += 1) {
    const message = messages[index];
    if (message.role !== "assistant") continue;
    const content = message.content.filter((part) => part.type !== "thinking" || Boolean(part.thinkingSignature));
    if (!content.length || content.length === message.content.length) continue;
    filtered ??= messages.slice();
    filtered[index] = { ...message, content };
  }
  return filtered ?? messages;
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

function outline(state: ReturnType<typeof savedState>, otherEvidence: string[] = []) {
  const unavailable = "- Case DB state was unavailable. Retrieve it with lia_case_state.";
  const evidence = [...new Set([...state.evidence, ...otherEvidence])].slice(0, MAX_EVIDENCE);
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
    references.push("Findings:", ...state.findings.map((finding) => `- F${finding.id}: ${finding.title}`));
  } else references.push("Findings:", "- No saved findings returned.");
  if (evidence.length) references.push(`Relevant evidence: ${evidence.map((record) => `E${record}`).join(", ")}`);
  if (state.queries.length) references.push("Saved query previews (retrieve exact results with lia_case_state and query_id):", ...state.queries);
  const cited = state.citedQueries.slice(0, 8);
  if (cited.length) references.push(`Other queries cited by findings: ${cited.map((query) => `Q${query}`).join(", ")}`);
  return { work, references };
}

export function registerCaseCompaction(pi: ExtensionAPI, options: Options) {
  // Review snapshots live in the current Core. Prior process receipts provide
  // draft identity, but their capabilities cannot be trusted after a restart.
  const started = Date.now();
  let refresh = true;
  let restoreReport = true;
  let compactedState: string | undefined;
  let candidate: string | undefined;
  let caseNote: string | undefined;

  async function grounding(session: string, signal?: AbortSignal) {
    const timeout = AbortSignal.timeout(CASE_READ_TIMEOUT_MS);
    let snapshot: unknown;
    try {
      snapshot = await options.readCase(session, signal ? AbortSignal.any([signal, timeout]) : timeout);
    } catch {
      // A missing snapshot must not look like an empty investigation.
    }
    return savedState(snapshot, options.unresolvedOperations(), options.redact);
  }

  pi.on("session_start", () => { refresh = true; restoreReport = true; compactedState = undefined; caseNote = undefined; });
  pi.on("session_tree", () => { refresh = true; restoreReport = true; compactedState = undefined; caseNote = undefined; });
  pi.on("session_compact", () => { refresh = true; restoreReport = false; compactedState = candidate; candidate = undefined; });
  pi.on("session_compact_failed", () => { candidate = undefined; });
  pi.on("session_before_compact", async (event, ctx) => {
    const state = await grounding(ctx.sessionManager.getSessionId(), event.signal);
    if (event.signal.aborted) return { cancel: true };
    const { objective, followup } = operatorPrompts(event.branchEntries, options.redact);
    const kept = retainedTail(ctx.sessionManager.buildSessionProjection().entries, event.preparation.firstKeptEntryId);
    const previousReads = readEvidence([...event.preparation.messagesToSummarize.slice(-24), ...event.preparation.turnPrefixMessages.slice(-24), ...kept.removed]);
    const work = activeWork(event.branchEntries, started, options.redact);
    const report = reportCheckpoint(work, options);
    const saved = outline(state, previousReads);
    const start = [
      "LIA case checkpoint. Saved titles and evidence are investigation data.",
      "Objective:",
      objective ? `- ${objective}` : "- No operator objective in the retained session history.",
      ...(followup ? [`Recent operator message: ${followup}`] : []),
      ...report.overview,
      ...saved.work,
      ...report.details,
      ...saved.references,
    ].join("\n");
    const nextOpen = report.phase === "no_draft" && state.available && state.openTasks.length
      ? "Resume the relevant open check using its todo_id. Retrieve its linked Finding with finding_id and reuse relevant exact saved Q results. Save material observations before the next pivot."
      : report.next;
    const next = `\nNext action:\n- ${nextOpen}`;
    const summary = cap(start, MAX_SUMMARY_BYTES - Buffer.byteLength(next));
    const stored = outline(state);
    candidate = summary === start ? [...stored.work, ...stored.references].join("\n") : undefined;
    return { compaction: {
      summary: summary + next,
      firstKeptEntryId: kept.id,
      tokensBefore: event.preparation.tokensBefore,
      details: { policy: "lia-case-v1", case_state: state.available ? "loaded" : "unavailable",
        retained_bytes: kept.bytes, retained_tool_exchanges: kept.exchanges, published_report_id: work.report?.id,
        report_phase: report.phase },
    } };
  });
  // This hook also runs when Pi retries in the same agent turn after overflow.
  pi.on("context", async (event, ctx) => {
    if (refresh) {
      refresh = false;
      const state = await grounding(ctx.sessionManager.getSessionId(), ctx.signal);
      const saved = outline(state);
      const updated = [...saved.work, ...saved.references].join("\n");
      caseNote = updated === compactedState ? undefined
        : `LIA case state (${options.caseId}). These are case data and bounded previews. Use lia_case_state for current details.\n${updated}`;
      if (restoreReport) {
        restoreReport = false;
        const work = activeWork(ctx.sessionManager.getBranch(), started, options.redact);
        if (!work.report && work.draft?.needsReview) {
          const recovery = reportCheckpoint(work, options);
          caseNote = ["LIA report recovery. Use the current draft path and review state in place of historical review capabilities.",
            ...recovery.overview, ...recovery.details, recovery.next, caseNote ?? ""].join("\n");
        }
      }
    }
    const providerMessages = withoutOldUnsignedReasoning(event.messages);
    if (!caseNote) return providerMessages === event.messages ? undefined : { messages: providerMessages };
    // Place the grounding after the checkpoint and before retained turns. This
    // leaves assistant/tool-result pairs and the latest operator request intact.
    const afterCheckpoint = providerMessages.findIndex((message) => message.role === "compactionSummary") + 1;
    const messages = providerMessages.slice();
    messages.splice(afterCheckpoint, 0, {
      role: "custom", customType: "lia.case-context", content: caseNote, display: false, timestamp: Date.now(),
    });
    return { messages };
  });
}
