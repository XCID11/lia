import type { ExtensionAPI, SessionEntry } from "@earendil-works/pi-coding-agent";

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
  review?: string;
  unresolvedChecks?: string;
  unresolvedCitations?: string;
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
  const marker = "\n[Middle omitted from this excerpt. See Pi's conversation summary.]\n";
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

function successfulToolResult(message: Extract<Message, { role: "toolResult" }>): JsonObject | undefined {
  const text = message.content.find((part) => part.type === "text")?.text;
  if (message.isError || !text || Buffer.byteLength(text) > 24 * 1024) return;
  try {
    const reply: unknown = JSON.parse(text);
    return object(reply) && reply.status === "completed" && object(reply.result) ? reply.result : undefined;
  } catch { /* A non-structured result has no work receipt. */ }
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
  conversation_bytes: number;
  reduced_results: number;
  reduced_writes: number;
  saved_bytes: number;
}

function workReceipt(data: JsonObject): boolean {
  return typeof data.path === "string" && typeof data.sha256 === "string" && /^[a-f0-9]{64}$/.test(data.sha256);
}

// A write's body is in the assistant call, not in the small tool receipt.
// Match only within its own batch. Call IDs may be reused later in the session.
function shortenWrite(messages: Message[], batch: number, receipt: Extract<Message, { role: "toolResult" }>): number {
  const source = messages[batch];
  if (source?.role !== "assistant" || source.stopReason !== "toolUse" || receipt.isError) return 0;
  const result = successfulToolResult(receipt);
  if (!result || !workReceipt(result)) return 0;
  const index = source.content.findIndex(part => part.type === "toolCall" && part.id === receipt.toolCallId);
  const call = source.content[index];
  if (call?.type !== "toolCall" || call.name !== receipt.toolName || call.thoughtSignature || call.argumentsError
    || call.arguments.path !== result.path || typeof call.arguments.content !== "string"
    || Buffer.byteLength(call.arguments.content) < 800) return 0;
  const content = source.content.slice();
  content[index] = { ...call, arguments: { ...call.arguments,
    content: "[Saved body omitted from replay. Use lia_work_read for the current revision.]" } };
  messages[batch] = { ...source, content };
  return Buffer.byteLength(JSON.stringify(call)) - Buffer.byteLength(JSON.stringify(content[index]));
}

// Pi's estimate for the retained tail can be optimistic for dense JSON. Only
// shorten old, recoverable data in this request. Pi still gets the complete
// conversation for its native summary, and the session file is unchanged.
export function budgetReplay(messages: Message[], window: number): ReplayStats {
  const summary = messages.findLast(m => m.role === "compactionSummary");
  const latest = messages.findLastIndex(m => m.role === "assistant" && m.stopReason !== "error");
  let retained = 0;
  let total = 0;
  for (const m of messages) {
    if (m.role === "system") continue;
    const bytes = "summary" in m ? Buffer.byteLength(m.summary)
      : "content" in m ? Buffer.byteLength(JSON.stringify(m.content)) : 0;
    total += bytes;
    if (summary && m.timestamp <= summary.timestamp) retained += bytes;
  }
  const stats = { window_tokens: window, conversation_bytes: total, reduced_results: 0, reduced_writes: 0, saved_bytes: 0 };
  if (window <= 0) return stats;
  // Budget bytes, not inferred provider tokens. Aim for a smaller stable
  // prefix after compaction, then free space in chunks to avoid cache churn.
  const retainedExcess = Math.max(0, retained - window * 0.75);
  const step = window / 4;
  const excess = Math.max(0, total - window * 1.25);
  const target = Math.max(retainedExcess, Math.ceil(excess / step) * step);
  let batch = -1;
  for (let i = 0; i < latest && stats.saved_bytes < target; i++) {
    const m = messages[i];
    if (m.role === "assistant") batch = i;
    if (m.role === "user") batch = -1;
    if (m.role !== "toolResult" || m.content.length !== 1) continue;
    // Only reduce post-compaction results if the whole request is still large.
    if (summary && m.timestamp > summary.timestamp && stats.saved_bytes >= excess) break;
    if (m.toolName === "lia_work_write") {
      const bytes = shortenWrite(messages, batch, m);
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
    if (m.toolName === "lia_read" && (Array.isArray(data.items) ? rows(data.items) : [data])
      .some(item => item.next_offset != null || item.payload_available === false
        || !["verified", "verified_prefix", "verified_indexed"].includes(String(item.original_status)))) continue;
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
    stats.reduced_results++;
    stats.saved_bytes += savedBytes;
  }
  return stats;
}

function unsavedProgress(branch: SessionEntry[]): string[] {
  const refs = new Set<string>();
  for (let i = branch.length - 1; i >= 0 && refs.size < MAX_EVIDENCE; i--) {
    const entry = branch[i];
    if (entry.type !== "message" || entry.message.role !== "toolResult") continue;
    const message = entry.message;
    if (message.toolName === "lia_index_source" && successfulToolResult(message)) break;
    if (message.toolName !== "lia_read" && message.toolName !== "lia_query") continue;
    const data = successfulToolResult(message);
    if (data) for (const ref of recordRefs(data)) refs.add(ref);
  }
  if (!refs.size) return [];
  return [
    `Recent record references (not conclusions): ${[...refs].slice(0, MAX_EVIDENCE).join(", ")}.`,
    "At this checkpoint no finding or open task was saved. Preserve material observations with lia_finding and remaining questions with lia_todo before widening the search. If the current objective is answered, deliver the requested result.",
  ];
}

function workNotes(branch: SessionEntry[], redact: Options["redact"]): string[] {
  const drafts = new Map<string, Draft>();
  const calls = new Map<string, JsonObject>();
  let published: string | undefined;
  for (const entry of branch) {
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
    if (!review && !["lia_work_write", "lia_work_read", "lia_finalize_report"].includes(tool)) continue;
    const data = successfulToolResult(message);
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
    if (tool === "lia_work_read" && !previous) continue;
    const draft: Draft = previous?.sha256 === sha256 ? previous : { path, sha256 };
    if (review && typeof data.review_state === "string") {
      draft.review = line(data.review_state, 40, redact);
      const progress = object(data.review_progress) ? data.review_progress : {};
      draft.unresolvedChecks = quantity(progress.unpassed_checks);
      draft.unresolvedCitations = quantity(progress.unresolved_citations);
    }
    drafts.delete(path);
    drafts.set(path, draft);
    const oldest = drafts.keys().next().value;
    if (drafts.size > MAX_WATCHED_DRAFTS && oldest !== undefined) drafts.delete(oldest);
  }
  const recent = [...drafts.values()].slice(-2).reverse().map((draft) => [
    `Draft ${line(draft.path, 180, redact)}`,
    `SHA-256 ${draft.sha256}`,
    draft.review ? `last observed review: ${draft.review}` : "",
    draft.unresolvedChecks && draft.unresolvedChecks !== "0" ? `unresolved checks: ${draft.unresolvedChecks}` : "",
    draft.unresolvedCitations && draft.unresolvedCitations !== "0" ? `unresolved citations: ${draft.unresolvedCitations}` : "",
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
    references.push("Findings:", ...state.findings.map((finding) => `- F${finding.id}: ${finding.title}`));
  } else references.push("Findings:", "- No saved findings returned.");
  if (evidence.length) references.push(`Relevant evidence: ${evidence.map((record) => `E${record}`).join(", ")}`);
  if (state.queries.length) references.push("Saved query previews (retrieve exact results with lia_case_state and query_id):", ...state.queries);
  const cited = state.citedQueries.slice(0, 8);
  if (cited.length) references.push(`Other queries cited by findings: ${cited.map((query) => `Q${query}`).join(", ")}`);
  return [...work, ...references];
}

export function registerCaseCompaction(pi: ExtensionAPI, options: Options) {
  let refresh = true;
  let operator: OperatorMessage[] = [];
  let caseNote = "";

  function refreshContext() { refresh = true; }
  pi.on("session_start", refreshContext);
  pi.on("session_tree", refreshContext);
  pi.on("session_compact", refreshContext);
  pi.on("before_agent_start", refreshContext);

  // Pi owns summary generation and the retained conversation.
  pi.on("context", async (event, ctx) => {
    if (refresh) {
      refresh = false;
      const branch = ctx.sessionManager.getBranch();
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
      const work = workNotes(current, options.redact);
      const reminder = saved.available && !saved.findings.length && !saved.openTasks.length
        && !work.length && !saved.uncertain.length && current.some(e => e.type === "compaction")
        ? unsavedProgress(current) : [];
      caseNote = [`LIA case ${options.caseId}. Saved case data and work receipts.`,
        ...work, ...outline(saved), ...reminder].join("\n");
    }
    const notes: Message[] = [];
    const contextWindow = ctx.getContextUsage?.()?.contextWindow ?? ctx.model?.contextWindow ?? 32_768;
    const missing = omittedOperatorText(operator, event.messages, options.redact, contextWindow);
    if (missing) notes.push({ role: "custom", customType: "lia.operator-context", content: missing, display: false, timestamp: Date.now() });
    notes.push({ role: "custom", customType: "lia.case-context", content: caseNote, display: false, timestamp: Date.now() });
    const messages = event.messages.slice();
    const afterSummary = messages.findLastIndex((message) => message.role === "compactionSummary" || message.role === "branchSummary") + 1;
    messages.splice(afterSummary, 0, ...notes);
    options.onReplay(budgetReplay(messages, contextWindow));
    return { messages };
  });
}
