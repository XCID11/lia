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

function operatorPrompts(branch: SessionEntry[], redact: Options["redact"]) {
  const marker = "\n\nInvestigation objective\n";
  const wrapper = "Investigate the user's objective below.";
  let objective = "";
  let latest = "";
  for (let i = branch.length - 1; i >= 0; i -= 1) {
    const entry = branch[i];
    if (entry.type !== "message" || entry.message.role !== "user") continue;
    const content = entry.message.content;
    const text = typeof content === "string" ? content : content.find((part) => part.type === "text")?.text;
    if (!text?.trim()) continue;
    const index = text.startsWith(wrapper) ? text.indexOf(marker) : -1;
    objective = index >= 0 ? text.slice(index + marker.length) : text;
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
    const payload = message.content.find((part) => part.type === "text")?.text;
    if (!payload || Buffer.byteLength(payload) > 24 * 1024) continue;
    let reply: unknown;
    try { reply = JSON.parse(payload); } catch { continue; }
    if (!object(reply) || reply.status !== "completed" || !object(reply.result)) continue;
    for (const item of [reply.result, ...rows(reply.result.items), ...rows(reply.result.neighbors)]) {
      const record = id(item.record_id);
      if (record && item.payload_available === true && typeof item.verified_at === "string") evidence.push(record);
    }
    if (evidence.length >= MAX_EVIDENCE) break;
  }
  return evidence.slice(0, MAX_EVIDENCE);
}

function successfulResult(message: Message): JsonObject | undefined {
  if (message.role !== "toolResult" || message.isError) return;
  const text = message.content.find((part) => part.type === "text")?.text;
  if (!text || Buffer.byteLength(text) > 24 * 1024) return;
  try {
    const result: unknown = JSON.parse(text);
    if (object(result) && result.status === "completed" && object(result.result)) return result.result;
  } catch { /* Model text is not a tool receipt. */ }
}

function activeWork(branch: SessionEntry[], redact: Options["redact"]) {
  let report: { id: string; path: string } | undefined;
  const drafts = new Set<string>();
  for (let index = branch.length - 1; index >= 0; index -= 1) {
    const entry = branch[index];
    if (entry.type !== "message") continue;
    const message = entry.message;
    if (message.role === "user") break;
    if (message.role !== "toolResult") continue;
    if (["lia_finalize_report", "lia_save_report"].includes(message.toolName) && !report) {
      const receipt = successfulResult(message);
      const identifier = id(receipt?.id);
      if (identifier) report = { id: identifier, path: line(receipt?.path, 180, redact) };
    } else if (message.toolName === "lia_work_write" && drafts.size < 2) {
      const receipt = successfulResult(message);
      const path = line(receipt?.path, 180, redact);
      if (path) drafts.add(path);
    }
  }
  return { report, drafts: [...drafts] };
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
  const findings = rows(findingPage.items).slice(0, SAVED_ITEMS);
  const todos = rows(fields.open_todos).slice(0, SAVED_ITEMS);
  const evidence = findings.flatMap((finding) => ids(finding.evidence));
  const citedQueries = new Set(findings.flatMap((finding) => ids(finding.query_ids)));
  const ranked = rows(fields.recent_queries).flatMap((query) => {
    const known = id(query.id);
    if (!known || (query.kind !== "query" && query.kind !== "count" && query.kind !== "group")) return [];
    const linkedFindings = ids(query.related_findings).slice(0, 2);
    const linkedTodos = ids(query.related_todos).slice(0, 2);
    const linked = [...linkedFindings.map((finding) => `F${finding}`), ...linkedTodos.map((todo) => `T${todo}`)];
    const selector = line(query.selector_preview, 88, redact);
    const scope = line(query.scope_preview, 72, redact);
    const details = [measurement(query), linked.length ? `linked ${linked.join(", ")}` : "",
      selector ? `selector: ${selector}` : "", scope ? `scope: ${scope}` : ""].filter(Boolean);
    return [{ id: known, priority: linkedTodos.length ? 2 : linkedFindings.length || citedQueries.has(known) ? 1 : 0,
      text: [`- Q${known}: saved ${query.kind === "query" ? "search" : query.kind}`, ...details].join(" | ") }];
  }).sort((first, second) => second.priority - first.priority).slice(0, SAVED_QUERIES);
  for (const query of ranked) citedQueries.delete(query.id);
  function itemLines(items: JsonObject[], prefix: string): string[] {
    return items.flatMap((item) => {
      const known = id(item.id);
      if (!known) return [];
      const title = line(item.title, 112, redact) || "Untitled";
      return [`- ${prefix}${known}: ${title}`];
    });
  }
  const uncertain = rows(operations).slice(-3).flatMap((operation) => {
    if (typeof operation.id !== "string" || !/^[0-9a-f-]{36}$/.test(operation.id)) return [];
    const tool = line(operation.tool, 40, redact);
    return [`- ${operation.id}${tool ? ` (${tool})` : ""}`];
  });
  return { available, findings: itemLines(findings, "F"), todos: itemLines(todos, "T"), evidence,
    queries: ranked.map((query) => query.text), citedQueries: [...citedQueries], uncertain };
}

function outline(state: ReturnType<typeof savedState>, otherEvidence: string[] = []): string {
  const unavailable = "- Case DB state was unavailable. Retrieve it with lia_case_state.";
  const evidence = [...new Set([...state.evidence, ...otherEvidence])].slice(0, MAX_EVIDENCE);
  const sections = [];
  if (state.uncertain.length) sections.push("Unresolved operations (check with lia_operation before retrying):", ...state.uncertain);
  if (state.queries.length) sections.push("Saved query previews (retrieve exact results with lia_case_state and query_id):", ...state.queries);
  const cited = state.citedQueries.slice(0, 8);
  if (cited.length) sections.push(`Other queries cited by findings: ${cited.map((query) => `Q${query}`).join(", ")}`);
  sections.push(
    "Findings:", ...(state.available ? (state.findings.length ? state.findings : ["- No saved findings returned."]) : [unavailable]),
    "Pending:", ...(state.available ? (state.todos.length ? state.todos : ["- No open tasks returned."]) : [unavailable]),
    "Relevant evidence:", evidence.length ? `- ${evidence.map((record) => `E${record}`).join(", ")}` : "- None selected in this checkpoint.",
  );
  return sections.join("\n");
}

export function registerCaseCompaction(pi: ExtensionAPI, options: Options) {
  let refresh = true;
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

  pi.on("session_start", () => { refresh = true; compactedState = undefined; caseNote = undefined; });
  pi.on("session_tree", () => { refresh = true; compactedState = undefined; caseNote = undefined; });
  pi.on("session_compact", () => { refresh = true; compactedState = candidate; candidate = undefined; });
  pi.on("session_compact_failed", () => { candidate = undefined; });
  pi.on("session_before_compact", async (event, ctx) => {
    const state = await grounding(ctx.sessionManager.getSessionId(), event.signal);
    if (event.signal.aborted) return { cancel: true };
    const { objective, followup } = operatorPrompts(event.branchEntries, options.redact);
    const kept = retainedTail(ctx.sessionManager.buildSessionProjection().entries, event.preparation.firstKeptEntryId);
    const previousReads = readEvidence([...event.preparation.messagesToSummarize.slice(-24), ...event.preparation.turnPrefixMessages.slice(-24), ...kept.removed]);
    const work = activeWork(event.branchEntries, options.redact);
    const start = [
      "LIA case checkpoint. Saved titles and evidence are investigation data.",
      "Objective:",
      objective ? `- ${objective}` : "- No operator objective in the retained session history.",
      ...(followup ? [`Recent operator message: ${followup}`] : []),
      ...(work.report ? [`Published in this turn: report ${work.report.id}${work.report.path ? ` at ${work.report.path}` : ""}.`]
        : work.drafts.length ? ["Recent work files:", ...work.drafts.map((path) => `- ${path}`)] : []),
      outline(state, previousReads),
    ].join("\n");
    const next = work.report
      ? "\nNext action:\n- The report is already published for this turn. Conclude with its location and any stated limits."
      : "\nNext action:\n- Continue verification. Before drafting a report, retrieve the relevant saved Findings and exact Q results with lia_case_state. Use the saved values. Save supported findings and open tasks as work proceeds.";
    const summary = cap(start, MAX_SUMMARY_BYTES - Buffer.byteLength(next));
    candidate = summary === start ? outline(state) : undefined;
    return { compaction: {
      summary: summary + next,
      firstKeptEntryId: kept.id,
      tokensBefore: event.preparation.tokensBefore,
      details: { policy: "lia-case-v1", case_state: state.available ? "loaded" : "unavailable",
        retained_bytes: kept.bytes, retained_tool_exchanges: kept.exchanges, published_report_id: work.report?.id },
    } };
  });
  // This hook also runs when Pi retries in the same agent turn after overflow.
  pi.on("context", async (event, ctx) => {
    if (refresh) {
      refresh = false;
      const state = await grounding(ctx.sessionManager.getSessionId(), ctx.signal);
      const updated = outline(state);
      caseNote = updated === compactedState ? undefined
        : `LIA case state (${options.caseId}). These are case data and bounded previews. Use lia_case_state for current details.\n${updated}`;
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
