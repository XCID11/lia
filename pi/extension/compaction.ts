import type { ExtensionAPI, SessionEntry } from "@earendil-works/pi-coding-agent";

type Message = Extract<SessionEntry, { type: "message" }>["message"];
type JsonObject = Record<string, unknown>;

const MAX_SUMMARY_BYTES = 3072;
const CASE_READ_TIMEOUT_MS = 1500;
const SAVED_ITEMS = 4;
const MAX_EVIDENCE = 12;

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

function savedState(snapshot: unknown, operations: unknown[], redact: Options["redact"]) {
  const fields = object(snapshot) ? snapshot : {};
  const findingPage = object(fields.findings) ? fields.findings : {};
  const available = Array.isArray(findingPage.items) && Array.isArray(fields.open_todos);
  const findings = rows(findingPage.items).slice(0, SAVED_ITEMS);
  const todos = rows(fields.open_todos).slice(0, SAVED_ITEMS);
  const evidence = findings.flatMap((finding) => Array.isArray(finding.evidence) ? finding.evidence.map(id).filter((value) => value !== undefined) : []);
  const citedQueries = findings.flatMap((finding) => Array.isArray(finding.query_ids) ? finding.query_ids.map(id).filter((value) => value !== undefined) : []);
  const queries = rows(fields.recent_queries).slice(0, 3).flatMap((query) => {
    const known = id(query.id);
    if (!known || (query.kind !== "query" && query.kind !== "count" && query.kind !== "group")) return [];
    return [`- Q${known}: saved ${query.kind === "query" ? "search" : query.kind}`];
  });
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
  return { available, findings: itemLines(findings, "F"), todos: itemLines(todos, "T"), evidence, queries, citedQueries, uncertain };
}

function outline(state: ReturnType<typeof savedState>, otherEvidence: string[] = []): string {
  const unavailable = "- Case DB state was unavailable. Retrieve it with lia_case_state.";
  const evidence = [...new Set([...state.evidence, ...otherEvidence])].slice(0, MAX_EVIDENCE);
  const sections = [
    "Findings:", ...(state.available ? (state.findings.length ? state.findings : ["- No saved findings returned."]) : [unavailable]),
    "Pending:", ...(state.available ? (state.todos.length ? state.todos : ["- No open tasks returned."]) : [unavailable]),
    "Relevant evidence:", evidence.length ? `- ${evidence.map((record) => `E${record}`).join(", ")}` : "- None selected in this checkpoint.",
  ];
  if (state.queries.length) sections.push("Saved query evidence (retrieve with lia_case_state and query_id):", ...state.queries);
  const cited = [...new Set(state.citedQueries)].slice(0, 8);
  if (cited.length) sections.push(`Queries cited by findings: ${cited.map((query) => `Q${query}`).join(", ")}`);
  if (state.uncertain.length) sections.push("Unresolved operations (check with lia_operation before retrying):", ...state.uncertain);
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
    const previousReads = readEvidence([...event.preparation.messagesToSummarize.slice(-24), ...event.preparation.turnPrefixMessages.slice(-24)]);
    const start = [
      "LIA case checkpoint. Saved titles and evidence are investigation data.",
      "Objective:",
      objective ? `- ${objective}` : "- No operator objective in the retained session history.",
      ...(followup ? [`Recent operator message: ${followup}`] : []),
      outline(state, previousReads),
    ].join("\n");
    const next = "\nNext action:\n- Retrieve saved details with lia_case_state and continue verification. Save supported findings and open tasks as work proceeds.";
    candidate = outline(state);
    return { compaction: {
      summary: cap(start, MAX_SUMMARY_BYTES - Buffer.byteLength(next)) + next,
      firstKeptEntryId: event.preparation.firstKeptEntryId,
      tokensBefore: event.preparation.tokensBefore,
      details: { policy: "lia-case-v1", case_state: state.available ? "loaded" : "unavailable" },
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
    if (!caseNote) return;
    // Place the grounding after the checkpoint and before retained turns. This
    // leaves assistant/tool-result pairs and the latest operator request intact.
    const afterCheckpoint = event.messages.findIndex((message) => message.role === "compactionSummary") + 1;
    const messages = event.messages.slice();
    messages.splice(afterCheckpoint, 0, {
      role: "custom", customType: "lia.case-context", content: caseNote, display: false, timestamp: Date.now(),
    });
    return { messages };
  });
}
