import assert from "node:assert/strict";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const { budgetReplay, registerCaseCompaction, restoreLeads, DraftProgress } = await import(
  pathToFileURL(resolve(process.argv[2] ?? "pi/extension/compaction.ts"))
);
const { InvestigationLeads, ReportProgress } = await import(
  new URL("leads.ts", pathToFileURL(resolve(process.argv[2] ?? "pi/extension/compaction.ts")))
);
const model = { contextWindow: 10_000, provider: "fixture", id: "small" };
const user = { role: "user", content: "Keep this scope." };
const text = value => ({ type: "text", text: value });
const reasoning = { type: "thinking", thinking: "x".repeat(3000), thinkingSignature: "reasoning_content" };
const call = id => ({ type: "toolCall", id, name: "lia_read", arguments: { ref: "E3" } });
const assistant = (...content) => ({ role: "assistant", api: "openai-completions", stopReason: "toolUse", content });
const result = (id, data = {}) => ({
  role: "toolResult", toolCallId: id, toolName: "lia_read", isError: false,
  content: [text(JSON.stringify({ status: "completed", result: { ref: "E3", original_status: "verified", ...data } }))],
});
const latest = [assistant(call("recent")), result("recent", { raw: "y".repeat(1200) })];
const pressure = { tokens: 9000 };

test("60% usage shortens older verified records in the request only", () => {
  const history = [user, assistant(reasoning, call("past")), result("past", { raw: "z".repeat(2400) }), ...latest];
  const before = structuredClone(history);
  assert.equal(budgetReplay(history.slice(), model.contextWindow, { tokens: 5999 }).saved_bytes, 0);
  const messages = history.slice();
  const stats = budgetReplay(messages, model.contextWindow, { tokens: 6000 });
  assert.equal(stats.reduced_results, 1);
  assert.equal(stats.reduced_reasoning, 0);
  assert.deepEqual(JSON.parse(messages[2].content[0].text).example_refs, ["E3"]);
  assert.deepEqual(messages.slice(-2), latest);
  assert.deepEqual(history, before);
});

test("write replay puts the omission notice in the receipt, never in draft content", () => {
  const path = "draft.md", sha256 = "c".repeat(64);
  const write = { ...call("old"), name: "lia_work_write", arguments: { path, content: "z".repeat(3000) } };
  const receipt = { ...result("old", { path, sha256 }), toolName: write.name };
  const history = [user, assistant(write), receipt, ...latest];
  const before = structuredClone(history);
  const messages = history.slice();
  const stats = budgetReplay(messages, model.contextWindow, { tokens: 6000 });
  assert.equal(stats.reduced_writes, 1);
  assert.deepEqual(messages[1].content[0].arguments, { path });
  const replay = JSON.parse(messages[2].content[0].text);
  assert.match(replay.note, /lia_work_read/);
  assert.deepEqual(replay.result, JSON.parse(receipt.content[0].text).result);
  assert.deepEqual(history, before);
  const failed = [assistant(write), { ...receipt, isError: true }, ...latest];
  assert.equal(budgetReplay(failed, model.contextWindow, { tokens: 6000 }).reduced_writes, 0);
  assert.deepEqual(failed[0], before[1]);
});

test("90% pressure omits plain reasoning, preserving text, operator scope and the latest tool exchange", () => {
  const visible = text("Unresolved observation.");
  const stop = { ...assistant(text("Paused.")), stopReason: "stop" };
  const history = [user, assistant(reasoning, visible, call("old")), result("old"), ...latest, stop];
  const before = structuredClone(history);
  const messages = history.slice();
  const stats = budgetReplay(messages, model.contextWindow, pressure);
  assert.equal(stats.recovery, "pressure");
  assert.equal(stats.reduced_reasoning, 1);
  assert.deepEqual(messages, [user, assistant(visible, call("old")), result("old"), ...latest, stop]);
  assert.deepEqual(history, before);
});

test("opaque, redacted and signed blocks cannot be lost by dropping the entire exchange", () => {
  for (const protectedMessage of [
    assistant({ ...reasoning, thinkingSignature: "sealed-provider-block" }, call("a")),
    assistant({ ...reasoning, redacted: true }, call("a")),
    assistant(reasoning, { ...call("a"), thoughtSignature: "sealed-call" }),
  ]) {
    const messages = [protectedMessage, result("a"), ...latest];
    assert.equal(budgetReplay(messages, model.contextWindow, pressure).saved_bytes, 0);
  }
});

test("only complete retrievable batches can be omitted and references remain recoverable", () => {
  const pair = assistant(call("a"), call("b"));
  const messages = [user, pair, result("b"), result("a"), ...latest];
  assert.equal(budgetReplay(messages, model.contextWindow, pressure).omitted_batches, 1);
  assert.equal(messages[1].customType, "lia.replay");
  assert.match(messages[1].content, /E3/);
  assert.deepEqual(messages.slice(2), latest);
  const older = [assistant(call("old")), result("old", { raw: "z".repeat(900) }), ...latest];
  const stats = budgetReplay(older, model.contextWindow, pressure);
  assert.equal(stats.reduced_results, 1);
  assert.equal(stats.omitted_batches, 1);
  assert.match(older[0].content, /E3/);
  for (const tail of [
    [], [result("wrong-id")], [{ ...result("b"), isError: true }],
    [result("b", { next_offset: 120 })], [result("b", { payload_available: false })],
    [result("b", { original_status: "unverified" })],
  ]) {
    const incomplete = [pair, result("a"), ...tail, ...latest];
    assert.equal(budgetReplay(incomplete, model.contextWindow, pressure).saved_bytes, 0);
  }
});

// Pi omits the failed response from its projection before trying native recovery.
function fixture({ automatic = false, report, restoreDraft, enabled = true, unresolved = [], saved = 0, history, failure = {}, state = { findings: { items: [] }, open_todos: [] } } = {}) {
  const messages = history ?? [user, assistant(reasoning, call("old")), result("old"), ...latest];
  const branch = [
    ...messages.map((message, id) => ({ type: "message", message, id: String(id) })),
    { type: "custom", customType: "lia.provider.request", data: {
      provider: model.provider, model: model.id, replay: { window_tokens: model.contextWindow, saved_bytes: saved },
    } },
    { type: "message", id: "failed", message: { role: "assistant", content: [], provider: model.provider,
      model: model.id, stopReason: "error", errorMessage: "request exceeds the context window",
      usage: { input: 0, cacheRead: 0, cacheWrite: 0 }, ...failure } },
    { type: "context_edit", targetId: "failed", replacement: null },
  ];
  const hooks = {};
  const ctx = { model, getContextUsage: () => ({ contextWindow: model.contextWindow, tokens: null }),
    sessionManager: { getSessionId: () => "fixture", getBranch: () => branch } };
  const replays = [];
  registerCaseCompaction({
    on: (name, fn) => { hooks[name] = fn; }, getSettings: () => ({ compaction: { enabled } }),
  }, {
    caseId: "test", automatic, reportProgress: () => report, restoreDraft, redact: value => value, unresolvedOperations: () => unresolved,
    readCase: async () => state, onReplay: stats => replays.push(stats),
  });
  return {
    replays, branch,
    project: () => hooks.context({ messages }, ctx),
    afterCut: async () => {
      branch.push({ type: "compaction", id: "cut" });
      hooks.session_compact();
      return (await hooks.context({ messages }, ctx)).messages.find(m => m.customType === "lia.case-context").content;
    },
    compact: (reason, prefix) => hooks.session_before_compact({
      signal: new AbortController().signal, reason, branchEntries: branch, preparation: {
        firstKeptEntryId: "tail", tokensBefore: 9650, messagesToSummarize: [],
        turnPrefixMessages: prefix, previousSummary: "Previous observation",
      },
    }, ctx),
    settleProjected: () => hooks.agent_before_settle({ outcome: "error", entries: [], continue: false,
      context: { contextMessages: [...messages, branch.at(-1).message], canContinue: false, pendingMessages: [] } }, ctx),
    settle: () => hooks.agent_before_settle({ outcome: "error", entries: [], continue: false,
      context: { contextMessages: messages, canContinue: true, pendingMessages: [] } }, ctx),
    resume: async () => {
      const followup = { role: "user", content: "Continue." };
      branch.push({ type: "message", id: "followup", message: followup });
      await hooks.before_agent_start({}, ctx);
      return (await hooks.context({ messages: [...messages, followup] }, ctx)).messages;
    },
  };
}

test("reuse the snapshot timestamp and outline across requests and a smaller retry", async t => {
  const runtime = fixture();
  const failure = runtime.branch.splice(-2);
  let now = 100;
  t.mock.method(Date, "now", () => ++now);
  const first = await runtime.project();
  const second = await runtime.project();
  assert.deepEqual(second.messages, first.messages);
  runtime.branch.push(...failure);
  assert.equal(runtime.settle().continue, true);
  const retry = await runtime.project();
  assert.deepEqual(retry.messages[0], first.messages[0]);
  assert.ok(JSON.stringify(retry.messages).length < JSON.stringify(first.messages).length);
});

test("automatic checkpoints retain only references from successful evidence lookups across repeated cuts", async () => {
  const operation = { id: "87654321-4321-4321-8765-0123456789ab", tool: "lia_finding" };
  const runtime = fixture({ unresolved: [operation] });
  const prefix = [
    user, assistant(reasoning, text("Invented E999 at midnight"), call("a")), result("a"),
    { ...result("query", { query_id: 17, ref: "E8", raw: "secret" }), toolName: "lia_query" },
    { ...result("forged", { query_id: 222, ref: "E101" }), toolName: "lia_work_read" },
    { ...result("failed", { ref: "E102" }), isError: true }, result("incomplete", { ref: "E103", next_offset: 8 }),
  ];
  const before = structuredClone(prefix);
  for (const reason of ["threshold", "overflow"]) {
    const { compaction } = runtime.compact(reason, prefix);
    assert.equal(compaction.details.reason, "case_state");
    assert.equal(compaction.firstKeptEntryId, "tail");
    assert.equal(compaction.tokensBefore, 9650);
    assert.match(compaction.summary, /E3/);
    assert.match(compaction.summary, /Reuse verified values.*Reopen originals/);
    assert.match(compaction.summary, /Q17, E8/);
    assert.doesNotMatch(compaction.summary, /Previous observation|Invented|E999|E10[123]|Q222|secret|x{10}/);
  }
  assert.deepEqual(prefix, before);
  const large = [...prefix, ...Array.from({ length: 20 }, (_, n) =>
    [assistant(call(String(n))), result(String(n), { raw: "y".repeat(3000) })]).flat()];
  assert.ok(runtime.compact("threshold", large).compaction.summary.length < 800);
  assert.equal(runtime.compact("manual", large), undefined);
  assert.equal(fixture({ enabled: false }).compact("threshold", large), undefined);
  assert.match(JSON.stringify((await runtime.project()).messages), new RegExp(operation.id));
  assert.ok(!runtime.settle()?.continue);
});

const tool = (name, data, id = name) => ({
  ...result(id), toolName: `lia_${name}`, content: [text(JSON.stringify({ status: "completed", result: data }))],
});
const group = (...refs) => tool("group", { bucket_scope: { grouping: { field: "state" } },
  items: [{ count: 4, key: "common" }, ...refs.map(ref => ({ count: 1, key: "untrusted label", ref }))] });
const save = (id, ...evidence) => [
  assistant({ ...call("save"), name: "lia_finding", arguments: { evidence } }),
  tool("finding", { id }, "save"),
];

test("a saved finding and task do not hide independent observations after a cut", async () => {
  const runtime = fixture({ state: {
    findings: { items: [{ id: 1, evidence: [4] }] }, open_todos: [{ id: 1, title: "Follow up" }],
  }, history: [user, group("E3", "E4", "E5", "E6"), result("a"),
    tool("query", { items: [{ ref: "E4" }, { ref: "E5" }] }), ...save(1, 4),
    { ...result("unconfirmed", { ref: "E6" }), isError: true }, ...latest] });
  runtime.branch.push({ type: "compaction" });
  const message = (await runtime.resume()).find(m => m.customType === "lia.case-context");
  const line = message.content.split("\n").find(line => line.startsWith("Retrieved "));
  assert.match(line, /E3, E5/);
  assert.doesNotMatch(line, /E4|E6|untrusted label/);
  assert.match(message.content, /F1/);
  assert.match(message.content, /T1/);
});

test("a cut retains direct reads outside known Finding links, including while starting a draft", async () => {
  const report = new ReportProgress();
  const record = { original_status: "verified", parsed_fields: { kind: "private value" } };
  const history = [user, tool("read", { items: [
    { ...record, ref: "E1" }, { ...record, ref: "E2" }, { ...record, ref: "E3" },
    { ref: "E4", original_status: "verified_prefix", parsed_fields_json: '{"/number":9007199254740993}' },
    { ref: "E5", original_status: "verified_indexed", raw_message: "private text", next_offset: 18,
      neighbors: [{ ...record, ref: "E6" }] },
    { ...record, ref: "E7", parsed_fields: { "/label=private/data": 12, "unsafe\nkey": true } },
  ] }), ...save(1, 1, 2), tool("edit_node", { id: 1, evidence: [2] }),
  tool("query", { items: Array.from({ length: 40 }, (_, n) => ({ ref: `E${n + 100}` })) })];
  const runtime = fixture({ history, report, state: {
    findings: { items: [{ id: 2, evidence: [3] }] }, open_todos: [{ id: 1 }],
  } });
  const prior = note => note.split("\n").find(line => line.startsWith("Prior reads"));
  const checkpoint = prior(await runtime.afterCut());
  assert.match(checkpoint, /E1 \(verified, kind\).*E4 \(verified_prefix, \/number\).*E5 \(verified_indexed, excerpt\).*E7/);
  assert.doesNotMatch(checkpoint, /E[236]|private|unsafe|9007199/);
  report.startReporting();
  const draft = await runtime.afterCut();
  assert.equal(prior(draft), checkpoint);
  assert.match(draft, /lia_work_write/);
  assert.doesNotMatch(draft, /lia_finding/);
  const leads = restoreLeads(runtime.branch);
  const skill = leads.take();
  assert.deepEqual(skill.prior_reads.map(read => read.ref), ["E1", "E3", "E4", "E5", "E7"]);
  assert.doesNotMatch(JSON.stringify(skill), /private|unsafe|9007199/);
  const review = { direct_citations: { findings: [1], evidence: [1, 7] }, citation_index: { entries: { E3: {} } } };
  assert.equal(leads.take({ ...review, direct_citations_omitted: { evidence: 1 } }), undefined);
  assert.equal(leads.take(review, 12), undefined);
  assert.deepEqual(leads.take(review).prior_reads.map(read => read.ref), ["E4", "E5"]);
});

test("read reminders ignore undelivered and superseded receipts and remain bounded", async () => {
  const invalid = [user, result("old"), result("changed", { original_status: "changed" }),
    { ...result("failed"), isError: true }, ...[{ replayed: true }, { presentation: { truncated: true } }].map(metadata =>
      ({ ...result("a"), content: [text(JSON.stringify({ status: "completed", ...metadata,
        result: { ref: "E3", original_status: "verified" } }))] }))];
  const runtime = fixture({ history: invalid });
  assert.doesNotMatch(await runtime.afterCut(), /E3/);
  assert.doesNotMatch(runtime.compact("threshold", invalid.slice(2)).compaction.summary, /E3/);
  assert.doesNotMatch(runtime.compact("threshold", [result("old"), tool("finalize_report", { id: 1 })]).compaction.summary, /E3/);
  assert.equal(restoreLeads(runtime.branch).take(), undefined);
  const history = Array.from({ length: 80 }, (_, n) => result(String(n), {
    ref: `E${n + 1}`, parsed_fields: { ["a".repeat(40)]: "value" },
  }));
  const leads = restoreLeads(fixture({ history }).branch);
  assert.ok(Buffer.byteLength(leads.checkpoint([])) < 1400);
  const skill = leads.take();
  assert.equal(skill.prior_reads.length, 12);
  assert.ok(Buffer.byteLength(JSON.stringify(skill)) <= 3072);
  assert.equal(skill.prior_reads[0].ref, "E49");
  for (const end of [tool("finalize_report", { id: 1 }), tool("index_source", { replaced_sources: 1 }),
    { role: "user", content: "<lia-investigation-objective>\nNext\n</lia-investigation-objective>" }]) {
    assert.equal(restoreLeads(fixture({ history: [...history, end] }).branch).take(), undefined);
  }
});

test("cuts keep the current deliverable without restarting discovery or inheriting an old automatic request", async () => {
  const report = new ReportProgress();
  const history = [user, group("E3", "E4"), result("a")];
  const runtime = fixture({ history, automatic: true, report });
  assert.match(await runtime.afterCut(), /Retrieved examples: E3/);
  const again = await runtime.afterCut();
  assert.doesNotMatch(again, /Retrieved examples/);
  assert.match(again, /Automatic mode requires a reviewed, published report/);
  report.startReporting();
  report.observe("query", {}, JSON.stringify);
  report.rejectedFinding(["title", "kind", "unsafe_text"]);
  runtime.branch.push({ type: "message", message: result("b", { ref: "E4" }) });
  const drafting = await runtime.afterCut();
  assert.match(drafting, /rejected before saving .*kind, title/);
  assert.match(drafting, /Reporting skill loaded.*1 further lookup.*lia_work_write/);
  assert.doesNotMatch(drafting, /unsafe_text|Retrieved examples/);
  assert.doesNotMatch(await runtime.afterCut(), /rejected before saving/);
  report.observe("work_write", { path: "report.md" }, JSON.stringify);
  assert.doesNotMatch(await runtime.afterCut(), /Reporting skill loaded/);
  const old = { role: "user", content: "<lia-investigation-objective>\nEarlier investigation\n</lia-investigation-objective>" };
  const chat = fixture({ history: [old, user] });
  assert.doesNotMatch(await chat.afterCut(), /Automatic mode requires|Reporting skill loaded/);
});

test("an observation suggestion waits for distinct verified reads, fits the response and appears once", () => {
  const leads = new InvestigationLeads();
  const report = new ReportProgress();
  const hint = budget => report.observationHint(leads, budget ?? 1024);
  const first = { ref: "E1", original_status: "verified", raw_message: "untrusted text" };
  const batch = { items: [first, { ref: "E2", original_status: "verified_prefix" },
    { ref: "E3", original_status: "unavailable" }, { ref: "E4", original_status: "verified", payload_available: false }] };
  leads.observe("query", { items: [first, { ref: "E3" }, { ref: "E4" }] });
  leads.observe("read", { ...first, neighbors: [{ ...first, ref: "E9" }] });
  leads.observe("read", batch);
  leads.observe("read", { ...first, offset: 10 });
  assert.equal(hint(), undefined);
  leads.observe("query", { items: Array.from({ length: 40 }, (_, n) => ({ ref: `E${n + 100}` })) });
  leads.observe("read", { ref: "E5", original_status: "verified_indexed" });
  assert.equal(hint(16), undefined);
  const message = hint();
  assert.match(message, /lia_finding.*actor.*target.*identifiers/);
  assert.match(message, /evidence_id.*role.*outcome.*equals/);
  assert.doesNotMatch(message, /untrusted|E[1-9]/);
  leads.reset();
  leads.observe("read", batch);
  leads.observe("read", { ref: "E5", original_status: "verified" });
  assert.equal(hint(), undefined);
});

test("early observation suggestions stop after saving a Finding or entering reporting", () => {
  const leads = new InvestigationLeads();
  leads.observe("read", { items: [1, 2, 3].map(id => ({ ref: `E${id}`, original_status: "verified" })) });
  for (const [tool, data] of [
    ["finding", { id: 1 }], ["case_state", { findings: { items: [{ id: 1 }] } }],
    ["edit_node", { id: 1, evidence: [1] }], ["work_write", {}], ["report_review", {}],
  ]) {
    const report = new ReportProgress();
    report.observe(tool, data, JSON.stringify);
    assert.equal(report.observationHint(leads, 1024), undefined);
  }
  const reporting = new ReportProgress();
  reporting.startReporting();
  assert.equal(reporting.observationHint(leads, 1024), undefined);
  leads.observe("finding", { id: 9 }, { evidence: [1] });
  assert.equal(new ReportProgress().observationHint(leads, 1024), undefined);
});

test("aggregate reuse needs matching measurements and leaves new pages or scopes alone", () => {
  const report = new ReportProgress();
  const full = { items: [{ key: "sample", count: 2 }], total_groups: 1, complete: true, matching_records: 2,
    bucket_scope: { scope: { source: 1 } }, capture_range: { start_offset: 0, captured_buckets: 1 } };
  const observe = data => report.observe("group", data, JSON.stringify);
  assert.equal(observe({ ...full, query_id: 5 }), undefined);
  for (const patch of [
    { next_offset: 1 }, { complete: false }, { truncated: true }, { total_groups: 2 }, { matching_records: 3 },
    { items: [{ key: "other", count: 2 }] }, { bucket_scope: { scope: { source: 2 } } },
    { capture_range: { start_offset: 1 } },
  ]) assert.equal(observe({ ...full, ...patch }), undefined);
  assert.doesNotMatch(observe({ ...full, capture_range: undefined }).next, /lia_work_write/);
  report.startReporting();
  const reuse = observe({ ...full, captured_at: "later", snapshot: "new" });
  assert.equal(reuse.query_id, 5);
  assert.equal(reuse.occurrences, 3);
  assert.match(reuse.next, /Q5.*lia_work_write/);
  assert.equal(observe({ ...full, query_id: 8 }), undefined);
  assert.equal(report.observe("count", { query_id: 9 }, JSON.stringify), undefined);
  assert.equal(report.observe("count", { query_id: 9 }, JSON.stringify).query_id, 9);
  report.observe("index_source", {}, JSON.stringify);
  assert.equal(observe(full), undefined);
});

test("reuse recognizes only wholly repeated selections across reordered and split batches", () => {
  const report = new ReportProgress();
  const observe = (...items) => report.observe("read", { items }, JSON.stringify);
  const first = { ref: "E1", original_status: "verified", parsed_fields: { code: 4, tag: "private" } };
  const second = { ref: "E2", original_status: "verified_prefix", parsed_fields: { code: 8 } };
  assert.equal(observe(first, second), undefined);
  report.startReporting();
  assert.equal(observe(first, { ...second, parsed_fields: { other: false } }), undefined);
  const hint = observe({ ...second, parsed_fields: { other: false, code: 8 } }, { ...first, parsed_fields: { tag: "private" } });
  assert.equal(hint.code, "reused_read");
  assert.match(hint.next, /lia_work_write/);
  assert.doesNotMatch(JSON.stringify(hint), /private/);
  assert.equal(observe(first), undefined);
  report.observe("index_source", {}, JSON.stringify);
  assert.equal(observe(first), undefined);
});

test("reuse preserves status, revision, type and exact integers and skips unresolved reads", () => {
  const first = { ref: "E1", original_status: "verified", sha256: "a".repeat(64), parsed_fields: { code: 4 } };
  const invalid = [{ original_status: "changed" }, { original_status: ["verified"] }, { payload_available: false },
    { materialized: true }, { verification_mode: "unverified" }];
  for (const patch of [...invalid, { original_status: "verified_indexed" }, { sha256: "b".repeat(64) },
    { parsed_fields: { code: "4" } }, { original_record_truncated: true }, { omitted_fields: ["extra"] },
    { missing_fields: ["extra"] }, { ambiguous_fields: ["extra"] }, { neighbors: [first] },
    { decode_json_status: { "/entry": "invalid_json" } }]) {
    const report = new ReportProgress();
    report.observe("read", first, JSON.stringify);
    assert.equal(report.observe("read", { ...first, ...patch }, JSON.stringify), undefined);
    if (invalid.includes(patch)) assert.equal(report.observe("read", first, JSON.stringify), undefined);
  }
  const report = new ReportProgress();
  const read = patch => report.observe("read", { ...first, parsed_fields: undefined, ...patch }, JSON.stringify);
  assert.equal(read({ parsed_fields_json: '{"number":9007199254740992}' }), undefined);
  const exact = { parsed_fields_json: '{"number":9007199254740993}' };
  assert.equal(read(exact), undefined);
  assert.equal(read(exact).code, "reused_read");
  report.observe("finalize_report", {}, JSON.stringify);
  const raw = { raw_message: "original", offset: 0, truncated: false };
  assert.equal(read(raw), undefined);
  assert.equal(read({ ...raw, next_offset: 100 }), undefined);
  assert.equal(read({ ...raw, offset: 1 }), undefined);
  assert.equal(read(raw).code, "reused_read");
});

test("lead reminders separate retrieval, accepted edits and direct or linked draft references", () => {
  const history = [user, result("prior"), group("E3", "E4", "E5", "E6", "E7", "E8", "E9"),
    tool("query", { items: [{ ref: "E4" }, { ref: "E5" }, { ref: "E6" }] }),
    result("unavailable", { ref: "E7", payload_available: false }),
    ...save(1, 3, 4), tool("edit_node", { id: 1, evidence: [4] }),
    ...save(2, 5), ...save(3, 6).map(m => m.role === "toolResult" ? { ...m, isError: true } : m),
    ...Array.from({ length: 36 }, (_, n) => result(String(n), { ref: `E${100 + n}` }))];
  const leads = restoreLeads(fixture({ history }).branch);
  const skill = leads.take();
  assert.deepEqual(skill.retrieved_singletons.map(item => item.ref), ["E3", "E6"]);
  assert.deepEqual(skill.singletons.map(item => item.ref), ["E7", "E8", "E9"]);
  assert.equal(leads.take(), undefined);
  const draft = { direct_citations: { evidence: [3], findings: [1] }, citation_index: { entries: { E6: {} } } };
  assert.equal(leads.take({ ...draft, direct_citations_omitted: { evidence: 1 } }), undefined);
  assert.equal(leads.take({ direct_citations: { findings: [99] }, citation_index: { entries: {}, omitted: 1 } }), undefined);
  assert.equal(leads.take(draft, 12), undefined);
  // F2 was saved but does not support a citation in this draft.
  assert.deepEqual(leads.take(draft).retrieved_singletons.map(item => item.ref), ["E5"]);
  assert.equal(leads.take(draft), undefined);
});

test("verified neighbors count as retrieved and retain omitted field notices", () => {
  const neighbors = [
    { ref: "E2", original_status: "verified", omitted_fields: ["note"] },
    { ref: "E4", original_status: "unverified" },
  ];
  for (const data of [{ neighbors }, { items: [{ neighbors }] }]) {
    const history = [user, group("E2", "E4"), tool("read", data)];
    const leads = restoreLeads(fixture({ history }).branch).take();
    assert.deepEqual(leads.retrieved_singletons.map(s => s.ref), ["E2"]);
    assert.deepEqual(leads.singletons.map(s => s.ref), ["E4"]);
    assert.deepEqual(leads.omitted_on_prior_pages, [{ ref: "E2", fields: ["note"] }]);
  }
});

test("group reminders are bounded and stop at publication, replacement or a new automatic objective", () => {
  const history = [group(...Array.from({ length: 100 }, (_, n) => `E${n + 1}`)),
    result("a", { ref: "E76" }), tool("index_source", { replaced_sources: 0, archived_sources: [], scope_replacements: [] })];
  const leads = restoreLeads(fixture({ history }).branch);
  const advice = leads.take();
  assert.equal(advice.retrieved_singletons[0].ref, "E76");
  assert.ok(Buffer.byteLength(JSON.stringify(advice)) <= 3072);
  for (const end of [tool("finalize_report", { id: 1 }), tool("index_source", { replaced_sources: 1 }),
    { role: "user", content: "<lia-investigation-objective>\nNew request\n</lia-investigation-objective>" }]) {
    assert.equal(restoreLeads(fixture({ history: [...history, end] }).branch).take(), undefined);
  }
});

test("resume replaces a legacy automatic summary in the projection and restores typed case links", async () => {
  const summary = { role: "compactionSummary", timestamp: 12, summary: "Imaginary E808 and event time." };
  const runtime = fixture({ history: [summary, ...latest], state: {
    findings: { items: [{ id: 2, kind: "hypothesis", title: "Cause uncertain", evidence: [3], query_ids: [7] }] },
    open_todos: [{ id: 1, title: "Check the source", finding_id: 2 }],
  } });
  const entry = { type: "compaction", id: "old", firstKeptEntryId: "a1", summary: summary.summary };
  runtime.branch.push(entry);
  const messages = await runtime.resume();
  assert.equal(messages[0].timestamp, 12);
  assert.match(messages[0].summary, /LIA case checkpoint/);
  assert.doesNotMatch(JSON.stringify(messages), /Imaginary|E808/);
  assert.equal(entry.summary, "Imaginary E808 and event time.");
  assert.match(JSON.stringify(messages), /F2 .hypothesis.*Cause uncertain.*E3, Q7/);
  assert.match(JSON.stringify(messages), /T1 .*linked F2/);
  runtime.branch.push({ type: "custom", customType: "lia.session.compacted", data: {
    compaction_id: "old", reason: "manual",
  } });
  assert.deepEqual((await runtime.resume())[0], summary);
});

test("draft progress only counts returned ranges and preserves unseen gaps", () => {
  const progress = new DraftProgress();
  const lines = (start_line, end_line) => progress.observe({ start_line, end_line, lines: [{}] });
  assert.equal(lines(32, 38), false);
  assert.equal(lines(41, 44), false);
  assert.equal(lines(37, 42), false);
  assert.equal(lines(35, 43), true);
  assert.match(progress.excerpt(), /32-44/);
  const page = (offset, shown) => progress.observe({
    citation_warning_summary: { total: 20, blocking: 4 }, citation_warning_offset: offset,
    citation_warnings: Array(shown).fill({}),
  });
  page(0, 2);
  page(10, 10);
  assert.match(progress.action(), /warning_offset: 2/);
  assert.equal(page(12, 6), true);
  page(2, 8);
  assert.match(progress.action(), /All warning pages were returned/);
  progress.observe({ citation_warning_summary: { total: 0, blocking: 0 } });
  assert.equal(progress.action(), undefined);
});

test("draft pages, anchors and physical lines share exact UTF-8 coverage", () => {
  const progress = new DraftProgress();
  const page = (offset, text, mode) => progress.observe({ offset, offset_unit: "utf8_bytes", text, mode, byte_size: 13 });
  const line = (n, byte_start, byte_end) => progress.observe({
    mode: "lines", start_line: n, end_line: n, lines: [{}], byte_start, byte_end, byte_size: 13,
  });
  assert.equal(page(0, "abc…\r\n"), false);
  assert.equal(line(1, 0, 8), true);
  assert.equal(page(3, "…", "anchor"), true);
  assert.equal(line(3, 10, 13), false);
  assert.equal(page(11, "bc"), true);
  assert.match(progress.excerpt(), /\[0,8\), \[10,13\).*gap at offset 8/);
  assert.equal(progress.complete(), false);
  assert.equal(page(8, "d\n"), false);
  assert.equal(progress.complete(), true);
  assert.match(progress.excerpt(), /All draft bytes/);
  assert.equal(page(0, "abc…\r\nd\nabc"), true);
});

test("resume restores only delivered ranges on the current path and hash, without stale review actions", async () => {
  const path = "report.md", sha256 = "d".repeat(64);
  const receipt = (toolName, data) => ({ ...result("fixture", { path, ...data }), toolName });
  const page = (offset, text, extra = {}) => receipt("lia_work_read", {
    sha256, offset_unit: "utf8_bytes", byte_size: 12, text, offset, ...extra,
  });
  const partial = page(4, "skip");
  const hidden = JSON.parse(partial.content[0].text);
  const history = [
    user, receipt("lia_work_write", { sha256 }), page(0, "abcd"),
    page(8, "last"), page(4, "efgh", { path: "other.md" }),
    { ...partial, isError: true },
    { ...partial, content: [text(JSON.stringify({ ...hidden, presentation: { truncated: true } }))] },
    { ...partial, content: [text(JSON.stringify({ ...hidden, replayed: true }))] },
    receipt("lia_report_review", { draft_sha256: sha256, review_state: "publishable" }),
  ];
  const seen = new Map();
  const runtime = fixture({ history, restoreDraft: (name, hash, progress) => seen.set(name, [hash, progress.readsOnly()]) });
  for (const note of [await runtime.afterCut(), (await runtime.resume()).find(m => m.customType === "lia.case-context").content]) {
    assert.match(note, /gap at offset 4/);
    assert.doesNotMatch(note, /other.md|efgh|skip/);
  }
  const [hash, restored] = seen.get(path);
  assert.equal(hash, sha256);
  assert.equal(restored.action(), undefined);
  const data = message => JSON.parse(message.content[0].text).result;
  assert.equal(restored.observe(data(page(0, "ab"))), true);
  assert.equal(restored.observe(data(page(4, "efgh"))), false);
  assert.equal(restored.complete(), true);
  const next = "e".repeat(64);
  runtime.branch.push({ type: "message", message: receipt("lia_work_write", { sha256: next }) });
  assert.doesNotMatch(await runtime.afterCut(), /gap at offset|draft bytes/);
  assert.equal(seen.get(path)[0], next);
  assert.equal(seen.get(path)[1].observe(data(page(0, "abcd", { sha256: next }))), false);
});

test("field checks take priority over paging the citation preview", () => {
  const progress = new DraftProgress();
  progress.observe({ review_state: "field_review_needed" });
  progress.observe({ start_line: 1, end_line: 5, lines: [{}] });
  assert.match(progress.action(), /path and checks/);
  progress.observe({ review_state: "checks_pending" });
  assert.match(progress.action(), /replace_check/);
  progress.observe({ review_state: "checks_pending", next_args: { retry_decode: [1, 2], snapshot: "expired" } });
  assert.match(progress.action(), /next_args.*retry_decode.*replace_check/);
  assert.doesNotMatch(progress.action(), /snapshot/);
  progress.observe({ review_state: "checks_pending", next_args: { retry_decode: [] } });
  assert.doesNotMatch(progress.action(), /retry_decode/);
  progress.observe({ review_state: "publishable" });
  assert.match(progress.action(), /lia_finalize_report/);
  progress.observe({ review_state: "restart_required" });
  assert.equal(progress.action(), undefined);
});

test("current review advice describes rechecks and citation issues without copying arguments", () => {
  const progress = new DraftProgress();
  const recheck_args = { path: "example.md", snapshot: "stale", recheck: true };
  progress.observe({ review_state: "field_review_needed", recheck_args });
  assert.match(progress.action(), /recheck_args alone/);
  assert.doesNotMatch(progress.action(), /stale|example.md/);
  progress.observe({ review_state: "checks_pending", recheck_args });
  assert.match(progress.action(), /replace_check/);
  assert.doesNotMatch(progress.action(), /recheck_args/);
  progress.observe({ review_state: "publishable", recheck_args, field_literal_review: { total: 1 }, finding_link_review: { total: 3 } });
  assert.match(progress.action(), /field values.*Finding links.*recheck_args alone.*lia_finalize_report/);
  progress.observe({ review_state: "publishable", field_literal_review: { total: 0 } });
  assert.doesNotMatch(progress.action(), /field values|Finding links|recheck_args/);
});

test("a fully returned publishable draft prompts a decision without overriding review blockers", () => {
  const progress = new DraftProgress();
  const review = {
    review_state: "publishable", before_publish: { count_candidates: 1, additional_check_args: {} },
    field_literal_review: { total: 2 }, recheck_args: { path: "draft.md", snapshot: "private" },
  };
  const page = (offset, text) => progress.observe({ offset, text, offset_unit: "utf8_bytes", byte_size: 6 });
  progress.observe(review);
  page(0, "abcd");
  assert.equal(page(0, "ab"), true);
  assert.match(progress.action(), /field values.*count scope.*Check decisive/);
  assert.doesNotMatch(progress.excerpt(), /Rereads/);
  page(4, "ef");
  assert.match(progress.action(), /count scope.*recheck_args alone.*If the objective.*lia_finalize_report alone now.*specific open claim/);
  assert.doesNotMatch(progress.action(), /field values|Check decisive|private/);
  assert.equal(page(2, "cd"), true);
  assert.equal(progress.observe({ start_line: 1, end_line: 1, lines: [{}], byte_start: 0, byte_end: 6, byte_size: 6 }), true);
  assert.match(progress.excerpt(), /Rereads since full coverage: 2.*Skip another full pass/);
  progress.observe({ citation_warning_summary: { total: 2, blocking: 1 } });
  assert.doesNotMatch(progress.action(), /finalize/);
  progress.observe({ review_state: "checks_pending", citation_warning_summary: { total: 0, blocking: 0 } });
  assert.match(progress.action(), /replace_check/);
  assert.doesNotMatch(progress.action(), /finalize|count scope/);
});

test("publication advice survives a live cut but expires on resume, case edits and failed publication", async () => {
  const path = "draft.md", sha256 = "c".repeat(64);
  const page = { ...result("read", { path, sha256, offset_unit: "utf8_bytes", byte_size: 4, offset: 0, text: "seen" }), toolName: "lia_work_read" };
  const review = { ...result("review", { path, draft_sha256: sha256, review_state: "publishable" }), toolName: "lia_report_review", timestamp: 1 };
  const runtime = fixture({ history: [user, page, review, page] });
  const stale = await runtime.afterCut();
  assert.match(stale, /path alone/);
  assert.doesNotMatch(stale, /lia_finalize_report/);
  for (const [toolName, isError] of [["lia_edit_node", false], ["lia_finalize_report", true]]) {
    runtime.branch.push({ type: "message", message: { ...review, timestamp: Date.now() } });
    assert.match(await runtime.afterCut(), /lia_finalize_report alone now.*Skip another full pass/);
    runtime.branch.push({ type: "message", message: { ...result("change"), toolName, isError } });
    const changed = await runtime.afterCut();
    assert.match(changed, /Refresh lia_report_review with path alone.*All draft bytes/);
    assert.doesNotMatch(changed, /lia_finalize_report/);
  }
  runtime.branch.push({ type: "message", message: { ...review, timestamp: Date.now() } });
  const followup = (await runtime.resume()).find(m => m.customType === "lia.case-context").content;
  assert.doesNotMatch(followup, /lia_finalize_report/);
  assert.match(followup, /path alone/);
});

test("pending conflicts survive page reads and disappear after a new draft revision", async () => {
  const path = "draft.md", sha256 = "c".repeat(64);
  const reply = (toolName, data) => ({ ...result("fixture", { path, ...data }), toolName });
  const review = reply("lia_report_review", { draft_sha256: sha256, review_state: "timeline_pending",
    timeline: { issues: [{ reason: "timestamp_mismatch", draft_line: 6, citation: "E3", reported: "invented value" }] },
  });
  const read = reply("lia_work_read", { sha256, start_line: 4, end_line: 9, lines: [{}] });
  const runtime = fixture({ history: [user, review, read] });
  const note = async () => (await runtime.resume()).find(m => m.customType === "lia.case-context").content;
  assert.match(await note(), /draft line 6 .E3.*Correct or withdraw.*4-9/);
  assert.doesNotMatch(await note(), /invented value/);
  runtime.branch.push({ type: "message", message: reply("lia_work_write", { sha256: "d".repeat(64) }) });
  assert.doesNotMatch(await note(), /timeline_pending|line 6|4-9/);
});

test("a rejected native retry can omit only an empty failed response", () => {
  const runtime = fixture();
  const edit = runtime.branch.pop();
  assert.deepEqual(runtime.settleProjected(), { continue: true, entries: [edit] });
  const partial = fixture({ failure: { content: [text("Partial output")] } });
  partial.branch.pop();
  assert.ok(!partial.settleProjected()?.continue);
});

test("resume sees overflow despite a context edit and unknown usage", async () => {
  const runtime = fixture();
  const messages = await runtime.resume();
  assert.equal(runtime.replays[0].recovery, "overflow");
  assert.ok(runtime.replays[0].saved_bytes > 0);
  assert.equal(messages.at(-1).content, "Continue.");
  assert.deepEqual(messages.slice(-3, -1), latest);
});

test("a review preview cursor survives compaction only for its live draft", async () => {
  const path = "draft.md", snapshot = "a".repeat(64), draft_sha256 = "b".repeat(64);
  const review = { ...result("review", {
    path, draft_sha256, snapshot, review_state: "publishable", review_progress: { current_check_count: 2 },
    before_publish: { fields_except_original_time: { single_field_records: 2 },
      identifiers: { not_found: 1 }, query_period_warnings: 2, unassessed_timeline_rows: 3 },
    preview_next_args: { path, snapshot, offset: 13 },
  }), toolName: "lia_report_review" };
  const runtime = fixture({ history: [user, review] });
  review.timestamp = Date.now();
  const outline = async () => (await runtime.project()).messages.find(m => m.customType === "lia.case-context").content;
  assert.match(await outline(), /checks on this revision: 2/);
  assert.match(await outline(), /Check decisive roles.*lia_finalize_report/);
  assert.match(await outline(), /identifiers, period warnings, unassessed timestamps/);
  assert.ok((await outline()).includes(`offset 13, snapshot ${snapshot}`));
  const edited = { ...result("edit", { path, sha256: "c".repeat(64) }), toolName: "lia_work_write" };
  runtime.branch.push({ type: "message", message: edited });
  await runtime.resume();
  assert.ok(!(await outline()).includes(snapshot));
  assert.doesNotMatch(await outline(), /Check decisive roles/);
  const reopened = fixture({ history: [user, { ...review, timestamp: 1 }] });
  const note = (await reopened.project()).messages.find(m => m.customType === "lia.case-context").content;
  assert.ok(!note.includes(snapshot) && note.includes("path alone"));
});

test("disabled compaction suppresses emergency cuts and retries even for a large replay", async () => {
  const history = [user, assistant({ ...reasoning, thinking: "x".repeat(25_000) }, call("old")), result("old"), ...latest];
  const runtime = fixture({ enabled: false, history });
  assert.ok(!(await runtime.settle())?.continue);
  await runtime.resume();
  assert.equal(runtime.replays[0].reduced_reasoning, 0);
  assert.equal(runtime.replays[0].omitted_batches, 0);
});

test("retry overflow once, only when replay can shrink further and no operation is uncertain", async () => {
  const runtime = fixture();
  assert.equal((await runtime.settle())?.continue, true);
  assert.ok(!(await runtime.settle())?.continue);
  for (const options of [
    { unresolved: [{ tool: "lia_work_write" }] }, { history: [user, ...latest] },
    { saved: 5000 }, { failure: { errorMessage: "400 invalid request" } },
  ]) assert.ok(!(await fixture(options).settle())?.continue);
});

test("distinguish a length stop near the window including cached input from a normal output limit", async () => {
  for (const [cacheRead, expected] of [[9000, "overflow"], [1000, undefined]]) {
    const usage = { input: 100, cacheRead, cacheWrite: 0, output: 800 };
    const runtime = fixture({ failure: { stopReason: "length", usage } });
    await runtime.resume();
    assert.equal(runtime.replays[0].recovery, expected);
  }
});
