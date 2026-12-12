import assert from "node:assert/strict";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const { budgetReplay, registerCaseCompaction } = await import(
  pathToFileURL(resolve(process.argv[2] ?? "pi/extension/compaction.ts"))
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
function fixture({ enabled = true, unresolved = [], saved = 0, history, failure = {} } = {}) {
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
    caseId: "test", redact: value => value, unresolvedOperations: () => unresolved,
    readCase: async () => ({ findings: { items: [] }, open_todos: [] }), onReplay: stats => replays.push(stats),
  });
  return {
    replays, branch,
    project: () => hooks.context({ messages }, ctx),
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

test("overlarge summary input and failed automatic summaries use Pi's existing cut", () => {
  const runtime = fixture();
  const prefix = [user, assistant(reasoning, text("Check this lead."), call("a")), result("a")];
  assert.equal(runtime.compact("threshold", prefix), undefined);
  const large = [...prefix, ...Array.from({ length: 20 }, (_, n) =>
    [assistant(call(String(n))), result(String(n), { raw: "y".repeat(3000) })]).flat()];
  const before = structuredClone(large);
  const { compaction } = runtime.compact("threshold", large);
  assert.equal(compaction.details.reason, "summary_size");
  assert.equal(compaction.firstKeptEntryId, "tail");
  assert.match(compaction.summary, /Previous observation/);
  assert.match(compaction.summary, /Check this lead/);
  assert.match(compaction.summary, /E3/);
  assert.doesNotMatch(compaction.summary, /x{10}|y{10}/);
  assert.deepEqual(large, before);
  assert.equal(runtime.compact("manual", large), undefined);
  assert.equal(fixture({ unresolved: [{ tool: "lia_finding" }] }).compact("overflow", large), undefined);
  runtime.branch.push({ type: "custom", customType: "lia.session.compaction_failed",
    data: { reason: "threshold", aborted: false } });
  assert.equal(runtime.compact("overflow", prefix).compaction.details.reason, "summary_failed");
  runtime.branch.push({ type: "compaction" });
  assert.equal(runtime.compact("threshold", prefix), undefined);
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
    preview_next_args: { path, snapshot, offset: 13 },
  }), toolName: "lia_report_review" };
  const runtime = fixture({ history: [user, review] });
  review.timestamp = Date.now();
  const outline = async () => (await runtime.project()).messages.find(m => m.customType === "lia.case-context").content;
  assert.match(await outline(), /checks on this revision: 2/);
  assert.ok((await outline()).includes(`offset 13, snapshot ${snapshot}`));
  const edited = { ...result("edit", { path, sha256: "c".repeat(64) }), toolName: "lia_work_write" };
  runtime.branch.push({ type: "message", message: edited });
  await runtime.resume();
  assert.ok(!(await outline()).includes(snapshot));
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
