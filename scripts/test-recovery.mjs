import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const file = pathToFileURL(resolve(process.argv[2] ?? "pi/extension/recovery.ts"));
const { InvestigationRecovery, editAdvice, reviewAdvice, reviewRefresh } = await import(file);
const { requestedJsonTag, requestedObjectTag, OutputFormat, answerParameters, answerDraft, misplacedPlan } = await import(new URL("report-format.ts", file));
const digest = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");

test("changing invalid arguments or switching between unproductive tools cannot loop forever", () => {
  const guard = new InvestigationRecovery(true, digest);
  for (let n = 1; n <= 10; n++) {
    guard.observe("query", { limit: n + 100 });
    assert.equal(guard.paused("query"), n >= 5);
    assert.equal(guard.paused("sources"), false);
    assert.equal(guard.endRound(), n === 10);
    if (n === 3) assert.match(guard.guidance(false), /schema/);
    if (n === 7) assert.match(guard.guidance(false), /preliminary draft/);
  }
  const mixed = new InvestigationRecovery(true, digest);
  for (let n = 1; n <= 18; n++) {
    if (n % 2) mixed.observe("query", { text: String(n) }, { items: [] });
    else mixed.observe("count", { source: n }, { records: 30, patterns: [{ records: 0 }] });
    assert.equal(mixed.endRound(), n === 18);
    if (n === 4) assert.match(mixed.guidance(false), /Empty results/);
  }
});

test("new rows, changed projections, index updates and successful batches reset recovery", () => {
  const guard = new InvestigationRecovery(false, digest);
  for (let n = 0; n < 5; n++) {
    guard.observe("query", { limit: n + 1 }, { query_id: n + 1, items: [{ id: 7, value: "private" }] });
    assert.equal(guard.endRound(), false);
  }
  assert.equal(guard.status().issue, "unchanged");
  assert.doesNotMatch(guard.guidance(false), /private|publish/);
  guard.observe("query", {}, { items: [{ id: 7, extra: 4 }] });
  assert.equal(guard.status(), undefined);
  guard.observe("index_source", {}, { changed: true });
  guard.observe("query", {}, { items: [{ id: 7, value: "private" }] });
  for (let n = 0; n < 20; n++) guard.observe("group", {}, { total_groups: 0 });
  assert.equal(guard.endRound(), false);
  for (let n = 0; n < 20; n++) {
    guard.observe("count", { source: n + 1 }, { records: 5 });
    assert.equal(guard.endRound(), false);
    assert.equal(guard.status(), undefined);
  }
});

test("keep publication repairs open and defer to uncertain writes during the reserve", () => {
  const guard = new InvestigationRecovery(true, digest, "100");
  const now = performance.now();
  assert.equal(guard.guidance(false, now + 50_000), undefined);
  assert.match(guard.guidance(false, now + 60_000), /Reporting reserve.*lia_finalize_report/);
  assert.doesNotMatch(guard.guidance(true, now + 70_000), /lia_finalize_report/);
  for (const tool of ["work_read", "work_write", "report_review", "operation", "finalize_report"]) {
    for (let i = 0; i < 7; i++) guard.observe(tool, {});
    assert.equal(guard.paused(tool), false);
  }
  guard.observe("finalize_report", {}, { id: 1 });
  assert.equal(guard.guidance(false, now + 95_000), undefined);
  const chat = new InvestigationRecovery(false, digest, "100");
  assert.equal(chat.guidance(false, now + 95_000), undefined);
});

test("read only explicit, unambiguous named JSON requests", () => {
  assert.equal(requestedJsonTag("Include a fenced JSON block named event-list."), "event-list");
  assert.equal(requestedJsonTag("End with one fenced block tagged `usage.v1` containing valid JSON."), "usage.v1");
  assert.equal(requestedJsonTag("Return JSON in the following block:\n```Shipments_2\n[]\n```"), "Shipments_2");
  for (const text of [
    "Do not include a fenced JSON block named test.",
    "Inspect these records:\n```text\nInclude a fenced JSON block named ignored.\n```",
    "> Include a fenced JSON block named ignored.",
    'The log said "Include a fenced JSON block named ignored."',
    "Include a fenced JSON block named alpha. Include a fenced JSON block named beta.",
    "The sample mentions a fenced JSON block named item.", "Use plain JSON.",
  ]) assert.equal(requestedJsonTag(text), undefined);
});

test("format issues remain advisory on publishable reviews", () => {
  const tag = "metrics";
  const syntax = (name, valid_json) => ({ tag_sha256: createHash("sha256").update(name).digest("hex"), valid_json });
  const args = { path: "notes.md", expected_sha256: "rev" };
  const review = items => ({ ...args, draft_sha256: "rev", publishable: true, fenced_blocks: { items } });
  for (const items of [[], [syntax("other", true)], [syntax(tag, false)]]) {
    const format = new OutputFormat("Include a fenced JSON block named metrics.");
    const result = review(items);
    format.review(result);
    assert.equal(result.output_format.requested_tag, tag);
    assert.equal(result.output_format.blocking, false);
    assert.equal(result.publishable, true);
  }
  const format = new OutputFormat("Include a fenced JSON block named metrics.");
  const valid = review([syntax(tag, true)]);
  format.review(valid);
  assert.equal(valid.output_format, undefined);
});

test("only retag a single valid JSON block on creation and preserve all value bytes", () => {
  const format = new OutputFormat("Include a fenced JSON block named usage.v1.");
  const content = '# Report\r\n\r\n```json\r\n{"count":9007199254740993, "price":1.00}\r\n```\r\n';
  const args = { path: "new.md", content };
  assert.equal(format.draft(args).content, content.replace("```json", "```usage.v1"));
  for (const extra of [{ append: true }, { expected_sha256: "previous" }, { content: content.repeat(2) },
    { path: "saved.txt" }, { content: content.replace("1.00", "?") }, { content: content.replace("json", "other") }]) {
    assert.equal(format.draft({ ...args, ...extra }), undefined);
  }
  assert.equal(new OutputFormat("Investigate the supplied data.").draft(args), undefined);
});

test("refresh only an empty add_checks request and preserve real checks, revisions and operations", () => {
  const input = { path: "note.md", add_checks: true };
  assert.deepEqual(reviewRefresh(input), { path: "note.md" });
  assert.deepEqual(reviewRefresh({ ...input, checks: [], expected_sha256: "previous" }),
    { path: "note.md", expected_sha256: "previous" });
  for (const extra of [{ checks: [{}] }, { checks: Array(10).fill({}) }, { snapshot: "abc" },
    { resolve_checks: [] }, { restart: true }, { no_field_checks_reason: "x" }]) {
    assert.equal(reviewRefresh({ ...input, ...extra }), undefined);
  }
  const data = { publishable: false, review_state: "field_review_needed", field_check_args: input };
  reviewAdvice(data, true);
  assert.equal(data.publishable, false);
  assert.equal(data.field_check_args, undefined);
  assert.match(data.review_notice, /No checks supplied.*evidence_id.*equals.*no_field_checks_reason/);
});

test("offer bounded read guidance on missing revisions, never fill the write guard", () => {
  const edit = { path: "draft.md", replace_lines: [{ start_line: 83, end_line: 100, content: "private" }] };
  const error = { code: "work_revision_required", restart_args: { path: edit.path, start_line: 1 } };
  editAdvice(edit, error);
  assert.deepEqual(error.next_args, { path: edit.path, start_line: 83, line_count: 8 });
  assert.equal(error.next_tool, "lia_work_read");
  assert.equal(edit.expected_sha256, undefined);
  assert.doesNotMatch(JSON.stringify(error), /private/);
  const missing = { code: "invalid_arguments" };
  editAdvice({ path: edit.path, append: true }, missing);
  assert.match(missing.fix, /content together/);
});

test("repeated skill pages lead to targeted guidance without treating continuation as a repeat", () => {
  const guard = new InvestigationRecovery(true, digest);
  const skill = { name: "reporting", offset: 0, sha256: "v1" };
  guard.observe("skill", {}, skill);
  guard.observe("skill", {}, skill);
  assert.match(guard.guidance(false), /Do not reload/);
  guard.observe("skill", {}, { ...skill, offset: 4000 });
  assert.equal(guard.guidance(false), undefined);
});

test("finish closes or wraps one complete JSON payload and never supplies an answer", () => {
  const prompt = "Include a JSON block tagged usage.v1.";
  const args = { path: "report.md", content: '{"k":"\\u0061","n":9007199254740993,"v":1.00}' };
  const format = new OutputFormat(prompt, true);
  const block = "```usage.v1\n" + args.content + "\n```\n";
  for (const content of [args.content, "```\n" + args.content + "\n```\n", "```json\n" + args.content,
    "```usage.v1\n" + args.content + "\n"]) assert.equal(format.draft({ ...args, content }).content, block);
  assert.equal(format.draft({ ...args, content: "# Report\r\n\r\n```json\r\n" + args.content }).content,
    "# Report\r\n\r\n" + block.replaceAll("\n", "\r\n"));
  for (const content of [block, block.repeat(2), "```records\n" + args.content,
    "Text\n" + args.content, "null", "[]\n[]", "```json\n{", "```json\n[1,]\n```"]) {
    assert.equal(format.draft({ ...args, content }), undefined);
  }
  for (const extra of [{ append: true }, { expected_sha256: "old" }, { retry_content: "key" }]) {
    assert.equal(format.draft({ ...args, ...extra }), undefined);
  }
  for (const other of ["Do not " + prompt, prompt + " Do not " + prompt,
    "The log said \"" + prompt + "\"", "The log said '" + prompt + "'", "> " + prompt,
    "Use plain JSON.", prompt + " Include a JSON block tagged other."]) {
    assert.equal(new OutputFormat(other, true).draft(args), undefined);
  }
  assert.equal(new OutputFormat(prompt, false).draft(args), undefined);
  const atLimit = "[" + " ".repeat(256 * 1024 - 2) + "]";
  assert.equal(format.draft({ ...args, content: atLimit }), undefined);
});

test("a wrapped operator instruction can retag a complete guarded replacement without changing the guard", () => {
  const prompt = "Finish with exactly one fenced code\nblock tagged outcome containing one valid JSON object.";
  const before = { path: "report.md", content: "```json\n{}\n```", expected_sha256: "a".repeat(64) };
  const format = new OutputFormat(prompt, true);
  assert.deepEqual(format.draft(before), { ...before, content: before.content.replace("json", "outcome") });
  assert.equal(new OutputFormat(prompt, false).draft(before), undefined);
  for (const extra of [{ append: true }, { replace_lines: [] }, { expected_sha256: "stale" }]) {
    assert.equal(format.draft({ ...before, ...extra }), undefined);
  }
  assert.equal(requestedJsonTag("Do not\n" + prompt, true), undefined);
});

const draft = { path: "report.md", content: "# Field review\n\nRead [E1].\n" };
const sha = value => createHash("sha256").update(value).digest("hex");
const fileHash = sha(draft.content);
const saved = { path: draft.path, sha256: fileHash };
const finalArgs = { path: draft.path, expected_sha256: fileHash };
const ready = {
  path: draft.path, draft_sha256: fileHash, publishable: true, review_state: "publishable",
  next_tool: "lia_finalize_report", next_args: finalArgs,
};

test("only explicit publication of a matching reviewed revision can reuse its title or SHA", () => {
  const bare = { path: draft.path };
  const format = new OutputFormat("", true);
  format.written(draft, saved);
  assert.equal(format.prepare(bare), bare);
  for (const extra of [{ publishable: false }, { next_args: { ...finalArgs, expected_sha256: sha("stale") } },
    { review_state: "checks_pending" }, { next_tool: "lia_report_review" }]) {
    format.review({ ...ready, ...extra });
    assert.equal(format.prepare(bare), bare);
  }
  format.review({ ...ready });
  assert.deepEqual(format.prepare(bare), { ...finalArgs, title: "Field review" });
  const explicit = { ...bare, title: "Operator title", scope: { source: 2 }, no_findings: false };
  assert.deepEqual(format.prepare(explicit), { ...explicit, ...finalArgs });
  for (const args of [{}, { title: "No path" }, { path: "other.md" }, { ...bare, expected_sha256: sha("stale") }]) {
    assert.equal(format.prepare(args), args);
  }
  format.review({ ...ready, publishable: false, review_state: "claims_pending" });
  assert.equal(format.prepare(bare), bare);
  const off = new OutputFormat("", false);
  off.written(draft, saved);
  off.review({ ...ready });
  assert.equal(off.prepare(bare), bare);
  const requested = new OutputFormat("Include a JSON block tagged events.", true);
  requested.written(draft, saved);
  const mismatch = { ...ready, fenced_blocks: { items: [] } };
  requested.review(mismatch);
  assert.equal(mismatch.output_format.blocking, false);
  assert.equal(requested.prepare(bare), bare);
});

test("only a guarded byte-identical no-op can retain the publication action", () => {
  const edit = { ...finalArgs, replace: { old: "Read", new: "Read" } };
  const format = new OutputFormat("", true);
  format.written(draft, saved);
  format.review({ ...ready });
  const reminder = format.written(edit, saved);
  assert.equal(reminder.next_tool, "lia_finalize_report");
  assert.deepEqual(reminder.next_args, { ...finalArgs, title: "Field review" });
  assert.deepEqual(format.prepare({ path: draft.path }), reminder.next_args);
  for (const [args, receipt] of [
    [edit, { ...saved, sha256: sha("edit") }], [edit, { ...saved, path: "other.md" }],
    [{ ...edit, expected_sha256: sha("stale") }, saved], [{ ...edit, path: "other.md" }, saved],
  ]) {
    format.review({ ...ready });
    assert.equal(format.written(args, receipt), undefined);
    assert.deepEqual(format.prepare({ path: draft.path }), { path: draft.path });
  }
  format.review({ ...ready, review_state: "checks_pending", publishable: false });
  assert.equal(format.written(edit, saved), undefined);
});

test("bounds count stalled verification rounds despite new digests, duplicate checks and unrelated reads", () => {
  const pending = n => ({ review_state: "checks_pending", unpassed_checks: 1,
    draft_sha256: sha(String(n)), review_progress: { current_check_count: n } });
  for (const [automatic, bounds] of [[true, false], [false, true], [true, true]]) {
    const guard = new InvestigationRecovery(automatic, digest, undefined, bounds);
    for (let n = 0; n <= 4; n++) {
      guard.observe("report_review", {}, pending(n));
      guard.observe("report_review", {}, pending(n));
      guard.observe("read", {}, { id: n + 1 });
      assert.equal(guard.endRound(), automatic && bounds && n === 4);
      if (n === 2 && automatic && bounds) {
        assert.match(guard.guidance(false), /2 verification rounds/);
        assert.match(guard.guidance(true), /lia_operation/);
      }
    }
    if (automatic && bounds) {
      assert.equal(guard.limit(), "verification_limit");
      assert.match(guard.handoff(false), /lia_report_review.*partials\/.*unverified/);
    } else assert.equal(guard.handoff(false), undefined);
  }
});

test("fewer blockers, broader verification and real pagination are productive", () => {
  const guard = new InvestigationRecovery(true, digest, undefined, true);
  guard.observe("report_review", {}, { review_state: "field_review_needed", unpassed_checks: 0 });
  assert.equal(guard.endRound(), false);
  for (let i = 4; i > 0; i--) {
    guard.observe("report_review", {}, { review_state: "checks_pending", unpassed_checks: i });
    assert.equal(guard.endRound(), false);
  }
  for (let i = 8; i >= 0; i--) {
    guard.observe("report_review", {}, { review_state: "claims_pending", claim_review: { blocking: i } });
    assert.equal(guard.endRound(), false);
  }
  for (let i = 0; i < 9; i++) {
    guard.observe("report_review", {}, { ...ready, verification_scope: { records_with_field_matches: i } });
    assert.equal(guard.endRound(), false);
    guard.observe("report_review", { snapshot: "s", offset: i }, { ...ready, offset: i });
    assert.equal(guard.endRound(), false);
  }
  guard.observe("finalize_report", finalArgs, { path: "reports/report.md", id: 1 });
  assert.equal(guard.endRound(), false);
  assert.equal(guard.limit(), undefined);
});

test("cycling between unchanged Core stages cannot reset verification attempts", () => {
  const guard = new InvestigationRecovery(true, digest, undefined, true);
  for (let i = 1; i <= 6; i++) {
    guard.observe("report_review", {}, { review_state: i % 2 ? "field_review_needed" : "checks_pending", unpassed_checks: i % 2 ? 0 : 1 });
    assert.equal(guard.endRound(), i === 6);
  }
});

test("failed edits survive alternating reads and reset after a successful edit", () => {
  const guard = new InvestigationRecovery(true, digest, undefined, true);
  for (let n = 1; n <= 8; n++) {
    guard.observe("work_write", {}, n === 4 ? saved : undefined);
    guard.observe("work_read", {}, { start_line: n });
    assert.equal(guard.endRound(), n === 8);
    if (n === 6) assert.match(guard.guidance(false), /2 repair rounds/);
  }
  assert.equal(guard.limit(), "repair_limit");
  assert.match(guard.handoff(false), /lia_work_read/);
  assert.match(guard.handoff(true), /lia_operation/);
});

test("a successful subset read does not consume the final repair attempt", () => {
  const guard = new InvestigationRecovery(true, digest, undefined, true);
  guard.observe("work_read", {}, { start_line: 1, line_count: 1 }, true);
  assert.equal(guard.endRound(), false);
  for (let i = 0; i < 3; i++) {
    guard.observe("work_write", {});
    assert.equal(guard.endRound(), false);
  }
  guard.observe("work_write", {}, saved);
  assert.equal(guard.endRound(), false);
  assert.equal(guard.limit(), undefined);
});

test("optional answer_fields prepare a single Core plan and preserve prose, types, order and revision", () => {
  assert.equal(requestedObjectTag("Return a fenced JSON object tagged output."), "output");
  for (const prompt of ["Return a fenced JSON array tagged output.", "Include a JSON block tagged output containing an array.",
    "Provide an array in a fenced JSON block tagged output."]) {
    assert.equal(requestedJsonTag(prompt, true), "output");
    assert.equal(requestedObjectTag(prompt), undefined);
  }
  const base = { properties: { path: { type: "string" } }, required: ["path"] };
  const schema = answerParameters(base);
  assert.equal(base.properties.answer_fields, undefined);
  assert.deepEqual(schema.required, ["path"]);
  assert.equal(schema.properties.answer_fields.maxItems, 8);
  assert.doesNotMatch(JSON.stringify(schema), /lia-answers|"tag":|"examples":/);
  const fields = [
    { key: "9", evidence_id: 7, field: "/item/object", finding_id: 8 },
    { key: "1", query_id: 1 },
    ...[false, null, 0, "0", "```\n[E123]"].map((judgment, n) => ({ key: "z" + n, judgment, evidence: [1, 3] })),
  ];
  const args = { path: "report.md", content: "# Investigation\r\n\r\nNotes [E1].", expected_sha256: "a".repeat(64),
    answer_fields: fields, answer_decode_json: ["/item"] };
  const { write, count } = answerDraft(args, "output.v1");
  assert.equal(count, fields.length);
  assert.deepEqual(Object.keys(write).sort(), ["content", "expected_sha256", "path"]);
  assert.equal(write.expected_sha256, args.expected_sha256);
  assert.ok(write.content.startsWith(args.content + "\r\n\r\n```lia-answers\r\n"));
  const payload = write.content.split("```lia-answers\r\n")[1].split("\r\n```")[0];
  assert.ok(payload.indexOf('"9"') < payload.indexOf('"1"'));
  const plan = JSON.parse(payload);
  assert.deepEqual(plan, { tag: "output.v1", fields: Object.fromEntries(fields.map(({ key, ...rest }) => [key, rest])), decode_json: ["/item"] });
  assert.equal(misplacedPlan(write), false);
  assert.equal(answerDraft({ path: "r.md", content: "Simple report" }, "outcome"), undefined);
  assert.equal(answerDraft({ path: "r.md", answer_fields: fields }, "outcome").write.content.startsWith("```lia-answers\n"), true);
});

test("answer_fields reject ambiguous sources, invented keys, unsupported edits and unsafe numbers", () => {
  const src = { key: "count", query_id: 1 };
  const args = { path: "draft.md", answer_fields: [src] };
  for (const extra of [
    { answer_fields: [] }, { answer_fields: [src, src] }, { answer_fields: [{ ...src, key: "" }] },
    { answer_fields: [{ ...src, evidence_id: 1, field: "a" }] }, { answer_fields: [{ ...src, query_id: "1" }] },
    { answer_fields: [{ key: "x", judgment: true, evidence: [1] }] },
    { answer_fields: [src, { key: "x", judgment: Number.MAX_SAFE_INTEGER + 1, evidence: [1] }] },
    { answer_fields: [src, { key: "x", judgment: false, evidence: [] }] },
    { answer_fields: [src, { key: "x", judgment: true, evidence: [1, 1] }] },
    { answer_decode_json: ["missingSlash"] }, { append: true }, { replace_lines: [] }, { retry_content: "id" },
    { content: "```json\n{}\n```" }, { content: "{}" }, { path: "notes.txt" }, { content: "x".repeat(262144) },
  ]) assert.ok(answerDraft({ ...args, ...extra }, "answer").error);
  for (const tag of [undefined, "lia-answers", "invalid\n```"]) assert.ok(answerDraft(args, tag).error);
});

test("internal binding envelopes stay out of generic JSON and ordinary answers remain byte-preserving", () => {
  const plan = { tag: "summary", fields: { result: { evidence_id: 2, field: "message" } } };
  const blocked = value => misplacedPlan({ path: "r.md", content: value });
  for (const payload of [plan, { ...plan, fields: { result: { evidence_id: 2 } } },
    { ...plan, fields: { result: { evidence_id: 2, field: "message" }, amount: { query_id: null } } },
    { first: { evidence_id: 1, field: "a" }, second: { evidence_id: 1, field: "b" } },
    [{ key: "result", evidence_id: 2, field: "message" }], [{ key: "one", query_id: 1 }, { key: "two", query_id: 2 }],
    { answer_fields: [{ key: "result", evidence_id: 2, field: "message" }] },
    { result: { evidence_id: 2, field: "message" }, amount: { query_id: 1 } }]) {
    const bytes = JSON.stringify(payload);
    for (const content of [bytes, "```json\n" + bytes + "\n```", "```summary\r\n" + bytes + "\r\n```\r\n",
      "# Heading\n\n```json\n" + bytes, "~~~json\n" + bytes + "\n~~~"]) assert.equal(blocked(content), true);
  }
  for (const payload of [{ tag: "summary", fields: { ordinary: "0", count: 11 } },
    { tag: "response", fields: { status: "done", reference: { evidence_id: 1 } } },
    { tag: "summary", fields: {} }, [], [{ key: "x", value: "1" }, { key: "ref", evidence_id: 1 }],
    { tag: "summary", fields: { source: { evidence_id: 1, label: "observed" } } }, { answer_fields: ["one", "two"] },
    { tag: "summary", fields: { ordinary: { value: 1 } } }, { field: "message", evidence_id: 2 },
    { result: { evidence_id: 3, field: "name" } }, { response: false, record: { query_id: 1 } }]) {
    const args = { path: "r.md", content: "```json\n" + JSON.stringify(payload) + "\n```" };
    assert.equal(misplacedPlan(args), false);
    const format = new OutputFormat("Include a fenced JSON block named summary.", true);
    assert.equal(format.draft(args).content, args.content.replace("```json", "```summary"));
  }
});
