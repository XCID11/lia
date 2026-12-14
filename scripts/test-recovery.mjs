import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const file = pathToFileURL(resolve(process.argv[2] ?? "pi/extension/recovery.ts"));
const { InvestigationRecovery, editAdvice, reviewAdvice, reviewRefresh } = await import(file);
const { requestedJsonTag, OutputFormat } = await import(new URL("report-format.ts", file));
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

const hash = text => createHash("sha256").update(text).digest("hex");
const path = "investigation.md";
const draft = hash("reviewed");
const write = { path, expected_sha256: draft };
const ready = {
  path, draft_sha256: draft, reviewed_markdown_sha256: hash("rendered"), review_scope_sha256: hash("scope"),
  review_state: "publishable", publishable: true, next_tool: "lia_finalize_report", next_args: write,
};

test("a verified no-op retains the live review and directs the model to one separate publication", () => {
  const guard = new InvestigationRecovery(true, digest);
  guard.observe("report_review", { path }, ready);
  assert.match(guard.guidance(false), /next_args.*title.*selector object/);
  for (let i = 0; i < 4; i++) {
    guard.observe("work_write", write, { path, sha256: draft });
    assert.equal(guard.unchangedReview().next_tool, "lia_finalize_report");
    assert.deepEqual(guard.unchangedReview().next_args, write);
    assert.match(guard.guidance(false), /no bytes.*lia_finalize_report alone/);
    assert.doesNotMatch(guard.guidance(false), /lia_work_read|replace_lines/);
    assert.doesNotMatch(guard.guidance(true), /lia_finalize_report/);
  }
  guard.observe("report_review", { path }, { ...ready, review_scope_sha256: hash("changed"),
    publishable: false, review_state: "field_review_needed", recheck_args: { path } });
  guard.observe("work_write", write, { path, sha256: draft });
  assert.equal(guard.unchangedReview().next_tool, undefined);
  assert.match(guard.guidance(false), /recheck_args/);
  assert.doesNotMatch(guard.guidance(false), /lia_finalize_report/);
});

test("different, stale, incomplete and replayed receipts never restore review eligibility", () => {
  for (const action of [
    guard => guard.observe("edit_node", {}, { id: 4 }),
    guard => guard.observe("work_write", write, { path, sha256: hash("changed") }),
    guard => guard.observe("work_read", { path }, { path, sha256: hash("changed") }),
    guard => guard.observe("work_write", { ...write, path: "other.md" }, { path: "other.md", sha256: draft }),
    guard => guard.observe("work_write", write, { path, sha256: draft }, true),
    guard => guard.observe("work_write", write),
    guard => guard.observe("report_review", { path }, { ...ready, reviewed_markdown_sha256: undefined }),
    guard => guard.observe("report_review", { path }, { ...ready, review_scope_sha256: undefined }),
    guard => guard.observe("report_review", { path }, { ...ready, next_args: { ...write, path: "other.md" } }),
    guard => guard.observe("report_review", { path }, ready, true),
  ]) {
    const guard = new InvestigationRecovery(true, digest);
    guard.observe("report_review", { path }, ready);
    action(guard);
    guard.observe("work_write", write, { path, sha256: draft });
    assert.equal(guard.unchangedReview(), undefined);
  }
  assert.equal(new InvestigationRecovery(true, digest).unchangedReview(), undefined);
});

const request = 'Include a fenced block tagged metrics containing a JSON object. Use these fields and types: actor (string), visits (integer), start and end (UTC strings), status ("open" or "closed").';
const body = '{"actor":"008", "visits":9007199254740993, "start":"12:30:11.1234567", "end":"12:31", "status":"open"}';
const example = '```json\n{"sample":true}\n```\n';
const block = (tag, json = body) => '```' + tag + '\n' + json + '\n```\n';
const content = "Report [E1]\n" + example + block("metrics");
const revision = hash(content);
const edit = { path, expected_sha256: revision };
function track() {
  const format = new OutputFormat(request);
  format.prepare({ path, content }).commit({ path, sha256: revision });
  return format;
}
function rendered(text, bodyText) {
  return { ...ready, draft_sha256: hash(text), fenced_blocks: { items: [
    { tag_sha256: hash("metrics"), valid_json: true, body_sha256: hash(bodyText) },
  ] } };
}

test("use operator field names and types to select only the requested JSON object", () => {
  const format = new OutputFormat(request);
  for (const tag of ["json", "json-metrics", "json metrics"]) {
    assert.equal(format.draft({ path, content: content.replace(block("metrics"), block(tag)) }).content, content);
  }
  for (const text of [block("json").repeat(2), block("metrics", "{}") + block("json"),
    block("json", body.replace('"008"', "8")), block("json", body.replace("open", "other")),
    block("json", body.replace("9007199254740993", '"100"')), block("json", body.replace("end", "other"))]) {
    assert.equal(format.draft({ path, content: text }), undefined);
  }
  assert.equal(new OutputFormat("> " + request).draft({ path, content: example + block("json") }), undefined);
});

test("prevent malformed answer edits before writing and permit genuine corrections with a new review", () => {
  const format = track();
  for (const change of [
    { replace_lines: [{ start_line: 6, end_line: 7, content: "Notes [F1]" }] },
    { replace: { old: "metrics", new: "json" } },
    { replace: { old: '"008"', new: "8" } },
    { append: true, content: block("metrics") },
    { content: content.replace('}', '').replace('}\n```\n', '') },
  ]) assert.match(format.prepare({ ...edit, ...change }).error, /No edit applied/);
  assert.equal(format.prepare({ ...edit, expected_sha256: draft, replace: { old: "metrics", new: "" } }), undefined);
  const updated = content.replace("[E1]", "[E2]").replace("008", "009");
  const attempt = format.prepare({ ...edit, replace_lines: [
    { start_line: 1, end_line: 1, content: "Report [E2]" },
    { start_line: 6, end_line: 6, content: body.replace("008", "009") },
  ] });
  assert.equal(attempt.changed, true);
  attempt.commit({ path, sha256: hash(updated) });
  const result = rendered(updated, body.replace("008", "009"));
  format.review(result);
  assert.equal(result.output_format, undefined);
  assert.equal(format.blocked(path), false);
});

test("rendered content protects answers across opaque citation fixes without leaking private values", () => {
  const format = track();
  const updated = content.replace("E1", "E27");
  const attempt = format.prepare({ ...edit, citation_fixes: [{ byte_offset: 7, references: ["E27"] }] });
  attempt.commit({ path, sha256: hash(updated) });
  const changed = rendered(updated, body.replace("1234567", "123"));
  format.review(changed);
  assert.equal(changed.output_format.issue, "changed_json");
  assert.equal(format.blocked(path), true);
  assert.doesNotMatch(JSON.stringify(changed), /008|12:30|body_sha256/);
  const fixed = rendered(updated, body);
  format.review(fixed);
  assert.equal(format.blocked(path), false);
  assert.equal(fixed.output_format, undefined);
});
