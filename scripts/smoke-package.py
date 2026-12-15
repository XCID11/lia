"""Verify an extracted LIA ZIP with synthetic logs and an OpenAI-compatible loopback provider."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
from urllib.request import ProxyHandler, Request, build_opener
from zipfile import ZipFile


ANSWER = "This response came from the local Pi fixture."
TOKEN = "lia-fixture-key"
EXPLICIT_TOKEN = "lia-explicit-fixture-key"
MODEL = "zip-fixture"
PROMPT = "Describe the investigation using the test provider."
RESUME_PROMPT = "Continue the same fixture conversation and prepare an investigation report."
INVESTIGATION_PROMPT = "Write a short report about the indexed synthetic evidence."
DEFAULT_OBJECTIVE = "Investigate the supplied logs according to the system investigation policy."
OBJECTIVE_OPEN = "<lia-investigation-objective>\n"
CHECKPOINT = "LIA case checkpoint."
REPORT_TITLE = "Packaged evidence report"
REPORT_PATH = "package-evidence.md"
COUNT_TEXT = "text absent from the fixture"
REPORT_MARKDOWN = (
    "# Packaged evidence report\n\nThe fixture original line is recorded in [E1]. "
    "The keyword counts are recorded in [Q1]. Finding [F1] cites the zero-match search. "
    "Q4 maintenance is a literal label."
)
REPORT_DRAFT = REPORT_MARKDOWN + "\n\n{{lia:count Q2}}\n\n{{lia:table Q3 rows=1}}\n"
INITIAL_DRAFT = (
    REPORT_DRAFT.replace("# Packaged evidence report", "# Draft — C:\\logs")
    .replace("[E1]", "[E1–E9]")
)
EXPIRED_CALL = "fixture-expired-evidence"
PATTERN_CALL = "fixture-keywords"
COUNT_CALL = "fixture-save-count"
GROUP_CALL = "fixture-save-group"
SAVED_GROUP_CALL = "fixture-read-group"
FINDING_CALL = "fixture-save-finding"
NODE_EDITS = (
    ("node-alias", "lia_edit_node", {"node_id": 1, "title": "Scoped fixture count"}),
    ("node-matching", "lia_edit_node", {"id": 1, "node_id": 1, "title": "Verified fixture count"}),
    ("node-conflict", "lia_edit_node", {"id": 1, "node_id": 2, "title": "Wrong target"}),
    ("node-string", "lia_edit_node", {"node_id": "1", "title": "Invalid alias"}),
    ("node-unknown", "lia_edit_node", {"node_id": 1, "title": "Unknown field", "extra": True}),
)
INVALID_DRAFT_CALL = "fixture-invalid-draft"
INVALID_QUERY_CALL = "fixture-invalid-query"
DRAFT_CALL = "fixture-draft-report"
LINE_READ_CALL = "fixture-read-draft-lines"
MISSING_REPLACEMENT_CALLS = tuple(f"fixture-missing-replacement-{n}" for n in range(3))
LINE_EDIT_CALL = "fixture-edit-draft-lines"
BAD_REVIEW_CALL = "fixture-invalid-citation"
EDIT_CALL = "fixture-edit-report"
REVIEW_CALL = "fixture-review-report"
REPORT_CALL = "fixture-finalize-report"
LARGE_RESULT_CALL = "fixture-large-result"
RESULT_PAGE_PREFIX = "fixture-result-page-"
REPORTING_SKILL = Path("skills/reporting/SKILL.md")
REPORTING_CALL = "fixture-reporting-skill"
AUTOMATIC_REPORTING_CALL = "fixture-automatic-reporting-skill"
LOAD_REPORTING = (REPORTING_CALL, "lia_skill", {"name": "reporting"})
MANUAL_DRAFT_CALL = "fixture-manual-draft"
MANUAL_DRAFT_PATH = "manual-draft.md"
MANUAL_REPORT_STEPS = (
    LOAD_REPORTING,
    (MANUAL_DRAFT_CALL, "lia_work_write", {
        "path": MANUAL_DRAFT_PATH, "content": "# Fixture draft\n\nSynthetic manual report draft.\n",
    }),
)
INVALID_DRAFT_TEXT = "Malformed fixture argument. " * 320
REPORT_STEPS = (
    ("fixture-index", "lia_index_source", {"id": 1}),
    ("fixture-read-original", "lia_read", {"id": "E1"}),
    ("fixture-source", "lia_sources", {"source": 1}),
    ("fixture-unreviewed-search", "lia_query", {
        "classification": ["unreviewed"], "text": "fixture original line",
    }),
    (EXPIRED_CALL, "lia_read", {"id": 1, "offset": 8, "snapshot": "expired"}),
    (PATTERN_CALL, "lia_count", {"source": 1, "patterns": ["ORIGINAL", "absent fixture"]}),
    (COUNT_CALL, "lia_count", {"text": COUNT_TEXT}),
    (GROUP_CALL, "lia_group", {"source": 1}),
    (SAVED_GROUP_CALL, "lia_case_state", {"query_id": 3}),
    (FINDING_CALL, "lia_finding", {"kind": "fact", "title": "Fixture count",
                                  "body": "The scoped text search returned zero rows.", "query_ids": [2]}),
    *NODE_EDITS,
    (AUTOMATIC_REPORTING_CALL, "lia_skill", {"name": "reporting"}),
    (INVALID_DRAFT_CALL, "lia_work_write", {"content": INVALID_DRAFT_TEXT, "evidence": [1]}),
    (INVALID_QUERY_CALL, "lia_query", {
        "sort": "Opaque fixture sort value. " * 320,
        "limit": {"value": "Opaque fixture limit value"},
        "timeline": "Opaque fixture timeline value",
    }),
    ("nested-checks", "lia_report_review", {"path": REPORT_PATH, "field_check_args": {"path": REPORT_PATH}}),
    ("invalid-page-size", "lia_query", {"limit": 1000}),
    ("decode-off", "lia_query", {"fields": ["Opaque fixture key"], "decode_json": False}),
    ("decode-on", "lia_read", {"id": "E1", "fields": ["/Opaque fixture key/id"], "decode_json": True}),
    ("decode-check", "lia_report_review", {"path": REPORT_PATH, "decode_json": True}),
    ("decode-path", "lia_read", {"id": "E1", "fields": ["/data/id"], "decode_json": ["Opaque fixture key"]}),
    ("invalid-refs", "lia_read", {"ids": "E11,E12"}),
    ("invalid-bounds", "lia_group", {"from": "2026-01-01T02:00:00"}),
    ("missing-source", "lia_query", {"sort": "local_timestamp"}),
    ("missing-support", "lia_finding", {"kind": "fact", "title": "Test", "body": "Opaque fixture claim"}),
    ("invalid-kind", "lia_finding", {"kind": "observation", "title": "Test", "body": "Opaque fixture claim"}),
    ("missing-links", "lia_finding", {"kind": "hypothesis", "title": "Test", "query_ids": [2],
                                      "body": "Opaque fixture claim [E1] [E3]"}),
    (DRAFT_CALL, "lia_work_write", {
        "path": REPORT_PATH, "content": INITIAL_DRAFT,
    }),
    (LINE_READ_CALL, "lia_work_read", {"path": REPORT_PATH, "start_line": 1, "line_count": 2}),
    ("subset-lines", "lia_work_read", {"path": REPORT_PATH, "start_line": 1, "line_count": 1}),
    *((call, "lia_work_write", {
        "path": REPORT_PATH, "replace": {"old": f"Absent literal {n}", "new": "unused"},
    }) for n, call in enumerate(MISSING_REPLACEMENT_CALLS)),
    (LINE_EDIT_CALL, "lia_work_write", {
        "path": REPORT_PATH,
        "replace_lines": [{"start_line": 1, "end_line": 1, "content": "# Packaged evidence report"}],
    }),
    (BAD_REVIEW_CALL, "lia_report_review", {"path": REPORT_PATH}),
    (EDIT_CALL, "lia_work_write", {"path": REPORT_PATH}),
    ("fixture-verify-only", "lia_report_review", {"path": REPORT_PATH}),
    (REVIEW_CALL, "lia_report_review", {"path": REPORT_PATH,
        "no_field_checks_reason": "The report cites an unstructured line and aggregate counts."}),
    (REPORT_CALL, "lia_finalize_report", {"path": REPORT_PATH, "title": REPORT_TITLE}),
)
DEFAULT_REPORT_PATH = "default-objective.md"
DEFAULT_DRAFT_CALL = "fixture-default-draft"
LEAD_STEPS = (
    ("fixture-seen", "lia_read", {"id": "E3", "fields": ["action"]}),
    ("fixture-omitted", "lia_query", {"id": 1, "fields": ["detail"]}),
    ("fixture-other-field", "lia_read", {"id": "E1", "fields": ["action"]}),
)
DEFAULT_REPORT_STEPS = (
    (DEFAULT_DRAFT_CALL, "lia_work_write", {
        "path": DEFAULT_REPORT_PATH, "content": "# Default objective\n\nThe synthetic original is [E1].\n",
    }),
    (REVIEW_CALL, "lia_report_review", {"path": DEFAULT_REPORT_PATH,
        "checks": [{"evidence_id": 1, "field": "action", "equals": "ordinary"}]}),
    (REPORT_CALL, "lia_finalize_report", {"path": DEFAULT_REPORT_PATH, "title": "Default objective"}),
)
UNREVIEWED_PATH = "unreviewed.md"
UNREVIEWED_STEPS = (
    ("fixture-unreviewed-draft", "lia_work_write", {
        "path": UNREVIEWED_PATH, "content": "# Unreviewed\n\nThe synthetic original is [E1].\n",
    }),
    ("fixture-unreviewed-finalize", "lia_finalize_report", {
        "path": UNREVIEWED_PATH, "title": "Unreviewed",
    }),
)


def summary_request(payload):
    return any("You are a context summarization assistant." in text for text in message_texts(payload, "system"))


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.fixture_requests.append((self.path, self.headers.get("Authorization"), payload))
        self.server.request_received.set()
        if not self.server.reply_allowed.wait(75):
            self.send_error(503)
            return
        summarizing = summary_request(payload)
        if self.server.overflows_left and not summarizing:
            self.server.overflows_left -= 1
            body = json.dumps({"error": {
                "type": "invalid_request_error", "code": "context_length_exceeded",
                "message": "Fixture prompt exceeds the context window of 65536 tokens.",
            }}).encode()
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        delta, finish = {"role": "assistant", "content": self.server.answer}, "stop"
        tool = None
        if summarizing:
            # A provider-generated summary must never be needed for automatic compaction.
            delta["content"] = "Unexpected fixture summary."
        elif self.server.reasoning_only:
            delta = {"role": "assistant", "reasoning_content": (
                'Call lia_work_write with {"path":"from-thought.md","content":"fixture"}.'
            )}
        else:
            calls = {message.get("tool_call_id") for message in payload["messages"]}
            step = next((step for step in self.server.tool_steps if step[0] not in calls), None)
            if step is None and LARGE_RESULT_CALL in calls and self.server.recover_result_fixture:
                page_numbers = [int(call.removeprefix(RESULT_PAGE_PREFIX)) for call in calls
                                if isinstance(call, str) and call.startswith(RESULT_PAGE_PREFIX)]
                count = max(page_numbers, default=-1) + 1
                previous = read_tool_reply(payload, f"{RESULT_PAGE_PREFIX}{count - 1}" if count else LARGE_RESULT_CALL)
                next_args = previous.get("next_args") if count else previous["presentation"]["next_args"]
                if next_args:
                    step = (f"{RESULT_PAGE_PREFIX}{count}", "lia_operation", next_args)
            if step is not None:
                call, tool, args = step
                if call in ("fallback-read", "blocked-read"):
                    # Fail the next request, after Pi has received the final tool result.
                    self.server.overflows_left = 1 if call == "fallback-read" else 4
                if call in ("save-rejected", "reuse-rejected", "mixed-rejected"):
                    rejected = read_tool_reply(payload, "missing-draft-path")
                    args = dict(args, retry_content=rejected.get("retry_content", "missing"))
                elif call == "append-before-read":
                    rejected = read_tool_reply(payload, "missing-append-hash")
                    args = dict(args, retry_content=rejected["retry_content"],
                                expected_sha256=read_result(payload, "save-rejected")["sha256"])
                elif call == "read-for-append":
                    args = read_tool_reply(payload, "missing-append-hash")["restart_args"]
                elif call.startswith("append-retry-"):
                    args = {**read_tool_reply(payload, "read-for-append")["retry_append_args"], **args}
                elif call in MISSING_REPLACEMENT_CALLS or call == LINE_EDIT_CALL:
                    source_lines = read_tool_reply(payload, LINE_READ_CALL)["result"]
                    args = dict(args, expected_sha256=source_lines["sha256"])
                elif call == "second-retry-decode":
                    args = read_result(payload, "second-encoded")["next_args"]
                elif call == EDIT_CALL:
                    review = read_tool_reply(payload, BAD_REVIEW_CALL)["result"]
                    issue = next(warning for warning in review["citation_warnings"] if warning["blocking"])
                    args = dict(args, expected_sha256=review["draft_sha256"], citation_fixes=[{
                        "byte_offset": issue["byte_offset"], "references": ["E1"],
                    }])
                delta = {"role": "assistant", "tool_calls": [{
                    "index": 0, "id": call, "type": "function",
                    "function": {"name": tool, "arguments": json.dumps(args)},
                }]}
                if call == "manual-mixed":
                    delta["tool_calls"].append({
                        "index": 1, "id": "manual-parallel", "type": "function",
                        "function": {"name": "lia_work_list", "arguments": "{}"},
                    })
                finish = "tool_calls"
            elif self.server.output_limited:
                delta, finish = {"role": "assistant", "content": "Partial investigation."}, "length"
        try:
            for update, stop in ((delta, None), ({}, finish)):
                chunk = {
                    "id": "fixture-response",
                    "object": "chat.completion.chunk",
                    "model": payload["model"],
                    "created": 1,
                    "choices": [{"index": 0, "delta": update, "finish_reason": stop}],
                }
                self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
            if self.server.compaction_fixture and (finish == "stop" or tool == "lia_finalize_report"):
                input_tokens = 2048 if summarizing else 30_000
                usage = {"prompt_tokens": input_tokens, "completion_tokens": 10, "total_tokens": input_tokens + 10}
                chunk.update(choices=[], usage=usage)
                self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
            self.wfile.write(b"data: [DONE]\n\n")
        except ConnectionError:
            # The cancellation smoke test closes the active request before a response.
            pass


def invoke(args, env, *, check=True, input_text=None):
    result = subprocess.run(
        args, env=env, input=input_text, capture_output=True, encoding="utf-8", timeout=30,
    )
    if check and result.returncode != 0:
        raise AssertionError(f"{args[-3:]} failed ({result.returncode})\n{result.stdout}\n{result.stderr}")
    return result


def verify_archive(archive, root):
    destination = root / "extracted package"
    with ZipFile(archive) as package:
        assert not any("/pi/node_modules/" in name and name.endswith((".map", ".d.ts", ".d.mts", ".d.cts"))
                       for name in package.namelist()), "Unexpected development files in the Pi runtime."
        package.extractall(destination)
    apps = [path for path in destination.iterdir() if path.is_dir() and path.name.startswith("lia-")]
    assert len(apps) == 1, "Expected one LIA distribution directory in the ZIP."
    app = apps[0]
    suffix = ".exe" if os.name == "nt" else ""
    binary = app / f"lia{suffix}"
    assert binary.is_file()
    assert not (app / "samples").exists()
    assert "](samples/" not in (app / "README.md").read_text(encoding="utf-8")
    assert (app / "LICENSE").is_file()
    notices = (app / "licenses" / "rust-dependencies.txt").read_text(encoding="utf-8")
    for attribution in ("axum Contributors", "The rusqlite developers", "Stichting DuckDB Foundation",
                        "NOTICE.txt", "Apache License"):
        assert attribution in notices, f"Missing third-party notice: {attribution}"
    assert (app / "licenses" / "rust-library.html").stat().st_size > 0
    pi_agent = app / "pi" / "node_modules" / "@earendil-works" / "pi-coding-agent"
    assert not (pi_agent / "docs").exists() and not (pi_agent / "examples").exists()
    assert (app / "pi" / "node" / "bin" / f"node{suffix}").is_file()
    assert (app / "pi" / "node" / "LICENSE").is_file()
    assert (app / "pi" / "PI.LICENSE").is_file()
    assert (app / "pi" / "extension" / "lia.ts").is_file()
    assert (app / "pi" / "extension" / "clock.ts").is_file()
    assert (app / "pi" / "extension" / "architecture.ts").is_file()
    assert (app / "pi" / "extension" / "compaction.ts").is_file()
    assert (app / "pi" / "extension" / "leads.ts").is_file()
    assert (app / "pi" / "extension" / "comparisons.ts").is_file()
    assert (app / "pi" / "extension" / "recovery.ts").is_file()
    assert (app / "pi" / "extension" / "report-format.ts").is_file()
    assert (app / "pi" / "prompts" / "SYSTEM.md").is_file()
    assert (app / "pi" / "skills" / "log-discovery" / "SKILL.md").is_file()
    assert not (app / "pi" / "skills" / "evtxecmd").exists()
    assert (app / "config" / "skills").is_dir()
    assert (app / "config" / "prompts").is_dir()
    assert set(item.name for item in (app / "config").iterdir()) == {"skills", "prompts"}
    assert not (app / "pi" / "node" / "bin" / "npm").exists()
    assert not (app / "pi" / "node" / "bin" / "npm.cmd").exists()
    # ZIP extraction through Unix Python does not restore Unix mode bits.
    if os.name != "nt":
        binary.chmod(0o700)
        (app / "pi" / "node" / "bin" / "node").chmod(0o700)
    for module in ("compaction", "comparisons", "recovery"):
        subprocess.run([str(app / "pi" / "node" / "bin" / f"node{suffix}"), "--no-warnings",
                        str(Path(__file__).with_name(f"test-{module}.mjs")),
                        str(app / "pi" / "extension" / f"{module}.ts")], check=True)
    return binary


def run_chat(args, source, case, env, server):
    server.request_received.clear()
    server.reply_allowed.clear()
    command = [*args, "chat", str(source)]
    with subprocess.Popen(
        command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        encoding="utf-8",
    ) as child, ThreadPoolExecutor(max_workers=1) as executor:
        outcome = executor.submit(child.communicate, PROMPT + "\n", 100)
        try:
            if not server.request_received.wait(45):
                if outcome.done():
                    raise AssertionError(f"Pi did not contact the fixture: {outcome.result()}")
                raise AssertionError("Pi did not reach the loopback provider before the timeout.")

            dashboard = case / ".lia-web.json"
            address = json.loads(dashboard.read_text(encoding="utf-8"))
            base = f"http://127.0.0.1:{address['port']}"
            opener = build_opener(ProxyHandler({}))
            request = Request(f"{base}/api/state", headers={"Authorization": f"Lia {address['token']}"})
            with opener.open(request, timeout=10) as response:
                assert response.status == 200
                assert json.load(response).get("counts") is not None
            assert invoke([*args, "view"], env).stdout.strip() == f"{base}/#access={address['token']}"

            second_writer = invoke([*args, "investigate", str(source)], env, check=False)
            assert second_writer.returncode != 0, "A second process opened the active case for writing."
            assert "already open" in second_writer.stderr, second_writer.stderr
        finally:
            server.reply_allowed.set()
            try:
                stdout, stderr = outcome.result(timeout=25)
            except TimeoutError:
                child.kill()
                raise
        assert child.returncode == 0, (stdout, stderr)
        assert ANSWER in stdout, (stdout, stderr)
        assert not dashboard.exists(), "Dashboard descriptor survived normal Pi exit."


def verify_provider_request(request, token=TOKEN):
    path, authorization, payload = request
    assert path == "/v1/chat/completions", path
    assert authorization == f"Bearer {token}", "Pi did not use the selected profile's fixture credential."
    tools = {tool["function"]["name"]: tool["function"] for tool in payload["tools"]}
    names = tools.keys()
    assert {"lia_inventory", "lia_skill", "lia_work_write", "lia_report_review", "lia_finalize_report"} <= names, names
    assert "report_review" not in tools["lia_case_state"]["parameters"]["properties"]
    assert "lia_save_report" not in names, names
    assert all(name.startswith("lia_") for name in names), names
    return payload


def message_texts(payload, role):
    for message in payload["messages"]:
        if message["role"] != role:
            continue
        content = message.get("content", "")
        if isinstance(content, list):
            content = "\n".join(part["text"] for part in content if part["type"] == "text")
        yield content


def run_investigation(args, source, case, original_sha, env, server):
    result, first, last = run_steps(
        [*args, "investigate", str(source), "--prompt", INVESTIGATION_PROMPT], env, server, REPORT_STEPS,
        EXPLICIT_TOKEN,
    )
    assert REPORT_PATH in result.stderr and "Verified 1/1 cited records" in result.stderr, result
    assert "Saved report #1" in result.stderr, result
    assert not (case / ".lia-web.json").exists(), "Dashboard descriptor survived noninteractive Pi exit."

    objectives = list(message_texts(first, "user"))
    assert any(
        f"{OBJECTIVE_OPEN}{INVESTIGATION_PROMPT}" in prompt and "Publish a reviewed report." in prompt
        for prompt in objectives
    ), objectives
    expected_skill = (Path(args[0]).parent / "pi" / REPORTING_SKILL).read_bytes()
    verify_reporting_skill(last, expected_skill, origin="bundled", call=AUTOMATIC_REPORTING_CALL)
    # The saved finding covers a count only. The verified original is still unlinked.
    leads = read_tool_reply(last, AUTOMATIC_REPORTING_CALL)["investigation_leads"]
    assert [item["ref"] for item in leads["prior_reads"]] == ["E1"], leads
    assert leads["prior_reads"][0]["original_status"] == "verified", leads
    assert not leads["singletons"] and "fixture original line" not in json.dumps(leads), leads
    events = verify_reporting_trace(args, env, DRAFT_CALL, expected_skill, origin="bundled", published=True)
    verify_node_edits(last, events)
    indexed = read_result(last, "fixture-index")
    assert indexed["source_id"] == 1 and indexed["records"] == 1, indexed
    evidence = read_result(last, "fixture-read-original")
    assert evidence["record_id"] == 1 and evidence["sha256"] == original_sha, evidence
    assert "fixture original line" in evidence["raw_message"], evidence
    details = read_result(last, "fixture-source")
    assert details["indexed_revision"]["sha256"] == original_sha, details
    assert details["all_records_selected"] and len(details["import_scopes"]) == 1, details
    rows = read_result(last, "fixture-unreviewed-search")
    assert [item["id"] for item in rows["items"]] == [1], rows
    expired = read_tool_reply(last, EXPIRED_CALL)
    assert expired["status"] == "failed" and expired["code"] == "evidence_snapshot_expired", expired
    assert expired["restart_offset"] == 0 and "result" not in expired, expired
    pattern_receipt = read_tool_reply(last, PATTERN_CALL)["result"]
    assert pattern_receipt["query_id"] == 1, pattern_receipt
    patterns = pattern_receipt["patterns"]
    assert [pattern["records"] for pattern in patterns] == [1, 0], patterns
    assert patterns[0]["ref"] == "E1", patterns
    counted = read_tool_reply(last, COUNT_CALL)
    assert counted["status"] == "completed" and counted["result"]["query_id"] == 2, counted
    assert counted["result"]["measurement_insert"]["zero"] == "{{lia:zero Q2}}", counted
    grouped = read_tool_reply(last, GROUP_CALL)["result"]
    assert grouped["query_id"] == 3 and grouped["total_groups"] == grouped["matching_records"] == 1, grouped
    assert grouped["capture_range"] == {
        "start_offset": 0, "end_offset": 1, "captured_buckets": 1, "groups_before": 0, "groups_after": 0,
    }, grouped
    saved_group = read_tool_reply(last, SAVED_GROUP_CALL)["result"]["saved_query"]
    assert saved_group["measurement"]["items"][0]["capture_row"] == 1, saved_group
    assert saved_group["measurement_insert"]["table"] == "{{lia:table Q3 rows=1}}", saved_group
    finding = read_tool_reply(last, FINDING_CALL)
    assert finding["status"] == "completed" and finding["result"]["id"] == 1, finding
    invalid = read_tool_reply(last, INVALID_DRAFT_CALL)
    assert invalid["status"] == "failed" and invalid["code"] == "invalid_arguments", invalid
    assert invalid["missing"] == ["path"] and invalid["unknown"] == ["evidence"], invalid
    assert "retry_content" not in invalid
    assert "work-relative path" in invalid["fix"], invalid
    assert "Malformed fixture argument" not in json.dumps(invalid), invalid
    invalid_query = read_tool_reply(last, INVALID_QUERY_CALL)
    assert invalid_query["status"] == "failed" and invalid_query["code"] == "invalid_arguments", invalid_query
    assert invalid_query["unknown"] == ["timeline"], invalid_query
    fields = {item["field"]: item for item in invalid_query["invalid"]}
    assert fields["sort"]["allowed"] == ["id", "timestamp", "local_timestamp"], invalid_query
    assert fields["limit"] == {"field": "limit", "expected": "integer", "actual_type": "object"}, invalid_query
    assert "Use sort" in invalid_query["fix"], invalid_query
    compact = json.dumps(invalid_query)
    assert len(compact) < 400 and "Opaque fixture" not in compact, invalid_query
    for call in ("decode-off", "decode-on", "decode-check", "decode-path"):
        rejected = read_tool_reply(last, call)
        assert rejected["status"] == "failed" and rejected["code"] == "invalid_arguments", rejected
        assert "Opaque fixture" not in json.dumps(rejected), rejected
        if call == "decode-path":
            issue = rejected["invalid"][0]
            assert issue["field"] == "decode_json.0" and "starting with /" in issue["constraint"], rejected
        else:
            assert rejected["invalid"] == [{"field": "decode_json", "expected": "array", "actual_type": "boolean"}], rejected
            assert ("Omit decode_json" if call == "decode-off" else '["/data"]') in rejected["fix"], rejected
    for call, hint in [
        ("nested-checks", "top level"), ("invalid-page-size", "next_after_id"), ("invalid-refs", "JSON array"),
        ("invalid-bounds", "local_from"), ("missing-source", "lia_sources"),
        ("missing-support", "query_ids"), ("invalid-kind", "direct observations"),
        ("missing-links", "[E1] [E3]"),
    ]:
        reply = read_tool_reply(last, call)
        assert reply["status"] == "failed" and reply["code"] == "invalid_arguments", reply
        assert hint in (reply.get("fix") or reply.get("error", "")), reply
        assert "Opaque fixture" not in json.dumps(reply) and "E11,E12" not in json.dumps(reply), reply
    invalid_kind = read_tool_reply(last, "invalid-kind")
    assert invalid_kind["invalid"][0]["allowed"] == ["fact", "hypothesis", "finding", "evidence"]
    assert "evidence" in invalid_kind["fix"] and "query_ids" in invalid_kind["fix"], invalid_kind
    lines = read_tool_reply(last, LINE_READ_CALL)["result"]
    subset = read_tool_reply(last, "subset-lines")
    assert subset["progress_advisory"]["code"] == "repeated_page", subset
    assert subset["result"]["lines"] == lines["lines"][:1], subset
    assert lines["lines"][0]["line"] == 1 and lines["lines"][0]["text"] == "# Draft — C:\\logs", lines
    for call in MISSING_REPLACEMENT_CALLS:
        failed = read_tool_reply(last, call)
        assert failed["status"] == "failed" and failed["code"] == "work_replace_not_found", failed
        assert "result" not in failed and failed["restart_args"]["path"] == REPORT_PATH, failed
    repetition = failed["progress_advisory"]
    assert repetition["match"] == "same_failure" and repetition["occurrences"] == 3, repetition
    assert "replace_lines" in repetition["next"], repetition
    assert read_tool_reply(last, LINE_EDIT_CALL)["status"] == "completed"
    bad_review = read_tool_reply(last, BAD_REVIEW_CALL)
    assert bad_review["status"] == "completed", bad_review
    assert bad_review["result"]["review_state"] == "citations_pending", bad_review
    issue = next(warning for warning in bad_review["result"]["citation_warnings"] if warning["blocking"])
    assert issue["kind"] == "range" and issue["draft_line"] == 3, issue
    edited = read_tool_reply(last, EDIT_CALL)
    assert edited["status"] == "completed" and edited["result"]["citation_fixes_applied"] == 1, edited
    pending = read_tool_reply(last, "fixture-verify-only")["result"]
    assert not pending["publishable"] and pending["review_state"] == "field_review_needed", pending
    assert pending["next_tool"] == "lia_report_review" and pending["field_check_guidance"], pending
    review = read_tool_reply(last, REVIEW_CALL)
    assert review["result"]["review_state"] == "publishable", review
    assert review["result"]["review_progress"]["mechanical_review_complete"] is True, review
    cards = {item["citation"]: item for item in review["result"]["items"]}
    assert set(cards) == {"E1", "F1", "Q1", "Q2", "Q3"}, cards
    assert cards["E1"]["original_status"] == "verified", cards
    assert cards["Q3"]["total_groups"] == 1, cards
    assert [warning["candidate"] for warning in review["result"]["citation_warnings"]] == ["Q4"], review
    saved = published_result(case, REPORT_CALL)
    assert saved["verified_evidence"] == 1 and saved["query_count"] == 3, saved

    report = (case / "reports" / REPORT_PATH).read_text(encoding="utf-8")
    assert (case / "work" / REPORT_PATH).read_text(encoding="utf-8") == REPORT_DRAFT
    body, footer = report.split("\n\n## LIA case and evidence references\n\n```json\n", 1)
    assert body.startswith(REPORT_MARKDOWN) and "Matching records: 0 [Q2]." in body, body
    assert "{{lia:" not in body and "Saved groups, capture rows 1 [Q3]." in body, body
    references = json.loads(footer.removesuffix("\n```\n"))
    assert set(references) == {"version", "citations", "evidence_file", "verification_scope"}, references
    assert references["evidence_file"] == "package-evidence.evidence.json", references
    metadata = json.loads((case / "reports" / references["evidence_file"]).read_text(encoding="utf-8"))
    assert metadata["direct_evidence"] == [1], metadata
    scope = metadata["verification_scope"]
    assert references["verification_scope"] == review["result"]["verification_scope"] == scope
    ledger = metadata["claim_ledger"]
    assert ledger["version"] == 1 and ledger["limitations"]
    assert ledger["summary"] == scope["claims"] == review["result"]["claim_review"]["summary"]
    assert ledger["claims"] and all(0 < entry["line"] <= len(body.splitlines()) for entry in ledger["claims"])
    for verdict in ("supported", "unresolved", "contradicted", "not_assessed"):
        assert ledger["summary"][verdict] == sum(entry["status"] == verdict for entry in ledger["claims"])
    assert scope["cited_records"] == scope["originals_verified"] == 1
    assert scope["records_with_field_matches"] == scope["matched_field_checks"] == 0
    assert scope["matched_selectors"] == [] and scope["narrative_assessed_by_core"] is False
    audit = metadata["mechanical_review"]
    assert audit["draft_sha256"] == review["result"]["draft_sha256"], metadata
    assert audit["query_scope"] == review["result"]["query_scope"], audit
    assert audit["query_scope"]["complete_zero_counts"] == 1, audit
    assert audit["query_scope"]["queries"]["Q2"]["findings"] == ["F1"], audit
    assert audit["check_count"] == 0 and audit["checks"] == [], audit
    assert audit["no_field_checks_reason"] == review["result"]["no_field_checks_reason"], audit
    assert audit["evidence_state_changes"] == audit["unverified_at_review"] == audit["unverified_at_publication"] == 0, audit
    assert not metadata["evidence"][0]["original_state_changed_since_review"], metadata
    assert metadata["evidence"][0]["reviewed_original"]["verified_sha256"] == original_sha, metadata
    assert metadata["published_body_sha256"] == review["result"]["reviewed_markdown_sha256"] == sha256(body.encode()).hexdigest(), metadata
    assert metadata["direct_queries"] == [1, 2, 3] and metadata["findings"][0]["query_ids"] == [2], metadata
    assert metadata["findings"][0]["kind"] == "fact", metadata
    assert metadata["findings"][0]["title"] == "Verified fixture count", metadata
    assert metadata["findings"][0]["body"] == "The scoped text search returned zero rows.", metadata
    measurements = {query["query_id"]: query for query in metadata["queries"]}
    assert measurements[1]["measurement"]["patterns"] == patterns, measurements
    assert measurements[3]["measurement"]["capture_range"] == grouped["capture_range"], measurements
    measurement = measurements[2]
    assert measurement["kind"] == "count", measurement
    assert measurement["result_count"] == 0 and measurement["selector"]["text"] == COUNT_TEXT, measurement
    assert len(metadata["evidence"]) == 1, metadata
    citation = metadata["evidence"][0]
    assert citation["record_id"] == 1 and citation["original_status"] == "verified", citation
    assert citation["verified_sha256"] == original_sha, citation
    assert Path(citation["path"]).samefile(source), citation

    server.tool_steps = UNREVIEWED_STEPS
    before = len(server.fixture_requests)
    unfinished = invoke([*args, "investigate", str(source)], env, check=False)
    assert unfinished.returncode == 2 and "without saving a new report" in unfinished.stderr, unfinished
    payloads = [verify_provider_request(request, EXPLICIT_TOKEN) for request in server.fixture_requests[before:]]
    assert len(payloads) == len(UNREVIEWED_STEPS) + 1, payloads
    assert read_result(payloads[-1], "fixture-unreviewed-draft")["path"] == UNREVIEWED_PATH
    failed = read_tool_reply(payloads[-1], "fixture-unreviewed-finalize")
    assert failed["status"] == "failed" and "Complete report_review" in failed["error"], failed
    assert (case / "work" / UNREVIEWED_PATH).is_file()
    assert not (case / "reports" / UNREVIEWED_PATH).exists()
    assert not (case / "reports" / "unreviewed.evidence.json").exists()
    verify_incomplete_trace(args, env, "stop")

    server.tool_steps = ()
    server.output_limited = True
    limited = invoke([*args, "investigate", str(source), "--prompt", INVESTIGATION_PROMPT], env, check=False)
    assert limited.returncode == 2 and "output token limit" in limited.stderr, limited
    verify_incomplete_trace(args, env, "length")

    server.output_limited = False
    server.reasoning_only = True
    before = len(server.fixture_requests)
    stalled = invoke([*args, "investigate", str(source), "--prompt", INVESTIGATION_PROMPT], env, check=False)
    assert stalled.returncode == 2 and "without a visible response or tool call" in stalled.stderr, stalled
    assert len(server.fixture_requests) == before + 3, server.fixture_requests[before:]
    details = verify_incomplete_trace(args, env, "stop")
    assert details["termination_reason"] == "no_visible_response", details
    assert details["response_retries"] == 2, details
    assert details["has_thinking"] is True and details["structured_tool_calls"] == 0, details
    server.reasoning_only = False
    assert not (case / "work" / "from-thought.md").exists()
    assert not (case / ".lia-web.json").exists()
    assert (case / "reports" / REPORT_PATH).read_text(encoding="utf-8") == report
    return evidence, report, metadata


def read_tool_reply(payload, call):
    content = next(message["content"] for message in payload["messages"] if message.get("tool_call_id") == call)
    return json.loads(content[0]["text"] if isinstance(content, list) else content)


def read_result(payload, call):
    reply = read_tool_reply(payload, call)
    assert reply["status"] == "completed", (call, reply)
    return reply["result"]


def verify_node_edits(payload, events):
    schema = next(tool["function"]["parameters"] for tool in payload["tools"]
                  if tool["function"]["name"] == "lia_edit_node")
    assert "id" in schema["required"] and "node_id" not in schema["properties"], schema
    calls = {part["id"]: part["arguments"] for event in events if event["kind"] == "provider.completion"
             for part in json.loads(event["body"]["content"])["completion"]["content"]
             if part["type"] == "toolCall" and part["name"] == "lia_edit_node"}
    assert calls == {call: args for call, _, args in NODE_EDITS}, calls
    statuses = {event["data"]["provider_call_sha256"]: event["data"]["status"] for event in events
                if event["kind"] == "tool.status" and event["data"]["tool"] == "edit_node"}
    for call in ("node-alias", "node-matching"):
        result = read_result(payload, call)
        assert result["id"] == 1 and result["changed"], result
        assert statuses[sha256(call.encode()).hexdigest()] == "completed", statuses
    for call, field in (("node-conflict", "node_id"), ("node-string", "node_id"), ("node-unknown", "extra")):
        rejected = read_tool_reply(payload, call)
        assert rejected["code"] == "invalid_arguments" and rejected["unknown"] == [field], rejected
        if field == "node_id":
            assert "Omit node_id" in rejected["fix"], rejected
        assert statuses[sha256(call.encode()).hexdigest()] == "not_executed", statuses


def session_entries(case):
    [session] = (case / "pi-sessions").glob("*.jsonl")
    return list(map(json.loads, session.read_text(encoding="utf-8").splitlines()))


def last_settlement(case):
    return next(item["data"] for item in reversed(session_entries(case))
                if item.get("customType") == "lia.provider-settled")


def published_result(case, call):
    # No follow-up model request carries this receipt. Check the persisted tool result directly.
    entries = session_entries(case)
    [saved] = [item["message"] for item in entries if item.get("message", {}).get("toolCallId") == call]
    assert saved["toolName"] == "lia_finalize_report" and not saved["isError"], saved
    reply = json.loads(saved["content"][0]["text"])
    assert reply["status"] == "completed", reply
    return reply["result"]


def verify_incomplete_trace(args, env, stop_reason):
    runs = json.loads(invoke([*args, "trace", "list"], env).stdout)
    latest = max(runs, key=lambda run: run["id"])
    assert latest["status"] == "incomplete", latest
    events = invoke([*args, "trace", "export", str(latest["id"])], env).stdout
    terminal = next(event["data"] for event in map(json.loads, events.splitlines())
                    if event.get("kind") == "run.finished")
    assert terminal["details"]["stop_reason"] == stop_reason, terminal
    assert terminal["details"]["report_status"] == "missing", terminal
    return terminal["details"]


def run_steps(args, env, server, steps, token=TOKEN, *, input_text=None):
    server.tool_steps = steps
    before = len(server.fixture_requests)
    result = invoke(args, env, input_text=input_text)
    payloads = [verify_provider_request(request, token) for request in server.fixture_requests[before:]]
    published = steps and steps[-1][1] == "lia_finalize_report"
    expected = len(steps) if published else len(steps) + 1
    assert len(payloads) == expected, (len(payloads), expected)
    return result, payloads[0], payloads[-1]


def resume_with_busy_trace_store(args, case, env, server):
    # Keep SQLite busy past the former 1.5 s HTTP deadline, within its 5 s lock wait.
    # Synchronize with the first provider request so process startup time is irrelevant.
    server.request_received.clear()
    server.reply_allowed.clear()
    with ThreadPoolExecutor(max_workers=1) as worker, closing(sqlite3.connect(case / "traces.sqlite")) as db:
        db.execute("BEGIN IMMEDIATE")
        resumed = worker.submit(run_steps, [*args, "chat"], env, server, MANUAL_REPORT_STEPS,
                                input_text=RESUME_PROMPT + "\n")
        try:
            if not server.request_received.wait(20):
                if resumed.done():
                    resumed.result()
                raise AssertionError("Pi did not reach the loopback provider while the trace store was busy.")
            sleep(1.9)
        finally:
            db.rollback()
            server.reply_allowed.set()
        return resumed.result()


def verify_report_template(document):
    markdown = document.decode("utf-8").replace("\r\n", "\n")
    template_section = markdown.partition("\n## Default report template\n")[2]
    fenced = re.search(r"^```(?:markdown|md)[ \t]*\n(.*?)\n```[ \t]*$", template_section, re.M | re.S)
    assert fenced, "The bundled reporting skill must include the actual Markdown template."
    template = fenced[1]
    assert template.startswith("# "), template
    assert re.findall(r"^## .+$", template, re.M) == [
        "## 1. Executive Summary",
        "## 2. Investigation Scope and Methodology",
        "## 3. Timeline",
        "## 4. Findings and Analysis",
        "## 5. Root Cause and Attack Analysis",
        "## 6. Impact Assessment",
        "## 7. Incident Response Status",
        "## 8. Recommendations and Next Steps",
        "## 9. Limitations and Open Questions",
        "## Appendix",
    ], template
    appendix = template.split("\n## Appendix\n", 1)[1]
    assert re.findall(r"^### .+$", appendix, re.M) == [
        "### A. Evidence",
        "### B. Indicators",
    ], appendix
    header = template.split("\n## 1.", 1)[0].casefold()
    for label in (
        "investigation outcome", "report status", "incident status", "affected systems",
        "investigation time range", "time basis", "report generation date",
    ):
        assert label in header, (label, header)
    timeline = template.split("\n## 3. Timeline\n", 1)[1].split("\n## 4.", 1)[0]
    row = next(line for line in timeline.splitlines() if line.startswith("|"))
    assert [cell.strip().casefold() for cell in row.strip("|").split("|")] == [
        "timestamp", "system or entity", "event", "evidence reference",
    ], row


def verify_reporting_skill(payload, expected, *, origin, call=REPORTING_CALL):
    skill = read_tool_reply(payload, call)
    assert skill["name"] == "reporting" and skill["origin"] == origin, skill
    assert skill["sha256"] == sha256(expected).hexdigest() and skill["total_bytes"] == len(expected), skill
    next_offset = skill["next_offset"]
    assert skill["offset"] == 0 and (next_offset is None or 0 < next_offset < len(expected)), skill
    assert skill["markdown"].encode("utf-8") == expected[:next_offset], "Pi returned different reporting instructions."


def verify_reporting_trace(args, env, draft_call, expected, *, origin, published=False):
    settled = last_settlement(Path(args[-1]))
    assert settled["status"] == "completed" and settled["delivery_errors"] == 0, settled
    runs = json.loads(invoke([*args, "trace", "list"], env).stdout)
    latest = max(runs, key=lambda run: run["id"])
    assert latest["id"] == settled.get("trace_run_id") and latest["status"] == "completed", (latest, settled)
    lines = invoke([*args, "trace", "export", str(latest["id"])], env).stdout.splitlines()
    events = [event for event in map(json.loads, lines) if event["type"] == "event"]
    reads = [event for event in events if event["kind"] == "skill.read"]
    assert len(reads) == 1, (latest, settled, [event["data"] for event in reads])
    read = reads[0]
    assert read["data"]["name"] == "reporting" and read["data"]["origin"] == origin, read["data"]
    assert read["data"]["sha256"] == sha256(expected).hexdigest(), read["data"]
    first_draft = next(event for event in events if event["kind"] == "tool.status"
                       and event["data"]["tool"] == "work_write" and event["data"]["status"] == "completed")
    assert first_draft["data"]["provider_call_sha256"] == sha256(draft_call.encode()).hexdigest(), first_draft["data"]
    assert read["sequence"] < first_draft["sequence"], "Draft was written before reading the reporting skill."
    if published:
        publications = [event for event in events if event["kind"] == "tool.status"
                        and event["data"]["tool"] == "finalize_report"]
        [saved] = [event for event in publications if event["data"].get("ends_turn")]
        assert saved["data"]["status"] == "completed" and saved["data"]["report_id"] == 1, saved
        assert not any(event["kind"] == "provider.request" and event["sequence"] > saved["sequence"]
                       for event in events)
    return events


def verify_reporting_prompt(payload, binary):
    packaged = binary.parent / "pi" / "prompts" / "SYSTEM.md"
    policy = packaged.read_text(encoding="utf-8").strip()
    assert any(policy in message.replace("\r\n", "\n") for message in message_texts(payload, "system")), (
        "Pi did not receive the shipped system prompt."
    )
    assert re.search(r"\b(?:Read|Load) (?:the )?`reporting`(?: [Ss]kill)? before drafting\b", policy), policy


def verify_checkpoint(entry):
    assert entry["fromHook"] and entry["details"]["reason"] == "case_state", entry
    assert entry["summary"].startswith(CHECKPOINT) and not entry.get("usage"), entry


def verify_checkpoint_trace(event):
    assert event["from_extension"] and event["checkpoint_reason"] == "case_state", event
    assert not event.get("summary_usage"), event


def verify_case_compaction(binary, root, source, env, server):
    profile = root / "small context fixture profile"
    profile.mkdir()
    models = json.loads((Path(env["LIA_PI_PROFILE"]) / "models.json").read_text(encoding="utf-8"))
    models["providers"]["fixture"]["models"][0]["contextWindow"] = 32_768
    (profile / "models.json").write_text(json.dumps(models), encoding="utf-8")
    settings = {
        "defaultProvider": "fixture", "defaultModel": MODEL, "enableAnalytics": False,
        "compaction": {"enabled": True, "reserveTokens": 4096, "keepRecentTokens": 128},
    }
    (profile / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    context_env = dict(env, LIA_PI_PROFILE=str(profile))
    case = root / "case checkpoint"
    args = [str(binary), "-w", str(case)]
    old_objective = "Review obsolete fixture objective A."
    tail = "Restrict the scope to window B. \u65e5\u672c\u8a9e\u3067\u78ba\u8a8d\u3059\u308b"
    new_objective = "Replace the previous objective with B.\n" + "Background for operator objective B.\n" * 130 + tail

    def report_steps(number):
        path = f"context-{number}.md"
        return (
            (f"context-skill-{number}", "lia_skill", {"name": "reporting"}),
            (f"context-draft-{number}", "lia_work_write", {
                "path": path, "content": "# Context fixture\n\nThe original is [E1].\n",
            }),
            (f"context-review-{number}", "lia_report_review", {
                "path": path, "no_field_checks_reason": "Only the presence of a raw line is cited.",
            }),
            (f"context-finalize-{number}", "lia_finalize_report", {"path": path, "title": "Context fixture"}),
        )

    first_steps = (
        ("context-index", "lia_index_source", {"id": 1}),
        ("context-finding", "lia_finding", {
            "kind": "fact", "title": "Original fixture record", "body": "The record was indexed.", "evidence": [1],
        }),
        *report_steps(1),
    )
    first, payload, _ = run_steps([*args, "investigate", str(source), "--prompt", old_objective],
                                  context_env, server, first_steps, EXPLICIT_TOKEN)
    assert "Saved report #1" in first.stderr and any(old_objective in text for text in message_texts(payload, "user"))

    before = len(server.fixture_requests)
    server.tool_steps = report_steps(2)
    server.compaction_fixture = True
    try:
        second = invoke([*args, "investigate", str(source), "--prompt", new_objective], context_env)
    finally:
        server.compaction_fixture = False
    assert "Saved report #2" in second.stderr, second.stderr
    requests = [request[2] for request in server.fixture_requests[before:]]
    assert any(new_objective in text for text in message_texts(requests[0], "user"))
    assert len(requests) == len(server.tool_steps), len(requests)
    assert all("Automatic mode requires a reviewed, published report" in "\n".join(message_texts(request, "user"))
               for request in requests)
    [session] = (case / "pi-sessions").glob("*.jsonl")
    compaction = [entry for entry in map(json.loads, session.read_text(encoding="utf-8").splitlines())
                  if entry.get("type") == "compaction"][-1]
    verify_checkpoint(compaction)

    followup = "Narrow objective B to the verified record and preserve this revised scope."
    _, first, _ = run_steps([*args, "chat"], context_env, server, (), EXPLICIT_TOKEN, input_text=followup + "\n")
    messages = "\n".join(message_texts(first, "user"))
    assert CHECKPOINT in messages and followup in messages, messages
    assert "Automatic mode requires" not in messages and "Reporting skill loaded" not in messages
    assert "Original fixture record" in messages and "E1" in messages, messages
    assert tail in messages and old_objective not in messages, messages
    # Force another checkpoint so the earlier clarification falls out of Pi's
    # retained tail and must be recovered directly from the operator messages.
    revision = "Apply the original source clock when interpreting this record."
    server.compaction_fixture = True
    try:
        invoke([*args, "chat"], context_env, input_text=revision + " Background." * 100 + "\n")
    finally:
        server.compaction_fixture = False
    latest = [entry for entry in map(json.loads, session.read_text(encoding="utf-8").splitlines())
              if entry.get("type") == "compaction"][-1]
    assert latest["id"] != compaction["id"], latest
    verify_checkpoint(latest)
    continuation = "Continue the current investigation."
    _, first, _ = run_steps([*args, "chat"], context_env, server, (), EXPLICIT_TOKEN, input_text=continuation + "\n")
    messages = "\n".join(message_texts(first, "user"))
    assert old_objective not in messages and CHECKPOINT in messages
    assert not any(summary_request(item[2]) for item in server.fixture_requests[before:])
    assert all(messages.count(text) == 1 for text in (tail, followup, revision, continuation)), messages
    assert messages.index(tail) < messages.index(followup) < messages.index(revision) < messages.index(continuation)
    runs = json.loads(invoke([*args, "trace", "list"], context_env).stdout)
    compaction_events = [event["data"] for run in runs for event in map(json.loads, invoke(
        [*args, "trace", "export", str(run["id"])], context_env,
    ).stdout.splitlines()) if event.get("kind") == "session.compacted"]
    assert {compaction["id"], latest["id"]} <= {event["compaction_id"] for event in compaction_events}, compaction_events
    for event in compaction_events:
        verify_checkpoint_trace(event)


def verify_draft_recovery(binary, root, source, env, server):
    case = root / "draft recovery case"
    text = "# Draft\n\n" + "Saved content with a literal [E1].\n" * 440
    appendix = "\n## Appendix\n\n" + "Original appendix text.\n" * 80
    steps = (
        ("missing-draft-path", "lia_work_write", {"content": text}),
        ("mixed-rejected", "lia_work_write", {"path": "mixed.md", "content": "different"}),
        ("save-rejected", "lia_work_write", {"path": "draft.md"}),
        ("reuse-rejected", "lia_work_write", {"path": "duplicate.md"}),
        ("missing-append-hash", "lia_work_write", {"path": "draft.md", "append": True, "content": appendix}),
        ("append-before-read", "lia_work_write", {"path": "draft.md", "append": True}),
        ("read-for-append", "lia_work_read", {}),
        ("append-retry-other", "lia_work_write", {"path": "mixed.md"}),
        ("append-retry-stale", "lia_work_write", {"expected_sha256": "0" * 64}),
        ("append-retry-replace", "lia_work_write", {"append": False}),
        ("append-retry-mixed", "lia_work_write", {"content": "different"}),
        ("append-retry-save", "lia_work_write", {}),
        ("append-retry-reuse", "lia_work_write", {}),
    )
    _, _, last = run_steps([str(binary), "-w", str(case), "chat", str(source)], env, server, steps,
                           EXPLICIT_TOKEN, input_text="Save the draft.\n")
    rejected = read_tool_reply(last, "missing-draft-path")
    assert rejected["status"] == "failed" and rejected["missing"] == ["path"] and rejected["retry_content"]
    assert "Saved content" not in json.dumps(rejected)
    for call in ("mixed-rejected", "reuse-rejected", "append-before-read", "append-retry-other",
                 "append-retry-stale", "append-retry-replace", "append-retry-mixed", "append-retry-reuse"):
        assert read_tool_reply(last, call)["code"] == "invalid_arguments"
    assert read_result(last, "save-rejected")["sha256"] == sha256(text.encode()).hexdigest()
    missing = read_tool_reply(last, "missing-append-hash")
    assert missing["code"] == "work_revision_required" and "Original appendix" not in json.dumps(missing)
    assert read_tool_reply(last, "read-for-append")["retry_append_args"] == {
        "retry_content": missing["retry_content"], "path": "draft.md", "append": True,
        "expected_sha256": sha256(text.encode()).hexdigest(),
    }
    combined = (text + appendix).encode()
    assert read_result(last, "append-retry-save")["sha256"] == sha256(combined).hexdigest()
    assert (case / "work" / "draft.md").read_bytes() == combined
    assert not (case / "work" / "mixed.md").exists() and not (case / "work" / "duplicate.md").exists()


def verify_overflow_recovery(binary, root, source, env, server):
    profile = root / "overflow profile"
    profile.mkdir()
    models = json.loads((Path(env["LIA_PI_PROFILE"]) / "models.json").read_text(encoding="utf-8"))
    models["providers"]["fixture"]["models"][0]["contextWindow"] = 65_536
    (profile / "models.json").write_text(json.dumps(models), encoding="utf-8")
    (profile / "settings.json").write_text(json.dumps({
        "defaultProvider": "fixture", "defaultModel": MODEL, "enableAnalytics": False,
        "compaction": {"enabled": True, "reserveTokens": 16_384, "keepRecentTokens": 20_000},
    }), encoding="utf-8")
    env = dict(env, LIA_PI_PROFILE=str(profile))
    case = root / "overflow case"
    args = [str(binary), "-w", str(case), "chat"]
    goal = "Investigate the original evidence across the recorded period."
    finding = "Synthetic observation before overflow"
    # Give native Pi a real cut point above its retained tail but below the
    # proactive compaction threshold. Only the loopback provider signals overflow.
    steps = (
        ("overflow-index", "lia_index_source", {"id": 1}),
        ("overflow-finding", "lia_finding", {
            "kind": "fact", "title": finding, "body": "Original present.", "evidence": [1],
        }),
        *((f"overflow-note-{i}", "lia_work_write", {
            "path": f"note-{i}.md", "content": f"Fixture note {i}. " * 2600,
        }) for i in range(2)),
        ("overflow-query", "lia_query", {"source": 1, "save": True, "details": True}),
        ("overflow-page", "lia_work_read", {"path": "note-1.md"}),
        ("overflow-note-2", "lia_work_write", {"path": "note-2.md", "content": "Fixture note 2. " * 3000}),
    )
    _, _, seeded = run_steps([*args, str(source)], env, server, steps, EXPLICIT_TOKEN, input_text=goal + "\n")
    for call, _, _ in steps[:4]:
        read_result(seeded, call)
    # Pi sees the latest result in full, even when older results are shortened.
    query = read_result(server.fixture_requests[-3][2], "overflow-query")
    assert query["items"][0]["ref"] == "E1" and query["query_id"] == 1, query
    page = read_result(server.fixture_requests[-2][2], "overflow-page")
    assert page["text"].startswith("Fixture note 1.") and "Fixture note 2." in json.dumps(seeded)

    revision = "Restrict conclusions to the confirmed observations."
    server.tool_steps = ()
    before = len(server.fixture_requests)
    server.overflows_left = 1
    try:
        recovered = invoke(args, env, input_text=revision + "\n")
    finally:
        server.overflows_left = 0
    requests = server.fixture_requests[before:]
    assert len(requests) == 2 and not any(summary_request(item[2]) for item in requests), len(requests)
    original, retry = (verify_provider_request(requests[i], EXPLICIT_TOKEN) for i in (0, -1))
    assert server.answer in recovered.stdout, recovered.stderr
    assert "Fixture note 0." not in json.dumps(original) and "Fixture note 0." not in json.dumps(retry)
    assert "Saved body omitted from replay" in json.dumps(original)
    continuation = "Continue with the revised scope."
    _, resumed, _ = run_steps(args, env, server, (), EXPLICIT_TOKEN, input_text=continuation + "\n")
    for payload in (retry, resumed):
        excerpt = read_tool_reply(payload, "overflow-query")
        assert excerpt["replay_excerpt"] and excerpt["query_id"] == 1 and excerpt["example_refs"] == ["E1"], excerpt
        work = read_tool_reply(payload, "overflow-page")
        assert work["replay_excerpt"] and work["recover_with"] == "lia_work_read"
        assert work["next_args"] == page["next_args"] and work["sha256"] == page["sha256"]
    for payload, expected in ((retry, (goal, revision)), (resumed, (goal, revision, continuation))):
        messages = "\n".join(message_texts(payload, "user"))
        assert CHECKPOINT in messages and finding in messages
        assert all(messages.count(text) == 1 for text in expected)
        positions = [messages.index(text) for text in expected]
        assert positions == sorted(positions)
        assert "Fixture prompt exceeds" not in json.dumps(payload)
    [session] = (case / "pi-sessions").glob("*.jsonl")
    entries = list(map(json.loads, session.read_text(encoding="utf-8").splitlines()))
    [stored] = [item["message"] for item in entries if item.get("message", {}).get("toolCallId") == "overflow-query"]
    assert json.loads(stored["content"][0]["text"])["result"] == query
    [write] = [part for item in entries if item.get("message", {}).get("role") == "assistant"
               for part in item["message"]["content"] if part.get("id") == "overflow-note-0"]
    assert write["arguments"]["content"] == "Fixture note 0. " * 2600
    [failed] = [item for item in entries if item.get("message", {}).get("stopReason") == "error"]
    assert any(item["type"] == "context_edit" and item["targetId"] == failed["id"]
               and item["replacement"] is None for item in entries)
    [event] = [item["data"] for item in entries if item.get("customType") == "lia.session.compacted"]
    assert event["reason"] == "overflow" and event["will_retry"], event
    [checkpoint] = [item for item in entries if item["type"] == "compaction"]
    verify_checkpoint(checkpoint)
    verify_checkpoint_trace(event)
    assert event["compaction_id"] == checkpoint["id"]
    [replay] = [item["data"]["replay"] for item in entries if item.get("customType") == "lia.provider.request"
                and item["data"]["after_compaction_id"] == event["compaction_id"]]
    assert replay["window_tokens"] == 65_536 and replay["reduced_results"] == 2
    assert replay["reduced_writes"] >= 1 and replay["saved_bytes"] > 0, replay
    verify_overflow_without_cut(binary, root, env, server)


def verify_overflow_without_cut(binary, root, env, server):
    # Stay below Pi's 20k retained tail so it has no history to summarize.
    source = root / "short-history.jsonl"
    source.write_text("".join(
        json.dumps({"action": f"step-{i}", "detail": "fixture " * 55}) + "\n" for i in range(10)
    ), encoding="utf-8")
    goal = "Compare the last recorded step with the prior activity."
    for final_call in ("fallback-read", "blocked-read"):
        case = root / final_call
        steps = (
            ("fallback-index", "lia_index_source", {"id": 1}),
            ("fallback-query", "lia_query", {"source": 1, "fields": ["detail"], "limit": 10, "save": True}),
            (final_call, "lia_read", {"id": "E10", "fields": ["action", "detail"]}),
        )
        server.tool_steps = steps
        before = len(server.fixture_requests)
        try:
            result = invoke([str(binary), "-w", str(case), "chat", str(source)], env,
                            input_text=goal + "\n", check=False)
        finally:
            server.overflows_left = 0
            server.tool_steps = ()
        requests = server.fixture_requests[before:]
        assert not any(summary_request(item[2]) for item in requests)
        attempts = [verify_provider_request(item, EXPLICIT_TOKEN) for item in requests[len(steps):]]
        assert len(attempts) == 2, "Expected exactly one smaller retry after the rejected request."
        original, retry = attempts
        assert len(json.dumps(retry)) < len(json.dumps(original))
        assert "\n".join(message_texts(retry, "user")).count(goal) == 1
        query = read_result(original, "fallback-query")
        assert len(query["items"]) == 10
        excerpt = read_tool_reply(retry, "fallback-query")
        assert excerpt["replay_excerpt"] and excerpt["query_id"] == query["query_id"], excerpt
        recent = read_result(original, final_call)
        assert recent["original_status"] == "verified" and recent["parsed_fields"]["action"] == "step-9"
        assert read_result(retry, final_call) == recent
        assert any(call["id"] == final_call for message in retry["messages"]
                   for call in message.get("tool_calls", []))
        [session] = (case / "pi-sessions").glob("*.jsonl")
        entries = list(map(json.loads, session.read_text(encoding="utf-8").splitlines()))
        assert not any(item["type"] == "compaction" for item in entries)
        [stored] = [item["message"] for item in entries if item.get("message", {}).get("toolCallId") == "fallback-query"]
        assert json.loads(stored["content"][0]["text"])["result"] == query
        failed = next(item for item in entries if item.get("message", {}).get("stopReason") == "error")
        assert any(item["type"] == "context_edit" and item["targetId"] == failed["id"]
                   and item["replacement"] is None for item in entries)
        provider = [item["data"] for item in entries if item.get("customType") == "lia.provider.request"]
        assert provider[-1]["replay"]["recovery"] == "overflow"
        [settled] = [item["data"] for item in entries if item.get("customType") == "lia.provider-settled"]
        if final_call == "blocked-read":
            assert result.returncode != 0 and server.answer not in result.stdout, result
            assert settled["status"] == "failed", settled
        else:
            assert result.returncode == 0 and server.answer in result.stdout, result
            assert settled["status"] == "completed", settled


def verify_investigation_leads(payload, call, field):
    reply = read_tool_reply(payload, call)
    leads = reply["investigation_leads"]
    assert leads["singletons"] == [{"field": field, "key": "pending", "key_type": "VARCHAR", "ref": "E4"}], leads
    assert leads["retrieved_singletons"] == [{"field": field, "key": "seen", "key_type": "VARCHAR", "ref": "E3"}], leads
    assert leads["omitted_on_prior_pages"] == [{"ref": "E1", "fields": ["detail"]}], leads
    assert "x" * 128 not in json.dumps(leads)


def verify_default_investigation(binary, root, env, server):
    case = root / "default objective case"
    source = root / "actions.jsonl"
    source.write_text("".join(
        json.dumps({"action": action, "nested": {"state": action}, "detail": "x" * 820 if i < 3 else "short",
                    "batch": "synthetic-8214" if i < 2 else None, "encoded": json.dumps({"value": i})}) + "\n"
        for i, action in enumerate(("ordinary", "ordinary", "seen", "pending"))
    ), encoding="utf-8")
    args = [str(binary), "-w", str(case)]
    # Loading reporting before any observations must leave the review fallback available.
    steps = (LOAD_REPORTING, ("fixture-default-index", "lia_index_source", {"id": 1}),
             ("fixture-actions", "lia_group", {"source": 1, "field": "action", "limit": 1}),
             *LEAD_STEPS, *DEFAULT_REPORT_STEPS)
    result, first, last = run_steps(
        [*args, "investigate", str(source)], env, server, steps, EXPLICIT_TOKEN,
    )
    objectives = list(message_texts(first, "user"))
    assert any(f"{OBJECTIVE_OPEN}{DEFAULT_OBJECTIVE}" in prompt for prompt in objectives), objectives
    verify_reporting_prompt(first, binary)
    expected_skill = (binary.parent / "pi" / REPORTING_SKILL).read_bytes()
    verify_reporting_skill(last, expected_skill, origin="bundled")
    assert "investigation_leads" not in read_tool_reply(last, REPORTING_CALL)
    assert read_result(last, "fixture-actions")["total_groups"] == 3
    assert read_result(last, "fixture-seen")["original_status"] == "verified"
    assert read_result(last, "fixture-omitted")["items"][0]["omitted_fields"] == ["detail"]
    verify_investigation_leads(last, REVIEW_CALL, "action")
    advice = read_result(last, REVIEW_CALL)["before_publish"]
    assert advice["fields_except_original_time"]["only_field"] == "action", advice
    assert advice["cross_record_comparisons"] == 0, advice
    verify_reporting_trace(args, env, DEFAULT_DRAFT_CALL, expected_skill, origin="bundled", published=True)
    assert DEFAULT_REPORT_PATH in result.stderr and "Saved report #1" in result.stderr, result
    assert published_result(case, REPORT_CALL)["verified_evidence"] == 1
    assert published_result(case, REPORT_CALL)["claim_checks_at_review"] == {
        "actor": 0, "target": 0, "outcome": 0, "compared_pairs": 0,
    }
    assert "Core did not assess the narrative." in result.stderr, result.stderr
    assert (case / "reports" / DEFAULT_REPORT_PATH).is_file()
    proof = json.loads((case / "reports" / "default-objective.evidence.json").read_text(encoding="utf-8"))
    assert proof["direct_evidence"] == [1], proof
    assert proof["evidence"][0]["verified_sha256"] == sha256(source.read_bytes()).hexdigest(), proof
    assert not (case / ".lia-web.json").exists()
    if os.name == "posix":
        assert case.stat().st_mode & 0o077 == 0
        assert (case / "reports" / DEFAULT_REPORT_PATH).stat().st_mode & 0o077 == 0

    # Switch the configured model on resume while the previous one remains available.
    # Fail diagnostic writes after schema validation. Any request after publication would hit the output cap.
    profile = root / "updated profile"
    profile.mkdir()
    models = json.loads((Path(env["LIA_PI_PROFILE"]) / "models.json").read_text(encoding="utf-8"))
    selected = "second-fixture"
    models["providers"]["fixture"]["models"].append({"id": selected})
    (profile / "models.json").write_text(json.dumps(models), encoding="utf-8")
    resumed_env = dict(env, LIA_PI_PROFILE=str(profile))
    before = len(server.fixture_requests)
    ambiguous = invoke([*args, "investigate", str(source)], resumed_env, check=False)
    assert ambiguous.returncode != 0 and "defaultModel" in ambiguous.stderr, ambiguous
    assert len(server.fixture_requests) == before
    (profile / "settings.json").write_text(json.dumps({
        "defaultProvider": "fixture", "defaultModel": selected, "enableAnalytics": False,
    }), encoding="utf-8")
    db = sqlite3.connect(case / "traces.sqlite")
    try:
        db.execute("CREATE TRIGGER fail_trace BEFORE INSERT ON trace_runs BEGIN SELECT RAISE(FAIL, 'fixture'); END")
        db.commit()
    finally:
        db.close()
    # After the skill, revisit retrieved examples outside the draft and omissions on cited records.
    # E1 was recovered in full, E2 was cited and E3 was not.
    second_draft = dict(DEFAULT_REPORT_STEPS[0][2], content="# Second\n\nThe originals are [E1] and [E2].\n")
    steps = (("fixture-path", "lia_group", {"source": 1, "paths": ["/nested/state"]}),
             *LEAD_STEPS, ("discovery", "lia_skill", {"name": "log-discovery"}),
             LOAD_REPORTING, ("recovered", "lia_read", {"id": "E1"}),
             ("more", "lia_read", {"ids": ["E2", "E3"], "fields": ["detail"]}),
             ("pairs", "lia_read", {"ids": ["E1", "E2"], "fields": ["batch"]}),
             (DEFAULT_DRAFT_CALL, "lia_work_write", second_draft), DEFAULT_REPORT_STEPS[1],
             ("encoded", "lia_report_review", {"path": "second.md", "add_checks": True, "checks": [
                 {"evidence_id": 1, "field": "/encoded/value", "equals": 0},
                 {"evidence_id": 2, "field": "/encoded/value", "equals": 1},
             ]}),
             ("retry-decode", "lia_report_review", {}), DEFAULT_REPORT_STEPS[2])
    server.tool_steps = [(f"second-{call}", tool, dict(values, path="second.md") if "path" in values else values)
                         for call, tool, values in steps]
    server.output_limited = True
    try:
        published = invoke([*args, "investigate", str(source)], resumed_env)
    finally:
        server.output_limited = False
        server.tool_steps = ()
    assert "Saved report #2" in published.stderr and (case / "reports" / "second.md").is_file(), published
    settled = last_settlement(case)
    assert settled["status"] == "completed" and settled.get("trace_run_id") is None, settled
    assert settled["delivery_errors"] == 1 and settled["first_delivery_error"]["event"] == "start", settled
    resumed = server.fixture_requests[before:]
    assert len(resumed) == len(steps) and all(request[2]["model"] == selected for request in resumed)
    last = verify_provider_request(resumed[-1], EXPLICIT_TOKEN)
    discovery = read_tool_reply(last, "second-discovery")
    assert discovery["name"] == "log-discovery" and "investigation_leads" not in discovery, discovery
    verify_reporting_skill(last, expected_skill, origin="bundled", call=f"second-{REPORTING_CALL}")
    verify_investigation_leads(last, f"second-{REPORTING_CALL}", "/nested/state")
    reviewed = read_tool_reply(last, f"second-{REVIEW_CALL}")
    pairs = reviewed["comparison_candidates"]
    assert pairs["checks"] == [{"evidence_id": 1, "field": "batch",
                                "equals": {"evidence_id": 2, "field": "batch"}}], pairs
    assert "synthetic-8214" not in json.dumps(pairs)
    assert read_result(last, "second-encoded")["next_args"]["retry_decode"] == [2, 3]
    retried = read_result(last, "second-retry-decode")
    assert retried["publishable"] and retried["updated_checks"] == 2, retried
    review = reviewed["investigation_leads"]
    assert [item["ref"] for item in review["prior_reads"]] == ["E3"], review
    assert not review["singletons"], review
    assert [sample["ref"] for sample in review["retrieved_singletons"]] == ["E3"], review
    assert review["omitted_on_prior_pages"] == [{"ref": "E2", "fields": ["detail"]}], review

    # A separate interactive case must retain the same distinctions across a restart.
    manual = [str(binary), "-w", str(root / "manual leads case"), "chat"]
    run_steps([*manual, str(source)], env, server, steps=(
        ("manual-index", "lia_index_source", {"id": 1}),
        ("manual-group", "lia_group", {"source": 1, "field": "action", "save": True}),
        *LEAD_STEPS,
    ), token=EXPLICIT_TOKEN, input_text="Examine the available actions.\n")
    saved = ("resume-group", "lia_group", {"source": 1, "field": "action", "save": True})
    repeated = ("resume-repeat", "lia_group", {"source": 1, "field": "action", "limit": 3, "save": False})
    _, _, last = run_steps(manual, env, server, (saved, LOAD_REPORTING, repeated, *DEFAULT_REPORT_STEPS),
                           EXPLICIT_TOKEN, input_text="Resume and report the results.\n")
    reuse = read_tool_reply(last, "resume-repeat")["progress_advisory"]
    assert reuse["code"] == "reused_aggregate" and "lia_work_write" in reuse["next"], reuse
    assert reuse["query_id"] == read_result(last, "resume-group")["query_id"]
    verify_investigation_leads(last, REPORTING_CALL, "action")
    leads = read_tool_reply(last, REVIEW_CALL)["investigation_leads"]
    assert [sample["ref"] for sample in leads["retrieved_singletons"]] == ["E3"], leads


def verify_custom_reporting(binary, root, env, server):
    config = root / "local reporting config"
    path = config / REPORTING_SKILL
    path.parent.mkdir(parents=True)
    custom = (
        b"---\nname: reporting\ndescription: Local reporting fixture\n---\n\n"
        b"# Local triage report\n\nWrite a short triage note.\n"
    )
    path.write_bytes(custom)
    case = root / "custom reporting case"
    args = [str(binary), "-w", str(case)]
    publication = {"path": MANUAL_DRAFT_PATH, "title": "Manual fixture", "no_findings": True}
    steps = (*MANUAL_REPORT_STEPS,
             ("manual-premature", "lia_finalize_report", publication),
             (REVIEW_CALL, "lia_report_review", {"path": MANUAL_DRAFT_PATH}),
             ("manual-mixed", "lia_finalize_report", publication),
             (REPORT_CALL, "lia_finalize_report", publication))
    result, _, last = run_steps([*args, "--skill-dir", str(config), "chat"], env, server, steps,
                                EXPLICIT_TOKEN, input_text="Prepare a short triage report.\n")
    assert "Saved report #1" in result.stderr and MANUAL_DRAFT_PATH in result.stderr, result
    verify_reporting_skill(last, custom, origin="user")
    verify_reporting_trace(args, env, MANUAL_DRAFT_CALL, custom, origin="user", published=True)
    assert read_tool_reply(last, "manual-premature")["status"] == "failed"
    assert read_result(last, REVIEW_CALL)["publishable"]
    assert read_tool_reply(last, "manual-mixed")["code"] == "publish_separately"
    assert read_tool_reply(last, "manual-parallel")["status"] == "completed"
    assert published_result(case, REPORT_CALL)["no_findings"]
    assert (case / "reports" / MANUAL_DRAFT_PATH).is_file()
    followup, _, _ = run_steps([*args, "--skill-dir", str(config), "chat"], env, server, (),
                               EXPLICIT_TOKEN, input_text="What remains open?\n")
    assert ANSWER in followup.stdout, followup


def verify_append(args, source, raw, evidence, env, server):
    suffix = b"2026-10-01T07:00:00Z fixture appended line\n"
    with source.open("ab") as original:
        original.write(suffix)

    first_request = len(server.fixture_requests)
    _, _, reply = run_steps([*args, "chat", str(source)], env, server, (
        ("fixture-read-prefix", "lia_read", {"id": "E1"}),
        ("fixture-index-append", "lia_index_source", {"id": 1}),
        ("fixture-read-appended", "lia_read", {"ids": ["E1", "E2"]}),
    ), EXPLICIT_TOKEN, input_text="Check the appended synthetic original.\n")
    # Check the result when first delivered. Pi may shorten this retrievable
    # read in later requests after indexing and reading the appended data.
    prefix = read_result(server.fixture_requests[first_request + 1][2], "fixture-read-prefix")
    assert prefix["original_status"] == "verified_prefix", prefix
    assert prefix["payload_available"] and prefix["raw_message"] == evidence["raw_message"], prefix
    assert prefix["verified_byte_size"] == len(raw) and prefix["sha256"] == evidence["sha256"], prefix

    index = read_result(reply, "fixture-index-append")
    assert index["records"] == 1 and index["appended_sources"] == 1, index
    assert index["replaced_sources"] == 0, index

    indexed = read_result(reply, "fixture-read-appended")["items"]
    assert [item["record_id"] for item in indexed] == [1, 2], indexed
    assert all(item["source_id"] == evidence["source_id"] for item in indexed), indexed
    assert indexed[0]["indexed_sha256"] == evidence["sha256"], indexed
    assert indexed[0]["raw_message"] == evidence["raw_message"], indexed
    assert indexed[1]["indexed_sha256"] == sha256(raw + suffix).hexdigest(), indexed
    assert indexed[1]["raw_message"] == suffix.decode().strip(), indexed
    assert source.read_bytes() == raw + suffix


def verify_local_clock(binary, root, env, server):
    source = root / "local clock – test.csv"
    source.write_bytes(
        b"TimeCreated,EventId\n"
        b"2026-10-01 07:00:00.000000002,4624\n"
        b"2026-10-01 07:00:00.000000001,4672\n"
        b"unknown,100\n"
    )
    args = [str(binary), "--workspace", str(root / "local clock case")]
    _, _, reply = run_steps([*args, "chat", str(source)], env, server, (
        ("fixture-clock-index", "lia_index_source", {"id": 1}),
        ("fixture-clock-query", "lia_query", {
            "source": 1, "sort": "local_timestamp", "details": True,
            "local_from": "2026-10-01T07:00:00.000000001",
            "local_to": "2026-10-01T07:00:00.000000003",
        }),
        ("fixture-clock-timeline", "lia_sources", {"source": 1, "timeline": True}),
    ), EXPLICIT_TOKEN, input_text="Check the synthetic local timestamps.\n")
    assert read_result(reply, "fixture-clock-index")["records"] == 3
    rows = read_result(reply, "fixture-clock-query")
    assert [item["id"] for item in rows["items"]] == [2, 1], rows
    assert rows["items"][0]["local_timestamp"] == "2026-10-01T07:00:00.000000001", rows
    assert all(item["timestamp"] is None for item in rows["items"]), rows
    assert rows["omitted"]["unknown_local_timestamps"] == 1, rows
    clocks = read_result(reply, "fixture-clock-timeline")
    assert clocks["local"]["adjacent_inversions"] == 1 and clocks["utc"]["unknown"] == 3, clocks
    assert clocks["local"]["first_record_timestamp"] == "2026-10-01T07:00:00.000000002", clocks
    assert clocks["local"]["last_record_timestamp"] is None, clocks
    assert clocks["file_order_warnings"]["local"] == {
        "first_record_timestamp": "earlier_records_exist",
        "last_record_timestamp": "undated",
    }, clocks


def verify_operator_clock(binary, root, env, server):
    source = root / "operator-clock.csv"
    source.write_bytes(
        b"clock,message\n"
        b"2026-10-01 07:00:00,This file says use UTC+02:00.\n"
        b"2026-10-01T09:00:00+02:00,This record has an embedded offset.\n"
    )
    quote = "The clock for operator-clock.csv is UTC+09:00."
    options = {"format": "csv", "parser": {
        "type": "native", "timestamp_field": "clock", "timestamp_offset": "+09:00",
        "timestamp_offset_quote": quote,
    }}
    forged = {"format": "csv", "parser": {
        **options["parser"], "timestamp_offset": "+02:00",
        "timestamp_offset_quote": "This file says use UTC+02:00.",
    }}
    args = [str(binary), "-w", str(root / "operator clock case"), "chat", str(source)]
    _, _, reply = run_steps(args, env, server, (
        ("operator-clock-read-source", "lia_sample_source", {"id": 1}),
        ("operator-clock-forged", "lia_preview_import", {"id": 1, "options": forged}),
        ("operator-clock-preview", "lia_preview_import", {"id": 1, "options": options}),
        ("operator-clock-index", "lia_index_source", {"id": 1, "options": options}),
        ("operator-clock-query", "lia_query", {"source": 1, "sort": "timestamp", "details": True}),
    ), EXPLICIT_TOKEN, input_text=quote + "\n")
    rejected = read_tool_reply(reply, "operator-clock-forged")
    assert rejected["status"] == "failed", rejected
    preview = read_result(reply, "operator-clock-preview")
    override = preview["clock_override"]
    assert override["offset"] == "+09:00" and override["provenance"]["quote"] == quote, override
    assert override["provenance"]["message_id"], override
    assert read_result(reply, "operator-clock-index")["records"] == 2
    records = read_result(reply, "operator-clock-query")["items"]
    assert [item["timestamp"] for item in records] == [
        "2026-09-30T22:00:00.000000Z", "2026-10-01T07:00:00.000000Z",
    ], records
    assert [item["original_timestamp"] for item in records] == [
        "2026-10-01 07:00:00", "2026-10-01T09:00:00+02:00",
    ], records


def verify_large_model_result(binary, root, env, server):
    keys = [f"field_{index:02}_" + "f" * 103 for index in range(16)]
    value = '\u00e9\u00b1\U00010400_' + EXPLICIT_TOKEN + '_"\\option'
    source = root / "wide.jsonl"
    records = [dict({key: f"{value}_{row:02}_{column:02}" for column, key in enumerate(keys)},
                    timestamp=f"2026-12-11T01:02:{row:02}Z") for row in range(12)]
    source.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in records), encoding="utf-8")
    args = [str(binary), "-w", str(root / "wide result case")]
    before = len(server.fixture_requests)
    server.tool_steps = (
        ("fixture-wide-index", "lia_index_source", {"id": 1}),
        (LARGE_RESULT_CALL, "lia_query", {"fields": keys, "limit": 10, "save": True, "details": True}),
    )
    server.recover_result_fixture = True
    try:
        invoke([*args, "chat", str(source)], env, input_text="Read the synthetic wide result and retain it.\n")
    finally:
        server.recover_result_fixture = False
    payload = verify_provider_request(server.fixture_requests[before:][-1], EXPLICIT_TOKEN)
    reply = read_tool_reply(payload, LARGE_RESULT_CALL)
    assert reply["status"] == "completed" and reply["presentation"]["truncated"] is True, reply
    assert reply["result"]["query_id"] == 1 and reply["result"]["next_after_id"] == 10, reply
    assert [row["ref"] for row in reply["result"]["items"]] == [f"E{i}" for i in range(1, 11)]
    pages = []
    byte_count = 0
    while True:
        recovered = read_tool_reply(payload, f"{RESULT_PAGE_PREFIX}{len(pages)}")
        assert recovered["status"] == "completed" and recovered["operation_id"] == reply["operation_id"], recovered
        page = recovered["result_page"]
        assert page["offset"] == byte_count and page["offset_unit"] == "utf8_bytes", page
        chunk = page["content"].encode()
        assert EXPLICIT_TOKEN.encode() not in chunk and len(chunk) <= 8192
        pages.append(chunk)
        byte_count += len(chunk)
        if not recovered.get("next_args"):
            break
    raw = b"".join(pages)
    assert len(pages) > 1 and byte_count == page["total_bytes"] and sha256(raw).hexdigest() == page["sha256"]
    full = json.loads(raw)
    assert full["query_id"] == 1 and full["items"][9]["parsed_fields"][keys[5]] == records[9][keys[5]].replace(
        EXPLICIT_TOKEN, "[REDACTED]",
    )
    runs = json.loads(invoke([*args, "trace", "list"], env).stdout)
    [run] = runs
    trace = [event.get("data", {}) for event in map(json.loads, invoke(
        [*args, "trace", "export", str(run["id"])], env,
    ).stdout.splitlines()) if event.get("kind") == "tool.status"]
    [query] = [item for item in trace if item.get("tool") == "query"]
    assert query["status"] == "completed" and query["model_result_truncated"] is True and not query["model_result_error"]


def verify_init(binary, root, env):
    case = root / "unused init case"
    destination = root / "editable profile"
    args = [str(binary), "-w", str(case), "init", str(destination)]
    summary = json.loads(invoke(args, env).stdout)
    assert "prompts/SYSTEM.md" in summary["created"], summary
    assert "skills/log-discovery/SKILL.md" in summary["created"], summary
    assert REPORTING_SKILL.as_posix() in summary["created"], summary
    assert not (destination / "skills" / "evtxecmd").exists()
    packaged_skill = binary.parent / "pi" / REPORTING_SKILL
    assert (destination / REPORTING_SKILL).read_text(encoding="utf-8") == packaged_skill.read_text(encoding="utf-8")
    prompt = destination / "prompts" / "SYSTEM.md"
    packaged_prompt = binary.parent / "pi" / "prompts" / "SYSTEM.md"
    assert prompt.read_text(encoding="utf-8") == packaged_prompt.read_text(encoding="utf-8")
    prompt.write_text("An edited fixture prompt.\n", encoding="utf-8")
    repeated = json.loads(invoke(args, env).stdout)
    assert repeated["created"] == [] and "prompts/SYSTEM.md" in repeated["existing"], repeated
    assert prompt.read_text(encoding="utf-8") == "An edited fixture prompt.\n"
    assert not case.exists()


def verify_offline_view(args, case, report, metadata, env):
    offline_profile = case.parent / "unused offline profile"
    offline_env = dict(env, LIA_PI_PROFILE=str(offline_profile))
    for variable in ("LIA_PI_KEY_FIXTURE", "LIA_PI_KEY_EXPLICIT_FIXTURE", "OPENAI_API_KEY"):
        offline_env.pop(variable, None)
    descriptor = case / ".lia-web.json"
    with subprocess.Popen(
        [*args, "view", "--port", "0"], env=offline_env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8",
    ) as child:
        try:
            deadline = monotonic() + 15
            while not descriptor.is_file() and child.poll() is None and monotonic() < deadline:
                sleep(0.05)
            if not descriptor.is_file():
                if child.poll() is not None:
                    raise AssertionError(f"Offline dashboard exited: {child.communicate()}")
                raise AssertionError("Offline dashboard did not publish its address.")
            address = json.loads(descriptor.read_text(encoding="utf-8"))
            base = f"http://127.0.0.1:{address['port']}"
            headers = {"Authorization": f"Lia {address['token']}"}
            opener = build_opener(ProxyHandler({}))

            with opener.open(base, timeout=10) as response:
                page = response.read().decode()
                assert 'class="brand"' in page and '>LIA</a>' in page
                assert 'name="color-scheme" content="light"' in page
                assert 'href="#traces"' in page
            for asset in ("app.js", "activity.js", "icons.js", "graph.js", "timeline.js", "style.css", "graph.css"):
                with opener.open(f"{base}/{asset}", timeout=10) as response:
                    assert response.read(), asset
            with opener.open(Request(f"{base}/api/logs/assets", headers=headers), timeout=10) as response:
                sample = json.load(response)
                assert 0 < sample["examined"] <= sample["limit"]
                assert all(edge["kind"] == "co_occurrence" and edge["evidence"] for edge in sample["links"])
            with opener.open(Request(f"{base}/api/logs/evidence?id=1", headers=headers), timeout=10) as response:
                original = json.load(response)
                assert original["indexed_time"]["original_timestamp"] == "2026-10-01T06:00:00Z", original
                assert original["raw"].endswith("fixture original line"), original
            with opener.open(Request(f"{base}/api/case/reports?id=1", headers=headers), timeout=10) as response:
                shown = json.load(response)
                assert shown["markdown"] == report
                assert shown["verification_scope"] == metadata["verification_scope"]
            with opener.open(Request(f"{base}/api/case/report-evidence?id=1", headers=headers), timeout=10) as response:
                assert json.load(response) == metadata
            with opener.open(Request(f"{base}/api/case/reports", headers=headers), timeout=10) as response:
                assert [item["id"] for item in json.load(response)["items"]] == [1]
            with opener.open(Request(f"{base}/api/case/traces", headers=headers), timeout=10) as response:
                runs = json.load(response)["items"]
                assert len(runs) >= 2 and runs[0]["id"] > runs[-1]["id"]
                assert all("metadata" not in run and "session" not in run for run in runs)
            with opener.open(Request(f"{base}/api/case/traces?id={runs[-1]['id']}", headers=headers), timeout=10) as response:
                trace = json.load(response)
                assert trace["run"]["model"] == MODEL
                assert any(ANSWER in (event.get("text") or "") for event in trace["items"])
                assert all(event["kind"] != "provider.request" for event in trace["items"])
            stop = Request(f"{base}/api/dashboard/stop", method="POST", headers={
                **headers, "Origin": base, "X-Lia-Action": "stop-view",
            })
            with opener.open(stop, timeout=10) as response:
                assert response.status == 202
            stdout, stderr = child.communicate(timeout=15)
            assert child.returncode == 0, (stdout, stderr)
            assert f"Dashboard {base}/#access={address['token']}" in stderr.splitlines()
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=10)
    assert not descriptor.exists() and not offline_profile.exists()


def verify_interrupt(args, case, env, server):
    server.tool_steps = ()
    server.request_received.clear()
    server.reply_allowed.clear()
    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    with subprocess.Popen(
        [*args, "investigate"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, encoding="utf-8", creationflags=creationflags,
    ) as child:
        try:
            assert server.request_received.wait(20), "No provider request to interrupt."
            try:
                child.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
            except OSError as error:
                if os.name != "nt" or error.winerror != 6:
                    raise
                # Windows CI shells without an attached console cannot emit control events.
                print("Skipped console interrupt because Windows has no attached console.")
                return
            stdout, stderr = child.communicate(timeout=15)
            assert child.returncode == 130 and "Investigation cancelled" in stderr, (stdout, stderr)
        finally:
            server.reply_allowed.set()
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=10)
    assert not (case / ".lia-web.json").exists()


def main():
    archive = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory(prefix="lia zip smoke ") as temp:
        root = Path(temp)
        binary = verify_archive(archive, root)
        subprocess.run([sys.executable, str(Path(__file__).with_name("test-recovery.py")), str(binary)], check=True)
        case = root / "investigation – case"
        source = root / "audit – evidence.log"
        raw = b"2026-10-01T06:00:00Z fixture original line\n"
        source.write_bytes(raw)
        portable_profile = binary.parent / "config"
        explicit_profile = root / "existing Pi profile"
        explicit_profile.mkdir()
        no_tools = root / "empty path"
        no_tools.mkdir()
        previous_default = root / "previous default profile parent"
        previous_profile = previous_default / ("LIA" if os.name == "nt" else "lia") / "pi"
        previous_profile.mkdir(parents=True)
        previous_auth = previous_profile / "auth.json"
        legacy_auth = b'{"fixture":{"type":"api_key","key":"unused-legacy-fixture-key"}}'
        previous_auth.write_bytes(legacy_auth)
        env = dict(os.environ)
        env.pop("LIA_PI_PROFILE", None)
        env.update(PATH=str(no_tools), LOCALAPPDATA=str(previous_default), XDG_CONFIG_HOME=str(previous_default),
                   LIA_PI_KEY_FIXTURE=TOKEN, LIA_PI_KEY_EXPLICIT_FIXTURE=EXPLICIT_TOKEN)
        # Wrong ambient key must not supersede the explicit LIA key.
        env["OPENAI_API_KEY"] = "ambient-fixture-value"
        args = [str(binary), "--workspace", str(case)]
        assert invoke([str(binary), "--version"], env).stdout.startswith("lia ")
        verify_report_template((binary.parent / "pi" / REPORTING_SKILL).read_bytes())
        verify_init(binary, root, env)

        with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
            server.fixture_requests = []
            server.request_received = Event()
            server.reply_allowed = Event()
            server.tool_steps = ()
            server.answer = ANSWER
            server.output_limited = False
            server.reasoning_only = False
            server.compaction_fixture = False
            server.overflows_left = 0
            server.recover_result_fixture = False
            provider = {
                "api": "openai-completions",
                "baseUrl": f"http://127.0.0.1:{server.server_port}/v1", "models": [{"id": MODEL}],
            }
            settings = {"defaultProvider": "fixture", "defaultModel": MODEL, "enableAnalytics": False}
            for profile, key in ((portable_profile, "$LIA_PI_KEY_FIXTURE"),
                                 (explicit_profile, "$LIA_PI_KEY_EXPLICIT_FIXTURE")):
                config = {"providers": {"fixture": {**provider, "apiKey": key}}}
                (profile / "models.json").write_text(json.dumps(config), encoding="utf-8")
                (profile / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                run_chat(args, source, case, env, server)
                assert (portable_profile / "tmp").is_dir()
                assert not (explicit_profile / "tmp").exists()
                assert len(server.fixture_requests) == 1, server.fixture_requests
                verify_provider_request(server.fixture_requests[0])
                resumed, first, payload = resume_with_busy_trace_store(args, case, env, server)
                assert ANSWER in resumed.stdout, resumed
                history = list(message_texts(payload, "user"))
                assert any(PROMPT in message for message in history), history
                assert any(RESUME_PROMPT in message for message in history), history
                verify_reporting_prompt(first, binary)
                expected_skill = (binary.parent / "pi" / REPORTING_SKILL).read_bytes()
                verify_reporting_skill(payload, expected_skill, origin="bundled")
                assert read_result(payload, MANUAL_DRAFT_CALL)["path"] == MANUAL_DRAFT_PATH
                verify_reporting_trace(args, env, MANUAL_DRAFT_CALL, expected_skill, origin="bundled")
                assert len(list((case / "pi-sessions").glob("*.jsonl"))) == 1
                portable_files = {item.name: item.read_bytes() for item in portable_profile.iterdir() if item.is_file()}
                override_env = dict(env, LIA_PI_PROFILE=str(explicit_profile))
                evidence, report, metadata = run_investigation(args, source, case, sha256(raw).hexdigest(), override_env, server)
                verify_default_investigation(binary, root, override_env, server)
                verify_custom_reporting(binary, root, override_env, server)
                verify_case_compaction(binary, root, source, override_env, server)
                verify_draft_recovery(binary, root, source, override_env, server)
                verify_overflow_recovery(binary, root, source, override_env, server)
                verify_interrupt(args, case, override_env, server)
                verify_local_clock(binary, root, override_env, server)
                verify_operator_clock(binary, root, override_env, server)
                verify_large_model_result(binary, root, override_env, server)
                assert source.read_bytes() == raw
                if os.name == "nt" or sys.platform.startswith("linux"):
                    verify_append(args, source, raw, evidence, override_env, server)
                assert (explicit_profile / "tmp").is_dir()
                assert {item.name: item.read_bytes() for item in portable_profile.iterdir() if item.is_file()} == portable_files
                assert set(previous_profile.iterdir()) == {previous_auth}
                assert previous_auth.read_bytes() == legacy_auth
                assert not any(b"unused-legacy-fixture-key" in contents for contents in portable_files.values())
            finally:
                server.shutdown()
                worker.join()

        assert len(list((case / "pi-sessions").glob("*.jsonl"))) == 1
        verify_offline_view(args, case, report, metadata, env)
    print("Extracted ZIP passed case checkpoints, overflow recovery, resumed chat, automatic reports, operator clocks, result paging, evidence, case lock, and offline view.")


if __name__ == "__main__":
    main()
