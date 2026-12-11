"""Verify an extracted LIA ZIP with synthetic logs and an OpenAI-compatible loopback provider."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from urllib.request import ProxyHandler, Request, build_opener
from zipfile import ZipFile


ANSWER = "This response came from the local Pi fixture."
TOKEN = "lia-fixture-key"
EXPLICIT_TOKEN = "lia-explicit-fixture-key"
MODEL = "zip-fixture"
PROMPT = "Describe the investigation using the test provider."
INVESTIGATION_PROMPT = "Write a report about the indexed synthetic evidence."
INVESTIGATION_ANSWER = "The packaged investigation saved its evidence report."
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
INVALID_DRAFT_TEXT = "Malformed fixture argument. " * 320
REPORT_STEPS = (
    (EXPIRED_CALL, "lia_read", {"id": 1, "offset": 8, "snapshot": "expired"}),
    (PATTERN_CALL, "lia_count", {"source": 1, "patterns": ["ORIGINAL", "absent fixture"]}),
    (COUNT_CALL, "lia_count", {"text": COUNT_TEXT}),
    (GROUP_CALL, "lia_group", {"source": 1}),
    (SAVED_GROUP_CALL, "lia_case_state", {"query_id": 3}),
    (FINDING_CALL, "lia_finding", {"kind": "fact", "title": "Fixture count",
                                  "body": "The scoped text search returned zero rows.", "query_ids": [2]}),
    (INVALID_DRAFT_CALL, "lia_work_write", {"content": INVALID_DRAFT_TEXT, "evidence": [1]}),
    (INVALID_QUERY_CALL, "lia_query", {
        "sort": "Opaque fixture sort value. " * 320,
        "limit": {"value": "Opaque fixture limit value"},
        "timeline": "Opaque fixture timeline value",
    }),
    (DRAFT_CALL, "lia_work_write", {
        "path": REPORT_PATH, "content": INITIAL_DRAFT,
    }),
    (LINE_READ_CALL, "lia_work_read", {"path": REPORT_PATH, "start_line": 1, "line_count": 2}),
    *((call, "lia_work_write", {
        "path": REPORT_PATH, "replace": {"old": f"Absent literal {n}", "new": "unused"},
    }) for n, call in enumerate(MISSING_REPLACEMENT_CALLS)),
    (LINE_EDIT_CALL, "lia_work_write", {
        "path": REPORT_PATH,
        "replace_lines": [{"start_line": 1, "end_line": 1, "content": "# Packaged evidence report"}],
    }),
    (BAD_REVIEW_CALL, "lia_report_review", {"path": REPORT_PATH}),
    (EDIT_CALL, "lia_work_write", {"path": REPORT_PATH}),
    (REVIEW_CALL, "lia_report_review", {"path": REPORT_PATH}),
    (REPORT_CALL, "lia_finalize_report", {"path": REPORT_PATH, "title": REPORT_TITLE}),
)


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
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        delta, finish = {"role": "assistant", "content": ANSWER}, "stop"
        if self.server.investigating:
            calls = {message.get("tool_call_id") for message in payload["messages"]}
            if self.server.reasoning_only:
                delta = {"role": "assistant", "reasoning_content": (
                    'Call lia_work_write with {"path":"from-thought.md","content":"fixture"}.'
                )}
            elif self.server.output_limited:
                delta, finish = {"role": "assistant", "content": "Partial investigation."}, "length"
            elif self.server.skip_report or REPORT_CALL in calls:
                delta = {"role": "assistant", "content": INVESTIGATION_ANSWER}
            else:
                call, tool, args = next(step for step in REPORT_STEPS if step[0] not in calls)
                if call in MISSING_REPLACEMENT_CALLS or call == LINE_EDIT_CALL:
                    source_lines = read_tool_reply(payload, LINE_READ_CALL)["result"]
                    args = dict(args, expected_sha256=source_lines["sha256"])
                elif call == EDIT_CALL:
                    review = read_tool_reply(payload, BAD_REVIEW_CALL)["result"]
                    issue = next(warning for warning in review["citation_warnings"] if warning["blocking"])
                    args = dict(args, expected_sha256=review["draft_sha256"], citation_fixes=[{
                        "byte_offset": issue["byte_offset"], "references": ["E1"],
                    }])
                elif call == REPORT_CALL:
                    review = read_tool_reply(payload, REVIEW_CALL)
                    args = dict(args, review_token=review["result"]["review_token"])
                delta = {"role": "assistant", "tool_calls": [{
                    "index": 0, "id": call, "type": "function",
                    "function": {"name": tool, "arguments": json.dumps(args)},
                }]}
                finish = "tool_calls"
        for update, stop in ((delta, None), ({}, finish)):
            chunk = {
                "id": "fixture-response",
                "object": "chat.completion.chunk",
                "model": MODEL,
                "created": 1,
                "choices": [{"index": 0, "delta": update, "finish_reason": stop}],
            }
            self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
        self.wfile.write(b"data: [DONE]\n\n")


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
        package.extractall(destination)
    apps = [path for path in destination.iterdir() if path.is_dir() and path.name.startswith("lia-")]
    assert len(apps) == 1, "Expected one LIA distribution directory in the ZIP."
    app = apps[0]
    suffix = ".exe" if os.name == "nt" else ""
    binary = app / f"lia{suffix}"
    assert binary.is_file()
    assert (app / "pi" / "node" / "bin" / f"node{suffix}").is_file()
    assert (app / "pi" / "node" / "LICENSE").is_file()
    assert (app / "pi" / "PI.LICENSE").is_file()
    assert (app / "pi" / "extension" / "lia.ts").is_file()
    assert (app / "pi" / "extension" / "compaction.ts").is_file()
    assert (app / "pi" / "prompts" / "SYSTEM.md").is_file()
    assert (app / "pi" / "skills" / "log-discovery" / "SKILL.md").is_file()
    assert (app / "pi" / "skills" / "evtxecmd" / "SKILL.md").is_file()
    assert (app / "config" / "skills").is_dir()
    assert (app / "config" / "prompts").is_dir()
    assert set(item.name for item in (app / "config").iterdir()) == {"skills", "prompts"}
    assert not (app / "pi" / "node" / "bin" / "npm").exists()
    assert not (app / "pi" / "node" / "bin" / "npm.cmd").exists()
    # ZIP extraction through Unix Python does not restore Unix mode bits.
    if os.name != "nt":
        binary.chmod(0o700)
        (app / "pi" / "node" / "bin" / "node").chmod(0o700)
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

            second_writer = invoke([*args, "scan", "--index", str(source)], env, check=False)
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
    assert {"lia_inventory", "lia_work_write", "lia_report_review", "lia_finalize_report"} <= names, names
    assert "report_review" not in tools["lia_case_state"]["parameters"]["properties"]
    assert "lia_save_report" not in names, names
    assert all(name.startswith("lia_") for name in names), names
    return payload


def run_investigation(args, source, case, original_sha, env, server):
    server.investigating = True
    before = len(server.fixture_requests)
    result = invoke([*args, "investigate", str(source), "--prompt", INVESTIGATION_PROMPT], env)
    assert INVESTIGATION_ANSWER in result.stdout, (result.stdout, result.stderr)
    assert "Saved report #1" in result.stderr, result.stderr
    assert not (case / ".lia-web.json").exists(), "Dashboard descriptor survived noninteractive Pi exit."

    requests = server.fixture_requests[before:]
    assert len(requests) == len(REPORT_STEPS) + 1, requests
    payloads = [verify_provider_request(request, EXPLICIT_TOKEN) for request in requests]
    first, last = payloads[0], payloads[-1]
    objectives = [str(message.get("content", "")) for message in first["messages"] if message["role"] == "user"]
    assert any(INVESTIGATION_PROMPT in prompt and "lia_finalize_report" in prompt for prompt in objectives), objectives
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
    lines = read_tool_reply(last, LINE_READ_CALL)["result"]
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
    review = read_tool_reply(last, REVIEW_CALL)
    assert review["result"]["review_state"] == "publishable", review
    cards = {item["citation"]: item for item in review["result"]["items"]}
    assert set(cards) == {"E1", "F1", "Q1", "Q2", "Q3"}, cards
    assert cards["E1"]["original_status"] == "verified", cards
    assert cards["Q3"]["total_groups"] == 1, cards
    assert [warning["candidate"] for warning in review["result"]["citation_warnings"]] == ["Q4"], review
    saved = read_tool_reply(last, REPORT_CALL)
    assert saved["status"] == "completed" and saved["result"]["verified_evidence"] == 1, saved
    assert saved["result"]["query_count"] == 3, saved

    report = (case / "reports" / REPORT_PATH).read_text(encoding="utf-8")
    assert (case / "work" / REPORT_PATH).read_text(encoding="utf-8") == REPORT_DRAFT
    assert invoke([*args, "export-report", "1"], env).stdout == report
    body, footer = report.split("\n\n## LIA case and evidence references\n\n```json\n", 1)
    assert body.startswith(REPORT_MARKDOWN) and "Matching records: 0 [Q2]." in body, body
    assert "{{lia:" not in body and "Saved groups, capture rows 1 [Q3]." in body, body
    references = json.loads(footer.removesuffix("\n```\n"))
    assert set(references) == {"version", "citations", "evidence_file"}, references
    assert references["evidence_file"] == "package-evidence.evidence.json", references
    metadata = json.loads((case / "reports" / references["evidence_file"]).read_text(encoding="utf-8"))
    assert json.loads(invoke([*args, "export-report", "1", "--evidence"], env).stdout) == metadata
    assert metadata["direct_evidence"] == [1], metadata
    audit = metadata["mechanical_review"]
    assert audit["draft_sha256"] == review["result"]["draft_sha256"], metadata
    assert audit["check_count"] == 0 and audit["checks"] == [], audit
    assert audit["evidence_state_changes"] == audit["unverified_at_review"] == audit["unverified_at_publication"] == 0, audit
    assert not metadata["evidence"][0]["original_state_changed_since_review"], metadata
    assert metadata["evidence"][0]["reviewed_original"]["verified_sha256"] == original_sha, metadata
    assert metadata["published_body_sha256"] == review["result"]["reviewed_markdown_sha256"] == sha256(body.encode()).hexdigest(), metadata
    assert metadata["direct_queries"] == [1, 2, 3] and metadata["findings"][0]["query_ids"] == [2], metadata
    assert metadata["findings"][0]["kind"] == "fact", metadata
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

    server.skip_report = True
    unfinished = invoke([*args, "investigate", str(source), "--prompt", INVESTIGATION_PROMPT], env, check=False)
    assert unfinished.returncode == 2 and "without saving a new report" in unfinished.stderr, unfinished
    verify_incomplete_trace(args, env, "stop")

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
    assert not (case / "work" / "from-thought.md").exists()
    assert not (case / ".lia-web.json").exists()
    assert (case / "reports" / REPORT_PATH).read_text(encoding="utf-8") == report


def read_tool_reply(payload, call):
    content = next(message["content"] for message in payload["messages"] if message.get("tool_call_id") == call)
    return json.loads(content[0]["text"] if isinstance(content, list) else content)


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


def verify_append(args, source, raw, evidence, env):
    suffix = b"2026-10-01T07:00:00Z fixture appended line\n"
    with source.open("ab") as original:
        original.write(suffix)

    prefix = json.loads(invoke([*args, "read", "1"], env).stdout)
    assert prefix["original_status"] == "verified_prefix", prefix
    assert prefix["payload_available"] and prefix["raw_message"] == evidence["raw_message"], prefix
    assert prefix["verified_byte_size"] == len(raw) and prefix["sha256"] == evidence["sha256"], prefix

    scan = json.loads(invoke([*args, "scan", "--index", str(source)], env).stdout)
    assert scan["status"] == "completed", scan
    assert scan["imported"]["records"] == 1 and scan["imported"]["appended_sources"] == 1, scan
    assert scan["imported"]["replaced_sources"] == 0, scan

    indexed = json.loads(invoke([*args, "read", "1", "2"], env).stdout)["items"]
    assert [item["record_id"] for item in indexed] == [1, 2], indexed
    assert all(item["source_id"] == evidence["source_id"] for item in indexed), indexed
    assert indexed[0]["indexed_sha256"] == evidence["sha256"], indexed
    assert indexed[0]["raw_message"] == evidence["raw_message"], indexed
    assert indexed[1]["indexed_sha256"] == sha256(raw + suffix).hexdigest(), indexed
    assert indexed[1]["raw_message"] == suffix.decode().strip(), indexed
    assert source.read_bytes() == raw + suffix


def verify_local_clock(binary, root, env):
    source = root / "local clock – test.csv"
    source.write_bytes(
        b"TimeCreated,EventId\n"
        b"2026-10-01 07:00:00.000000002,4624\n"
        b"2026-10-01 07:00:00.000000001,4672\n"
        b"unknown,100\n"
    )
    args = [str(binary), "--workspace", str(root / "local clock case")]
    invoke([*args, "scan", "--index", str(source)], env)
    rows = json.loads(invoke([
        *args, "query", "--source", "1", "--local-timeline",
        "--local-from", "2026-10-01T07:00:00.000000001",
        "--local-to", "2026-10-01T07:00:00.000000003",
    ], env).stdout)
    assert [item["id"] for item in rows["items"]] == [2, 1], rows
    assert rows["items"][0]["local_timestamp"] == "2026-10-01T07:00:00.000000001", rows
    assert all(item["timestamp"] is None for item in rows["items"]), rows
    assert rows["omitted"]["unknown_local_timestamps"] == 1, rows
    clocks = json.loads(invoke([*args, "sources", "--source", "1", "--timeline"], env).stdout)
    assert clocks["local"]["adjacent_inversions"] == 1 and clocks["utc"]["unknown"] == 3, clocks
    assert clocks["local"]["first_record_timestamp"] == "2026-10-01T07:00:00.000000002", clocks
    assert clocks["local"]["last_record_timestamp"] is None, clocks


def main():
    archive = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory(prefix="lia zip smoke ") as temp:
        root = Path(temp)
        binary = verify_archive(archive, root)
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
        result = invoke([*args, "scan", "--index", str(source)], env)
        assert json.loads(result.stdout)["status"] == "completed"
        evidence = json.loads(invoke([*args, "read", "1"], env).stdout)
        assert evidence["sha256"] == sha256(raw).hexdigest(), evidence
        assert "fixture original line" in evidence["raw_message"], evidence
        verify_local_clock(binary, root, env)

        with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
            server.fixture_requests = []
            server.request_received = Event()
            server.reply_allowed = Event()
            server.investigating = False
            server.skip_report = False
            server.output_limited = False
            server.reasoning_only = False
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
                portable_files = {item.name: item.read_bytes() for item in portable_profile.iterdir() if item.is_file()}
                override_env = dict(env, LIA_PI_PROFILE=str(explicit_profile))
                run_investigation(args, source, case, evidence["sha256"], override_env, server)
                assert (explicit_profile / "tmp").is_dir()
                assert {item.name: item.read_bytes() for item in portable_profile.iterdir() if item.is_file()} == portable_files
                assert set(previous_profile.iterdir()) == {previous_auth}
                assert previous_auth.read_bytes() == legacy_auth
                assert not any(b"unused-legacy-fixture-key" in contents for contents in portable_files.values())
            finally:
                server.shutdown()
                worker.join()

        assert len(list((case / "pi-sessions").glob("*.jsonl"))) == 1
        rows = json.loads(invoke([*args, "query", "--classification", "unreviewed", "--text", "fixture original line"], env).stdout)
        assert [item["id"] for item in rows["items"]] == [1], rows
        details = json.loads(invoke([*args, "sources", "--source", "1"], env).stdout)
        assert details["indexed_revision"]["sha256"] == evidence["sha256"], details
        assert details["all_records_selected"] and len(details["import_scopes"]) == 1, details
        assert source.read_bytes() == raw
        if os.name == "nt" or sys.platform.startswith("linux"):
            verify_append(args, source, raw, evidence, env)
    print("Extracted ZIP passed offline scan, cited Pi investigation, chat, dashboard, case lock, and clean exit.")


if __name__ == "__main__":
    main()
