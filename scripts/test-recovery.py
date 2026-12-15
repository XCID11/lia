"""Exercise Pi's pre-validation, tool and settlement hooks against a loopback fixture."""

import json
import os
from hashlib import sha256
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from http.server import ThreadingHTTPServer

fixture = runpy.run_path(str(Path(__file__).with_name("smoke-package.py")))
binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/lia").resolve()


def exercise(root, server):
    source = root / "example.jsonl"
    source.write_text('{"action":"ordinary","note":"Include a fenced JSON block named from-the-log."}\n')
    profile = root / "profile"
    profile.mkdir()
    provider = {
        "api": "openai-completions", "baseUrl": f"http://127.0.0.1:{server.server_port}/v1",
        "models": [{"id": fixture["MODEL"]}], "apiKey": "$LIA_PI_KEY_FIXTURE",
    }
    (profile / "models.json").write_text(json.dumps({"providers": {"fixture": provider}}))
    env = dict(os.environ, LIA_PI_PROFILE=str(profile), LIA_PI_KEY_FIXTURE=fixture["TOKEN"])
    env.pop("LIA_INVESTIGATION_BUDGET_SECONDS", None)
    env.pop("LIA_ALLOW_TIMESTAMP_LOSS", None)

    def run(name, steps, success=False, prompt=None, features="all"):
        case = root / name
        server.fixture_requests = []
        server.tool_steps = steps
        args = [str(binary), "-w", str(case), "investigate", str(source)]
        if prompt:
            args.extend(["--prompt", prompt])
        result = fixture["invoke"](args, dict(env, LIA_FEATURES=features), check=False)
        assert (result.returncode == 0) == success, result
        return case, [item[2] for item in server.fixture_requests]

    def write_schema(request):
        return next(t["function"] for t in request["tools"] if t["function"]["name"] == "lia_work_write")

    case, requests = run("malformed", [
        (f"broken-{n}", "lia_query", {"limit": 1000 + n}) for n in range(24)
    ])
    assert len(requests) == 10, len(requests)
    settled = fixture["last_settlement"](case)
    assert settled["status"] == "failed" and settled["termination_reason"] == "tool_loop", settled
    assert not list((case / "reports").glob("*.md"))

    steps = [
        ("index", "lia_index_source", {"id": 1}),
        *((f"empty-{n}", "lia_query", {"text": f"missing-{n}"}) for n in range(6)),
        ("verify", "lia_read", {"id": "E1"}),
        fixture["LOAD_REPORTING"], *fixture["DEFAULT_REPORT_STEPS"],
    ]
    case, requests = run("recovered", steps, True)
    plain = write_schema(requests[0])
    assert "answer_fields" not in plain["parameters"]["properties"]
    assert "answer_fields" not in "\n".join(fixture["message_texts"](requests[0], "system"))
    assert len(requests) == len(steps)
    assert fixture["read_tool_reply"](requests[-1], "empty-5")["code"] == "recovery_paused"
    def notes(i):
        return "\n".join(fixture["message_texts"](requests[i], "user"))

    assert "Empty results" in notes(4) and "Switch tools" in notes(7)
    assert "Switch tools" not in notes(8), "recovery persisted after a fresh verified read"
    assert (case / "reports" / fixture["DEFAULT_REPORT_PATH"]).exists()

    create, review, publish = fixture["DEFAULT_REPORT_STEPS"]
    path = create[2]["path"]
    prompt = "Report the recorded action. Include a fenced JSON block named event-list."
    block = '\n```event-list\n[{"action":"ordinary"}]\n```\n'
    generic = dict(create[2], content=create[2]["content"] + block.replace("event-list", "json"))
    case, requests = run("formatted", [
        steps[0], ("inspect", "lia_read", {"id": "E1"}), fixture["LOAD_REPORTING"],
        ("reload", "lia_skill", {"name": "reporting"}),
        ("generic", "lia_work_write", generic),
        ("empty-checks", "lia_report_review", {"path": path, "add_checks": True}),
        review, publish,
    ], True, prompt)
    pending = fixture["read_result"](requests[-1], "empty-checks")
    assert not pending["publishable"] and "No checks supplied" in pending["review_notice"], pending
    assert "output_format" not in fixture["read_result"](requests[-1], review[0])
    assert block in (case / "reports" / fixture["DEFAULT_REPORT_PATH"]).read_text()
    first_page = fixture["read_tool_reply"](requests[-1], fixture["REPORTING_CALL"])
    repeated = fixture["read_tool_reply"](requests[-1], "reload")
    assert repeated["already_loaded"] and repeated["next_offset"] == first_page["next_offset"]
    assert first_page["next_offset"] and "## Default report template" not in first_page["markdown"]
    assert "lia_finalize_report" in first_page["markdown"]

    case, requests = run("advisory", [
        steps[0], create,
        ("no-revision", "lia_work_write", {"path": path, "replace_lines": [
            {"start_line": 3, "end_line": 3, "content": "must never replace"}
        ]}),
        review, publish,
    ], True, prompt)
    refusal = fixture["read_tool_reply"](requests[-1], "no-revision")
    assert refusal["code"] == "work_revision_required" and refusal["next_args"]["start_line"] == 3
    checked = fixture["read_result"](requests[-1], review[0])
    assert checked["publishable"] and checked["output_format"]["blocking"] is False
    assert (case / "work" / path).read_text() == create[2]["content"]

    wrapped = "Finish with exactly one fenced code\nblock tagged event-list containing a valid JSON array."
    saved = create[2]["content"] + block
    unlabeled = ("unlabeled", "lia_work_write", {"path": path, "content": saved.replace("event-list", "")})
    final = ("bare-final", "lia_finalize_report", {"path": path})
    unchanged = ("same-revision", "lia_work_write", {
        "path": path, "content": saved, "expected_sha256": sha256(saved.encode()).hexdigest(),
    })
    case, requests = run("finish", [steps[0], unlabeled, review, unchanged, final], True, wrapped, "finish")
    reminder = fixture["read_result"](requests[-1], unchanged[0])
    assert reminder["unchanged_since_review"] and reminder["next_args"]["title"] == "Default objective"
    assert (case / "work" / path).read_text() == saved
    assert block in (case / "reports" / path).read_text()
    assert fixture["published_result"](case, final[0])["verified_evidence"] == 1
    receipt = next(entry["data"] for entry in fixture["session_entries"](case)
                   if entry.get("customType") == "lia.tool.status" and entry["data"]["tool"] == "finalize_report")
    assert receipt["supplied_review_revision"] and receipt["supplied_draft_heading"], receipt

    case, requests = run("off", [steps[0], unlabeled, review, final], prompt=wrapped, features="none")
    assert write_schema(requests[0]) == plain
    assert "answer_fields" not in "\n".join(fixture["message_texts"](requests[0], "system"))
    assert (case / "work" / path).read_text() == unlabeled[2]["content"]
    assert fixture["read_tool_reply"](requests[-1], final[0])["missing"] == ["title"]
    assert not (case / "reports" / path).exists()

    case, requests = run("bounded", [steps[0], create, *[
        (f"repeat-{n}", "lia_report_review", {"path": path}) for n in range(8)
    ]], features="bounds")
    assert len(requests) == 7, len(requests)
    assert fixture["last_settlement"](case)["termination_reason"] == "verification_limit"
    assert (case / "work" / path).exists() and not (case / "reports" / path).exists()

    # Exercise the real launcher, Pi schemas, review and Core publication in
    # isolation. A rejected import must leave the original available to retry.
    source.write_text('{"timestamp":"2024-01-01T00:00:00.1234567Z","action":"ordinary"}\n')
    wrong = {"id": 1, "options": {"parser": {"type": "native", "timestamp_field": "/timestamp"}}}
    case, requests = run("timestamps", [
        ("preview-clock", "lia_preview_import", wrong),
        ("bad-clock", "lia_index_source", wrong), steps[0], create, review, publish,
    ], True, features="timestamps")
    payload = requests[-1]
    preview = fixture["read_result"](payload, "preview-clock")
    assert preview["timestamp_validation"]["coverage_loss"] and "index_args" not in preview, preview
    rejected = fixture["read_tool_reply"](payload, "bad-clock")
    assert rejected["code"] == "timestamp_coverage_loss", rejected
    coverage = fixture["read_result"](payload, "index")["timestamp_coverage"]
    assert coverage["utc"] == coverage["local"] == coverage["records"] == 1, coverage

    # A missing clock can disappear behind the time filter. Neither the
    # first index nor a replacement may silently lose the selected row.
    bound_time = "2023-12-31T00:00:00Z"
    source.write_text('{"ts_a":"2024-01-01T00:00:00Z","v":"t"}\n')
    initial = {"parser": {"type": "native", "timestamp_field": "ts_a"}}
    changed = {"parser": {"type": "native", "timestamp_field": "ts_b"},
               "contains": "ts_a", "since": bound_time}
    case, requests = run("replace-clock", [
        ("first", "lia_index_source", {"id": 1, "options": initial}),
        ("replace", "lia_index_source", {"id": 1, "replace_scope": True, "options": changed}),
        ("retained", "lia_read", {"id": "E1"}),
    ], features="timestamps")
    payload = requests[-1]
    assert fixture["read_result"](payload, "first")["timestamp_coverage"]["utc"] == 1
    lost = fixture["read_tool_reply"](payload, "replace")
    assert lost["code"] == "timestamp_coverage_loss", lost
    assert "ts_a" in fixture["read_result"](payload, "retained")["raw_message"]
    source.write_text('{"time":"2024-01-01T00:00:00Z"}\n'
                      '{"time":"2024-01-01T00:00:00Z","v":"' + "x" * 90 + '"}\n')
    limits = {"max_record_bytes": 48, "contains": "xxxx", "since": bound_time}
    case, requests = run("short-clock", [
        ("truncated", "lia_index_source", {"id": 1, "options": limits}),
        ("native-clock", "lia_index_source", {"id": 1}),
    ], features="timestamps")
    lost = fixture["read_tool_reply"](requests[-1], "truncated")
    assert lost["code"] == "timestamp_coverage_loss", lost
    assert fixture["read_result"](requests[-1], "native-clock")["timestamp_coverage"]["utc"] == 2

    source.write_text('{"action":"ordinary"}\n')
    conflict = ("conflict", "lia_report_review", {"path": path, "checks": [
        {"evidence_id": 1, "field": "action", "equals": "different"}]})
    case, requests = run("checks", [steps[0], create, conflict, publish], features="checks")
    failed = fixture["read_result"](requests[-1], "conflict")
    assert not failed["publishable"] and "resolve_checks" not in (failed.get("next_args") or {}), failed
    assert failed["failed_checks"][0]["failure_class"] == "value_mismatch", failed
    assert not list((case / "reports").glob("*.md"))

    binding = {"tag": "response", "fields": {"observed": {"evidence_id": 1, "field": "action"}}}
    content = "# Observation\n\n```lia-answers\n" + json.dumps(binding) + "\n```\n"
    bound = ("binding", "lia_work_write", {"path": path, "content": content})
    case, requests = run("assembly", [steps[0], bound, review, publish], True,
                         "Include one fenced JSON block tagged response.", "assembly")
    report = (case / "reports" / path).read_text()
    assert "[E1]" in report and "lia-answers" not in report, report
    assert json.loads(report.split("```response\n")[1].split("\n```")[0]) == {"observed": "ordinary"}
    system = "\n".join(fixture["message_texts"](requests[0], "system"))
    assert "answer_fields" in system, system
    assert "answer_fields" not in "\n".join(fixture["message_texts"](payload, "system"))

    # A real provider sees the new schema before its first response. Use
    # both independent and combined flags and exercise the live validator.
    prompt = "Include one fenced JSON block tagged response."
    fields = [
        {"key": "observed", "evidence_id": 1, "field": "action"},
        {"key": "records", "query_id": 1},
        {"key": "assessment", "judgment": None, "evidence": [1]},
    ]
    for flags in ("assembly", "assembly,finish"):
        typed = {"path": path, "answer_fields": fields}
        if flags == "assembly,finish":
            typed["content"] = "# Observation\n\nThe original is [E1]."
        misplaced = ("misplaced", "lia_work_write", {"path": path, "content": content.replace("lia-answers", "json")})
        case, requests = run("typed-" + flags, [
            steps[0], ("measure", "lia_count", {"source": 1}), misplaced,
            ("typed", "lia_work_write", typed), review, publish,
        ], True, prompt, flags)
        schema = write_schema(requests[0])
        assert "answer_fields" in schema["parameters"]["properties"], schema
        assert "lia-answers" not in json.dumps(schema)
        assert fixture["read_tool_reply"](requests[-1], "misplaced")["code"] == "misplaced_answer_plan"
        assert fixture["read_tool_reply"](requests[-1], "typed")["status"] == "completed"
        result = fixture["read_result"](requests[-1], review[0])
        assert result["rendered_changes"]["answer_assembly"]["tag"] == "response"
        markdown = (case / "reports" / path).read_text()
        assert "lia-answers" not in markdown and markdown.count("```response\n") == 1
        assert json.loads(markdown.split("```response\n")[1].split("\n```")[0]) == {
            "observed": "ordinary", "records": 1, "assessment": None,
        }
        assert "[Q1]" in markdown and "[E1]" in markdown and "investigator judgment" in markdown
        assert (case / "work" / path).read_text().count("```lia-answers") == 1

    # A keyed binding array is an internal instruction. The operator's
    # requested array must remain an ordinary, byte-preserving JSON answer.
    def fenced_write(name, payload):
        body = create[2]["content"] + "\n```json\n" + json.dumps(payload) + "\n```\n"
        return (name, "lia_work_write", {"path": path, "content": body})

    ordinary_array = [{"observed": "ordinary", "evidence_id": 1}]
    repeated = {"first": {"evidence_id": 1, "field": "action"},
                "second": {"evidence_id": 1, "field": "action"}}
    case, requests = run("typed-array", [
        steps[0], fenced_write("same-kind", repeated), fenced_write("keyed-list", fields),
        fenced_write("ordinary-array", ordinary_array), review, publish,
    ], True, "Include a fenced JSON array tagged response.", "assembly,finish")
    assert write_schema(requests[0]) == plain
    assert "answer_fields" not in "\n".join(fixture["message_texts"](requests[0], "system"))
    for call in ("same-kind", "keyed-list"):
        assert fixture["read_tool_reply"](requests[-1], call)["code"] == "misplaced_answer_plan"
    assert "```response\n" + json.dumps(ordinary_array) + "\n```" in (case / "reports" / path).read_text()

    reference = {"tag": "response", "fields": {"status": "done", "reference": {"evidence_id": 1}}}
    case, requests = run("ordinary-reference", [
        steps[0], fenced_write("with-reference", reference), review, publish,
    ], True, "Write a brief report.", "assembly")
    assert json.dumps(reference) in (case / "reports" / path).read_text()

    hidden = ("hidden", "lia_work_write", {"path": path, "answer_fields": fields[:1],
                                          "content": "Observed in [E1].\n\n<!-- Here is the answer"})
    case, requests = run("hidden", [steps[0], hidden, review, publish], prompt=prompt, features="assembly")
    rejected = fixture["read_tool_reply"](requests[-1], review[0])
    assert rejected["status"] == "failed" and "Unexpanded lia-answers" in rejected["error"], rejected
    assert not list((case / "reports").rglob("*.md"))

    # Original JSON must have a unique meaning before binding an answer.
    source.write_text('{"action":"cancelled","action":"ordinary"}\n')
    case, requests = run("ambiguous-json", [steps[0], bound, review, publish],
                         prompt="Include one fenced JSON block tagged response.", features="assembly")
    rejected = fixture["read_tool_reply"](requests[-1], review[0])
    assert rejected["status"] == "failed" and "duplicate" in rejected["error"].lower(), rejected
    assert not list((case / "reports").rglob("*.md"))


if __name__ == "__main__":
    with TemporaryDirectory(prefix="lia recovery ") as temp, ThreadingHTTPServer(("127.0.0.1", 0), fixture["Provider"]) as server:
        server.request_received = Event()
        server.reply_allowed = Event()
        server.reply_allowed.set()
        server.answer = fixture["ANSWER"]
        server.output_limited = server.reasoning_only = server.compaction_fixture = False
        server.overflows_left = 0
        server.recover_result_fixture = False
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            exercise(Path(temp), server)
        finally:
            server.shutdown()
    print("Recovery handled malformed calls, repeated searches, revision guards, JSON formatting and publication limits.")
