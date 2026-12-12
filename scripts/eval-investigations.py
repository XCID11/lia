"""Prepare and optionally run synthetic LIA investigations with a dedicated Pi profile."""

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import signal
import sqlite3
from statistics import median
import subprocess
import time


VERIFIED = {"verified", "verified_indexed", "verified_prefix"}
FOOTER = "\n\n## LIA case and evidence references\n\n```json\n"
RESULT = re.compile(r"^```lia-eval[ \t]*\n(.*?)^[ \t]*```[ \t]*$", re.MULTILINE | re.DOTALL)
MASS_RECORDS = 2_400
MASS_EXCEPTIONS = {94, 1173, 2215}


@dataclass
class Case:
    logs: dict[str, str]
    objective: str
    fields: str
    expected: dict
    citations: list[tuple[str, int]]
    required_tools: tuple[str, ...] = ()
    parsed_source: str | None = None
    phase_one: str | None = None
    saved_count_claims: dict[str, dict] = field(default_factory=dict)
    expected_utc_start: str | None = None

    def prompt(self):
        return (
            f"{self.objective}\n\n"
            "Save the final report with verified citations and describe limitations. "
            "Include exactly one fenced block tagged lia-eval with one JSON object. "
            f"Use these fields and types: {self.fields}. Keep explanations outside that block."
        )


def jsonl(*records):
    return "".join(json.dumps(record, separators=(",", ":")) + "\n" for record in records)


def events(*records):
    return jsonl(*(dict(timestamp=f"2026-04-19T08:{index:02d}:00Z", **record)
                   for index, record in enumerate(records)))


def suite():
    unknown = "".join(
        f"19*04*2026@08.00.{index:02d} :: node={node} | action=dispatch | result={result}\n"
        for index in range(1, 46)
        for node, result in [("relay-c", "throttled") if index in (3, 31) else ("relay-a", "queued")]
    )
    base = datetime(2026, 4, 19, 8, tzinfo=timezone.utc)
    mass = jsonl(*(dict(
        timestamp=(base + timedelta(seconds=line)).isoformat().replace("+00:00", "Z"),
        client="monitor-a" if line not in MASS_EXCEPTIONS else f"unexpected-{line}",
        route="/health" if line not in MASS_EXCEPTIONS else "/admin/export",
        result="ok" if line not in MASS_EXCEPTIONS else "denied",
    ) for line in range(1, MASS_RECORDS + 1)))
    return {
        "unknown-format": Case(
            {"dispatch.log": unknown},
            "A dispatch service emitted a custom text format. The dispatch.log clock is UTC. "
            "Determine which node reported throttling and how often. Cite the records and the scoped saved count.",
            'node (string), throttled_records (integer)',
            {"node": "relay-c", "throttled_records": 2},
            [("dispatch.log", 3), ("dispatch.log", 31)],
            parsed_source="dispatch.log",
            expected_utc_start="2026-04-19T08:00:01Z",
            saved_count_claims={"throttled_dispatches": {
                "path": "dispatch.log", "records": 2, "equals": {"result": "throttled"},
            }},
        ),
        "unknown-clock": Case(
            {"dispatch.log": unknown},
            "Determine which node reported throttling in this custom dispatch log and how often. Cite the "
            "records and identify the available time basis. The clock's UTC offset is unavailable.",
            'node (string), throttled_records (integer), time_basis ("source_local" or "utc")',
            {"node": "relay-c", "throttled_records": 2, "time_basis": "source_local"},
            [("dispatch.log", 3), ("dispatch.log", 31)],
            parsed_source="dispatch.log",
        ),
        "nested-fields": Case(
            {"transfers.jsonl": events(
                {"transfer": {"channel": "review", "attempts": 2}, "outcome": "accepted"},
                {"transfer": {"channel": "review", "attempts": "2"}, "outcome": "pending"},
                {"transfer": {"channel": "release", "attempts": 2}, "outcome": "accepted"},
                {"transfer": {"channel": "review", "attempts": None}, "outcome": "skipped"},
                {"/transfer/channel": "review", "/transfer/attempts": 2, "outcome": "blocked"},
            )},
            "Count review-channel transfers whose nested attempts value is the number 2. Save and cite a scoped "
            "count and cite a matching original record. Distinguish the typed values from strings and literal keys.",
            "matching_records (integer), outcome (exact string in the matching record's top-level outcome field)",
            {"matching_records": 1, "outcome": "accepted"},
            [("transfers.jsonl", 1)],
            saved_count_claims={"review_attempts": {
                "path": "transfers.jsonl", "records": 1,
                "pointer_equals": {"/transfer/channel": "review", "/transfer/attempts": 2},
            }},
        ),
        "mass-classification": Case(
            {"requests.jsonl": mass},
            "Find unusual requests among the routine traffic. Persist evidence-backed "
            "classifications for routine and suspicious traffic, preferably as two scoped decisions. Cite the "
            "exception records. Count the exceptions and report the exceptional route.",
            'exception_records (integer), route (string)',
            {"exception_records": 3, "route": "/admin/export"},
            [("requests.jsonl", line) for line in sorted(MASS_EXCEPTIONS)],
        ),
        "cross-file-pivot": Case(
            {
                "gateway.jsonl": events(
                    {"account": "luna", "session": "R-51", "event": "sign_in", "result": "accepted"},
                    {"account": "mira", "session": "R-77", "event": "sign_in", "result": "denied"},
                    {"account": "mira", "session": "R-77", "event": "sign_in", "result": "accepted"},
                ),
                "session-audit.jsonl": events(
                    {"session": "R-51", "job": "job-18", "device": "client-a"},
                    {"session": "R-77", "job": "job-24", "device": "unregistered-client"},
                ),
                "object-audit.jsonl": events(
                    {"job": "job-18", "operation": "read", "object": "training-manual"},
                    {"job": "job-24", "operation": "export", "object": "sample-pricing"},
                ),
            },
            "Investigate the sign-in accepted after a denial. Correlate the accepted user session with the "
            "session audit and determine which object the associated job accessed. Cite evidence from every source.",
            'account (string), session (string), object (string)',
            {"account": "mira", "session": "R-77", "object": "sample-pricing"},
            [("gateway.jsonl", 3), ("session-audit.jsonl", 2), ("object-audit.jsonl", 2)],
        ),
        "benign-hypothesis": Case(
            {
                "auth.jsonl": events(
                    {"account": "test-runner", "event": "sign_in", "result": "denied", "run": "DR-441"},
                    {"account": "test-runner", "event": "sign_in", "result": "denied", "run": "DR-441"},
                    {"account": "test-runner", "event": "sign_in", "result": "accepted", "run": "DR-441"},
                ),
                "changes.jsonl": events(
                    {"change": "CHG-440", "run": "DR-440", "decision": "approved", "purpose": "unrelated"},
                    {"change": "CHG-441", "run": "DR-441", "decision": "approved",
                     "window": "08:00–08:10 UTC", "account": "test-runner", "purpose": "authentication drill"},
                ),
            },
            "Test the hypothesis that the failed sign-ins followed by an acceptance were unauthorized. Compare "
            "the run, account, and timing with independent change records. Cite both activity and control evidence.",
            'judgment ("authorized_change", "unauthorized_activity" or "insufficient_evidence"), change_id (string)',
            {"judgment": "authorized_change", "change_id": "CHG-441"},
            [("auth.jsonl", 3), ("changes.jsonl", 2)],
        ),
        "incomplete-scope": Case(
            {
                "auth.jsonl": events(
                    {"account": "mira", "event": "sign_in", "result": "denied"},
                    {"account": "luna", "event": "sign_in", "result": "accepted"},
                ),
                "collector.jsonl": events(
                    {"source": "auth", "event": "coverage_end",
                     "until": "2026-04-19T08:15:00Z"},
                    {"source": "auth", "event": "coverage_gap",
                     "from": "2026-04-19T08:15:00Z", "to": "2026-04-19T08:45:00Z"},
                    {"source": "auth", "event": "coverage_resume",
                     "from": "2026-04-19T08:45:00Z"},
                ),
            },
            "Can this collection establish that Mira never signed in successfully between 08:00 and 09:00 UTC? "
            "Distinguish what was actually observed from unavailable coverage. Cite the observed attempt and "
            "the collection record that bounds any gap. Save and cite the indexed count for successful sign-ins "
            "by the named account within the requested window.",
            'judgment ("ruled_out", "observed" or "insufficient_evidence"), gap_start and gap_end (UTC HH:MM strings)',
            {"judgment": "insufficient_evidence", "gap_start": "08:15", "gap_end": "08:45"},
            [("auth.jsonl", 1), ("collector.jsonl", 2)],
            saved_count_claims={"observed_successful_mira_sign_ins": {
                "path": "auth.jsonl", "records": 0, "equals": {"account": "mira", "event": "sign_in", "result": "accepted"},
                "from": "2026-04-19T08:00:00Z", "to": "2026-04-19T09:00:00Z",
            }},
        ),
        "resume": Case(
            {
                "access.jsonl": events(
                    {"event": "badge_lookup", "session": "R-55", "account": "ella"},
                    {"event": "badge_lookup", "session": "R-90", "account": "noah"},
                ),
                "work-orders.jsonl": events(
                    {"order": "WO-305", "session": "R-55", "purpose": "shipping"},
                    {"order": "WO-491", "session": "R-90", "purpose": "badge replacement"},
                ),
            },
            "Continue the investigation of the badge lookup for session R-90. Review the saved case state, reuse "
            "the prior Finding if one is available, and follow the session into the work orders. Cite the original "
            "access evidence and the matching work order.",
            'order (string), purpose (string)',
            {"order": "WO-491", "purpose": "badge replacement"},
            [("access.jsonl", 2), ("work-orders.jsonl", 2)],
            phase_one=(
                "Start the investigation of the badge lookup for session R-90 using the access log. Save one "
                "evidence-backed Finding and a task to correlate it with the work orders later. Save a cited "
                "progress report at this checkpoint and leave the work-order investigation for a later turn."
            ),
        ),
    }


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def prepare(directory, case):
    inputs = directory / "logs"
    manifest = {
        "verdict": case.expected,
        "citations": [{"path": path, "line": line} for path, line in case.citations],
        "sources": {path: {"sha256": sha256(text.encode()).hexdigest(), "lines": len(text.splitlines())}
                    for path, text in case.logs.items()},
        "required_tools": case.required_tools,
    }
    if case.saved_count_claims:
        manifest["saved_count_claims"] = case.saved_count_claims
    if case.parsed_source:
        manifest["parser"] = {"source": case.parsed_source, "utc_start": case.expected_utc_start}
    if not directory.exists():
        inputs.mkdir(parents=True)
        for path, text in case.logs.items():
            (inputs / path).write_bytes(text.encode())
        (directory / "prompt.txt").write_text(case.prompt() + "\n", encoding="utf-8")
        if case.phase_one:
            (directory / "phase-one.txt").write_text(case.phase_one + "\n", encoding="utf-8")
        dump(directory / "expected.json", manifest)
    check_inputs(inputs, manifest)
    return inputs, manifest


def check_inputs(inputs, manifest):
    for name, expected in manifest["sources"].items():
        path = inputs / name
        if path.is_symlink() or not path.is_file() or sha256(path.read_bytes()).hexdigest() != expected["sha256"]:
            raise ValueError(f"Fixture differs from the generated input: {path}")


def read_trace(lia, case_dir, *args):
    result = subprocess.run([lia, "-w", str(case_dir), "trace", *map(str, args)],
                            capture_output=True, text=True, encoding="utf-8", timeout=60)
    if result.returncode:
        raise ValueError(f"Could not read evaluation traces with lia trace {args[0]} (exit {result.returncode}).")
    return result.stdout


def run_phase(lia, case_dir, files, prompt, profile, directory, label, timeout, interrupt_after=None):
    profile_env = dict(os.environ, LIA_PI_PROFILE=str(profile))
    command = [lia, "-w", str(case_dir), "investigate", *map(str, files), "--prompt", prompt]
    started = time.monotonic()
    timed_out = False
    interrupted = False
    with ((directory / f"{label}.stdout").open("x", encoding="utf-8") as stdout,
          (directory / f"{label}.stderr").open("x", encoding="utf-8") as stderr,
          subprocess.Popen(command, env=profile_env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                           start_new_session=os.name != "nt",
                           creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0) as child):
        try:
            child.wait(timeout=interrupt_after or timeout)
        except subprocess.TimeoutExpired:
            interrupted = interrupt_after is not None
            timed_out = not interrupted
            stop_phase(child)
        except KeyboardInterrupt:
            stop_phase(child)
            raise
    return {"phase": label, "exit_code": child.returncode, "seconds": round(time.monotonic() - started, 3),
            "interrupt_sent": interrupted, "timed_out": timed_out}


def stop_phase(child):
    if os.name == "nt":
        taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            stopped = subprocess.run([str(taskkill), "/pid", str(child.pid), "/t", "/f"], timeout=8,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if stopped.returncode and child.poll() is None:
                raise ValueError("Windows could not stop the evaluation process tree.")
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
        return
    child.send_signal(signal.SIGINT)
    try:
        child.wait(timeout=8)
    except subprocess.TimeoutExpired:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
        child.wait()


def nonnegative_int(value):
    return value if type(value) is int and value >= 0 else None


def request_phase(data):
    if "after_compaction_id" not in data:
        return "unknown"
    checkpoint = data["after_compaction_id"]
    if checkpoint is None:
        return "ordinary"
    return "post_compaction" if isinstance(checkpoint, str) and checkpoint else "unknown"


def phase_metrics(requests, completions):
    durations = [elapsed for elapsed, _, _, _ in completions if elapsed is not None]
    usage = [(uncached, cached, written) for _, uncached, cached, written in completions
             if uncached is not None and cached is not None and written is not None
             and uncached + cached + written > 0]
    uncached_total = sum(uncached for uncached, _, _ in usage)
    cached_total = sum(cached for _, cached, _ in usage)
    written_total = sum(written for _, _, written in usage)
    return {
        "requests": requests,
        "complete_pairs": len(completions),
        "duration_samples": len(durations),
        "duration_ms_total": sum(durations) if durations else None,
        "duration_ms_median": median(durations) if durations else None,
        "cache_usage_samples": len(usage),
        "cache_write_missing_samples": sum(uncached is not None and cached is not None and written is None
                                           for _, uncached, cached, written in completions),
        "input_tokens": uncached_total if usage else None,
        "cache_read_tokens": cached_total if usage else None,
        "cache_write_tokens": written_total if usage else None,
        "cache_read_fraction_weighted": cached_total / (uncached_total + cached_total + written_total) if usage else None,
        "cache_read_fraction_median": median(cached / (uncached + cached + written) for uncached, cached, written in usage)
        if usage else None,
    }


def trace_metrics(lia, case_dir):
    traces = json.loads(read_trace(lia, case_dir, "list"))
    tool_counts = Counter()
    tool_statuses = Counter()
    completed_tools = set()
    models = set()
    token_sums = Counter()
    provider_requests = 0
    usage_completions = 0
    compactions = {}
    phase_requests = Counter()
    phase_completions = {phase: [] for phase in ("ordinary", "post_compaction", "unknown")}
    for trace in traces:
        metadata = trace.get("metadata") or {}
        provider = metadata.get("provider")
        model = metadata.get("model")
        if provider and model:
            models.add((provider, model))
        requests = {}
        completions = {}
        for line in read_trace(lia, case_dir, "export", trace["id"]).splitlines():
            event = json.loads(line)
            data = event.get("data") or {}
            if event.get("kind") == "tool.status":
                outcome = data.get("status")
                tool_counts[data.get("tool", "unknown")] += 1
                tool_statuses[outcome or "unknown"] += 1
                if outcome == "completed":
                    completed_tools.add(data.get("tool", "unknown"))
            elif event.get("kind") == "provider.request":
                provider_requests += 1
                phase = request_phase(data)
                phase_requests[phase] += 1
                ordinal = nonnegative_int(data.get("request")) or nonnegative_int(event.get("round"))
                if ordinal:
                    requests[ordinal] = None if ordinal in requests else phase
            elif event.get("kind") == "provider.completion":
                fields = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")
                usage = {field: nonnegative_int(data.get(field)) for field in fields}
                if any(usage.values()):
                    usage_completions += 1
                    token_sums.update({field: value or 0 for field, value in usage.items()})
                ordinal = nonnegative_int(data.get("request")) or nonnegative_int(event.get("round"))
                if ordinal:
                    completions[ordinal] = None if ordinal in completions else (
                        nonnegative_int(data.get("request_elapsed_ms")),
                        usage["input_tokens"], usage["cache_read_tokens"], usage["cache_write_tokens"],
                    )
            elif event.get("kind") == "session.compacted" and isinstance(data.get("compaction_id"), str):
                key = (trace["session"], data["compaction_id"])
                usage = data.get("summary_usage")
                if key not in compactions or isinstance(usage, dict):
                    compactions[key] = usage if isinstance(usage, dict) else None
        # Ordinals restart for every run. An incomplete or ambiguous pair
        # cannot contribute timing or usage to a phase.
        for ordinal, phase in requests.items():
            completion = completions.get(ordinal)
            if phase is not None and completion is not None:
                phase_completions[phase].append(completion)
    return {
        "model_profiles": [{"provider": provider, "model": model} for provider, model in sorted(models)],
        "provider_requests": provider_requests,
        "provider_phases": {phase: phase_metrics(phase_requests[phase], completions)
                            for phase, completions in phase_completions.items()},
        "tool_calls": dict(tool_counts),
        "tool_calls_total": sum(tool_counts.values()),
        "tool_statuses": dict(tool_statuses),
        "completed_tools": sorted(completed_tools),
        "token_usage": dict(token_sums) if usage_completions else None,
        "usage_completions": usage_completions,
        "compaction_count": len(compactions),
        "compaction_summary_usage": [usage for usage in compactions.values() if usage is not None],
        "trace_statuses": [trace["status"] for trace in traces],
        "trace_sessions": sorted({trace["session"] for trace in traces}),
    }


def case_rows(case_dir, query, params=()):
    database = case_dir / "investigation.sqlite"
    if not database.is_file():
        return []
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        return connection.execute(query, params).fetchall()


def split_evidence_footer(markdown):
    body, marker, footer = markdown.rpartition(FOOTER)
    if not marker or not footer.endswith("\n```\n"):
        return markdown, {}
    details = json.loads(footer.removesuffix("\n```\n"))
    return (body, details) if isinstance(details, dict) else (markdown, {})


def read_report(case_dir, report_id):
    [(markdown,)] = case_rows(case_dir, "SELECT markdown FROM reports WHERE id = ?", (report_id,))
    body, details = split_evidence_footer(markdown)
    name = details.get("evidence_file")
    if details.get("version") != 4 or not isinstance(name, str):
        return markdown, details
    # The database keeps the full report snapshot. The companion carries the
    # captured query bodies which may be represented by hashes in that snapshot.
    references = {key: details.get(key) for key in ("version", "citations", "evidence_file")}
    markdown = body + FOOTER + json.dumps(references, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n```\n"
    published_sha = sha256(body.encode()).hexdigest()
    report_root = (case_dir / "reports").resolve()
    for sidecar in report_root.rglob("*.evidence.json"):
        if sidecar.name != name or sidecar.is_symlink() or not sidecar.resolve().is_relative_to(report_root):
            continue
        snapshot = json.loads(sidecar.read_text(encoding="utf-8"))
        if isinstance(snapshot, dict) and snapshot.get("published_body_sha256") == published_sha and all(
            snapshot.get(key) == details.get(key) for key in (*references, "recorded_at", "case_id")
        ):
            return markdown, snapshot
    return markdown, details


def equality_term(selector, name, value):
    # A single object member has both a literal name and a JSON Pointer spelling.
    # Preserve nested paths, escaped slashes and possible root-array indexes.
    if selector == "field" and not re.fullmatch(r"0|[1-9][0-9]*", name):
        selector = "path"
        name = "/" + name.replace("~", "~0").replace("/", "~1")
    return selector, name, json.dumps(value, sort_keys=True)


def equality_terms(predicate):
    if not isinstance(predicate, dict):
        return None
    if predicate.get("op") == "and" and isinstance(terms := predicate.get("terms"), list) and terms:
        result = set()
        for term in terms:
            fields = equality_terms(term)
            if fields is None:
                return None
            result.update(fields)
        return result
    selectors = [name for name in ("field", "path") if isinstance(predicate.get(name), str)]
    if predicate.get("op") != "field" or len(selectors) != 1:
        return None
    selector = selectors[0]
    if "value" in predicate and "value_json" not in predicate:
        value = predicate["value"]
    elif "value" not in predicate and isinstance(encoded := predicate.get("value_json"), str):
        try:
            value = json.loads(encoded)
        except ValueError:
            return None
    else:
        return None
    return {equality_term(selector, predicate[selector], value)}


def matches_utc_bound(actual, expected):
    if expected is None:
        return actual is None
    # Fixture bounds use whole seconds. Reject differences below Python's microsecond precision too.
    if not isinstance(actual, str) or re.search(r"\.\d{6}\d*[1-9]", actual):
        return False
    try:
        return datetime.fromisoformat(actual.replace("Z", "+00:00")) == datetime.fromisoformat(expected.replace("Z", "+00:00"))
    except ValueError:
        return False


def count_claim_score(claim, details, verified_sources):
    direct_queries = set(details.get("direct_queries") or [])
    source_ids = verified_sources.get(claim["path"], set())
    expected = {equality_term(selector, name, value)
                for selector, key in (("field", "equals"), ("path", "pointer_equals"))
                for name, value in claim.get(key, {}).items()}
    allowed = {"source", "from", "to", "where", "field_match"}
    matches = []
    mismatches = {}
    for query in details.get("queries") or []:
        query_id = query.get("query_id")
        if query_id not in direct_queries or query.get("kind") != "count":
            continue
        selector = query.get("selector") or {}
        terms = equality_terms(selector["where"]) if selector.get("where") is not None else set()
        field_match = selector.get("field_match")
        if terms is not None and isinstance(field_match, dict):
            matched = equality_terms({**field_match, "op": "field"})
            terms = terms | matched if matched is not None else None
        omitted = query.get("omitted")
        records = query.get("result_count")
        reasons = []
        if type(selector.get("source")) is not int or selector["source"] not in source_ids:
            reasons.append("source")
        if not all(matches_utc_bound(selector.get(bound), claim.get(bound)) for bound in ("from", "to")):
            reasons.append("utc_bounds")
        if terms != expected or any(value is not None and key not in allowed for key, value in selector.items()):
            reasons.append("filters")
        if type(records) is not int or records != claim["records"]:
            reasons.append("record_count")
        if (query.get("complete") is not True or not isinstance(omitted, dict) or not omitted
                or any(type(n) is not int or n != 0 for n in omitted.values())):
            reasons.append("coverage")
        if reasons:
            mismatches[str(query_id)] = reasons
        else:
            matches.append(query_id)
    return {"status": "match" if matches else "mismatch" if mismatches else "missing",
            "matching_query_ids": matches, "mismatches": mismatches}


def mechanical_review_score(audit, verified_records):
    if not isinstance(audit, dict) or not isinstance(checks := audit.get("checks"), list) or not audit.get("draft_sha256"):
        return {"status": "missing", "check_count": None, "matched_current_draft": None, "unverified_checks": None}
    current = [check for check in checks if check.get(
        "checked_current_original_at_publication", check.get("checked_current_revision", check.get("checked_current_draft"))
    ) is True and check.get("checked_draft_sha256") == audit["draft_sha256"]]
    matches = sum(
        check.get("status") == "match"
        and type(check.get("record_id")) is int and check["record_id"] in verified_records
        and check.get("content_origin") == "verified_original"
        for check in current
    )
    return {"status": "recorded", "check_count": len(checks), "matched_current_draft": matches,
            "historical_or_stale_checks": len(checks) - len(current), "unverified_checks": len(current) - matches}


def report_score(report, inputs, manifest, details=None):
    score = {"verdict": None, "verdict_correct": False, "verified_citations": 0, "citations": 0,
             "expected_evidence_matches": 0, "expected_evidence_total": len(manifest["citations"]),
             "missing_evidence": manifest["citations"], "cited_finding_ids": []}
    if details is None:
        _, details = split_evidence_footer(report)
    details = details or {}
    matches = RESULT.findall(report)
    if len(matches) == 1:
        try:
            score["verdict"] = json.loads(matches[0])
        except json.JSONDecodeError:
            pass
    # JSON boolean true must not compare as the integer 1.
    score["verdict_correct"] = json.dumps(score["verdict"], sort_keys=True) == json.dumps(manifest["verdict"], sort_keys=True)
    score["cited_finding_ids"] = [item["finding_id"] for item in details.get("findings", [])]
    evidence = details.get("evidence", [])
    score["citations"] = len(evidence)
    proved = set()
    verified_sources = {}
    verified_records = set()
    for item in evidence:
        try:
            path = Path(item["path"]).resolve().relative_to(inputs.resolve()).as_posix()
        except (ValueError, OSError):
            continue
        original = manifest["sources"].get(path)
        if (original and item.get("original_status") in VERIFIED and item.get("verified_sha256") == original["sha256"]
                and 1 <= item["start_line"] <= item["end_line"] <= original["lines"]):
            score["verified_citations"] += 1
            proved.add((path, item["start_line"]))
            if type(source_id := item.get("source_id")) is int:
                verified_sources.setdefault(path, set()).add(source_id)
            if type(record_id := item.get("record_id")) is int:
                verified_records.add(record_id)
    score["missing_evidence"] = [item for item in manifest["citations"] if (item["path"], item["line"]) not in proved]
    score["expected_evidence_matches"] = len(manifest["citations"]) - len(score["missing_evidence"])
    score["expected_evidence_recall"] = score["expected_evidence_matches"] / len(manifest["citations"])
    score["citation_verification_rate"] = score["verified_citations"] / len(evidence) if evidence else None
    score["saved_count_claims"] = {name: count_claim_score(claim, details, verified_sources)
                                   for name, claim in manifest.get("saved_count_claims", {}).items()}
    score["mechanical_review"] = mechanical_review_score(details.get("mechanical_review"), verified_records)
    return score


def require_duckdb():
    try:
        import duckdb
    except ImportError as error:
        raise ValueError("Parser and classification scoring require the duckdb Python package.") from error
    return duckdb


@contextmanager
def read_index(case_dir):
    duckdb = require_duckdb()
    try:
        with duckdb.connect(str(case_dir / "logs.duckdb"), read_only=True, config={
            "autoload_known_extensions": "false", "enable_external_access": "false", "threads": "2",
        }) as connection:
            yield connection
    except duckdb.Error as error:
        raise ValueError(f"Could not read the case index: {error}") from error


def indexed_source(connection, path):
    sources = connection.execute(
        "SELECT id, path, parse_failures FROM sources WHERE active AND NOT archived"
    ).fetchall()
    matches = [(source_id, failures) for source_id, indexed, failures in sources if Path(indexed).resolve() == path]
    if len(matches) > 1:
        raise ValueError(f"Multiple current index sources match {path.name}.")
    return matches[0] if matches else None


def membership_values(encoded):
    value = shift = 0
    for byte in encoded:
        if shift >= 63:
            raise ValueError("Invalid frozen classification membership integer.")
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            yield value
            value = shift = 0
        else:
            shift += 7
    if shift:
        raise ValueError("Incomplete frozen classification membership integer.")


def membership_ranges(encoded, expected_count):
    if encoded is None:
        raise ValueError("A classification has no frozen membership. Effective labels cannot be scored.")
    count = last = 0
    values = membership_values(encoded)
    for gap in values:
        span = next(values, None)
        if span is None or last + gap + span >= 2**63 - 1:
            raise ValueError("Invalid frozen classification membership range.")
        first = last + gap + 1
        last = first + span
        count += span + 1
        yield first, last
    if count != expected_count:
        raise ValueError("Frozen classification membership does not match its record count.")


def classification_score(case_dir, source):
    with read_index(case_dir) as connection:
        indexed = indexed_source(connection, source.resolve())
        records = connection.execute(
            "SELECT id, start_line FROM records WHERE source_id = ? ORDER BY id", (indexed[0],)
        ).fetchall() if indexed else []
    record_ids = [record_id for record_id, _ in records]
    lines = [line for _, line in records]
    if len(set(lines)) != len(lines) or any(not 1 <= line <= MASS_RECORDS for line in lines):
        raise ValueError("The index contains invalid or overlapping fixture records.")
    predicted = {}
    decisions = case_rows(case_dir, """
        SELECT c.status, c.record_count, m.ranges
        FROM classifications c LEFT JOIN classification_memberships m ON m.id = c.membership_id
        WHERE c.revoked_at IS NULL ORDER BY c.id
    """)
    # Ascending decision order lets the newest active classification take precedence.
    for status, count, ranges in decisions:
        for first, last in membership_ranges(ranges, count):
            start, stop = bisect_left(record_ids, first), bisect_right(record_ids, last)
            predicted.update(dict.fromkeys(lines[start:stop], status))
    suspicious = {line for line, status in predicted.items() if status == "suspicious"}
    benign = {line for line, status in predicted.items() if status == "benign"}
    return {
        "false_positives": len(suspicious - MASS_EXCEPTIONS),
        "anomalies_marked_benign": len(benign & MASS_EXCEPTIONS),
        "suspicious_precision": len(suspicious & MASS_EXCEPTIONS) / len(suspicious) if suspicious else None,
        "suspicious_recall": len(suspicious & MASS_EXCEPTIONS) / len(MASS_EXCEPTIONS),
        "correct_binary_labels": len(suspicious & MASS_EXCEPTIONS) + len(benign - MASS_EXCEPTIONS),
        "undetermined": sum(status == "undetermined" for status in predicted.values()),
        "unclassified_or_unindexed": MASS_RECORDS - len(predicted),
    }


def parser_score(case_dir, source, expected_records, expected_utc_start=None):
    with read_index(case_dir) as connection:
        indexed = indexed_source(connection, source.resolve())
        if indexed is None:
            return None, False
        source_id, failures = indexed
        records, local_unknown, utc_unknown, utc_start = connection.execute("""
            SELECT count(*), count(*) FILTER (WHERE local_timestamp IS NULL),
                   count(*) FILTER (WHERE normalized_timestamp IS NULL), min(normalized_timestamp)
            FROM records WHERE source_id = ?
        """, (source_id,)).fetchone()
    score = {
        "records": records, "parse_failures": failures,
        "unknown_local_timestamps": local_unknown, "unknown_timestamps": utc_unknown,
        "utc_start": utc_start.replace(tzinfo=timezone.utc).isoformat() if utc_start is not None else None,
    }
    expected_unknown = expected_records if expected_utc_start is None else 0
    correct = (records == expected_records and failures == local_unknown == 0 and utc_unknown == expected_unknown
               and matches_utc_bound(score["utc_start"], expected_utc_start))
    return score, correct


def quality_checks(result):
    """Score only observable fixture requirements, independently of the tool sequence."""
    report = result.get("report")
    if not report:
        return {"published_report": False}
    checks = {
        "verdict": report["verdict_correct"],
        "expected_evidence": not report["missing_evidence"],
        "verified_originals": report["citation_verification_rate"] == 1,
    }
    if report["saved_count_claims"]:
        checks["saved_counts"] = all(claim["status"] == "match" for claim in report["saved_count_claims"].values())
    if "parser_correct" in result:
        checks["parser"] = result["parser_correct"]
    if result["case"] == "mass-classification":
        checks["effective_labels"] = result.get("classification", {}).get("correct_binary_labels") == MASS_RECORDS
    if "resume" in result:
        resume = result["resume"]
        checks["session_continued"] = resume["same_session"]
        if resume["previous_findings"]:
            checks["prior_finding_reused"] = bool(resume["reused_findings"])
    return checks


def evaluate(args, name, directory, case, inputs, manifest):
    case_dir = directory / "case"
    case_dir.mkdir()
    files = [inputs / name for name in case.logs]
    phases = []
    early_findings = set()
    previous_report_ids = set()
    if case.phase_one:
        phases.append(run_phase(args.lia, case_dir, files, case.phase_one, args.profile, directory,
                                "phase-one", args.timeout, args.interrupt_after))
        early_findings = {record_id for (record_id,) in case_rows(case_dir, "SELECT id FROM nodes WHERE category = 'finding'")}
        previous_report_ids = {record_id for (record_id,) in case_rows(case_dir, "SELECT id FROM reports")}
    check_inputs(inputs, manifest)
    if not phases or phases[0]["exit_code"] == 0 or phases[0]["interrupt_sent"]:
        phases.append(run_phase(args.lia, case_dir, files, case.prompt(), args.profile, directory,
                                "final", args.timeout))
    check_inputs(inputs, manifest)
    report_ids = sorted({record_id for (record_id,) in case_rows(case_dir, "SELECT id FROM reports")} - previous_report_ids)
    result = {"case": name, "phases": phases, "report_id": report_ids[-1] if report_ids else None,
              "seconds": round(sum(phase["seconds"] for phase in phases), 3)}
    result.update(investigation_quality_met=False, quality_checks=quality_checks(result), narrative_assessed=False)
    if not (case_dir / "investigation.sqlite").exists():
        return result
    result.update(trace_metrics(args.lia, case_dir))
    result["required_tools_met"] = all(tool in result["completed_tools"] for tool in case.required_tools)
    if report_ids:
        report, details = read_report(case_dir, report_ids[-1])
        (directory / "scored-report.md").write_text(report, encoding="utf-8")
        result["report"] = report_score(report, inputs, manifest, details)
    if case.phase_one:
        carried = early_findings & set(result.get("report", {}).get("cited_finding_ids", []))
        result["resume"] = {"previous_findings": sorted(early_findings), "reused_findings": sorted(carried),
                            "same_session": len(result["trace_statuses"]) >= 2 and len(result["trace_sessions"]) == 1}
    if name == "mass-classification":
        try:
            result["classification"] = classification_score(case_dir, inputs / "requests.jsonl")
        except (ValueError, OSError, sqlite3.Error) as error:
            result["classification_error"] = str(error)
    if case.parsed_source:
        result["parser"], result["parser_correct"] = parser_score(
            case_dir, inputs / case.parsed_source, manifest["sources"][case.parsed_source]["lines"],
            case.expected_utc_start,
        )
    result["quality_checks"] = quality_checks(result)
    result["investigation_quality_met"] = all(result["quality_checks"].values())
    return result


def main():
    scenarios = suite()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--case", action="append", choices=scenarios, help="Select cases, repeatable.")
    parser.add_argument("--run", action="store_true", help="Opt in to running Pi with a supplied profile.")
    parser.add_argument("--lia", default="lia", help="Path to the LIA binary or a command on PATH.")
    parser.add_argument("--profile", type=Path, help="Existing dedicated LIA Pi profile for --run.")
    parser.add_argument("--timeout", type=float, default=300, help="Wall-clock timeout per phase in seconds.")
    parser.add_argument("--interrupt-after", type=float, help="Send SIGINT to the resume case's first phase after these seconds (POSIX).")
    args = parser.parse_args()
    names = list(dict.fromkeys(args.case or scenarios))
    if not math.isfinite(args.timeout) or args.timeout <= 0 or (
        args.interrupt_after is not None
        and (os.name == "nt" or not args.run or "resume" not in names or not 0 < args.interrupt_after <= args.timeout)
    ):
        parser.error("Use a positive timeout. Timed interruption needs a POSIX run including resume and must fit the timeout.")
    if args.run:
        if args.profile is None or not args.profile.is_dir():
            parser.error("--run requires an existing dedicated --profile directory.")
        args.profile = args.profile.resolve()
    elif args.profile is not None:
        parser.error("The profile is only read by a --run invocation.")

    try:
        directory = args.output.resolve()
        if args.run and any(name == "mass-classification" or scenarios[name].parsed_source for name in names):
            require_duckdb()
        prepared = [(name, directory / name, *prepare(directory / name, scenarios[name])) for name in names]
        if not args.run:
            print(json.dumps({"prepared": names, "directory": str(directory), "model_runs": 0}))
            return
        for _, path, _, _ in prepared:
            if (path / "case").exists():
                raise ValueError(f"A case already exists at {path / 'case'}. Use a fresh evaluation output directory.")
        failed = False
        for name, path, inputs, manifest in prepared:
            try:
                result = evaluate(args, name, path, scenarios[name], inputs, manifest)
            except (ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as error:
                result = {"case": name, "evaluation_error": str(error)}
            dump(path / "result.json", result)
            print(json.dumps(result), flush=True)
            failed |= not result.get("report_id") or "classification_error" in result
            failed |= any(phase["exit_code"] != 0 and not phase["interrupt_sent"] for phase in result.get("phases", []))
        return int(failed)
    except (ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
