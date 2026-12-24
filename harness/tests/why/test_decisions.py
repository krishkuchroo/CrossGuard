"""``decisions``: what is printed for each recorded decision, and what is not."""

from __future__ import annotations

import dataclasses
import io
import json
import os
from typing import Any

import pytest

from crossguard_contracts import PolicyOutcome
from crossguard_harness.cli import main_parser, run
from crossguard_harness.hook import HOOK_CALLS_NAME, note_failure
from crossguard_harness.policy_engine import ENGINE_UNAVAILABLE_RULE
from crossguard_harness.probe_stream import StreamFacts
from crossguard_harness.replay import CallOutcome, call_outcomes
from crossguard_harness.scripted_model import ToolCall, call_id
from crossguard_harness.session_report import SessionFacts, build_report

from .conftest import MakeSession, Streams, WrittenSession, verdict

PRIVATE = "placeholder-argument"


def _call(streams: Streams, *argv: str) -> tuple[int, list[dict[str, Any]], str]:
    out, err = io.StringIO(), io.StringIO()
    deps = dataclasses.replace(streams.deps, stdout=out, stderr=err)
    code = run(main_parser().parse_args(["decisions", *argv]), deps)
    return code, [json.loads(line) for line in out.getvalue().splitlines()], err.getvalue()


def test_a_row_holds_the_decision_and_none_of_the_call(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session(engine_verdict=verdict(reason=PRIVATE))
    session.decide(tool="Bash", args={"paths": [PRIVATE]})
    code, rows, _err = _call(why_deps, "--session", session.session_id)
    assert code == 0
    assert rows == [
        {
            "asked": False,
            "cause": "policy",
            "decision": "deny",
            "effective_decision": "deny",
            "log": "decision_point",
            "mode": "enforce",
            "number": 0,
            "rule_id": "fake.rule",
            "session": session.session_id,
            "source": "hook",
            "tool": "Bash",
        }
    ]
    assert PRIVATE not in json.dumps(rows)


@pytest.mark.parametrize(("headless", "asked"), [(False, True), (True, False)])
def test_asked_says_whether_a_person_was_asked(
    make_session: MakeSession, why_deps: Streams, headless: bool, asked: bool
) -> None:
    session = make_session(outcome=PolicyOutcome.REQUIRE_APPROVAL, headless=headless)
    session.decide()
    _code, rows, _err = _call(why_deps, "--all")
    assert [(row["decision"], row["asked"]) for row in rows] == [("require_approval", asked)]


def test_faults_of_the_harness_are_told_apart_from_the_policy(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session(engine_verdict=verdict(rule_id=ENGINE_UNAVAILABLE_RULE))
    session.decide()
    session.proxy_refusal("proxy.not_pinned", "issues__view")
    session.proxy_refusal("proxy.server_unavailable", "issues__view")
    note_failure(session.path, "hook.pdp_unavailable")
    code, rows, _err = _call(why_deps, "--all")
    assert code == 0
    assert [(row["log"], row["cause"]) for row in rows] == [
        ("decision_point", "harness_error"),
        ("proxy", "policy"),
        ("proxy", "harness_error"),
        ("hook", "harness_error"),
    ]


def test_exit_codes_for_nothing_found_a_bad_id_and_a_broken_chain(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session()
    assert _call(why_deps, "--all")[0] == 1
    assert _call(why_deps, "--session", "../x")[0] == 2
    for _ in range(3):
        session.decide()
    session.drop_line(1)
    code, rows, err = _call(why_deps, "--all")
    assert (code, len(rows)) == (3, 2)
    assert "does not verify" in err


def _number(session: WrittenSession, index: int, seq: int) -> None:
    entry = {"tool_use_id": call_id(index), "session_id": "s1", "seq": seq}
    with open(os.path.join(session.path, HOOK_CALLS_NAME), "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def _outcomes(
    session: WrittenSession, calls: list[ToolCall], results: dict[int, tuple[str, bool]]
) -> list[CallOutcome]:
    stream = StreamFacts()
    stream.results = {call_id(index): [result] for index, result in results.items()}
    facts = SessionFacts(session_dir=session.path)
    return list(call_outcomes(calls, stream, facts.decisions()))


def test_the_outcome_of_a_call_names_the_part_that_stopped_it(make_session: MakeSession) -> None:
    session = make_session(outcome=PolicyOutcome.ALLOW)
    push = "mcp__crossguard__git_push"
    names = ["Bash", "Bash", "Read", push, "Edit", "WebFetch", "Write"]
    calls = [ToolCall(name, {}) for name in names]
    for seq, name in enumerate(names[:4]):
        session.decide(tool=name, seq=seq)
        _number(session, seq, seq)
    session.engine.verdict = verdict(PolicyOutcome.DENY)
    session.decide(tool="Edit", seq=4)
    _number(session, 4, 4)
    found = _outcomes(
        session,
        calls,
        {
            0: ("ok", False),
            1: ("Exit code 3\nfailed", True),
            2: ("text", False),
            3: ("refused", True),
            4: ("blocked by the hook", True),
            5: ("no such tool", True),
        },
    )
    assert [(row.outcome, row.by, row.exit_status) for row in found] == [
        ("started", None, 0),
        ("started", None, 3),
        ("started", None, None),
        ("refused", "proxy", None),
        ("refused", "decision_point", None),
        ("refused", "agent", None),
        ("not_run", None, None),
    ]
    assert found[4].rule_id == "fake.rule"
    assert found[5].decision is None


def test_a_call_without_an_answer_from_the_decision_point_is_an_error_not_a_refusal(
    make_session: MakeSession,
) -> None:
    session = make_session(outcome=PolicyOutcome.ALLOW)
    calls = [ToolCall("Bash", {}), ToolCall("Bash", {}), ToolCall("WebFetch", {})]
    session.decide(tool="Bash", seq=0)
    _number(session, 0, 0)
    _number(session, 1, 1)
    note_failure(session.path, "hook.pdp_unavailable")
    results = {0: ("ok", False), 1: ("blocked", True), 2: ("no such tool", True)}
    found = _outcomes(session, calls, results)
    assert [row.outcome for row in found] == ["started", "harness_error", "refused"]


def test_the_report_counts_decisions_and_faults(make_session: MakeSession) -> None:
    session = make_session()
    session.decide()
    note_failure(session.path, "hook.pdp_unavailable")
    facts = SessionFacts(session_dir=session.path, layers={"a": True, "b": True}, exit_status=0)
    report = build_report(facts)
    assert (report["decisions"], report["harness_errors"]) == (1, 1)
    assert (report["harness_on"], report["chains_intact"]) == (True, True)
    facts.layers["b"] = False
    assert build_report(facts)["harness_on"] is False


def test_a_session_without_a_directory_has_no_decisions() -> None:
    report = build_report(SessionFacts())
    assert (report["status"], report["session"], report["decisions"]) == ("not_started", None, 0)
