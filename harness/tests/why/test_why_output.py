"""``why``: lookup by either id, ordering, chain state, escaping, ``--json`` and read-only use."""

from __future__ import annotations

import argparse
import dataclasses
import io
import json
import os

import pytest

from crossguard_contracts import PolicyMode, PolicyOutcome
from crossguard_harness import why

from .conftest import MakeSession, Streams, minutes, snapshot_tree, verdict


@dataclasses.dataclass(frozen=True)
class Result:
    code: int
    out: str
    err: str


def call(streams: Streams, *argv: str) -> Result:
    """Run ``why`` with fresh output streams and the fixture's harness home."""
    parser = argparse.ArgumentParser(prog="why")
    why.add_arguments(parser)
    out, err = io.StringIO(), io.StringIO()
    deps = dataclasses.replace(streams.deps, stdout=out, stderr=err)
    code = why.run(parser.parse_args(list(argv)), deps)
    return Result(code, out.getvalue(), err.getvalue())


def test_a_subject_id_finds_the_same_record_as_its_event_id(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session()
    decision = session.decide()

    by_event = call(why_deps, str(decision.audit_event_id))
    by_subject = call(why_deps, "tc:s1:0")

    assert by_event.code == by_subject.code == 0
    assert by_event.out == by_subject.out
    assert "subject: tool_call tc:s1:0" in by_event.out.splitlines()


def test_a_proxy_refusal_is_found_by_event_id_and_by_subject_id(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session()
    event = session.proxy_refusal("proxy.not_pinned", "issues__view")

    by_event = call(why_deps, str(event.event_id))
    by_subject = call(why_deps, f"proxy:{session.token}:1")

    assert by_event.code == by_subject.code == 0
    assert by_event.out == by_subject.out
    lines = by_event.out.splitlines()
    assert "tool: issues__view" in lines
    assert "rule: proxy.not_pinned" in lines
    assert "mode: not recorded" in lines
    assert "policy bundle: not recorded" in lines
    assert any(line.startswith("chain: proxy-audit.jsonl event 1 of 1") for line in lines)


def test_the_same_subject_in_two_sessions_prints_newest_first_and_session_narrows(
    make_session: MakeSession, why_deps: Streams
) -> None:
    older = make_session()
    newer = make_session(start=older.clock.now + minutes(1))
    older.decide()
    newer.decide()

    both = call(why_deps, "tc:s1:0")
    only_older = call(why_deps, "tc:s1:0", "--session", older.session_id)

    assert both.code == 0
    first = both.out.index(f"session: {newer.session_id}")
    second = both.out.index(f"session: {older.session_id}")
    assert first < second
    assert only_older.code == 0
    assert f"session: {older.session_id}" in only_older.out
    assert newer.session_id not in only_older.out


def test_a_session_option_that_is_not_a_session_id_is_a_usage_error(
    make_session: MakeSession, why_deps: Streams
) -> None:
    make_session().decide()

    result = call(why_deps, "tc:s1:0", "--session", "../x")

    assert result.code == 2
    assert "../x" not in result.err
    assert result.out == ""


@pytest.mark.parametrize("bad", ["", " tc:s1:0", "tc:s1:0 ", "a\x1bb", "x" * 257])
def test_an_id_that_cannot_be_looked_up_is_a_usage_error_that_is_not_echoed(
    why_deps: Streams, bad: str
) -> None:
    result = call(why_deps, bad)

    assert result.code == 2
    assert bad.strip() == "" or bad not in result.err


def test_an_unknown_id_exits_one_with_one_line(
    make_session: MakeSession, why_deps: Streams
) -> None:
    make_session().decide()

    result = call(why_deps, "01900000-0000-7000-8000-000000000001")

    assert result.code == 1
    assert result.out == ""
    assert len(result.err.splitlines()) == 1
    assert result.err.startswith("crossguard why: no recorded decision ")


def test_an_operational_event_id_is_not_a_decision(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session()
    event = session.raw("audit.jsonl", {"kind": "started"})

    result = call(why_deps, str(event.event_id))

    assert result.code == 1


def test_a_changed_line_prints_chain_does_not_verify_and_exits_three(
    make_session: MakeSession, why_deps: Streams
) -> None:
    damaged = make_session()
    intact = make_session(start=damaged.clock.now + minutes(1))
    damaged.decide()
    damaged.decide()
    intact.decide()
    damaged.rewrite_line(1, lambda line: line.replace("answered", "answerod"))

    result = call(why_deps, "tc:s1:0")

    assert result.code == 3
    assert result.out.count("chain does not verify") == 1
    assert result.out.count("chain verifies") == 1
    assert result.out.index(f"session: {intact.session_id}") < result.out.index(
        "chain does not verify"
    )


def test_a_removed_line_prints_chain_does_not_verify_and_exits_three(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session()
    session.decide()
    second = session.decide()
    session.drop_line(0)

    result = call(why_deps, str(second.audit_event_id))

    assert result.code == 3
    assert "chain does not verify" in result.out


def test_stored_strings_cannot_drive_the_terminal(
    make_session: MakeSession, why_deps: Streams
) -> None:
    hostile = "a\x1b[31mb\u009bc\u202ed\u2028e"
    session = make_session(engine_verdict=verdict(reason=hostile, would_change_if=hostile))
    session.decide(tool="WebFetch", args={"url_host": hostile})

    result = call(why_deps, "tc:s1:0")

    assert result.code == 0
    for char in result.out:
        assert char == "\n" or char.isprintable()
    assert "\\x1b" in result.out
    assert "\\x9b" in result.out
    assert "\\u202e" in result.out
    assert "\\u2028" in result.out
    assert "Traceback" not in result.err


def test_a_json_surrogate_escape_in_a_stored_line_is_printed_escaped(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session()
    session.append_stored(
        "audit.jsonl",
        {
            "body": {
                "decision_record": {
                    "decision": "deny",
                    "rule_id": "old.rule",
                    "subject": {"kind": "tool_call", "id": "tc:old:0"},
                },
                "reason": "before PLACEHOLDER after",
            }
        },
    )
    session.rewrite_line(0, lambda line: line.replace("PLACEHOLDER", "\\ud800"))

    result = call(why_deps, "tc:old:0")

    assert result.code in (0, 3)
    assert "\\ud800" in result.out
    for char in result.out:
        assert char == "\n" or char.isprintable()
    assert "Traceback" not in result.err


def test_an_older_record_is_printed_field_by_field(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session()
    session.append_stored(
        "audit.jsonl",
        {
            "body": {
                "decision_record": {
                    "decision": "maybe",
                    "rule_id": "old.rule",
                    "subject": {"kind": "tool_call", "id": "tc:old:0"},
                    "invented_key": 1,
                },
                "reason": "an older reason",
            }
        },
    )

    result = call(why_deps, "tc:old:0")

    assert result.code == 0
    lines = result.out.splitlines()
    assert "decision: maybe" in lines
    assert "rule: old.rule" in lines
    assert "reason: an older reason" in lines
    assert "effective decision: not recorded" in lines


def test_an_audit_only_decision_shows_the_decision_and_the_effective_decision(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session(mode=PolicyMode.AUDIT_ONLY, outcome=PolicyOutcome.DENY)
    session.decide()

    result = call(why_deps, "tc:s1:0")

    lines = result.out.splitlines()
    assert "decision: deny" in lines
    assert "effective decision: allow" in lines
    assert "mode: audit_only, interactive" in lines


def test_json_prints_one_ascii_line_per_match_with_the_stored_event_id(
    make_session: MakeSession, why_deps: Streams
) -> None:
    older = make_session(engine_verdict=verdict(reason="caf\u00e9 \u202e"))
    newer = make_session(start=older.clock.now + minutes(1))
    first = older.decide()
    newer.decide()

    result = call(why_deps, "tc:s1:0", "--json")

    assert result.code == 0
    result.out.encode("ascii")
    lines = result.out.splitlines()
    assert len(lines) == 2
    ids = {json.loads(line)["event_id"] for line in lines}
    assert str(first.audit_event_id) in ids


def test_json_names_a_chain_that_does_not_verify_on_standard_error(
    make_session: MakeSession, why_deps: Streams
) -> None:
    session = make_session()
    session.decide()
    session.decide()
    session.rewrite_line(1, lambda line: line.replace("answered", "answerod"))

    result = call(why_deps, "tc:s1:0", "--json")

    assert result.code == 3
    assert (
        f"crossguard why: chain audit.jsonl of session {session.session_id} does not verify"
        in result.err
    )


def test_lookups_leave_the_harness_home_as_it_was(
    make_session: MakeSession, why_deps: Streams, harness_home: str
) -> None:
    session = make_session()
    session.decide()
    session.proxy_refusal("proxy.not_pinned", "issues__view")
    before = snapshot_tree(harness_home)

    call(why_deps, "tc:s1:0")
    call(why_deps, "tc:s1:0", "--json")
    call(why_deps, "tc:nothing:0")

    assert snapshot_tree(harness_home) == before


def test_a_symlinked_session_directory_is_not_followed(
    make_session: MakeSession, why_deps: Streams, harness_home: str
) -> None:
    session = make_session()
    session.decide()
    elsewhere = os.path.join(harness_home, "elsewhere")
    os.rename(session.path, elsewhere)
    os.symlink(elsewhere, os.path.join(harness_home, "sessions", session.session_id))

    result = call(why_deps, "tc:s1:0")

    assert result.code == 1


def test_an_oversized_audit_file_is_skipped_with_one_line(
    make_session: MakeSession,
    why_deps: Streams,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    make_session().decide()
    monkeypatch.setattr(why, "AUDIT_MAX_BYTES", 16)

    result = call(why_deps, "tc:s1:0")

    assert result.code == 1
    assert result.err.count("audit.jsonl") == 1
    assert "skipped" in result.err
