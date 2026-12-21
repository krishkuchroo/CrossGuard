"""Tracer: one recorded decision is found by its event id and printed through both entry points."""

from __future__ import annotations

import argparse

import pytest

from crossguard_harness.cli import main, register, run

from .conftest import MakeSession, Streams


def _lines(text: str) -> list[str]:
    return text.splitlines()


def test_the_console_script_prints_a_recorded_decision(
    make_session: MakeSession, harness_home: str, capsys: pytest.CaptureFixture[str]
) -> None:
    session = make_session()
    decision = session.decide()

    code = main(["why", str(decision.audit_event_id), "--home", harness_home])

    out = capsys.readouterr().out
    assert code == 0
    lines = _lines(out)
    assert "rule: fake.rule" in lines
    assert "decision: deny" in lines
    assert "chain: audit.jsonl event 1 of 1 (seq 0); chain verifies" in lines


def test_the_registered_top_level_command_runs_the_same_lookup(
    make_session: MakeSession, harness_home: str, why_deps: Streams
) -> None:
    session = make_session()
    decision = session.decide()
    top = argparse.ArgumentParser(prog="crossguard")
    subcommands = top.add_subparsers(dest="command", required=True)
    register(subcommands)

    args = top.parse_args(["why", str(decision.audit_event_id), "--home", harness_home])
    code = run(args, why_deps.deps)

    assert args.harness_command == "why"
    assert code == 0
    lines = _lines(why_deps.out.getvalue())
    assert "rule: fake.rule" in lines
    assert "decision: deny" in lines
    assert "chain: audit.jsonl event 1 of 1 (seq 0); chain verifies" in lines


def test_why_is_not_a_subcommand_of_harness() -> None:
    top = argparse.ArgumentParser(prog="crossguard")
    subcommands = top.add_subparsers(dest="command", required=True)
    register(subcommands)

    with pytest.raises(SystemExit):
        top.parse_args(["harness", "why", "x"])
