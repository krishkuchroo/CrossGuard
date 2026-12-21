"""The advisory command end to end on the recorded fixture event, offline.

The pipeline's stages are stubs today, so nothing here pins their output: not the banner, the
stage count, the finding count or a fixed conclusion. The properties are the same whatever the
stages become: the conclusion is one of the four values, the exit code agrees with it, the
summary starts with the advisory notice, the model and sandbox are never called and the audit
chain verifies.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

import pytest

from crossguard_action import cli
from crossguard_action.ports import (
    ADVISORY_CHECK_NAME,
    AdvisoryGitHub,
    NeverCalledLLM,
    NeverCalledSandbox,
)
from crossguard_action.report import ADVISORY_NOTICE, neutralise
from crossguard_cli.main import main
from crossguard_contracts import Conclusion
from crossguard_pipeline import (
    CHECK_RUN_NAME,
    LLMError,
    LLMErrorKind,
    LLMRequest,
    PatchSandboxRequest,
    PullRequestRef,
)
from crossguard_testkit.fixtures import PULL_REQUEST_OPENED, load_webhook

CONCLUSIONS = {c.value for c in Conclusion}


def _last_conclusion(out: str) -> Conclusion:
    last = out.rstrip().splitlines()[-1]
    assert last.startswith("conclusion: ")
    value = last.removeprefix("conclusion: ")
    assert value in CONCLUSIONS
    return Conclusion(value)


@pytest.fixture
def action_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The GitHub Actions environment for one run; returns the step summary path."""
    summary = tmp_path / "step-summary.md"
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path / "runner-temp"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    return summary


def test_the_fixture_run_agrees_with_its_conclusion(
    action_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["advisory", "--event", str(PULL_REQUEST_OPENED)])
    conclusion = _last_conclusion(capsys.readouterr().out)
    assert code == cli.exit_code(conclusion, "failure", unexpected_calls=0)
    assert code in (0, 1)


def test_fail_on_never_exits_zero(action_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["advisory", "--event", str(PULL_REQUEST_OPENED), "--fail-on", "never"]) == 0
    _last_conclusion(capsys.readouterr().out)


def test_the_step_summary_starts_with_the_advisory_notice(action_env: Path) -> None:
    main(["advisory", "--event", str(PULL_REQUEST_OPENED), "--fail-on", "never"])
    assert action_env.read_text(encoding="utf-8").startswith(ADVISORY_NOTICE)


def test_the_event_defaults_to_the_actions_event_path(
    action_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(PULL_REQUEST_OPENED))
    main(["advisory", "--fail-on", "never"])
    _last_conclusion(capsys.readouterr().out)


def test_no_event_at_all_is_a_usage_error(
    action_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["advisory"]) == 2
    assert "GITHUB_EVENT_PATH" in capsys.readouterr().err


def test_an_unreadable_event_is_a_usage_error(
    action_env: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main(["advisory", "--event", str(bad)]) == 2
    assert "cannot read event" in capsys.readouterr().err


def test_the_model_and_sandbox_are_never_called_and_the_ledger_verifies(
    action_env: Path, tmp_path: Path
) -> None:
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    environ = {
        "GITHUB_EVENT_NAME": "pull_request",
        "RUNNER_TEMP": str(tmp_path / "runner-temp"),
    }
    result = cli.advise(pr, None, environ)
    assert result.llm_calls == 0
    assert result.sandbox_calls == 0
    assert result.audit_ok
    assert result.conclusion.value in CONCLUSIONS
    assert result.summary.startswith(ADVISORY_NOTICE)
    assert list((tmp_path / "runner-temp").glob("crossguard-advisory-*.db"))


def test_a_reused_runner_temp_never_meets_a_finished_chain(tmp_path: Path) -> None:
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    environ = {"RUNNER_TEMP": str(tmp_path)}
    first = cli.advise(pr, None, environ)
    second = cli.advise(pr, None, environ)
    assert first.audit_ok
    assert second.audit_ok
    assert len(list(tmp_path.glob("crossguard-advisory-*.db"))) == 2


def test_the_model_port_refuses_and_counts() -> None:
    llm = NeverCalledLLM()
    request = LLMRequest("verdict", "", "", {}, "none")
    for expected in (1, 2):
        with pytest.raises(LLMError) as raised:
            llm.complete(request)
        assert raised.value.kind is LLMErrorKind.UNAVAILABLE
        assert llm.calls == expected


def test_the_sandbox_port_applies_nothing_and_counts() -> None:
    sandbox = NeverCalledSandbox()
    result = sandbox.run(cast("PatchSandboxRequest", None))
    assert not result.patch_applied
    assert not result.default_branch_tests_passed
    assert sandbox.calls == 1


def test_an_unexpected_call_exits_one_whatever_the_conclusion() -> None:
    for conclusion in Conclusion:
        assert cli.exit_code(conclusion, "never", unexpected_calls=1) == 1
        assert cli.exit_code(conclusion, "failure", unexpected_calls=1) == 1


def test_exit_code_follows_the_conclusion_and_fail_on() -> None:
    for conclusion in Conclusion:
        blocking = conclusion in (Conclusion.FAILURE, Conclusion.ACTION_REQUIRED)
        assert cli.exit_code(conclusion, "failure", unexpected_calls=0) == int(blocking)
        assert cli.exit_code(conclusion, "never", unexpected_calls=0) == 0


def test_eligibility_facts_come_from_the_event_only() -> None:
    event = json.loads(json.dumps(load_webhook()))
    assert event["installation"]
    pr = PullRequestRef.from_pull_request_event(event)
    assert pr.installation_id is not None
    facts = AdvisoryGitHub(None, "test").eligibility_facts(pr)
    assert facts.installation_id is None
    assert facts.write_collaborator_ids == frozenset()
    assert facts.base_repo_id == pr.repo_id
    assert facts.head_repo_id == pr.head_repo_id


def test_the_check_is_named_advisory_never_the_apps_name() -> None:
    assert ADVISORY_CHECK_NAME != CHECK_RUN_NAME
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    github = AdvisoryGitHub(None, "test")
    assert github.create_check_run(pr, CHECK_RUN_NAME) == 0


@pytest.mark.parametrize("name", ["pull_request_target", "schedule", "push", ""])
def test_other_events_exit_two(
    name: str,
    action_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if name:
        monkeypatch.setenv("GITHUB_EVENT_NAME", name)
    else:
        monkeypatch.delenv("GITHUB_EVENT_NAME")
    assert main(["advisory", "--event", str(PULL_REQUEST_OPENED)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert not action_env.exists()


def test_the_base_repository_trigger_is_refused_with_its_reason(
    action_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request_target")
    assert main(["advisory", "--event", str(PULL_REQUEST_OPENED)]) == 2
    assert "on: pull_request" in capsys.readouterr().err


@pytest.mark.xfail(
    strict=True,
    reason="known gap (D-09): the scheduled full scan needs a pipeline entry point that does "
    "not exist",
)
def test_the_scheduled_full_scan_is_not_built(
    action_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    assert main(["advisory", "--fail-on", "never"]) == 0


def test_neutralise_leaves_no_link_or_image_syntax() -> None:
    text = "![pic](http://example.invalid/p.png) and [click](http://example.invalid/) #1 @user"
    out = neutralise(text)
    assert "![" not in out.replace("\\![", "")
    assert "](" not in out.replace("\\](", "")
    assert "\\!\\[pic\\]\\(" in out
    assert "http:\\/\\/" in out
    assert "\\@user" in out
