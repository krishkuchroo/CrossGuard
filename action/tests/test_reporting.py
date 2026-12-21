"""Check Run posting, the step-summary fallback and what never reaches output, offline.

Every request goes to an ``httpx.MockTransport``; nothing here touches the network. The fake
token is assembled at run time so no token-shaped literal sits in the repository.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from pathlib import Path
from typing import cast

import httpx
import pytest

from crossguard_action import cli
from crossguard_action.ports import ADVISORY_CHECK_NAME
from crossguard_action.report import (
    ADVISORY_NOTICE,
    CheckRunClient,
    neutralise,
    render_summary,
)
from crossguard_contracts import Conclusion
from crossguard_pipeline import CHECK_RUN_NAME, Ports, ReviewContext
from crossguard_testkit.fixtures import load_webhook

CONCLUSIONS = {c.value for c in Conclusion}
FAKE_TOKEN = "".join(["gh", "s_", "Qz4", "k9" * 8, "W1"])
SHA = "1111111111111111111111111111111111111111"
CHECK_RUN_ID = 4242


class Recorder:
    """A ``MockTransport`` handler that records requests and answers by method."""

    def __init__(self, post_status: int = 201, patch_status: int = 200) -> None:
        self.requests: list[httpx.Request] = []
        self._post_status = post_status
        self._patch_status = patch_status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.method == "POST":
            body: dict[str, object] = (
                {"id": CHECK_RUN_ID} if self._post_status < 300 else {"message": FAKE_TOKEN}
            )
            return httpx.Response(self._post_status, json=body)
        return httpx.Response(self._patch_status, json={"message": FAKE_TOKEN})

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


def _event_file(tmp_path: Path, edit: Callable[[dict[str, object]], None] | None = None) -> Path:
    event = cast("dict[str, object]", json.loads(json.dumps(load_webhook())))
    if edit is not None:
        edit(event)
    path = tmp_path / "event.json"
    path.write_text(json.dumps(event), encoding="utf-8")
    return path


def _environ(tmp_path: Path, **extra: str) -> dict[str, str]:
    return {
        "GITHUB_EVENT_NAME": "pull_request",
        "RUNNER_TEMP": str(tmp_path / "runner-temp"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "step-summary.md"),
        **extra,
    }


def _args(event: Path, fail_on: str = "failure") -> argparse.Namespace:
    return argparse.Namespace(event=event, manifest=None, fail_on=fail_on)


def _conclusion(out: str) -> Conclusion:
    last = out.rstrip().splitlines()[-1]
    assert last.startswith("conclusion: ")
    assert last.removeprefix("conclusion: ") in CONCLUSIONS
    return Conclusion(last.removeprefix("conclusion: "))


def _fork(event: dict[str, object]) -> None:
    pull_request = cast("dict[str, object]", event["pull_request"])
    head = cast("dict[str, object]", pull_request["head"])
    cast("dict[str, object]", head["repo"])["id"] = 987654


def test_same_repository_with_a_token_creates_and_concludes_the_advisory_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder = Recorder()
    environ = _environ(tmp_path, GITHUB_TOKEN=FAKE_TOKEN, GITHUB_API_URL="https://api.example.test")
    code = cli.run(_args(_event_file(tmp_path)), environ=environ, transport=recorder.transport)
    out = capsys.readouterr().out
    conclusion = _conclusion(out)

    assert [r.method for r in recorder.requests] == ["POST", "PATCH"]
    post, patch = recorder.requests
    repo = "example-org/acme-ledger"
    assert post.url.host == patch.url.host == "api.example.test"
    assert post.url.path == f"/repos/{repo}/check-runs"
    assert patch.url.path == f"/repos/{repo}/check-runs/{CHECK_RUN_ID}"
    created = json.loads(post.content)
    assert created["name"] == ADVISORY_CHECK_NAME
    assert created["name"] != CHECK_RUN_NAME
    assert created["head_sha"] == SHA
    assert created["status"] == "in_progress"
    concluded = json.loads(patch.content)
    assert concluded["status"] == "completed"
    assert concluded["conclusion"] == conclusion.value
    assert concluded["output"]["summary"].startswith(ADVISORY_NOTICE)
    assert "(advisory)" in concluded["output"]["title"]
    assert post.headers["authorization"].startswith("Bearer ")
    assert patch.headers["authorization"].startswith("Bearer ")
    assert code == cli.exit_code(conclusion, "failure", unexpected_calls=0)
    assert "posted as CrossGuard (advisory)" in out


def test_a_fork_gets_the_step_summary_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder = Recorder()
    environ = _environ(tmp_path, GITHUB_TOKEN=FAKE_TOKEN)
    event = _event_file(tmp_path, _fork)
    code = cli.run(_args(event), environ=environ, transport=recorder.transport)
    out = capsys.readouterr().out
    assert recorder.requests == []
    assert code == cli.exit_code(_conclusion(out), "failure", unexpected_calls=0)
    summary = Path(environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert summary.startswith(ADVISORY_NOTICE)
    assert "fork" in out


@pytest.mark.parametrize("status", [403, 404])
def test_a_refused_check_run_falls_back_to_the_summary(
    status: int, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder = Recorder(post_status=status)
    environ = _environ(tmp_path, GITHUB_TOKEN=FAKE_TOKEN)
    code = cli.run(_args(_event_file(tmp_path)), environ=environ, transport=recorder.transport)
    captured = capsys.readouterr()
    assert [r.method for r in recorder.requests] == ["POST"]
    assert f"HTTP {status}" in captured.out
    assert code == cli.exit_code(_conclusion(captured.out), "failure", unexpected_calls=0)
    summary = Path(environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert summary.startswith(ADVISORY_NOTICE)
    for text in (captured.out, captured.err, summary):
        assert FAKE_TOKEN not in text


def test_a_failed_conclude_changes_nothing_about_the_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder = Recorder(patch_status=500)
    environ = _environ(tmp_path, GITHUB_TOKEN=FAKE_TOKEN)
    code = cli.run(_args(_event_file(tmp_path)), environ=environ, transport=recorder.transport)
    captured = capsys.readouterr()
    assert [r.method for r in recorder.requests] == ["POST", "PATCH"]
    assert code == cli.exit_code(_conclusion(captured.out), "failure", unexpected_calls=0)
    assert "HTTP 500" in captured.out
    summary = Path(environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert summary.startswith(ADVISORY_NOTICE)
    assert FAKE_TOKEN not in captured.out + captured.err + summary


def test_a_transport_error_falls_back_without_its_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url} with {FAKE_TOKEN}")

    environ = _environ(tmp_path, GITHUB_TOKEN=FAKE_TOKEN)
    code = cli.run(
        _args(_event_file(tmp_path)), environ=environ, transport=httpx.MockTransport(boom)
    )
    captured = capsys.readouterr()
    assert code == cli.exit_code(_conclusion(captured.out), "failure", unexpected_calls=0)
    assert "transport error" in captured.out
    assert FAKE_TOKEN not in captured.out + captured.err


def test_no_token_means_no_request(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    recorder = Recorder()
    code = cli.run(
        _args(_event_file(tmp_path)), environ=_environ(tmp_path), transport=recorder.transport
    )
    out = capsys.readouterr().out
    assert recorder.requests == []
    assert code == cli.exit_code(_conclusion(out), "failure", unexpected_calls=0)
    assert "no GITHUB_TOKEN" in out


def test_a_plain_http_api_url_means_no_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder = Recorder()
    environ = _environ(tmp_path, GITHUB_TOKEN=FAKE_TOKEN, GITHUB_API_URL="http://api.example.test")
    cli.run(_args(_event_file(tmp_path)), environ=environ, transport=recorder.transport)
    captured = capsys.readouterr()
    assert recorder.requests == []
    assert "api.example.test" not in captured.out
    assert FAKE_TOKEN not in captured.out + captured.err


def test_untrusted_event_text_is_escaped_in_the_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hostile = "![x](http://evil.example/p.png) [go](http://evil.example/) <img src=x>"

    def edit(event: dict[str, object]) -> None:
        cast("dict[str, object]", event["repository"])["full_name"] = f"acme/{hostile}"
        cast("dict[str, object]", event["pull_request"])["body"] = hostile
        cast("dict[str, object]", event["pull_request"])["title"] = hostile

    environ = _environ(tmp_path)
    cli.run(_args(_event_file(tmp_path, edit)), environ=environ)
    out = capsys.readouterr().out
    summary = Path(environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    for text in (summary, out):
        for raw in ("![", "](", "<img", "<b>", "evil.example/p.png)"):
            assert raw not in text
        assert hostile not in text


def test_the_client_hides_its_token_and_refuses_bad_input() -> None:
    recorder = Recorder()
    client = CheckRunClient("https://api.example.test", FAKE_TOKEN, recorder.transport)
    assert FAKE_TOKEN not in repr(client)
    for bad in ("../x/y", "a/b/c", "a b/c", "x"):
        with pytest.raises(Exception, match="invalid repository name"):
            client.create(bad, SHA)
    with pytest.raises(Exception, match="invalid commit sha"):
        client.create("a/b", "main")
    with pytest.raises(Exception, match="invalid check run id"):
        client.conclude("a/b", 0, Conclusion.SUCCESS, "s")
    assert recorder.requests == []
    client.close()


def test_a_redirect_is_not_followed() -> None:
    seen: list[httpx.Request] = []

    def redirect(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(302, headers={"location": "https://elsewhere.example/"})

    client = CheckRunClient("https://api.example.test", FAKE_TOKEN, httpx.MockTransport(redirect))
    with pytest.raises(Exception, match="HTTP 302"):
        client.create("a/b", SHA)
    assert len(seen) == 1
    client.close()


def test_a_run_that_raises_concludes_the_open_check_run_as_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def crashes_after_creating_the_check(ctx: object, ports: object) -> object:
        typed = cast("Ports", ports)
        typed.github.create_check_run(cast("ReviewContext", ctx).pr, CHECK_RUN_NAME)
        raise RuntimeError("stage crashed")

    monkeypatch.setattr(cli, "run_review", crashes_after_creating_the_check)
    recorder = Recorder()
    environ = _environ(tmp_path, GITHUB_TOKEN=FAKE_TOKEN)
    with pytest.raises(RuntimeError):
        cli.run(_args(_event_file(tmp_path)), environ=environ, transport=recorder.transport)
    methods = [request.method for request in recorder.requests]
    assert methods == ["POST", "PATCH"]
    patched = json.loads(recorder.requests[1].content)
    assert patched["status"] == "completed"
    assert patched["conclusion"] == Conclusion.FAILURE.value


def test_a_leading_workflow_command_marker_is_broken_in_untrusted_text() -> None:
    hostile = "::error::x\n  ::stop-commands::tok\nplain :: text"
    for rendered in (neutralise(hostile), render_summary(Conclusion.FAILURE, hostile, ())):
        assert all(not line.lstrip().startswith("::") for line in rendered.splitlines())
    assert "plain :: text" in neutralise(hostile)
