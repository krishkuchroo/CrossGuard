"""The checks of a developer's machine, against fakes and files in a temporary directory."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from pathlib import Path

import pytest

from crossguard_preflight.core import DEFAULT_SECONDS, Finding, as_json, render, run_checks
from crossguard_preflight.host import SECRET_FILES, host_checks, secrets_dir
from crossguard_preflight.machine import GB, GIB
from crossguard_preflight.parts import (
    COMMAND_SECONDS,
    command_version,
    docker_daemon,
    local_model,
    reachable,
    secret_file,
    shown_address,
)
from crossguard_preflight.probes import CommandResult, Probes
from crossguard_preflight.testing import fake_probes


def findings(secrets_dir: Path, probes: Probes) -> dict[str, Finding]:
    results = run_checks(host_checks(secrets_dir, probes=probes))
    return {result.name: result.finding for result in results}


def fill(folder: Path, text: str) -> None:
    for name in SECRET_FILES:
        (folder / name).write_text(text, encoding="utf-8")
        (folder / name).chmod(0o600)


def test_a_complete_machine_has_no_problem_and_no_secret_is_shown(tmp_path: Path) -> None:
    marker = secrets.token_hex(16)
    fill(tmp_path, marker)
    results = run_checks(host_checks(tmp_path, probes=fake_probes()))
    assert {r.finding.status for r in results} == {"ok", "skipped"}
    assert marker not in render(results) + as_json(results)
    assert str(tmp_path / "github-app.pem") in render(results)


def test_a_secret_file_others_can_read_is_a_failure_that_shows_no_content(tmp_path: Path) -> None:
    marker = secrets.token_hex(16)
    fill(tmp_path, marker)
    path = tmp_path / "postgres-password"
    path.chmod(0o644)
    results = run_checks(host_checks(tmp_path, probes=fake_probes()))
    found = {r.name: r.finding for r in results}["postgres-password"]
    assert found.status == "fail"
    assert str(path) in found.what
    assert found.fix == f"chmod 600 {path}"
    assert marker not in render(results) + as_json(results)
    path.chmod(0o400)
    assert findings(tmp_path, fake_probes())["postgres-password"].status == "ok"


def test_missing_and_empty_secret_files_come_with_the_way_to_make_them(tmp_path: Path) -> None:
    fill(tmp_path, "x")
    (tmp_path / "github-webhook-secret").write_text("\n", encoding="utf-8")
    (tmp_path / "claude-code-oauth-token").unlink()
    (tmp_path / "grafana-otlp-auth").unlink()
    found = findings(tmp_path, fake_probes())
    assert found["github-webhook-secret"].status == "fail"
    assert "openssl rand -hex 32" in found["github-webhook-secret"].fix
    assert found["claude-code-oauth-token"].status == "fail"
    assert "claude setup-token" in found["claude-code-oauth-token"].fix
    assert found["grafana-otlp-auth"].status == "warn"
    for path in tmp_path.iterdir():
        path.unlink()
    found = findings(tmp_path, fake_probes())
    for name in SECRET_FILES:
        fix = found[name].fix
        assert fix.startswith("umask 077") or fix.endswith(f"chmod 600 {tmp_path / name}"), name


def test_the_secrets_directory_can_be_named(tmp_path: Path) -> None:
    assert secrets_dir({}, tmp_path) == tmp_path / ".config" / "crossguard"
    assert secrets_dir({"CROSSGUARD_SECRETS_DIR": "/srv/s"}, tmp_path) == Path("/srv/s")


def test_a_file_without_the_owner_rule_and_a_directory(tmp_path: Path) -> None:
    path = tmp_path / "token"
    path.write_text("x", encoding="utf-8")
    path.chmod(0o644)
    assert secret_file("t", path, make="m", owner_only=False).run().status == "ok"
    assert secret_file("t", tmp_path, make="m", owner_only=False).run().status == "fail"


@pytest.mark.parametrize(("memory", "status"), [(5.4, "fail"), (5.5, "ok")])
def test_the_docker_memory_limit(memory: float, status: str) -> None:
    probes = fake_probes(docker_memory=int(memory * GIB))
    assert docker_daemon(probes).run().status == status


def test_a_docker_daemon_that_is_not_running_is_a_failure() -> None:
    for answer in (CommandResult(1, ""), CommandResult(0, "0\n"), CommandResult(None, "")):

        def run(argv: Sequence[str], seconds: float, answer: CommandResult = answer) -> object:
            return answer

        probes = fake_probes(run=run)  # pyright: ignore[reportArgumentType]
        assert docker_daemon(probes).run().status == "fail"


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (CommandResult(0, "v2.24.0-desktop.1\n"), "ok"),
        (CommandResult(0, "2.23.9"), "fail"),
        (CommandResult(0, "no number, private-detail"), "fail"),
        (CommandResult(1, "2.30.0"), "fail"),
        (CommandResult(None, "", missing=True), "fail"),
        (CommandResult(None, "", timed_out=True), "fail"),
    ],
)
def test_a_version_is_read_and_compared(answer: CommandResult, status: str) -> None:
    check = command_version(
        "tool",
        ("tool", "version"),
        minimum=(2, 24, 0),
        fix="update it",
        probes=fake_probes(run=lambda argv, seconds: answer),
    )
    found = check.run()
    assert found.status == status
    assert "private-detail" not in found.what


def test_a_busy_machine_is_not_taken_for_a_broken_tool() -> None:
    def slow(needs: float) -> Finding:
        def run(argv: Sequence[str], seconds: float) -> CommandResult:
            late = seconds < needs
            return CommandResult(None if late else 0, "" if late else "1.2.3", timed_out=late)

        probes = fake_probes(run=run)
        return command_version("tool", ("tool", "version"), fix="get it", probes=probes).run()

    # four workers that start together: ten times what semgrep takes on an idle machine
    assert slow(needs=40).status == "ok"
    found = slow(needs=float("inf"))
    assert found.status == "fail"
    assert "`tool version`" in found.fix
    assert found.fix.endswith("get it")
    # the program's own limit ends first, so that the finding names the program
    assert DEFAULT_SECONDS > COMMAND_SECONDS


def test_reachable_shows_host_and_port() -> None:
    asked: list[tuple[str, int]] = []

    def connect(host: str, port: int, seconds: float) -> bool:
        asked.append((host, port))
        return port == 1

    probes = fake_probes(connect=connect)
    assert reachable("x", "temporal:1", fix="f", probes=probes).run().status == "ok"
    assert reachable("x", "[::1]:2", fix="f", probes=probes).run().status == "fail"
    assert asked == [("temporal", 1), ("::1", 2)]
    assert reachable("x", "no-port", fix="f", probes=probes).run().status == "fail"
    assert shown_address("http://user:word@proxy.example:3128/x?y") == "proxy.example:3128"


# ---------------------------------------------------------------- the local model


def test_without_an_address_ollama_is_not_asked() -> None:
    asked: list[str] = []

    def get_json(url: str, seconds: float) -> object:
        asked.append(url)
        return {"models": [{"name": "small:latest", "size": 2 * GB}]}

    probes = fake_probes(get_json=get_json, available_memory=lambda: 8 * GB)
    found = local_model(None, "small", probes).run()
    assert found.status == "skipped"
    assert "no local model" in found.what
    assert asked == []
    assert local_model("http://127.0.0.1:11434/", "small", probes).run().status == "ok"
    assert asked == ["http://127.0.0.1:11434/api/tags"]


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ({"models": [{"name": "m", "size": 7 * GB}]}, "smaller model"),
        ({"models": [{"name": "other", "size": 1}]}, "ollama pull m"),
        ({"models": [{"name": "m"}]}, "ollama list"),
        ({"unexpected": 1}, "ollama serve"),
        ([], "ollama serve"),
    ],
)
def test_a_local_model_that_does_not_fit_or_is_not_there_is_a_warning(
    answer: object, expected: str
) -> None:
    probes = fake_probes(get_json=lambda url, seconds: answer, available_memory=lambda: 8 * GB)
    found = local_model("http://127.0.0.1:11434", "m", probes).run()
    assert found.status == "warn"
    assert expected in found.fix


def test_an_ollama_that_does_not_answer_is_a_warning() -> None:
    def refuse(url: str, seconds: float) -> object:
        raise OSError("private-detail")

    found = local_model("http://127.0.0.1:11434", "m", fake_probes(get_json=refuse)).run()
    assert found.status == "warn"
    assert "private-detail" not in found.what
