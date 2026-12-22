"""The whole run against the real service in this process: a handful of reviews, no Temporal.

What is asserted is that nothing is lost or hidden, never how fast it was.
"""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest

import crossguard_loadtest.cli as cli
import crossguard_loadtest.send as send
from crossguard_contracts import Verdict
from crossguard_loadtest.addresses import address_problem
from crossguard_loadtest.fake_github import create_fake_app
from crossguard_loadtest.loopback import loopback
from crossguard_loadtest.send import Delivery, ending_of
from crossguard_loadtest.stub_model import MODEL_ID, StubModel
from crossguard_loadtest.synthetic import World
from crossguard_loadtest.testing import Rig, running, write_config
from crossguard_pipeline import LLMError, LLMRequest

COMMIT = "0123456"


def loadtest(*words: str) -> int:
    parser = argparse.ArgumentParser()
    cli.add_arguments(parser)
    return cli.run(parser.parse_args(words))


def send_four(config: Path, api_url: str, out: Path, *more: str, deadline: str = "30") -> int:
    return loadtest(
        *("run", "--config", str(config), "--api-url", api_url, "--count", "4"),
        *("--deadline", deadline, "--commit", COMMIT, "--out", str(out), *(more or ("--burst",))),
    )


def measured(out: Path) -> dict[str, Any]:
    found: dict[str, Any] = json.loads((out / "measurement.json").read_text())
    return found


@pytest.fixture(scope="module")
def rig(tmp_path_factory: pytest.TempPathFactory) -> Generator[Rig]:
    """One service for the tests that only send; each of them opens pull requests of its own."""
    folder = tmp_path_factory.mktemp("service")
    (folder / "no-programs").mkdir()
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PATH", str(folder / "no-programs"))
        with running(World(repositories=2, pulls=8), folder) as made:
            yield made


@pytest.mark.parametrize("arrival", [("--burst",), ("--rate", "50")], ids=["burst", "rate"])
def test_four_reviews_are_measured_and_accounted_for(
    rig: Rig, tmp_path: Path, arrival: tuple[str, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "results"
    assert send_four(rig.config_path, rig.api_url, out, *arrival) == 0
    assert capsys.readouterr().out.startswith("4 webhooks: 4 finished")
    found = measured(out)
    assert sum(found["outcomes"]["finished"].values()) == found["n"] == 4
    assert found["ended_by_service"] == 0
    assert found["unknown_github_paths"] == 0
    assert found["temporal"] is None
    assert len(found["conclusion_seconds"]) == len(found["check_run_seconds"]) == 4
    pairs = zip(found["check_run_seconds"], found["conclusion_seconds"], strict=True)
    assert all(0 < created <= concluded for created, concluded in pairs)
    text = (out / "report.md").read_text()
    assert "n = 4" in text
    assert "single machine, memory-bound" in text
    assert "The model stub was never called" in text

    # the saved measurement gives the same report again, and is not overwritten
    assert loadtest("report", "--input", str(out / "measurement.json"), "--out", str(tmp_path)) == 0
    assert (tmp_path / "report.md").read_text() == text
    assert send_four(rig.config_path, rig.api_url, out) == 2


def test_with_a_deadline_of_zero_every_review_is_named_as_unfinished(
    rig: Rig, tmp_path: Path
) -> None:
    out = tmp_path / "results"
    assert send_four(rig.config_path, rig.api_url, out, deadline="0") == 0
    unfinished = measured(out)["outcomes"]["unfinished"]
    assert len(set(unfinished)) == 4
    text = (out / "report.md").read_text()
    assert all(f"`{run_id}`" in text for run_id in unfinished)
    assert "Not every review finished" in text


def test_a_run_needs_enough_pull_requests(
    rig: Rig, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    words = ("run", "--config", str(rig.config_path), "--api-url", rig.api_url, "--burst")
    more = ("--count", "17", "--deadline", "1", "--commit", COMMIT, "--out", str(tmp_path / "o"))
    assert loadtest(*words, *more) == 2
    assert "pull requests left" in capsys.readouterr().err


def test_a_wrong_secret_gives_four_refused_deliveries(tmp_path: Path) -> None:
    with running(World(repositories=1, pulls=4), tmp_path) as rig:
        rig.secret_path.write_text("another secret", encoding="utf-8")
        assert send_four(rig.config_path, rig.api_url, tmp_path / "results") == 0
        assert rig.fake("check-runs") == []
    outcomes = measured(tmp_path / "results")["outcomes"]
    assert outcomes["refused"] == {"401 bad_signature": 4}


# ---------------------------------------------------------------- the run does not begin


def test_another_address_than_the_fake_is_refused_before_the_secret_is_read(
    rig: Rig, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    world = World(repositories=1, pulls=4)
    # the service itself is on loopback too, but it is not the fake
    for address in ("https://api.github.com", "http://api.github.com", rig.api_url):
        config = write_config(tmp_path, world, address)
        (tmp_path / "webhook-secret").unlink()
        assert send_four(config, rig.api_url, tmp_path / "results") == 2
        said = capsys.readouterr().err
        assert "github_api_url" in said
        assert "webhook_secret_file" not in said
    # control: with the right address the missing secret is what stops the run
    config = write_config(tmp_path, world, rig.fake_url)
    (tmp_path / "webhook-secret").unlink()
    assert send_four(config, rig.api_url, tmp_path / "results") == 2
    assert "webhook_secret_file" in capsys.readouterr().err


def test_a_fake_that_the_service_never_asked_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(send, "ASKED_WITHIN", 0.0)
    world = World(repositories=1, pulls=4)
    with loopback(create_fake_app(world)) as address:
        config = write_config(tmp_path, world, address)
        assert send_four(config, "http://127.0.0.1:9", tmp_path / "results") == 2
    assert "has not asked the fake" in capsys.readouterr().err


def test_a_report_does_not_go_into_a_repository(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".git").mkdir()
    out = tmp_path / "deep" / "results"
    assert send_four(tmp_path / "missing.toml", "http://127.0.0.1:9", out) == 2
    assert "git work tree" in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("http://127.0.0.1:8480", True),
        ("http://[::1]:8480/", True),
        ("http://fake-github:8480", True),
        ("https://fake-github:8480", False),
        ("http://api.github.com", False),
        ("http://192.168.1.5:8480", False),
        ("http://2130706433:8480", False),
        ("http://user@api:8080", False),
        ("http://api:8080/path", False),
        ("http://api:port", False),
        ("api:8080", False),
    ],
)
def test_only_this_machine_or_a_container_network(url: str, allowed: bool) -> None:
    assert (address_problem(url) is None) is allowed


def test_the_fake_listens_on_loopback_unless_it_is_in_a_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    started: list[str] = []

    def serve(app: object, *, host: str, **_more: object) -> None:
        del app
        started.append(host)

    monkeypatch.setattr("uvicorn.run", serve)
    monkeypatch.setattr(cli, "CONTAINER_MARK", tmp_path / "mark")
    assert loadtest("fake-github") == 0
    assert "FAKE" in capsys.readouterr().out
    assert loadtest("fake-github", "--host", "0.0.0.0") == 2
    assert loadtest("fake-github", "--host", "0.0.0.0", "--container-network") == 2
    (tmp_path / "mark").touch()
    assert loadtest("fake-github", "--host", "0.0.0.0", "--container-network") == 0
    assert started == ["127.0.0.1", "0.0.0.0"]


# ---------------------------------------------------------------- how one review ended


def check_run(
    run_id: str, conclusion: str | None, *, at: float = 105.0, summary: str = ""
) -> dict[str, Any]:
    done = conclusion is not None
    return {
        "external_id": run_id,
        "status": "completed" if done else "in_progress",
        "conclusion": conclusion,
        "created_at": 101.0,
        "completed_at": at if done else None,
        "summary": summary,
    }


DELIVERY = Delivery("a" * 40, 100.0, 0.1, 202, "accepted", "own")


def test_how_a_review_ended() -> None:
    def ended(*runs: dict[str, Any]) -> tuple[str, bool]:
        ending, final = ending_of(DELIVERY, runs, 10.0)
        return ending.kind, final

    assert ended(check_run("own", "success")) == ("finished", True)
    assert ended(check_run("own", "success", at=110.5)) == ("unfinished", False)
    assert ended(check_run("own", None)) == ("unfinished", False)
    assert ended() == ("unfinished", False)
    assert ended(check_run("own", "cancelled")) == ("without_result", True)
    # another attempt is still at work on this head
    assert ended(check_run("own", "cancelled"), check_run("next", None)) == (
        "without_result",
        False,
    )
    taken_over, final = ending_of(
        DELIVERY, [check_run("own", "cancelled"), check_run("next", "failure")], 10.0
    )
    assert (taken_over.kind, taken_over.other_attempt, final) == ("finished", True, True)
    gave_up = "CrossGuard could not finish this run (OSError)."
    assert ending_of(DELIVERY, [check_run("own", "failure", summary=gave_up)], 10.0)[0].gave_up
    assert not ending_of(DELIVERY, [check_run("own", "failure", summary="## Why")], 10.0)[0].gave_up


# ---------------------------------------------------------------- the stub model


def test_the_stub_model_answers_verdicts_only_and_survives_a_failed_count() -> None:
    calls: list[str] = []

    def failing() -> None:
        calls.append("called")
        raise OSError

    def request(purpose: Any) -> LLMRequest:
        return LLMRequest(purpose, "", "", {}, "some-model")

    stub = StubModel(0.0, failing)
    answer = stub.complete(request("verdict"))
    assert Verdict.model_validate_json(answer.raw_output) == Verdict()
    assert answer.model_id == MODEL_ID
    with pytest.raises(LLMError):
        stub.complete(request("patch"))
    assert len(calls) == 2


def test_the_stub_worker_runs_the_start_checks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN_FILE", raising=False)
    config = tmp_path / "worker.toml"
    config.write_text(
        'temporal_address = "127.0.0.1:1"\n'
        f'checkouts_root = "{tmp_path}"\n'
        'queues = ["llm"]\n'
        f'state_db = "{tmp_path / "state.db"}"\n'
        f'audit_db = "{tmp_path / "audit.db"}"\n'
    )
    assert loadtest("stub-worker", "--config", str(config), "--delay", "0") == 1
    said = capsys.readouterr().err
    assert "temporal" in said
    assert "not started" in said
    words = ("--delay", "0", "--fake-url", "https://api.github.com")
    assert loadtest("stub-worker", "--config", str(config), *words) == 2


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("CROSSGUARD_TEST_TEMPORAL_ADDRESS"),
    reason="CROSSGUARD_TEST_TEMPORAL_ADDRESS does not name a running Temporal server",
)
def test_a_real_server_tells_its_backlog() -> None:
    """WRITTEN AND NEVER EXECUTED: there was no Temporal server to ask."""
    import asyncio
    import time

    from crossguard_loadtest.temporal_stats import BacklogWatch
    from crossguard_worker.serving import connect_client

    async def ask() -> BacklogWatch:
        address = os.environ["CROSSGUARD_TEST_TEMPORAL_ADDRESS"]
        watch = BacklogWatch(await connect_client(address, "default"))
        await watch.once(time.monotonic())
        return watch

    watch = asyncio.run(ask())
    assert watch.missed == 0
    assert all(len(samples) == 1 for samples in watch.samples.values())
