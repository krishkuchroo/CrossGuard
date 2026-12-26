"""What the hook writes down so that a failure of the harness is not taken for a decision."""

from __future__ import annotations

import io
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from crossguard_harness import hook
from crossguard_harness.environment import ROOT_SESSION_VAR
from crossguard_harness.hook_config import HookConfig
from crossguard_testkit.fake_pdp import FakePDP

EventFactory = Callable[..., bytes]


def _lines(config: HookConfig, name: str) -> list[dict[str, object]]:
    path = Path(config.session_dir, name)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _main(config: HookConfig, event: bytes, monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setenv(ROOT_SESSION_VAR, "root-1")
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(event)))
    return hook.main(["--session-dir", config.session_dir])


def test_a_call_id_is_kept_with_the_number_the_decision_point_records(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    pdp = FakePDP()
    for event in (
        event_bytes("Bash", {"command": "ls"}, tool_use_id="call-a"),
        event_bytes("Bash", {"command": "ls"}),
        event_bytes("Bash", {"command": "ls"}, tool_use_id="call-c"),
    ):
        hook.run_hook(
            event,
            session_dir=hook_config.session_dir,
            environ={ROOT_SESSION_VAR: "root-1"},
            client_factory=lambda _config: pdp,
        )
    assert [request.seq for request, _ in pdp.calls] == [0, 1, 2]
    assert _lines(hook_config, hook.HOOK_CALLS_NAME) == [
        {"answered": False, "seq": 0, "session_id": "session-1", "tool_use_id": "call-a"},
        {"answered": False, "seq": 2, "session_id": "session-1", "tool_use_id": "call-c"},
    ]


def test_the_answer_is_noted_after_it_is_out_and_not_when_it_is_not(
    hook_config: HookConfig, event_bytes: EventFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    def answered() -> list[object]:
        return [line["answered"] for line in _lines(hook_config, hook.HOOK_CALLS_NAME)]

    event = event_bytes("Bash", {"command": "ls"}, tool_use_id="call-a")
    assert _main(hook_config, event, monkeypatch) == 2
    assert answered() == [False, True]

    def stopped(_result: object) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(hook, "_emit", stopped)
    with pytest.raises(KeyboardInterrupt):
        _main(hook_config, event_bytes("Bash", {}, tool_use_id="call-b"), monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        _main(hook_config, event, monkeypatch)
    assert answered() == [False, True, False]


def test_without_a_decision_point_a_deny_and_a_passed_read_both_leave_a_line(
    hook_config: HookConfig, event_bytes: EventFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean = os.path.join(hook_config.workspace_root, "clean.txt")
    assert _main(hook_config, event_bytes("Bash", {"command": "ls"}), monkeypatch) == 2
    assert _main(hook_config, event_bytes("Read", {"file_path": clean}), monkeypatch) == 0
    assert _lines(hook_config, hook.HOOK_ERRORS_NAME) == [
        {"rule_id": hook.RULE_PDP_UNAVAILABLE},
        {"rule_id": hook.RULE_PDP_UNAVAILABLE},
    ]


def test_an_unexpected_error_denies_and_leaves_a_line(
    hook_config: HookConfig, event_bytes: EventFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("placeholder")

    monkeypatch.setattr(hook, "run_hook", broken)
    assert _main(hook_config, event_bytes("Bash", {"command": "ls"}), monkeypatch) == 2
    assert _lines(hook_config, hook.HOOK_ERRORS_NAME) == [{"rule_id": hook.RULE_INTERNAL_ERROR}]


def test_a_log_that_cannot_be_written_does_not_change_the_answer(
    hook_config: HookConfig, event_bytes: EventFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.mkdir(os.path.join(hook_config.session_dir, hook.HOOK_ERRORS_NAME))
    assert _main(hook_config, event_bytes("Bash", {"command": "ls"}), monkeypatch) == 2
