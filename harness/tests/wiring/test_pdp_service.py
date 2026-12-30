"""``PdpService``: start, readiness, refusal and stop, with the real PDP and stub interpreters."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import Manifest, PolicyMode
from crossguard_harness.base import HarnessError
from crossguard_harness.environment import new_root_session
from crossguard_harness.install import SessionDir, create_session_dir
from crossguard_harness.policy_bundle import default_policy_dir
from crossguard_harness.policy_session import (
    PDP_MODULE,
    PdpService,
    PdpServiceSpec,
    prepare_policy_session,
)
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST


@pytest.fixture
def session(git_workspace: str, harness_home: str) -> SessionDir:
    """A session directory holding hook.json and pdp.json (no opa is needed to start the PDP)."""
    token = new_root_session()
    made = create_session_dir(harness_home, token)
    prepare_policy_session(
        session=made,
        workspace=git_workspace,
        manifest=Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8")),
        manifest_digest="d" * 64,
        profile_name="default",
        root_session=token,
        mode=PolicyMode.ENFORCE,
        headless=False,
        policy_dir=default_policy_dir(),
        opa_path="/opt/fake/opa",
        git_path=None,
        git_place=None,
        python=sys.executable,
    )
    return made


def _spec(session: SessionDir, python: str) -> PdpServiceSpec:
    return PdpServiceSpec(
        python=python,
        session_dir=os.path.realpath(session.path),
        policy_dir=default_policy_dir(),
        socket_path=session.socket_path,
    )


def _connects(path: str) -> bool:
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(1.0)
    try:
        probe.connect(path)
    except OSError:
        return False
    finally:
        probe.close()
    return True


def _stub(directory: Path, name: str, body: str) -> str:
    path = directory / name
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return str(path)


class _Recorder:
    """A ``popen`` that starts the real process and keeps the handle and the call."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.children: list[subprocess.Popen[Any]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.Popen[Any]:
        self.calls.append((argv, kwargs))
        child = subprocess.Popen(argv, **kwargs)
        self.children.append(child)
        return child


def test_the_real_pdp_listens_after_start_and_is_gone_after_stop(session: SessionDir) -> None:
    service = PdpService.from_spec(_spec(session, sys.executable))
    service.start()
    try:
        assert _connects(session.socket_path)
    finally:
        service.stop()
    assert not os.path.exists(session.socket_path)
    service.stop()
    assert os.stat(os.path.join(session.path, "pdp.log")).st_mode & 0o777 == 0o600


def test_a_pdp_that_exits_before_listening_names_the_log(
    session: SessionDir, real_tmp: Path
) -> None:
    service = PdpService(_spec(session, _stub(real_tmp, "exit3", "exit 3")))
    with pytest.raises(HarnessError) as raised:
        service.start()
    assert "pdp.log" in raised.value.message
    assert "status 3" in raised.value.message


def test_a_pdp_that_never_listens_is_terminated_after_the_timeout(
    session: SessionDir, real_tmp: Path
) -> None:
    recorder = _Recorder()
    service = PdpService(
        _spec(session, _stub(real_tmp, "sleeper", "exec sleep 30")),
        start_timeout=0.5,
        popen=recorder,
    )
    with pytest.raises(HarnessError, match="did not listen"):
        service.start()
    assert recorder.children[0].poll() is not None


def test_the_child_gets_only_a_path_a_session_of_its_own_and_the_isolated_module_launch(
    session: SessionDir, real_tmp: Path
) -> None:
    recorder = _Recorder()
    spec = _spec(session, _stub(real_tmp, "exit1", "exit 1"))
    service = PdpService(spec, popen=recorder)
    with pytest.raises(HarnessError):
        service.start()
    (argv, kwargs), *_ = recorder.calls
    assert argv == [
        spec.python,
        "-I",
        "-m",
        PDP_MODULE,
        "--session-dir",
        spec.session_dir,
        "--policy-dir",
        spec.policy_dir,
    ]
    assert kwargs["env"] == {"PATH": os.defpath}
    assert kwargs["cwd"] == spec.session_dir
    assert kwargs["start_new_session"] is True
    assert kwargs["stdin"] == subprocess.DEVNULL


def test_stop_before_start_does_nothing(session: SessionDir) -> None:
    PdpService.from_spec(_spec(session, sys.executable)).stop()
