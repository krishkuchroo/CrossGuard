"""Wiring for one session: the hook registration, the two config files and the PDP child.

``prepare_policy_session`` writes ``hook.json`` and ``pdp.json`` into the session directory and
returns the ``hooks`` entry for the generated settings. ``PdpService`` runs the policy decision
point as a ``SessionService``: it starts it with an empty environment, returns only once the
socket accepts a connection, and stops it with SIGTERM.

The hook and the PDP run outside the sandbox with the user's rights, so their code and the
policy pack must not be somewhere the agent can write (D-21).
"""

from __future__ import annotations

import os
import re
import signal
import socket
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from crossguard_contracts import Manifest, PolicyMode

from .base import HarnessError
from .hook_config import HookConfig, write_hook_config
from .install import SessionDir
from .own_git import GitPlace
from .paths import is_within
from .pdp_config import PdpConfig, write_pdp_config
from .policy_bundle import bundle_version, check_policy_dir
from .policy_engine import ProfileFacts
from .profile import select_profile

HOOK_MODULE = "crossguard_harness.hook"
HOOK_AFTER_MODULE = "crossguard_harness.hook_after"
PDP_MODULE = "crossguard_harness.pdp"
HOOK_TIMEOUT_SECONDS = 10
HOOK_AFTER_TIMEOUT_SECONDS = 5
PDP_START_TIMEOUT_SECONDS = 5.0
PDP_STOP_TIMEOUT_SECONDS = 3.0
PDP_LOG_NAME = "pdp.log"

_POLL_SECONDS = 0.05
_SHORT_FLAGS = re.compile(r"^-[A-Za-z]+$")


def hook_registration(python: str, session_dir: str) -> dict[str, object]:
    """The ``hooks`` entry of the session settings: every tool call goes through the hook.

    After a call a second one says that it ran, which is how a person's yes is known.

    ``-I`` keeps the workspace off ``sys.path``: the hook runs with the workspace as its
    working directory.
    """
    after = [
        {
            "matcher": "*",
            "hooks": [
                {
                    "type": "command",
                    "command": python,
                    "args": ["-I", "-m", HOOK_AFTER_MODULE, "--session-dir", session_dir],
                    "timeout": HOOK_AFTER_TIMEOUT_SECONDS,
                }
            ],
        }
    ]
    return {
        "PostToolUse": after,
        "PostToolUseFailure": after,
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": python,
                        "args": ["-I", "-m", HOOK_MODULE, "--session-dir", session_dir],
                        "timeout": HOOK_TIMEOUT_SECONDS,
                        "onFailure": "block",
                    }
                ],
            }
        ],
    }


def hook_registration_shape() -> dict[str, object]:
    """The registration without session-specific values; an input of the sandbox digest."""
    return hook_registration("<python>", "<session-dir>")


def is_headless(passthrough: Sequence[str]) -> bool:
    """True when the pass-through arguments ask for a print run.

    Conservative on purpose: a wrong "headless" only turns a prompt into a deny.
    """
    for token in passthrough:
        if token == "--print" or token.startswith("--print="):
            return True
        if _SHORT_FLAGS.fullmatch(token) is not None and "p" in token:
            return True
    return False


_RESUME_FLAGS = ("--continue", "--resume", "--from-pr", "--teleport", "--fork-session")


def resumes_conversation(passthrough: Sequence[str]) -> bool:
    """True when the arguments may ask for an earlier conversation.

    Conservative as well: a wrong yes only means that a person is asked earlier.
    """
    for token in passthrough:
        if token.startswith("--"):
            if token.partition("=")[0] in _RESUME_FLAGS:
                return True
        elif token.startswith("-") and {"c", "r"} & set(token):
            return True
    return False


def check_harness_outside_workspace(
    workspace: str, *, python: str, package_dir: str, policy_dir: str
) -> None:
    """Refuse when the hook interpreter, the harness package or the policy pack is writable
    by the session because it lies inside the workspace."""
    candidates = (
        ("the hook interpreter", os.path.abspath(python)),
        ("the hook interpreter", os.path.realpath(python)),
        ("the harness package", package_dir),
        ("the policy directory", policy_dir),
    )
    for what, path in candidates:
        if is_within(path, workspace):
            raise HarnessError(
                f"{what} {path!r} is inside the workspace {workspace!r}",
                remedy="install the harness and keep the policy pack outside the repository "
                "the session works in",
            )


@dataclass(frozen=True)
class PolicySession:
    hook_config: HookConfig
    pdp_config: PdpConfig
    hooks: dict[str, object]


def prepare_policy_session(
    *,
    session: SessionDir,
    workspace: str,
    manifest: Manifest,
    manifest_digest: str,
    profile_name: str,
    root_session: str,
    mode: PolicyMode,
    headless: bool,
    policy_dir: str,
    opa_path: str,
    git_path: str | None,
    python: str,
    git_place: GitPlace | None,
    resumed: bool = False,
    git_is_closed: bool = False,
) -> PolicySession:
    """Write ``hook.json`` and ``pdp.json`` and return the hook registration."""
    agent = select_profile(manifest, profile_name)
    session_dir = os.path.realpath(session.path)
    secret_paths = tuple(manifest.secret_paths)
    protected_files = tuple(manifest.effective_protected_files())
    real_policy_dir = check_policy_dir(policy_dir, workspace_root=workspace)
    hook_config = HookConfig(
        config_version=1,
        session_dir=session_dir,
        workspace_root=workspace,
        profile=profile_name,
        manifest_digest=manifest_digest,
        socket_path=session.socket_path,
        headless=headless,
        secret_paths=secret_paths,
        protected_files=protected_files,
        egress_allowlist=tuple(agent.egress_allowlist),
        git_path=git_path,
        git_is_closed=git_is_closed,
        git_place=git_place,
    )
    pdp_config = PdpConfig(
        config_version=1,
        session_dir=session_dir,
        workspace_root=workspace,
        root_session=root_session,
        profile=profile_name,
        manifest_digest=manifest_digest,
        mode=mode,
        headless=headless,
        policy_dir=real_policy_dir,
        policy_bundle_version=bundle_version(real_policy_dir),
        opa_path=opa_path,
        secret_paths=secret_paths,
        protected_files=protected_files,
        profile_facts=ProfileFacts.from_agent_profile(agent),
        resumed=resumed,
    )
    write_hook_config(hook_config)
    write_pdp_config(pdp_config)
    return PolicySession(
        hook_config=hook_config,
        pdp_config=pdp_config,
        hooks=hook_registration(python, session_dir),
    )


@dataclass(frozen=True)
class PdpServiceSpec:
    python: str
    session_dir: str
    policy_dir: str
    socket_path: str


class PdpService:
    """The policy decision point as a child process of the launcher."""

    name = "policy decision point"

    def __init__(
        self,
        spec: PdpServiceSpec,
        *,
        start_timeout: float = PDP_START_TIMEOUT_SECONDS,
        stop_timeout: float = PDP_STOP_TIMEOUT_SECONDS,
        popen: Callable[..., Any] = subprocess.Popen,
    ) -> None:
        self._spec = spec
        self._start_timeout = start_timeout
        self._stop_timeout = stop_timeout
        self._popen = popen
        self._child: Any = None

    @classmethod
    def from_spec(cls, spec: PdpServiceSpec) -> PdpService:
        return cls(spec)

    @property
    def log_path(self) -> str:
        return os.path.join(self._spec.session_dir, PDP_LOG_NAME)

    def _accepts(self) -> bool:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.5)
        try:
            probe.connect(self._spec.socket_path)
        except OSError:
            return False
        finally:
            probe.close()
        return True

    def _terminate(self) -> None:
        child = self._child
        if child is None or child.poll() is not None:
            return
        child.send_signal(signal.SIGTERM)
        try:
            child.wait(timeout=self._stop_timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()

    def start(self) -> None:
        spec = self._spec
        fd = os.open(
            self.log_path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
            0o600,
        )
        try:
            with os.fdopen(fd, "ab", closefd=False) as log:
                self._child = self._popen(
                    [
                        spec.python,
                        "-I",
                        "-m",
                        PDP_MODULE,
                        "--session-dir",
                        spec.session_dir,
                        "--policy-dir",
                        spec.policy_dir,
                    ],
                    cwd=spec.session_dir,
                    env={"PATH": os.defpath},
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                    start_new_session=True,
                )
        except OSError as error:
            raise HarnessError(
                f"the policy decision point could not be started: {error.strerror}",
                remedy="check that the interpreter named for the hook and the PDP can run",
            ) from error
        finally:
            os.close(fd)
        child = self._child
        deadline = time.monotonic() + self._start_timeout
        while True:
            status = child.poll()
            if status is not None:
                raise HarnessError(
                    f"the policy decision point exited with status {status} before it "
                    f"listened; see {self.log_path}",
                    remedy="fix the cause shown in pdp.log, then run again",
                )
            if self._accepts():
                return
            if time.monotonic() >= deadline:
                self._terminate()
                raise HarnessError(
                    f"the policy decision point did not listen within "
                    f"{self._start_timeout:g} s; see {self.log_path}",
                    remedy="fix the cause shown in pdp.log, then run again",
                )
            time.sleep(_POLL_SECONDS)

    def stop(self) -> None:
        self._terminate()
