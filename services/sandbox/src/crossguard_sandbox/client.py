"""``LauncherSandbox``: the worker's ``PatchSandboxPort`` over the launcher's HTTP API.

The worker holds a launcher URL and a bearer token and nothing else: no Docker socket, no Docker
code (a test in this package checks that this module and ``context`` never import the runtime).
``run`` packs the two trees (``context.build_context``), posts them to ``/v1/build``, then asks
``/v1/run`` for one job with ``network`` ``"none"``; the client never sends any other network, a
timeout, an image name or a command of its own choosing beyond the configured test command.

It fails closed. Every error path returns ``FAIL_CLOSED`` (nothing applied, nothing passed, proof
fields unknown, a non-zero exit code): a missing tree, a refused archive, a launcher error or
busy answer (429), a timeout, any non-zero container exit, zero or more than one
``CROSSGUARD_RESULT`` line, JSON that is not an object, a wrongly typed or inconsistent field, a
transport failure. Only a reason code is logged, never patch text, tree contents, the token, test
output or an exception message. ``log_ref`` is the SHA-256 of the runner's log tail; the tail
itself never leaves this module.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

import httpx

from crossguard_pipeline.ports import PatchSandboxRequest, PatchSandboxResult

from .context import ContextError, build_context
from .runner import RESULT_PREFIX

_LOG = logging.getLogger("crossguard_sandbox.client")

FAIL_CLOSED: Final = PatchSandboxResult(
    patch_applied=False,
    default_branch_tests_passed=False,
    proof_failed_before=None,
    proof_passed_after=None,
    exit_code=-1,
    log_ref=None,
)

_IMAGE_ID: Final = re.compile(r"^sha256:[0-9a-f]{64}$")
_RESULT_KEYS: Final = frozenset(
    {
        "patch_applied",
        "default_branch_tests_passed",
        "proof_failed_before",
        "proof_passed_after",
        "exit_code",
        "log_tail",
        "traceparent",
    }
)
_REQUIRED_KEYS: Final = _RESULT_KEYS - {"traceparent"}


class _Refused(Exception):
    """An internal signal carrying a fixed reason code for the log line."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class RunnerResult:
    patch_applied: bool
    default_branch_tests_passed: bool
    proof_failed_before: bool | None
    proof_passed_after: bool | None
    exit_code: int
    log_tail: str


def _optional_bool(value: object) -> bool | None:
    if value is None or isinstance(value, bool):
        return value
    raise ValueError("not a bool or null")


def parse_result(stdout: str) -> RunnerResult | None:
    """The runner's result when ``stdout`` holds exactly one well-formed result line, else
    ``None``. A result that contradicts itself is ``None`` too."""
    lines = [line for line in stdout.split("\n") if line.startswith(RESULT_PREFIX)]
    if len(lines) != 1:
        return None
    try:
        parsed: object = json.loads(lines[0][len(RESULT_PREFIX) :])
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    result = {str(key): value for key, value in cast("dict[object, object]", parsed).items()}
    if not _REQUIRED_KEYS <= set(result) <= _RESULT_KEYS:
        return None
    applied = result["patch_applied"]
    passed = result["default_branch_tests_passed"]
    code = result["exit_code"]
    tail = result["log_tail"]
    if not isinstance(applied, bool) or not isinstance(passed, bool):
        return None
    if not isinstance(code, int) or isinstance(code, bool) or not isinstance(tail, str):
        return None
    try:
        before = _optional_bool(result["proof_failed_before"])
        after = _optional_bool(result["proof_passed_after"])
    except ValueError:
        return None
    if not applied and (passed or after is not None):
        return None
    if passed and code != 0:
        return None
    return RunnerResult(applied, passed, before, after, code, tail)


class LauncherSandbox:
    """A ``PatchSandboxPort`` backed by the sandbox launcher.

    ``traceparent`` is sent with each job; a callable is asked at every run, and one that raises
    counts as ``None``, because a fault there must not fail a good patch.
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        http: httpx.Client | None = None,
        test_paths: Sequence[str] = ("tests",),
        test_command: Sequence[str] | None = None,
        traceparent: str | Callable[[], str | None] | None = None,
        timeout_seconds: float = 900.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self.__token = token
        self._http = http or httpx.Client(timeout=timeout_seconds, follow_redirects=False)
        self._test_paths = list(test_paths)
        self._test_command = list(test_command) if test_command is not None else None
        self._traceparent = traceparent

    def __repr__(self) -> str:
        return f"LauncherSandbox(base_url={self._base_url!r})"

    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        try:
            return self._run(request)
        except _Refused as refusal:
            _LOG.warning("sandbox run failed reason=%s", refusal.reason)
        except Exception as exc:
            _LOG.warning("sandbox run failed reason=%s", type(exc).__name__)
        return FAIL_CLOSED

    def _current_traceparent(self) -> str | None:
        if not callable(self._traceparent):
            return self._traceparent
        try:
            return self._traceparent()
        except Exception:
            return None

    def _headers(self, content_type: str) -> dict[str, str]:
        return {"authorization": f"Bearer {self.__token}", "content-type": content_type}

    def _run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        head, default = request.head_dir, request.default_branch_dir
        if head is None or default is None:
            raise _Refused("no_tree")
        if not Path(head).is_dir() or not Path(default).is_dir():
            raise _Refused("no_tree")
        try:
            context = build_context(head, default)
        except ContextError as exc:
            raise _Refused(f"context_{exc.reason}") from None
        built = self._http.post(
            f"{self._base_url}/v1/build",
            content=context.tar,
            headers=self._headers("application/x-tar"),
        )
        if built.status_code != 200:
            raise _Refused(f"build_status_{built.status_code}")
        image_id = _field(built, "image_id")
        if not isinstance(image_id, str) or _IMAGE_ID.fullmatch(image_id) is None:
            raise _Refused("bad_image_id")
        job: dict[str, object] = {
            "patch": request.proposal.unified_diff,
            "proof": (
                {"test_file": request.proof.test_file, "test_source": request.proof.test_source}
                if request.proof is not None
                else None
            ),
            "test_paths": self._test_paths,
            "traceparent": self._current_traceparent(),
        }
        if self._test_command is not None:
            job["test_command"] = self._test_command
        ran = self._http.post(
            f"{self._base_url}/v1/run",
            content=json.dumps({"image_id": image_id, "job": job, "network": "none"}).encode(),
            headers=self._headers("application/json"),
        )
        if ran.status_code != 200:
            raise _Refused(f"run_status_{ran.status_code}")
        if _field(ran, "timed_out") is not False:
            raise _Refused("timed_out")
        container_exit = _field(ran, "exit_code")
        if not isinstance(container_exit, int) or isinstance(container_exit, bool):
            raise _Refused("bad_run_answer")
        if container_exit != 0:
            raise _Refused("container_exit")
        stdout = _field(ran, "stdout")
        if not isinstance(stdout, str):
            raise _Refused("bad_run_answer")
        result = parse_result(stdout)
        if result is None:
            raise _Refused("bad_result")
        return PatchSandboxResult(
            patch_applied=result.patch_applied,
            default_branch_tests_passed=result.default_branch_tests_passed,
            proof_failed_before=result.proof_failed_before,
            proof_passed_after=result.proof_passed_after,
            exit_code=result.exit_code,
            log_ref="sha256:" + hashlib.sha256(result.log_tail.encode("utf-8")).hexdigest(),
        )


def _field(response: httpx.Response, name: str) -> object:
    try:
        body: object = response.json()
    except ValueError:
        raise _Refused("bad_answer") from None
    if not isinstance(body, dict):
        raise _Refused("bad_answer")
    return cast("dict[object, object]", body).get(name)
