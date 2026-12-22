"""``LauncherSandbox`` over a mock transport: field mapping, the request shape and every
fail-closed path."""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import cast

import httpx
import pytest

from crossguard_contracts import PatchProposal, ProofTest
from crossguard_pipeline.ports import PatchSandboxRequest, PatchSandboxResult
from crossguard_sandbox.client import FAIL_CLOSED, LauncherSandbox, parse_result
from crossguard_sandbox.runner import RESULT_PREFIX

TOKEN = "tok-" + "9f" * 16
IMAGE = "sha256:" + "ab" * 32
PATCH_TEXT = "diff --git a/secret_name.py b/secret_name.py\n"
TAIL = "3 passed in 0.1s"


def runner_result(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "patch_applied": True,
        "default_branch_tests_passed": True,
        "proof_failed_before": None,
        "proof_passed_after": None,
        "exit_code": 0,
        "log_tail": TAIL,
        "traceparent": None,
    }
    return {**base, **changes}


def line(result: dict[str, object]) -> str:
    return RESULT_PREFIX + json.dumps(result)


class Launcher:
    """A fake launcher recording its requests and answering as configured."""

    def __init__(
        self,
        *,
        build: tuple[int, object] = (200, {"image_id": IMAGE}),
        run: tuple[int, object] | None = None,
    ) -> None:
        self.build = build
        self.run = run or (
            200,
            {"exit_code": 0, "timed_out": False, "stdout": line(runner_result()) + "\n"},
        )
        self.requests: list[httpx.Request] = []
        self.run_body: dict[str, object] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/v1/build":
            return httpx.Response(self.build[0], json=self.build[1])
        self.run_body = json.loads(request.content)
        return httpx.Response(self.run[0], json=self.run[1])


@pytest.fixture
def request_for(tmp_path: Path) -> PatchSandboxRequest:
    head, default = tmp_path / "head", tmp_path / "default"
    head.mkdir()
    default.mkdir()
    (head / "app.py").write_text("x = 1\n")
    (default / "app.py").write_text("x = 1\n")
    return PatchSandboxRequest(
        head_dir=head,
        default_branch_dir=default,
        proposal=PatchProposal(target_finding_ids=["f-1"], unified_diff=PATCH_TEXT),
        targets=(),
    )


def sandbox(
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    test_paths: tuple[str, ...] = ("tests",),
    test_command: list[str] | None = None,
    traceparent: str | Callable[[], str | None] | None = None,
) -> LauncherSandbox:
    return LauncherSandbox(
        "http://launcher:8090/",
        TOKEN,
        http=httpx.Client(transport=httpx.MockTransport(handler)),
        test_paths=test_paths,
        test_command=test_command,
        traceparent=traceparent,
    )


def test_the_happy_path_maps_every_field_and_hashes_the_log(
    request_for: PatchSandboxRequest,
) -> None:
    launcher = Launcher(
        run=(
            200,
            {
                "exit_code": 0,
                "timed_out": False,
                "stdout": "noise\n"
                + line(runner_result(proof_failed_before=True, proof_passed_after=True))
                + "\n",
            },
        )
    )
    result = sandbox(launcher).run(request_for)
    assert result == PatchSandboxResult(
        patch_applied=True,
        default_branch_tests_passed=True,
        proof_failed_before=True,
        proof_passed_after=True,
        exit_code=0,
        log_ref="sha256:" + hashlib.sha256(TAIL.encode()).hexdigest(),
    )
    assert TAIL not in repr(result)


def test_a_failing_test_run_is_a_result_not_a_failure(request_for: PatchSandboxRequest) -> None:
    stdout = line(runner_result(default_branch_tests_passed=False, exit_code=1)) + "\n"
    launcher = Launcher(run=(200, {"exit_code": 0, "timed_out": False, "stdout": stdout}))
    result = sandbox(launcher).run(request_for)
    assert result.patch_applied is True
    assert result.default_branch_tests_passed is False
    assert result.exit_code == 1


def test_passed_false_with_exit_zero_is_a_result_not_a_failure(
    request_for: PatchSandboxRequest,
) -> None:
    stdout = line(runner_result(default_branch_tests_passed=False, exit_code=0)) + "\n"
    launcher = Launcher(run=(200, {"exit_code": 0, "timed_out": False, "stdout": stdout}))
    result = sandbox(launcher).run(request_for)
    assert result.patch_applied is True
    assert result.default_branch_tests_passed is False


def test_both_requests_carry_the_bearer_header_and_go_to_the_base_url(
    request_for: PatchSandboxRequest,
) -> None:
    launcher = Launcher()
    sandbox(launcher).run(request_for)
    assert [str(r.url) for r in launcher.requests] == [
        "http://launcher:8090/v1/build",
        "http://launcher:8090/v1/run",
    ]
    assert all(r.headers["authorization"] == f"Bearer {TOKEN}" for r in launcher.requests)
    assert launcher.requests[0].headers["content-type"] == "application/x-tar"


@pytest.mark.parametrize("with_proof", [False, True])
def test_the_run_request_always_asks_for_no_network(
    request_for: PatchSandboxRequest, with_proof: bool
) -> None:
    launcher = Launcher()
    proof = (
        ProofTest(target_finding_id="f-1", test_file="tests/test_proof.py", test_source="x = 1\n")
        if with_proof
        else None
    )
    full = PatchSandboxRequest(
        head_dir=request_for.head_dir,
        default_branch_dir=request_for.default_branch_dir,
        proposal=request_for.proposal,
        targets=(),
        proof=proof,
    )
    sandbox(launcher, traceparent="00-" + "ab" * 16 + "-" + "cd" * 8 + "-01").run(full)
    body = launcher.run_body
    assert body["network"] == "none"
    assert body["image_id"] == IMAGE
    assert set(body) == {"image_id", "job", "network"}
    job = body["job"]
    assert isinstance(job, dict)
    assert job["patch"] == PATCH_TEXT
    assert job["test_paths"] == ["tests"]
    assert "phase_timeout_seconds" not in job
    assert job["proof"] == (
        {"test_file": "tests/test_proof.py", "test_source": "x = 1\n"} if with_proof else None
    )


def test_a_configured_test_command_is_sent(request_for: PatchSandboxRequest) -> None:
    launcher = Launcher()
    sandbox(launcher, test_command=["python", "-m", "pytest"], test_paths=("t",)).run(request_for)
    job = launcher.run_body["job"]
    assert isinstance(job, dict)
    assert job["test_command"] == ["python", "-m", "pytest"]
    assert job["test_paths"] == ["t"]


def good_run(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "exit_code": 0,
        "timed_out": False,
        "stdout": line(runner_result()) + "\n",
    }
    return {**base, **changes}


FAIL_CASES: dict[str, Launcher] = {
    "build_500": Launcher(build=(500, {"status": "error"})),
    "build_400": Launcher(build=(400, {"status": "error", "reason": "bad_context"})),
    "build_429": Launcher(build=(429, {"status": "error", "reason": "busy"})),
    "bad_image_id": Launcher(build=(200, {"image_id": "sha256:xyz"})),
    "no_image_id": Launcher(build=(200, {})),
    "build_not_json": Launcher(build=(200, [])),
    "run_429": Launcher(run=(429, {"status": "error", "reason": "busy"})),
    "run_502": Launcher(run=(502, {"status": "error"})),
    "timed_out": Launcher(run=(200, good_run(timed_out=True))),
    "container_exit_1": Launcher(run=(200, good_run(exit_code=1))),
    "container_exit_bool": Launcher(run=(200, good_run(exit_code=False))),
    "no_result_line": Launcher(run=(200, good_run(stdout="nothing here\n"))),
    "two_result_lines": Launcher(run=(200, good_run(stdout=(line(runner_result()) + "\n") * 2))),
    "invalid_json": Launcher(run=(200, good_run(stdout=RESULT_PREFIX + "{not json\n"))),
    "json_array": Launcher(run=(200, good_run(stdout=RESULT_PREFIX + "[]\n"))),
    "applied_is_a_string": Launcher(
        run=(200, good_run(stdout=line(runner_result(patch_applied="yes")) + "\n"))
    ),
    "exit_code_is_a_bool": Launcher(
        run=(200, good_run(stdout=line(runner_result(exit_code=True)) + "\n"))
    ),
    "proof_is_an_int": Launcher(
        run=(200, good_run(stdout=line(runner_result(proof_failed_before=1)) + "\n"))
    ),
    "tail_is_not_text": Launcher(
        run=(200, good_run(stdout=line(runner_result(log_tail=5)) + "\n"))
    ),
    "unknown_key": Launcher(run=(200, good_run(stdout=line(runner_result(extra=1)) + "\n"))),
    "missing_key": Launcher(
        run=(
            200,
            good_run(
                stdout=RESULT_PREFIX + json.dumps({"patch_applied": True, "exit_code": 0}) + "\n"
            ),
        )
    ),
    "passed_without_applying": Launcher(
        run=(200, good_run(stdout=line(runner_result(patch_applied=False)) + "\n"))
    ),
    "passed_with_failing_exit": Launcher(
        run=(200, good_run(stdout=line(runner_result(exit_code=1)) + "\n"))
    ),
    "stdout_missing": Launcher(run=(200, {"exit_code": 0, "timed_out": False})),
    "timed_out_missing": Launcher(
        run=(200, {"exit_code": 0, "stdout": line(runner_result()) + "\n"})
    ),
}


@pytest.mark.parametrize("name", sorted(FAIL_CASES))
def test_every_error_path_returns_exactly_fail_closed(
    request_for: PatchSandboxRequest, name: str
) -> None:
    case = FAIL_CASES[name]
    case.requests.clear()
    assert sandbox(case).run(request_for) == FAIL_CLOSED


def test_fail_closed_is_nothing_applied_nothing_passed_and_non_zero() -> None:
    assert FAIL_CLOSED.patch_applied is False
    assert FAIL_CLOSED.default_branch_tests_passed is False
    assert FAIL_CLOSED.proof_failed_before is None
    assert FAIL_CLOSED.proof_passed_after is None
    assert FAIL_CLOSED.exit_code != 0
    assert FAIL_CLOSED.log_ref is None


def test_no_head_tree_and_no_default_tree_fail_closed(
    request_for: PatchSandboxRequest, tmp_path: Path
) -> None:
    launcher = Launcher()
    for head, default in (
        (None, request_for.default_branch_dir),
        (request_for.head_dir, None),
        (tmp_path / "absent", request_for.default_branch_dir),
        (request_for.head_dir, tmp_path / "absent"),
    ):
        broken = PatchSandboxRequest(
            head_dir=head,
            default_branch_dir=default,
            proposal=request_for.proposal,
            targets=(),
        )
        assert sandbox(launcher).run(broken) == FAIL_CLOSED
    assert launcher.requests == []


def test_a_transport_error_fails_closed(request_for: PatchSandboxRequest) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    assert sandbox(refuse).run(request_for) == FAIL_CLOSED


def test_an_unreadable_tree_fails_closed(request_for: PatchSandboxRequest) -> None:
    assert request_for.head_dir is not None
    (request_for.head_dir / "a\\b.py").write_text("x\n")
    launcher = Launcher()
    assert sandbox(launcher).run(request_for) == FAIL_CLOSED
    assert launcher.requests == []


def test_the_token_and_the_patch_are_in_no_repr_or_log(
    request_for: PatchSandboxRequest, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client = sandbox(Launcher(build=(500, {"status": "error", "detail": PATCH_TEXT})))
    assert client.run(request_for) == FAIL_CLOSED
    assert TOKEN not in repr(client)
    assert TOKEN not in str(vars(client).get("_base_url", ""))
    assert TOKEN not in caplog.text
    assert PATCH_TEXT not in caplog.text
    assert "secret_name" not in caplog.text
    assert "sandbox run failed reason=build_status_500" in caplog.text


def test_a_transport_error_logs_only_its_type(
    request_for: PatchSandboxRequest, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {TOKEN}", request=request)

    sandbox(refuse).run(request_for)
    assert "reason=ConnectError" in caplog.text
    assert TOKEN not in caplog.text


def test_the_log_ref_is_a_hash_and_the_tail_never_leaves(
    request_for: PatchSandboxRequest,
) -> None:
    tail = "SECRET-LOOKING TEXT from a test"
    stdout = line(runner_result(log_tail=tail)) + "\n"
    launcher = Launcher(run=(200, good_run(stdout=stdout)))
    result = sandbox(launcher).run(request_for)
    assert result.log_ref == "sha256:" + hashlib.sha256(tail.encode()).hexdigest()
    assert tail not in repr(result)


def test_parse_result_wants_exactly_one_line() -> None:
    assert parse_result(line(runner_result()) + "\n") is not None
    assert parse_result("") is None
    assert parse_result(f"text {RESULT_PREFIX}{{}}\n") is None


def test_a_traceparent_callable_is_asked_at_each_run_and_a_faulty_one_costs_nothing(
    request_for: PatchSandboxRequest,
) -> None:
    values = ["00-" + "ab" * 16 + "-" + digit * 16 + "-01" for digit in "12"]
    launcher = Launcher()
    client = sandbox(launcher, traceparent=iter(values).__next__)
    sent: list[object] = []
    for _ in range(3):  # the third time the callable raises
        assert client.run(request_for).patch_applied is True
        job = cast("dict[str, object]", launcher.run_body["job"])
        sent.append(job["traceparent"])
    assert sent == [*values, None]
