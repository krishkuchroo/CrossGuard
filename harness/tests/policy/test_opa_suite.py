"""The Rego suites, the strict check and the format check run from pytest when opa exists."""

from __future__ import annotations

import subprocess


def _run(opa_path: str, policy_dir: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [opa_path, *args, policy_dir],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_opa_test_passes(opa_path: str, policy_dir: str) -> None:
    result = _run(opa_path, policy_dir, "test")
    assert result.returncode == 0, result.stdout + result.stderr


def test_opa_check_strict_is_clean(opa_path: str, policy_dir: str) -> None:
    result = _run(opa_path, policy_dir, "check", "--strict")
    assert result.returncode == 0, result.stdout + result.stderr


def test_opa_fmt_lists_no_file(opa_path: str, policy_dir: str) -> None:
    result = _run(opa_path, policy_dir, "fmt", "--list", "--fail")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == ""
