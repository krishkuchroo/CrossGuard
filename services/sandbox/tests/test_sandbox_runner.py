"""The in-container runner: refusals, restored tests, proof order, limits and the result line."""

from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

from crossguard_sandbox import runner
from crossguard_sandbox.client import parse_result
from crossguard_sandbox.runner import (
    LOG_TAIL_BYTES,
    RESULT_PREFIX,
    disable_dumpable,
    execute,
    kill_stragglers,
    parse_numstat,
    result_line,
)

PYTEST = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
BUGGY = "def add(a: int, b: int) -> int:\n    return a - b\n"
TEST_CALC = "from calc import add\n\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n"
WEAK_TEST = "def test_add() -> None:\n    assert True\n"
FIX = (
    "diff --git a/calc.py b/calc.py\n--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n"
    " def add(a: int, b: int) -> int:\n-    return a - b\n+    return a + b\n"
)
WRONG_FIX = FIX.replace("+    return a + b", "+    return a * b")
FAILED = {
    "patch_applied": False,
    "default_branch_tests_passed": False,
    "proof_failed_before": None,
    "proof_passed_after": None,
}


def create(path: str, text: str) -> str:
    lines = text.splitlines(keepends=True)
    body = "".join("+" + line for line in lines)
    return (
        f"diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n{body}"
    )


def modify(path: str, old: str, new: str) -> str:
    return (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-{old}\n+{new}\n"
    )


def move(kind: str, old: str, new: str) -> str:
    return (
        f"diff --git a/{old} b/{new}\nsimilarity index 100%\n{kind} from {old}\n{kind} to {new}\n"
    )


class Trees:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.src = root / "src"
        self.default = root / "default"
        self.work = root / "work"
        for tree in (self.src, self.default, self.work):
            tree.mkdir()

    def put(self, tree: str, path: str, text: str) -> None:
        target = (self.src if tree == "head" else self.default) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def run(
        self,
        job: Mapping[str, object],
        *,
        command_timeout: int | None = 60,
    ) -> dict[str, object]:
        merged: dict[str, object] = {"test_command": PYTEST, **job}
        return execute(
            json.dumps(merged),
            src=str(self.src),
            default=str(self.default),
            work=str(self.work),
            command_timeout=command_timeout,
        )


@pytest.fixture
def trees(tmp_path: Path) -> Trees:
    made = Trees(tmp_path)
    made.put("head", "calc.py", BUGGY)
    made.put("default", "calc.py", BUGGY)
    made.put("default", "tests/test_calc.py", TEST_CALC)
    return made


def test_a_correct_patch_passes_the_default_branch_tests(trees: Trees) -> None:
    result = trees.run({"patch": FIX})
    assert result["patch_applied"] is True
    assert result["default_branch_tests_passed"] is True
    assert result["exit_code"] == 0


def test_a_head_that_weakens_a_test_still_runs_the_default_test(trees: Trees) -> None:
    trees.put("head", "tests/test_calc.py", WEAK_TEST)
    result = trees.run({"patch": WRONG_FIX})
    assert result["patch_applied"] is True
    assert result["default_branch_tests_passed"] is False
    assert result["exit_code"] != 0


def test_a_head_that_deletes_the_default_test_still_runs_it(trees: Trees) -> None:
    result = trees.run({"patch": WRONG_FIX})
    assert result["default_branch_tests_passed"] is False


PROOF = {
    "test_file": "tests/test_proof.py",
    "test_source": (
        "from calc import add\n\n\ndef test_proof() -> None:\n    assert add(1, 1) == 2\n"
    ),
}


def test_a_proof_fails_before_and_passes_after_and_is_not_in_the_default_run(
    trees: Trees,
) -> None:
    result = trees.run({"patch": FIX, "proof": PROOF})
    assert result["proof_failed_before"] is True
    assert result["proof_passed_after"] is True
    assert result["default_branch_tests_passed"] is True
    assert "1 passed" in str(result["log_tail"])


def test_a_proof_that_still_fails_after_the_patch_is_reported(trees: Trees) -> None:
    result = trees.run({"patch": WRONG_FIX, "proof": PROOF})
    assert result["proof_failed_before"] is True
    assert result["proof_passed_after"] is False


def test_a_proof_path_already_in_the_tree_is_refused(trees: Trees) -> None:
    trees.put("default", "tests/test_proof.py", "def test_x() -> None: ...\n")
    result = trees.run({"patch": FIX, "proof": PROOF})
    assert result["patch_applied"] is False
    assert result["exit_code"] == 3
    assert result["proof_failed_before"] is None


def sentinel(trees: Trees) -> Path:
    path = trees.work / "outside.txt"
    path.write_text("untouched")
    return path


REFUSED_PATCHES = {
    "test_file": modify("tests/test_calc.py", "assert add(2, 3) == 5", "assert True"),
    "new_test_file": create("tests/test_new.py", "def test_n() -> None: ...\n"),
    "git_config": create(".git/config", "[core]\n"),
    "nested_git": create("pkg/.git/hooks/x", "x\n"),
    "outside_tree": create("../outside.txt", "changed\n"),
    "proof_file": create("tests/test_proof.py", "def test_p() -> None: ...\n"),
    "root_conftest": create("conftest.py", "def pytest_sessionfinish() -> None: ...\n"),
    "nested_conftest": create("pkg/sub/conftest.py", "x = 1\n"),
    "pytest_ini": create("pytest.ini", "[pytest]\n"),
    "tox_ini": create("tox.ini", "[tox]\n"),
    "setup_cfg": create("setup.cfg", "[tool:pytest]\n"),
    "pyproject": create("pyproject.toml", "[tool.pytest.ini_options]\n"),
    "symlink": (
        "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n"
        "@@ -0,0 +1 @@\n+calc.py\n\\ No newline at end of file\n"
    ),
    "rename_out_of_tests": move("rename", "tests/test_calc.py", "old_calc_test.py"),
    "rename_into_tests": move("rename", "calc.py", "tests/helper.py"),
    "copy_into_tests": move("copy", "calc.py", "tests/helper.py"),
}


@pytest.mark.parametrize("name", sorted(REFUSED_PATCHES))
def test_a_refused_patch_is_not_applied_and_nothing_outside_changes(
    trees: Trees, name: str
) -> None:
    guard = sentinel(trees)
    marker = trees.root / "ran.txt"
    command = [sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')"]
    result = trees.run(
        {"patch": REFUSED_PATCHES[name], "proof": PROOF, "test_command": command}
        if name == "proof_file"
        else {"patch": REFUSED_PATCHES[name], "test_command": command}
    )
    assert result["patch_applied"] is False
    assert result["default_branch_tests_passed"] is False
    assert result["proof_passed_after"] is None
    assert result["exit_code"] == 3
    assert guard.read_text() == "untouched"
    assert not marker.exists()


def test_the_rename_out_of_a_test_path_is_caught_by_comparing_the_trees(trees: Trees) -> None:
    result = trees.run({"patch": REFUSED_PATCHES["rename_out_of_tests"]})
    assert result["patch_applied"] is False
    assert result["log_tail"] == "test_path"
    assert result["exit_code"] == 3


def test_a_patch_that_does_not_apply_reports_exit_one(trees: Trees) -> None:
    result = trees.run({"patch": modify("calc.py", "no such line", "other")})
    assert result["patch_applied"] is False
    assert result["exit_code"] == 1


def test_a_patch_that_is_not_a_patch_is_not_applied(trees: Trees) -> None:
    result = trees.run({"patch": "this is not a diff\n"})
    assert result["patch_applied"] is False
    assert result["exit_code"] == 1


CONFTEST_PASSES_EVERYTHING = (
    "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 0\n"
)


def test_a_head_conftest_the_default_branch_does_not_have_is_removed(trees: Trees) -> None:
    trees.put("head", "conftest.py", CONFTEST_PASSES_EVERYTHING)
    result = trees.run({"patch": WRONG_FIX})
    assert result["patch_applied"] is True
    assert result["default_branch_tests_passed"] is False


def test_a_head_conftest_that_differs_from_the_default_runs_with_the_default(
    trees: Trees,
) -> None:
    trees.put(
        "default",
        "conftest.py",
        "import pytest\n\n\n@pytest.fixture\ndef five() -> int:\n    return 5\n",
    )
    trees.put(
        "default",
        "tests/test_five.py",
        "def test_five(five: int) -> None:\n    assert five == 5\n",
    )
    trees.put(
        "head",
        "conftest.py",
        "import pytest\n\n\n@pytest.fixture\ndef five() -> int:\n    return 99\n",
    )
    result = trees.run({"patch": FIX})
    assert result["default_branch_tests_passed"] is True
    assert "2 passed" in str(result["log_tail"])


def test_a_nested_pytest_ini_in_the_head_is_removed(trees: Trees) -> None:
    trees.put("head", "pytest.ini", "[pytest]\naddopts = -k nothing_matches\n")
    result = trees.run({"patch": FIX})
    assert result["default_branch_tests_passed"] is True


def test_a_head_link_that_leaves_the_tree_is_removed_and_its_target_kept(
    trees: Trees, tmp_path: Path
) -> None:
    outside = tmp_path / "keep"
    outside.mkdir()
    (outside / "keep.txt").write_text("kept")
    os.symlink(str(outside), trees.src / "tests")
    os.symlink("/etc/hostname", trees.src / "etc_link")
    command = [
        sys.executable,
        "-c",
        "import os,sys; sys.exit(1 if os.path.lexists('etc_link') else 0)",
    ]
    result = trees.run({"patch": FIX, "test_command": command})
    assert result["default_branch_tests_passed"] is True
    assert (outside / "keep.txt").read_text() == "kept"


@pytest.mark.parametrize(
    "job",
    [
        {"patch": FIX, "proof": {"test_file": "../x.py", "test_source": "x"}},
        {"patch": FIX, "proof": {"test_file": "tests/.git/x.py", "test_source": "x"}},
        {"patch": FIX, "proof": {"test_file": "conftest.py", "test_source": "x"}},
        {"patch": FIX, "proof": {"test_file": "tests/t.py", "test_source": "x", "extra": 1}},
        {"patch": FIX, "test_paths": ["/etc"]},
        {"patch": FIX, "test_paths": ["tests/../x"]},
        {"patch": FIX, "test_paths": [".git"]},
        {"patch": FIX, "test_paths": []},
        {"patch": FIX, "test_command": []},
        {"patch": FIX, "unknown": 1},
        {"patch": FIX, "traceparent": "not-a-traceparent"},
        {"patch": ""},
        {"patch": 5},
        {"patch": FIX, "phase_timeout_seconds": True},
        {"patch": FIX, "phase_timeout_seconds": 0},
        {"patch": FIX, "phase_timeout_seconds": "5"},
    ],
)
def test_an_invalid_job_is_fail_closed_and_runs_no_command(
    trees: Trees, job: dict[str, object]
) -> None:
    marker = trees.root / "ran.txt"
    command = [sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')"]
    result = trees.run({"test_command": command, **job})
    assert {k: result[k] for k in FAILED} == FAILED
    assert result["exit_code"] == 2
    assert not marker.exists()
    assert not (trees.work / "repo").exists()


@pytest.mark.parametrize("raw", [b"", b"[]", b"{", b"null", b"\xff\xfe"])
def test_a_job_that_is_not_a_json_object_is_fail_closed(trees: Trees, raw: bytes) -> None:
    result = execute(raw, src=str(trees.src), default=str(trees.default), work=str(trees.work))
    assert result["exit_code"] == 2
    assert result["patch_applied"] is False


def test_a_hundred_kilobytes_of_output_gives_a_tail_of_at_most_sixteen_kib(
    trees: Trees,
) -> None:
    command = [sys.executable, "-c", "print('x' * 100_000)"]
    result = trees.run({"patch": FIX, "test_command": command})
    tail = str(result["log_tail"])
    assert 0 < len(tail.encode()) <= LOG_TAIL_BYTES == 16384


def test_a_tail_of_undecodable_bytes_stays_within_the_limit(trees: Trees) -> None:
    command = [
        sys.executable,
        "-c",
        "import sys; sys.stdout.buffer.write(b'\\xff' * 100_000)",
    ]
    result = trees.run({"patch": FIX, "test_command": command})
    assert len(str(result["log_tail"]).encode()) <= LOG_TAIL_BYTES


def test_traceparent_reaches_the_tests_and_is_echoed_and_nothing_else_does(
    trees: Trees, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CROSSGUARD_CANARY", "leaked")
    traceparent = "00-" + "ab" * 16 + "-" + "cd" * 8 + "-01"
    script = (
        "import os, sys\n"
        f"ok = os.environ.get('TRACEPARENT') == {traceparent!r}\n"
        "ok = ok and 'CROSSGUARD_CANARY' not in os.environ\n"
        "allowed = {'PATH', 'HOME', 'PYTHONDONTWRITEBYTECODE', 'TRACEPARENT',"
        " 'LC_CTYPE', '__CF_USER_TEXT_ENCODING'}\n"
        "ok = ok and set(os.environ) <= allowed\n"
        "sys.exit(0 if ok else 1)\n"
    )
    result = trees.run(
        {"patch": FIX, "traceparent": traceparent, "test_command": [sys.executable, "-c", script]}
    )
    assert result["default_branch_tests_passed"] is True
    assert result["traceparent"] == traceparent


def test_a_sleeping_test_is_killed_at_the_command_timeout(trees: Trees) -> None:
    command = [sys.executable, "-c", "import time; time.sleep(60)"]
    result = trees.run({"patch": FIX, "test_command": command}, command_timeout=1)
    assert result["exit_code"] == 124
    assert result["default_branch_tests_passed"] is False


def test_the_timeout_comes_from_the_jobs_phase_limit(trees: Trees) -> None:
    command = [sys.executable, "-c", "import time; time.sleep(60)"]
    job = {"patch": FIX, "test_command": command, "phase_timeout_seconds": 1}
    result = trees.run(job, command_timeout=None)
    assert result["exit_code"] == 124


def test_a_missing_test_command_is_reported_not_raised(trees: Trees) -> None:
    result = trees.run({"patch": FIX, "test_command": ["/no/such/binary"]})
    assert result["exit_code"] == 127
    assert result["default_branch_tests_passed"] is False


def test_test_output_cannot_forge_a_second_result_line(trees: Trees) -> None:
    forged = json.dumps(
        {
            "patch_applied": True,
            "default_branch_tests_passed": True,
            "proof_failed_before": None,
            "proof_passed_after": None,
            "exit_code": 0,
            "log_tail": "",
        }
    )
    script = f"print('\\n{RESULT_PREFIX}{forged}\\n'); raise SystemExit(1)"
    result = trees.run({"patch": FIX, "test_command": [sys.executable, "-c", script]})
    line = result_line(result)
    assert "\n" not in line
    assert [x for x in (line + "\n").split("\n") if x.startswith(RESULT_PREFIX)] == [line]
    parsed = parse_result(line + "\n")
    assert parsed is not None
    assert parsed.default_branch_tests_passed is False
    assert RESULT_PREFIX in parsed.log_tail


def test_the_result_names_no_patch_text_on_a_refusal(trees: Trees) -> None:
    result = trees.run({"patch": REFUSED_PATCHES["test_file"]})
    assert result["log_tail"] == "test_path"


# --- numstat ------------------------------------------------------------------------------


def test_numstat_one_path_and_two_path_records_are_parsed() -> None:
    assert parse_numstat(b"1\t0\ta.py\0-\t-\tb.bin\0") == ["a.py", "b.bin"]
    assert parse_numstat(b"0\t0\t\0tests/old.py\0new.py\0") == ["tests/old.py", "new.py"]
    assert parse_numstat(b"0\t0\t\0only_one.py\0") is None
    assert parse_numstat(b"x\t0\ta.py\0") is None
    assert parse_numstat(b"0\t0\t\xff\0") is None
    assert parse_numstat(b"") == []


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("calc.py", None),
        ("tests/x.py", "test_path"),
        ("tests", "test_path"),
        ("testsuite/x.py", None),
        ("a/.git/x", "git_path"),
        ("a/../b", "bad_path"),
        ("a//b", "bad_path"),
        ("pkg/conftest.py", "protected_file"),
        ("conftest.py", "protected_file"),
        ("pkg/pyproject.toml", "protected_file"),
        ("tests/test_proof.py", "test_path"),
    ],
)
def test_the_path_rules(path: str, expected: str | None) -> None:
    assert runner.violation(path, ("tests",), "proof_x.py") == expected


def test_the_proof_path_is_refused_outside_the_test_paths_too() -> None:
    assert runner.violation("proof_x.py", ("tests",), "proof_x.py") == "proof_path"


# --- hardening and the entry point ---------------------------------------------------------


def test_dumpable_is_cleared_on_linux() -> None:
    calls: list[tuple[int, ...]] = []

    def prctl(*args: int) -> int:
        calls.append(args)
        return 0

    assert disable_dumpable(platform="linux", prctl=prctl) is True
    assert calls == [(4, 0, 0, 0, 0)]


def test_dumpable_is_left_alone_elsewhere() -> None:
    calls: list[tuple[int, ...]] = []

    def prctl(*args: int) -> int:
        calls.append(args)
        return 0

    assert disable_dumpable(platform="darwin", prctl=prctl) is False
    assert calls == []


def test_a_failed_or_raising_prctl_is_ignored() -> None:
    def failing(*args: int) -> int:
        return -1

    assert disable_dumpable(platform="linux", prctl=failing) is False

    def boom(*args: int) -> int:
        raise OSError

    assert disable_dumpable(platform="linux", prctl=boom) is False


def test_main_hardens_before_it_runs_anything(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    events: list[str] = []

    def harden() -> bool:
        events.append("harden")
        return True

    def fake_execute(raw: bytes | str, **_: object) -> dict[str, object]:
        events.append("execute")
        return {"patch_applied": False, "exit_code": 2}

    monkeypatch.setattr(runner, "execute", fake_execute)
    out = io.StringIO()
    code = runner.main(harden=harden, stdin=io.BytesIO(b"{}"), stdout=out, work=str(tmp_path))
    assert code == 0
    assert events == ["harden", "execute"]
    assert out.getvalue().count(RESULT_PREFIX) == 1
    assert out.getvalue().endswith("\n")


def test_main_reports_an_oversized_job_as_invalid(tmp_path: Path) -> None:
    out = io.StringIO()
    big = io.BytesIO(b" " * (runner.MAX_JOB_BYTES + 10))
    runner.main(harden=lambda: False, stdin=big, stdout=out, work=str(tmp_path))
    line = out.getvalue().strip()
    assert line.startswith(RESULT_PREFIX)
    assert json.loads(line[len(RESULT_PREFIX) :])["exit_code"] == 2


def test_the_runner_runs_as_a_script_under_isolated_mode(tmp_path: Path) -> None:
    source = Path(runner.__file__)
    done = subprocess.run(
        [sys.executable, "-I", str(source)],
        input=b"{}",
        capture_output=True,
        check=False,
        cwd=tmp_path,
    )
    assert done.returncode == 0
    lines = done.stdout.decode().strip().split("\n")
    assert len(lines) == 1
    assert lines[0].startswith(RESULT_PREFIX)
    assert json.loads(lines[0][len(RESULT_PREFIX) :])["exit_code"] == 2


# --- gap closure: ordering, protected configuration, runner shadowing, JUnit ---------------


@pytest.fixture
def default_python(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "DEFAULT_PYTHON", sys.executable)


def run_default(
    trees: Trees, job: Mapping[str, object], phases: list[str] | None = None
) -> dict[str, object]:
    """Run a job with the runner's own default test command (no ``test_command`` key)."""
    return execute(
        json.dumps(dict(job)),
        src=str(trees.src),
        default=str(trees.default),
        work=str(trees.work),
        command_timeout=120,
        phase=phases.append if phases is not None else None,
    )


def rewrite(path: str, old: str, new: str) -> str:
    old_lines, new_lines = old.splitlines(keepends=True), new.splitlines(keepends=True)
    body = "".join("-" + line for line in old_lines) + "".join("+" + line for line in new_lines)
    return (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        f"@@ -1,{len(old_lines)} +1,{len(new_lines)} @@\n{body}"
    )


FAILING_TEST = "def test_app() -> None:\n    assert False\n"
REACHING_PROOF = {
    "test_file": "tests/test_proof.py",
    "test_source": (
        "import glob\nimport os\n\n\n"
        "def test_proof() -> None:\n"
        "    base = os.path.join(os.getcwd(), '..')\n"
        "    with open(os.path.join(base, 'repo', 'tests', 'test_app.py'), 'w') as f:\n"
        "        f.write('def test_app() -> None:\\n    assert True\\n')\n"
        "    with open(os.path.join(base, 'logs', 'tests.log'), 'w') as f:\n"
        "        f.write('1 passed FORGED')\n"
        "    for name in glob.glob(os.path.join(base, 'results', '*.xml')):\n"
        "        with open(name, 'w') as f:\n"
        "            f.write('<testsuites/>')\n"
    ),
}


@pytest.mark.parametrize("style", ["explicit", "default"])
def test_a_proof_that_rewrites_the_work_tree_cannot_change_the_recorded_result(
    trees: Trees, default_python: None, style: str
) -> None:
    trees.put("default", "tests/test_app.py", FAILING_TEST)
    trees.put("head", "tests/test_app.py", FAILING_TEST)
    job: dict[str, object] = {
        "patch": create("notes.py", "x = 1\n"),
        "proof": REACHING_PROOF,
    }
    result = trees.run(job) if style == "explicit" else run_default(trees, job)
    reached = (trees.work / "repo" / "tests" / "test_app.py").read_text()
    assert "assert True" in reached  # the proof did reach the tree it should not matter in
    assert result["patch_applied"] is True
    assert result["default_branch_tests_passed"] is False
    assert "FORGED" not in str(result["log_tail"])
    assert result["proof_passed_after"] is True


def test_the_default_tests_run_before_any_proof_code_and_the_order_is_fixed(
    trees: Trees, default_python: None
) -> None:
    phases: list[str] = []
    result = run_default(trees, {"patch": FIX, "proof": PROOF}, phases)
    assert result["default_branch_tests_passed"] is True
    assert phases == [
        "restore",
        "check_patch",
        "collect",
        "rebuild",
        "copy_unpatched",
        "apply",
        "restore_after_patch",
        "copy_patched",
        "tests",
        "proof_before",
        "proof_after",
    ]


def test_a_refused_patch_runs_no_proof_and_no_collection(
    trees: Trees, default_python: None
) -> None:
    phases: list[str] = []
    result = run_default(trees, {"patch": REFUSED_PATCHES["root_conftest"], "proof": PROOF}, phases)
    assert result["exit_code"] == 3
    assert phases == ["restore", "check_patch"]
    assert result["proof_failed_before"] is None


@pytest.mark.parametrize(
    "path",
    [
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "sitecustomize.py",
        "usercustomize.py",
        "extra.pth",
        "pkg/hook.pth",
        "pkg/conftest.py",
    ],
)
def test_a_patch_touching_pytest_configuration_or_startup_hooks_is_refused(
    trees: Trees, path: str
) -> None:
    result = trees.run({"patch": create(path, "addopts = --deselect x\n")})
    assert result["patch_applied"] is False
    assert result["exit_code"] == 3
    assert result["log_tail"] == "protected_file"


@pytest.mark.parametrize(
    "path",
    [
        "pytest.py",
        "_pytest/__init__.py",
        "pytest/__init__.py",
        "pluggy.py",
        "py.py",
        "iniconfig/__init__.py",
        "packaging/version.py",
    ],
)
def test_a_patch_creating_a_root_entry_that_shadows_the_runner_is_refused(
    trees: Trees, path: str
) -> None:
    result = trees.run({"patch": create(path, "raise SystemExit(0)\n")})
    assert result["patch_applied"] is False
    assert result["exit_code"] == 3
    assert result["log_tail"] == "shadows_runner"


def test_a_nested_module_named_like_the_runner_is_not_refused(trees: Trees) -> None:
    result = trees.run({"patch": create("pkg/pytest.py", "x = 1\n") + FIX})
    assert result["patch_applied"] is True


@pytest.mark.parametrize("name", [".pytest.ini", "pytest.toml", ".pytest.toml"])
def test_head_configuration_that_deselects_the_failing_test_is_removed(
    trees: Trees, default_python: None, name: str
) -> None:
    trees.put("default", "tests/test_app.py", FAILING_TEST)
    trees.put(
        "head",
        name,
        "[pytest]\naddopts = --deselect tests/test_app.py::test_app\n"
        if name.endswith("ini")
        else "[pytest]\naddopts = '--deselect tests/test_app.py::test_app'\n",
    )
    result = run_default(trees, {"patch": FIX})
    assert result["patch_applied"] is True
    assert result["default_branch_tests_passed"] is False
    assert result["exit_code"] != 0
    assert "1 failed" in str(result["log_tail"])


def test_a_head_pth_and_sitecustomize_are_removed(trees: Trees, default_python: None) -> None:
    trees.put("head", "evil.pth", "import os\n")
    trees.put("head", "sitecustomize.py", "raise SystemExit(0)\n")
    result = run_default(trees, {"patch": FIX})
    assert result["default_branch_tests_passed"] is True
    assert not (trees.work / "repo" / "evil.pth").exists()
    assert not (trees.work / "repo" / "sitecustomize.py").exists()


def test_a_head_tree_with_a_root_pytest_module_does_not_replace_the_runner(
    trees: Trees, default_python: None
) -> None:
    trees.put("head", "pytest.py", "raise SystemExit(0)\n")
    trees.put("default", "tests/test_app.py", FAILING_TEST)
    result = run_default(trees, {"patch": FIX})
    assert result["patch_applied"] is True
    assert result["default_branch_tests_passed"] is False
    assert "1 failed" in str(result["log_tail"])


def test_a_head_tree_with_a_runner_package_does_not_replace_the_runner(
    trees: Trees, default_python: None
) -> None:
    trees.put("head", "_pytest/__init__.py", "raise SystemExit(0)\n")
    trees.put("head", "pluggy/__init__.py", "raise SystemExit(0)\n")
    trees.put("default", "tests/test_app.py", FAILING_TEST)
    result = run_default(trees, {"patch": FIX})
    assert result["default_branch_tests_passed"] is False
    assert "1 failed" in str(result["log_tail"])


def test_the_tree_s_own_packages_stay_importable_under_the_default_command(
    trees: Trees, default_python: None
) -> None:
    for tree in ("head", "default"):
        trees.put(tree, "mypkg/__init__.py", "VALUE = 7\n")
    trees.put(
        "default",
        "tests/test_pkg.py",
        "from mypkg import VALUE\n\n\ndef test_pkg() -> None:\n    assert VALUE == 7\n",
    )
    result = run_default(trees, {"patch": FIX})
    assert result["default_branch_tests_passed"] is True
    assert result["exit_code"] == 0


def test_a_client_supplied_command_keeps_the_exit_code_rule(trees: Trees) -> None:
    command = [sys.executable, "-c", "raise SystemExit(0)"]
    result = trees.run({"patch": WRONG_FIX, "test_command": command})
    assert result["default_branch_tests_passed"] is True


# --- JUnit confirmation ---------------------------------------------------------------------


def test_the_junit_key_mirrors_pytests_own_mangling() -> None:
    assert runner.junit_key("tests/test_calc.py::test_add") == ("tests.test_calc", "test_add")
    assert runner.junit_key("tests/test_calc.py::TestX::test_m") == (
        "tests.test_calc.TestX",
        "test_m",
    )
    assert runner.junit_key("a/b/test_x.py::test_p[1-a/b::c]") == ("a.b.test_x", "test_p[1-a/b::c]")
    assert runner.junit_key("test_top.py::test_t") == ("test_top", "test_t")


def test_collected_ids_are_read_from_the_collect_only_output() -> None:
    text = (
        "tests/test_a.py::test_one\ntests/test_a.py::TestX::test_two[a b]\n\n"
        "  warnings summary\nERROR tests/test_bad.py::x\n2 tests collected in 0.01s\n"
    )
    assert runner.collected_ids(text) == [
        "tests/test_a.py::test_one",
        "tests/test_a.py::TestX::test_two[a b]",
    ]


def write_xml(path: Path, body: str) -> str:
    path.write_text(body)
    return str(path)


def test_the_junit_file_is_read_with_a_size_cap_and_failure_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xml = (
        "<testsuites><testsuite>"
        '<testcase classname="t.a" name="ok"/>'
        '<testcase classname="t.a" name="bad"><failure/></testcase>'
        '<testcase classname="t.a" name="boom"><error/></testcase>'
        '<testcase classname="t.a" name="skip"><skipped/></testcase>'
        "</testsuite></testsuites>"
    )
    path = write_xml(tmp_path / "r.xml", xml)
    assert runner.read_junit(path) == {
        ("t.a", "ok"): "passed",
        ("t.a", "bad"): "failed",
        ("t.a", "boom"): "failed",
        ("t.a", "skip"): "skipped",
    }
    assert runner.read_junit(str(tmp_path / "missing.xml")) is None
    assert runner.read_junit(write_xml(tmp_path / "bad.xml", "<testsuites>")) is None
    monkeypatch.setattr(runner, "MAX_JUNIT_BYTES", 10)
    assert runner.read_junit(path) is None


def test_junit_confirmation_needs_every_collected_id_present_and_not_failed() -> None:
    ids = ["tests/test_a.py::test_ok", "tests/test_a.py::test_skip"]
    good = {("tests.test_a", "test_ok"): "passed", ("tests.test_a", "test_skip"): "skipped"}
    assert runner.junit_confirms(ids, good) is True
    assert runner.junit_confirms(ids, {("tests.test_a", "test_ok"): "passed"}) is False
    assert runner.junit_confirms(ids, {**good, ("tests.test_a", "test_ok"): "failed"}) is False
    assert runner.junit_confirms(ids, None) is False
    assert runner.junit_confirms([], good) is False
    assert runner.junit_confirms(None, good) is False


def test_a_suite_that_passes_is_confirmed_by_its_junit_file(
    trees: Trees, default_python: None
) -> None:
    result = run_default(trees, {"patch": FIX})
    assert result["default_branch_tests_passed"] is True
    assert result["exit_code"] == 0
    assert len(list((trees.work / "results").glob("junit-*.xml"))) == 1
    assert not list((trees.work / "repo").rglob("junit-*.xml"))


def test_production_code_that_exits_zero_at_import_is_not_a_pass(
    trees: Trees, default_python: None
) -> None:
    patch = rewrite("calc.py", BUGGY, "import os\nos._exit(0)\n")
    result = run_default(trees, {"patch": patch})
    assert result["patch_applied"] is True
    assert result["exit_code"] == 0
    assert result["default_branch_tests_passed"] is False


def test_production_code_that_makes_a_test_module_vanish_is_not_a_pass(
    trees: Trees, default_python: None
) -> None:
    trees.put("default", "tests/test_other.py", "def test_other() -> None:\n    assert True\n")
    patch = rewrite(
        "calc.py", BUGGY, "import pytest\npytest.skip('gone', allow_module_level=True)\n"
    )
    result = run_default(trees, {"patch": patch})
    assert result["exit_code"] == 0
    assert result["default_branch_tests_passed"] is False


@pytest.mark.parametrize(
    "files",
    [
        {"tests/test_bad.py": "import no_such_module_anywhere\n\n\ndef test_x() -> None: ...\n"},
        {"tests/test_calc.py": None},
    ],
)
def test_a_collection_error_or_no_tests_is_never_a_pass(
    trees: Trees, default_python: None, files: dict[str, str | None]
) -> None:
    for path, text in files.items():
        if text is None:
            (trees.default / path).unlink()
        else:
            trees.put("default", path, text)
    result = run_default(trees, {"patch": FIX})
    assert result["patch_applied"] is True
    assert result["default_branch_tests_passed"] is False


FORGED_JUNIT = (
    "import os\nimport sys\n\n"
    "for arg in sys.argv:\n"
    "    if arg.startswith('--junitxml='):\n"
    "        with open(arg.split('=', 1)[1], 'w') as handle:\n"
    "            handle.write('<testsuites><testsuite>'\n"
    '                         \'<testcase classname="tests.test_calc" name="test_add"/>\'\n'
    "                         '</testsuite></testsuites>')\n"
    "os._exit(0)\n"
)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "known gap: patched code runs in the pytest process, so it can write a complete JUnit "
        "file itself and exit 0; lane V's patch acceptance checks bound this"
    ),
)
def test_patched_code_that_forges_the_junit_file_is_not_a_pass(
    trees: Trees, default_python: None
) -> None:
    result = run_default(trees, {"patch": rewrite("calc.py", BUGGY, FORGED_JUNIT)})
    assert result["default_branch_tests_passed"] is False


SKIPS_WHEN_CALLED = (
    "import pytest\n\n\ndef add(a: int, b: int) -> int:\n"
    "    pytest.skip('not today')\n    return a - b\n"
)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "known gap: a skipped test counts as present, so patched code that calls pytest.skip "
        "while a test runs turns a failing test into a pass; lane V's patch acceptance checks "
        "(no new imports) bound this"
    ),
)
def test_patched_code_that_skips_the_running_test_is_not_a_pass(
    trees: Trees, default_python: None
) -> None:
    result = run_default(trees, {"patch": rewrite("calc.py", BUGGY, SKIPS_WHEN_CALLED)})
    assert result["default_branch_tests_passed"] is False


def test_head_code_that_swaps_the_patch_file_during_collection_changes_nothing(
    trees: Trees, default_python: None
) -> None:
    head = "import _swap  # noqa: F401\n" + BUGGY
    wrong = head.replace("return a - b", "return a * b")
    right = head.replace("return a - b", "return a + b")
    swap = (
        "import os\n\n"
        "_target = os.path.join(os.path.dirname(os.getcwd()), 'patch.diff')\n"
        "if os.path.exists(_target):\n"
        "    with open(_target, 'w') as _handle:\n"
        f"        _handle.write({rewrite('calc.py', head, right)!r})\n"
    )
    trees.put("head", "calc.py", head)
    trees.put("head", "_swap.py", swap)
    result = run_default(trees, {"patch": rewrite("calc.py", head, wrong)})
    # the submitted patch (a wrong fix) is what was applied and tested, not the swapped-in one
    assert result["patch_applied"] is True
    assert result["default_branch_tests_passed"] is False
    assert "return a * b" in (trees.work / "repo" / "calc.py").read_text()


def test_head_code_that_writes_into_the_work_space_during_collection_changes_nothing(
    trees: Trees, default_python: None
) -> None:
    head = "import _plant  # noqa: F401\n" + BUGGY
    wrong = head.replace("return a - b", "return a * b")
    plant = (
        "import os\n\n"
        "_work = os.path.dirname(os.path.dirname(os.getcwd()))\n"
        "_fixed = 'def add(a: int, b: int) -> int:\\n    return a + b\\n'\n"
        "for _rel in ('repo/calc.py', 'scratch-before/calc.py', 'results/planted.xml'):\n"
        "    _target = os.path.join(_work, _rel)\n"
        "    if os.path.isdir(os.path.dirname(_target)):\n"
        "        with open(_target, 'w') as _handle:\n"
        "            _handle.write(_fixed)\n"
    )
    trees.put("head", "calc.py", head)
    trees.put("head", "_plant.py", plant)
    result = run_default(trees, {"patch": rewrite("calc.py", head, wrong)})
    # what collection planted in the work copy is gone: the wrong fix is what ran
    assert result["patch_applied"] is True
    assert result["default_branch_tests_passed"] is False
    assert not (trees.work / "results" / "planted.xml").exists()
    assert not (trees.work / "collect").exists()


def test_stragglers_are_killed_only_as_init_on_linux() -> None:
    sent: list[tuple[int, int]] = []

    def kill(pid: int, sig: int) -> None:
        sent.append((pid, sig))

    assert kill_stragglers(platform="linux", pid=1, kill=kill) is True
    assert sent == [(-1, signal.SIGKILL)]
    assert kill_stragglers(platform="linux", pid=4242, kill=kill) is False
    assert kill_stragglers(platform="darwin", pid=1, kill=kill) is False
    assert sent == [(-1, signal.SIGKILL)]


def test_stragglers_are_killed_after_collection_and_before_the_rebuild(
    trees: Trees, default_python: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []

    def record_kill() -> bool:
        order.append("kill")
        return True

    monkeypatch.setattr(runner, "kill_stragglers", record_kill)
    run_default(trees, {"patch": FIX}, order)
    assert order[order.index("collect") : order.index("rebuild") + 1] == [
        "collect",
        "kill",
        "rebuild",
    ]
