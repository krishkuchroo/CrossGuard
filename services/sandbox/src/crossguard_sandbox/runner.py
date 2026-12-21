"""The in-container runner: apply one patch and run the default branch's tests, report one line.

The launcher copies this file into the image as ``/opt/crossguard/runner.py`` and the container
runs it with ``python -I``, so it uses the standard library only and imports nothing from this
package. It reads one JSON job on standard input and prints exactly one line,
``CROSSGUARD_RESULT <json>``, on standard output. It never prints patch text, tree contents or
test output on its own: test output goes to a file and only its escaped tail (at most 16 KiB)
travels in the result.

What it does, in order (the order is the control; nothing here isolates a test from the tree):

1. copies ``/src`` (the head tree, ``.git`` left out) to ``<work>/repo``, removes every symbolic
   link that is absolute or leaves the copy, and puts the default branch's version of every test
   path back, and of every file in ``PROTECTED_NAMES`` (``conftest.py``, the pytest, tox and
   setup configuration files, ``sitecustomize.py``, ``usercustomize.py`` and any ``*.pth``) in
   any directory, removing those the default branch does not have;
2. checks the patch with ``git apply --numstat -z`` and ``--summary`` and refuses it when it
   names a test path, ``.git``, a protected file, a root-level name that would shadow the test
   runner (``pytest``, ``_pytest``, ``pluggy``, ``py``, ``iniconfig``, ``packaging``), the proof
   file, a path that leaves the tree, or a symbolic link or submodule mode;
3. with the default test command, collects the default branch's test ids (``--collect-only
   -q``) in a separate copy of the unpatched tree with its own home and log; the ids are kept in
   memory. A collection error or zero ids makes the final value false. Collection imports the
   head's code, so afterwards every other process is killed (only when the runner is process 1
   on Linux, as it is in the container), the collection copy is removed, and the work copy and
   the runner's directories are built again from the read-only trees;
4. when a proof is given, copies the unpatched tree to a scratch directory (a copy only; nothing
   runs);
5. applies the patch, which is passed to git on stdin from memory at every step and is never
   written to a file, compares the tree before and after by content and refuses the patch if the
   change touched a path the rules above forbid (this catches the source side of a rename, which
   ``git apply --numstat`` does not print), and restores the test paths and protected files again;
6. when a proof is given, copies the patched tree to a second scratch directory (again only a
   copy), then runs the default branch's tests in the patched tree, with JUnit XML written to
   ``<work>/results``, and records the result and the tail of their output;
7. only then runs the proof, on the unpatched copy and on the patched copy.

``default_branch_tests_passed`` is therefore decided before any model-written code executes. A
proof runs as the same user with the work directory reachable, so it can rewrite anything under
``<work>``; the ordering means that can no longer change the recorded value, and the log tail
is read before the proof starts. The scratch copies cost extra space on the work directory.

The default test command is ``python -P -c <launcher>``: the launcher imports ``pytest`` first
and only then appends the work copy to ``sys.path`` (``-P`` keeps the working directory off the
path), so ``pytest`` and its dependencies come from the interpreter's installed packages and a
``pytest.py`` or ``_pytest/`` in the tree cannot replace them, while the tree's own modules stay
importable. It also passes ``--import-mode=append`` so pytest does not prepend directories of
the tree to the path either. Extra arguments are appended to pytest's own.

With the default command the value is true only when pytest exits 0, the JUnit file exists and
parses, and every collected id appears in it with no failure or error. A skipped test counts as
present (suites legitimately skip), so patched code that calls ``pytest.skip`` inside a test is
not caught by this. A job's own ``test_command`` runs as given: the exit-code rule alone applies
and neither the shadowing defence nor the JUnit check does.

Known residual (an expected-fail test records it): the patched source code runs in the same
process as pytest during the default branch's tests, so it can write a complete, forged JUnit
file itself and exit 0. The sandbox reports what it observed; the checks lane V applies to an
accepted patch (no new imports, no process calls, a small window at the sink) are what bound that.

Test processes get only ``PATH``, ``HOME``, ``PYTHONDONTWRITEBYTECODE`` and ``TRACEPARENT``, no
standard input, their own session and a time limit that is killed as a group. The per-command
limit is the job's ``phase_timeout_seconds``, which the launcher writes into every job; a client
or a model cannot choose it. On Linux the runner marks itself non-dumpable before starting any
child, so a test process of the same user cannot open the runner's ``/proc`` descriptors.

Refusals report ``exit_code`` 2 (invalid job) or 3 (refused patch) with a fixed reason code in
``log_tail``; a patch that does not apply reports 1. Nothing here is described as secure: it
narrows what a patch and a test can change, and the container around it does the confining.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import BinaryIO, Final, TextIO, cast

RESULT_PREFIX: Final = "CROSSGUARD_RESULT "
LOG_TAIL_BYTES: Final = 16384
DEFAULT_PHASE_TIMEOUT_SECONDS: Final = 150
MAX_PHASE_TIMEOUT_SECONDS: Final = 3600
DEFAULT_PYTHON = "python"  # tests substitute an absolute interpreter
TEST_LAUNCHER: Final = (
    "import os, sys\n"
    "import pytest\n"
    "sys.path.append(os.getcwd())\n"
    "fixed = ['-q', '-p', 'no:cacheprovider', '--import-mode=append']\n"
    "sys.exit(pytest.main(fixed + sys.argv[1:]))\n"
)
MAX_JUNIT_BYTES: Final = 8 * 1024 * 1024
MAX_COLLECT_BYTES: Final = 16 * 1024 * 1024
MAX_JOB_BYTES: Final = 4 * 1024 * 1024
TIMEOUT_EXIT_CODE: Final = 124
NOT_FOUND_EXIT_CODE: Final = 127
PR_SET_DUMPABLE: Final = 4

EXIT_PATCH_FAILED: Final = 1
EXIT_INVALID_JOB: Final = 2
EXIT_REFUSED: Final = 3

# Files that decide which tests run and how; restored from the default branch, never patched.
PROTECTED_NAMES: Final = frozenset(
    {
        "conftest.py",
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "pyproject.toml",
        "tox.ini",
        "setup.cfg",
        "sitecustomize.py",
        "usercustomize.py",
    }
)
# Root-level names that would replace the test runner or its dependencies if the tree were first
# on ``sys.path`` (a module ``name.py`` or a package ``name/``).
RUNNER_SHADOW_NAMES: Final = frozenset(
    {"pytest", "_pytest", "pluggy", "py", "iniconfig", "packaging"}
)


def is_protected(name: str) -> bool:
    """True for a file name that decides which tests run or how the interpreter starts."""
    folded = name.casefold()
    return folded in PROTECTED_NAMES or folded.endswith(".pth")


def default_test_command() -> tuple[str, ...]:
    return (DEFAULT_PYTHON, "-P", "-c", TEST_LAUNCHER)


_PROOF_FILE: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]*\.py$")
_TRACEPARENT: Final = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")
_JOB_KEYS: Final = frozenset(
    {"patch", "proof", "test_paths", "test_command", "traceparent", "phase_timeout_seconds"}
)
_MAX_TEST_PATHS: Final = 32
_MAX_COMMAND_ARGS: Final = 32
_MAX_ARG_CHARS: Final = 4096
_FALLBACK_PATH: Final = "/usr/local/bin:/usr/bin:/bin"
_HASH_CHUNK: Final = 1 << 20


@dataclass(frozen=True)
class Proof:
    test_file: str
    test_source: str


@dataclass(frozen=True)
class Job:
    patch: str
    proof: Proof | None
    test_paths: tuple[str, ...]
    test_command: tuple[str, ...]
    traceparent: str | None
    phase_timeout_seconds: int
    default_command: bool = False


class Refused(Exception):
    """A job or patch the runner will not run. Carries a fixed reason code, never content."""

    def __init__(self, reason: str, exit_code: int = EXIT_REFUSED) -> None:
        super().__init__(reason)
        self.reason = reason
        self.exit_code = exit_code


def _clean_relative(value: object) -> str | None:
    """``value`` when it is a relative path with no empty, ``.``, ``..`` or ``.git`` segment."""
    if not isinstance(value, str) or not value or len(value) > 255:
        return None
    if value.startswith("/") or "\x00" in value or "\\" in value:
        return None
    for segment in value.split("/"):
        if segment in ("", ".", "..") or segment.casefold() == ".git":
            return None
    return value


def _parse_proof(value: object) -> Proof | None:
    if not isinstance(value, dict):
        return None
    fields = {str(k): v for k, v in cast("dict[object, object]", value).items()}
    if set(fields) != {"test_file", "test_source"}:
        return None
    test_file = _clean_relative(fields["test_file"])
    source = fields["test_source"]
    if test_file is None or _PROOF_FILE.fullmatch(test_file) is None:
        return None
    if is_protected(test_file.rsplit("/", 1)[-1]):
        return None
    if not isinstance(source, str) or not source:
        return None
    return Proof(test_file, source)


def _string_list(value: object, *, limit: int, chars: int) -> list[str] | None:
    if not isinstance(value, list):
        return None
    listed = cast("list[object]", value)
    if not listed or len(listed) > limit:
        return None
    items: list[str] = []
    for item in listed:
        if not isinstance(item, str) or not item or len(item) > chars or "\x00" in item:
            return None
        items.append(item)
    return items


def parse_job(raw: bytes | str) -> Job | None:
    """The validated job, or ``None`` for anything the runner will not act on."""
    size = len(raw) if isinstance(raw, bytes) else len(raw.encode("utf-8", errors="replace"))
    if size > MAX_JOB_BYTES:
        return None
    try:
        data: object = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    fields = {str(k): v for k, v in cast("dict[object, object]", data).items()}
    if not set(fields) <= _JOB_KEYS:
        return None
    patch = fields.get("patch")
    if not isinstance(patch, str) or not patch:
        return None
    proof: Proof | None = None
    if fields.get("proof") is not None:
        proof = _parse_proof(fields["proof"])
        if proof is None:
            return None
    test_paths: tuple[str, ...] = ("tests",)
    if "test_paths" in fields:
        listed = _string_list(fields["test_paths"], limit=_MAX_TEST_PATHS, chars=255)
        if listed is None:
            return None
        cleaned = [_clean_relative(item) for item in listed]
        if any(item is None for item in cleaned):
            return None
        test_paths = tuple(item for item in cleaned if item is not None)
    command: tuple[str, ...] = default_test_command()
    if "test_command" in fields:
        words = _string_list(fields["test_command"], limit=_MAX_COMMAND_ARGS, chars=_MAX_ARG_CHARS)
        if words is None:
            return None
        command = tuple(words)
    traceparent = fields.get("traceparent")
    if traceparent is not None and (
        not isinstance(traceparent, str) or _TRACEPARENT.fullmatch(traceparent) is None
    ):
        return None
    phase = fields.get("phase_timeout_seconds", DEFAULT_PHASE_TIMEOUT_SECONDS)
    if isinstance(phase, bool) or not isinstance(phase, int):
        return None
    if not 1 <= phase <= MAX_PHASE_TIMEOUT_SECONDS:
        return None
    return Job(patch, proof, test_paths, command, traceparent, phase, "test_command" not in fields)


# --- results -------------------------------------------------------------------------------


def _result(
    *,
    exit_code: int,
    log_tail: str = "",
    patch_applied: bool = False,
    tests_passed: bool = False,
    proof_failed_before: bool | None = None,
    proof_passed_after: bool | None = None,
    traceparent: str | None = None,
) -> dict[str, object]:
    return {
        "patch_applied": patch_applied,
        "default_branch_tests_passed": tests_passed,
        "proof_failed_before": proof_failed_before,
        "proof_passed_after": proof_passed_after,
        "exit_code": exit_code,
        "log_tail": log_tail,
        "traceparent": traceparent,
    }


def result_line(result: dict[str, object]) -> str:
    """One line: the prefix and the compact JSON. ``json.dumps`` escapes every newline."""
    return RESULT_PREFIX + json.dumps(result, sort_keys=True)


# --- files ---------------------------------------------------------------------------------


def _is_inside(root: str, path: str) -> bool:
    real_root = os.path.realpath(root)
    real = os.path.realpath(path)
    return real == real_root or real.startswith(real_root + os.sep)


def _chain_clean(root: str, rel: str) -> bool:
    """True when no component of ``rel`` under ``root`` is a link (the last one included)."""
    return os.path.realpath(os.path.join(root, rel)) == os.path.join(
        os.path.realpath(root), os.path.normpath(rel)
    )


def _parent_clean(root: str, rel: str) -> bool:
    parent = os.path.dirname(rel)
    return parent == "" or _chain_clean(root, parent)


def _remove(path: str) -> None:
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.unlink(path)


def _copy_entry(source: str, dest: str) -> None:
    if os.path.islink(source):
        os.symlink(os.readlink(source), dest)
    elif os.path.isdir(source):
        shutil.copytree(source, dest, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    else:
        shutil.copy2(source, dest, follow_symlinks=False)


def _entries(root: str) -> Iterator[str]:
    """Relative paths of every non-directory entry under ``root``, links included, not followed."""
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        linked = [name for name in dirnames if os.path.islink(os.path.join(current, name))]
        dirnames[:] = sorted(name for name in dirnames if name not in linked and name != ".git")
        for name in sorted([*filenames, *linked]):
            if name != ".git":
                yield os.path.relpath(os.path.join(current, name), root)


def _drop_escaping_links(repo: str) -> None:
    """Remove every link that is absolute or resolves outside ``repo``."""
    for rel in list(_entries(repo)):
        path = os.path.join(repo, rel)
        if os.path.islink(path) and (
            os.path.isabs(os.readlink(path)) or not _is_inside(repo, path)
        ):
            os.unlink(path)


def _restore_from_default(repo: str, default: str, test_paths: tuple[str, ...]) -> None:
    """Replace the head's test paths and test configuration with the default branch's."""
    for rel in test_paths:
        if not _parent_clean(repo, rel):
            raise Refused("unsafe_path")
        dest = os.path.join(repo, rel)
        _remove(dest)
        source = os.path.join(default, rel)
        if os.path.lexists(source):
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            _copy_entry(source, dest)
    wanted = {rel for rel in _entries(default) if is_protected(os.path.basename(rel))}
    present = {rel for rel in _entries(repo) if is_protected(os.path.basename(rel))}
    for rel in sorted(wanted | present):
        if not _parent_clean(repo, rel):
            raise Refused("unsafe_path")
        dest = os.path.join(repo, rel)
        _remove(dest)
        if rel in wanted:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            _copy_entry(os.path.join(default, rel), dest)


def _manifest(repo: str) -> dict[str, tuple[str, str]]:
    """Every non-directory entry's kind and content digest, links not followed."""
    manifest: dict[str, tuple[str, str]] = {}
    for rel in _entries(repo):
        path = os.path.join(repo, rel)
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            manifest[rel] = ("link", os.readlink(path))
        elif stat.S_ISREG(info.st_mode):
            digest = hashlib.sha256()
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as handle:
                while chunk := handle.read(_HASH_CHUNK):
                    digest.update(chunk)
            manifest[rel] = ("file" + ("x" if info.st_mode & 0o111 else ""), digest.hexdigest())
        else:
            manifest[rel] = ("other", "")
    return manifest


# --- patch rules ---------------------------------------------------------------------------


def violation(rel: str, test_paths: tuple[str, ...], proof_path: str | None) -> str | None:
    """The reason code when a patch may not touch ``rel``, else ``None``."""
    segments = rel.split("/")
    if rel.startswith("/") or any(segment in ("", ".", "..") for segment in segments):
        return "bad_path"
    if any(segment.casefold() == ".git" for segment in segments):
        return "git_path"
    for test_path in test_paths:
        if rel == test_path or rel.startswith(test_path + "/"):
            return "test_path"
    if is_protected(segments[-1]):
        return "protected_file"
    if segments[0].casefold().removesuffix(".py") in RUNNER_SHADOW_NAMES:
        return "shadows_runner"
    if proof_path is not None and rel == proof_path:
        return "proof_path"
    return None


def parse_numstat(output: bytes) -> list[str] | None:
    """Every path in ``git apply --numstat -z`` output; a rename or copy record may carry two.

    A record is ``<added>\\t<deleted>\\t<path>\\0``; when the path field is empty the source and
    destination follow as two more NUL-terminated fields. ``None`` means the output was not in
    that shape.
    """
    fields = output.split(b"\0")
    if fields and fields[-1] == b"":
        fields.pop()
    paths: list[str] = []
    index = 0
    while index < len(fields):
        parts = fields[index].split(b"\t", 2)
        index += 1
        if len(parts) != 3:
            return None
        for count in parts[:2]:
            if count != b"-" and not count.isdigit():
                return None
        names = [parts[2]]
        if parts[2] == b"":
            if index + 2 > len(fields):
                return None
            names = fields[index : index + 2]
            index += 2
        for name in names:
            try:
                paths.append(name.decode("utf-8"))
            except UnicodeDecodeError:
                return None
    return paths


_SUMMARY_MODE: Final = re.compile(r"^ (?:create|delete) mode (\d+) |^ mode change (\d+) => (\d+) ")
_FORBIDDEN_MODES: Final = frozenset({"120000", "160000"})


def _summary_names_forbidden_mode(summary: str) -> bool:
    for line in summary.split("\n"):
        found = _SUMMARY_MODE.match(line)
        if found is not None and _FORBIDDEN_MODES & {m for m in found.groups() if m is not None}:
            return True
    return False


# --- processes -----------------------------------------------------------------------------


def _git_env(work: str) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", _FALLBACK_PATH),
        "HOME": os.path.join(work, "home"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CEILING_DIRECTORIES": work,
        "LC_ALL": "C",
    }


def _git(
    args: list[str], *, cwd: str, work: str, timeout: int, data: bytes = b""
) -> subprocess.CompletedProcess[bytes] | None:
    """Run git with ``data`` on stdin. The patch is always passed this way, from memory."""
    try:
        return subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=_git_env(work),
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _test_env(work: str, traceparent: str | None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", _FALLBACK_PATH),
        "HOME": os.path.join(work, "home"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if traceparent is not None:
        env["TRACEPARENT"] = traceparent
    return env


def _run_logged(
    argv: list[str], *, cwd: str, env: dict[str, str], timeout: int, log_path: str
) -> int:
    """Run ``argv`` with output in ``log_path``, its own session, killed as a group on timeout."""
    with open(log_path, "wb") as log:
        try:
            process = subprocess.Popen(
                argv,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except OSError:
            return NOT_FOUND_EXIT_CODE
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            code = TIMEOUT_EXIT_CODE
        finally:
            with contextlib.suppress(OSError):
                os.killpg(process.pid, signal.SIGKILL)
    return code


def _tail(log_path: str) -> str:
    with open(log_path, "rb") as handle:
        handle.seek(0, os.SEEK_END)
        handle.seek(max(0, handle.tell() - LOG_TAIL_BYTES))
        raw = handle.read()
    text = raw.decode("utf-8", errors="replace")
    encoded = text.encode("utf-8")
    if len(encoded) > LOG_TAIL_BYTES:
        text = encoded[-LOG_TAIL_BYTES:].decode("utf-8", errors="ignore")
    return text


# --- the job -------------------------------------------------------------------------------


def _check_patch(job: Job, repo: str, work: str, patch: bytes, timeout: int) -> None:
    proof_path = job.proof.test_file if job.proof is not None else None
    numstat = _git(
        ["apply", "--numstat", "-z", "-"], cwd=repo, work=work, timeout=timeout, data=patch
    )
    if numstat is None or numstat.returncode != 0:
        raise Refused("bad_patch", EXIT_PATCH_FAILED)
    paths = parse_numstat(numstat.stdout)
    if not paths:
        raise Refused("bad_patch", EXIT_PATCH_FAILED)
    for path in paths:
        reason = violation(path, job.test_paths, proof_path)
        if reason is not None:
            raise Refused(reason)
        if not _chain_clean(repo, path):
            raise Refused("unsafe_path")
    summary = _git(["apply", "--summary", "-"], cwd=repo, work=work, timeout=timeout, data=patch)
    if summary is None or summary.returncode != 0:
        raise Refused("bad_patch", EXIT_PATCH_FAILED)
    if _summary_names_forbidden_mode(summary.stdout.decode("utf-8", errors="replace")):
        raise Refused("symlink_or_submodule")


def _check_effects(
    before: dict[str, tuple[str, str]],
    after: dict[str, tuple[str, str]],
    job: Job,
) -> None:
    proof_path = job.proof.test_file if job.proof is not None else None
    for rel in sorted(set(before) | set(after)):
        if before.get(rel) == after.get(rel):
            continue
        reason = violation(rel, job.test_paths, proof_path)
        if reason is not None:
            raise Refused(reason)
        entry = after.get(rel)
        if entry is not None and entry[0] in ("link", "other"):
            raise Refused("symlink_or_submodule")


def _write_proof(repo: str, proof: Proof) -> None:
    dest = os.path.join(repo, proof.test_file)
    if os.path.lexists(dest):
        raise Refused("proof_exists")
    if not _parent_clean(repo, proof.test_file):
        raise Refused("unsafe_path")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(proof.test_source.encode("utf-8", errors="replace"))


def collected_ids(text: str) -> list[str]:
    """Node ids from ``pytest --collect-only -q`` output: lines that start with a path."""
    ids: list[str] = []
    for line in text.split("\n"):
        if line[:1].isspace() or ".py::" not in line or line.startswith(("ERROR", "FAILED")):
            continue
        ids.append(line.rstrip("\r"))
    return ids


def junit_key(node_id: str) -> tuple[str, str]:
    """The ``(classname, name)`` pytest's JUnit writer gives a node id (its own mangling)."""
    path, bracket, params = node_id.partition("[")
    names = path.split("::")
    names[0] = re.sub(r"\.py$", "", names[0].replace("/", "."))
    names[-1] += bracket + params
    return (".".join(names[:-1]), names[-1])


def read_junit(path: str) -> dict[tuple[str, str], str] | None:
    """``(classname, name) -> "passed" | "skipped" | "failed"`` from a JUnit file, or ``None``
    when it is missing, too large or does not parse."""
    try:
        if os.path.getsize(path) > MAX_JUNIT_BYTES:
            return None
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return None
    results: dict[tuple[str, str], str] = {}
    for case in root.iter("testcase"):
        key = (case.get("classname", ""), case.get("name", ""))
        status = "passed"
        if case.find("failure") is not None or case.find("error") is not None:
            status = "failed"
        elif case.find("skipped") is not None:
            status = "skipped"
        if results.get(key) != "failed":
            results[key] = status
    return results


def junit_confirms(ids: list[str] | None, results: dict[tuple[str, str], str] | None) -> bool:
    """True when ids were collected and every one is in ``results`` without failure or error."""
    if not ids or results is None:
        return False
    return all(results.get(junit_key(node_id)) in ("passed", "skipped") for node_id in ids)


def _read_capped(path: str, cap: int) -> str | None:
    try:
        with open(path, "rb") as handle:
            data = handle.read(cap + 1)
    except OSError:
        return None
    return None if len(data) > cap else data.decode("utf-8", errors="replace")


def _copy_tree(repo: str, scratch: str) -> None:
    shutil.copytree(repo, scratch, symlinks=True)


def _run_proof(
    job: Job, proof: Proof, scratch: str, work: str, env: dict[str, str], timeout: int, label: str
) -> bool:
    """Run the proof test in ``scratch`` (a copy made earlier) and remove it. True on a pass."""
    try:
        _write_proof(scratch, proof)
        code = _run_logged(
            [*job.test_command, proof.test_file],
            cwd=scratch,
            env=env,
            timeout=timeout,
            log_path=os.path.join(work, "logs", f"proof-{label}.log"),
        )
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return code == 0


def run_job(
    job: Job,
    *,
    src: str,
    default: str,
    work: str,
    command_timeout: int,
    phase: Callable[[str], None] | None = None,
) -> dict[str, object]:
    """Run a validated job. A ``Refused`` raised on the way becomes a fail-closed result.

    ``phase`` is for tests: it is called with the name of each step as it starts, so the order
    in the module docstring can be asserted.
    """

    def note(name: str) -> None:
        if phase is not None:
            phase(name)

    repo = os.path.join(work, "repo")
    logs = os.path.join(work, "logs")
    results_dir = os.path.join(work, "results")
    before_copy = os.path.join(work, "scratch-before")
    after_copy = os.path.join(work, "scratch-after")
    collect_root = os.path.join(work, "collect")
    try:
        patch_bytes = job.patch.encode("utf-8")
    except UnicodeEncodeError:
        return _result(exit_code=EXIT_INVALID_JOB, log_tail="invalid_job")

    def fresh_workspace() -> None:
        """Build the work copy and the runner's directories from scratch.

        Everything comes from the read-only trees and the job in memory; whatever was at
        these paths before is removed first.
        """
        for path in (repo, logs, results_dir, before_copy, after_copy):
            _remove(path)
        _remove(os.path.join(work, "home"))
        os.makedirs(os.path.join(work, "home"))
        os.makedirs(logs)
        os.makedirs(results_dir)
        shutil.copytree(src, repo, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        _drop_escaping_links(repo)
        _restore_from_default(repo, default, job.test_paths)
        _drop_escaping_links(repo)

    note("restore")
    fresh_workspace()
    env = _test_env(work, job.traceparent)
    ids: list[str] | None = None
    try:
        note("check_patch")
        _check_patch(job, repo, work, patch_bytes, command_timeout)
        if job.proof is not None and os.path.lexists(os.path.join(repo, job.proof.test_file)):
            raise Refused("proof_exists")
        if job.default_command:
            # Collecting imports the head's code. It runs in its own copy with its own home
            # and log; the ids are kept in memory, the copy is removed, and the work copy
            # and every runner directory are then built again from the read-only trees, so
            # nothing collection wrote is used afterwards. The patch never touches disk.
            note("collect")
            _remove(collect_root)
            collect_repo = os.path.join(collect_root, "repo")
            collect_log = os.path.join(collect_root, "collect.log")
            os.makedirs(os.path.join(collect_root, "home"))
            _copy_tree(repo, collect_repo)
            collect_env = dict(env)
            collect_env["HOME"] = os.path.join(collect_root, "home")
            collected = _run_logged(
                [*job.test_command, "--collect-only"],
                cwd=collect_repo,
                env=collect_env,
                timeout=command_timeout,
                log_path=collect_log,
            )
            text = _read_capped(collect_log, MAX_COLLECT_BYTES)
            found = collected_ids(text) if text is not None else []
            ids = found if collected == 0 and found else None
            # A process the head's code left behind could keep writing into the work space.
            kill_stragglers()
            _remove(collect_root)
            note("rebuild")
            fresh_workspace()
        if job.proof is not None:
            note("copy_unpatched")
            _copy_tree(repo, before_copy)
        before = _manifest(repo)
        note("apply")
        applied = _git(
            ["apply", "--whitespace=nowarn", "-"],
            cwd=repo,
            work=work,
            timeout=command_timeout,
            data=patch_bytes,
        )
        if applied is None or applied.returncode != 0:
            raise Refused("apply_failed", EXIT_PATCH_FAILED)
        _check_effects(before, _manifest(repo), job)
        note("restore_after_patch")
        _restore_from_default(repo, default, job.test_paths)
        _drop_escaping_links(repo)
        if job.proof is not None:
            note("copy_patched")
            _copy_tree(repo, after_copy)
    except Refused as refusal:
        shutil.rmtree(before_copy, ignore_errors=True)
        shutil.rmtree(after_copy, ignore_errors=True)
        return _result(
            exit_code=refusal.exit_code, log_tail=refusal.reason, traceparent=job.traceparent
        )

    # The value this run exists to report is fixed here, before any model-written code runs.
    note("tests")
    log_path = os.path.join(logs, "tests.log")
    junit_path = os.path.join(results_dir, f"junit-{secrets.token_hex(8)}.xml")
    argv = list(job.test_command)
    if job.default_command:
        argv += [f"--junitxml={junit_path}", "-o", "junit_family=xunit2"]
    code = _run_logged(argv, cwd=repo, env=env, timeout=command_timeout, log_path=log_path)
    tests_passed = code == 0
    if job.default_command:
        tests_passed = tests_passed and junit_confirms(ids, read_junit(junit_path))
    tail = _tail(log_path)

    proof_failed_before: bool | None = None
    proof_passed_after: bool | None = None
    if job.proof is not None:
        note("proof_before")
        proof_failed_before = not _run_proof(
            job, job.proof, before_copy, work, env, command_timeout, "before"
        )
        note("proof_after")
        proof_passed_after = _run_proof(
            job, job.proof, after_copy, work, env, command_timeout, "after"
        )
    return _result(
        exit_code=code,
        log_tail=tail,
        patch_applied=True,
        tests_passed=tests_passed,
        proof_failed_before=proof_failed_before,
        proof_passed_after=proof_passed_after,
        traceparent=job.traceparent,
    )


def execute(
    raw: bytes | str,
    *,
    src: str,
    default: str,
    work: str,
    command_timeout: int | None = None,
    phase: Callable[[str], None] | None = None,
) -> dict[str, object]:
    """Validate and run one job; every failure is a fail-closed result, never an exception.

    ``command_timeout`` and ``phase`` are for tests; the runner proper uses the job's
    ``phase_timeout_seconds``.
    """
    job = parse_job(raw)
    if job is None:
        return _result(exit_code=EXIT_INVALID_JOB, log_tail="invalid_job")
    timeout = command_timeout if command_timeout is not None else job.phase_timeout_seconds
    try:
        return run_job(
            job, src=src, default=default, work=work, command_timeout=timeout, phase=phase
        )
    except Refused as refusal:
        return _result(
            exit_code=refusal.exit_code, log_tail=refusal.reason, traceparent=job.traceparent
        )
    except Exception:
        return _result(exit_code=4, log_tail="internal_error", traceparent=job.traceparent)


# --- entry point ---------------------------------------------------------------------------


def kill_stragglers(
    *,
    platform: str | None = None,
    pid: int | None = None,
    kill: Callable[[int, int], None] | None = None,
) -> bool:
    """As the container's init on Linux, SIGKILL every other process. True when it was sent.

    Collection runs the head's code, which can start a process in a new session that outlives
    the process-group kill and keeps writing into the work space. In the container the runner
    is process 1, where ``kill(-1, SIGKILL)`` reaches every process in the container's pid
    namespace except the caller. Anywhere else (not Linux, or not process 1) this does
    nothing, so outside a container a surviving process is a stated, untested-here gap.
    ``platform``, ``pid`` and ``kill`` are injectable so a test can check the call.
    """
    if not (platform if platform is not None else sys.platform).startswith("linux"):
        return False
    if (pid if pid is not None else os.getpid()) != 1:
        return False
    try:
        (kill if kill is not None else os.kill)(-1, signal.SIGKILL)
    except Exception:
        return False
    return True


def disable_dumpable(
    *,
    platform: str | None = None,
    prctl: Callable[[int, int, int, int, int], int] | None = None,
) -> bool:
    """On Linux, ``prctl(PR_SET_DUMPABLE, 0)``; elsewhere do nothing. True when it was set.

    ``platform`` and ``prctl`` are injectable so a test can check the call without libc.
    """
    if not (platform if platform is not None else sys.platform).startswith("linux"):
        return False
    try:
        if prctl is None:
            import ctypes

            libc = ctypes.CDLL(None, use_errno=True)
            prctl = libc.prctl
        return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    except Exception:
        return False


def main(
    *,
    harden: Callable[[], bool] = disable_dumpable,
    stdin: BinaryIO | None = None,
    stdout: TextIO | None = None,
    src: str = "/src",
    default: str = "/default",
    work: str = "/work",
) -> int:
    harden()
    source = stdin if stdin is not None else sys.stdin.buffer
    raw = source.read(MAX_JOB_BYTES + 1)
    result = execute(raw, src=src, default=default, work=work)
    sink = stdout if stdout is not None else sys.stdout
    sink.write(result_line(result) + "\n")
    sink.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
