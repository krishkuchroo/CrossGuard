"""The git half of the proxy's tools: a runner, the outgoing range, the secret scan, the push.

Everything here runs git as a subprocess with an explicit minimal environment, and git starts
nothing that the project's files or settings name (``own_git``). Remotes are configured names, never
URLs the session supplied. Nothing git prints (stderr, error text) is copied into a result:
failures become fixed texts.

The outgoing range is read from the remote's own head (``git ls-remote``), not from a
remote-tracking ref the session could have moved, and every commit's patch in the range is
scanned, so a secret added in one commit and removed in the next is still found. This is a
deliberate deviation from the literal ``git diff <remote>/<branch>...<branch>`` of D-12.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Protocol

from crossguard_contracts import ArgLabel, match_any

from .github_api import REPOSITORY
from .own_git import (
    RECEIVE_PACK,
    UPLOAD_PACK,
    GitPlace,
    GitRefused,
    Prepared,
    prepare,
    remote_environment,
)

REF_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
OBJECT_ID = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
RULE_ID_TEXT = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
LOCAL_TIMEOUT_SECONDS = 10.0
NETWORK_TIMEOUT_SECONDS = 120.0
MAX_PATCH_BYTES = 16 * 1024 * 1024
NETWORK_ENV_NAMES: tuple[str, ...] = (
    "SSH_AUTH_SOCK",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_HOST",
    "GH_CONFIG_DIR",
    "XDG_CONFIG_HOME",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
)
"""What a network git command may inherit: the transport and credential helpers the user set up."""

SCAN_CLEAN = "clean"
SCAN_FINDINGS = "findings"
SCAN_MISSING = "missing"
SCAN_FAILED = "failed"
SCAN_TIMEOUT = "timeout"
SCAN_TOO_LARGE = "too_large"

RunFunction = Callable[..., "subprocess.CompletedProcess[bytes]"]

_GITHUB_REMOTE_FORMS = (
    re.compile(r"^(?:ssh://)?git@github\.com[:/](?P<repo>[^/\s]+/[^/\s]+?)(?:\.git)?/?$"),
    re.compile(r"^https://(?:[^@/\s]+@)?github\.com/(?P<repo>[^/\s]+/[^/\s]+?)(?:\.git)?/?$"),
)


class GitToolError(Exception):
    """A failure whose text is fixed by code, so it holds nothing git or the remote printed."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.text = text


class ArgumentError(GitToolError):
    """An argument that is refused; names the field and the problem, never the value."""

    def __init__(self, field: str, problem: str) -> None:
        super().__init__(f"argument `{field}` {problem}")
        self.field = field
        self.problem = problem


def check_ref_name(value: str, *, field: str) -> str:
    """A branch or remote name a command line can carry without being read as something else."""
    if not isinstance(value, str) or not REF_NAME.fullmatch(value):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ArgumentError(field, "is not a plain name (letters, digits, . _ - /)")
    if (
        ".." in value
        or "//" in value
        or "@{" in value
        or value.endswith(("/", ".", ".lock"))
        or any(part.startswith(".") or part.endswith(".lock") for part in value.split("/"))
    ):
        raise ArgumentError(field, "is not a valid git ref name")
    return value


@dataclass(frozen=True)
class GitResult:
    returncode: int
    stdout: bytes
    truncated: bool = False
    dropped: tuple[str, ...] = ()


class GitRunner:
    """Runs git in the workspace; local commands get a bare environment, network ones more."""

    def __init__(
        self,
        git_path: str,
        workspace: str,
        *,
        place: GitPlace | None,
        environ: Mapping[str, str],
        run: RunFunction = subprocess.run,
    ) -> None:
        self._git_path = git_path
        self._workspace = workspace
        self._place = place
        self._environ = environ
        self._run = run

    def _local_env(self) -> dict[str, str]:
        env = {"PATH": os.defpath}
        if "HOME" in self._environ:
            env["HOME"] = self._environ["HOME"]
        return env

    def _network_env(self) -> dict[str, str]:
        env = self._local_env()
        for name in ("PATH", *NETWORK_ENV_NAMES):
            if name in self._environ:
                env[name] = self._environ[name]
        return env

    def local(self, *args: str, limit: int | None = None) -> GitResult:
        prepared = self._prepare(self._local_env())
        argv = [*prepared.options, *args]
        return self._exec(argv, prepared.environ, LOCAL_TIMEOUT_SECONDS, limit)

    def network(self, remote: str, *args: str) -> GitResult:
        """A call that talks to ``remote``. Only here git gets the person's credentials."""
        prepared = self._prepare(self._network_env())
        try:
            env = remote_environment(prepared, remote)
        except GitRefused as refused:
            raise GitToolError(f"git is not run: {refused.text}") from refused
        argv = [*prepared.options, *args]
        done = self._exec(argv, env, NETWORK_TIMEOUT_SECONDS, None)
        return replace(done, dropped=prepared.dropped)

    def _prepare(self, env: Mapping[str, str]) -> Prepared:
        def run(arguments: Sequence[str], given: Mapping[str, str]) -> bytes | None:
            done = self._exec(arguments, given, LOCAL_TIMEOUT_SECONDS, None)
            return done.stdout if done.returncode == 0 else None

        try:
            return prepare(run, self._workspace, env, self._place)
        except GitRefused as refused:
            raise GitToolError(f"git is not run: {refused.text}") from refused

    def _exec(
        self, args: Sequence[str], env: Mapping[str, str], timeout: float, limit: int | None
    ) -> GitResult:
        argv = [self._git_path, "-C", self._workspace, *args]
        try:
            if limit is None:
                done = self._run(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=dict(env),
                    timeout=timeout,
                    check=False,
                )
                return GitResult(done.returncode, done.stdout or b"")
            with tempfile.TemporaryFile() as spool:
                done = self._run(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=spool,
                    stderr=subprocess.DEVNULL,
                    env=dict(env),
                    timeout=timeout,
                    check=False,
                )
                size = spool.seek(0, os.SEEK_END)
                if size > limit:
                    return GitResult(done.returncode, b"", truncated=True)
                spool.seek(0)
                return GitResult(done.returncode, spool.read())
        except subprocess.TimeoutExpired as error:
            raise GitToolError("git did not finish in time") from error
        except OSError as error:
            raise GitToolError("git could not be run") from error


def _failed(text: str, done: GitResult) -> GitToolError:
    """With the settings that were left out, which may be why it failed."""
    if not done.dropped:
        return GitToolError(text)
    return GitToolError(
        f"{text}; these settings of the repository are not used here, those of the person are: "
        + ", ".join(done.dropped)
    )


def check_remote(runner: GitRunner, remote: str) -> str:
    """The name must be one ``git remote`` lists; a URL or a path is never a remote."""
    check_ref_name(remote, field="remote")
    listed = runner.local("remote")
    names = listed.stdout.decode("utf-8", errors="replace").split()
    if listed.returncode != 0 or remote not in names:
        raise ArgumentError("remote", "is not a configured remote of this repository")
    return remote


@dataclass(frozen=True)
class Outgoing:
    local_sha: str
    base_sha: str | None
    patch: bytes
    too_large: bool
    paths: tuple[str, ...]


_FETCH_FIRST = "the remote has commits this repository does not have; call git_fetch first"


def _remote_heads(runner: GitRunner, remote: str, branch: str) -> tuple[str | None, str | None]:
    """(sha of the remote's branch, sha of the remote's HEAD), read from the remote itself."""
    wanted = ("HEAD", f"refs/heads/{branch}")
    listed = runner.network(remote, "ls-remote", "--symref", UPLOAD_PACK, remote, *wanted)
    if listed.returncode != 0:
        raise _failed("the remote's branches could not be read", listed)
    branch_sha: str | None = None
    head_sha: str | None = None
    for line in listed.stdout.decode("utf-8", errors="replace").splitlines():
        sha, _, name = line.partition("\t")
        if not OBJECT_ID.fullmatch(sha):
            continue
        if name == "HEAD":
            head_sha = sha
        elif name == f"refs/heads/{branch}":
            branch_sha = sha
    return branch_sha, head_sha


def _has_commit(runner: GitRunner, sha: str) -> bool:
    return runner.local("cat-file", "-e", f"{sha}^{{commit}}").returncode == 0


def outgoing(runner: GitRunner, remote: str, branch: str) -> Outgoing:
    """The commits a push of ``branch`` would send, with their patches and changed paths."""
    resolved = runner.local("rev-parse", "--verify", "--quiet", f"refs/heads/{branch}^{{commit}}")
    local_sha = resolved.stdout.decode("ascii", errors="replace").strip()
    if resolved.returncode != 0 or not OBJECT_ID.fullmatch(local_sha):
        raise GitToolError("the branch does not exist in this repository")
    branch_sha, head_sha = _remote_heads(runner, remote, branch)
    base: str | None = None
    if branch_sha is not None:
        if not _has_commit(runner, branch_sha):
            raise GitToolError(_FETCH_FIRST)
        base = branch_sha
    elif head_sha is not None:
        if not _has_commit(runner, head_sha):
            raise GitToolError(_FETCH_FIRST)
        merged = runner.local("merge-base", head_sha, local_sha)
        found = merged.stdout.decode("ascii", errors="replace").strip()
        base = found if merged.returncode == 0 and OBJECT_ID.fullmatch(found) else None
    revisions = [local_sha] if base is None else [f"{base}..{local_sha}"]
    # ``--text`` prints every file as text, so a file git would call binary (a NUL byte, or a
    # ``-diff``/``binary`` attribute the session committed) still reaches the scanner. ``%B``
    # puts each commit message in the scanned text as well.
    shared = (
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--text",
        "--diff-merges=first-parent",
    )
    patch = runner.local(
        "log", "-p", *shared, "--format=%H%n%B", *revisions, "--", limit=MAX_PATCH_BYTES
    )
    listing = runner.local(
        "log",
        "--format=",
        "--name-only",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "-z",
        "--diff-merges=first-parent",
        *revisions,
        "--",
        limit=MAX_PATCH_BYTES,
    )
    if patch.returncode != 0 or listing.returncode != 0:
        raise GitToolError("the outgoing commits could not be read")
    too_large = patch.truncated or listing.truncated
    paths = tuple(
        dict.fromkeys(
            name.strip("\n")
            for name in listing.stdout.decode("utf-8", errors="replace").split("\0")
            if name.strip("\n")
        )
    )
    return Outgoing(
        local_sha=local_sha,
        base_sha=base,
        patch=patch.stdout,
        too_large=too_large,
        paths=paths,
    )


def push(runner: GitRunner, remote: str, branch: str, sha: str) -> None:
    """Push exactly ``sha`` to ``refs/heads/<branch>``, without force."""
    done = runner.network(
        remote,
        "push",
        "--no-signed",
        RECEIVE_PACK,
        "--porcelain",
        "--recurse-submodules=no",
        remote,
        f"{sha}:refs/heads/{branch}",
    )
    if done.returncode == 0:
        return
    text = done.stdout.decode("utf-8", errors="replace")
    if "non-fast-forward" in text or "fetch first" in text:
        raise GitToolError(
            "the remote has work this branch does not contain; call git_fetch, then rebase or merge"
        )
    if "remote rejected" in text:
        raise GitToolError("the remote refused the push")
    raise _failed("git push failed", done)


def fetch(runner: GitRunner, remote: str) -> None:
    plain = ("--no-tags", "--no-recurse-submodules", "--no-auto-maintenance", UPLOAD_PACK)
    done = runner.network(remote, "fetch", *plain, remote)
    if done.returncode != 0:
        raise _failed("git fetch failed", done)


def remote_repository(runner: GitRunner, remote: str) -> str | None:
    """``owner/name`` for a github.com remote (ssh or https form), else ``None``."""
    done = runner.local("remote", "get-url", "--push", remote)
    if done.returncode != 0:
        return None
    url = done.stdout.decode("utf-8", errors="replace").strip()
    for form in _GITHUB_REMOTE_FORMS:
        match = form.match(url)
        if match is not None and REPOSITORY.fullmatch(match["repo"]):
            return match["repo"]
    return None


@dataclass(frozen=True)
class ScanOutcome:
    """What a secret scan said. Findings are counted and named by rule, never quoted."""

    passed: bool
    kind: str
    findings: int = 0
    rule_ids: tuple[str, ...] = ()


class SecretScanner(Protocol):
    def scan(self, patch: bytes) -> ScanOutcome: ...


class GitleaksScanner:
    """``gitleaks stdin`` over the patch; a scanner that cannot answer is a failed scan (D-12)."""

    def __init__(
        self,
        gitleaks_path: str | None,
        *,
        cwd: str,
        timeout: float = 60.0,
        run: RunFunction = subprocess.run,
    ) -> None:
        self._path = gitleaks_path
        self._cwd = cwd
        self._timeout = timeout
        self._run = run

    def scan(self, patch: bytes) -> ScanOutcome:
        if self._path is None:
            return ScanOutcome(False, SCAN_MISSING)
        if not patch:
            return ScanOutcome(True, SCAN_CLEAN)
        argv = [
            self._path,
            "stdin",
            "--no-banner",
            "--redact",
            "--ignore-gitleaks-allow",
            "--report-format",
            "json",
            "--report-path",
            "-",
        ]
        try:
            done = self._run(
                argv,
                input=patch,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=self._cwd,
                env={"PATH": os.defpath, "HOME": self._cwd},
                timeout=self._timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return ScanOutcome(False, SCAN_TIMEOUT)
        except OSError:
            return ScanOutcome(False, SCAN_MISSING)
        return _read_report(done.returncode, done.stdout)


def _read_report(returncode: int, stdout: bytes) -> ScanOutcome:
    try:
        report: object = json.loads(stdout)
    except ValueError:
        return ScanOutcome(False, SCAN_FAILED)
    if not isinstance(report, list):
        return ScanOutcome(False, SCAN_FAILED)
    entries: list[object] = list(report)  # pyright: ignore[reportUnknownArgumentType, reportUnknownVariableType]
    if not entries:
        return ScanOutcome(True, SCAN_CLEAN) if returncode == 0 else ScanOutcome(False, SCAN_FAILED)
    if returncode not in (0, 1) or not all(isinstance(entry, dict) for entry in entries):
        return ScanOutcome(False, SCAN_FAILED)
    rules: set[str] = set()
    for entry in entries:
        rule = entry.get("RuleID") if isinstance(entry, dict) else None  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
        if isinstance(rule, str) and RULE_ID_TEXT.fullmatch(rule):
            rules.add(rule)
    return ScanOutcome(False, SCAN_FINDINGS, findings=len(entries), rule_ids=tuple(sorted(rules)))


def _fold(text: str) -> str:
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def _matches(patterns: Sequence[str], path: str) -> bool:
    """Whether ``path`` matches as written or case-folded; a path the matcher rejects raises."""
    folded = [_fold(pattern) for pattern in patterns]
    return match_any(patterns, path) or match_any(folded, _fold(path))


def push_labels(
    result: Outgoing,
    scan: ScanOutcome,
    *,
    protected_files: Sequence[str],
    human_approval_paths: Sequence[str],
    secret_paths: Sequence[str],
) -> frozenset[ArgLabel]:
    """The ``diff_*`` labels for a push: what the scan and the changed paths say."""
    labels: set[ArgLabel] = set()
    if not scan.passed or result.too_large:
        labels.add(ArgLabel.DIFF_FAILS_SECRET_SCAN)
    checks = (
        (secret_paths, ArgLabel.DIFF_FAILS_SECRET_SCAN),
        (protected_files, ArgLabel.DIFF_TOUCHES_PROTECTED_FILE),
        (human_approval_paths, ArgLabel.DIFF_TOUCHES_HUMAN_APPROVAL_PATH),
    )
    for path in result.paths:
        for patterns, label in checks:
            try:
                if _matches(patterns, path):
                    labels.add(label)
            except ValueError:
                # A path the matcher rejects cannot be ruled out: treat it as protected.
                labels.add(ArgLabel.DIFF_TOUCHES_PROTECTED_FILE)
    return frozenset(labels)
