"""The hook's standard input, and the facts the policy decision point is asked about.

``normalise`` turns one tool call into the arguments the policy rules read (D-06);
``build_policy_input`` wraps them with the session facts. The raw ``tool_input`` is
reduced to a digest: command text and file contents are not forwarded.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from crossguard_contracts import (
    ArgLabel,
    NormalisedArgs,
    PolicySource,
    canonical_json,
)

from .git_settings import runs_nothing
from .harmless import command_is_harmless
from .hook_config import HookConfig
from .labels import MCP_PREFIX, command_is_known_clean, derive_labels, is_inside
from .outside import command_fingerprint
from .own_git import GitRefused, prepare
from .pdp_client import CallNote, NotedInput
from .proxy_calls import valid_call_id

PATH_KEYS: dict[str, str] = {
    "Read": "file_path",
    "Edit": "file_path",
    "Write": "file_path",
    "NotebookEdit": "notebook_path",
    "Grep": "path",
    "Glob": "path",
}
READ_TOOLS = frozenset({"Read", "Grep", "Glob"})
GIT_STATUS_TIMEOUT_SECONDS = 2.0

GitStatus = Callable[[Sequence[str], HookConfig], frozenset[ArgLabel]]


class HookInput(BaseModel):
    """What the coding agent writes to a ``PreToolUse`` hook (unknown keys are ignored)."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    session_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    hook_event_name: Literal["PreToolUse"]
    tool_input: dict[str, JsonValue]
    cwd: str | None = None
    agent_id: str | None = None
    tool_use_id: str | None = None


def parse_hook_input(data: bytes) -> HookInput:
    """Parse the hook's stdin; ``ValueError`` (pydantic's included) when it is not an event."""
    return HookInput.model_validate_json(data)


@dataclass(frozen=True)
class Normalised:
    args: NormalisedArgs
    labels: frozenset[ArgLabel]


def args_digest(tool_input: dict[str, JsonValue]) -> str:
    return hashlib.sha256(canonical_json(tool_input).encode("utf-8")).hexdigest()


def _base_directory(event: HookInput, config: HookConfig) -> str:
    if event.cwd is not None and os.path.isabs(event.cwd):
        return event.cwd
    return config.workspace_root


def _string_field(event: HookInput, key: str) -> str:
    value = event.tool_input.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{event.tool_name} has no usable {key}")
    return value


def _resolve(event: HookInput, config: HookConfig, raw: str) -> str:
    return os.path.realpath(os.path.join(_base_directory(event, config), raw))


def _expanded(raw: str) -> str | None:
    """The path a ``~`` or ``$VAR`` form would name if the tool expands it, else ``None``."""
    if not raw.startswith("~") and "$" not in raw:
        return None
    return os.path.realpath(os.path.expandvars(os.path.expanduser(raw)))


GENERIC_PATH_KEYS = frozenset({"file_path", "path", "notebook_path", "filename", "file", "paths"})
"""Argument names read as paths for a tool this module has no entry for."""


def _generic_paths(value: JsonValue, *, under_path_key: bool = False, depth: int = 0) -> list[str]:
    """Every string found under a path-like key, at any nesting level (bounded)."""
    if depth > 6:
        return []
    if isinstance(value, str):
        return [value] if under_path_key and value else []
    if isinstance(value, list):
        found: list[str] = []
        for item in value:
            found.extend(_generic_paths(item, under_path_key=under_path_key, depth=depth + 1))
        return found
    if isinstance(value, dict):
        found = []
        for key, item in value.items():
            found.extend(
                _generic_paths(item, under_path_key=key in GENERIC_PATH_KEYS, depth=depth + 1)
            )
        return found
    return []


def _glob_prefix(search_root: str, pattern: str) -> str:
    """The directory a Glob pattern names before its first wildcard, as a realpath.

    An absolute pattern or one with ``..`` segments can reach outside the search root, so
    the prefix is labelled as a path of its own.
    """
    fixed: list[str] = []
    for segment in pattern.split("/"):
        if any(char in segment for char in "*?[{"):
            break
        fixed.append(segment)
    joined = os.path.join(search_root, "/".join(fixed)) if fixed != [""] else "/"
    return os.path.realpath(joined)


def _glob_may_escape(pattern: str) -> bool:
    """Whether a pattern is anything but one this module can bound.

    A pattern is bounded only when it is written entirely in a small alphabet (letters,
    digits, ``_ - . / * ?`` and paired braces with commas), is relative, and no brace
    expansion of it holds ``..``. Everything else is treated as leaving the search root:
    the question is never which spellings of a parent directory exist, only whether the
    pattern is one of the plain forms.
    """
    if len(pattern) > MAX_GLOB_PATTERN_LENGTH:
        return True
    if _PLAIN_GLOB.fullmatch(pattern) is None or pattern.startswith("/"):
        return True
    if not _braces_pair_up(pattern):
        return True
    expansions = _brace_expansions(pattern)
    return expansions is None or any(
        ".." in expansion or expansion.startswith("/") for expansion in expansions
    )


_PLAIN_GLOB = re.compile(r"[A-Za-z0-9_\-./*?{},]+")
MAX_BRACE_EXPANSIONS = 256
# A pattern longer than this is treated as leaving the search root before any expansion, which
# bounds the memory the brace expansion can use (a megabyte pattern took about 300 MB in the
# phase 2 review).
MAX_GLOB_PATTERN_LENGTH = 4096


def _braces_pair_up(pattern: str) -> bool:
    depth = 0
    for char in pattern:
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _brace_expansions(pattern: str) -> list[str] | None:
    """Every string the innermost-first brace groups of ``pattern`` expand to.

    ``None`` when there are more than ``MAX_BRACE_EXPANSIONS``; the caller then treats the
    pattern as one that may escape.
    """
    pending = [pattern]
    done: list[str] = []
    while pending:
        if len(pending) + len(done) > MAX_BRACE_EXPANSIONS:
            return None
        current = pending.pop()
        close = current.find("}")
        opened = current.rfind("{", 0, close) if close != -1 else -1
        if opened == -1:
            done.append(current)
            continue
        head, body, tail = current[:opened], current[opened + 1 : close], current[close + 1 :]
        pending.extend(head + alternative + tail for alternative in body.split(","))
    return done


def _host_of(url: str) -> str | None:
    # Parsers disagree about backslashes, userinfo and control characters, so a URL holding
    # any of them has no host here and is labelled as egress outside the allowlist.
    if any(char in url for char in "\\@") or any(ord(char) <= 0x20 for char in url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    return host.lower().rstrip(".") if host else None


def _mcp_parts(tool: str) -> tuple[str | None, str | None]:
    server, _, name = tool.removeprefix(MCP_PREFIX).partition("__")
    return server or None, name or None


def normalise(
    event: HookInput, config: HookConfig, *, git_status: GitStatus | None = None
) -> Normalised:
    """The arguments the rules read, and the labels the client computes (D-06, D-07)."""
    tool = event.tool_name
    extra: set[ArgLabel] = set()
    paths: list[str] = []
    argv: list[str] | None = None
    url_host: str | None = None
    mcp_server: str | None = None
    mcp_tool: str | None = None
    if tool in PATH_KEYS:
        key = PATH_KEYS[tool]
        if tool in ("Grep", "Glob") and event.tool_input.get(key) is None:
            root = _base_directory(event, config)
        else:
            root = _resolve(event, config, _string_field(event, key))
        paths.append(root)
        raw_path = event.tool_input.get(key)
        expanded = _expanded(raw_path) if isinstance(raw_path, str) else None
        if expanded is not None:
            paths.append(expanded)
        pattern = event.tool_input.get("pattern")
        if tool == "Glob" and isinstance(pattern, str) and pattern:
            prefix = _glob_prefix(root, pattern)
            if prefix != root:
                paths.append(prefix)
            if _glob_may_escape(pattern):
                paths.append("/")
    elif tool == "Bash":
        command = _string_field(event, "command")
        try:
            argv = shlex.split(command)
        except ValueError:
            argv = None
        if not command_is_known_clean(command):
            extra.add(ArgLabel.UNLISTED_BASH_COMMAND)
    elif tool == "WebFetch":
        url = event.tool_input.get("url")
        url_host = _host_of(url) if isinstance(url, str) else None
    elif tool.startswith(MCP_PREFIX):
        mcp_server, mcp_tool = _mcp_parts(tool)
    else:
        for value in _generic_paths(event.tool_input):
            paths.append(_resolve(event, config, value))
            expanded = _expanded(value)
            if expanded is not None:
                paths.append(expanded)
    args = NormalisedArgs(
        argv=argv, paths=paths, url_host=url_host, mcp_server=mcp_server, mcp_tool=mcp_tool
    )
    labels = set(
        derive_labels(
            tool,
            args,
            workspace_root=config.workspace_root,
            secret_paths=config.secret_paths,
            protected_files=config.protected_files,
            egress_allowlist=config.egress_allowlist,
        )
    )
    labels |= extra
    if tool in READ_TOOLS:
        inside = [path for path in paths if is_inside(path, config.workspace_root)]
        if inside:
            lookup = git_status_labels if git_status is None else git_status
            labels |= lookup(inside, config)
    return Normalised(args=args, labels=frozenset(labels))


def _status_entries(data: bytes) -> list[tuple[str, str]]:
    """``(code, path)`` for each record of ``status --porcelain=v1 -z``."""
    records = data.decode("utf-8", errors="surrogateescape").split("\0")
    entries: list[tuple[str, str]] = []
    index = 0
    while index < len(records):
        record = records[index]
        index += 1
        if len(record) < 4:
            continue
        code, path = record[:2], record[3:]
        if "R" in code or "C" in code:
            index += 1
        entries.append((code, path))
    return entries


def git_status_labels(paths: Sequence[str], config: HookConfig) -> frozenset[ArgLabel]:
    """Whether any path read is untracked or modified, from one ``git status`` (D-07).

    Status paths are relative to the top of the repository. All runs share one two-second budget.
    A missing git, a failing git or a timeout labels both: the session is then treated as if it
    read untracked and modified content.

    This git runs outside the sandbox and starts nothing of the project (``own_git``): no filter,
    and no look into submodules, whose settings the session may be able to write. So what lies in
    a repository of its own, and a directory of a project with submodules, is labelled both. The
    same when git is refused, for example because its settings come from a file of the project.
    """
    both = frozenset({ArgLabel.UNTRACKED_FILE, ArgLabel.MODIFIED_FILE})
    git_path = config.git_path
    if git_path is None or any(_may_hold_a_repository(path, config) for path in paths):
        return both
    deadline = time.monotonic() + GIT_STATUS_TIMEOUT_SECONDS

    def run(arguments: Sequence[str], env: Mapping[str, str]) -> bytes | None:
        try:
            done = subprocess.run(
                [git_path, "-C", config.workspace_root, *arguments],
                capture_output=True,
                timeout=max(deadline - time.monotonic(), 0.001),
                check=False,
                env=dict(env),
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return done.stdout if done.returncode == 0 else None

    try:
        prepared = prepare(run, config.workspace_root, {"PATH": os.defpath}, config.git_place)
    except GitRefused:
        return both
    status = run([*prepared.options, *STATUS_ARGUMENTS], prepared.environ)
    if status is None:
        return both
    labels: set[ArgLabel] = set()
    for code, entry in _status_entries(status):
        label = ArgLabel.UNTRACKED_FILE if code in ("??", "!!") else ArgLabel.MODIFIED_FILE
        is_directory = entry.endswith("/")
        absolute = os.path.join(prepared.repository.top, entry.rstrip("/"))
        for path in paths:
            if (
                path == absolute
                or (is_directory and is_inside(path, absolute))
                or (os.path.isdir(path) and is_inside(absolute, path))
            ):
                labels.add(label)
    return frozenset(labels)


STATUS_ARGUMENTS: tuple[str, ...] = (
    "status",
    "--porcelain=v1",
    "-z",
    "--untracked-files=normal",
    "--ignored=traditional",
    "--ignore-submodules=dirty",
)


def _may_hold_a_repository(path: str, config: HookConfig) -> bool:
    """Whether ``path`` is in a repository below the workspace, or a directory with submodules."""
    root = config.workspace_root
    if os.path.isdir(path) and os.path.lexists(os.path.join(root, ".gitmodules")):
        return True
    while path != root and is_inside(path, root):
        if os.path.lexists(os.path.join(path, ".git")):
            return True
        path = os.path.dirname(path)
    return False


def build_policy_input(
    event: HookInput,
    normalised: Normalised,
    config: HookConfig,
    *,
    root_session: str | None,
    seq: int,
) -> NotedInput:
    return NotedInput(
        source=PolicySource.HOOK,
        session_id=event.session_id,
        root_session=root_session,
        agent_id=event.agent_id or "main",
        seq=seq,
        tool=event.tool_name,
        args=normalised.args,
        args_digest=args_digest(event.tool_input),
        arg_labels=sorted(normalised.labels),
        profile=config.profile,
        manifest_digest=config.manifest_digest,
        note=call_note(event, config),
    )


def call_note(event: HookInput, config: HookConfig) -> CallNote:
    cwd = _base_directory(event, config)
    command = event.tool_input.get("command")
    return CallNote(
        tool_use_id=valid_call_id(event.tool_use_id),
        harmless=event.tool_name == "Bash"
        and isinstance(command, str)
        and command_is_harmless(
            command,
            cwd=cwd,
            workspace_root=config.workspace_root,
            git_is_closed=config.git_is_closed,
            environ=os.environ,
            git_runs_nothing=lambda directory: runs_nothing(
                config.workspace_root,
                directory=directory,
                git_path=config.git_path,
                place=config.git_place,
                environ=os.environ,
                git_is_closed=config.git_is_closed,
            ),
        ),
        fingerprint=command_fingerprint({**event.tool_input, "tool": event.tool_name}, cwd=cwd),
    )
