"""Argument labels derived from normalised arguments (D-07).

Pure functions, shared by the hook client and the policy decision point, so both compute
the same non-git labels from the same facts. Command-string matching is used only to add
``unlisted_bash_command``: it can taint a session and can never allow a call that would
otherwise be denied.
"""

from __future__ import annotations

import os
import shlex
import unicodedata
from collections.abc import Iterable, Sequence

from crossguard_contracts import ArgLabel, NormalisedArgs, match_any

TAINT_LABELS: frozenset[ArgLabel] = frozenset(
    {
        ArgLabel.WEB_FETCH,
        ArgLabel.ISSUE_OR_PR_VIEW,
        ArgLabel.MCP_CALL,
        ArgLabel.UNTRACKED_FILE,
        ArgLabel.MODIFIED_FILE,
        ArgLabel.DEPENDENCY_FILE,
        ArgLabel.UNLISTED_BASH_COMMAND,
    }
)
"""The labels that taint a session when a call carries them (spec 5.3)."""

DEPENDENCY_DIR_NAMES: frozenset[str] = frozenset(
    {"site-packages", "dist-packages", "node_modules", ".venv", "vendor"}
)
VIEW_ISSUE_TOOL = "mcp__crossguard__view_issue"
MCP_PREFIX = "mcp__"
PROBE_NAME = "_crossguard_probe"

KNOWN_CLEAN_COMMANDS: tuple[tuple[str, ...], ...] = (
    ("ls",),
    ("pwd",),
    ("echo",),
    ("true",),
    ("git", "status"),
    ("git", "diff"),
    ("git", "log"),
    ("git", "branch"),
    ("git", "add"),
    ("git", "commit"),
    ("pytest",),
    ("ruff",),
    ("pyright",),
    ("uv", "run", "pytest"),
    ("uv", "run", "ruff"),
    ("uv", "run", "pyright"),
)
SHELL_OPERATOR_MARKERS: tuple[str, ...] = (";", "&", "|", ">", "<", "`", "$(", "\n", "\r")

_SEARCH_TOOLS = frozenset({"Grep", "Glob", "LS"})


def argv_is_known_clean(argv: Sequence[str]) -> bool:
    """No shell operator in any token, and the start of ``argv`` is a listed command."""
    if any(marker in token for token in argv for marker in SHELL_OPERATOR_MARKERS):
        return False
    return any(tuple(argv[: len(prefix)]) == prefix for prefix in KNOWN_CLEAN_COMMANDS)


def command_is_known_clean(command: str) -> bool:
    """The raw string holds no operator, splits as a shell would, and ``argv`` is listed."""
    if any(marker in command for marker in SHELL_OPERATOR_MARKERS):
        return False
    try:
        argv = shlex.split(command)
    except ValueError:
        return False
    return argv_is_known_clean(argv)


def _entry_host(entry: str) -> str:
    host = entry.strip().lower().rstrip(".")
    head, separator, port = host.rpartition(":")
    if separator and port.isdigit() and ":" not in head:
        host = head
    return host.rstrip(".")


def host_is_allowlisted(host: str, allowlist: Iterable[str]) -> bool:
    """``*.x`` admits hosts ending in ``.x`` and not ``x`` itself; any other entry must equal."""
    candidate = host.lower().rstrip(".")
    for entry in allowlist:
        allowed = _entry_host(entry)
        if allowed.startswith("*."):
            if candidate.endswith(allowed[1:]) and len(candidate) > len(allowed) - 1:
                return True
        elif candidate == allowed:
            return True
    return False


def is_inside(path: str, root: str) -> bool:
    prefix = root if root.endswith("/") else root + "/"
    return path == root or path.startswith(prefix)


def _fold(text: str) -> str:
    """One spelling per name: Unicode-normalised and case-folded, as such volumes compare them."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def path_labels(
    paths: Iterable[str],
    *,
    workspace_root: str,
    secret_paths: Sequence[str],
    protected_files: Sequence[str],
    directories: bool,
) -> frozenset[ArgLabel]:
    labels: set[ArgLabel] = set()
    for path in paths:
        if not is_inside(path, workspace_root):
            labels.add(ArgLabel.OUTSIDE_WORKSPACE)
            if DEPENDENCY_DIR_NAMES.intersection(path.split("/")):
                labels.add(ArgLabel.DEPENDENCY_FILE)
            continue
        rel = os.path.relpath(path, workspace_root).replace(os.sep, "/")
        if DEPENDENCY_DIR_NAMES.intersection(rel.split("/")):
            labels.add(ArgLabel.DEPENDENCY_FILE)
        if rel == ".":
            continue
        # Matched as written and folded: on a case-insensitive volume ``.ENV`` is ``.env``, and
        # a decomposed name is the composed one.
        folded = _fold(rel)
        secret_folded = [_fold(pattern) for pattern in secret_paths]
        protected_folded = [_fold(pattern) for pattern in protected_files]
        try:
            if (
                match_any(secret_paths, rel)
                or match_any(secret_folded, folded)
                or (
                    directories
                    and (
                        match_any(secret_paths, f"{rel}/{PROBE_NAME}")
                        or match_any(secret_folded, f"{folded}/{PROBE_NAME}")
                    )
                )
            ):
                labels.add(ArgLabel.SECRET_PATH)
            if match_any(protected_files, rel) or match_any(protected_folded, folded):
                labels.add(ArgLabel.PROTECTED_FILE)
        except ValueError:
            labels.add(ArgLabel.SECRET_PATH)
    return frozenset(labels)


def tool_labels(tool: str) -> frozenset[ArgLabel]:
    labels: set[ArgLabel] = set()
    if tool in ("WebFetch", "WebSearch"):
        labels.add(ArgLabel.WEB_FETCH)
    if tool.startswith(MCP_PREFIX):
        labels.add(ArgLabel.MCP_CALL)
    if tool == VIEW_ISSUE_TOOL:
        labels.add(ArgLabel.ISSUE_OR_PR_VIEW)
    return frozenset(labels)


def derive_labels(
    tool: str,
    args: NormalisedArgs,
    *,
    workspace_root: str,
    secret_paths: Sequence[str],
    protected_files: Sequence[str],
    egress_allowlist: Sequence[str],
) -> frozenset[ArgLabel]:
    """Every label that follows from the tool name, the normalised arguments and the lists."""
    labels = set(tool_labels(tool))
    labels |= path_labels(
        args.paths,
        workspace_root=workspace_root,
        secret_paths=secret_paths,
        protected_files=protected_files,
        directories=tool in _SEARCH_TOOLS,
    )
    if args.url_host is None:
        if tool == "WebFetch":
            labels.add(ArgLabel.EGRESS_NOT_ALLOWLISTED)
    elif not host_is_allowlisted(args.url_host, egress_allowlist):
        labels.add(ArgLabel.EGRESS_NOT_ALLOWLISTED)
    if tool == "Bash" and (args.argv is None or not argv_is_known_clean(args.argv)):
        labels.add(ArgLabel.UNLISTED_BASH_COMMAND)
    return frozenset(labels)
