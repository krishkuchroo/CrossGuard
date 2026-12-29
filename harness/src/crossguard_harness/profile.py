"""The sandbox profile: what a session may read, write and reach, as a value.

``ProfileIntent`` never depends on which files exist; anything that does belongs to
``ProfileExpansion``. The first is what gates ``run``; the second is regenerated each time.
Generation is deterministic: every collection is sorted and de-duplicated.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal, Protocol

from crossguard_contracts import AgentProfile, Manifest, match_path, validate_pattern

from .base import HarnessError, HarnessModel
from .paths import (
    AbsGlob,
    AbsPath,
    SandboxEntry,
    check_abs_glob,
    check_abs_path,
    is_within,
)

Platform = Literal["darwin", "linux"]

CREDENTIAL_STORE_PATHS: tuple[str, ...] = (
    ".ssh",
    ".config/gh",
    ".git-credentials",
    ".config/git/credentials",
    ".netrc",
    ".gnupg",
    "Library/Keychains",
    # The default harness home, where a person may also keep the agent's token in a file.
    ".config/crossguard",
)
GIT_CONFIG_FILES: tuple[str, ...] = (
    ".gitconfig",
    ".config/git/config",
    ".config/git/ignore",
    ".config/git/attributes",
)
BUILTIN_TOOLCHAIN_DIRS: tuple[str, ...] = (
    ".local/bin",
    ".local/share/uv",
    ".cache/uv",
    ".cargo",
    ".rustup",
    ".pyenv",
    ".nvm",
    ".npm",
)
OUTSIDE_DIRECTORIES: tuple[str, ...] = ("/etc", "/var/log")
"""Directories of the system that hold more than programs need. ``init`` probes that they are
closed, so none of them can be opened as a toolchain."""
MAX_LITERAL_ENTRIES = 2000
UNTRANSLATABLE_GLOB_CHARS = frozenset("[]{}()\\")

GITHUB_ROOTS: tuple[str, ...] = ("github.com", "githubusercontent.com")
GITHUB_DENIED_DOMAINS: tuple[str, ...] = (
    "github.com",
    "*.github.com",
    "githubusercontent.com",
    "*.githubusercontent.com",
)
EGRESS_HOST_PATTERN = re.compile(
    r"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[0-9]{1,5})?$"
)
TOOL_NAME_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

_LINUX_MISSING = "linux: a deny for a path that does not exist yet hides nothing"
_LINUX_GLOB = "linux: globs in sandbox lists cover only paths that exist when the command starts"
_DARWIN_PATTERN_CHARS = (
    "darwin: the sandbox reads this character as a pattern, match_path reads it literally"
)
_DARWIN_SYMLINK = (
    "darwin: the fixed part of this pattern passes through a symlink; "
    "it is denied at the link's target, not at the link path"
)
_DARWIN_UNWRITABLE = "darwin: the pattern cannot be written as an absolute sandbox path"
_NEW_FILES_WRITABLE = (
    "new files in this directory are writable even where no writable_paths entry matches them"
)


class RuleId(StrEnum):
    READ_DENY_OUTSIDE = "read-deny.outside"
    READ_DENY_HOME = "read-deny.home"
    READ_DENY_HARNESS_HOME = "read-deny.harness-home"
    READ_DENY_CREDENTIAL_STORES = "read-deny.credential-stores"
    READ_DENY_SECRET_PATHS = "read-deny.secret-paths"
    READ_ALLOW_WORKSPACE = "read-allow.workspace"
    READ_ALLOW_SYSTEM = "read-allow.system-paths"
    READ_ALLOW_AGENT_TEMP = "read-allow.agent-temp"
    READ_ALLOW_TOOLCHAINS = "read-allow.toolchains"
    READ_ALLOW_GIT_DIRS = "read-allow.git-dirs"
    READ_ALLOW_GIT_CONFIG = "read-allow.git-config-files"
    WRITE_ALLOW_GIT_DIRS = "write-allow.git-dirs"
    WRITE_DENY_HARNESS_HOME = "write-deny.harness-home"
    WRITE_DENY_GIT_HOOKS = "write-deny.git-hooks"
    WRITE_DENY_GIT_CONFIG = "write-deny.git-config"
    WRITE_DENY_PROTECTED_FILES = "write-deny.protected-files"
    WRITE_DENY_SECRET_PATHS = "write-deny.secret-paths"
    WRITE_DENY_OUTSIDE_WRITABLE = "write-deny.outside-writable-paths"
    EDIT_DENY_GIT = "edit-deny.git"
    EDIT_DENY_CLAUDE_MEMORY = "edit-deny.claude-memory"


class FsRuleKind(StrEnum):
    READ_DENY = "read_deny"
    READ_ALLOW = "read_allow"
    WRITE_DENY = "write_deny"
    WRITE_ALLOW = "write_allow"
    TOOL_EDIT_DENY = "tool_edit_deny"


class PermissionForm(StrEnum):
    """Which Claude Code permission rules accompany a sandbox rule."""

    NONE = "none"
    READ_EDIT = "read_edit"
    EDIT = "edit"


class FsRule(HarnessModel):
    rule_id: RuleId
    kind: FsRuleKind
    permission: PermissionForm
    origin: str
    patterns: tuple[AbsGlob, ...]
    sandbox_entries: tuple[AbsGlob, ...]


class FsExpansion(HarnessModel):
    rule_id: RuleId
    paths: tuple[SandboxEntry, ...]


class Limitation(HarnessModel):
    rule_id: RuleId
    pattern: str
    reason: str


class ProfileIntent(HarnessModel):
    manifest_digest: str
    profile_name: str
    platform: Platform
    workspace_root: AbsPath
    harness_home: AbsPath
    user_home: AbsPath
    toolchain_dirs: tuple[AbsPath, ...]
    git_dir: AbsPath
    git_common_dir: AbsPath
    allowed_tools: tuple[str, ...]
    allowed_domains: tuple[str, ...]
    denied_domains: tuple[str, ...]
    fs_rules: tuple[FsRule, ...]


class ProfileExpansion(HarnessModel):
    literals: tuple[FsExpansion, ...]
    unenforced_for_new_files: tuple[Limitation, ...]


class SandboxProfile(HarnessModel):
    intent: ProfileIntent
    expansion: ProfileExpansion

    def rule(self, rule_id: RuleId) -> FsRule | None:
        for candidate in self.intent.fs_rules:
            if candidate.rule_id == rule_id:
                return candidate
        return None

    def entries_for(self, rule_id: RuleId) -> tuple[str, ...]:
        """The rule's sandbox entries plus its literal expansion, sorted and de-duplicated."""
        found = self.rule(rule_id)
        entries: set[str] = set(found.sandbox_entries) if found else set()
        for expansion in self.expansion.literals:
            if expansion.rule_id == rule_id:
                entries.update(expansion.paths)
        return tuple(sorted(entries))


class ProfileInputs(HarnessModel):
    manifest: Manifest
    manifest_digest: str
    profile_name: str
    platform: Platform
    workspace_root: AbsPath
    harness_home: AbsPath
    user_home: AbsPath
    account_home: AbsPath | None = None
    toolchain_dirs: tuple[AbsPath, ...]
    system_reads: tuple[SandboxEntry, ...] = ()
    """What ``discover_system_reads`` found. Without it no program starts in the sandbox."""
    agent_temp: tuple[SandboxEntry, ...] = ()
    git_dir: AbsPath
    git_common_dir: AbsPath


@dataclass(frozen=True)
class WalkEntry:
    relpath: str
    is_dir: bool
    is_symlink: bool
    target: str | None


class FsView(Protocol):
    def exists(self, path: str) -> bool: ...
    def is_dir(self, path: str) -> bool: ...
    def is_file(self, path: str) -> bool: ...
    def realpath(self, path: str) -> str: ...
    def list_dir(self, path: str) -> list[str]: ...
    def read_link(self, path: str) -> str | None: ...
    def device(self, path: str) -> int | None: ...
    def walk(self, root: str) -> Iterator[WalkEntry]: ...


class OsFsView:
    """``FsView`` over the real filesystem; walking never follows a symlink."""

    def exists(self, path: str) -> bool:
        return os.path.lexists(path)

    def is_dir(self, path: str) -> bool:
        return os.path.isdir(path)

    def is_file(self, path: str) -> bool:
        return os.path.isfile(path)

    def realpath(self, path: str) -> str:
        return os.path.realpath(path)

    def list_dir(self, path: str) -> list[str]:
        return sorted(os.listdir(path))

    def read_link(self, path: str) -> str | None:
        """Where the link leads, or None when ``path`` is no link."""
        try:
            return os.readlink(path)
        except OSError:
            return None

    def device(self, path: str) -> int | None:
        try:
            return os.stat(path).st_dev
        except OSError:
            return None

    def walk(self, root: str) -> Iterator[WalkEntry]:
        pending: list[tuple[str, str]] = [(root, "")]
        while pending:
            directory, prefix = pending.pop()
            try:
                with os.scandir(directory) as scanner:
                    entries = sorted(scanner, key=lambda entry: entry.name)
            except OSError as exc:
                # Secret files may be in it, and a command could make it readable again.
                raise HarnessError(
                    f"directory {directory!r} of the workspace cannot be listed: {exc.strerror}",
                    remedy="make it readable for this account, or move it out of the workspace",
                ) from exc
            for entry in entries:
                if not prefix and entry.name == ".git":
                    continue
                rel = f"{prefix}{entry.name}"
                symlink = entry.is_symlink()
                directory_entry = entry.is_dir(follow_symlinks=False)
                yield WalkEntry(
                    relpath=rel,
                    is_dir=directory_entry,
                    is_symlink=symlink,
                    target=os.path.realpath(entry.path) if symlink else None,
                )
                if directory_entry:
                    pending.append((entry.path, rel + "/"))


OS_FS = OsFsView()


def select_profile(manifest: Manifest, name: str) -> AgentProfile:
    """The named agent profile, or a refusal listing the profiles that exist."""
    profiles = manifest.agent.profiles
    if name not in profiles:
        available = ", ".join(sorted(profiles)) or "none"
        raise HarnessError(
            f"profile {name!r} is not in the manifest; available: {available}",
            remedy="pass --profile with one of the listed names, or add the profile to "
            "security-arch.yaml on the default branch",
        )
    servers = [server.name for server in profiles[name].mcp_servers]
    repeated = sorted({server for server in servers if servers.count(server) > 1})
    if repeated:
        # The proxy would start the first, and asks_first of the last would count.
        raise HarnessError(
            f"profile {name!r} has more than one MCP server of the same name: "
            f"{', '.join(map(repr, repeated))}",
            remedy="give each server of the profile a name of its own in security-arch.yaml on "
            "the default branch",
        )
    return profiles[name]


def read_only_notice(chosen: AgentProfile, profile_name: str) -> str | None:
    """What to say about a profile that lets nothing be changed; an empty list allows no path."""
    if chosen.writable_paths:
        return None
    return (
        f"no file that is in the workspace at the start can be changed: profile {profile_name!r} "
        'names no writable_paths; ["**"] would allow all but the protected files'
    )


def unmarked_tools_notices(chosen: AgentProfile) -> list[str]:
    """One line per MCP server with tools that ask nobody; only a person knows which of them act."""
    return [
        f"MCP server {server.name!r}: nobody is asked before {', '.join(unmarked)}, also after "
        "the session read outside content; name the tools that act in asks_first"
        for server in chosen.mcp_servers
        if (unmarked := sorted(set(server.tools) - set(server.asks_first)))
    ]


def _make_rule(
    rule_id: RuleId,
    kind: FsRuleKind,
    permission: PermissionForm,
    origin: str,
    patterns: Iterable[str],
    sandbox_entries: Iterable[str] | None = None,
) -> FsRule:
    shown = tuple(sorted(set(patterns)))
    entries = shown if sandbox_entries is None else tuple(sorted(set(sandbox_entries)))
    return FsRule(
        rule_id=rule_id,
        kind=kind,
        permission=permission,
        origin=origin,
        patterns=shown,
        sandbox_entries=entries,
    )


def _root_rule(
    rule_id: RuleId, kind: FsRuleKind, permission: PermissionForm, origin: str, path: str
) -> FsRule:
    return _make_rule(rule_id, kind, permission, origin, (path,))


@dataclass
class _Collected:
    """Literal paths and limitations gathered while the rules are built."""

    literals: dict[RuleId, set[str]] = field(default_factory=dict[RuleId, set[str]])
    limits: set[tuple[RuleId, str, str]] = field(default_factory=set[tuple[RuleId, str, str]])

    def add(self, rule_id: RuleId, path: str) -> None:
        try:
            check_abs_path(path)
        except ValueError as exc:
            raise HarnessError(
                f"workspace path {path!r} cannot be listed as a sandbox path: {exc}",
                remedy="rename or remove the path, or narrow the manifest patterns that match it",
            ) from exc
        self.literals.setdefault(rule_id, set()).add(path)

    def add_entries(self, rule_id: RuleId, entries: Iterable[str]) -> None:
        """Entries of the machine, not of the workspace; a link or a glob may be among them."""
        self.literals.setdefault(rule_id, set()).update(entries)

    def limit(self, rule_id: RuleId, pattern: str, reason: str) -> None:
        self.limits.add((rule_id, pattern, reason))


def _safe_match(pattern: str, relpath: str) -> bool:
    """``match_path`` that names the path when it refuses it."""
    try:
        return match_path(pattern, relpath)
    except ValueError as exc:
        raise HarnessError(
            f"workspace path {relpath!r} cannot be matched against manifest patterns: {exc}",
            remedy="rename the path so that it is a plain repository-relative path",
        ) from exc


def _has_wildcard(text: str) -> bool:
    return "*" in text or "?" in text


def _candidate_rule(
    rule_id: RuleId,
    kind: FsRuleKind,
    permission: PermissionForm,
    origin: str,
    candidates: Sequence[str],
    *,
    platform: Platform,
    fs: FsView,
    collected: _Collected,
    missing_is_limit: bool,
) -> FsRule:
    """A rule over fixed candidate paths: all on darwin, only the existing ones on linux."""
    for candidate in candidates:
        if fs.exists(candidate):
            collected.add(rule_id, candidate)
        elif platform == "linux" and missing_is_limit:
            collected.limit(rule_id, candidate, _LINUX_MISSING)
    entries = candidates if platform == "darwin" else ()
    return _make_rule(rule_id, kind, permission, origin, candidates, entries)


def _expand_pattern(
    rule_id: RuleId,
    pattern: str,
    *,
    workspace: str,
    entries: Sequence[WalkEntry],
    fs: FsView,
    collected: _Collected,
) -> None:
    """List the existing workspace paths ``pattern`` matches, through ``match_path``."""
    directory = pattern[:-3] if pattern.endswith("/**") else None
    covered: list[str] = []
    for entry in entries:
        relpath = entry.relpath
        if any(relpath.startswith(root + "/") for root in covered):
            continue
        absolute = f"{workspace}/{relpath}"
        if directory is not None and _safe_match(directory, relpath):
            if entry.is_symlink:
                collected.add(rule_id, fs.realpath(absolute))
            elif entry.is_dir:
                collected.add(rule_id, absolute)
                covered.append(relpath)
            continue
        if _safe_match(pattern, relpath):
            collected.add(rule_id, fs.realpath(absolute) if entry.is_symlink else absolute)


def _manifest_rule(
    rule_id: RuleId,
    kind: FsRuleKind,
    permission: PermissionForm,
    origin: str,
    patterns: Sequence[str],
    *,
    platform: Platform,
    workspace: str,
    entries: Sequence[WalkEntry],
    fs: FsView,
    collected: _Collected,
) -> FsRule:
    """A rule over manifest globs: glob entries on darwin, literals from ``match_path`` on both."""
    shown: list[str] = []
    sandbox: list[str] = []
    for pattern in dict.fromkeys(patterns):
        full = f"{workspace}/{pattern}"
        reason: str | None = None
        try:
            check_abs_glob(full)
        except ValueError as exc:
            reason = _DARWIN_SYMLINK if "symlink-resolved" in str(exc) else _DARWIN_UNWRITABLE
        else:
            shown.append(full)
        if platform == "darwin":
            if reason is None and UNTRANSLATABLE_GLOB_CHARS.intersection(pattern):
                reason = _DARWIN_PATTERN_CHARS
            if reason is None:
                sandbox.append(full)
            else:
                collected.limit(rule_id, pattern, reason)
        else:
            base = pattern[:-3] if pattern.endswith("/**") else None
            covered = (
                base is not None and not _has_wildcard(base) and fs.is_dir(f"{workspace}/{base}")
            )
            if not covered:
                collected.limit(rule_id, pattern, _LINUX_GLOB)
        _expand_pattern(
            rule_id, pattern, workspace=workspace, entries=entries, fs=fs, collected=collected
        )
    return _make_rule(rule_id, kind, permission, origin, shown, sandbox)


def _normalise_writable(entry: str) -> str:
    text = entry
    while text.startswith("./"):
        text = text[2:]
    return text.rstrip("/")


def _could_match_under(entry: Sequence[str], directory: Sequence[str]) -> bool:
    """Whether a writable entry could match a path strictly below ``directory``."""
    for index, wanted in enumerate(directory):
        if index >= len(entry):
            return False
        segment = entry[index]
        if segment == "**" or _has_wildcard(segment):
            return True
        if segment != wanted:
            return False
    return len(entry) > len(directory)


def _writable_complement(
    profile_name: str,
    chosen: AgentProfile,
    *,
    workspace: str,
    entries: Sequence[WalkEntry],
    fs: FsView,
    collected: _Collected,
) -> FsRule | None:
    """Write-deny what no ``writable_paths`` entry covers (D-29); ``None`` when all is writable."""
    normalised = [_normalise_writable(entry) for entry in chosen.writable_paths]
    if any(entry in ("", ".", "**") for entry in normalised):
        return None
    for raw, entry in zip(chosen.writable_paths, normalised, strict=True):
        try:
            validate_pattern(entry)
        except ValueError as exc:
            raise HarnessError(
                f"writable_paths entry {raw!r} is not a usable path glob: {exc}",
                remedy="write a repository-relative glob such as src/** or docs/*.md",
            ) from exc
        if not _has_wildcard(entry) and fs.is_dir(f"{workspace}/{entry}"):
            raise HarnessError(
                f"writable_paths entry {raw!r} names a directory, which matches the directory "
                "path only and none of its contents",
                remedy=f"write {entry}/** to make its contents writable",
            )
    segments = [entry.split("/") for entry in normalised]
    rule_id = RuleId.WRITE_DENY_OUTSIDE_WRITABLE
    denied_whole: list[str] = []
    holding: set[str] = set()
    for entry in entries:
        relpath = entry.relpath
        if any(relpath.startswith(root + "/") for root in denied_whole):
            continue
        absolute = f"{workspace}/{relpath}"
        if entry.is_dir and not entry.is_symlink:
            below = relpath.split("/")
            if not any(_could_match_under(item, below) for item in segments):
                collected.add(rule_id, absolute)
                denied_whole.append(relpath)
            continue
        if any(_safe_match(item, relpath) for item in normalised):
            holding.add(relpath.rpartition("/")[0] or ".")
            continue
        if entry.is_symlink:
            target = fs.realpath(absolute)
            if is_within(target, workspace) and not is_within(target, f"{workspace}/.git"):
                collected.add(rule_id, target)
        else:
            collected.add(rule_id, absolute)
    for directory in {".", *holding}:
        collected.limit(rule_id, directory, _NEW_FILES_WRITABLE)
    listed = ", ".join(sorted(set(normalised))) or "none"
    return _make_rule(
        rule_id,
        FsRuleKind.WRITE_DENY,
        PermissionForm.EDIT,
        f"agent.profiles.{profile_name}.writable_paths: {listed}",
        (),
    )


def _egress_host(entry: str) -> str:
    host = entry.strip().lower().rstrip(".")
    head, separator, port = host.rpartition(":")
    if separator and port.isdigit() and ":" not in head:
        host = head
    return host.rstrip(".")


def covers_github(entry: str) -> bool:
    """Whether an egress entry is, sits under, or is a wildcard covering a GitHub domain."""
    host = _egress_host(entry)
    if host == "*":
        return True
    suffix = host[2:] if host.startswith("*.") else None
    for root in GITHUB_ROOTS:
        if suffix is None:
            if host == root or host.endswith("." + root):
                return True
        elif root == suffix or root.endswith("." + suffix) or suffix.endswith("." + root):
            return True
    return False


def check_egress_entry(entry: str) -> str:
    """The lower-cased entry, or a refusal naming it (GitHub first, then host syntax)."""
    if covers_github(entry):
        raise HarnessError(
            f"egress_allowlist entry {entry} would give the session a network route to GitHub; "
            "the session has no route to GitHub (spec 5.3)",
            remedy="remove it; GitHub is reached only through the harness's own tools",
        )
    lowered = entry.lower()
    if not EGRESS_HOST_PATTERN.fullmatch(lowered):
        raise HarnessError(
            f"egress_allowlist entry {entry!r} is not a host name, a *.host wildcard or "
            "host:port; a pattern such as example.* matches nothing in the sandbox",
            remedy="write an exact host (pypi.org), a subdomain wildcard (*.pythonhosted.org) "
            "or a host with a port (pypi.org:443)",
        )
    return lowered


def check_allowed_tools(tools: Iterable[str]) -> tuple[str, ...]:
    """Bare built-in tool names only: no rule syntax, no MCP names (their meaning comes later)."""
    checked: set[str] = set()
    for tool in tools:
        if tool.startswith("mcp__") or not TOOL_NAME_PATTERN.fullmatch(tool):
            raise HarnessError(
                f"allowed_tools entry {tool!r} is not a bare tool name",
                remedy="list tool names such as Read, Edit or Bash; rules like Bash(git *) "
                "and MCP tool names are not accepted in this profile",
            )
        checked.add(tool)
    return tuple(sorted(checked))


def discover_toolchain_dirs(*, user_home: str, extra: Sequence[str], fs: FsView) -> tuple[str, ...]:
    """The built-in toolchain locations that exist plus every ``--toolchain-dir``, resolved."""
    found: set[str] = set()
    for name in BUILTIN_TOOLCHAIN_DIRS:
        candidate = fs.realpath(os.path.join(user_home, name))
        if fs.is_dir(candidate):
            found.add(candidate)
    for entry in extra:
        resolved = fs.realpath(entry)
        if not fs.is_dir(resolved):
            raise HarnessError(
                f"toolchain directory {entry!r} is not an existing directory",
                remedy="pass an existing directory to --toolchain-dir",
            )
        found.add(resolved)
    return tuple(sorted(found))


def validate_toolchain_dirs(
    dirs: Sequence[str], *, user_home: str, harness_home: str, account_home: str | None = None
) -> None:
    """Refuse a toolchain directory that would uncover the home, the harness or a credential."""
    home = os.path.realpath(user_home)
    protected: list[tuple[str, str]] = [
        (os.path.realpath(harness_home), "the harness home"),
        (os.path.realpath(os.path.join(home, ".claude")), "the Claude Code directory"),
    ]
    protected.extend(
        (os.path.realpath(os.path.join(root, name)), "a credential store")
        for root in (home, account_home)
        if root is not None
        for name in CREDENTIAL_STORE_PATHS
    )
    for directory in dirs:
        for path in OUTSIDE_DIRECTORIES:
            if is_within(path, directory):
                raise HarnessError(
                    f"toolchain directory {directory!r} opens {path}, "
                    "which holds more than programs",
                    remedy="pass the directory that the program is installed in",
                )
        if os.path.realpath(directory) == home:
            raise HarnessError(
                f"toolchain directory {directory!r} is the user home directory; "
                "allowing reads there would uncover everything the home deny covers",
                remedy="pass a narrower directory such as ~/.cargo",
            )
        for path, what in protected:
            if is_within(path, directory):
                raise HarnessError(
                    f"toolchain directory {directory!r} contains {what} ({path!r}); "
                    "allowing reads there would uncover it",
                    remedy="pass a narrower directory that does not contain it",
                )
            if is_within(directory, path):
                raise HarnessError(
                    f"toolchain directory {directory!r} is inside {what} ({path!r}); "
                    "allowing reads there would uncover it",
                    remedy="pass a directory outside it",
                )


MAX_ADVISED_PATH = 300


def may_be_advised(
    directory: str, *, user_home: str, harness_home: str, account_home: str | None
) -> bool:
    """Whether ``init`` may name ``directory`` as one to open with ``--toolchain-dir``.

    Where a link leads is no reason to open a place with other things in it. So nothing in a home
    is advised, outside the places where toolchains are kept, and nothing that would be refused,
    such as a directory above a home.
    The path has to be one that can be copied from the terminal as it is.
    """
    if len(directory) > MAX_ADVISED_PATH or not directory.isprintable():
        return False
    for home in (user_home, account_home):
        if home is None:
            continue
        places = [os.path.join(home, name) for name in BUILTIN_TOOLCHAIN_DIRS]
        if is_within(directory, home) and not any(is_within(directory, p) for p in places):
            return False
    try:
        check_abs_path(directory)
        validate_toolchain_dirs(
            (directory,),
            user_home=user_home,
            harness_home=harness_home,
            account_home=account_home,
        )
    except (HarnessError, ValueError):
        return False
    return True


def _count_literals(collected: _Collected, limit: int) -> None:
    total = sum(len(paths) for paths in collected.literals.values())
    if total <= limit:
        return
    biggest = max(
        collected.literals, key=lambda rule_id: (len(collected.literals[rule_id]), rule_id)
    )
    raise HarnessError(
        f"{total} literal paths would be emitted; the limit is {limit}; "
        f"{biggest.value} contributes {len(collected.literals[biggest])}",
        remedy="narrow the manifest patterns or writable_paths",
    )


def build_profile(
    inputs: ProfileInputs, fs: FsView = OS_FS, *, max_literals: int = MAX_LITERAL_ENTRIES
) -> SandboxProfile:
    """Build the profile from values only; the filesystem is read through ``fs``."""
    validate_toolchain_dirs(
        inputs.toolchain_dirs,
        user_home=inputs.user_home,
        harness_home=inputs.harness_home,
        account_home=inputs.account_home,
    )
    chosen = select_profile(inputs.manifest, inputs.profile_name)
    workspace = inputs.workspace_root
    platform = inputs.platform
    home = inputs.user_home
    collected = _Collected()
    walked = sorted(fs.walk(workspace), key=lambda entry: entry.relpath)

    def under_home(*names: str) -> list[str]:
        return [fs.realpath(os.path.join(home, name)) for name in names]

    # A session with another HOME runs with the same account, so its stores count too.
    homes = dict.fromkeys(root for root in (home, inputs.account_home) if root is not None)
    stores = [
        fs.realpath(os.path.join(root, name)) for root in homes for name in CREDENTIAL_STORE_PATHS
    ]

    # The rules for the home, the harness home and the stores stay beside the one for "/": they win
    # over an allowed directory above them, which "/" does not.
    rules: list[FsRule] = [
        _root_rule(
            RuleId.READ_DENY_OUTSIDE,
            FsRuleKind.READ_DENY,
            PermissionForm.NONE,
            "everything that no other rule allows",
            "/",
        ),
        _make_rule(
            RuleId.READ_DENY_HOME,
            FsRuleKind.READ_DENY,
            PermissionForm.NONE,
            "user home directory, and the home of the account when HOME names another one",
            [root for root in homes if root != "/"],
        ),
        _root_rule(
            RuleId.READ_DENY_HARNESS_HOME,
            FsRuleKind.READ_DENY,
            PermissionForm.READ_EDIT,
            "harness home",
            inputs.harness_home,
        ),
        _candidate_rule(
            RuleId.READ_DENY_CREDENTIAL_STORES,
            FsRuleKind.READ_DENY,
            PermissionForm.READ_EDIT,
            "credential stores under the user home and the home of the account",
            stores,
            platform=platform,
            fs=fs,
            collected=collected,
            missing_is_limit=True,
        ),
        _root_rule(
            RuleId.READ_ALLOW_WORKSPACE,
            FsRuleKind.READ_ALLOW,
            PermissionForm.NONE,
            "workspace root",
            workspace,
        ),
        _root_rule(
            RuleId.WRITE_DENY_HARNESS_HOME,
            FsRuleKind.WRITE_DENY,
            PermissionForm.EDIT,
            "harness home",
            inputs.harness_home,
        ),
    ]
    rules.append(
        _make_rule(
            RuleId.READ_ALLOW_TOOLCHAINS,
            FsRuleKind.READ_ALLOW,
            PermissionForm.NONE,
            "toolchain directories",
            inputs.toolchain_dirs,
        )
    )
    for rule_id, origin, found in (
        (RuleId.READ_ALLOW_SYSTEM, "system paths that programs need", inputs.system_reads),
        (RuleId.READ_ALLOW_AGENT_TEMP, "the agent's files for its commands", inputs.agent_temp),
    ):
        # What exists differs between machines and days, so it is no part of the intent.
        rules.append(_make_rule(rule_id, FsRuleKind.READ_ALLOW, PermissionForm.NONE, origin, ()))
        collected.add_entries(rule_id, found)
    outside = tuple(
        sorted(
            {
                path
                for path in (inputs.git_dir, inputs.git_common_dir)
                if not is_within(path, workspace)
            }
        )
    )
    rules.append(
        _make_rule(
            RuleId.READ_ALLOW_GIT_DIRS,
            FsRuleKind.READ_ALLOW,
            PermissionForm.NONE,
            "git directories outside the workspace",
            outside,
        )
    )
    rules.append(
        _make_rule(
            RuleId.WRITE_ALLOW_GIT_DIRS,
            FsRuleKind.WRITE_ALLOW,
            PermissionForm.NONE,
            "git directories outside the workspace",
            outside,
        )
    )
    rules.append(
        _candidate_rule(
            RuleId.READ_ALLOW_GIT_CONFIG,
            FsRuleKind.READ_ALLOW,
            PermissionForm.NONE,
            "git configuration files under the user home",
            under_home(*GIT_CONFIG_FILES),
            platform=platform,
            fs=fs,
            collected=collected,
            missing_is_limit=False,
        )
    )
    git_roots = sorted({inputs.git_common_dir, inputs.git_dir})
    rules.append(
        _candidate_rule(
            RuleId.WRITE_DENY_GIT_HOOKS,
            FsRuleKind.WRITE_DENY,
            PermissionForm.EDIT,
            "git hooks directories",
            [fs.realpath(os.path.join(root, "hooks")) for root in git_roots],
            platform=platform,
            fs=fs,
            collected=collected,
            missing_is_limit=True,
        )
    )
    config_paths = [
        os.path.join(inputs.git_common_dir, "config"),
        os.path.join(inputs.git_common_dir, "config.worktree"),
        os.path.join(inputs.git_dir, "config.worktree"),
    ]
    rules.append(
        _candidate_rule(
            RuleId.WRITE_DENY_GIT_CONFIG,
            FsRuleKind.WRITE_DENY,
            PermissionForm.EDIT,
            "git configuration files",
            [fs.realpath(path) for path in config_paths],
            platform=platform,
            fs=fs,
            collected=collected,
            missing_is_limit=True,
        )
    )
    manifest = inputs.manifest
    for rule_id, kind, permission, origin, patterns in (
        (
            RuleId.READ_DENY_SECRET_PATHS,
            FsRuleKind.READ_DENY,
            PermissionForm.READ_EDIT,
            "manifest secret_paths",
            list(manifest.secret_paths),
        ),
        (
            RuleId.WRITE_DENY_SECRET_PATHS,
            FsRuleKind.WRITE_DENY,
            PermissionForm.EDIT,
            "manifest secret_paths",
            list(manifest.secret_paths),
        ),
        (
            RuleId.WRITE_DENY_PROTECTED_FILES,
            FsRuleKind.WRITE_DENY,
            PermissionForm.NONE,
            "manifest protected_files and the default protected files",
            manifest.effective_protected_files(),
        ),
    ):
        rules.append(
            _manifest_rule(
                rule_id,
                kind,
                permission,
                origin,
                patterns,
                platform=platform,
                workspace=workspace,
                entries=walked,
                fs=fs,
                collected=collected,
            )
        )
    complement = _writable_complement(
        inputs.profile_name,
        chosen,
        workspace=workspace,
        entries=walked,
        fs=fs,
        collected=collected,
    )
    if complement is not None:
        rules.append(complement)
    edit_denied = {
        fs.realpath(os.path.join(workspace, ".git")),
        inputs.git_dir,
        inputs.git_common_dir,
    }
    rules.append(
        _make_rule(
            RuleId.EDIT_DENY_GIT,
            FsRuleKind.TOOL_EDIT_DENY,
            PermissionForm.EDIT,
            "the git directories of the workspace",
            sorted(edit_denied),
        )
    )
    rules.append(
        _make_rule(
            RuleId.EDIT_DENY_CLAUDE_MEMORY,
            FsRuleKind.TOOL_EDIT_DENY,
            PermissionForm.EDIT,
            "Claude Code memory directory",
            under_home(".claude/projects"),
        )
    )
    _count_literals(collected, max_literals)
    intent = ProfileIntent(
        manifest_digest=inputs.manifest_digest,
        profile_name=inputs.profile_name,
        platform=platform,
        workspace_root=workspace,
        harness_home=inputs.harness_home,
        user_home=home,
        toolchain_dirs=tuple(sorted(set(inputs.toolchain_dirs))),
        git_dir=inputs.git_dir,
        git_common_dir=inputs.git_common_dir,
        allowed_tools=check_allowed_tools(chosen.allowed_tools),
        allowed_domains=tuple(
            sorted({check_egress_entry(item) for item in chosen.egress_allowlist})
        ),
        denied_domains=tuple(sorted(GITHUB_DENIED_DOMAINS)),
        fs_rules=tuple(sorted(rules, key=lambda rule: rule.rule_id.value)),
    )
    expansion = ProfileExpansion(
        literals=tuple(
            FsExpansion(rule_id=rule_id, paths=tuple(sorted(paths)))
            for rule_id, paths in sorted(collected.literals.items(), key=lambda item: item[0].value)
            if paths
        ),
        unenforced_for_new_files=tuple(
            Limitation(rule_id=rule_id, pattern=pattern, reason=reason)
            for rule_id, pattern, reason in sorted(
                collected.limits, key=lambda item: (item[0].value, item[1], item[2])
            )
        ),
    )
    return SandboxProfile(intent=intent, expansion=expansion)


def opened_directories(profile: SandboxProfile) -> tuple[str, ...]:
    """The paths a command may read, without the entries that stand for a link or for a pattern."""
    return tuple(
        entry
        for rule in profile.intent.fs_rules
        if rule.kind is FsRuleKind.READ_ALLOW
        for entry in profile.entries_for(rule.rule_id)
        if not set("*?[").intersection(entry)
    )


def writable_directories(profile: SandboxProfile) -> tuple[str, ...]:
    """Where a command may write by this profile: what is found there may be its work."""
    entries = [
        entry
        for rule in profile.intent.fs_rules
        if rule.kind is FsRuleKind.WRITE_ALLOW or rule.rule_id is RuleId.READ_ALLOW_AGENT_TEMP
        for entry in profile.entries_for(rule.rule_id)
        if not set("*?[").intersection(entry)
    ]
    return (profile.intent.workspace_root, *entries)
