"""The sandbox profile: what a session may read, write and reach, as a value.

``ProfileIntent`` never depends on which files exist; anything that does belongs to
``ProfileExpansion``. The first is what gates ``run``; the second is regenerated each time.
Generation is deterministic: every collection is sorted and de-duplicated.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, Protocol

from crossguard_contracts import AgentProfile, Manifest

from .base import HarnessError, HarnessModel
from .paths import AbsGlob, AbsPath

Platform = Literal["darwin", "linux"]


class RuleId(StrEnum):
    READ_DENY_HOME = "read-deny.home"
    READ_DENY_HARNESS_HOME = "read-deny.harness-home"
    READ_DENY_CREDENTIAL_STORES = "read-deny.credential-stores"
    READ_DENY_SECRET_PATHS = "read-deny.secret-paths"
    READ_ALLOW_WORKSPACE = "read-allow.workspace"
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
    paths: tuple[AbsPath, ...]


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
    toolchain_dirs: tuple[AbsPath, ...]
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

    def walk(self, root: str) -> Iterator[WalkEntry]:
        pending: list[tuple[str, str]] = [(root, "")]
        while pending:
            directory, prefix = pending.pop()
            with os.scandir(directory) as scanner:
                entries = sorted(scanner, key=lambda entry: entry.name)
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
    return profiles[name]


def _root_rule(
    rule_id: RuleId, kind: FsRuleKind, permission: PermissionForm, origin: str, path: str
) -> FsRule:
    return FsRule(
        rule_id=rule_id,
        kind=kind,
        permission=permission,
        origin=origin,
        patterns=(path,),
        sandbox_entries=(path,),
    )


def build_profile(inputs: ProfileInputs, fs: FsView = OS_FS) -> SandboxProfile:
    """Build the profile from values only; the filesystem is read through ``fs``."""
    del fs  # the expansion that reads the filesystem is added with the full rule set
    chosen = select_profile(inputs.manifest, inputs.profile_name)
    rules = [
        _root_rule(
            RuleId.READ_DENY_HOME,
            FsRuleKind.READ_DENY,
            PermissionForm.NONE,
            "user home directory",
            inputs.user_home,
        ),
        _root_rule(
            RuleId.READ_DENY_HARNESS_HOME,
            FsRuleKind.READ_DENY,
            PermissionForm.READ_EDIT,
            "harness home",
            inputs.harness_home,
        ),
        _root_rule(
            RuleId.READ_ALLOW_WORKSPACE,
            FsRuleKind.READ_ALLOW,
            PermissionForm.NONE,
            "workspace root",
            inputs.workspace_root,
        ),
        _root_rule(
            RuleId.WRITE_DENY_HARNESS_HOME,
            FsRuleKind.WRITE_DENY,
            PermissionForm.EDIT,
            "harness home",
            inputs.harness_home,
        ),
    ]
    intent = ProfileIntent(
        manifest_digest=inputs.manifest_digest,
        profile_name=inputs.profile_name,
        platform=inputs.platform,
        workspace_root=inputs.workspace_root,
        harness_home=inputs.harness_home,
        user_home=inputs.user_home,
        toolchain_dirs=tuple(sorted(set(inputs.toolchain_dirs))),
        git_dir=inputs.git_dir,
        git_common_dir=inputs.git_common_dir,
        allowed_tools=tuple(sorted(set(chosen.allowed_tools))),
        allowed_domains=tuple(sorted(set(chosen.egress_allowlist))),
        denied_domains=(),
        fs_rules=tuple(sorted(rules, key=lambda rule: rule.rule_id.value)),
    )
    return SandboxProfile(
        intent=intent,
        expansion=ProfileExpansion(literals=(), unenforced_for_new_files=()),
    )
