"""The Claude Code settings file generated from a profile.

Two path renderers exist because the two syntaxes differ: sandbox lists take ``/abs/path``,
permission rules take ``//abs/path`` (a single leading slash there anchors at the settings
file's directory and matches nothing useful). Only ``Read`` and ``Edit`` rules are emitted:
a ``Write(...)`` rule never matches.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from pydantic import ConfigDict
from pydantic.alias_generators import to_camel

from crossguard_contracts import canonical_json

from .base import HarnessError, HarnessModel
from .environment import SESSION_DENIED_NAMES
from .install import SessionDir
from .paths import SandboxEntry, write_private_file
from .policy_session import hook_registration_shape
from .profile import FsRuleKind, PermissionForm, ProfileExpansion, SandboxProfile
from .proxy_session import PROXY_SERVER_NAME, proxy_registration_shape
from .system_reads import SYSTEM_READS

GENERATOR_VERSION = "1"
SETTINGS_MAX_BYTES = 2 * 1024 * 1024
PROXY_TOOLS_RULE = f"mcp__{PROXY_SERVER_NAME}"
"""The permission rule for every tool of the harness's own proxy."""
EMPTY_MCP_CONFIG: dict[str, object] = {"mcpServers": {}}


class _SettingsModel(HarnessModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, alias_generator=to_camel, populate_by_name=True
    )


class SandboxFilesystem(_SettingsModel):
    deny_read: tuple[SandboxEntry, ...]
    allow_read: tuple[SandboxEntry, ...]
    allow_write: tuple[SandboxEntry, ...]
    deny_write: tuple[SandboxEntry, ...]


class SandboxNetwork(_SettingsModel):
    allowed_domains: tuple[str, ...]
    denied_domains: tuple[str, ...]
    strict_allowlist: bool
    allow_all_unix_sockets: bool
    allow_local_binding: bool


class SandboxCredentialEnvVar(_SettingsModel):
    name: str
    mode: Literal["deny"]


class SandboxCredentials(_SettingsModel):
    env_vars: tuple[SandboxCredentialEnvVar, ...]


class SandboxSettings(_SettingsModel):
    enabled: bool
    fail_if_unavailable: bool
    allow_unsandboxed_commands: bool
    auto_allow_bash_if_sandboxed: bool
    enable_weaker_nested_sandbox: bool
    enable_weaker_network_isolation: bool
    filesystem: SandboxFilesystem
    network: SandboxNetwork
    credentials: SandboxCredentials


class PermissionSettings(_SettingsModel):
    default_mode: str
    disable_bypass_permissions_mode: str
    block_reads_outside_working_directories: bool
    block_writes_outside_working_directories: bool
    allow: tuple[str, ...]
    deny: tuple[str, ...]


class ClaudeSettings(_SettingsModel):
    sandbox: SandboxSettings
    permissions: PermissionSettings
    auto_memory_enabled: bool
    disable_claude_ai_connectors: bool
    hooks: dict[str, object] | None = None


def sandbox_path(path: str) -> str:
    """A sandbox list entry: exactly one leading slash."""
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError(f"sandbox entries start with a single '/': {path!r}")
    return path


def permission_path(path: str) -> str:
    """A permission-rule path: two leading slashes anchor at the filesystem root."""
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError(f"expected an absolute path with a single leading '/': {path!r}")
    return "/" + path


_LIST_FOR_KIND: dict[FsRuleKind, str] = {
    FsRuleKind.READ_DENY: "deny_read",
    FsRuleKind.READ_ALLOW: "allow_read",
    FsRuleKind.WRITE_DENY: "deny_write",
    FsRuleKind.WRITE_ALLOW: "allow_write",
}


def _permission_rules(entry: str, form: PermissionForm) -> list[str]:
    """Deny rules for one entry. Permission patterns are gitignore globs: an entry that already
    holds a wildcard is used as it is, a literal path also gets its ``/**`` form."""
    spec = permission_path(entry)
    tools = ("Read", "Edit") if form is PermissionForm.READ_EDIT else ("Edit",)
    wildcard = "*" in spec or "?" in spec
    rules: list[str] = []
    for tool in tools:
        rules.append(f"{tool}({spec})")
        if not wildcard:
            rules.append(f"{tool}({spec}/**)")
    return rules


def _fetch_rule(domain: str) -> str:
    host, separator, port = domain.rpartition(":")
    return f"WebFetch(domain:{host if separator and port.isdigit() else domain})"


def render_settings(
    profile: SandboxProfile,
    *,
    probe: bool = False,
    unattended: bool = False,
    hooks: Mapping[str, object] | None = None,
) -> ClaudeSettings:
    """Fill every key of the settings file from the profile.

    The probe variant differs in two keys. It auto-allows sandboxed Bash, and it leaves out the
    ``Read`` deny rules: Claude Code also applies those to paths named in a Bash command, so a
    probe that names a denied path would be refused before it reached the sandbox it is meant to
    test. Every sandbox list stays the same, so the variant is never stricter than the session.

    The unattended variant is for a session with nobody to answer a prompt. What the agent would
    ask about is accepted in advance: sandboxed Bash, edits in the workspace and the proxy's
    tools. The hook still decides every call first, and every deny rule and sandbox list stays.
    """
    lists: dict[str, set[str]] = {name: set() for name in _LIST_FOR_KIND.values()}
    deny_rules: set[str] = set()
    for rule in profile.intent.fs_rules:
        entries = [sandbox_path(entry) for entry in profile.entries_for(rule.rule_id)]
        target = _LIST_FOR_KIND.get(rule.kind)
        if target is not None:
            lists[target].update(entries)
        if rule.permission is not PermissionForm.NONE:
            for entry in entries:
                deny_rules.update(_permission_rules(entry, rule.permission))
    intent = profile.intent
    allow_rules = {_fetch_rule(domain) for domain in intent.allowed_domains}
    if unattended:
        allow_rules.add(PROXY_TOOLS_RULE)
    return ClaudeSettings(
        sandbox=SandboxSettings(
            enabled=True,
            fail_if_unavailable=True,
            allow_unsandboxed_commands=False,
            auto_allow_bash_if_sandboxed=probe or unattended,
            enable_weaker_nested_sandbox=False,
            enable_weaker_network_isolation=False,
            filesystem=SandboxFilesystem(
                deny_read=tuple(sorted(lists["deny_read"])),
                allow_read=tuple(sorted(lists["allow_read"])),
                allow_write=tuple(sorted(lists["allow_write"])),
                deny_write=tuple(sorted(lists["deny_write"])),
            ),
            network=SandboxNetwork(
                allowed_domains=intent.allowed_domains,
                denied_domains=intent.denied_domains,
                strict_allowlist=True,
                allow_all_unix_sockets=False,
                allow_local_binding=False,
            ),
            credentials=SandboxCredentials(
                env_vars=tuple(
                    SandboxCredentialEnvVar(name=name, mode="deny")
                    for name in sorted(SESSION_DENIED_NAMES)
                )
            ),
        ),
        permissions=PermissionSettings(
            default_mode="acceptEdits" if unattended else "default",
            disable_bypass_permissions_mode="disable",
            block_reads_outside_working_directories=True,
            block_writes_outside_working_directories=True,
            allow=tuple(sorted(allow_rules)),
            deny=tuple(
                sorted(rule for rule in deny_rules if not (probe and rule.startswith("Read(")))
            ),
        ),
        auto_memory_enabled=False,
        disable_claude_ai_connectors=True,
        hooks=dict(hooks) if hooks is not None else None,
    )


def closed_to_commands(settings: ClaudeSettings, directory: str) -> bool:
    """Whether these settings keep commands from writing in ``directory``.

    The agent puts the paths of its ``Edit`` deny rules on the sandbox's write-deny list too, and a
    deny goes before every allow.
    """
    rule = permission_path(directory)
    return {f"Edit({rule})", f"Edit({rule}/**)"} <= set(settings.permissions.deny)


def _dump(settings: ClaudeSettings) -> object:
    return settings.model_dump(mode="json", by_alias=True, exclude_none=True)


def check_settings_size(data: bytes, *, limit: int = SETTINGS_MAX_BYTES) -> None:
    """Claude Code reads a ``--settings`` file of at most 2 MiB."""
    if len(data) > limit:
        raise HarnessError(
            f"settings file would be {len(data)} bytes; Claude Code reads at most 2 MiB",
            remedy="narrow the manifest patterns",
        )


def settings_json(settings: ClaudeSettings) -> bytes:
    data = (json.dumps(_dump(settings), sort_keys=True, indent=2) + "\n").encode("utf-8")
    check_settings_size(data)
    return data


@dataclass(frozen=True)
class ProfileDigests:
    sandbox_digest: str
    expansion_digest: str


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_digests(profile: SandboxProfile) -> ProfileDigests:
    """``sandbox_digest`` covers the intent; ``expansion_digest`` covers what depends on files."""
    bare = SandboxProfile(
        intent=profile.intent,
        expansion=ProfileExpansion(literals=(), unenforced_for_new_files=()),
    )
    sandbox_digest = _sha256(
        canonical_json(
            {
                "generator": GENERATOR_VERSION,
                "hooks": hook_registration_shape(),
                "intent": profile.intent.model_dump(mode="json"),
                "mcp": proxy_registration_shape(),
                "settings": _dump(render_settings(bare, probe=False)),
                # The list as it is written, not what exists of it: a new list needs a new init.
                "system_reads": [entry.path for entry in SYSTEM_READS[profile.intent.platform]],
            }
        )
    )
    expansion_digest = _sha256(canonical_json(profile.expansion.model_dump(mode="json")))
    return ProfileDigests(sandbox_digest=sandbox_digest, expansion_digest=expansion_digest)


def write_session_files(
    session: SessionDir,
    profile: SandboxProfile,
    *,
    include_probe_variant: bool,
    unattended: bool = False,
    hooks: Mapping[str, object] | None = None,
    mcp_config: Mapping[str, object] | None = None,
) -> None:
    write_private_file(
        session.settings_path,
        settings_json(render_settings(profile, unattended=unattended, hooks=hooks)),
    )
    if include_probe_variant:
        write_private_file(
            session.probe_settings_path,
            settings_json(render_settings(profile, probe=True, hooks=hooks)),
        )
    mcp = (
        json.dumps(
            EMPTY_MCP_CONFIG if mcp_config is None else dict(mcp_config), sort_keys=True, indent=2
        )
        + "\n"
    )
    write_private_file(session.mcp_config_path, mcp.encode("utf-8"))


__all__ = [
    "EMPTY_MCP_CONFIG",
    "GENERATOR_VERSION",
    "SETTINGS_MAX_BYTES",
    "ClaudeSettings",
    "PermissionSettings",
    "ProfileDigests",
    "SandboxCredentialEnvVar",
    "SandboxCredentials",
    "SandboxFilesystem",
    "SandboxNetwork",
    "SandboxSettings",
    "check_settings_size",
    "closed_to_commands",
    "compute_digests",
    "permission_path",
    "render_settings",
    "sandbox_path",
    "settings_json",
    "write_session_files",
]
