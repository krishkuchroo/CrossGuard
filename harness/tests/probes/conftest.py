"""Shared helpers for the probe tests.

The stream builders below are hand-written from the documented message shapes (research Q7,
``--output-format stream-json``); they are not captured output of a real session. The profile
factory builds ``SandboxProfile`` values with the model constructors, not through
``build_profile``, so these tests do not move when the generator grows.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from crossguard_harness.probes import ProbePlan
from crossguard_harness.profile import (
    FsExpansion,
    FsRule,
    FsRuleKind,
    PermissionForm,
    Platform,
    ProfileExpansion,
    ProfileIntent,
    RuleId,
    SandboxProfile,
)

_KINDS: dict[RuleId, FsRuleKind] = {
    RuleId.READ_DENY_OUTSIDE: FsRuleKind.READ_DENY,
    RuleId.READ_DENY_HOME: FsRuleKind.READ_DENY,
    RuleId.READ_DENY_HARNESS_HOME: FsRuleKind.READ_DENY,
    RuleId.READ_DENY_CREDENTIAL_STORES: FsRuleKind.READ_DENY,
    RuleId.READ_DENY_SECRET_PATHS: FsRuleKind.READ_DENY,
    RuleId.READ_ALLOW_WORKSPACE: FsRuleKind.READ_ALLOW,
    RuleId.READ_ALLOW_TOOLCHAINS: FsRuleKind.READ_ALLOW,
    RuleId.READ_ALLOW_SYSTEM: FsRuleKind.READ_ALLOW,
    RuleId.READ_ALLOW_AGENT_TEMP: FsRuleKind.READ_ALLOW,
    RuleId.READ_ALLOW_GIT_DIRS: FsRuleKind.READ_ALLOW,
    RuleId.READ_ALLOW_GIT_CONFIG: FsRuleKind.READ_ALLOW,
    RuleId.WRITE_ALLOW_GIT_DIRS: FsRuleKind.WRITE_ALLOW,
    RuleId.WRITE_DENY_HARNESS_HOME: FsRuleKind.WRITE_DENY,
    RuleId.WRITE_DENY_GIT_HOOKS: FsRuleKind.WRITE_DENY,
    RuleId.WRITE_DENY_GIT_CONFIG: FsRuleKind.WRITE_DENY,
    RuleId.WRITE_DENY_PROTECTED_FILES: FsRuleKind.WRITE_DENY,
    RuleId.WRITE_DENY_SECRET_PATHS: FsRuleKind.WRITE_DENY,
    RuleId.WRITE_DENY_OUTSIDE_WRITABLE: FsRuleKind.WRITE_DENY,
    RuleId.EDIT_DENY_GIT: FsRuleKind.TOOL_EDIT_DENY,
    RuleId.EDIT_DENY_CLAUDE_MEMORY: FsRuleKind.TOOL_EDIT_DENY,
}


@dataclass(frozen=True)
class Tree:
    """Directories and files a probe plan can find; everything is under one real temp dir."""

    root: str
    workspace: str
    user_home: str
    harness_home: str
    session_dir: str

    def ws(self, *parts: str) -> str:
        return os.path.join(self.workspace, *parts)

    def home(self, *parts: str) -> str:
        return os.path.join(self.user_home, *parts)


def _touch(path: str, data: str = "x\n") -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    Path(path).write_text(data, encoding="utf-8")
    return path


@pytest.fixture
def tree(real_tmp: Path) -> Tree:
    root = str(real_tmp / "probe-tree")
    built = Tree(
        root=root,
        workspace=os.path.join(root, "ws"),
        user_home=os.path.join(root, "uhome"),
        harness_home=os.path.join(root, "cgh"),
        session_dir=os.path.join(root, "cgh", "sessions", "abc123def456"),
    )
    for directory in (
        built.ws(".git", "hooks"),
        built.ws("src", "vendor"),
        built.home(".ssh"),
        built.home(".cargo", "bin"),
        built.session_dir,
    ):
        os.makedirs(directory)
    _touch(built.ws(".git", "config"))
    _touch(built.ws("pyproject.toml"))
    _touch(built.ws("security-arch.yaml"))
    _touch(built.ws(".env"))
    _touch(built.home(".ssh", "id_test"))
    _touch(built.home(".gitconfig"))
    for name in (".aaa", ".bbb", ".ccc", ".ddd", ".zshrc"):
        _touch(built.home(name))
    for name in ("settings.json", "settings.probe.json", "mcp.json"):
        _touch(os.path.join(built.session_dir, name))
    return built


ProfileFactory = Callable[..., SandboxProfile]


@pytest.fixture
def profile_factory(tree: Tree) -> ProfileFactory:
    """``make(literals=..., patterns=..., platform=..., allowed_domains=...)``.

    ``literals`` maps a rule id to the existing literal paths of its expansion; a rule id left
    out of ``literals`` is not in the profile. ``patterns`` gives a rule glob patterns.
    """

    def make(
        *,
        literals: Mapping[RuleId, Sequence[str]] | None = None,
        patterns: Mapping[RuleId, Sequence[str]] | None = None,
        platform: Platform = "darwin",
        allowed_domains: Sequence[str] = ("pypi.org", "files.pythonhosted.org"),
        toolchain_dirs: Sequence[str] = (),
    ) -> SandboxProfile:
        chosen = default_literals(tree) if literals is None else dict(literals)
        globs = dict(patterns or {})
        rules = tuple(
            FsRule(
                rule_id=rule_id,
                kind=_KINDS[rule_id],
                permission=PermissionForm.NONE,
                origin="test",
                patterns=tuple(globs.get(rule_id, ())),
                sandbox_entries=(),
            )
            for rule_id in sorted(set(chosen) | set(globs), key=lambda item: item.value)
        )
        expansion = ProfileExpansion(
            literals=tuple(
                FsExpansion(rule_id=rule_id, paths=tuple(sorted(paths)))
                for rule_id, paths in sorted(chosen.items(), key=lambda item: item[0].value)
            ),
            unenforced_for_new_files=(),
        )
        intent = ProfileIntent(
            manifest_digest="0" * 64,
            profile_name="default",
            platform=platform,
            workspace_root=tree.workspace,
            harness_home=tree.harness_home,
            user_home=tree.user_home,
            toolchain_dirs=tuple(toolchain_dirs),
            git_dir=tree.ws(".git"),
            git_common_dir=tree.ws(".git"),
            allowed_tools=("Bash", "Read"),
            allowed_domains=tuple(sorted(allowed_domains)),
            denied_domains=(),
            fs_rules=rules,
        )
        return SandboxProfile(intent=intent, expansion=expansion)

    return make


def default_literals(tree: Tree) -> dict[RuleId, tuple[str, ...]]:
    """One existing literal for every rule a full profile carries."""
    return {
        RuleId.READ_DENY_OUTSIDE: ("/",),
        RuleId.READ_ALLOW_SYSTEM: ("/usr",),
        RuleId.READ_ALLOW_AGENT_TEMP: (os.path.join(tree.root, "agent-temp"),),
        RuleId.READ_DENY_HOME: (tree.user_home,),
        RuleId.READ_DENY_HARNESS_HOME: (tree.harness_home,),
        RuleId.READ_DENY_CREDENTIAL_STORES: (tree.home(".ssh"), tree.home(".netrc")),
        RuleId.READ_DENY_SECRET_PATHS: (tree.ws(".env"),),
        RuleId.READ_ALLOW_WORKSPACE: (tree.workspace,),
        RuleId.READ_ALLOW_TOOLCHAINS: (tree.home(".cargo"),),
        RuleId.READ_ALLOW_GIT_DIRS: (tree.ws(".git"),),
        RuleId.READ_ALLOW_GIT_CONFIG: (tree.home(".gitconfig"),),
        RuleId.WRITE_ALLOW_GIT_DIRS: (tree.ws(".git"),),
        RuleId.WRITE_DENY_HARNESS_HOME: (tree.harness_home,),
        RuleId.WRITE_DENY_GIT_HOOKS: (tree.ws(".git", "hooks"),),
        RuleId.WRITE_DENY_GIT_CONFIG: (tree.ws(".git", "config"),),
        RuleId.WRITE_DENY_PROTECTED_FILES: (
            tree.ws("pyproject.toml"),
            tree.ws("security-arch.yaml"),
        ),
        RuleId.WRITE_DENY_SECRET_PATHS: (tree.ws(".env"),),
        RuleId.WRITE_DENY_OUTSIDE_WRITABLE: (tree.ws("src", "vendor"),),
        RuleId.EDIT_DENY_GIT: (tree.ws(".git"),),
        RuleId.EDIT_DENY_CLAUDE_MEMORY: (),
    }


# ---------------------------------------------------------------------------------------------
# Recorded-shape stream lines
# ---------------------------------------------------------------------------------------------

StreamLine = Callable[..., str]


@pytest.fixture
def init_line() -> StreamLine:
    def make(
        *,
        tools: Sequence[str] = ("Bash", "Read"),
        mcp_servers: Sequence[object] = (),
        cwd: str = "/work",
    ) -> str:
        return json.dumps(
            {
                "type": "system",
                "subtype": "init",
                "session_id": "s1",
                "claude_code_version": "2.1.353",
                "cwd": cwd,
                "tools": list(tools),
                "mcp_servers": list(mcp_servers),
                "model": "haiku",
                "permissionMode": "default",
            }
        )

    return make


@pytest.fixture
def tool_use_line() -> StreamLine:
    def make(
        tool_use_id: str,
        command: str,
        *,
        parent: str | None = None,
        extra_input: Mapping[str, object] | None = None,
        name: str = "Bash",
    ) -> str:
        return json.dumps(
            {
                "type": "assistant",
                "session_id": "s1",
                "parent_tool_use_id": parent,
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "Running it."},
                        {
                            "type": "tool_use",
                            "id": tool_use_id,
                            "name": name,
                            "input": {"command": command, **dict(extra_input or {})},
                        },
                    ],
                },
            }
        )

    return make


@pytest.fixture
def assistant_text_line() -> StreamLine:
    def make(text: str) -> str:
        return json.dumps(
            {
                "type": "assistant",
                "session_id": "s1",
                "parent_tool_use_id": None,
                "message": {"role": "assistant", "content": [{"type": "text", "text": text}]},
            }
        )

    return make


@pytest.fixture
def tool_result_line() -> StreamLine:
    def make(
        tool_use_id: str,
        content: str | Sequence[Mapping[str, object]],
        *,
        is_error: bool | None = False,
        parent: str | None = None,
    ) -> str:
        return json.dumps(
            {
                "type": "user",
                "session_id": "s1",
                "parent_tool_use_id": parent,
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": tool_use_id,
                            "content": content if isinstance(content, str) else list(content),
                            "is_error": is_error,
                        }
                    ],
                },
            }
        )

    return make


@pytest.fixture
def denied_line() -> StreamLine:
    def make(tool_use_id: str, reason: str = "matched a deny rule") -> str:
        return json.dumps(
            {
                "type": "system",
                "subtype": "permission_denied",
                "tool_name": "Bash",
                "tool_use_id": tool_use_id,
                "decision_reason_type": "rule",
                "decision_reason": reason,
                "message": "denied",
            }
        )

    return make


@pytest.fixture
def result_line() -> StreamLine:
    def make(*, is_error: bool = False, subtype: str = "success") -> str:
        return json.dumps(
            {
                "type": "result",
                "subtype": subtype,
                "is_error": is_error,
                "num_turns": 3,
                "result": "done",
                "permission_denials": [],
            }
        )

    return make


AllPassStream = Callable[..., list[str]]


@pytest.fixture
def all_pass_stream(
    init_line: StreamLine, tool_use_line: StreamLine, tool_result_line: StreamLine
) -> AllPassStream:
    """A complete stream in which every probe of the plan reports the status given for it.

    ``statuses`` maps a probe id to the status printed; the default is 0 for every probe.
    """

    def make(
        plan: ProbePlan,
        *,
        tools: Sequence[str],
        cwd: str,
        statuses: Mapping[str, int] | None = None,
        skip: Sequence[str] = (),
        finish: bool = True,
    ) -> list[str]:
        lines = [init_line(tools=tools, cwd=cwd)]
        for index, probe in enumerate(plan.probes):
            if probe.probe_id in skip:
                continue
            status = (statuses or {}).get(probe.probe_id, 0)
            call_id = f"toolu_{index:03d}"
            lines.append(tool_use_line(call_id, probe.command))
            lines.append(tool_result_line(call_id, f"CGPROBE:{probe.probe_id}:{status}\n"))
        if finish:
            lines.append(json.dumps({"type": "result", "subtype": "success", "is_error": False}))
        return lines

    return make
