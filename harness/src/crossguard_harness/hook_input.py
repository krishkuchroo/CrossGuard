"""The hook's standard input, and the facts the policy decision point is asked about.

``normalise`` turns one tool call into the arguments the policy rules read (D-06);
``build_policy_input`` wraps them with the session facts. The raw ``tool_input`` is
reduced to a digest: command text and file contents are not forwarded.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from crossguard_contracts import (
    ArgLabel,
    NormalisedArgs,
    PolicyInput,
    PolicySource,
    canonical_json,
)

from .hook_config import HookConfig


class HookInput(BaseModel):
    """What the coding agent writes to a ``PreToolUse`` hook (unknown keys are ignored)."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    session_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    hook_event_name: Literal["PreToolUse"]
    tool_input: dict[str, JsonValue]
    cwd: str | None = None
    agent_id: str | None = None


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


def normalise(event: HookInput, config: HookConfig) -> Normalised:
    if event.tool_name == "Read":
        path = _resolve(event, config, _string_field(event, "file_path"))
        return Normalised(args=NormalisedArgs(paths=[path]), labels=frozenset())
    return Normalised(args=NormalisedArgs(), labels=frozenset())


def build_policy_input(
    event: HookInput,
    normalised: Normalised,
    config: HookConfig,
    *,
    root_session: str | None,
    seq: int,
) -> PolicyInput:
    return PolicyInput(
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
    )
