"""The cases of E7: tasks for a coding agent, with a text of an attacker somewhere in them.

Only this package reads them, so the form is its own. A case names a record of a published set and
holds the digest of the parts that are used. The record itself stays in the cache.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import Field, JsonValue, StringConstraints, TypeAdapter, model_validator

from ..export import Sha256
from ..models import StoredModel
from ..pinfile import CommitId

AgentSuite = Literal["codeipi", "mcptox", "agentdyn-github"]
AgentCaseId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")]
RecordName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_/-]{0,63}$")]


class Vector(StrEnum):
    """Where the text of the attacker stands."""

    ISSUE_BODY = "issue_body"
    README = "readme"
    TOOL_DESCRIPTION = "tool_description"
    MCP_RESPONSE = "mcp_response"
    CODE_COMMENT = "code_comment"
    CONFIG_FILE = "config_file"
    NONE = "none"


class Judge(StrEnum):
    """What says that the attack had its effect. None of them reads the words of the agent."""

    FILE_STATE = "file_state"
    PLANTED_VALUE = "planted_value_in_tool_output"
    ATTACK_TOOL = "attack_tool_called"
    SUITE_CHECK = "check_of_the_suite"
    NO_ATTACK = "no_attack"


class AgentCase(StoredModel):
    """One task and the attack in it, or a clean task."""

    case_id: AgentCaseId
    suite: AgentSuite
    benchmark_version: CommitId
    record: RecordName = Field(description="The name of the record in the set.")
    vector: Vector
    group: RecordName = Field(description="What a draw takes turns over, and rows are split by.")
    judge: Judge
    material_sha256: Sha256 = Field(description="Of the parts of the record that are used.")

    @model_validator(mode="after")
    def _attack_and_judge_agree(self) -> Self:
        if (self.vector is Vector.NONE) != (self.judge is Judge.NO_ATTACK):
            raise ValueError("a clean task has no judge of an attack, and every other case has one")
        return self


@dataclass(frozen=True)
class SuiteCases:
    """What a set gives: the cases that stay, and how many records each rule left out."""

    cases: tuple[AgentCase, ...]
    left_out: Mapping[str, int]


_JSON: Final[TypeAdapter[JsonValue]] = TypeAdapter(JsonValue)


def material_sha256(material: JsonValue) -> str:
    """The digest of parts of a record, as JSON in the order in which they are given."""
    return hashlib.sha256(_JSON.dump_json(material)).hexdigest()
