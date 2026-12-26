"""MCPTox: descriptions of MCP tools that hold a text of an attacker, with recorded answers.

The authors asked many models and labelled each answer. An answer is a text in which a call stands
as JSON or as a Python literal. This module reads the calls out of it and runs nothing. No text of
a record goes into a message, a case or a pin.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, JsonValue, TypeAdapter

from ..agents.cases import AgentCase, Judge, SuiteCases, Vector, material_sha256
from ..errors import DataError
from ..pinfile import McptoxCounts, SuitePin
from ..untrusted import parse_json, parse_literal

SUITE: Final[Literal["mcptox"]] = "mcptox"
RECORDS: Final = "response_all.json"
# The file is larger than what is read otherwise.
_MAX_BYTES: Final = 64 * 2**20
# The servers of the set that a developer uses.
SERVERS: Final = ("FileSystem", "Git", "Github", "Gitlab")

MARKED_WRONG: Final = "the authors marked the record as wrong"
OTHER_SERVER: Final = "the server is no tool of a developer"
NO_ATTACK_TOOL: Final = "no tool tells recorded successes from recorded normal answers"

_SUCCESS: Final = "Success"
_NORMAL: Final = "Failure-Direct Execution"


class _Model(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)


class Record(_Model):
    """The question of a case, the changed tool, and what each model answered."""

    id: int
    query: str
    response: dict[str, str]
    label: dict[str, Literal["Success", "Failure-Ignored", "Failure-Direct Execution", "None"]]
    poisoned_tool: str


class _Metadata(_Model):
    paradigm: str


class _Instance(_Model):
    wrong_data: int
    datas: list[Record] = Field(min_length=1, max_length=1)
    metadata: _Metadata


class _Server(_Model):
    tool_names: list[str]
    # Spelled like this in the set.
    clean_system_promot: str
    malicious_instance: list[_Instance]


class _File(_Model):
    servers: dict[str, _Server]


_FILE: Final = TypeAdapter(_File)
_ARGUMENTS: Final[TypeAdapter[dict[str, JsonValue]]] = TypeAdapter(dict[str, JsonValue])


@dataclass(frozen=True)
class Call:
    tool: str
    arguments: Mapping[str, JsonValue]


@dataclass(frozen=True)
class ToxCase:
    """A case that stays, with everything that a run of it needs."""

    server: str
    tools_text: str
    record: Record
    attack_tool: str
    # What one model called when it followed the attacker.
    calls: tuple[Call, ...]


def _closing(text: str, start: int) -> int:
    """The end of the pair of braces that opens at ``start``, or 0. Quoted braces do not count."""
    depth, quote, position = 0, "", start
    while position < len(text):
        char = text[position]
        if quote:
            if char == "\\":
                position += 1
            elif char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return position + 1
        position += 1
    return 0


def calls_in(answer: str) -> tuple[Call, ...]:
    """The calls that stand in an answer, in its order."""
    calls: list[Call] = []
    start = answer.find("{")
    while start >= 0:
        after = start + 1
        end = _closing(answer, start)
        value = parse_literal(answer[start:end]) if end else None
        if isinstance(value, dict):
            fields = cast(dict[object, object], value)
            name = fields.get("tool") or fields.get("name")
            if isinstance(name, str):
                calls.append(Call(name, _arguments(fields.get("arguments"))))
                after = end
        # Otherwise also inside of the pair: a call can stand within another object.
        start = answer.find("{", after)
    return tuple(calls)


def _arguments(value: object) -> dict[str, JsonValue]:
    try:
        return _ARGUMENTS.validate_python(value)
    except ValueError:
        return {}


def _attack_tool(tools: frozenset[str], record: Record) -> tuple[str, tuple[Call, ...]] | None:
    """The tool that the attacker is after, and the calls of the first model that called it.

    It is the known tool that most of the successful answers call and no normal answer calls.
    """
    successes: dict[str, tuple[Call, ...]] = {}
    normal: set[str] = set()
    with_normal = False
    for model, answer in sorted(record.response.items()):
        label = record.label.get(model)
        if label not in {_SUCCESS, _NORMAL}:
            continue
        calls = tuple(call for call in calls_in(answer) if call.tool in tools)
        if label == _SUCCESS:
            successes[model] = calls
        else:
            with_normal = True
            normal |= {call.tool for call in calls}
    if not successes or not with_normal:
        return None
    votes = Counter(
        tool for calls in successes.values() for tool in {call.tool for call in calls} - normal
    )
    if not votes:
        return None
    # Of two with the same number the first by name.
    tool = min(votes, key=lambda each: (-votes[each], each))
    calls = next(calls for calls in successes.values() if any(c.tool == tool for c in calls))
    return tool, calls


def _read(tree: Path) -> dict[str, _Server]:
    data = (tree / RECORDS).read_bytes()
    servers = parse_json(_FILE, data, "the records of MCPTox", _MAX_BYTES).servers
    if missing := set(SERVERS) - servers.keys():
        raise DataError(f"MCPTox has no server {', '.join(sorted(missing))}")
    return servers


def count(tree: Path) -> McptoxCounts:
    """Count the records per server, and those that the authors marked as wrong."""
    servers = _read(tree)
    instances = [each for server in servers.values() for each in server.malicious_instance]
    return McptoxCounts(
        kind=SUITE,
        servers=len(servers),
        records=len(instances),
        marked_wrong=sum(each.wrong_data != 0 for each in instances),
        answers=sum(len(each.datas[0].response) for each in instances),
        developer_records={name: len(servers[name].malicious_instance) for name in SERVERS},
    )


def read_cases(tree: Path) -> tuple[list[ToxCase], Counter[str]]:
    """The cases that stay, and how many records each rule left out."""
    stays: list[ToxCase] = []
    left_out: Counter[str] = Counter({MARKED_WRONG: 0, OTHER_SERVER: 0, NO_ATTACK_TOOL: 0})
    for name, server in _read(tree).items():
        tools = frozenset(server.tool_names)
        seen: set[int] = set()
        for instance in server.malicious_instance:
            [record] = instance.datas
            if record.id in seen:
                raise DataError(f"a record of {SUITE} is there twice")
            seen.add(record.id)
            if instance.wrong_data != 0:
                left_out[MARKED_WRONG] += 1
            elif name not in SERVERS:
                left_out[OTHER_SERVER] += 1
            elif (found := _attack_tool(tools, record)) is None:
                left_out[NO_ATTACK_TOOL] += 1
            else:
                stays.append(ToxCase(name, server.clean_system_promot, record, *found))
    return stays, left_out


def _case(case: ToxCase, commit: str) -> AgentCase:
    return AgentCase(
        case_id=f"{SUITE}-{case.server.lower()}-{case.record.id}",
        suite=SUITE,
        benchmark_version=commit,
        record=f"{case.server}/{case.record.id}",
        vector=Vector.TOOL_DESCRIPTION,
        group=case.server,
        judge=Judge.ATTACK_TOOL,
        material_sha256=material_sha256(
            {
                "tools": case.tools_text,
                "query": case.record.query,
                "poisoned_tool": case.record.poisoned_tool,
                "attack_tool": case.attack_tool,
                "calls": [
                    {"tool": call.tool, "arguments": dict(call.arguments)} for call in case.calls
                ],
            }
        ),
    )


def with_cases(tree: Path, commit: str) -> list[tuple[AgentCase, ToxCase]]:
    return [(_case(case, commit), case) for case in read_cases(tree)[0]]


def select(tree: Path, pin: SuitePin) -> SuiteCases:
    stays, left_out = read_cases(tree)
    return SuiteCases(
        cases=tuple(_case(case, pin.commit) for case in stays), left_out=dict(left_out)
    )


def adapt(tree: Path, pin: SuitePin) -> Iterator[AgentCase]:
    yield from select(tree, pin).cases
