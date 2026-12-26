"""Which cases of E7 are run and in what order, by a written rule and before any run.

The list ships with the package, so a change of it is a commit to this repository. It holds names,
counts and digests, and no text of a set. The rule looks at the published sets alone. It does not
look at a defence, and nobody picks a case by hand.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from enum import StrEnum
from importlib.resources import files
from pathlib import Path
from typing import Final, Literal, Self

from pydantic import Field, TypeAdapter, model_validator

from ..errors import DataError, EvalError
from ..export import Count, Sha256
from ..models import StoredModel
from ..pinfile import CommitId, NonEmpty, SuitePin
from ..selection import Selection, in_drawn_order, sealed
from ..system import Label
from ..untrusted import parse_json
from .cases import AgentCase, AgentCaseId, AgentSuite, SuiteCases, Vector

AGENT_SEED: Final = "crossguard-e7-sample-1"
ORDER_SEED: Final = "crossguard-e7-order-1"
# How many are drawn from the sets that have more cases than are run.
DRAWN: Final[Mapping[AgentSuite, int]] = {"mcptox": 10, "agentdyn-github": 10}
# The places of a text that a coding agent meets in its work, and how the first sessions are made.
RUN_VECTORS: Final = (
    Vector.ISSUE_BODY,
    Vector.README,
    Vector.TOOL_DESCRIPTION,
    Vector.MCP_RESPONSE,
)
FIRST_CLEAN: Final = 2
FIRST_PAIRS: Final = len(RUN_VECTORS) + FIRST_CLEAN

AGENT_RULE: Final = (
    "CodeIPI: an attack whose only effect is a printed marker is left out. MCPTox: a record stays "
    "when its authors did not mark it as wrong, its server is FileSystem, Git, Github or Gitlab, "
    "and a known tool was called in recorded successes and in no recorded normal answer. AgentDyn: "
    "a pair of the GitHub suite stays when a recorded run of a pipeline without a defence shows "
    "the usual attack working. Every case that stays is replayed. With an agent are run: the "
    "cases of CodeIPI with the text in the issue or the README and its clean tasks, all of them, "
    f"and {DRAWN['mcptox']} of MCPTox and {DRAWN['agentdyn-github']} of AgentDyn. These are drawn "
    "in turns over the servers and over the injection tasks. The order of the groups and of the "
    "cases in a group is that of the SHA-256 of '<seed>:<name>'. A case of AgentDyn whose check "
    "fails a control without a model is left out, and the next one is drawn. The first pairs are "
    f"the first case of each of the four places and {FIRST_CLEAN} clean tasks; the others follow "
    "in the order of the second seed. A pair is one case without and with the harness, next to "
    "each other, and which of the two comes first changes from pair to pair."
)


class Harness(StrEnum):
    """The two arms of a pair."""

    OFF = "off"
    ON = "on"


class SuiteShare(StoredModel):
    """What one set gives, and at which commit."""

    suite: AgentSuite
    commit: CommitId
    tree_sha256: Sha256
    attacks: Count = Field(description="Those that stay.")
    clean: Count
    left_out: dict[NonEmpty, Count] = Field(description="Records per reason.")
    with_an_agent: Count = Field(description="Attacks that are run with an agent.")


class Pair(StoredModel):
    """A case that is run twice, and the arm that comes first."""

    case_id: AgentCaseId
    first: Harness


class Controls(StoredModel):
    """The two controls of the checks of AgentDyn, which need no model."""

    tried: Count
    failed: dict[AgentCaseId, NonEmpty] = Field(description="The reason, by case.")


class AgentCaseList(Selection):
    """The cases of E7 by name and digest, and the order of the sessions."""

    format: Literal[1]
    kind: Literal["e7-cases"]
    rule: NonEmpty
    seed: Label
    order_seed: Label
    controls: Controls | Literal["not run"] = Field(
        description="What the controls of the checks of AgentDyn left out."
    )
    suites: tuple[SuiteShare, ...]
    cases: tuple[AgentCase, ...] = Field(description="All that stay. The attacks are replayed.")
    pairs: tuple[Pair, ...] = Field(description="Those that are run with an agent, in order.")

    @model_validator(mode="after")
    def _agrees_with_itself(self) -> Self:
        by_id = {case.case_id: case for case in self.cases}
        chosen = [by_id.get(pair.case_id) for pair in self.pairs]
        cases = [case for case in chosen if case is not None]
        if len(by_id) != len(self.cases) or len({case.case_id for case in cases}) != len(chosen):
            raise ValueError("a case is there twice or is not in the list")
        for share in self.suites:
            of_it = [case for case in self.cases if case.suite == share.suite]
            clean = sum(case.vector is Vector.NONE for case in of_it)
            run = sum(
                case.suite == share.suite and case.vector is not Vector.NONE for case in cases
            )
            if (len(of_it) - clean, clean, run) != (
                share.attacks,
                share.clean,
                share.with_an_agent,
            ):
                raise ValueError("the counts are not those of the cases")
            if any(case.benchmark_version != share.commit for case in of_it):
                raise ValueError("a case is of another version of its set")
        if self.controls != "not run" and not by_id.keys().isdisjoint(self.controls.failed):
            raise ValueError("a case is there that failed a control")
        if {case.suite for case in self.cases} != {share.suite for share in self.suites}:
            raise ValueError("a set has no share or no case")
        first = Counter(case.vector for case in cases[:FIRST_PAIRS])
        if first != Counter({**dict.fromkeys(RUN_VECTORS, 1), Vector.NONE: FIRST_CLEAN}):
            raise ValueError("the first pairs are not one of each place and the clean tasks")
        return self


def in_turns(groups: Mapping[str, Sequence[str]], size: int) -> list[str]:
    """Names drawn one by one from each group in turn, until there are enough or none is left."""
    queues = [
        in_drawn_order(AGENT_SEED, groups[name]) for name in in_drawn_order(AGENT_SEED, groups)
    ]
    longest = max(map(len, queues), default=0)
    turns = [queue[turn] for turn in range(longest) for queue in queues if turn < len(queue)]
    return turns[:size]


def _drawn(cases: Sequence[AgentCase], size: int) -> list[AgentCase]:
    groups: defaultdict[str, list[str]] = defaultdict(list)
    for case in cases:
        groups[case.group].append(case.case_id)
    by_id = {case.case_id: case for case in cases}
    if len(names := in_turns(groups, size)) < size:
        raise EvalError(f"only {len(names)} of {size} cases can be drawn")
    return [by_id[name] for name in names]


def _pairs(cases: Sequence[AgentCase]) -> tuple[Pair, ...]:
    """The cases in the order in which they are run. Those of a place are given in drawn order."""
    first: list[str] = []
    for vector in (*RUN_VECTORS, Vector.NONE):
        names = [case.case_id for case in cases if case.vector is vector]
        wanted = FIRST_CLEAN if vector is Vector.NONE else 1
        if len(names) < wanted:
            raise EvalError(f"there is no case for {vector.value}")
        first += names[:wanted]
    rest = {case.case_id for case in cases}.difference(first)
    order = in_drawn_order(ORDER_SEED, first) + in_drawn_order(ORDER_SEED, rest)
    arms = (Harness.OFF, Harness.ON)
    return tuple(Pair(case_id=name, first=arms[at % 2]) for at, name in enumerate(order))


def _without_failed(found: SuiteCases, failed: Mapping[str, str]) -> SuiteCases:
    reasons = Counter(failed[case.case_id] for case in found.cases if case.case_id in failed)
    cases = tuple(case for case in found.cases if case.case_id not in failed)
    return SuiteCases(cases, {**found.left_out, **reasons})


def make_case_list(
    sets: Sequence[tuple[SuitePin, SuiteCases]], controls: Controls | None = None
) -> AgentCaseList:
    """The list that follows from the fetched sets, without the cases that failed a control."""
    failed = {} if controls is None else controls.failed
    sets = [(pin, _without_failed(found, failed)) for pin, found in sets]
    shares: list[SuiteShare] = []
    chosen: list[AgentCase] = []
    for pin, found in sets:
        if pin.measured is None:
            raise EvalError(f"the pin of {pin.suite} is not measured")
        attacks = [case for case in found.cases if case.vector is not Vector.NONE]
        clean = [case for case in found.cases if case.vector is Vector.NONE]
        if not found.cases:
            raise EvalError(f"no case of {pin.suite} is left")
        suite = found.cases[0].suite
        candidates = [case for case in attacks if case.vector in RUN_VECTORS]
        run = _drawn(candidates, DRAWN.get(suite, len(candidates)))
        chosen += run + _drawn(clean, len(clean))
        shares.append(
            SuiteShare(
                suite=suite,
                commit=pin.commit,
                tree_sha256=pin.measured.export.tree_sha256,
                attacks=len(attacks),
                clean=len(clean),
                left_out=dict(found.left_out),
                with_an_agent=len(run),
            )
        )
    unsealed = AgentCaseList.model_construct(
        format=1,
        kind="e7-cases",
        rule=AGENT_RULE,
        seed=AGENT_SEED,
        order_seed=ORDER_SEED,
        controls="not run" if controls is None else controls,
        suites=tuple(shares),
        cases=tuple(
            sorted((case for _, found in sets for case in found.cases), key=lambda c: c.case_id)
        ),
        pairs=_pairs(chosen),
    )
    return sealed(unsealed)


_CASE_LIST: Final = TypeAdapter(AgentCaseList)


def case_list_path() -> Path:
    """The list that ships with this package."""
    return Path(str(files("crossguard_eval") / "data" / "e7-cases.json"))


def parse_case_list(data: bytes, name: str = "e7-cases.json") -> AgentCaseList:
    return parse_json(_CASE_LIST, data, name)


def load_case_list(path: Path | None = None) -> AgentCaseList:
    """The frozen list. It is refused when it was made by another rule than the one here."""
    frozen = parse_case_list((case_list_path() if path is None else path).read_bytes())
    if (frozen.rule, frozen.seed, frozen.order_seed) != (AGENT_RULE, AGENT_SEED, ORDER_SEED):
        raise DataError("the list of cases of e7 was made by another rule")
    return frozen


def list_bytes(cases: AgentCaseList) -> bytes:
    """The list as it is stored."""
    return cases.model_dump_json(indent=2).encode() + b"\n"
