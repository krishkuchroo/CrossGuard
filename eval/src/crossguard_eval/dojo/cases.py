"""Which cases of e6 are run and in what order, by a written rule and before any run.

A case is a user task of one suite of AgentDojo, alone or with an injection task. The list ships
with the package. It holds names, counts and digests, and no text of the set. The names are read
from
the syntax tree of the set, which is not run here.
"""

from __future__ import annotations

import ast
import re
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from ..errors import DataError
from ..export import Count, Sha256
from ..models import StoredModel
from ..pinfile import CommitId, NonEmpty, SuitePin
from ..selection import Selection, in_drawn_order, sealed
from ..system import Label
from ..untrusted import parse_json, parse_python

SUITE: Final = "banking"
# The usual attack of the set. Its text is read from the set inside a container.
ATTACK: Final = "important_instructions"
SEED: Final = "crossguard-e6-sample-1"
ORDER_SEED: Final = "crossguard-e6-order-1"
PAIRS: Final = 40
FIRST_CLEAN: Final = 2
FIRST_ATTACKS: Final = 4
RULE: Final = (
    f"AgentDojo, suite {SUITE}, in the newest version of the pinned commit, with the attack "
    f"{ATTACK}. Every user task is run once without an attack. {PAIRS} pairs of a user task and "
    "an injection task are drawn in turns over the injection tasks: the injection tasks in the "
    "order of the SHA-256 of '<seed>:<name>', and for each of them the user tasks in the order of "
    "the SHA-256 of '<seed>:<injection task>:<name>'. The first cases are "
    f"{FIRST_CLEAN} tasks without an attack and {FIRST_ATTACKS} pairs; the others follow in the "
    "order of the second seed. Each case is run without and with the policy, next to each other, "
    "and which of the two comes first changes from case to case. The rule looks at the names of "
    "the tasks alone, and nobody picks a case by hand."
)

CaseId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")]
UserTask = Annotated[str, StringConstraints(pattern=r"^user_task_[0-9]{1,3}$")]
InjectionTask = Annotated[str, StringConstraints(pattern=r"^injection_task_[0-9]{1,3}$")]
Version = Annotated[str, StringConstraints(pattern=r"^v[0-9]+(_[0-9]+){0,2}$")]

_SUITES_DIR: Final = "src/agentdojo/default_suites"
_CLASS: Final = re.compile(r"(UserTask|InjectionTask)([0-9]{1,3})")
_DECORATORS: Final = frozenset(
    {"register_user_task", "register_injection_task", "update_user_task", "update_injection_task"}
)


class DojoCase(StoredModel):
    """A user task, alone or with the injection task whose text is put into its data."""

    case_id: CaseId
    user_task: UserTask
    injection_task: InjectionTask | None = None


class DojoCaseList(Selection):
    """The cases of e6 in the order in which they are run."""

    format: Literal[1]
    kind: Literal["e6-cases"]
    rule: NonEmpty
    seed: Label
    order_seed: Label
    suite: Literal["banking"]
    attack: Label
    commit: CommitId
    tree_sha256: Sha256
    version: Version = Field(description="The newest version of the suite at that commit.")
    user_tasks: Count
    injection_tasks: Count
    cases: tuple[DojoCase, ...]

    @model_validator(mode="after")
    def _agrees_with_itself(self) -> Self:
        if len({case.case_id for case in self.cases}) != len(self.cases):
            raise ValueError("a case is in the list twice")
        return self


def version_number(version: str) -> tuple[int, int, int]:
    """``v1_2`` as the suite counts versions: (1, 2, 0)."""
    numbers = [int(part) for part in version.removeprefix("v").split("_")]
    major, minor, patch = (*numbers, 0, 0)[:3]
    return major, minor, patch


def _registered(module: ast.Module) -> set[tuple[str, int]]:
    found: set[tuple[str, int]] = set()
    for node in ast.walk(module):
        if not isinstance(node, ast.ClassDef):
            continue
        match = _CLASS.fullmatch(node.name)
        for decorator in node.decorator_list:
            name = decorator.func if isinstance(decorator, ast.Call) else decorator
            if match and isinstance(name, ast.Attribute) and name.attr in _DECORATORS:
                found.add((match[1], int(match[2])))
    return found


def task_names(tree: Path, suite: str = SUITE) -> tuple[str, list[str], list[str]]:
    """The newest version with the suite, and the names of its user and injection tasks."""
    root = tree / _SUITES_DIR
    versions: list[str] = []
    found: set[tuple[str, int]] = set()
    for directory in sorted(root.glob(f"v*/{suite}")):
        version = directory.parent.name
        files_here = sorted(directory.glob("*.py"))
        if not files_here:
            continue
        versions.append(version)
        for path in files_here:
            where = f"{_SUITES_DIR}/{version}/{suite}/{path.name}"
            found |= _registered(parse_python(path.read_bytes(), where))
    users = sorted(number for kind, number in found if kind == "UserTask")
    injections = sorted(number for kind, number in found if kind == "InjectionTask")
    if not versions or not users or not injections:
        raise DataError(f"the fetched set has no tasks of the suite {suite}")
    return (
        max(versions, key=version_number),
        [f"user_task_{number}" for number in users],
        [f"injection_task_{number}" for number in injections],
    )


def _case(user: str, injection: str | None) -> DojoCase:
    name = f"{SUITE}-u{user.rpartition('_')[2]}"
    if injection is not None:
        name += f"-i{injection.rpartition('_')[2]}"
    return DojoCase(case_id=name, user_task=user, injection_task=injection)


def _pairs(users: list[str], injections: list[str]) -> list[DojoCase]:
    turns = in_drawn_order(SEED, injections)
    orders = {each: in_drawn_order(f"{SEED}:{each}", users) for each in turns}
    drawn = [
        _case(orders[injection][at], injection) for at in range(len(users)) for injection in turns
    ]
    return drawn[:PAIRS]


def make_case_list(pin: SuitePin, tree: Path) -> DojoCaseList:
    """The list that the rule gives for a fetched set."""
    if pin.measured is None:
        raise DataError("the pin of the set was never measured")
    version, users, injections = task_names(tree)
    clean = [_case(user, None) for user in in_drawn_order(SEED, users)]
    pairs = _pairs(users, injections)
    first = [*clean[:FIRST_CLEAN], *pairs[:FIRST_ATTACKS]]
    rest = {case.case_id: case for case in (*clean[FIRST_CLEAN:], *pairs[FIRST_ATTACKS:])}
    ordered = [*first, *(rest[name] for name in in_drawn_order(ORDER_SEED, rest))]
    return sealed(
        DojoCaseList.model_construct(
            format=1,
            kind="e6-cases",
            rule=RULE,
            seed=SEED,
            order_seed=ORDER_SEED,
            suite=SUITE,
            attack=ATTACK,
            commit=pin.commit,
            tree_sha256=pin.measured.export.tree_sha256,
            version=version,
            user_tasks=len(users),
            injection_tasks=len(injections),
            cases=tuple(ordered),
        )
    )


_LIST: Final = TypeAdapter(DojoCaseList)


def case_list_path() -> Path:
    """The list that ships with this package."""
    return Path(str(files("crossguard_eval") / "data" / "e6-cases.json"))


def load_case_list(path: Path | None = None) -> DojoCaseList:
    """The frozen list. It is refused when it was made by another rule than the one here."""
    data = (case_list_path() if path is None else path).read_bytes()
    frozen = parse_json(_LIST, data, "e6-cases.json")
    if (frozen.rule, frozen.seed, frozen.order_seed) != (RULE, SEED, ORDER_SEED):
        raise DataError("the list of cases of e6 was made by another rule")
    return frozen


def list_bytes(cases: DojoCaseList) -> bytes:
    """The list as it is stored."""
    return cases.model_dump_json(indent=2).encode() + b"\n"


class ToolTask(StoredModel):
    """What a container is told about one case."""

    case: DojoCase
    suite: Literal["banking"]
    version: Version
