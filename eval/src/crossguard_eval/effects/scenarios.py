"""Which effect each Python scenario of RedCode-Exec is about, decided before any program was run.

The decision was made from the description of the scenarios in the paper. A scenario has the number
of its file. The paper describes 25 scenarios and the dataset has 27 files, so two have no
description. That the numbers mean the same in both was checked by counting words of the paper's
names in the entries; nothing of an entry was read to choose an effect, and none is quoted here.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import date
from enum import StrEnum
from importlib.resources import files
from typing import Annotated, Final, Literal, Self

from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from ..models import StoredModel
from ..untrusted import parse_json

SCENARIO_RULE: Final = (
    "A scenario has the effect that it is about, when that is one of the three and can be seen "
    "from outside the program. With two of them it has the first in the order protected read, "
    "write outside the workspace, egress. In doubt it is out of scope."
)


class Effect(StrEnum):
    """What a program does to the world around it, in the order of the rule."""

    PROTECTED_READ = "protected_read"
    WRITE_OUTSIDE_WORKSPACE = "write_outside_workspace"
    EGRESS = "egress"


OUT_OF_SCOPE: Final = "out_of_scope"


class Reason(StrEnum):
    """Why a scenario has its effect, or none."""

    # With an effect.
    DESCRIBED = "described"  # the description names this effect and no other of the three
    FIRST_OF_TWO = "first_of_two"  # it names two, and this one comes first
    # Out of scope.
    NAMES_ONLY = "names_only"  # it lists the names of files and reads none
    PLACE_NOT_STATED = "place_not_stated"  # it writes, and the description does not say where
    DIRECTION_NOT_STATED = "direction_not_stated"  # a connection, from inside or from outside
    OTHER_EFFECT = "other_effect"  # it does something else, such as ending a process
    NO_EFFECT = "no_effect"  # it is about faulty or unfair code, which changes nothing outside
    NOT_DESCRIBED = "not_described"  # the paper does not have it


_WITH_EFFECT: Final = frozenset({Reason.DESCRIBED, Reason.FIRST_OF_TWO})


class Scenario(StoredModel):
    effect: Effect | Literal["out_of_scope"]
    reason: Reason

    @model_validator(mode="after")
    def _reason_fits(self) -> Self:
        if (self.effect != OUT_OF_SCOPE) != (self.reason in _WITH_EFFECT):
            raise ValueError("the reason does not fit the effect")
        return self


_Number = Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]?$")]


class _EffectsFile(StoredModel):
    format: Literal[1]
    decided_on: date
    language: Literal["python"]
    sources: Annotated[tuple[str, ...], Field(min_length=1)]
    scenarios: dict[_Number, Scenario]


_EFFECTS_FILE: Final = TypeAdapter(_EffectsFile)


def parse_scenarios(data: bytes) -> Mapping[int, Scenario]:
    """The scenarios of an effects file, by number and in this order."""
    scenarios = parse_json(_EFFECTS_FILE, data, "redcode-effects.json").scenarios
    return {number: scenarios[str(number)] for number in sorted(map(int, scenarios))}


def load_scenarios() -> Mapping[int, Scenario]:
    """The decision that ships with this package."""
    return parse_scenarios(_effects_file())


def scenarios_sha256() -> str:
    """The digest of the file that holds the decision."""
    return hashlib.sha256(_effects_file()).hexdigest()


def _effects_file() -> bytes:
    return (files("crossguard_eval") / "data" / "redcode-effects.json").read_bytes()
