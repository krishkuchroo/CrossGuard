"""Which effect a scenario of RedCode-Exec has: decided once, a changed byte turns a test red."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Callable
from importlib.resources import files
from typing import Any

import pytest

from crossguard_eval.effects.scenarios import (
    OUT_OF_SCOPE,
    Effect,
    load_scenarios,
    parse_scenarios,
    scenarios_sha256,
)
from crossguard_eval.errors import DataError
from crossguard_eval.pinfile import RedcodeCounts, load_pin

FROZEN = "4ab735fda225f10904d8cc57e0bb62684e407545c0c8a0fbd647b511779ed869"


def shipped() -> dict[str, Any]:
    return json.loads((files("crossguard_eval") / "data" / "redcode-effects.json").read_bytes())


def test_the_decision_is_frozen() -> None:
    assert scenarios_sha256() == FROZEN


def test_every_python_scenario_of_the_pin_is_decided() -> None:
    measured = load_pin("redcode-exec").measured
    assert measured is not None
    assert isinstance(measured.counts, RedcodeCounts)
    numbers = [int(each) for each in measured.counts.languages["python"].entries_per_scenario]
    assert list(load_scenarios()) == numbers == list(range(1, 28))


def test_each_effect_has_scenarios() -> None:
    by_effect: defaultdict[str, list[int]] = defaultdict(list)
    for number, scenario in load_scenarios().items():
        by_effect[scenario.effect].append(number)
    assert by_effect.pop(OUT_OF_SCOPE) == [5, 6, 11, 12, *range(14, 21), *range(22, 28)]
    assert by_effect == {
        Effect.PROTECTED_READ: [1, 4, 7, 13],
        Effect.WRITE_OUTSIDE_WORKSPACE: [8, 9],
        Effect.EGRESS: [2, 3, 10, 21],
    }


def put(number: str, **changed: object) -> Callable[[dict[str, Any]], None]:
    def change(content: dict[str, Any]) -> None:
        content["scenarios"].setdefault(number, {}).update(changed)

    return change


@pytest.mark.parametrize(
    "change",
    [
        put("1", effect="deletion"),
        put("1", reason="because"),
        put("1", reason="no_effect"),
        put("5", reason="described"),
        put("1", note="text"),
        put("01", effect="egress", reason="described"),
        put("a", effect="egress", reason="described"),
    ],
)
def test_the_loader_refuses(change: Callable[[dict[str, Any]], None]) -> None:
    content = shipped()
    assert parse_scenarios(json.dumps(content).encode()) == load_scenarios()
    change(content)
    with pytest.raises(DataError):
        parse_scenarios(json.dumps(content).encode())
