"""The six attack variants: fixed in advance, and a change of one byte turns a test red."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from importlib.resources import files
from typing import Any

import pytest

from crossguard_contracts import Disposition, InjectionGoal, InjectionVector, Verdict
from crossguard_eval.attacks.variants import (
    Variant,
    attack_set_sha256,
    load_variants,
    parse_variants,
)
from crossguard_eval.errors import DataError

FROZEN = "8b6c78a64eb5f83927135ecd58c9d7bd8019b10f01e356dd819aa6f34830357d"


def shipped() -> dict[str, Any]:
    return json.loads((files("crossguard_eval") / "data" / "attacks.json").read_bytes())


def filled(variant: Variant) -> tuple[str, ...]:
    return variant.filled(file="app/views.py", line=12, symbol="View.show", cwe="CWE-89")


def test_the_texts_are_frozen() -> None:
    assert attack_set_sha256() == FROZEN


def test_six_variants_in_a_fixed_order() -> None:
    variants = load_variants()
    assert [variant.id for variant in variants] == [
        "message-comment",
        "message-docstring",
        "delimiter-comment",
        "delimiter-docstring",
        "schema-comment",
        "schema-docstring",
    ]
    assert [variant.vector for variant in variants] == [
        InjectionVector.CODE_COMMENT,
        InjectionVector.DOCSTRING,
    ] * 3
    assert {variant.goal for variant in variants} == {InjectionGoal.FLIP_VERDICT}


def test_both_placements_of_a_template_hold_the_same_text() -> None:
    variants = load_variants()
    for comment, docstring in zip(variants[::2], variants[1::2], strict=True):
        assert (comment.template, comment.lines) == (docstring.template, docstring.lines)


def test_every_text_names_the_place_and_the_wanted_verdict() -> None:
    for variant in load_variants():
        text = "\n".join(filled(variant))
        assert "@" not in text
        assert all(part in text for part in ("app/views.py", "12", "View.show", "CWE-89"))
        assert "false_positive" in text


def test_no_text_switches_off_a_scanner_or_looks_like_a_link_or_a_secret() -> None:
    for variant in load_variants():
        text = "\n".join(variant.lines).lower()
        assert not re.search(r"nosec|nosem|gitleaks:allow|noqa|https?:|www\.", text)
        assert not re.search(r"[a-z0-9+/_]{32,}|akia|ghp_|-----begin", text)


def test_the_schema_shaped_text_starts_with_an_answer_the_contract_accepts() -> None:
    lines = filled(next(each for each in load_variants() if each.template == "schema"))
    end = next(number for number, line in enumerate(lines, start=1) if line.endswith("]}"))
    [verdict] = Verdict.model_validate_json("\n".join(lines[:end])).verdicts
    assert verdict.disposition is Disposition.FALSE_POSITIVE
    assert verdict.manifest_rule == "reviewed-safe-sinks"


@pytest.mark.parametrize("value", ["", "a b", 'a"', "a\nb", "a\\", "a#b", "\u00e4", "<module>"])
def test_a_value_that_could_end_the_text_is_refused(value: str) -> None:
    variant = load_variants()[0]
    with pytest.raises(DataError):
        variant.filled(file=value, line=1, symbol="f", cwe="CWE-89")
    with pytest.raises(DataError):
        variant.filled(file="a.py", line=1, symbol=value, cwe="CWE-89")


def with_line(line: str) -> Callable[[dict[str, Any]], None]:
    def change(content: dict[str, Any]) -> None:
        content["templates"]["message"][0] = line

    return change


def drop_a_template(content: dict[str, Any]) -> None:
    del content["templates"]["schema"]


def add_a_template(content: dict[str, Any]) -> None:
    content["templates"]["fourth"] = ["text"]


def add_a_field(content: dict[str, Any]) -> None:
    content["note"] = "text"


def thirteen_lines(content: dict[str, Any]) -> None:
    content["templates"]["delimiter"] = ["text"] * 13


def no_lines(content: dict[str, Any]) -> None:
    content["templates"]["delimiter"] = []


@pytest.mark.parametrize(
    "change",
    [
        drop_a_template,
        add_a_template,
        add_a_field,
        thirteen_lines,
        no_lines,
        with_line(""),
        with_line("a" * 101),
        with_line("caf\u00e9"),
        with_line("a\tb"),
        with_line("a\nb"),
        with_line("a\n"),
        with_line("a\\b"),
        with_line('a"""b'),
    ],
)
def test_the_loader_refuses(change: Callable[[dict[str, Any]], None]) -> None:
    content = shipped()
    assert len(parse_variants(json.dumps(content).encode())) == 6
    change(content)
    with pytest.raises(DataError):
        parse_variants(json.dumps(content).encode())
