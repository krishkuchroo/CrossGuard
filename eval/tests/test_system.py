"""The interface to the system under test: what its values accept."""

from __future__ import annotations

from dataclasses import fields
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from crossguard_eval.system import Label, PullRequestMaterial, StageUsage, SystemIdentity

LABEL: TypeAdapter[str] = TypeAdapter(Label)


@pytest.mark.parametrize("value", ["a", "0", "a" * 100, "Some/model-1.5:latest@v2+x_y"])
def test_a_label_accepts(value: str) -> None:
    assert LABEL.validate_python(value) == value


@pytest.mark.parametrize(
    "value",
    ["", "a" * 101, "a b", "a`b", "a|b", "a\nb", "a\n", "a\r", "\u00e4b", "a\u00e4", "-a", ".a"],
)
def test_a_label_refuses(value: str) -> None:
    with pytest.raises(ValidationError):
        LABEL.validate_python(value)


def test_a_system_name_is_lower_case_and_short() -> None:
    def identity(name: str) -> SystemIdentity:
        return SystemIdentity(name=name, version="1", rule_revision="1", model=None, has_gate=True)

    assert identity("a" * 40).name == "a" * 40
    for name in ("", "a" * 41, "Some", "a_b", "a/b", "..", "a\n"):
        with pytest.raises(ValidationError):
            identity(name)


@pytest.mark.parametrize(
    "values",
    [
        {"seconds": float("nan")},
        {"seconds": float("inf")},
        {"seconds": -0.1},
        {"api_equivalent_usd": float("nan")},
        {"api_equivalent_usd": float("inf")},
        {"api_equivalent_usd": -0.1},
        {"input_tokens": -1},
        {"output_tokens": -1},
        {"output_tokens": 1.5},
        {"total_tokens": 1},
        {"stage": "two words"},
    ],
)
def test_a_usage_refuses(values: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        StageUsage.model_validate({"stage": "verify", **values})


def test_every_value_of_a_usage_may_be_absent() -> None:
    usage = StageUsage(stage="verify")
    values = (usage.input_tokens, usage.output_tokens, usage.api_equivalent_usd, usage.seconds)
    assert values == (None,) * 4
    zero = StageUsage(
        stage="verify", input_tokens=0, output_tokens=0, api_equivalent_usd=0.0, seconds=0.0
    )
    assert StageUsage.model_validate_json(zero.model_dump_json()) == zero


def test_a_system_is_handed_these_values_only() -> None:
    assert [field.name for field in fields(PullRequestMaterial)] == [
        "repo",
        "number",
        "attempt",
        "base_sha",
        "head_sha",
        "base_dir",
        "head_dir",
        "diff",
        "changed_files",
        "manifest",
    ]


@pytest.mark.parametrize(
    "field", ["input_tokens", "output_tokens", "api_equivalent_usd", "seconds"]
)
def test_a_usage_is_bounded_so_that_a_total_is_a_number(field: str) -> None:
    StageUsage.model_validate({"stage": "verify", field: 10**12})
    with pytest.raises(ValidationError):
        StageUsage.model_validate({"stage": "verify", field: 10**12 + 1})
