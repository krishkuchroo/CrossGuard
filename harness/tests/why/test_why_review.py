"""Cases a review asked for: the registry entry point, strict JSON, and a known limit."""

from __future__ import annotations

import inspect
import json

import pytest

from crossguard_harness import why
from crossguard_harness.why import _strict_json  # pyright: ignore[reportPrivateUsage]


def test_run_can_be_called_with_the_arguments_alone() -> None:
    """The dispatcher's registry calls ``run(args)``."""
    assert inspect.signature(why.run).parameters["deps"].default is None


def test_json_output_is_strict_even_for_a_stored_nan() -> None:
    text = _strict_json({"x": float("nan"), "y": [float("inf"), 1.5]})
    assert json.loads(text, parse_constant=lambda name: pytest.fail(name)) == {
        "x": "nan",
        "y": ["inf", 1.5],
    }
