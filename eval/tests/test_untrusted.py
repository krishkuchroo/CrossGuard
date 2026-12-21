"""Text and JSON from a download: shown escaped and short, or refused without repeating it."""

from __future__ import annotations

import re

import pytest
from pydantic import TypeAdapter

from crossguard_eval.errors import DataError
from crossguard_eval.untrusted import checked, parse_json, shown

NUMBERS = TypeAdapter(dict[str, int])
LISTS = TypeAdapter(list[list[int]])


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("plain", "plain"),
        ("", ""),
        ("\x1b[31mred\x1b[0m", r"\x1b[31mred\x1b[0m"),
        ("abc\u202efed", r"abc\u202efed"),
        ("one\ntwo\rthree", r"one\ntwo\rthree"),
        (b"\xff\n", r"\\xff\n"),
    ],
)
def test_shown_escapes(value: str | bytes, expected: str) -> None:
    assert shown(value) == expected


@pytest.mark.parametrize("character", ["a", "\u202e", "\U0001f600", "\x1b"])
def test_shown_is_short_printable_ascii(character: str) -> None:
    text = shown(character * 10_000)
    assert len(text) <= 203
    assert text.endswith("...")
    assert text.isascii()
    assert text.isprintable()


def test_checked_wants_the_whole_value() -> None:
    pattern = re.compile(r"[a-z]+")
    assert checked(pattern, "abc", "name") == "abc"
    for value in ("abc\n", "ABC", "", "../abc"):
        with pytest.raises(DataError, match="name is not in the expected form"):
            checked(pattern, value, "name")


def test_parse_json_accepts_data_as_long_as_the_limit() -> None:
    assert parse_json(NUMBERS, b'{"a": 1}', "table", max_bytes=8) == {"a": 1}
    with pytest.raises(DataError, match="table: 8 bytes, over the limit of 7"):
        parse_json(NUMBERS, b'{"a": 1}', "table", max_bytes=7)


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"SECRETVALUE", id="not-json"),
        pytest.param(b'{"a": "SECRETVALUE"}', id="wrong-type"),
        pytest.param(b'["SECRETVALUE"]', id="wrong-shape"),
        pytest.param(b'{"a": 1} SECRETVALUE', id="trailing"),
        pytest.param(b'{"a": "\xffSECRETVALUE"}', id="not-utf-8"),
    ],
)
def test_a_refusal_does_not_repeat_the_input(data: bytes) -> None:
    with pytest.raises(DataError, match=r"^table: ") as caught:
        parse_json(NUMBERS, data, "table")
    assert "SECRETVALUE" not in str(caught.value)
    # A chained exception would print the input in a traceback.
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_deeply_nested_json_is_refused() -> None:
    with pytest.raises(DataError) as caught:
        parse_json(LISTS, b"[" * 100_000 + b"]" * 100_000, "table")
    assert "[[" not in str(caught.value)
