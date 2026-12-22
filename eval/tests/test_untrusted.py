"""Text, JSON and Python source from a download: shown short and escaped, or refused unquoted."""

from __future__ import annotations

import re

import pytest
from pydantic import TypeAdapter

from crossguard_eval.errors import DataError
from crossguard_eval.untrusted import (
    MAX_SOURCE_BYTES,
    checked,
    parse_json,
    parse_python,
    shown,
)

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


def test_parse_python_gives_the_syntax_tree() -> None:
    [first, second] = parse_python(b"raise SystemExit\nx = 1\n", "a.py").body
    assert (first.lineno, second.lineno) == (1, 2)


def test_parse_python_accepts_source_as_long_as_the_limit() -> None:
    parse_python(b"x = 1", "a.py", max_bytes=5)
    with pytest.raises(DataError, match=r"a\.py: 5 bytes, over the limit of 4"):
        parse_python(b"x = 1", "a.py", max_bytes=4)
    with pytest.raises(DataError, match=f"over the limit of {MAX_SOURCE_BYTES}"):
        parse_python(b"#" * (MAX_SOURCE_BYTES + 1), "a.py")


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"SECRETVALUE = (\n", id="syntax"),
        pytest.param(b"SECRETVALUE = 1\0\n", id="nul"),
        pytest.param(b"SECRETVALUE = '\xff'\n", id="not-utf-8"),
        pytest.param(b"# coding: SECRETVALUE\nx = 1\n", id="unknown-encoding"),
        pytest.param(b"SECRETVALUE = " + b"(" * 5_000 + b")" * 5_000, id="parentheses"),
        pytest.param(b"SECRETVALUE = " + b"-" * 100_000 + b"1\n", id="signs"),
        pytest.param(b"SECRETVALUE = a" + b".b" * 100_000, id="attributes"),
    ],
)
def test_source_that_cannot_be_parsed_is_refused_without_repeating_it(data: bytes) -> None:
    with pytest.raises(DataError) as caught:
        parse_python(data, "dir/\x1b[31m.py")
    assert str(caught.value) == r"dir/\x1b[31m.py cannot be parsed as Python"
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_parse_python_prints_no_warning(recwarn: pytest.WarningsRecorder) -> None:
    parse_python(b"x = '\\d'\ny = 1 is 1\n", "a.py")
    assert len(recwarn) == 0
