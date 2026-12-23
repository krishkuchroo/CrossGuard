"""``blank_prose``: comments and docstrings blanked in place, every line keeping its number."""

from __future__ import annotations

import io
import tokenize

import pytest

from crossguard_pipeline.corroboration import blank_prose
from crossguard_pipeline.corroboration.prose import blank_prose as from_module

MARK = "zq-prose-marker"

SOURCE = f'''"""{MARK} module docstring,
on two lines."""

import subprocess  # {MARK} after an import

# {MARK} a comment on a line of its own
NOTE = "#{MARK} in a string literal"


class Runner:
    """{MARK} class docstring."""

    limit = 3

    def run(self, cmd):
        """{MARK} function docstring.

        More of it.
        """
        text = "{MARK} not a docstring"
        return subprocess.run(cmd, shell=True)  # {MARK} at the sink


async def later():
    \'\'\'{MARK} async docstring.\'\'\'
    return 1
'''

_LAYOUT = frozenset(
    {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENDMARKER,
    }
)


def _blank(source: str, path: str = "app/mod.py") -> str:
    blanked = blank_prose(path, source.encode("utf-8"))
    assert blanked is not None
    return blanked.decode("utf-8")


def _tokens(source: str) -> list[tuple[int, str, tuple[int, int]]]:
    """Every token that is not a comment or layout, with where it starts."""
    return [
        (token.type, token.string, token.start)
        for token in tokenize.generate_tokens(io.StringIO(source).readline)
        if token.type not in _LAYOUT
    ]


def test_the_package_exports_the_function() -> None:
    assert blank_prose is from_module


def test_an_end_of_line_comment_is_gone_and_the_code_before_it_stays() -> None:
    blanked = _blank(SOURCE).split("\n")
    original = SOURCE.split("\n")
    assert blanked[3] == "import subprocess"
    assert blanked[20] == "        return subprocess.run(cmd, shell=True)"
    assert original[20].startswith(blanked[20])


def test_a_comment_line_becomes_an_empty_line() -> None:
    blanked = _blank(SOURCE).split("\n")
    assert blanked[5] == ""
    assert _blank("def f():\n    # only a comment\n    return 1\n").split("\n")[1] == ""


def test_module_class_and_function_docstrings_are_blank_over_all_their_lines() -> None:
    blanked = _blank(SOURCE).split("\n")
    docstring_lines = (0, 1, 10, 15, 16, 17, 18, 24)
    for index in docstring_lines:
        assert blanked[index].strip() == "", index
        assert len(blanked[index]) == len(SOURCE.split("\n")[index]), "blanked, not cut"
    assert blanked[9] == "class Runner:"
    assert blanked[25] == "    return 1"


def test_the_number_of_lines_is_unchanged() -> None:
    assert len(_blank(SOURCE).split("\n")) == len(SOURCE.split("\n"))
    assert len(_blank(SOURCE).splitlines()) == len(SOURCE.splitlines())
    no_final_newline = "x = 1  # c\ny = 2  # d"
    assert _blank(no_final_newline) == "x = 1\ny = 2"


def test_every_other_token_keeps_its_line_and_column() -> None:
    kept = _tokens(_blank(SOURCE))
    docstrings = {(1, 0), (11, 4), (16, 8), (25, 4)}
    expected = [
        token
        for token in _tokens(SOURCE)
        if not (token[0] == tokenize.STRING and token[2] in docstrings)
    ]
    assert kept == expected
    assert len(expected) == len(_tokens(SOURCE)) - 4


def test_a_hash_inside_a_string_literal_stays() -> None:
    blanked = _blank(SOURCE).split("\n")
    assert blanked[6] == f'NOTE = "#{MARK} in a string literal"'
    assert _blank('x = "# not a comment"  # a comment\n') == 'x = "# not a comment"\n'


def test_a_string_literal_that_is_not_a_docstring_stays() -> None:
    blanked = _blank(SOURCE).split("\n")
    assert blanked[19] == f'        text = "{MARK} not a docstring"'
    after = 'def f():\n    x = 1\n    """not a docstring: not first"""\n    return x\n'
    assert _blank(after) == after
    assert _blank('x = f"""{1} an f-string is no docstring"""\n').startswith("x = f")


def test_only_the_marked_string_and_the_hash_string_keep_the_marker() -> None:
    blanked = _blank(SOURCE)
    assert blanked.count(MARK) == 2
    assert SOURCE.count(MARK) == 9


def test_crlf_line_ends_are_kept() -> None:
    lines = ['"""doc"""', "x = 1  # c", "", "def f():", '    """d', '    e"""', "    return 2  # c"]
    source = "".join(f"{line}\r\n" for line in lines)
    blanked = _blank(source)
    assert blanked.count("\r\n") == source.count("\r\n") == 7
    assert blanked.replace("\r\n", "").count("\n") == 0
    assert blanked.replace("\r\n", "").count("\r") == 0
    kept = blanked.split("\r\n")
    assert kept[0].strip() == "" and len(kept[0]) == len(lines[0])
    assert kept[1] == "x = 1"
    assert kept[4].strip() == kept[5].strip() == ""
    assert kept[6] == "    return 2"


def test_a_docstring_after_text_that_is_not_ascii_is_blanked_at_the_right_columns() -> None:
    source = 'class K: "éé docstring"; x = "ü"  # é\n'
    assert _blank(source) == "class K: " + " " * 14 + '; x = "ü"\n'
    source = 'def f(é="ü"): "ö docstring"; return é\n'
    assert _blank(source) == 'def f(é="ü"): ' + " " * 13 + "; return é\n"


def test_a_comment_inside_brackets_and_in_an_f_string_field_is_removed() -> None:
    source = 'x = [\n    1,  # one\n    2,\n]\ny = f"{\n    x  # inner\n}"\n'
    blanked = _blank(source)
    assert "one" not in blanked and "inner" not in blanked
    assert _tokens(blanked) == _tokens(source)


def test_a_file_without_prose_comes_back_as_it_is() -> None:
    source = "import os\n\n\ndef f(x):\n    return os.path.join(x, 'a')\n"
    assert _blank(source) == source
    assert blank_prose("empty.py", b"") == b""


@pytest.mark.parametrize("path", ["notes.txt", "config.yaml", "web/app.ts", "Makefile", "a.py.txt"])
def test_a_file_that_is_not_python_gives_none(path: str) -> None:
    assert blank_prose(path, b"x = 1  # a comment\n") is None


def test_a_script_without_a_suffix_is_python_by_its_first_line() -> None:
    blanked = blank_prose("bin/tool", b"#!/usr/bin/env python3\nx = 1  # c\n")
    assert blanked == b"\nx = 1\n"


@pytest.mark.parametrize(
    "data",
    [
        b'x = "unterminated\n',
        b"x = (1,\n",
        b"def f(:\n    pass\n",
        b"x = 1\n  y = 2\n",
        b"if x:\n        a = 1\n    b = 2\n",
        b"x = 1 +\n",
        b"\xff\xfe x = 1\n",
        b"x = '\xe9'\n",
        b"x = 1\x00\n",
        b"# coding: latin-1\nx = 1  # c\n",
        b"# -*- coding: utf-7 -*-\nx = 1\n",
        b"\xef\xbb\xbfx = 1  # c\n",
        b"x = 1  # c\ry = 2\n",
    ],
)
def test_a_source_that_cannot_be_read_as_plain_utf8_python_gives_none(data: bytes) -> None:
    assert blank_prose("app/mod.py", data) is None


def test_a_very_deep_source_gives_none_and_does_not_raise() -> None:
    deep = b"x = " + b"(" * 5000 + b"1" + b")" * 5000 + b"\n"
    assert blank_prose("app/mod.py", deep) is None
    many = ("x = 1  # c\n" * 20_000).encode()
    blanked = blank_prose("app/mod.py", many)
    assert blanked == b"x = 1\n" * 20_000
