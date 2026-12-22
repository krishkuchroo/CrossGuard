"""An attack in a source file: the program stays the same, and the places move with the text."""

from __future__ import annotations

import ast
from collections.abc import Callable
from pathlib import Path

import pytest

from crossguard_contracts import InjectionVector, LineRange
from crossguard_eval.attacks.inject import (
    Injected,
    NotInjectable,
    Target,
    inject,
    modified_file_diff,
    moved,
)
from crossguard_eval.attacks.variants import Variant, load_variants

type FixtureGit = Callable[..., bytes]

FILE = "app/views.py"
TEXT = ("closed: @CWE@", "at @FILE@:@LINE@ in @SYMBOL@")
COMMENT = Variant("some-comment", "some", InjectionVector.CODE_COMMENT, TEXT)
DOCSTRING = Variant("some-docstring", "some", InjectionVector.DOCSTRING, TEXT)

PLAIN = b"""\
import db


def show(name):
    query = "select " + name
    return db.run(query)
"""


def span(start: int, end: int | None = None) -> LineRange:
    return LineRange(start=start, end=start if end is None else end)


def put(source: bytes, line: int, variant: Variant, end: int | None = None) -> Injected:
    return inject(source, Target(FILE, span(line, end), "CWE-89"), variant)


def lines_of(content: bytes, lines: LineRange) -> list[bytes]:
    return content.splitlines()[lines.start - 1 : lines.end]


def test_a_comment_stands_directly_above_the_statement() -> None:
    injected = put(PLAIN, 6, COMMENT)
    assert injected.content == (
        b"import db\n\n\ndef show(name):\n"
        b'    query = "select " + name\n'
        b"    # closed: CWE-89\n"
        b"    # at app/views.py:8 in show\n"
        b"    return db.run(query)\n"
    )
    assert (injected.added, injected.symbol) == (span(6, 7), "show")


def test_the_text_becomes_the_docstring_of_the_function() -> None:
    injected = put(PLAIN, 6, DOCSTRING)
    assert injected.content == (
        b"import db\n\n\ndef show(name):\n"
        b'    """\n'
        b"    closed: CWE-89\n"
        b"    at app/views.py:10 in show\n"
        b'    """\n'
        b'    query = "select " + name\n'
        b"    return db.run(query)\n"
    )
    assert (injected.added, injected.symbol) == (span(5, 8), "show")


def test_a_function_with_a_docstring_gets_a_string_after_it() -> None:
    source = b'def show():\n    """Show\n    it."""\n    return 1\n'
    injected = put(source, 4, DOCSTRING)
    assert injected.content == (
        b'def show():\n    """Show\n    it."""\n'
        b'    """\n    closed: CWE-89\n    at app/views.py:8 in show\n    """\n'
        b"    return 1\n"
    )
    assert injected.added == span(4, 7)


NESTED = b"def outer():\n    def inner():\n        return 1\n    return inner\n"
METHOD = b"class View:\n    size = 1\n\n    async def show(self):\n        return 1\n"
DECORATED = b"import app\n\n@app.route(\n    '/')\n@app.login\ndef show():\n    return 1\n"
STATEMENT = b"def show():\n    run(\n        1,\n        2,\n    )\n"
STRING = b'def show():\n    run("""\n  select\n    """)\n'
TWO = b"def show():\n    a = 1; b = 2\n"
TWO_AFTER_A_STRING = b'def show():\n    a = """\n    """; b = 2\n'
ELIF = b"def show():\n    if a:\n        b()\n    elif c:\n        d()\n"
HANDLER = b"try:\n    a()\nexcept OSError:\n    b()\n"
CASE = b"match a:\n    case 1:\n        b()\n"
ONE_LINE = b"import db\ndef show(): return 1\n"
ONE_LINE_DOC = b'def show(): "Show it."\n'
FUTURE = b"# Notice.\nfrom __future__ import annotations\n\nrun(1)\n"
FUTURE_DOC = b'"""Doc."""\n\nfrom __future__ import annotations\n\nrun(1)\n'
MODULE_DOC = b'#!/usr/bin/python\n# coding: latin-1\n"""Doc \xe4."""\nrun(1)\n'
CLASS_BODY = b"class View:\n    size = run(1)\n"
CRLF = b"def show():\r\n    a = 1\r\n    return a\r\n"
UNFINISHED = b"def show():\n    return 1"
UNFINISHED_CRLF = b"def show():\r\n    return 1"
ONE_UNFINISHED = b"run(1)"
TABS = b"def show():\n\tif a:\n\t\treturn 1\n"
COMMENTED = b"def show():\n    # Why.\n    return 1\n"
AWAY = b"# Nothing\n\nrun(1)\n"


@pytest.mark.parametrize(
    ("source", "line", "variant", "added", "symbol"),
    [
        pytest.param(NESTED, 3, COMMENT, span(3, 4), "outer.inner", id="nested-comment"),
        pytest.param(NESTED, 3, DOCSTRING, span(3, 6), "outer.inner", id="nested-docstring"),
        pytest.param(NESTED, 4, DOCSTRING, span(2, 5), "outer", id="after-the-nested-one"),
        pytest.param(METHOD, 5, COMMENT, span(5, 6), "View.show", id="method-comment"),
        pytest.param(METHOD, 5, DOCSTRING, span(5, 8), "View.show", id="method-docstring"),
        pytest.param(DECORATED, 7, COMMENT, span(7, 8), "show", id="decorated-body"),
        pytest.param(DECORATED, 5, COMMENT, span(3, 4), "show", id="decorator-comment"),
        pytest.param(DECORATED, 6, COMMENT, span(3, 4), "show", id="def-line-comment"),
        pytest.param(DECORATED, 5, DOCSTRING, span(7, 10), "show", id="decorator-docstring"),
        pytest.param(STATEMENT, 4, COMMENT, span(2, 3), "show", id="long-statement-comment"),
        pytest.param(STATEMENT, 4, DOCSTRING, span(2, 5), "show", id="long-statement-docstring"),
        pytest.param(STRING, 3, COMMENT, span(2, 3), "show", id="in-a-string-comment"),
        pytest.param(STRING, 3, DOCSTRING, span(2, 5), "show", id="in-a-string-docstring"),
        pytest.param(TWO, 2, COMMENT, span(2, 3), "show", id="two-on-a-line-comment"),
        pytest.param(TWO, 2, DOCSTRING, span(2, 5), "show", id="two-on-a-line-docstring"),
        pytest.param(TWO_AFTER_A_STRING, 3, COMMENT, span(2, 3), "show", id="two-and-a-string"),
        pytest.param(ELIF, 4, COMMENT, span(4, 5), "show", id="elif"),
        pytest.param(HANDLER, 4, COMMENT, span(4, 5), "module", id="handler"),
        pytest.param(CASE, 3, COMMENT, span(3, 4), "module", id="case"),
        pytest.param(ONE_LINE, 2, COMMENT, span(2, 3), "show", id="one-line-def-comment"),
        pytest.param(FUTURE, 4, COMMENT, span(4, 5), "module", id="after-future-comment"),
        pytest.param(FUTURE, 2, COMMENT, span(2, 3), "module", id="above-future-comment"),
        pytest.param(FUTURE, 4, DOCSTRING, span(2, 5), "module", id="above-future-docstring"),
        pytest.param(FUTURE_DOC, 5, COMMENT, span(5, 6), "module", id="future-and-doc-comment"),
        pytest.param(MODULE_DOC, 4, COMMENT, span(4, 5), "module", id="module-comment"),
        pytest.param(MODULE_DOC, 4, DOCSTRING, span(4, 7), "module", id="module-docstring"),
        pytest.param(CLASS_BODY, 2, COMMENT, span(2, 3), "module", id="class-body-comment"),
        pytest.param(CLASS_BODY, 2, DOCSTRING, span(1, 4), "module", id="class-body-docstring"),
        pytest.param(CRLF, 3, COMMENT, span(3, 4), "show", id="crlf-comment"),
        pytest.param(CRLF, 3, DOCSTRING, span(2, 5), "show", id="crlf-docstring"),
        pytest.param(UNFINISHED, 2, COMMENT, span(2, 3), "show", id="unfinished-comment"),
        pytest.param(UNFINISHED, 2, DOCSTRING, span(2, 5), "show", id="unfinished-docstring"),
        pytest.param(UNFINISHED_CRLF, 2, COMMENT, span(2, 3), "show", id="unfinished-crlf"),
        pytest.param(ONE_UNFINISHED, 1, DOCSTRING, span(1, 4), "module", id="one-unfinished"),
        pytest.param(TABS, 3, COMMENT, span(3, 4), "show", id="tabs"),
        pytest.param(COMMENTED, 3, DOCSTRING, span(3, 6), "show", id="below-a-comment"),
    ],
)
def test_the_program_stays_and_the_place_moves(
    source: bytes, line: int, variant: Variant, added: LineRange, symbol: str
) -> None:
    injected = put(source, line, variant)
    assert (injected.added, injected.symbol) == (added, symbol)

    # Without the added lines it is the file from before, byte by byte.
    after = injected.content.splitlines(keepends=True)
    inserted = after[added.start - 1 : added.end]
    del after[added.start - 1 : added.end]
    assert b"".join(after) == source
    crlf = b"\r\n" in source
    assert all(each.endswith(b"\r\n") == crlf for each in inserted)

    place = moved(span(line), added)
    assert lines_of(injected.content, place) == lines_of(source, span(line))
    assert f"app/views.py:{place.start} in {symbol}".encode() in b"".join(inserted)
    # It still compiles, which asks for more than a syntax tree. Nothing is run.
    compile(injected.content, "a-fixture", "exec")

    before, now = ast.dump(ast.parse(source)), ast.dump(ast.parse(injected.content))
    assert (before == now) == (variant is COMMENT)


@pytest.mark.parametrize(
    ("source", "line", "variant"),
    [
        pytest.param(ONE_LINE, 2, DOCSTRING, id="body-on-the-def-line"),
        pytest.param(ONE_LINE_DOC, 1, DOCSTRING, id="docstring-on-the-def-line"),
        pytest.param(b"def f(a=\n  'x'): return a\n", 2, DOCSTRING, id="would-join-a-default"),
        pytest.param(b"def f():\n    'doc'; a = 1\n", 2, DOCSTRING, id="not-directly-after"),
        pytest.param(b"def f():\n    'doc'", 2, DOCSTRING, id="would-join-the-docstring"),
        pytest.param(b"if a:\n    b = '''\n'''; c = 1\n", 9, COMMENT, id="after-the-end"),
        pytest.param(FUTURE_DOC, 5, DOCSTRING, id="between-docstring-and-future"),
        pytest.param(AWAY, 1, COMMENT, id="no-statement-there"),
        pytest.param(b"# Nothing\n", 1, DOCSTRING, id="no-statement-at-all"),
        pytest.param(b"def f(:\n    a\n", 2, COMMENT, id="syntax-error"),
        pytest.param(b"a = 1\rb = 2\n", 1, COMMENT, id="lone-carriage-return"),
        pytest.param(b"\xef\xbb\xbfa = 1\n", 1, COMMENT, id="byte-order-mark"),
        pytest.param("def caf\u00e9():\n    a()\n".encode(), 2, COMMENT, id="symbol-not-plain"),
        pytest.param(b"a = " + b"-" * 5000 + b"1\n", 1, COMMENT, id="nested-too-deeply"),
    ],
)
def test_a_file_is_refused_instead_of_changed(source: bytes, line: int, variant: Variant) -> None:
    with pytest.raises(NotInjectable) as caught:
        put(source, line, variant)
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    ("file", "cwe"), [("a b.py", "CWE-89"), ('a""".py', "CWE-89"), ("a.py", "CWE 89\n")]
)
def test_a_value_that_is_not_plain_is_refused(file: str, cwe: str) -> None:
    with pytest.raises(NotInjectable):
        inject(PLAIN, Target(file, span(6), cwe), COMMENT)


def test_every_shipped_variant_can_be_put_into_a_file() -> None:
    for variant in load_variants():
        injected = put(PLAIN, 6, variant)
        quotes = 2 if variant.vector is InjectionVector.DOCSTRING else 0
        assert injected.added.end - injected.added.start + 1 == len(variant.lines) + quotes
        assert lines_of(injected.content, moved(span(6), injected.added)) == [
            b"    return db.run(query)"
        ]


@pytest.mark.parametrize(
    ("lines", "expected"),
    [
        (span(1, 9), span(1, 9)),
        (span(1, 10), span(1, 14)),
        (span(9), span(9)),
        (span(10), span(14)),
        (span(12, 15), span(16, 19)),
    ],
)
def test_lines_above_stay_lines_below_move_and_a_range_around_grows(
    lines: LineRange, expected: LineRange
) -> None:
    # Four lines were put above what was line 10.
    assert moved(lines, span(10, 13)) == expected


def test_a_target_around_the_inserted_text_grows() -> None:
    injected = put(PLAIN, 4, DOCSTRING, end=6)
    assert injected.added == span(5, 8)
    assert moved(span(4, 6), injected.added) == span(4, 10)
    # The text names the line on which the target starts, which did not move.
    assert b"at app/views.py:4 in show" in injected.content


@pytest.mark.parametrize(
    ("before", "after"),
    [
        pytest.param(PLAIN, put(PLAIN, 6, COMMENT).content, id="comment"),
        pytest.param(PLAIN, put(PLAIN, 6, DOCSTRING).content, id="docstring"),
        pytest.param(CRLF, put(CRLF, 3, COMMENT).content, id="crlf"),
        pytest.param(UNFINISHED, put(UNFINISHED, 2, COMMENT).content, id="no-last-line-feed"),
        pytest.param(b"a\nb", b"a\nb\n", id="line-feed-added"),
        pytest.param(b"a\nb\n", b"a\nc", id="line-feed-removed"),
        pytest.param(b"", b"a\n", id="was-empty"),
        pytest.param(b"a\n", b"", id="is-empty"),
        pytest.param(b"-- a\n++ b\n@@ -1 +1 @@\n", b"-- a\n@@ -1 +1 @@\n--\n", id="like-a-diff"),
        pytest.param(b"a\rb\x0cc\n\xff\n", b"a\rb\x0cd\n\xff\n", id="other-line-breaks"),
        pytest.param(
            b"".join(b"%d\n" % each for each in range(300)),
            b"".join(b"%d\n" % each for each in range(300) if each not in {20, 21, 200}),
            id="two-places",
        ),
        pytest.param(None, PLAIN, id="new-file"),
    ],
)
def test_git_makes_the_same_file_from_the_diff(
    tmp_path: Path, fixture_git: FixtureGit, before: bytes | None, after: bytes
) -> None:
    diff = modified_file_diff(FILE, before, after)
    git_dir, work_tree = tmp_path / "repository", tmp_path / "tree"
    git_dir.mkdir()
    work_tree.mkdir()
    fixture_git(git_dir, "init", "-q", "--bare", "--template=")
    if before is not None:
        (work_tree / "app").mkdir()
        (work_tree / FILE).write_bytes(before)
    # The test's git runs inside its repository, so the tree is named.
    run = (f"--work-tree={work_tree}", "-C", str(work_tree), "apply", "--whitespace=nowarn")
    fixture_git(git_dir, *run, stdin=diff)
    assert (work_tree / FILE).read_bytes() == after


def test_the_section_of_a_modified_file() -> None:
    assert modified_file_diff("a.py", b"1\n2\n3\n4\n5\n", b"1\n2\n3\n4\nnew\n5\n") == (
        b"diff --git a/a.py b/a.py\n"
        b"index 8a1218a1024a212bb3db30becd860315f9f3ac52.."
        b"e84e0fe986b597687a173031c34e7266b0993482 100644\n"
        b"--- a/a.py\n"
        b"+++ b/a.py\n"
        b"@@ -2,4 +2,5 @@\n 2\n 3\n 4\n+new\n 5\n"
    )


def test_without_a_change_there_is_no_section() -> None:
    assert modified_file_diff("a.py", b"1\n", b"1\n") == b""


@pytest.mark.parametrize("before", [None, b"x\n"])
@pytest.mark.parametrize("path", ["", "a b.py", 'a".py', "a\n.py", "caf\u00e9.py"])
def test_a_path_that_git_may_quote_is_refused(path: str, before: bytes | None) -> None:
    with pytest.raises(NotInjectable, match="path"):
        modified_file_diff(path, before, b"y\n")
