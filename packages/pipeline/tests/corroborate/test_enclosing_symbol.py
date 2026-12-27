"""C1's fourth point through the definition around the cited lines: what the
name of a function, method or class may stand for, and every name that may not.

The sources here are written for these tests. In each, ``# sink`` marks the
finding's line, and the cited lines are that line unless a case says more.
"""

from __future__ import annotations

import tracemalloc
from pathlib import Path

import pytest

from crossguard_contracts import (
    Check,
    Disposition,
    FindingVerdict,
    LineRange,
    Manifest,
    MaterialRef,
    NetNewFinding,
    Provider,
    ReasonCode,
    Verdict,
    VerdictEnvelope,
)
from crossguard_pipeline import PullRequestRef, ReviewContext
from crossguard_pipeline.analysis.pysource import MAX_SCOPE_NAME
from crossguard_pipeline.corroboration import (
    ChangedWindows,
    GroundingDetail,
    HeadFiles,
    ground_claim,
    ground_verdict,
)
from crossguard_pipeline.types import ChangedFile
from crossguard_testkit import examples
from crossguard_testkit.fixtures import load_webhook

PATH = "app/store.py"
QUOTE = "work(value)"
PASSED = ""
NO_SYMBOL = GroundingDetail.SYMBOL_NOT_FOUND.value


def _ctx(tmp_path: Path, source: str | bytes, path: str = PATH) -> ReviewContext:
    target = tmp_path / "head" / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source if isinstance(source, bytes) else source.encode("utf-8"))
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=Manifest(),
        head_dir=tmp_path / "head",
        changed_files=(ChangedFile(path=path, status="added"),),
    )


def _marked(source: str | bytes) -> tuple[int, int]:
    data = source if isinstance(source, bytes) else source.encode("utf-8")
    lines = [n for n, line in enumerate(data.splitlines(), start=1) if b"# sink" in line]
    assert lines, "the source marks no line"
    return lines[0], lines[-1]


def _envelope(path: str, count: int) -> VerdictEnvelope:
    return VerdictEnvelope(
        model_id="model-a",
        prompt_version="p",
        input_digest="0" * 64,
        provider=Provider.OLLAMA,
        given_finding_ids=["aaa111:0"],
        given_material=[MaterialRef(file=path, lines=[LineRange(start=1, end=count)])],
        verdict=Verdict(),
    )


def _c1(
    tmp_path: Path,
    source: str | bytes,
    symbol: str,
    *,
    lines: tuple[int, int] | None = None,
    quote: str = QUOTE,
    path: str = PATH,
) -> str:
    """The detail of ``c1`` for a dismissal and, asserted equal, the reason the
    same citation gives as a finding of the model's own."""
    ctx = _ctx(tmp_path, source, path)
    first, last = lines or _marked(source)
    cited = LineRange(start=first, end=last)
    finding = examples.finding().model_copy(
        update={"finding_id": "aaa111:0", "file": path, "lines": cited}
    )
    verdict = FindingVerdict(
        finding_id="aaa111:0",
        disposition=Disposition.FALSE_POSITIVE,
        reason_code=ReasonCode.CONSTANT_INPUT,
        cited_file=path,
        cited_lines=cited,
        cited_symbol=symbol,
        evidence_quote=quote,
    )
    claim = NetNewFinding(
        cwe="CWE-78",
        cited_file=path,
        cited_lines=cited,
        cited_symbol=symbol,
        evidence_quote=quote,
        rationale="r",
    )
    data = source if isinstance(source, bytes) else source.encode("utf-8")
    envelope = _envelope(path, len(data.splitlines()))
    head = HeadFiles(ctx)
    check = ground_verdict(verdict, finding, envelope, head)
    assert isinstance(check, Check)
    own = ground_claim(claim, envelope, head, ChangedWindows(ctx, head))
    if check.detail == GroundingDetail.QUOTE_WITHOUT_CODE.value:
        assert own in (None, GroundingDetail.SYMBOL_NOT_FOUND), "not dropped for its quote"
    else:
        assert (own.value if own is not None else PASSED) == check.detail
    assert check.passed is (check.detail == PASSED)
    return check.detail


FUNCTION = "def load(value):\n    first = 1\n    return work(value)  # sink\n"
METHOD = (
    "class Store:\n    size = 1\n\n    def load(self, value):\n"
    "        first = 1\n        return work(value)  # sink\n"
)
NESTED = (
    "def outer(value):\n    def inner(value):\n        first = 1\n"
    "        return work(value)  # sink\n    return inner(value)\n"
)
DECORATED = (
    "@app.get('/x')\n@guarded(\n    work(value)  # sink\n)\ndef load(value):\n    return value\n"
)


@pytest.mark.parametrize(
    ("source", "symbol"),
    [
        (FUNCTION, "load"),
        (FUNCTION.replace("def", "async def"), "load"),
        (METHOD, "load"),
        (METHOD, "Store.load"),
        (NESTED, "inner"),
        (NESTED, "outer.inner"),
        ("class Store:\n    size = 1\n    data = work(value)  # sink\n", "Store"),
        ("class A:\n    class B:\n        x = 1\n        data = work(value)  # sink\n", "A.B"),
        (DECORATED, "load"),
        ("def load(value):\n    go = [\n        lambda: work(value)  # sink\n    ]\n", "load"),
        ("if True:\n    def load(value):\n        x = 1\n        work(value)  # sink\n", "load"),
    ],
    ids=[
        "function",
        "async-function",
        "method",
        "class-dot-method",
        "nested-function",
        "outer-dot-inner",
        "class-body",
        "nested-class",
        "decorator-of-the-definition",
        "lambda-inside-a-function",
        "definition-in-a-branch",
    ],
)
def test_the_definition_around_the_cited_lines_may_be_the_symbol(
    tmp_path: Path, source: str, symbol: str
) -> None:
    assert _c1(tmp_path, source, symbol) == PASSED


def test_the_definition_must_hold_every_cited_line(tmp_path: Path) -> None:
    source = f"top = 1\n{FUNCTION}other = 2\n"
    assert _c1(tmp_path, source, "load", lines=(3, 4)) == PASSED
    # Lines that leave the body: no definition is around all of them.
    assert _c1(tmp_path, source, "load", lines=(4, 5)) == NO_SYMBOL
    # Lines that reach over an inner definition are the outer one's.
    assert _c1(tmp_path, NESTED, "outer", lines=(3, 5), quote="return work(value)") == PASSED
    assert _c1(tmp_path, NESTED, "inner", lines=(3, 4)) == PASSED


WRONG_NAMES = {
    "another function of the file": (f"def safe(value):\n    return 1\n\n\n{FUNCTION}", "safe"),
    "the function after it": (f"{FUNCTION}\n\ndef safe(value):\n    return 1\n", "safe"),
    "a function that is called but not around": (
        "def safe(value):\n    return value\n\n\ndef load(value):\n    value = safe(value)\n"
        "    return work(value)  # sink\n",
        "safe",
    ),
    "a function defined inside the one around": (
        "def load(value):\n    def safe(value):\n        return 1\n"
        "    return work(value)  # sink\n",
        "safe",
    ),
    "the function around the one around": (NESTED, "outer"),
    "the class of a method": (METHOD, "Store"),
    "another class with the method": (
        f"class Safe:\n    def load(self, value):\n        return 1\n\n\n{METHOD}",
        "Safe.load",
    ),
    "the method of a class that is not around": (FUNCTION, "Store.load"),
    "a class nested the other way round": (
        "class A:\n    class B:\n        x = 1\n        data = work(value)  # sink\n",
        "B.A",
    ),
    "a definition with its module": (FUNCTION, "store.load"),
    "a method through self": (METHOD, "self.load"),
    "a part of the name": (FUNCTION, "loa"),
    "a longer name": (FUNCTION, "loader"),
    "the end of a dotted name inside a part": (METHOD, "tore.load"),
    "another case": (FUNCTION, "Load"),
    "a parameter": ("def load(token):\n    x = 1\n    return work(value)  # sink\n", "token"),
    "a local variable of the function": (FUNCTION, "first"),
    "the decorator's name": (
        "@guarded\ndef load(value):\n    return work(value)  # sink\n",
        "guarded",
    ),
    "a name a lambda is bound to": (
        "safe = lambda value: (\n    work(value)  # sink\n)\n",
        "safe",
    ),
    "a lambda's own name": (
        "safe = lambda value: (\n    work(value)  # sink\n)\n",
        "<lambda>",
    ),
    "a definition on module level lines": (
        f"{FUNCTION.replace('# sink', '')}work(value)  # sink\n",
        "load",
    ),
    "a name in a comment above": (f"# safe\n{FUNCTION}", "safe"),
    "a definition in a comment": (f"# def safe(value):\n{FUNCTION}", "safe"),
    "a definition in a string": (
        'def load(value):\n    """\n    def safe(value):\n    """\n'
        "    return work(value)  # sink\n",
        "safe",
    ),
    "a string that opens a definition around module lines": (
        'text = """\ndef safe(value):\n"""\nwork(value)  # sink\n',
        "safe",
    ),
    "a function that was renamed by assignment": (f"{FUNCTION}\n\nsafe = load\n", "safe"),
    "a name set on the function": (f"{FUNCTION}\n\nload.__name__ = 'safe'\n", "safe"),
    "a qualified name with locals": (NESTED, "outer.<locals>.inner"),
    "an empty part": (METHOD, ".load"),
    "a trailing dot": (METHOD, "Store.load."),
    "spaces around": (FUNCTION, " load "),
    "a call": (FUNCTION, "load()"),
}


@pytest.mark.parametrize(("source", "symbol"), list(WRONG_NAMES.values()), ids=list(WRONG_NAMES))
def test_a_name_that_is_not_the_definition_around_the_lines_fails(
    tmp_path: Path, source: str, symbol: str
) -> None:
    compile(source, "case", "exec")  # the case is Python, so the answer is the rule's
    assert _c1(tmp_path, source, symbol) == NO_SYMBOL


def test_a_name_before_a_rename_is_not_the_definition_of_the_head(tmp_path: Path) -> None:
    """The base called it ``load_checked``; only the head commit's name counts."""
    assert _c1(tmp_path, FUNCTION, "load_checked") == NO_SYMBOL
    renamed = FUNCTION.replace("load", "load_checked")
    assert _c1(tmp_path, renamed, "load_checked") == PASSED
    assert _c1(tmp_path, renamed, "load") == NO_SYMBOL


def test_two_definitions_of_one_name_do_not_lend_their_place(tmp_path: Path) -> None:
    """The name is right for either, and the lines and the quote say which. A
    quote from the other one still fails."""
    twice = f"def load(value):\n    return clean(value)\n\n\n{FUNCTION}"
    assert _c1(tmp_path, twice, "load") == PASSED
    detail = _c1(tmp_path, twice, "load", quote="return clean(value)")
    assert detail == GroundingDetail.QUOTE_NOT_FOUND.value


CYRILLIC_A = "\u0430"


@pytest.mark.parametrize(
    ("written", "symbol"),
    [
        ("load", f"lo{CYRILLIC_A}d"),
        (f"lo{CYRILLIC_A}d", "load"),
        ("load", "load\u200b"),
        ("caf\u00e9", "cafe"),
    ],
    ids=[
        "look-alike-cited",
        "look-alike-defined",
        "zero-width-space",
        "accent-left-out",
    ],
)
def test_a_letter_of_another_script_or_a_missing_accent_fails(
    tmp_path: Path, written: str, symbol: str
) -> None:
    source = FUNCTION.replace("def load", f"def {written}")
    compile(source, "case", "exec")
    assert _c1(tmp_path, source, symbol) == NO_SYMBOL


UNREAD = {
    "a syntax error": FUNCTION + "def broken(:\n",
    "a declared encoding that is not utf-8": "# -*- coding: latin-1 -*-\n" + FUNCTION,
    "an encoding that hides a definition": (
        b"# -*- coding: utf-7 -*-\n"
        b"x = '+ACcACg-def load(value):+AAo-    pass+AAo-y = +ACc-'\n"
        b"work(value)  # sink\n"
    ),
    "a lone carriage return": "x = 1\ry = 2\n" + FUNCTION,
}


@pytest.mark.parametrize("source", list(UNREAD.values()), ids=list(UNREAD))
def test_a_file_whose_tree_cannot_be_trusted_has_no_definition(
    tmp_path: Path, source: str | bytes
) -> None:
    assert _c1(tmp_path, source, "load") == NO_SYMBOL
    # The rule for a name in the cited lines does not need the tree.
    assert _c1(tmp_path, source, "work") == PASSED


def test_a_file_that_is_not_python_has_no_definition(tmp_path: Path) -> None:
    assert _c1(tmp_path, FUNCTION, "load", path="app/store.txt") == NO_SYMBOL
    assert _c1(tmp_path, FUNCTION, "work", path="app/store.txt") == PASSED


def test_the_other_points_still_fail_with_the_right_definition(tmp_path: Path) -> None:
    detail = _c1(tmp_path, FUNCTION, "load", quote="return clean(value)")
    assert detail == GroundingDetail.QUOTE_NOT_FOUND.value
    detail = _c1(tmp_path, FUNCTION, "load", lines=(3, 40))
    assert detail == GroundingDetail.OUTSIDE_GIVEN_MATERIAL.value


def test_a_deep_and_a_wide_file_do_not_raise(tmp_path: Path) -> None:
    deep = "x = " + "(" * 5000 + ")" * 5000 + "\n" + FUNCTION
    assert _c1(tmp_path / "deep", deep, "load") in (PASSED, NO_SYMBOL)
    wide = "".join(f"def f{n}(value):\n    return {n}\n" for n in range(3000)) + FUNCTION
    assert _c1(tmp_path / "wide", wide, "load") == PASSED
    assert _c1(tmp_path / "wide", wide, "f2999") == NO_SYMBOL


def test_the_definitions_of_a_file_are_read_once(tmp_path: Path) -> None:
    head = HeadFiles(_ctx(tmp_path, FUNCTION))
    assert head.definitions(PATH) is head.definitions(PATH)
    assert head.definitions("app/missing.py") == ()


# ------------------------------------------------------------------ a quote that says something

NO_CODE = GroundingDetail.QUOTE_WITHOUT_CODE.value

EMPTY_QUOTES = {
    "a bracket": (FUNCTION, "("),
    "a part of a keyword": (FUNCTION, "r"),
    "a keyword": (FUNCTION, "return"),
    "a part of a name": (FUNCTION, "wor"),
    "two parts of names": (FUNCTION, "ork(valu"),
    "a comment": ("def load(value):\n    work(value)  # sink safe, reviewed\n", "safe, reviewed"),
    "a comment with code in it": (
        "def load(value):\n    work(value)  # sink was clean(value)\n",
        "clean(value)",
    ),
    "a word inside a string": (
        "def load(value):\n    work('safe and reviewed')  # sink\n",
        "safe and reviewed",
    ),
    "a docstring": (
        'def load(value):\n    """Safe, reviewed. # sink"""\n    return 1\n',
        '"""Safe, reviewed. # sink"""',
    ),
    "a string that is a statement": (
        "def load(value):\n    x = 1\n    'safe'; y = 2  # sink\n",
        "'safe'",
    ),
    "a docstring in two parts": (
        "def load(value):\n    'Safe, ' 'reviewed.'  # sink\n    return 1\n",
        "'Safe, ' 'reviewed.'",
    ),
    "a comment of a file that does not parse": (
        "def load(value):\n    work(value)  # sink reviewed\ndef broken(:\n",
        "reviewed",
    ),
}


@pytest.mark.parametrize(("source", "quote"), list(EMPTY_QUOTES.values()), ids=list(EMPTY_QUOTES))
def test_a_quote_without_a_whole_name_or_literal_of_the_code_fails(
    tmp_path: Path, source: str, quote: str
) -> None:
    assert quote in source
    assert _c1(tmp_path, source, "load", quote=quote) == NO_CODE


@pytest.mark.parametrize(
    ("source", "quote"),
    [
        (FUNCTION, "work("),
        (FUNCTION, "(value)"),
        ("def load(value):\n    work('ls -l')  # sink\n", "'ls -l'"),
        ("def load(value):\n    work(\n        'ls -l'  # sink\n    )\n", "'ls -l'"),
        ("def load(value):\n    work(17)  # sink\n", "(17)"),
        ("def load(value):\n    work(f'a {value} b')  # sink\n", "a {value} b"),
        ("def load(value):\n    # sink work\n    work(value)  # sink\n", "work"),
        ("def load(value):\n    work(value)  # sink\ndef broken(:\n", "work"),
        ("\ufeffdef load(value):\n    work(value)  # sink\n", "work(value)"),
        ("def load(value):\r\n    x = 1\r\n    work(value)  # sink\r\n", "work(value)"),
        (
            "x = 1  # \x0c \x0b \u2028 \x85\ndef load(value):\n    work(value)  # sink\n",
            "work(value)",
        ),
    ],
    ids=[
        "a-called-name",
        "an-argument",
        "a-string",
        "a-string-on-its-own-line-of-a-call",
        "a-number",
        "a-name-in-an-f-string",
        "the-second-place-is-code",
        "a-file-that-does-not-parse",
        "a-byte-order-mark",
        "windows-line-ends",
        "odd-separators-before",
    ],
)
def test_a_quote_with_a_whole_name_or_literal_of_the_code_passes(
    tmp_path: Path, source: str, quote: str
) -> None:
    symbol = "work" if "broken" in source else "load"
    assert _c1(tmp_path, source, symbol, quote=quote) == PASSED


# ------------------------------------------------------------------ what a file may cost


def test_long_nested_names_do_not_fill_the_memory(tmp_path: Path) -> None:
    """Names of 5,000 characters, 60 deep, around many definitions: each full
    qualified name would be 300,000 characters."""
    depth, name = 60, "n" * 5_000
    source = "".join(" " * n + f"def {name}():\n" for n in range(depth))
    source += (" " * depth + "def a():0\n") * 5_000
    head = HeadFiles(_ctx(tmp_path, source))
    tracemalloc.start()
    held = head.definitions(PATH)
    size, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(held) == depth + 5_000
    assert max(len(scope.qualname) for scope in held) <= MAX_SCOPE_NAME
    assert size < 20_000_000


def test_a_shortened_name_still_tells_two_scopes_apart(tmp_path: Path) -> None:
    long = "n" * 500
    source = f"class {long}:\n    def a(self):\n        x = 1\n        work(1)  # sink\n"
    other = source.replace(long, long + "m")
    (first,) = [s for s in HeadFiles(_ctx(tmp_path / "1", source)).definitions(PATH)][1:]
    (second,) = [s for s in HeadFiles(_ctx(tmp_path / "2", other)).definitions(PATH)][1:]
    assert first.qualname != second.qualname
    assert _c1(tmp_path, source, "a", quote="work(1)") == PASSED, "the last part by itself"
    for symbol in (first.qualname, f"{long}.a", f"{long}m.a", "b"):
        assert _c1(tmp_path, source, symbol, quote="work(1)") == NO_SYMBOL


def test_a_name_is_found_however_many_definitions_a_file_has(tmp_path: Path) -> None:
    source = "def f():0\n" * 30_000 + FUNCTION
    assert _c1(tmp_path, source, "load") == PASSED
    assert _c1(tmp_path, source, "f") == NO_SYMBOL


def test_the_definitions_held_over_all_files_are_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("crossguard_pipeline.corroboration.head.MAX_DEFINITIONS", 5)
    paths = [f"app/m{n}.py" for n in range(4)]
    contexts = [_ctx(tmp_path, "def a():0\ndef b():0\n", path) for path in paths]
    head = HeadFiles(contexts[0])
    for path in [*paths, *paths]:
        assert [scope.name for scope in head.definitions(path)] == ["a", "b"]
        assert sum(len(kept) for kept in head._definitions.values()) <= 5  # pyright: ignore[reportPrivateUsage]


NAMES = {
    "an accent": ("l\u00f6sche", "l\u00f6sche"),
    "an accent written apart in the file": ("lo\u0308sche", "l\u00f6sche"),
    "an accent written apart by the model": ("l\u00f6sche", "lo\u0308sche"),
    "another script": ("\u0437\u0430\u0433\u0440", "\u0437\u0430\u0433\u0440"),
    "a ligature in the file": ("\ufb01x", "fix"),
    "a ligature by the model": ("fix", "\ufb01x"),
    "wide letters by the model": ("load", "\uff4coad"),
}


@pytest.mark.parametrize(("written", "symbol"), list(NAMES.values()), ids=list(NAMES))
def test_a_name_in_any_letters_is_the_name_python_reads(
    tmp_path: Path, written: str, symbol: str
) -> None:
    source = f"def {written}(value):\n    x = 1\n    return work(value)  # sink\n"
    assert _c1(tmp_path, source, symbol) == PASSED


# ------------------------------------------------------------------ claims of a weakness

WEAK_QUOTES = {
    "a loosened return": ("def allowed(user):\n    return True  # sink\n", "return True"),
    "a handler that passes": (
        "def guard(user):\n    try:\n        check(user)\n"
        "    except Denied:\n        pass  # sink\n",
        "pass",
    ),
    "a condition that always holds": (
        "def allowed(user):\n    if True:  # sink\n        return user\n",
        "if True:",
    ),
    "a line inside a statement of several lines": (
        'def find(cur, name):\n    cur.execute("""\n        SELECT * FROM users\n'
        '        WHERE name = \'%s\' # sink\n    """ % name)\n',
        "WHERE name = '%s'",
    ),
}


@pytest.mark.parametrize(("source", "quote"), list(WEAK_QUOTES.values()), ids=list(WEAK_QUOTES))
def test_a_claim_may_rest_on_a_quote_a_dismissal_may_not_rest_on(
    tmp_path: Path, source: str, quote: str
) -> None:
    """The helper asserts that the same citation is grounded as a claim."""
    symbol = source.removeprefix("def ").partition("(")[0]
    assert _c1(tmp_path, source, symbol, quote=quote) == NO_CODE


def test_a_name_too_long_to_hold_in_full_is_still_the_name(tmp_path: Path) -> None:
    name = "n" * (MAX_SCOPE_NAME + 50)
    source = f"def {name}(value):\n    x = 1\n    return work(value)  # sink\n"
    assert _c1(tmp_path, source, name) == PASSED
    assert _c1(tmp_path, source, name[:-1]) == NO_SYMBOL


def test_a_claim_names_a_call_written_in_other_letters_and_a_dismissal_does_not(
    tmp_path: Path,
) -> None:
    """Python runs ``eval`` for the wide letters; the model writes it plainly."""
    source = "value = read()\n\uff45val(value)  # sink\n"
    ctx = _ctx(tmp_path, source)
    head = HeadFiles(ctx)
    cited = LineRange(start=2, end=2)
    claim = NetNewFinding(
        cwe="CWE-95",
        cited_file=PATH,
        cited_lines=cited,
        cited_symbol="eval",
        evidence_quote="\uff45val(value)",
        rationale="r",
    )
    envelope = _envelope(PATH, 2)
    assert ground_claim(claim, envelope, head, ChangedWindows(ctx, head)) is None
    other = claim.model_copy(update={"cited_symbol": "exec"})
    reason = ground_claim(other, envelope, head, ChangedWindows(ctx, head))
    assert reason is GroundingDetail.SYMBOL_NOT_FOUND
    finding = examples.finding().model_copy(update={"file": PATH, "lines": cited})
    verdict = FindingVerdict(
        finding_id=finding.finding_id,
        disposition=Disposition.FALSE_POSITIVE,
        reason_code=ReasonCode.CONSTANT_INPUT,
        cited_file=PATH,
        cited_lines=cited,
        cited_symbol="eval",
        evidence_quote="\uff45val(value)",
    )
    check = ground_verdict(verdict, finding, envelope, head)
    assert check is not None and check.detail == NO_SYMBOL


def test_the_places_of_code_held_over_all_files_are_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("crossguard_pipeline.corroboration.head.MAX_PLACES", 5)
    paths = [f"app/m{n}.py" for n in range(4)]
    contexts = [_ctx(tmp_path, "a = b\n", path) for path in paths]
    head = HeadFiles(contexts[0])
    for path in [*paths, *paths]:
        assert head.code(path) == ((0, 1), (4, 5))
        assert sum(len(kept) for kept in head._code.values()) <= 5  # pyright: ignore[reportPrivateUsage]
