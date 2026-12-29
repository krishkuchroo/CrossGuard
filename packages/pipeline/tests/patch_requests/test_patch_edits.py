"""``parse_patch``: an answer of ranges and new lines becomes a unified diff
that code built, or a word that says why it was refused.

Each diff is held against ``git apply`` itself and against the plain-diff
reader of the acceptance checks. No test here calls a model.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
from pathlib import Path

import pytest

from crossguard_contracts import PatchProposal
from crossguard_pipeline.patch_acceptance import GIT_APPLY_ARGV, read_plain_diff
from crossguard_pipeline.patch_requests import (
    MAX_ANSWER_BYTES,
    MAX_DIFF_BYTES,
    MAX_EDITS,
    MAX_LINE,
    AnswerRefusal,
    HeadFile,
    PatchAnswer,
    parse_patch,
)
from crossguard_pipeline.summary import CUT_MARK, inert

ID = "aaa111:0"
PATH = "app/db.py"
SOURCE = (
    b"def find(cur, name):\n"
    b'    query = "select * from t where n = \'" + name + "\'"\n'
    b"    cur.execute(query)\n"
    b"    return cur.fetchall()\n"
    b"\n"
    b"\n"
    b"def other():\n"
    b"    return 1\n"
)

Edit = tuple[int, int, list[str]]


def _head(data: bytes = SOURCE, first: int = 1, last: int | None = None) -> HeadFile:
    count = len(data.splitlines())
    head = HeadFile.of(PATH, data, (first, count if last is None else last))
    assert head is not None
    return head


def _answer(*edits: Edit, finding_id: str = ID) -> str:
    return json.dumps(
        {
            "finding_id": finding_id,
            "edits": [
                {"first_line": first, "last_line": last, "new_lines": lines}
                for first, last, lines in edits
            ],
        }
    )


def _diff(*edits: Edit, data: bytes = SOURCE) -> str:
    got = parse_patch(_answer(*edits), ID, _head(data))
    assert isinstance(got, PatchProposal), got
    assert got.target_finding_ids == [ID]
    return got.unified_diff


def _applied(tmp_path: Path, data: bytes, diff: str) -> bytes:
    """What ``git apply`` makes of ``data``; the diff is also one plain section."""
    sections = read_plain_diff(diff)
    assert sections is not None and [section.path for section in sections] == [PATH]
    target = tmp_path / PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    env = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CEILING_DIRECTORIES": str(tmp_path.parent),
    }
    subprocess.run(
        GIT_APPLY_ARGV, cwd=tmp_path, env=env, input=diff.encode("utf-8"), check=True, timeout=30
    )
    return target.read_bytes()


# --- the diff code builds -------------------------------------------------------------------


def test_one_replaced_line_gives_one_hunk_with_the_bytes_of_the_file_around_it() -> None:
    assert _diff((3, 3, ["    cur.execute(QUERY, (name,))"])) == (
        "--- a/app/db.py\n"
        "+++ b/app/db.py\n"
        "@@ -1,6 +1,6 @@\n"
        " def find(cur, name):\n"
        '     query = "select * from t where n = \'" + name + "\'"\n'
        "-    cur.execute(query)\n"
        "+    cur.execute(QUERY, (name,))\n"
        "     return cur.fetchall()\n"
        " \n"
        " \n"
    )


def test_a_copied_line_next_to_a_changed_one_is_context_and_no_change() -> None:
    copied = "    return cur.fetchall()"
    assert _diff((3, 4, ["    cur.execute(q)", copied])) == _diff((3, 3, ["    cur.execute(q)"]))


def test_lines_are_added_by_naming_a_line_and_giving_it_back_with_the_new_ones(
    tmp_path: Path,
) -> None:
    diff = _diff((3, 3, ["    name = str(name)", "    cur.execute(query)"]))
    assert [line for line in diff.split("\n") if line.startswith(("+ ", "- "))] == [
        "+    name = str(name)"
    ]
    assert _applied(tmp_path, SOURCE, diff) == SOURCE.replace(
        b"    cur.execute", b"    name = str(name)\n    cur.execute"
    )


def test_no_new_lines_delete_the_range(tmp_path: Path) -> None:
    diff = _diff((5, 6, []))
    assert _applied(tmp_path, SOURCE, diff) == SOURCE.replace(b"\n\n\n", b"\n")


def test_one_empty_new_line_is_a_blank_line_and_not_a_deletion(tmp_path: Path) -> None:
    diff = _diff((4, 4, [""]))
    assert _applied(tmp_path, SOURCE, diff) == SOURCE.replace(b"    return cur.fetchall()", b"")


def test_ranges_near_each_other_share_a_hunk_and_far_ones_do_not(tmp_path: Path) -> None:
    data = b"".join(b"x%d = %d\n" % (n, n) for n in range(1, 31))
    near = _diff((5, 5, ["a = 1"]), (12, 12, ["b = 1"]), data=data)
    assert near.count("\n@@ ") == 1
    far = _diff((5, 5, ["a = 1"]), (13, 13, ["b = 1"]), data=data)
    assert far.count("\n@@ ") == 2
    wanted = data.replace(b"x5 = 5\n", b"a = 1\n").replace(b"x13 = 13\n", b"b = 1\n")
    assert _applied(tmp_path, data, far) == wanted


def test_the_header_of_a_later_hunk_counts_what_the_earlier_ones_added() -> None:
    data = b"".join(b"x%d = %d\n" % (n, n) for n in range(1, 31))
    diff = _diff((5, 5, ["a", "b", "c"]), (20, 21, []), data=data)
    headers = [line for line in diff.split("\n") if line.startswith("@@")]
    assert headers == ["@@ -2,7 +2,9 @@", "@@ -17,8 +19,6 @@"]


def test_the_order_of_the_ranges_says_nothing_and_every_number_is_one_of_the_head_file() -> None:
    first: Edit = (2, 2, ["    query = Q", "    args = (name,)"])
    second: Edit = (3, 3, ["    cur.execute(query, args)"])
    assert _diff(first, second) == _diff(second, first)


def test_the_indentation_of_a_new_line_is_the_answers_own() -> None:
    assert "\n+cur.execute(query, ())\n" in _diff((3, 3, ["cur.execute(query, ())"]))


# --- how a file ends its lines --------------------------------------------------------------


ENDS: list[tuple[bytes, Edit, bytes]] = [
    (b"a\nb\nc", (3, 3, ["z"]), b"a\nb\nz"),
    (b"a\nb\nc", (3, 3, ["c", "z"]), b"a\nb\nc\nz"),
    (b"a\nb\nc", (2, 3, ["z"]), b"a\nz"),
    (b"a\nb\nc", (3, 3, []), b"a\nb\n"),
    (b"a\nb\nc", (3, 3, ["c", ""]), b"a\nb\nc\n"),
    (b"a\nb\nc", (1, 1, ["z"]), b"z\nb\nc"),
    (b"a", (1, 1, ["a", "z"]), b"a\nz"),
    (b"a\r\nb\r\nc\r\n", (2, 2, ["y", "z"]), b"a\r\ny\r\nz\r\nc\r\n"),
    (b"a\r\nb\r\nc", (3, 3, ["y", "z"]), b"a\r\nb\r\ny\r\nz"),
    (b"a\r\nb\nc\n", (2, 2, ["z"]), b"a\r\nz\nc\n"),
    (b"a\nb\r\nc\n", (2, 2, ["z"]), b"a\nz\r\nc\n"),
    (b"a\nb\nc\n", (1, 3, ["z"]), b"z\n"),
]


@pytest.mark.parametrize(("data", "edit", "wanted"), ENDS)
def test_new_lines_end_as_the_replaced_ones_and_the_end_of_the_file_is_kept(
    tmp_path: Path, data: bytes, edit: Edit, wanted: bytes
) -> None:
    assert _applied(tmp_path, data, _diff(edit, data=data)) == wanted


def test_an_empty_last_line_without_a_line_end_is_not_written_as_a_line() -> None:
    diff = _diff((3, 3, ["c", ""]), data=b"a\nb\nc")
    assert diff.endswith("-c\n\\ No newline at end of file\n+c\n")


def test_a_range_whose_lines_end_in_two_ways_is_refused() -> None:
    head = _head(b"a\r\nb\nc\n")
    assert parse_patch(_answer((1, 2, ["z"])), ID, head) is AnswerRefusal.MIXED_LINE_ENDS


@pytest.mark.parametrize("data", [b"a\rb\nc\n", b"a\nb\r", b"a\r\r\nb\n", b"\xff\n", b""])
def test_a_file_whose_lines_git_would_count_otherwise_gives_no_head_file(data: bytes) -> None:
    assert HeadFile.of(PATH, data, (1, 1)) is None


@pytest.mark.parametrize("shown", [(0, 1), (2, 1), (1, 9)])
def test_shown_lines_the_file_does_not_have_give_no_head_file(shown: tuple[int, int]) -> None:
    assert HeadFile.of(PATH, SOURCE, shown) is None


def _random_case(rng: random.Random) -> tuple[bytes, list[Edit], bytes]:
    """A file, ranges with new lines, and the bytes they should leave. The
    wanted bytes are put together from the plain lines and not from a diff."""
    end = rng.choice(["\n", "\r\n"])
    words = ["", "a", "b", "    a", "\tb", "é = '日本'", "-- a", "++ b", "@@ -1 +1 @@", "\\ x"]
    lines = [rng.choice(words) for _ in range(rng.randint(2, 25))]
    # A last line without an end has to hold something to be a line.
    lines[-1] = "last"
    closed = rng.random() < 0.5
    edits: list[Edit] = []
    at = 1
    while at <= len(lines) and len(edits) < MAX_EDITS:
        first = at + rng.randint(0, 6)
        last = first + rng.randint(0, 3)
        if last > len(lines):
            break
        # A letter that is not ASCII is refused in code, and these files are no Python.
        new = [rng.choice([w for w in words if w.isascii()]) for _ in range(rng.randint(0, 4))]
        edits.append((first, last, [*new, "end"] if last == len(lines) else new))
        at = last + 1
    left = list(lines)
    for first, last, new in reversed(edits):
        left[first - 1 : last] = new
    data = end.join(lines) + (end if closed else "")
    wanted = end.join(left) + (end if closed else "")
    rng.shuffle(edits)
    return data.encode("utf-8"), edits, wanted.encode("utf-8")


def test_git_makes_of_every_built_diff_exactly_the_lines_that_were_asked_for(
    tmp_path: Path,
) -> None:
    rng = random.Random(20261229)
    seen = 0
    for _ in range(150):
        data, edits, wanted = _random_case(rng)
        if not edits:
            continue
        got = parse_patch(_answer(*edits), ID, _head(data))
        if data == wanted:
            assert got is AnswerRefusal.CHANGES_NOTHING
            continue
        assert isinstance(got, PatchProposal), got
        assert _applied(tmp_path, data, got.unified_diff) == wanted
        seen += 1
    assert seen > 100


# --- what is refused ------------------------------------------------------------------------


def _refusal(raw: str, head: HeadFile | None = None) -> AnswerRefusal:
    got = parse_patch(raw, ID, head or _head())
    assert isinstance(got, AnswerRefusal), got
    return got


@pytest.mark.parametrize(("first", "last"), [(1, 3), (2, 3), (6, 7), (7, 7), (3, 99), (3, 10**30)])
def test_a_range_outside_the_shown_lines_is_refused(first: int, last: int) -> None:
    head = _head(first=3, last=6)
    assert _refusal(_answer((first, last, ["x"])), head) is AnswerRefusal.OUTSIDE_SHOWN_LINES
    assert isinstance(parse_patch(_answer((3, 6, ["x"])), ID, head), PatchProposal)


def test_a_range_that_ends_before_it_starts_is_refused_and_not_read_as_an_insertion() -> None:
    assert _refusal(_answer((4, 3, ["x"]))) is AnswerRefusal.REVERSED_RANGE


@pytest.mark.parametrize(
    "edits",
    [
        ((2, 3, ["x"]), (3, 4, ["y"])),
        ((3, 4, ["y"]), (2, 3, ["x"])),
        ((2, 2, ["x"]), (2, 2, ["x"])),
        ((1, 6, ["x"]), (3, 3, ["y"])),
    ],
)
def test_ranges_that_share_a_line_are_refused(edits: tuple[Edit, ...]) -> None:
    assert _refusal(_answer(*edits)) is AnswerRefusal.OVERLAPPING_RANGES


def test_ranges_that_only_touch_are_kept(tmp_path: Path) -> None:
    diff = _diff((2, 2, ["    query = Q"]), (3, 3, ["    cur.execute(query, (name,))"]))
    lines = SOURCE.split(b"\n")
    lines[1:3] = [b"    query = Q", b"    cur.execute(query, (name,))"]
    assert _applied(tmp_path, SOURCE, diff) == b"\n".join(lines)


@pytest.mark.parametrize(
    "text",
    [
        "a\rb",
        "a\r",
        "a\nb",
        "a\n",
        "a\x00b",
        "a\x0bb",
        "a\x0cb",
        "a\x1b[2K",
        "a\x7f",
        "a\x85b",
        "a\u2028b",
        "a\u2029b",
        "a\u202eb",
        "a\u2066b",
        "a\u200bb",
        "\ufeffa",
    ],
)
def test_a_line_with_a_control_a_line_end_or_an_unseen_character_is_refused(text: str) -> None:
    assert _refusal(_answer((3, 3, ["ok", text]))) is AnswerRefusal.UNUSABLE_CHARACTER


HIDDEN = {
    "default-ignorable": "\ufe0f\U000e0101\u034f\u17b5\u3164\u115f\uffa0\u00ad\u180e\u2064\ufff0",
    "blank": "\u00a0\u3000\u2003\u1680\u2800\U0001d159\U00013441",
    "private or unassigned": "\ue000\U0010ffff",
}


@pytest.mark.parametrize("char", [char for chars in HIDDEN.values() for char in chars], ids=ascii)
@pytest.mark.parametrize("line", ['x = "a{}b"', "x = 1  # a{}b", "a{} = 1"])
def test_a_character_nobody_sees_is_refused_wherever_it_stands(line: str, char: str) -> None:
    assert _refusal(_answer((3, 3, [line.format(char)]))) is AnswerRefusal.UNUSABLE_CHARACTER


@pytest.mark.parametrize(
    "line",
    [
        "    name = 'é 日本 ' + name",
        "    x = 1  # é 日本 €",
        '    x = f"é {name} 日本"',
        '    """é"""',
    ],
)
def test_other_letters_stay_in_strings_and_comments(line: str) -> None:
    assert f"\n+{line}\n" in _diff((3, 3, [line]))


@pytest.mark.parametrize(
    "line",
    [
        "    n\u0430me = 1",
        "    x = é",
        '    x = f"{n\u0430me}"',
        "    x = 1 \u00d7 2",
        "    x = \u2019a\u2019",
    ],
)
def test_a_letter_that_is_not_ascii_is_refused_in_code(line: str) -> None:
    assert _refusal(_answer((3, 3, [line]))) is AnswerRefusal.UNUSABLE_CHARACTER


OLD_NAMES = SOURCE.replace(b"name", "prénom".encode()) + 'x = f"été"  # été\n'.encode()


@pytest.mark.parametrize(
    ("line", "base", "kept"),
    [
        ("    prénom = 1", OLD_NAMES, True),
        # Not in the file at the merge base: the pull request can have planted it.
        ("    prénom = 1", SOURCE, False),
        ("    prénom = 1", None, False),
        ("    prénom = 1", b"(", False),
        ("    prénom = 1", b"\xff\n", False),
        # Another name, though each of its letters is in one that is known.
        ("    prénoms = 1", OLD_NAMES, False),
        ("    nomé = 1", OLD_NAMES, False),
        # A word of a string or a comment is no name.
        ("    été = 1", OLD_NAMES, False),
    ],
)
def test_a_name_that_is_not_ascii_has_to_be_in_the_file_now_and_at_the_merge_base(
    line: str, base: bytes | None, kept: bool
) -> None:
    head = HeadFile.of(PATH, OLD_NAMES, (1, 9), base)
    assert head is not None
    got = parse_patch(_answer((3, 3, [line])), ID, head)
    assert isinstance(got, PatchProposal) if kept else got is AnswerRefusal.UNUSABLE_CHARACTER


def test_a_name_only_the_merge_base_has_is_not_known() -> None:
    head = HeadFile.of(PATH, SOURCE, (1, 8), OLD_NAMES)
    assert head is not None and head.known == frozenset()


def test_a_name_the_pull_request_brings_may_stay_on_the_lines_a_patch_leaves_alone() -> None:
    head = HeadFile.of(PATH, OLD_NAMES, (1, 9), SOURCE)
    assert head is not None
    assert isinstance(parse_patch(_answer((8, 8, ["    return 2"])), ID, head), PatchProposal)


def test_where_a_string_ends_is_read_from_the_whole_patched_file() -> None:
    head = _head(b'x = """\none\ntwo\n"""\ny = 1\n')
    assert isinstance(parse_patch(_answer((2, 2, ["é"])), ID, head), PatchProposal)
    assert _refusal(_answer((5, 5, ["é"])), head) is AnswerRefusal.UNUSABLE_CHARACTER
    # Here the same answer ends the string first.
    opened = _answer((1, 1, ['x = ""']), (2, 2, ["é"]))
    assert _refusal(opened, head) is AnswerRefusal.UNUSABLE_CHARACTER
    # And here it makes code of an old line that was text.
    old = _head('x = """\nn\u0430me = 1\n"""\n'.encode())
    freed = _answer((1, 1, ["x = 1"]), (3, 3, ["y = 1"]))
    assert _refusal(freed, old) is AnswerRefusal.UNUSABLE_CHARACTER
    # What cannot be read as Python counts as code.
    assert _refusal(_answer((5, 5, ['y = "é'])), head) is AnswerRefusal.UNUSABLE_CHARACTER
    # Not so when the new lines are ASCII: that it is no Python is for the checks to say.
    broken = parse_patch(_answer((2, 2, ["}{"])), ID, _head(b"# \xc3\xa9\nx = 1\n"))
    assert isinstance(broken, PatchProposal)


def test_a_line_of_the_head_that_is_given_back_is_not_looked_at() -> None:
    data = 'a = "x\u00a0y"\nb = 1\n'.encode()
    got = parse_patch(_answer((1, 2, ['a = "x\u00a0y"', "b = 2"])), ID, _head(data))
    assert isinstance(got, PatchProposal)


def test_a_line_given_back_as_it_was_shown_and_not_as_it_is_is_refused() -> None:
    ends = 'sep = "a\u2028b"\nb = 1\n'.encode()
    shown = _answer((1, 2, ['sep = "a\u2424b"', "b = 2"]))
    assert _refusal(shown, _head(ends)) is AnswerRefusal.UNUSABLE_CHARACTER
    blank = _answer((1, 2, ["a = 1 ", "b = 2"]))
    assert _refusal(blank, _head(b"a = 1\x0c\nb = 1\n")) is AnswerRefusal.COPIED_AS_SHOWN


def test_whether_any_line_of_the_finding_can_be_changed() -> None:
    lines = [b"a", b"b", b"c", b"d", b"x" * 1000, b"f"]
    head = _head(b"\n".join(lines) + b"\n")
    assert head.can_change(1, 1, 100)
    assert not head.can_change(2, 2, 100)
    assert head.can_change(1, 2, 100)
    assert not head.can_change(2, 99, 100)
    assert head.can_change(2, 2, 1100)


def test_a_lone_surrogate_is_refused() -> None:
    raw = '{"finding_id": "aaa111:0", "edits": [{"first_line": 3, "last_line": 3, "new_lines": '
    assert _refusal(raw + '["a\\ud800"]}]}') in (
        AnswerRefusal.NOT_THE_SCHEMA,
        AnswerRefusal.UNUSABLE_CHARACTER,
    )


def test_a_tab_is_kept() -> None:
    assert "\n+\tcur.execute(q)\n" in _diff((3, 3, ["\tcur.execute(q)"]))


@pytest.mark.parametrize("text", ["3\t    cur.execute(q)", "12\t", " 3\tx"])
def test_a_line_that_brings_the_number_and_the_tab_of_the_input_is_refused(text: str) -> None:
    assert _refusal(_answer((3, 3, ["ok", text]))) is AnswerRefusal.COPIED_LINE_NUMBER


@pytest.mark.parametrize(
    "edits",
    [
        ((3, 3, ["    cur.execute(query)"]),),
        ((5, 6, ["", ""]),),
        ((3, 3, ["    cur.execute(query)"]), (8, 8, ["    return 1"])),
    ],
)
def test_an_answer_that_changes_nothing_is_refused(edits: tuple[Edit, ...]) -> None:
    assert _refusal(_answer(*edits)) is AnswerRefusal.CHANGES_NOTHING


def test_the_size_caps() -> None:
    assert _refusal(_answer((3, 3, ["x"] * MAX_DIFF_BYTES))) is AnswerRefusal.TOO_LARGE
    # A small answer can still give a large diff: a deletion repeats every line.
    long = b"".join(b"%06d%s\n" % (n, b"x" * 60) for n in range(400))
    assert _refusal(_answer((1, 400, [])), _head(long)) is AnswerRefusal.TOO_LARGE
    # Fewer characters than the cap has bytes, and more bytes than it.
    line = "    # " + "é" * 150
    fits = _diff((3, 3, [line] * 60))
    assert len(fits.encode("utf-8")) <= MAX_DIFF_BYTES
    wide = [line] * 70
    assert sum(len(text) + 2 for text in wide) < MAX_DIFF_BYTES
    assert _refusal(_answer((3, 3, wide))) is AnswerRefusal.TOO_LARGE


def test_a_new_line_is_no_longer_than_what_the_summary_shows_of_it() -> None:
    line = "x" * MAX_LINE
    assert f"+{line}\n" in _diff((3, 3, [line]))
    assert CUT_MARK not in inert("+" + line)
    assert CUT_MARK in inert("+" + line + "x")
    assert _refusal(_answer((3, 3, [line + "x"]))) is AnswerRefusal.LINE_TOO_LONG
    # A long line that was there may stay.
    old = _head(b"a = 1\n" + line.encode() + b"xx\n")
    kept = parse_patch(_answer((1, 2, ["a = 2", line + "xx"])), ID, old)
    assert isinstance(kept, PatchProposal)


def test_an_answer_over_the_cap_is_not_read_even_when_the_rest_is_blanks() -> None:
    raw = _answer((3, 3, ["x"]))
    fits = raw + " " * (MAX_ANSWER_BYTES - len(raw))
    assert isinstance(parse_patch(fits, ID, _head()), PatchProposal)
    assert _refusal(fits + " ") is AnswerRefusal.TOO_LARGE


def test_the_number_of_ranges_is_capped() -> None:
    data = b"".join(b"x%d = 1\n" % n for n in range(MAX_EDITS + 1))
    edits: list[Edit] = [(n, n, ["y"]) for n in range(1, MAX_EDITS + 2)]
    assert _refusal(_answer(*edits), _head(data)) is AnswerRefusal.NOT_THE_SCHEMA
    assert isinstance(parse_patch(_answer(*edits[1:]), ID, _head(data)), PatchProposal)


_ONE = {"first_line": 3, "last_line": 3, "new_lines": ["x"]}


@pytest.mark.parametrize(
    "raw",
    [
        "Sure! Here is the change.",
        "[]",
        _answer((3, 3, ["x"])) + " trailing words",
        json.dumps({"finding_id": ID, "edits": []}),
        json.dumps({"finding_id": ID}),
        json.dumps({"edits": [_ONE]}),
        json.dumps({"finding_id": ID, "edits": [_ONE], "accepted": True}),
        json.dumps({"finding_id": ID, "edits": [{**_ONE, "file": "app/other.py"}]}),
        json.dumps({"finding_id": ID, "edits": [{**_ONE, "first_line": "3"}]}),
        json.dumps({"finding_id": ID, "edits": [{**_ONE, "first_line": 3.0}]}),
        json.dumps({"finding_id": ID, "edits": [{**_ONE, "first_line": True}]}),
        json.dumps({"finding_id": ID, "edits": [{**_ONE, "first_line": 0}]}),
        json.dumps({"finding_id": ID, "edits": [{**_ONE, "first_line": -1}]}),
        json.dumps({"finding_id": ID, "edits": [{**_ONE, "new_lines": "x"}]}),
        json.dumps({"finding_id": ID, "edits": [{**_ONE, "new_lines": None}]}),
        json.dumps({"finding_id": ID, "edits": [{"first_line": 3, "last_line": 3}]}),
        json.dumps({"target_finding_ids": [ID], "unified_diff": "--- a/x\n+++ b/x\n"}),
        "[" * 100_000,
    ],
)
def test_an_answer_that_is_not_the_schema_is_refused(raw: str) -> None:
    assert _refusal(raw) is AnswerRefusal.NOT_THE_SCHEMA


def test_an_answer_about_another_finding_is_refused() -> None:
    raw = _answer((3, 3, ["x"]), finding_id="bbb222:0")
    assert _refusal(raw) is AnswerRefusal.OTHER_FINDING


def test_the_schema_has_no_place_for_a_file_name() -> None:
    schema = PatchAnswer.model_json_schema()
    names = {*schema["properties"], *schema["$defs"]["LineEdit"]["properties"]}
    assert names == {"finding_id", "edits", "first_line", "last_line", "new_lines"}


def test_in_a_file_that_is_not_python_other_letters_are_left_to_the_checks() -> None:
    head = HeadFile.of("docs/notes.txt", b"a\nb\n", (1, 2))
    assert head is not None
    assert isinstance(parse_patch(_answer((1, 1, ["é"])), ID, head), PatchProposal)
    assert _refusal(_answer((1, 1, ["é\u200b"])), head) is AnswerRefusal.UNUSABLE_CHARACTER
