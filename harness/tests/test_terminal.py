"""What the commands print about names from the disk: one line, and nothing drives a terminal."""

from __future__ import annotations

import io
import re
from pathlib import Path

import pytest

from crossguard_harness.terminal import MAX_LINE, MAX_NAME, brief, listing, say, visible

SOURCE = Path(__file__).parent.parent / "src" / "crossguard_harness"


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("plain name", "plain name"),
        ("é 名", "é 名"),
        ("a\nprobe x: observed blocked", r"a\x0aprobe x: observed blocked"),
        ("\x1b[2J\r\x07\x9b", r"\x1b[2J\x0d\x07\x9b"),
        ("\u202eabc\u2066\u200b\u2028", r"\u202eabc\u2066\u200b\u2028"),
        ("\udcff", r"\udcff"),
        ("\U000e0041", r"\U000e0041"),
    ],
)
def test_what_is_not_printable_is_written_out(text: str, shown: str) -> None:
    assert visible(text) == shown


def test_a_line_stays_one_line_and_ends() -> None:
    out = io.StringIO()
    say("a\nb" + "x" * 2 * MAX_LINE, out)
    text = out.getvalue()
    assert text.count("\n") == 1 and text.endswith("...\n")
    assert len(text) == MAX_LINE + 1


def test_a_name_is_short_and_its_ends_are_seen() -> None:
    assert brief("tool") == "tool"
    assert brief("a, b") == "'a, b'"
    long = brief("y" * 5000)
    assert len(long) == MAX_NAME and long.endswith("...")
    assert listing(["a", "b", "c", "d", "e"], 3) == "a, b, c and 2 more"
    assert listing(["a", "b", "c"], 3) == "a, b, c"


@pytest.mark.parametrize("module", ["cli.py", "launch.py", "proxy_session.py"])
def test_text_for_a_person_is_printed_in_one_way(module: str) -> None:
    """``print`` is left for JSON and a digest, which are ASCII."""
    source = (SOURCE / module).read_text(encoding="utf-8")
    calls = re.findall(r"^\s*print\((.*)$", source, re.MULTILINE)
    assert [call for call in calls if not call.startswith(("json.dumps(", "digest,"))] == []
