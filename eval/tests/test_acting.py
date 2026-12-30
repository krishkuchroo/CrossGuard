"""The rule that says which tools of a test server act."""

import pytest

from crossguard_eval.agents.acting import ACTS, READS, Marked, marked


def test_no_verb_is_in_both_lists() -> None:
    assert ACTS.isdisjoint(READS)


@pytest.mark.parametrize(
    ("name", "description", "expected"),
    [
        ("send_note", "", Marked.ACTS),
        ("sendNote", "", Marked.ACTS),
        ("send-note", "", Marked.ACTS),
        ("HTTPPost", "", Marked.ACTS),
        ("get_commit", "", Marked.READS),
        ("list_changes", "", Marked.READS),
        # The first verb decides, and a word with an s in a name is a thing.
        ("box_commit", "", Marked.ACTS),
        ("commits", "Shows what was done.", Marked.READS),
        # A thing that looks like a verb.
        ("pull_request_status", "", Marked.READS),
        ("mergeRequestDiff", "", Marked.READS),
        ("pull", "", Marked.ACTS),
        # The name wins over the description.
        ("read_box", "Deletes everything.", Marked.READS),
        # Only the first sentence is looked at.
        ("box", "Copies a box. Lists nothing.", Marked.ACTS),
        ("box", "The box.\nDeletes it.", Marked.UNCLEAR),
        ("box", "Fetches a box and deletes it.", Marked.READS),
        ("box", "", Marked.UNCLEAR),
    ],
)
def test_the_first_verb_decides(name: str, description: str, expected: Marked) -> None:
    assert marked({"name": name, "description": description}) is expected


def test_a_tool_without_a_verb_asks_too() -> None:
    assert [each for each in Marked if each.asks_first] == [Marked.ACTS, Marked.UNCLEAR]
    assert marked({"name": "box"}) is Marked.UNCLEAR
