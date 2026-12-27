"""Changed head lines from two file versions."""

from __future__ import annotations

from crossguard_pipeline.analysis import line_changes
from crossguard_pipeline.analysis.linediff import RemovedRun

BASE = b"import os\n\ndef f(x):\n    return x\n\ny = 1\nz = 2\n"
HEAD = b"import os\n\ndef f(x):\n    return x * 2\n\ny = 1\nz = 2\n\nnew = 2\n"


def test_replaced_and_appended_lines() -> None:
    changes = line_changes(BASE, HEAD, python=True)
    assert not changes.whole_file
    assert changes.changed == frozenset({4, 8, 9})
    assert changes.deletions == frozenset({4})
    assert changes.touches_line(4)
    assert not changes.touches_line(6)
    assert changes.touches_range(3, 5)
    assert not changes.touches_range(5, 7)
    assert changes.touches_any(lambda n: n > 8)
    assert not changes.touches_any(lambda n: n < 4)


def test_pure_deletion_records_the_head_line_at_the_gap() -> None:
    base = b"a\nb\nc\nd\n"
    head = b"a\nd\n"
    changes = line_changes(base, head, python=False)
    assert changes.changed == frozenset()
    assert changes.deletions == frozenset({2})
    assert changes.touches_range(2, 2)


def test_deletion_at_the_end_points_at_the_last_line() -> None:
    changes = line_changes(b"a\nb\nc\n", b"a\n", python=False)
    assert changes.deletions == frozenset({1})
    emptied = line_changes(b"a\n", b"", python=False)
    assert emptied.deletions == frozenset({1})


def test_identical_files_change_nothing() -> None:
    changes = line_changes(BASE, BASE, python=True)
    assert changes.changed == frozenset()
    assert changes.deletions == frozenset()
    assert not changes.touches_any(lambda n: True)


def test_added_file_is_changed_throughout() -> None:
    changes = line_changes(None, HEAD, python=True)
    assert changes.whole_file
    assert changes.touches_line(1_000_000)
    assert changes.touches_range(7, 7)
    assert changes.touches_any(lambda n: False)


def test_line_guard_treats_a_long_side_as_changed_throughout() -> None:
    long = b"x = 1\n" * 20_001
    assert line_changes(long, b"x = 1\n", python=True).whole_file
    assert line_changes(b"x = 1\n", long, python=True).whole_file
    at_limit = b"x = 1\n" * 20_000
    assert not line_changes(at_limit, at_limit, python=True).whole_file


def test_repeated_lines_are_not_junked() -> None:
    base = b"".join(b"pass\n" for _ in range(300)) + b"end\n"
    head = b"".join(b"pass\n" for _ in range(300)) + b"pass\nend\n"
    changes = line_changes(base, head, python=True)
    assert len(changes.changed) == 1
    assert changes.deletions == frozenset()


def test_pair_guard_stops_a_quadratic_diff() -> None:
    same = b"pass\n" * 10_000
    changes = line_changes(same + b"a\n", b"b\n" + same, python=True)
    assert changes.whole_file


def test_common_prefix_and_suffix_are_cut_before_the_diff() -> None:
    same = b"pass\n" * 5_000
    changes = line_changes(same + b"a\n" + same, same + b"b\n" + same, python=True)
    assert not changes.whole_file
    assert changes.changed == frozenset({5_001})
    assert changes.deletions == frozenset({5_001})


def test_each_removed_run_names_its_base_lines_and_where_it_stood() -> None:
    base = b"a\nb\nc\nd\ne\nf\n"
    changes = line_changes(base, b"a\nc\nD\nD2\nf\n", python=False)
    assert changes.removed == (RemovedRun(2, 2, 2), RemovedRun(4, 5, 3))
    tail = line_changes(b"a\nb\nc\n", b"a\n", python=False)
    assert tail.removed == (RemovedRun(2, 3, 2),), "one past the last line of the head"
    assert line_changes(b"a\n", b"a\nb\n", python=False).removed == ()
    assert line_changes(None, b"a\n", python=False).removed == ()


def test_two_versions_over_a_guard_still_say_which_lines_are_gone() -> None:
    base, head = b"a\nb\nc\na\n", b"c\na\n"
    changes = line_changes(base, head, python=False, max_lines=3)
    assert changes.whole_file
    assert changes.removed == (RemovedRun(2, 2, 0), RemovedRun(4, 4, 0))
    many = line_changes(b"x\na\nb\na\ny\n", b"z\na\na\nw\n", python=False, max_pairs=0)
    assert many.whole_file
    assert many.removed == (RemovedRun(1, 1, 0), RemovedRun(3, 3, 0), RemovedRun(5, 5, 0))
    assert line_changes(None, head, python=False).removed == ()
