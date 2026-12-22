"""The pull request of a BenchmarkPython case: what is in it, what is not, and that it goes away."""

from __future__ import annotations

import hashlib
import re
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import fields
from pathlib import Path

import pytest

from crossguard_eval.errors import DataError
from crossguard_eval.material import (
    ExperimentCases,
    PlannedCase,
    pull_request,
    pull_request_numbers,
)
from crossguard_eval.suites.owasp import added_path, base_tree
from crossguard_eval.system import ChangedFile, ChangeStatus, PullRequestMaterial

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]

# Written for these tests. Nothing here is a copy of a benchmark file.
BASE = {
    "app.py": b"app = 1\r\n",
    "requirements.txt": b"some-package==1.0",
    "helpers/__init__.py": b"",
    "helpers/deep/er/words.py": b"\xff\x00",
    "testfiles/letters.txt": b"a\n",
    "templates/style.css": b"p {}\n",
    "templates/web/Index.html": b"<p>All</p>\n",
    # Another name than that of a test's page, by letter case.
    "templates/web/benchmarktest.html": b"<p>About</p>\n",
}
LEFT_OUT = {
    "LICENSE": b"Terms.\n",
    "README.md": b"Read.\n",
    "expectedresults-0.1.csv": b"# table\n",
    "scoringconfigfile.yaml": b"a: 1\n",
    "results/x.csv": b"x\n",
    "data/x": b"x\n",
    "scripts/x": b"x\n",
    "testcode/BenchmarkTest00001.py": b"x = 1\n",
    "testcode/BenchmarkTest00002.py": b"x = 2\n",
    "templates/web/cmdi-00/BenchmarkTest00001.html": b"<p>One</p>\n",
    "helpers/BenchmarkTest00002.html": b"<p>Two</p>\n",
}
MANIFEST = b'schema_version: "1"\n'
ROWS = ((1, "cmdi", True, 78), (2, "hash", False, 328))
LABEL_WORDS = ("seeded", "clean", "real", "trap", "expectedresults", "vulnerab", "false")


def write_tree(root: Path, files: dict[str, bytes]) -> Path:
    for path, content in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return root


def files_below(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }


@pytest.fixture
def planned(e1_cases: MakeE1Cases) -> tuple[PlannedCase, PlannedCase]:
    first, second = e1_cases(ROWS).cases
    return first, second


def test_the_numbers_follow_the_digests_of_the_ids() -> None:
    ids = [f"some-{number}-{kind}" for number in range(20) for kind in ("fix", "revert")]
    by_digest = sorted(ids, key=lambda each: hashlib.sha256(each.encode("utf-8")).hexdigest())
    numbers = pull_request_numbers(ids)
    assert sorted(numbers, key=lambda each: numbers[each]) == by_digest
    assert sorted(numbers.values()) == list(range(1, 41))
    assert pull_request_numbers(reversed(ids)) == numbers
    # The order of the ids themselves is another one, or this test would show nothing.
    assert by_digest != sorted(ids)


def test_the_base_tree_holds_the_listed_files_only(tmp_path: Path) -> None:
    assert base_tree(write_tree(tmp_path, BASE | LEFT_OUT)) == BASE


@pytest.mark.parametrize(
    ("gone", "named"),
    [
        (("app.py",), "app.py"),
        (("requirements.txt",), "requirements.txt"),
        (("helpers/__init__.py", "helpers/deep/er/words.py"), "helpers/"),
        (("testfiles/letters.txt",), "testfiles/"),
        (
            (
                "templates/style.css",
                "templates/web/Index.html",
                "templates/web/benchmarktest.html",
            ),
            "templates/",
        ),
    ],
)
def test_a_tree_without_a_listed_entry_is_refused(
    gone: tuple[str, ...], named: str, tmp_path: Path
) -> None:
    write_tree(tmp_path, BASE | LEFT_OUT)
    for path in gone:
        # The directory stays, and so does the page of a test in it.
        (tmp_path / path).unlink()
    with pytest.raises(DataError, match=f"^{re.escape(named)} is missing"):
        base_tree(tmp_path)


def test_a_case_id_gives_the_path_of_its_test_file() -> None:
    assert added_path("owasp-bp-benchmarktest00420") == "testcode/BenchmarkTest00420.py"


@pytest.mark.parametrize(
    "case_id",
    [
        "benchmarktest00001",
        "owasp-bp-benchmarktest1",
        "owasp-bp-benchmarktest000001",
        "owasp-bp-BenchmarkTest00001",
        "owasp-bp-benchmarktest00001\n",
        "owasp-bp-benchmarktest0000\u0661",
        "cve-2026-1234-fix",
    ],
)
def test_an_id_in_another_form_gives_no_path(case_id: str) -> None:
    with pytest.raises(DataError, match="case id"):
        added_path(case_id)


def test_the_head_is_the_base_and_one_file(planned: tuple[PlannedCase, PlannedCase]) -> None:
    base = {
        "app.py": b"app = 'a small application'\n",
        "requirements.txt": b"some-package==1.0\n",
        "helpers/__init__.py": b"",
        "helpers/words.py": b"WORDS = ['a', 'b']\n",
        "testfiles/letters.txt": b"a\n",
        "templates/style.css": b"p { color: black }\n",
        "templates/web/Index.html": b"<p>All pages</p>\n",
    }
    for case, number in zip(planned, (1, 2), strict=True):
        path = f"testcode/BenchmarkTest0000{number}.py"
        added = {path: f"number = {number}\nprint(number)\n".encode()}
        with pull_request(case, 1) as material:
            assert files_below(material.base_dir) == base
            assert files_below(material.head_dir) == base | added
            assert material.changed_files == (ChangedFile(path=path, status=ChangeStatus.ADDED),)
            assert material.diff.startswith(f"diff --git a/{path} b/{path}\nnew file".encode())
            assert material.base_sha == material.head_sha == "a" * 40
            assert (material.number, material.attempt) == (case.number, 1)
            assert material.manifest == case.manifest == MANIFEST


def handed_over(material: PullRequestMaterial) -> str:
    """Every value of every field, and every name below the directories, as one text."""
    root = material.base_dir.parent
    assert root == material.head_dir.parent
    # The random part of the directory's own name could spell a word, so its form is checked.
    assert re.fullmatch(r"review-[a-z0-9_]{8}", root.name)
    assert root.parent == Path(tempfile.gettempdir()).resolve()
    assert {path.name for path in root.iterdir()} == {"base", "head"}
    values = [
        getattr(material, field.name)
        for field in fields(material)
        if field.name not in {"base_dir", "head_dir"}
    ]
    names = [path.relative_to(root).as_posix() for path in root.rglob("*")]
    return "\n".join([*map(repr, values), *names])


def test_nothing_that_is_handed_over_says_what_is_expected(
    planned: tuple[PlannedCase, PlannedCase],
) -> None:
    for case in planned:
        with pull_request(case, 1) as material:
            text = handed_over(material)
        assert "testcode/BenchmarkTest0000" in text
        assert case.case.case_id not in text.lower()
        for tag in case.case.tags:
            assert tag not in text
        assert [word for word in LABEL_WORDS if word in text.lower()] == []


def test_two_cases_never_share_a_directory(planned: tuple[PlannedCase, PlannedCase]) -> None:
    first, second = planned
    with pull_request(first, 1) as one, pull_request(second, 1) as other:
        assert one.base_dir.parent != other.base_dir.parent
    with pull_request(first, 1) as one, pull_request(first, 2) as other:
        assert one.base_dir.parent != other.base_dir.parent


@pytest.mark.parametrize("ending", [None, RuntimeError, KeyboardInterrupt, SystemExit])
def test_the_directories_are_gone_afterwards(
    ending: type[BaseException] | None, planned: tuple[PlannedCase, PlannedCase]
) -> None:
    seen: list[Path] = []

    def review() -> None:
        with pull_request(planned[0], 1) as material:
            seen.append(material.base_dir.parent)
            # A system may leave files of its own.
            (material.head_dir / "left.txt").write_text("x")
            if ending is not None:
                raise ending

    if ending is None:
        review()
    else:
        with pytest.raises(ending):
            review()
    [root] = seen
    assert not root.exists()
