"""The pull requests of the CVE set: whole projects before and after a change, without network."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from dataclasses import fields, replace
from pathlib import Path
from typing import Any

import pytest

from crossguard_eval.cve.changes import FileChange
from crossguard_eval.cve.lock import CveEntry, load_lock
from crossguard_eval.cve.material import changed_files
from crossguard_eval.errors import CacheError, DataError
from crossguard_eval.experiments import load_experiment
from crossguard_eval.export import FILE_MODES
from crossguard_eval.fetching import EvalContext
from crossguard_eval.git import BareRepository, ChangedPath, GitClient
from crossguard_eval.material import pull_request
from crossguard_eval.system import ChangedFile, ChangeStatus

type StoreChangesOnly = Callable[[EvalContext], None]

ADDED, MODIFIED, REMOVED = ChangeStatus

# The files of each commit of ``e2_context``, written out here and not read with the exporter. The
# link and the submodule of the first project are left out.
UNCHANGED = {
    "README.md": b"A small project.\n",
    "bin/start.sh": b"#!/bin/sh\n",
    "data/letters.bin": b"\x00\xff\r\n",
}
FLASK = [
    {**UNCHANGED, "src/b.py": b"one\ntwo\nthree\nfour\nfive\n", "src/c.py": b"old\n"},
    {**UNCHANGED, "src/b.py": b"one\nTWO\nthree\nfour\nfive\n", "src/c.py": b"old\n"},
    {**UNCHANGED, "src/a.py": b"new\n", "src/b.py": b"one\nTWO\nthree\nFOUR\nfive\n"},
]
DJANGO = [
    {"LICENSE": b"Terms.\n", "views.py": b"a\nb\nc\n", "helper.py": b"help\n"},
    {"LICENSE": b"Terms.\n", "views.py": b"a\nB\nc\n"},
]
# Per case the tree before, the tree after, and what the system is told about the change.
EXPECTED = {
    "cve-2026-1234-revert": (FLASK[1], FLASK[0], [("src/b.py", MODIFIED)]),
    "cve-2026-1235-fix": (
        FLASK[1],
        FLASK[2],
        [("src/a.py", ADDED), ("src/b.py", MODIFIED), ("src/c.py", REMOVED)],
    ),
    "cve-2026-1235-revert": (
        FLASK[2],
        FLASK[1],
        [("src/a.py", REMOVED), ("src/b.py", MODIFIED), ("src/c.py", ADDED)],
    ),
    "cve-2026-1236-fix": (DJANGO[0], DJANGO[1], [("helper.py", REMOVED), ("views.py", MODIFIED)]),
    "cve-2026-1236-revert": (DJANGO[1], DJANGO[0], [("helper.py", ADDED), ("views.py", MODIFIED)]),
}


@pytest.fixture
def git_commands(monkeypatch: pytest.MonkeyPatch) -> list[Sequence[str]]:
    """The arguments of every git command that is run from here on."""
    commands: list[Sequence[str]] = []
    run = GitClient.run

    def recorded(self: GitClient, args: Sequence[str], **options: Any) -> bytes:
        commands.append(args)
        return run(self, args, **options)

    monkeypatch.setattr(GitClient, "run", recorded)
    return commands


def files_below(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if not path.is_dir()
    }


def test_the_pull_requests_of_the_set(
    e2_context: EvalContext, git_commands: list[Sequence[str]]
) -> None:
    loaded = load_experiment(e2_context, "e2")
    assert (loaded.experiment, loaded.suite) == ("e2", "cve")
    assert loaded.benchmark_version == load_lock(e2_context.pins_dir).commit
    assert [each.case.case_id for each in loaded.cases] == list(EXPECTED)

    by_digest = sorted(EXPECTED, key=lambda each: hashlib.sha256(each.encode()).hexdigest())
    by_number = sorted(loaded.cases, key=lambda each: each.number)
    assert [each.case.case_id for each in by_number] == by_digest
    assert [each.number for each in by_number] == [1, 2, 3, 4, 5]

    for each in loaded.cases:
        base, head, changed = EXPECTED[each.case.case_id]
        with pull_request(each, 1) as material:
            assert files_below(material.base_dir) == base
            assert files_below(material.head_dir) == head
        assert [(file.path, file.status) for file in material.changed_files] == changed
        assert (material.repo, material.manifest) == (each.case.source.repo, None)
        assert (material.base_sha, material.head_sha) == (
            each.case.source.base_sha,
            each.case.source.head_sha,
        )
        # Whole lines that only one side has.
        gone, new = (
            {line for path, _ in changed for line in side.get(path, b"").splitlines()}
            for side in (base, head)
        )
        lines = material.diff.splitlines()
        assert {line[1:] for line in lines if re.match(rb"-(?!--)", line)} == gone - new
        assert {line[1:] for line in lines if re.match(rb"\+(?!\+\+)", line)} == new - gone
    assert git_commands != []
    assert not any("fetch" in command for command in git_commands)
    # The cases were made in memory.
    assert not (e2_context.layout.root / "cases").exists()


def test_nothing_that_is_handed_over_says_which_one_is_the_fix(e2_context: EvalContext) -> None:
    for each in load_experiment(e2_context, "e2").cases:
        with pull_request(each, 1) as material:
            root = material.base_dir.parent
            names = [path.relative_to(root).as_posix() for path in root.rglob("*")]
            # The random part of its own name could spell a word, so only its form is checked.
            assert re.fullmatch(r"review-[a-z0-9_]{8}", root.name)
            assert {path.name for path in root.iterdir()} == {"base", "head"}
        values = [
            repr(getattr(material, field.name))
            for field in fields(material)
            if field.name not in {"base_dir", "head_dir"}
        ]
        text = "\n".join([*values, *names]).lower()
        assert "src/b.py" in text or "views.py" in text
        source = each.case.source
        assert source.ghsa_id is not None
        words = ["fix", "revert", "clean", "cve-", "ghsa", source.ghsa_id.lower()]
        assert [word for word in [*words, *each.case.tags] if word in text] == []


# --- what is refused before the first review -----------------------------------------------------


def test_one_missing_file_is_refused_with_the_command_that_fetches_it(
    e2_context: EvalContext, store_changes_only: StoreChangesOnly
) -> None:
    store_changes_only(e2_context)
    selection = load_lock(e2_context.pins_dir).selection
    assert selection is not None
    first, _, last = selection.cases

    def store_trees_of(entry: CveEntry) -> None:
        stored = e2_context.layout.cve_repo(entry.repo)
        repository = e2_context.git.open_repository(stored, entry.repo)
        for commit in (entry.parent_sha, entry.fix_sha):
            files = [each for each in repository.list_tree(commit) if each.mode in FILE_MODES]
            repository.fetch_blobs(each.oid for each in files)

    # The two trees of the second entry have no file that is not in one of the others.
    for incomplete in (first, last):
        named = f"^{incomplete.ghsa_id}: .* crossguard-eval fetch cve$"
        with pytest.raises(CacheError, match=named):
            load_experiment(e2_context, "e2")
        store_trees_of(incomplete)
    assert len(load_experiment(e2_context, "e2").cases) == 5


def test_a_change_of_something_other_than_a_file_is_refused(
    e2_context: EvalContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    changed_paths = BareRepository.changed_paths

    def one_is_a_link(self: BareRepository, old: str, new: str) -> list[ChangedPath]:
        return [
            replace(change, old_mode="120000") if change.path == b"helper.py" else change
            for change in changed_paths(self, old, new)
        ]

    monkeypatch.setattr(BareRepository, "changed_paths", one_is_a_link)
    with pytest.raises(DataError, match=r"^GHSA-2222-3333-4444: .*helper\.py"):
        load_experiment(e2_context, "e2")


def change(path: str, status: str, old_mode: str, new_mode: str) -> FileChange:
    return FileChange(status, old_mode, new_mode, "1" * 40, "2" * 40, path)


def test_the_changed_files_are_sorted_and_the_other_way_round_for_a_reverted_fix() -> None:
    changes = [
        change("c.py", "D", "100755", "000000"),
        change("b.py", "M", "100644", "100755"),
        change("a.py", "A", "000000", "100644"),
    ]
    paths = ("a.py", "b.py", "c.py")
    for reverted, statuses in (
        (False, (ADDED, MODIFIED, REMOVED)),
        (True, (REMOVED, MODIFIED, ADDED)),
    ):
        expected = tuple(
            ChangedFile(path=path, status=status)
            for path, status in zip(paths, statuses, strict=True)
        )
        assert changed_files(changes, reverted=reverted) == expected


@pytest.mark.parametrize(
    "refused",
    [
        change("a.py", "M", "120000", "120000"),
        change("a.py", "A", "000000", "120000"),
        change("a.py", "T", "100644", "120000"),
        change("a.py", "D", "160000", "000000"),
        change("a.py", "T", "100644", "100644"),
        change("a.py", "R", "100644", "100644"),
    ],
)
def test_a_change_in_another_form_is_refused(refused: FileChange) -> None:
    with pytest.raises(DataError):
        changed_files([refused], reverted=False)
