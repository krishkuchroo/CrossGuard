"""The probe of a fix commit: a rejection is a fact about the change, anything else stops."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from crossguard_eval import git as git_module
from crossguard_eval.cache import CacheLayout
from crossguard_eval.cve.advisories import Candidate
from crossguard_eval.cve.lock import CRITERIA, LATE_CRITERIA, RejectionReason, SelectionCriteria
from crossguard_eval.cve.probe import (
    Accepted,
    CandidateProbe,
    SelectionStopped,
    ask_server,
    classify_refusal,
)
from crossguard_eval.fetching import EvalContext
from crossguard_eval.git import GitClient, GitError
from crossguard_eval.pinfile import default_pins_dir

type Content = bytes | tuple[str, bytes] | None
type Files = dict[str, Content]
type FixtureGit = Callable[..., bytes]
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]
type Probe = Callable[..., Accepted | RejectionReason]

REPO = "acme/flask-thing"
DATABASE = "github/advisory-database"
GHSA = "GHSA-2222-3333-4444"

NO_REPOSITORY = (
    "fatal: could not read Username for 'https://github.com': terminal prompts disabled\n"
)
NO_COMMIT = f"fatal: remote error: upload-pack: not our ref {'a' * 40}\n"
BAD_OBJECT = (
    f"error: object {'a' * 40}: missingSpaceBeforeDate: invalid author/committer line - "
    "missing space before date\n"
    "fatal: fsck error in packed object\n"
    "fatal: index-pack failed\n"
)
NO_HOST = (
    "fatal: unable to access 'https://github.com/acme/flask-thing/': "
    "Could not resolve host: github.com\n"
)


# --- classifier ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("stderr", "expected"),
    [
        (NO_REPOSITORY, RejectionReason.REPOSITORY_UNAVAILABLE),
        (NO_COMMIT, RejectionReason.COMMIT_UNAVAILABLE),
        ("remote: some notice\n" + NO_COMMIT, RejectionReason.COMMIT_UNAVAILABLE),
        (BAD_OBJECT, RejectionReason.OBJECTS_REFUSED),
        (NO_HOST, None),
        ("fatal: transport 'file' not allowed\n", None),
        ("error: could not lock config file config: File exists\n", None),
        ("fatal: unable to access 'https://github.com/a/b/': error: 500\n", None),
        ("fatal: unable to access 'https://github.com/a/b/': error: 429\n", None),
        ("", None),
        ("fatal: something nobody has seen yet\n", None),
        (NO_REPOSITORY.replace("github.com", "example.com"), None),
        ("remote: " + NO_COMMIT, None),
        (NO_COMMIT.replace("\n", " or so\n"), None),
        (NO_COMMIT.replace("a" * 40, "a" * 39), None),
        ("warning: fatal: fsck error in packed object\n", None),
        # Two different answers at once are not one answer.
        (NO_REPOSITORY + NO_COMMIT, None),
    ],
)
def test_three_messages_are_refusals_and_nothing_else_is(
    stderr: str, expected: RejectionReason | None
) -> None:
    assert classify_refusal(stderr) is expected


# --- asking twice --------------------------------------------------------------------------------


def failure(stderr: str) -> GitError:
    return GitError("fetch", 128, stderr)


TIMEOUT = GitError("fetch", None, "", timed_out=True)


class Server:
    """Answers one request after the other, and says how often it was asked."""

    def __init__(self, *answers: GitError | str) -> None:
        self.answers = list(answers)
        self.controls = 0

    def request(self) -> str:
        answer = self.answers.pop(0)
        if isinstance(answer, GitError):
            raise answer
        return answer

    def control(self) -> None:
        self.controls += 1

    def failing_control(self) -> None:
        raise failure(NO_HOST)


@pytest.mark.parametrize("answers", [("value",), (failure(NO_HOST), "value"), (TIMEOUT, "value")])
def test_a_success_is_the_answer(answers: tuple[GitError | str, ...]) -> None:
    server = Server(*answers)
    assert ask_server(server.request, server.failing_control) == "value"
    assert server.answers == []


@pytest.mark.parametrize(
    ("first", "second", "reason"),
    [
        (NO_REPOSITORY, NO_REPOSITORY, RejectionReason.REPOSITORY_UNAVAILABLE),
        (NO_COMMIT, NO_COMMIT, RejectionReason.COMMIT_UNAVAILABLE),
        (BAD_OBJECT, BAD_OBJECT, RejectionReason.OBJECTS_REFUSED),
        (NO_HOST, NO_COMMIT, RejectionReason.COMMIT_UNAVAILABLE),
    ],
)
def test_a_refusal_counts_when_the_control_request_is_answered(
    first: str, second: str, reason: RejectionReason
) -> None:
    server = Server(failure(first), failure(second))
    assert ask_server(server.request, server.control) is reason
    assert server.controls == 1

    server = Server(failure(first), failure(second))
    with pytest.raises(SelectionStopped):
        ask_server(server.request, server.failing_control)


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (failure(NO_HOST), failure(NO_HOST)),
        (TIMEOUT, TIMEOUT),
        (failure(NO_COMMIT), failure(NO_HOST)),
        (failure(NO_COMMIT), TIMEOUT),
        (failure(NO_COMMIT), failure(NO_REPOSITORY)),
    ],
)
def test_anything_else_stops(first: GitError, second: GitError) -> None:
    server = Server(first, second, "never asked for")
    with pytest.raises(SelectionStopped):
        ask_server(server.request, server.control)
    assert server.answers == ["never asked for"]


def test_the_message_ends_with_the_escaped_last_line() -> None:
    odd = "fatal: first\nfatal: \x1b[31mred\n"
    server = Server(failure(odd), failure(odd))
    with pytest.raises(SelectionStopped) as caught:
        ask_server(server.request, server.control)
    assert str(caught.value).endswith(r"fatal: \x1b[31mred")
    assert "first" not in str(caught.value)


# --- the probe on fixture repositories -----------------------------------------------------------


def lines(count: int) -> bytes:
    return b"".join(b"%d\n" % number for number in range(count))


BASE: Files = {
    **{f"src/m{number}.py": b"old\n" for number in range(6)},
    "README.md": b"old\n",
    "tests/test_app.py": b"old\n",
    "src/data.py": b"a\0b\n",
    "src/link.py": ("120000", b"m0.py"),
    "src/module.py": ("160000", b"1" * 40),
}
FIX: Files = {"src/m0.py": b"new\n"}


def texts(count: int) -> Files:
    return {f"notes/{number}.txt": b"note\n" for number in range(count)}


@pytest.fixture
def database(make_remote: MakeRemote, fixture_git: FixtureGit, remotes: Path) -> None:
    """The repository that the control request asks."""
    make_remote(DATABASE, [{"LICENSE.md": b"Terms of the fixture.\n"}])
    fixture_git(remotes / DATABASE, "symbolic-ref", "HEAD", "refs/heads/main")


@pytest.fixture
def probe(layout: CacheLayout, git_client: GitClient) -> Probe:
    context = EvalContext(layout=layout, git=git_client, pins_dir=default_pins_dir())

    def probe(
        fix_sha: str, *, repo: str = REPO, criteria: SelectionCriteria = CRITERIA
    ) -> Accepted | RejectionReason:
        candidate = Candidate(
            ghsa_id=GHSA,
            cve_id="CVE-2026-1001",
            package="flask-thing",
            repo=repo,
            fix_sha=fix_sha,
            published=datetime(2026, 1, 2, tzinfo=UTC),
            cwe_ids=("CWE-79",),
            severity=None,
            advisory_path=f"advisories/github-reviewed/2026/01/{GHSA}/{GHSA}.json",
            advisory_sha256="0" * 64,
        )
        result = CandidateProbe(context, criteria)(candidate)
        # Nothing stays behind that a later probe could read.
        assert list((layout.root / "cve").iterdir()) == []
        return result

    return probe


def test_a_change_at_every_limit_is_accepted(make_remote: MakeRemote, probe: Probe) -> None:
    # 20 files, 5 of them Python source files, with 300 lines in total: 4 x 2 + 292.
    fix: Files = {f"src/m{number}.py": b"new\n" for number in range(4)}
    fix |= {"src/m4.py": b"old\n" + lines(292), "README.md": b"new\n", **texts(14)}
    assert len(fix) == 20
    parent, commit = make_remote(REPO, [BASE, fix])
    result = probe(commit)
    assert isinstance(result, Accepted)
    assert result.parent_sha == parent
    assert len(result.change_sha256) == 64


@pytest.mark.parametrize(
    ("fix", "reason"),
    [
        pytest.param(FIX | texts(20), RejectionReason.TOO_MANY_FILES, id="21 files"),
        pytest.param(
            {"README.md": b"new\n"}, RejectionReason.PYTHON_FILE_COUNT, id="no Python source file"
        ),
        pytest.param(
            {"tests/test_app.py": b"new\n"}, RejectionReason.PYTHON_FILE_COUNT, id="only a test"
        ),
        pytest.param(
            {f"src/m{number}.py": b"new\n" for number in range(6)},
            RejectionReason.PYTHON_FILE_COUNT,
            id="6 Python source files",
        ),
        pytest.param(
            {"src/added.py": b"new\n"}, RejectionReason.NO_PYTHON_MODIFICATION, id="only added"
        ),
        pytest.param(
            {"src/m0.py": ("100755", b"old\n")},
            RejectionReason.NO_PYTHON_MODIFICATION,
            id="mode only",
        ),
        pytest.param(
            {"src/m0.py": b"old\n" + lines(301)},
            RejectionReason.TOO_MANY_PYTHON_LINES,
            id="301 lines",
        ),
        pytest.param(
            {"src/m0.py": b"new\n" + lines(150), "src/m1.py": b"old\n" + lines(149)},
            RejectionReason.TOO_MANY_PYTHON_LINES,
            id="301 lines in two files",
        ),
        pytest.param(
            {"src/data.py": b"a\0c\n"}, RejectionReason.TOO_MANY_PYTHON_LINES, id="binary"
        ),
        pytest.param(FIX | {"a\\b.txt": b"x\n"}, RejectionReason.CHANGE_NOT_STORED, id="path"),
        # By their names these two are Python files.
        pytest.param(
            {"src/link.py": ("120000", b"m1.py")}, RejectionReason.PYTHON_FILE_COUNT, id="link"
        ),
        pytest.param(
            {"src/module.py": ("160000", b"2" * 40)},
            RejectionReason.PYTHON_FILE_COUNT,
            id="submodule",
        ),
        # The number of files is looked at first.
        pytest.param(
            FIX | {"a\\b.txt": b"x\n"} | texts(19), RejectionReason.TOO_MANY_FILES, id="21 and path"
        ),
    ],
)
def test_one_property_of_the_change_rejects(
    make_remote: MakeRemote, probe: Probe, fix: Files, reason: RejectionReason
) -> None:
    _, commit = make_remote(REPO, [BASE, fix])
    assert probe(commit) is reason


def test_a_change_that_is_too_long_to_list_is_not_stored(
    make_remote: MakeRemote, probe: Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, commit = make_remote(REPO, [BASE, FIX | texts(15)])
    # The commit itself is shorter than that, and the list of its 16 files is longer.
    monkeypatch.setattr(git_module, "MAX_LISTING_BYTES", 1000)
    assert probe(commit) is RejectionReason.CHANGE_NOT_STORED


def test_exactly_one_parent_is_needed(
    make_remote: MakeRemote, probe: Probe, fixture_git: FixtureGit, remotes: Path
) -> None:
    root, second = make_remote(REPO, [BASE, FIX])
    assert probe(root) is RejectionReason.NOT_SINGLE_PARENT
    tree = f"{second}^{{tree}}"
    merge = fixture_git(
        *(remotes / REPO, "commit-tree", tree, "-p", root, "-p", second), stdin=b"merge\n"
    )
    assert probe(merge.decode().strip()) is RejectionReason.NOT_SINGLE_PARENT


@pytest.mark.parametrize(
    ("max_blob_bytes", "max_change_bytes", "accepted"),
    [(20, 30, True), (19, 30, False), (20, 29, False)],
)
def test_blobs_over_a_limit_are_not_stored(
    make_remote: MakeRemote,
    probe: Probe,
    max_blob_bytes: int,
    max_change_bytes: int,
    accepted: bool,
) -> None:
    # 10 and 20 bytes.
    _, commit = make_remote(REPO, [{"app.py": b"a" * 9 + b"\n"}, {"app.py": b"b" * 19 + b"\n"}])
    limits = {"max_blob_bytes": max_blob_bytes, "max_change_bytes": max_change_bytes}
    result = probe(commit, criteria=CRITERIA.model_copy(update=limits))
    if accepted:
        assert isinstance(result, Accepted)
    else:
        assert result is RejectionReason.CHANGE_NOT_STORED


@pytest.mark.usefixtures("database")
def test_an_unknown_commit_is_rejected(make_remote: MakeRemote, probe: Probe) -> None:
    make_remote(REPO, [BASE])
    assert probe("1" * 40) is RejectionReason.COMMIT_UNAVAILABLE


@pytest.mark.usefixtures("database")
def test_objects_that_git_refuses_are_rejected(
    make_remote: MakeRemote, probe: Probe, fixture_git: FixtureGit, remotes: Path
) -> None:
    _, commit = make_remote(REPO, [BASE, FIX])
    good = fixture_git(remotes / REPO, "cat-file", "commit", commit)
    bad = good.replace(b"<fixture@example.invalid> ", b"<fixture@example.invalid>")
    assert bad != good
    out = fixture_git(
        *(remotes / REPO, "hash-object", "-t", "commit", "-w", "--literally", "--stdin"), stdin=bad
    )
    assert probe(out.decode().strip()) is RejectionReason.OBJECTS_REFUSED


# --- what stops ----------------------------------------------------------------------------------


def test_without_an_answer_to_the_control_request_the_probe_stops(
    make_remote: MakeRemote, probe: Probe
) -> None:
    make_remote(REPO, [BASE])
    with pytest.raises(SelectionStopped, match=f"^{GHSA}: "):
        probe("1" * 40)


@pytest.mark.usefixtures("database")
def test_an_unknown_answer_stops_the_probe(probe: Probe) -> None:
    # A missing directory is not one of the listed messages; over https it would be.
    with pytest.raises(SelectionStopped, match=f"^{GHSA}: "):
        probe("1" * 40)


def test_other_bad_data_stops_the_probe(probe: Probe) -> None:
    with pytest.raises(SelectionStopped, match=f"^{GHSA}: repository name is not allowed"):
        probe("1" * 40, repo="acme/..")


def test_an_id_that_is_no_commit_stops_the_probe(
    make_remote: MakeRemote, probe: Probe, fixture_git: FixtureGit, remotes: Path
) -> None:
    [commit] = make_remote(REPO, [BASE])
    tree = fixture_git(remotes / REPO, "rev-parse", f"{commit}^{{tree}}").decode().strip()
    with pytest.raises(SelectionStopped, match=f"^{GHSA}: commit does not match"):
        probe(tree)


# --- the set after the cutoff --------------------------------------------------------------------

DAY_BEFORE = LATE_CRITERIA.model_copy(update={"public_after": date(2026, 1, 1)})
# A tree that can be stored as a whole. In BASE a submodule and a link are left out.
WHOLE: Files = {"src/m0.py": b"old\n", "README.md": b"old\n"}


def test_a_fix_that_was_public_up_to_the_cutoff_is_left_out(
    make_remote: MakeRemote, probe: Probe
) -> None:
    """The fixture commits are of 2026-01-02. The advisory may be as new as it wants."""
    commit = make_remote(REPO, [WHOLE, FIX])[1]
    same_day = LATE_CRITERIA.model_copy(update={"public_after": date(2026, 1, 2)})
    assert probe(commit, criteria=same_day) is RejectionReason.FIXED_UP_TO_CUTOFF
    assert isinstance(probe(commit, criteria=DAY_BEFORE), Accepted)
    assert isinstance(probe(commit), Accepted)


def test_the_earlier_of_the_two_dates_of_a_commit_counts(
    make_remote: MakeRemote, fixture_git: FixtureGit, remotes: Path, probe: Probe
) -> None:
    """A fix that was written long ago and put on the branch anew was public in the meantime."""
    commit = make_remote(REPO, [WHOLE, FIX])[1]
    content = fixture_git(remotes / REPO, "cat-file", "commit", commit)
    committed = content.replace(b"committer Fixture <fixture@example.invalid> 1767", b"X", 1)
    assert committed != content
    head, _, rest = committed.partition(b"X")
    later = head + b"committer Fixture <fixture@example.invalid> 1797" + rest
    out = fixture_git(remotes / REPO, "hash-object", "-t", "commit", "-w", "--stdin", stdin=later)
    again = out.decode().strip()
    fixture_git(remotes / REPO, "update-ref", "refs/heads/again", again)
    between = LATE_CRITERIA.model_copy(update={"public_after": date(2026, 6, 1)})
    assert probe(again, criteria=between) is RejectionReason.FIXED_UP_TO_CUTOFF
    assert isinstance(probe(again, criteria=DAY_BEFORE), Accepted)


@pytest.mark.parametrize(
    ("base", "fix"),
    [
        pytest.param(WHOLE | {"a/x": b"1", "A/x": b"2"}, FIX, id="two names that are one"),
        pytest.param(
            WHOLE | {"src/l.py": ("120000", b"m0.py")}, FIX | {"src/l.py": None}, id="link"
        ),
    ],
)
def test_a_project_that_cannot_be_laid_out_is_left_out(
    base: Files, fix: Files, make_remote: MakeRemote, probe: Probe
) -> None:
    commit = make_remote(REPO, [base, fix])[1]
    assert probe(commit, criteria=DAY_BEFORE) is RejectionReason.TREE_NOT_STORED
    assert isinstance(probe(commit), Accepted)
