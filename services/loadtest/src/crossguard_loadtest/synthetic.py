"""The invented repositories and pull requests the fake GitHub serves.

Everything follows from the numbers given to ``World``. The seed is part of every commit, so
another seed gives other heads and the service sees new work. No tree holds a dependency file:
osv-scanner then has nothing to ask ``api.osv.dev``.
"""

from __future__ import annotations

import io
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Final, Literal

from .gitobjects import (
    EXECUTABLE,
    SYMLINK,
    GitFile,
    ListedEntry,
    blob_id,
    commit_id,
    tree_of,
)

OWNER: Final = "crossguard-loadtest"
FIRST_REPOSITORY_ID: Final = 7001
INSTALLATION_ID: Final = 9001
AUTHOR_ID: Final = 8001
DEFAULT_BRANCH: Final = "main"

DEFAULT_REPOSITORIES: Final = 5
"""``deploy/config/api.loadtest.toml`` allows exactly these; a test compares the two."""
DEFAULT_PULLS: Final = 100
DEFAULT_SEED: Final = 1
DEFAULT_APP_ID: Final = 123456

_MANIFEST: Final = b"""schema_version: "1"
surfaces:
  - {pattern: "scripts/**", surface: tooling}
"""


@dataclass(frozen=True)
class Commit:
    files: Mapping[str, GitFile]
    message: str
    parents: tuple[str, ...] = ()
    hidden: frozenset[str] = frozenset()
    """Paths that ``.gitattributes`` keeps out of the archive."""

    @cached_property
    def tree(self) -> tuple[str, tuple[ListedEntry, ...]]:
        return tree_of(self.files)

    @cached_property
    def sha(self) -> str:
        return commit_id(self.tree[0], self.parents, self.message)

    def archive(self, top: str) -> bytes:
        """What GitHub's archive of this commit holds, under the folder ``top``."""
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz", compresslevel=1) as tar:
            folder = tarfile.TarInfo(top)
            folder.type, folder.mode = tarfile.DIRTYPE, 0o775
            tar.addfile(folder)
            for entry in self.tree[1]:
                if entry.path in self.hidden:
                    continue
                member = tarfile.TarInfo(f"{top}/{entry.path}")
                if entry.type == "tree":
                    member.type, member.mode = tarfile.DIRTYPE, 0o775
                    tar.addfile(member)
                    continue
                data = self.files[entry.path].data
                if entry.mode == SYMLINK:
                    member.type, member.linkname = tarfile.SYMTYPE, data.decode()
                    tar.addfile(member)
                    continue
                member.mode = 0o775 if entry.mode == EXECUTABLE else 0o664
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        return out.getvalue()


@dataclass(frozen=True)
class Pull:
    repo: str
    repo_id: int
    number: int
    head_ref: str
    head_sha: str
    base_sha: str


@dataclass(frozen=True)
class Repository:
    full_name: str
    id: int
    default_sha: str
    commits: Mapping[str, Commit]
    pulls: Mapping[int, Pull]

    @cached_property
    def blobs(self) -> dict[str, bytes]:
        return {
            blob_id(file.data): file.data
            for commit in self.commits.values()
            for file in commit.files.values()
        }

    def resolve(self, ref: str) -> Commit | None:
        """The commit a branch name or a commit id names."""
        if ref == DEFAULT_BRANCH:
            return self.commits[self.default_sha]
        for pull in self.pulls.values():
            if pull.head_ref == ref:
                return self.commits[pull.head_sha]
        return self.commits.get(ref)


def changed_files(
    base: Commit, head: Commit
) -> list[tuple[str, Literal["added", "modified", "removed"]]]:
    changed: list[tuple[str, Literal["added", "modified", "removed"]]] = []
    for path in sorted({*base.files, *head.files}):
        before, after = base.files.get(path), head.files.get(path)
        if before is None:
            changed.append((path, "added"))
        elif after is None:
            changed.append((path, "removed"))
        elif before != after:
            changed.append((path, "modified"))
    return changed


def _base_files(hidden_files: int) -> dict[str, GitFile]:
    files = {
        "security-arch.yaml": GitFile(_MANIFEST),
        "README.md": GitFile(b"An invented repository for the load test.\n"),
        "service/__init__.py": GitFile(b""),
        "service/prices.py": GitFile(
            b"def total(prices: list[int]) -> int:\n    return sum(prices)\n"
        ),
        "service/store/__init__.py": GitFile(b""),
        "service/store/memory.py": GitFile(
            b"ITEMS: dict[int, str] = {}\n\n\n"
            b"def put(key: int, value: str) -> None:\n    ITEMS[key] = value\n"
        ),
        "scripts/run.sh": GitFile(b"#!/bin/sh\nexec python -m service\n", EXECUTABLE),
        "latest.py": GitFile(b"service/prices.py", SYMLINK),
    }
    if hidden_files:
        files[".gitattributes"] = GitFile(b"hidden-*.txt export-ignore\n")
    for i in range(hidden_files):
        files[f"hidden-{i}.txt"] = GitFile(f"left out of the archive {i}\n".encode())
    return files


@dataclass(frozen=True)
class World:
    """``pulls`` is the number of pull requests of each repository."""

    repositories: int = DEFAULT_REPOSITORIES
    pulls: int = DEFAULT_PULLS
    seed: int = DEFAULT_SEED
    app_id: int = DEFAULT_APP_ID
    hidden_files: int = 0

    def __post_init__(self) -> None:
        if self.repositories < 1 or self.pulls < 1 or self.hidden_files < 0:
            raise ValueError("a world needs at least one repository and one pull request")

    @cached_property
    def by_name(self) -> dict[str, Repository]:
        made = [self._repository(i) for i in range(1, self.repositories + 1)]
        return {repository.full_name: repository for repository in made}

    def _repository(self, index: int) -> Repository:
        name, repo_id = f"{OWNER}/repo-{index}", FIRST_REPOSITORY_ID + index - 1
        files = _base_files(self.hidden_files)
        hidden = frozenset(path for path in files if path.startswith("hidden-"))
        base = Commit(files, f"{name}: start, seed {self.seed}", hidden=hidden)
        commits = {base.sha: base}
        pulls: dict[int, Pull] = {}
        for number in range(1, self.pulls + 1):
            changed = {
                **files,
                "service/prices.py": GitFile(
                    files["service/prices.py"].data
                    + f"\n\ndef rounded_{number}(price: int) -> int:\n".encode()
                    + f"    return price // {number} * {number}\n".encode()
                ),
                f"service/jobs/job_{number}.py": GitFile(
                    f'NAME = "job {number}, seed {self.seed}"\n'.encode()
                ),
            }
            message = f"{name}: change {number}, seed {self.seed}"
            head = Commit(changed, message, (base.sha,), hidden)
            commits[head.sha] = head
            branch = f"feature/change-{number}"
            pulls[number] = Pull(name, repo_id, number, branch, head.sha, base.sha)
        return Repository(name, repo_id, base.sha, commits, pulls)
