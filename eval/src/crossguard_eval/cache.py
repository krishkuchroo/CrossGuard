"""Where downloaded and generated files are kept, and how they are put there in one step."""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .errors import CacheError
from .git import split_repo

CACHE_VARIABLE: Final = "CROSSGUARD_EVAL_CACHE"


@dataclass(frozen=True)
class CacheLayout:
    """The paths below one cache root."""

    root: Path

    @property
    def git_home(self) -> Path:
        return self.root / "git-home"

    def source_dir(self, suite: str, commit: str) -> Path:
        return self.root / "sources" / suite / commit

    def tree_dir(self, suite: str, commit: str) -> Path:
        return self.source_dir(suite, commit) / "tree"

    def record_path(self, suite: str, commit: str) -> Path:
        return self.source_dir(suite, commit) / "fetch-record.json"

    def cve_advisories(self, commit: str, suite: str = "cve") -> Path:
        return self.root / suite / "advisories" / commit

    def cve_repos_of(self, suite: str) -> Path:
        # Apart for each suite, because a fetch puts all of them in place at once.
        return self.root / suite / "repos"

    @property
    def cve_repos(self) -> Path:
        return self.cve_repos_of("cve")

    def cve_repo(self, repo: str, suite: str = "cve") -> Path:
        owner, name = split_repo(repo)
        return self.cve_repos_of(suite) / f"{owner}__{name}.git"

    def cases_dir(self, suite: str, commit: str) -> Path:
        return self.root / "cases" / suite / commit

    def cases_path(self, suite: str, commit: str) -> Path:
        return self.cases_dir(suite, commit) / "cases.jsonl"


def _source_tree() -> Path | None:
    """The directory of this project, when the package runs from its source tree."""
    project = Path(__file__).resolve().parents[2]
    return project if (project / "pyproject.toml").is_file() else None


def resolve_cache_root(option: Path | None, environ: Mapping[str, str]) -> Path:
    """The option, else the variable, else ``eval/.cache`` when run from the source tree."""
    if option is not None:
        return option.absolute()
    variable = environ.get(CACHE_VARIABLE)
    if variable:
        return Path(variable).absolute()
    project = _source_tree()
    if project is not None:
        return project / ".cache"
    raise CacheError(f"no cache directory: pass --cache-dir or set {CACHE_VARIABLE}")


def resolve_results_dir(option: Path | None) -> Path:
    """The option, else ``eval/results`` when run from the source tree."""
    if option is not None:
        return option.absolute()
    project = _source_tree()
    if project is not None:
        return project / "results"
    raise CacheError("no results directory: pass --results-dir")


def resolve_audit_dir(option: Path | None, *apart: Path) -> Path:
    """The option, else ``eval/audit`` when run from the source tree.

    It is refused inside one of ``apart``. A system is told the path of its audit store, and from
    there it should not be one step to the labels.
    """
    project = _source_tree()
    if option is not None:
        directory = option.absolute()
    elif project is not None:
        directory = project / "audit"
    else:
        raise CacheError("no directory for audit stores: pass --audit-dir")
    if any(directory.resolve().is_relative_to(each.resolve()) for each in apart):
        raise CacheError("the audit stores cannot be kept inside the cache or the results")
    return directory


def audit_store(audit_dir: Path, run: Path, *, new: bool) -> Path:
    """The file for the audit store of a run. Its name says nothing about the run.

    A run that goes on gets its file again. A new one never gets a file that is there: a run of this
    name can have been deleted, and its store would hold reviews with the ids of the new ones.
    """
    stem = hashlib.sha256(os.fsencode(run.resolve())).hexdigest()[:16]
    number = 1
    while (audit_dir / f"{stem}-{number}.sqlite").exists():
        number += 1
    return audit_dir / f"{stem}-{number if new else max(number - 1, 1)}.sqlite"


def flush_dir(path: Path) -> None:
    """Write the names in a directory to disk: a rename is not kept until that is done."""
    handle = os.open(path, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def write_atomic(path: Path, data: bytes) -> None:
    """Write a whole file, or leave what was there. The file, then its directory, are flushed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, name = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(data)
            os.fchmod(file.fileno(), 0o644)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(path)
        flush_dir(path.parent)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


@contextmanager
def staging_dir(parent: Path) -> Generator[Path]:
    """A new directory on the same file system as its final place, removed when left behind."""
    parent.mkdir(parents=True, exist_ok=True)
    staged = Path(tempfile.mkdtemp(prefix=".staging-", dir=parent))
    try:
        yield staged
    finally:
        if staged.exists():
            shutil.rmtree(staged)


def remove_dir(path: Path) -> None:
    """Remove a directory, if it is there, in one step for whoever reads it."""
    if path.exists():
        with staging_dir(path.parent) as aside:
            path.rename(aside / "old")


def replace_dir(staged: Path, final: Path) -> None:
    """Move a finished directory into place. An older one is moved aside first, deleted last."""
    with staging_dir(final.parent) as aside:
        if final.exists():
            final.rename(aside / "old")
        staged.rename(final)
