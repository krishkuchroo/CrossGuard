"""The manifest of each project whose pull requests are reviewed.

No project of a suite has a ``security-arch.yaml``, and without a valid one the gate concludes
``failure`` for everything. So this package brings one per project, made from a common template and
the public documentation. The author of the verifier wrote them, each file says so and names its
sources, and whatever a conclusion says depends on them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Final

from crossguard_contracts import GateMode, Manifest

from .errors import DataError
from .untrusted import checked, shown

_REPO: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")
# One project under two names: it moved, and the fixes lie on both sides of the move.
_SAME_PROJECT: Final[Mapping[str, str]] = {"encode/starlette": "kludex/starlette"}
_SOURCE: Final = re.compile(r"^# source: (https://\S+)$", re.MULTILINE)
_WRITTEN: Final = re.compile(r"^# written: \d{4}-\d{2}-\d{2}$", re.MULTILINE)
_SAME_AUTHOR: Final = "# note: the same author wrote this manifest and the verifier"


@dataclass(frozen=True)
class ProjectManifest:
    # Without the lines that are a comment: they are about the evaluation and not for a system.
    content: bytes
    sources: tuple[str, ...]


def default_manifests_dir() -> Path:
    """The directory of the shipped manifests."""
    return Path(str(files("crossguard_eval") / "manifests"))


def manifest_name(repo: str) -> str:
    """The file name for ``<owner>/<name>``."""
    project = checked(_REPO, repo, "the name of a repository").lower()
    return _SAME_PROJECT.get(project, project).replace("/", "--") + ".yaml"


def manifest_for(repo: str, directory: Path) -> ProjectManifest:
    """The manifest of a project. Refuses one that a run must not use."""
    name = manifest_name(repo)
    try:
        text = (directory / name).read_bytes().decode()
    except FileNotFoundError:
        raise DataError(f"there is no manifest for {shown(repo)}: {name} is missing") from None
    except UnicodeDecodeError:
        raise DataError(f"{name} is not UTF-8") from None
    sources = tuple(_SOURCE.findall(text))
    if not sources:
        raise DataError(f"{name} does not name its source")
    if _WRITTEN.search(text) is None:
        raise DataError(f"{name} does not say when it was written")
    if _SAME_AUTHOR not in text.splitlines():
        raise DataError(f"{name} does not say that one author wrote it and the verifier")
    lines = text.splitlines(keepends=True)
    content = "".join(line for line in lines if not line.lstrip().startswith("#")).strip() + "\n"
    manifest = _read(content, name)
    if manifest != _read(text, name):
        raise DataError(f"{name} has a value with a line that starts with #")
    if manifest.gate.mode is not GateMode.ENFORCE:
        raise DataError(f"{name} asks for shadow mode, in which nothing is ever blocked")
    if manifest.gate.waiver_approvers:
        raise DataError(f"{name} names somebody who may waive a finding")
    return ProjectManifest(content.encode(), sources)


def template_manifest() -> bytes:
    """The common start of every manifest, for an application that has no project behind it."""
    text = (default_manifests_dir() / "template.yaml").read_text("utf-8")
    lines = text.splitlines(keepends=True)
    content = "".join(line for line in lines if not line.lstrip().startswith("#")).strip() + "\n"
    _read(content, "template.yaml")
    return content.encode()


def manifests_for(repos: Iterable[str], directory: Path) -> dict[str, bytes]:
    """The content for each repository. All that are missing are named at once."""
    wanted = sorted(set(repos))
    missing = sorted({manifest_name(repo) for repo in wanted} - _present(directory))
    if missing:
        raise DataError(f"these projects have no manifest yet: {', '.join(missing)}")
    return {repo: manifest_for(repo, directory).content for repo in wanted}


def _present(directory: Path) -> set[str]:
    return {path.name for path in directory.glob("*.yaml")}


def _read(text: str, name: str) -> Manifest:
    try:
        return Manifest.from_yaml(text)
    except Exception:
        # Wide on purpose: the parser of YAML has errors of its own. Their texts quote the file.
        pass
    raise DataError(f"{name} is not a valid manifest")
