"""Validate the tar a caller posts to ``/v1/build`` and assemble the context the launcher builds.

The caller supplies two source trees and, optionally, a list of dependency files to install.
Everything else in the build context is the launcher's own: the Dockerfile comes from
``dockerfile.render_dockerfile`` and ``runner.py`` is read from this package.

Accepted archive: an uncompressed tar whose members are all under ``src/`` or ``default/``
(regular files, directories, and relative symbolic links that stay inside their own tree),
plus at most one top-level member, ``build.json``::

    {"dependency_files": [{"tree": "default" | "head", "path": "requirements.txt"}]}

Anything else (a ``Dockerfile``, a ``runner.py``, an absolute or ``..`` path, a hard link, a
device file, a link leaving its tree, a member beneath a link, a second ``build.json``, an
unknown key) is refused before any container runtime call. Errors carry a short reason code
only, never a member name or content.

The bearer token and this validation are the boundary. Dependency installs still run with
network during the build (see ``dockerfile.py``); that residual is stated, not removed here.
"""

from __future__ import annotations

import io
import json
import posixpath
import tarfile
from functools import cache
from importlib import resources
from pathlib import PurePosixPath
from typing import Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .dockerfile import (
    MAX_DEPENDENCY_FILES,
    DependencyFile,
    check_dependency_path,
    render_dockerfile,
)

MAX_MEMBERS: Final = 100_000
MAX_BUILD_JSON_BYTES: Final = 16_384
TREES: Final = ("src", "default")
_TREE_FOR_DEPENDENCY: Final = {"head": "src", "default": "default"}


class BuildContextError(Exception):
    """The posted archive was refused. ``reason`` is a fixed code; nothing else is carried."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class BuildSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    dependency_files: tuple[DependencyFile, ...] = Field(
        default=(), max_length=MAX_DEPENDENCY_FILES
    )


@cache
def runner_source() -> bytes:
    """The runner module's source, read from this package."""
    return resources.files("crossguard_sandbox").joinpath("runner.py").read_bytes()


def _clean_name(name: str) -> tuple[str, ...]:
    if not name or "\\" in name or "\x00" in name or name.startswith("/"):
        raise BuildContextError("bad_member_name")
    parts = PurePosixPath(name).parts
    if not parts or "/".join(parts) != name.removesuffix("/") or ".." in parts or "." in parts:
        raise BuildContextError("bad_member_name")
    return parts


def _link_stays_inside(parts: tuple[str, ...], target: str) -> bool:
    """A symbolic link target must be relative, with ``..`` only as a leading run, and resolve
    (lexically) to a place inside the link's own tree."""
    if not target or target.startswith("/") or "\\" in target or "\x00" in target:
        return False
    segments = target.split("/")
    seen_plain = False
    for segment in segments:
        if segment in ("", "."):
            continue
        if segment == "..":
            if seen_plain:
                return False
        else:
            seen_plain = True
    resolved = posixpath.normpath(posixpath.join("/".join(parts[:-1]), target))
    tree = parts[0]
    return resolved == tree or resolved.startswith(tree + "/")


def _normalised(info: tarfile.TarInfo, name: str) -> tarfile.TarInfo:
    clean = tarfile.TarInfo(name)
    clean.mtime = 0
    clean.uid = clean.gid = 0
    clean.uname = clean.gname = ""
    if info.isdir():
        clean.type = tarfile.DIRTYPE
        clean.mode = 0o755
    elif info.issym():
        clean.type = tarfile.SYMTYPE
        clean.mode = 0o777
        clean.linkname = info.linkname
    else:
        clean.type = tarfile.REGTYPE
        clean.mode = 0o755 if info.mode & 0o111 else 0o644
        clean.size = info.size
    return clean


def _read_spec(raw: bytes) -> BuildSpec:
    try:
        return BuildSpec.model_validate(json.loads(raw))
    except (ValueError, ValidationError, RecursionError):
        raise BuildContextError("bad_build_json") from None


def assemble_context(body: bytes, *, base_image: str, max_bytes: int) -> bytes:
    """Validate ``body`` and return the tar the launcher builds: the two trees, a Dockerfile
    and ``runner.py``. Raises ``BuildContextError`` for anything outside the accepted shape."""
    out = io.BytesIO()
    spec_raw: bytes | None = None
    files: set[tuple[str, ...]] = set()
    links: set[tuple[str, ...]] = set()
    dirs: set[tuple[str, ...]] = set()
    seen: set[tuple[str, ...]] = set()
    total = 0
    try:
        with (
            tarfile.open(fileobj=io.BytesIO(body), mode="r:") as source,
            tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as sink,
        ):
            count = 0
            for info in source:
                count += 1
                if count > MAX_MEMBERS:
                    raise BuildContextError("too_many_members")
                parts = _clean_name(info.name)
                if parts in seen:
                    raise BuildContextError("duplicate_member")
                seen.add(parts)
                if parts == ("build.json",):
                    if not info.isreg() or info.size > MAX_BUILD_JSON_BYTES:
                        raise BuildContextError("bad_build_json")
                    handle = source.extractfile(info)
                    if handle is None:
                        raise BuildContextError("bad_build_json")
                    spec_raw = handle.read(MAX_BUILD_JSON_BYTES + 1)
                    continue
                if parts[0] not in TREES:
                    raise BuildContextError("member_outside_trees")
                if len(parts) == 1 and not info.isdir():
                    raise BuildContextError("tree_not_a_directory")
                if any(parts[:i] in links for i in range(1, len(parts))):
                    raise BuildContextError("member_beneath_link")
                name = "/".join(parts)
                if info.isdir():
                    dirs.add(parts)
                    sink.addfile(_normalised(info, name))
                elif info.isreg():
                    total += info.size
                    if total > max_bytes:
                        raise BuildContextError("too_large")
                    handle = source.extractfile(info)
                    if handle is None:
                        raise BuildContextError("bad_member")
                    files.add(parts)
                    sink.addfile(_normalised(info, name), handle)
                elif info.issym():
                    if len(parts) < 2 or not _link_stays_inside(parts, info.linkname):
                        raise BuildContextError("link_leaves_tree")
                    links.add(parts)
                    sink.addfile(_normalised(info, name))
                else:
                    raise BuildContextError("bad_member_type")
            for member in files | dirs | links:
                if any(member[:i] in links for i in range(1, len(member))):
                    raise BuildContextError("member_beneath_link")
            spec = _read_spec(spec_raw) if spec_raw is not None else BuildSpec()
            for tree in TREES:
                if not any(p[0] == tree for p in files | dirs | links):
                    raise BuildContextError("missing_tree")
            for dependency in spec.dependency_files:
                try:
                    check_dependency_path(dependency.path)
                except ValueError:
                    raise BuildContextError("bad_build_json") from None
                target = (_TREE_FOR_DEPENDENCY[dependency.tree], *dependency.path.split("/"))
                if target not in files:
                    raise BuildContextError("dependency_file_missing")
            dockerfile = render_dockerfile(base_image, spec.dependency_files).encode("utf-8")
            for name, content in (("Dockerfile", dockerfile), ("runner.py", runner_source())):
                entry = tarfile.TarInfo(name)
                entry.size = len(content)
                entry.mode = 0o644
                entry.mtime = 0
                sink.addfile(entry, io.BytesIO(content))
    except BuildContextError:
        raise
    except (tarfile.TarError, EOFError, OSError):
        raise BuildContextError("bad_archive") from None
    return out.getvalue()
