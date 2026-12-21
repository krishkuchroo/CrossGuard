"""Direct dependencies a pull request adds (D-23, ``new_direct_dependency``).

A name counts when it is declared directly at the head, in a changed
declaration file, and in none of those files at the merge base. Names are
normalised per PEP 503, so ``Requests_Lib`` and ``requests-lib`` are one name,
and moving a name between two changed declaration files adds nothing.

Declaration files (by name only): ``pyproject.toml`` (``project.dependencies``,
``project.optional-dependencies``, ``dependency-groups`` string entries,
``tool.poetry`` ``dependencies``, ``dev-dependencies`` and
``group.*.dependencies``, ``python`` excluded), ``setup.cfg`` (``[options]
install_requires``, ``[options.extras_require]``), ``setup.py`` (literal
``install_requires`` and ``extras_require`` of a ``setup(...)`` call),
``Pipfile`` (``[packages]``, ``[dev-packages]``), ``requirements*.txt``,
``requirements/*.txt`` and any ``*.in``. Lockfiles (``LOCKFILES``) are never
declaration files, so lockfile-only churn adds nothing.

Requirement lines: comments, blank lines and options are skipped; ``name @
url``, ``#egg=name`` and a leading name are read. ``-r`` and ``-c`` includes
are not followed (stated gap). Every value or file the reader cannot read
yields a code-written sentinel entry ``<unreadable:...>`` (a digest of the
content, or of the path when the file cannot be read at all), so an
unreadable head entry absent from the merge base fires (toward escalation).
None of these names reach a ``Finding``.
"""

from __future__ import annotations

import ast
import configparser
import re
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Final, cast

from ..scanning.findings import digest_text
from ..scanning.fs import read_regular, validate_repo_path
from ..types import ReviewContext

LOCKFILES: Final = frozenset({"uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock"})
_NAME: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_EGG: Final = re.compile(r"[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)")
_AFTER_NAME: Final = re.compile(r"\s*(?:$|[\[(<>=!~;@,\s])")
_INLINE_COMMENT: Final = re.compile(r"\s+#.*$")
_POETRY_TABLES: Final = ("dependencies", "dev-dependencies")


def normalise(name: str) -> str:
    """The PEP 503 normalised form of a project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def unreadable(content: str) -> str:
    """The sentinel entry for content the reader could not read."""
    return "<unreadable:" + digest_text(content) + ">"


def is_declaration_file(path: str) -> bool:
    """Whether ``path`` names a file that declares direct dependencies."""
    parts = path.split("/")
    name = parts[-1]
    if name in LOCKFILES:
        return False
    if name in ("pyproject.toml", "setup.cfg", "setup.py", "Pipfile"):
        return True
    if name.startswith("requirements") and name.endswith(".txt"):
        return True
    if name.endswith(".in"):
        return True
    return len(parts) >= 2 and parts[-2] == "requirements" and name.endswith(".txt")


def requirement_name(text: str) -> str | None:
    """The normalised project name of one requirement string; None for an
    empty string, a sentinel when no name can be read."""
    stripped = text.strip()
    if not stripped:
        return None
    egg = _EGG.search(stripped)
    if egg is not None:
        return normalise(egg.group(1))
    match = _NAME.match(stripped)
    if match is None or _AFTER_NAME.match(stripped, match.end()) is None:
        return unreadable(stripped)
    return normalise(match.group(0))


def _requirement_lines(text: str) -> Iterable[str]:
    joined = re.sub(r"\\\r?\n", " ", text)
    for raw in joined.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            egg = _EGG.search(line)
            if line.startswith(("-e", "--editable")) and egg is not None:
                yield egg.group(0)
            continue  # options, -r / -c includes: not followed
        if _EGG.search(line) is None:
            line = _INLINE_COMMENT.sub("", line)
        yield line


def _names(entries: Iterable[str]) -> set[str]:
    found: set[str] = set()
    for entry in entries:
        name = requirement_name(entry)
        if name is not None:
            found.add(name)
    return found


def _strings(value: object) -> Iterable[str] | None:
    """The entries of a TOML array of requirement strings; non-strings skipped."""
    if not isinstance(value, list):
        return None
    return [item for item in cast("list[object]", value) if isinstance(item, str)]


def _table(value: object) -> dict[str, object] | None:
    return cast("dict[str, object]", value) if isinstance(value, dict) else None


def _keys(value: object) -> set[str]:
    table = _table(value)
    if table is None:
        return set()
    return {normalise(key) for key in table if key.lower() != "python"}


def _list_values(table: dict[str, object] | None, text: str) -> set[str]:
    found: set[str] = set()
    if table is None:
        return found
    for key, value in table.items():
        entries = _strings(value)
        if entries is None:
            found.add(unreadable(f"{text}:{key}"))
            continue
        found |= _names(entries)
    return found


def _pyproject(text: str) -> set[str]:
    data = tomllib.loads(text)
    found: set[str] = set()
    project = _table(data.get("project"))
    if project is not None:
        if "dependencies" in project:
            entries = _strings(project["dependencies"])
            found |= _names(entries) if entries is not None else {unreadable(text)}
        found |= _list_values(_table(project.get("optional-dependencies")), text)
    found |= _list_values(_table(data.get("dependency-groups")), text)
    tool = _table(data.get("tool"))
    poetry = _table(tool.get("poetry")) if tool is not None else None
    if poetry is not None:
        for name in _POETRY_TABLES:
            found |= _keys(poetry.get(name))
        groups = _table(poetry.get("group"))
        for group in (groups or {}).values():
            table = _table(group)
            if table is not None:
                found |= _keys(table.get("dependencies"))
    return found


def _pipfile(text: str) -> set[str]:
    data = tomllib.loads(text)
    return _keys(data.get("packages")) | _keys(data.get("dev-packages"))


def _setup_cfg(text: str) -> set[str]:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(text)
    found: set[str] = set()
    values: list[str] = []
    if parser.has_option("options", "install_requires"):
        values.append(parser.get("options", "install_requires"))
    if parser.has_section("options.extras_require"):
        values.extend(value for _, value in parser.items("options.extras_require"))
    for value in values:
        if value.strip().startswith("file:"):
            found.add(unreadable(value))
            continue
        found |= _names(_requirement_lines(value))
    return found


def _literal_strings(node: ast.expr) -> list[str] | None:
    if not isinstance(node, ast.List | ast.Tuple | ast.Set):
        return None
    out: list[str] = []
    for item in node.elts:
        if not (isinstance(item, ast.Constant) and isinstance(item.value, str)):
            return None
        out.append(item.value)
    return out


def _setup_py(text: str) -> set[str]:
    module = ast.parse(text)
    found: set[str] = set()
    for node in ast.walk(module):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if name != "setup":
            continue
        for keyword in node.keywords:
            if keyword.arg == "install_requires":
                entries = _literal_strings(keyword.value)
                found |= _names(entries) if entries is not None else {unreadable(text)}
            elif keyword.arg == "extras_require":
                value = keyword.value
                if not isinstance(value, ast.Dict):
                    found.add(unreadable(text))
                    continue
                for item in value.values:
                    entries = _literal_strings(item)
                    found |= _names(entries) if entries is not None else {unreadable(text)}
            elif keyword.arg is None:
                found.add(unreadable(text))  # **kwargs may carry install_requires
    return found


def declared_names(path: str, data: bytes) -> frozenset[str]:
    """The normalised names ``path`` declares directly, sentinels included
    for anything that cannot be read."""
    name = path.rsplit("/", 1)[-1]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return frozenset({unreadable(data.decode("utf-8", "replace"))})
    try:
        if name == "pyproject.toml":
            found = _pyproject(text)
        elif name == "Pipfile":
            found = _pipfile(text)
        elif name == "setup.cfg":
            found = _setup_cfg(text)
        elif name == "setup.py":
            found = _setup_py(text)
        else:
            found = _names(_requirement_lines(text))
    except (tomllib.TOMLDecodeError, configparser.Error, SyntaxError, ValueError, RecursionError):
        return frozenset({unreadable(text)})
    return frozenset(found)


def _read(root: Path | None, path: str, max_bytes: int) -> bytes | None:
    if root is None:
        return None
    try:
        return read_regular(root, path, max_bytes=max_bytes)
    except OSError:
        return None


def new_direct_dependencies(ctx: ReviewContext, max_bytes: int) -> frozenset[str]:
    """Names declared at the head and not at the merge base, over the changed
    declaration files (the previous path of a rename on the base side; a
    removed file contributes its base side only). A head file that cannot be
    read contributes a sentinel; a merge-base file that cannot be read, or no
    merge-base checkout, contributes nothing."""
    head: set[str] = set()
    base: set[str] = set()
    for changed in ctx.changed_files:
        path = changed.path
        if changed.status != "removed" and validate_repo_path(path) and is_declaration_file(path):
            data = _read(ctx.head_dir, path, max_bytes)
            if data is None:
                head.add(unreadable("file:" + path))
            else:
                head |= declared_names(path, data)
        previous = changed.previous_path or path
        if (
            changed.status != "added"
            and validate_repo_path(previous)
            and is_declaration_file(previous)
        ):
            data = _read(ctx.merge_base_dir, previous, max_bytes)
            if data is not None:
                base |= declared_names(previous, data)
    return frozenset(head - base)
