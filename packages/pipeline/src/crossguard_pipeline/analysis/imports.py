"""Static import closure of a checkout: which Python files a production module
can reach by import (spec 5.2 step 2, "imported by a production module").

Every ``.py`` and ``.pyi`` file under the root is read and its imports are
resolved to files of the same tree. Source roots are unknown, so a module name
matches every file whose module path ends with that name: ``import utils``
reaches every ``**/utils.py``. Importing ``a.b.c`` also reaches the files
named ``a`` and ``a.b`` (the parent packages). The answer therefore
over-approximates, which is the intended direction.

Followed: ``import x``, ``from x import y`` (absolute and relative), and
``__import__`` / ``importlib.import_module`` called with a string literal.
A file CPython cannot parse, or one cut at ``max_bytes``, still contributes
its ``import`` and ``from ... import`` lines through a line pattern.

Gap: a dynamic import whose name is not a literal (``import_module(name)``)
is not followed.

The tree is pull-request content. The walk does not follow directory
symlinks, a file is opened with ``O_NOFOLLOW | O_NONBLOCK`` so a symlink is
refused and a FIFO cannot block, only a regular file (``fstat``) is read, and
at most ``max_bytes`` bytes of it.
"""

from __future__ import annotations

import ast
import os
import re
import stat
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .pysource import parse_module

_SUFFIXES = (".py", ".pyi")
_SKIP_DIRS = frozenset({".git"})
_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_CHUNK = 1 << 20

_IMPORT_LINE = re.compile(r"^[ \t]*import[ \t]+([^\r\n#;]+)", re.MULTILINE)
_FROM_LINE = re.compile(
    r"^[ \t]*from[ \t]+(\.*)[ \t]*([\w.]*)[ \t]+import[ \t]+\(?([^\r\n#;]*)", re.MULTILINE
)
_NAME = re.compile(r"[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)*")

Name = tuple[str, ...]


@dataclass(frozen=True)
class ImportGraph:
    """Python files of a tree and, for each, the files its imports reach.

    Paths are repository-relative POSIX paths.
    """

    files: frozenset[str]
    edges: Mapping[str, frozenset[str]] = field(hash=False)

    def production_closure(self, is_production: Callable[[str], bool]) -> frozenset[str]:
        """Every file reachable by import from a file ``is_production`` accepts,
        the start files included."""
        start = [path for path in sorted(self.files) if is_production(path)]
        seen: set[str] = set(start)
        queue = deque(start)
        while queue:
            current = queue.popleft()
            for nxt in self.edges.get(current, frozenset()):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        return frozenset(seen)


def _read_capped(path: str, max_bytes: int) -> tuple[bytes, bool] | None:
    """At most ``max_bytes`` bytes of a regular file and whether it was cut;
    None when it is not a regular file reached without a symlink."""
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(_CHUNK, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        return data[:max_bytes], True
    return data, False


def module_parts(rel: str) -> Name:
    """The dotted module path of a repository-relative file, from the root:
    ``app/auth/deps.py`` is ``("app", "auth", "deps")`` and a package's
    ``__init__.py`` names the package."""
    stem = rel.rsplit(".", 1)[0]
    parts = tuple(stem.split("/"))
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return parts


def package_of(rel: str) -> Name:
    """The package a file's relative imports start from: its directory."""
    parts = tuple(rel.split("/"))[:-1]
    return parts


def relative_base(package: Name, level: int) -> Name:
    """The package ``level`` dots name from inside ``package``."""
    if level <= 1:
        return package
    drop = level - 1
    return package[: max(0, len(package) - drop)]


def _dotted(text: str) -> Name:
    return tuple(part for part in text.split(".") if part)


def _literal_call_name(node: ast.Call) -> tuple[str, str | None] | None:
    func = node.func
    if isinstance(func, ast.Name):
        callee = func.id
    elif isinstance(func, ast.Attribute):
        callee = func.attr
    else:
        return None
    if callee == "__import__":
        if not isinstance(func, ast.Name):
            return None
    elif callee != "import_module":
        return None
    if not node.args:
        return None
    first = node.args[0]
    if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
        return None
    package: str | None = None
    for keyword in node.keywords:
        if (
            keyword.arg == "package"
            and isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, str)
        ):
            package = keyword.value.value
    if package is None and len(node.args) > 1:
        second = node.args[1]
        if (
            callee == "import_module"
            and isinstance(second, ast.Constant)
            and isinstance(second.value, str)
        ):
            package = second.value
    return first.value, package


def _names_from_tree(tree: ast.Module, package: Name) -> list[Name]:
    names: list[Name] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(_dotted(alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = _dotted(node.module or "")
            base = relative_base(package, node.level) + module if node.level else module
            names.append(base)
            names.extend(base + _dotted(alias.name) for alias in node.names if alias.name != "*")
        elif isinstance(node, ast.Call):
            found = _literal_call_name(node)
            if found is None:
                continue
            target, anchor = found
            level = len(target) - len(target.lstrip("."))
            module = _dotted(target)
            if level:
                origin = _dotted(anchor) if anchor is not None else package
                names.append(relative_base(origin, level) + module)
            else:
                names.append(module)
    return names


def _names_from_lines(text: str, package: Name) -> list[Name]:
    names: list[Name] = []
    for match in _IMPORT_LINE.finditer(text):
        for item in match.group(1).split(","):
            found = _NAME.match(item.strip())
            if found is not None:
                names.append(_dotted(found.group(0)))
    for match in _FROM_LINE.finditer(text):
        level = len(match.group(1))
        module = _dotted(match.group(2))
        base = relative_base(package, level) + module if level else module
        names.append(base)
        for item in match.group(3).replace(")", " ").split(","):
            found = _NAME.match(item.strip())
            if found is not None:
                names.append(base + _dotted(found.group(0)))
    return names


def _python_files(root: Path) -> Iterable[tuple[str, str]]:
    """(absolute path, repository-relative path) of every candidate file."""
    root_text = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(root_text, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for name in sorted(filenames):
            if not name.endswith(_SUFFIXES):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root_text).replace(os.sep, "/")
            yield full, rel


def build_import_graph(root: Path, *, max_bytes: int) -> ImportGraph:
    """The import graph of every Python file under ``root``."""
    imported: dict[str, list[Name]] = {}
    index: dict[Name, set[str]] = {}
    for full, rel in _python_files(root):
        read = _read_capped(full, max_bytes)
        if read is None:
            continue
        data, truncated = read
        package = package_of(rel)
        tree = None if truncated else parse_module(data)
        if tree is not None:
            imported[rel] = _names_from_tree(tree, package)
        else:
            imported[rel] = _names_from_lines(data.decode("utf-8", "replace"), package)
        parts = module_parts(rel)
        for start in range(len(parts)):
            index.setdefault(parts[start:], set()).add(rel)
    edges: dict[str, frozenset[str]] = {}
    for rel, names in imported.items():
        reached: set[str] = set()
        for name in names:
            for end in range(1, len(name) + 1):
                reached.update(index.get(name[:end], ()))
        reached.discard(rel)
        edges[rel] = frozenset(reached)
    return ImportGraph(files=frozenset(imported), edges=edges)
