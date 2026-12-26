"""The head commit's files as the corroboration stage reads them: each at most once."""

from __future__ import annotations

from typing import Final

from crossguard_contracts import Manifest

from ..analysis.pysource import Scope, is_python_file, scope_spans, split_lines
from ..reasons.dispatch import read_module
from ..scanning.fs import read_regular, validate_repo_path
from ..types import ReviewContext

_SNIFF_BYTES: Final = 256


class HeadFiles:
    """Files of the head checkout, read once each; a refusal is remembered too.

    Anchors: a caller asks only for a path that code holds, a file of an
    envelope's ``given_material`` or the file of a finding of the run;
    ``read_regular`` walks the path without following a symlink and reads
    from the descriptor it checked; the size cap is
    ``gate.limits.max_file_bytes`` of the default branch's manifest (the
    contract's default without one). The pull request writes the bytes that
    come back and none of the three.

    The lines are counted as the verify stage's input builder counts them, so
    a line number of ``given_material`` names the same line here.
    """

    def __init__(self, ctx: ReviewContext) -> None:
        self._root = ctx.head_dir
        self._max_bytes = (ctx.manifest or Manifest()).gate.limits.max_file_bytes
        self._data: dict[str, bytes | None] = {}
        self._lines: dict[str, tuple[str, ...] | None] = {}
        self._definitions: dict[str, tuple[Scope, ...]] = {}

    def _read(self, path: str) -> bytes | None:
        if self._root is None or not validate_repo_path(path):
            return None
        try:
            return read_regular(self._root, path, max_bytes=self._max_bytes)
        except OSError:
            return None

    def data(self, path: str) -> bytes | None:
        """The file's bytes, or ``None`` when there is no checkout, the path is
        not a repository-relative one, or the file is not a regular file of at
        most the size cap reached without a symlink."""
        if path not in self._data:
            self._data[path] = self._read(path)
        return self._data[path]

    def python(self, path: str) -> bool:
        """Whether the file is read as Python: by its name, or by its first
        line when the name has no suffix. False for a file that cannot be read."""
        data = self.data(path)
        return data is not None and is_python_file(path, data[:_SNIFF_BYTES])

    def lines(self, path: str) -> tuple[str, ...] | None:
        """The file's lines, without their line ends, or ``None`` when it
        cannot be read or is not UTF-8 text.

        A Python file is split as Python splits it; any other file on ``\\n``
        only, and a carriage return that ends such a line is removed.
        """
        if path not in self._lines:
            data = self.data(path)
            python = self.python(path)
            self._lines[path] = None if data is None else _text_lines(data, python=python)
        return self._lines[path]

    def definitions(self, path: str) -> tuple[Scope, ...]:
        """Every function, method and class of a Python file, from its syntax
        tree; empty for any other file.

        Empty also for a file that ``read_module`` refuses: one CPython cannot
        parse, one that declares another encoding than UTF-8 and one with a
        lone carriage return. In the last two the tree could hold a definition,
        or a line number, that the text a model was shown does not have.
        """
        if path not in self._definitions:
            module = read_module(self.data(path)) if self.python(path) else None
            self._definitions[path] = () if module is None else scope_spans(module)
        return self._definitions[path]


def _text_lines(data: bytes, *, python: bool) -> tuple[str, ...] | None:
    if b"\x00" in data:
        return None
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return tuple(
        line.decode("utf-8").removesuffix("\r") for line in split_lines(data, python=python)
    )
