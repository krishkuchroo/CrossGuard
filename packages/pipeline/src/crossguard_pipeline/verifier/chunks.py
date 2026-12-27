"""Splitting one run's input into requests of whole files (spec 5.2 step 5).

An input that is over the byte limit is split by file and never cut: a chunk
holds whole files and the findings in them, and every chunk carries the fixed
parts. A file whose own lines do not fit a request is left out whole.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Final

from .material import Material, removed_size
from .prompt import (
    FileLines,
    FileState,
    FindingEntry,
    InputParts,
    entry_bytes,
    file_bytes,
    findings_bytes,
    fixed_bytes,
)


@dataclass(frozen=True)
class Chunk:
    """The input of one request, and its size in UTF-8 bytes once rendered."""

    parts: InputParts
    size: int


@dataclass(frozen=True)
class ChunkPlan:
    """``chunks`` in sending order. ``left_out`` has one entry for each file
    that does not fit a request alone, with the findings in it. ``held_back``
    names the files of which not every removed line is shown."""

    chunks: tuple[Chunk, ...]
    left_out: tuple[Chunk, ...]
    held_back: tuple[str, ...] = ()


class _Open:
    """The chunk that is being filled."""

    def __init__(self, material: Material) -> None:
        self._fixed = material.fixed
        self._fixed_bytes = fixed_bytes(material.fixed)
        self.files: list[FileLines] = []
        self.findings: list[FindingEntry] = []
        self._file_bytes = 0
        self._entry_bytes = 0

    def size_with(self, file_size: int, entry_sizes: list[int]) -> int:
        """Bytes of this chunk if one more file and its findings were added."""
        entries = findings_bytes(
            self._entry_bytes + sum(entry_sizes), len(self.findings) + len(entry_sizes)
        )
        return self._fixed_bytes + entries + self._file_bytes + file_size

    def add(
        self, file: FileLines, findings: list[FindingEntry], file_size: int, entry_sizes: list[int]
    ) -> None:
        self.files.append(file)
        self.findings.extend(findings)
        self._file_bytes += file_size
        self._entry_bytes += sum(entry_sizes)

    def close(self) -> Chunk:
        parts = InputParts(
            fixed=self._fixed, findings=tuple(self.findings), files=tuple(self.files)
        )
        chunk = Chunk(parts=parts, size=self.size_with(0, []))
        self.files, self.findings = [], []
        self._file_bytes = self._entry_bytes = 0
        return chunk


_RANKS: Final = (-1, 0, 1, 2, 3)
"""First only how much each file lost, then its lines by their rank."""


def _add_removals(
    material: Material, chunks: list[Chunk], limit: int, removed_limit: int
) -> tuple[str, ...]:
    """Put what files lost into the room the chunks have left, in place, and
    say of which files not every removed line is shown.

    A file without head lines, such as a deleted one, gets a block, in the first
    chunk with room for it or in a new one at the end. Then the lines are
    added rank by rank over all files (``Removal.shown``), so that a guard one
    file lost is shown before a comment of another. A later rank takes no line
    back. The removed lines of one chunk take at most ``removed_limit`` bytes.
    """
    files = [list(chunk.parts.files) for chunk in chunks]
    sizes = [chunk.size for chunk in chunks]
    placed = {f.path: (n, k) for n, held in enumerate(files) for k, f in enumerate(held)}
    empty = _Open(material).close()
    for removal in material.removals:
        if removal.path in placed or removal.state is FileState.CHANGED:
            continue
        _, withheld = removal.shown(0, _RANKS[0])
        block = FileLines(removal.path, (), (), withheld=withheld, state=removal.state)
        size = file_bytes(block)
        index = next((n for n, used in enumerate(sizes) if used + size <= limit), len(sizes))
        if index == len(sizes):
            if empty.size + size > limit:
                continue
            chunks.append(empty)
            files.append([])
            sizes.append(empty.size)
        placed[removal.path] = (index, len(files[index]))
        files[index].append(block)
        sizes[index] += size
    lost = [0] * len(files)
    left: dict[str, int | None] = {removal.path: None for removal in material.removals}
    for rank in _RANKS:
        for removal in material.removals:
            if removal.path not in placed:
                continue
            index, place = placed[removal.path]
            file = files[index][place]
            bare = replace(file, removed=(), withheld=0)
            others = sizes[index] - file_bytes(file)
            room = limit - others - file_bytes(bare)
            free = removed_limit - lost[index] + _removed_bytes(file)
            # First as if everything fits, and then with room for the notes.
            for reserved in (0, _NOTES_BYTES):
                runs, withheld = removal.shown(max(0, min(free, room - reserved)), rank)
                changed = replace(bare, removed=runs, withheld=withheld)
                size = others + file_bytes(changed)
                if size <= limit and _lines(changed) >= _lines(file):
                    files[index][place], sizes[index] = changed, size
                    lost[index] = removed_limit - free + _removed_bytes(changed)
                    left[removal.path] = withheld
                    break
    for index, chunk in enumerate(chunks):
        parts = replace(chunk.parts, files=tuple(files[index]))
        chunks[index] = Chunk(parts=parts, size=sizes[index])
    return tuple(path for path, withheld in left.items() if withheld != 0)


def _lines(file: FileLines) -> int:
    return sum(len(run.texts) for run in file.removed)


def _removed_bytes(file: FileLines) -> int:
    return sum(removed_size(text) for run in file.removed for text in run.texts)


_NOTES_BYTES: Final = 120
"""More than the lines in square brackets of one file take."""


def plan_chunks(material: Material, limit: int, *, removed_limit: int | None = None) -> ChunkPlan:
    """Chunks of whole files, each at most ``limit`` UTF-8 bytes once rendered.

    Files are taken in sorted path order and a chunk is filled until the next
    file does not fit. A file is left out when the fixed parts, its findings
    and its lines alone are over ``limit``. Sizes are measured with the
    placeholder delimiter, which is as long as a real one.

    Anchor: the caller's ``limit`` is the default branch manifest's (the
    contract's default without one), and the order is the sorted path. Nothing
    in a pull request chooses which chunk a file lands in except the file's
    own path and size, and no line of the head is cut to make it fit.

    What files lost comes after that and changes none of it (``_add_removals``):
    the chunks of the head are the ones a plan without removals would have, and
    a chunk that holds nothing but deleted files stands after them. Without a
    chunk of the head there is none, since a claim could cite no line. With
    ``removed_limit`` the removed lines of one chunk take at most so many bytes.
    """
    by_file: dict[str, list[FindingEntry]] = {}
    for entry in material.findings:
        by_file.setdefault(entry.file, []).append(entry)
    chunks: list[Chunk] = []
    left_out: list[Chunk] = []
    current = _Open(material)
    alone = _Open(material)
    for file in material.files:
        findings = by_file.get(file.path, [])
        file_size = file_bytes(file)
        entry_sizes = [entry_bytes(entry) for entry in findings]
        if alone.size_with(file_size, entry_sizes) > limit:
            alone.add(file, findings, file_size, entry_sizes)
            left_out.append(alone.close())
            continue
        if current.files and current.size_with(file_size, entry_sizes) > limit:
            chunks.append(current.close())
        current.add(file, findings, file_size, entry_sizes)
    if current.files:
        chunks.append(current.close())
    if chunks:
        held_back = _add_removals(
            material, chunks, limit, limit if removed_limit is None else removed_limit
        )
    else:
        held_back = tuple(r.path for r in material.removals if r.lines or not r.known)
    return ChunkPlan(chunks=tuple(chunks), left_out=tuple(left_out), held_back=held_back)
