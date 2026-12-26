"""Splitting one run's input into requests of whole files (spec 5.2 step 5).

An input that is over the byte limit is split by file and never cut: a chunk
holds whole files and the findings in them, and every chunk carries the fixed
parts. A file whose own lines do not fit a request is left out whole.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from .material import Material, withheld
from .prompt import (
    FileLines,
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
    that does not fit a request alone, with the findings in it. ``cut`` names the
    files that fit only without the text of their removed lines."""

    chunks: tuple[Chunk, ...]
    left_out: tuple[Chunk, ...]
    cut: tuple[str, ...] = ()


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


def plan_chunks(material: Material, limit: int) -> ChunkPlan:
    """Chunks of whole files, each at most ``limit`` UTF-8 bytes once rendered.

    Files are taken in sorted path order and a chunk is filled until the next
    file does not fit. A file is left out when the fixed parts, its findings
    and its lines alone are over ``limit``; before that, the text of its
    removed lines is held back, so that they never cost a line of the head.
    Sizes are measured with the placeholder delimiter, which is as long as a
    real one.

    Anchor: the caller's ``limit`` is the default branch manifest's (the
    contract's default without one), and the order is the sorted path. Nothing
    in a pull request chooses which chunk a file lands in except the file's
    own path and size, and no line of the head is cut to make it fit.
    """
    by_file: dict[str, list[FindingEntry]] = {}
    for entry in material.findings:
        by_file.setdefault(entry.file, []).append(entry)
    chunks: list[Chunk] = []
    left_out: list[Chunk] = []
    cut: list[str] = []
    current = _Open(material)
    alone = _Open(material)
    for file in material.files:
        findings = by_file.get(file.path, [])
        file_size = file_bytes(file)
        entry_sizes = [entry_bytes(entry) for entry in findings]
        shows_removed = any(run.texts is not None for run in file.removed)
        if shows_removed and alone.size_with(file_size, entry_sizes) > limit:
            file = replace(file, removed=withheld(file.removed))
            file_size = file_bytes(file)
            cut.append(file.path)
        if alone.size_with(file_size, entry_sizes) > limit:
            alone.add(file, findings, file_size, entry_sizes)
            left_out.append(alone.close())
            continue
        if current.files and current.size_with(file_size, entry_sizes) > limit:
            chunks.append(current.close())
        current.add(file, findings, file_size, entry_sizes)
    if current.files:
        chunks.append(current.close())
    return ChunkPlan(chunks=tuple(chunks), left_out=tuple(left_out), cut=tuple(cut))
