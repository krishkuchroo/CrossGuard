"""What Gitleaks is handed: no name and no first bytes keep a file from being
read, and only a real archive is reported as not scanned."""

from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import re
import tarfile
import tomllib
import unicodedata
import zipfile
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import Finding, FindingClass, FindingKind, Novelty
from crossguard_pipeline import PullRequestRef, ReviewContext
from crossguard_pipeline.scanning.execute import run_scanner
from crossguard_pipeline.scanning.findings import digest_bytes, fingerprint
from crossguard_pipeline.scanning.gitleaks import rewrite_gitleaksignore
from crossguard_pipeline.scanning.handover import (
    ARCHIVE,
    NOT_HANDED_OVER,
    Copy,
    hand_over,
    is_archive,
    named_like_archive,
)
from crossguard_pipeline.scanning.model import TOOL_PINS, ScanConfig, Scanner, Side, Target
from crossguard_pipeline.scanning.runner import RunResult, SubprocessRunner, ToolCall
from crossguard_pipeline.stages.scan import assemble_scan, scan_one
from crossguard_pipeline.types import ChangedFile, ScanResult
from crossguard_testkit.fixtures import load_webhook

TOKEN = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ" + "5rS7tU9vW1xY3zA5"
LINE = f'k = "{TOKEN}"\n'
SECRET = f"a = 1\nb = 2\n{LINE}".encode()
CLEAN = b"a = 1\nb = 2\n"


def _zip(text: bytes = SECRET, name: str = "a.py", comment: bytes = b"") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, text)
        archive.comment = comment
    return out.getvalue()


def _tar(form: int) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=form) as archive:
        info = tarfile.TarInfo("a.py")
        info.size = len(SECRET)
        archive.addfile(info, io.BytesIO(SECRET))
    return out.getvalue()


ARCHIVES = {
    "zip": _zip(),
    "an empty zip": b"PK\x05\x06" + bytes(18),
    "a zip after a script": b"#!/usr/bin/env python3\n" + _zip(),
    "gzip": gzip.compress(SECRET),
    "bzip2": bz2.compress(SECRET),
    "an empty bzip2": bz2.compress(b""),
    "xz": lzma.compress(SECRET),
    "lzma": lzma.compress(SECRET, format=lzma.FORMAT_ALONE),
    "lzma with a small dictionary": lzma.compress(
        SECRET, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 4_096}]
    ),
    "lzma of an unknown size": b"\x5d\x00\x00\x80\x00" + b"\xff" * 8 + b"rest",
    "a zip with a comment": _zip(comment=b"c" * 60_000),
    "a zip with a mark in its comment": b"#!/bin/sh\n" + _zip(comment=b"cPK\x05\x06"),
    "a zip with a mark after it": b"#!/bin/sh\n" + _zip() + b"PK\x05\x06",
    "a disk image": bytes(32_769) + b"CD001\x01",
    "ustar": _tar(tarfile.USTAR_FORMAT),
    "gnu tar": _tar(tarfile.GNU_FORMAT),
    "pax tar": _tar(tarfile.PAX_FORMAT),
    "zstandard": b"\x28\xb5\x2f\xfd\x04\x00rest",
    "7z": b"7z\xbc\xaf\x27\x1c\x00\x04rest",
    "rar": b"Rar!\x1a\x07\x01\x00rest",
    "lz4": b"\x04\x22\x4d\x18rest",
    "lzip": b"LZIP\x01\x0crest",
    "snappy": b"\xff\x06\x00\x00sNaPpYrest",
    "cab": b"MSCF\x00\x00\x00\x00rest",
    "ar": b"!<arch>\ndebian-binary",
}
TEXTS_LIKE_A_PROGRAM = {
    "MZ": b"MZ = 1\n",
    "BZh": b"BZh = 1\n",
    "BZh9": b"BZh9 = 1\n",
    "LZIP": b"LZIP = 1\n",
    "pdf": b"%PDF: 1\n",
    "a pdf after a mark": b"\xef\xbb\xbf%PDF: 1\n",
    "postscript": b"%!x\n",
    "sqlite": b"SQLite = 1\n",
    "flash": b"FWS = 1\n",
    "packed flash": b"CWS = 1\n",
    "cab": b"MSCF = 1\n",
    "ar": b"!<arch> = 1\n",
    "chrome": b"Cr24 = 1\n",
    "rtf": b"{\\rtf\n",
    "dex": b"dex\n",
    "elf": b"\x7fELF\n",
    "tar": b"#" * 256 + b"\nustar\n",
    "tar after one line in front": b"MZ" + b"#" * 253 + b"\nustar\n",
    "dicom": b"#" * 127 + b"\nDICM\n",
    "a disk image": b"#\n" * 17_408 + b"\nCD001\n",
    "a disk image after one line in front": (b"MZ" + b"#\n" * 18_431) + b"CD001\n",
    "a program after a long line": b"xx" + b"MZ" * 70_000 + b"\n",
}
PROGRAMS = {
    "a font": b"wOFF\x00\x01\x00\x00",
    "a newer font": b"wOF2\x00\x01\x00\x00",
    "an open font": b"OTTO\x00",
    "a game": b"NES\x1a\x00",
    "a table": b"PAR1\x00",
    "a program": b"\x7fELF\x00",
    "a web program": b"\x00asm\x01\x00\x00\x00",
    "a disk image, third mark": b"#\n" * 18_432 + b"\nCD001\x00",
    "a disk image, first mark": b"#\n" * 16_384 + b"\nCD0011",
}
ORDINARY = ["index.browser.js", "message.broker.ts", "x.target.py", "user.zipcode.ts"]
NAMES = [
    "conf.zip.py",
    "x.zip",
    "X.ZIP.py",
    "a/b.tar.gz",
    "m.br",
    "x.lz",
    "x.mz",
    "x.7z",
    *ORDINARY,
]
READ = ["zip.py", "a.zip/x.py", "b.tar.d/y.py", "x.lzx.py", "tar", "app/barrier.py", "x.tgz.py"]

_NAME = re.compile(r"\.(7z|br|bz2|gz|lz4|rar|s2|sz|tar|xz|zip|zst|zz)|\.(lz|mz)$", re.IGNORECASE)
_START = (
    *(b"MZ", b"BZh", b"LZIP", b"%PDF", b"\xef\xbb\xbf%PDF", b"%!", b"SQLi", b"FWS", b"CWS"),
    *(b"MSCF", b"!<arch>", b"Cr24", b"{\\rtf", b"dex\n", b"\x7fELF", b"PK\x03\x04", b"\x1f\x8b"),
    *(b"wOFF", b"wOF2", b"OTTO", b"NES\x1a", b"PAR1", b"\x00asm\x01\x00\x00\x00"),
)
_AT = (
    *((257, b"ustar"), (128, b"DICM"), (34, b"LP")),
    *((32_769, b"CD001"), (34_817, b"CD001"), (36_865, b"CD001")),
)


class _Gitleaks:
    """Reads and passes over what the pinned version does, finds ``TOKEN``, and
    goes by the ignore file and the allowlist of paths it is given."""

    def __call__(self, call: ToolCall) -> RunResult:
        if call.argv[1:] == ("version",):
            return RunResult(exit_code=0, stdout=TOOL_PINS["gitleaks"].encode("ascii") + b"\n")
        config = tomllib.loads(_flag(call, "--config").read_text(encoding="utf-8"))
        hidden = [path for entry in config.get("allowlists", []) for path in entry["paths"]]
        ignore = _flag(call, "--gitleaks-ignore-path") / ".gitleaksignore"
        ignored = ignore.read_bytes().split(b"\n") if ignore.exists() else []
        results: list[object] = []
        for path in sorted((call.cwd / "tree").rglob("*")):
            uri = path.relative_to(call.cwd).as_posix()
            if not path.is_file() or _NAME.search(path.name):
                continue
            if any(re.search(pattern, uri) for pattern in hidden):
                continue
            data = path.read_bytes()
            if data.startswith(_START) or any(data.startswith(mark, at) for at, mark in _AT):
                continue
            if len(data) > 100_000 and b"\n" not in data[:100_000]:
                continue
            for number, line in enumerate(data.split(b"\n"), 1):
                at = line.find(TOKEN.encode())
                if at < 0 or f"{uri}:github-pat:{number}".encode() in ignored:
                    continue
                start = at + (1 if number == 1 else 2)
                region = {
                    **{"startLine": number, "endLine": number},
                    **{"startColumn": start, "endColumn": start + len(TOKEN) - 1},
                }
                place = {"artifactLocation": {"uri": uri}, "region": region}
                location = {"physicalLocation": place}
                results.append({"ruleId": "github-pat", "locations": [location]})
        driver = {"name": "gitleaks", "rules": [{"id": "github-pat"}]}
        report = {"runs": [{"tool": {"driver": driver}, "results": results}]}
        call.outputs["sarif"].write_text(json.dumps(report), encoding="utf-8")
        return RunResult(exit_code=2 if results else 0)


def _flag(call: ToolCall, name: str) -> Path:
    return Path(call.argv[call.argv.index(name) + 1])


def _scan(
    tmp_path: Path,
    head: dict[str, bytes],
    base: dict[str, bytes] | None = None,
    *,
    real: bool = False,
    ignore: bytes | None = None,
    allowed: str | None = None,
) -> ScanResult:
    """The scan stage with Gitleaks alone, over files that are added, or changed from ``base``."""
    base = base or {}
    for side, files in (("head", head), ("base", base), ("default", {})):
        (tmp_path / side).mkdir(parents=True)
        for path, data in files.items():
            (tmp_path / side / path).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / side / path).write_bytes(data)
    if ignore is not None:
        (tmp_path / "default/.gitleaksignore").write_bytes(ignore)
    if allowed is not None:
        config = f"[extend]\nuseDefault = true\n[[allowlists]]\npaths = ['''{allowed}''']\n"
        (tmp_path / "default/.gitleaks.toml").write_text(config, encoding="utf-8")
    changed = [ChangedFile(p, "modified" if p in base else "added") for p in head]
    changed += [ChangedFile(p, "removed") for p in base if p not in head]
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=None,
        head_dir=tmp_path / "head",
        merge_base_dir=tmp_path / "base",
        default_branch_dir=tmp_path / "default",
        changed_files=tuple(changed),
        artifact_dir=tmp_path / "artifacts",
    )
    config = ScanConfig(runner=SubprocessRunner() if real else _Gitleaks())
    return assemble_scan(ctx, (scan_one(ctx, Scanner.GITLEAKS, config=config),), config=config)


def _secrets(result: ScanResult) -> list[Finding]:
    return [f for f in result.findings if f.finding_class is FindingClass.SECRET]


def _unscanned(result: ScanResult) -> list[tuple[str | None, str]]:
    kind = FindingKind.UNSCANNABLE_CONTENT
    return [(f.file, f.rule_id) for f in result.findings if f.kind is kind]


# ------------------------------------------------------------------ the name


@pytest.mark.parametrize("path", NAMES)
def test_a_secret_behind_a_name_is_found_at_its_real_place(tmp_path: Path, path: str) -> None:
    result = _scan(tmp_path, {path: SECRET})
    (found,) = _secrets(result)
    assert found.file == path
    assert found.lines is not None and (found.lines.start, found.lines.end) == (3, 3)
    assert _unscanned(result) == []
    (entry,) = result.coverage
    assert entry.scanned_by == ("gitleaks",) and "gitleaks" not in entry.skipped_by


@pytest.mark.parametrize("path", NAMES)
def test_a_file_without_a_secret_is_scanned_whatever_its_name(tmp_path: Path, path: str) -> None:
    result = _scan(tmp_path, {path: CLEAN})
    assert _secrets(result) == [] and _unscanned(result) == []
    assert result.coverage[0].scanned_by == ("gitleaks",)


def test_the_names_gitleaks_passes_over() -> None:
    assert all(named_like_archive(path) for path in NAMES)
    assert not any(named_like_archive(path) for path in READ)


def test_a_finding_has_the_id_it_would_have_under_a_plain_name(tmp_path: Path) -> None:
    """So an old secret stays old, and a second one in the file is new."""
    path = "conf.zip.py"
    old = SECRET + b"\n\ndef f():\n    return 1\n"
    result = _scan(tmp_path, {path: old.replace(b"return 1", b"return 2")}, {path: old})
    (found,) = _secrets(result)
    assert (found.file, found.novelty) == (path, Novelty.PRE_EXISTING)
    line = digest_bytes(TOKEN.encode())
    assert found.fingerprint == fingerprint("gitleaks", "github-pat", path, line)


def test_a_result_has_the_column_it_would_have_under_a_plain_name(tmp_path: Path) -> None:
    text = LINE.encode() + b"x = 1\n  " + LINE.encode()
    paths = ["plain.py", "conf.zip.py"]
    for path in paths:
        (tmp_path / path).write_bytes(text)
    run = run_scanner(
        Scanner.GITLEAKS,
        tmp_path,
        [Target(path, path) for path in paths],
        side=Side.HEAD,
        config=ScanConfig(runner=_Gitleaks()),
        artifact_dir=tmp_path / "artifacts",
        default_branch_dir=None,
        max_file_bytes=10_000,
    )
    seen = {path: {(r.lines, r.column) for r in run.results if r.file == path} for path in paths}
    assert seen["plain.py"] == seen["conf.zip.py"] == {((1, 1), 6), ((3, 3), 9)}


def test_a_result_that_starts_in_the_line_in_front_has_the_first_line(tmp_path: Path) -> None:
    """A rule of the default branch can match the end of a line before the secret."""

    def runner(call: ToolCall) -> RunResult:
        if call.argv[1:] == ("version",):
            return RunResult(exit_code=0, stdout=b"8.30.1\n")
        (copy,) = (p for p in (call.cwd / "tree").rglob("*") if p.is_file())
        region = {"startLine": 1, "endLine": 2, "startColumn": 1, "endColumn": 9}
        place = {"artifactLocation": {"uri": f"tree/{copy.name}"}, "region": region}
        results = [{"ruleId": "own", "locations": [{"physicalLocation": place}]}]
        report = {"runs": [{"tool": {"driver": {"rules": [{"id": "own"}]}}, "results": results}]}
        call.outputs["sarif"].write_text(json.dumps(report), encoding="utf-8")
        return RunResult(exit_code=2)

    (tmp_path / "a.zip.py").write_bytes(SECRET)
    run = run_scanner(
        Scanner.GITLEAKS,
        tmp_path,
        [Target("a.zip.py", "a.zip.py")],
        side=Side.HEAD,
        config=ScanConfig(runner=runner),
        artifact_dir=tmp_path / "artifacts",
        default_branch_dir=None,
        max_file_bytes=10_000,
    )
    assert [(r.file, r.lines) for r in run.results] == [("a.zip.py", (1, 1))]


def test_another_scanner_gets_the_file_as_it_is(tmp_path: Path) -> None:
    given: list[str] = []

    def runner(call: ToolCall) -> RunResult:
        given.extend(p.name for p in (call.cwd / "tree").rglob("*") if p.is_file())
        return RunResult(exit_code=None, not_found=True)

    (tmp_path / "conf.zip.py").write_bytes(SECRET)
    run_scanner(
        Scanner.BANDIT,
        tmp_path,
        [Target("conf.zip.py", "conf.zip.py")],
        side=Side.HEAD,
        config=ScanConfig(runner=runner),
        artifact_dir=tmp_path / "artifacts",
        default_branch_dir=None,
        max_file_bytes=10_000,
    )
    assert set(given) == {"conf.zip.py"}


# ------------------------------------------------------------------ the content


@pytest.mark.parametrize("path", ["x.zip", "notes.txt", "a/data.py"])
@pytest.mark.parametrize("data", list(ARCHIVES.values()), ids=list(ARCHIVES))
def test_a_real_archive_is_not_scanned_whatever_its_name(
    tmp_path: Path, path: str, data: bytes
) -> None:
    result = _scan(tmp_path, {path: data, "plain.py": CLEAN})
    assert _unscanned(result) == [(path, ARCHIVE)]
    ledger = {entry.file: entry for entry in result.coverage}
    assert "gitleaks" in ledger[path].skipped_by
    assert "gitleaks did not analyse this file: archive" in ledger[path].note
    assert ledger["plain.py"].scanned_by == ("gitleaks",)


@pytest.mark.parametrize("path", ["app/a.py", "app/a.zip.py"])
@pytest.mark.parametrize("start", TEXTS_LIKE_A_PROGRAM.values(), ids=list(TEXTS_LIKE_A_PROGRAM))
def test_a_text_that_starts_like_a_program_is_read(tmp_path: Path, path: str, start: bytes) -> None:
    result = _scan(tmp_path, {path: start + SECRET})
    (found,) = _secrets(result)
    line = start.count(b"\n") + 3
    assert found.file == path
    assert found.lines is not None and found.lines.start == line
    assert _unscanned(result) == []


def test_a_file_that_is_no_text_is_read_too(tmp_path: Path) -> None:
    font = b"#" * 8 + b"\x02\x00\x01" + b"#" * 23 + b"LP\n"
    head = {f"{n}.dat": data + b"\n" + SECRET for n, data in enumerate(PROGRAMS.values())}
    head["font.dat"] = font + SECRET
    result = _scan(tmp_path, head)
    assert sorted(f.file or "" for f in _secrets(result)) == sorted(head)
    assert _unscanned(result) == []


NOT_UTF_8 = {
    "messages.broker.properties": "a=ação\n".encode("latin-1"),
    "legacy.target.csv": "é,1\n".encode("cp1252"),
    "Localizable.brazil.strings": "a=b\n".encode("utf-16"),
    "assets/logo.brand.webp": b"RIFF\x24\x00\x00\x00WEBPVP8 \xff",
    "hero.bright.ico": b"\x00\x00\x01\x00",
    "fixture.target.pb": b"\n\x03\xff\xfe\x00",
    "user.target.npy": b"\x93NUMPY\x01\x00",
    "sig.tar.gz.sig": b"\x89\x01\x33\x04",
    "fake.gz": b"\x01\x02\x03\x00",
}


def test_an_ordinary_file_that_is_not_utf_8_is_scanned_and_not_blocked(tmp_path: Path) -> None:
    result = _scan(tmp_path / "clean", NOT_UTF_8)
    assert _unscanned(result) == [] and _secrets(result) == []
    assert all("gitleaks" in entry.scanned_by for entry in result.coverage)
    with_token = {path: data + b"\n" + SECRET for path, data in NOT_UTF_8.items()}
    found = _secrets(_scan(tmp_path / "token", with_token))
    assert sorted(f.file or "" for f in found) == sorted(NOT_UTF_8)


def test_only_a_name_that_ends_in_br_is_taken_at_its_word(tmp_path: Path) -> None:
    """Brotli leaves no mark that tells it from any other bytes."""
    packed = b"\x8b\x05\x80\xff\x00\xfe" * 9
    names = ["app.js.br", "other.JS.BR", "app.dat", "app.br.js", "app.js.zz", "app.js.zst"]
    result = _scan(tmp_path / "a", dict.fromkeys(names, packed))
    assert _unscanned(result) == [("app.js.br", ARCHIVE), ("other.JS.BR", ARCHIVE)]
    text = {"nul.br": b"ab\x00cd", "plain.br": CLEAN}
    assert _unscanned(_scan(tmp_path / "b", text)) == [("nul.br", ARCHIVE)]


@pytest.mark.parametrize("path", ["a.txt", "a.zip", "a.br"])
@pytest.mark.parametrize(
    "data",
    [SECRET + b"PK\x05\x06" + bytes(18), SECRET + _zip(CLEAN), b"!<arch>\n" + SECRET],
    ids=["an empty zip after it", "a zip after it", "the mark of ar"],
)
def test_a_secret_in_what_counts_as_an_archive_is_named_as_well(
    tmp_path: Path, path: str, data: bytes
) -> None:
    """Who waives the archive learns of the secret."""
    result = _scan(tmp_path, {path: data}, {path: data})
    assert _unscanned(result) == [(path, ARCHIVE)]
    assert [f.file for f in _secrets(result)] == [path]
    assert result.base_secret_files == (path,)


def test_a_large_archive_is_read_only_when_it_looks_like_text(tmp_path: Path) -> None:
    end = b"PK\x05\x06" + bytes(18)
    text = b"# a line of text\n" * 600_000 + SECRET + end
    noise = b"\x01\x02\x03\n" * 2_500_000 + SECRET + end
    result = _scan(tmp_path, {"text.txt": text, "noise.txt": noise})
    assert sorted(_unscanned(result)) == [("noise.txt", ARCHIVE), ("text.txt", ARCHIVE)]
    assert [f.file for f in _secrets(result)] == ["text.txt"]


def test_an_archive_in_a_path_of_the_allowlist_stays_a_stated_gap(tmp_path: Path) -> None:
    paths = ["node_modules/a/x.browser.js", "node_modules/a/x.zip"]
    result = _scan(tmp_path, {paths[0]: SECRET, paths[1]: ARCHIVES["zip"]})
    assert _secrets(result) == [] and _unscanned(result) == []
    assert all("default allowlist" in entry.note for entry in result.coverage)
    assert result.files_not_analysed == tuple(paths)


# ------------------------------------------------------------------ the merge base


def test_what_is_told_about_the_merge_base(tmp_path: Path) -> None:
    """A name Gitleaks passes over is enough, as is an archive under any name."""
    base = {
        "clean.zip.py": CLEAN,
        "gone.browser.js": CLEAN,
        "gone.txt": ARCHIVES["zip"],
        "MZ.py": b"MZ = 1\n" + SECRET,
        "clean_MZ.py": b"MZ = 1\n" + CLEAN,
        "clean.py": CLEAN,
    }
    head = {path: b"y = 1\n" for path in base if not path.startswith("gone")}
    result = _scan(tmp_path, head, base)
    assert result.base_secret_files == ("MZ.py", "clean.zip.py", "gone.browser.js", "gone.txt")
    assert _unscanned(result) == [], "a deleted archive needs no person"


@pytest.mark.parametrize(
    "options",
    [
        {"allowed": r"tests/"},
        {"allowed": r"\.js$"},
        {"ignore": b"tests/x.browser.js:github-pat:3\n"},
    ],
    ids=["the-directory", "the-ending", "its-own-entry"],
)
def test_an_entry_that_silences_a_secret_does_not_show_its_text(
    tmp_path: Path, options: dict[str, Any]
) -> None:
    """The removed line with the token would go to a model."""
    path = "tests/x.browser.js"
    changed = _scan(tmp_path / "changed", {path: CLEAN}, {path: SECRET}, **options)
    assert _secrets(changed) == []
    assert changed.base_secret_files == (path,)
    deleted = _scan(tmp_path / "deleted", {"b.py": CLEAN}, {path: SECRET, "b.py": b""}, **options)
    assert deleted.base_secret_files == (path,)


# ------------------------------------------------------------------ the copies


def _tree(tmp_path: Path, files: dict[str, bytes]) -> tuple[Path, list[Target]]:
    for path, data in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_bytes(data)
    return tmp_path, [Target(path, path) for path in files]


def test_an_ordinary_file_is_handed_over_as_it_is(tmp_path: Path) -> None:
    files = {"a.py": CLEAN, "b.txt": b"", "c.py": b"\xef\xbb\xbfa = 1\n", "d.py": b"\n# x\n"}
    tree, targets = _tree(tmp_path, files)
    handed = hand_over(tree, targets)
    assert (handed.targets, handed.refused, handed.copies) == (tuple(targets), (), {})
    assert {path: (tree / path).read_bytes() for path in files} == files


COLLIDING = [
    "tests/test_browser.py",
    "tests/_test_browser.py",
    "tests/test-browser.py",
    "tests/testbrowser.py",
]


@pytest.mark.parametrize("entry", COLLIDING)
def test_an_ignore_entry_for_another_file_does_not_reach_a_copy(tmp_path: Path, entry: str) -> None:
    path = "tests/test.browser.py"
    ignore = "".join(f"{entry}:github-pat:{line}\n" for line in range(1, 9)).encode()
    result = _scan(tmp_path, {path: SECRET}, {path: SECRET + b"x = 1\n"}, ignore=ignore)
    assert [f.file for f in _secrets(result)] == [path]
    assert result.base_secret_files == (path,), "or the removed line would go to a model"


@pytest.mark.parametrize(
    "allowed",
    [
        r"tests/test_browser\.py$",
        r"tests/[a-z_]+\.py$",
        r"tests/\w+\.py$",
        r"/[^/.]+\.py$",
        r"/[0-9a-f]{8,}\.py$",
        r"[0-9a-zA-Z_-]{8,}\.py$",
    ],
)
def test_an_allowed_path_for_other_files_does_not_reach_a_copy(
    tmp_path: Path, allowed: str
) -> None:
    path = "tests/a.browser.py"
    result = _scan(tmp_path, {path: SECRET}, {path: SECRET + b"x = 1\n"}, allowed=allowed)
    assert [f.file for f in _secrets(result)] == [path]
    assert result.base_secret_files == (path,)


@pytest.mark.parametrize("allowed", [r"^tree/tests/", r"[^/]*\.py$", r"\.py$"])
def test_an_allowed_path_that_holds_the_file_itself_still_holds(
    tmp_path: Path, allowed: str
) -> None:
    result = _scan(tmp_path, {"tests/a.browser.py": SECRET}, allowed=allowed)
    assert _secrets(result) == [] and _unscanned(result) == []


def test_an_ignore_entry_of_the_file_itself_still_holds(tmp_path: Path) -> None:
    for number, (path, start) in enumerate([("a.zip.py", b""), ("b.py", b"MZ = 1\n")]):
        line = start.count(b"\n") + 3
        for shift, hidden in ((-1, False), (0, True), (1, False)):
            ignore = f"{path}:github-pat:{line + shift}\n".encode()
            root = tmp_path / f"{number}{shift}"
            result = _scan(root, {path: start + SECRET}, ignore=ignore)
            assert (_secrets(result) == []) is hidden, (path, shift)


def test_two_names_that_differ_in_a_dot_are_both_read(tmp_path: Path) -> None:
    head = {"a.zip_br.txt": SECRET, "a_zip.br.txt": CLEAN, "a.zip.br.txt": SECRET}
    found = _secrets(_scan(tmp_path, head))
    assert sorted(f.file or "" for f in found) == ["a.zip.br.txt", "a.zip_br.txt"]


def test_a_name_in_another_form_of_unicode_is_no_other_file(tmp_path: Path) -> None:
    """On a Mac the two forms are one name."""
    apart = unicodedata.normalize("NFD", "é_zip.py")
    head = {apart: SECRET, unicodedata.normalize("NFC", "é.zip.py"): CLEAN}
    assert [f.file for f in _secrets(_scan(tmp_path, head))] == [apart]


def test_the_name_of_a_copy(tmp_path: Path) -> None:
    files = {"a/conf.zip.py": SECRET, "a/x.br.gz.yml": SECRET, "x.tar.gz": SECRET, "m.br": SECRET}
    tree, targets = _tree(tmp_path / "one", files)
    handed = hand_over(tree, targets)
    assert handed.targets == tuple(targets) and handed.refused == ()
    assert {copy.path: copy.shift for copy in handed.copies.values()} == dict.fromkeys(files, 1)
    for path, copy in handed.copies.items():
        parent, _, name = path.rpartition("/")
        assert parent == copy.path.rpartition("/")[0]
        assert name.count(".") == copy.path.count("."), "a pattern that counts dots"
        ending = copy.path.rpartition(".")[2]
        assert name.endswith(f".{ending}") is (ending in ("py", "yml"))
        assert all(0xE000 <= ord(c) < 0xF000 or c == "." for c in name.removesuffix(ending))
        assert not named_like_archive(path)
        assert (tree / path).read_bytes() == b"\n" + SECRET
        assert not (tree / copy.path).exists()
    again = hand_over(*_tree(tmp_path / "two", files))
    assert again.copies == handed.copies, "a second try gives the same report"


def test_a_name_with_many_dots_can_be_handed_over(tmp_path: Path) -> None:
    path = "a." * 110 + "zip.py"
    assert [f.file for f in _secrets(_scan(tmp_path / "scan", {path: SECRET}))] == [path]
    (given,) = hand_over(*_tree(tmp_path / "look", {path: SECRET})).copies
    assert len(given.encode()) < 255, "the most bytes a name can have on Linux"


def test_a_copy_never_overwrites_a_file(tmp_path: Path) -> None:
    """An author can work the name out and put a file there. The run then asks for a person."""
    path = "conf.zip.py"
    (given,) = hand_over(*_tree(tmp_path / "look", {path: SECRET})).copies
    result = _scan(tmp_path / "scan", {given: SECRET, path: SECRET})
    assert _unscanned(result) == [(path, NOT_HANDED_OVER)]
    assert [f.file for f in _secrets(result)] == [given]
    archive = hand_over(*_tree(tmp_path / "archive", {given: CLEAN, path: _zip()}))
    assert [(e.path, e.reason) for e in archive.refused] == [(path, ARCHIVE)], "the graver one"


def test_an_archive_does_not_count_as_read(tmp_path: Path) -> None:
    tree, targets = _tree(tmp_path, {"a.txt": _zip(), "b.txt": CLEAN})
    handed = hand_over(tree, targets)
    assert [t.path for t in handed.targets] == ["b.txt"]
    assert handed.copies == {"a.txt": Copy("a.txt", 1)}, "and is handed over all the same"


def test_a_file_with_a_long_first_line_gets_a_line_in_front(tmp_path: Path) -> None:
    files = {"long.js": b"x" * 4_097, "short.js": b"x" * 4_096, "lines.js": b"x\n" * 9_000}
    assert list(hand_over(*_tree(tmp_path, files)).copies) == ["long.js"]


def test_a_text_is_no_archive() -> None:
    near = (b"PK\x05\x06" + bytes(17), b"PK\x05\x06" + bytes(16) + b"\x05\x00abcd", b"]\x00\x00\n")
    texts = (
        CLEAN,
        SECRET,
        b"",
        b"PK = 1\n",
        b"x^2\n",
        near[2],
        b"x" + near[0],
        b"x" + near[1],
        bytes([0, 0, 0, 16, 0]) + bytes(9),
    )
    for data in (*TEXTS_LIKE_A_PROGRAM.values(), *PROGRAMS.values(), *texts):
        assert not is_archive(data), data[:20]
    assert all(is_archive(data) for data in ARCHIVES.values())


def test_what_becomes_of_the_ignore_file() -> None:
    copies = {"a/copy.py": Copy("a/conf.zip.py", 2), "MZ.py": Copy("MZ.py", 1)}
    entries = {
        b"a/conf.zip.py:rule:3": b"a/copy.py:rule:5",
        b"a/conf.zip.py:my:rule:3": b"a/copy.py:my:rule:5",
        b"MZ.py:rule:9": b"MZ.py:rule:10",
        b"a/other.zip.py:rule:3": b"a/other.zip.py:rule:3",
        b"a/conf.zip.py:rule:x": b"a/conf.zip.py:rule:x",
        b"a/copy.py:rule:5": None,
        b"a/copy.py:my:rule:5": None,
        b"MZ.py:rule:03": None,
    }
    kept = b"".join(b"tree/" + entry + b"\n" for entry in entries.values() if entry is not None)
    assert rewrite_gitleaksignore(b"\n".join(entries), copies) == kept


# ------------------------------------------------------------------ the pinned version itself


@pytest.mark.integration
def test_the_real_gitleaks_reads_every_file_but_a_real_archive(tmp_path: Path) -> None:
    texts = {f"n{n}/{path}": SECRET for n, path in enumerate([*NAMES, *READ])}
    starts = [*TEXTS_LIKE_A_PROGRAM.values(), *(data + b"\n" for data in PROGRAMS.values())]
    texts |= {f"p{n}.txt": start + SECRET for n, start in enumerate(starts)}
    texts |= {f"u/{path}": data + b"\n" + SECRET for path, data in NOT_UTF_8.items()}
    archives = {f"z{n}.txt": data for n, data in enumerate(ARCHIVES.values())}
    clean = {"index.browser.js": CLEAN, "clean.zip.py": CLEAN}
    result = _scan(tmp_path / "all", {**texts, **archives, **clean}, real=True)
    lines = {f.file: f.lines.start for f in _secrets(result) if f.lines is not None}
    assert {path: line for path, line in lines.items() if path in texts} == {
        path: data.count(b"\n") for path, data in texts.items()
    }
    assert set(_unscanned(result)) == {(path, ARCHIVE) for path in archives}


@pytest.mark.integration
def test_the_real_gitleaks_and_the_entries_of_the_default_branch(tmp_path: Path) -> None:
    path = "tests/test.browser.py"
    own = f"{path}:github-pat:3\n".encode()
    other = b"tests/test_browser.py:github-pat:3\ntests/test_browser.py:github-pat:4\n"
    for name, hidden, options in (
        ("own", True, {"ignore": own}),
        ("other", False, {"ignore": other}),
        ("directory", True, {"allowed": "tests/"}),
        ("letters", False, {"allowed": r"tests/\w+\.py$"}),
        ("name", False, {"allowed": r"tests/test_browser\.py$"}),
    ):
        result = _scan(tmp_path / name, {path: SECRET}, real=True, **options)  # pyright: ignore
        assert (_secrets(result) == []) is hidden, name
