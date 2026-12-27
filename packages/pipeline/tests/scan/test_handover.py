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
import zipfile
from pathlib import Path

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


def _zip(text: bytes = SECRET, name: str = "a.py") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, text)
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
    "a program after a long line": b"xx" + b"MZ" * 70_000 + b"\n",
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
)
_AT = ((257, b"ustar"), (128, b"DICM"), (34_817, b"CD001"), (34, b"LP"))


class _Gitleaks:
    """Reads and passes over what the pinned version does, and finds ``TOKEN``."""

    def __call__(self, call: ToolCall) -> RunResult:
        if call.argv[1:] == ("version",):
            return RunResult(exit_code=0, stdout=TOOL_PINS["gitleaks"].encode("ascii") + b"\n")
        results: list[object] = []
        for path in sorted((call.cwd / "tree").rglob("*")):
            if not path.is_file() or _NAME.search(path.name):
                continue
            data = path.read_bytes()
            if data.startswith(_START) or any(data.startswith(mark, at) for at, mark in _AT):
                continue
            if len(data) > 100_000 and b"\n" not in data[:100_000]:
                continue
            for number, line in enumerate(data.split(b"\n"), 1):
                if TOKEN.encode() in line:
                    uri = path.relative_to(call.cwd).as_posix()
                    region = {"startLine": number, "endLine": number}
                    place = {"artifactLocation": {"uri": uri}, "region": region}
                    location = {"physicalLocation": place}
                    results.append({"ruleId": "github-pat", "locations": [location]})
        driver = {"name": "gitleaks", "rules": [{"id": "github-pat"}]}
        report = {"runs": [{"tool": {"driver": driver}, "results": results}]}
        call.outputs["sarif"].write_text(json.dumps(report), encoding="utf-8")
        return RunResult(exit_code=2 if results else 0)


def _scan(
    tmp_path: Path,
    head: dict[str, bytes],
    base: dict[str, bytes] | None = None,
    *,
    real: bool = False,
    ignore: bytes | None = None,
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
    line = digest_bytes(LINE.strip().encode())
    assert found.fingerprint == fingerprint("gitleaks", "github-pat", path, line)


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
    head = {"a.dat": b"\x7fELF\x00\n" + SECRET, "b.dat": font + SECRET}
    assert [f.file for f in _secrets(_scan(tmp_path, head))] == ["a.dat", "b.dat"]


def test_a_name_of_an_archive_on_what_is_no_text_is_taken_at_its_word(tmp_path: Path) -> None:
    """Brotli leaves no mark that tells it from any other bytes."""
    packed = b"\x8b\x05\x80\xff\x00\xfe" * 9
    result = _scan(tmp_path, {"app.js.br": packed, "app.bin": packed})
    assert _unscanned(result) == [("app.js.br", ARCHIVE)]
    assert _unscanned(_scan(tmp_path / "nul", {"x.br": b"ab\x00cd"})) == [("x.br", ARCHIVE)]


def test_an_archive_in_a_path_of_the_allowlist_stays_a_stated_gap(tmp_path: Path) -> None:
    paths = ["node_modules/a/x.browser.js", "node_modules/a/x.zip"]
    result = _scan(tmp_path, {paths[0]: SECRET, paths[1]: ARCHIVES["zip"]})
    assert _secrets(result) == [] and _unscanned(result) == []
    assert all("default allowlist" in entry.note for entry in result.coverage)
    assert result.files_not_analysed == tuple(paths)


# ------------------------------------------------------------------ the merge base


def test_what_is_told_about_the_merge_base_goes_by_the_same_test(tmp_path: Path) -> None:
    """Removed text of a file with such a name may be shown once the file was read."""
    base = {
        "clean.zip.py": CLEAN,
        "secret.zip.py": SECRET,
        "index.browser.js": CLEAN,
        "gone.browser.js": CLEAN,
        "gone.txt": ARCHIVES["zip"],
        "MZ.py": b"MZ = 1\n" + SECRET,
    }
    head = {path: b"y = 1\n" for path in base if not path.startswith("gone")}
    result = _scan(tmp_path, head, base)
    assert result.base_secret_files == ("MZ.py", "gone.txt", "secret.zip.py")
    assert _unscanned(result) == [], "a deleted archive needs no person"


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


def test_a_copy_takes_no_name_that_is_in_use(tmp_path: Path) -> None:
    files = {
        "a/conf.zip.py": SECRET,
        "a/conf_zip.py": CLEAN,
        "a/_CONF_ZIP.PY/x.py": CLEAN,
        "b/x.br.gz.yml": SECRET,
    }
    tree, targets = _tree(tmp_path, files)
    handed = hand_over(tree, targets)
    assert handed.targets == tuple(targets) and handed.refused == ()
    assert handed.copies == {
        "a/__conf_zip.py": Copy("a/conf.zip.py", 1),
        "b/x_br_gz.yml": Copy("b/x.br.gz.yml", 1),
    }
    assert (tree / "a/conf_zip.py").read_bytes() == CLEAN
    assert (tree / "a/__conf_zip.py").read_bytes() == b"\n" + SECRET
    assert not (tree / "a/conf.zip.py").exists()


def test_a_copy_that_cannot_be_written_needs_a_person(tmp_path: Path) -> None:
    long = "n" * 248
    head = {f"{long}.zip.py": SECRET, f"{long}_zip.py": CLEAN}
    assert _unscanned(_scan(tmp_path, head)) == [(f"{long}.zip.py", NOT_HANDED_OVER)]


def test_the_search_for_a_free_name_ends(tmp_path: Path) -> None:
    head = {f"{'_' * n}conf_zip.py": CLEAN for n in range(40)} | {"conf.zip.py": SECRET}
    assert _unscanned(_scan(tmp_path, head)) == [("conf.zip.py", NOT_HANDED_OVER)]


def test_a_text_is_no_archive() -> None:
    for data in (*TEXTS_LIKE_A_PROGRAM.values(), CLEAN, SECRET, b"", b"PK = 1\n", b"x^2\n"):
        assert not is_archive(data), data[:20]
    assert all(is_archive(data) for data in ARCHIVES.values())


def test_an_ignored_finding_of_the_default_branch_stays_ignored() -> None:
    copies = {"a/conf_zip.py": Copy("a/conf.zip.py", 2)}
    ignore = b"a/conf.zip.py:rule:3\na/other.zip.py:rule:3\na/conf.zip.py\na/conf.zip.py:rule:x\n"
    assert rewrite_gitleaksignore(ignore, copies) == (
        b"tree/a/conf_zip.py:rule:5\ntree/a/other.zip.py:rule:3\n"
        b"tree/a/conf.zip.py\ntree/a/conf.zip.py:rule:x\n"
    )


# ------------------------------------------------------------------ the pinned version itself


@pytest.mark.integration
def test_the_real_gitleaks_reads_every_file_but_a_real_archive(tmp_path: Path) -> None:
    texts = {f"n{n}/{path}": SECRET for n, path in enumerate([*NAMES, *READ])}
    texts |= {f"p{n}.txt": t + SECRET for n, t in enumerate(TEXTS_LIKE_A_PROGRAM.values())}
    archives = {f"z{n}.txt": data for n, data in enumerate(ARCHIVES.values())}
    clean = {"index.browser.js": CLEAN, "clean.zip.py": CLEAN}
    result = _scan(tmp_path / "all", {**texts, **archives, **clean}, real=True)
    assert {f.file: f.lines.start for f in _secrets(result) if f.lines is not None} == {
        path: data.count(b"\n") for path, data in texts.items()
    }
    assert set(_unscanned(result)) == {(path, ARCHIVE) for path in archives}
    path = "conf.zip.py"
    ignore = f"{path}:github-pat:3\n".encode()
    assert _secrets(_scan(tmp_path / "ignored", {path: SECRET}, real=True, ignore=ignore)) == []
