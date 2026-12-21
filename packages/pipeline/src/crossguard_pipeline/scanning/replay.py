"""Recording real scanner runs and replaying them through the ``ToolRunner`` seam.

A recorded case is a directory holding a recipe tree (``recipe/head``,
``recipe/base``, ``recipe/default``; every file name ends in ``.recipe``), a
``case.json`` that lists the changed files, and what ``record_case`` wrote:
``meta.json`` (tool versions, the script that made it, the date and every call
with its argv and exit code) and ``calls/*`` (each output file the tool wrote).
Recorded SARIF is not the tool's bytes in one respect: its rule table is cut
to the rules the results name (``"trimmed_rules": true`` in ``meta.json``).
For Gitleaks that table has 222 entries that are the same for every run.

Recipe files hold markers such as ``@@SECRET:github_pat@@`` instead of
secret-shaped values. ``expand_markers`` turns a marker into a value built at
run time from fragments and a seeded generator, always the same for the same
name, so no such value is ever committed. ``record_case`` turns every expanded
value in a tool's output back into its marker before writing.

This module lives in the package rather than under ``tests`` so that tests
(run with ``--import-mode=importlib``) and replay scenarios can import it.
"""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import string
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from crossguard_contracts import Manifest

from ..types import ChangedFile, PullRequestRef, ReviewContext
from .gitleaks import trim_gitleaks_rules
from .model import (
    AdapterError,
    ScanConfig,
    as_int,
    as_list,
    as_mapping,
    as_str,
    load_json,
    opt_str,
)
from .runner import RunResult, SubprocessRunner, ToolCall, ToolRunner

RUN_PLACEHOLDER = "{RUN}"
HOME_PLACEHOLDER = "{HOME}"
RECIPE_SUFFIX = ".recipe"
GENERATED_BY = "packages/pipeline/tests/recordings/record.py"
_MARKER_RE = re.compile(rb"@@SECRET:([a-z0-9_]+)@@")
_ALNUM = string.ascii_letters + string.digits
_UPPER_ALNUM = string.ascii_uppercase + string.digits
_B64 = string.ascii_letters + string.digits + "+/"


def _rng(name: str) -> random.Random:
    return random.Random(f"crossguard-recording:{name}")


def _pick(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _github_pat(name: str) -> str:
    return "gh" + "p_" + _pick(_rng(name), _ALNUM, 36)


def _stripe_live(name: str) -> str:
    return "sk" + "_live_" + _pick(_rng(name), _ALNUM, 24)


def _aws_key(name: str) -> str:
    return "AK" + "IA" + _pick(_rng(name), _UPPER_ALNUM, 16)


def _private_key(name: str) -> str:
    rng = _rng(name)
    kind = "PRI" + "VATE KEY"
    header = "-----" + "BEGIN " + kind + "-----"
    footer = "-----" + "END " + kind + "-----"
    body = [_pick(rng, _B64, 64) for _ in range(8)]
    return "\n".join([header, *body, footer])


def _password(name: str) -> str:
    return _pick(_rng(name), _ALNUM, 20)


_GENERATORS: dict[str, Callable[[str], str]] = {
    "github_pat": _github_pat,
    "github_pat_2": _github_pat,
    "stripe_live": _stripe_live,
    "stripe_live_2": _stripe_live,
    "aws_key": _aws_key,
    "private_key": _private_key,
    "password": _password,
}

SECRET_MARKERS: tuple[str, ...] = tuple(sorted(_GENERATORS))
"""Every marker name ``expand_markers`` knows."""


def secret_value(name: str) -> str:
    """The value a marker expands to. Raises ValueError for an unknown name."""
    generator = _GENERATORS.get(name)
    if generator is None:
        raise ValueError("unknown secret marker")
    return generator(name)


def marker(name: str) -> str:
    return f"@@SECRET:{name}@@"


def expand_markers(data: bytes) -> bytes:
    def replace(match: re.Match[bytes]) -> bytes:
        return secret_value(match.group(1).decode("ascii")).encode("ascii")

    return _MARKER_RE.sub(replace, data)


def scrub_secrets(data: bytes) -> bytes:
    """Replace every value a marker can expand to by that marker."""
    for name in SECRET_MARKERS:
        data = data.replace(secret_value(name).encode("ascii"), marker(name).encode("ascii"))
    return data


@dataclass(frozen=True)
class MaterializedCase:
    head: Path
    base: Path | None
    default_branch: Path | None
    changed_files: tuple[ChangedFile, ...]
    manifest: Manifest | None


def _copy_recipe(src: Path, dest: Path) -> None:
    for path in sorted(src.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(src)
        name = rel.name.removesuffix(RECIPE_SUFFIX)
        target = dest / rel.parent / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(expand_markers(path.read_bytes()))


def _changed_file(item: object) -> ChangedFile:
    entry = as_mapping(item)
    status = as_str(entry["status"])
    if status not in ("added", "modified", "removed", "renamed"):
        raise ValueError("unknown change status in case.json")
    return ChangedFile(
        path=as_str(entry["path"]),
        status=status,
        previous_path=opt_str(entry.get("previous_path")),
    )


def materialize_case(case_dir: Path, dest: Path) -> MaterializedCase:
    """Expand ``case_dir/recipe/*`` into ``dest`` and read ``case.json``."""
    recipe = case_dir / "recipe"
    sides: dict[str, Path | None] = {}
    for side in ("head", "base", "default"):
        src = recipe / side
        if src.is_dir():
            out = dest / side
            out.mkdir(parents=True, exist_ok=True)
            _copy_recipe(src, out)
            sides[side] = out
        else:
            sides[side] = None
    head = sides["head"]
    if head is None:
        head = dest / "head"
        head.mkdir(parents=True, exist_ok=True)
    meta = as_mapping(load_json((case_dir / "case.json").read_text(encoding="utf-8")))
    changed = tuple(_changed_file(item) for item in as_list(meta["changed_files"]))
    manifest_name = opt_str(meta.get("manifest"))
    manifest = None
    if manifest_name is not None:
        manifest = Manifest.from_yaml((case_dir / manifest_name).read_text(encoding="utf-8"))
    return MaterializedCase(
        head=head,
        base=sides["base"],
        default_branch=sides["default"],
        changed_files=changed,
        manifest=manifest,
    )


def case_context(case: MaterializedCase, *, artifact_dir: Path) -> ReviewContext:
    """A ``ReviewContext`` over a materialised case, with a fixed synthetic pull request."""
    zeros = "0" * 40
    pr = PullRequestRef(
        repo="example/recording",
        repo_id=1,
        pr_number=1,
        head_sha=zeros,
        base_sha=zeros,
        base_ref="main",
        head_repo_id=1,
        author_id=1,
        installation_id=1,
    )
    return ReviewContext(
        pr=pr,
        manifest=case.manifest,
        head_dir=case.head,
        merge_base_dir=case.base,
        default_branch_dir=case.default_branch,
        changed_files=case.changed_files,
        artifact_dir=artifact_dir,
    )


@dataclass(frozen=True)
class _RecordedCall:
    argv: tuple[str, ...]
    exit_code: int | None
    stdout: bytes
    outputs: dict[str, Path]


def _load_calls(case_dir: Path) -> list[_RecordedCall]:
    meta = as_mapping(load_json((case_dir / "meta.json").read_text(encoding="utf-8")))
    calls: list[_RecordedCall] = []
    for item in as_list(meta["calls"]):
        entry = as_mapping(item)
        code = entry.get("exit_code")
        outputs = as_mapping(entry.get("outputs") or {})
        calls.append(
            _RecordedCall(
                argv=tuple(as_str(a) for a in as_list(entry["argv"])),
                exit_code=None if code is None else as_int(code),
                stdout=as_str(entry.get("stdout") or "").encode("utf-8"),
                outputs={k: case_dir / as_str(v) for k, v in outputs.items()},
            )
        )
    return calls


def _normalise_argv(call: ToolCall) -> tuple[str, ...]:
    root = str(call.cwd.parent)
    return tuple(arg.replace(root, RUN_PLACEHOLDER) for arg in call.argv)


class ReplayRunner:
    """Serves recorded calls. An argv with no recording is listed in ``mismatches``."""

    def __init__(self, case_dir: Path) -> None:
        self._calls = _load_calls(case_dir)
        self._lock = threading.Lock()
        self.mismatches: list[tuple[str, ...]] = []

    def __call__(self, call: ToolCall) -> RunResult:
        argv = _normalise_argv(call)
        with self._lock:
            recorded = next((c for c in self._calls if c.argv == argv), None)
            if recorded is None:
                self.mismatches.append(argv)
                return RunResult(exit_code=None, not_found=True)
        root = str(call.cwd.parent).encode("utf-8")
        for name, source in recorded.outputs.items():
            dest = call.outputs.get(name)
            if dest is None:
                continue
            data = source.read_bytes().replace(RUN_PLACEHOLDER.encode("ascii"), root)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(expand_markers(data))
        return RunResult(exit_code=recorded.exit_code, stdout=recorded.stdout)


@dataclass
class _Captured:
    call: ToolCall
    result: RunResult
    outputs: dict[str, bytes]


@dataclass
class RecordingRunner:
    """Wraps a runner and keeps every call, its result and the output files it wrote."""

    inner: ToolRunner
    captured: list[_Captured] = field(default_factory=list[_Captured])
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __call__(self, call: ToolCall) -> RunResult:
        result = self.inner(call)
        outputs: dict[str, bytes] = {}
        for name, path in call.outputs.items():
            try:
                outputs[name] = path.read_bytes()
            except OSError:
                continue
        with self._lock:
            self.captured.append(_Captured(call, result, outputs))
        return result


def _scrub(data: bytes, root: str) -> bytes:
    data = data.replace(root.encode("utf-8"), RUN_PLACEHOLDER.encode("ascii"))
    home = os.environ.get("HOME")
    if home:
        data = data.replace(home.encode("utf-8"), HOME_PLACEHOLDER.encode("ascii"))
    return scrub_secrets(data)


def _is_version_call(argv: tuple[str, ...]) -> bool:
    return argv[1:] in (("version",), ("--version",))


def _output_version(tool: str, outputs: dict[str, bytes]) -> str | None:
    """The version a Semgrep, Bandit or OSV-Scanner run wrote into its own output."""
    try:
        if tool == "semgrep" and "json" in outputs:
            report = as_mapping(load_json(outputs["json"].decode("utf-8")))
            return as_str(report["version"])
        if tool in ("bandit", "osv-scanner") and "sarif" in outputs:
            root = as_mapping(load_json(outputs["sarif"].decode("utf-8")))
            run = as_mapping(as_list(root["runs"])[0])
            return as_str(as_mapping(as_mapping(run["tool"])["driver"])["version"])
    except (AdapterError, KeyError, IndexError, UnicodeDecodeError):
        return None
    return None


_END_TIME_RE = re.compile(rb'"endTimeUtc": "[^"]*"')
FIXED_END_TIME = b'"endTimeUtc": "1970-01-01T00:00:00Z"'


def record_case(
    case_dir: Path,
    *,
    runner: ToolRunner | None = None,
    extra_meta: Mapping[str, str] | None = None,
) -> Path:
    """Run the scan over the case with real tools and rewrite its recording.

    ``extra_meta`` entries (for example ``bandit_python``, the interpreter
    Bandit runs on, which decides what it can parse) are written into
    ``meta.json``. A SARIF ``endTimeUtc`` is set to a fixed value so a
    re-recording changes only what the tools changed. Returns the path of
    the ``meta.json`` written.
    """
    from ..stages.scan import scan  # the stage imports this package

    recorder = RecordingRunner(runner or SubprocessRunner())
    with tempfile.TemporaryDirectory(prefix="crossguard-record-") as tmp:
        tmp_path = Path(os.path.realpath(tmp))
        case = materialize_case(case_dir, tmp_path / "case")
        artifacts = tmp_path / "artifacts"
        artifacts.mkdir()
        scan(case_context(case, artifact_dir=artifacts), config=ScanConfig(runner=recorder))

    calls_dir = case_dir / "calls"
    if calls_dir.exists():
        shutil.rmtree(calls_dir)
    calls_dir.mkdir(parents=True)
    tools: dict[str, str] = {}
    entries: list[dict[str, object]] = []
    seen: set[tuple[str, ...]] = set()
    trimmed = False
    for captured in recorder.captured:
        root = str(captured.call.cwd.parent)
        argv = tuple(_scrub(a.encode("utf-8"), root).decode("utf-8") for a in captured.call.argv)
        if argv in seen:
            continue
        seen.add(argv)
        entry: dict[str, object] = {"argv": list(argv), "exit_code": captured.result.exit_code}
        if _is_version_call(argv):
            stdout = captured.result.stdout.decode("utf-8", errors="replace")
            entry["stdout"] = stdout
            tools[argv[0]] = stdout.strip()
        else:
            version = _output_version(argv[0], captured.outputs)
            if version is not None:
                tools[argv[0]] = version
        outputs: dict[str, str] = {}
        for name, data in sorted(captured.outputs.items()):
            if name == "sarif":
                data = trim_gitleaks_rules(data)
                data = _END_TIME_RE.sub(FIXED_END_TIME, data)
                trimmed = True
            file_name = captured.call.outputs[name].name
            (calls_dir / file_name).write_bytes(_scrub(data, root))
            outputs[name] = f"calls/{file_name}"
        entry["outputs"] = outputs
        entries.append(entry)
    entries.sort(key=lambda e: cast("list[str]", e["argv"]))
    meta: dict[str, object] = {
        "case": case_dir.name,
        "tools": dict(sorted(tools.items())),
        "generated_by": GENERATED_BY,
        "trimmed_rules": trimmed,
        "recorded_on": datetime.now(UTC).date().isoformat(),
        **dict(sorted((extra_meta or {}).items())),
        "calls": entries,
    }
    meta_path = case_dir / "meta.json"
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return meta_path
