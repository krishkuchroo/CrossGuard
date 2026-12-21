"""Recorded cases against the real, pinned tools (integration; not a build gate).

For every case under ``tests/fixtures/recordings`` the scan runs twice over the
same materialised trees: live through ``SubprocessRunner`` and replayed from
the recording. The findings (kind, tool, rule, file, lines, novelty,
fingerprint) and the coverage entries must agree. A case is skipped when a
tool its ``meta.json`` names is not on PATH, or when the live run reports a
version other than the pin. OSV-Scanner also needs ``api.osv.dev``, and its
advisories change over time, so an OSV case can drift without any code change.
"""

from __future__ import annotations

import dataclasses
import shutil
from pathlib import Path

import pytest

from crossguard_contracts import FindingKind
from crossguard_pipeline.scanning import (
    ReplayRunner,
    ScanConfig,
    SubprocessRunner,
    as_mapping,
    case_context,
    load_json,
    materialize_case,
)
from crossguard_pipeline.stages import scan
from crossguard_pipeline.types import ScanResult

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
CASES = sorted(p for p in RECORDINGS.iterdir() if (p / "meta.json").is_file())
CONFIG = ScanConfig(semgrep_rule_dirs=())
RERECORD = "uv run python packages/pipeline/tests/recordings/record.py --case {name}"

FindingKey = tuple[str, str, str, str | None, tuple[int, int] | None, str, str]


def _findings(result: ScanResult) -> list[FindingKey]:
    return sorted(
        (
            f.kind.value,
            f.tool,
            f.rule_id,
            f.file,
            None if f.lines is None else (f.lines.start, f.lines.end),
            f.novelty.value,
            f.fingerprint,
        )
        for f in result.findings
    )


def _coverage(result: ScanResult) -> list[tuple[str, tuple[str, ...], tuple[str, ...], str]]:
    return sorted((e.file, e.scanned_by, e.skipped_by, e.note) for e in result.coverage)


def _tools(case_dir: Path) -> list[str]:
    meta = as_mapping(load_json((case_dir / "meta.json").read_text(encoding="utf-8")))
    return sorted(as_mapping(meta.get("tools") or {}))


@pytest.mark.integration
@pytest.mark.parametrize("case_dir", CASES, ids=[p.name for p in CASES])
def test_recording_matches_the_live_tools(case_dir: Path, tmp_path: Path) -> None:
    missing = [tool for tool in _tools(case_dir) if shutil.which(tool) is None]
    if missing:
        pytest.skip(f"not on PATH: {', '.join(missing)}")
    case = materialize_case(case_dir, tmp_path / "case")
    live_artifacts = tmp_path / "live"
    replay_artifacts = tmp_path / "replay"
    live_artifacts.mkdir()
    replay_artifacts.mkdir()
    live = scan(
        case_context(case, artifact_dir=live_artifacts),
        config=dataclasses.replace(CONFIG, runner=SubprocessRunner()),
    )
    if any(
        f.kind is FindingKind.TOOL_ERROR and f.rule_id == "version-mismatch" for f in live.findings
    ):
        pytest.skip("a tool on PATH is not at its pinned version")
    replay = ReplayRunner(case_dir)
    replayed = scan(
        case_context(case, artifact_dir=replay_artifacts),
        config=dataclasses.replace(CONFIG, runner=replay),
    )
    hint = f"recording drifted; re-record with: {RERECORD.format(name=case_dir.name)}"
    assert replay.mismatches == [], hint
    assert _findings(live) == _findings(replayed), hint
    assert _coverage(live) == _coverage(replayed), hint
