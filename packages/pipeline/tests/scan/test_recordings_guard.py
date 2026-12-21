"""Committed recordings and package source hold no secret-shaped text."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from crossguard_pipeline.scanning.replay import SECRET_MARKERS, expand_markers, scrub_secrets

PIPELINE = Path(__file__).resolve().parent.parent.parent
RECORDINGS = PIPELINE / "tests" / "fixtures" / "recordings"
SOURCE = PIPELINE / "src" / "crossguard_pipeline"

_PEM = "-----BEGIN" + r"[ A-Z0-9_-]{0,100}" + "PRIVATE" + r" KEY"
SECRET_SHAPES = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36}"),
    re.compile(r"sk_live_[A-Za-z0-9]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(_PEM),
)


def _files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts)


def _shapes_in(data: bytes) -> list[str]:
    text = data.decode("utf-8", errors="replace")
    return [pattern.pattern for pattern in SECRET_SHAPES if pattern.search(text)]


@pytest.mark.parametrize("root", [RECORDINGS, SOURCE], ids=["recordings", "source"])
def test_no_secret_shaped_text_is_committed(root: Path) -> None:
    files = _files(root)
    assert files
    offenders = {
        str(p.relative_to(PIPELINE)): s for p in files if (s := _shapes_in(p.read_bytes()))
    }
    assert offenders == {}


def test_the_patterns_catch_every_expanded_marker() -> None:
    for name in SECRET_MARKERS:
        expanded = expand_markers(f"value = @@SECRET:{name}@@\n".encode())
        if name != "password":
            assert _shapes_in(expanded), name
        assert scrub_secrets(expanded) == f"value = @@SECRET:{name}@@\n".encode()


def test_every_recording_states_how_it_was_made() -> None:
    metas = sorted(RECORDINGS.glob("*/meta.json"))
    assert metas
    for meta_path in metas:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        assert isinstance(meta["tools"], dict) and meta["tools"]
        assert meta["generated_by"] == "packages/pipeline/tests/recordings/record.py"
        assert isinstance(meta["calls"], list) and meta["calls"]
        for call in meta["calls"]:
            assert isinstance(call["argv"], list) and call["argv"]
            assert all(isinstance(arg, str) for arg in call["argv"])
            for output in call.get("outputs", {}).values():
                assert (meta_path.parent / output).is_file()
