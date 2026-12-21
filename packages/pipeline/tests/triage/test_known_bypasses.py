"""Known bypass of path suppression, recorded as a strict expected-fail test.

A SAST finding in a test-surface file is suppressed by path when no production
module imports it. A production module that loads the file by path, not by
import, is not followed, so the finding is suppressed although the file runs
in production. Each test asserts the desired behaviour (not suppressed).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import Finding, Manifest, Novelty
from crossguard_pipeline.stages import triage
from crossguard_pipeline.types import PullRequestRef, ReviewContext
from crossguard_testkit import examples
from crossguard_testkit.fixtures import load_webhook

HELPER = "import subprocess\n"
FINDING_ID = "a" * 32 + "-0"


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _sast(file: str) -> Finding:
    return examples.finding().model_copy(
        update={
            "file": file,
            "finding_id": FINDING_ID,
            "novelty": Novelty.NEW,
            "resolution": None,
            "resolution_reason": None,
        }
    )


def _suppressed(tmp_path: Path, main: str) -> tuple[str, ...]:
    head = _write(tmp_path / "head", {"app/main.py": main, "tests/helper.py": HELPER})
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=Manifest.model_validate(
            {"surfaces": [{"pattern": "tests/**", "surface": "test"}]}
        ),
        head_dir=head,
    )
    return triage(ctx, (_sast("tests/helper.py"),)).suppressed_by_path


def test_an_import_by_name_is_followed(tmp_path: Path) -> None:
    assert _suppressed(tmp_path, "import tests.helper\n") == ()


LOADED_BY_PATH = {
    "runpy-run-path": "import runpy\n\nrunpy.run_path('tests/helper.py')\n",
    "exec-open-read": "exec(open('tests/helper.py').read())\n",
    "spec-from-file-location": (
        "import importlib.util\n\n"
        "spec = importlib.util.spec_from_file_location('helper', 'tests/helper.py')\n"
        "module = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(module)\n"
    ),
}


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a test helper loaded by production by path is suppressed by path",
)
@pytest.mark.parametrize("main", list(LOADED_BY_PATH.values()), ids=list(LOADED_BY_PATH))
def test_known_bypass_helper_loaded_by_path(tmp_path: Path, main: str) -> None:
    assert _suppressed(tmp_path, main) == ()
