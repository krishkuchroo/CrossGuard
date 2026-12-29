"""The manifests that this package brings for the projects of the suites."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from crossguard_contracts import GateMode, Manifest
from crossguard_contracts.manifest import SurfaceClass
from crossguard_eval.cve.lock import AFTER_CUTOFF, CVE_SUITES, load_lock
from crossguard_eval.errors import DataError
from crossguard_eval.pinfile import load_pin
from crossguard_eval.project_manifest import (
    default_manifests_dir,
    manifest_for,
    manifest_name,
    manifests_for,
)

BENCHMARK = "OWASP-Benchmark/BenchmarkPython"
SHIPPED = sorted(default_manifests_dir().iterdir())
HEADER = """\
# source: https://example.org/readme
# source: https://example.org/docs
# written: 2026-01-02
# note: the same author wrote this manifest and the verifier
"""
BODY = """\
schema_version: "1"
# A comment.
surfaces:
  # Another one.
  - {pattern: "tests/**", surface: test}
"""


def written(directory: Path, text: str, name: str = "acme--some-thing.yaml") -> Path:
    (directory / name).write_text(text)
    return directory


def test_the_comment_lines_are_left_out_and_the_sources_are_given(tmp_path: Path) -> None:
    found = manifest_for("Acme/Some-Thing", written(tmp_path, HEADER + BODY))
    assert found.content == (
        b'schema_version: "1"\nsurfaces:\n  - {pattern: "tests/**", surface: test}\n'
    )
    assert found.sources == ("https://example.org/readme", "https://example.org/docs")


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (BODY, "does not name its source"),
        (HEADER.replace("https://", "") + BODY, "does not name its source"),
        (HEADER.replace("# written: 2026-01-02\n", "") + BODY, "when it was written"),
        (HEADER.replace("the same author", "somebody") + BODY, "one author wrote it"),
        (HEADER + "surfaces: [", "is not a valid manifest"),
        (HEADER, "is not a valid manifest"),
        (HEADER + BODY + "other: 1\n", "is not a valid manifest"),
        (HEADER + BODY + "gate: {mode: shadow}\n", "shadow mode"),
        (HEADER + BODY + "gate: {waiver_approvers: [7]}\n", "may waive"),
        (
            HEADER + BODY + "untrusted_inputs:\n  - |\n    a\n    # b\n",
            "a value with a line that starts with #",
        ),
    ],
)
def test_a_manifest_that_no_run_must_use_is_refused(text: str, reason: str, tmp_path: Path) -> None:
    with pytest.raises(DataError, match=reason) as caught:
        manifest_for("acme/some-thing", written(tmp_path, text))
    # An error of validation would quote the file.
    assert caught.value.__context__ is None


def test_a_project_without_a_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(DataError, match=r"acme--some-thing\.yaml is missing"):
        manifest_for("acme/some-thing", tmp_path)
    written(tmp_path, HEADER + BODY)
    repos = ["acme/some-thing", "acme/b", "Acme/a", "acme/b"]
    with pytest.raises(DataError, match=r"no manifest yet: acme--a\.yaml, acme--b\.yaml$"):
        manifests_for(repos, tmp_path)


@pytest.mark.parametrize("repo", ["thing", "a/b/c", "../x", "a/..", "a/b\n"])
def test_what_names_no_repository_names_no_file(repo: str) -> None:
    with pytest.raises(DataError, match="name of a repository"):
        manifest_name(repo)


def test_two_repositories_of_one_project_share_a_file() -> None:
    assert manifest_name("encode/starlette") == manifest_name("Kludex/starlette")
    assert manifest_name("kludex/starlette") == "kludex--starlette.yaml"


def test_the_template_leaves_everything_to_the_writer() -> None:
    template = Manifest.from_yaml((default_manifests_dir() / "template.yaml").read_text())
    # Everything but the surfaces is as the contract has it.
    assert template == Manifest(surfaces=template.surfaces)
    assert {rule.surface for rule in template.surfaces} == {
        SurfaceClass.TEST,
        SurfaceClass.DOCS,
        SurfaceClass.TOOLING,
    }
    assert template.gate.mode is GateMode.ENFORCE
    # A framework ships its helpers for tests as a part of the product.
    assert template.surface_for("django/test/client.py") is SurfaceClass.PRODUCTION


def test_the_manifest_of_the_benchmark_is_the_template() -> None:
    found = manifest_for(BENCHMARK, default_manifests_dir())
    manifest = Manifest.from_yaml(found.content.decode())
    template = Manifest.from_yaml((default_manifests_dir() / "template.yaml").read_text())
    assert manifest == template
    pin = load_pin("owasp-benchmark-python")
    assert pin.repo == BENCHMARK
    assert found.sources == (f"https://github.com/{pin.repo}/blob/{pin.commit}/README.md",)
    # The files under test are production, or a finding in them would be let through.
    assert manifest.surface_for("testcode/BenchmarkTest00001.py") is SurfaceClass.PRODUCTION


@pytest.mark.parametrize("path", SHIPPED, ids=lambda path: path.name)
def test_no_shipped_file_names_a_vulnerability(path: Path) -> None:
    form = re.compile(r"\b(cve-\d|ghsa-|pysec-|osv-\d|cwe-\d)", re.IGNORECASE)
    assert form.search(path.name + "\n" + path.read_text()) is None


def test_every_shipped_file_is_the_manifest_of_a_known_project() -> None:
    selections = [load_lock(suite=suite).selection for suite in CVE_SUITES]
    cases = [entry for selection in selections if selection for entry in selection.cases]
    projects = {BENCHMARK} | {entry.repo for entry in cases}
    names = {path.name for path in SHIPPED}
    assert names <= {manifest_name(repo) for repo in projects} | {"template.yaml"}


def test_every_project_of_the_cve_set_has_a_manifest() -> None:
    selection = load_lock().selection
    assert selection is not None
    manifests_for((entry.repo for entry in selection.cases), default_manifests_dir())


@pytest.mark.xfail(strict=True, reason="somebody who does not see the advisories writes them")
def test_every_project_of_the_set_after_the_cutoff_has_a_manifest() -> None:
    selection = load_lock(suite=AFTER_CUTOFF).selection
    assert selection is not None
    manifests_for((entry.repo for entry in selection.cases), default_manifests_dir())
