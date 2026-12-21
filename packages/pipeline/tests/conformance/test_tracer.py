"""The first slice through manifest_checks and triage: manifest status,
protected files, path suppression and three triggers."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from crossguard_contracts import (
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    Manifest,
    Novelty,
)
from crossguard_pipeline.conformance import STAGE_TOOL, changed_paths
from crossguard_pipeline.stages import manifest_checks, triage
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext
from crossguard_testkit import examples
from crossguard_testkit.fixtures import load_webhook


def _pr(labels: tuple[str, ...] = ()) -> PullRequestRef:
    return dataclasses.replace(
        PullRequestRef.from_pull_request_event(load_webhook()), labels=labels
    )


def _tree(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _manifest(**fields: object) -> Manifest:
    data: dict[str, object] = {"surfaces": [{"pattern": "tests/**", "surface": "test"}]}
    data.update(fields)
    return Manifest.model_validate(data)


def _sast(file: str, finding_id: str, novelty: Novelty = Novelty.NEW) -> Finding:
    return examples.finding().model_copy(
        update={
            "file": file,
            "finding_id": finding_id,
            "novelty": novelty,
            "resolution": None,
            "resolution_reason": None,
        }
    )


def test_missing_manifest_and_a_changed_workflow(tmp_path: Path) -> None:
    head = _tree(tmp_path / "head", {".github/workflows/ci.yml": "on: push\n"})
    ctx = ReviewContext(
        pr=_pr(),
        manifest=None,
        head_dir=head,
        changed_files=(ChangedFile(path=".github/workflows/ci.yml", status="modified"),),
    )
    findings = manifest_checks(ctx)
    kinds = [f.kind for f in findings]
    assert FindingKind.MANIFEST_MISSING in kinds
    assert kinds.count(FindingKind.MANIFEST_MISSING) == 1
    assert FindingKind.MANIFEST_INVALID not in kinds
    (protected,) = [f for f in findings if f.kind is FindingKind.PROTECTED_FILE_CHANGED]
    assert protected.rule_id == "protected-file:.github/workflows/**"
    assert protected.file == ".github/workflows/ci.yml"
    for finding in findings:
        assert finding.source is FindingSource.MANIFEST_CHECK
        assert finding.finding_class is FindingClass.POLICY
        assert finding.tool == STAGE_TOOL == "crossguard"
    assert len({f.finding_id for f in findings}) == len(findings)


def test_unparsable_default_branch_manifest_is_invalid(tmp_path: Path) -> None:
    default = _tree(tmp_path / "default", {"security-arch.yaml": "gate: [\n"})
    ctx = ReviewContext(pr=_pr(), manifest=None, default_branch_dir=default)
    kinds = [f.kind for f in manifest_checks(ctx)]
    assert kinds.count(FindingKind.MANIFEST_INVALID) == 1
    assert FindingKind.MANIFEST_MISSING not in kinds


def test_default_branch_without_manifest_is_missing(tmp_path: Path) -> None:
    default = _tree(tmp_path / "default", {"README.md": "x\n"})
    ctx = ReviewContext(pr=_pr(), manifest=None, default_branch_dir=default)
    kinds = [f.kind for f in manifest_checks(ctx)]
    assert kinds.count(FindingKind.MANIFEST_MISSING) == 1


def test_a_manifest_gives_no_status_finding(tmp_path: Path) -> None:
    ctx = ReviewContext(pr=_pr(), manifest=_manifest(), head_dir=_tree(tmp_path / "head", {}))
    assert manifest_checks(ctx) == ()


def test_rename_away_from_a_protected_name(tmp_path: Path) -> None:
    head = _tree(tmp_path / "head", {"x.json": "{}\n"})
    ctx = ReviewContext(
        pr=_pr(),
        manifest=_manifest(),
        head_dir=head,
        changed_files=(ChangedFile(path="x.json", status="renamed", previous_path=".mcp.json"),),
    )
    protected = [f for f in manifest_checks(ctx) if f.kind is FindingKind.PROTECTED_FILE_CHANGED]
    assert [(f.file, f.rule_id) for f in protected] == [(".mcp.json", "protected-file:.mcp.json")]


def test_changed_paths_keeps_both_names_and_drops_invalid_ones() -> None:
    changed = (
        ChangedFile(path="b.py", status="renamed", previous_path="a.py"),
        ChangedFile(path="a.py", status="modified"),
        ChangedFile(path="../escape", status="added"),
    )
    assert changed_paths(changed) == ("b.py", "a.py")


def test_test_helper_no_production_module_imports_is_suppressed(tmp_path: Path) -> None:
    head = _tree(
        tmp_path / "head",
        {"app/main.py": "import os\n", "tests/helper.py": "import subprocess\n"},
    )
    findings = (_sast("tests/helper.py", "a" * 32 + "-0"), _sast("app/main.py", "b" * 32 + "-0"))
    ctx = ReviewContext(pr=_pr(), manifest=_manifest(), head_dir=head)
    result = triage(ctx, findings)
    assert result.findings == findings
    assert result.suppressed_by_path == ("a" * 32 + "-0",)
    assert result.escalated_finding_ids == ("b" * 32 + "-0",)


def test_test_helper_a_production_module_imports_is_not_suppressed(tmp_path: Path) -> None:
    head = _tree(
        tmp_path / "head",
        {"app/main.py": "import tests.helper\n", "tests/helper.py": "import subprocess\n"},
    )
    findings = (_sast("tests/helper.py", "a" * 32 + "-0"),)
    ctx = ReviewContext(pr=_pr(), manifest=_manifest(), head_dir=head)
    result = triage(ctx, findings)
    assert result.findings == findings
    assert result.suppressed_by_path == ()


def test_a_non_python_finding_on_a_test_surface_is_never_suppressed(tmp_path: Path) -> None:
    head = _tree(
        tmp_path / "head",
        {
            "app/main.py": "import os\n",
            "src/app.js": "require('../tests/helper.js');\n",
            "tests/helper.js": "eval(process.argv[2]);\n",
            "tests/run": "#!/usr/bin/env python3\nimport subprocess\n",
            "tests/helper.py": "import subprocess\n",
        },
    )
    findings = (
        _sast("tests/helper.js", "a" * 32 + "-0"),
        _sast("tests/run", "b" * 32 + "-0"),
        _sast("tests/helper.py", "c" * 32 + "-0"),
    )
    ctx = ReviewContext(pr=_pr(), manifest=_manifest(), head_dir=head)
    result = triage(ctx, findings)
    assert result.findings == findings
    assert result.suppressed_by_path == ("c" * 32 + "-0",)


def test_nothing_is_suppressed_without_a_manifest_or_a_head(tmp_path: Path) -> None:
    head = _tree(tmp_path / "head", {"tests/helper.py": "import subprocess\n"})
    findings = (_sast("tests/helper.py", "a" * 32 + "-0"),)
    no_manifest = ReviewContext(pr=_pr(), manifest=None, head_dir=head)
    assert triage(no_manifest, findings).suppressed_by_path == ()
    no_head = ReviewContext(pr=_pr(), manifest=_manifest(), head_dir=None)
    assert triage(no_head, findings).suppressed_by_path == ()


def test_only_the_enabled_trigger_fires(tmp_path: Path) -> None:
    manifest = _manifest(
        sensitive_paths=["app/**"],
        gate={"escalation_triggers": ["security_review_label"]},
    )
    head = _tree(tmp_path / "head", {"app/main.py": "x = 1\n"})
    ctx = ReviewContext(
        pr=_pr(labels=("security-review",)),
        manifest=manifest,
        head_dir=head,
        changed_files=(ChangedFile(path="app/main.py", status="modified"),),
    )
    result = triage(ctx, (_sast("app/main.py", "b" * 32 + "-0"),))
    assert result.triggers == (EscalationTrigger.SECURITY_REVIEW_LABEL,)
    assert result.escalated_finding_ids == ()


def test_triggers_come_out_in_enum_order(tmp_path: Path) -> None:
    manifest = _manifest(sensitive_paths=["app/**"])
    head = _tree(tmp_path / "head", {"app/main.py": "x = 1\n"})
    ctx = ReviewContext(
        pr=_pr(labels=("security-review",)),
        manifest=manifest,
        head_dir=head,
        changed_files=(ChangedFile(path="app/main.py", status="modified"),),
    )
    findings = (
        _sast("app/main.py", "c" * 32 + "-0", Novelty.PRE_EXISTING),
        _sast("app/main.py", "b" * 32 + "-0"),
    )
    result = triage(ctx, findings)
    order = list(EscalationTrigger)
    assert list(result.triggers) == sorted(result.triggers, key=order.index)
    assert len(set(result.triggers)) == len(result.triggers)
    assert {
        EscalationTrigger.NEW_SAST_FINDING,
        EscalationTrigger.SENSITIVE_PATH,
        EscalationTrigger.SECURITY_REVIEW_LABEL,
    } <= set(result.triggers)
    assert result.escalated_finding_ids == ("b" * 32 + "-0",)
