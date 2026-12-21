"""No input file can raise out of manifest_checks: too-deep inputs fail closed."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import FindingKind, Manifest
from crossguard_pipeline.conformance import (
    PythonTree,
    Symbol,
    UnresolvableRoute,
    check_route_tree,
    definition_digest,
    extract_route_table,
    fastapi_routes,
    manifest_diff,
)
from crossguard_pipeline.conformance.manifest_diff import (
    DOCUMENT,
    ManifestDirection,
    compare_manifest_sources,
)
from crossguard_pipeline.stages import manifest_checks
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext
from crossguard_testkit.fixtures import load_webhook

TERMS = "+".join(["1"] * 3000)
"""A 3000-term expression: it parses, and ``ast.dump`` recurses past the limit."""
CHAIN = ".".join(["a"] * 3000)
DEPS = "def require_admin():\n    return True\n"
DEEP_DEPS = f"def require_admin():\n    return {TERMS}\n"
MAIN = (
    "from fastapi import Depends, FastAPI\n"
    "from zzapp.auth.deps import require_admin\n\n"
    "app = FastAPI()\n\n\n"
    '@app.get("/admin/x")\n'
    "def x(user=Depends(require_admin)):\n"
    "    return 1\n"
)
ANCHOR = "zzapp.auth.deps.require_admin"
LIMIT = 1_000_000


def _manifest() -> Manifest:
    return Manifest.model_validate(
        {"routes": {"rules": [{"id": "admin", "pattern": "/admin/**", "requires": ANCHOR}]}}
    )


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _tree(root: Path, files: dict[str, str]) -> PythonTree:
    return PythonTree.load(_write(root, files), max_bytes=LIMIT)


def test_a_too_deep_anchor_has_no_digest(tmp_path: Path) -> None:
    tree = _tree(tmp_path, {"zzapp/auth/deps.py": DEEP_DEPS})
    assert tree.module("zzapp/auth/deps.py") is not None  # it parses
    assert definition_digest(tree, Symbol("zzapp/auth/deps.py", "require_admin")) is None


def test_manifest_checks_reports_a_too_deep_anchor_as_changed(tmp_path: Path) -> None:
    base = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN}
    head = {**base, "zzapp/auth/deps.py": DEEP_DEPS}
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=_manifest(),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", base),
        changed_files=(ChangedFile(path="zzapp/auth/deps.py", status="modified"),),
    )
    findings = manifest_checks(ctx)
    kinds = {f.kind for f in findings}
    assert FindingKind.TRUST_ANCHOR_CHANGED in kinds
    assert FindingKind.ROUTE_AUTH_VIOLATION in kinds  # the changed anchor is unmet


def test_a_long_attribute_chain_does_not_raise(tmp_path: Path) -> None:
    main = MAIN + f"\nX = {CHAIN}\n\n\n@{CHAIN}.get('/admin/y')\ndef y():\n    return 1\n"
    tree = _tree(tmp_path, {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": main})
    table = extract_route_table(tree, is_test_path=lambda path: False)
    assert UnresolvableRoute.UNRESOLVED_ROUTER in {c.reason for c in table.unresolvable}


def test_an_extraction_that_exhausts_the_stack_is_one_violation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def exhausted(self: object) -> None:
        del self
        raise RecursionError

    files = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN}
    reference = _tree(tmp_path / "ref", files)
    tree = _tree(tmp_path / "head", files)
    assert check_route_tree(tree, _manifest(), reference=reference) == []
    monkeypatch.setattr(fastapi_routes._Extractor, "scan", exhausted)  # pyright: ignore[reportPrivateUsage]
    (violation,) = check_route_tree(tree, _manifest(), reference=reference)
    assert violation.rule_id == "route-auth.unresolvable.analysis-limit"
    assert violation.file is None


def test_a_too_deep_manifest_is_one_loosening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    del tmp_path
    deep = ("gate: " + "[" * 5000 + "]" * 5000 + "\n").encode()
    (change,) = compare_manifest_sources(b"", deep)
    assert (change.field_path, change.direction) == (DOCUMENT, ManifestDirection.LOOSENED)

    def exhausted(base: Manifest, head: Manifest) -> None:
        del base, head
        raise RecursionError

    monkeypatch.setattr(manifest_diff, "compare_manifests", exhausted)
    (change,) = compare_manifest_sources(b"", b"gate:\n  mode: enforce\n")
    assert (change.field_path, change.direction) == (DOCUMENT, ManifestDirection.LOOSENED)
