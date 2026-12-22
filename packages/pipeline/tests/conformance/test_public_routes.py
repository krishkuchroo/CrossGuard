"""``routes.public``: which routes need no dependency, and who may say so (D-27).

The fixture is the ``zzapp`` tree (rule ``/admin/**`` requires
``zzapp.auth.deps.require_admin``) with one more route on the app, or one
router of ``zzapp/routes/files.py`` for the templated paths.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import Finding, FindingKind, Manifest, Novelty
from crossguard_pipeline.conformance import (
    MANIFEST_PATH,
    PythonTree,
    check_route_tree,
    public_excuses,
)
from crossguard_pipeline.stages import manifest_checks
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext
from crossguard_testkit.fixtures import load_webhook

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n'
MAIN = (
    GUARD
    + """from fastapi import FastAPI
from zzapp.routes.admin import router

app = FastAPI()
app.include_router(router)
"""
)
ADMIN = (
    GUARD
    + """from fastapi import APIRouter, Depends
from zzapp.auth.deps import require_admin

router = APIRouter(prefix="/admin")


@router.get("/users")
def list_users(user=Depends(require_admin)):
    return []
"""
)
FILES = (
    GUARD
    + """from fastapi import APIRouter

router = APIRouter(prefix="/files")


@router.get("/{p:path}")
def read_file(p):
    return p
"""
)
BASE = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, "zzapp/routes/admin.py": ADMIN}
NO_RULE = "route-auth.no-matching-rule"
MISSING = "route-auth.missing-dependency"


def _on_app(path: str) -> dict[str, str]:
    """The base tree with one unguarded route ``path`` declared on the app."""
    route = f'\n\n@app.get("{path}")\ndef extra():\n    return "ok"\n'
    return {**BASE, "zzapp/main.py": MAIN + route}


def _with_files() -> dict[str, str]:
    main = MAIN + "from zzapp.routes.files import router as files\n\napp.include_router(files)\n"
    return {**BASE, "zzapp/main.py": main, "zzapp/routes/files.py": FILES}


def _manifest(*public: str) -> Manifest:
    return Manifest.model_validate(
        {
            "surfaces": [{"pattern": "tests/**", "surface": "test"}],
            "routes": {
                "rules": [
                    {
                        "id": "admin",
                        "pattern": "/admin/**",
                        "requires": "zzapp.auth.deps.require_admin",
                    }
                ],
                "public": list(public),
            },
        }
    )


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _violations(
    tmp_path: Path, files: dict[str, str], *public: str
) -> list[tuple[str, str | None]]:
    tree = PythonTree.load(_write(tmp_path / "head", files), max_bytes=100_000)
    reference = PythonTree.load(_write(tmp_path / "ref", BASE), max_bytes=100_000)
    found = check_route_tree(tree, _manifest(*public), reference=reference)
    return sorted((v.rule_id, v.manifest_rule) for v in found)


def test_a_route_without_a_rule_is_a_violation_unless_it_is_public(tmp_path: Path) -> None:
    files = _on_app("/health")
    assert _violations(tmp_path, files) == [(NO_RULE, None)]
    assert _violations(tmp_path, files, "/health") == []


def test_a_rule_wins_over_a_public_entry(tmp_path: Path) -> None:
    admin = ADMIN.replace("user=Depends(require_admin)", "")
    files = {**BASE, "zzapp/routes/admin.py": admin}
    assert _violations(tmp_path, files, "/admin/**") == [(MISSING, "admin")]


@pytest.mark.parametrize(
    ("public", "expected"),
    [("/files/**", []), ("/files/*", [(NO_RULE, None)])],
    ids=["every-path", "one-segment-only"],
)
def test_a_public_pattern_must_cover_every_path_a_templated_route_serves(
    tmp_path: Path, public: str, expected: list[tuple[str, str | None]]
) -> None:
    assert _violations(tmp_path, _with_files(), public) == expected


def test_a_route_that_also_serves_the_root_is_public_only_when_the_root_is(
    tmp_path: Path,
) -> None:
    # The admin rule could apply to the route too, so its dependency is
    # demanded whatever the public list says.
    files = _on_app("/{p:path}")
    missing = (MISSING, "admin")
    assert _violations(tmp_path, files, "/**") == [missing, (NO_RULE, None)]
    assert _violations(tmp_path, files, "/") == [missing, (NO_RULE, None)]
    assert _violations(tmp_path, files, "/**", "/") == [missing]


def test_a_rule_that_could_apply_to_a_public_templated_route_wins(tmp_path: Path) -> None:
    assert _violations(tmp_path, _on_app("/{v}/users"), "/*/users") == [(MISSING, "admin")]


def test_a_public_pattern_for_one_value_does_not_cover_the_parameter(tmp_path: Path) -> None:
    files = _on_app("/{v}/status")
    assert (NO_RULE, None) in _violations(tmp_path, files, "/v1/status")
    assert (NO_RULE, None) not in _violations(tmp_path, files, "/*/status")


def test_a_public_pattern_that_cannot_be_used_excuses_nothing(tmp_path: Path) -> None:
    assert _violations(tmp_path, _on_app("/health"), "/health/") == [(NO_RULE, None)]
    templated = _on_app("/open/{v}")
    assert _violations(tmp_path, templated, "/open/*/") == [(NO_RULE, None)]
    assert _violations(tmp_path, templated, "/open/*") == []


def test_the_root_and_a_path_the_matcher_refuses(tmp_path: Path) -> None:
    assert public_excuses(_manifest("/"), "/")
    assert not public_excuses(_manifest("/**"), "/")
    assert not public_excuses(_manifest("/"), "/health")
    assert not public_excuses(_manifest("/"), "/{v}")
    # A path the matcher refuses keeps its own reason, public or not.
    assert _violations(tmp_path, _on_app("/health/"), "/**") == [
        ("route-auth.unresolvable.unmatchable-path", None)
    ]


def _ctx(
    tmp_path: Path, head: dict[str, str], base: dict[str, str], manifest: Manifest
) -> ReviewContext:
    changed = tuple(
        ChangedFile(path=path, status="modified")
        for path in sorted(head)
        if head[path] != base.get(path)
    )
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest,
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", base),
        changed_files=changed,
    )


def _route_findings(findings: tuple[Finding, ...]) -> list[Finding]:
    return [f for f in findings if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]


def test_the_pull_requests_own_manifest_does_not_make_a_route_public(tmp_path: Path) -> None:
    base = {**BASE, MANIFEST_PATH: "routes: {rules: []}\n"}
    head = {**_on_app("/health"), MANIFEST_PATH: "routes: {rules: [], public: [/health]}\n"}
    findings = manifest_checks(_ctx(tmp_path, head, base, _manifest()))
    assert [(f.rule_id, f.novelty) for f in _route_findings(findings)] == [(NO_RULE, Novelty.NEW)]
    loosened = [f for f in findings if f.kind is FindingKind.MANIFEST_LOOSENED]
    assert [f.rule_id for f in loosened] == ["manifest.routes.public"]


def test_a_public_route_is_not_a_finding_on_either_side(tmp_path: Path) -> None:
    base = _on_app("/health")
    head = {**base, "zzapp/extra.py": GUARD}
    assert _route_findings(manifest_checks(_ctx(tmp_path, head, base, _manifest("/health")))) == []
    assert _violations(tmp_path / "base-side", base, "/health") == []
    unlisted = _route_findings(manifest_checks(_ctx(tmp_path, head, base, _manifest())))
    assert [(f.rule_id, f.novelty) for f in unlisted] == [(NO_RULE, Novelty.PRE_EXISTING)]
