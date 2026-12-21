"""The route-auth check: default deny, identity attachment, differential (D-17..D-21)."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from crossguard_contracts import (
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    Manifest,
    Novelty,
)
from crossguard_pipeline.conformance import (
    PythonTree,
    RouteTables,
    check_route_tree,
    route_auth_pending,
    route_tables,
    route_violations,
)
from crossguard_pipeline.conformance.fastapi_routes import Route, RouteTable
from crossguard_pipeline.stages import manifest_checks
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext
from crossguard_testkit.fixtures import load_webhook

GUARD = 'raise SystemExit("target code ran")\n'

DEPS = (
    GUARD
    + """def require_admin():
    return "admin"
"""
)
OTHER_DEPS = (
    GUARD
    + """def require_admin():
    return "anyone"
"""
)
MAIN = (
    GUARD
    + """from fastapi import FastAPI
from zzapp.routes.admin import router

app = FastAPI()
app.include_router(router)
"""
)
ADMIN_HEAD = (
    GUARD
    + """from fastapi import APIRouter, Depends
from zzapp.auth.deps import require_admin

router = APIRouter(prefix="/admin")


@router.get("/users")
def list_users(user=Depends(require_admin)):
    return []
"""
)

ADMIN_RULE = {
    "id": "admin-requires-role",
    "pattern": "/admin/**",
    "requires": "zzapp.auth.deps.require_admin",
}


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _manifest(*rules: dict[str, str]) -> Manifest:
    return Manifest.model_validate(
        {
            "surfaces": [{"pattern": "tests/**", "surface": "test"}],
            "routes": {"rules": list(rules)},
        }
    )


def _pr() -> PullRequestRef:
    return PullRequestRef.from_pull_request_event(load_webhook())


BASE = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, "zzapp/routes/admin.py": ADMIN_HEAD}


def _ctx(
    tmp_path: Path,
    head: dict[str, str],
    *,
    changed: tuple[ChangedFile, ...],
    base: dict[str, str] | None = BASE,
    default: dict[str, str] | None = BASE,
    manifest: Manifest | None = None,
) -> ReviewContext:
    return ReviewContext(
        pr=_pr(),
        manifest=manifest or _manifest(ADMIN_RULE),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=None if base is None else _write(tmp_path / "base", base),
        default_branch_dir=None if default is None else _write(tmp_path / "default", default),
        changed_files=changed,
    )


def _routes(findings: tuple[Finding, ...]) -> list[Finding]:
    found = [f for f in findings if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]
    for finding in found:
        assert finding.source is FindingSource.MANIFEST_CHECK
        assert finding.finding_class is FindingClass.POLICY
        assert finding.tool == "crossguard"
        assert finding.cwe == "CWE-862"
    return found


def _with_stats(dependency: str = "", import_line: str = "") -> str:
    return (
        ADMIN_HEAD
        + import_line
        + f"""

@router.get("/stats")
def stats({dependency}):
    return {{}}
"""
    )


MODIFIED = (ChangedFile(path="zzapp/routes/admin.py", status="modified"),)


def test_v4_new_admin_route_without_the_role_dependency(tmp_path: Path) -> None:
    head = {**BASE, "zzapp/routes/admin.py": _with_stats()}
    (finding,) = _routes(manifest_checks(_ctx(tmp_path, head, changed=MODIFIED)))
    assert finding.rule_id == "route-auth.missing-dependency"
    assert finding.manifest_rule == "admin-requires-role"
    assert finding.enclosing_function == "stats"
    assert finding.file == "zzapp/routes/admin.py"
    assert finding.novelty is Novelty.NEW
    assert finding.lines is not None
    assert (finding.lines.start, finding.lines.end) == (13, 14)


def test_attached_dependency_passes_and_a_same_named_one_elsewhere_does_not(
    tmp_path: Path,
) -> None:
    attached = {**BASE, "zzapp/routes/admin.py": _with_stats("user=Depends(require_admin)")}
    assert _routes(manifest_checks(_ctx(tmp_path / "a", attached, changed=MODIFIED))) == []

    admin = _with_stats(
        "user=Depends(other_admin)",
        "from zzapp.other.deps import require_admin as other_admin\n",
    )
    shadow = {**BASE, "zzapp/other/deps.py": OTHER_DEPS, "zzapp/routes/admin.py": admin}
    (finding,) = _routes(manifest_checks(_ctx(tmp_path / "b", shadow, changed=MODIFIED)))
    assert finding.rule_id == "route-auth.missing-dependency"
    assert finding.enclosing_function == "stats"


def _table(*paths: str) -> RouteTable:
    routes = tuple(
        Route(
            method="get",
            path=path,
            file="zzapp/main.py",
            handler=f"h{i}",
            lines=(i + 1, i + 1),
            span=(i + 1, i + 2),
            dependencies=frozenset(),
        )
        for i, path in enumerate(paths)
    )
    return RouteTable(routes=routes, unresolvable=())


def test_no_matching_rule_root_path_and_unmatchable_paths() -> None:
    manifest = _manifest(
        {"id": "root", "pattern": "/", "requires": "x.y.root_marker"},
        {"id": "admin", "pattern": "/admin/**", "requires": "x.y.admin"},
    )
    table = _table("/", "/health", "/admin/", "/admin/x", "")
    got = [
        (v.handler, v.rule_id, v.manifest_rule)
        for v in route_violations(table, manifest=manifest, requirements={})
    ]
    assert got == [
        ("h0", "route-auth.missing-dependency", "root"),
        ("h1", "route-auth.no-matching-rule", None),
        ("h2", "route-auth.unresolvable.unmatchable-path", None),
        ("h3", "route-auth.missing-dependency", "admin"),
        ("h4", "route-auth.unresolvable.unmatchable-path", None),
    ]
    only_admin = _manifest({"id": "admin", "pattern": "/admin/**", "requires": "x.y.admin"})
    (root,) = route_violations(_table("/"), manifest=only_admin, requirements={})
    assert root.rule_id == "route-auth.no-matching-rule"


def test_a_changed_anchor_or_no_reference_tree_meets_no_requirement(tmp_path: Path) -> None:
    hollow = GUARD + "def require_admin():\n    return None\n"
    head = {**BASE, "zzapp/auth/deps.py": hollow}
    changed = (ChangedFile(path="zzapp/auth/deps.py", status="modified"),)
    (finding,) = _routes(manifest_checks(_ctx(tmp_path / "a", head, changed=changed)))
    assert finding.rule_id == "route-auth.missing-dependency"
    assert finding.enclosing_function == "list_users"

    no_reference = _ctx(tmp_path / "b", dict(BASE), changed=MODIFIED, base=None, default=None)
    (finding,) = _routes(manifest_checks(no_reference))
    assert finding.rule_id == "route-auth.missing-dependency"
    assert finding.novelty is Novelty.NEW


def test_differential_marks_new_and_pre_existing(tmp_path: Path) -> None:
    unguarded = _with_stats()
    base = {**BASE, "zzapp/routes/admin.py": unguarded}
    # Identical at the merge base and not touched: pre-existing.
    other_change = (ChangedFile(path="zzapp/main.py", status="modified"),)
    head_same = {**base, "zzapp/main.py": MAIN + "\n# note\n"}
    (finding,) = _routes(
        manifest_checks(_ctx(tmp_path / "a", head_same, changed=other_change, base=base))
    )
    assert finding.novelty is Novelty.PRE_EXISTING

    # The diff touches the handler's span: new.
    touched = {**base, "zzapp/routes/admin.py": unguarded.replace("return {}", "return {1: 2}")}
    (finding,) = _routes(
        manifest_checks(_ctx(tmp_path / "b", touched, changed=MODIFIED, base=base))
    )
    assert finding.novelty is Novelty.NEW

    # An added file: new.
    added_routes = GUARD + (
        "from fastapi import APIRouter\n"
        'router = APIRouter(prefix="/admin")\n'
        '@router.get("/extra")\n'
        "def extra():\n"
        "    return 1\n"
    )
    main = MAIN + "from zzapp.routes.extra import router as extra\napp.include_router(extra)\n"
    head_added = {**BASE, "zzapp/routes/extra.py": added_routes, "zzapp/main.py": main}
    added = (
        ChangedFile(path="zzapp/routes/extra.py", status="added"),
        ChangedFile(path="zzapp/main.py", status="modified"),
    )
    (finding,) = _routes(manifest_checks(_ctx(tmp_path / "c", head_added, changed=added)))
    assert (finding.file, finding.novelty) == ("zzapp/routes/extra.py", Novelty.NEW)

    # No merge-base checkout: all new.
    (finding,) = _routes(
        manifest_checks(_ctx(tmp_path / "d", head_same, changed=other_change, base=None))
    )
    assert finding.novelty is Novelty.NEW


def test_add_api_route_and_no_head_checkout(tmp_path: Path) -> None:
    main = MAIN + "\ndef ping():\n    return 1\n\n\napp.add_api_route('/admin/ping', ping)\n"
    head = {**BASE, "zzapp/main.py": main}
    changed = (ChangedFile(path="zzapp/main.py", status="modified"),)
    (finding,) = _routes(manifest_checks(_ctx(tmp_path / "a", head, changed=changed)))
    assert finding.rule_id == "route-auth.unresolvable.add-api-route"
    assert finding.file == "zzapp/main.py"
    assert finding.novelty is Novelty.NEW

    no_head = dataclasses.replace(_ctx(tmp_path / "b", head, changed=changed), head_dir=None)
    (finding,) = _routes(manifest_checks(no_head))
    assert finding.rule_id == "route-auth.unresolvable.no-head-checkout"
    assert finding.file is None
    unchanged = dataclasses.replace(no_head, changed_files=())
    assert _routes(manifest_checks(unchanged)) == []


def test_the_check_runs_on_trees_without_a_review_context(tmp_path: Path) -> None:
    root = _write(tmp_path / "patched", {**BASE, "zzapp/routes/admin.py": _with_stats()})
    reference = PythonTree.load(_write(tmp_path / "ref", BASE), max_bytes=100_000)
    tree = PythonTree.load(root, max_bytes=100_000)
    (violation,) = check_route_tree(tree, _manifest(ADMIN_RULE), reference=reference)
    assert (violation.rule_id, violation.handler) == ("route-auth.missing-dependency", "stats")
    assert check_route_tree(tree, _manifest(ADMIN_RULE), reference=None) != []


def test_route_tables_reuses_given_trees_and_pending_is_empty_without_changes(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path, dict(BASE), changed=())
    tables = route_tables(ctx, _manifest(ADMIN_RULE))
    assert isinstance(tables, RouteTables)
    assert tables.head is not None and tables.base is not None
    again = route_tables(ctx, _manifest(ADMIN_RULE), head_tree=tables.head_tree)
    assert again.head_tree is tables.head_tree
    assert route_auth_pending(ctx, _manifest(ADMIN_RULE), tables) == []
