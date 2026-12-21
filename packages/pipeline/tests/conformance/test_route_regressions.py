"""Regression tests for the second gap closure of phase 2 (B1 to B6).

Each test is built from the snippet that reproduced the defect. The fixture is
the ``zzapp`` tree: rule ``/admin/**`` requires ``zzapp.auth.deps.require_admin``;
``zzapp/main.py`` creates ``app = FastAPI()`` and includes the router of
``zzapp/routes/admin.py``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import Finding, FindingKind, Manifest
from crossguard_pipeline.analysis.pysource import (
    enclosing_function,
    parse_module,
    safe_qualname,
    scope_spans,
)
from crossguard_pipeline.conformance import (
    PythonTree,
    check_route_tree,
    fastapi_routes,
    route_check,
)
from crossguard_pipeline.stages import manifest_checks
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext
from crossguard_testkit.fixtures import load_webhook

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n\n\ndef require_user():\n    return "u"\n'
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
BASE = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, "zzapp/routes/admin.py": ADMIN}
PREFIX = "route-auth.unresolvable."
ADMIN_RULE = {"id": "admin", "pattern": "/admin/**", "requires": "zzapp.auth.deps.require_admin"}


def _manifest(*rules: dict[str, str]) -> Manifest:
    return Manifest.model_validate(
        {
            "surfaces": [{"pattern": "tests/**", "surface": "test"}],
            "routes": {"rules": list(rules) or [ADMIN_RULE]},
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
    tmp_path: Path, files: dict[str, str], manifest: Manifest | None = None
) -> list[route_check.RouteViolation]:
    tree = PythonTree.load(_write(tmp_path / "head", files), max_bytes=1_000_000)
    reference = PythonTree.load(_write(tmp_path / "ref", BASE), max_bytes=1_000_000)
    return check_route_tree(tree, manifest or _manifest(), reference=reference)


def _rule_ids(tmp_path: Path, files: dict[str, str], manifest: Manifest | None = None) -> set[str]:
    return {v.rule_id for v in _violations(tmp_path, files, manifest)}


def _route_findings(
    tmp_path: Path, head: dict[str, str], changed: str, manifest: Manifest | None = None
) -> list[Finding]:
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest or _manifest(),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", BASE),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=(ChangedFile(path=changed, status="added"),),
    )
    return [f for f in manifest_checks(ctx) if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]


# --- B1: a router reference under a node with no line number ------------------

NO_LINENO = {
    "with": "with app:\n    pass\n",
    "default": "def f(a=app):\n    return a\n",
    "annotation": "def f(a: app):\n    return a\n",
    "async-with": "async def f():\n    async with lifespan(app):\n        pass\n",
    "match-guard": "match 1:\n    case 1 if app:\n        pass\n",
    "keyword-default": "def f(*, a=app):\n    return a\n",
}


@pytest.mark.parametrize("snippet", list(NO_LINENO.values()), ids=list(NO_LINENO))
@pytest.mark.parametrize("where", ["zzapp/extra.py", "tests/extra.py"])
def test_a_reference_under_a_node_without_lines_is_a_violation_not_a_crash(
    tmp_path: Path, snippet: str, where: str
) -> None:
    extra = GUARD + "from zzapp.main import app\n\n\ndef lifespan(a):\n    return a\n\n\n" + snippet
    findings = _route_findings(tmp_path, {**BASE, where: extra}, where)
    if where.startswith("tests/") and "lifespan(app)" in snippet:
        # Passing a router to a call is allowed in a test file no production
        # module imports; the point here is that the stage does not raise.
        assert findings == []
        return
    assert findings, "a reference the adapter does not read must be a violation"
    for finding in findings:
        assert finding.rule_id.startswith(PREFIX)
        assert finding.file == where
        assert finding.lines is not None and finding.lines.start >= 1


def test_an_exception_inside_the_extractor_is_one_violation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(self: object) -> None:
        raise ValueError("unexpected")

    monkeypatch.setattr(fastapi_routes._Extractor, "scan", boom)  # pyright: ignore[reportPrivateUsage]
    findings = _route_findings(tmp_path, dict(BASE), "zzapp/main.py")
    assert [f.rule_id for f in findings] == [PREFIX + "analysis-error"]
    assert findings[0].file is None


def test_an_exception_inside_the_route_check_is_one_violation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*args: object, **kwargs: object) -> list[route_check.RouteViolation]:
        raise TypeError("unexpected")

    monkeypatch.setattr(route_check, "route_violations", boom)
    findings = _route_findings(tmp_path, dict(BASE), "zzapp/main.py")
    assert [f.rule_id for f in findings] == [PREFIX + "analysis-error"]


def test_an_interrupt_inside_the_extractor_propagates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupt(self: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(fastapi_routes._Extractor, "scan", interrupt)  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(KeyboardInterrupt):
        _route_findings(tmp_path, dict(BASE), "zzapp/main.py")


def test_the_construct_carries_the_statement_lines(tmp_path: Path) -> None:
    extra = GUARD + "from zzapp.main import app\n\nwith app:\n    pass\n"
    violations = _violations(tmp_path, {**BASE, "zzapp/extra.py": extra})
    assert {v.rule_id for v in violations} == {PREFIX + "router-used-in-unknown-way"}
    assert [v.lines for v in violations] == [(4, 5)]
    assert _rule_ids(tmp_path / "plain", dict(BASE)) == set()


# --- B2: a templated segment is not literal text -------------------------------

API_RULES = (
    {"id": "v1-admin", "pattern": "/api/v1/admin/**", "requires": "zzapp.auth.deps.require_admin"},
    {"id": "api", "pattern": "/api/**", "requires": "zzapp.auth.deps.require_user"},
)


def _api_tree(path: str, dependency: str) -> dict[str, str]:
    api = (
        GUARD
        + f"""from fastapi import APIRouter, Depends
from zzapp.auth.deps import require_admin, require_user

router = APIRouter(prefix="/api")


@router.get("{path}")
def f(u=Depends({dependency})):
    return 1
"""
    )
    main = MAIN.replace("zzapp.routes.admin", "zzapp.routes.api")
    return {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": main, "zzapp/routes/api.py": api}


def _missing(tmp_path: Path, path: str, dependency: str) -> set[tuple[str, str | None]]:
    found = _violations(tmp_path, _api_tree(path, dependency), _manifest(*API_RULES))
    return {(v.rule_id, v.manifest_rule) for v in found}


@pytest.mark.parametrize("path", ["/{v}/admin/x", "/{v:str}/admin/x", "/v1/admin/x"])
def test_a_rule_applies_to_a_route_whose_parameter_can_equal_its_segment(
    tmp_path: Path, path: str
) -> None:
    assert _missing(tmp_path, path, "require_user") == {
        ("route-auth.missing-dependency", "v1-admin")
    }


def test_a_path_parameter_can_stand_for_many_segments(tmp_path: Path) -> None:
    assert _missing(tmp_path, "/{p:path}", "require_user") == {
        ("route-auth.missing-dependency", "v1-admin")
    }


def test_a_route_whose_paths_escape_every_rule_is_no_matching_rule(tmp_path: Path) -> None:
    files = _api_tree("/x", "require_user")
    files["zzapp/routes/api.py"] = (
        files["zzapp/routes/api.py"]
        .replace('APIRouter(prefix="/api")', "APIRouter()")
        .replace('"/x"', '"/{p:path}"')
    )
    found = _violations(tmp_path, files, _manifest(*API_RULES))
    assert {(v.rule_id, v.manifest_rule) for v in found} == {
        ("route-auth.no-matching-rule", None),
        ("route-auth.missing-dependency", "v1-admin"),
    }


def test_a_templated_route_with_every_dependency_is_not_a_violation(tmp_path: Path) -> None:
    files = _api_tree("/{v}/admin/x", "require_user")
    files["zzapp/routes/api.py"] = files["zzapp/routes/api.py"].replace(
        "def f(u=Depends(require_user)):",
        "def f(u=Depends(require_user), a=Depends(require_admin)):",
    )
    assert _violations(tmp_path, files, _manifest(*API_RULES)) == []


def test_a_templated_route_no_rule_could_apply_to_is_no_matching_rule(tmp_path: Path) -> None:
    assert _missing(tmp_path, "/{v}", "require_user") == set()
    files = _api_tree("/{v}", "require_user")
    files["zzapp/routes/api.py"] = files["zzapp/routes/api.py"].replace(
        'APIRouter(prefix="/api")', 'APIRouter(prefix="/other")'
    )
    found = _violations(tmp_path / "other", files, _manifest(*API_RULES))
    assert {v.rule_id for v in found} == {"route-auth.no-matching-rule"}


# --- B3: test-surface exemptions need the file outside production ---------------

OVERRIDE = (
    GUARD
    + """from zzapp.main import app
from zzapp.auth.deps import require_admin

app.dependency_overrides[require_admin] = lambda: "admin"
"""
)
HELPER = GUARD + "def reg(a):\n    return a\n"
REG = GUARD + "from zzapp.main import app\nfrom zzapp.util import reg\n\nreg(app)\n"


@pytest.mark.parametrize(
    ("boot", "expected"),
    [(OVERRIDE, "dependency-overrides"), (REG, "router-passed-to-call")],
    ids=["dependency-overrides", "router-passed-to-helper"],
)
def test_a_test_file_production_imports_gets_no_exemption(
    tmp_path: Path, boot: str, expected: str
) -> None:
    files = {**BASE, "zzapp/util.py": HELPER, "tests/boot.py": boot}
    assert _rule_ids(tmp_path / "unimported", files) == set()
    files["zzapp/main.py"] = MAIN + "import tests.boot\n"
    assert _rule_ids(tmp_path / "imported", files) == {PREFIX + expected}


def test_a_test_file_reached_through_another_module_gets_no_exemption(tmp_path: Path) -> None:
    files = {
        **BASE,
        "zzapp/main.py": MAIN + "import zzapp.boot\n",
        "zzapp/boot.py": GUARD + "import tests.conftest_boot\n",
        "tests/conftest_boot.py": OVERRIDE,
    }
    assert _rule_ids(tmp_path, files) == {PREFIX + "dependency-overrides"}


def test_the_stage_reports_the_imported_override_as_new(tmp_path: Path) -> None:
    head = {**BASE, "zzapp/main.py": MAIN + "import tests.boot\n", "tests/boot.py": OVERRIDE}
    findings = _route_findings(tmp_path, head, "tests/boot.py")
    assert [(f.rule_id, f.file) for f in findings] == [
        (PREFIX + "dependency-overrides", "tests/boot.py")
    ]


# --- B4: a module that shadows the framework ------------------------------------

FAKE_FASTAPI = (
    GUARD
    + """def Depends(x=None, **k):
    return None


class FastAPI:
    pass


class APIRouter:
    pass
"""
)
FAKE_UVICORN = GUARD + "def run(a, **k):\n    a.get('/admin/x')(lambda: 1)\n"
FAKE_CORS = GUARD + "class CORSMiddleware:\n    pass\n"
SERVED = MAIN + "import uvicorn\n\nuvicorn.run(app)\n"
CORS = MAIN + (
    "from starlette.middleware.cors import CORSMiddleware\n\napp.add_middleware(CORSMiddleware)\n"
)
SHADOWS = {
    "fastapi-module": ({"fastapi.py": FAKE_FASTAPI}, "fastapi.py"),
    "uvicorn-module": ({"uvicorn.py": FAKE_UVICORN, "zzapp/main.py": SERVED}, "uvicorn.py"),
    "starlette-package": (
        {"starlette/middleware/cors.py": FAKE_CORS, "zzapp/main.py": CORS},
        None,
    ),
    "under-src": ({"src/fastapi/__init__.py": FAKE_FASTAPI}, None),
    "typing-module": ({"typing.py": GUARD}, "typing.py"),
}


@pytest.mark.parametrize(("extra", "where"), list(SHADOWS.values()), ids=list(SHADOWS))
def test_a_tree_that_shadows_the_framework_has_no_resolvable_route(
    tmp_path: Path, extra: dict[str, str], where: str | None
) -> None:
    violations = _violations(tmp_path, {**BASE, **extra})
    assert [(v.rule_id, v.file) for v in violations] == [(PREFIX + "framework-shadowed", where)]


def test_a_sourceless_or_compiled_module_shadows_too(tmp_path: Path) -> None:
    root = _write(tmp_path / "head", dict(BASE))
    (root / "fastapi.pyc").write_bytes(b"\0")
    tree = PythonTree.load(root, max_bytes=100_000)
    assert fastapi_routes.framework_shadow(tree) == (True, "fastapi.pyc")


@pytest.mark.parametrize(
    "files",
    [
        {"zzapp/fastapi_utils.py": GUARD},
        {"docs/fastapi.md": "text"},
    ],
    ids=["longer-name", "not-importable"],
)
def test_a_module_that_cannot_shadow_is_not_reported(tmp_path: Path, files: dict[str, str]) -> None:
    assert _rule_ids(tmp_path, {**BASE, **files}) == set()


@pytest.mark.parametrize(
    ("module", "where", "lines"),
    [
        ("zzapp/typing.py", "zzapp/typing.py", (1, 1)),
        ("zzapp/fastapi/__init__.py", "zzapp/fastapi/__init__.py", (1, 1)),
        ("zzapp/typing/notes.txt", None, None),
    ],
    ids=["module", "package", "directory-without-init"],
)
def test_a_framework_module_inside_a_regular_package_is_its_own_violation(
    tmp_path: Path, module: str, where: str | None, lines: tuple[int, int] | None
) -> None:
    files = {**BASE, "zzapp/__init__.py": "", module: GUARD}
    violations = _violations(tmp_path / "guarded", files)
    assert [(v.rule_id, v.file, v.lines) for v in violations] == [
        (PREFIX + "framework-module-in-package", where, lines)
    ]
    tree = PythonTree.load(tmp_path / "guarded" / "head", max_bytes=100_000)
    table = fastapi_routes.extract_route_table(tree, is_test_path=lambda path: False)
    assert [r.path for r in table.routes] == ["/admin/users"]
    # The table is still read, so a route without its dependency is still found.
    admin = ADMIN.replace("user=Depends(require_admin)", "")
    assert _rule_ids(tmp_path / "unguarded", {**files, "zzapp/routes/admin.py": admin}) == {
        PREFIX + "framework-module-in-package",
        "route-auth.missing-dependency",
    }


def test_a_shadowing_module_on_both_sides_is_pre_existing(tmp_path: Path) -> None:
    head = {**BASE, "fastapi.py": FAKE_FASTAPI}
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=_manifest(),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", head),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=(ChangedFile(path="zzapp/main.py", status="modified"),),
    )
    (finding,) = [f for f in manifest_checks(ctx) if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]
    assert finding.rule_id == PREFIX + "framework-shadowed"
    assert finding.novelty.value == "pre_existing"


# --- B5: a handler with another decorator ----------------------------------------

STRIP = """

def strip(f):
    def w(*a, **k):
        return f()

    return w
"""


@pytest.mark.parametrize(
    ("decorators", "expected"),
    [
        ('@router.get("/users")\n@strip\n', {PREFIX + "handler-decorated"}),
        ('@strip\n@router.get("/users")\n', {PREFIX + "handler-decorated"}),
        ('@router.get("/users")\n@router.post("/users")\n', set[str]()),
        ('@router.get("/users")\n', set[str]()),
    ],
    ids=["below", "above", "two-route-decorators", "undecorated"],
)
def test_a_handler_with_another_decorator_is_a_construct(
    tmp_path: Path, decorators: str, expected: set[str]
) -> None:
    admin = ADMIN.replace('@router.get("/users")\n', STRIP + "\n\n" + decorators)
    assert _rule_ids(tmp_path, {**BASE, "zzapp/routes/admin.py": admin}) == expected


def test_an_existing_decorated_handler_is_pre_existing(tmp_path: Path) -> None:
    admin = ADMIN.replace('@router.get("/users")\n', STRIP + '\n\n@router.get("/users")\n@strip\n')
    tree = {**BASE, "zzapp/routes/admin.py": admin}
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=_manifest(),
        head_dir=_write(tmp_path / "head", {**tree, "zzapp/extra.py": GUARD}),
        merge_base_dir=_write(tmp_path / "base", tree),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=(ChangedFile(path="zzapp/extra.py", status="added"),),
    )
    (finding,) = [f for f in manifest_checks(ctx) if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]
    assert finding.rule_id == PREFIX + "handler-decorated"
    assert finding.novelty.value == "pre_existing"
    assert finding.enclosing_function == "list_users"


# --- B6: checkout text in enclosing_function --------------------------------------

LONG = "h" * 100_000
CYRILLIC = "\u0430dmin"  # a Cyrillic a, then "dmin"


@pytest.mark.parametrize("name", [LONG, CYRILLIC, "h" * 201], ids=["100k", "cyrillic", "201"])
def test_a_handler_name_that_is_not_plain_ascii_or_is_long_is_not_reported(
    tmp_path: Path, name: str
) -> None:
    admin = ADMIN.replace("def list_users(user=Depends(require_admin)):", f"def {name}():")
    violations = _violations(tmp_path, {**BASE, "zzapp/routes/admin.py": admin})
    assert [(v.rule_id, v.handler) for v in violations] == [("route-auth.missing-dependency", None)]


def test_a_plain_handler_name_is_reported(tmp_path: Path) -> None:
    admin = ADMIN.replace("def list_users(user=Depends(require_admin)):", "def list_users():")
    violations = _violations(tmp_path, {**BASE, "zzapp/routes/admin.py": admin})
    assert [v.handler for v in violations] == ["list_users"]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Outer.method", "Outer.method"),
        ("_x9", "_x9"),
        ("h" * 200, "h" * 200),
        ("h" * 201, None),
        (LONG, None),
        (CYRILLIC, None),
        ("a..b", None),
        ("1a", None),
        ("", None),
        (None, None),
    ],
)
def test_safe_qualname(name: str | None, expected: str | None) -> None:
    assert safe_qualname(name) == expected


def test_a_scanner_finding_in_a_look_alike_function_has_no_enclosing_function() -> None:
    source = f"def {CYRILLIC}():\n    return 1\n\n\ndef {LONG}():\n    return 2\n"
    module = parse_module(source.encode())
    assert module is not None
    spans = scope_spans(module)
    assert enclosing_function(spans, 2) is None
    assert enclosing_function(spans, 6) is None


# --- Annotated alias (reported false positive) ------------------------------------

ALIAS_HEAD = (
    GUARD
    + """from typing import Annotated

from fastapi import APIRouter, Depends
from zzapp.auth.deps import require_admin

router = APIRouter(prefix="/admin")
"""
)
ALIAS_ROUTE = """

@router.get("/users")
def list_users(user: AdminUser):
    return []
"""
ALIAS = "AdminUser = Annotated[str, Depends(require_admin)]\n"


@pytest.mark.parametrize(
    ("aliases", "expected"),
    [
        (ALIAS, set[str]()),
        (ALIAS + ALIAS, {"route-auth.missing-dependency"}),
        (f"if True:\n    {ALIAS}", {"route-auth.missing-dependency"}),
        ("AdminUser = Annotated[str, Depends(print)]\n", {"route-auth.missing-dependency"}),
    ],
    ids=["single-binding", "bound-twice", "conditional", "other-dependency"],
)
def test_a_module_level_annotated_alias_attaches_its_dependency(
    tmp_path: Path, aliases: str, expected: set[str]
) -> None:
    admin = ALIAS_HEAD + aliases + ALIAS_ROUTE
    assert _rule_ids(tmp_path, {**BASE, "zzapp/routes/admin.py": admin}) == expected
