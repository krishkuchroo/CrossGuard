"""Every use of a known router outside the understood forms is a violation (D-20)."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import FindingKind, Manifest, Novelty
from crossguard_pipeline.conformance import PythonTree, check_route_tree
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
BASE = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, "zzapp/routes/admin.py": ADMIN}
FN = "\n\ndef fn():\n    return 1\n\n\n"
ROUTE_IMPORT = "from fastapi.routing import APIRoute\n"
PREFIX = "route-auth.unresolvable."


def _manifest() -> Manifest:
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
                ]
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


def _rule_ids(tmp_path: Path, files: dict[str, str]) -> set[str]:
    tree = PythonTree.load(_write(tmp_path / "head", files), max_bytes=100_000)
    reference = PythonTree.load(_write(tmp_path / "ref", BASE), max_bytes=100_000)
    return {v.rule_id for v in check_route_tree(tree, _manifest(), reference=reference)}


def _main(extra: str) -> dict[str, str]:
    return {**BASE, "zzapp/main.py": MAIN + extra}


def test_the_baseline_has_no_violation(tmp_path: Path) -> None:
    assert _rule_ids(tmp_path, dict(BASE)) == set()


BYPASSES: list[tuple[str, str, str]] = [
    ("call-form", FN + "app.get('/admin/y')(fn)\n", "route-method-not-decorator"),
    (
        "factory-bound",
        "\ng = app.get('/admin/y')\n\n\n@g\ndef fn():\n    return 1\n",
        "route-method-not-decorator",
    ),
    ("bare-decorator", "\n\n@app.get\ndef fn():\n    return 1\n", "route-method-not-decorator"),
    (
        "app-router-routes",
        ROUTE_IMPORT + FN + "app.router.routes.append(APIRoute('/admin/z', fn))\n",
        "router-internals",
    ),
    (
        "router-routes",
        ROUTE_IMPORT + FN + "router.routes.append(APIRoute('/admin/z', fn))\n",
        "router-internals",
    ),
    ("routes-extend", FN + "app.routes.extend(other)\n", "router-internals"),
    ("routes-assign", FN + "app.router.routes = []\n", "router-internals"),
    (
        "fastapi-routes-keyword",
        ROUTE_IMPORT + FN + "app2 = FastAPI(routes=[APIRoute('/admin/z', fn)])\n",
        "routes-argument",
    ),
    (
        "apirouter-routes-keyword",
        "from fastapi import APIRouter\nr2 = APIRouter(routes=other)\napp.include_router(r2)\n",
        "routes-argument",
    ),
    ("getattr-call", FN + "getattr(app, 'get')('/admin/g')(fn)\n", "dynamic-attribute"),
    ("setattr", "\nsetattr(app, 'title', 'x')\n", "dynamic-attribute"),
    (
        "getattr-on-module",
        "\nimport fastapi\n\nF = getattr(fastapi, 'FastAPI')\n",
        "dynamic-attribute",
    ),
    (
        "starlette-route",
        "from starlette.routing import Route\n" + FN + "app.routes.append(Route('/admin/s', fn))\n",
        "route-object",
    ),
    (
        "starlette-mount",
        "from starlette.routing import Mount\n\nm = Mount('/admin', routes=[])\n",
        "route-object",
    ),
    (
        "websocket-route-object",
        "from starlette.routing import WebSocketRoute\n\nw = WebSocketRoute('/admin/w', print)\n",
        "route-object",
    ),
    (
        "route-subclass",
        ROUTE_IMPORT + "\n\nclass MyRoute(APIRoute):\n    pass\n",
        "router-subclass",
    ),
    ("alias", "\napplication = app\n", "router-aliased"),
    ("passed-to-call", "\nregister = print\nregister(app)\n", "router-passed-to-call"),
    ("in-lambda", "\nlater = lambda: app.include_router(router)\n", "router-used-in-unknown-way"),
    ("unknown-attribute", "\napp.openapi = print\n", "router-used-in-unknown-way"),
    (
        "middleware-decorator",
        "\n\n@app.middleware('http')\nasync def m(request, call_next):\n    return None\n",
        "router-hook",
    ),
    (
        "unknown-middleware-class",
        "from zzapp.mw import Mw\n\napp.add_middleware(Mw)\n",
        "router-hook",
    ),
    (
        "exception-handler",
        "\n\n@app.exception_handler(404)\nasync def nf(request, exc):\n    return None\n",
        "router-hook",
    ),
    ("lifespan-keyword", "\napp3 = FastAPI(lifespan=print)\n", "router-hook"),
    ("untracked-factory", "\nholder = {}\nholder['app'] = FastAPI()\n", "untracked-router"),
    (
        "dynamic-import",
        "\nimport importlib\n\nfa = importlib.import_module('fastapi')\n",
        "dynamic-framework-import",
    ),
]


@pytest.mark.parametrize(
    ("extra", "reason"), [(e, r) for _, e, r in BYPASSES], ids=[n for n, _, _ in BYPASSES]
)
def test_each_unread_router_use_in_the_app_module_is_a_violation(
    tmp_path: Path, extra: str, reason: str
) -> None:
    assert PREFIX + reason in _rule_ids(tmp_path, _main(extra))


def test_router_uses_in_another_module_are_violations(tmp_path: Path) -> None:
    by_name = GUARD + "from zzapp.main import app\n" + FN + "app.get('/admin/y')(fn)\n"
    by_module = GUARD + "import zzapp.main as m\n\nm.app.router.routes.clear()\n"
    found = _rule_ids(tmp_path / "a", {**BASE, "zzapp/extra.py": by_name})
    assert PREFIX + "route-method-not-decorator" in found
    found = _rule_ids(tmp_path / "b", {**BASE, "zzapp/extra.py": by_module})
    assert PREFIX + "router-internals" in found


def test_starlette_application_routes_are_violations(tmp_path: Path) -> None:
    app = (
        GUARD
        + "from starlette.applications import Starlette\nfrom starlette.routing import Route\n"
        + FN
        + "app = Starlette(routes=[Route('/admin/s', fn)])\n"
    )
    found = _rule_ids(tmp_path, {**BASE, "zzapp/star.py": app})
    assert PREFIX + "route-object" in found


BENIGN = {
    "zzapp/main.py": MAIN
    + """import uvicorn
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(CORSMiddleware, allow_origins=["https://example.test"])
app.state.ready = True


def create_app():
    factory_app = FastAPI()
    factory_app.include_router(router)
    return factory_app


def current():
    return app


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1")
""",
    "tests/test_main.py": GUARD
    + """from fastapi.testclient import TestClient
from zzapp.main import app

client = TestClient(app)
app.dependency_overrides[print] = print
""",
}


def test_ordinary_router_code_is_not_a_violation(tmp_path: Path) -> None:
    assert _rule_ids(tmp_path, {**BASE, **BENIGN}) == set()


def test_a_call_form_route_added_by_a_pull_request_is_a_new_finding(tmp_path: Path) -> None:
    head = _main(FN + "app.get('/admin/y')(fn)\n")
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=_manifest(),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", BASE),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=(ChangedFile(path="zzapp/main.py", status="modified"),),
    )
    (finding,) = [f for f in manifest_checks(ctx) if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]
    assert finding.rule_id == PREFIX + "route-method-not-decorator"
    assert finding.file == "zzapp/main.py"
    assert finding.novelty is Novelty.NEW


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a router reached without naming it (sys.modules) is not seen",
)
def test_known_bypass_router_reached_through_sys_modules(tmp_path: Path) -> None:
    extra = GUARD + "import sys\n\nsys.modules['zzapp.main'].app.router.routes.clear()\n"
    assert _rule_ids(tmp_path, {**BASE, "zzapp/extra.py": extra}) != set()


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a framework module imported with a non-literal name is not seen",
)
def test_known_bypass_framework_imported_by_a_non_literal_name(tmp_path: Path) -> None:
    extra = (
        GUARD
        + "import importlib\n\nNAME = 'fast' + 'api'\n"
        + "app = importlib.import_module(NAME).FastAPI()\n"
        + "app.router.routes.clear()\n"
    )
    assert _rule_ids(tmp_path, {**BASE, "zzapp/extra.py": extra}) != set()
