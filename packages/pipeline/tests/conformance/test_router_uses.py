"""Every use of a known router outside the understood forms is a violation (D-20)."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import FindingKind, Manifest, Novelty
from crossguard_pipeline.conformance import PythonTree, check_route_tree, fastapi_routes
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
    ("passed-to-call", "\nregister = print\nregister(app)\n", "router-passed-to-call"),
    ("in-lambda", "\nlater = lambda: app.include_router(router)\n", "router-used-in-unknown-way"),
    ("unknown-attribute", "\napp.openapi = print\n", "router-used-in-unknown-way"),
    (
        "middleware-decorator",
        "\n\n@app.middleware('http')\nasync def m(request, call_next):\n    return None\n",
        "middleware-may-answer-request",
    ),
    (
        "unknown-middleware-class",
        "from zzapp.mw import Mw\n\napp.add_middleware(Mw)\n",
        "middleware-may-answer-request",
    ),
    (
        "exception-handler",
        "\n\n@app.exception_handler(404)\nasync def nf(request, exc):\n    return None\n",
        "exception-handler-may-answer-request",
    ),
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


# --- what a name may mean ---------------------------------------------------------------


def _new_rule_ids(tmp_path: Path, base: dict[str, str], head: dict[str, str]) -> set[str]:
    """The rule ids of the new route findings when ``base`` is turned into ``head``."""
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=_manifest(),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=tuple(
            ChangedFile(path=path, status="modified" if path in base else "added")
            for path in sorted(head)
            if head[path] != base.get(path)
        ),
    )
    return {
        f.rule_id
        for f in manifest_checks(ctx)
        if f.kind is FindingKind.ROUTE_AUTH_VIOLATION and f.novelty is Novelty.NEW
    }


IMPORT = "from zzapp.main import app\n"
MANY = "".join(f"    from other{i} import app\n" for i in range(17))
PLACES = {
    "rebound": IMPORT + FN + "app = None\nUSE\n",
    "deleted": IMPORT + FN + "del app\nUSE\n",
    "bound-to-itself": IMPORT + FN + "app = app\nUSE\n",
    "walrus": IMPORT + FN + "print((app := 1))\nUSE\n",
    "walrus-in-a-comprehension": IMPORT + FN + "[(app := 1) for _ in ()]\nUSE\n",
    "try-except": (
        "try:\n    from zzapp.main import app\nexcept ImportError:\n    app = None\n" + FN + "USE\n"
    ),
    "import-in-an-if": FN + "if fn:\n    from zzapp.main import app\nUSE\n",
    "import-in-an-if-of-a-function": (
        FN + "def g():\n    if fn:\n        from zzapp.main import app\n    USE\n"
    ),
    "one-of-many-imports": FN + "try:\n" + MANY + "finally:\n    " + IMPORT + "USE\n",
    "star-import": "from zzapp.main import *\n" + FN + "USE\n",
    "one-of-many-star-imports": (
        "".join(f"from other{i} import *\n" for i in range(20)) + FN + "USE\n"
    ),
    "beside-a-comprehension": IMPORT + FN + "def g():\n    [0 for app in ()]\n    USE\n",
    "in-the-first-iterator": IMPORT + FN + "[0 for app in [USE]]\n",
    "loop-target-on-the-app": IMPORT + FN + "[USE for app.x in [1]]\n",
    "class-body": (
        IMPORT
        + FN
        + "def g():\n    app = 1\n\n    class H:\n        USE\n        app = 1\n\n    return app\n"
    ),
    "comprehension-in-a-class-body": (
        "from zzapp.main import app as main_app\n"
        + FN
        + "def g():\n    app = main_app\n\n    class H:\n        app = 1\n"
        + "        x = [USE for _ in (1,)]\n"
    ),
    "global": (
        IMPORT
        + FN
        + "def g():\n    app = 1\n\n    def k():\n        global app\n        USE\n\n"
        + "    return app, k\n"
    ),
    "imported-under-a-global-name": (
        FN + "def g():\n    global app\n    from zzapp.main import app\n\n\ng()\nUSE\n"
    ),
    "second-function-of-a-name": (
        FN
        + "def g():\n    from other import app\n    app.x()\n\n\n"
        + "def g():\n    from zzapp.main import app\n    USE\n"
    ),
}
NAMED_USES = {
    "call-form": ("app.get('/admin/y')(fn)", "route-method-not-decorator"),
    "add-middleware": ("app.add_middleware(fn)", "middleware-may-answer-request"),
}


@pytest.mark.parametrize("use", list(NAMED_USES))
@pytest.mark.parametrize("place", list(PLACES))
def test_a_use_under_a_name_that_may_be_the_app_is_new(
    tmp_path: Path, place: str, use: str
) -> None:
    text, rule = NAMED_USES[use]
    base = {**BASE, "zzapp/extra.py": GUARD + PLACES[place].replace("USE", "fn()")}
    head = {**BASE, "zzapp/extra.py": GUARD + PLACES[place].replace("USE", text)}
    assert PREFIX + rule in _new_rule_ids(tmp_path, base, head)


@pytest.mark.parametrize("use", list(NAMED_USES))
def test_a_comprehension_does_not_hide_the_app_in_its_own_module(tmp_path: Path, use: str) -> None:
    text, rule = NAMED_USES[use]
    place = FN + "def g():\n    [0 for app in ()]\n    USE\n"
    base, head = _main(place.replace("USE", "fn()")), _main(place.replace("USE", text))
    assert _new_rule_ids(tmp_path, base, head) == {PREFIX + rule}


def test_a_name_with_two_meanings_is_judged_as_each(tmp_path: Path) -> None:
    either = "if fn:\n    import zzapp.main as m\nelse:\n    from zzapp.main import app as m\n"
    files = {**_main("\nstate = app\n"), "zzapp/extra.py": GUARD + FN + either}
    # On the app ``m.state`` is plain data; in the module it is an alias of the app.
    head = {**files, "zzapp/extra.py": files["zzapp/extra.py"] + "m.state.add_middleware(fn)\n"}
    assert _new_rule_ids(tmp_path, files, head) == {PREFIX + "middleware-may-answer-request"}


@pytest.mark.parametrize("call", ["mount('/admin', fn)", "add_api_route('/admin/y', fn)"])
def test_an_add_call_under_a_second_binding_is_judged(tmp_path: Path, call: str) -> None:
    extra = "from zzapp.main import app\napp = app\n" + FN + f"app.{call}\n"
    base = {**BASE, "zzapp/extra.py": GUARD + extra.replace(f"app.{call}", "fn()")}
    assert _new_rule_ids(tmp_path, base, {**BASE, "zzapp/extra.py": GUARD + extra})


@pytest.mark.parametrize(
    "text",
    [
        IMPORT + "\n\nclass H:\n    app = app\n",
        "class H:\n    from zzapp.main import app\n",
        "def g():\n    global a\n    from zzapp.main import app as a\n",
        "def g():\n    a = 1\n\n    def k():\n        nonlocal a\n"
        "        from zzapp.main import app as a\n\n    return a, k\n",
    ],
    ids=["class-body", "import-in-a-class-body", "import-under-global", "import-under-nonlocal"],
)
def test_a_name_that_other_code_can_reach_is_an_alias(tmp_path: Path, text: str) -> None:
    files = {**BASE, "zzapp/extra.py": GUARD + text}
    assert _rule_ids(tmp_path, files) == {PREFIX + "router-aliased"}


HEADERS = {
    "parameter": "def g(x: {}): pass\n",
    "star-parameter": "def g(*x: {}): pass\n",
    "return": "def g() -> {}: pass\n",
    "bound-of-a-type-parameter": "def g[T: {}](): pass\n",
    "bound-in-the-header-of-a-class": "class G[T: {}]: pass\n",
}
HEADER_USES = {
    "mount": "mount('/admin', fn)",
    "add-api-route": "add_api_route('/admin/y', fn)",
    "include-router": "include_router(router, prefix='/open')",
    "dependency-overrides": "dependency_overrides.update({1: fn})",
}


@pytest.mark.parametrize("use", list(HEADER_USES))
@pytest.mark.parametrize("header", list(HEADERS))
def test_a_use_in_the_header_of_a_definition_is_new(tmp_path: Path, header: str, use: str) -> None:
    head = _main(FN + HEADERS[header].format("app." + HEADER_USES[use]))
    assert _new_rule_ids(tmp_path / "used", BASE, head)
    assert not _new_rule_ids(tmp_path / "quiet", BASE, _main(FN + HEADERS[header].format("fn()")))


def test_a_use_in_an_annotation_inside_a_lifespan_function_is_new(tmp_path: Path) -> None:
    life = (
        "\n\nasync def life(a):\n    def g(x: {}): pass\n\n    yield\n\n\n"
        "app3 = FastAPI(lifespan=life)\n"
    )
    base, head = _main(life.format("int")), _main(life.format("a.mount('/admin', print)"))
    assert _new_rule_ids(tmp_path / "quiet", BASE, base) == set()
    assert _new_rule_ids(tmp_path / "used", base, head) == {
        PREFIX + "mounted-app-not-route-checked"
    }


STARS = "".join(f"from .m{i} import *\n" for i in range(20))
SUM = "\n__all__ = (m0.__all__ + m1.__all__)\nprint(len(__all__))\n"
MODULES = {f"zzapp/all/m{i}.py": GUARD + "__all__ = ['x']\nx = 1\n" for i in range(20)}
OTHER_NAMES = {
    "parameter": "def g(app):\n    app.go()\n    return app\n",
    "parameter-seen-by-a-nested-function": (
        "def g(app):\n    def k():\n        return app.go()\n\n    return k\n"
    ),
    "parameter-and-an-import-in-a-nested-function": (
        "def g(app):\n    def k():\n        from zzapp.main import app\n\n"
        "        return app.state.db\n\n    return app.go(), k\n"
    ),
    "for": "def g(xs):\n    for app in xs:\n        app.go()\n",
    "with": "def g(make):\n    with make() as app:\n        app.go()\n",
    "except": (
        "def g():\n    try:\n        fn()\n    except ValueError as app:\n        print(app.args)\n"
    ),
    "match-star": "def g(x):\n    match x:\n        case [*app]:\n            app.go()\n",
    "match-name": "def g(x):\n    match x:\n        case [app, _]:\n            app.go()\n",
    "match-rest": "def g(x):\n    match x:\n        case {1: _, **app}:\n            app.go()\n",
    "assigned": "def g(request):\n    app = request.app\n    return app.go()\n",
    "nested-definition": "def g():\n    def app():\n        return 1\n\n    return [app]\n",
    "comprehension": "def g(apps):\n    return [app.name() for app in apps]\n",
    "nested-comprehension": (
        "def g(apps):\n    return [[app.go(b) for b in app.items()] for app in apps]\n"
    ),
    "comprehension-condition": "x = {app: 1 for app in () for y in app.z if app.go(y)}\n",
    "global-in-another-function": (
        "def h():\n    global app\n    return app.state.db\n\n\ndef g(app):\n    return app.go()\n"
    ),
}


@pytest.mark.parametrize("text", list(OTHER_NAMES.values()), ids=list(OTHER_NAMES))
def test_a_name_that_is_certainly_another_one_is_not_judged(tmp_path: Path, text: str) -> None:
    assert _rule_ids(tmp_path, {**BASE, "zzapp/extra.py": GUARD + IMPORT + FN + text}) == set()


def test_many_star_imports_do_not_make_every_name_a_router(tmp_path: Path) -> None:
    package = {**BASE, **MODULES, "zzapp/all/__init__.py": GUARD + STARS + SUM}
    assert _rule_ids(tmp_path / "quiet", package) == set()
    use = {**package, "zzapp/all/__init__.py": GUARD + STARS + SUM + "app.add_middleware(print)\n"}
    found = _rule_ids(tmp_path / "used", use)
    assert found == {PREFIX + "middleware-may-answer-request"}


def _costly(kind: str, count: int) -> str:
    """``count`` uses of a name with ``count`` bindings (16 for ``few-imports``)."""
    bindings = {
        "few-imports": "".join(f"import pkg{i}.main as app\n" for i in range(16)),
        "imports": "".join(f"import pkg{i}.main as app\n" for i in range(count)),
        "imports-in-an-if": "if 1:\n"
        + "".join(f"    import pkg{i}.main as app\n" for i in range(count)),
        "star-imports": "".join(f"from pkg{i} import *\n" for i in range(count)),
        "bindings": IMPORT + "app = 1\n" * count,
    }
    return GUARD + bindings[kind] + "app.app.x\n" * count


@pytest.mark.parametrize(
    "kind", ["few-imports", "imports", "imports-in-an-if", "star-imports", "bindings"]
)
def test_resolving_import_targets_grows_with_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    calls = 0
    real = fastapi_routes._Extractor._imported_router  # pyright: ignore[reportPrivateUsage]

    def counted(self: fastapi_routes._Extractor, qualname: str) -> object:  # pyright: ignore[reportPrivateUsage]
        nonlocal calls
        calls += 1
        return real(self, qualname)

    monkeypatch.setattr(fastapi_routes._Extractor, "_imported_router", counted)  # pyright: ignore[reportPrivateUsage]
    seen: list[int] = []
    for count in (100, 200, 400):
        calls = 0
        _rule_ids(tmp_path / str(count), {**BASE, "zzapp/extra.py": _costly(kind, count)})
        seen.append(calls)
    assert seen[0]
    assert seen[2] - seen[1] <= 2 * (seen[1] - seen[0]) + 10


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
