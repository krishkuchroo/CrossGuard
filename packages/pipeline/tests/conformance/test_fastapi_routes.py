"""The static FastAPI route-table extractor (D-16, D-20)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from crossguard_pipeline.conformance import (
    PythonTree,
    Route,
    RouteTable,
    Symbol,
    UnresolvableRoute,
    extract_route_table,
)

GUARD = 'raise SystemExit("target code ran")\n'
"""First line of every module: importing or running one would stop the test."""

DEPS = (
    GUARD
    + """from fastapi import Depends


def current_user():
    return "user"


def require_admin(user=Depends(current_user)):
    return user


def audit(admin=Depends(require_admin)):
    return admin


def tenant():
    return 1


def scope_check():
    return 2


def app_wide():
    return 3


class Guard:
    def __init__(self, user=Depends(current_user)):
        self.user = user
"""
)
ADMIN_ROUTES = (
    GUARD
    + """from fastapi import APIRouter, Depends
from zzapp.auth.deps import require_admin

router = APIRouter(prefix="/admin")


@router.get("/users")
def list_users(user=Depends(require_admin)):
    return []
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


def _is_test(path: str) -> bool:
    return path.startswith("tests/")


def _table(root: Path, files: dict[str, str]) -> RouteTable:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    tree = PythonTree.load(root, max_bytes=100_000)
    return extract_route_table(tree, is_test_path=_is_test)


def _sym(name: str) -> Symbol:
    return Symbol("zzapp/auth/deps.py", name)


def test_an_included_router_route_has_its_full_path_and_dependency(tmp_path: Path) -> None:
    table = _table(
        tmp_path,
        {
            "zzapp/auth/deps.py": DEPS,
            "zzapp/routes/admin.py": ADMIN_ROUTES,
            "zzapp/main.py": MAIN,
        },
    )
    assert table.unresolvable == ()
    (route,) = table.routes
    assert isinstance(route, Route)
    assert (route.method, route.path) == ("get", "/admin/users")
    assert route.file == "zzapp/routes/admin.py"
    assert route.handler == "list_users"
    assert route.lines == (8, 9)
    assert route.span == (8, 10)
    assert _sym("require_admin") in route.dependencies
    assert _sym("current_user") in route.dependencies  # the dependency's own Depends


def test_every_dependency_source_lands_in_the_set(tmp_path: Path) -> None:
    main = (
        GUARD
        + """from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Security
from zzapp.auth.deps import Guard, app_wide, audit, current_user, scope_check, tenant

app = FastAPI(dependencies=[Depends(app_wide)])
router = APIRouter(dependencies=[Depends(tenant)])


@router.post("/items", dependencies=[Security(scope_check)])
def create(user: Annotated[str, Depends(current_user)], guard: Guard = Depends()):
    return user


app.include_router(router, prefix="/v1", dependencies=[Depends(audit)])
"""
    )
    table = _table(tmp_path, {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": main})
    assert table.unresolvable == ()
    (route,) = table.routes
    assert (route.method, route.path) == ("post", "/v1/items")
    expected = {
        "app_wide",
        "tenant",
        "scope_check",
        "current_user",
        "Guard",
        "audit",
        "require_admin",
    }
    assert {s.name for s in route.dependencies} == expected
    assert all(s.file == "zzapp/auth/deps.py" for s in route.dependencies)


def test_a_router_never_included_is_unreachable_for_each_route(tmp_path: Path) -> None:
    routes = ADMIN_ROUTES + '\n\n@router.post("/users")\ndef add_user():\n    return 1\n'
    main = GUARD + "from fastapi import FastAPI\n\napp = FastAPI()\n"
    table = _table(
        tmp_path,
        {"zzapp/auth/deps.py": DEPS, "zzapp/routes/admin.py": routes, "zzapp/main.py": main},
    )
    assert table.routes == ()
    assert [(c.reason, c.scope) for c in table.unresolvable] == [
        (UnresolvableRoute.UNREACHABLE_ROUTER, "list_users"),
        (UnresolvableRoute.UNREACHABLE_ROUTER, "add_user"),
    ]
    assert all(c.file == "zzapp/routes/admin.py" for c in table.unresolvable)


HEADER = "from fastapi import APIRouter, Depends, FastAPI\n\napp = FastAPI()\n"
HANDLER = "def h():\n    return 1\n"


@pytest.mark.parametrize(
    ("reason", "body"),
    [
        (UnresolvableRoute.ADD_API_ROUTE, HANDLER + "app.add_api_route('/x', h)\n"),
        (UnresolvableRoute.ADD_ROUTE, HANDLER + "app.add_route('/x', h)\n"),
        (UnresolvableRoute.ADD_WEBSOCKET_ROUTE, HANDLER + "app.add_websocket_route('/x', h)\n"),
        (
            UnresolvableRoute.ADD_API_WEBSOCKET_ROUTE,
            HANDLER + "app.add_api_websocket_route('/x', h)\n",
        ),
        (
            UnresolvableRoute.MOUNTED_APP_NOT_ROUTE_CHECKED,
            "app.mount('/static', object())\n",
        ),
        (UnresolvableRoute.STARLETTE_ROUTE_DECORATOR, "@app.route('/x')\n" + HANDLER),
        (UnresolvableRoute.NON_LITERAL_PATH, "P = '/x'\n\n@app.get(P)\n" + HANDLER),
        (
            UnresolvableRoute.NON_LITERAL_PREFIX,
            "P = '/x'\nr = APIRouter(prefix=P)\n\n@r.get('/y')\n"
            + HANDLER
            + "app.include_router(r)\n",
        ),
        (
            UnresolvableRoute.NON_LITERAL_DEPENDENCIES,
            "D = [Depends(print)]\n\n@app.get('/x', dependencies=D)\n" + HANDLER,
        ),
        (
            UnresolvableRoute.CONDITIONAL_INCLUDE,
            "r = APIRouter()\n\n@r.get('/y')\n" + HANDLER + "if True:\n    app.include_router(r)\n",
        ),
        (UnresolvableRoute.DEPENDENCY_OVERRIDES, "app.dependency_overrides[print] = print\n"),
        (
            UnresolvableRoute.UNRESOLVED_ROUTER,
            "from elsewhere import thing\n\n@thing.get('/x')\n" + HANDLER,
        ),
        (
            UnresolvableRoute.UNRESOLVED_INCLUDE,
            "from elsewhere import r\n\napp.include_router(r)\n",
        ),
        (UnresolvableRoute.ROUTER_SUBCLASS, "class R(APIRouter):\n    pass\n"),
        (
            UnresolvableRoute.INCLUDE_CYCLE,
            "a = APIRouter()\nb = APIRouter()\na.include_router(b)\nb.include_router(a)\n"
            "app.include_router(a)\n",
        ),
    ],
)
def test_each_unreadable_construct_has_its_reason(
    tmp_path: Path, reason: UnresolvableRoute, body: str
) -> None:
    table = _table(tmp_path, {"zzapp/main.py": GUARD + HEADER + body})
    reasons = {c.reason for c in table.unresolvable}
    assert reason in reasons
    assert all(c.file == "zzapp/main.py" for c in table.unresolvable)
    assert [r for r in table.routes if r.handler == "h"] == []


def test_a_router_whose_name_is_bound_twice_stays_in_the_table(tmp_path: Path) -> None:
    body = (
        "r = APIRouter()\nr = APIRouter()\n\n@r.get('/y')\n" + HANDLER + "app.include_router(r)\n"
    )
    table = _table(tmp_path, {"zzapp/main.py": GUARD + HEADER + body})
    reasons = {c.reason for c in table.unresolvable}
    assert {UnresolvableRoute.ROUTER_REBOUND, UnresolvableRoute.UNRESOLVED_ROUTER} <= reasons
    assert [r.path for r in table.routes if r.handler == "h"] == ["/y"]


def test_an_unparsable_framework_module_is_a_construct(tmp_path: Path) -> None:
    table = _table(
        tmp_path,
        {
            "zzapp/main.py": "from fastapi import FastAPI\napp = FastAPI(\n",
            "zzapp/other.py": "x = (\n",
        },
    )
    assert [(c.reason, c.file) for c in table.unresolvable] == [
        (UnresolvableRoute.UNPARSABLE_MODULE, "zzapp/main.py")
    ]


def test_dependency_overrides_in_a_test_file_is_not_a_construct(tmp_path: Path) -> None:
    test_file = GUARD + "from zzapp.main import app\n\napp.dependency_overrides[print] = print\n"
    table = _table(tmp_path, {"zzapp/main.py": GUARD + HEADER, "tests/test_main.py": test_file})
    assert table.unresolvable == ()


def test_api_route_methods_and_nested_prefixes(tmp_path: Path) -> None:
    body = (
        "outer = APIRouter(prefix='/a')\ninner = APIRouter(prefix='/c')\n\n"
        "@inner.api_route('/d', methods=['GET', 'POST'])\n"
        + HANDLER
        + "outer.include_router(inner, prefix='/b')\napp.include_router(outer, prefix='/z')\n"
    )
    table = _table(tmp_path, {"zzapp/main.py": GUARD + HEADER + body})
    assert table.unresolvable == ()
    assert [(r.method, r.path) for r in table.routes] == [
        ("get", "/z/a/b/c/d"),
        ("post", "/z/a/b/c/d"),
    ]


def test_a_shadowed_factory_is_not_a_router(tmp_path: Path) -> None:
    body = "def FastAPI():\n    return 1\n\napp2 = FastAPI()\n\n@app2.get('/x')\n" + HANDLER
    table = _table(tmp_path, {"zzapp/main.py": GUARD + HEADER + body})
    assert table.routes == ()
    assert UnresolvableRoute.UNRESOLVED_ROUTER in {c.reason for c in table.unresolvable}


def test_no_module_is_imported(tmp_path: Path) -> None:
    before = set(sys.modules)
    table = _table(
        tmp_path,
        {
            "zzapp/auth/deps.py": DEPS,
            "zzapp/routes/admin.py": ADMIN_ROUTES,
            "zzapp/main.py": MAIN,
        },
    )
    assert len(table.routes) == 1
    assert not any(name.startswith("zzapp") for name in set(sys.modules) - before)
