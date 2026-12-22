"""Known bypasses of route auth, recorded as strict expected-fail tests.

Each test asserts the desired behaviour (a route-auth violation), so it fails
today; ``strict=True`` turns a fix into a test failure that must be noticed and
the test promoted. The fixture is the ``zzapp`` tree (rule ``/admin/**``
requires ``zzapp.auth.deps.require_admin``). Every spelling below registers a
route, or reaches the route table, without a finding.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import Manifest
from crossguard_pipeline.conformance import PythonTree, check_route_tree

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n'
MAIN = (
    GUARD
    + """from fastapi import FastAPI
from zzapp.routes.admin import router

app = FastAPI()
app.include_router(router)


def get_app():
    return app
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


def test_the_baseline_has_no_violation(tmp_path: Path) -> None:
    assert _rule_ids(tmp_path, dict(BASE)) == set()


def _extra(text: str) -> dict[str, str]:
    return {"zzapp/extra.py": GUARD + text}


UNTRACKED: dict[str, dict[str, str]] = {
    "parameter-of-a-lambda": _extra(
        "from fastapi import FastAPI\n" + FN + "register = lambda a: a.add_middleware(fn)\n"
    ),
    "package-init-reexport": {
        "zzapp/__init__.py": "from zzapp.main import app\n",
        **_extra("from zzapp import app\n" + FN + "app.get('/admin/x')(fn)\n"),
    },
    "module-reexport": {
        "zzapp/names.py": GUARD + "from zzapp.main import app\n",
        **_extra("from zzapp.names import app\n" + FN + "app.get('/admin/x')(fn)\n"),
    },
    "module-under-another-name": _extra(
        "import zzapp.main as m\n" + FN + "n = m\nn.app.get('/admin/x')(fn)\n"
    ),
    "factory-reexported-by-another-module": {
        "zzapp/names.py": GUARD + "from fastapi import FastAPI\n",
        **_extra("from zzapp.names import FastAPI\n" + FN + "a = FastAPI()\na.get('/x')(fn)\n"),
    },
    "module-in-a-class-body": _extra(
        FN + "class H:\n    import zzapp.main as m\n\n\nH.m.app.get('/admin/x')(fn)\n"
    ),
    "returned-get": _extra(
        "from zzapp.main import get_app\n" + FN + "get_app().get('/admin/x')(fn)\n"
    ),
    "returned-add-api-route": _extra(
        "from zzapp.main import get_app\n" + FN + "get_app().add_api_route('/admin/x', fn)\n"
    ),
    "returned-mount": _extra(
        "from zzapp.main import get_app\n" + FN + "get_app().mount('/admin', fn)\n"
    ),
    "returned-routes-append": _extra(
        "from zzapp.main import get_app\n" + FN + "get_app().router.routes.append(fn)\n"
    ),
    "returned-add-middleware": _extra(
        "from zzapp.main import get_app\n" + FN + "get_app().add_middleware(object)\n"
    ),
    "returned-passed-to-helper": _extra(
        "from zzapp.main import get_app\n"
        + FN
        + "def reg(a):\n    a.get('/admin/x')(fn)\n\n\nreg(get_app())\n"
    ),
    "subclass-through-aliased-base": _extra(
        "from fastapi import FastAPI\n\nBase = FastAPI\n\n\nclass M(Base):\n    pass\n"
        + FN
        + "sub = M()\nsub.get('/admin/x')(fn)\n"
    ),
    "made-with-new": _extra(
        "from fastapi import FastAPI\n"
        + FN
        + "a = FastAPI.__new__(FastAPI)\na.get('/admin/x')(fn)\n"
    ),
    "made-with-type": _extra(
        "from fastapi import FastAPI\n"
        + FN
        + "a = type('A', (FastAPI,), {})()\na.get('/admin/x')(fn)\n"
    ),
    "non-literal-import-module": _extra(
        "import importlib\n"
        + FN
        + "m = importlib.import_module('zzapp.' + 'main')\nm.app.get('/admin/x')(fn)\n"
    ),
    "helper-called-from-a-test-file": {
        "zzapp/util.py": GUARD + FN + "def reg(a):\n    a.get('/admin/x')(fn)\n",
        "tests/t.py": GUARD
        + "from zzapp.main import app\nfrom zzapp.util import reg\n\nreg(app)\n",
    },
}


FOLLOWED: dict[str, dict[str, str]] = {
    "star-import-app": _extra("from zzapp.main import *\n" + FN + "app.get('/admin/x')(fn)\n"),
    "star-import-router": _extra(
        "from zzapp.routes.admin import *\n" + FN + "router.get('/admin/x')(fn)\n"
    ),
    "import-bound-twice": _extra(
        "try:\n    from zzapp.main import app\nexcept ImportError:\n    app = None\n"
        + FN
        + "app.get('/admin/x')(fn)\n"
    ),
}
CALL_FORM = "route-auth.unresolvable.route-method-not-decorator"


@pytest.mark.parametrize("extra", list(FOLLOWED.values()), ids=list(FOLLOWED))
def test_a_router_under_an_import_with_a_second_meaning_is_judged(
    tmp_path: Path, extra: dict[str, str]
) -> None:
    assert _rule_ids(tmp_path, {**BASE, **extra}) == {CALL_FORM}


REFUSED_ELSEWHERE: dict[str, dict[str, str]] = {
    "made-beside-a-star-import": _extra(
        "from fastapi import FastAPI\nfrom zzapp.auth.deps import *\n"
        + FN
        + "a = FastAPI()\na.get('/admin/x')(fn)\n"
    ),
    "bound-in-an-if-elsewhere": {
        "zzapp/main.py": MAIN.replace("app = FastAPI()\n", "if True:\n    app = FastAPI()\n"),
        **_extra("from zzapp.main import app\n" + FN + "app.get('/admin/x')(fn)\n"),
    },
}


@pytest.mark.parametrize("extra", list(REFUSED_ELSEWHERE.values()), ids=list(REFUSED_ELSEWHERE))
def test_a_use_of_a_router_that_is_refused_where_it_is_made_is_judged(
    tmp_path: Path, extra: dict[str, str]
) -> None:
    assert CALL_FORM in _rule_ids(tmp_path, {**BASE, **extra})


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: call form or add_*/mount on a router the adapter does not track",
)
@pytest.mark.parametrize("extra", list(UNTRACKED.values()), ids=list(UNTRACKED))
def test_known_bypass_untracked_router_call_form(tmp_path: Path, extra: dict[str, str]) -> None:
    assert _rule_ids(tmp_path, {**BASE, **extra}) != set()


UNNAMED: dict[str, dict[str, str]] = {
    "import-module-literal": _extra(
        "import importlib\n"
        + FN
        + "importlib.import_module('zzapp.main').app.get('/admin/x')(fn)\n"
    ),
    "dunder-import": _extra(
        FN + "__import__('zzapp.main', fromlist=['app']).app.get('/admin/x')(fn)\n"
    ),
    "exec": _extra("from zzapp.main import app\n\nexec(\"app.get('/admin/x')(lambda: 1)\")\n"),
    "eval": _extra("from zzapp.main import app\n" + FN + "eval(\"app.get('/admin/x')\")(fn)\n"),
    "getattr-of-a-module": _extra(
        "import zzapp.main as m\n" + FN + "getattr(m, 'app').get('/admin/x')(fn)\n"
    ),
    "app-of-a-request": _extra(FN + "def view(request):\n    request.app.add_middleware(fn)\n"),
    "loop-name-in-a-closure-cell": {
        "zzapp/main.py": MAIN + "\n\ndef show():\n    for r in app.routes:\n\n        def path():\n"
        "            return r.path\n\n"
        "        path.__closure__[0].cell_contents.dependencies.clear()\n"
    },
}


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a router reached without naming it (import_module, exec, eval)",
)
@pytest.mark.parametrize("extra", list(UNNAMED.values()), ids=list(UNNAMED))
def test_known_bypass_router_reached_without_naming_it(
    tmp_path: Path, extra: dict[str, str]
) -> None:
    assert _rule_ids(tmp_path, {**BASE, **extra}) != set()


ROUTING = "from fastapi.routing import APIRoute\n"
LIFE = "@asynccontextmanager\nasync def life(a):\n    yield\n\n\napp3 = FastAPI(lifespan=life)\n"
PATCHED: dict[str, dict[str, str]] = {
    "alias-of-a-framework-class": _extra(ROUTING + FN + "R = APIRoute\nR.get_route_handler = fn\n"),
    "framework-class-bound-twice": _extra(
        "try:\n    from fastapi.routing import APIRoute\nexcept ImportError:\n    APIRoute = None\n"
        + FN
        + "APIRoute.get_route_handler = fn\n"
    ),
    "dict-of-a-framework-module": _extra(
        "import fastapi.routing\n" + FN + "fastapi.routing.__dict__['request_response'] = fn\n"
    ),
    "patch-object": _extra(
        "from unittest.mock import patch\n"
        + ROUTING
        + FN
        + "patch.object(APIRoute, 'get_route_handler', fn).start()\n"
    ),
    "setattr-beside-a-comprehension": _extra(
        ROUTING
        + FN
        + "def g():\n    [0 for setattr in ()]\n    setattr(APIRoute, 'get_route_handler', fn)\n"
    ),
    "contextlib-around-a-lifespan": _extra(
        "import contextlib\nfrom fastapi import FastAPI\n"
        + FN
        + "contextlib.asynccontextmanager = fn\nfrom contextlib import asynccontextmanager\n\n\n"
        + LIFE
    ),
    "contextlib-replaced-in-another-file": {
        "zzapp/first.py": GUARD + "import contextlib\n\ncontextlib.asynccontextmanager = print\n",
        **_extra(
            "from contextlib import asynccontextmanager\nfrom fastapi import FastAPI\n" + FN + LIFE
        ),
    },
    "builtin-called-in-a-loop": {
        "zzapp/first.py": GUARD + "import builtins\n" + FN + "builtins.print = fn\n",
        "zzapp/main.py": MAIN + "\n\ndef show():\n    for r in app.routes:\n        print(r)\n",
    },
    "code-of-a-lifespan-function": _extra(
        "from contextlib import asynccontextmanager\nfrom fastapi import FastAPI\n"
        + FN
        + LIFE
        + "life.__wrapped__.__code__ = fn.__code__\n"
    ),
    "lifespan-function-replaced-in-its-module": {
        "zzapp/life.py": GUARD + "async def life(a):\n    yield\n",
        **_extra(
            "from fastapi import FastAPI\nimport zzapp.life\n"
            + FN
            + "zzapp.life.life = fn\nfrom zzapp.life import life\n\napp3 = FastAPI(lifespan=life)\n"
        ),
    },
}


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: library code replaced in a form the adapter does not read",
)
@pytest.mark.parametrize("extra", list(PATCHED.values()), ids=list(PATCHED))
def test_known_bypass_library_code_replaced(tmp_path: Path, extra: dict[str, str]) -> None:
    assert _rule_ids(tmp_path, {**BASE, **extra}) != set()


def test_a_dependency_rebound_through_nonlocal_does_not_count(tmp_path: Path) -> None:
    text = """from fastapi import Depends
from zzapp.main import app


def setup(other):
    from zzapp.auth.deps import require_admin

    def swap():
        nonlocal require_admin
        require_admin = other

    swap()

    @app.get("/admin/x")
    def handler(user=Depends(require_admin)):
        return 1
"""
    assert _rule_ids(tmp_path, {**BASE, **_extra(text)}) == {"route-auth.missing-dependency"}
