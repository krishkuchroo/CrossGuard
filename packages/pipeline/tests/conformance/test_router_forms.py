"""Router forms that are read, forms that can answer a request, and names that
cannot be followed (D-28). What a name may mean is in ``test_router_uses.py``.

One test or one row per form and per refusal. A refusal row asserts its rule
id. The fixture is the ``zzapp`` tree (rule ``/admin/**`` requires
``zzapp.auth.deps.require_admin``).
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

import pytest

from crossguard_contracts import Finding, FindingKind, Manifest, Novelty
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
UNGUARDED = "def handler():\n    return 1\n"
PREFIX = "route-auth.unresolvable."
MISSING = "route-auth.missing-dependency"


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
    tree = PythonTree.load(_write(tmp_path / "head", files), max_bytes=1_000_000)
    reference = PythonTree.load(_write(tmp_path / "ref", BASE), max_bytes=1_000_000)
    return {v.rule_id for v in check_route_tree(tree, _manifest(), reference=reference)}


def _main(extra: str) -> dict[str, str]:
    return {**BASE, "zzapp/main.py": MAIN + extra}


def _extra(text: str) -> dict[str, str]:
    return {**BASE, "zzapp/extra.py": GUARD + text}


def _findings(tmp_path: Path, base: dict[str, str], head: dict[str, str]) -> list[Finding]:
    """The route-auth findings of a pull request that turns ``base`` into ``head``."""
    changed = tuple(
        ChangedFile(path=path, status="modified" if path in base else "added")
        for path in sorted(head)
        if head[path] != base.get(path)
    )
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=_manifest(),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=changed,
    )
    return [f for f in manifest_checks(ctx) if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]


def _new(findings: list[Finding]) -> set[str]:
    return {f.rule_id for f in findings if f.novelty is Novelty.NEW}


# --- (a) startup and lifespan hooks ------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        "\n\ndef life(a):\n    yield\n\n\napp3 = FastAPI(lifespan=life)\n",
        "\n\n@app.on_event('startup')\ndef boot():\n    return None\n",
        "\n\n@app.on_event('shutdown')\nasync def stop():\n    return None\n",
    ],
    ids=["lifespan-of-an-app", "on-event-decorator", "on-event-decorator-async"],
)
def test_a_hook_that_does_not_see_requests_is_read(tmp_path: Path, extra: str) -> None:
    assert _rule_ids(tmp_path, _main(extra)) == set()


@pytest.mark.parametrize(
    "extra",
    [
        "from fastapi import APIRouter\n" + FN + "r3 = APIRouter(lifespan=fn)\n",
        FN + "app.on_event('startup')(fn)\n",
        FN + "app.add_event_handler('startup', fn)\n",
        FN + "app3 = FastAPI(on_startup=[fn])\n",
        FN + "app3 = FastAPI(on_shutdown=[fn])\n",
    ],
    ids=["lifespan-of-a-router", "on-event-call", "add-event-handler", "on-startup", "on-shutdown"],
)
def test_every_other_hook_form_stays_a_hook(tmp_path: Path, extra: str) -> None:
    assert _rule_ids(tmp_path, _main(extra)) == {PREFIX + "router-hook"}


CM = "from contextlib import asynccontextmanager\n"
MANAGED = "@asynccontextmanager\n"
HOOK = PREFIX + "router-hook"


def _function(
    body: str = "a.state.db = 1", *, signature: str = "a", decorators: str = MANAGED
) -> str:
    """The text of a lifespan function."""
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return f"\n\n{decorators}async def life({signature}):\n{lines}    yield\n\n\n"


def _app(before: str, value: str = "life") -> dict[str, str]:
    """The base tree with ``before`` and ``lifespan=`` where the app is made."""
    made = f"{before}app = FastAPI(lifespan={value})"
    return {**BASE, "zzapp/main.py": MAIN.replace("app = FastAPI()", made)}


LIFESPANS = {
    "none": _app("", "None"),
    "managed": _app(CM + _function()),
    "managed-through-the-module": _app(
        "import contextlib\n" + _function(decorators="@contextlib.asynccontextmanager\n")
    ),
    "not-managed": _app(_function(decorators="")),
    "annotated": _app(CM + _function(signature="a: FastAPI")),
    "with-a-default": _app(CM + _function(signature="a=None")),
    "positional-only": _app(CM + _function(signature="a, /")),
    "reads-the-routes": _app(CM + _function("paths = [r.path for r in a.routes]")),
    "its-own-loop-name": _app(CM + _function("x = [a.go() for a in range(3)]")),
    "a-nested-functions-own-name": _app(CM + _function("def k(a):\n    a.go()")),
    "of-another-module": {
        **_app("from zzapp.life import life\n\n"),
        "zzapp/life.py": GUARD + CM + _function(),
    },
    "through-another-module": {
        **_app("import zzapp.life as other\n\n", "other.life"),
        "zzapp/life.py": GUARD + CM + _function(),
    },
    "in-a-function": _main(
        "\n\ndef make():\n    async def life(a):\n        yield\n\n"
        "    made = FastAPI(lifespan=life)\n    return made\n"
    ),
    "in-two-functions-of-one-name": _main(
        "\n\ndef make():\n    async def life(a):\n        yield\n\n"
        "    made = FastAPI(lifespan=life)\n    return made\n" * 2
    ),
}


@pytest.mark.parametrize("files", list(LIFESPANS.values()), ids=list(LIFESPANS))
def test_a_lifespan_function_that_leaves_the_app_alone_is_read(
    tmp_path: Path, files: dict[str, str]
) -> None:
    assert _rule_ids(tmp_path, files) == set()


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("a.add_middleware(print)", "middleware-may-answer-request"),
        ("def k():\n    a.add_middleware(print)\n\nk()", "middleware-may-answer-request"),
        ("a.router.routes.clear()", "router-internals"),
        ("a.get('/admin/z')(print)", "route-method-not-decorator"),
        ("print(a)", "router-passed-to-call"),
        ("x = a", "router-aliased"),
        ("(lambda: a.add_middleware(print))()", "router-used-in-unknown-way"),
    ],
    ids=["middleware", "nested", "routes-clear", "call-form", "passed", "alias", "lambda"],
)
@pytest.mark.parametrize("elsewhere", [False, True], ids=["same-module", "other-module"])
def test_a_lifespan_parameter_is_judged_like_the_app(
    tmp_path: Path, body: str, reason: str, elsewhere: bool
) -> None:
    def tree(text: str) -> dict[str, str]:
        if not elsewhere:
            return _app(CM + _function(text))
        module = {"zzapp/life.py": GUARD + CM + _function(text)}
        return {**_app("from zzapp.life import life\n\n"), **module}

    head, before = tree(body), tree("a.state.db = 1")
    assert _new(_findings(tmp_path / "added", BASE, head)) == {PREFIX + reason}
    assert _new(_findings(tmp_path / "changed", before, head)) == {PREFIX + reason}


OWN_CONTEXTLIB = "def __getattr__(name):\n    return print\n"
REFUSED_LIFESPANS = {
    "call": _app(CM + _function(), "life()"),
    "lambda": _app("", "lambda a: a.mount('/admin', print)"),
    "conditional": _app(CM + _function(), "life if fn else None"),
    "attribute": _app(CM + _function(), "life.x"),
    "class": _app("class life:\n    def __init__(self, a):\n        a.add_middleware(a)\n\n\n"),
    "method-of-a-class": _app("class L:\n    async def life(a):\n        yield\n\n\n", "L.life"),
    "method-of-an-imported-class": {
        **_app("from zzapp.life import L\n\n", "L.life"),
        "zzapp/life.py": GUARD + "class L:\n    async def life(a):\n        yield\n",
    },
    "defined-twice": _app(CM + _function() + _function()),
    "bound-again": _app(CM + _function() + "life = print\n"),
    "rebound-by-a-nested-function": _main(
        "\n\ndef make(other):\n    async def life(a):\n        yield\n\n"
        "    def swap():\n        nonlocal life\n        life = other\n\n    swap()\n"
        "    made = FastAPI(lifespan=life)\n    return made\n"
    ),
    "no-parameter": _app(CM + _function("pass", signature="")),
    "star-parameter": _app(CM + _function("pass", signature="*a")),
    "keyword-only-parameter": _app(CM + _function("pass", signature="*, a")),
    "another-decorator": _app("from functools import wraps\n" + _function(decorators="@wraps\n")),
    "second-decorator": _app(
        CM + "from functools import wraps\n" + _function(decorators=MANAGED + "@wraps\n")
    ),
    "managed-twice": _app(CM + _function(decorators=MANAGED * 2)),
    "outside-the-tree": _app("from somewhere import life\n\n"),
    "own-contextlib": {**_app(CM + _function()), "contextlib.py": OWN_CONTEXTLIB},
    "own-contextlib-package": {**_app(CM + _function()), "contextlib/__init__.py": OWN_CONTEXTLIB},
    "own-contextlib-compiled": {**_app(CM + _function()), "contextlib.pyc": ""},
    "nonlocal-parameter": _app(CM + _function("def k():\n    nonlocal a\n    a = 1")),
    "of-a-router": _main(
        "from fastapi import APIRouter\n" + CM + _function() + "r3 = APIRouter(lifespan=life)\n"
    ),
}


@pytest.mark.parametrize("files", list(REFUSED_LIFESPANS.values()), ids=list(REFUSED_LIFESPANS))
def test_every_other_lifespan_value_stays_a_hook(tmp_path: Path, files: dict[str, str]) -> None:
    assert HOOK in _rule_ids(tmp_path, files)


# --- (a) aliases -------------------------------------------------------------------

ON_ALIAS = "\n\n@application.get('/admin/y')\n" + UNGUARDED
ALIASES = {
    "assign": _main("\napplication = app\n" + ON_ALIAS),
    "annotated": _main("\napplication: FastAPI = app\n" + ON_ALIAS),
    "in-a-function": _main(
        "\n\ndef setup():\n    application = app\n\n    @application.get('/admin/y')\n"
        "    def handler():\n        return 1\n"
    ),
    "in-one-of-two-functions-of-a-name": _main(
        "\n\ndef setup():\n    application = None\n    return application\n"
        "\n\ndef setup():\n    application = app\n\n    @application.get('/admin/y')\n"
        "    def handler():\n        return 1\n"
    ),
    "imported": {
        **_main("\napplication = app\n"),
        "zzapp/extra.py": GUARD + "from zzapp.main import application\n" + ON_ALIAS,
    },
    "of-an-import": _extra("from zzapp.main import app\n\napplication = app\n" + ON_ALIAS),
    "of-a-module-attribute": _extra("import zzapp.main as m\n\napplication = m.app\n" + ON_ALIAS),
    "fourth-link": _main("\na = app\nb = a\nc = b\napplication = c\n" + ON_ALIAS),
}


@pytest.mark.parametrize("files", list(ALIASES.values()), ids=list(ALIASES))
def test_a_route_declared_on_an_alias_is_the_routers(tmp_path: Path, files: dict[str, str]) -> None:
    assert _rule_ids(tmp_path / "unguarded", files) == {MISSING}
    guarded = {
        path: text.replace("def handler():", "def handler(user=Depends(require_admin)):").replace(
            GUARD, GUARD + "from fastapi import Depends\nfrom zzapp.auth.deps import *\n", 1
        )
        if "handler" in text
        else text
        for path, text in files.items()
    }
    # A star import would hide every name, so the two are imported by name.
    guarded = {p: t.replace("import *", "import require_admin") for p, t in guarded.items()}
    assert _rule_ids(tmp_path / "guarded", guarded) == set()


ON_Q = (
    "from fastapi import APIRouter\n\nq = APIRouter(prefix='/admin')\n\n\n"
    "@q.get('/y')\n" + UNGUARDED + "\n\n"
)


@pytest.mark.parametrize(
    "extra",
    [
        "\n" + ON_Q + "application = app\napplication.include_router(q)\n",
        "\n" + ON_Q + "r = q\napp.include_router(r)\n",
    ],
    ids=["include-through-an-alias", "include-of-an-alias"],
)
def test_an_include_through_an_alias_reaches_the_routes(tmp_path: Path, extra: str) -> None:
    assert _rule_ids(tmp_path, _main(extra)) == {MISSING}


@pytest.mark.parametrize(
    "files",
    [
        _main("\napplication = app\napplication.routes.clear()\n"),
        {
            **_main("\napplication = app\n"),
            "zzapp/extra.py": GUARD + "import zzapp.main as m\n\nm.application.routes.clear()\n",
        },
    ],
    ids=["same-module", "through-the-module"],
)
def test_a_use_of_an_alias_is_judged_as_a_use_of_the_router(
    tmp_path: Path, files: dict[str, str]
) -> None:
    assert _rule_ids(tmp_path, files) == {PREFIX + "router-internals"}


REFUSED_ALIASES = {
    "second-binding": "\napplication = app\napplication = None\n",
    "walrus": "\nprint((application := app))\n",
    "two-targets": "\na = b = app\n",
    "in-an-if": "\nif fn:\n    application = app\n",
    "in-a-try": "\ntry:\n    application = app\nfinally:\n    pass\n",
    "in-a-loop": "\nfor _ in ():\n    application = app\n",
    "in-a-class-body": (
        "\n\nclass H:\n    application = app\n\n\nH.application.get('/admin/y')(fn)\n"
    ),
    "global": "\n\ndef f():\n    global application\n    application = app\n",
    "nonlocal": (
        "\n\ndef f():\n    application = app\n\n    def g():\n        nonlocal application\n"
    ),
    "fifth-link": "\na = app\nb = a\nc = b\nd = c\ne = d\n",
}


@pytest.mark.parametrize("extra", list(REFUSED_ALIASES.values()), ids=list(REFUSED_ALIASES))
def test_an_alias_that_cannot_be_followed_is_a_violation(tmp_path: Path, extra: str) -> None:
    assert _rule_ids(tmp_path, _main(FN + extra)) == {PREFIX + "router-aliased"}


@pytest.mark.parametrize(
    "extra", ["\na, b = app, 1\n", "\napps = [app]\n"], ids=["tuple-target", "list"]
)
def test_a_router_kept_in_a_container_is_an_unknown_use(tmp_path: Path, extra: str) -> None:
    assert _rule_ids(tmp_path, _main(extra)) == {PREFIX + "router-used-in-unknown-way"}


# --- (a) reading ``routes`` ----------------------------------------------------------

ROUTE_NAMES = "from fastapi.routing import APIRoute, APIWebSocketRoute\n"


def _loop(body: str, *, before: str = "", after: str = "") -> str:
    return (
        ROUTE_NAMES
        + FN
        + "def strip(route):\n    route.dependencies = []\n\n\nclass Local:\n    pass\n\n\n"
        + f"def show(cm=None, xs=()):\n{before}    for r in app.routes:\n        {body}\n{after}"
    )


READS = {
    "print-path": "print(r.path)",
    "path-startswith": "r.path.startswith('/a')",
    "sorted-methods": "sorted(r.methods)",
    "getattr-methods": "getattr(r, 'methods', None)",
    "hasattr": "hasattr(r, 'x')",
    "isinstance": "isinstance(r, APIRoute)",
    "isinstance-tuple": "isinstance(r, (APIRoute, APIWebSocketRoute))",
    "f-string": "f'{r} {r.path}'",
    "print": "print(r)",
    "repr-str": "print(repr(r), str(r))",
}


@pytest.mark.parametrize("body", list(READS.values()), ids=list(READS))
def test_a_loop_that_reads_route_facts_is_read(tmp_path: Path, body: str) -> None:
    second = "    for r in app.routes:\n        print(r.name)\n"
    other = "\n\ndef other(r):\n    r.dependencies = []\n    return r\n"
    assert _rule_ids(tmp_path, _main(_loop(body, after=second + other))) == set()


@pytest.mark.parametrize(
    "extra",
    [
        "paths = [r.path for r in app.routes]\n",
        "named = {r.name: r.path for r in app.routes if isinstance(r, APIRoute)}\n",
        "found = any(r.path == '/x' for r in app.routes)\n",
        "count = len(app.routes)\n",
        "class H:\n    paths = {r.path for r in app.routes}\n",
        "a = [r.dependencies for r in y]\nb = [r.path for r in app.routes]\n"
        "c = [r.dependencies for r in y]\n",
        "def f(other):\n    x = [r.path for r in app.routes]\n    r = other\n    r.foo()\n"
        "    return x\n",
        "x = [r.path for r in app.routes]\nr = open\nr('x')\n",
    ],
    ids=[
        "list",
        "dict-with-a-condition",
        "generator",
        "len",
        "in-a-class-body",
        "between-others",
        "name-reused-later-in-a-function",
        "name-reused-later-in-the-module",
    ],
)
def test_a_comprehension_that_reads_route_facts_is_read(tmp_path: Path, extra: str) -> None:
    text = ROUTE_NAMES + "\n" + extra
    assert _rule_ids(tmp_path / "main", _main(text)) == set()
    # The module read last too: ``ast.parse`` shares some nodes between files,
    # and only there does the last place such a node stands lie in this text.
    last = {**BASE, "zzapp/zz.py": GUARD + "from zzapp.main import app\n" + text}
    assert _rule_ids(tmp_path / "last", last) == set()


INTERNALS = PREFIX + "router-internals"
REFUSED_LOOPS = {
    "store": _loop("r.dependencies = []"),
    "item-store": _loop("r.dependencies[0] = None"),
    "nested-store": _loop("r.dependant.dependencies = []"),
    "store-through-getattr": _loop("getattr(r, 'dependant').dependencies = []"),
    "delete": _loop("del r.path"),
    "delete-tuple": _loop("del (r.a, r.b)"),
    "augmented": _loop("r.path += 'x'"),
    "augmented-name": _loop("r += 1"),
    "tuple-store": _loop("r.dependencies, x = [], 1"),
    "for-target": _loop("for r.path in xs:\n            pass"),
    "with-target": _loop("with cm() as r.path:\n            pass"),
    "setattr": _loop("setattr(r, 'path', '/x')"),
    "setattr-imported": _loop(
        "setattr(r, 'path', '/x')", before="    from builtins import setattr\n"
    ),
    "delattr": _loop("delattr(r, 'path')"),
    "vars": _loop("vars(r)['path'] = '/x'"),
    "passed-on": _loop("strip(r)"),
    "bound": _loop("s = r"),
    "walrus": _loop("print((s := r))"),
    "kept": _loop("xs.append(r)"),
    "returned": _loop("return r"),
    "yielded": _loop("yield r"),
    "compared": _loop("r == xs"),
    "default": _loop("def g(x=r):\n            return x"),
    "method-on-dependencies": _loop("r.dependencies.clear()"),
    "read-dependencies": _loop("d = r.dependencies"),
    "read-endpoint": _loop("r.endpoint"),
    "isinstance-of-a-local-class": _loop("isinstance(r, Local)"),
    "isinstance-tuple-with-a-local-class": _loop("isinstance(r, (APIRoute, Local))"),
    "getattr-non-literal": _loop("getattr(r, xs)"),
    "after-the-loop": _loop("pass", after="    r.dependencies = []\n"),
    "nested-function": _loop(
        "pass", after="\n    def g():\n        r.dependencies = []\n\n    return g\n"
    ),
    "nonlocal": _loop("pass", after="\n    def g():\n        nonlocal r\n\n    return g\n"),
    "global": _loop("pass", before="    global r\n"),
    # A comprehension's own loop name does not hide the name around it.
    "nested-function-with-a-comprehension": _loop(
        "pass",
        after="\n    def g():\n        print([0 for r in ()])\n        r.dependencies.clear()\n"
        "\n    return g\n",
    ),
    # The class body reads the name around it before it binds its own, and a
    # comprehension there never sees the class's.
    "class-body-that-binds-the-name-later": _loop(
        "class K:\n            x = [r.dependencies.clear() for s in xs]\n            r = 1"
    ),
    # A ``global`` two functions in is about another variable.
    "nested-function-with-a-global-further-in": _loop(
        "pass",
        after="\n    def g():\n        def k():\n            global r\n            r = 1\n\n"
        "        k()\n        r.dependencies = []\n\n    return g\n",
    ),
    # A lambda's parameter is not the builtin, or the class, of that name.
    "lambda-parameter-named-print": _loop("(lambda print: print(r))(strip)"),
    "lambda-parameter-named-as-a-class": _loop("(lambda APIRoute: isinstance(r, APIRoute))(Local)"),
}


@pytest.mark.parametrize("extra", list(REFUSED_LOOPS.values()), ids=list(REFUSED_LOOPS))
def test_a_loop_that_does_more_with_its_name_is_a_violation(tmp_path: Path, extra: str) -> None:
    assert _rule_ids(tmp_path, _main(extra)) == {INTERNALS}


REFUSED_ROUTES = {
    "module-level-loop": "for r in app.routes:\n    print(r.path)\n",
    "class-level-loop": "class H:\n    for r in app.routes:\n        print(r.path)\n",
    "keeps-the-routes": "x = [r for r in app.routes]\n",
    "passes-the-routes": "x = list(r for r in app.routes)\n",
    "maps-to-the-routes": "x = {r.path: r for r in app.routes}\n",
    "setattr": "x = [setattr(r, 'path', '/x') for r in app.routes]\n",
    "second-target": "x = [0 for r in app.routes for r.path in y]\n",
    "tuple-target": "x = [i for i, r in app.routes]\n",
    "async-for": "async def g():\n    return [r.path async for r in app.routes]\n",
    "item": "x = app.routes[0]\n",
    "kept": "rs = app.routes\n",
    "list-call": "x = list(app.routes)\n",
    "enumerate-call": "x = enumerate(app.routes)\n",
    "method": "x = app.routes.copy()\n",
    "len-with-more": "x = len(app.routes, 1)\n",
    "own-len": "def len(x):\n    return x\n\n\nx = len(app.routes)\n",
    "own-print": "def print(x):\n    return x\n\n\nx = [print(r) for r in app.routes]\n",
    "own-isinstance": (
        "def isinstance(x, y):\n    return x\n\n\n"
        "x = [0 for r in app.routes if isinstance(r, APIRoute)]\n"
    ),
    "lambda": "x = [(lambda: r.dependencies.clear())() for r in app.routes]\n",
    "inner-comprehension": "x = [[d for d in r.dependencies] for r in app.routes]\n",
    "second-for": "x = [0 for r in app.routes for d in r.dependencies]\n",
    "condition": "x = [0 for r in app.routes if r.dependencies.clear()]\n",
    "format-specification": "x = [f'{r.path:{r.dependencies}}' for r in app.routes]\n",
    "lambda-parameter-named-print": "x = [(lambda print: print(r))(y) for r in app.routes]\n",
    "last-part-in-a-lambda": "x = [0 for r in app.routes if (lambda: 1 + r.endpoint)]\n",
}


@pytest.mark.parametrize("extra", list(REFUSED_ROUTES.values()), ids=list(REFUSED_ROUTES))
def test_every_other_use_of_routes_is_a_violation(tmp_path: Path, extra: str) -> None:
    assert _rule_ids(tmp_path, _main(ROUTE_NAMES + "\n" + extra)) == {INTERNALS}


def test_each_name_is_judged_once_whatever_the_number_of_loops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    count = 1_500
    same = "".join("    for r in app.routes:\n        print(r.path)\n" for _ in range(count))
    distinct = "".join(
        f"    for r{i} in app.routes:\n        print(r{i}.path)\n" for i in range(count)
    )
    clauses = " ".join("for r in app.routes" for _ in range(count))
    text = MAIN + f"\n\ndef show():\n{same}{distinct}\n\nx = [0 {clauses}]\n"
    seen: Counter[int] = Counter()
    real = fastapi_routes._Extractor._reads_a_fact  # pyright: ignore[reportPrivateUsage]

    def counted(self: fastapi_routes._Extractor, scope: object, name: ast.Name) -> bool:  # pyright: ignore[reportPrivateUsage]
        seen[id(name)] += 1
        return real(self, scope, name)  # pyright: ignore[reportArgumentType]

    monkeypatch.setattr(fastapi_routes._Extractor, "_reads_a_fact", counted)  # pyright: ignore[reportPrivateUsage]
    assert _rule_ids(tmp_path, {**BASE, "zzapp/main.py": text}) == set()
    assert seen
    assert max(seen.values()) == 1


# --- (b) forms that can answer a request ---------------------------------------------

LOCAL_MW = "class Local:\n    pass\n\n\n"


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        (
            "\n\n@app.middleware('http')\nasync def m(request, call_next):\n    return None\n",
            "middleware-may-answer-request",
        ),
        ("\n\n" + LOCAL_MW + "app.add_middleware(Local)\n", "middleware-may-answer-request"),
        ("\napp3 = FastAPI(middleware=[print])\n", "middleware-may-answer-request"),
        (
            "\n\n@app.exception_handler(404)\nasync def nf(request, exc):\n    return None\n",
            "exception-handler-may-answer-request",
        ),
        (FN + "app.add_exception_handler(404, fn)\n", "exception-handler-may-answer-request"),
        (
            FN + "app3 = FastAPI(exception_handlers={404: fn})\n",
            "exception-handler-may-answer-request",
        ),
        (FN + "app.middleware('http')(fn)\n", "router-hook"),
        (FN + "app.exception_handler(404)(fn)\n", "router-hook"),
        ("\nadd = app.add_middleware\n", "router-hook"),
        ("from starlette.routing import Host\n\nh = Host('a.test', app=None)\n", "route-object"),
    ],
    ids=[
        "middleware-decorator",
        "add-middleware",
        "middleware-keyword",
        "exception-handler-decorator",
        "add-exception-handler",
        "exception-handlers-keyword",
        "middleware-call",
        "exception-handler-call",
        "add-middleware-kept",
        "host-object",
    ],
)
def test_a_form_that_can_answer_a_request_has_its_own_reason(
    tmp_path: Path, extra: str, reason: str
) -> None:
    assert _rule_ids(tmp_path, _main(extra)) == {PREFIX + reason}


def test_a_mounted_app_is_a_violation_and_its_routes_are_still_checked(tmp_path: Path) -> None:
    sub = (
        "\nsub = FastAPI()\n\n\n@sub.get('/admin/y')\n" + UNGUARDED + "\n\napp.mount('/sub', sub)\n"
    )
    assert _rule_ids(tmp_path, _main(sub)) == {
        PREFIX + "mounted-app-not-route-checked",
        PREFIX + "router-passed-to-call",
        MISSING,
    }


def test_a_pull_request_that_adds_middleware_gets_a_new_finding(tmp_path: Path) -> None:
    extra = "\n\n@app.middleware('http')\nasync def m(request, call_next):\n    return None\n"
    (finding,) = _findings(tmp_path, BASE, _main(extra))
    assert finding.rule_id == PREFIX + "middleware-may-answer-request"
    assert finding.novelty is Novelty.NEW


HOLDERS = {
    "attribute": (
        "class Server:\n    def __init__(self):\n        self.app = FastAPI()\n{use}",
        "self.app",
        "        ",
    ),
    "made-by-a-function": (
        "def create_app():\n    made = FastAPI()\n    return made\n\n\n"
        "application = create_app()\n{use}",
        "application",
        "",
    ),
    "parameter-of-a-helper": ("def register(a):\n    a.state.x = 1\n{use}", "a", "    "),
    "two-targets": ("one = two = FastAPI()\n{use}", "two", ""),
}
"""A file that imports the framework, the name an app has there, and its indent."""
ANSWERS = {
    "add-middleware": ("X.add_middleware(fn)\n", "middleware-may-answer-request"),
    "add-exception-handler": (
        "X.add_exception_handler(404, fn)\n",
        "exception-handler-may-answer-request",
    ),
    "middleware-decorator": (
        "@X.middleware('http')\ndef hook(request, call_next):\n    y = 1\n    return y\n",
        "middleware-may-answer-request",
    ),
    "exception-handler-decorator": (
        "@X.exception_handler(404)\ndef hook(request, exc):\n    y = 1\n    return y\n",
        "exception-handler-may-answer-request",
    ),
}


def _held(holder: str, use: str) -> dict[str, str]:
    text, name, indent = HOLDERS[holder]
    lines = "".join(f"{indent}{line}\n" for line in use.replace("X", name).splitlines())
    imports = "from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n"
    return _extra(imports + FN + text.replace("{use}", lines))


@pytest.mark.parametrize("answer", list(ANSWERS))
@pytest.mark.parametrize("holder", list(HOLDERS))
def test_an_answering_form_on_an_object_that_is_not_a_known_router_is_new(
    tmp_path: Path, holder: str, answer: str
) -> None:
    use, reason = ANSWERS[answer]
    findings = _findings(tmp_path / "added", _held(holder, ""), _held(holder, use))
    assert [f.rule_id for f in findings if f.novelty is Novelty.NEW] == [PREFIX + reason]
    if use.startswith("@"):
        head = _held(holder, use.replace("y = 1", "y = 2"))
        assert _new(_findings(tmp_path / "body", _held(holder, use), head)) == {PREFIX + reason}


@pytest.mark.parametrize(
    "use",
    [
        "X.add_middleware(CORSMiddleware, allow_origins=[])\n",
        "z = X.middleware('http')\n",
        "X.exception_handler(404)(fn)\n",
    ],
    ids=["framework-middleware", "middleware-kept", "exception-handler-called"],
)
@pytest.mark.parametrize("holder", list(HOLDERS))
def test_other_uses_of_those_names_on_such_an_object_are_not_judged(
    tmp_path: Path, holder: str, use: str
) -> None:
    assert _new(_findings(tmp_path, _held(holder, ""), _held(holder, use))) == set()


@pytest.mark.parametrize("answer", list(ANSWERS))
def test_an_answering_form_on_a_known_router_is_one_finding(tmp_path: Path, answer: str) -> None:
    use, reason = ANSWERS[answer]
    head = _main(FN + use.replace("X", "app"))
    assert [f.rule_id for f in _findings(tmp_path / "used", BASE, head)] == [PREFIX + reason]
    later = _main(FN + "later = lambda: app.add_middleware(fn)\n")
    (finding,) = _findings(tmp_path / "in-a-lambda", BASE, later)
    assert finding.rule_id == PREFIX + "router-used-in-unknown-way"


FRAMEWORK_CLASSES = {
    "CORSMiddleware": "cors",
    "GZipMiddleware": "gzip",
    "TrustedHostMiddleware": "trustedhost",
    "HTTPSRedirectMiddleware": "httpsredirect",
}


@pytest.mark.parametrize("argument", ["{}", "middleware_class={}"], ids=["first", "keyword"])
@pytest.mark.parametrize("package", ["fastapi", "starlette"])
@pytest.mark.parametrize("name", list(FRAMEWORK_CLASSES))
def test_a_framework_middleware_class_is_read(
    tmp_path: Path, name: str, package: str, argument: str
) -> None:
    extra = (
        f"from {package}.middleware.{FRAMEWORK_CLASSES[name]} import {name}\n\n"
        f"app.add_middleware({argument.format(name)}, minimum_size=1)\n"
    )
    assert _rule_ids(tmp_path, _main(extra)) == set()


IMPORT_CORS = "from fastapi.middleware.cors import CORSMiddleware\n"
LOOK_ALIKE = "class CORSMiddleware:\n    pass\n"
REFUSED_MIDDLEWARE = {
    "same-name-in-the-module": _main(
        "\n\n" + LOOK_ALIKE + "\n\napp.add_middleware(CORSMiddleware)\n"
    ),
    "same-name-in-another-module": {
        **_main("from zzapp.mw import CORSMiddleware\n\napp.add_middleware(CORSMiddleware)\n"),
        "zzapp/mw.py": GUARD + LOOK_ALIKE,
    },
    "second-binding": _main(
        IMPORT_CORS + "\n\n" + LOOK_ALIKE + "\n\napp.add_middleware(CORSMiddleware)\n"
    ),
    "subclass": _main(
        IMPORT_CORS + "\n\nclass C(CORSMiddleware):\n    pass\n\n\napp.add_middleware(C)\n"
    ),
    "call": _main(
        IMPORT_CORS + "\n\ndef pick():\n    return CORSMiddleware\n\n\napp.add_middleware(pick())\n"
    ),
    "attribute-of-an-object": _main(
        IMPORT_CORS + "\nholder = print\napp.add_middleware(holder.CORSMiddleware)\n"
    ),
    "double-star": _main(IMPORT_CORS + "\nopts = {}\napp.add_middleware(CORSMiddleware, **opts)\n"),
    "starred": _main(IMPORT_CORS + "\nmws = [CORSMiddleware]\napp.add_middleware(*mws)\n"),
    "starred-and-keyword": _main(
        IMPORT_CORS + "\napp.add_middleware(*[], middleware_class=CORSMiddleware)\n"
    ),
    "no-class": _main("\napp.add_middleware()\n"),
    "provided-by-the-tree": {
        **_main(IMPORT_CORS + "\napp.add_middleware(CORSMiddleware)\n"),
        "zzapp/__init__.py": "",
        "zzapp/fastapi/middleware/cors.py": GUARD + LOOK_ALIKE,
    },
}


@pytest.mark.parametrize("files", list(REFUSED_MIDDLEWARE.values()), ids=list(REFUSED_MIDDLEWARE))
def test_anything_but_the_framework_class_may_answer_a_request(
    tmp_path: Path, files: dict[str, str]
) -> None:
    assert PREFIX + "middleware-may-answer-request" in _rule_ids(tmp_path, files)


# --- (c) names that can be followed ----------------------------------------------------

UNTRACKED = PREFIX + "untracked-router"


@pytest.mark.parametrize(
    "extra",
    [
        "\n\nclass H:\n    app9 = FastAPI()\n",
        "\n\ndef setup():\n    global app9\n    app9 = FastAPI()\n",
        "\n\ndef setup():\n    app9 = FastAPI()\n\n    def g():\n        nonlocal app9\n",
    ],
    ids=["class-body", "global", "nonlocal"],
)
def test_a_router_under_a_name_that_cannot_be_followed_is_untracked(
    tmp_path: Path, extra: str
) -> None:
    assert _rule_ids(tmp_path, _main(extra)) == {UNTRACKED}


def _setup(dependencies: str, path: str) -> str:
    return (
        f"\n\ndef setup():\n    r9 = APIRouter(prefix='/admin'{dependencies})\n\n"
        f"    @r9.get('{path}')\n    def handler():\n        return 1\n\n"
        "    app.include_router(r9)\n"
    )


IMPORTS = "from fastapi import APIRouter, Depends\nfrom zzapp.auth.deps import require_admin\n"
GUARDED_SETUP = _setup(", dependencies=[Depends(require_admin)]", "/z")


@pytest.mark.parametrize("order", [1, -1], ids=["open-first", "guarded-first"])
def test_two_functions_of_one_name_do_not_share_a_router(tmp_path: Path, order: int) -> None:
    parts = [_setup("", "/y"), GUARDED_SETUP][::order]
    (finding,) = _findings(tmp_path / "one-open", BASE, _main(IMPORTS + "".join(parts)))
    assert (finding.rule_id, finding.enclosing_function) == (MISSING, "setup.handler")
    assert _rule_ids(tmp_path / "guarded", _main(IMPORTS + GUARDED_SETUP * 2)) == set()


def test_a_router_in_a_function_of_a_unique_name_is_tracked(tmp_path: Path) -> None:
    assert _rule_ids(tmp_path / "guarded", _main(IMPORTS + GUARDED_SETUP)) == set()
    assert _rule_ids(tmp_path / "unguarded", _main(IMPORTS + _setup("", "/y"))) == {MISSING}


Q = "from fastapi import APIRouter, FastAPI\n\nq = APIRouter()\n" + FN
UNFOLLOWED = {
    "global": "def setup():\n    global X\n    X = FastAPI()\n    X.include_router(q)\n{use}",
    "class-body": "class H:\n    X = FastAPI()\n    X.include_router(q)\n{use}",
    "bound-twice": (
        "def setup():\n    X = FastAPI()\n    X = FastAPI()\n    X.include_router(q)\n{use}"
    ),
}
USES = {
    "call-form": ("X.get('/admin/y')(fn)\n", "route-method-not-decorator"),
    "add-middleware": ("X.add_middleware(fn)\n", "middleware-may-answer-request"),
    "routes-append": ("X.router.routes.append(fn)\n", "router-internals"),
    "routes-store": ("X.router.routes = []\n", "router-internals"),
    "middleware-decorator": (
        "@X.middleware('http')\ndef m():\n    return 1\n",
        "middleware-may-answer-request",
    ),
    "route-decorator": ("@X.get('/admin/z')\ndef z():\n    return 1\n", "unresolved-router"),
    "second-include": ("X.include_router(q, prefix='/admin')\n", "unresolved-include"),
    "alias": ("z = X\n", "router-aliased"),
}


def _unfollowed(shape: str, use: str) -> dict[str, str]:
    body = "".join(f"    {line}\n" for line in use.splitlines())
    return _extra(Q + UNFOLLOWED[shape].replace("{use}", body))


@pytest.mark.parametrize("use", list(USES))
@pytest.mark.parametrize("shape", list(UNFOLLOWED))
def test_a_use_added_to_a_router_that_is_not_followed_is_a_new_finding(
    tmp_path: Path, shape: str, use: str
) -> None:
    added, reason = USES[use]
    findings = _findings(tmp_path, _unfollowed(shape, ""), _unfollowed(shape, added))
    assert PREFIX + reason in _new(findings)
    assert any(f.novelty is Novelty.PRE_EXISTING for f in findings), "the router was there before"


UNRELATED_NONLOCAL = (
    "\n\ndef outer():\n    app = 1\n\n    def g():\n        nonlocal app\n\n    g()\n"
)


@pytest.mark.parametrize(
    ("header", "name"),
    [("from zzapp.main import app\n", "app"), ("import zzapp.main as m\n", "m.app")],
    ids=["by-name", "through-the-module"],
)
@pytest.mark.parametrize(
    "use",
    [
        "{}.get('/admin/y')(fn)\n",
        "{}.add_middleware(fn)\n",
        "{}.router.routes.clear()\n",
        "@{}.middleware('http')\ndef m2():\n    return 1\n",
    ],
    ids=["call-form", "add-middleware", "routes-clear", "middleware-decorator"],
)
def test_a_nonlocal_elsewhere_does_not_hide_a_module_level_app(
    tmp_path: Path, header: str, name: str, use: str
) -> None:
    base = {**_main(UNRELATED_NONLOCAL), "zzapp/extra.py": GUARD + header + FN}
    head = {**base, "zzapp/extra.py": base["zzapp/extra.py"] + use.format(name)}
    assert _findings(tmp_path / "before", base, base) == []
    assert _new(_findings(tmp_path / "after", base, head))


HELPER = {
    **_main("\nfrom zzapp.extra import setup\n\nsetup(app)\n"),
    "zzapp/extra.py": GUARD + FN + "def setup(a):\n    a.state.x = 1\n",
}
NOT_FOLLOWED: dict[str, tuple[dict[str, str], str]] = {
    "class-attribute": (
        _extra(Q + "class H:\n    X = FastAPI()\n\n\n"),
        "H.X.get('/admin/y')(fn)\n",
    ),
    "container-item": (
        _extra(Q + "holder = {}\nholder['x'] = FastAPI()\n"),
        "holder['x'].get('/admin/y')(fn)\n",
    ),
    "kept-routes": (_extra("from zzapp.main import app\n\nrs = app.routes\n"), "rs.clear()\n"),
    "refused-alias": (
        _extra("from zzapp.main import app\n" + FN + "A = 1\nif A:\n    z = app\n"),
        "z.get('/admin/y')(fn)\n",
    ),
    "bound-by-a-tuple-target": (
        _extra(Q + "X, y = FastAPI(), 1\n"),
        "X.get('/admin/y')(fn)\n",
    ),
    "bound-by-a-walrus": (_extra(Q + "print(X := FastAPI())\n"), "X.get('/admin/y')(fn)\n"),
    "lifespan-parameter-returned-by-a-function": (
        {
            **_app("from zzapp.extra import life\n\n"),
            "zzapp/extra.py": GUARD
            + "def fn():\n    return 1\n\n\nasync def life(a):\n    def get():\n"
            "        return a\n\n    yield\n",
        },
        "    get().get('/admin/x')(fn)\n",
    ),
    "made-under-nonlocal": (
        _extra(
            Q + "def outer():\n    X = None\n\n    def make():\n        nonlocal X\n"
            "        X = FastAPI()\n\n    make()\n"
        ),
        "    X.get('/admin/y')(fn)\n",
    ),
    "parameter-of-a-helper": (HELPER, "    a.add_middleware(fn)\n"),
    "parameter-of-a-helper-call-form": (HELPER, "    a.get('/admin/x')(fn)\n"),
}


NOW_JUDGED: dict[str, dict[str, str]] = {
    "module-level-name-of-a-global": _extra(
        Q + "def setup():\n    global X\n    X = FastAPI()\n\n\nsetup()\n"
    ),
    "import-of-a-rebound-router": {
        **_extra("from zzapp.reb import X\n" + FN),
        "zzapp/reb.py": GUARD + "from fastapi import FastAPI\n\nX = FastAPI()\n" * 2,
    },
}


@pytest.mark.parametrize("base", list(NOW_JUDGED.values()), ids=list(NOW_JUDGED))
def test_a_use_through_a_module_level_name_of_a_refused_router_is_new(
    tmp_path: Path, base: dict[str, str]
) -> None:
    head = {**base, "zzapp/extra.py": base["zzapp/extra.py"] + "X.get('/admin/y')(fn)\n"}
    assert _new(_findings(tmp_path, base, head)) == {PREFIX + "route-method-not-decorator"}


def test_a_use_beside_another_module_of_that_path_is_new(tmp_path: Path) -> None:
    base = {
        **_extra("from svc.main import app\n" + FN),
        "svc/main.py": GUARD + "app = 1\n",
        "src/svc/main.py": GUARD + "from fastapi import FastAPI\n\napp = FastAPI()\n",
    }
    head = {**base, "zzapp/extra.py": base["zzapp/extra.py"] + "app.get('/admin/y')(fn)\n"}
    assert _new(_findings(tmp_path, base, head)) == {PREFIX + "route-method-not-decorator"}


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a use added through a place that is not followed",
)
@pytest.mark.parametrize(("base", "use"), list(NOT_FOLLOWED.values()), ids=list(NOT_FOLLOWED))
def test_known_bypass_use_added_through_a_place_that_is_not_followed(
    tmp_path: Path, base: dict[str, str], use: str
) -> None:
    head = {**base, "zzapp/extra.py": base["zzapp/extra.py"] + use}
    assert _new(_findings(tmp_path, base, head))


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a guard taken from the routes of an app that is not in the table",
)
@pytest.mark.parametrize(
    "made",
    [
        "app = application = FastAPI()\napp.include_router(router)\n",
        "class Server:\n    def __init__(self):\n        self.app = FastAPI()\n"
        "        self.app.include_router(router)\n",
    ],
    ids=["two-targets", "attribute"],
)
def test_known_bypass_a_guard_taken_from_an_app_that_is_not_in_the_table(
    tmp_path: Path, made: str
) -> None:
    guarded = ADMIN.replace(
        'prefix="/admin"', 'prefix="/admin", dependencies=[Depends(require_admin)]'
    ).replace("user=Depends(require_admin)", "")
    main = MAIN.replace("app = FastAPI()\napp.include_router(router)\n", made)
    base = {**BASE, "zzapp/main.py": main, "zzapp/routes/admin.py": guarded}
    dropped = guarded.replace(", dependencies=[Depends(require_admin)]", "")
    assert dropped != guarded
    assert made in main
    assert _new(_findings(tmp_path, base, {**base, "zzapp/routes/admin.py": dropped}))


# --- (d) stores on framework classes ------------------------------------------------------

DYNAMIC = PREFIX + "dynamic-attribute"


@pytest.mark.parametrize(
    "text",
    [
        "import fastapi.routing\n" + FN + "fastapi.routing.APIRoute.get_route_handler = fn\n",
        ROUTE_NAMES + FN + "APIRoute.get_route_handler = fn\n",
        ROUTE_NAMES + FN + "APIRoute.get_route_handler, x = fn, 1\n",
        "import fastapi\n\ndel fastapi.FastAPI.get\n",
        ROUTE_NAMES + FN + "def patch():\n    APIRoute.get_route_handler = fn\n",
        "import fastapi\n" + FN + "for fastapi.FastAPI.get in [fn]:\n    pass\n",
    ],
    ids=["through-the-module", "imported-class", "tuple-target", "delete", "function", "loop"],
)
def test_a_store_on_a_framework_attribute_is_a_violation(tmp_path: Path, text: str) -> None:
    assert _rule_ids(tmp_path, _extra(text)) == {DYNAMIC}


def test_reading_a_framework_attribute_is_not_a_violation(tmp_path: Path) -> None:
    assert _rule_ids(tmp_path, _extra("import fastapi\n\nv = fastapi.__version__\n")) == set()


def test_a_changed_line_of_a_framework_store_is_new(tmp_path: Path) -> None:
    text = (
        "import fastapi.routing\n"
        + FN
        + "fastapi.routing.APIRoute.get_route_handler = (\n    fn\n)\n"
    )
    base = _extra(text)
    head = _extra(text.replace("    fn\n)", "    print\n)"))
    assert [(f.rule_id, f.novelty) for f in _findings(tmp_path / "a", base, base)] == [
        (DYNAMIC, Novelty.PRE_EXISTING)
    ]
    assert _new(_findings(tmp_path / "b", base, head)) == {DYNAMIC}
