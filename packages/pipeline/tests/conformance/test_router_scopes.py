"""Routers in functions, class bodies and under ``global``, and names with more
than one possible router (D-28 (c)).

A router that is not followed is in the table all the same, so that a change in
another file that takes a guard from its routes is a new finding. Almost every
test is differential: a pull request turns one tree into another. The fixture is
the ``zzapp`` tree (rule ``/admin/**`` requires ``zzapp.auth.deps.require_admin``)
with the guard two steps away: on the router, through ``current_user``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import FindingKind, Manifest, Novelty
from crossguard_pipeline.conformance import (
    PythonTree,
    UnresolvableRoute,
    extract_route_table,
    fastapi_routes,
)
from crossguard_pipeline.stages import manifest_checks
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext
from crossguard_testkit.fixtures import load_webhook

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n'
USER = (
    GUARD
    + """from fastapi import Depends
from zzapp.auth.deps import require_admin


def current_user(user=Depends(require_admin)):
    return user
"""
)
ADMIN = (
    GUARD
    + """from fastapi import APIRouter, Depends
from zzapp.auth.user import current_user

router = APIRouter(prefix="/admin", dependencies=[Depends(current_user)])


@router.get("/users")
def list_users():
    return []
"""
)
HEADER = GUARD + "from fastapi import FastAPI\nfrom zzapp.routes.admin import router\n\n"
MADE = "app = FastAPI()\napp.include_router(router)\n"
BASE = {
    "zzapp/auth/deps.py": DEPS,
    "zzapp/auth/user.py": USER,
    "zzapp/main.py": HEADER + MADE,
    "zzapp/routes/admin.py": ADMIN,
}
FN = "\n\ndef fn():\n    return 1\n\n\n"
IMPORT = "from zzapp.main import app\n"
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


def _extra(text: str) -> dict[str, str]:
    return {**BASE, "zzapp/extra.py": GUARD + text}


# --- a change in another file reaches the router ------------------------------------------

CREATE_APP = """def create_app():
    app = FastAPI()
    app.include_router(router)
    return app
"""
SHAPES = {
    "local-app-and-a-global-elsewhere": "app = None\n\n\n"
    + CREATE_APP
    + "\n\ndef get_app():\n    global app\n    if app is None:\n        app = create_app()\n"
    "    return app\n",
    "class-body": "class Server:\n    app = FastAPI()\n    app.include_router(router)\n",
    "function-in-both-branches": "if print:\n    "
    + CREATE_APP.replace("\n", "\n    ").rstrip(" ")
    + "\nelse:\n    "
    + CREATE_APP.replace("\n", "\n    ").rstrip(" "),
    "global-at-module-level": "global app\n" + MADE,
    "global-in-its-own-function": (
        "def setup():\n    global app\n    app = FastAPI()\n    app.include_router(router)\n"
    ),
}
GUARDED_ROUTE = "\n\n@router.get('/more')\ndef more():\n    return []\n"
LOSSES = {
    "guard-dropped-from-the-router": (
        {"zzapp/routes/admin.py": ADMIN.replace(", dependencies=[Depends(current_user)]", "")},
        {MISSING},
    ),
    "prefix-changed": (
        {"zzapp/routes/admin.py": ADMIN.replace('"/admin"', '"/open"')},
        {"route-auth.no-matching-rule"},
    ),
    "guard-dropped-from-a-dependency": (
        {"zzapp/auth/user.py": USER.replace("Depends(require_admin)", "None")},
        {MISSING},
    ),
    "guarded-route-added": ({"zzapp/routes/admin.py": ADMIN + GUARDED_ROUTE}, set[str]()),
}


@pytest.mark.parametrize("loss", list(LOSSES))
@pytest.mark.parametrize("shape", list(SHAPES))
def test_a_change_of_an_included_router_is_judged_whatever_holds_the_app(
    tmp_path: Path, shape: str, loss: str
) -> None:
    base = {**BASE, "zzapp/main.py": HEADER + SHAPES[shape]}
    changed, expected = LOSSES[loss]
    assert _new_rule_ids(tmp_path, base, {**base, **changed}) == expected


def test_a_global_statement_at_module_level_says_nothing(tmp_path: Path) -> None:
    head = {**BASE, "zzapp/main.py": HEADER + SHAPES["global-at-module-level"]}
    assert _new_rule_ids(tmp_path, BASE, head) == set()


USES = {
    "call-form": ("app.get('/admin/y')(fn)\n", PREFIX + "route-method-not-decorator"),
    "add-middleware": ("app.add_middleware(fn)\n", PREFIX + "middleware-may-answer-request"),
    "routes-clear": ("app.router.routes.clear()\n", PREFIX + "router-internals"),
}


@pytest.mark.parametrize("use", list(USES))
@pytest.mark.parametrize("shape", ["global-at-module-level", "global-in-its-own-function"])
def test_a_use_in_another_file_of_an_app_under_a_global_is_new(
    tmp_path: Path, shape: str, use: str
) -> None:
    files = {**_extra(IMPORT + FN), "zzapp/main.py": HEADER + SHAPES[shape]}
    text, rule = USES[use]
    head = {**files, "zzapp/extra.py": files["zzapp/extra.py"] + text}
    assert _new_rule_ids(tmp_path, files, head) == {rule}


# --- two functions of one name ------------------------------------------------------------

TWO = """if print:

    def create():
        x = FastAPI()
        x.include_router(router)
{first}        return x

else:

    def create():
        x = FastAPI()
{second}        return x
"""


def _two(first: str = "", second: str = "") -> dict[str, str]:
    def lines(text: str) -> str:
        return "".join(f"        {line}\n" for line in text.splitlines())

    text = "from fastapi import APIRouter\n" + TWO.format(first=lines(first), second=lines(second))
    return {**BASE, "zzapp/main.py": HEADER + text}


OPEN_ROUTE = "@x.get('/admin/y')\ndef y():\n    return 1\n"


@pytest.mark.parametrize(
    ("use", "rule"),
    [
        (OPEN_ROUTE, MISSING),
        ("alias = x\n" + OPEN_ROUTE.replace("@x", "@alias"), MISSING),
        ("x.add_middleware(print)\n", PREFIX + "middleware-may-answer-request"),
        ("x.get('/admin/y')(print)\n", PREFIX + "route-method-not-decorator"),
        ("x.router.routes.clear()\n", PREFIX + "router-internals"),
        (
            "async def life(a):\n    a.mount('/admin', print)\n    yield\n\n"
            "z = FastAPI(lifespan=life)\n",
            PREFIX + "mounted-app-not-route-checked",
        ),
    ],
    ids=["route", "route-on-an-alias", "add-middleware", "call-form", "routes-clear", "lifespan"],
)
@pytest.mark.parametrize("place", ["first", "second"])
def test_a_use_added_in_one_of_two_functions_of_a_name_is_new(
    tmp_path: Path, place: str, use: str, rule: str
) -> None:
    head = _two(use) if place == "first" else _two(second=use)
    assert _new_rule_ids(tmp_path, _two(), head) == {rule}


def test_each_of_two_functions_of_a_name_has_its_own_routes(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        _two("@x.get('/one')\ndef one():\n    return 1\n", "@x.get('/two')\ndef two():\n    pass"),
    )
    table = extract_route_table(PythonTree.load(root, max_bytes=100_000), is_test_path=str.istitle)
    assert table.unresolvable == ()
    assert sorted((r.path, r.handler) for r in table.routes) == [
        ("/admin/users", "list_users"),
        ("/one", "create.one"),
        ("/two", "create.two"),
    ]


# --- a name with a second possible meaning ------------------------------------------------

OTHER = {"zzapp/other.py": GUARD + "x = 1\n"}
STARRED = {
    "star-of-another-module": "from fastapi import FastAPI\nfrom zzapp.other import *\n",
    "star-of-the-framework": "from fastapi import *\n",
}
ON_A = {
    "add-middleware": ("a.add_middleware(fn)\n", "middleware-may-answer-request"),
    "call-form": ("a.get('/admin/y')(fn)\n", "route-method-not-decorator"),
    "routes-clear": ("a.router.routes.clear()\n", "router-internals"),
    "route": ("@a.get('/admin/y')\ndef y():\n    return 1\n", "unresolved-router"),
    "include": ("a.include_router(router)\n", "unresolved-include"),
}


@pytest.mark.parametrize("use", list(ON_A))
@pytest.mark.parametrize("star", list(STARRED))
def test_a_use_of_an_app_made_beside_a_star_import_is_new(
    tmp_path: Path, star: str, use: str
) -> None:
    text = STARRED[star] + "from zzapp.routes.admin import router\n" + FN + "a = FastAPI()\n"
    base = {**_extra(text), **OTHER}
    added, reason = ON_A[use]
    head = {**base, "zzapp/extra.py": base["zzapp/extra.py"] + added}
    assert _new_rule_ids(tmp_path, base, head) == {PREFIX + reason}


@pytest.mark.parametrize(
    ("made", "reason"),
    [("a = FastAPI()\n", "untracked-router"), ("class A(FastAPI): pass\n", "router-subclass")],
    ids=["app", "subclass"],
)
@pytest.mark.parametrize("star", list(STARRED))
def test_an_app_made_beside_a_star_import_is_a_finding(
    tmp_path: Path, star: str, made: str, reason: str
) -> None:
    base = {**_extra(STARRED[star]), **OTHER}
    head = {**base, "zzapp/extra.py": base["zzapp/extra.py"] + made}
    assert _new_rule_ids(tmp_path, base, head) == {PREFIX + reason}


# --- several files with the module path of an import --------------------------------------

CELERY = GUARD + "from celery import Celery\n\napp = Celery()\n"
SERVICES = {
    "web/app/main.py": GUARD + "from fastapi import FastAPI\n\napp = FastAPI()\n",
    "web/app/extra.py": GUARD + FN,
    "jobs/app/main.py": CELERY,
    "jobs/app/tasks.py": GUARD + FN,
    "scripts/run.py": GUARD + FN,
}
FROM_APP = "from app.main import app\n"
ADD = FROM_APP + "app.add_middleware(fn)\n"


@pytest.mark.parametrize(
    ("place", "text", "expected"),
    [
        ("web/app/extra.py", ADD, {PREFIX + "middleware-may-answer-request"}),
        ("scripts/run.py", ADD, {PREFIX + "middleware-may-answer-request"}),
        ("jobs/app/tasks.py", FROM_APP + "\n\n@app.task\ndef go():\n    return 1\n", set[str]()),
        ("jobs/app/tasks.py", FROM_APP + "app.conf.update()\n", set[str]()),
        ("jobs/app/tasks.py", FROM_APP + "app.send_task()\n", set[str]()),
        ("jobs/app/tasks.py", FROM_APP + "z = app\n", set[str]()),
    ],
    ids=["same-service", "outside-both", "task", "configuration", "send-task", "alias"],
)
def test_an_import_names_the_module_of_its_own_service(
    tmp_path: Path, place: str, text: str, expected: set[str]
) -> None:
    base = {**BASE, **SERVICES}
    assert _new_rule_ids(tmp_path, base, {**base, place: base[place] + text}) == expected


DECOYS = {
    "another-value": {"x/zzapp/main.py": GUARD + "app = 1\n"},
    "does-not-parse": {"x/zzapp/main.py": "def (\n"},
    "package": {"x/zzapp/main/__init__.py": ""},
}


@pytest.mark.parametrize("place", ["zzapp/extra.py", "x/zzapp/extra.py", "x/zzapp/main/extra.py"])
@pytest.mark.parametrize("decoy", list(DECOYS))
def test_a_second_file_with_the_module_path_does_not_hide_the_app(
    tmp_path: Path, decoy: str, place: str
) -> None:
    base = {**BASE, **DECOYS[decoy], place: GUARD + IMPORT + FN}
    head = {**base, place: base[place] + "app.add_middleware(fn)\n"}
    assert _new_rule_ids(tmp_path, base, head) == {PREFIX + "middleware-may-answer-request"}


# --- the size of the include graph --------------------------------------------------------


def _doubling(levels: int, routes: int) -> str:
    """Routers that each include the next one twice; the last has ``routes`` routes."""
    made = "".join(f"r{i} = APIRouter()\n" for i in range(levels))
    listed = "".join(f"@r{levels - 1}.get('/p{i}')\ndef h{i}(): pass\n" for i in range(routes))
    includes = "".join(f"r{i}.include_router(r{i + 1})\n" * 2 for i in range(levels - 1))
    return (
        GUARD
        + "from fastapi import APIRouter, FastAPI\n\napp = FastAPI()\n"
        + made
        + listed
        + includes
        + "app.include_router(r0)\n"
    )


@pytest.mark.parametrize(("routes", "stops"), [(1, False), (20, True)], ids=["few", "many"])
def test_the_walk_counts_the_routes_it_lists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, routes: int, stops: bool
) -> None:
    monkeypatch.setattr(fastapi_routes, "MAX_CHAIN_VISITS", 100)
    root = _write(tmp_path, {"zzapp/main.py": _doubling(4, routes)})
    table = extract_route_table(PythonTree.load(root, max_bytes=100_000), is_test_path=str.istitle)
    reasons = {construct.reason for construct in table.unresolvable}
    assert reasons == ({UnresolvableRoute.INCLUDE_CYCLE} if stops else set())
    assert len(table.routes) <= 100
