"""Routers in functions, class bodies and under ``global``, and names with more
than one possible router (D-28 (c)).

A router that is not followed is in the table all the same, so that a change in
another file that takes a guard from its routes is a new finding. Almost every
test is differential: a pull request turns one tree into another. The fixture is
the ``zzapp`` tree (rule ``/admin/**`` requires ``zzapp.auth.deps.require_admin``)
with the guard two steps away: on the router, through ``current_user``.
"""

from __future__ import annotations

from collections.abc import Sequence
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


UNKNOWN = {PREFIX + "router-used-in-unknown-way"}


@pytest.mark.parametrize(
    ("place", "text", "expected"),
    [
        ("web/app/extra.py", ADD, {PREFIX + "middleware-may-answer-request"}),
        ("scripts/run.py", ADD, {PREFIX + "middleware-may-answer-request"}),
        ("jobs/app/tasks.py", FROM_APP + "\n\n@app.task\ndef go():\n    return 1\n", UNKNOWN),
        ("jobs/app/tasks.py", FROM_APP + "app.conf.update()\n", UNKNOWN),
        ("jobs/app/tasks.py", FROM_APP + "app.send_task()\n", UNKNOWN),
        ("jobs/app/tasks.py", FROM_APP + "z = app\n", {PREFIX + "router-aliased"}),
        ("jobs/app/tasks.py", FN, set[str]()),
    ],
    ids=["same-service", "outside-both", "task", "configuration", "send-task", "alias", "no-use"],
)
def test_an_import_may_name_any_module_of_its_path(
    tmp_path: Path, place: str, text: str, expected: set[str]
) -> None:
    """Which of two files with one module path an import finds is not known, so a
    Celery ``app`` beside a FastAPI ``app`` of the same module path is judged as
    that app: a use a pull request adds to it is a finding (noise, by choice)."""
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


SRC = {f"src/{path}": text for path, text in BASE.items()}
RUN = GUARD + "from zzapp.main import app\nfrom zzapp.routes.admin import router\n" + FN
NEAR = {
    "added-empty": ("zzapp/main.py", None, ""),
    "there-before": ("zzapp/main.py", "x = 1\n", "x = 1\n"),
    "star-import": ("zzapp/main.py", None, "from os.path import *\n"),
    "another-value": ("zzapp/main.py", None, "app = router = 1\n"),
    "bound-in-a-header": (
        "zzapp/main.py",
        None,
        "def g(x=(app := 1), y=(router := 1)):\n    pass\n",
    ),
}
"""A module beside the script with the module path of the app, before and after."""


@pytest.mark.parametrize(
    ("use", "reason"),
    [
        ("app.get('/admin/x')(fn)\n", "route-method-not-decorator"),
        ("app.add_middleware(fn)\n", "middleware-may-answer-request"),
        ("app.routes.clear()\n", "router-internals"),
    ],
    ids=["call-form", "add-middleware", "routes"],
)
@pytest.mark.parametrize("near", list(NEAR))
def test_a_near_module_without_the_name_does_not_hide_the_app(
    tmp_path: Path, near: str, use: str, reason: str
) -> None:
    path, before, after = NEAR[near]
    base = {**SRC, "run.py": RUN} | ({} if before is None else {path: before})
    head = {**base, "run.py": RUN + use, path: after}
    assert _new_rule_ids(tmp_path, base, head) == {PREFIX + reason}


def test_a_near_module_without_the_name_does_not_hide_an_included_router(tmp_path: Path) -> None:
    base = {**SRC, "run.py": RUN}
    head = {**base, "run.py": RUN + "router.routes.clear()\n", "zzapp/routes/admin.py": ""}
    assert _new_rule_ids(tmp_path, base, head) == {PREFIX + "router-internals"}


def test_a_module_path_past_the_limit_counts_without_being_looked_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[int] = []
    modules_for = PythonTree.modules_for

    def counted(tree: PythonTree, parts: Sequence[str]) -> tuple[str, ...]:
        asked.append(len(parts))
        return modules_for(tree, parts)

    monkeypatch.setattr(PythonTree, "modules_for", counted)
    deep = {"d/" * 40 + "x.py": GUARD}
    use = "import a as m\n" + FN + "m" + ".q" * 30 + ".app.get('/admin/x')(fn)\n"
    base = {**BASE, **deep, "zzapp/extra.py": GUARD + FN}
    head = {**base, "zzapp/extra.py": GUARD + use}
    assert _new_rule_ids(tmp_path, base, head) == {PREFIX + "route-method-not-decorator"}
    assert max(asked) <= fastapi_routes.MODULE_DEPTH_LIMIT + 1


def test_no_module_path_longer_than_the_tree_has_is_looked_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[int] = []
    modules_for = PythonTree.modules_for

    def counted(tree: PythonTree, parts: Sequence[str]) -> tuple[str, ...]:
        asked.append(len(parts))
        return modules_for(tree, parts)

    monkeypatch.setattr(PythonTree, "modules_for", counted)
    chain = "m" + ".app" * 500 + "\n"
    imports = "".join(f"import a{i} as m\n" for i in range(8))
    root = _write(tmp_path, {**BASE, "zzapp/extra.py": GUARD + imports + chain})
    tree = PythonTree.load(root, max_bytes=100_000)
    extract_route_table(tree, is_test_path=str.istitle)
    assert max(asked) <= 3  # zzapp.routes.admin
    assert len(asked) < 500


# --- the size of the include graph --------------------------------------------------------


def _doubling(levels: int, routes: int) -> str:
    """Routers that each include the next one twice, the second time under a
    prefix; the last has ``routes`` routes."""
    made = "".join(f"r{i} = APIRouter()\n" for i in range(levels))
    listed = "".join(f"@r{levels - 1}.get('/p{i}')\ndef h{i}(): pass\n" for i in range(routes))
    includes = "".join(
        f"r{i}.include_router(r{i + 1})\nr{i}.include_router(r{i + 1}, prefix='/q{i}')\n"
        for i in range(levels - 1)
    )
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
    assert reasons == ({UnresolvableRoute.INCLUDE_LIMIT} if stops else set())
    assert len(table.routes) <= 100


def test_a_router_that_many_apps_include_is_listed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fastapi_routes, "MAX_CHAIN_VISITS", 60)
    shared = ADMIN.replace("/admin", "/shared").replace("/users", "/items")
    own_app = HEADER.replace("routes.admin", "routes.shared") + MADE
    base = {
        **BASE,
        "zzapp/routes/shared.py": shared,
        **{f"checks/c{i}.py": own_app for i in range(40)},
    }
    head = {**base, "zzapp/routes/admin.py": ADMIN.replace("Depends(current_user)", "")}
    assert _new_rule_ids(tmp_path, base, head) == {MISSING}


def test_a_router_that_is_reached_with_another_prefix_is_listed_again(tmp_path: Path) -> None:
    text = (
        HEADER
        + MADE
        + "app.include_router(router, prefix='/v2')\n"
        + "app.include_router(router)\n"
    )
    root = _write(tmp_path, {**BASE, "zzapp/main.py": text})
    table = extract_route_table(PythonTree.load(root, max_bytes=100_000), is_test_path=str.istitle)
    assert [route.path for route in table.routes] == ["/admin/users", "/v2/admin/users"]
    assert table.unresolvable == ()


@pytest.mark.parametrize(
    ("changed", "expected"),
    [("zzapp/extra.py", {PREFIX + "include-limit"}), ("notes.txt", set[str]())],
    ids=["python-file", "other-file"],
)
def test_a_table_that_is_not_complete_is_a_new_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed: str, expected: set[str]
) -> None:
    monkeypatch.setattr(fastapi_routes, "MAX_CHAIN_VISITS", 100)
    base = {**BASE, "zzapp/main.py": _doubling(4, 20), changed: "x = 1\n"}
    assert _new_rule_ids(tmp_path, base, {**base, changed: "x = 2\n"}) == expected


def test_the_methods_of_a_route_count_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fastapi_routes, "MAX_CHAIN_VISITS", 100)
    methods = ", ".join(f"'M{i}'" for i in range(60))
    text = _doubling(2, 0) + f"@r1.api_route('/p', methods=[{methods}])\ndef h(): pass\n"
    root = _write(tmp_path, {"zzapp/main.py": text})
    table = extract_route_table(PythonTree.load(root, max_bytes=100_000), is_test_path=str.istitle)
    assert UnresolvableRoute.INCLUDE_LIMIT in {c.reason for c in table.unresolvable}
