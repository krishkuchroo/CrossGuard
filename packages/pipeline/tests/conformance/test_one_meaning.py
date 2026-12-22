"""A name that excuses something has one meaning where it stands (D-28 (b), (c)).

A framework class given to ``add_middleware``, ``Depends``, ``Annotated``, a server
call, a lifespan decorator and a class in ``isinstance`` each take a finding away.
The name counts only when it can be nothing else there. Every test is
differential, on the ``zzapp`` tree (rule ``/admin/**`` requires
``zzapp.auth.deps.require_admin``).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import FindingKind, Manifest, Novelty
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


MIDDLEWARE = PREFIX + "middleware-may-answer-request"
INTERNALS = PREFIX + "router-internals"
USES: dict[str, tuple[str, str, str]] = {
    "middleware-class": (
        "from fastapi.middleware.cors import CORSMiddleware as N",
        "app.add_middleware(N)",
        MIDDLEWARE,
    ),
    "depends": (
        "from fastapi import Depends as N",
        "@app.get('/admin/x')\ndef x(user=N(require_admin)):\n    return 1",
        MISSING,
    ),
    "annotated": (
        "from typing import Annotated as N",
        "@app.get('/admin/x')\ndef x(user: N[int, Depends(require_admin)]):\n    return 1",
        MISSING,
    ),
    "server": ("import uvicorn as N", "N.run(app)", PREFIX + "router-passed-to-call"),
    "class-of-a-route": (
        "from fastapi.routing import APIRoute as N",
        "x = [r.path for r in app.routes if isinstance(r, N)]",
        INTERNALS,
    ),
}
"""An import of ``N``, a use of it that is read, and the finding without it."""
IMPORTS = "\nfrom fastapi import Depends\nfrom zzapp.auth.deps import require_admin\n\n\n"


def _main(extra: str) -> dict[str, str]:
    return {**BASE, "zzapp/main.py": MAIN + IMPORTS + extra}


def _block(header: str, *parts: str) -> str:
    lines = "\n".join(parts).splitlines()
    return header + "\n" + "".join(f"    {line}\n" if line else "\n" for line in lines)


@pytest.mark.parametrize("name", list(USES))
def test_a_name_that_a_nested_function_binds_again_excuses_nothing(
    tmp_path: Path, name: str
) -> None:
    imported, use, rule = USES[name]

    def tree(swap: str) -> dict[str, str]:
        return _main(_block("def setup():", imported, _block("def swap():", swap), "swap()", use))

    base, head = tree("return 1"), tree("nonlocal N\nN = print")
    assert _new_rule_ids(tmp_path / "quiet", {**BASE}, base) == set()
    assert _new_rule_ids(tmp_path / "bound-again", {**BASE}, head) == {rule}


@pytest.mark.parametrize("name", ["middleware-class", "depends", "annotated", "server"])
def test_a_name_of_a_class_body_that_the_module_binds_too_excuses_nothing(
    tmp_path: Path, name: str
) -> None:
    imported, use, rule = USES[name]
    one = _main(_block("class Setup:", imported, use))
    # Python reads the module's ``N`` until the class body has bound its own.
    two = _main("N = print\n\n\n" + _block("class Setup:", use, imported))
    assert _new_rule_ids(tmp_path / "one", {**BASE}, one) == set()
    assert _new_rule_ids(tmp_path / "two", {**BASE}, two) == {rule}


@pytest.mark.parametrize(
    ("name", "use"),
    [
        ("middleware-class", "x = [app.add_middleware(N) for _ in (1,)]"),
        ("server", "x = [N.run(app) for _ in (1,)]"),
        ("class-of-a-route", USES["class-of-a-route"][1]),
    ],
    ids=["middleware-class", "server", "class-of-a-route"],
)
def test_a_name_of_a_class_body_excuses_nothing_in_a_comprehension_there(
    tmp_path: Path, name: str, use: str
) -> None:
    imported, _, rule = USES[name]
    head = _main(_block("class Setup:", imported, use))
    assert rule in _new_rule_ids(tmp_path, {**BASE}, head)


@pytest.mark.parametrize("swap", ["return 1", "nonlocal N\nN = print"], ids=["one", "bound-again"])
def test_a_lifespan_decorator_that_is_bound_again_excuses_nothing(
    tmp_path: Path, swap: str
) -> None:
    text = _block(
        "def setup():",
        "from contextlib import asynccontextmanager as N",
        _block("def swap():", swap),
        "swap()",
        "@N\nasync def life(a):\n    yield",
        "made = FastAPI(lifespan=life)\nreturn made",
    )
    expected = {PREFIX + "router-hook"} if "nonlocal" in swap else set[str]()
    assert _new_rule_ids(tmp_path, {**BASE}, _main(text)) == expected


SWAP = "N := print"
HEADERS = {
    "default": f"def g(x=({SWAP})):\n    pass",
    "keyword-default": f"def g(*, x=({SWAP})):\n    pass",
    "decorator": f"@(lambda f: f, {SWAP})[0]\ndef g():\n    pass",
    "annotation": f"def g(x: ({SWAP})):\n    pass",
    "result-annotation": f"async def g() -> ({SWAP}):\n    pass",
    "base": f"class G(({SWAP}) and object):\n    pass",
    "class-keyword": f"class G(metaclass=({SWAP}) and type):\n    pass",
    "variable-annotation": f"x: ({SWAP}) = 1",
    "variable-annotation-without-a-value": f"x: ({SWAP})",
    "lambda-default": f"g = lambda x=({SWAP}): x",
    "lambda-default-in-a-call": f"print(lambda *, x=({SWAP}): x)",
}
"""What Python evaluates in the scope around a definition can bind a name there."""


@pytest.mark.parametrize("header", list(HEADERS))
def test_a_name_that_a_header_binds_again_excuses_nothing(tmp_path: Path, header: str) -> None:
    imported, use, rule = USES["middleware-class"]
    text = HEADERS[header]
    once = _main(f"{imported}\n\n\n{text.replace('N := print', 'M := print')}\n\n\n{use}\n")
    again = _main(f"{imported}\n\n\n{text}\n\n\n{use}\n")
    assert _new_rule_ids(tmp_path / "once", {**BASE}, once) == set()
    assert _new_rule_ids(tmp_path / "again", {**BASE}, again) == {rule}


@pytest.mark.parametrize("name", list(USES))
def test_a_default_that_binds_a_name_again_takes_every_excuse(tmp_path: Path, name: str) -> None:
    imported, use, rule = USES[name]
    text = f"{imported}\n\n\n{HEADERS['default']}\n\n\n{use}\n"
    assert _new_rule_ids(tmp_path, {**BASE}, _main(text)) == {rule}


def test_a_default_that_binds_the_guard_again_leaves_its_routes_without_it(tmp_path: Path) -> None:
    default = "def g(x=(require_admin := print)):\n    pass\n\n\n"
    head = {**BASE, "zzapp/routes/admin.py": ADMIN.replace("@router", default + "@router")}
    assert _new_rule_ids(tmp_path, {**BASE}, head) == {MISSING}


@pytest.mark.parametrize(
    ("again", "use", "rule"),
    [
        (
            "async def life(a):\n    yield\n\n\ndef g(x=(life := print)):\n    pass",
            "made = FastAPI(lifespan=life)",
            PREFIX + "router-hook",
        ),
        (
            "def g(x=(print := repr)):\n    pass",
            "def show():\n    for r in app.routes:\n        print(r)",
            INTERNALS,
        ),
    ],
    ids=["lifespan-function", "call-in-a-loop"],
)
def test_a_default_that_binds_a_function_again_excuses_nothing(
    tmp_path: Path, again: str, use: str, rule: str
) -> None:
    once = again.replace(":= ", ":= 1 or ").replace("life :=", "M :=").replace("print :=", "M :=")
    assert _new_rule_ids(tmp_path / "once", {**BASE}, _main(f"{once}\n\n\n{use}\n")) == set()
    head = _main(f"{again}\n\n\n{use}\n")
    assert _new_rule_ids(tmp_path / "again", {**BASE}, head) == {rule}


OPEN_ADMIN = ADMIN.replace("user=Depends(require_admin)", "")
ITSELF = "def g(x=({0} := {0})):\n    pass\n"
GUARDED = ", dependencies=[Depends(require_admin)]"


def _included(dependencies: str, extra: str = "") -> dict[str, str]:
    """The guard is on the include only, under a name a header binds again."""
    again = IMPORTS + ITSELF.format("require_admin") + "\napp = FastAPI()"
    main = MAIN.replace("\napp = FastAPI()", again).replace("(router)", f"(router{dependencies})")
    return {**BASE, "zzapp/routes/admin.py": OPEN_ADMIN, "zzapp/main.py": main + extra}


def test_taking_away_a_dependency_that_is_not_read_is_new(tmp_path: Path) -> None:
    base = _included(GUARDED)
    assert _new_rule_ids(tmp_path / "there", {**BASE}, base) == {MISSING}
    assert _new_rule_ids(tmp_path / "kept", base, _included(GUARDED, "x = 1\n")) == set()
    assert _new_rule_ids(tmp_path / "taken", base, _included("")) == {MISSING}


def test_a_guard_taken_from_the_router_of_an_app_bound_twice_is_new(tmp_path: Path) -> None:
    guarded = OPEN_ADMIN.replace('prefix="/admin"', 'prefix="/admin"' + GUARDED)
    main = MAIN + "\n\n" + ITSELF.format("app")
    base = {**BASE, "zzapp/routes/admin.py": guarded, "zzapp/main.py": main}
    assert guarded != OPEN_ADMIN
    assert MISSING in _new_rule_ids(tmp_path, base, {**base, "zzapp/routes/admin.py": OPEN_ADMIN})


TWICE_HEADER = (
    GUARD
    + "import os\n\nfrom fastapi import APIRouter, Depends, FastAPI\n"
    + "from zzapp.auth.deps import require_admin\nfrom zzapp.routes.admin import router\n\n"
)
SAFE = 'if os.environ.get("SAFE"):\n    '
TWICE = {
    "app": "app = FastAPI()\n" + SAFE + "app = FastAPI(dependencies=[Depends(require_admin)])\n"
    "app.include_router(router)\n",
    "app-by-a-call": "app = FastAPI(dependencies=[Depends(require_admin)])\n"
    + SAFE
    + "app = print()\n"
    "app.include_router(router)\n",
    "router-between": "mid = APIRouter()\n"
    + SAFE
    + "mid = APIRouter(dependencies=[Depends(require_admin)])\n"
    "mid.include_router(router)\napp = FastAPI()\napp.include_router(mid)\n",
    "prefix-between": 'mid = APIRouter(prefix="/open")\n'
    + SAFE
    + "mid = APIRouter()\nmid.include_router(router)\napp = FastAPI()\napp.include_router(mid)\n",
}
"""A router whose name gets two values with different options, and its include."""


@pytest.mark.parametrize("shape", list(TWICE))
def test_a_route_added_under_a_router_bound_twice_is_new(tmp_path: Path, shape: str) -> None:
    base = {
        **BASE,
        "zzapp/main.py": TWICE_HEADER + TWICE[shape],
        "zzapp/routes/admin.py": OPEN_ADMIN,
    }
    added = OPEN_ADMIN + '\n\n@router.get("/x")\ndef x():\n    return 1\n'
    new = _new_rule_ids(tmp_path, base, {**base, "zzapp/routes/admin.py": added})
    assert PREFIX + "router-rebound" in new


@pytest.mark.xfail(
    strict=True,
    reason=(
        "known bypass: a guard under a name with two bindings at the merge base is not read "
        "there, so binding the name a third time to something else is not new"
    ),
)
def test_known_bypass_a_guard_under_two_bindings_is_bound_again(tmp_path: Path) -> None:
    base = _included(GUARDED)
    again = base["zzapp/main.py"].replace(
        "\napp = FastAPI()", "\nrequire_admin = print\napp = FastAPI()"
    )
    assert again != base["zzapp/main.py"]
    assert _new_rule_ids(tmp_path, base, {**base, "zzapp/main.py": again}) == {MISSING}


UNDER_NONLOCAL = """def create():
    app = FastAPI(dependencies=[Depends(require_admin)])

    def swap():
        nonlocal app
        app = FastAPI()

    swap()
    app.include_router(router)
    return app
"""


@pytest.mark.xfail(
    strict=True,
    reason=(
        "known bypass: an app that an inner function binds again under nonlocal keeps the "
        "options of the call the adapter read, so a route added under its include is not new"
    ),
)
def test_known_bypass_a_route_added_under_an_app_bound_again_under_nonlocal(
    tmp_path: Path,
) -> None:
    base = {
        **BASE,
        "zzapp/main.py": TWICE_HEADER + UNDER_NONLOCAL,
        "zzapp/routes/admin.py": OPEN_ADMIN,
    }
    added = OPEN_ADMIN + '\n\n@router.get("/x")\ndef x():\n    return 1\n'
    assert _new_rule_ids(tmp_path, base, {**base, "zzapp/routes/admin.py": added}) != set()


def test_a_name_that_only_another_function_declares_global_still_counts(tmp_path: Path) -> None:
    imported, use, _ = USES["middleware-class"]
    other = _block("def other():", "global N", "N = print")
    text = _block("def setup():", imported, use) + "\n\n" + other
    assert _new_rule_ids(tmp_path, {**BASE}, _main(text)) == set()
