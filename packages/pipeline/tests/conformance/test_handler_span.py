"""What makes a finding about a handler new (D-29).

A construct that stands for one route handler carries the handler's whole span
for the differential, a handler with another decorator is still checked for its
dependency, and a framework-named module inside a regular package gates when a
pull request adds or changes it. The fixture is the ``zzapp`` tree (rule
``/admin/**`` requires ``zzapp.auth.deps.require_admin``).
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

import pytest

from crossguard_contracts import Finding, FindingKind, Manifest
from crossguard_pipeline.conformance import (
    PythonTree,
    RouteConstruct,
    UnresolvableRoute,
    extract_route_table,
    fastapi_routes,
    framework_modules_in_packages,
)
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
DECORATED = PREFIX + "handler-decorated"
IN_PACKAGE = PREFIX + "framework-module-in-package"
INTERNALS = PREFIX + "router-internals"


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
        dest.write_bytes(text.encode("utf-8"))
    return root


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


def _novelties(tmp_path: Path, base: dict[str, str], head: dict[str, str]) -> set[tuple[str, str]]:
    return {(f.rule_id, f.novelty.value) for f in _findings(tmp_path, base, head)}


# --- (a) a framework-named module inside a regular package ----------------------------

PACKAGE = {**BASE, "zzapp/__init__.py": ""}
MODULE = GUARD + "x = 1\ny = 2\n"


def test_an_added_module_in_a_package_is_new(tmp_path: Path) -> None:
    head = {**PACKAGE, "zzapp/typing.py": MODULE}
    (finding,) = _findings(tmp_path, PACKAGE, head)
    assert (finding.rule_id, finding.file) == (IN_PACKAGE, "zzapp/typing.py")
    assert finding.novelty.value == "new"
    assert finding.lines is not None
    assert (finding.lines.start, finding.lines.end) == (1, 3)


@pytest.mark.parametrize("newline", ["\n", "\r"], ids=["lf", "lone-cr"])
def test_a_changed_last_line_of_a_module_in_a_package_is_new(tmp_path: Path, newline: str) -> None:
    text = MODULE.replace("\n", newline)
    base = {**PACKAGE, "zzapp/typing.py": text}
    head = {**PACKAGE, "zzapp/typing.py": text.replace("y = 2", "y = 3")}
    assert _novelties(tmp_path, base, head) == {(IN_PACKAGE, "new")}


def test_a_module_in_a_package_on_both_sides_is_pre_existing(tmp_path: Path) -> None:
    base = {**PACKAGE, "zzapp/typing.py": MODULE}
    head = {**base, "zzapp/extra.py": GUARD}
    assert _novelties(tmp_path, base, head) == {(IN_PACKAGE, "pre_existing")}


def test_a_link_in_a_package_is_the_file_it_is_in_the_repository(tmp_path: Path) -> None:
    root = _write(tmp_path, {**PACKAGE, "elsewhere/__init__.py": ""})
    (root / "zzapp" / "typing").symlink_to(root / "elsewhere")
    tree = PythonTree.load(root, max_bytes=100_000)
    assert framework_modules_in_packages(tree) == (
        RouteConstruct(
            UnresolvableRoute.FRAMEWORK_MODULE_IN_PACKAGE, "zzapp/typing", (1, 1), None, (1, 1)
        ),
    )


# --- (b) the whole handler is the span ------------------------------------------------

HEADER = GUARD + "from fastapi import APIRouter, FastAPI\n\napp = FastAPI()\n"
"""Four lines; the parts below start at line 5."""
BODY = "def h(\n    a=1,\n):\n    b = a\n    return b\n"
HANDLERS = {
    "handler-decorated": ("@app.get('/x')\n@print\n", (5, 7), (5, 11)),
    "starlette-route-decorator": ("@app.route('/x')\n", (5, 6), (5, 10)),
    "unresolved-router": ("@thing.get('/x')\n", (5, 6), (5, 10)),
    "unreachable-router": ("r = APIRouter()\n@r.get('/x')\n", (6, 7), (6, 11)),
    "non-literal-path": ("@app.get(print)\n", (5, 6), (5, 10)),
}


@pytest.mark.parametrize("reason", list(HANDLERS))
def test_a_construct_for_one_handler_carries_the_whole_handler(tmp_path: Path, reason: str) -> None:
    decorators, lines, span = HANDLERS[reason]
    root = _write(tmp_path, {"zzapp/main.py": HEADER + decorators + BODY})
    table = extract_route_table(
        PythonTree.load(root, max_bytes=100_000), is_test_path=lambda path: False
    )
    assert table.unresolvable == (
        RouteConstruct(UnresolvableRoute(reason), "zzapp/main.py", lines, "h", span),
    )


STRIP = "def strip(f):\n    def w():\n        return f()\n\n    return w\n\n\n"
SIGNATURE = """def list_users(
    page=1,
    user=Depends(require_admin),
):
    return []
"""


def _admin(handler: str, *, strip: str = STRIP) -> dict[str, str]:
    """The base tree with ``strip`` and a handler it decorates in the admin module."""
    before, _, _ = ADMIN.partition('@router.get("/users")\n')
    text = f'{before}{strip}@router.get("/users")\n@strip\n{handler}'
    return {**BASE, "zzapp/routes/admin.py": text}


GUARDED = _admin(SIGNATURE)
UNGUARDED = _admin(SIGNATURE.replace("    user=Depends(require_admin),\n", ""))


def test_a_dependency_dropped_from_a_decorated_handler_is_new(tmp_path: Path) -> None:
    assert _novelties(tmp_path, GUARDED, UNGUARDED) == {(MISSING, "new"), (DECORATED, "new")}


def test_a_body_change_of_a_decorated_handler_is_new(tmp_path: Path) -> None:
    head = _admin(SIGNATURE.replace("return []", "return [1]"))
    assert _novelties(tmp_path, GUARDED, head) == {(DECORATED, "new")}


@pytest.mark.parametrize(
    ("tree", "expected"),
    [
        (GUARDED, {(DECORATED, "pre_existing")}),
        (UNGUARDED, {(DECORATED, "pre_existing"), (MISSING, "pre_existing")}),
    ],
    ids=["with-the-dependency", "without-it"],
)
def test_an_untouched_decorated_handler_is_pre_existing(
    tmp_path: Path, tree: dict[str, str], expected: set[tuple[str, str]]
) -> None:
    assert _novelties(tmp_path, tree, {**tree, "zzapp/extra.py": GUARD}) == expected


LOOP = """

def strip(r):
    return r


def patch():
    for r in app.routes:
        strip(r)
    print("done")


def other():
    return 1
"""
MODULE_LOOP = "\nfor r in app.routes:\n    x = 1\n    print(r)\n\ny = 1\n"


@pytest.mark.parametrize(
    ("text", "body", "outside"),
    [
        (LOOP, ("        strip(r)", "        r.dependencies = []"), ("return 1", "return 2")),
        (LOOP, ('print("done")', "r.dependencies = []"), ("return 1", "return 2")),
        (MODULE_LOOP, ("print(r)", "del r"), ("y = 1", "y = 2")),
    ],
    ids=["function", "after-the-loop", "module"],
)
def test_a_refused_loop_covers_all_that_sees_its_name(
    tmp_path: Path, text: str, body: tuple[str, str], outside: tuple[str, str]
) -> None:
    base = {**BASE, "zzapp/main.py": MAIN + text}
    inside_head = {**BASE, "zzapp/main.py": MAIN + text.replace(*body)}
    outside_head = {**BASE, "zzapp/main.py": MAIN + text.replace(*outside)}
    assert _novelties(tmp_path / "body", base, inside_head) == {(INTERNALS, "new")}
    assert _novelties(tmp_path / "outside", base, outside_head) == {(INTERNALS, "pre_existing")}


HOOKED = """

@app.{}
{} hook(request, other):
    x = 1
    return x


def other():
    return 1
"""


@pytest.mark.parametrize(
    ("hook", "kind", "rule"),
    [
        ("middleware('http')", "async def", "middleware-may-answer-request"),
        ("exception_handler(403)", "def", "exception-handler-may-answer-request"),
    ],
    ids=["middleware", "exception-handler"],
)
def test_a_decorator_hook_covers_the_whole_function(
    tmp_path: Path, hook: str, kind: str, rule: str
) -> None:
    text = MAIN + HOOKED.format(hook, kind)
    base = {**BASE, "zzapp/main.py": text}
    body = {**BASE, "zzapp/main.py": text.replace("return x", "return 1")}
    outside = {**BASE, "zzapp/main.py": text.replace("    return 1", "    return 2")}
    assert _novelties(tmp_path / "body", base, body) == {(PREFIX + rule, "new")}
    assert _novelties(tmp_path / "outside", base, outside) == {(PREFIX + rule, "pre_existing")}


BEFORE = "def before():\n    return 0\n\n\n"
AFTER = "\n\ndef after():\n    return 2\n"
BLOCKS = {
    "middleware": (
        "@app.middleware('http')\ndef hook(request, call_next):\n    x = 1\n"
        "    return call_next(request)\n",
        PREFIX + "middleware-may-answer-request",
    ),
    "exception-handler": (
        "@app.exception_handler(403)\ndef hook(request, exc):\n    x = 1\n    raise exc\n",
        PREFIX + "exception-handler-may-answer-request",
    ),
    "decorated-handler": (
        "@app.get('/admin/x')\n@print\ndef x(user=Depends(require_admin)):\n    y = user\n"
        "    print(y)\n",
        DECORATED,
    ),
    "refused-loop": (
        "def show():\n    for r in app.routes:\n        r.dependencies = []\n    print(1)\n",
        INTERNALS,
    ),
    "refused-loop-of-the-module": (
        "for r in app.routes:\n    r.dependencies = []\n    print(1)\n",
        INTERNALS,
    ),
}


def _around_block(block: str, *, before: str = BEFORE, after: str = AFTER) -> dict[str, str]:
    imports = "from fastapi import Depends\nfrom zzapp.auth.deps import require_admin\n\n\n"
    return {**BASE, "zzapp/main.py": f"{MAIN}{imports}{before}{block}{after}"}


@pytest.mark.parametrize(("block", "rule"), list(BLOCKS.values()), ids=list(BLOCKS))
def test_a_last_line_removed_from_a_judged_block_is_new(
    tmp_path: Path, block: str, rule: str
) -> None:
    shorter = "".join(block.splitlines(keepends=True)[:-1])
    for name, after in (("followed", "Z = 1\n" + AFTER), ("at-the-end", "Z = 1\n")):
        base, head = _around_block(block, after=after), _around_block(shorter, after=after)
        assert _novelties(tmp_path / name, base, head) == {(rule, "new")}


@pytest.mark.parametrize(("block", "rule"), list(BLOCKS.values()), ids=list(BLOCKS))
def test_a_neighbour_added_or_removed_leaves_a_judged_block_as_it_was(
    tmp_path: Path, block: str, rule: str
) -> None:
    close = {"before": BEFORE.rstrip("\n") + "\n", "after": AFTER.lstrip("\n")}
    changes = [("before", BEFORE), ("after", AFTER), *close.items()]
    for i, (side, neighbour) in enumerate(changes):
        both = _around_block(block, **{side: neighbour})
        alone = _around_block(block, **{side: ""})
        root = tmp_path / str(i)
        assert _novelties(root / "removed", both, alone) == {(rule, "pre_existing")}, side
        assert _novelties(root / "added", alone, both) == {(rule, "pre_existing")}, side


def test_one_of_two_equal_blocks_changed_into_the_other_is_new(tmp_path: Path) -> None:
    block, rule = BLOCKS["middleware"]
    shorter = "".join(block.splitlines(keepends=True)[:-1])
    base = _around_block(block + "\n\n" + shorter)
    head = _around_block(shorter + "\n\n" + shorter)
    assert (rule, "new") in _novelties(tmp_path, base, head)


def test_a_judged_block_that_is_moved_is_new(tmp_path: Path) -> None:
    block, rule = BLOCKS["middleware"]
    others = "".join(f"\n\ndef other{i}():\n    return {i}\n" for i in range(5))
    base = _around_block(block, after=others + AFTER)
    head = _around_block("", after=others + "\n\n" + block + AFTER)
    assert _novelties(tmp_path, base, head) == {(rule, "new")}


def test_the_span_of_a_definition_is_worked_out_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = MAIN + "\n\n" + "@app.middleware('http')\n" * 2_000 + "def h(): return 1\n"
    seen: Counter[int] = Counter()
    real = fastapi_routes._definition_span  # pyright: ignore[reportPrivateUsage]

    def counted(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> tuple[int, int]:
        seen[id(node)] += 1
        return real(node)

    monkeypatch.setattr(fastapi_routes, "_definition_span", counted)
    root = _write(tmp_path, {**BASE, "zzapp/main.py": text})
    table = extract_route_table(
        PythonTree.load(root, max_bytes=1_000_000), is_test_path=lambda path: False
    )
    assert len(table.unresolvable) == 2_000
    assert set(seen.values()) == {1}


def test_a_decorator_hook_covers_the_whole_class(tmp_path: Path) -> None:
    text = MAIN + "\n\n@app.exception_handler(403)\nclass Refuse:\n    y = 1\n    x = 1\n"
    base = {**BASE, "zzapp/main.py": text}
    head = {**BASE, "zzapp/main.py": text.replace("x = 1", "x = 2")}
    assert _novelties(tmp_path, base, head) == {(PREFIX + "router-hook", "new")}


@pytest.mark.xfail(
    strict=True,
    reason=(
        "known bypass: a change to the class given to add_middleware, or the function given to "
        "add_exception_handler, in another place does not make the finding new"
    ),
)
@pytest.mark.parametrize(
    ("definition", "use", "rule"),
    [
        (
            "class Given:\n    x = 1\n",
            "app.add_middleware(Given)\n",
            "middleware-may-answer-request",
        ),
        (
            "def given(request, exc):\n    x = 1\n    return x\n",
            "app.add_exception_handler(403, given)\n",
            "exception-handler-may-answer-request",
        ),
    ],
    ids=["middleware-class", "exception-handler"],
)
def test_known_bypass_what_a_hook_call_is_given_changed_elsewhere(
    tmp_path: Path, definition: str, use: str, rule: str
) -> None:
    text = f"{MAIN}\n\n{definition}\n\n{use}"
    base = {**BASE, "zzapp/main.py": text}
    head = {**BASE, "zzapp/main.py": text.replace("x = 1", "x = 2")}
    assert (PREFIX + rule, "new") in _novelties(tmp_path, base, head)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "known bypass: a change to a decorator's definition in another place does not make "
        "the route's finding new"
    ),
)
def test_known_bypass_a_decorator_changed_elsewhere(tmp_path: Path) -> None:
    imported = _admin(SIGNATURE, strip="from zzapp.util import strip\n\n\n")
    base = {**imported, "zzapp/util.py": GUARD + STRIP}
    head = {**imported, "zzapp/util.py": GUARD + STRIP.replace("return f()", "return 1")}
    assert (DECORATED, "new") in _novelties(tmp_path, base, head)


TWIN = """def {name}(a):
    @a.middleware("http")
    def guard(request, call_next):
        request.state.seen = 1
"""


@pytest.mark.xfail(
    strict=True,
    reason=(
        "known bypass: a hook that is cut to the text of another hook, which the same pull "
        "request removes, is taken for that one"
    ),
)
def test_known_bypass_a_hook_cut_to_the_text_of_a_removed_one(tmp_path: Path) -> None:
    prod, dev = TWIN.format(name="prod"), TWIN.format(name="dev")
    both = f"\n\n{prod}        return call_next(request)\n\n\n{dev}"
    base = {**BASE, "zzapp/main.py": MAIN + both}
    head = {**BASE, "zzapp/main.py": f"{MAIN}\n\n{prod}"}
    rule = PREFIX + "middleware-may-answer-request"
    assert (rule, "new") in _novelties(tmp_path, base, head)
