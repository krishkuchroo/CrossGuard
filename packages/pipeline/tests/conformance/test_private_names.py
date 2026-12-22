"""Private names: ``__x`` in a class ``C`` is ``_C__x`` when the code runs (D-28 (c)).

Both spellings are one name to every rule that follows bindings. The expected
names were read off CPython 3.12 and 3.13. The fixture is the ``zzapp`` tree
(rule ``/admin/**`` requires ``zzapp.auth.deps.require_admin``).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import Finding, FindingKind, Manifest, Novelty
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
CALL_FORM = PREFIX + "route-method-not-decorator"
MIDDLEWARE = PREFIX + "middleware-may-answer-request"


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


def _new(tmp_path: Path, base: dict[str, str], head: dict[str, str]) -> list[Finding]:
    """The new route findings when ``base`` is turned into ``head``."""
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
    return [
        f
        for f in manifest_checks(ctx)
        if f.kind is FindingKind.ROUTE_AUTH_VIOLATION and f.novelty is Novelty.NEW
    ]


def _extra(text: str) -> dict[str, str]:
    return {**BASE, "zzapp/extra.py": GUARD + text}


def _rule_ids(tmp_path: Path, files: dict[str, str]) -> set[str]:
    return {f.rule_id for f in _new(tmp_path, {**BASE}, files)}


AS_PRIVATE = "from zzapp.main import app as _{}__a\n\n\n"
IN_A_CLASS = {
    "class-body": AS_PRIVATE.format("H") + "class H:\n    __a.get('/admin/x')(print)\n",
    "method": AS_PRIVATE.format("H")
    + "class H:\n    def m(self):\n        return __a.get('/admin/x')(print)\n",
    "imported-in-the-class": (
        "class H:\n    from zzapp.main import app as __a\n\n    __a.get('/admin/x')(print)\n"
    ),
    "used-outside-of-it": (
        "class H:\n    global __a\n    from zzapp.main import app as __a\n\n\n"
        "_H__a.get('/admin/x')(print)\n"
    ),
    "leading-underscores": AS_PRIVATE.format("H") + "class __H:\n    __a.get('/admin/x')(print)\n",
    "nested-class": AS_PRIVATE.format("K")
    + "class H:\n    class K:\n        __a.get('/admin/x')(print)\n",
    "header-of-a-nested-class": AS_PRIVATE.format("H")
    + "class H:\n    class K(__a.get('/admin/x')(print) or object):\n        pass\n",
}
OUTSIDE = {
    "header-of-a-class": AS_PRIVATE.format("H")
    + "class H(__a.get('/admin/x')(print) or object):\n    pass\n",
    "class-of-underscores": AS_PRIVATE.format("") + "class __:\n    __a.get('/admin/x')(print)\n",
    "outer-name-in-a-nested-class": AS_PRIVATE.format("H")
    + "class H:\n    class K:\n        __a.get('/admin/x')(print)\n",
}


@pytest.mark.parametrize("text", list(IN_A_CLASS.values()), ids=list(IN_A_CLASS))
def test_a_private_name_is_the_name_it_has_at_run_time(tmp_path: Path, text: str) -> None:
    assert CALL_FORM in _rule_ids(tmp_path, _extra(text))


@pytest.mark.parametrize("text", list(OUTSIDE.values()), ids=list(OUTSIDE))
def test_a_name_that_python_does_not_rewrite_is_another_name(tmp_path: Path, text: str) -> None:
    assert _rule_ids(tmp_path, _extra(text)) == set()


@pytest.mark.parametrize("header", ["__a.get('/admin/x')(print)", "metaclass=__a.get('/x')(print)"])
def test_the_header_of_a_generic_class_in_a_class_keeps_its_names(
    tmp_path: Path, header: str
) -> None:
    # The scope of the type parameters stands between it and the outer class.
    text = (
        "from zzapp.main import app as __a\n\n\n"
        f"class H:\n    class K[T]({header}):\n        pass\n"
    )
    assert _rule_ids(tmp_path / "raw", _extra(text)) == {CALL_FORM}
    private = text.replace("as __a", "as _H__a")
    assert _rule_ids(tmp_path / "private", _extra(private)) == set()


def test_a_second_binding_under_the_private_name_counts(tmp_path: Path) -> None:
    text = (
        "from fastapi.middleware.cors import CORSMiddleware as __C\nfrom zzapp.main import app\n\n"
        "{}\n\nclass H:\n    app.add_middleware(__C)\n"
    )
    assert _rule_ids(tmp_path / "other", _extra(text.format("_H__C = print\n"))) == {MIDDLEWARE}


def test_a_lifespan_function_is_looked_up_under_its_private_name(tmp_path: Path) -> None:
    text = """

async def __l(a):
    yield


async def _H__l(a):
    a.add_middleware(print)
    yield


class H:
    def make(self):
        made = FastAPI(lifespan=__l)
        return made
"""
    head = {**BASE, "zzapp/main.py": MAIN + text}
    assert _rule_ids(tmp_path, head) == {MIDDLEWARE}


PKG = {
    "__pkg/main.py": GUARD + "from fastapi import FastAPI\n\napp = FastAPI()\n",
    "_H__one.py": GUARD + "from fastapi import FastAPI\n\napp = FastAPI()\n",
    "zzapp/names.py": GUARD + "from fastapi import FastAPI\n\n_H__a = FastAPI()\n__a = 1\n",
}
IMPORTED = {
    "import-with-a-dot": "import __pkg.main\n    __pkg.main.app.add_middleware(print)",
    "import-with-a-dot-and-a-name": "import __pkg.main as m\n    m.app.add_middleware(print)",
    "import": "import __one\n    __one.app.add_middleware(print)",
    "import-and-a-name": "import __one as m\n    m.app.add_middleware(print)",
    "from-a-module": "from __one import app\n    app.add_middleware(print)",
    "from-a-module-with-a-dot": "from __pkg.main import app\n    app.add_middleware(print)",
    "a-name-of-a-module": "from zzapp.names import __a\n    __a.add_middleware(print)",
}


@pytest.mark.parametrize("text", list(IMPORTED.values()), ids=list(IMPORTED))
def test_an_import_in_a_class_is_read_as_python_reads_it(tmp_path: Path, text: str) -> None:
    base = {**BASE, **PKG}
    head = {**base, "zzapp/extra.py": GUARD + f"class H:\n    {text}\n"}
    assert MIDDLEWARE in {f.rule_id for f in _new(tmp_path, base, head)}


def test_a_finding_has_the_name_the_file_has(tmp_path: Path) -> None:
    text = (
        "from zzapp.main import app\n\n\nclass H:\n    def __m(self):\n"
        "        app.get('/admin/x')(print)\n"
    )
    (finding,) = _new(tmp_path, {**BASE}, _extra(text))
    assert (finding.rule_id, finding.enclosing_function) == (CALL_FORM, "H.__m")


@pytest.mark.parametrize(("length", "reasons"), [(255, set[str]()), (300, {"unparsable-module"})])
def test_a_class_name_too_long_for_its_private_names_is_a_finding(
    tmp_path: Path, length: int, reasons: set[str]
) -> None:
    head = _extra(f"class {'H' * length}:\n    __a = 1\n")
    assert _rule_ids(tmp_path, head) == {PREFIX + reason for reason in reasons}
