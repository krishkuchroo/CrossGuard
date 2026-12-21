"""The qualified-name resolver (D-15): one definition, or a closed reason."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_pipeline.analysis import module_parts, package_of
from crossguard_pipeline.conformance import (
    PythonTree,
    Symbol,
    Unresolved,
    resolve_module_value,
    resolve_qualified_name,
)

DEPS = "def require_admin(user=None):\n    return user\n"
NAME = "app.auth.deps.require_admin"


def _tree(root: Path, files: dict[str, str]) -> PythonTree:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return PythonTree.load(root, max_bytes=100_000)


def test_promoted_helpers_keep_their_behaviour() -> None:
    assert module_parts("app/auth/deps.py") == ("app", "auth", "deps")
    assert module_parts("app/auth/__init__.py") == ("app", "auth")
    assert package_of("app/auth/deps.py") == ("app", "auth")


def test_resolves_a_function(tmp_path: Path) -> None:
    tree = _tree(tmp_path, {"app/__init__.py": "", "app/auth/deps.py": DEPS})
    assert resolve_qualified_name(tree, NAME) == Symbol("app/auth/deps.py", "require_admin")


def test_resolves_under_an_unknown_source_root(tmp_path: Path) -> None:
    tree = _tree(tmp_path, {"src/app/auth/deps.py": DEPS})
    assert resolve_qualified_name(tree, NAME) == Symbol("src/app/auth/deps.py", "require_admin")


def test_a_shadowing_module_makes_the_name_ambiguous(tmp_path: Path) -> None:
    tree = _tree(
        tmp_path,
        {"app/auth/deps.py": DEPS, "vendor/app/auth/deps.py": DEPS},
    )
    assert resolve_qualified_name(tree, NAME) is Unresolved.AMBIGUOUS


def test_a_shadowing_module_that_assigns_the_name_is_ambiguous(tmp_path: Path) -> None:
    tree = _tree(
        tmp_path,
        {"app/auth/deps.py": DEPS, "vendor/app/auth/deps.py": "require_admin = print\n"},
    )
    assert resolve_qualified_name(tree, NAME) is Unresolved.AMBIGUOUS


@pytest.mark.parametrize(
    "extra",
    [
        "def require_admin():\n    return 1\n",
        "require_admin = None\n",
        "if True:\n    require_admin = None\n",
        "from os import path as require_admin\n",
        "from os.path import *\n",
        "def other():\n    global require_admin\n    require_admin = None\n",
    ],
)
def test_a_second_binding_in_the_module_is_ambiguous(tmp_path: Path, extra: str) -> None:
    tree = _tree(tmp_path, {"app/auth/deps.py": DEPS + extra})
    assert resolve_qualified_name(tree, NAME) is Unresolved.AMBIGUOUS


def test_a_re_export_is_not_a_definition(tmp_path: Path) -> None:
    tree = _tree(
        tmp_path,
        {"app/auth/deps.py": DEPS, "app/auth/__init__.py": "from .deps import require_admin\n"},
    )
    assert resolve_qualified_name(tree, "app.auth.require_admin") is Unresolved.NOT_A_DEFINITION
    # The package re-export does not disturb the module's own definition.
    assert resolve_qualified_name(tree, NAME) == Symbol("app/auth/deps.py", "require_admin")


def test_a_definition_only_inside_an_if_block_is_not_seen(tmp_path: Path) -> None:
    tree = _tree(
        tmp_path, {"app/auth/deps.py": "if True:\n" + "    " + DEPS.replace("\n    ", "\n        ")}
    )
    assert resolve_qualified_name(tree, NAME) is Unresolved.NOT_A_DEFINITION


def test_an_unparsable_candidate_is_unparsable(tmp_path: Path) -> None:
    tree = _tree(
        tmp_path,
        {"app/auth/deps.py": DEPS, "vendor/app/auth/deps.py": "def require_admin(:\n"},
    )
    assert resolve_qualified_name(tree, NAME) is Unresolved.UNPARSABLE


def test_resolves_a_method(tmp_path: Path) -> None:
    source = "class Guard:\n    def check(self):\n        return True\n"
    tree = _tree(tmp_path, {"app/auth/deps.py": source})
    assert resolve_qualified_name(tree, "app.auth.deps.Guard.check") == Symbol(
        "app/auth/deps.py", "Guard.check"
    )
    assert resolve_qualified_name(tree, "app.auth.deps.Guard.other") is Unresolved.NOT_FOUND


def test_no_tree_missing_name_and_invalid_name(tmp_path: Path) -> None:
    tree = _tree(tmp_path, {"app/auth/deps.py": DEPS})
    assert resolve_qualified_name(None, NAME) is Unresolved.NO_TREE
    assert resolve_qualified_name(tree, "app.auth.deps.require_user") is Unresolved.NOT_FOUND
    assert resolve_qualified_name(tree, "app.auth.deps.require-admin") is Unresolved.INVALID_NAME
    assert resolve_qualified_name(tree, "require_admin") is Unresolved.INVALID_NAME
    assert resolve_qualified_name(tree, "app..deps") is Unresolved.INVALID_NAME


def test_module_value_accepts_one_plain_assignment(tmp_path: Path) -> None:
    tree = _tree(
        tmp_path,
        {
            "app/routes.py": "from fastapi import APIRouter\nrouter = APIRouter()\n",
            "app/twice.py": "router = 1\nrouter = 2\n",
        },
    )
    assert resolve_module_value(tree, "app.routes.router") == Symbol("app/routes.py", "router")
    assert resolve_module_value(tree, "app.twice.router") is Unresolved.AMBIGUOUS
    assert resolve_qualified_name(tree, "app.routes.router") is Unresolved.NOT_A_DEFINITION


def test_stub_files_are_not_candidates(tmp_path: Path) -> None:
    tree = _tree(tmp_path, {"app/auth/deps.py": DEPS, "app/auth/deps.pyi": DEPS})
    assert resolve_qualified_name(tree, NAME) == Symbol("app/auth/deps.py", "require_admin")
