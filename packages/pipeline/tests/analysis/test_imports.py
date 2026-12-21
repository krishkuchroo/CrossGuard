"""Static import closure over a checkout."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from crossguard_pipeline.analysis import ImportGraph, build_import_graph

MAX = 1_000_000

TOY: dict[str, str] = {
    "app/main.py": (
        "import importlib\n"
        "import app.helpers\n"
        "from .deep import util\n"
        "\n"
        "def load():\n"
        "    return importlib.import_module('plugins.loader')\n"
    ),
    "app/helpers.py": "VALUE = 1\n",
    "app/deep/__init__.py": "",
    "app/deep/util.py": "def util():\n    return 2\n",
    "plugins/loader.py": "LOADED = True\n",
    "tests/test_x.py": "import app.main\n",
    "orphan/unused.py": "UNUSED = 0\n",
}


def _tree(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        dest = root.joinpath(*rel.split("/"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _closure(graph: ImportGraph, *starts: str) -> frozenset[str]:
    return graph.production_closure(lambda p: p in starts)


def test_toy_tree_closure_from_main(tmp_path: Path) -> None:
    graph = build_import_graph(_tree(tmp_path / "head", TOY), max_bytes=MAX)
    assert graph.files == frozenset(TOY)
    assert _closure(graph, "app/main.py") == {
        "app/main.py",
        "app/helpers.py",
        "app/deep/__init__.py",
        "app/deep/util.py",
        "plugins/loader.py",
    }
    assert "app/main.py" in graph.edges["tests/test_x.py"]


def test_suffix_match_over_approximates(tmp_path: Path) -> None:
    files = {
        "start.py": "import utils\n",
        "a/utils.py": "",
        "b/c/utils.py": "",
        "b/other.py": "",
    }
    graph = build_import_graph(_tree(tmp_path / "head", files), max_bytes=MAX)
    assert _closure(graph, "start.py") == {"start.py", "a/utils.py", "b/c/utils.py"}


def test_literal_dunder_import_and_relative_import_module(tmp_path: Path) -> None:
    files = {
        "pkg/__init__.py": "",
        "pkg/entry.py": (
            "import importlib\n"
            "__import__('orphan.unused')\n"
            "importlib.import_module('.sibling', package='pkg')\n"
        ),
        "pkg/sibling.py": "",
        "orphan/unused.py": "",
        "other/far.py": "",
    }
    graph = build_import_graph(_tree(tmp_path / "head", files), max_bytes=MAX)
    assert _closure(graph, "pkg/entry.py") == {
        "pkg/entry.py",
        "pkg/__init__.py",
        "pkg/sibling.py",
        "orphan/unused.py",
    }


def test_unparsable_file_contributes_its_import_lines(tmp_path: Path) -> None:
    files = {
        "app/broken.py": (
            "import app.helpers, json as j\nfrom .deep import (util,\n    other)\ndef broken(:\n"
        ),
        "app/helpers.py": "",
        "app/deep/__init__.py": "",
        "app/deep/util.py": "",
        "orphan/unused.py": "",
    }
    graph = build_import_graph(_tree(tmp_path / "head", files), max_bytes=MAX)
    assert _closure(graph, "app/broken.py") == {
        "app/broken.py",
        "app/helpers.py",
        "app/deep/__init__.py",
        "app/deep/util.py",
    }


def test_file_cut_at_the_byte_cap_uses_the_line_pattern(tmp_path: Path) -> None:
    files = {
        "big.py": "import small\n" + "x = 1\n" * 100,
        "small.py": "",
    }
    graph = build_import_graph(_tree(tmp_path / "head", files), max_bytes=40)
    assert _closure(graph, "big.py") == {"big.py", "small.py"}


def test_symlinks_are_not_followed_and_a_fifo_does_not_block(tmp_path: Path) -> None:
    outside = _tree(tmp_path / "outside", {"prod.py": "import app.helpers\n", "pkg/mod.py": ""})
    head = _tree(
        tmp_path / "head",
        {"app/main.py": "import app.link\nimport app.linked.mod\n", "app/helpers.py": ""},
    )
    os.symlink(outside / "prod.py", head / "app" / "link.py")
    os.symlink(outside / "pkg", head / "app" / "linked", target_is_directory=True)
    os.mkfifo(head / "app" / "x.py")
    graph = build_import_graph(head, max_bytes=MAX)
    assert graph.files == {"app/main.py", "app/helpers.py"}
    assert _closure(graph, "app/main.py") == {"app/main.py"}


def test_git_directory_is_skipped(tmp_path: Path) -> None:
    head = _tree(tmp_path / "head", {"a.py": "", ".git/hooks/b.py": ""})
    assert build_import_graph(head, max_bytes=MAX).files == {"a.py"}


@pytest.mark.xfail(strict=True, reason="stated gap: a non-literal dynamic import is not followed")
def test_non_literal_dynamic_import_is_followed(tmp_path: Path) -> None:
    files = {
        "app/main.py": "import importlib\nname = 'orphan.unused'\nimportlib.import_module(name)\n",
        "orphan/unused.py": "",
    }
    graph = build_import_graph(_tree(tmp_path / "head", files), max_bytes=MAX)
    assert "orphan/unused.py" in _closure(graph, "app/main.py")
