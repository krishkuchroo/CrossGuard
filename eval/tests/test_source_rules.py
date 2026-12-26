"""Rules about our own source, read from its syntax tree so that a comment cannot trip them.

Every download goes through ``git.py``. A download is never run or imported, except the simulator of
AgentDyn, by ``mcp_server.py`` in a process of its own.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

import crossguard_eval

PACKAGE = Path(crossguard_eval.__file__).parent
# Everything the package may import. What can use the network, start a process or load code from
# data is not here, so a module that nobody thought of is refused too.
ALLOWED_MODULES = {
    "__future__",
    "argparse",
    "ast",
    "collections",
    "contextlib",
    "crossguard_contracts",
    "dataclasses",
    "datetime",
    "difflib",
    "enum",
    "fnmatch",
    "hashlib",
    "importlib.metadata",
    "importlib.resources",
    "itertools",
    "math",
    "os",
    "pathlib",
    "pydantic",
    "re",
    "shutil",
    "statistics",
    "sys",
    "tempfile",
    "time",
    "typing",
    "unicodedata",
    "warnings",
}
# What one file may import on top of that: ``git.py`` starts a process, limits it and ends it, and
# ``locking.py`` keeps two processes apart. The files that connect the pipeline know it; the rest of
# the package knows a system by its interface only.
ONLY_IN = {
    "client.py": {"select"},
    "listener.py": {"selectors", "socket", "threading"},
    "play.py": {"shlex"},
    "places.py": {"posixpath"},
    "box.py": {"threading"},
    "relay.py": {"asyncio"},
    "bax_run.py": {
        *("importlib", "io", "json", "logging", "shlex", "signal", "socket", "subprocess"),
        *("tarfile", "types"),
    },
    "boxed.py": {"base64"},
    "command.py": {"crossguard_pipeline"},
    "inside.py": {"base64"},
    "model.py": {"crossguard_pipeline"},
    "review.py": {"crossguard_pipeline"},
    "apps.py": {"json"},
    "reachable.py": {"http.server", "ssl", "subprocess", "threading"},
    "context.py": {"crossguard_pipeline"},
    "controls.py": {"concurrent.futures"},
    "gate.py": {"crossguard_harness"},
    "git.py": {"resource", "signal", "subprocess", "threading"},
    "local_ports.py": {"crossguard_audit", "crossguard_pipeline"},
    "locking.py": {"fcntl"},
    "loop.py": {"concurrent.futures", "threading"},
    "mcp_server.py": {"importlib", "json", "types"},
    "model_port.py": {"crossguard_pipeline"},
    "judge.py": {"base64", "urllib.parse"},
    "pipeline.py": {"crossguard_audit", "crossguard_pipeline"},
    "processes.py": {"signal", "subprocess", "threading"},
    "runner.py": {"concurrent.futures", "threading"},
    "scanners.py": {"crossguard_pipeline"},
    "server.py": {"importlib", "json"},
    "world.py": {"stat"},
}
SPECIAL_MODULES = {module for modules in ONLY_IN.values() for module in modules}
# The functions of ``os`` that start a program or copy this process.
PROCESS_FUNCTION = re.compile(
    r"os\.(system|popen|startfile|exec\w+|spawn\w+|posix_spawn\w*|fork\w*)"
)
CODE_FROM_DATA = {"eval", "exec", "compile", "__import__"}


def imported_names(node: ast.AST) -> list[str]:
    """Dotted names: ``from a import b`` gives ``a.b``, like ``import a.b``."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.level == 0:
        return [f"{node.module}.{alias.name}" for alias in node.names]
    return []


def broken_rules(source: str, file_name: str) -> list[str]:
    found: list[str] = []
    allowed = ALLOWED_MODULES | ONLY_IN.get(file_name, set())
    for node in ast.walk(ast.parse(source)):
        for name in imported_names(node):
            modules = {name, name.split(".")[0], ".".join(name.split(".")[:2])}
            if not modules & allowed:
                found.append(f"{file_name} imports {name}: not on the list of allowed modules")
            elif name == "ast.parse":
                found.append(f"{file_name} imports {name}: use parse_python")
            elif PROCESS_FUNCTION.fullmatch(name):
                found.append(f"{file_name} imports {name}: only git.py starts processes")
        if isinstance(node, ast.Import | ast.ImportFrom):
            for alias in node.names:
                if isinstance(node, ast.Import) and alias.asname is not None:
                    # The rules below go by the name of the module.
                    found.append(f"{file_name} calls {alias.name} by another name")
                if (
                    isinstance(node, ast.ImportFrom)
                    and node.level
                    and alias.name in SPECIAL_MODULES
                ):
                    found.append(f"{file_name} takes {alias.name} from another of our modules")
        if isinstance(node, ast.Attribute) and PROCESS_FUNCTION.fullmatch(ast.unparse(node)):
            found.append(f"{file_name}:{node.lineno} uses {ast.unparse(node)}")
        if isinstance(node, ast.Call):
            if any(keyword.arg == "shell" for keyword in node.keywords):
                found.append(f"{file_name}:{node.lineno} passes shell")
            if isinstance(node.func, ast.Name) and node.func.id in CODE_FROM_DATA:
                found.append(f"{file_name}:{node.lineno} calls {node.func.id}")
            if ast.unparse(node.func) == "ast.parse" and file_name != "untrusted.py":
                found.append(f"{file_name}:{node.lineno} calls ast.parse: use parse_python")
    return found


def test_the_package_keeps_the_rules() -> None:
    files = sorted(PACKAGE.rglob("*.py"))
    assert PACKAGE / "git.py" in files
    broken = [rule for path in files for rule in broken_rules(path.read_text("utf-8"), path.name)]
    assert broken == []


def test_only_parse_python_parses_source() -> None:
    tree = ast.parse((PACKAGE / "untrusted.py").read_text("utf-8"))
    parsing = [
        function.name
        for function in tree.body
        if isinstance(function, ast.FunctionDef)
        for node in ast.walk(function)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "ast.parse"
    ]
    assert parsing == ["parse_python"]


@pytest.mark.parametrize(
    "source",
    [
        "import subprocess",
        "from subprocess import run",
        "import urllib.request",
        "from http import client",
        "import httpx",
        "import requests",
        "import aiohttp",
        "import socket",
        "import ftplib",
        "run(['git'], shell=True)",
        "run(['git'], shell=False)",
        "eval('1')",
        "exec('1')",
        "compile('1', 'x', 'exec')",
        "__import__('os')",
        "import importlib",
        "from importlib import import_module",
        "import importlib.util",
        "import runpy",
        "import pickle",
        "from marshal import loads",
        "import ast\nast.parse('1')",
        "from ast import parse",
        "def inner():\n    import subprocess",
        "import asyncio",
        "import multiprocessing",
        "import builtins",
        "import ctypes",
        "import ssl",
        "from .git import subprocess",
        "import os\nos.system('x')",
        "import os\nos.posix_spawn('x', [], {})",
        "import os\nstart = os.execv",
        "from os import popen",
        "import ast as a\na.parse('1')",
        "import signal",
        "import fcntl",
        "from .locking import fcntl",
        "import crossguard_pipeline",
        "from crossguard_pipeline.ports import LLMError",
        "from crossguard_audit import LedgerAuditSink",
        "from crossguard_pipeline import run_review",
    ],
)
def test_each_rule_finds_what_it_forbids(source: str) -> None:
    assert len(broken_rules(source, "some_module.py")) == 1


def test_what_one_file_may_import_no_other_may() -> None:
    for module in SPECIAL_MODULES:
        for file_name, modules in ONLY_IN.items():
            broken = broken_rules(f"import {module}", file_name)
            assert len(broken) == (0 if module in modules else 1)


@pytest.mark.parametrize(
    ("source", "file_name"),
    [
        ("import subprocess", "git.py"),
        ("from crossguard_pipeline.ports import LLMError", "model_port.py"),
        ("from crossguard_audit import LedgerAuditSink", "local_ports.py"),
        ("from importlib import resources, metadata", "some_module.py"),
        ("from importlib.resources import files", "some_module.py"),
        ("import re\nre.compile('x')", "some_module.py"),
        ("# import socket; eval('1')", "some_module.py"),
        ("import ast\nast.parse('1')", "untrusted.py"),
        ("import ast\nast.walk(tree)", "some_module.py"),
        ("import os\nos.environ['A']", "some_module.py"),
        ("from .git import GitClient", "some_module.py"),
    ],
)
def test_what_is_allowed_is_not_reported(source: str, file_name: str) -> None:
    assert broken_rules(source, file_name) == []
