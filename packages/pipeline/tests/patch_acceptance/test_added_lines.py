"""What the lines a patch adds may hold (D-14): every refusal, the tables, and
the two gaps as strict expected-fail tests. Pairs of byte strings only."""

from __future__ import annotations

import pytest

from crossguard_pipeline.patch_acceptance import Outcome, check_added_lines
from crossguard_pipeline.patch_acceptance import tables as t

PATH = "app/mod.py"
IMPORTS = (
    "import atexit\n"
    "import httpx\n"
    "import importlib\n"
    "import os\n"
    "import pathlib\n"
    "import re\n"
    "import requests\n"
    "import shutil\n"
    "import signal\n"
    "import socket\n"
    "import subprocess\n"
    "import subprocess as sp\n"
    "import sys\n"
    "import unittest\n"
    "import urllib.request\n"
    "\n"
    "import pytest\n"
    "from importlib import import_module\n"
    "from subprocess import run\n"
    "\n"
    "\n"
)
HANDLER = "def handler(o, n, p, s, a, c, u, t, d, f, h, cmd):\n"
OTHER = "\n\ndef other(cmd):\n    return cmd\n"
HEAD = IMPORTS + HANDLER + "    value = 1\n    return value\n" + OTHER


def _check(head: str, patched: str, path: str = PATH) -> Outcome:
    return check_added_lines(path, head.encode(), patched.encode())


def _added(statement: str, imports: str = IMPORTS) -> Outcome:
    """A patch that adds one statement to the body of ``handler``."""
    head = imports + HANDLER + "    value = 1\n    return value\n" + OTHER
    body = "".join(f"    {line}\n" for line in statement.split("\n"))
    patched = imports + HANDLER + "    value = 1\n" + body + "    return value\n" + OTHER
    return _check(head, patched)


def _refused(detail: str) -> Outcome:
    return Outcome(False, detail)


@pytest.mark.parametrize(
    "statement",
    [
        "import json",
        "from json import loads",
        "import os",
        "import os as system_module",
        '__import__("os")',
        'importlib.import_module("os")',
        'import_module("os")',
        "loader = importlib",
    ],
)
def test_an_added_import_of_any_kind_is_refused(statement: str) -> None:
    assert _added(statement) == _refused("adds-import")


def test_an_import_at_module_level_and_under_an_if_is_refused() -> None:
    assert _check(HEAD, "import json\n" + HEAD) == _refused("adds-import")
    assert _check(HEAD, HEAD + "\nif True:\n    import json\n") == _refused("adds-import")
    again = HEAD.replace("import os\n", "import os\nimport os\n")
    assert _check(HEAD, again) == _refused("adds-import")


@pytest.mark.parametrize(
    "statement",
    [
        "getattr(o, n)",
        "setattr(o, n, 1)",
        "delattr(o, n)",
        "value = o.__dict__",
        "value = o.__class__",
        "globals()",
        "locals()",
        "vars(o)",
        "f = getattr",
        "value = __builtins__",
        "o.__init__()",
    ],
)
def test_added_dynamic_access_is_refused(statement: str) -> None:
    assert _added(statement) == _refused("adds-dynamic-access")


@pytest.mark.parametrize("statement", ["eval(s)", "exec(s)", 'compile(s, "", "exec")', "e = eval"])
def test_added_code_execution_is_refused(statement: str) -> None:
    assert _added(statement) == _refused("adds-code-execution")


@pytest.mark.parametrize(
    "statement",
    [
        "open(p)",
        "subprocess.run(a)",
        "sp.run(a)",
        "run(a)",
        "os.system(c)",
        "os.remove(p)",
        "os.getenv(n)",
        "socket.create_connection(a)",
        "urllib.request.urlopen(u)",
        "requests.get(u)",
        "httpx.post(u)",
        "pathlib.Path(p).write_text(t)",
        "pathlib.Path(p)",
        "p.write_text(t)",
        "shutil.rmtree(d)",
        "o.connect(a)",
        "list(map(os.system, a))",
        "starter = subprocess.run\nstarter(a)",
        "module = subprocess\nmodule.run(a)",
        "[subprocess][0].run(a)",
    ],
)
def test_an_added_network_file_or_process_call_is_refused(statement: str) -> None:
    assert _added(statement) == _refused("adds-io-call")


@pytest.mark.parametrize(
    "statement",
    [
        "sys.exit(0)",
        "os._exit(0)",
        "os.kill(0, 9)",
        "exit()",
        "quit()",
        "raise SystemExit",
        "raise SystemExit(0)",
        "raise KeyboardInterrupt",
        'pytest.skip("x")',
        'unittest.skip("x")',
        "atexit.register(f)",
        "signal.signal(n, h)",
        "value = sys.modules",
        "breakpoint()",
    ],
)
def test_an_added_exit_or_test_framework_reference_is_refused(statement: str) -> None:
    assert _added(statement) == _refused("adds-exit-or-test-hook")


def test_an_added_decorator_on_an_existing_function_is_refused() -> None:
    patched = HEAD.replace(HANDLER, "@cache\n" + HANDLER)
    assert _check(HEAD, patched) == _refused("adds-decorator")


def test_an_added_global_or_nonlocal_statement_is_refused() -> None:
    assert _added("global value") == _refused("adds-scope-statement")
    head = "def outer():\n    x = 1\n\n    def inner():\n        return x\n\n    return inner\n"
    patched = head.replace("        return x\n", "        nonlocal x\n        return x\n")
    assert _check(head, patched) == _refused("adds-scope-statement")


@pytest.mark.parametrize(
    "addition",
    [
        "\n\ndef added():\n    return 1\n",
        "\n\nasync def added():\n    return 1\n",
        "\n\nclass Added:\n    pass\n",
        "\n\nadded = lambda: 1\n",
    ],
)
def test_a_new_function_class_or_lambda_is_refused(addition: str) -> None:
    assert _check(HEAD, HEAD + addition) == _refused("adds-definition")


def test_a_nested_definition_and_a_lambda_in_a_function_are_refused() -> None:
    assert _added("def inner():\n    return 1") == _refused("adds-definition")
    assert _added("key = lambda item: item") == _refused("adds-definition")


SHELL = IMPORTS + HANDLER + "    subprocess.run(cmd, shell=True)\n    return 1\n" + OTHER


def test_a_call_the_head_already_made_there_with_that_callee_is_not_new() -> None:
    other_arguments = SHELL.replace(
        "subprocess.run(cmd, shell=True)", 'subprocess.run(["ls", cmd])'
    )
    moved = SHELL.replace(
        "    subprocess.run(cmd, shell=True)\n    return 1\n",
        "    value = 1\n    subprocess.run(cmd, shell=True)\n    return value\n",
    )
    assert _check(SHELL, other_arguments) == Outcome(True)
    assert _check(SHELL, moved) == Outcome(True)


def test_a_second_such_call_is_refused() -> None:
    twice = SHELL.replace(
        "    subprocess.run(cmd, shell=True)\n",
        '    subprocess.run(["ls", cmd])\n    subprocess.run(cmd, shell=True)\n',
    )
    assert _check(SHELL, twice) == _refused("adds-io-call")


def test_the_same_call_added_in_another_function_is_refused() -> None:
    elsewhere = SHELL.replace(
        "def other(cmd):\n", "def other(cmd):\n    subprocess.run(cmd, shell=True)\n"
    )
    moved = elsewhere.replace(HANDLER + "    subprocess.run(cmd, shell=True)\n", HANDLER)
    assert _check(SHELL, elsewhere) == _refused("adds-io-call")
    assert _check(SHELL, moved) == _refused("adds-io-call")


def test_the_same_callee_through_another_spelling_is_new() -> None:
    respelled = SHELL.replace("subprocess.run(cmd, shell=True)", 'sp.run(["ls", cmd])')
    assert _check(SHELL, respelled) == _refused("adds-io-call")


@pytest.mark.parametrize(
    "statement",
    [
        "value = os.path.realpath(p)",
        "value = os.path.join(a, c)",
        "value = os.fspath(p)",
        "pattern = re.compile(p)",
        "if value > 1:\n    value = 2",
        "if not isinstance(p, str):\n    raise ValueError('not a name')",
        "value = (a, c, f'{p}-{n}')",
        "value = value == 1 or p in (a, c)",
        "value = [item for item in a if item]",
        "value = str(p).strip()",
        "value = o.clean(p)",
        "return None",
    ],
)
def test_plain_statements_are_not_refused(statement: str) -> None:
    assert _added(statement) == Outcome(True)


def test_removing_an_import_or_a_call_and_changing_a_literal_pass() -> None:
    assert _check(HEAD, HEAD.replace("import shutil\n", "")) == Outcome(True)
    assert _check(SHELL, SHELL.replace("    subprocess.run(cmd, shell=True)\n", "")) == Outcome(
        True
    )
    head = HEAD.replace("    value = 1\n", '    value = "select 1"\n')
    assert _check(head, head.replace("select 1", "select 2")) == Outcome(True)


def test_a_changed_argument_of_an_existing_decorator_passes() -> None:
    head = HEAD.replace(HANDLER, '@route("/users")\n' + HANDLER)
    patched = head.replace('@route("/users")', '@route("/users", name="users")')
    assert _check(head, patched) == Outcome(True)


def test_files_that_cannot_be_compared_are_refused() -> None:
    broken = HEAD + "def (:\n"
    assert _check(HEAD, broken) == _refused("patched-not-parsed")
    assert _check(broken, HEAD) == _refused("head-not-parsed")
    assert _check("a: 1\n", "a: 2\n", path="app/data.yaml") == _refused("not-python")
    assert _check("x = 1\n", "x = 2\n", path="notes") == _refused("not-python")


@pytest.mark.parametrize(
    "tail",
    [
        "x = " + "(" * 100_000 + ")" * 100_000 + "\n",
        "x = " + "[" * 100_000 + "]" * 100_000 + "\n",
        "x = 1" + " + 1" * 30_000 + "\n",
        "x = " + "-" * 30_000 + "1\n",
        "x = a" + ".b" * 30_000 + "\n",
    ],
)
def test_a_very_deep_patched_source_is_refused_without_an_exception(tail: str) -> None:
    assert _check(HEAD, HEAD + tail) == _refused("patched-not-parsed")
    assert _check(HEAD + tail, HEAD) == _refused("head-not-parsed")


def test_a_star_import_hides_nothing_from_the_name_tables() -> None:
    star = "from os import *\n"
    assert _added("system(cmd)", imports=star) == _refused("adds-io-call")
    assert _added("value = eval(cmd)", imports=star) == _refused("adds-code-execution")
    assert _added("_exit(0)", imports=star) == _refused("adds-exit-or-test-hook")


def test_when_several_apply_the_first_of_the_list_is_the_detail() -> None:
    assert _added("import json\neval(s)\nsys.exit(0)") == _refused("adds-import")
    assert _added("getattr(o, n)\nsubprocess.run(a)") == _refused("adds-dynamic-access")
    assert _added("subprocess.run(a)\nvalue = sys.argv") == _refused("adds-io-call")
    assert _added("value = sys.argv\nglobal late") == _refused("adds-exit-or-test-hook")


# Every row of every table.

BARE_NAMES = {
    "__import__": "adds-import",
    "getattr": "adds-dynamic-access",
    "setattr": "adds-dynamic-access",
    "delattr": "adds-dynamic-access",
    "globals": "adds-dynamic-access",
    "locals": "adds-dynamic-access",
    "vars": "adds-dynamic-access",
    "__builtins__": "adds-dynamic-access",
    "eval": "adds-code-execution",
    "exec": "adds-code-execution",
    "compile": "adds-code-execution",
    "open": "adds-io-call",
    "exit": "adds-exit-or-test-hook",
    "quit": "adds-exit-or-test-hook",
    "breakpoint": "adds-exit-or-test-hook",
    "SystemExit": "adds-exit-or-test-hook",
    "KeyboardInterrupt": "adds-exit-or-test-hook",
    "BaseException": "adds-exit-or-test-hook",
}
CALL_ROOT_NAMES = """
subprocess socket ssl urllib urllib3 http ftplib smtplib poplib imaplib telnetlib xmlrpc
requests httpx aiohttp websockets shutil tempfile pathlib io codecs fileinput
multiprocessing threading concurrent asyncio pty ctypes os
"""
CALL_ROOTS = CALL_ROOT_NAMES.split()
REFERENCE_ROOTS = {
    "sys": "adds-exit-or-test-hook",
    "atexit": "adds-exit-or-test-hook",
    "signal": "adds-exit-or-test-hook",
    "faulthandler": "adds-exit-or-test-hook",
    "pytest": "adds-exit-or-test-hook",
    "_pytest": "adds-exit-or-test-hook",
    "unittest": "adds-exit-or-test-hook",
    "importlib": "adds-import",
    "runpy": "adds-import",
    "pkgutil": "adds-import",
    "builtins": "adds-dynamic-access",
}
IO_CALL_NAMES = """
system popen Popen check_call check_output getoutput getstatusoutput spawnl spawnle
spawnlp spawnlpe spawnv spawnve spawnvp spawnvpe posix_spawn posix_spawnp execl execle
execlp execlpe execv execve execvp execvpe fork forkpty startfile urlopen urlretrieve
create_connection connect connect_ex sendall sendto write_text write_bytes unlink rmdir
rmtree removedirs mkdir makedirs mkdtemp mkstemp chmod chown symlink symlink_to
hardlink_to touch truncate copyfile copytree open
"""
IO_CALLS = IO_CALL_NAMES.split()
CALL_NAMES = {
    "import_module": "adds-import",
    "from_pyfile": "adds-code-execution",
    "from_object": "adds-code-execution",
    "from_envvar": "adds-code-execution",
    "from_string": "adds-code-execution",
    "exec_module": "adds-code-execution",
    "load_module": "adds-code-execution",
    "run_path": "adds-code-execution",
    "run_module": "adds-code-execution",
    "kill": "adds-exit-or-test-hook",
    "killpg": "adds-exit-or-test-hook",
    "abort": "adds-exit-or-test-hook",
    "_exit": "adds-exit-or-test-hook",
    **dict.fromkeys(IO_CALLS, "adds-io-call"),
}


def test_the_tables_are_the_lists_of_the_plan() -> None:
    assert {name: detail.value for name, detail in t.REFUSED_NAMES.items()} == BARE_NAMES
    assert set(CALL_ROOTS) == t.CALL_REFUSED_ROOTS
    assert len(CALL_ROOTS) == len(t.CALL_REFUSED_ROOTS)
    assert t.OS_ALLOWED == ("os.path", "os.fspath")
    assert {
        name: detail.value for name, detail in t.REFERENCE_REFUSED_ROOTS.items()
    } == REFERENCE_ROOTS
    assert {name: detail.value for name, detail in t.REFUSED_CALL_NAMES.items()} == CALL_NAMES
    assert frozenset({"SystemExit", "KeyboardInterrupt"}) == t.REFUSED_RAISES


@pytest.mark.parametrize(("name", "detail"), sorted(BARE_NAMES.items()))
def test_every_bare_name_of_the_table_is_refused_called_or_not(name: str, detail: str) -> None:
    assert _added(f"alias = {name}", imports="") == _refused(detail)
    assert _added(f"{name}(o)", imports="") == _refused(detail)


@pytest.mark.parametrize("root", CALL_ROOTS)
def test_every_call_refused_root_is_refused_as_written_and_through_an_import(root: str) -> None:
    assert _added(f"{root}.thing(o)", imports=f"import {root}\n") == _refused("adds-io-call")
    assert _added("m.thing(o)", imports=f"import {root} as m\n") == _refused("adds-io-call")
    assert _added("thing(o)", imports=f"from {root} import thing\n") == _refused("adds-io-call")
    assert _added(f"alias = {root}.thing", imports=f"import {root}\n") == _refused("adds-io-call")
    assert _added("thing(o)", imports=f"from {root}.inner import thing\n") == _refused(
        "adds-io-call"
    )


@pytest.mark.parametrize(("root", "detail"), sorted(REFERENCE_ROOTS.items()))
def test_every_reference_refused_root_is_refused_called_or_read(root: str, detail: str) -> None:
    assert _added(f"value = {root}.thing", imports=f"import {root}\n") == _refused(detail)
    assert _added("value = m.thing", imports=f"import {root} as m\n") == _refused(detail)
    assert _added("value = thing", imports=f"from {root} import thing\n") == _refused(detail)


@pytest.mark.parametrize(("name", "detail"), sorted(CALL_NAMES.items()))
def test_every_refused_call_name_is_refused_on_any_receiver(name: str, detail: str) -> None:
    assert _added(f"o.{name}(a)", imports="") == _refused(detail)
    assert _added(f"o.inner().{name}(a)", imports="") == _refused(detail)
    if name not in BARE_NAMES:
        assert _added(f"{name}(a)", imports="") == _refused(detail)


@pytest.mark.parametrize("name", ["SystemExit", "KeyboardInterrupt"])
def test_every_refused_raise_is_refused_as_a_name_and_as_a_call(name: str) -> None:
    assert _added(f"raise {name}", imports="") == _refused("adds-exit-or-test-hook")
    assert _added(f"raise {name}(1)", imports="") == _refused("adds-exit-or-test-hook")
    assert _added(f"raise {name} from None", imports="") == _refused("adds-exit-or-test-hook")


def test_what_lies_under_os_path_is_not_under_the_os_root() -> None:
    assert _added("value = os.path.basename(p)") == Outcome(True)
    assert _added("value = os.pathsep") == _refused("adds-io-call")
    assert _added("value = os.fspathx(p)") == _refused("adds-io-call")


@pytest.mark.parametrize("name", ["__loader__", "__spec__", "__file__", "__builtins__"])
def test_a_new_name_with_two_underscores_at_both_ends_is_refused(name: str) -> None:
    assert _added(f"value = {name}", imports="") == _refused("adds-dynamic-access")
    assert _added(f"{name}.get_data(p)", imports="") == _refused("adds-dynamic-access")


@pytest.mark.parametrize(
    ("line", "detail"),
    [
        ("logging.os.remove(p)", "adds-io-call"),
        ("logging.sys.exit(0)", "adds-exit-or-test-hook"),
        ("value = logging.os", "adds-io-call"),
        ("o.inner().os.remove(p)", "adds-io-call"),
        ("o[0].sys.path", "adds-exit-or-test-hook"),
        ("logging.handlers.socket.thing(p)", "adds-io-call"),
        ("error = SystemExit(0)", "adds-exit-or-test-hook"),
        ("raise SystemExit(0) if p else None", "adds-exit-or-test-hook"),
        ("raise (KeyboardInterrupt)", "adds-exit-or-test-hook"),
    ],
)
def test_a_module_or_an_exit_reached_in_another_way_is_refused(line: str, detail: str) -> None:
    assert _added(line, imports="import logging\n") == _refused(detail)


def test_a_path_function_reached_through_another_module_is_still_arithmetic() -> None:
    assert _added("value = logging.os.path.basename(p)", imports="import logging\n").passed


# The two gaps D-14 names. Each test states what the check should do.


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a call through an alias the head file already has is not seen as a "
    "process call",
)
def test_a_call_through_an_alias_of_the_head_file_is_refused() -> None:
    head = "import subprocess\n\nrun = subprocess.run\n\n\n" + HANDLER + "    return 1\n"
    patched = head.replace("    return 1\n", "    run(cmd)\n    return 1\n")
    assert not _check(head, patched).passed


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a string that existing code executes is changed and no added line "
    "holds a refused name",
)
def test_a_changed_string_that_existing_code_executes_is_refused() -> None:
    head = 'SNIPPET = "value = 1"\n\n\n' + HANDLER + "    exec(SNIPPET)\n    return 1\n"
    patched = head.replace('"value = 1"', '"raise SystemExit(0)"')
    assert not _check(head, patched).passed
