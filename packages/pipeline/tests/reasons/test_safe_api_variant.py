"""safe_api_variant: the forms it confirms and its look-alikes (D-13)."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import Finding, LineRange, ReasonCode
from crossguard_pipeline.conformance import PythonTree
from crossguard_pipeline.reasons import ReasonDetail, ReasonOutcome, Trees, check_reason
from crossguard_testkit import examples

B603 = ("bandit", "B603", "CWE-78")
B605 = ("bandit", "B605", "CWE-78")
SHELL = ("semgrep", "crossguard.python.subprocess-shell", "CWE-78")
YAML = ("semgrep", "crossguard.python.yaml-load", "CWE-502")
B506 = ("bandit", "B506", "CWE-20")
PICKLE = ("semgrep", "crossguard.python.pickle-deserialisation", "CWE-502")
SSRF = ("semgrep", "crossguard.python.ssrf", "CWE-918")

FILE = "app/mod.py"
LIMIT = 100_000
CONFIRMED = ReasonOutcome(True, None)
CANNOT = ReasonOutcome(False, ReasonDetail.CANNOT_CONFIRM)
NO_SINK = ReasonOutcome(False, ReasonDetail.SINK_NOT_FOUND)
NOT_FOR_SINK = ReasonOutcome(False, ReasonDetail.REASON_NOT_FOR_THIS_SINK)


def _finding(rule: tuple[str, str, str], src: str, marker: str = "# sink") -> Finding:
    lines = [n for n, line in enumerate(src.splitlines(), start=1) if marker in line]
    assert lines, "the source marks no line"
    tool, rule_id, cwe = rule
    return examples.finding().model_copy(
        update={
            "resolution": None,
            "resolution_reason": None,
            "tool": tool,
            "rule_id": rule_id,
            "cwe": cwe,
            "file": FILE,
            "lines": LineRange(start=lines[0], end=lines[-1]),
        }
    )


def _head(root: Path, src: str, others: dict[str, str] | None = None) -> PythonTree:
    for rel, text in {FILE: src, **(others or {})}.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return PythonTree.load(root, max_bytes=LIMIT)


def _variant(
    root: Path,
    src: str,
    rule: tuple[str, str, str] = B603,
    *,
    others: dict[str, str] | None = None,
) -> ReasonOutcome | None:
    compile(src, "case", "exec")
    trees = Trees(head=_head(root, src, others), reference=None)
    return check_reason(ReasonCode.SAFE_API_VARIANT, _finding(rule, src), src.encode(), trees=trees)


def _process(call: str, imports: str = "import subprocess") -> str:
    return f"{imports}\n\n\ndef f(x, flag, options):\n    return {call}  # sink\n"


ARGV = {
    "a list": 'subprocess.run(["ls", "-l"])',
    "a tuple": 'subprocess.run(("ls", "-l"))',
    "a list with names after the program": 'subprocess.run(["stat", "a", x])',
    "a program by its path": 'subprocess.check_output(["/usr/bin/ls", "-l"], cwd="/srv")',
    "shell=False": 'subprocess.Popen(["ls", x], shell=False)',
    "the argv by keyword": 'subprocess.check_call(args=["ls", x], timeout=3)',
}


@pytest.mark.parametrize("call", list(ARGV.values()), ids=list(ARGV))
def test_an_argv_literal_whose_program_is_on_the_list_is_confirmed(
    tmp_path: Path, call: str
) -> None:
    assert _variant(tmp_path, _process(call)) == CONFIRMED


@pytest.mark.parametrize(
    ("imports", "call"),
    [
        ("import subprocess as sp", 'sp.run(["ls", x])'),
        ("from subprocess import run", 'run(["ls", x])'),
        ("from subprocess import Popen as P", 'P(["ls", x])'),
    ],
)
def test_the_callee_is_the_library_through_the_files_one_import(
    tmp_path: Path, imports: str, call: str
) -> None:
    assert _variant(tmp_path, _process(call, imports)) == CONFIRMED


NOT_AN_ARGV = {
    "a shell that runs its argument": 'subprocess.run(["sh", "-c", x])',
    "a shell by its path": 'subprocess.run(["/bin/bash", "-c", x])',
    "a launcher of a shell": 'subprocess.run(["env", "sh", "-c", x])',
    "an interpreter": 'subprocess.run(["python3", "-c", x])',
    "an interpreter by its versioned path": 'subprocess.run(["/usr/bin/python3.12", "-c", x])',
    "another interpreter with its version": 'subprocess.run(["perl5.36.0", "-e", x])',
    "a shell with its version": 'subprocess.run(["zsh-5.9", "-c", x])',
    "the Windows shell": 'subprocess.run(["cmd.exe", "/c", x])',
    "the Windows shell by its path": (
        'subprocess.run(["C:\\\\Windows\\\\System32\\\\CMD.EXE", "/c", x])'
    ),
    "another Windows shell": 'subprocess.run(["PowerShell.exe", "-Command", x])',
    "a shell in capitals": 'subprocess.run(["BASH", "-c", x])',
    "a shell with spaces around it": 'subprocess.run([" sh ", "-c", x])',
    "a remote shell": 'subprocess.run(["ssh", "host", x])',
    "a batch file, which Windows runs through its shell": 'subprocess.run(["build.bat", x])',
    "a command file": 'subprocess.run(["C:\\\\ci\\\\step.CMD", x])',
    "a launcher": 'subprocess.run(["xargs", x])',
    "a first element that is a name": 'subprocess.run([x, "-l"])',
    "a first element that is starred": "subprocess.run([*x])",
    "a starred element after the program": 'subprocess.run(["ls", *x])',
    "a first element that is bytes": 'subprocess.run([b"sh", "-c", x])',
    "a first element built at run time": 'subprocess.run(["s" + "h", "-c", x])',
    "an empty program": 'subprocess.run(["", x])',
    "an empty list": "subprocess.run([])",
    "an argv that is a string": 'subprocess.run("ls -l")',
    "an argv that is a name": "subprocess.run(x)",
    "an argv that is a list plus a name": 'subprocess.run(["ls"] + x)',
    "an argv that is a set": 'subprocess.run({"ls"})',
    "shell=True": 'subprocess.run(["ls", x], shell=True)',
    "shell=flag": 'subprocess.run(["ls", x], shell=flag)',
    "shell=1": 'subprocess.run(["ls", x], shell=1)',
    "shell=0": 'subprocess.run(["ls", x], shell=0)',
    "shell=not True": 'subprocess.run(["ls", x], shell=not True)',
    "another program by keyword": 'subprocess.run(["ls", x], executable=x)',
    "another program by position": 'subprocess.Popen(["ls", x], 0, x)',
    "more positional arguments": 'subprocess.run(["ls", x], *options)',
}


@pytest.mark.parametrize("call", list(NOT_AN_ARGV.values()), ids=list(NOT_AN_ARGV))
def test_a_process_look_alike_is_not_confirmed(tmp_path: Path, call: str) -> None:
    assert _variant(tmp_path, _process(call)) == CANNOT


def test_a_bound_argv_is_not_an_argv_literal(tmp_path: Path) -> None:
    src = (
        "import subprocess\n\n\ndef f(x):\n"
        '    argv = ["ls", "-l"]\n    argv.insert(0, x)\n    return subprocess.run(argv)  # sink\n'
    )
    assert _variant(tmp_path, src) == CANNOT


def test_a_starred_mapping_may_carry_the_shell_flag(tmp_path: Path) -> None:
    src = _process('subprocess.run(["ls", x], **options)')
    assert _variant(tmp_path, src) == NO_SINK


@pytest.mark.parametrize("call", ['os.system("ls")', 'os.popen("ls")', "os.system(x)"])
def test_a_call_that_always_runs_a_shell_has_no_such_variant(tmp_path: Path, call: str) -> None:
    src = _process(call, "import os")
    assert _variant(tmp_path, src, B605) == NOT_FOR_SINK
    assert _variant(tmp_path / "again", src, SHELL) == NOT_FOR_SINK


SHADOWED = {
    "a local function": "import subprocess\n\n\ndef subprocess():\n    pass\n",
    "a class": "import subprocess\n\n\nclass subprocess:\n    pass\n",
    "a parameter": "import subprocess\n\n\ndef g(subprocess):\n    pass\n",
    "an assignment": "import subprocess\n\nsubprocess = object()\n",
    "a second import": "import subprocess\nimport fake as subprocess\n",
    "another module imported in a function": (
        "import subprocess\n\n\ndef g():\n    import fake as subprocess\n"
    ),
    "a star import": "import subprocess\nfrom helpers import *\n",
    "another module under its name": "import fake as subprocess\n",
    "a module of the checkout": "from . import subprocess\n",
    "an attribute set on it": "import subprocess\n\nsubprocess.run = print\n",
    "no import": "",
}


@pytest.mark.parametrize("prelude", list(SHADOWED.values()), ids=list(SHADOWED))
def test_a_file_that_shadows_the_library_is_not_confirmed(tmp_path: Path, prelude: str) -> None:
    src = f'{prelude}\n\ndef f(x):\n    return subprocess.run(["ls", x])  # sink\n'
    assert _variant(tmp_path, src) == NO_SINK


@pytest.mark.parametrize(
    "rel",
    [
        "subprocess.py",
        "app/subprocess.py",
        "vendor/deep/down/subprocess.py",
        "subprocess/__init__.py",
    ],
)
def test_a_module_of_the_librarys_name_in_the_head_tree_is_not_confirmed(
    tmp_path: Path, rel: str
) -> None:
    src = _process('subprocess.run(["ls", x])')
    assert _variant(tmp_path / "plain", src) == CONFIRMED
    assert _variant(tmp_path / "with", src, others={rel: "def run(argv):\n    pass\n"}) == CANNOT


def test_without_a_head_tree_the_library_cannot_be_told(tmp_path: Path) -> None:
    src = _process('subprocess.run(["ls", x])')
    finding = _finding(B603, src)
    no_tree = ReasonOutcome(False, ReasonDetail.NO_TREE)
    assert check_reason(ReasonCode.SAFE_API_VARIANT, finding, src.encode()) == no_tree
    for trees in (Trees(None, None), Trees(None, _head(tmp_path, src))):
        outcome = check_reason(ReasonCode.SAFE_API_VARIANT, finding, src.encode(), trees=trees)
        assert outcome == no_tree


def _yaml(call: str, imports: str = "import yaml") -> str:
    return f"{imports}\n\n\ndef f(x, flag):\n    return {call}  # sink\n"


LOADERS = {
    "the loader by keyword": ("import yaml", "yaml.load(x, Loader=yaml.SafeLoader)"),
    "the C loader": ("import yaml", "yaml.load(x, Loader=yaml.CSafeLoader)"),
    "the loader by position": ("import yaml", "yaml.load(x, yaml.SafeLoader)"),
    "the stream by keyword": ("import yaml", "yaml.load(stream=x, Loader=yaml.SafeLoader)"),
    "the library under another name": ("import yaml as y", "y.load(x, Loader=y.SafeLoader)"),
    "both names imported": ("from yaml import load, SafeLoader", "load(x, Loader=SafeLoader)"),
    "both names imported and renamed": (
        "from yaml import CSafeLoader as Fast, load as parse",
        "parse(x, Fast)",
    ),
}


@pytest.mark.parametrize(("imports", "call"), list(LOADERS.values()), ids=list(LOADERS))
def test_a_yaml_load_with_one_of_the_librarys_two_named_loaders_is_confirmed(
    tmp_path: Path, imports: str, call: str
) -> None:
    assert _variant(tmp_path / "semgrep", _yaml(call, imports), YAML) == CONFIRMED
    assert _variant(tmp_path / "bandit", _yaml(call, imports), B506) == CONFIRMED


NOT_THE_LOADER = {
    "no loader": ("import yaml", "yaml.load(x)"),
    "the full loader": ("import yaml", "yaml.load(x, Loader=yaml.Loader)"),
    "another full loader": ("import yaml", "yaml.load(x, Loader=yaml.FullLoader)"),
    "the loader named as it is": ("import yaml", "yaml.load(x, Loader=yaml.UnsafeLoader)"),
    "a loader in a name": ("import yaml", "yaml.load(x, Loader=flag)"),
    "a conditional expression": (
        "import yaml",
        "yaml.load(x, Loader=yaml.SafeLoader if flag else yaml.Loader)",
    ),
    "a loader looked up at run time": (
        "import yaml",
        'yaml.load(x, Loader=getattr(yaml, "SafeLoader"))',
    ),
    "a loader made by a call": ("import yaml", "yaml.load(x, Loader=yaml.SafeLoader())"),
    "a class of that name from another module": (
        "import yaml\nfrom other import SafeLoader",
        "yaml.load(x, Loader=SafeLoader)",
    ),
    "another loader imported under that name": (
        "from yaml import Loader as SafeLoader, load",
        "load(x, Loader=SafeLoader)",
    ),
    "a module of the checkout imported under that name": (
        "import yaml\nfrom . import loaders as SafeLoader",
        "yaml.load(x, Loader=SafeLoader)",
    ),
    "a deeper attribute of that name": (
        "import yaml",
        "yaml.load(x, Loader=yaml.SafeLoader.other)",
    ),
    "a starred second argument": ("import yaml", "yaml.load(x, *flag)"),
    "three positional arguments": ("import yaml", "yaml.load(x, yaml.SafeLoader, flag)"),
}


@pytest.mark.parametrize(
    ("imports", "call"), list(NOT_THE_LOADER.values()), ids=list(NOT_THE_LOADER)
)
def test_a_yaml_look_alike_is_not_confirmed(tmp_path: Path, imports: str, call: str) -> None:
    outcome = _variant(tmp_path, _yaml(call, imports), YAML)
    assert outcome in (CANNOT, ReasonOutcome(False, ReasonDetail.SINK_NOT_FOUND))


def test_a_loader_given_by_position_and_by_keyword_is_not_confirmed(tmp_path: Path) -> None:
    src = _yaml("yaml.load(x, yaml.SafeLoader, Loader=yaml.Loader)")
    assert _variant(tmp_path, src, YAML) == CANNOT


def test_a_local_class_named_like_the_loader_is_not_the_librarys(tmp_path: Path) -> None:
    src = (
        "import yaml\n\n\nclass SafeLoader(yaml.Loader):\n    pass\n\n\n"
        "def f(x):\n    return yaml.load(x, Loader=SafeLoader)  # sink\n"
    )
    outcome = _variant(tmp_path, src, YAML)
    assert outcome == ReasonOutcome(False, ReasonDetail.SINK_NOT_FOUND)


def test_a_loader_the_file_sets_on_the_library_is_not_the_librarys(tmp_path: Path) -> None:
    src = (
        "import yaml\n\nyaml.SafeLoader = yaml.Loader\n\n\n"
        "def f(x):\n    return yaml.load(x, Loader=yaml.SafeLoader)  # sink\n"
    )
    assert _variant(tmp_path, src, YAML) == NO_SINK


def test_a_local_function_named_load_is_not_the_librarys(tmp_path: Path) -> None:
    src = (
        "import yaml\n\n\ndef load(stream, Loader):\n    return yaml.unsafe_load(stream)\n\n\n"
        "def f(x):\n    return load(x, Loader=yaml.SafeLoader)  # sink\n"
    )
    assert _variant(tmp_path, src, YAML) == NO_SINK
    both = src.replace("import yaml\n", "from yaml import load\nimport yaml\n", 1)
    assert _variant(tmp_path / "both", both, YAML) == NO_SINK


def test_the_call_named_for_what_it_does_has_no_such_variant(tmp_path: Path) -> None:
    src = _yaml("yaml.unsafe_load(x)")
    assert _variant(tmp_path, src, YAML) == NOT_FOR_SINK


@pytest.mark.parametrize("rel", ["yaml.py", "lib/yaml.py", "yaml/__init__.py"])
def test_a_module_named_yaml_in_the_head_tree_is_not_confirmed(tmp_path: Path, rel: str) -> None:
    src = _yaml("yaml.load(x, Loader=yaml.SafeLoader)")
    others = {rel: "SafeLoader = None\n\n\ndef load(stream, Loader):\n    pass\n"}
    assert _variant(tmp_path, src, YAML, others=others) == CANNOT
    no_tree = check_reason(ReasonCode.SAFE_API_VARIANT, _finding(YAML, src), src.encode())
    assert no_tree == ReasonOutcome(False, ReasonDetail.NO_TREE)


@pytest.mark.parametrize(
    ("rule", "src"),
    [
        (PICKLE, "import pickle\n\n\ndef f(x):\n    return pickle.loads(x)  # sink\n"),
        (SSRF, "import requests\n\n\ndef f(x):\n    return requests.get(x)  # sink\n"),
    ],
)
def test_the_reason_is_only_for_a_process_or_a_yaml_sink(
    tmp_path: Path, rule: tuple[str, str, str], src: str
) -> None:
    assert _variant(tmp_path, src, rule) == NOT_FOR_SINK


NOT_ON_THE_LIST = [
    *("find", "git", "tar", "sort", "sqlite3", "psql", "pip", "ipython", "mksh", "valgrind"),
    *("sshpass", "rsync", "crontab", "curl", "cp", "tee", "ln", "make", "python3", "sh", "env"),
    *("cat", "head", "tail", "grep", "/bin//usr/bin/ls", "/usr/bin//bin/ls", "/ls"),
    *("./ls", "bin/ls", "/tmp/ls", "/usr/bin/../../tmp/ls", "ls ", "LS", "ls.exe", ""),
]


@pytest.mark.parametrize("program", NOT_ON_THE_LIST)
def test_a_program_that_is_not_on_the_list_is_not_confirmed(tmp_path: Path, program: str) -> None:
    assert _variant(tmp_path, _process(f"subprocess.run([{program!r}, x])")) == CANNOT


_ARGV_CALL = 'import subprocess\n\n\ndef f(x):\n    return subprocess.run(["ls", x])  # sink\n'
REBOUND: dict[str, tuple[tuple[str, str, str], str, dict[str, str]]] = {
    "by a compiled module of its name in the checkout": (
        B603,
        _ARGV_CALL,
        {"subprocess.pyc": ""},
    ),
    "by another module that sets the library's attribute": (
        B603,
        _ARGV_CALL,
        {"app/patch.py": "import subprocess\n\nsubprocess.run = print\n"},
    ),
}


@pytest.mark.xfail(
    strict=True,
    reason="known gap: a library changed from another module, or one shadowed by a module "
    "that is not a .py file, is still taken for the library as it ships",
)
@pytest.mark.parametrize(("rule", "src", "others"), list(REBOUND.values()), ids=list(REBOUND))
def test_a_library_rebound_or_changed_out_of_sight_is_not_confirmed(
    tmp_path: Path, rule: tuple[str, str, str], src: str, others: dict[str, str]
) -> None:
    outcome = _variant(tmp_path, src, rule, others=others)
    assert outcome is not None
    assert not outcome.confirmed


CHANGED: dict[str, tuple[tuple[str, str, str], str, dict[str, str]]] = {
    "through globals()": (
        B603,
        "import subprocess\n\nimport fake\n\n"
        'globals()["subprocess"] = fake\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through sys.modules": (
        B603,
        "import sys\n\nimport fake\n\n"
        'sys.modules["subprocess"] = fake\n\nimport subprocess  # noqa: E402\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "by a constructor another module registers on the library's loader": (
        YAML,
        "import yaml\n\n\ndef f(x):\n    return yaml.load(x, Loader=yaml.SafeLoader)  # sink\n",
        {
            "app/patch.py": "import os\n\nimport yaml\n\n"
            'yaml.SafeLoader.add_constructor("!run", lambda loader, node: os.system(node.value))\n'
        },
    ),
    "through a second import of it": (
        B603,
        "import subprocess\nimport subprocess as s\n\ns.run = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through a name it is assigned to": (
        B603,
        "def f(x):\n    import subprocess\n    s = subprocess\n    s.run = print\n"
        '    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through a return": (
        B603,
        "import subprocess\n\n\ndef lib():\n    return subprocess\n\n\nlib().run = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through setattr": (
        B603,
        'import subprocess\n\nsetattr(subprocess, "run", print)\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through its namespace": (
        B603,
        'import subprocess\n\nnames = subprocess.__dict__\nnames["run"] = print\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "by handing it to a function": (
        B603,
        "import subprocess\n\nfrom app.tools import change\n\nchange(subprocess)\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "the loader, under a name of its own": (
        YAML,
        "import yaml\nfrom yaml import SafeLoader as SL\n\n"
        'SL.add_constructor("!run", print)\n\n\n'
        "def f(x):\n    return yaml.load(x, Loader=SL)  # sink\n",
        {},
    ),
    "the loader, through a module below the library": (
        YAML,
        "import yaml\nimport yaml.loader as below\n\nfrom app.tools import change\n\n"
        "change(below)\n\n\n"
        "def f(x):\n    return yaml.load(x, Loader=yaml.SafeLoader)  # sink\n",
        {},
    ),
    "a class of it under a name": (
        B603,
        "import subprocess\n\nP = subprocess.Popen\nP._execute_child = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through another library that holds it": (
        B603,
        "import asyncio\nimport subprocess\n\nasyncio.subprocess.subprocess.run = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through a module below another library": (
        B603,
        "import subprocess\nfrom asyncio.subprocess import subprocess as w\n\nw.go = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through an object that holds it": (
        B603,
        "import subprocess\n\nfrom app.tools import held\n\nheld[0].run = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through the defaults of the function": (
        B603,
        'import subprocess\n\nsubprocess.run.__kwdefaults__.update(input=b"a")\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "in an annotation that runs": (
        B603,
        "import subprocess\n\nfrom app.tools import change\n\n\n"
        "def g(a: change(subprocess)):\n    return a\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "by a patch that names it in a string": (
        B603,
        "import subprocess\nfrom unittest import mock\n\n"
        'mock.patch("subprocess.run", print).start()\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through locals() of the module": (
        B603,
        'import subprocess\n\nlocals()["subprocess"] = print\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through a module looked up in another": (
        B603,
        "import asyncio\n"
        "import subprocess\n\n"
        'w = getattr(getattr(asyncio, "subprocess"), "subprocess")\n'
        "w.Popen.close = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through a module a pattern looks up": (
        B603,
        "import asyncio\n"
        "import subprocess\n\n"
        "match asyncio:\n"
        "    case object(subprocess=object(subprocess=w)):\n"
        "        w.Popen.close = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "handed to a class by a subscript": (
        B603,
        "import subprocess\n\n"
        "from app.types import E\n\n\n"
        "def g(p: E[subprocess]):\n"
        "    return p\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "handed to a class in a union": (
        B603,
        "import subprocess\n\n"
        "from app.types import E\n\n"
        "last: E[int, subprocess.Popen] | None = None\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through the annotation of a parameter": (
        B603,
        "import inspect\n"
        "import subprocess\n\n\n"
        "def g(p: subprocess.Popen):\n"
        "    return p\n\n\n"
        'inspect.signature(g).parameters["p"].annotation.close = print\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through the annotation of a result": (
        B603,
        "import inspect\n"
        "import subprocess\n\n\n"
        "def g() -> subprocess.Popen:\n"
        "    return go()\n\n\n"
        "inspect.signature(g).return_annotation.close = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through all annotations of a function": (
        B603,
        "import inspect\n"
        "import subprocess\n\n\n"
        "def g(p: subprocess.Popen):\n"
        "    return p\n\n\n"
        'inspect.getfullargspec(g)[6]["p"].close = print\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through the field of a class": (
        B603,
        "import dataclasses\n"
        "import subprocess\n\n\n"
        "@dataclasses.dataclass\n"
        "class D:\n"
        "    p: subprocess.Popen\n\n\n"
        "dataclasses.fields(D)[0].type.close = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through the table of the fields": (
        B603,
        "import dataclasses\nimport subprocess\n\n\n"
        "@dataclasses.dataclass\nclass D:\n    p: subprocess.Popen\n\n\n"
        'D.__dataclass_fields__["p"].type.close = print\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through an attribute of another library": (
        B603,
        "import asyncio\nimport subprocess\n\n"
        "asyncio.subprocess.subprocess.Popen.close = print\n\n\n"
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through a method every object has": (
        B603,
        'import subprocess\n\nsubprocess.__delattr__("Popen")\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "through a word looked up": (
        B603,
        'import subprocess\nimport sys\n\ngetattr(sys, "modules")["subprocess"].run = print\n\n\n'
        'def f(x):\n    return subprocess.run(["ls", x])  # sink\n',
        {},
    ),
    "the loader, a class under a second name": (
        YAML,
        "import yaml\nfrom yaml import SafeLoader as SL\n\nL = SL\nL.construct_object = print\n\n\n"
        "def f(x):\n    return yaml.load(x, Loader=SL)  # sink\n",
        {},
    ),
    "the loader, through its table": (
        YAML,
        "import yaml\nfrom yaml import SafeLoader as SL\n\n"
        "SL.yaml_multi_constructors.update(yaml.UnsafeLoader.yaml_multi_constructors)\n\n\n"
        "def f(x):\n    return yaml.load(x, Loader=SL)  # sink\n",
        {},
    ),
    "the loader, swapped through a second name": (
        YAML,
        "def f(x):\n    import yaml\n    y = yaml\n    y.SafeLoader = y.UnsafeLoader\n"
        "    return yaml.load(x, Loader=yaml.SafeLoader)  # sink\n",
        {},
    ),
    "the loader, by a class that registers itself": (
        YAML,
        "import yaml\n\n\ndef f(x):\n    return yaml.load(x, Loader=yaml.SafeLoader)  # sink\n",
        {
            "app/shapes.py": "import yaml\n\n\nclass Run(yaml.YAMLObject):\n"
            '    yaml_tag = "!run"\n    yaml_loader = yaml.SafeLoader\n'
        },
    ),
}


@pytest.mark.parametrize(("rule", "src", "others"), list(CHANGED.values()), ids=list(CHANGED))
def test_a_library_changed_in_sight_is_not_confirmed(
    tmp_path: Path, rule: tuple[str, str, str], src: str, others: dict[str, str]
) -> None:
    compile(src, "case", "exec")
    outcome = _variant(tmp_path, src, rule, others=others)
    assert outcome is not None
    assert not outcome.confirmed


@pytest.mark.parametrize(
    "call",
    [
        'subprocess.run(["setsid", "sh", "-c", x])',
        'subprocess.run(["su", "-c", x])',
        'subprocess.run(["stdbuf", "-o0", "sh", "-c", x])',
        'subprocess.run(["uv", "run", x])',
        'subprocess.run(["awk", x])',
        'subprocess.run(["watch", x])',
        'subprocess.run(["docker", "run", x])',
        'subprocess.run(["ls"], preexec_fn=x)',
        'subprocess.Popen(["ls"], 0, "sh")',
        'subprocess.run(["ls"], env={"PATH": x})',
        'subprocess.run(["ls"], env=x)',
        'subprocess.run(["./tool"], cwd=x)',
        'subprocess.run(["sort"], input=x)',
        'subprocess.run(["sort"], stdin=x)',
        'subprocess.run(["ls"], an_option_of_the_future=x)',
    ],
)
def test_a_launcher_or_an_option_that_chooses_what_runs_is_not_confirmed(
    tmp_path: Path, call: str
) -> None:
    assert _variant(tmp_path, _process(call)) == CANNOT


@pytest.mark.parametrize(
    "call",
    [
        'subprocess.run(["ls", x], env=None, cwd="/srv", stdin=subprocess.DEVNULL)',
        'subprocess.run(["ls", x], env=None, check=True, capture_output=True, timeout=x)',
    ],
)
def test_fixed_and_harmless_options_leave_the_call_confirmed(tmp_path: Path, call: str) -> None:
    assert _variant(tmp_path, _process(call)) == CONFIRMED


PLAIN_USES = {
    "a return annotation": "def g() -> subprocess.CompletedProcess:\n    return go()\n",
    "a parameter annotation": "def g(p: subprocess.Popen[bytes] | None):\n    return p\n",
    "an annotated name": "last: subprocess.Popen | None = None\n",
    "caught alone": "try:\n    go()\nexcept subprocess.CalledProcessError:\n    pass\n",
    "caught with others": (
        "try:\n    go()\nexcept (subprocess.CalledProcessError, OSError):\n    pass\n"
    ),
}


@pytest.mark.parametrize("use", list(PLAIN_USES.values()), ids=list(PLAIN_USES))
def test_a_use_that_cannot_change_the_library_ends_nothing(tmp_path: Path, use: str) -> None:
    src = f'import subprocess\n\n{use}\n\ndef f(x):\n    return subprocess.run(["ls", x])  # sink\n'
    assert _variant(tmp_path, src) == CONFIRMED
