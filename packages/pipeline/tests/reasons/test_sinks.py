"""The sink table and the sink on a scanner finding's own lines (D-12)."""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Iterable
from pathlib import Path

import pytest
import yaml

from crossguard_contracts import DEFAULT_SEVERITY_MAP, CweCategory, FindingClass
from crossguard_pipeline.reasons import SINK_TABLE, ReasonDetail, cwe_category
from crossguard_pipeline.reasons.sinks import RowSource, Sink, SinkFamily, find_sink

PIPELINE = Path(__file__).resolve().parent.parent.parent
RULE_FILE = PIPELINE / "src/crossguard_pipeline/scanning/data/semgrep/crossguard-python.yaml"
RECORDINGS = PIPELINE / "tests/fixtures/recordings"

SHELL = ("semgrep", "crossguard.python.subprocess-shell")
PICKLE = ("semgrep", "crossguard.python.pickle-deserialisation")
EVAL = ("semgrep", "crossguard.python.eval-exec")
PATH = ("semgrep", "crossguard.python.path-traversal")
SSRF = ("semgrep", "crossguard.python.ssrf")
SQL = ("semgrep", "crossguard.python.sql-string-build")
B301 = ("bandit", "B301")
B603 = ("bandit", "B603")
B608 = ("bandit", "B608")

_CWE = re.compile(r"CWE-\d+", re.IGNORECASE)
_KNOWN = {r.cwe for r in DEFAULT_SEVERITY_MAP.rules if r.finding_class is FindingClass.SAST}


def _chosen(cwes: list[str]) -> str | None:
    """The CWE the scan stage keeps: the first the severity map knows, else the first."""
    return next((c for c in cwes if c in _KNOWN), cwes[0] if cwes else None)


def _cwes(texts: Iterable[object]) -> list[str]:
    found: list[str] = []
    for text in texts:
        match = _CWE.search(str(text))
        if match:
            found.append(match.group(0).upper())
    return found


def _rule_file() -> dict[str, str | None]:
    rules = yaml.safe_load(RULE_FILE.read_text(encoding="utf-8"))["rules"]
    return {str(rule["id"]): _chosen(_cwes(rule["metadata"]["cwe"])) for rule in rules}


def _recorded() -> set[tuple[str, str, str | None]]:
    seen: set[tuple[str, str, str | None]] = set()
    for path in sorted(RECORDINGS.glob("*/calls/*-semgrep-*.json")):
        if path.name.endswith(".sarif.json"):
            continue
        for result in json.loads(path.read_text(encoding="utf-8"))["results"]:
            cwes = _cwes(result["extra"]["metadata"]["cwe"])
            seen.add(("semgrep", str(result["check_id"]), _chosen(cwes)))
    for path in sorted(RECORDINGS.glob("*/calls/*-bandit-*.sarif.json")):
        for run in json.loads(path.read_text(encoding="utf-8"))["runs"]:
            tags = {r["id"]: r["properties"]["tags"] for r in run["tool"]["driver"]["rules"]}
            for result in run["results"]:
                cwes = _cwes(
                    [t.replace("external/cwe/cwe-", "CWE-") for t in tags[result["ruleId"]]]
                )
                seen.add(("bandit", str(result["ruleId"]), _chosen(cwes)))
    return seen


NO_ROW = {
    "crossguard.python.loader-as-value",
    "crossguard.python.runner-as-value",
    "crossguard.python.async-shell",
}
"""Rules of the package without a row, so code confirms no dismissal of their findings: two are
about a function that is not called where it stands, one about a call no reason is checked for."""


def test_every_other_rule_of_the_package_rule_file_has_a_row_of_its_category() -> None:
    rules = _rule_file()
    assert len(rules) == 10
    assert {rule for tool, rule in SINK_TABLE if tool == "semgrep"} == set(rules) - NO_ROW
    assert {cwe_category(rules[rule]) for rule in NO_ROW} == {
        CweCategory.DESERIALISATION,
        CweCategory.COMMAND_OR_CODE_EXECUTION,
    }
    for rule, cwe in rules.items():
        if rule in NO_ROW:
            continue
        assert cwe_category(cwe) in SINK_TABLE["semgrep", rule].categories, rule


def test_every_row_marked_recorded_is_in_a_recording_with_a_cwe_of_its_category() -> None:
    recorded = _recorded()
    marked = {key for key, row in SINK_TABLE.items() if row.source is RowSource.RECORDED}
    assert len(marked) == 9
    for tool, rule in marked:
        categories = {cwe_category(c) for t, r, c in recorded if (t, r) == (tool, rule)}
        assert categories, (tool, rule)
        assert categories <= SINK_TABLE[tool, rule].categories, (tool, rule)
    # The labels are honest both ways: no other row is in a recording, and the
    # recorded rules without a row are the ones that name no call and ``NO_ROW``.
    with_call = {(t, r) for t, r, _ in recorded}
    assert with_call - set(SINK_TABLE) == {
        ("bandit", "B403"),
        ("bandit", "B404"),
        ("bandit", "B105"),
        *(("semgrep", rule) for rule in NO_ROW),
    }
    assert with_call & set(SINK_TABLE) == marked


def test_the_table_is_eighteen_rows_over_seven_families() -> None:
    assert len(SINK_TABLE) == 18
    assert {row.family for row in SINK_TABLE.values()} == set(SinkFamily)
    by_source = [row.source for row in SINK_TABLE.values()]
    assert by_source.count(RowSource.RULE_FILE) == 3
    assert by_source.count(RowSource.RULE_SET) == 6
    assert all(row.callees and row.categories for row in SINK_TABLE.values())


@pytest.mark.parametrize(
    ("cwe", "category"),
    [
        ("CWE-89", CweCategory.INJECTION),
        ("CWE-78", CweCategory.COMMAND_OR_CODE_EXECUTION),
        ("CWE-95", CweCategory.COMMAND_OR_CODE_EXECUTION),
        ("CWE-502", CweCategory.DESERIALISATION),
        ("CWE-22", CweCategory.PATH_TRAVERSAL),
        ("CWE-918", CweCategory.SSRF),
        ("CWE-20", CweCategory.OTHER),
        ("CWE-99999", CweCategory.OTHER),
        ("not a cwe", CweCategory.OTHER),
        (None, CweCategory.OTHER),
    ],
)
def test_the_category_of_a_cwe_is_the_severity_maps(cwe: str | None, category: CweCategory) -> None:
    assert cwe_category(cwe) is category


def _marked(src: str, marker: str = "# sink") -> tuple[int, int]:
    lines = [n for n, line in enumerate(src.splitlines(), start=1) if marker in line]
    assert lines, "the source marks no line"
    return lines[0], lines[-1]


def _find(
    src: str, key: tuple[str, str], *, lines: tuple[int, int] | None = None
) -> Sink | ReasonDetail:
    module = ast.parse(src)
    return find_sink(module, "app/mod.py", lines or _marked(src), SINK_TABLE[key])


def _sink(src: str, key: tuple[str, str], *, lines: tuple[int, int] | None = None) -> Sink:
    found = _find(src, key, lines=lines)
    assert isinstance(found, Sink), found
    return found


def test_no_call_of_the_rows_callees_on_the_lines_is_no_sink() -> None:
    src = (
        "import subprocess\n\n\ndef f(x):\n"
        "    print(x)  # sink\n    subprocess.call(x, shell=True)\n"
    )
    assert _find(src, SHELL) is ReasonDetail.SINK_NOT_FOUND
    assert _find("x = 1  # sink\n", SHELL) is ReasonDetail.SINK_NOT_FOUND
    assert _find("", SHELL, lines=(1, 1)) is ReasonDetail.SINK_NOT_FOUND


@pytest.mark.parametrize(
    "line",
    [
        'subprocess.call(x, shell=True); subprocess.call("ls", shell=True)  # sink',
        "subprocess.run(subprocess.check_output(x, shell=True), shell=True)  # sink",
        'os.system(x); subprocess.call("ls", shell=True)  # sink',
        'subprocess.call("ls", shell=True) if x else os.popen(x)  # sink',
    ],
)
def test_two_calls_of_the_rows_callees_on_the_lines_are_ambiguous(line: str) -> None:
    src = f"import os\nimport subprocess\n\n\ndef f(x):\n    {line}\n"
    assert _find(src, SHELL) is ReasonDetail.SINK_AMBIGUOUS


MULTILINE = """import subprocess


def f(x):
    print(x)
    return subprocess.run(
        x,
        shell=True,
        check=True,
    )
"""


@pytest.mark.parametrize("line", [6, 7, 8, 9, 10])
def test_a_call_over_several_lines_is_found_from_any_of_them(line: int) -> None:
    sink = _sink(MULTILINE, SHELL, lines=(line, line))
    assert sink.callee.name == "subprocess.run"
    assert isinstance(sink.argument, ast.Name) and sink.argument.id == "x"
    assert _find(MULTILINE, SHELL, lines=(5, 5)) is ReasonDetail.SINK_NOT_FOUND
    assert _find(MULTILINE, SHELL, lines=(11, 400)) is ReasonDetail.SINK_NOT_FOUND


def test_a_finding_on_the_argument_alone_finds_the_call_around_it() -> None:
    ssrf = (
        "import requests\n\n\ndef f(url):\n    return requests.get(\n        url,  # sink\n    )\n"
    )
    sink = _sink(ssrf, SSRF)
    assert (sink.callee.name, sink.family) == ("requests.get", SinkFamily.URL)
    assert isinstance(sink.argument, ast.Name) and sink.argument.id == "url"
    path = (
        "def f(name):\n    with open(\n        name,  # sink\n        'rb',\n"
        "    ) as h:\n        return h\n"
    )
    sink = _sink(path, PATH)
    assert (sink.callee.name, sink.family) == ("open", SinkFamily.PATH)
    assert isinstance(sink.argument, ast.Name) and sink.argument.id == "name"


@pytest.mark.parametrize(
    ("imports", "call", "key", "name"),
    [
        ("import subprocess as sp", "sp.run(x, shell=True)", SHELL, "subprocess.run"),
        ("from subprocess import call", "call(x, shell=True)", SHELL, "subprocess.call"),
        ("from subprocess import Popen as P", "P(x, shell=True)", SHELL, "subprocess.Popen"),
        ("import urllib.request", "urllib.request.urlopen(x)", SSRF, "urllib.request.urlopen"),
        ("from urllib import request", "request.urlopen(x)", SSRF, "urllib.request.urlopen"),
        ("from urllib.request import urlopen", "urlopen(x)", SSRF, "urllib.request.urlopen"),
        ("from flask import send_file", "send_file(x)", PATH, "flask.send_file"),
        ("import os", "os.system(x)", SHELL, "os.system"),
        ("", "eval(x)", EVAL, "eval"),
        ("", "cursor.execute(x)", SQL, "execute"),
        ("", "self.db.cursor().execute(x)", SQL, "execute"),
    ],
)
def test_a_callee_is_recognised_through_the_files_imports(
    imports: str, call: str, key: tuple[str, str], name: str
) -> None:
    src = f"{imports}\n\n\ndef f(self, cursor, x):\n    return {call}  # sink\n"
    sink = _sink(src, key)
    assert sink.callee.name == name
    assert isinstance(sink.argument, ast.Name) and sink.argument.id == "x"


SHADOWS = {
    "a local function": "import subprocess\n\n\ndef subprocess():\n    pass\n",
    "a nested function": "import subprocess\n\n\ndef g():\n    def subprocess():\n        pass\n",
    "a class": "import subprocess\n\n\nclass subprocess:\n    pass\n",
    "a parameter": "import subprocess\n\n\ndef g(subprocess):\n    pass\n",
    "a lambda parameter": "import subprocess\n\ng = lambda subprocess: 1\n",
    "an assignment": "import subprocess\n\nsubprocess = object()\n",
    "an assignment in a function": "import subprocess\n\n\ndef g():\n    subprocess = 1\n",
    "a class attribute": "import subprocess\n\n\nclass K:\n    subprocess = None\n",
    "a second import": "import subprocess\nimport fake as subprocess\n",
    "another import in a function": (
        "import subprocess\n\n\ndef g():\n    import fake as subprocess\n"
    ),
    "an import in a branch": (
        "try:\n    import subprocess\nexcept ImportError:\n    subprocess = None\n"
    ),
    "a relative import": "from . import subprocess\n",
    "a star import": "import subprocess\nfrom helpers import *\n",
    "a star import in a function": "import subprocess\n\n\ndef g():\n    from helpers import *\n",
    "a loop variable": "import subprocess\n\nfor subprocess in ():\n    pass\n",
    "a comprehension variable": "import subprocess\n\nxs = [1 for subprocess in ()]\n",
    "a with target": "import subprocess\n\nwith open('f') as subprocess:\n    pass\n",
    "an except name": (
        "import subprocess\n\ntry:\n    pass\nexcept OSError as subprocess:\n    pass\n"
    ),
    "a walrus": "import subprocess\n\nif (subprocess := 1):\n    pass\n",
    "a global declaration": "import subprocess\n\n\ndef g():\n    global subprocess\n",
    "a del": "import subprocess\n\n\ndef g():\n    del subprocess\n",
    "a match capture": "import subprocess\n\nmatch 1:\n    case subprocess:\n        pass\n",
    "an attribute set on it": "import subprocess\n\nsubprocess.run = print\n",
    "an attribute set in a function": (
        "import subprocess\n\n\ndef g():\n    subprocess.call = print\n"
    ),
    "an item set on it": "import subprocess\n\nsubprocess.__dict__['call'] = print\n",
    "a type parameter": "import subprocess\n\n\ndef g[subprocess]():\n    pass\n",
    "no import at all": "",
}


@pytest.mark.parametrize("prelude", list(SHADOWS.values()), ids=list(SHADOWS))
def test_a_root_name_bound_in_any_second_way_is_not_the_library(prelude: str) -> None:
    src = f"{prelude}\n\ndef f(x):\n    return subprocess.call(x, shell=True)  # sink\n"
    assert _find(src, SHELL) is ReasonDetail.SINK_NOT_FOUND


@pytest.mark.parametrize(
    "prelude",
    [
        "def eval(x):\n    return x\n",
        "eval = print\n",
        "def g(eval):\n    pass\n",
        "from helpers import eval\n",
        "import builtins\n\n\ndef g():\n    global eval\n",
        "from helpers import *\n",
        "class K:\n    def eval(self):\n        pass\n",
    ],
)
def test_a_builtin_is_not_recognised_when_the_file_binds_its_name_at_all(prelude: str) -> None:
    src = f"{prelude}\n\ndef f(x):\n    return eval(x)  # sink\n"
    assert _find(src, EVAL) is ReasonDetail.SINK_NOT_FOUND
    assert isinstance(_find("def f(x):\n    return eval(x)  # sink\n", EVAL), Sink)


@pytest.mark.parametrize(
    ("call", "found"),
    [
        ("subprocess.run(x, shell=True)", True),
        ("subprocess.run(args=x, shell=True)", True),
        ("subprocess.run(x, *rest, shell=True)", True),
        ("subprocess.run(x, args=x, shell=True)", False),
        ("subprocess.run(*x, shell=True)", False),
        ("subprocess.run(*rest, x, shell=True)", False),
        ("subprocess.run(x, shell=True, **options)", False),
        ("subprocess.run(**options)", False),
        ("subprocess.run(shell=True)", False),
        ("os.popen(cmd=x)", True),
        ("os.system(command=x)", True),
        ("os.system(cmd=x)", False),
    ],
)
def test_the_sink_argument_is_given_once_by_position_or_by_its_keyword(
    call: str, found: bool
) -> None:
    src = f"import os\nimport subprocess\n\n\ndef f(x, rest, options):\n    return {call}  # sink\n"
    result = _find(src, SHELL)
    if found:
        assert isinstance(result, Sink)
        assert isinstance(result.argument, ast.Name) and result.argument.id == "x"
    else:
        assert result is ReasonDetail.SINK_NOT_FOUND


def test_the_second_positional_is_the_url_of_a_request_call() -> None:
    src = "import requests\n\n\ndef f(m, u, r):\n    return requests.request(m, u)  # sink\n"
    sink = _sink(src, SSRF)
    assert isinstance(sink.argument, ast.Name) and sink.argument.id == "u"
    starred = src.replace("requests.request(m, u)", "requests.request(*r, u)")
    assert _find(starred, SSRF) is ReasonDetail.SINK_NOT_FOUND
    by_keyword = src.replace("requests.request(m, u)", "requests.request(m, url=u)")
    assert isinstance(_sink(by_keyword, SSRF).argument, ast.Name)


DECOYS = {
    "a bare name of the method": (
        SQL,
        "from db import execute\n\n\ndef f(cur, x):\n"
        '    cur.execute("select " + "1", 1); execute("select " + x)  # sink\n',
    ),
    "a name the method is imported under": (
        SQL,
        "from db import execute as run\n\n\ndef f(cur, x):\n"
        '    cur.execute("select " + "1", 1); run("select " + x)  # sink\n',
    ),
    "a name bound to the method": (
        SQL,
        "def f(cur, x):\n    run = cur.execute\n"
        '    cur.execute("select " + "1", 1); run("select " + x)  # sink\n',
    ),
    "a built string in a later argument of the call": (
        B608,
        'def f(client, x):\n    client.execute("db", "select a from t where b = " + x)  # sink\n',
    ),
    "a built string next to a name in the first place": (
        B608,
        'def f(client, x):\n    db = "db"\n'
        '    client.execute(db, f"select a from t where b = {x}")  # sink\n',
    ),
    "a built string among the values": (
        B608,
        "def f(cur, x):\n"
        '    cur.execute("select a from t where b = %s", (f"select {x}",))  # sink\n',
    ),
    "a built string by keyword": (
        B608,
        'def f(cur, x):\n    cur.execute("db", query=f"select a from t where b = {x}")  # sink\n',
    ),
    # The scanner follows an alias bound inside the function; the file's one
    # module-level import does not name it. The other call must not be taken.
    "an alias imported in the function": (
        SHELL,
        "import subprocess\n\n\ndef f(x):\n    import subprocess as s\n"
        '    s.run(x, shell=True); subprocess.run(["ls"])  # sink\n',
    ),
    "a name imported in the function": (
        SHELL,
        "import subprocess\n\n\ndef f(x):\n    from subprocess import run as go\n"
        '    go(x, shell=True); subprocess.run(["ls"])  # sink\n',
    ),
    "the pattern's wildcard function": (
        SHELL,
        "import subprocess\n\n\ndef f(x):\n"
        '    subprocess.other(x, shell=True); subprocess.run(["ls"], shell=True)  # sink\n',
    ),
    "a shadowed root spelled like the library": (
        SHELL,
        "import subprocess as sp\n\n\ndef f(x, subprocess):\n"
        '    subprocess.call(x, shell=True); sp.call("ls", shell=True)  # sink\n',
    ),
    "another callee of the same Bandit test": (
        B301,
        "import pickle\n\n\ndef f(h):\n"
        '    pickle.Unpickler(h).load(); pickle.loads(b"ok")  # sink\n',
    ),
    "another module of the same Bandit test": (
        B301,
        "import pickle\nimport shelve\n\n\ndef f(x):\n"
        '    shelve.open(x); pickle.loads(b"ok")  # sink\n',
    ),
    "a wildcard method of the request library": (
        SSRF,
        "import httpx\n\n\ndef f(x):\n"
        '    httpx.stream("GET", x); httpx.get("https://example.org")  # sink\n',
    ),
    "a bare name the pattern also matches": (
        PATH,
        "from helpers import send_file\n\n\ndef f(x):\n"
        '    send_file(x); open("notes.txt")  # sink\n',
    ),
    "a built string in another call, for a test that reports strings": (
        B608,
        "def f(cur, other, x):\n"
        '    other.run_raw("select * from t where a = " + x); '
        'cur.execute("select 1", (1,))  # sink\n',
    ),
    "a built string in another statement, for a test that reports strings": (
        B608,
        "def f(cur, db, x):\n"
        '    q = "select * from t where a = " + x; cur.execute("select 1", (1,))  # sink\n'
        "    return db.run(q)\n",
    ),
    "a built string beside the call, for a test that reports strings": (
        B608,
        "def f(cur, x):\n"
        '    return ("select * from t where a = " + x, cur.execute("select 1", (1,)))  # sink\n',
    ),
    "a built string in the header of the call's block, for a test that reports strings": (
        B608,
        "def f(cur, q, x):\n"
        '    if q == "select * from t where a = " + x: cur.execute("select 1", (1,))  # sink\n',
    ),
    "a built string in a nested call, for a test that reports strings": (
        B608,
        "def f(cur, other, x):\n"
        '    cur.execute("select 1", (other.run_raw("select a from t where b = " + x),))  # sink\n',
    ),
}


@pytest.mark.parametrize(("key", "src"), list(DECOYS.values()), ids=list(DECOYS))
def test_a_second_call_the_rule_may_have_reported_makes_the_sink_ambiguous(
    key: tuple[str, str], src: str
) -> None:
    assert _find(src, key) is ReasonDetail.SINK_AMBIGUOUS


def test_one_call_the_rule_may_have_reported_that_is_not_the_library_is_no_sink() -> None:
    src = "def f(x, subprocess):\n    return subprocess.call(x, shell=True)  # sink\n"
    assert _find(src, SHELL) is ReasonDetail.SINK_NOT_FOUND


def test_other_calls_on_the_lines_do_not_hide_the_one_sink() -> None:
    src = (
        "import subprocess\n\n\ndef f(x):\n"
        "    return print(subprocess.call(str(x).strip(), shell=bool(x)))  # sink\n"
    )
    assert _sink(src, SHELL).callee.name == "subprocess.call"
    src = "def f(cur, x):\n    return cur.execute(x.strip(), (len(x),))  # sink\n"
    assert _sink(src, SQL).callee.name == "execute"
    # A test that reports a string may have reported it in any call on the lines.
    assert _find(src, B608) is ReasonDetail.SINK_AMBIGUOUS
    built = (
        'def f(cur, x):\n    return cur.execute("select a from t where b = " + x, (x,))  # sink\n'
    )
    assert isinstance(_find(built, B608), Sink)


@pytest.mark.parametrize(
    "root",
    ["__sp", "_K__sp", "a__b", "__subprocess__"],
    ids=["private", "mangled", "inner", "dunder"],
)
def test_a_root_name_python_may_rename_in_a_class_is_never_read(root: str) -> None:
    src = (
        f"import subprocess as {root}\n\n\nclass K:\n    def f(self, x):\n"
        f"        return {root}.call(x, shell=True)  # sink\n"
    )
    assert _find(src, SHELL) is ReasonDetail.SINK_NOT_FOUND
    assert isinstance(_find(src.replace(root, "sp"), SHELL), Sink)


SCOPES = {
    "the function's body": ("def f(x):\n    subprocess.call(x, shell=True)  # sink\n", "f", True),
    "a branch of the body": (
        "def f(x):\n    if x:\n        for _ in x:\n"
        "            subprocess.call(x, shell=True)  # sink\n",
        "f",
        True,
    ),
    "a nested function": (
        "def f(x):\n    def g():\n        subprocess.call(x, shell=True)  # sink\n    return g\n",
        "g",
        True,
    ),
    "a lambda": (
        "def f(x):\n    return lambda: subprocess.call(x, shell=True)  # sink\n",
        "f",
        False,
    ),
    "a comprehension": (
        "def f(x):\n    return [subprocess.call(x, shell=True) for _ in x]  # sink\n",
        "f",
        False,
    ),
    "a class body in the function": (
        "def f(x):\n    class K:\n        y = subprocess.call(x, shell=True)  # sink\n",
        "f",
        False,
    ),
    "a default of a nested function": (
        "def f(x):\n    def g(y=subprocess.call(x, shell=True)):  # sink\n        pass\n",
        "g",
        False,
    ),
    "a decorator": (
        "def f(x):\n    @subprocess.call(x, shell=True)  # sink\n    def g(): pass\n",
        "g",
        False,
    ),
    "module level": ("x = 1\nsubprocess.call(x, shell=True)  # sink\n", None, False),
    "a class body": ("class K:\n    y = subprocess.call('x', shell=True)  # sink\n", None, False),
}


@pytest.mark.parametrize(("body", "function", "direct"), list(SCOPES.values()), ids=list(SCOPES))
def test_the_sink_knows_the_function_around_it_and_whether_it_sits_in_its_scope(
    body: str, function: str | None, direct: bool
) -> None:
    sink = _sink("import subprocess\n\n\n" + body, SHELL)
    assert (sink.function.name if sink.function else None) == function
    assert sink.direct is direct
    assert (sink.statement is not None) is direct
    assert isinstance(sink.parents[0], ast.Module)
    assert sink.call in list(ast.iter_child_nodes(sink.parents[-1]))


def test_a_very_long_callee_chain_and_a_very_wide_range_do_not_raise() -> None:
    chain = ".".join(["a"] * 5000)
    src = f"import subprocess\n\n\ndef f(x):\n    return {chain}(x)  # sink\n"
    assert _find(src, SHELL) is ReasonDetail.SINK_NOT_FOUND
    wide = "import subprocess\n\n\ndef f(x):\n    return subprocess.call(x, shell=True)\n"
    assert isinstance(_find(wide, SHELL, lines=(1, 10_000_000)), Sink)
    assert _find(wide, B603, lines=(6, 10_000_000)) is ReasonDetail.SINK_NOT_FOUND
