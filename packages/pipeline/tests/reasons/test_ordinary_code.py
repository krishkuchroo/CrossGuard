"""C2 on code as people write it: a value built in steps, a statement bound to a
name before it is run, an import inside a function. Each form that is confirmed
stands next to the forms that look like it and must not be.

The sources are written for these tests. ``# sink`` marks the lines the scanner
reported.
"""

from __future__ import annotations

import time

import pytest

from crossguard_contracts import Finding, LineRange, ReasonCode
from crossguard_pipeline.reasons import ReasonDetail, ReasonOutcome, check_reason
from crossguard_testkit import examples

SHELL = ("semgrep", "crossguard.python.subprocess-shell", "CWE-78")
SQL = ("semgrep", "crossguard.python.sql-string-build", "CWE-89")
B608 = ("bandit", "B608", "CWE-89")
B310 = ("bandit", "B310", "CWE-22")

CONFIRMED = ReasonOutcome(True, None)
CANNOT = ReasonOutcome(False, ReasonDetail.CANNOT_CONFIRM)
NO_SINK = ReasonOutcome(False, ReasonDetail.SINK_NOT_FOUND)
AMBIGUOUS = ReasonOutcome(False, ReasonDetail.SINK_AMBIGUOUS)
CONSTANT = ReasonCode.CONSTANT_INPUT
QUERY = ReasonCode.PARAMETERIZED_QUERY
DEAD = ReasonCode.UNREACHABLE_BRANCH
SANITIZED = ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION


def _ask(
    reason: ReasonCode, rule: tuple[str, str, str], src: str, *, file: str = "app/mod.py"
) -> ReasonOutcome | None:
    compile(src, "case", "exec")  # the case is Python, so the answer is the checker's
    lines = [n for n, line in enumerate(src.splitlines(), start=1) if "# sink" in line]
    assert lines, "the source marks no line"
    tool, rule_id, cwe = rule
    finding: Finding = examples.finding().model_copy(
        update={
            "resolution": None,
            "resolution_reason": None,
            "tool": tool,
            "rule_id": rule_id,
            "cwe": cwe,
            "file": file,
            "lines": LineRange(start=lines[0], end=lines[-1]),
        }
    )
    return check_reason(reason, finding, src.encode())


def _f(*body: str, head: str = "def f(cur, x, y):", top: str = "import subprocess") -> str:
    lines = "\n".join(f"    {line}" for line in body)
    return f"{top}\n\nTOP = 'ls'\n\n\n{head}\n{lines}\n"


RUN = "subprocess.call(cmd, shell=True)  # sink"

# ------------------------------------------------------------------ a value built in steps

STEPS = {
    "a name in an f-string": _f('d = "/tmp"', 'cmd = f"ls {d}"', RUN),
    "a name in a concatenation": _f('d = "/tmp"', 'cmd = "ls " + d', RUN),
    "a name in a percent format": _f('d = "/tmp"', "n = 3", 'cmd = "ls %s %d" % (d, n)', RUN),
    "a name in a format call": _f('d = "/tmp"', 'cmd = "ls {}".format(d)', RUN),
    "a name in a join": _f('d = "/tmp"', 'cmd = " ".join(["ls", d])', RUN),
    "a name bound to a name": _f('first = "ls"', "cmd = first", RUN),
    "three steps": _f('a = "/"', 'b = a + "tmp"', 'c = f"{b}/x"', 'cmd = "ls " + c', RUN),
    "at the sink itself": _f('d = "/tmp"', 'subprocess.call(f"ls {d}", shell=True)  # sink'),
    "in a list at the sink": _f('d = "/tmp"', 'subprocess.call(["ls", d], shell=True)  # sink'),
    "in one try block": _f("try:", '    cmd = "ls"', f"    {RUN}", "except OSError:", "    pass"),
    "in one with block": _f("with x:", '    d = "/"', '    cmd = "ls " + d', f"    {RUN}"),
    "in one branch": _f("if x:", '    cmd = "ls"', "    if y:", f"        {RUN}"),
    "steps in blocks around each other": _f(
        'd = "/tmp"', "for _ in x:", '    cmd = "ls " + d', "    while y:", f"        {RUN}"
    ),
}


@pytest.mark.parametrize("src", list(STEPS.values()), ids=list(STEPS))
def test_a_value_built_in_steps_from_literals_is_confirmed(src: str) -> None:
    assert _ask(CONSTANT, SHELL, src) == CONFIRMED


NOT_STEPS = {
    "a step that is a parameter": _f('cmd = f"ls {x}"', RUN),
    "a step bound to a parameter": _f("d = x", 'cmd = f"ls {d}"', RUN),
    "a parameter behind three steps": _f(
        "a = x", 'b = a + "tmp"', 'c = f"{b}/x"', 'cmd = "ls " + c', RUN
    ),
    "a step bound twice": _f('d = "/tmp"', "d = x", 'cmd = f"ls {d}"', RUN),
    "a step bound again in a branch": _f(
        'd = "/tmp"', "if y:", "    d = x", 'cmd = f"ls {d}"', RUN
    ),
    "a step bound again after the use": _f(
        'd = "/tmp"', "while y:", '    cmd = f"ls {d}"', f"    {RUN}", "    d = x"
    ),
    "a step that is added to": _f('d = "/tmp"', "d += x", 'cmd = f"ls {d}"', RUN),
    "a step bound after the value": _f('cmd = f"ls {d}"', 'd = "/tmp"', RUN),
    "a step bound in another branch": _f(
        "if x:", '    d = "/tmp"', "else:", '    cmd = f"ls {d}"', f"    {RUN}"
    ),
    "a step bound inside a branch and used outside": _f(
        "if x:", '    d = "/tmp"', 'cmd = f"ls {d}"', RUN
    ),
    "a step bound in the try and used in its handler": _f(
        "try:", '    d = "/tmp"', "except OSError:", '    cmd = f"ls {d}"', f"    {RUN}"
    ),
    "a step of the module": _f('cmd = f"{TOP} -l"', RUN),
    "a step of the module by the same name in another function": _f('cmd = f"{TOP} -l"', RUN)
    + "\n\ndef g(x):\n    global TOP\n    TOP = x\n",
    "a step bound in a nested function": _f("def g():", '    d = "/tmp"', 'cmd = f"ls {d}"', RUN),
    "a step bound in a class body": _f("class K:", '    d = "/tmp"', 'cmd = f"ls {d}"', RUN),
    "a step a nested function rebinds": _f(
        'd = "/tmp"', "def g():", "    nonlocal d", "    d = x", "g()", 'cmd = f"ls {d}"', RUN
    ),
    "a step that is a loop variable": _f("for d in x:", '    cmd = f"ls {d}"', f"    {RUN}"),
    "a step that is a with target": _f("with x as d:", '    cmd = f"ls {d}"', f"    {RUN}"),
    "a step that is a walrus": _f('if (d := "/"):', '    cmd = f"ls {d}"', f"    {RUN}"),
    "a step that is unpacked": _f('d, e = "/", x', 'cmd = f"ls {d}"', RUN),
    "a step that is a list": _f('d = ["/"]', "d.append(x)", 'cmd = f"ls {d}"', RUN),
    "a list step in the argument list": _f(
        'd = ["/"]', 'subprocess.call(["ls", d], shell=True)  # sink'
    ),
    "a step that is a call": _f("d = str(x)", 'cmd = f"ls {d}"', RUN),
    "a step with a method on it": _f('d = "/tmp"', "cmd = d.replace('/', x)", RUN),
    "a step that formats": _f('d = "{}"', "cmd = d.format(x)", RUN),
    "an attribute of a step": _f('d = "/tmp"', 'cmd = f"ls {d.y}"', RUN),
    "a step in the format of a value": _f("d = x", "cmd = f\"ls {'a':{d}}\"", RUN),
    "a private name another spelling rebinds": (
        "import subprocess\n\n\nclass K:\n    def f(self, x):\n        __d = '/'\n"
        "        _K__d = x\n        cmd = f'ls {__d}'\n"
        "        return subprocess.call(cmd, shell=True)  # sink\n"
    ),
    "a sink in a lambda": _f('d = "/"', 'cmd = "ls " + d', f"return lambda: {RUN}"),
    "a sink in a nested function": _f(
        'd = "/"', 'cmd = "ls " + d', "def g():", f"    {RUN}", "return g"
    ),
    "a name that names itself": _f('cmd = cmd + "ls"', RUN),
}


@pytest.mark.parametrize("src", list(NOT_STEPS.values()), ids=list(NOT_STEPS))
def test_a_value_with_a_step_that_is_not_a_literal_is_not_confirmed(src: str) -> None:
    assert _ask(CONSTANT, SHELL, src) == CANNOT


def test_steps_that_double_at_every_name_end_without_a_confirmation() -> None:
    """Forty names that each hold the last one twice would be 2**40 parts."""
    steps = ['a0 = "x"', *(f"a{n} = a{n - 1} + a{n - 1}" for n in range(1, 41)), "cmd = a40"]
    started = time.monotonic()
    assert _ask(CONSTANT, SHELL, _f(*steps, RUN)) == CANNOT
    assert time.monotonic() - started < 5


def test_the_limit_on_parts_is_one_for_a_whole_list() -> None:
    steps = ['a0 = "x"', *(f"a{n} = a{n - 1} + a{n - 1}" for n in range(1, 9))]
    items = ", ".join(["a8"] * 20_000)
    started = time.monotonic()
    src = _f(*steps, f"subprocess.call([{items}], shell=True)  # sink")
    assert _ask(CONSTANT, SHELL, src) == CANNOT
    assert time.monotonic() - started < 5


# ------------------------------------------------------------------ a fixed statement

VALUES = {
    "a name at the call": _f(
        'sql = "select a from t where b = %s"', "cur.execute(sql, (x,))  # sink"
    ),
    "a table name in an f-string": _f(
        'table = "t"', 'cur.execute(f"select a from {table} where b = ?", (x,))  # sink'
    ),
    "a statement put together from literals": _f(
        'cur.execute("select a from t " + "where b = ?", (x,))  # sink'
    ),
    "a statement built in steps": _f(
        'table = "t"',
        'sql = f"select a from {table} where b = ?"',
        "cur.execute(sql, (x,))  # sink",
    ),
}


@pytest.mark.parametrize("src", list(VALUES.values()), ids=list(VALUES))
def test_a_fixed_statement_with_its_values_apart_is_confirmed(src: str) -> None:
    assert _ask(QUERY, SQL, src) == CONFIRMED


NOT_FIXED = {
    "a parameter in the statement and values apart": _f(
        'cur.execute(f"select a from {y} where b = ?", (x,))  # sink'
    ),
    "a parameter in a step": _f(
        'sql = f"select a from {y} where b = ?"', "cur.execute(sql, (x,))  # sink"
    ),
    "a statement that is added to": _f(
        'sql = "select a from t where b = ?"', "sql += y", "cur.execute(sql, (x,))  # sink"
    ),
    "no values": _f('table = "t"', 'cur.execute(f"select a from {table}")  # sink'),
    "values in a starred argument": _f(
        'sql = "select a from t where b = ?"', "cur.execute(sql, *x)  # sink"
    ),
    "a bytes statement": _f('cur.execute(b"select a", (x,))  # sink'),
    "a bytes statement by name": _f('sql = b"select a"', "cur.execute(sql, (x,))  # sink"),
    "a list": _f('cur.execute(["select a"], (x,))  # sink'),
    "a module name": _f("cur.execute(TOP, (x,))  # sink"),
}


@pytest.mark.parametrize("src", list(NOT_FIXED.values()), ids=list(NOT_FIXED))
def test_a_statement_that_is_not_fixed_or_has_no_values_apart_is_not_confirmed(src: str) -> None:
    assert _ask(QUERY, SQL, src) == CANNOT


# ------------------------------------------------------------------ a rule that reports the string

BUILT = {
    "values apart": (
        QUERY,
        _f(
            'table = "t"',
            'sql = f"select a from {table} where b = ?"  # sink',
            "cur.execute(sql, (x,))",
        ),
    ),
    "a string over several lines": (
        QUERY,
        _f(
            'table = "t"',
            "sql = (  # sink",
            '    f"select a from {table} "  # sink',
            '    "where b = ?"  # sink',
            ")  # sink",
            "cur.execute(sql, (x,))",
        ),
    ),
    "literals alone": (
        CONSTANT,
        _f('table = "t"', 'sql = "select a from " + table  # sink', "cur.execute(sql)"),
    ),
    "in one try block": (
        CONSTANT,
        _f(
            'table = "t"',
            "try:",
            '    sql = "select a from " + table  # sink',
            "    cur.execute(sql)",
            "finally:",
            "    cur.close()",
        ),
    ),
    "run on the next reported line": (
        CONSTANT,
        _f('sql = "select a from " + "t"  # sink', "cur.execute(sql)  # sink"),
    ),
    "run only in a dead branch": (
        DEAD,
        _f('sql = "select a from " + x  # sink', "if False:", "    cur.execute(sql)"),
    ),
}


@pytest.mark.parametrize(("reason", "src"), list(BUILT.values()), ids=list(BUILT))
def test_a_reported_string_is_followed_to_the_one_call_that_runs_it(
    reason: ReasonCode, src: str
) -> None:
    assert _ask(reason, B608, src) == CONFIRMED


def test_a_followed_string_with_a_parameter_in_it_is_not_confirmed() -> None:
    src = _f('sql = f"select a from t where b = {x}"  # sink', "cur.execute(sql, (y,))")
    for reason in (CONSTANT, QUERY, DEAD):
        assert _ask(reason, B608, src) == CANNOT, reason


NOT_FOLLOWED = {
    "the string is run twice": (
        _f(
            'sql = "select a from " + x  # sink',
            "if False:",
            "    cur.execute(sql)",
            "cur.execute(sql)",
        ),
        NO_SINK,
    ),
    "the string is read by something else": (
        _f('sql = "select a from " + x  # sink', "y(sql)", "if False:", "    cur.execute(sql)"),
        NO_SINK,
    ),
    "the string is returned": (
        _f(
            'sql = "select a from " + x  # sink',
            "if False:",
            "    cur.execute(sql)",
            "return sql",
        ),
        NO_SINK,
    ),
    "the string is read by a nested function": (
        _f(
            'sql = "select a from " + x  # sink',
            "def g():",
            "    y(sql)",
            "if False:",
            "    cur.execute(sql)",
        ),
        NO_SINK,
    ),
    "the string goes into another call first": (
        _f('sql = y("select a from " + x)  # sink', "if False:", "    cur.execute(sql)"),
        NO_SINK,
    ),
    "the string goes into a call inside the value": (
        _f('sql = "a" + y("select a from " + x)  # sink', "if False:", "    cur.execute(sql)"),
        NO_SINK,
    ),
    "the string is awaited": (
        _f(
            'sql = await y("select a from " + x)  # sink',
            "if False:",
            "    cur.execute(sql)",
            head="async def f(cur, x, y):",
        ),
        NO_SINK,
    ),
    "the string is yielded": (
        _f('sql = yield "select a from " + x  # sink', "if False:", "    cur.execute(sql)"),
        NO_SINK,
    ),
    "the string is bound twice at once": (
        _f('sql = y.q = "select a from " + x  # sink', "if False:", "    cur.execute(sql)"),
        NO_SINK,
    ),
    "the string is bound on the way": (
        _f(
            'sql = (q := "select a from " + x)  # sink', "if False:", "    cur.execute(sql)", "y(q)"
        ),
        NO_SINK,
    ),
    "the name is bound again": (
        _f(
            'sql = "select a from " + x  # sink',
            "cur.run(sql)",
            'sql = "select 1"',
            "cur.execute(sql, (y,))",
        ),
        NO_SINK,
    ),
    "the name is bound again on the way": (
        _f('sql = "select a from " + x  # sink', 'sql = "select 1"', "cur.execute(sql, (y,))"),
        NO_SINK,
    ),
    "another string on the lines": (
        _f(
            'sql = "select 1"; y("select a from " + x)  # sink',
            "cur.execute(sql, (y,))",
        ),
        NO_SINK,
    ),
    "two bindings on the lines": (
        _f(
            'q = "select a from " + x; sql = "select 1"  # sink',
            "cur.execute(sql, (y,))",
            "cur.run(q)",
        ),
        NO_SINK,
    ),
    "the name is part of the statement that runs": (
        _f('sql = "select a from " + x  # sink', "if False:", '    cur.execute(sql + "")'),
        NO_SINK,
    ),
    "the name is one of the values": (
        _f('sql = "select a from " + x  # sink', 'cur.execute("select 1", (sql,))'),
        NO_SINK,
    ),
    "another method runs it": (
        _f('sql = "select a from " + "t"  # sink', "cur.executescript(sql)"),
        NO_SINK,
    ),
    "it is run in a nested function": (
        _f('sql = "select a from " + "t"  # sink', "def g():", "    cur.execute(sql)", "g()"),
        NO_SINK,
    ),
    "it is run before it is bound": (
        _f("while y:", "    cur.execute(sql)", '    sql = "select a from " + "t"  # sink'),
        NO_SINK,
    ),
    "a string of the module": (
        "sql = 'select a from ' + 't'  # sink\n\n\ndef f(cur):\n    cur.execute(sql)\n",
        NO_SINK,
    ),
    "an attribute": (
        _f('x.sql = "select a from " + "t"  # sink', "cur.execute(x.sql)"),
        NO_SINK,
    ),
}


@pytest.mark.parametrize(("src", "expected"), list(NOT_FOLLOWED.values()), ids=list(NOT_FOLLOWED))
def test_a_string_that_may_go_elsewhere_is_not_followed(src: str, expected: ReasonOutcome) -> None:
    for reason in (CONSTANT, QUERY, DEAD, SANITIZED):
        assert _ask(reason, B608, src) == expected, reason


def test_only_a_rule_that_reports_strings_follows_one() -> None:
    src = _f('cmd = "ls"  # sink', "subprocess.call(cmd, shell=True)")
    assert _ask(CONSTANT, SHELL, src) == NO_SINK
    src = _f('sql = "select a from " + "t"  # sink', "cur.execute(sql)")
    assert _ask(CONSTANT, SQL, src) == NO_SINK


# ------------------------------------------------------------------ imports of one module

LITERAL = 'return subprocess.call("ls", shell=True)  # sink'

SAME_MODULE = {
    "in the function": _f("import subprocess", LITERAL, top=""),
    "in the function and in the module": _f("import subprocess", LITERAL),
    "twice in the module": _f(LITERAL, top="import subprocess\nimport subprocess"),
    "in two functions": _f("import subprocess", LITERAL, top="")
    + "\n\ndef g():\n    import subprocess\n",
    "in a branch of the module": _f(LITERAL, top="if True:\n    import subprocess"),
}


@pytest.mark.parametrize("src", list(SAME_MODULE.values()), ids=list(SAME_MODULE))
def test_a_library_is_known_when_every_binding_of_its_name_imports_it(src: str) -> None:
    assert _ask(CONSTANT, SHELL, src) == CONFIRMED


def test_two_submodules_of_one_package_leave_the_package_known() -> None:
    src = (
        "import urllib.parse\nimport urllib.request\n\n\ndef f():\n"
        '    return urllib.request.urlopen("https://example.org")  # sink\n'
    )
    assert _ask(CONSTANT, B310, src) == CONFIRMED


OTHER_MODULE = {
    "another module in the function": _f("import fake as subprocess", LITERAL),
    "another module in another function": _f(LITERAL)
    + "\n\ndef g():\n    import fake as subprocess\n",
    "another module before the library": _f(
        LITERAL, top="import fake as subprocess\nimport subprocess"
    ),
    "another module after the library": _f(
        LITERAL, top="import subprocess\nimport fake as subprocess"
    ),
    "a relative import in the function": _f("from . import subprocess", LITERAL, top=""),
    "a relative and an absolute import": _f("from . import subprocess", LITERAL),
    "a name of another module": _f("from fake import subprocess", LITERAL),
    "a fallback to another module": _f(
        LITERAL,
        top="try:\n    import subprocess\nexcept ImportError:\n    import fake as subprocess",
    ),
    "a fallback to a value": _f(
        LITERAL, top="try:\n    import subprocess\nexcept ImportError:\n    subprocess = None"
    ),
    "a parameter of the name": _f(LITERAL, head="def f(cur, x, subprocess):"),
    "an assignment after the import": _f("import subprocess", "subprocess = x", LITERAL, top=""),
    "an attribute set on it": _f("subprocess.call = x", LITERAL),
    "a star import": _f(LITERAL, top="import subprocess\nfrom fake import *"),
    "a global declaration": _f("global subprocess", "import subprocess", LITERAL),
    "no import": _f(LITERAL, top=""),
}


@pytest.mark.parametrize("src", list(OTHER_MODULE.values()), ids=list(OTHER_MODULE))
def test_a_name_with_any_other_binding_is_not_the_library(src: str) -> None:
    assert _ask(CONSTANT, SHELL, src) == NO_SINK


@pytest.mark.parametrize("file", ["mod.py", "app/mod.py"])
def test_a_module_of_the_checkout_is_not_the_library_wherever_the_file_is(file: str) -> None:
    """At the top of the checkout the relative import has the library's name."""
    src = _f(LITERAL, top="from . import subprocess")
    assert _ask(CONSTANT, SHELL, src, file=file) == NO_SINK
