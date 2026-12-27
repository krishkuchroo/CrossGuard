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
from crossguard_pipeline.reasons.statement import placeholders
from crossguard_testkit import examples

SHELL = ("semgrep", "crossguard.python.subprocess-shell", "CWE-78")
SQL = ("semgrep", "crossguard.python.sql-string-build", "CWE-89")
B608 = ("bandit", "B608", "CWE-89")
B310 = ("bandit", "B310", "CWE-22")
B603 = ("bandit", "B603", "CWE-78")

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
    "a step a nested function can reach": _f(
        'cmd = "ls"', "def g():", "    return cmd", "g.__closure__[0].cell_contents = x", RUN
    ),
    "a step a nested function reads": _f('cmd = "ls"', "def g():", "    return cmd", "y(g)", RUN),
    "a step a lambda reads": _f('cmd = "ls"', "y(lambda: cmd)", RUN),
    "a step changed through the frame": _f(
        'cmd = "ls"',
        'sys._getframe().f_locals["cmd"] = x',
        RUN,
        top="import subprocess\nimport sys",
    ),
    "a step changed by a trace function": _f(
        "sys.settrace(y)", 'cmd = "ls"', RUN, top="import subprocess\nimport sys"
    ),
    "a number made a character": _f("n = 36", 'cmd = "echo %cC" % n', RUN),
    "a number formatted as a character": _f("n = 36", 'cmd = f"echo {n:c}C"', RUN),
    "a step changed through a name put together at run time": _f(
        'cmd = "ls"',
        'y(getattr(sys, "_get" + "frame")(), x)',
        RUN,
        top="import subprocess\nimport sys",
    ),
    "a width without a bound": _f('cmd = "%999999999d" % 1', RUN),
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
    "all variables are read at once": (
        _f('sql = "select a from " + "t"  # sink', "cur.execute(sql)", "y(**locals())"),
        NO_SINK,
    ),
    "a variable is read by its name": (
        _f('sql = "select a from " + "t"  # sink', "cur.execute(sql)", "y(vars()['sql'])"),
        NO_SINK,
    ),
    "code reads the variable": (
        _f('sql = "select a from " + "t"  # sink', "cur.execute(sql)", 'exec("y(sql)")'),
        NO_SINK,
    ),
    "the string is a key": (
        _f('sql = y["select a from " + "t"]  # sink', "cur.execute(sql)"),
        NO_SINK,
    ),
    "the string is an operand": (
        _f('sql = y | "select a from t"  # sink', "cur.execute(sql)"),
        NO_SINK,
    ),
    "the string is on the right of an unknown value": (
        _f('sql = y + "select a from t"  # sink', "cur.execute(sql)"),
        NO_SINK,
    ),
    "the string is a format": (
        _f('sql = f"{y:select a from t}"  # sink', "cur.execute(sql)"),
        NO_SINK,
    ),
    "the string is a key inside a format call": (
        _f('sql = "{}".format(y["select a from t"])  # sink', "cur.execute(sql)"),
        NO_SINK,
    ),
    "the string is one of a list": (
        _f('sql = ["select a from " + "t"]  # sink', "cur.execute(sql)"),
        NO_SINK,
    ),
    "a second call stands where it is run": (
        _f('sql = "select a from " + "t"  # sink', "cur.execute(sql); cur.execute(x)"),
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


def test_where_a_followed_string_is_run_says_nothing_about_the_string() -> None:
    """It was built before the call, so a dead call does not make it unused."""
    for value in ('"select a from " + x', '"select a from " + "t"'):
        src = _f(f"sql = {value}  # sink", "if False:", "    cur.execute(sql)")
        assert _ask(DEAD, B608, src) == CANNOT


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


# ------------------------------------------------------------------ fixed text that is not harmless

EVAL = ("semgrep", "crossguard.python.eval-exec", "CWE-95")
B102 = ("bandit", "B102", "CWE-78")
B307 = ("bandit", "B307", "CWE-78")
YAML = ("semgrep", "crossguard.python.yaml-load", "CWE-502")
SSRF = ("semgrep", "crossguard.python.ssrf", "CWE-918")
PATHS = ("semgrep", "crossguard.python.path-traversal", "CWE-22")
B605 = ("bandit", "B605", "CWE-78")

NOT_HARMLESS = {
    "code that reads a variable": (EVAL, _f('exec("import os; os.system(x)")  # sink')),
    "code in a name": (B102, _f('code = "y(x)"', "exec(code)  # sink")),
    "code that reads what it is given": (B307, _f('eval("eval(s)", {"s": x})  # sink')),
    "code that reads one name": (EVAL, _f('eval("x")  # sink')),
    "code that calls through attributes": (
        EVAL,
        _f("eval(\"''.__class__.__mro__[1].__subclasses__()\")  # sink"),
    ),
    "code that is no expression": (EVAL, _f('exec("a = 1")  # sink')),
    "a variable of the shell from outside": (
        SHELL,
        _f('subprocess.run("eval \\"$C\\"", shell=True, env={"C": x})  # sink'),
    ),
    "a variable of the shell set elsewhere": (
        SHELL,
        _f('os.system("echo $C")  # sink', top="import os"),
    ),
    "another command in the command": (
        SHELL,
        _f('os.system("echo `cat f`")  # sink', top="import os"),
    ),
    "a variable in one part of the command": (
        SHELL,
        _f('a = "$"', 'subprocess.run("echo " + a + "C", shell=True)  # sink'),
    ),
    "input for the shell": (SHELL, _f('subprocess.run("sh", shell=True, input=x)  # sink')),
    "a stream for the shell": (SHELL, _f('subprocess.run("sh", shell=True, stdin=x)  # sink')),
    "a pipe for the shell": (
        SHELL,
        _f('subprocess.Popen("sh", shell=True, stdin=subprocess.PIPE)  # sink'),
    ),
    "a directory from outside": (SHELL, _f('subprocess.run("make", shell=True, cwd=x)  # sink')),
    "a function run before the command": (
        SHELL,
        _f('subprocess.run("ls", shell=True, preexec_fn=x)  # sink'),
    ),
    "a pipe to write to": (B605, _f('os.popen("sh", "w")  # sink', top="import os")),
    "a program found through a path from outside": (
        B605,
        _f('os.putenv("PATH", x)', 'os.system("ls")  # sink', top="import os"),
    ),
    "a script another line writes": (B605, _f('os.system("sh job.sh")  # sink', top="import os")),
    "a program that is not on the list": (B603, _f('subprocess.run(["git", "status"])  # sink')),
    "a program of the working directory": (B603, _f('subprocess.run(["./ls"])  # sink')),
    "a file whose name is fixed, shown": (B605, _f('os.system("cat a")  # sink', top="import os")),
    "a pattern": (B605, _f('os.system("ls *")  # sink', top="import os")),
    "a pattern with one character": (B605, _f('os.system("ls ?")  # sink', top="import os")),
    "a set of characters": (B605, _f('os.system("ls [a]")  # sink', top="import os")),
    "a home directory": (B605, _f('os.system("ls ~")  # sink', top="import os")),
    "a second command": (B605, _f('os.system("ls; ls")  # sink', top="import os")),
    "a shell in a list": (B603, _f("subprocess.run(['sh', '-c', 'eval \"$C\"'])  # sink")),
    "a pattern in a list": (B603, _f('subprocess.run(["ls", "*"])  # sink')),
    "a program given by keyword": (
        B603,
        _f('subprocess.run(["ls"], executable="sh")  # sink'),
    ),
    "a statement that reads a variable of the session": (
        SQL,
        _f('cur.execute("prepare s " + "from @q")  # sink'),
    ),
    "a statement that calls a function": (SQL, _f('cur.execute("select run" + "()")  # sink')),
    "a statement with a placeholder and no value": (
        SQL,
        _f('cur.execute("select a from t where b = " + "%s")  # sink'),
    ),
    "a statement run by an execute of the file": (
        SQL,
        _f('cur.execute("select " + "1")  # sink') + "\n\ndef execute(q):\n    return q % x\n",
    ),
    "a statement run by an execute a pattern binds": (
        SQL,
        _f('cur.execute("select " + "1")  # sink')
        + "\n\nclass Db:\n    match run:\n        case execute:\n            pass\n",
    ),
    "a statement run by an execute of another module": (
        SQL,
        _f('cur.execute("select " + "1")  # sink')
        + "\n\nclass Db:\n    from app.fmt import run as execute\n",
    ),
    "a request with a header from outside": (
        SSRF,
        _f('requests.get("https://example.org", headers=x)  # sink', top="import requests"),
    ),
    "yaml that names a type": (
        YAML,
        _f('yaml.load("!!python/name:os.system")  # sink', top="import yaml"),
    ),
    "a request through a proxy from outside": (
        SSRF,
        _f('requests.get("https://example.org", proxies=x)  # sink', top="import requests"),
    ),
    "a request through a proxy set for the process": (
        SSRF,
        _f("os.environ.update(http_proxy=x)", 'requests.get("http://example.org")  # sink').replace(
            "import subprocess", "import os\nimport requests"
        ),
    ),
    "a file opened by a function from outside": (PATHS, _f('open("notes.txt", opener=x)  # sink')),
    "a statement whose value a wrapper may join": (
        SQL,
        _f('cur.execute("select a from t where b = \'%s\'" + "", x)  # sink'),
    ),
}


@pytest.mark.parametrize(("rule", "src"), list(NOT_HARMLESS.values()), ids=list(NOT_HARMLESS))
def test_fixed_text_that_can_still_do_something_with_an_input_is_not_confirmed(
    rule: tuple[str, str, str], src: str
) -> None:
    assert _ask(CONSTANT, rule, src) == CANNOT


HARMLESS = {
    "a command with fixed options": (
        SHELL,
        _f('subprocess.run("ls -l", shell=True, cwd="/srv", timeout=x, check=True)  # sink'),
    ),
    "a list with its program in a system directory": (
        B603,
        _f('subprocess.run(["/usr/bin/ls", "-l"], stdin=subprocess.DEVNULL)  # sink'),
    ),
    "arithmetic": (EVAL, _f('eval("(1 + 2) * 3")  # sink')),
    "a request with a value among its parameters": (
        SSRF,
        _f(
            'requests.get("https://example.org", params={"q": x}, timeout=3)  # sink',
            top="import requests",
        ),
    ),
    "a file with a mode": (PATHS, _f('open("notes.txt", "w", encoding="utf-8")  # sink')),
}


@pytest.mark.parametrize(("rule", "src"), list(HARMLESS.values()), ids=list(HARMLESS))
def test_fixed_text_with_harmless_options_is_confirmed(
    rule: tuple[str, str, str], src: str
) -> None:
    assert _ask(CONSTANT, rule, src) == CONFIRMED


# ------------------------------------------------------------------ is the value bound

BINDS = [
    "select a from t where b = %s",
    "select a from t where b = %(b)s and c in (%(c)s, %(d)s)",
    "select a from t where lower(b) = lower(?) limit ?",
    "select a, 'it''s' from t where b like :b -1",
    "insert into t (a, b) values (%s, %s)",
    "update t set a = :a, b = coalesce(:b, b) where c = :c::int;",
    "select a from t where b in (select c from u where d = ?) and e = 'x'",
    "INSERT INTO t (a, b) SELECT a, %s FROM u",
    "insert into t (a) values (%s) on conflict do nothing",
    "select t.a from t join u on t.i = u.i where u.b = ? and t.c > 1.5",
    "select a, count(*) from t where b = ? group by a order by a desc limit 5",
    "delete from t where a between ? and ?",
]
DOES_NOT_BIND = [
    "select a from t where b = '%s'",
    'select a from t where b = "?"',
    "select a from t where b = '' and c = 'x%(b)s'",
    "select a from t where b = '%s' and c = %s",
    "select evil . lower (%s)",
    "select evil. lower (%s)",
    "select a from t where b = ? and c = evil. d",
    'select "evil".lower(%s)',
    "select evil.lower(%s)",
    "select a from t where b = ? and c = evil .d",
    "insert into log exec run 1, ?",
    "select 1 as a exec run 1, ?",
    "select 1 execute run 1, ?",
    "select 1 call run 1, ?",
    "select 1\ndelete from t where a = ?",
    "select ? into outfile '/srv/x'",
    "select ? into x",
    "insert into t (a) values (?) on conflict do update set a = 1",
    "select a from %s",
    "select a from (%s) as t",
    'select "run_sql"(?)',
    "select [run_sql](?)",
    "select [dbo].[run_sql](?)",
    "select run$(%s)",
    "select r\u00fcn(%s)",
    "select run_sql(q) from (select ? as q) as t",
    "with a as (select %s as q) select query_to_xml(q) from a",
    "insert into t select run_sql(a) from u where b = ?",
    "insert into f(a) values (g(?))",
    "select (a)(?)",
    "replace into t values (?)",
    "select a from t join ? on 1 = 1",
    "insert into %s values (1)",
    "update ? set a = 1",
    "select a from t_%s",
    "select a from t where b = %s_x",
    "exec sp_executesql ?",
    "exec run @a = ?",
    "exec run a = ?",
    "execute immediate ?",
    "call run(?)",
    "do ?",
    "select * from dblink(%s, 'x')",
    "select query_to_xml(%s, true, true, '')",
    "select load_extension(?)",
    "select f(lower(?))",
    "select 1; select ?",
    "select a from t where b = ? -- '",
    "select a from t where b = /* ' */ ?",
    "select a from t where b = '\\' or c = ? or d = '",
    "select a from t where b = $$x$$ and c = ?",
    "select a from t where b = 'open and c = ?",
    "select a from t where b = {} and c = ?",
    "select a from t where b = %d and c = ?",
    "select a from t where b = 1",
    "select a from t where (b = ?",
    "",
]


@pytest.mark.parametrize("text", BINDS)
def test_a_placeholder_where_a_driver_binds_a_value_is_accepted(text: str) -> None:
    assert placeholders(text)
    assert _ask(QUERY, SQL, _f(f"cur.execute({text!r}, x)  # sink")) == CONFIRMED


@pytest.mark.parametrize("text", DOES_NOT_BIND)
def test_a_statement_that_may_not_bind_its_values_is_refused(text: str) -> None:
    assert not placeholders(text)
    for reason in (QUERY, CONSTANT):
        assert _ask(reason, SQL, _f(f"cur.execute({text!r}, x)  # sink")) == CANNOT


VALUE = 'cur.execute("select a from t where b = %s", {})  # sink'
NOT_BOUND = {
    "a value marked as sql": _f(
        VALUE.format("(AsIs(x),)"), top="from psycopg2.extensions import AsIs"
    ),
    "a call as a value": _f(VALUE.format("(y(x),)")),
    "a call inside a value": _f(VALUE.format("([y(x)],)")),
    "an expression as a value": _f(VALUE.format("(x + y,)")),
    "a class of the file that quotes itself": _f(VALUE.format("(x,)"))
    + "\n\nclass R:\n    def getquoted(self):\n        return self.s\n",
    "a class of the file that adapts itself": _f(VALUE.format("(x,)"))
    + "\n\nclass R:\n    def __conform__(self, p):\n        return self\n",
    "a wrapper imported under another name": _f(
        VALUE.format("(x,)"), top="from peewee import Raw as R"
    ),
    "an execute given to an object": _f(
        "db = types.SimpleNamespace(execute=run)", VALUE.format("(x,)").replace("cur.", "db.")
    ),
    "an execute in the names of a class": _f(
        'db = type("Db", (), {"execute": run})()', VALUE.format("(x,)").replace("cur.", "db.")
    ),
    "an execute under another name": _f("run = cur.execute", VALUE.format("(x,)")),
    "an execute a class pattern reads": _f(
        "match cur:", "    case Db(execute=e):", "        e(x)", VALUE.format("(x,)")
    ),
    "an encoder for a type of the file": _f("cur.encoders[str] = plain", VALUE.format("(x,)")),
    "a dumper for a type of the file": _f(
        "cur.adapters.register_dumper(str, D)", VALUE.format("(x,)")
    ),
    "an execute the file sets on a class": _f(VALUE.format("(x,)"))
    + "\n\nclass Db:\n    pass\n\n\nDb.execute = run\n",
    "an execute the file finds by name": _f(VALUE.format("(x,)"))
    + "\n\nclass Db:\n    def __getattr__(self, name):\n        return self.run\n",
    "a value marked as sql under another name": _f(
        VALUE.format("(plain(x),)"), top="from psycopg2.extensions import AsIs as plain"
    ),
    "a marked value in a name": _f("v = db.raw(x)", VALUE.format("(v,)")),
    "a marked value by keyword": _f(
        'cur.execute("select a from t where b = :b", params={"b": sql.Identifier(x)})  # sink'
    ),
    "a function execute of the file": _f(VALUE.format("(x,)"))
    + "\n\nclass Db:\n    def execute(self, q, a):\n        return self.run(q % a)\n",
}


@pytest.mark.parametrize("src", list(NOT_BOUND.values()), ids=list(NOT_BOUND))
def test_a_value_that_is_put_into_the_statement_as_it_is_is_refused(src: str) -> None:
    assert _ask(QUERY, SQL, src) == CANNOT


# ------------------------------------------------------------------ known gaps

GAPS = {
    "a variable changed through the frame by another module": (
        CONSTANT,
        SHELL,
        _f('cmd = "ls"', "note(x)", RUN, top="import subprocess\nfrom app.h import note"),
    ),
    "a wrapper of another module that formats its values in": (
        QUERY,
        SQL,
        _f(VALUE.format("(x,)"), top="from app.db import cur"),
    ),
    "a value another module marked as sql": (
        QUERY,
        SQL,
        _f("v = marked(x)", VALUE.format("(v,)"), top="from app.db import marked"),
    ),
}


@pytest.mark.xfail(
    strict=True,
    reason="known gap: what a function of another module does to a local variable, to a "
    "statement or to a value is not read",
)
@pytest.mark.parametrize(("reason", "rule", "src"), list(GAPS.values()), ids=list(GAPS))
def test_what_another_module_does_out_of_sight_is_not_confirmed(
    reason: ReasonCode, rule: tuple[str, str, str], src: str
) -> None:
    assert _ask(reason, rule, src) == CANNOT
