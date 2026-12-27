"""constant_input: the forms it confirms and its look-alikes (D-13)."""

from __future__ import annotations

import pytest

from crossguard_contracts import Finding, LineRange, ReasonCode
from crossguard_pipeline.reasons import ReasonDetail, ReasonOutcome, check_reason
from crossguard_testkit import examples

SHELL = ("semgrep", "crossguard.python.subprocess-shell", "CWE-78")
B603 = ("bandit", "B603", "CWE-78")
EVAL = ("semgrep", "crossguard.python.eval-exec", "CWE-95")
SQL = ("semgrep", "crossguard.python.sql-string-build", "CWE-89")
PATH = ("semgrep", "crossguard.python.path-traversal", "CWE-22")
SSRF = ("semgrep", "crossguard.python.ssrf", "CWE-918")
PICKLE = ("semgrep", "crossguard.python.pickle-deserialisation", "CWE-502")
YAML = ("bandit", "B506", "CWE-20")

CONFIRMED = ReasonOutcome(True, None)
CANNOT = ReasonOutcome(False, ReasonDetail.CANNOT_CONFIRM)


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
            "file": "app/mod.py",
            "lines": LineRange(start=lines[0], end=lines[-1]),
        }
    )


def _constant(src: str, rule: tuple[str, str, str] = SHELL) -> ReasonOutcome | None:
    return check_reason(ReasonCode.CONSTANT_INPUT, _finding(rule, src), src.encode())


def _shell(*body: str, head: str = "def f(x, y='-l'):") -> str:
    lines = "\n".join(f"    {line}" for line in body)
    return f"import subprocess\n\nCMDS = ['ls']\nTOP = 'ls'\n\n\n{head}\n{lines}\n"


LITERALS = [
    '"ls -l"',
    '"ls " "-l"',
    '"ls " + "-l"',
    '"ls " + "-l" + " " + "/tmp"',
    '"ls %s" % "-l"',
    '"ls %s %d" % ("-l", 3)',
    '"ls {}".format("-l")',
    '"ls {} {flag}".format("-a", flag="-l")',
    "f\"ls {'-l'}\"",
    "f\"ls {'-l':>{4}} {3:02d}\"",
    '" ".join(["ls", "-l"])',
    '" ".join(("ls", "-l"))',
    '" ".join(["ls", "-" + "l"]) + " /tmp"',
    '["ls", "-l"]',
    '("ls", "-l")',
    '["ls", "-" + "l", "%s" % "x"]',
]


@pytest.mark.parametrize("argument", LITERALS)
def test_an_argument_built_from_literals_is_confirmed(argument: str) -> None:
    assert _constant(_shell(f"return subprocess.call({argument}, shell=True)  # sink")) == CONFIRMED
    # The same at module level and inside a lambda: no name is read.
    top = f"import subprocess\n\nsubprocess.call({argument}, shell=True)  # sink\n"
    assert _constant(top) == CONFIRMED
    inner = _shell(f"return lambda: subprocess.call({argument}, shell=True)  # sink")
    assert _constant(inner) == CONFIRMED


BOUND_ONCE = [
    'cmd = "ls -l"',
    'cmd: str = "ls -l"',
    'cmd = "ls " + "-l"',
    'cmd = "ls %s" % "-l"',
    'cmd = "ls {}".format("-l")',
    "cmd = f\"ls {'-l'}\"",
    'cmd = " ".join(["ls", "-l"])',
]


@pytest.mark.parametrize("binding", BOUND_ONCE)
def test_a_name_bound_once_before_the_sink_to_a_string_form_is_confirmed(binding: str) -> None:
    src = _shell(binding, "print(x)", "return subprocess.call(cmd, shell=True)  # sink")
    assert _constant(src) == CONFIRMED
    nested = _shell(
        binding, "if x:", "    while y:", "        subprocess.call(cmd, shell=True)  # sink"
    )
    assert _constant(nested) == CONFIRMED


def test_the_confirmed_forms_hold_at_the_families_that_have_one() -> None:
    cases = {
        EVAL: 'def f():\n    return eval("1 + 1")  # sink\n',
        SQL: 'def f(cur):\n    return cur.execute("select 1")  # sink\n',
        PATH: 'def f():\n    return open("notes.txt")  # sink\n',
        SSRF: (
            "import requests\n\n\ndef f():\n"
            '    return requests.get("https://example.org")  # sink\n'
        ),
        B603: 'import subprocess\n\n\ndef f():\n    return subprocess.run(["ls", "-l"])  # sink\n',
    }
    for rule, src in cases.items():
        assert _constant(src, rule) == CONFIRMED, rule


def test_yaml_can_name_what_it_makes_and_is_never_confirmed_for_being_fixed() -> None:
    src = 'import yaml\n\n\ndef f():\n    return yaml.load("a: 1")  # sink\n'
    assert _constant(src, YAML) == CANNOT


def test_bytes_to_unpickle_are_a_program_and_never_confirmed() -> None:
    src = 'import pickle\n\n\ndef f():\n    return pickle.loads(b"\\x80\\x04N.")  # sink\n'
    assert _constant(src, PICKLE) == CANNOT


CALL = "subprocess.call(cmd, shell=True)  # sink"

LOOK_ALIKES = {
    "a parameter": _shell("return subprocess.call(x, shell=True)  # sink"),
    "a parameter with a literal default": _shell("return subprocess.call(y, shell=True)  # sink"),
    "a keyword-only parameter": _shell(CALL, head="def f(x, *, cmd='ls'):"),
    "a starred parameter": _shell(CALL, head="def f(x, *cmd):"),
    "a second binding in a branch": _shell('cmd = "ls"', "if x:", "    cmd = x", CALL),
    "a second binding after the sink": _shell(
        'cmd = "ls"', "while x:", f"    {CALL}", "    cmd = x"
    ),
    "an augmented assignment": _shell('cmd = "ls "', "cmd += x", CALL),
    "a global declaration": _shell("global cmd", 'cmd = "ls"', CALL),
    "a global declaration in a nested function": _shell(
        'cmd = "ls"', "def g():", "    global cmd", "g()", CALL
    ),
    "a nonlocal declaration in a nested function": _shell(
        'cmd = "ls"', "def g():", "    nonlocal cmd", "    cmd = x", "g()", CALL
    ),
    "a loop variable": _shell('for cmd in ("ls", x):', f"    {CALL}"),
    "a binding and a loop variable": _shell('cmd = "ls"', "for cmd in x:", "    pass", CALL),
    "a comprehension variable": _shell('cmd = "ls"', "ys = [cmd for cmd in x]", CALL),
    "a walrus": _shell('if (cmd := "ls"):', f"    {CALL}"),
    "a binding and a walrus": _shell('cmd = "ls"', "print(cmd := x)", CALL),
    "a with target": _shell("with open(x) as cmd:", f"    {CALL}"),
    "an except name": _shell(
        'cmd = "ls"', "try:", "    pass", "except OSError as cmd:", "    pass", CALL
    ),
    "an import of the name": _shell('cmd = "ls"', "import cmd", CALL),
    "a nested function of the name": _shell('cmd = "ls"', "def cmd():", "    pass", CALL),
    "a match capture": _shell('cmd = "ls"', "match x:", "    case cmd:", "        pass", CALL),
    "a del of the name": _shell('cmd = "ls"', "if x:", "    del cmd", CALL),
    "a binding inside an if": _shell("if x:", '    cmd = "ls"', CALL),
    "a binding inside a try": _shell("try:", '    cmd = "ls"', "finally:", "    pass", CALL),
    "a binding after the sink": _shell(CALL, 'cmd = "ls"'),
    "a binding in the sink's own statement": _shell(f'(cmd := "ls"), {CALL}'),
    "tuple unpacking": _shell('cmd, other = "ls", x', CALL),
    "two targets": _shell('cmd = other = "ls"', CALL),
    "a name bound only at module level": _shell("return subprocess.call(TOP, shell=True)  # sink"),
    "a name bound once to a list literal": _shell('cmd = ["ls"]', "cmd.append(x)", CALL),
    "a name bound once to a tuple literal": _shell('cmd = ("ls", "-l")', CALL),
    "a name bound to another name": _shell("cmd = x", CALL),
    "an annotation without a value": _shell("cmd: str", CALL),
    "an f-string that holds a name": _shell(
        'return subprocess.call(f"ls {x}", shell=True)  # sink'
    ),
    "an f-string with a name in its format": _shell(
        "return subprocess.call(f\"ls {'a':{x}}\", shell=True)  # sink"
    ),
    "format with a name": _shell('return subprocess.call("ls {}".format(x), shell=True)  # sink'),
    "format with a starred argument": _shell(
        'return subprocess.call("ls {}".format(*x), shell=True)  # sink'
    ),
    "format with a ** argument": _shell(
        'return subprocess.call("ls {a}".format(**x), shell=True)  # sink'
    ),
    "format on a name": _shell('return subprocess.call(TOP.format("a"), shell=True)  # sink'),
    "percent with a name": _shell('return subprocess.call("ls %s" % x, shell=True)  # sink'),
    "percent with a tuple holding a name": _shell(
        'return subprocess.call("ls %s %s" % ("-l", x), shell=True)  # sink'
    ),
    "percent on a name": _shell('return subprocess.call(TOP % "a", shell=True)  # sink'),
    "a literal concatenated with a call": _shell(
        'return subprocess.call("ls " + str(x), shell=True)  # sink'
    ),
    "a literal concatenated with a name": _shell(
        'return subprocess.call("ls " + x, shell=True)  # sink'
    ),
    "a join over a name": _shell('return subprocess.call(" ".join(x), shell=True)  # sink'),
    "a join over a list holding a name": _shell(
        'return subprocess.call(" ".join(["ls", x]), shell=True)  # sink'
    ),
    "a join over a starred list": _shell(
        'return subprocess.call(" ".join(["ls", *x]), shell=True)  # sink'
    ),
    "a join on a name": _shell('return subprocess.call(TOP.join(["a", "b"]), shell=True)  # sink'),
    "another method of a literal": _shell(
        'return subprocess.call("ls".replace("l", x), shell=True)  # sink'
    ),
    "a list holding a name": _shell('return subprocess.call(["ls", x], shell=True)  # sink'),
    "a list with a starred element": _shell(
        'return subprocess.call(["ls", *x], shell=True)  # sink'
    ),
    "a conditional expression": _shell(
        'return subprocess.call("ls" if x else "ps", shell=True)  # sink'
    ),
    "an attribute": _shell("return subprocess.call(x.cmd, shell=True)  # sink"),
    "a subscript": _shell("return subprocess.call(CMDS[0], shell=True)  # sink"),
    "a number": _shell("return subprocess.call(3, shell=True)  # sink"),
    "a sink in a nested function using the outer name": _shell(
        'cmd = "ls"', "def g():", f"    {CALL}", "return g"
    ),
    "a sink in a lambda using the outer name": _shell(
        'cmd = "ls"', "return lambda: subprocess.call(cmd, shell=True)  # sink"
    ),
    "a sink in a comprehension using the outer name": _shell(
        'cmd = "ls"', "return [subprocess.call(cmd, shell=True) for _ in x]  # sink"
    ),
    "a sink in a class body using the outer name": _shell(
        'cmd = "ls"', "class K:", f"    y = {CALL}"
    ),
    "a sink in a default using the outer name": _shell(
        'cmd = "ls"', "def g(y=subprocess.call(cmd, shell=True)):  # sink", "    pass"
    ),
    "a sink at module level using a name": (
        'import subprocess\n\ncmd = "ls"\nsubprocess.call(cmd, shell=True)  # sink\n'
    ),
    "a private name another spelling rebinds": (
        "import subprocess\n\n\nclass K:\n    def f(self, x):\n"
        '        __cmd = "ls"\n        _K__cmd = x\n'
        "        return subprocess.call(__cmd, shell=True)  # sink\n"
    ),
    "another program by keyword": _shell(
        'return subprocess.call("ls", shell=True, executable=x)  # sink'
    ),
    "another program by position": _shell(
        'return subprocess.Popen("ls", 0, x, shell=True)  # sink'
    ),
}


@pytest.mark.parametrize("src", list(LOOK_ALIKES.values()), ids=list(LOOK_ALIKES))
def test_a_look_alike_is_not_confirmed(src: str) -> None:
    compile(src, "look-alike", "exec")  # the case is Python, so the answer is the checker's
    assert _constant(src) == CANNOT


def test_a_deep_concatenation_is_not_confirmed_and_a_shallow_one_is() -> None:
    deep = " + ".join(['"a"'] * 5000)
    assert _constant(_shell(f"return subprocess.call({deep}, shell=True)  # sink")) == CANNOT
    shallow = " + ".join(['"ls "', *['"a"'] * 150])
    assert _constant(_shell(f"return subprocess.call({shallow}, shell=True)  # sink")) == CONFIRMED
