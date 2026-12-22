"""unreachable_branch: the forms it confirms and its look-alikes (D-13)."""

from __future__ import annotations

import pytest

from crossguard_contracts import Finding, LineRange, ReasonCode
from crossguard_pipeline.reasons import ReasonDetail, ReasonOutcome, check_reason
from crossguard_testkit import examples

SHELL = ("semgrep", "crossguard.python.subprocess-shell", "CWE-78")
EVAL = ("semgrep", "crossguard.python.eval-exec", "CWE-95")
SQL = ("semgrep", "crossguard.python.sql-string-build", "CWE-89")

CONFIRMED = ReasonOutcome(True, None)
CANNOT = ReasonOutcome(False, ReasonDetail.CANNOT_CONFIRM)
SINK = "subprocess.call(x, shell=True)  # sink"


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


def _unreachable(src: str, rule: tuple[str, str, str] = SHELL) -> ReasonOutcome | None:
    compile(src, "case", "exec")
    return check_reason(ReasonCode.UNREACHABLE_BRANCH, _finding(rule, src), src.encode())


def _fn(*body: str) -> str:
    lines = "\n".join(f"    {line}" for line in body)
    return (
        "import subprocess\nfrom typing import TYPE_CHECKING\n\nDEBUG = False\n\n\n"
        f"def f(x, y):\n{lines}\n"
    )


@pytest.mark.parametrize("test", ["False", "0", "None", '""', "0.0", "''", "0x0"])
def test_the_body_of_a_branch_whose_test_is_a_false_literal_is_confirmed(test: str) -> None:
    assert _unreachable(_fn(f"if {test}:", f"    {SINK}")) == CONFIRMED
    assert _unreachable(_fn(f"while {test}:", f"    {SINK}")) == CONFIRMED
    in_expression = f"return (subprocess.call(x, shell=True) if {test} else y)  # sink"
    assert _unreachable(_fn(in_expression)) == CONFIRMED


@pytest.mark.parametrize("test", ["True", "1", "2.5", "1e3", "0x10"])
def test_the_else_of_a_branch_whose_test_is_a_true_literal_is_confirmed(test: str) -> None:
    assert _unreachable(_fn(f"if {test}:", "    pass", "else:", f"    {SINK}")) == CONFIRMED
    assert _unreachable(_fn(f"while {test}:", "    y()", "else:", f"    {SINK}")) == CONFIRMED
    in_expression = f"return (y if {test} else subprocess.call(x, shell=True))  # sink"
    assert _unreachable(_fn(in_expression)) == CONFIRMED


BELOW = {
    "under more statements": _fn(
        "if False:",
        "    for item in y:",
        "        try:",
        "            with item:",
        f"                {SINK}",
        "        finally:",
        "            pass",
    ),
    "in a function defined there": _fn("if 0:", "    def g():", f"        return {SINK}"),
    "in a class defined there": _fn(
        "if None:", "    class K:", "        def m(self):", f"            return {SINK}"
    ),
    "in a lambda made there": _fn(
        "if False:", "    g = lambda: subprocess.call(x, shell=True)  # sink"
    ),
    "in the else of a live branch inside it": _fn(
        "while 0:", "    if y:", "        pass", "    else:", f"        {SINK}"
    ),
    "in the test of a branch inside it": _fn(
        "if False:", "    if subprocess.call(x, shell=True):  # sink", "        pass"
    ),
    "in an argument of a call inside it": _fn(
        "if False:", "    print(y(subprocess.call(x, shell=True)))  # sink"
    ),
    "at module level": f"import subprocess\n\nx = 1\nif False:\n    {SINK}\n",
    "in a class body": f"import subprocess\n\n\nclass K:\n    if 0:\n        {SINK}\n",
    "in an elif whose own test is false": _fn("if y:", "    pass", "elif False:", f"    {SINK}"),
    "after an else of a true test, deeper": _fn(
        "if True:", "    pass", "else:", "    if y:", f"        {SINK}"
    ),
}


@pytest.mark.parametrize("src", list(BELOW.values()), ids=list(BELOW))
def test_a_sink_at_any_depth_below_such_a_branch_is_confirmed(src: str) -> None:
    assert _unreachable(src) == CONFIRMED


def test_the_form_is_confirmed_at_other_families() -> None:
    assert _unreachable("def f(x):\n    if False:\n        eval(x)  # sink\n", EVAL) == CONFIRMED
    sql = 'def f(cur, x):\n    while 0:\n        cur.execute("select " + x)  # sink\n'
    assert _unreachable(sql, SQL) == CONFIRMED


LOOK_ALIKES = {
    "not True": _fn("if not True:", f"    {SINK}"),
    "a flag of the module": _fn("if DEBUG:", f"    {SINK}"),
    "TYPE_CHECKING": _fn("if TYPE_CHECKING:", f"    {SINK}"),
    "__debug__": _fn("if __debug__:", f"    {SINK}"),
    "a local bound to False": _fn("flag = False", "if flag:", f"    {SINK}"),
    "the else of if False": _fn("if False:", "    pass", "else:", f"    {SINK}"),
    "the elif after if False": _fn("if False:", "    pass", "elif y:", f"    {SINK}"),
    "the body of if True": _fn("if True:", f"    {SINK}"),
    "the body of while True": _fn("while True:", f"    {SINK}"),
    "the else of while False": _fn("while False:", "    pass", "else:", f"    {SINK}"),
    "the else of an expression whose test is false": _fn(
        "return (y if False else subprocess.call(x, shell=True))  # sink"
    ),
    "the body of an expression whose test is true": _fn(
        "return (subprocess.call(x, shell=True) if True else y)  # sink"
    ),
    "the test itself": _fn("if False and subprocess.call(x, shell=True):  # sink", "    pass"),
    "the test of a loop": _fn("while 0 or subprocess.call(x, shell=True):  # sink", "    pass"),
    "a short circuit outside any if": _fn(
        "return False and subprocess.call(x, shell=True)  # sink"
    ),
    "a return before the sink": _fn("return y", SINK),
    "an assert before the sink": _fn("assert False", SINK),
    "a raise before the sink": _fn("raise SystemExit", SINK),
    "after a dead branch, not in it": _fn("if False:", "    pass", SINK),
    "a comparison of literals": _fn("if 0 == 1:", f"    {SINK}"),
    "an empty tuple": _fn("if ():", f"    {SINK}"),
    "empty bytes": _fn('if b"":', f"    {SINK}"),
    "an empty list": _fn("if []:", f"    {SINK}"),
    "a negated number": _fn("if -0:", f"    {SINK}"),
    "a complex zero": _fn("if 0j:", f"    {SINK}"),
    "a string that is not empty, in its body": _fn('if "0":', f"    {SINK}"),
    "the else of a string that is not empty": _fn('if "x":', "    pass", "else:", f"    {SINK}"),
    "the else of an ellipsis": _fn("if ...:", "    pass", "else:", f"    {SINK}"),
    "a loop over nothing": _fn("for item in ():", f"    {SINK}"),
    "an except branch": _fn("try:", "    pass", "except OSError:", f"    {SINK}"),
    "a match on a literal": _fn("match False:", "    case True:", f"        {SINK}"),
    "a function defined outside and called in the branch": _fn(
        "def g():", f"    return {SINK}", "if False:", "    g()"
    ),
}


@pytest.mark.parametrize("src", list(LOOK_ALIKES.values()), ids=list(LOOK_ALIKES))
def test_a_look_alike_is_not_confirmed(src: str) -> None:
    assert _unreachable(src) == CANNOT


def test_a_live_call_next_to_the_dead_one_makes_the_sink_ambiguous() -> None:
    src = _fn(
        "if False: subprocess.call(x, shell=True)  # sink",
        "subprocess.call(y, shell=True)  # sink",
    )
    assert _unreachable(src) == ReasonOutcome(False, ReasonDetail.SINK_AMBIGUOUS)
    one_line = _fn("subprocess.call(y, shell=True) if y else (0 if True else 1)  # sink")
    assert _unreachable(one_line) == CANNOT
