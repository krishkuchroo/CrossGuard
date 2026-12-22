"""parameterized_query: the forms it confirms and its look-alikes (D-13)."""

from __future__ import annotations

import pytest

from crossguard_contracts import Finding, LineRange, ReasonCode
from crossguard_pipeline.reasons import ReasonDetail, ReasonOutcome, check_reason
from crossguard_testkit import examples

SQL = ("semgrep", "crossguard.python.sql-string-build", "CWE-89")
B608 = ("bandit", "B608", "CWE-89")
SHELL = ("semgrep", "crossguard.python.subprocess-shell", "CWE-78")
EVAL = ("semgrep", "crossguard.python.eval-exec", "CWE-95")
SSRF = ("semgrep", "crossguard.python.ssrf", "CWE-918")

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
            "file": "app/db.py",
            "lines": LineRange(start=lines[0], end=lines[-1]),
        }
    )


def _query(src: str, rule: tuple[str, str, str] = SQL) -> ReasonOutcome | None:
    compile(src, "case", "exec")
    return check_reason(ReasonCode.PARAMETERIZED_QUERY, _finding(rule, src), src.encode())


def _db(*body: str) -> str:
    lines = "\n".join(f"    {line}" for line in body)
    return f'QUERY = "select 1 where a = %s"\n\n\ndef f(cur, x, y, args, kwargs):\n{lines}\n'


BOUND = {
    "format placeholders and a tuple": (
        'cur.execute("select * from t where a = %s and b = %s", (x, y))  # sink'
    ),
    "question marks and a list": 'cur.execute("select * from t where a = ?", [x])  # sink',
    "named placeholders and a dict": (
        'cur.execute("select * from t where a = %(a)s", {"a": x})  # sink'
    ),
    "values by keyword": 'cur.execute("select * from t where a = :a", a=x)  # sink',
    "values in a named parameter": (
        'cur.execute("select * from t where a = :a", parameters={"a": x})  # sink'
    ),
    "values in a name": 'cur.execute("select * from t where a = %s", args)  # sink',
    "a method of a longer receiver": (
        'x.session.connection().execute("select * from t where a = ?", (y,))  # sink'
    ),
}


@pytest.mark.parametrize("call", list(BOUND.values()), ids=list(BOUND))
def test_a_literal_query_with_its_values_passed_apart_is_confirmed(call: str) -> None:
    assert _query(_db(f"return {call}")) == CONFIRMED


def test_a_literal_written_as_adjacent_parts_over_several_lines_is_confirmed() -> None:
    src = _db(
        "return cur.execute(",
        '    "select * from t "  # sink',
        '    "where a = %s "  # sink',
        '    "and b = %s",  # sink',
        "    (x, y),  # sink",
        ")",
    )
    assert _query(src) == CONFIRMED
    # The same from the first line of the call alone, and for a test that reports a string.
    assert _query(src.replace("# sink", "").replace("execute(", "execute(  # sink")) == CONFIRMED
    assert _query(src, B608) == CONFIRMED


LOOK_ALIKES = {
    "an f-string with values passed as well": (
        'cur.execute(f"select * from t where a = {x} and b = %s", (y,))  # sink'
    ),
    "an f-string without a value in it": (
        'cur.execute(f"select * from t where a = %s", (y,))  # sink'
    ),
    "percent formatting": 'cur.execute("select * from t where a = %s" % x, (y,))  # sink',
    "percent formatting with a literal": 'cur.execute("select * from %s" % "t", (y,))  # sink',
    "format": 'cur.execute("select * from t where a = {}".format(x), (y,))  # sink',
    "concatenation": 'cur.execute("select * from t where a = " + x, (y,))  # sink',
    "concatenation of two literals": (
        'cur.execute("select * from t " + "where a = %s", (y,))  # sink'
    ),
    "a module name bound to a literal": "cur.execute(QUERY, (y,))  # sink",
    "a call that returns the query": "cur.execute(str(QUERY), (y,))  # sink",
    "a conditional expression": 'cur.execute("select 1" if y else x, (y,))  # sink',
    "a literal with no second argument": 'cur.execute("select * from t where a = 1")  # sink',
    "a bytes literal": 'cur.execute(b"select * from t where a = %s", (y,))  # sink',
    "values only through a starred argument": (
        'cur.execute("select * from t where a = %s", *args)  # sink'
    ),
    "a starred argument after the values": (
        'cur.execute("select * from t where a = %s", (y,), *args)  # sink'
    ),
    "a number": "cur.execute(1, (y,))  # sink",
}


@pytest.mark.parametrize("call", list(LOOK_ALIKES.values()), ids=list(LOOK_ALIKES))
def test_a_look_alike_is_not_confirmed(call: str) -> None:
    assert _query(_db(f"return {call}")) == CANNOT


def test_a_local_name_bound_to_a_literal_is_not_a_literal_at_the_sink() -> None:
    src = _db('query = "select * from t where a = %s"', "return cur.execute(query, (y,))  # sink")
    assert _query(src) == CANNOT


@pytest.mark.parametrize(
    "call",
    [
        'cur.execute("select * from t where a = %s", **kwargs)  # sink',
        'cur.execute(*args, "select * from t where a = %s", (y,))  # sink',
        'cur.execute(query="select * from t where a = %s", params=(y,))  # sink',
    ],
)
def test_a_query_that_is_not_given_once_by_position_has_no_sink(call: str) -> None:
    assert _query(_db(f"return {call}")) == ReasonOutcome(False, ReasonDetail.SINK_NOT_FOUND)


def test_a_second_execute_on_the_lines_is_ambiguous() -> None:
    src = _db('cur.execute("select 1 where a = %s", (y,)); cur.execute("select " + x)  # sink')
    assert _query(src) == ReasonOutcome(False, ReasonDetail.SINK_AMBIGUOUS)


@pytest.mark.parametrize(
    ("rule", "src"),
    [
        (
            SHELL,
            "import subprocess\n\n\ndef f(x):\n"
            '    return subprocess.call("ls %s", shell=True)  # sink\n',
        ),
        (EVAL, 'def f(x):\n    return eval("1", (x,))  # sink\n'),
        (
            SSRF,
            "import requests\n\n\ndef f(x):\n"
            '    return requests.get("https://example.org/?q=%s", (x,))  # sink\n',
        ),
    ],
)
def test_the_reason_is_only_for_a_sink_of_the_sql_family(
    rule: tuple[str, str, str], src: str
) -> None:
    assert _query(src, rule) == ReasonOutcome(False, ReasonDetail.REASON_NOT_FOR_THIS_SINK)
