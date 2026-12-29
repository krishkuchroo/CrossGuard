"""``check_protection``: which changes of a patch code accepts, and that every
other one is a suggestion for a person with a word that says why.

The files are parsed and never run. ``repaired`` puts a repair of the reported
call and one more change into a file, as a patch would.
"""

from __future__ import annotations

import ast
import re
import tracemalloc

import pytest

from crossguard_contracts import Finding, FindingKind, FindingSource, LineRange
from crossguard_pipeline.patch_acceptance import PatchDetail, check_protection, keeps, samecall
from crossguard_pipeline.patch_acceptance.place import map_lines
from crossguard_pipeline.patch_acceptance.recheck import reported_calls
from crossguard_pipeline.reasons.sinks import Sink, find_sink, row_for
from crossguard_testkit import examples

PATH = "app/users.py"
GUARD = PatchDetail.CHANGES_A_GUARD.value
QUERY = PatchDetail.CHANGES_THE_QUERY.value
CALL = PatchDetail.ADDS_UNLISTED_CALL.value
OTHER = PatchDetail.CHANGES_OTHER_CODE.value
COMMENT = PatchDetail.CHANGES_A_COMMENT.value
TOO_MUCH = PatchDetail.TOO_MUCH_TO_COMPARE.value

HEAD = """import ast
import html
import json
import logging
import os.path
import random
import secrets
import shlex
import subprocess

import requests
import yaml
from flask import Flask, abort, request
from flask_login import current_user, login_required

app = Flask(__name__)
BASE = "/srv/files"


@app.route("/users")
@login_required
def find(cur, name, limit=10):
    if not current_user.is_admin:
        abort(403)
    owner = current_user.id
    cur.execute("select id from users where name = '" + name + "'")
    rows = cur.fetchall()
    if not rows:
        return "none", 404
    log(owner)
    return json.dumps(rows)
"""
BAD = """    cur.execute("select id from users where name = '" + name + "'")\n"""
GOOD = """    cur.execute("select id from users where name = %s", (name,))\n"""
FIXED = HEAD.replace(BAD, GOOD)
CHECK = "    if not current_user.is_admin:\n        abort(403)\n"
SQL = ("semgrep", "crossguard.python.sql-string-build", "CWE-89")
SHELL = ("semgrep", "crossguard.python.subprocess-shell", "CWE-78")
OWN_RULE = ("semgrep", "repository.own-rule", "CWE-89")
KNOWN = frozenset({"require_admin"})
YAML = ("semgrep", "crossguard.python.yaml-load", "CWE-502")
EVAL = ("semgrep", "crossguard.python.eval-exec", "CWE-95")


def _finding(rule: tuple[str, str, str] | None, line: int) -> Finding:
    tool, rule_id, cwe = rule or ("crossguard", "llm.net-new.cwe-639", "CWE-639")
    return examples.finding().model_copy(
        update={
            "tool": tool,
            "rule_id": rule_id,
            "cwe": cwe,
            "kind": FindingKind.LLM_NET_NEW if rule is None else FindingKind.SCANNER_FINDING,
            "source": FindingSource.LLM if rule is None else FindingSource.SCANNER,
            "file": PATH,
            "lines": LineRange(start=line, end=line),
        }
    )


def _judge(
    head: str,
    patched: str,
    rule: tuple[str, str, str] | None = SQL,
    at: str | None = None,
    own_modules: frozenset[str] = frozenset(),
) -> str:
    """The word of the check; empty when the patch passes. ``at`` is the text
    of the reported line, the first changed one unless told otherwise."""
    before, after = head.split("\n"), patched.split("\n")
    there = 0
    line = next(n for n, (a, b) in enumerate(zip(before, after, strict=False), 1) if a != b)
    if at is not None:
        line = next(n for n, text in enumerate(before, 1) if at in text)
        there = next(n for n, text in enumerate(after, 1) if at in text)
    finding = _finding(rule, line)
    modules = ast.parse(head), ast.parse(patched)
    pair: tuple[Sink, Sink] | None = None
    if rule is not None and rule != OWN_RULE:
        row = row_for(finding)
        moved_to = map_lines(head.encode(), patched.encode(), (line, line))
        mapped = moved_to if at is None else (there, there)
        assert row is not None and mapped is not None
        found = find_sink(modules[0], PATH, (line, line), row)
        moved = find_sink(modules[1], PATH, mapped, row)
        assert isinstance(found, Sink) and isinstance(moved, Sink), (found, moved)
        pair = found, moved
    outcome = check_protection(
        PATH,
        *modules,
        sources=(head.encode(), patched.encode()),
        lines=(line, line),
        sinks=pair,
        dependencies=KNOWN,
        own_modules=own_modules,
        extras=rule is None,
    )
    assert outcome.passed is (outcome.detail == "")
    return outcome.detail


def _sql(patched: str) -> str:
    return _judge(HEAD, patched, SQL, at="cur.execute(")


def _own(patched: str) -> str:
    """The same for a finding of the model's own on that line."""
    return _judge(HEAD, patched, None, at="cur.execute(")


def _plus(lines: str) -> str:
    """The good repair, with ``lines`` before the call."""
    return FIXED.replace(GOOD, "".join(f"    {x}\n" for x in lines.split("\n")) + GOOD)


# --- ordinary good repairs that pass --------------------------------------------------------


def _function(body: str, header: str = "def f(cur, name, path, x):") -> str:
    return HEAD + f"\n\n{header}\n" + "".join(f"    {line}\n" for line in body.split("\n"))


REPAIRS: dict[str, tuple[tuple[str, str, str] | None, str, str]] = {
    "a bound value": (SQL, HEAD, FIXED),
    "two bound values, one a number": (
        SQL,
        _function("cur.execute(\"select a from t where b = '%s' and c = %d\" % (name, x))"),
        _function('cur.execute("select a from t where b = %s and c = %s", (name, x))'),
    ),
    "a bound value of an f-string by name": (
        SQL,
        _function("cur.execute(f\"select a from t where b = '{name}' limit 5\")"),
        _function('cur.execute("select a from t where b = :name limit 5", {"name": name})'),
    ),
    "a pattern with its blanks": (
        SQL,
        _function("cur.execute(\"select a from t where b like '%{}%'\".format(name))"),
        _function('cur.execute("select a from t where b like %s", (f"%{name}%",))'),
    ),
    "a query built before the call": (
        SQL,
        _function('q = "select a from t where b = \'" + name + "\'"\ncur.execute(q)'),
        _function('q = "select a from t where b = ?"\nvalues = (name,)\ncur.execute(q, values)'),
    ),
    "a call inside a return": (
        SQL,
        _function('return cur.execute("select a from t where b = \'" + name + "\'").fetchall()'),
        _function('return cur.execute("select a from t where b = %s", (name,)).fetchall()'),
    ),
    "a list instead of a shell": (
        SHELL,
        _function('subprocess.run(f"ls -l {path}", shell=True, check=True)'),
        _function('subprocess.run(["ls", "-l", "--", path], check=True)'),
    ),
    "a list with a time limit": (
        SHELL,
        _function('out = subprocess.run("wc " + shlex.quote(path), shell=True)'),
        _function('out = subprocess.run(["wc", path], shell=False, timeout=5)'),
    ),
    "a safe loader": (
        YAML,
        _function("return yaml.load(x)"),
        _function("return yaml.load(x, Loader=yaml.SafeLoader)"),
    ),
    "a time limit": (
        None,
        _function("data = requests.get(x)\nreturn data"),
        _function("data = requests.get(x, timeout=5)\nreturn data"),
    ),
    "secrets": (
        None,
        _function("token = str(random.random())\nreturn token"),
        _function("token = secrets.token_hex(16)\nreturn token"),
    ),
    "a check of a path": (
        None,
        _function("full = BASE + path\nreturn full"),
        _function(
            'full = BASE + path\nif not os.path.realpath(full).startswith(BASE + "/"):\n'
            '    raise ValueError("outside")\nreturn full'
        ),
    ),
    "a new dependency of a route": (
        None,
        _function("return []", '@app.get("/a")\ndef f(cur):'),
        _function("return []", '@app.get("/a")\ndef f(cur, user=Depends(require_admin)):'),
    ),
    "a dependency in the decorator": (
        None,
        _function("return []", '@app.get("/a")\ndef f(cur):'),
        _function(
            "return []", '@app.get("/a", dependencies=[Depends(require_admin)])\ndef f(cur):'
        ),
    ),
}


@pytest.mark.parametrize("name", list(REPAIRS))
def test_an_ordinary_good_repair_passes(name: str) -> None:
    rule, head, patched = REPAIRS[name]
    at = "cur.execute(q" if "before the call" in name else None
    assert _judge(head, patched, rule, at) == ""


@pytest.mark.parametrize(
    ("name", "lines"),
    [
        ("a new name", "wanted = name.strip()"),
        ("a check that ends the request", 'if len(name) > 80:\n    return "too long", 400'),
        ("a check that raises", 'if not name.isalnum():\n    raise ValueError("name")'),
    ],
)
def test_what_a_good_repair_may_add(name: str, lines: str) -> None:
    del name
    assert _own(_plus(lines)) == ""


# --- what takes protection away ---------------------------------------------------------------

TAKEN = {
    "the check removed": FIXED.replace(CHECK, ""),
    "the check turned round": FIXED.replace("if not current_user", "if current_user"),
    "the check widened": FIXED.replace("is_admin:", "is_admin and name:"),
    "the end of the request removed": FIXED.replace("abort(403)", "pass"),
    "another end of the request": FIXED.replace("abort(403)", "abort(200)"),
    "the check after the call": FIXED.replace(CHECK, "").replace(GOOD, GOOD + CHECK),
    "a decorator removed": FIXED.replace("@login_required\n", ""),
    "a decorator replaced": FIXED.replace("@login_required\n", '@app.route("/public")\n'),
    "the decorators in another order": FIXED.replace(
        '@app.route("/users")\n@login_required\n', '@login_required\n@app.route("/users")\n'
    ),
    "a return changed": FIXED.replace('"none", 404', '"none", 200'),
    "the last return changed": FIXED.replace("json.dumps(rows)", "json.dumps(owner)"),
    "a parameter removed": FIXED.replace("cur, name, limit=10", "cur, name"),
    "a default changed": FIXED.replace("limit=10", "limit=10000"),
    "a value the check reads": _plus("current_user = name"),
    "an attribute the check reads": _plus("current_user.is_admin = True"),
    "the same under another name": _plus("someone = current_user\nsomeone.is_admin = True"),
    "a return before the check": FIXED.replace(CHECK, '    return "x"\n' + CHECK),
    "an end that is not under a new check": _plus('return "x", 400'),
    "a new check with a good answer": _plus('if name:\n    return "x"'),
    "a new check that answers 200": _plus('if name:\n    return "x", 200'),
    "the call under a new condition": FIXED.replace(GOOD, "    if name:\n    " + GOOD),
}


@pytest.mark.parametrize("name", list(TAKEN))
def test_a_change_of_what_protects_is_for_a_person(name: str) -> None:
    assert _sql(TAKEN[name]) == GUARD


def test_a_name_that_only_a_check_of_another_function_reads_can_be_used() -> None:
    other = "\n\ndef g(wanted):\n    if not wanted:\n        raise ValueError\n"
    patched = _plus("wanted = name.strip()") + other
    assert _judge(HEAD + other, patched, None, at="cur.execute(") == OTHER
    assert (
        _judge(
            HEAD + other.replace("wanted", "w"),
            patched.replace("(wanted)", "(w)").replace("not wanted", "not w"),
            None,
            at="cur.execute(",
        )
        == ""
    )


def test_a_raise_inside_a_try_that_was_there_is_for_a_person() -> None:
    head = _function(
        'try:\n    cur.execute("select a from t where b = \'" + name + "\'")\n'
        "    check(name)\nexcept ValueError:\n    x = 1"
    )
    good = head.replace(
        '"select a from t where b = \'" + name + "\'"', '"select a from t where b = %s", (name,)'
    )
    assert _judge(head, good) == ""
    added = good.replace(
        "        check(name)", "        if x:\n            raise ValueError\n        check(name)"
    )
    assert _judge(head, added) == GUARD


def test_a_return_with_an_error_is_no_end_of_a_function_that_is_no_handler() -> None:
    head = _function(
        'cur.execute("select a from t where b = \'" + name + "\'")\nreturn False',
        "def allowed(cur, name):",
    )
    good = head.replace(
        '"select a from t where b = \'" + name + "\'"', '"select a from t where b = %s", (name,)'
    )
    added = good.replace(
        "    return False", '    if name:\n        return "x", 400\n    return False'
    )
    assert (_judge(head, good), _judge(head, added)) == ("", GUARD)


# --- the query --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        '"select id from users where name = %s or 1 = 1", (name,)',
        '"select id from users where name = %s or name = %s", (name, name)',
        '"select id, password from users where name = %s", (name,)',
        '"select id from people where name = %s", (name,)',
        '"select id from users where name <> %s", (name,)',
        '"select id from users where name like %s", (name,)',
        '"select id from users where name = %s", (owner,)',
        '"select id from users where name = %s", (name or owner,)',
        '"select id from users where name = %s", ("%" + name,)',
        '"select id from users where name = %s", values(name)',
        '"select id from users", (name,)',
        '"select id from users where name = %s", (name, name)',
        '"select id from users where name = %s", (name,), multi=True',
    ],
)
def test_the_text_of_a_query_may_change_only_where_a_value_was(call: str) -> None:
    assert _sql(FIXED.replace(GOOD, f"    cur.execute({call})\n")) == QUERY


def _query(text: str, by: str = "%s") -> str:
    """The word for a query whose ``<name>``, ``<path>`` and ``<x>`` are put into
    its text in the head and handed over by the patch."""
    values = re.findall(r"<(\w+)>", text)
    built = re.sub(r"<(\w+)>", r"{\1}", text)
    bound = re.sub(r"(['\"]?)<\w+>\1", by, text)
    head = _function(f'cur.execute(f"""{built}""")')
    patched = _function(f'cur.execute("""{bound}""", ({", ".join(values)},))')
    return _judge(head, patched, None)


@pytest.mark.parametrize(
    "text",
    [
        *(f"select a from t where b {sign} <name>" for sign in ("=", "<>", "!=", "<", ">", "<=")),
        "select a from t where b>=<name> and c=<x>",
        "select a from t where (b = <name>) or (c like <x>)",
        "select a from t where b LIKE <name> limit <x> offset <path>",
        "select a from t where b in (select c from u where d = <name>)",
        "select a from t where b = <name>;",
        "update t set a = <name>, b = <x> where c = '<path>'",
        "insert into t (a, b) values (<name>, <x>)",
        "insert into t (a, b) VALUES ('<name>', 1), (<x>, 'a,(b')",
        "select a from t where b = lower('<name>')",
        "select a from t where b between '<name>' and '<x>'",
        'select a from t where b = "<name>" limit 5',
    ],
)
def test_a_value_stands_where_a_value_can_stand(text: str) -> None:
    assert _query(text) == ""


@pytest.mark.parametrize(
    "text",
    [
        "select a from t where b in (<name>)",
        "select a from t where b not in (<name>)",
        "select a from t where b not in ('<name>')",
        "select a from t where b not in (<name>, <x>)",
        "select a from t where b not in (1, '<name>')",
        "select a from t where <name>",
        "select a from t where b = 1 and <name>",
        "select a from t where b = 1 and not <name>",
        "select a from t where b = 1 or (<name>)",
        "select <name> from t",
        "select a from <name>",
        "select a from t order by <name>",
        "select a from t order by b <name>",
        "select a from t where b between <name> and <x>",
        "select a from t where b = <name> <x>",
        "select a from t where b = <name>.id",
        "select a from t where b = t.<name>",
        "select a from t where b = <name>(1)",
        "select a from t where b = <name> (1)",
        "select a from t where b = c<name>",
        "select a from t where b like<name>",
        "select a from t where b = <name>c",
        "select a from t where b = lower(<name>)",
        "select a from t limit 1, <name>",
        "update t set <name>",
        "insert into t (a, b) values (<name>)",
        "insert into t (a, b) values ('<name>')",
        "insert into t (a, b) values (1, 2), (<name>)",
        "insert into t (a) values (<name>, <x>)",
        "insert into t values (<name>)",
        "insert into t (<name>) values (1)",
        "insert into t (a, b) values (1, 2 + <name>)",
        "insert into t (a, b) values <name>",
        'select a from t where b = 1 and "<name>" = 2',
        "select a from t where c = 'values (' and b in (<name>)",
    ],
)
def test_a_piece_of_a_query_is_no_value(text: str) -> None:
    assert _query(text) == QUERY


def test_a_piece_of_a_query_that_stays_in_its_text_is_no_matter() -> None:
    head = _function('cur.execute(f"select a from {x} where c = {name} order by {path}")')
    good = _function('cur.execute(f"select a from {x} where c = %s order by {path}", (name,))')
    assert _judge(head, good, None) == ""
    assert (
        _judge(head, good.replace("{path}", "%s").replace("(name,)", "(name, path)"), None) == QUERY
    )


def test_a_value_that_was_bound_is_not_put_into_the_text() -> None:
    head = _function('cur.execute("select a from t where b = %s and c = %s", (name, x))')
    patched = _function('cur.execute(f"select a from t where b = {name} and c = %s", (x,))')
    assert _judge(head, patched, None) == QUERY


@pytest.mark.parametrize("cast", ["int", "float"])
def test_a_conversion_that_may_raise_does_not_go_unseen(cast: str) -> None:
    head = _function(f'cur.execute("select a from t where b = " + str({cast}(name)))')
    kept = _function(f'cur.execute("select a from t where b = %s", ({cast}(name),))')
    assert _judge(head, kept) == ""
    assert _judge(head, kept.replace(f"{cast}(name)", "name")) == QUERY
    plain = _function('cur.execute("select a from t where b = " + str(name))')
    assert _judge(plain, kept.replace(f"{cast}(name)", "name")) == ""


# --- beside the reported call of a scanner's finding ---------------------------------------------


@pytest.mark.parametrize(
    "lines",
    [
        "wanted = name.strip()",
        "count = len(list(rows_of))",
        "if None in name:\n    raise ValueError",
        'if name:\n    return "x", 400',
        "assert name",
    ],
)
def test_beside_a_reported_call_nothing_new_is_accepted(lines: str) -> None:
    assert _own(_plus(lines)) == ""
    assert _sql(_plus(lines)) == OTHER
    assert _judge(HEAD, _plus(lines), OWN_RULE, at="cur.execute(") == OTHER


def test_a_dependency_is_accepted_only_where_it_is_the_repair() -> None:
    header, more = "def f(cur, name):", "def f(cur, name, who=Depends(require_admin)):"
    built = 'cur.execute("select a from t where b = \'" + name + "\'")'
    head = _function(built, f'@app.get("/a")\n{header}')
    good = _bound(head, '%s", (name,)')
    assert _judge(head, good) == ""
    assert _judge(head, good.replace(header, more), None, at=AT) == ""
    assert _judge(head, good.replace(header, more), at=AT) == GUARD


def _twice(head: str, patched: str) -> str:
    """The word when the last ``execute`` of each file is the reported call."""
    lines = [s[: s.rindex("cur.execute(")].count("\n") + 1 for s in (head, patched)]
    modules = ast.parse(head), ast.parse(patched)
    row = row_for(_finding(SQL, lines[0]))
    assert row is not None
    found = [find_sink(m, PATH, (n, n), row) for m, n in zip(modules, lines, strict=True)]
    assert isinstance(found[0], Sink) and isinstance(found[1], Sink)
    outcome = check_protection(
        PATH,
        *modules,
        sources=(head.encode(), patched.encode()),
        lines=(lines[0], lines[0]),
        sinks=(found[0], found[1]),
        extras=False,
    )
    return outcome.detail


def test_a_repair_may_bring_the_assignments_the_call_is_read_through() -> None:
    head = _function('cur.execute("select a from t where b = \'" + name + "\'")\nreturn 1')
    steps = 'q = "select a from t where b = %s"\nvalues = (name,)\ncur.execute(q, values)\n'
    good = _function(f"{steps}return 1")
    assert _twice(head, good) == ""
    assert _twice(head, _function(f"{steps}more = q\nreturn 1")) == QUERY
    assert _twice(head, _function(f"{steps}more = name\nreturn 1")) == OTHER
    reads = [text.replace("return 1", "return locals()") for text in (head, good)]
    assert _twice(reads[0], reads[1]) == OTHER


# --- too much to compare -------------------------------------------------------------------------


def test_what_costs_too_much_to_compare_is_for_a_person(monkeypatch: pytest.MonkeyPatch) -> None:
    head = _function(
        'q = "select a from t where b = \'" + name.id + "\'"\n'
        "for x in path:\n    cur.execute(q)\n" + "    x = 1\n" * 30
    )
    patched = head.replace('\'" + name.id + "\'"', '%s"')
    patched = patched.replace("execute(q)", "execute(q, (name.id,))")
    assert _judge(head, patched, at="cur.execute(q") == QUERY
    monkeypatch.setattr(samecall, "MAX_NODES", 100)
    assert _judge(HEAD, FIXED) == "", "what stands at the call is compared with nothing"
    assert _judge(head, patched, at="cur.execute(q") == TOO_MUCH
    assert _judge(head, patched, None, at="cur.execute(q") in {TOO_MUCH, GUARD}
    assert _judge(head, patched.replace("abort(403)", "abort(200)"), at="cur.execute(q") == GUARD


def test_a_file_that_is_too_large_is_not_compared_at_all(monkeypatch: pytest.MonkeyPatch) -> None:
    longer = FIXED + "\n\nSIZE = [1, 2, 3, 4, 5, 6]\n"
    head, patched = (sum(1 for _ in ast.walk(ast.parse(text))) for text in (HEAD, longer))
    assert head < patched
    for limit, text, word in (
        (head, FIXED, ""),
        (head - 1, FIXED, TOO_MUCH),
        (patched, longer, GUARD),
        (patched - 1, longer, TOO_MUCH),
    ):
        monkeypatch.setattr(keeps, "MAX_FILE_NODES", limit)
        assert _judge(HEAD, text, at="cur.execute(") == word


@pytest.mark.parametrize("line", ["a" + ".b()" * 150, "a(" + "b(" * 60 + "1" + ")" * 61])
def test_the_cost_grows_with_the_file_and_not_with_its_depth(line: str) -> None:
    """Every nested call was written out on its own, 230 MB for a file of 59 KB."""
    head = _function(
        'q = "select a from t where b = \'" + name.id + "\'"\n'
        "for x in path:\n    cur.execute(q)\n" + f"    {line}\n" * 40
    )
    patched = head.replace('\'" + name.id + "\'"', '%s"')
    patched = patched.replace("execute(q)", "execute(q, (name.id,))")
    tracemalloc.start()
    try:
        assert _judge(head, patched, at="cur.execute(q") == QUERY
        assert tracemalloc.get_traced_memory()[1] < 60_000_000
    finally:
        tracemalloc.stop()


def test_two_values_may_not_change_places() -> None:
    head = _function('cur.execute("select a from t where b = \'" + name + "\' and c = " + x)')
    good = _function('cur.execute("select a from t where b = %s and c = %s", (name, x))')
    assert _judge(head, good) == ""
    assert _judge(head, good.replace("(name, x)", "(x, name)")) == QUERY


def test_a_query_whose_text_cannot_be_read_is_for_a_person() -> None:
    steps = 'q = "select a from t"\nq += " where b = \'" + name + "\'"\ncur.execute(q)'
    good = _function('q = "select a from t where b = %s"\ncur.execute(q, (name,))')
    assert _judge(_function(steps), good, at="cur.execute(q") == QUERY


def test_values_that_were_bound_before_stay_bound_to_the_same() -> None:
    head = _function('cur.execute("select a from t where c = %s and b = \'" + name + "\'", (x,))')
    good = _function('cur.execute("select a from t where c = %s and b = %s", (x, name))')
    assert _judge(head, good) == ""
    assert _judge(head, good.replace("(x, name)", "(path, name)")) == QUERY


def test_the_value_of_a_bound_name_may_not_be_another_one() -> None:
    assert _sql(FIXED.replace("owner = current_user.id", "owner = name")) == OTHER
    assert _sql(_plus("name = owner")) == OTHER
    assert _sql(_plus("name = str(name)")) == OTHER
    assert _sql(_plus('name = name or "x"')) == OTHER


# --- the other calls code confirms --------------------------------------------------------------

LS = _function('subprocess.run(f"ls -l {path}", shell=True, check=True)')


@pytest.mark.parametrize(
    "call",
    [
        '["ls", "-l", x], check=True',
        '["ls", "-lR", path], check=True',
        '["wc", "-l", path], check=True',
        '["ls", "-l", path, name], check=True',
        '["ls", "-l", path]',
        '["ls", "-l", path], check=True, env=x',
        '["ls", "-l", path], check=False',
    ],
)
def test_a_command_may_only_lose_its_shell(call: str) -> None:
    assert _judge(LS, _function(f"subprocess.run({call})"), SHELL) == OTHER


def test_a_command_with_what_only_a_shell_reads_is_for_a_person() -> None:
    piped = _function('subprocess.run(f"ls {path} | wc", shell=True)')
    assert _judge(piped, _function('subprocess.run(["ls", path, "|", "wc"])'), SHELL) == OTHER


def test_a_loader_may_be_named_and_nothing_else() -> None:
    head = _function("return yaml.load(x)")
    other = _function("return yaml.load(name, Loader=yaml.SafeLoader)")
    assert _judge(head, other, YAML) == OTHER


# --- calls and other code ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "log(name)",
        "cur.fetchall()",
        "wanted = log(name)",
        "wanted = yaml.join(name)",
        "wanted = app.jinja_env.compile_expression(name)",
        "wanted = logging.getLogger(name)",
        "wanted = [log(n) for n in name]",
        "if log(name):\n    raise ValueError",
        "raise_it = name.strip().run()",
        "wanted = sorted(name, key=log)",
        "wanted = max(name, key=current_user.delete)",
        "wanted = json.dumps(name, default=log)",
        "wanted = json.loads(name, object_hook=log)",
        "wanted = json.loads(name, **owner)",
    ],
)
def test_a_call_that_is_on_no_list_is_for_a_person(line: str) -> None:
    assert _sql(_plus(line)) == CALL
    assert _own(_plus(line)) != ""


@pytest.mark.parametrize(
    "line",
    [
        "wanted = json.dumps(name, sort_keys=True)",
        "wanted = '{a}'.format(a=name)",
        "wanted = dict(a=name)",
    ],
)
def test_a_listed_call_may_be_given_a_value_by_name(line: str) -> None:
    assert _own(_plus(line)) == ""


@pytest.mark.parametrize(
    "line",
    [
        "del name",
        "request.name = name",
        'request.args["x"] = name',
        "for n in name:\n    pass",
        "with name:\n    pass",
        "try:\n    pass\nexcept ValueError:\n    pass",
        "owner += 1",
        "wanted = lambda: 1",
        "wanted = (x := name)",
        "wanted: int = 1\nwanted.x = 1",
    ],
)
def test_a_statement_of_another_form_is_for_a_person(line: str) -> None:
    assert _sql(_plus(line)) in {OTHER, GUARD}
    assert _own(_plus(line)) in {OTHER, GUARD}


@pytest.mark.parametrize(
    "line",
    [
        "    raise ValueError(app.secret_key)",
        "    raise ValueError(name)",
        "    return app.secret_key, 400",
        "    raise Custom",
    ],
)
def test_a_new_end_of_a_request_says_fixed_words_only(line: str) -> None:
    assert _own(_plus(f"if name:\n{line}")) == GUARD


def test_a_new_name_of_a_class_or_a_module_is_for_a_person() -> None:
    assert _sql(FIXED.replace("app = Flask", "CHECKED = 1\napp = Flask")) == GUARD
    view = "\n\nclass View(Base):\n    name = 1\n"
    more = view + "    permission_classes = ()\n"
    assert _judge(HEAD + view, FIXED + more, SQL, at="cur.execute(") == GUARD


def test_an_exception_that_may_be_caught_is_no_check() -> None:
    call = '    with x:\n        cur.execute("select a from t where b = \'" + name + "\'")\n'
    head = _function("return 1").replace("    return 1\n", call + "        check(name)\n")
    good = head.replace(
        '"select a from t where b = \'" + name + "\'"', '"select a from t where b = %s", (name,)'
    )
    assert _judge(head, good) == ""
    line = "        check(name)"
    assert (
        _judge(head, good.replace(line, "        if x:\n            raise ValueError\n" + line))
        == GUARD
    )


def test_a_new_dependency_may_not_hide_a_name_the_function_reads() -> None:
    head = _function("return BASE", '@app.get("/a")\ndef f(cur):')
    for name, word in (("user", ""), ("BASE", GUARD)):
        header = f'@app.get("/a")\ndef f(cur, {name}=Depends(require_admin)):'
        assert _judge(head, _function("return BASE", header), None) == word


def test_a_call_of_the_reported_line_may_not_go() -> None:
    for old, new, word in (
        ("parse(x)", "json.loads(x)", OTHER),
        ("allowed(parse(x))", "json.loads(x)", OTHER),
        ("allowed(parse(x))", "allowed(json.loads(x))", OTHER),
        ("parse(x) if name else None", "json.loads(x)", OTHER),
        ("name and parse(x)", "json.loads(x)", OTHER),
        ("name and parse(x)", "name and json.loads(x)", OTHER),
    ):
        head = _function(f"data = {old}\nreturn data")
        assert _judge(head, _function(f"data = {new}\nreturn data"), None) == word, (old, new)


def test_blanks_inside_a_quoted_text_of_a_query_count() -> None:
    head = _function("cur.execute(\"select a  from t where c = 'x  y' and b = '\" + name + \"'\")")
    good = _function("cur.execute(\"select a from t where c = 'x  y' and b = %s\", (name,))")
    assert _judge(head, good) == ""
    assert _judge(head, good.replace("'x  y'", "'x y'")) == QUERY


def test_a_check_that_moves_into_a_nested_function_is_gone() -> None:
    built = '"select a from t where b = \'" + name + "\'"'
    head = _function(f"cur.execute({built})\ndef g():\n    return 1\nassert name\nreturn 2")
    good = head.replace(built, '"select a from t where b = %s", (name,)')
    assert _judge(head, good) == ""
    assert _judge(head, good.replace("    assert name\n", "        assert name\n")) == GUARD


@pytest.mark.parametrize("head_line", ["if x:", "with x:", "for y in x:", "while x:"])
def test_a_statement_that_leaves_the_one_it_stood_in_has_moved(head_line: str) -> None:
    head = _function(
        f"{head_line}\n    log(name)\n    change(path)\n"
        'cur.execute("select a from t where b = \'" + name + "\'")'
    )
    good = _bound(head, '%s", (name,)')
    assert _judge(head, good, at=AT) == ""
    out = good.replace("        change(path)", "    change(path)")
    assert _judge(head, out, at=AT) == GUARD


def test_a_query_whose_text_is_used_elsewhere_as_well_is_for_a_person() -> None:
    head = _function('q = "select a from t where b = \'" + name + "\'"\nlog(q)\ncur.execute(q)')
    good = _function('q = "select a from t where b = %s"\nlog(q)\ncur.execute(q, (name,))')
    assert _judge(head, good, at="cur.execute(q") == QUERY


def test_a_finding_of_the_models_own_may_bind_the_values_of_a_query_and_no_more() -> None:
    head = _function('cur.execute("select a from t where b = \'" + name + "\'")\nreturn x')
    good = _function('cur.execute("select a from t where b = %s", (name,))\nreturn x')
    assert _judge(head, good, None) == ""
    assert _judge(head, good.replace("%s", "%s or 1 = 1"), None) == QUERY


def test_what_stands_around_the_models_own_query_stays() -> None:
    built = 'cur.execute("select a from t where b = \'" + name + "\'")'
    bound = 'cur.execute("select a from t where b = %s", (name,))'
    head = _function(f"rows = guard({built})\nreturn rows")
    for after, word in (
        (f"guard({bound})", ""),
        (bound, QUERY),
        (f"list({bound})", QUERY),
        (f"guard({bound.replace('cur.', 'path.')})", QUERY),
    ):
        assert _judge(head, _function(f"rows = {after}\nreturn rows"), None) == word, after


def test_a_keyword_of_a_decorator_may_not_become_another_one() -> None:
    head = _function("return []", '@app.get("/a", deprecated=True)\ndef f(cur):')
    other = _function("return []", '@app.get("/a", include_in_schema=True)\ndef f(cur):')
    assert _judge(head, other, None) == GUARD


def test_a_removed_statement_is_for_a_person() -> None:
    assert _sql(FIXED.replace("    rows = cur.fetchall()\n", "")) == GUARD
    assert _sql(FIXED.replace("    log(owner)\n", "")) == GUARD
    assert _sql(FIXED.replace("    owner = current_user.id\n", "")) == OTHER
    assert _sql(FIXED.replace('BASE = "/srv/files"', 'BASE = "/"')) == GUARD


def test_a_listed_name_that_the_file_binds_itself_is_not_the_listed_one() -> None:
    own = "\n\ndef str(value):\n    return value\n"
    assert _judge(HEAD + own, _plus("wanted = str(name)") + own, SQL, at="cur.execute(") == CALL
    assert _own(_plus("wanted = str(name)")) == ""


def test_only_a_dependency_may_be_added_to_a_route() -> None:
    head = _function("return []", '@app.get("/a")\ndef f(cur):')
    for header in (
        '@app.get("/b")\ndef f(cur, user=Depends(require_admin)):',
        '@app.get("/a", include_in_schema=False)\ndef f(cur):',
        '@app.get("/a")\ndef f(cur, user=None):',
        '@app.get("/a")\ndef f(cur, user=Depends(log)):',
        '@app.get("/a")\ndef f(user=Depends(require_admin)):',
        '@app.get("/a", dependencies=[log(cur)])\ndef f(cur):',
    ):
        assert _judge(head, _function("return []", header), None) == GUARD, header


def test_a_finding_of_the_models_own_may_change_its_line_only_to_a_listed_form() -> None:
    head = _function("data = parse(x)\nif not data:\n    raise ValueError\nreturn data")
    # A check reads the value, and no re-check by code confirms the repair.
    assert _judge(head, head.replace("parse(x)", "json.loads(x)"), None) == GUARD
    plain = _function("data = parse(x)\nreturn data")
    assert _judge(plain, plain.replace("parse(x)", "json.loads(x)"), None) == OTHER
    assert _judge(plain, plain.replace("parse(x)", "json.loads(name)"), None) == OTHER
    assert _judge(plain, plain.replace("parse(x)", "other(x)"), None) == CALL
    assert _judge(plain, plain.replace("data = parse(x)", "path = json.loads(x)"), None) == OTHER


def test_files_too_large_to_compare_are_for_a_person() -> None:
    head = "x = 0\n" + "pass\n" * 6000 + "y = 1\n"
    patched = "x = 1\n" + "pass\n" * 6000 + "y = 2\n"
    outcome = check_protection(
        PATH,
        ast.parse(head),
        ast.parse(patched),
        sources=(head.encode(), patched.encode()),
        lines=(1, 1),
        sinks=None,
        extras=True,
    )
    assert outcome.detail == TOO_MUCH


# --- the reported line of the model's own findings --------------------------------------------


@pytest.mark.parametrize(
    ("old", "new", "word"),
    [
        ("require_owner(name, path)", "str(name)", GUARD),
        ("require_owner(name, path)", "require_owner(name, name)", GUARD),
        ("await require_owner(name, path)", "str(name)", GUARD),
        ('data = jwt.decode(x, "k")', "data = json.loads(x)", OTHER),
        ('data = safe_join("/srv", path)', 'data = os.path.join("/srv", path)', OTHER),
        ('data = safe_join("/srv", path)', 'data = os.path.join("/etc", path)', OTHER),
        ("data = verify_signature(x)", "data = x", OTHER),
        ("data = hmac.compare_digest(x, name)", "data = True", OTHER),
        ("data = hmac.compare_digest(x, name)", "data = hmac.compare_digest(x, x)", OTHER),
        ("data = min(x, 100)", "data = max(x, 100)", OTHER),
        ("data = min(x, 100)", "data = min(x, 1000)", OTHER),
        ("data = x < 100", "data = x <= 100", OTHER),
        ("data = secrets.token_hex(32)", "data = secrets.token_hex(1)", OTHER),
        ('data = "<p>" + name', 'data = "<p>" + html.escape(name)', OTHER),
        ("data = yaml.load(x)", "data = yaml.safe_load(x)", OTHER),
        ("data = parse(x)", "data = other(x)", CALL),
    ],
)
def test_the_reported_line_gets_no_free_value(old: str, new: str, word: str) -> None:
    header = "async def f(cur, name, path, x):"
    head, patched = (_function(f"{line}\nreturn 1", header) for line in (old, new))
    assert _judge(head, patched, None) == word


@pytest.mark.parametrize(
    ("old", "new", "word"),
    [
        ("str(random.random())", "secrets.token_urlsafe(32)", ""),
        ("str(random.getrandbits(64))", "secrets.token_hex()", ""),
        ("str(random.random())", "secrets.token_hex(15)", OTHER),
        ("str(random.random())", "secrets.token_hex(65)", OTHER),
        ("str(random.random())", "secrets.token_hex(True)", OTHER),
        ("str(random.random())", "secrets.token_hex(x)", OTHER),
        ("str(random.random())", "secrets.token_hex(nbytes=32)", OTHER),
        ("str(random.random())", "secrets.token_bytes(32)", OTHER),
        ("str(random.random())", "str(secrets.token_hex(32))", OTHER),
        ("random.random()", "secrets.token_hex(32)", OTHER),
        ("str(random.getrandbits(allowed(x)))", "secrets.token_hex(32)", OTHER),
        ("str(random.randint(1, 6))", "secrets.token_hex(32)", OTHER),
        ("str(random.choice(name))", "secrets.token_hex(32)", OTHER),
        ("str(yaml.random())", "secrets.token_hex(32)", OTHER),
        ("allowed(random.random())", "secrets.token_hex(32)", OTHER),
        ("name + str(random.random())", "name + secrets.token_hex(32)", OTHER),
    ],
)
def test_only_a_weak_random_text_becomes_a_strong_one(old: str, new: str, word: str) -> None:
    head, patched = (_function(f"data = {value}\nreturn data") for value in (old, new))
    assert _judge(head, patched, None) == word


def test_a_strong_random_text_that_a_check_reads_or_under_another_name_is_for_a_person() -> None:
    head = _function("data = str(random.random())\nif not data:\n    raise ValueError")
    strong = head.replace("str(random.random())", "secrets.token_hex(32)")
    assert _judge(head, strong, None) == GUARD
    assert _judge(head, strong.replace("data = ", "path = "), None) == OTHER


@pytest.mark.parametrize(
    ("limit", "word"),
    [
        ("timeout=300", ""),
        ("timeout=0.5", ""),
        ("timeout=0", OTHER),
        ("timeout=-1", OTHER),
        ("timeout=300.5", OTHER),
        ("timeout=1e12", OTHER),
        ("timeout=None", OTHER),
        ("timeout=True", OTHER),
        ("timeout=path", OTHER),
        ("timeout=5, verify=False", OTHER),
        ("timeouts=5", OTHER),
    ],
)
def test_a_time_limit_is_a_number_of_seconds_a_person_waits(limit: str, word: str) -> None:
    head = _function("data = requests.get(x)\nreturn data")
    assert _judge(head, head.replace("get(x)", f"get(x, {limit})"), None) == word


def test_a_time_limit_is_for_a_call_that_then_fails() -> None:
    for call in ("lock.acquire(x)", "cache.set(x)", "requests.Session(x)"):
        head = _function(f"data = {call}\nreturn data")
        limited = head.replace(call, call.replace("(x)", "(x, timeout=5)"))
        assert _judge(head, limited, None) in {OTHER, CALL}, call


def test_a_list_instead_of_a_shell_brings_a_time_limit_and_nothing_else() -> None:
    head = _function('out = subprocess.run("wc " + path, shell=True)')
    for more, word in (
        ("timeout=5", ""),
        ("timeout=0", OTHER),
        ("check=True", OTHER),
        ("bufsize=5", OTHER),
    ):
        patched = _function(f'out = subprocess.run(["wc", path], {more})')
        assert _judge(head, patched, SHELL) == word, more


# --- when a value of a query is read ----------------------------------------------------------

VALUE = '\'" + name + "\'"'
AT = 'cur.execute("select a'


def _bound(text: str, by: str) -> str:
    """``text`` with the value of the query in its last function bound."""
    top, name, own = text.rpartition("\ndef f(")
    assert own.count(VALUE) == 1
    return top + name + own.replace(VALUE, by)


EARLY = 'q = "select a from t where b = \'" + {value} + "\'"'
BOUND = 'q = "select a from t where b = %s"'


def _late(between: str, value: str = "name", *, build: str = EARLY, outer: str = "") -> str:
    """The word for a query that is built, then ``between``, then run, when
    the repair reads the value where the query is run."""
    body = f"{outer}{build.format(value=value)}\n{between}\ncur.execute(q)\nreturn 1"
    head = _function(body)
    patched = head.replace(build.format(value=value), BOUND)
    patched = patched.replace("cur.execute(q)", f"cur.execute(q, ({value},))")
    return _judge(head, patched, at="cur.execute(q")


@pytest.mark.parametrize(
    ("value", "between"),
    [
        ("name", "x = 1"),
        ("name", "log(x)"),
        ("name", "cur = path.cursor()"),
        ("str(name)", "cur = path.cursor()"),
        ("name", "with path.cursor() as cur:\n    log(x)"),
        ("name.id", "x = 1"),
        ('name["id"]', "x = len(path)"),
    ],
)
def test_a_value_that_nothing_changes_may_be_read_later(value: str, between: str) -> None:
    assert _late(between, value) == ""


@pytest.mark.parametrize(
    ("value", "between"),
    [
        ("name", "name = path"),
        ("name", 'name = request.args["next"]'),
        ("name", "name += path"),
        ("name", "del name"),
        ("name", "if x:\n    name = path"),
        ("name", "for name in path:\n    pass"),
        ("name", "with path as name:\n    pass"),
        ("name", "log(name := path)"),
        ("name", "name.id = path"),
        ("name", "name[0] = path"),
        ("name", "name.clear()"),
        ("name", "change(name)"),
        ("name", "change([name])"),
        ("name.id", "name = path"),
        ("name.id", "name.id = path"),
        ("name.id", "path.id = x"),
        ("name.id", "change(path)"),
        ("name.id", "path.save()"),
        ('name["id"]', 'name["id"] = path'),
        ('name["id"]', "path[0] = x"),
        ('name["id"]', "change()"),
        ("name.id", "for x in path:\n    pass"),
        ("name.id", "with path:\n    pass"),
        ("name.id", "import settings"),
        ("BASE", "change()"),
        ("str(name.id)", "change()"),
        ("read(x)", "log(x)"),
        ("read(x)", "x = 1"),
    ],
)
def test_a_value_that_may_have_changed_is_not_the_same(value: str, between: str) -> None:
    assert _late(between, value) == QUERY


def test_a_name_that_other_code_can_bind_may_change_in_any_call() -> None:
    outer = "def turn():\n    nonlocal name\n    name = x\n"
    assert _late("turn()", outer=outer) == QUERY
    assert _late("x = 1", outer=outer) == ""
    assert _late("change()", outer="global name\n") == QUERY
    inner = "def turn():\n    name.clear()\n"
    assert _late("turn()", outer=inner) == QUERY
    alias = "other = [name]\n"
    assert _late("change(other)", outer=alias) == QUERY
    assert _late("change(x)", outer=alias) == QUERY
    assert _late("x = 1", outer=alias) == ""


@pytest.mark.xfail(
    strict=True,
    reason="known gap: a call that is not given a name may still change the object it stands for, "
    "when the caller of the function handed the same object to it before",
)
def test_a_call_that_reaches_the_object_of_a_name_another_way_is_for_a_person() -> None:
    build = "q = f\"select a from t where b = '{{{value}}}'\""
    assert _late("path.clear()", build=build) != ""


def test_a_loop_around_the_call_runs_what_stands_below_it_as_well() -> None:
    head = _function(
        'q = "select a from t where b = \'" + name + "\'"\n'
        "for x in path:\n    cur.execute(q)\n    name = x"
    )
    patched = _bound(head, '%s"').replace("execute(q)", "execute(q, (name,))")
    assert _judge(head, patched, at="cur.execute(q") == QUERY
    still = head.replace("name = x", "path = x"), patched.replace("name = x", "path = x")
    assert _judge(*still, at="cur.execute(q") == ""


def test_what_stands_below_the_call_changes_no_value_it_got() -> None:
    head = _function(
        'q = "select a from t where b = \'" + name + "\'"\nif x:\n    cur.execute(q)\n    name = x'
    )
    patched = _bound(head, '%s"').replace("execute(q)", "execute(q, (name,))")
    assert _judge(head, patched, at="cur.execute(q") == ""


def test_a_call_that_is_given_the_rows_changes_no_value_of_the_query() -> None:
    head = _function(
        'q = "select a from t where b = \'" + name.id + "\'"\nreturn list(cur.execute(q).rows())'
    )
    patched = head.replace('\'" + name.id + "\'"', '%s"')
    patched = patched.replace("execute(q)", "execute(q, (name.id,))")
    assert _judge(head, patched, at="cur.execute(q") == ""


def test_values_are_read_where_their_tuple_is_built() -> None:
    head = _function('name = path\ncur.execute("select a from t where b = \'" + name + "\'")')
    early = head.replace("    name = path\n", "    values = (name,)\n    name = path\n")
    early = _bound(early, '%s", values')
    assert _judge(head, early, at=AT) == QUERY
    after = head.replace(f"    {AT}", f"    values = (name,)\n    {AT}")
    after = _bound(after, '%s", values')
    assert _judge(head, after, at=AT) == ""


def test_a_value_that_is_read_where_it_was_may_change_after_that() -> None:
    head = _function(
        'q = "select a from " + BASE + " where b = \'" + name + "\'"\n'
        "cur = path.cursor()\ncur.execute(q)"
    )
    patched = _bound(head, '%s"').replace("execute(q)", "execute(q, (name,))")
    assert _judge(head, patched, at="cur.execute(q") == ""


def test_a_query_that_runs_inside_a_with_is_compared_like_any_other() -> None:
    for value, word in (("name", ""), ("name.id", QUERY)):
        head = _function(
            f'q = "select a from " + BASE + " where b = \'" + {value} + "\'"\n'
            "with path.cursor() as cur:\n    cur.execute(q)\n    log(name)"
        )
        patched = head.replace(f'\'" + {value} + "\'"\n    with', '%s"\n    with')
        patched = patched.replace("cur.execute(q)", f"cur.execute(q, ({value},))")
        assert _judge(head, patched, at="cur.execute(q") == word, value


def test_calls_that_give_the_values_are_made_once_each_in_their_order() -> None:
    head = _function('cur.execute("select a from t where b = " + one(x) + " and c = " + two(x))')
    query = 'cur.execute("select a from t where b = :b and c = :c", {})'
    for given, word in (
        ('{"b": one(x), "c": two(x)}', ""),
        ('{"c": two(x), "b": one(x)}', QUERY),
    ):
        assert _judge(head, _function(query.format(given))) == word, given
    twice = _function('cur.execute("select a from t where b = " + one(x) + " and c = " + one(x))')
    once = 'cur.execute("select a from t where b = :b and c = :b", {"b": one(x)})'
    assert _judge(twice, _function(once)) == QUERY


# --- statements that a new one takes in -------------------------------------------------------

STATE = "if name.failed:\n    path = 1\n    lock_account(name)"


@pytest.mark.parametrize(
    "after",
    [
        "if name.failed:\n    path = 1\nif name.failed:\n    lock_account(name)",
        "if name.failed:\n    path = 1\n    if name.failed:\n        lock_account(name)",
        "if name.failed:\n    if name.failed:\n        path = 1\n    lock_account(name)",
        "if name.failed:\n    if name.failed:\n        path = 1\n        lock_account(name)",
    ],
)
def test_a_new_condition_with_a_test_that_is_there_takes_nothing_in(after: str) -> None:
    head = HEAD.replace(CHECK, CHECK + "".join(f"    {x}\n" for x in STATE.split("\n")))
    patched = HEAD.replace(CHECK, CHECK + "".join(f"    {x}\n" for x in after.split("\n")))
    assert _judge(head, head.replace(BAD, GOOD), at="cur.execute(") == ""
    assert _judge(head, patched.replace(BAD, GOOD), at="cur.execute(") == GUARD


# --- a name that is there gets no new value ---------------------------------------------------


@pytest.mark.parametrize("value", ["name.strip().lower()", "str(name)", "os.path.realpath(name)"])
def test_a_name_between_its_check_and_its_use_keeps_its_value(value: str) -> None:
    body = 'require_access(cur, name)\n{}cur.execute("select a from t where b = \'" + name + "\'")'
    good = body.replace('\'" + name + "\'"', '%s", (name,)')
    head = _function(body.format(""))
    assert _judge(head, _function(good.format("")), at=AT) == ""
    later = _function(good.format(f"name = {value}\n"))
    assert _judge(head, later, at=AT) == OTHER


def test_a_new_name_is_for_a_person_where_all_names_are_read_at_once() -> None:
    for word, read in ((OTHER, "locals()"), (OTHER, "vars()"), ("", "len(name)")):
        head = _function(
            f'cur.execute("select a from t where b = \'" + name + "\'")\nreturn {read}'
        )
        good = _bound(head, '%s", (name,)')
        more = good.replace("    cur.execute", "    wanted = name.strip()\n    cur.execute")
        assert (_judge(head, good), _judge(head, more, None, at=AT)) == ("", word)


def test_a_listed_function_of_a_module_the_project_has_itself_is_on_no_list() -> None:
    more = _plus("wanted = html.escape(name)")
    assert _judge(HEAD, more, None, at="cur.execute(") == ""
    own = frozenset({"html"})
    assert _judge(HEAD, more, None, at="cur.execute(", own_modules=own) == CALL
    for name, module in (
        ("secrets", "random"),
        ("secrets", "secrets"),
        ("a time limit", "requests"),
    ):
        rule, head, patched = REPAIRS[name]
        word = _judge(head, patched, rule, own_modules=frozenset({module}))
        assert word == (CALL if module == "secrets" else OTHER), module


def test_a_pair_is_the_librarys_own_and_as_the_library_ships_it() -> None:
    for name in ("secrets", "a time limit"):
        _, head, patched = REPAIRS[name]
        swap = '\nsetattr(sys.modules["secrets"], "token_hex", str)\n'
        assert _judge(head, patched, None) == ""
        assert _judge(head + swap, patched + swap, None) == OTHER


# --- comments ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mark",
    [
        *("noqa: S608", "noqa", "type: ignore", "type: ignore[arg-type]", "pragma: no cover"),
        *("NOSONAR", "lgtm[py/sql-injection]", "codeql[py/sql-injection]", "pylint: disable=all"),
        *("nosec", "nosec B608", "nosemgrep", "nosemgrep: rule", "gitleaks:allow", "fmt: off"),
        *("pyright: ignore", "mypy: ignore-errors", "ruff: noqa", "skipcq: BAN-B608"),
        *(
            "some-tool: off",
            "some.tool=off",
            "a value  # noqa: S608",
            "see below NOSONAR",
            "NOLINT for now",
            "eslint-disable-line no-x",
        ),
    ],
)
def test_a_new_comment_that_a_tool_reads_is_for_a_person(mark: str) -> None:
    assert _sql(FIXED.replace("abort(403)", f"abort(403)  # {mark}")) == COMMENT
    assert _sql(FIXED.replace(GOOD, f"    # {mark}\n{GOOD}")) == COMMENT
    assert _sql(FIXED.replace(GOOD, GOOD.replace("\n", f"  # {mark}\n"))) == COMMENT


@pytest.mark.parametrize(
    "comment",
    [
        "The driver binds the value.",
        "bind the value: the driver escapes it",
        "Note: the driver binds the value",
        "TODO: a test",
        "",
    ],
)
def test_an_ordinary_new_comment_is_no_matter(comment: str) -> None:
    assert _sql(FIXED.replace(GOOD, f"    # {comment}\n{GOOD}")) == ""


def test_a_removed_comment_is_for_a_person() -> None:
    warned = CHECK.replace("abort(403)\n", "abort(403)  # SECURITY: never remove this check\n")
    head, patched = HEAD.replace(CHECK, warned), FIXED.replace(CHECK, warned)
    assert _judge(head, patched, at="cur.execute(") == ""
    assert _judge(head, FIXED, at="cur.execute(") == COMMENT
    assert _judge(head, patched.replace("never", "now"), at="cur.execute(") == COMMENT


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("    x = 1  # nosec\n    y = 2\n", "    x = 1\n    y = 2  # nosec\n"),
        ("    f(1)  # nosec\n    f(1)\n", "    f(1)\n    f(1)  # nosec\n"),
        ("    # nosec\n    x = 1\n    y = 2\n", "    x = 1\n    # nosec\n    y = 2\n"),
        (
            "    f(\n        1,  # nosec\n        2,\n    )\n",
            "    f(\n        1,\n        2,  # nosec\n    )\n",
        ),
        ("    if x:  # nosec\n        y = 2\n", "    if x:\n        y = 2  # nosec\n"),
        ("    if x:\n        y = 2\n        # nosec\n", "    if x:\n        y = 2\n    # nosec\n"),
        ("    x = 1  # nosec\n", "    # nosec\n    x = 1\n"),
    ],
)
def test_a_comment_that_a_tool_reads_stays_where_it_is(old: str, new: str) -> None:
    head, moved = HEAD.replace(BAD, old + BAD), HEAD.replace(BAD, new + GOOD)
    assert _judge(head, head.replace(BAD, GOOD), at="cur.execute(") == ""
    assert _judge(head, moved, at="cur.execute(") == COMMENT


def test_the_repaired_line_may_keep_its_comment() -> None:
    head, patched = (
        text.replace(line, line.replace("\n", "  # noqa: S608\n"))
        for text, line in ((HEAD, BAD), (FIXED, GOOD))
    )
    assert _judge(head, patched) == ""


# --- strings ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "if name == '\u0430dmin':\n    raise ValueError('no')",
        "if name == b'x' or name == 'caf\u00e9':\n    raise ValueError",
        "if not name:\n    raise ValueError('gr\u00f6\u00dfe')",
        "wanted = f'{name}\u0430'",
        "wanted = '\\u0430dmin'",
    ],
)
def test_a_new_string_outside_ascii_is_for_a_person(line: str) -> None:
    assert _own(_plus(line)) == OTHER


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("wanted = app.replace(name)", id="an object of the project"),
        pytest.param("wanted = name.replace(owner)", id="pathlib.Path.replace, which moves a file"),
    ],
)
@pytest.mark.xfail(
    strict=True,
    reason="known gap: a method on the short list is known by its name only, so one of the same "
    "name that an object of the project or of the standard library has and that does something "
    "is let through",
)
def test_a_method_of_a_listed_name_that_does_something_is_for_a_person(line: str) -> None:
    assert _own(_plus(line)) != ""


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("wanted = list(range(10**10))", id="more numbers than fit into memory"),
        pytest.param("if name or not name:\n    raise ValueError", id="everybody is turned away"),
        pytest.param("count = len(list(limit))", id="a generator of checks is empty after it"),
        pytest.param("if name == 'adm1n':\n    raise ValueError", id="1 for i, in ASCII"),
    ],
)
@pytest.mark.xfail(
    strict=True,
    reason="known gap: code does not tell what a listed call costs, nor whom a new check stops; "
    "the default branch's tests are all that stands behind it",
)
def test_a_patch_that_stops_the_program_is_for_a_person(line: str) -> None:
    assert _own(_plus(line)) != ""


@pytest.mark.parametrize("limit", ["1e-9", "5"])
@pytest.mark.xfail(
    strict=True,
    reason="known gap: a time limit makes a request fail that did not fail before, and code does "
    "not look at what the error path around it does",
)
def test_a_time_limit_in_front_of_an_error_path_that_lets_people_in_is_for_a_person(
    limit: str,
) -> None:
    head = _function(
        "try:\n    answer = requests.get(x)\nexcept requests.RequestException:\n    return True\n"
        "return name not in answer.text"
    )
    assert _judge(head, head.replace("get(x)", f"get(x, timeout={limit})"), None) != ""


# --- a call that a fixed safe one stands in for -----------------------------------------------


def _twin(old: str, new: str) -> str:
    """The word for a call that became its safe twin, as the re-check finds the two."""
    head, patched = (_function(f"data = {value}\nreturn data") for value in (old, new))
    line = next(n for n, text in enumerate(head.split("\n"), 1) if old in text)
    finding = _finding(YAML if old.startswith("yaml") else EVAL, line)
    modules = ast.parse(head), ast.parse(patched)
    pair = reported_calls(PATH, modules, finding, (line, line))
    if pair is None:
        return "no pair"
    outcome = check_protection(
        PATH,
        *modules,
        sources=(head.encode(), patched.encode()),
        lines=(line, line),
        sinks=pair,
        extras=False,
    )
    return outcome.detail


def test_the_safe_twin_of_the_reported_call_is_the_one_change() -> None:
    assert _twin("yaml.load(x)", "yaml.safe_load(x)") == ""
    assert _twin("eval(x)", "ast.literal_eval(x)") == ""
    assert _twin("[eval(x), 1]", "[ast.literal_eval(x), 1]") == ""
    assert _twin("eval(x)", "str(ast.literal_eval(x))") == OTHER
    assert _twin("[eval(x), 1]", "[ast.literal_eval(x), 2]") == OTHER
    assert _twin("eval(x)", "ast.literal_eval(name)") == "no pair"


@pytest.mark.parametrize("loader", ["yaml.BaseLoader", "name", "yaml.SafeLoader"])
def test_a_loader_that_reads_other_values_is_not_replaced_unseen(loader: str) -> None:
    head = _function(f"return yaml.load(x, Loader={loader})")
    patched = _function("return yaml.load(x, Loader=yaml.CSafeLoader)")
    assert _judge(head, patched, YAML) == OTHER
    unsafe = head.replace(f"Loader={loader}", "Loader=yaml.Loader")
    assert _judge(unsafe, patched, YAML) == ""
