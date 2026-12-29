"""``check_protection``: which changes of a patch code accepts, and that every
other one is a suggestion for a person with a word that says why.

The files are parsed and never run. ``repaired`` puts a repair of the reported
call and one more change into a file, as a patch would.
"""

from __future__ import annotations

import ast

import pytest

from crossguard_contracts import Finding, FindingKind, FindingSource, LineRange
from crossguard_pipeline.patch_acceptance import PatchDetail, check_protection
from crossguard_pipeline.patch_acceptance.place import map_lines
from crossguard_pipeline.reasons.sinks import Sink, find_sink, row_for
from crossguard_testkit import examples

PATH = "app/users.py"
GUARD = PatchDetail.CHANGES_A_GUARD.value
QUERY = PatchDetail.CHANGES_THE_QUERY.value
CALL = PatchDetail.ADDS_UNLISTED_CALL.value
OTHER = PatchDetail.CHANGES_OTHER_CODE.value

HEAD = """import html
import json
import logging
import os.path
import secrets
import shlex
import subprocess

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
KNOWN = frozenset({"require_admin"})
YAML = ("semgrep", "crossguard.python.yaml-load", "CWE-502")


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
    head: str, patched: str, rule: tuple[str, str, str] | None = SQL, at: str | None = None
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
    if rule is not None:
        row = row_for(finding)
        moved_to = map_lines(head.encode(), patched.encode(), (line, line))
        mapped = moved_to if at is None else (there, there)
        assert row is not None and mapped is not None
        found = find_sink(modules[0], PATH, (line, line), row)
        moved = find_sink(modules[1], PATH, mapped, row)
        assert isinstance(found, Sink) and isinstance(moved, Sink), (found, moved)
        pair = found, moved
    outcome = check_protection(PATH, *modules, lines=(line, line), sinks=pair, dependencies=KNOWN)
    assert outcome.passed is (outcome.detail == "")
    return outcome.detail


def _sql(patched: str) -> str:
    return _judge(HEAD, patched, SQL, at="cur.execute(")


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
    "safe_load": (
        None,
        _function("data = yaml.load(x)\nreturn data"),
        _function("data = yaml.safe_load(x)\nreturn data"),
    ),
    "a time limit": (
        None,
        _function("data = fetch(x)\nreturn data"),
        _function("data = fetch(x, timeout=5)\nreturn data"),
    ),
    "secrets": (
        None,
        _function("token = str(random())\nreturn token"),
        _function("token = secrets.token_hex(16)\nreturn token"),
    ),
    "an escaped value": (
        None,
        _function('page = "<p>" + name\nreturn page'),
        _function('page = "<p>" + html.escape(name)\nreturn page'),
    ),
    "a check of a path": (
        None,
        _function("full = BASE + path\nreturn full"),
        _function(
            'full = os.path.realpath(BASE + path)\nif not full.startswith(BASE + "/"):\n'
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
        ("a changed value of its own", "name = str(name)"),
    ],
)
def test_what_a_good_repair_may_add(name: str, lines: str) -> None:
    del name
    assert _sql(_plus(lines)) == ""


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
    assert _judge(HEAD + other, patched, SQL, at="cur.execute(") == OTHER
    assert (
        _judge(
            HEAD + other.replace("wanted", "w"),
            patched.replace("(wanted)", "(w)").replace("not wanted", "not w"),
            SQL,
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
    ],
)
def test_a_call_that_is_on_no_list_is_for_a_person(line: str) -> None:
    assert _sql(_plus(line)) == CALL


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
    assert _sql(_plus(f"if name:\n{line}")) == GUARD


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


def test_a_new_value_of_the_reported_line_may_drop_the_reported_call_only() -> None:
    for old, new, word in (
        ("parse(x)", "json.loads(x)", ""),
        ("allowed(parse(x))", "json.loads(x)", OTHER),
        ("allowed(parse(x))", "allowed(json.loads(x))", CALL),
        ("parse(x) if name else None", "json.loads(x)", GUARD),
        ("name and parse(x)", "json.loads(x)", GUARD),
        ("name and parse(x)", "name and json.loads(x)", GUARD),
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


def test_a_query_whose_text_is_used_elsewhere_as_well_is_for_a_person() -> None:
    head = _function('q = "select a from t where b = \'" + name + "\'"\nlog(q)\ncur.execute(q)')
    good = _function('q = "select a from t where b = %s"\nlog(q)\ncur.execute(q, (name,))')
    assert _judge(head, good, at="cur.execute(q") == QUERY


def test_a_finding_of_the_models_own_may_bind_the_values_of_a_query_and_no_more() -> None:
    head = _function('cur.execute("select a from t where b = \'" + name + "\'")\nreturn x')
    good = _function('cur.execute("select a from t where b = %s", (name,))\nreturn x')
    assert _judge(head, good, None) == ""
    assert _judge(head, good.replace("%s", "%s or 1 = 1"), None) == QUERY


def test_a_keyword_of_a_decorator_may_not_become_another_one() -> None:
    head = _function("return []", '@app.get("/a", deprecated=True)\ndef f(cur):')
    other = _function("return []", '@app.get("/a", include_in_schema=True)\ndef f(cur):')
    assert _judge(head, other, None) == GUARD


def test_a_removed_statement_is_for_a_person() -> None:
    assert _sql(FIXED.replace("    rows = cur.fetchall()\n", "")) == GUARD
    assert _sql(FIXED.replace("    log(owner)\n", "")) == OTHER
    assert _sql(FIXED.replace('BASE = "/srv/files"', 'BASE = "/"')) == GUARD


def test_a_listed_name_that_the_file_binds_itself_is_not_the_listed_one() -> None:
    own = "\n\ndef str(value):\n    return value\n"
    assert _judge(HEAD + own, _plus("wanted = str(name)") + own, SQL, at="cur.execute(") == CALL
    assert _sql(_plus("wanted = str(name)")) == ""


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
    assert _judge(plain, plain.replace("parse(x)", "json.loads(x)"), None) == ""
    assert _judge(plain, plain.replace("parse(x)", "json.loads(name)"), None) == OTHER
    assert _judge(plain, plain.replace("parse(x)", "other(x)"), None) == CALL
    assert _judge(plain, plain.replace("data = parse(x)", "path = json.loads(x)"), None) == OTHER


def test_files_too_large_to_compare_are_for_a_person() -> None:
    head = "x = 0\n" + "pass\n" * 6000 + "y = 1\n"
    patched = "x = 1\n" + "pass\n" * 6000 + "y = 2\n"
    outcome = check_protection(PATH, ast.parse(head), ast.parse(patched), lines=(1, 1), sinks=None)
    assert outcome.detail == OTHER


@pytest.mark.xfail(
    strict=True,
    reason="known gap: a method on the short list is known by its name only, so one of the same "
    "name that an object of the project has and that does something is let through",
)
def test_a_method_of_a_listed_name_on_an_object_of_the_project_is_for_a_person() -> None:
    assert _sql(_plus("wanted = app.replace(name)")) != ""
