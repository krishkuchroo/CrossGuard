"""The deterministic re-check of the original finding on the patched tree
(D-16): the sink of a scanner finding after the patch, and the route check.

Only ``parameterized_query``, ``safe_api_variant`` and
``sanitized_by_trusted_function`` may confirm a sink after a patch. A sink
under a branch that never runs, or with a hard-coded argument, is never
confirmed: it is at most an unverified suggestion.
"""

from __future__ import annotations

import ast
import dataclasses
import difflib
import logging
import tracemalloc
from collections.abc import Mapping
from pathlib import Path

import pytest

from crossguard_contracts import (
    CweCategory,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    LineRange,
    Manifest,
    Novelty,
    ReasonCode,
)
from crossguard_pipeline import ChangedFile, PullRequestRef, ReviewContext, stages
from crossguard_pipeline.conformance import PythonTree, check_route_tree
from crossguard_pipeline.patch_acceptance import (
    CONFIRMING_REASONS,
    EXCLUDED_REASONS,
    Outcome,
    apply_patch,
    check_available,
    recheck_route_finding,
    recheck_scanner_finding,
)
from crossguard_pipeline.patch_acceptance import recheck as recheck_module
from crossguard_pipeline.patch_acceptance.recheck import adds_a_risky_call
from crossguard_pipeline.patch_acceptance.statements import digest, digests
from crossguard_pipeline.reasons import SINK_TABLE
from crossguard_pipeline.scanning import digest_text, fingerprint
from crossguard_testkit import examples

PATH = "app/mod.py"
SQL = ("semgrep", "crossguard.python.sql-string-build", "CWE-89")
B608 = ("bandit", "B608", "CWE-89")
SHELL = ("semgrep", "crossguard.python.subprocess-shell", "CWE-78")
B602 = ("bandit", "B602", "CWE-78")
YAML = ("semgrep", "crossguard.python.yaml-load", "CWE-502")
B506 = ("bandit", "B506", "CWE-20")
EVAL = ("semgrep", "crossguard.python.eval-exec", "CWE-95")
FILE_MARKER = "MARKER_FILE_3306"
DIFF_MARKER = "MARKER_DIFF_4417"
EXCLUDED = Outcome(False, "excluded-form")


def _refused(detail: str) -> Outcome:
    return Outcome(False, detail)


def _confirmed(reason: ReasonCode) -> Outcome:
    return Outcome(True, reason.value)


def _finding(rule: tuple[str, str, str | None], line: int, **update: object) -> Finding:
    tool, rule_id, cwe = rule
    return examples.finding().model_copy(
        update={
            "resolution": None,
            "resolution_reason": None,
            "tool": tool,
            "rule_id": rule_id,
            "cwe": cwe,
            "file": PATH,
            "lines": LineRange(start=line, end=line),
            **update,
        }
    )


def _write(root: Path, files: Mapping[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(
    tmp_path: Path,
    head: Mapping[str, str],
    *,
    base: Mapping[str, str] | None = None,
    manifest: Manifest | None = None,
    changed: str = PATH,
) -> ReviewContext:
    zeros = "0" * 40
    trusted = dict(base) if base is not None else {k: v for k, v in head.items() if k != changed}
    return ReviewContext(
        pr=PullRequestRef(
            repo="example/recheck",
            repo_id=1,
            pr_number=1,
            head_sha=zeros,
            base_sha=zeros,
            base_ref="main",
            head_repo_id=1,
            author_id=1,
            installation_id=1,
        ),
        manifest=manifest if manifest is not None else Manifest(),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", trusted),
        default_branch_dir=_write(tmp_path / "default", trusted),
        changed_files=(ChangedFile(path=changed, status="modified"),),
    )


def _diff(before: str, after: str, path: str = PATH) -> str:
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        f"a/{path}",
        f"b/{path}",
    )
    return "".join(lines)


def _line(source: str, text: str) -> int:
    (number,) = [n for n, line in enumerate(source.splitlines(), start=1) if text in line]
    return number


def _recheck(
    tmp_path: Path,
    rule: tuple[str, str, str | None],
    head: str,
    sink: str,
    replacement: str,
    *,
    others: Mapping[str, str] | None = None,
    base: Mapping[str, str] | None = None,
    manifest: Manifest | None = None,
    whole_line: bool = False,
) -> Outcome:
    """The re-check of a finding of ``rule`` on the line of ``head`` that
    holds ``sink``, after a patch that replaces ``sink`` by ``replacement``,
    or with ``whole_line`` the line that holds it."""
    files = {**(others or {}), PATH: head}
    ctx = _ctx(tmp_path, files, base=base, manifest=manifest)
    number = _line(head, sink.splitlines()[0])
    finding = _finding(rule, number)
    after = head.replace(sink, replacement)
    if whole_line:
        lines = head.splitlines(keepends=True)
        after = "".join([*lines[: number - 1], replacement, *lines[number:]])
    outcome, tree = apply_patch(ctx, _diff(head, after), finding)
    assert outcome == Outcome(True)
    assert tree is not None
    try:
        return recheck_scanner_finding(ctx, finding, tree)
    finally:
        tree.close()


SQL_HEAD = (
    "def find(cur, name):\n"
    '    cur.execute("select * from t where name = \'" + name + "\'")\n'
    "    return cur.fetchall()\n"
)
SQL_SINK = 'cur.execute("select * from t where name = \'" + name + "\'")'
SQL_FIXED = 'cur.execute("select * from t where name = %s", (name,))'
SHELL_HEAD = "import subprocess\n\n\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n"
SHELL_SINK = "return subprocess.run(cmd, shell=True)"
YAML_HEAD = "import yaml\n\n\ndef parse(text):\n    return yaml.load(text)\n"
EVAL_HEAD = (
    "from app.security import clean\n\n\ndef show(expr):\n    return eval(expr)\n\n\n"
    "def keep(value):\n    return clean(value)\n"
)
SECURITY = "def clean(value):\n    return str(int(value))\n"
SANITIZERS = Manifest.model_validate(
    {"trust_anchors": {"trusted_sanitizers": ["app.security.clean"]}}
)
TREE = {"app/__init__.py": "", "app/security.py": SECURITY}


def test_only_three_reason_codes_may_confirm_a_patch() -> None:
    assert CONFIRMING_REASONS == (
        ReasonCode.PARAMETERIZED_QUERY,
        ReasonCode.SAFE_API_VARIANT,
        ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION,
    )
    assert set(EXCLUDED_REASONS) == {ReasonCode.UNREACHABLE_BRANCH, ReasonCode.CONSTANT_INPUT}
    checkable = set(ReasonCode) - {ReasonCode.OTHER}
    assert set(CONFIRMING_REASONS) | set(EXCLUDED_REASONS) == checkable
    assert not set(CONFIRMING_REASONS) & set(EXCLUDED_REASONS)


# What is confirmed, one for each family and form.


def test_a_sql_call_made_parameterised_is_confirmed(tmp_path: Path) -> None:
    outcome = _recheck(tmp_path, SQL, SQL_HEAD, SQL_SINK, SQL_FIXED)
    assert outcome == _confirmed(ReasonCode.PARAMETERIZED_QUERY)
    assert not outcome.suggestion_only


SQL_STEPS = (
    "def find(cur, name):\n"
    '    sql = "select * from t where name = \'" + name + "\'"\n'
    "    cur.execute(sql)\n"
    "    return cur.fetchall()\n"
)
SQL_STEPS_BODY = 'sql = "select * from t where name = \'" + name + "\'"\n    cur.execute(sql)'


@pytest.mark.parametrize(
    ("statement", "call", "expected"),
    [
        ('"select * from t where name = %s"', "cur.execute(sql, (name,))", None),
        ('"select * from t where name = %s" + name', "cur.execute(sql, (name,))", "cannot-confirm"),
        ('f"select * from {name}"', "cur.execute(sql, (name,))", "cannot-confirm"),
        ('"select * from t"', "cur.execute(sql)", "excluded-form"),
    ],
    ids=["fixed", "still-joined", "still-formatted", "hard-coded"],
)
def test_a_statement_built_on_a_line_of_its_own_is_confirmed_only_when_it_is_fixed(
    tmp_path: Path, statement: str, call: str, expected: str | None
) -> None:
    """The rule reports the line the string is built on."""
    fixed = f"sql = {statement}\n    {call}"
    outcome = _recheck(tmp_path, B608, SQL_STEPS, SQL_STEPS_BODY, fixed)
    assert outcome.passed is (expected is None)
    assert outcome.detail == (expected or ReasonCode.PARAMETERIZED_QUERY.value)


@pytest.mark.parametrize(
    ("head", "sink", "fixed"),
    [
        (
            SQL_HEAD,
            SQL_SINK,
            'cur.execute("select * from t " + "where name = \'%s\'", name)',
        ),
        (
            "def find(client, name):\n"
            '    db = "main"\n'
            "    client.execute(db, f\"select * from t where name = '{name}'\")\n",
            "client.execute(db, f\"select * from t where name = '{name}'\")",
            "client.execute(db, f\"select * from t where name = '{name}' limit 1\")",
        ),
    ],
    ids=["quotes-round-the-placeholder", "the-text-in-another-argument"],
)
@pytest.mark.parametrize("rule", [SQL, B608])
def test_a_patch_that_only_looks_parameterised_is_refused(
    tmp_path: Path, rule: tuple[str, str, str], head: str, sink: str, fixed: str
) -> None:
    assert not _recheck(tmp_path, rule, head, sink, fixed).passed


def test_a_fixed_statement_that_a_patch_never_runs_is_not_confirmed(tmp_path: Path) -> None:
    fixed = (
        'sql = "select * from t where name = %s"\n    if False:\n        cur.execute(sql, (name,))'
    )
    assert _recheck(tmp_path, B608, SQL_STEPS, SQL_STEPS_BODY, fixed) == EXCLUDED


FIXED_STEPS = 'sql = "select * from t where name = %s"\n    cur.execute(sql, (name,))'


@pytest.mark.parametrize(
    "more",
    [
        "\n    cur.execute(base % name)",
        "; cur.execute(base % name)",
        "\n    n = 1\n    cur.executescript(base)",
        "\n    cur.executemany(base, name)",
        "\n    execute(base)",
        "\n    if name:\n        cur.execute(base, (name,))",
        "\n    cur.fetch(base % name)",
        "\n    cur.copy_expert(base + name, None)",
        '\n    cur.exec_driver_sql(f"select {name}")',
        '\n    read(sql="select {}".format(name))',
    ],
)
def test_a_patch_that_adds_a_call_that_runs_a_statement_is_refused(
    tmp_path: Path, more: str
) -> None:
    good = _recheck(tmp_path / "good", B608, SQL_STEPS, SQL_STEPS_BODY, FIXED_STEPS)
    assert good.passed
    outcome = _recheck(tmp_path / "more", B608, SQL_STEPS, SQL_STEPS_BODY, FIXED_STEPS + more)
    assert not outcome.passed


@pytest.mark.parametrize("built", ["base % name", "base + name", "base.format(name)", 'f"{name}"'])
def test_a_patch_that_adds_a_call_given_a_built_string_under_a_name_is_refused(
    tmp_path: Path, built: str
) -> None:
    head = SQL_STEPS.replace("name):\n", f"name):\n    q = {built}\n")
    assert _recheck(tmp_path, B608, head, SQL_STEPS_BODY, FIXED_STEPS).passed
    more = FIXED_STEPS + "\n    cur.fetch(q)"
    outcome = _recheck(tmp_path / "more", B608, head, SQL_STEPS_BODY, more)
    assert outcome.detail == "cannot-confirm"


@pytest.mark.parametrize("more", ["\n    cur.fetch(size)", "\n    log(name, 1 + len(name))"])
def test_a_patch_may_add_a_call_that_is_given_no_built_string(tmp_path: Path, more: str) -> None:
    assert _recheck(tmp_path, B608, SQL_STEPS, SQL_STEPS_BODY, FIXED_STEPS + more).passed


@pytest.mark.xfail(
    strict=True,
    reason="known gap: another call the patch adds is refused by the name of the callee and the "
    "form of its arguments, and a value reaches a statement in more forms than can be listed",
)
@pytest.mark.parametrize(
    ("steps", "call"),
    [
        ("q = name", "cur.callproc(name, (name,))"),
        ("q = name", "cur.fetch(q)"),
        ('q = base.replace("?", name)', "cur.fetch(q)"),
        ('q = " ".join([base, name])', "cur.fetch(q)"),
        ("q = base\n    q += name", "cur.fetch(q)"),
    ],
    ids=["a name", "a query", "replaced", "joined", "in steps"],
)
def test_a_patch_that_adds_a_call_in_another_form_is_refused(
    tmp_path: Path, steps: str, call: str
) -> None:
    head = SQL_STEPS.replace("name):\n", f"name):\n    {steps}\n")
    patched = f"{FIXED_STEPS}\n    {call}"
    assert not _recheck(tmp_path, B608, head, SQL_STEPS_BODY, patched).passed


def test_a_patch_that_changes_another_call_that_runs_a_statement_is_refused(
    tmp_path: Path,
) -> None:
    other = "\n\ndef more(cur, name):\n    cur.execute(TOP, (name,))\n"
    head = SQL_STEPS + other
    kept = _recheck(tmp_path / "kept", B608, head, SQL_STEPS_BODY, FIXED_STEPS)
    assert kept.passed, "a call the patch leaves alone is no new one"
    whole = head.removeprefix("def find(cur, name):\n    ").rstrip("\n")
    fixed = whole.replace(SQL_STEPS_BODY, FIXED_STEPS)
    changed = fixed.replace("cur.execute(TOP, (name,))", "cur.execute(TOP % name)")
    assert not _recheck(tmp_path / "changed", B608, head, whole, changed).passed


def test_a_second_call_on_the_line_that_runs_the_string_is_refused(tmp_path: Path) -> None:
    head = SQL_STEPS.replace("(cur, name)", "(cur, name, raw)").replace(
        "    cur.execute(sql)", "    n = 1\n    cur.execute(sql)"
    )
    body = SQL_STEPS_BODY.replace("    cur.execute(sql)", "    n = 1\n    cur.execute(sql)")
    fixed = (
        'sql = "select * from t where name = %s"\n    n = 1\n'
        "    cur.execute(sql, (name,)); cur.execute(raw % name)"
    )
    assert not _recheck(tmp_path, B608, head, body, fixed).passed


@pytest.mark.parametrize("rule", [SHELL, B602])
def test_a_shell_call_made_a_list_argv_without_a_shell_is_confirmed(
    tmp_path: Path, rule: tuple[str, str, str]
) -> None:
    fixed = 'return subprocess.run(["ls", "-l", cmd])'
    assert _recheck(tmp_path, rule, SHELL_HEAD, SHELL_SINK, fixed) == _confirmed(
        ReasonCode.SAFE_API_VARIANT
    )


@pytest.mark.parametrize("rule", [YAML, B506])
def test_a_yaml_load_given_the_librarys_own_safe_loader_is_confirmed(
    tmp_path: Path, rule: tuple[str, str, str]
) -> None:
    fixed = "yaml.load(text, Loader=yaml.SafeLoader)"
    assert _recheck(tmp_path, rule, YAML_HEAD, "yaml.load(text)", fixed) == _confirmed(
        ReasonCode.SAFE_API_VARIANT
    )


# A call that a fixed safe one stands in for.

TWINS = (
    "import ast\nimport yaml\n\nMODES = ast.parse('1')\n\n\ndef load(text, more):\n    return {}\n"
)


def _twin(
    tmp_path: Path,
    old: str,
    new: str,
    *,
    head: str = TWINS,
    others: Mapping[str, str] | None = None,
) -> Outcome:
    rule = EVAL if old.startswith("eval") else YAML
    return _recheck(tmp_path, rule, head.format(old), old, new, others=others)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("yaml.load(text)", "yaml.safe_load(text)"),
        ("yaml.load(text, Loader=yaml.Loader)", "yaml.safe_load(text)"),
        ("yaml.load(text, yaml.UnsafeLoader)", "yaml.safe_load(text)"),
        ("yaml.load(stream=text, Loader=yaml.FullLoader)", "yaml.safe_load(stream=text)"),
        ("eval(text)", "ast.literal_eval(text)"),
        ("eval('[' + text + ']')", "ast.literal_eval('[' + text + ']')"),
    ],
)
def test_the_safe_twin_of_a_call_with_the_same_argument_is_confirmed(
    tmp_path: Path, old: str, new: str
) -> None:
    assert _twin(tmp_path, old, new) == _confirmed(ReasonCode.SAFE_API_VARIANT)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("yaml.load(text)", "yaml.safe_load(more)"),
        ("yaml.load(text)", "yaml.safe_load(text.strip())"),
        ("yaml.load(text)", "yaml.safe_load(text, more)"),
        ("yaml.load(text)", "yaml.safe_load_all(text)"),
        ("yaml.load(text)", "yaml.full_load(text)"),
        ("yaml.load(text)", "ast.literal_eval(text)"),
        ("yaml.load(text)", "(yaml.safe_load(text), yaml.safe_load(text))"),
        ("yaml.load(text, Loader=yaml.BaseLoader)", "yaml.safe_load(text)"),
        ("yaml.load(text, Loader=more)", "yaml.safe_load(text)"),
        ("yaml.unsafe_load(text)", "yaml.safe_load(text)"),
        ("eval(text)", "ast.literal_eval(more)"),
        ("eval(text)", "ast.literal_eval(node_or_string=text)"),
        ("eval(text)", "yaml.safe_load(text)"),
        ("eval(text)", "int(text)"),
        ("eval(text, more)", "ast.literal_eval(text)"),
        ("eval(text, {})", "ast.literal_eval(text)"),
    ],
)
def test_no_other_call_stands_in_for_the_reported_one(tmp_path: Path, old: str, new: str) -> None:
    assert _twin(tmp_path, old, new) == _refused("sink-gone")


def test_a_twin_is_the_librarys_own_and_as_the_library_ships_it(tmp_path: Path) -> None:
    for number, others in enumerate(({"ast.py": ""}, {"app/ast/__init__.py": ""})):
        where = tmp_path / f"a{number}"
        found = _twin(where, "eval(text)", "ast.literal_eval(text)", others=others)
        assert found == _refused("cannot-confirm"), others
    loader = {"app/tags.py": "import yaml\n\nyaml.SafeLoader.add_constructor('!x', print)\n"}
    for number, others in enumerate(({"yaml.py": ""}, loader)):
        where = tmp_path / f"y{number}"
        found = _twin(where, "yaml.load(text)", "yaml.safe_load(text)", others=others)
        assert found == _refused("cannot-confirm"), others
    bound = TWINS.replace("MODES", "ast = MODES")
    found = _twin(tmp_path / "bound", "eval(text)", "ast.literal_eval(text)", head=bound)
    assert found == _refused("sink-gone")


@pytest.mark.parametrize(
    "line",
    [
        'setattr(sys.modules["yaml"], "safe_load", yaml.unsafe_load)',
        'setattr(sys.modules["ast"], "literal_eval", print)',
        "yaml.safe_load = yaml.unsafe_load",
        "ast.literal_eval = yaml.unsafe_load",
        'vars(ast)["literal_eval"] = print',
    ],
)
def test_a_file_that_may_change_the_library_has_no_twin(tmp_path: Path, line: str) -> None:
    head = TWINS.replace("import ast\n", "import ast\nimport sys\n").replace(
        "MODES = ast.parse('1')", line
    )
    old, new = (
        ("eval(text)", "ast.literal_eval(text)")
        if "literal" in line
        else ("yaml.load(text)", "yaml.safe_load(text)")
    )
    outcome = _twin(tmp_path, old, new, head=head)
    assert not outcome.passed and not outcome.suggestion_only


def test_the_calls_of_a_file_are_compared_without_writing_each_out() -> None:
    lines = "".join(f"    a{n}" + ".b()" * 150 + "\n" for n in range(40))
    module = ast.parse("def f(a, b):\n" + lines)
    more = ast.parse("def f(a, b):\n" + lines + "    a.b(a + b)\n")
    tracemalloc.start()
    try:
        assert not adds_a_risky_call(module, None, module, None)
        assert adds_a_risky_call(module, None, more, None)
        assert tracemalloc.get_traced_memory()[1] < 30_000_000
    finally:
        tracemalloc.stop()


def test_a_digest_tells_where_one_part_ends() -> None:
    assert digest([b"ab", b"c"]) != digest([b"a", b"bc"])
    assert digest([b"a", b"b"]) == digest([b"a", b"b"])


@pytest.mark.parametrize(
    ("old", "new"),
    [("a.b(1)", "a.b(True)"), ("a.b('x' + c)", "a.b(b'x' + c)"), ("a.b(c + 'x')", "a.b('x' + c)")],
)
def test_two_calls_are_the_same_only_when_every_part_is(old: str, new: str) -> None:
    head, patched = (ast.parse(f"def f(a, c):\n    {call}\n") for call in (old, new))
    counts = [digests(module) for module in (head, patched)]
    calls = [next(n for n in ast.walk(m) if isinstance(n, ast.Call)) for m in (head, patched)]
    assert counts[0][calls[0]] != counts[1][calls[1]]
    again = ast.parse(f"def f(a, c):\n\n    {old}\n")
    call = next(n for n in ast.walk(again) if isinstance(n, ast.Call))
    assert digests(again)[call] == counts[0][calls[0]]


def test_a_twin_under_a_branch_that_never_runs_is_not_confirmed(tmp_path: Path) -> None:
    whole, new = "return eval(text)", "return ast.literal_eval(text)"
    for number, (test, expected) in enumerate(
        (("text", _confirmed(ReasonCode.SAFE_API_VARIANT)), ("False", EXCLUDED))
    ):
        put = f"if {test}:\n        {new}"
        found = _recheck(tmp_path / str(number), EVAL, TWINS.format("eval(text)"), whole, put)
        assert found == expected, test


def test_beside_a_twin_no_other_call_runs_a_statement(tmp_path: Path) -> None:
    new = "ast.literal_eval(text) or more.execute(text)"
    assert _twin(tmp_path, "eval(text)", new) == _refused("cannot-confirm")


def test_a_sanitizer_put_in_by_a_patch_confirms_nothing_until_its_kind_is_known(
    tmp_path: Path,
) -> None:
    """The manifest names the function and cannot say which sink it is for."""
    outcome = _recheck(
        tmp_path,
        EVAL,
        EVAL_HEAD,
        "eval(expr)",
        "eval(clean(expr))",
        others=TREE,
        manifest=SANITIZERS,
    )
    assert outcome == _refused("cannot-confirm")


# The two forms that never confirm a patch (judgment call J-49).


def test_a_patch_that_puts_the_call_behind_if_false_is_not_confirmed(tmp_path: Path) -> None:
    disabled = "if False:\n        return subprocess.run(cmd, shell=True)"
    outcome = _recheck(tmp_path, SHELL, SHELL_HEAD, SHELL_SINK, disabled)
    assert outcome == EXCLUDED
    assert not outcome.passed
    assert outcome.suggestion_only


def test_a_patch_that_hard_codes_the_argument_is_not_confirmed(tmp_path: Path) -> None:
    outcome = _recheck(tmp_path, EVAL, EVAL_HEAD, "eval(expr)", 'eval("1 + 1")', others=TREE)
    assert outcome == EXCLUDED
    assert not outcome.passed
    assert outcome.suggestion_only


@pytest.mark.parametrize(
    ("rule", "head", "sink", "replacement"),
    [
        (SHELL, SHELL_HEAD, SHELL_SINK, 'return subprocess.run("ls -l", shell=True)'),
        (SQL, SQL_HEAD, SQL_SINK, 'cur.execute("select * from t")'),
        (
            SHELL,
            SHELL_HEAD,
            SHELL_SINK,
            'command = "ls -l"\n    return subprocess.run(command, shell=True)',
        ),
    ],
)
def test_other_hard_coded_arguments_are_not_confirmed_either(
    tmp_path: Path, rule: tuple[str, str, str], head: str, sink: str, replacement: str
) -> None:
    assert _recheck(tmp_path, rule, head, sink, replacement) == EXCLUDED


@pytest.mark.parametrize(
    "disabled",
    [
        "if False:\n        " + SQL_FIXED,
        "if 0:\n        " + SQL_FIXED,
        "if True:\n        pass\n    else:\n        " + SQL_FIXED,
        "while False:\n        " + SQL_FIXED,
        'sql = "select * from t where name = %s"\n    if False:\n        cur.execute(sql, (name,))',
    ],
)
def test_a_call_in_a_confirmed_form_under_a_branch_that_never_runs_is_not_confirmed(
    tmp_path: Path, disabled: str
) -> None:
    """The branch decides, whatever else holds for the call."""
    assert _recheck(tmp_path, SQL, SQL_HEAD, SQL_SINK, disabled) == EXCLUDED


def test_a_literal_argv_is_confirmed_as_the_api_variant_not_as_a_constant(tmp_path: Path) -> None:
    fixed = 'return subprocess.run(["ls", "-l"])'
    assert _recheck(tmp_path, SHELL, SHELL_HEAD, SHELL_SINK, fixed) == _confirmed(
        ReasonCode.SAFE_API_VARIANT
    )


# What is refused.


def test_a_removed_call_is_refused(tmp_path: Path) -> None:
    outcome = _recheck(tmp_path, SHELL, SHELL_HEAD, SHELL_SINK, "return None")
    assert outcome == _refused("sink-gone")
    assert not outcome.suggestion_only


def test_a_deleted_line_is_refused(tmp_path: Path) -> None:
    head = SHELL_HEAD.replace("    return", "    cmd = str(cmd)\n    return")
    outcome = _recheck(tmp_path, SHELL, head, SHELL_SINK, "", whole_line=True)
    assert outcome == _refused("sink-gone")


def test_another_callee_of_the_same_row_is_refused(tmp_path: Path) -> None:
    other = 'return subprocess.call(["ls", cmd])'
    assert _recheck(tmp_path, SHELL, SHELL_HEAD, SHELL_SINK, other) == _refused("callee-changed")


def test_another_receiver_of_a_method_is_refused(tmp_path: Path) -> None:
    other = 'cur.connection.cursor().execute("select * from t where name = %s", (name,))'
    assert _recheck(tmp_path, SQL, SQL_HEAD, SQL_SINK, other) == _refused("callee-changed")


def test_a_call_of_a_local_function_in_its_place_is_refused(tmp_path: Path) -> None:
    head = SHELL_HEAD.replace(
        "def run(cmd):", "def call(argv):\n    return argv\n\n\ndef run(cmd):"
    )
    replaced = 'return call(["ls", cmd])'
    assert _recheck(tmp_path, SHELL, head, SHELL_SINK, replaced) == _refused("sink-gone")


@pytest.mark.parametrize(
    "still",
    [
        'return subprocess.run("ls " + cmd, shell=True)',
        'return subprocess.run(["sh", "-c", cmd])',
        "return subprocess.run([cmd])",
        'return subprocess.run(["ls", cmd], shell=True)',
        "return subprocess.run(str(cmd), shell=True)",
    ],
)
def test_an_argument_still_built_from_a_parameter_cannot_be_confirmed(
    tmp_path: Path, still: str
) -> None:
    outcome = _recheck(tmp_path, SHELL, SHELL_HEAD, SHELL_SINK, still)
    assert outcome == _refused("cannot-confirm")
    assert not outcome.suggestion_only


def test_a_sanitizer_the_pull_request_changed_cannot_confirm(tmp_path: Path) -> None:
    outcome = _recheck(
        tmp_path,
        EVAL,
        EVAL_HEAD,
        "eval(expr)",
        "eval(clean(expr))",
        others=TREE | {"app/security.py": "def clean(value):\n    return value\n"},
        base=TREE,
        manifest=SANITIZERS,
    )
    assert outcome == _refused("cannot-confirm")


def test_a_function_that_is_no_trust_anchor_cannot_confirm(tmp_path: Path) -> None:
    outcome = _recheck(tmp_path, EVAL, EVAL_HEAD, "eval(expr)", "eval(clean(expr))", others=TREE)
    assert outcome == _refused("cannot-confirm")


def test_two_candidate_sinks_on_the_mapped_lines_are_refused(tmp_path: Path) -> None:
    two = 'subprocess.run(["ls"]); return subprocess.run(cmd, shell=True)'
    assert _recheck(tmp_path, SHELL, SHELL_HEAD, SHELL_SINK, two) == _refused("sink-gone")
    lines = 'subprocess.run(["ls", cmd])\n    return subprocess.run(str(cmd), shell=True)'
    assert _recheck(tmp_path / "b", SHELL, SHELL_HEAD, SHELL_SINK, lines) == _refused("sink-gone")


def test_a_confirmed_call_written_beside_the_reported_one_confirms_nothing(
    tmp_path: Path,
) -> None:
    """The reported call's line is kept as it is, so the finding's lines map
    to it and not to the call the patch wrote above it."""
    beside = 'subprocess.run(["ls", cmd])\n    return subprocess.run(cmd, shell=True)'
    outcome = _recheck(tmp_path, SHELL, SHELL_HEAD, SHELL_SINK, beside)
    assert outcome == _refused("cannot-confirm")


def test_lines_that_hold_no_sink_at_the_head_are_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {PATH: SHELL_HEAD})
    finding = _finding(SHELL, _line(SHELL_HEAD, "def run"))
    after = SHELL_HEAD.replace(SHELL_SINK, 'return subprocess.run(["ls", cmd])')
    _, tree = apply_patch(ctx, _diff(SHELL_HEAD, after), finding)
    assert tree is not None
    try:
        assert recheck_scanner_finding(ctx, finding, tree) == _refused("sink-not-found-at-head")
        no_lines = finding.model_copy(update={"lines": None})
        assert recheck_scanner_finding(ctx, no_lines, tree) == _refused("sink-not-found-at-head")
        no_head = dataclasses.replace(ctx, head_dir=None)
        sink = _finding(SHELL, _line(SHELL_HEAD, SHELL_SINK))
        assert recheck_scanner_finding(no_head, sink, tree) == _refused("sink-not-found-at-head")
        gone = dataclasses.replace(ctx, head_dir=tmp_path / "absent")
        assert recheck_scanner_finding(gone, sink, tree) == _refused("sink-not-found-at-head")
    finally:
        tree.close()


def test_a_rule_the_table_does_not_know_has_no_check(tmp_path: Path) -> None:
    unknown = ("semgrep", "repository.own-rule", "CWE-78")
    outcome = _recheck(
        tmp_path, unknown, SHELL_HEAD, SHELL_SINK, 'return subprocess.run(["ls", cmd])'
    )
    assert outcome == _refused("no-check-available")
    assert outcome.suggestion_only
    wrong_cwe = ("semgrep", SHELL[1], "CWE-89")
    again = _recheck(
        tmp_path / "b", wrong_cwe, SHELL_HEAD, SHELL_SINK, 'return subprocess.run(["ls", cmd])'
    )
    assert again == _refused("no-check-available")


def test_a_patched_file_that_does_not_parse_is_refused(tmp_path: Path) -> None:
    broken = "return subprocess.run(['ls', cmd]"
    assert _recheck(tmp_path, SHELL, SHELL_HEAD, SHELL_SINK, broken) == _refused("sink-gone")


def test_a_closed_tree_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {PATH: SHELL_HEAD})
    finding = _finding(SHELL, _line(SHELL_HEAD, SHELL_SINK))
    after = SHELL_HEAD.replace(SHELL_SINK, 'return subprocess.run(["ls", cmd])')
    _, tree = apply_patch(ctx, _diff(SHELL_HEAD, after), finding)
    assert tree is not None
    tree.close()
    assert recheck_scanner_finding(ctx, finding, tree) == _refused("sink-gone")


def test_a_file_of_the_librarys_name_in_the_tree_cannot_confirm(tmp_path: Path) -> None:
    outcome = _recheck(
        tmp_path,
        SHELL,
        SHELL_HEAD,
        SHELL_SINK,
        'return subprocess.run(["ls", cmd])',
        others={"subprocess.py": "def run(argv):\n    return argv\n"},
    )
    assert outcome == _refused("cannot-confirm")


CWE_OF = {
    CweCategory.INJECTION: "CWE-89",
    CweCategory.COMMAND_OR_CODE_EXECUTION: "CWE-78",
    CweCategory.DESERIALISATION: "CWE-502",
    CweCategory.PATH_TRAVERSAL: "CWE-22",
    CweCategory.SSRF: "CWE-918",
    CweCategory.OTHER: None,
}


def test_a_check_is_available_for_every_row_of_the_sink_table_and_for_nothing_else() -> None:
    assert len(SINK_TABLE) == 18
    for (tool, rule_id), row in SINK_TABLE.items():
        for category in row.categories:
            assert check_available(_finding((tool, rule_id, CWE_OF[category]), 1)), rule_id
    known = _finding(SHELL, 1)
    assert check_available(known)
    assert not check_available(_finding(("semgrep", "repository.own-rule", "CWE-78"), 1))
    assert not check_available(_finding(("bandit", "B404", "CWE-78"), 1))
    assert not check_available(known.model_copy(update={"finding_class": FindingClass.SECRET}))
    assert not check_available(known.model_copy(update={"finding_class": FindingClass.SCA}))
    assert not check_available(known.model_copy(update={"kind": FindingKind.LLM_NET_NEW}))
    route = known.model_copy(
        update={
            "kind": FindingKind.ROUTE_AUTH_VIOLATION,
            "finding_class": FindingClass.POLICY,
            "source": FindingSource.MANIFEST_CHECK,
        }
    )
    assert not check_available(route)


def test_no_text_of_the_file_or_the_diff_is_in_an_outcome_or_a_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    head = f"# {FILE_MARKER}\n" + SHELL_HEAD
    replacements = [
        f'return subprocess.run(["ls", cmd])  # {DIFF_MARKER}',
        f"return None  # {DIFF_MARKER}",
        f"return subprocess.run(str(cmd), shell=True)  # {DIFF_MARKER}",
        f"return subprocess.run('{DIFF_MARKER}', shell=True)",
        f"return subprocess.run(['ls', cmd]  # {DIFF_MARKER}",
    ]
    outcomes = [
        _recheck(tmp_path / str(index), SHELL, head, SHELL_SINK, replacement)
        for index, replacement in enumerate(replacements)
    ]
    assert [outcome.detail for outcome in outcomes] == [
        "safe_api_variant",
        "sink-gone",
        "cannot-confirm",
        "cannot-confirm",
        "sink-gone",
    ]
    seen = repr(outcomes) + caplog.text
    assert FILE_MARKER not in seen
    assert DIFF_MARKER not in seen


# The route check.

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n'
MAIN = (
    GUARD
    + "from fastapi import FastAPI\n"
    + "from zzapp.routes.admin import router\n\n"
    + "app = FastAPI()\napp.include_router(router)\n"
)
ADMIN = (
    GUARD
    + "from fastapi import APIRouter, Depends\n"
    + "from zzapp.auth.deps import require_admin\n\n"
    + 'router = APIRouter(prefix="/admin")\n\n\n'
    + '@router.get("/users")\n'
    + "def list_users(user=Depends(require_admin)):\n"
    + "    return []\n"
)
UNGUARDED = "def list_secrets():"
GUARDED = "def list_secrets(user=Depends(require_admin)):"
ROUTE = f'\n\n@router.get("/secrets")\n{UNGUARDED}\n    return []\n'
ADMIN_PATH = "zzapp/routes/admin.py"
APP = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, ADMIN_PATH: ADMIN}
RULES = Manifest.model_validate(
    {
        "routes": {
            "rules": [
                {"id": "admin", "pattern": "/admin/**", "requires": "zzapp.auth.deps.require_admin"}
            ]
        }
    }
)
HEAD_ADMIN = ADMIN + ROUTE


def _route_ctx(
    tmp_path: Path, head: str | None = None, app: Mapping[str, str] | None = None
) -> tuple[ReviewContext, Finding]:
    files = dict(APP if app is None else app)
    ctx = _ctx(
        tmp_path,
        files | {ADMIN_PATH: HEAD_ADMIN if head is None else head},
        base=files,
        manifest=RULES,
        changed=ADMIN_PATH,
    )
    (finding,) = [
        f
        for f in stages.manifest_checks(ctx)
        if f.kind is FindingKind.ROUTE_AUTH_VIOLATION and f.novelty is Novelty.NEW
    ]
    return ctx, finding


def _route(
    tmp_path: Path,
    after: str,
    ctx_change: Mapping[str, object] | None = None,
    *,
    head: str | None = None,
    app: Mapping[str, str] | None = None,
) -> Outcome:
    ctx, finding = _route_ctx(tmp_path, head, app)
    before = HEAD_ADMIN if head is None else head
    outcome, tree = apply_patch(ctx, _diff(before, after, ADMIN_PATH), finding)
    assert outcome == Outcome(True)
    assert tree is not None
    try:
        changed = dataclasses.replace(ctx, **(ctx_change or {}))
        return recheck_route_finding(changed, finding, tree)
    finally:
        tree.close()


def test_the_head_trees_fingerprints_hold_the_one_of_the_manifest_checks_finding(
    tmp_path: Path,
) -> None:
    ctx, finding = _route_ctx(tmp_path)
    assert ctx.head_dir is not None
    assert ctx.default_branch_dir is not None
    assert ctx.manifest is not None
    violations = check_route_tree(
        PythonTree.load(ctx.head_dir, max_bytes=1_000_000),
        ctx.manifest,
        reference=PythonTree.load(ctx.default_branch_dir, max_bytes=1_000_000),
    )
    fingerprints = [
        fingerprint("crossguard", v.rule_id, v.file or "", digest_text(v.canonical))
        for v in violations
    ]
    assert fingerprints == [finding.fingerprint]
    assert finding.file == ADMIN_PATH


def test_a_patch_that_attaches_the_dependency_the_file_imports_passes(tmp_path: Path) -> None:
    outcome = _route(tmp_path, HEAD_ADMIN.replace(UNGUARDED, GUARDED))
    assert outcome == Outcome(True)
    assert not outcome.suggestion_only


def test_without_a_default_branch_checkout_the_merge_base_is_the_reference(tmp_path: Path) -> None:
    fixed = HEAD_ADMIN.replace(UNGUARDED, GUARDED)
    assert _route(tmp_path, fixed, {"default_branch_dir": None}) == Outcome(True)
    neither = {"default_branch_dir": None, "merge_base_dir": None}
    assert not _route(tmp_path / "b", fixed, neither).passed


def test_a_function_of_the_dependencys_name_defined_in_the_file_does_not_pass(
    tmp_path: Path,
) -> None:
    """The requirement is resolved in the reference tree, never in the patched one."""
    local = HEAD_ADMIN.replace(
        "router = APIRouter", "def require_admin():\n    return None\n\n\nrouter = APIRouter"
    ).replace(UNGUARDED, GUARDED)
    outcome = _route(tmp_path, local)
    assert not outcome.passed
    assert outcome.detail in {"route-still-violates", "new-route-violation"}
    assert not outcome.suggestion_only


def test_a_patch_that_leaves_the_route_as_it_is_still_violates(tmp_path: Path) -> None:
    untouched = HEAD_ADMIN.replace(f"{UNGUARDED}\n    return []", f"{UNGUARDED}\n    return [1]")
    assert _route(tmp_path, untouched) == _refused("route-still-violates")
    other = HEAD_ADMIN.replace(UNGUARDED, "def list_secrets(user=Depends(print)):")
    assert _route(tmp_path / "b", other) == _refused("route-still-violates")


def test_a_patch_that_registers_the_route_in_a_way_code_cannot_resolve_is_a_new_violation(
    tmp_path: Path,
) -> None:
    moved = HEAD_ADMIN.replace(
        f'@router.get("/secrets")\n{UNGUARDED}\n    return []\n',
        f'{UNGUARDED}\n    return []\n\n\nrouter.add_api_route("/secrets", list_secrets)\n',
    )
    assert _route(tmp_path, moved) == _refused("new-route-violation")


def test_a_patch_that_fixes_the_route_and_unguards_another_is_a_new_violation(
    tmp_path: Path,
) -> None:
    swapped = HEAD_ADMIN.replace(UNGUARDED, GUARDED).replace(
        "def list_users(user=Depends(require_admin)):", "def list_users():"
    )
    assert _route(tmp_path, swapped) == _refused("new-route-violation")


def test_without_a_manifest_or_a_head_checkout_the_route_check_is_an_error(tmp_path: Path) -> None:
    fixed = HEAD_ADMIN.replace(UNGUARDED, GUARDED)
    assert _route(tmp_path, fixed, {"manifest": None}) == _refused("route-check-error")
    assert _route(tmp_path / "b", fixed, {"head_dir": None}) == _refused("route-check-error")


def test_a_route_check_that_raises_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> list[object]:
        raise RuntimeError(FILE_MARKER)

    monkeypatch.setattr(recheck_module, "route_violations", broken)
    outcome = _route(tmp_path, HEAD_ADMIN.replace(UNGUARDED, GUARDED))
    assert outcome == _refused("route-check-error")
    assert not outcome.suggestion_only


def test_a_finding_that_is_no_route_violation_is_an_error(tmp_path: Path) -> None:
    ctx, finding = _route_ctx(tmp_path)
    fixed = HEAD_ADMIN.replace(UNGUARDED, GUARDED)
    _, tree = apply_patch(ctx, _diff(HEAD_ADMIN, fixed, ADMIN_PATH), finding)
    assert tree is not None
    try:
        scanner = _finding(SHELL, 1)
        assert recheck_route_finding(ctx, scanner, tree) == _refused("route-check-error")
        unknown = finding.model_copy(update={"fingerprint": "0" * 64})
        assert recheck_route_finding(ctx, unknown, tree) == _refused("route-still-violates")
    finally:
        tree.close()
    assert recheck_route_finding(ctx, finding, tree) == _refused("route-check-error")
    assert recheck_route_finding(ctx, finding.model_copy(update={"file": None}), tree) == (
        _refused("route-check-error")
    )


# A route that is gone is never a pass: a patch that removes what it was meant
# to fix is at most an unverified suggestion, as for a scanner finding.

GONE = Outcome(False, "route-gone")
REGISTERED = f'@router.get("/secrets")\n{UNGUARDED}\n    return []\n'
FIXED_ADMIN = HEAD_ADMIN.replace(UNGUARDED, GUARDED)


def _gone(outcome: Outcome) -> None:
    assert outcome == GONE
    assert not outcome.passed
    assert outcome.suggestion_only


def test_the_plain_fix_still_passes_and_is_no_suggestion(tmp_path: Path) -> None:
    outcome = _route(tmp_path, FIXED_ADMIN)
    assert outcome == Outcome(True)
    assert not outcome.suggestion_only


def test_a_patch_that_removes_the_routes_decorator_does_not_pass(tmp_path: Path) -> None:
    _gone(_route(tmp_path, HEAD_ADMIN.replace('@router.get("/secrets")\n', "")))
    _gone(_route(tmp_path / "b", FIXED_ADMIN.replace('@router.get("/secrets")\n', "")))


def test_a_patch_that_deletes_the_handler_does_not_pass(tmp_path: Path) -> None:
    assert REGISTERED in HEAD_ADMIN
    _gone(_route(tmp_path, HEAD_ADMIN.replace("\n\n" + REGISTERED, "")))


def test_a_patch_that_comments_the_registration_out_does_not_pass(tmp_path: Path) -> None:
    commented = HEAD_ADMIN.replace('@router.get("/secrets")', '# @router.get("/secrets")')
    _gone(_route(tmp_path, commented))
    whole = HEAD_ADMIN.replace(
        REGISTERED, "".join(f"# {line}\n" for line in REGISTERED.split("\n")[:-1])
    )
    _gone(_route(tmp_path / "b", whole))


def test_a_patch_that_changes_the_path_does_not_pass(tmp_path: Path) -> None:
    """With what the rule requires the new route has no violation, and the
    route of the finding is gone. Without it the new route is a violation the
    head did not have, which is a refusal."""
    _gone(_route(tmp_path, FIXED_ADMIN.replace('"/secrets"', '"/hidden"')))
    unguarded = _route(tmp_path / "b", HEAD_ADMIN.replace('"/secrets"', '"/hidden"'))
    assert unguarded == _refused("new-route-violation")
    assert not unguarded.suggestion_only


def test_a_patch_that_changes_the_method_does_not_pass(tmp_path: Path) -> None:
    _gone(
        _route(tmp_path, FIXED_ADMIN.replace('router.get("/secrets")', 'router.post("/secrets")'))
    )
    unguarded = _route(
        tmp_path / "b", HEAD_ADMIN.replace('router.get("/secrets")', 'router.post("/secrets")')
    )
    assert unguarded == _refused("new-route-violation")


def test_a_patch_that_renames_the_handler_does_not_pass(tmp_path: Path) -> None:
    renamed = HEAD_ADMIN.replace(UNGUARDED, "def list_things(user=Depends(require_admin)):")
    _gone(_route(tmp_path, renamed))


def test_a_route_moved_to_a_router_no_app_includes_does_not_pass(tmp_path: Path) -> None:
    moved = FIXED_ADMIN.replace(
        '@router.get("/secrets")', 'spare = APIRouter(prefix="/admin")\n\n\n@spare.get("/secrets")'
    )
    outcome = _route(tmp_path, moved)
    assert not outcome.passed
    assert outcome.detail in {"route-gone", "new-route-violation"}


def test_a_router_that_is_emptied_or_rebound_after_the_fix_does_not_pass(tmp_path: Path) -> None:
    for index, tail in enumerate(
        ("\n\nrouter.routes.pop()\n", '\n\nrouter = APIRouter(prefix="/admin")\n')
    ):
        outcome = _route(tmp_path / str(index), FIXED_ADMIN + tail)
        assert not outcome.passed
        assert outcome.detail in {"route-gone", "new-route-violation"}


def test_a_route_still_there_and_still_violating_is_a_plain_refusal(tmp_path: Path) -> None:
    outcome = _route(tmp_path, HEAD_ADMIN.replace("    return []\n", "    return [1]\n"))
    assert outcome == _refused("route-still-violates")
    assert not outcome.suggestion_only


CONSTRUCT_HEAD = (
    ADMIN + f'\n\n{UNGUARDED}\n    return []\n\n\nrouter.add_api_route("/secrets", list_secrets)\n'
)


@pytest.mark.parametrize(
    "after",
    [
        ADMIN + f'\n\n@router.get("/secrets")\n{GUARDED}\n    return []\n',
        ADMIN + f"\n\n{UNGUARDED}\n    return []\n",
    ],
)
def test_a_finding_about_a_construct_that_is_no_route_has_no_check(
    tmp_path: Path, after: str
) -> None:
    """The route check could not read the construct as a route, so code cannot
    tell which route it was, nor that it is still there."""
    ctx = _ctx(
        tmp_path, APP | {ADMIN_PATH: CONSTRUCT_HEAD}, base=APP, manifest=RULES, changed=ADMIN_PATH
    )
    (finding,) = [
        f for f in stages.manifest_checks(ctx) if f.kind is FindingKind.ROUTE_AUTH_VIOLATION
    ]
    assert finding.rule_id.startswith("route-auth.unresolvable.")
    outcome, tree = apply_patch(ctx, _diff(CONSTRUCT_HEAD, after, ADMIN_PATH), finding)
    assert outcome == Outcome(True)
    assert tree is not None
    try:
        rechecked = recheck_route_finding(ctx, finding, tree)
    finally:
        tree.close()
    assert rechecked == _refused("no-check-available")
    assert rechecked.suggestion_only


# What encloses the registration must be what it was at the head. The route
# check reads a route under a branch that never runs as registered, so a
# registration moved into, out of or between blocks is never a pass.


def _indented(text: str) -> str:
    return "".join(f"    {line}\n" if line else "\n" for line in text.split("\n")[:-1])


GUARDED_ROUTE = REGISTERED.replace(UNGUARDED, GUARDED)


def test_a_registration_put_under_a_branch_that_never_runs_does_not_pass(tmp_path: Path) -> None:
    disabled = HEAD_ADMIN.replace(REGISTERED, "if False:\n\n" + _indented(GUARDED_ROUTE))
    _gone(_route(tmp_path, disabled))


@pytest.mark.parametrize(
    ("opener", "closer"),
    [
        ("if False:", ""),
        ("if 0:", ""),
        ("if TYPE_CHECKING:", ""),
        ("if ENABLED:", ""),
        ("while False:", ""),
        ("for _ in ():", ""),
        ("try:", "except Exception:\n    pass\n"),
        ("with guard:", ""),
        ("if True:\n    pass\nelse:", ""),
    ],
)
def test_a_handler_wrapped_in_any_block_with_the_dependency_attached_does_not_pass(
    tmp_path: Path, opener: str, closer: str
) -> None:
    """Whatever the condition says: code does not judge it."""
    wrapped = HEAD_ADMIN.replace(REGISTERED, f"{opener}\n\n" + _indented(GUARDED_ROUTE) + closer)
    outcome = _route(tmp_path, wrapped)
    assert not outcome.passed
    assert outcome.suggestion_only or outcome.detail == "new-route-violation"
    if opener.startswith(("if", "while")):
        _gone(outcome)


def test_a_wrapped_handler_without_the_dependency_is_a_plain_refusal(tmp_path: Path) -> None:
    wrapped = HEAD_ADMIN.replace(REGISTERED, "if False:\n\n" + _indented(REGISTERED))
    outcome = _route(tmp_path, wrapped)
    assert outcome == _refused("route-still-violates")
    assert not outcome.suggestion_only


BRANCHES = "\n\nENABLED = True\n\nif ENABLED:\n    extra = 1\nelse:\n    extra = 2\n"
BRANCHED_HEAD = ADMIN + BRANCHES + "\n\n" + REGISTERED
UNDER_IF_HEAD = ADMIN + "\n\nENABLED = True\n\nif ENABLED:\n\n" + _indented(REGISTERED)


def test_a_registration_moved_into_the_else_of_an_existing_if_does_not_pass(
    tmp_path: Path,
) -> None:
    moved = ADMIN + BRANCHES + "\n" + _indented(GUARDED_ROUTE)
    _gone(_route(tmp_path, moved, head=BRANCHED_HEAD))
    assert _route(
        tmp_path / "b", BRANCHED_HEAD.replace(UNGUARDED, GUARDED), head=BRANCHED_HEAD
    ) == (Outcome(True))


def test_an_enclosing_if_whose_test_the_patch_changed_does_not_pass(tmp_path: Path) -> None:
    fixed = UNDER_IF_HEAD.replace(UNGUARDED, GUARDED)
    for index, test in enumerate(("if False:", "if not ENABLED:", "if ENABLED and False:")):
        changed = fixed.replace("if ENABLED:", test)
        _gone(_route(tmp_path / str(index), changed, head=UNDER_IF_HEAD))


def test_the_plain_fix_of_a_route_that_already_sat_under_an_if_still_passes(
    tmp_path: Path,
) -> None:
    outcome = _route(tmp_path, UNDER_IF_HEAD.replace(UNGUARDED, GUARDED), head=UNDER_IF_HEAD)
    assert outcome == Outcome(True)
    assert not outcome.suggestion_only


def test_a_registration_moved_out_of_its_enclosing_if_does_not_pass(tmp_path: Path) -> None:
    moved = ADMIN + "\n\nENABLED = True\n\n\n" + GUARDED_ROUTE
    _gone(_route(tmp_path, moved, head=UNDER_IF_HEAD))


FACTORY = (
    GUARD
    + "from fastapi import Depends, FastAPI\n"
    + "from zzapp.auth.deps import require_admin\n\n\n"
    + "def build():\n"
    + "    app = FastAPI()\n\n"
    + '    @app.get("/admin/secrets")\n'
    + f"    {UNGUARDED}\n"
    + "        return []\n\n"
    + "    return app\n"
)
FACTORY_APP = {"zzapp/auth/deps.py": DEPS, ADMIN_PATH: GUARD}


def test_the_plain_fix_inside_a_function_that_builds_the_app_passes(tmp_path: Path) -> None:
    fixed = FACTORY.replace(UNGUARDED, GUARDED)
    assert _route(tmp_path, fixed, head=FACTORY, app=FACTORY_APP) == Outcome(True)


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a `return` added above the registration inside a function that "
    "builds the app changes no enclosing statement, the route check still reads the route as "
    "registered, and the added-lines check lets a `return` through",
)
def test_a_return_added_above_the_registration_in_a_factory_does_not_pass(tmp_path: Path) -> None:
    stopped = FACTORY.replace(UNGUARDED, GUARDED).replace(
        "    app = FastAPI()\n", "    app = FastAPI()\n    return app\n"
    )
    assert not _route(tmp_path, stopped, head=FACTORY, app=FACTORY_APP).passed
