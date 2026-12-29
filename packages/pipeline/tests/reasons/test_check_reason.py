"""check_reason from a scanner finding to a c2 check, hostile input that must
not raise, and what the package may read (D-04, D-05, D-11, D-12)."""

from __future__ import annotations

import ast
import builtins
import importlib
import inspect
import io
import json
import os
import time
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from crossguard_contracts import (
    Check,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    LineRange,
    ReasonCode,
)
from crossguard_pipeline.conformance import PythonTree
from crossguard_pipeline.reasons import (
    SINK_TABLE,
    ReasonDetail,
    ReasonOutcome,
    Trees,
    check_reason,
)
from crossguard_pipeline.reasons.sinks import Sink, SinkFamily, find_sink
from crossguard_testkit import examples

RECORDING = Path(__file__).resolve().parent.parent / "fixtures/recordings/python_findings"
SHELL_RULE = "crossguard.python.subprocess-shell"
SHELL = ("semgrep", SHELL_RULE, "CWE-78")
EVAL = ("semgrep", "crossguard.python.eval-exec", "CWE-95")

CONFIRMED = ReasonOutcome(True, None)
CHECKED = [reason for reason in ReasonCode if reason is not ReasonCode.OTHER]


def _not(detail: ReasonDetail) -> ReasonOutcome:
    return ReasonOutcome(False, detail)


def _finding(
    rule: tuple[str, str, str | None],
    lines: tuple[int, int] | None,
    *,
    file: str = "app/mod.py",
    **update: object,
) -> Finding:
    tool, rule_id, cwe = rule
    return examples.finding().model_copy(
        update={
            "resolution": None,
            "resolution_reason": None,
            "tool": tool,
            "rule_id": rule_id,
            "cwe": cwe,
            "file": file,
            "lines": None if lines is None else LineRange(start=lines[0], end=lines[1]),
            **update,
        }
    )


def _marked(src: str, marker: str = "# sink") -> tuple[int, int]:
    lines = [n for n, line in enumerate(src.splitlines(), start=1) if marker in line]
    assert lines, "the source marks no line"
    return lines[0], lines[-1]


def _recorded_shell_finding() -> tuple[Finding, str]:
    """The Semgrep result on ``subprocess.call(cmd, shell=True)`` of the recording
    and the head file it was recorded on, the planted value replaced by a word."""
    results = json.loads((RECORDING / "calls/head-semgrep-0.json").read_text(encoding="utf-8"))
    (result,) = [r for r in results["results"] if r["check_id"] == SHELL_RULE]
    file = str(result["path"]).removeprefix("tree/")
    lines = (int(result["start"]["line"]), int(result["end"]["line"]))
    recipe = (RECORDING / "recipe/head" / f"{file}.recipe").read_text(encoding="utf-8")
    source = recipe.replace("@@SECRET:password@@", "word")
    assert "@@" not in source
    return _finding(SHELL, lines, file=file), source


SHELL_SRC = "import subprocess\n\n\ndef f(x):\n    return subprocess.call(x, shell=True)  # sink\n"
LITERAL_SRC = SHELL_SRC.replace("call(x,", 'call("ls",')


def test_other_has_no_checker_and_no_check() -> None:
    finding, source = _recorded_shell_finding()
    assert check_reason(ReasonCode.OTHER, finding, source.encode()) is None
    assert check_reason(ReasonCode.OTHER, finding, None) is None
    assert check_reason(ReasonCode.OTHER, _finding(("nobody", "x", None), None), b"\x00") is None
    literal = _finding(SHELL, _marked(LITERAL_SRC))
    assert check_reason(ReasonCode.OTHER, literal, LITERAL_SRC.encode()) is None


def test_the_recorded_finding_reaches_its_own_sink_and_a_name_is_not_confirmed() -> None:
    finding, source = _recorded_shell_finding()
    assert finding.lines is not None and finding.file == "app/handlers.py"
    lines = (finding.lines.start, finding.lines.end)
    sink = find_sink(ast.parse(source), finding.file, lines, SINK_TABLE["semgrep", SHELL_RULE])
    assert isinstance(sink, Sink)
    assert sink.callee.name == "subprocess.call"
    assert isinstance(sink.argument, ast.Name) and sink.argument.id == "cmd"
    assert sink.function is not None and sink.function.name == "run"

    outcome = check_reason(ReasonCode.CONSTANT_INPUT, finding, source.encode())
    assert outcome == _not(ReasonDetail.CANNOT_CONFIRM)
    assert outcome is not None
    assert outcome.check() == Check(name="c2", passed=False, detail="cannot-confirm")


def test_the_recorded_line_with_a_literal_is_a_passed_c2_check() -> None:
    finding, source = _recorded_shell_finding()
    literal = source.replace(
        "subprocess.call(cmd, shell=True)", 'subprocess.call("ls", shell=True)'
    )
    assert literal != source
    outcome = check_reason(ReasonCode.CONSTANT_INPUT, finding, literal.encode())
    assert outcome == CONFIRMED
    assert outcome is not None
    assert outcome.check() == Check(name="c2", passed=True)
    assert outcome.check().detail == ""


def test_every_other_recorded_call_reaches_a_sink_too() -> None:
    _, source = _recorded_shell_finding()
    cases = {
        ("semgrep", "crossguard.python.pickle-deserialisation", "CWE-502"): 12,
        ("bandit", "B301", "CWE-502"): 12,
        ("bandit", "B602", "CWE-78"): 16,
        ("semgrep", "crossguard.python.eval-exec", "CWE-95"): 20,
        ("bandit", "B307", "CWE-78"): 20,
        ("semgrep", "crossguard.python.yaml-load", "CWE-502"): 24,
        ("bandit", "B506", "CWE-20"): 24,
    }
    for rule, line in cases.items():
        finding = _finding(rule, (line, line), file="app/handlers.py")
        outcome = check_reason(ReasonCode.CONSTANT_INPUT, finding, source.encode())
        assert outcome == _not(ReasonDetail.CANNOT_CONFIRM), rule


@pytest.mark.parametrize(
    "rule",
    [
        ("semgrep", "python.lang.security.audit.subprocess-shell-true", "CWE-78"),
        ("semgrep", "B602", "CWE-78"),
        ("bandit", SHELL_RULE, "CWE-78"),
        ("bandit", "B604", "CWE-78"),
        ("bandit", "B404", "CWE-78"),
        ("gitleaks", SHELL_RULE, "CWE-78"),
        ("crossguard", "llm.net-new.cwe-78", "CWE-78"),
        ("semgrep", SHELL_RULE, "CWE-89"),
        ("semgrep", SHELL_RULE, "CWE-502"),
        ("semgrep", SHELL_RULE, "CWE-20"),
        ("semgrep", SHELL_RULE, None),
        ("bandit", "B506", "CWE-502"),
    ],
)
def test_a_rule_the_table_does_not_know_is_not_checked(rule: tuple[str, str, str | None]) -> None:
    finding = _finding(rule, _marked(LITERAL_SRC))
    for reason in CHECKED:
        outcome = check_reason(reason, finding, LITERAL_SRC.encode())
        assert outcome == _not(ReasonDetail.RULE_NOT_IN_TABLE), reason


def test_only_a_scanner_sast_finding_has_a_sink() -> None:
    lines = _marked(LITERAL_SRC)
    net_new = _finding(SHELL, lines, kind=FindingKind.LLM_NET_NEW, source=FindingSource.LLM)
    secret = _finding(SHELL, lines, finding_class=FindingClass.SECRET)
    for finding in (net_new, secret):
        outcome = check_reason(ReasonCode.CONSTANT_INPUT, finding, LITERAL_SRC.encode())
        assert outcome == _not(ReasonDetail.RULE_NOT_IN_TABLE)
    scanner = _finding(SHELL, lines)
    assert check_reason(ReasonCode.CONSTANT_INPUT, scanner, LITERAL_SRC.encode()) == CONFIRMED


@pytest.mark.parametrize("file", ["app/mod.js", "app/notes.txt", "Makefile", "app/mod.py.bak"])
def test_a_file_that_is_not_python_is_not_checked(file: str) -> None:
    finding = _finding(SHELL, _marked(LITERAL_SRC), file=file)
    outcome = check_reason(ReasonCode.CONSTANT_INPUT, finding, LITERAL_SRC.encode())
    assert outcome == _not(ReasonDetail.NOT_PYTHON)


def test_a_script_with_a_python_first_line_is_python() -> None:
    src = "#!/usr/bin/env python3\n" + LITERAL_SRC
    finding = _finding(SHELL, _marked(src), file="scripts/runner")
    assert check_reason(ReasonCode.CONSTANT_INPUT, finding, src.encode()) == CONFIRMED
    assert check_reason(ReasonCode.CONSTANT_INPUT, finding, None) == _not(ReasonDetail.NOT_PYTHON)


NOT_PARSED = {
    "no source": None,
    "bytes that are not UTF-8": LITERAL_SRC.encode() + b"# \xff\xfe\n",
    "a source CPython refuses": b"def f(:\n    pass\n",
    "a NUL byte": LITERAL_SRC.encode() + b"\x00",
    "another declared encoding": b"# -*- coding: latin-1 -*-\n" + LITERAL_SRC.encode(),
    "an encoding that hides text": b"# coding: utf-7\n" + LITERAL_SRC.encode(),
    "an unknown declared encoding": b"# coding: no-such-codec\n" + LITERAL_SRC.encode(),
    "a carriage return alone": LITERAL_SRC.encode().replace(b"\n\n\n", b"\n# a\rb = 1\n\n"),
}


@pytest.mark.parametrize("source", list(NOT_PARSED.values()), ids=list(NOT_PARSED))
def test_a_source_that_is_not_read_as_the_tools_read_it_is_not_parsed(source: bytes | None) -> None:
    finding = _finding(SHELL, _marked(LITERAL_SRC))
    for reason in CHECKED:
        assert check_reason(reason, finding, source) == _not(ReasonDetail.FILE_NOT_PARSED), reason


def test_a_declared_utf8_and_windows_line_ends_are_read() -> None:
    src = "# -*- coding: utf-8 -*-\n" + LITERAL_SRC
    finding = _finding(SHELL, _marked(src))
    assert check_reason(ReasonCode.CONSTANT_INPUT, finding, src.encode()) == CONFIRMED
    windows = src.replace("\n", "\r\n").encode()
    assert check_reason(ReasonCode.CONSTANT_INPUT, finding, windows) == CONFIRMED
    with_mark = b"\xef\xbb\xbf" + LITERAL_SRC.encode()
    finding = _finding(SHELL, _marked(LITERAL_SRC))
    assert check_reason(ReasonCode.CONSTANT_INPUT, finding, with_mark) == CONFIRMED


def test_an_encoding_that_hides_text_would_change_what_the_literal_is() -> None:
    # Read as UTF-8 the argument is one literal; CPython, told UTF-7, reads a
    # literal joined with a parameter. The file is refused before it is parsed.
    src = (
        b"# coding: utf-7\nimport subprocess\n\n\ndef f(x):\n"
        b'    return subprocess.call("ls+ACI- +- x +- +ACI-", shell=True)\n'
    )
    read_by_python = ast.parse(src)
    call = next(n for n in ast.walk(read_by_python) if isinstance(n, ast.Call))
    assert isinstance(call.args[0], ast.BinOp)
    outcome = check_reason(ReasonCode.CONSTANT_INPUT, _finding(SHELL, (6, 6)), src)
    assert outcome == _not(ReasonDetail.FILE_NOT_PARSED)


def test_a_finding_without_lines_or_past_the_end_has_no_sink() -> None:
    source = LITERAL_SRC.encode()
    past = _finding(SHELL, (40, 41))
    assert check_reason(ReasonCode.CONSTANT_INPUT, past, source) == _not(
        ReasonDetail.SINK_NOT_FOUND
    )
    without = _finding(SHELL, None, finding_class=FindingClass.SAST)
    assert without.lines is None
    assert check_reason(ReasonCode.CONSTANT_INPUT, without, source) == _not(
        ReasonDetail.SINK_NOT_FOUND
    )
    assert check_reason(ReasonCode.CONSTANT_INPUT, _finding(SHELL, (1, 1)), b"") == _not(
        ReasonDetail.SINK_NOT_FOUND
    )


def test_two_sinks_on_the_lines_are_not_checked() -> None:
    src = SHELL_SRC.replace("  # sink", '; subprocess.call("ls", shell=True)  # sink')
    finding = _finding(SHELL, _marked(src))
    for reason in CHECKED:
        assert check_reason(reason, finding, src.encode()) == _not(ReasonDetail.SINK_AMBIGUOUS)


@pytest.mark.parametrize(
    ("reason", "rule", "src"),
    [
        (ReasonCode.PARAMETERIZED_QUERY, SHELL, LITERAL_SRC),
        (ReasonCode.PARAMETERIZED_QUERY, EVAL, 'def f():\n    return eval("1")  # sink\n'),
        (ReasonCode.SAFE_API_VARIANT, EVAL, 'def f():\n    return eval("1")  # sink\n'),
        (
            ReasonCode.SAFE_API_VARIANT,
            ("semgrep", "crossguard.python.sql-string-build", "CWE-89"),
            'def f(cur):\n    return cur.execute("select 1", ())  # sink\n',
        ),
    ],
)
def test_a_reason_that_is_not_for_the_sinks_family_is_not_checked(
    reason: ReasonCode, rule: tuple[str, str, str], src: str
) -> None:
    outcome = check_reason(reason, _finding(rule, _marked(src)), src.encode())
    assert outcome == _not(ReasonDetail.REASON_NOT_FOR_THIS_SINK)


def test_every_detail_is_one_of_the_closed_list_and_none_is_the_gates_word() -> None:
    assert not {"absent", "failed"} & {detail.value for detail in ReasonDetail}
    finding, source = _recorded_shell_finding()
    sources: list[bytes | None] = [source.encode(), LITERAL_SRC.encode(), b"", None, b"\xff", b"("]
    findings = [finding, _finding(SHELL, (5, 5)), _finding(("bandit", "B999", None), (1, 1))]
    seen: set[ReasonDetail | None] = set()
    for reason in CHECKED:
        for one in findings:
            for data in sources:
                outcome = check_reason(reason, one, data)
                assert isinstance(outcome, ReasonOutcome)
                assert outcome.detail is None or isinstance(outcome.detail, ReasonDetail)
                assert outcome.confirmed == (outcome.detail is None)
                check = outcome.check()
                assert check.name == "c2" and check.passed is outcome.confirmed
                assert check.detail == ("" if outcome.detail is None else outcome.detail.value)
                seen.add(outcome.detail)
    assert {None, ReasonDetail.CANNOT_CONFIRM, ReasonDetail.FILE_NOT_PARSED} <= seen


# --- hostile input, purity, and what the package may read (Task 3) -----------------

B603 = ("bandit", "B603", "CWE-78")
SQL = ("semgrep", "crossguard.python.sql-string-build", "CWE-89")
YAML = ("semgrep", "crossguard.python.yaml-load", "CWE-502")
ANCHOR = "app.security.clean"
FOR_ALL = {ANCHOR: frozenset(SinkFamily)}
SECURITY = (
    "def clean(value):\n    if not value.isalnum():\n        raise ValueError\n    return value\n"
)
VIEWS = "app/views.py"
LIMIT = 2_000_000
WHOLE_FILE = (1, 10_000_000)
CANNOT = ReasonOutcome(False, ReasonDetail.CANNOT_CONFIRM)


def _shell_call(argument: str, callee: str = "subprocess.call") -> str:
    return f"import subprocess\n\n\ndef f(x):\n    return {callee}({argument}, shell=True)\n"


def _nested_ifs(depth: int) -> str:
    lines = ["import subprocess", "", "", "def f(x):"]
    lines.extend(" " * (4 + level) + "if x:" for level in range(depth))
    lines.append(" " * (4 + depth) + "subprocess.call(x, shell=True)")
    return "\n".join(lines) + "\n"


def _elif_chain(length: int) -> str:
    lines = ["import subprocess", "", "", "def f(x):", "    if x == 0:", "        pass"]
    for index in range(1, length):
        lines.extend([f"    elif x == {index}:", "        pass"])
    lines.extend(["    else:", "        subprocess.call(x, shell=True)"])
    return "\n".join(lines) + "\n"


HOSTILE: dict[str, bytes] = {
    "three thousand brackets around the argument": _shell_call(
        "(" * 3000 + "x" + ")" * 3000
    ).encode(),
    "two thousand nested ifs around the sink": _nested_ifs(2000).encode(),
    "five thousand literals joined as the argument": _shell_call(
        " + ".join(['"a"'] * 5000)
    ).encode(),
    "five thousand attributes as the callee": _shell_call(
        "x", "subprocess." + ".".join(["a"] * 5000)
    ).encode(),
    "five thousand attributes as the argument": _shell_call("x." + ".".join(["a"] * 5000)).encode(),
    "three thousand nots before the argument": _shell_call("not " * 3000 + "x").encode(),
    "a thousand lambdas around the argument": _shell_call("lambda: " * 1000 + "x").encode(),
    "three thousand branches before the sink": _elif_chain(3000).encode(),
    "a NUL byte": _shell_call("x").encode() + b"\x00",
    "an empty source": b"",
    "a megabyte of comment": b"#" * 1_000_000,
    "a megabyte of comment before the call": b"#" * 1_000_000 + b"\n" + _shell_call("x").encode(),
    "a name in a very wide range": _shell_call("x").encode(),
}


@pytest.mark.parametrize("source", list(HOSTILE.values()), ids=list(HOSTILE))
def test_no_input_makes_a_checker_raise_or_confirm(tmp_path: Path, source: bytes) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "mod.py").write_bytes(source)
    tree = PythonTree.load(tmp_path, max_bytes=LIMIT)
    trees = Trees(head=tree, reference=tree, sanitizers=FOR_ALL)
    finding = _finding(SHELL, WHOLE_FILE)
    started = time.monotonic()
    for reason in CHECKED:
        for given in (None, trees):
            outcome = check_reason(reason, finding, source, trees=given)
            assert isinstance(outcome, ReasonOutcome), reason
            assert not outcome.confirmed, reason
            assert isinstance(outcome.detail, ReasonDetail), reason
    assert time.monotonic() - started < 60


def test_the_deep_inputs_that_parse_are_walked_and_the_others_are_not_parsed() -> None:
    finding = _finding(SHELL, WHOLE_FILE)
    reason = ReasonCode.CONSTANT_INPUT
    parsed = ["five thousand literals joined as the argument", "a name in a very wide range"]
    for name in parsed:
        assert check_reason(reason, finding, HOSTILE[name]) == CANNOT, name
    refused = [
        "three thousand brackets around the argument",
        "two thousand nested ifs around the sink",
    ]
    for name in refused:
        assert check_reason(reason, finding, HOSTILE[name]) == _not(ReasonDetail.FILE_NOT_PARSED)
    callee = HOSTILE["five thousand attributes as the callee"]
    assert check_reason(reason, finding, callee) == _not(ReasonDetail.SINK_NOT_FOUND)


class _Raising:
    """Stands in for a tree: every attribute read raises."""

    def __getattr__(self, name: str) -> object:
        raise RuntimeError(name)


RAISED = ReasonOutcome(False, ReasonDetail.CHECK_ERROR)


def test_a_checker_that_raises_inside_answers_check_error() -> None:
    broken = cast(PythonTree, _Raising())
    argv = 'import subprocess\n\n\ndef f(x):\n    return subprocess.run(["ls", x])  # sink\n'
    trees = Trees(head=broken, reference=broken, sanitizers=FOR_ALL)
    outcome = check_reason(
        ReasonCode.SAFE_API_VARIANT, _finding(B603, _marked(argv)), argv.encode(), trees=trees
    )
    assert outcome == RAISED
    call = (
        "import subprocess\nfrom app.security import clean\n\n\ndef f(x):\n"
        "    return subprocess.call(clean(x), shell=True)  # sink\n"
    )
    finding = _finding(SHELL, _marked(call), file=VIEWS)
    reason = ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION
    assert check_reason(reason, finding, call.encode(), trees=trees) == RAISED
    odd = Trees(
        head=broken, reference=None, sanitizers=cast(Mapping[str, frozenset[SinkFamily]], (None, 3))
    )
    assert check_reason(reason, finding, call.encode(), trees=odd) == RAISED


@pytest.mark.parametrize(
    "error", [RecursionError, MemoryError, ValueError, KeyError, AssertionError]
)
def test_an_error_anywhere_below_the_guard_is_check_error(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    def explode(*args: object, **kwargs: object) -> None:
        raise error

    finding = _finding(SHELL, _marked(LITERAL_SRC))
    for target in ("find_sink", "row_for", "read_module", "is_python_file"):
        with monkeypatch.context() as patch:
            patch.setattr(f"crossguard_pipeline.reasons.dispatch.{target}", explode)
            for reason in CHECKED:
                assert check_reason(reason, finding, LITERAL_SRC.encode()) == RAISED, target
            assert check_reason(ReasonCode.OTHER, finding, LITERAL_SRC.encode()) is None


def test_arguments_of_the_wrong_kind_do_not_raise() -> None:
    finding = _finding(SHELL, _marked(LITERAL_SRC))
    source = LITERAL_SRC.encode()
    assert check_reason(cast(ReasonCode, "no_such_reason"), finding, source) == CANNOT
    assert check_reason(cast(ReasonCode, None), finding, source) == CANNOT
    assert check_reason(cast(ReasonCode, "other"), finding, source) is None
    for reason in CHECKED:
        assert check_reason(reason, cast(Finding, object()), source) == RAISED
        assert check_reason(reason, cast(Finding, None), source) == RAISED
        assert check_reason(reason, finding, cast(bytes, LITERAL_SRC)) == RAISED
        assert check_reason(reason, finding, cast(bytes, 7)) == RAISED
        outcome = check_reason(reason, finding, source, trees=cast(Trees, "trees"))
        assert isinstance(outcome, ReasonOutcome)
        assert outcome.confirmed is (reason is ReasonCode.CONSTANT_INPUT)


def _write(root: Path, files: dict[str, str]) -> PythonTree:
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return PythonTree.load(root, max_bytes=LIMIT)


def _views(body: str, *, imports: str = "") -> str:
    return (
        "import subprocess\n\nimport yaml\n\nfrom app.security import clean\n"
        f"{imports}\n\ndef f(cur, x):\n    {body}\n"
    )


MATRIX: dict[str, tuple[ReasonCode, tuple[str, str, str], str, frozenset[ReasonCode]]] = {
    "a literal command": (
        ReasonCode.CONSTANT_INPUT,
        SHELL,
        _views('return subprocess.call("ls -l", shell=True)  # sink'),
        frozenset(),
    ),
    "a literal query without values": (
        ReasonCode.CONSTANT_INPUT,
        SQL,
        _views('return cur.execute("select 1")  # sink'),
        frozenset(),
    ),
    "a name bound once to a literal": (
        ReasonCode.CONSTANT_INPUT,
        SHELL,
        _views('cmd = "ls -l"\n    return subprocess.call(cmd, shell=True)  # sink'),
        frozenset(),
    ),
    "an argv of literals": (
        ReasonCode.CONSTANT_INPUT,
        B603,
        _views('return subprocess.run(["ls", "-l"])  # sink'),
        frozenset({ReasonCode.SAFE_API_VARIANT}),
    ),
    "a literal query with values": (
        ReasonCode.PARAMETERIZED_QUERY,
        SQL,
        _views('return cur.execute("select * from t where a = %s", (x,))  # sink'),
        frozenset(),
    ),
    "an argv with a name in it": (
        ReasonCode.SAFE_API_VARIANT,
        B603,
        _views('return subprocess.run(["ls", "-l", x])  # sink'),
        frozenset(),
    ),
    "a yaml load with the library's loader": (
        ReasonCode.SAFE_API_VARIANT,
        YAML,
        _views("return yaml.load(x, Loader=yaml.SafeLoader)  # sink"),
        frozenset(),
    ),
    "a command under a false literal": (
        ReasonCode.UNREACHABLE_BRANCH,
        SHELL,
        _views("if False:\n        subprocess.call(x, shell=True)  # sink"),
        frozenset(),
    ),
    "a built query under a zero": (
        ReasonCode.UNREACHABLE_BRANCH,
        SQL,
        _views('while 0:\n        cur.execute("select " + x)  # sink'),
        frozenset(),
    ),
    "a literal command under a false literal": (
        ReasonCode.UNREACHABLE_BRANCH,
        SHELL,
        _views('if False:\n        subprocess.call("ls", shell=True)  # sink'),
        frozenset({ReasonCode.CONSTANT_INPUT}),
    ),
    "a sanitized command": (
        ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION,
        SHELL,
        _views("return subprocess.call(clean(x), shell=True)  # sink"),
        frozenset(),
    ),
    "a sanitized query": (
        ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION,
        SQL,
        _views("return cur.execute(clean(x))  # sink"),
        frozenset(),
    ),
    "a name bound once to a sanitized value": (
        ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION,
        SHELL,
        _views("cmd = clean(x)\n    return subprocess.call(cmd, shell=True)  # sink"),
        frozenset(),
    ),
}


WORDS = {
    "a name": "print(vars())",
    "an attribute": "sys._getframe()",
    "an attribute that is stored": "f.__dict__ = {}",
    "an imported name": "from unittest.mock import patch",
    "an imported module": "import builtins as b",
    "a word in a string": "print('the f_locals of a frame')",
    "a word in bytes": "print(b'the locals of it')",
    "a dotted name in a string": "print('sys.modules')",
    "an attribute a class pattern reads": (
        "match sys:\n    case object(modules=m):\n        print(m)"
    ),
    "the name of an argument": "print(modules=1)",
    "an attribute looked up by a literal name": "print(getattr(sys, 'modules'))",
    "an attribute looked up by a built name": "print(getattr(sys, 'mod' + 'ules'))",
    "a name built in a list": "print(getattr(*[sys, 'mod' + 'ules'], 'name'))",
    "the annotations of a function": "print(f.__annotations__)",
    "the types of a function": "print(typing.get_type_hints(f))",
    "the annotations, by a function": "print(inspect.get_annotations(f))",
    "a class that is given its subscript": "class A:\n    __class_getitem__ = print",
    "a docstring that is read": "'the modules'\nprint(__doc__)",
    "a docstring that is read by a function": "'the modules'\nprint(inspect.getdoc(f))",
    "a getter": "print(operator.attrgetter('mod' + 'ules'))",
    "a name resolved from a string": "print(pkgutil.resolve_name('sub' + 'process'))",
    "a name located from a string": "print(pydoc.locate('sub' + 'process'))",
    "all objects": "print(gc.get_objects())",
    "a function of the file": "def __getattr__(name):\n    return name",
}


@pytest.mark.parametrize("line", list(WORDS.values()), ids=list(WORDS))
def test_one_word_of_the_list_ends_every_confirmation_in_the_file(
    tmp_path: Path, line: str
) -> None:
    for number, (own, rule, src, _) in enumerate(MATRIX.values()):
        for place, text in (("after", f"{src}\n\n{line}\n"), ("before", f"{line}\n\n{src}")):
            compile(text, "case", "exec")
            trees = _matrix_trees(tmp_path / f"{number}-{place}", text)
            outcome = check_reason(
                own, _finding(rule, _marked(text), file=VIEWS), text.encode(), trees=trees
            )
            assert outcome == _not(ReasonDetail.CANNOT_CONFIRM), (own, place)


HONEST = {
    "a docstring with a word": '"""Queries for the modules."""',
    "a string of its own": "'vars and locals'",
    "a comment with a word": "# globals() is not used here",
    "a docstring nobody reads": "def g():\n    'Names of the modules.'",
    "an attribute with a literal name": "print(getattr(o, 'name', None))",
}


@pytest.mark.parametrize("line", list(HONEST.values()), ids=list(HONEST))
def test_a_word_that_does_nothing_ends_no_confirmation(tmp_path: Path, line: str) -> None:
    for number, (own, rule, src, _) in enumerate(MATRIX.values()):
        text = f"{line}\n\n{src}"
        trees = _matrix_trees(tmp_path / str(number), text)
        finding = _finding(rule, _marked(text), file=VIEWS)
        assert check_reason(own, finding, text.encode(), trees=trees) == CONFIRMED, own


def test_a_word_about_the_environment_ends_what_a_process_or_a_proxy_can_change(
    tmp_path: Path,
) -> None:
    for word in ("os.environ['A']", "os.environb", "os.putenv('A', 'b')", "'environ'"):
        for number, (own, rule, src, _) in enumerate(MATRIX.values()):
            text = f"print({word})\n\n{src}"
            trees = _matrix_trees(tmp_path / f"{len(word)}-{number}", text)
            finding = _finding(rule, _marked(text), file=VIEWS)
            outcome = check_reason(own, finding, text.encode(), trees=trees)
            family = SINK_TABLE[rule[0], rule[1]].family
            reads_it = family in (SinkFamily.PROCESS, SinkFamily.URL)
            assert outcome == (_not(ReasonDetail.CANNOT_CONFIRM) if reads_it else CONFIRMED), own


def _matrix_trees(root: Path, src: str) -> Trees:
    head = _write(root / "head", {"app/security.py": SECURITY, VIEWS: src})
    reference = _write(root / "reference", {"app/security.py": SECURITY})
    return Trees(head=head, reference=reference, sanitizers=FOR_ALL)


@pytest.mark.parametrize("case", list(MATRIX), ids=list(MATRIX))
def test_no_checker_confirms_merely_because_another_one_would(tmp_path: Path, case: str) -> None:
    own, rule, src, also = MATRIX[case]
    compile(src, "case", "exec")
    trees = _matrix_trees(tmp_path, src)
    finding = _finding(rule, _marked(src), file=VIEWS)
    confirmed = {
        reason
        for reason in CHECKED
        if cast(ReasonOutcome, check_reason(reason, finding, src.encode(), trees=trees)).confirmed
    }
    assert confirmed == {own, *also}
    assert check_reason(ReasonCode.OTHER, finding, src.encode(), trees=trees) is None


def test_every_checkable_reason_is_the_own_reason_of_a_matrix_case() -> None:
    assert {own for own, _, _, _ in MATRIX.values()} == set(CHECKED)


def test_equal_arguments_give_equal_outcomes(tmp_path: Path) -> None:
    for index, (_, rule, src, _) in enumerate(MATRIX.values()):
        trees = _matrix_trees(tmp_path / str(index), src)
        finding = _finding(rule, _marked(src), file=VIEWS)
        for reason in ReasonCode:
            first = check_reason(reason, finding, src.encode(), trees=trees)
            assert check_reason(reason, finding, src.encode(), trees=trees) == first
            assert check_reason(reason, finding, src.encode()) == check_reason(
                reason, finding.model_copy(), bytes(src.encode())
            )


def test_without_trees_no_checker_opens_a_file(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a checker opened a file")

    cases = [(rule, src) for _, rule, src, _ in MATRIX.values()]
    outcomes: list[ReasonOutcome | None] = []
    with monkeypatch.context() as patch:
        patch.setattr(builtins, "open", refuse)
        patch.setattr(io, "open", refuse)
        patch.setattr(os, "open", refuse)
        patch.setattr("crossguard_pipeline.scanning.fs.read_regular", refuse)
        patch.setattr("crossguard_pipeline.conformance.pytree.read_regular", refuse)
        for rule, src in cases:
            finding = _finding(rule, _marked(src), file=VIEWS)
            outcomes.extend(check_reason(reason, finding, src.encode()) for reason in ReasonCode)
    assert len(outcomes) == len(cases) * len(ReasonCode)
    assert outcomes.count(None) == len(cases)
    details = {outcome.detail for outcome in outcomes if outcome is not None}
    assert {None, ReasonDetail.NO_TREE, ReasonDetail.CANNOT_CONFIRM} <= details
    assert ReasonDetail.FILE_NOT_PARSED not in details


VERDICT_TYPES = {"FindingVerdict", "NetNewFinding", "Verdict", "VerdictEnvelope"}
VERDICT_FIELDS = {
    "rationale",
    "evidence_quote",
    "cited_file",
    "cited_lines",
    "cited_symbol",
    "disposition",
    "manifest_rule",
}
OUTSIDE_WORLD = {"subprocess", "os", "socket", "urllib", "pathlib", "shutil", "importlib"}
RUNS_CODE = {"open", "eval", "exec", "compile", "__import__", "getattr", "setattr"}


def _package_sources() -> list[Path]:
    package = importlib.import_module("crossguard_pipeline.reasons").__file__
    assert package is not None
    sources = sorted(Path(package).parent.glob("*.py"))
    assert [source.name for source in sources] == [
        "__init__.py",
        "bindings.py",
        "constant.py",
        "dispatch.py",
        "options.py",
        "outcome.py",
        "query.py",
        "safe_api.py",
        "sanitizer.py",
        "sinks.py",
        "statement.py",
        "texts.py",
        "undisturbed.py",
        "unreachable.py",
    ]
    return sources


def test_the_package_reads_nothing_of_a_verdict_but_the_reason_code() -> None:
    for source in _package_sources():
        tree = ast.parse(source.read_text(encoding="utf-8"))
        imported: set[str] = set()
        modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules.add((node.module or "").split(".")[0])
                imported.update(alias.name for alias in node.names)
        attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        assert not (imported | names | attributes) & VERDICT_TYPES, source.name
        assert attributes.isdisjoint(VERDICT_FIELDS), source.name
        assert modules.isdisjoint(OUTSIDE_WORLD), source.name
        assert names.isdisjoint(RUNS_CODE), source.name


def test_check_reason_has_no_parameter_for_anything_else_of_a_verdict() -> None:
    parameters = inspect.signature(check_reason).parameters
    assert list(parameters) == ["reason", "finding", "source", "trees"]
    assert parameters["trees"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["trees"].default is None
    fields = {field for field in Trees.__dataclass_fields__}
    assert fields == {"head", "reference", "sanitizers"}
    assert check_reason.__doc__ is not None and "anchor" in check_reason.__doc__.lower()
