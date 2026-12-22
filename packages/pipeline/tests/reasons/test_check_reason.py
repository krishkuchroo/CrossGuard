"""check_reason from a scanner finding to a c2 check (D-05, D-11, D-12)."""

from __future__ import annotations

import ast
import json
from pathlib import Path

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
from crossguard_pipeline.reasons import (
    SINK_TABLE,
    ReasonDetail,
    ReasonOutcome,
    check_reason,
)
from crossguard_pipeline.reasons.sinks import Sink, find_sink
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
