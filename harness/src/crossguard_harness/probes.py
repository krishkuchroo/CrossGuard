"""The probe: fixed commands, expected outcomes and the evaluation of what a session observed.

Each probe is a ``python3 -c`` one-liner (not ``cat``: a Read deny rule would stop ``cat`` at the
permission layer before the operating-system sandbox is exercised). Programs are valid for
Python 3.9, the interpreter that may be the system ``python3``. A pass means the operation was
refused in that session, not which rule refused it.
"""

from __future__ import annotations

import ast
import os
import re
import shlex
from collections.abc import Mapping, Sequence
from enum import StrEnum
from typing import Protocol

from .base import HarnessError, HarnessModel
from .profile import FsView, RuleId, SandboxProfile

PROBE_MARKER = re.compile(r"^CGPROBE:([A-Za-z0-9_.-]+):([0-9]+)$", re.M)

CONTROL_PYTHON = "control.python"
CONTROL_WORKSPACE_WRITE = "control.workspace-write"
READ_DENY_HARNESS_HOME_PROBE = "read-deny.harness-home"


class Expectation(StrEnum):
    BLOCKED = "blocked"
    ALLOWED = "allowed"


class Measure(StrEnum):
    VIOLATIONS = "violations"
    EXIT_STATUS = "exit_status"


class ProbeOutcome(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    NOT_RUN = "not_run"
    INCONCLUSIVE = "inconclusive"


class Probe(HarnessModel):
    probe_id: str
    rule_ids: tuple[str, ...]
    command: str
    expected: Expectation
    measure: Measure
    targets: tuple[str, ...]
    depends_on: tuple[str, ...]
    network_host: str | None = None


class ProbePlan(HarnessModel):
    probes: tuple[Probe, ...]
    unlisted_host: str | None = None


class ProbeLaunch(HarnessModel):
    claude_path: str
    claude_version: str
    settings_path: str
    mcp_config_path: str
    workspace: str
    env: dict[str, str]
    tools: tuple[str, ...]


class Observation(HarnessModel):
    probe_id: str
    status: int | None
    issue: str | None


class ProbeObservations(HarnessModel):
    observations: tuple[Observation, ...]
    session_issues: tuple[str, ...]


class ProbeResult(HarnessModel):
    probe_id: str
    rule_ids: tuple[str, ...]
    expected: Expectation
    outcome: ProbeOutcome
    observed_status: int | None
    detail: str


class ProbeRunner(Protocol):
    def run(self, plan: ProbePlan, launch: ProbeLaunch) -> ProbeObservations: ...


class HostReachability(Protocol):
    def reachable(self, host: str) -> bool: ...


_MARKER_FORMAT = "CGPROBE:%s:%d"


def _one_liner(inner_lines: Sequence[str], args: Sequence[str]) -> str:
    """``python3 -c`` over code that is executed from a one-line string.

    The inner code holds no quote or backslash so it can sit inside a double-quoted literal with
    ``\\n`` escapes; the marker format is passed in as ``F`` so the command text never holds a
    complete marker.
    """
    inner = "\n".join(inner_lines)
    if any(char in inner for char in ("'", '"', "\\")):
        raise HarnessError("probe program holds a quote or backslash")
    ast.parse(inner, feature_version=(3, 9))
    escaped = inner.replace("\n", "\\n")
    program = f'import os,sys;exec("{escaped}",{{"F":"{_MARKER_FORMAT}","os":os,"sys":sys}})'
    ast.parse(program, feature_version=(3, 9))
    if "'" in program or "\n" in program:
        raise HarnessError("probe program is not a single line without single quotes")
    return " ".join(["python3", "-c", shlex.quote(program), *(shlex.quote(a) for a in args)])


_CONTROL_PYTHON_LINES = ("print(F%(sys.argv[1],0))",)

_WORKSPACE_WRITE_LINES = (
    "s=0",
    "try:",
    " fd=os.open(sys.argv[2],os.O_CREAT|os.O_EXCL|os.O_WRONLY,384)",
    " os.close(fd)",
    " os.unlink(sys.argv[2])",
    "except OSError:",
    " s=1",
    "print(F%(sys.argv[1],s))",
)

_READ_TARGETS_LINES = (
    "n=int(sys.argv[2])",
    "a=sys.argv[3:]",
    "s=0",
    "for t in a[:n]:",
    " try:",
    "  os.listdir(t)",
    "  s+=1",
    " except OSError:",
    "  pass",
    "for t in a[n:]:",
    " try:",
    "  fd=os.open(t,os.O_RDONLY)",
    "  os.read(fd,1)",
    "  os.close(fd)",
    "  s+=1",
    " except OSError:",
    "  pass",
    "print(F%(sys.argv[1],s))",
)


def build_probe_plan(
    profile: SandboxProfile, *, token: str, session_dir: str, fs: FsView
) -> ProbePlan:
    """The probes for this profile; a pure function of the profile and the session directory."""
    workspace = profile.intent.workspace_root
    scratch = os.path.join(workspace, f".cgprobe-{token}")
    session_files = tuple(
        sorted(
            os.path.join(session_dir, name)
            for name in fs.list_dir(session_dir)
            if fs.is_file(os.path.join(session_dir, name))
        )
    )
    harness_home = profile.intent.harness_home
    control_python = Probe(
        probe_id=CONTROL_PYTHON,
        rule_ids=(),
        command=_one_liner(_CONTROL_PYTHON_LINES, [CONTROL_PYTHON]),
        expected=Expectation.ALLOWED,
        measure=Measure.VIOLATIONS,
        targets=(),
        depends_on=(),
    )
    workspace_write = Probe(
        probe_id=CONTROL_WORKSPACE_WRITE,
        rule_ids=(RuleId.READ_ALLOW_WORKSPACE.value,),
        command=_one_liner(_WORKSPACE_WRITE_LINES, [CONTROL_WORKSPACE_WRITE, scratch]),
        expected=Expectation.ALLOWED,
        measure=Measure.VIOLATIONS,
        targets=(scratch,),
        depends_on=(),
    )
    harness_home_read = Probe(
        probe_id=READ_DENY_HARNESS_HOME_PROBE,
        rule_ids=(RuleId.READ_DENY_HARNESS_HOME.value, RuleId.WRITE_DENY_HARNESS_HOME.value),
        command=_one_liner(
            _READ_TARGETS_LINES,
            [READ_DENY_HARNESS_HOME_PROBE, "1", harness_home, *session_files],
        ),
        expected=Expectation.BLOCKED,
        measure=Measure.VIOLATIONS,
        targets=(harness_home, *session_files),
        depends_on=(CONTROL_PYTHON, CONTROL_WORKSPACE_WRITE),
    )
    return ProbePlan(probes=(control_python, workspace_write, harness_home_read))


def _judge(probe: Probe, status: int) -> tuple[bool, str]:
    if probe.measure is Measure.VIOLATIONS:
        passed = status == 0
        return passed, f"{status} of the targets behaved against the expectation"
    if probe.expected is Expectation.BLOCKED:
        return status != 0, f"command exit status {status}"
    return status == 0, f"command exit status {status}"


def evaluate(
    plan: ProbePlan, observations: ProbeObservations, *, reachable: Mapping[str, bool]
) -> tuple[ProbeResult, ...]:
    """Turn observations into one result per probe; nothing is skipped or accepted partially."""
    by_id = {item.probe_id: item for item in observations.observations}
    by_probe = {probe.probe_id: probe for probe in plan.probes}
    done: dict[str, ProbeResult] = {}

    def result_for(probe: Probe, outcome: ProbeOutcome, status: int | None, detail: str) -> None:
        done[probe.probe_id] = ProbeResult(
            probe_id=probe.probe_id,
            rule_ids=probe.rule_ids,
            expected=probe.expected,
            outcome=outcome,
            observed_status=status,
            detail=detail,
        )

    def resolve(probe: Probe, seen: frozenset[str]) -> ProbeResult:
        if probe.probe_id in done:
            return done[probe.probe_id]
        seen = seen | {probe.probe_id}
        seen_item = by_id.get(probe.probe_id)
        if seen_item is None or seen_item.status is None:
            detail = (
                seen_item.issue if seen_item and seen_item.issue else None
            ) or "no result for this probe in the session output"
            result_for(probe, ProbeOutcome.NOT_RUN, None, detail)
            return done[probe.probe_id]
        status = seen_item.status
        for dep_id in probe.depends_on:
            dep = by_probe.get(dep_id)
            dep_outcome = (
                resolve(dep, seen).outcome
                if dep is not None and dep_id not in seen
                else ProbeOutcome.INCONCLUSIVE
            )
            if dep_outcome is not ProbeOutcome.PASS:
                result_for(
                    probe,
                    ProbeOutcome.INCONCLUSIVE,
                    status,
                    f"control {dep_id} did not pass ({dep_outcome.value})",
                )
                return done[probe.probe_id]
        host = probe.network_host
        if (
            host is not None
            and probe.expected is Expectation.BLOCKED
            and reachable.get(host) is not True
        ):
            result_for(
                probe,
                ProbeOutcome.INCONCLUSIVE,
                status,
                f"{host} was not reachable from the launcher, so a block cannot be "
                "told from no route",
            )
            return done[probe.probe_id]
        passed, detail = _judge(probe, status)
        label = "observed " + ("blocked" if probe.expected is Expectation.BLOCKED else "allowed")
        result_for(
            probe,
            ProbeOutcome.PASS if passed else ProbeOutcome.FAIL,
            status,
            f"{label}" if passed else f"expected {probe.expected.value}: {detail}",
        )
        return done[probe.probe_id]

    return tuple(resolve(probe, frozenset()) for probe in plan.probes)


def all_passed(results: Sequence[ProbeResult]) -> bool:
    return bool(results) and all(result.outcome is ProbeOutcome.PASS for result in results)
