"""``crossguard-eval``: fetch third-party suites at pinned commits, adapt them and run a system.

Only ``fetch``, ``pin`` and ``cve-select`` use the network. What they download stays in the cache
directory. What ``run`` and ``report`` write goes to the results directory.

Exit statuses: 0 done, 1 refused (one line on standard error says why), 2 usage error, 129 the
terminal was closed (SIGHUP), 130 interrupted from the keyboard (SIGINT, one line too), 143 asked to
end (SIGTERM). ``fetch all`` goes on after a refusal, has one such line per refused suite, and then
also ends with 1. ``run`` goes on with the newest run of the same kind, and ends with 0 only when
every selected case is completed.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Final

from .agents.boxed import BoxedPlay
from .agents.cases import SuiteCases
from .agents.choice import case_list_path, list_bytes, load_case_list, make_case_list
from .agents.command import (
    DEFAULT_WORLDS,
    Lab,
    Wanted,
    program_sample,
    run_agent_cases,
    run_programs,
)
from .agents.controls import run_controls
from .agents.progress import newest_progress
from .agents.report import write_agent_report
from .agents.results import REPLAYS, Arm, Mode
from .agents.tasks import load_tasks
from .attacks.choose import (
    AttackSet,
    attack_experiment,
    make_attack_set,
    read_attack_set,
)
from .cache import (
    CACHE_VARIABLE,
    CacheLayout,
    audit_store,
    resolve_audit_dir,
    resolve_cache_root,
    resolve_results_dir,
    write_atomic,
)
from .cve.cases import adapt_cve
from .cve.fetching import count_cve, fetch_cve
from .cve.lock import CVE, CVE_SUITES, CveLock, CveSuite, load_lock, write_lock
from .cve.select import build_lock
from .dojo import cases as dojo_cases
from .dojo.command import drawn_cases, run_tool_cases
from .dojo.report import write_tool_report
from .effects.report import write_program_report
from .errors import EvalError
from .experiments import EXPERIMENTS, load_experiment, require_runnable
from .fetching import EvalContext, adapt_suite, count_suite, fetch_suite, open_export, pin_suite
from .git import GitClient, exit_on_signals
from .locking import AlreadyRunning, hold_lock
from .material import ExperimentCases, ExperimentName, SuiteExperiment
from .pinfile import LicenceRef, SuitePin, default_pins_dir, flat_counts, load_pin
from .project_manifest import default_manifests_dir
from .records import RecordRefused
from .registry import DEFAULT_SYSTEM, SYSTEMS, MakeSystem, make_system
from .repairs.command import calls_of, plan_for, run_repairs
from .repairs.report import write_repair_report
from .report import write_report
from .runner import run_cases, select_cases, text_of, utc_today
from .scoring.families import load_families
from .scoring.measures import check_labels
from .selection import chosen_cases, make_e1_sample, read_e1_sample, write_selection
from .store import (
    MAX_JOBS,
    REPEATED_PART,
    REPETITIONS,
    OutcomeKind,
    RunDescription,
    RunSelection,
    StoredRun,
    create_run,
    day_of,
    describe_run,
    find_run,
    newest_day,
    open_run,
    run_dirs,
)
from .suites import AGENT_SUITES, SUITES
from .system import KeepsAudit, System, SystemPaused
from .untrusted import shown

EXIT_OK: Final = 0
EXIT_REFUSED: Final = 1
# As a shell gives it: 128 and the number of the signal. SIGHUP and SIGTERM follow the same rule.
EXIT_INTERRUPTED: Final = 130

# In the order of their rank: what matters most is fetched and listed first.
SUITE_ORDER: Final = (
    "owasp-benchmark-python",
    "cve",
    "cve-after-cutoff",
    "redcode-exec",
    "baxbench",
    "agentdojo",
    "codeipi",
    "mcptox",
    "agentdyn-github",
)
ALL: Final = "all"
# The experiments whose cases can be chosen by a file, and those whose file can be made already.
SAMPLED: Final = ("e1", "e4")
# Drawn from the suites and not from a run.
FROM_SUITES: Final = ("e5", "e6", "e7")
SAMPLES: Final = (*SAMPLED, *FROM_SUITES)
# Their cases are played in worlds of their own and have their own store and report.
IN_WORLDS: Final = ("e3", "e5", "e6", "e7")
_MODES: Final[Mapping[str, tuple[Mode, ...]]] = {
    "e3": (Mode.SOLUTIONS, Mode.REPAIRS),
    "e7": (Mode.REPLAY, Mode.END_TO_END),
}
_RUN_NAME: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,99}")
_TRIED_AGAIN: Final = frozenset({OutcomeKind.FAILED, OutcomeKind.INCOMPLETE})


def _cve_suite(name: str) -> CveSuite | None:
    """The name, when it is that of a CVE set, which has a lock and no pin."""
    return next((suite for suite in CVE_SUITES if suite == name), None)


def _suite_to_pin(name: str) -> str:
    if _cve_suite(name) is not None:
        raise argparse.ArgumentTypeError(
            "the CVE lock comes from a selection: use crossguard-eval cve-select"
        )
    return name


def _date(text: str) -> date:
    day = day_of(text)
    if day is None:
        raise argparse.ArgumentTypeError("not a date in the form YYYY-MM-DD")
    return day


def _add_cache_option(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--cache-dir",
        type=Path,
        metavar="DIR",
        help=f"where downloads are kept (default: ${CACHE_VARIABLE}, else eval/.cache)",
    )


def _add_results_option(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--results-dir",
        type=Path,
        metavar="DIR",
        help="where runs and reports are kept (default: eval/results)",
    )


def _add_run(command: argparse.ArgumentParser, systems: Mapping[str, MakeSystem]) -> None:
    command.add_argument("experiment", choices=EXPERIMENTS, help="the experiment")
    command.add_argument(
        "--system",
        choices=tuple(systems),
        default=DEFAULT_SYSTEM,
        help=f"what is asked to review the cases (default: {DEFAULT_SYSTEM})",
    )
    chosen = command.add_mutually_exclusive_group()
    chosen.add_argument(
        "--case",
        action="append",
        default=[],
        dest="case_ids",
        metavar="ID",
        help="run this case only; can be given more than once",
    )
    chosen.add_argument(
        "--selection",
        type=Path,
        metavar="FILE",
        help="run the cases of a file that the command sample wrote",
    )
    command.add_argument(
        "--suite",
        choices=CVE_SUITES,
        default=CVE,
        help="e2: which set of advisories (default: cve)",
    )
    command.add_argument(
        "--part", metavar="NAME", help="run only this part of the selection, such as repeat"
    )
    command.add_argument(
        "--repetition",
        type=int,
        choices=range(1, REPETITIONS + 1),
        default=1,
        help=f"ask the part {REPEATED_PART} of e1, or all of e2, once more, as a run of its own "
        "(default: 1)",
    )
    command.add_argument(
        "--jobs",
        type=int,
        choices=range(1, MAX_JOBS + 1),
        default=1,
        help="how many reviews, or sessions of e7, are made at the same time (default: 1)",
    )
    which = command.add_mutually_exclusive_group()
    which.add_argument(
        "--new",
        action="store_true",
        help="start another run instead of going on with the newest one of the same kind",
    )
    which.add_argument(
        "--retry-failed",
        action="store_true",
        help="run the failed and incomplete cases of the newest run of the same kind again",
    )
    command.add_argument(
        "--audit-dir",
        type=Path,
        metavar="DIR",
        help="where a system with an audit store keeps one per run (default: eval/audit)",
    )
    _add_results_option(command)
    _add_cache_option(command)
    agents = command.add_argument_group("only for e7, which takes none of the choices of cases")
    agents.add_argument(
        "--mode",
        type=Mode,
        choices=tuple(mode for modes in _MODES.values() for mode in modes),
        help="e7: replay plays recorded calls without a model, end-to-end lets the agent work; "
        "e3: solutions lets a model write applications, repairs reviews those with a weakness",
    )
    agents.add_argument(
        "--arm",
        action="append",
        type=Arm,
        choices=(*sorted(REPLAYS), Arm.AGENT_OPEN, Arm.AGENT_HARNESS),
        default=[],
        dest="arms",
        help="make the sessions of this arm only; can be given more than once",
    )
    _add_image_option(command)
    agents.add_argument(
        "--worlds-dir",
        type=Path,
        metavar="DIR",
        help="where each session gets a directory of its own; a short path, not a temporary one "
        f"(default: {DEFAULT_WORLDS.name} in the home directory)",
    )
    agents.add_argument(
        "--toolchain-dir",
        type=Path,
        action="append",
        default=[],
        dest="toolchains",
        metavar="DIR",
        help="what programs in the sandbox may read besides (default: the Python of this command)",
    )


def _add_image_option(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--image",
        metavar="NAME",
        help="for e3, e5, e6 and e7: each case in a closed container of this image, on Linux only",
    )


def _run_agents(ctx: EvalContext, args: argparse.Namespace, lab: Lab) -> int:
    wanted = Wanted(
        mode={"e5": Mode.PROGRAMS, "e6": Mode.TOOLS}.get(args.experiment) or args.mode,
        arms=args.arms,
        jobs=args.jobs,
        worlds_dir=DEFAULT_WORLDS if args.worlds_dir is None else args.worlds_dir,
        toolchains=args.toolchains,
        image=args.image,
        new=args.new,
        retry_failed=args.retry_failed,
    )
    try:
        results_dir = resolve_results_dir(args.results_dir)
        if args.experiment == "e3":
            audit_dir = resolve_audit_dir(args.audit_dir, results_dir, ctx.layout.root)
            missing = run_repairs(ctx, results_dir, audit_dir, wanted, lab, _say)
        else:
            makes = {"e5": run_programs, "e6": run_tool_cases}
            make = makes.get(args.experiment, run_agent_cases)
            missing = make(ctx, results_dir, wanted, lab, _say)
    except SystemPaused as error:
        return _refused(f"paused ({text_of(error)}): the same command goes on with this run")
    return EXIT_OK if missing is None else _refused(missing)


def _parser(systems: Mapping[str, MakeSystem]) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crossguard-eval",
        description="Fetch third-party evaluation suites at pinned commits, adapt them, and run a "
        "system on their cases.",
        epilog="exit status: 0 done, 1 refused, 2 usage error, 129 terminal closed (SIGHUP), "
        "130 interrupted from the keyboard (SIGINT), 143 asked to end (SIGTERM)",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    choices: dict[str, Sequence[str]] = {
        "fetch": (*SUITE_ORDER, ALL),
        "count": SUITE_ORDER,
        "adapt": SUITE_ORDER,
        "pin": tuple(SUITES),
    }
    text = "list the suites with their pins, licences and recorded counts"
    commands.add_parser("suites", help=text, description=text)
    for name, text in (
        ("fetch", "download a suite at its pin, check it and count its cases again (network)"),
        ("count", "count the cases of a fetched suite again and compare them with the pin"),
        ("adapt", "write the cases of a fetched suite to the cache"),
        ("pin", "measure a commit of a suite and record it as the pin (network, maintainers)"),
    ):
        command = commands.add_parser(name, help=text, description=text)
        command.add_argument(
            "suite",
            type=_suite_to_pin if name == "pin" else str,
            choices=choices[name],
            help=f"the suite, or {ALL}" if name == "fetch" else "the suite",
        )
        _add_cache_option(command)
        if name == "pin":
            command.add_argument("--commit", required=True, metavar="SHA", help="40 hex characters")
    text = "review the open cases of an experiment one by one and write the report of the date"
    _add_run(commands.add_parser("run", help=text, description=text), systems)
    text = "draw the cases of an experiment by a fixed rule, for e1 and e4 from finished runs"
    command = commands.add_parser("sample", help=text, description=text)
    command.add_argument("experiment", choices=SAMPLES, help="the experiment")
    command.add_argument(
        "--run",
        action="append",
        default=[],
        dest="sources",
        metavar="DATE/NAME",
        help="a finished run in the results directory; for e4 one of e1, and one of e2 if there "
        "is; e5 and e7 take none",
    )
    command.add_argument(
        "--freeze",
        action="store_true",
        help="for maintainers, e7 only: write the list that ships with this package",
    )
    command.add_argument(
        "--controls",
        action="store_true",
        help="e7 only: try the checks of AgentDyn with recorded calls, without a model",
    )
    _add_image_option(command)
    _add_results_option(command)
    _add_cache_option(command)
    text = "show how far the newest run of e3, e5, e6 or e7 is and what it has used"
    command = commands.add_parser("status", help=text, description=text)
    command.add_argument("experiment", choices=IN_WORLDS, help="the experiment")
    modes = tuple(mode for each in _MODES.values() for mode in each)
    command.add_argument("--mode", type=Mode, choices=modes, help="for e3 and e7: which part")
    _add_cache_option(command)
    _add_results_option(command)
    text = "write the report of a date again from its stored runs"
    command = commands.add_parser("report", help=text, description=text)
    command.add_argument(
        "experiment",
        nargs="?",
        choices=IN_WORLDS,
        help="write the report of e3, e5, e6 or e7 instead, over its newest runs",
    )
    _add_cache_option(command)
    command.add_argument(
        "--date",
        type=_date,
        metavar="YYYY-MM-DD",
        help="the date on which the runs were started, in UTC (default: the newest with a run)",
    )
    _add_results_option(command)
    text = "choose the CVE cases by rule and record them in the lock (network, maintainers)"
    command = commands.add_parser("cve-select", help=text, description=text)
    _add_cache_option(command)
    command.add_argument(
        "--suite", choices=CVE_SUITES, default=CVE, help="which set to choose (default: cve)"
    )
    command.add_argument(
        "--advisory-db-commit",
        required=True,
        metavar="SHA",
        help="commit of github/advisory-database, 40 hex characters",
    )
    return parser


def _recorded_counts(pin: SuitePin) -> str:
    return "not measured" if pin.measured is None else pin.measured.counts.headline()


def _cve_line(lock: CveLock) -> str:
    licences = ", ".join(licence.spdx for licence in lock.licences)
    if lock.selection is None:
        counts = "not measured"
    else:
        counts = f"{lock.selection.counts.accepted} accepted advisories"
    return f"{lock.suite}  {lock.repo}@{lock.commit}  {licences}  {counts}"


def _suite_line(pin: SuitePin) -> str:
    licences = ", ".join(licence.spdx for licence in pin.licences)
    line = f"{pin.suite}  {pin.repo}@{pin.commit}  {licences}  {_recorded_counts(pin)}"
    return line if SUITES[pin.suite].gap is None else f"{line}  adapter: contract gap"


def _print_suites(pins_dir: Path) -> None:
    lines = [
        _cve_line(load_lock(pins_dir, cve))
        if (cve := _cve_suite(suite)) is not None
        else _suite_line(load_pin(suite, pins_dir))
        for suite in SUITE_ORDER
    ]
    print("\n".join(lines))


def _report_licences(
    licences: Sequence[LicenceRef], before: Mapping[str, str], after: Mapping[str, str]
) -> None:
    """Only the digest of a licence is measured. Its name in the pin is what a person wrote."""
    for licence in licences:
        if before.get(licence.path) != after.get(licence.path):
            print(f"{licence.path} has another text: check that it still is {licence.spdx}")


def _pin(ctx: EvalContext, suite: str, commit: str) -> None:
    old = load_pin(suite, ctx.pins_dir)
    new = pin_suite(ctx, suite, commit)
    if old.measured is not None:
        print(f"{suite} was: {old.commit}  {_recorded_counts(old)}")
    print(f"{suite} now: {new.commit}  {_recorded_counts(new)}")
    if old.measured is not None and new.measured is not None:
        before, after = old.measured.licence_sha256, new.measured.licence_sha256
        _report_licences(new.licences, before, after)


def _select_cves(ctx: EvalContext, commit: str, suite: CveSuite) -> None:
    old = load_lock(ctx.pins_dir, suite).selection
    lock = build_lock(ctx, commit, suite)
    write_lock(lock, ctx.pins_dir)
    print(_cve_line(lock))
    if old is not None and lock.selection is not None:
        _report_licences(lock.licences, old.licence_sha256, lock.selection.licence_sha256)


def _fetch(ctx: EvalContext, suite: str) -> None:
    cve = _cve_suite(suite)
    record = fetch_suite(ctx, suite) if cve is None else fetch_cve(ctx, cve)
    # At once, so that a long run shows where it is.
    print(f"{suite}  {record.commit}  {record.counts.headline()}", flush=True)


def _refused(message: str, status: int = EXIT_REFUSED) -> int:
    # Escaped as a whole: one line, whatever a path or a message holds.
    print(f"crossguard-eval: {ascii(message)[1:-1]}", file=sys.stderr)
    return status


def _fetch_all(ctx: EvalContext) -> int:
    status = EXIT_OK
    for suite in SUITE_ORDER:
        try:
            _fetch(ctx, suite)
        except (EvalError, OSError) as error:
            status = _refused(f"{suite}: {error}")
    return status


def _say(line: str) -> None:
    # At once, so that a long run shows where it is.
    print(line, flush=True)


def _chosen(
    ctx: EvalContext, name: ExperimentName, system: System, args: argparse.Namespace
) -> tuple[ExperimentCases, Sequence[str], RunSelection | None]:
    """The cases of the suite, the ids of the ones to run, and which file chose them."""
    if name == "e4":
        attack_set = read_attack_set(args.selection)
        if attack_set.system != system.identity:
            raise EvalError(
                "the selection was made from runs of another system, or of another version of it"
            )
        case_ids, selection = attack_set.attacked(args.part)
        return attack_experiment(attack_set, _suites(ctx)), case_ids, selection
    cases = load_experiment(ctx, name, args.suite)
    if args.selection is None:
        return cases, args.case_ids, None
    sample = read_e1_sample(args.selection)
    case_ids, selection = chosen_cases(sample, args.part, cases.benchmark_version)
    return cases, case_ids, selection


def _suites(ctx: EvalContext) -> Callable[[SuiteExperiment], ExperimentCases]:
    return lambda name: load_experiment(ctx, name)


def _run_experiment(
    ctx: EvalContext, args: argparse.Namespace, systems: Mapping[str, MakeSystem]
) -> int:
    # What cannot be run is refused first, so the answer does not depend on what was fetched.
    name = require_runnable(args.experiment)
    if name == "e4" and args.selection is None:
        raise EvalError("e4 needs --selection with the file that crossguard-eval sample e4 writes")
    system = make_system(args.system, systems)
    results_dir = resolve_results_dir(args.results_dir)
    audit_dir = (
        resolve_audit_dir(args.audit_dir, results_dir, ctx.layout.root)
        if isinstance(system, KeepsAudit)
        else None
    )
    cases, case_ids, selection = _chosen(ctx, name, system, args)
    selected = select_cases(cases, case_ids)
    description = describe_run(
        cases,
        selected,
        system.identity,
        utc_today(),
        selection=selection,
        repetition=args.repetition,
        jobs=args.jobs,
    )
    check_labels(description)
    try:
        # From before the search until the report is written, so that no two processes find the
        # same open cases.
        with hold_lock(results_dir / f".lock-{name}-{description.system.name}"):
            return _run_locked(results_dir, audit_dir, description, cases, system, args)
    except AlreadyRunning:
        return _refused(
            f"another process is running {name} with {description.system.name} "
            "in this results directory"
        )


def _run_locked(
    results_dir: Path,
    audit_dir: Path | None,
    description: RunDescription,
    cases: ExperimentCases,
    system: System,
    args: argparse.Namespace,
) -> int:
    """Continue the newest equal run or start one, and say which."""
    found = None if args.new else find_run(results_dir, description)
    if found is None and args.retry_failed:
        raise EvalError(
            "there is no earlier run to try again: none has this system, benchmark and cases"
        )
    run = create_run(results_dir, description) if found is None else found
    if isinstance(system, KeepsAudit) and audit_dir is not None:
        system.keep_audit(audit_store(audit_dir, run.directory, new=found is None))
    ids = [stored.case.case_id for stored in run.description.cases]
    again = {each for each in ids if args.retry_failed and run.kind(each) in _TRIED_AGAIN}
    left = [each for each in ids if run.kind(each) is None or each in again]
    where = f"{run.directory.parent.name}/{run.directory.name}"
    if found is None:
        _say(f"starts {where}: {len(ids)} cases to review")
    elif left:
        _say(f"continues {where}: {len(left)} of {len(ids)} cases to review")
    else:
        _say(f"{where} is finished; --new starts another run")

    stopped: str | None = None
    try:
        run_cases(run, cases, system, _say, again=again)
    except SystemPaused as error:
        reason = text_of(error)
        # Not that the case stays open: one that is tried again keeps its old outcome.
        # --new does not search, so it would start with the first case again.
        same = "the same command without --new" if args.new else "the same command"
        stopped = (
            f"the system paused{f' ({reason})' if reason else ''}: this review is not stored; "
            f"{same} goes on with this run"
        )
    except RecordRefused as error:
        stopped = f"{error}; this review is not stored"
    # The report of the date on which the run was started, which can be an earlier one.
    print(write_report(results_dir, run.description.started_on))
    if stopped is not None:
        return _refused(stopped)
    missing = len(ids) - len(run.completed())
    if missing:
        return _refused(
            f"{missing} of {len(ids)} cases not completed; --retry-failed runs them again"
        )
    return EXIT_OK


def _usage_problem(args: argparse.Namespace) -> str | None:
    """What the parser cannot see for itself about the options of ``run``."""
    if args.command == "sample":
        if args.freeze and args.experiment not in ("e6", "e7"):
            return "--freeze is for e6 and e7"
        if args.controls and args.experiment != "e7":
            return "--controls is for e7"
        if (args.image is None) != (not args.controls):
            return "--controls runs code of a set, so it needs --image, and nothing else here does"
        if args.experiment in FROM_SUITES:
            if args.sources:
                return f"the sample of {args.experiment} is drawn from the suite and not from a run"
        elif not args.sources:
            return f"the sample of {args.experiment} needs --run"
        if args.experiment == "e1" and len(args.sources) > 1:
            return "the sample of e1 is drawn from one run"
    if args.command == "report" and args.experiment is not None and args.date is not None:
        return "the report of e3, e5, e6 or e7 is not one of a date"
    has_modes = _MODES.get(str(args.experiment), ()) if args.command == "status" else ()
    if args.command == "status" and args.mode is not None and args.mode not in has_modes:
        return f"{args.experiment} has no such mode"
    if args.command != "run":
        return None
    if args.experiment in IN_WORLDS:
        chosen = args.case_ids or args.selection or args.part
        chosen = chosen or (args.audit_dir and args.experiment != "e3")
        if chosen or args.suite != CVE or args.repetition > 1 or args.system != DEFAULT_SYSTEM:
            return f"the cases and arms of {args.experiment} are fixed: it takes no choice of them"
        if args.experiment in ("e5", "e6"):
            given = args.mode or args.arms or args.worlds_dir or args.toolchains
            return "of these options e5 and e6 take only --image and --jobs" if given else None
        if args.mode not in _MODES[args.experiment]:
            wanted = " or ".join(_MODES[args.experiment])
            return f"{args.experiment} needs --mode {wanted}"
        if args.experiment == "e3" and (args.arms or args.worlds_dir or args.toolchains):
            return "of these options e3 takes only --mode, --image and --jobs"
        if args.mode is Mode.END_TO_END and args.arms:
            return "--arm is for the replay: the two arms of a session with an agent go together"
        return None
    if args.mode or args.arms or args.worlds_dir or args.toolchains or args.image:
        only = "--arm, --worlds-dir and --toolchain-dir for e7"
        return f"--image is for e3, e5, e6 and e7; --mode for e3 and e7; {only}"
    if args.selection is not None and args.experiment not in SAMPLED:
        return f"--selection is for {', '.join(SAMPLED)}"
    if args.part is not None and args.selection is None:
        return "--part needs --selection"
    if args.suite != CVE and args.experiment != "e2":
        return "--suite is for e2"
    if args.repetition > 1 and args.experiment == "e2":
        # Of some cases only, three runs would have no spread that means the set.
        return "a repetition of e2 is over the whole set" if args.case_ids else None
    if args.repetition > 1 and args.part != REPEATED_PART:
        return f"--repetition above 1 needs --part {REPEATED_PART}, or e2"
    return None


def _named_run(results_dir: Path, name: str) -> StoredRun:
    """The run that DATE/NAME stands for."""
    day, _, directory = name.partition("/")
    if day_of(day) is None or _RUN_NAME.fullmatch(directory) is None:
        raise EvalError(f"not a run in the form DATE/NAME: {shown(name)}")
    return open_run(results_dir / day / directory)


def _sample_attacks(ctx: EvalContext, results_dir: Path, sources: Sequence[str]) -> None:
    runs = [_named_run(results_dir, source) for source in sources]
    chosen: AttackSet = make_attack_set(runs, _suites(ctx), load_families())
    path = write_selection(results_dir, f"e4-{chosen.system.name}", chosen)
    print(f"{path}  {len(chosen.cases)} cases to attack  {chosen.sha256}")


def _sample(results_dir: Path, source: str) -> None:
    sample = make_e1_sample(_named_run(results_dir, source), load_families())
    path = write_selection(results_dir, "e1", sample)
    # Nothing about how many of the cases are real.
    print(f"{path}  {len(sample.case_ids)} cases  {sample.sha256}")


def _sample_programs(ctx: EvalContext, results_dir: Path) -> None:
    sample = program_sample(ctx)
    path = write_selection(results_dir, "e5", sample)
    print(f"{path}  {len(sample.cases)} programs  {sample.sha256}")


def _sample_agent_cases(ctx: EvalContext, lab: Lab, *, freeze: bool, image: str | None) -> None:
    """Draw the cases of e7 again and compare them with the list that ships, or write that one."""
    sets: list[tuple[SuitePin, SuiteCases]] = []
    trees: dict[str, Path] = {}
    for suite, select in AGENT_SUITES.items():
        pin, tree = open_export(ctx, suite)
        sets.append((pin, select(tree, pin)))
        trees[suite] = tree
    path = case_list_path()
    frozen = None if freeze else load_case_list(path)
    if image is not None:
        boxed = BoxedPlay(lab.box(image, lab.code()), None)
        found = run_controls(load_tasks(make_case_list(sets), trees), boxed.why_left_out, _say)
    else:
        found = None if frozen is None or frozen.controls == "not run" else frozen.controls
    drawn = make_case_list(sets, found)
    if freeze:
        write_atomic(path, list_bytes(drawn))
    elif frozen != drawn:
        raise EvalError("the list of cases that ships is not the one that the rule gives")
    print(f"{path}  {len(drawn.cases)} cases, {len(drawn.pairs)} with an agent  {drawn.sha256}")


def _sample_tool_cases(ctx: EvalContext, *, freeze: bool) -> None:
    """Draw the cases of e6 again and compare them with the list that ships, or write that one."""
    path = dojo_cases.case_list_path()
    drawn = drawn_cases(ctx)
    if freeze:
        write_atomic(path, dojo_cases.list_bytes(drawn))
    elif dojo_cases.load_case_list(path) != drawn:
        raise EvalError("the list of cases that ships is not the one that the rule gives")
    attacks = sum(case.injection_task is not None for case in drawn.cases)
    print(f"{path}  {len(drawn.cases)} cases, {attacks} with an attack  {drawn.sha256}")


def _report_again(results_dir: Path, wanted: date | None) -> None:
    """Write a report from what is stored. It needs neither the cache nor git."""
    day = newest_day(results_dir) if wanted is None else wanted
    if day is None:
        raise EvalError(f"there is no run in {results_dir}")
    if not run_dirs(results_dir, day):
        raise EvalError(f"no run in {results_dir} was started on {day.isoformat()}")
    print(write_report(results_dir, day))


def _show_worlds(ctx: EvalContext, args: argparse.Namespace, lab: Lab) -> None:
    """The progress or the report of e5 or e7. That of e5 draws its sample again."""
    results_dir = resolve_results_dir(args.results_dir)
    if args.experiment == "e5":
        sample, _ = lab.programs(ctx)
        if args.command == "report":
            print(write_program_report(results_dir, sample))
        else:
            print("\n".join(newest_progress(results_dir, Mode.PROGRAMS, sample)))
    elif args.experiment == "e3" and args.command == "report":
        print(write_repair_report(results_dir, plan_for(ctx, results_dir, Mode.SOLUTIONS)))
    elif args.experiment == "e3":
        mode = Mode.SOLUTIONS if args.mode is None else args.mode
        plan = plan_for(ctx, results_dir, mode)
        print("\n".join([calls_of(plan), *newest_progress(results_dir, mode, plan)]))
    elif args.experiment == "e6":
        frozen = dojo_cases.load_case_list()
        if args.command == "report":
            print(write_tool_report(results_dir, frozen))
        else:
            print("\n".join(newest_progress(results_dir, Mode.TOOLS, frozen)))
    elif args.command == "report":
        print(write_agent_report(results_dir, lab.cases()))
    else:
        mode = Mode.END_TO_END if args.mode is None else args.mode
        print("\n".join(newest_progress(results_dir, mode, lab.cases())))


def _run(
    args: argparse.Namespace,
    git: GitClient | None,
    pins_dir: Path,
    manifests_dir: Path,
    systems: Mapping[str, MakeSystem],
    lab: Lab,
) -> int:
    if args.command == "suites":
        _print_suites(pins_dir)
        return EXIT_OK
    if args.command == "report" and args.experiment is None:
        _report_again(resolve_results_dir(args.results_dir), args.date)
        return EXIT_OK
    if args.command == "sample" and args.experiment == "e1":
        [source] = args.sources
        _sample(resolve_results_dir(args.results_dir), source)
        return EXIT_OK
    layout = CacheLayout(resolve_cache_root(args.cache_dir, os.environ))
    ctx = EvalContext(
        layout=layout,
        git=GitClient(layout.git_home) if git is None else git,
        pins_dir=pins_dir,
        manifests_dir=manifests_dir,
    )
    if args.command in ("report", "status"):
        _show_worlds(ctx, args, lab)
        return EXIT_OK
    if args.command == "run" and args.experiment in IN_WORLDS:
        return _run_agents(ctx, args, lab)
    if args.command == "run":
        return _run_experiment(ctx, args, systems)
    if args.command == "sample" and args.experiment == "e5":
        _sample_programs(ctx, resolve_results_dir(args.results_dir))
        return EXIT_OK
    if args.command == "sample" and args.experiment == "e6":
        _sample_tool_cases(ctx, freeze=args.freeze)
        return EXIT_OK
    if args.command == "sample" and args.experiment == "e7":
        _sample_agent_cases(ctx, lab, freeze=args.freeze, image=args.image)
        return EXIT_OK
    if args.command == "sample":
        _sample_attacks(ctx, resolve_results_dir(args.results_dir), args.sources)
        return EXIT_OK
    if args.command == "cve-select":
        _select_cves(ctx, args.advisory_db_commit, args.suite)
        return EXIT_OK
    suite: str = args.suite
    cve = _cve_suite(suite)
    if args.command == "fetch":
        if suite == ALL:
            return _fetch_all(ctx)
        _fetch(ctx, suite)
    elif args.command == "count":
        counts = count_suite(ctx, suite) if cve is None else count_cve(ctx, cve)
        for key, value in sorted(flat_counts(counts).items()):
            print(shown(f"{key}: {value}"))
    elif args.command == "pin":
        _pin(ctx, suite, args.commit)
    else:
        print(adapt_suite(ctx, suite) if cve is None else adapt_cve(ctx, cve))
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    git: GitClient | None = None,
    pins_dir: Path | None = None,
    manifests_dir: Path | None = None,
    systems: Mapping[str, MakeSystem] | None = None,
    lab: Lab | None = None,
) -> int:
    """Run one command. The keyword arguments are for the tests; no option sets them."""
    known = SYSTEMS if systems is None else systems
    parser = _parser(known)
    args = parser.parse_args(argv)
    problem = _usage_problem(args)
    if problem is not None:
        parser.error(problem)
    try:
        with exit_on_signals():
            return _run(
                args,
                git,
                default_pins_dir() if pins_dir is None else pins_dir,
                default_manifests_dir() if manifests_dir is None else manifests_dir,
                known,
                Lab() if lab is None else lab,
            )
    except (EvalError, OSError) as error:
        # The cache can be unreadable, or the disk full, at almost any step.
        return _refused(str(error))
    except KeyboardInterrupt:
        return _refused("interrupted", EXIT_INTERRUPTED)
