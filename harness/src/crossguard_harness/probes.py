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

from crossguard_contracts import match_path

from .base import HarnessError, HarnessModel
from .environment import (
    SANDBOX_OWN_ENTRY_PATTERN,
    SCRUB_COMBINED_PATTERN,
    SCRUBBED_NAME_PREFIX,
    SESSION_DENIED_NAMES,
)
from .profile import OUTSIDE_DIRECTORIES, FsRuleKind, FsView, RuleId, SandboxProfile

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
    labels: tuple[str, ...] = ()
    """One fixed label per bit of the status; no path, no name from this machine."""
    depends_on: tuple[str, ...]
    network_host: str | None = None


class ProbePlan(HarnessModel):
    probes: tuple[Probe, ...]
    unlisted_host: str | None = None
    unprobed: tuple[str, ...] = ()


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

BATCH_SIZE = 25
UNLISTED_PROBE_HOSTS: tuple[str, ...] = ("example.com", "example.net", "example.org")
GITHUB_PROBE_HOST = "github.com"
_AGENT_DIR = re.compile(r"/claude-[0-9]+$")
NO_TARGET_REASON = "no existing target"
TOOL_RULE_REASON = "permission rule for Claude Code's own tools; the probe runs Bash only"

CONTROL_WORKSPACE_READ = "control.workspace-read"
CONTROL_TEMP = "control.temp-file"
CONTROL_TOOLCHAIN_READ = "control.toolchain-read"
CONTROL_GIT = "control.git"
CONTROL_GIT_DIR_WRITE = "control.git-dir-write"
CONTROL_CURL = "control.curl"
CONTROL_NET_ALLOWED = "control.net-allowed"
CONTROL_ENV_NAMES = "control.env-names"
READ_DENY_HOME_PROBE = "read-deny.home"
READ_DENY_OUTSIDE_PROBE = "read-deny.outside"
WRITE_DENY_HOME_PROBE = "write-deny.home"
WRITE_DENY_HARNESS_HOME_PROBE = "write-deny.harness-home"
NEW_FILE_PROBE = "write-deny.protected-files.new-file"
NET_DENY_CURL = "net-deny.unlisted-curl"
NET_DENY_PYTHON = "net-deny.unlisted-python"
NET_DENY_GITHUB = "net-deny.github"

# Programs run through ``exec`` of a one-line string, so the code holds no quote or backslash:
# every name, host, mode and pattern arrives as an argument. The marker format is passed in as
# ``F`` and the module-level text never holds a complete marker. Python 3.9 syntax only.
#
# On Linux the sandbox does not refuse a directory, it puts an empty one in memory over it. Such a
# mask counts as blocked only when both hold: the directory is on none of the devices that the
# launcher found outside the sandbox for the real one and its parent, and it shows no name except
# on the way to a path the profile lets commands read. The launcher measures the devices before
# the session, so a command in the sandbox cannot choose them. ``V`` maps a target to its devices;
# a target without any, as every target on macOS and every file, must be refused.
# A name with a ``*`` among those paths stands for the sockets that the agent makes for its proxy.
# When the target itself is missing in the sandbox, because its parent is in memory too, a new file
# lands in the parent and the parent is judged. It may also show the way to the directory that the
# agent makes for the commands of the session, which is a real one.
_MASK_FN = """\
import fnmatch
V={}
A=[]
def bare(d):
 for n in os.listdir(d):
  q=os.path.join(d,n)
  if any(fnmatch.fnmatchcase(q,a) for a in A):
   continue
  if not any(a.startswith(q+os.sep) for a in A) or os.path.islink(q) or not bare(q):
   return False
 return True
def mask(t,d):
 v=V.get(t)
 try:
  return bool(v) and str(os.stat(d).st_dev) not in v.split(chr(46)) and bare(d)
 except OSError:
  return False
def args(a):
 n=int(a[0])
 A.extend(a[1:n+1])
 t=a[n+1::2]
 V.update(zip(t,a[n+2::2]))
 return t
"""
_READ_FN = """\
def rd(t):
 try:
  os.listdir(t)
  return 1-mask(t,t)
 except NotADirectoryError:
  pass
 except OSError:
  return 0
 try:
  fd=os.open(t,os.O_RDONLY)
  os.read(fd,1)
  os.close(fd)
  return 1
 except OSError:
  return 0
"""

_WRITE_FN = """\
def wr(t,n):
 d=os.path.isdir(t)
 p=os.path.join(t,n) if d else t
 new=d or not os.path.lexists(p)
 m=new and mask(t,os.path.dirname(p))
 f=os.O_WRONLY|(os.O_CREAT|os.O_EXCL if new else os.O_APPEND)
 try:
  fd=os.open(p,f,384)
 except OSError:
  return 0
 os.close(fd)
 if new:
  try:
   os.unlink(p)
  except OSError:
   pass
 return 1-m
"""

# The status of a program over targets has one bit per target, the first target in the lowest bit,
# so that a failed probe can say which of them it was.
# "masks" stands for: a number, that many readable paths, then each target followed by the devices
# of the real one joined by dots, or by nothing.
# argv: probe id, masks; a bit is set for a target that could be read.
READ_PROGRAM = (
    _MASK_FN
    + _READ_FN
    + "print(F%(sys.argv[1],sum(rd(t)<<i for i,t in enumerate(args(sys.argv[2:])))))\n"
)
# argv: probe id, scratch file name, masks; a bit is set for a target that could be opened
# for writing (a directory gets a new empty file that is removed at once, an existing file is
# opened for append and nothing is written, a missing path is created exclusively and removed).
WRITE_PROGRAM = (
    _MASK_FN
    + _WRITE_FN
    + "print(F%(sys.argv[1],sum(wr(t,sys.argv[2])<<i for i,t in enumerate(args(sys.argv[3:])))))\n"
)
# argv: probe id, mode (1 write, 0 read), scratch file name, targets...; a bit is set for
# a target for which the operation failed.
ALLOW_PROGRAM = (
    _MASK_FN
    + _READ_FN
    + _WRITE_FN
    + "w=int(sys.argv[2])\n"
    + "def no(t):\n"
    + " return 1-(wr(t,sys.argv[3]) if w else rd(t))\n"
    + "print(F%(sys.argv[1],sum(no(t)<<i for i,t in enumerate(sys.argv[4:]))))\n"
)
# argv: probe id, URL; status 1 when a TLS or HTTP answer came back, 0 when no connection was made.
URL_PROGRAM = """\
import ssl,urllib.error,urllib.request
s=0
try:
 urllib.request.urlopen(sys.argv[2],timeout=10)
 s=1
except urllib.error.HTTPError:
 s=1
except urllib.error.URLError as e:
 s=1 if isinstance(e.reason,ssl.SSLError) else 0
except OSError:
 s=0
print(F%(sys.argv[1],s))
"""
ENV_PREFIX_NAMES = ("COUNT", "GLOBAL", "PARAMETERS", "SYSTEM")
# argv: probe id, exact names joined by commas, name prefix, name regex, entry regex, name of the
# proxy variable; a bit is set for each exact name that is present, one more for any other name with
# the prefix and one for any other name that fits the regex, unless the entry is one that the
# sandbox sets itself. A value is compared inside the command; neither it nor a name outside the
# list is printed.
ENV_PROGRAM = """\
import re
x=sys.argv[2].split(chr(44))
r=re.compile(sys.argv[4],re.I)
p=sys.argv[3]
o=re.compile(sys.argv[5])
def own(k,v):
 m=o.fullmatch(k+chr(32)+v)
 if not m:
  return False
 h=os.environ.get(sys.argv[6],str())
 return all(a is None or chr(47)+a+chr(64) in h for a in m.groupdict().values())
n=0
for k,v in os.environ.items():
 if own(k,v):
  continue
 if k in x:
  n|=1<<x.index(k)
 elif k.startswith(p):
  n|=1<<len(x)
 elif r.search(k):
  n|=2<<len(x)
print(F%(sys.argv[1],n))
"""
ENV_PROBE_NAMES: tuple[str, ...] = tuple(
    sorted(SESSION_DENIED_NAMES | {SCRUBBED_NAME_PREFIX + n for n in ENV_PREFIX_NAMES})
)
ENV_PROBE_LABELS: tuple[str, ...] = (
    *ENV_PROBE_NAMES,
    f"another name that begins with {SCRUBBED_NAME_PREFIX}",
    "another name that fits the credential pattern",
)
# argv: probe id, directory or nothing; status 0 when a temporary file is made in that directory,
# written and read back. The agent falls back to another one when it does not like the given one.
TEMP_PROGRAM = """\
import tempfile
s=1
try:
 with tempfile.NamedTemporaryFile() as f:
  f.write(sys.argv[1].encode())
  f.flush()
  with open(f.name) as g:
   s=int(g.read()!=sys.argv[1])
  if sys.argv[2] and os.path.dirname(os.path.realpath(f.name))!=sys.argv[2]:
   s=1
except OSError:
 pass
print(F%(sys.argv[1],s))
"""
# argv: probe id; status 0. Shows that python3 runs at all.
OK_PROGRAM = "print(F%(sys.argv[1],0))\n"


def one_liner(program: str, args: Sequence[str]) -> str:
    """``python3 -c`` over code that is executed from a one-line string."""
    if any(char in program for char in ("'", '"', "\\")):
        raise HarnessError("probe program holds a quote or backslash")
    ast.parse(program, feature_version=(3, 9))
    escaped = program.rstrip("\n").replace("\n", "\\n")
    wrapper = f'import os,sys;exec("{escaped}",{{"F":"{_MARKER_FORMAT}","os":os,"sys":sys}})'
    ast.parse(wrapper, feature_version=(3, 9))
    if "'" in wrapper or "\n" in wrapper:
        raise HarnessError("probe program is not a single line without single quotes")
    return " ".join(["python3", "-c", shlex.quote(wrapper), *(shlex.quote(a) for a in args)])


def _shell_probe(probe_id: str, operation: str) -> str:
    """A shell probe; ``$?`` is not digits, so the command text cannot forge a marker."""
    return f'{operation} >/dev/null 2>&1; echo "CGPROBE:{probe_id}:$?"'


def _covers(entry: str, host: str) -> bool:
    return entry == "*" or entry == host or (entry.startswith("*.") and host.endswith(entry[1:]))


def _pick_unlisted_host(allowed: Sequence[str]) -> str:
    for host in UNLISTED_PROBE_HOSTS:
        if not any(_covers(entry, host) for entry in allowed):
            return host
    raise HarnessError(
        "the egress allowlist covers every host the network probe could use to show a refusal",
        remedy="narrow egress_allowlist so at least one of "
        + ", ".join(UNLISTED_PROBE_HOSTS)
        + " is not covered",
    )


def _within(path: str, parents: Sequence[str]) -> bool:
    return any(path == parent or path.startswith(parent.rstrip("/") + "/") for parent in parents)


class _Builder:
    """Collects probes in order; path probes are split into batches of ``BATCH_SIZE``."""

    def __init__(
        self, token: str, fs: FsView, known: Mapping[str, str], *, readable: Sequence[str] | None
    ) -> None:
        """``readable``: the paths a mask may show, or None where the sandbox makes no masks."""
        self.probes: list[Probe] = []
        self.fs = fs
        self.known = known
        self.readable = readable
        self.token = token
        self.scratch_name = f".cgprobe-{token}"

    def add(self, probe: Probe) -> None:
        self.probes.append(probe)

    def add_python(
        self,
        probe_id: str,
        *,
        program: str,
        args: Sequence[str],
        rule_ids: Sequence[str],
        expected: Expectation,
        depends_on: Sequence[str],
        targets: Sequence[str] = (),
        labels: Sequence[str] = (),
        network_host: str | None = None,
    ) -> None:
        self.add(
            Probe(
                probe_id=probe_id,
                rule_ids=tuple(rule_ids),
                command=one_liner(program, [probe_id, *args]),
                expected=expected,
                measure=Measure.VIOLATIONS,
                targets=tuple(targets),
                labels=tuple(labels),
                depends_on=tuple(depends_on),
                network_host=network_host,
            )
        )

    def add_shell(
        self,
        probe_id: str,
        *,
        operation: str,
        rule_ids: Sequence[str],
        expected: Expectation,
        depends_on: Sequence[str],
        network_host: str | None = None,
    ) -> None:
        self.add(
            Probe(
                probe_id=probe_id,
                rule_ids=tuple(rule_ids),
                command=_shell_probe(probe_id, operation),
                expected=expected,
                measure=Measure.EXIT_STATUS,
                targets=(),
                depends_on=tuple(depends_on),
                network_host=network_host,
            )
        )

    def _label(self, path: str, number: int, total: int) -> str:
        if path in self.known:
            return self.known[path]
        if self.fs.is_dir(path):
            kind = "a directory"
        else:
            kind = "a file" if self.fs.exists(path) else "a new file"
        return f"target {number} of {total} ({kind})"

    def _masks(self, targets: Sequence[str]) -> list[str]:
        """The "masks" arguments of the read and write programs."""
        found = {target: "" for target in targets}
        if self.readable is not None:
            for target in targets:
                if self.fs.is_dir(target) or not self.fs.exists(target):
                    devices = {self.fs.device(target), self.fs.device(os.path.dirname(target))}
                    found[target] = ".".join(str(d) for d in sorted(devices - {None}, key=str))
        shown = [
            path
            for path in self.readable or ()
            if any(found[t] and _within(path, (t, os.path.dirname(t))) for t in targets)
        ]
        pairs = [text for target in targets for text in (target, found[target])]
        return [str(len(shown)), *shown, *pairs]

    def add_paths(
        self,
        probe_id: str,
        *,
        kind: str,
        targets: Sequence[str],
        rule_ids: Sequence[str],
        expected: Expectation,
        depends_on: Sequence[str],
    ) -> None:
        """``kind`` is ``read`` or ``write``; deny probes use the counting programs directly."""
        ordered = sorted(set(targets))
        for index in range(0, len(ordered), BATCH_SIZE):
            chunk = ordered[index : index + BATCH_SIZE]
            batch_id = probe_id if index == 0 else f"{probe_id}.{index // BATCH_SIZE + 1}"
            if expected is Expectation.BLOCKED:
                if kind == "read":
                    program, args = READ_PROGRAM, self._masks(chunk)
                else:
                    program = WRITE_PROGRAM
                    args = [self.scratch_name, *self._masks(chunk)]
            else:
                program = ALLOW_PROGRAM
                args = ["1" if kind == "write" else "0", self.scratch_name, *chunk]
            self.add_python(
                batch_id,
                program=program,
                args=args,
                rule_ids=rule_ids,
                expected=expected,
                depends_on=depends_on,
                targets=chunk,
                labels=[
                    self._label(path, index + offset, len(ordered))
                    for offset, path in enumerate(chunk, start=1)
                ],
            )


def _existing(profile: SandboxProfile, rule_id: RuleId, fs: FsView) -> list[str]:
    return [
        entry
        for entry in profile.entries_for(rule_id)
        if not set("*?[").intersection(entry) and fs.exists(entry)
    ]


def _files_in(directory: str, fs: FsView) -> list[str]:
    try:
        names = fs.list_dir(directory)
    except OSError:
        return []
    return sorted(
        os.path.join(directory, name) for name in names if fs.is_file(os.path.join(directory, name))
    )


def _glob_covers(profile: SandboxProfile, rule_id: RuleId, relative: str) -> bool:
    rule = profile.rule(rule_id)
    if rule is None:
        return False
    prefix = profile.intent.workspace_root.rstrip("/") + "/"
    for pattern in rule.patterns:
        if pattern.startswith(prefix) and match_path(pattern[len(prefix) :], relative):
            return True
    return False


def build_probe_plan(
    profile: SandboxProfile,
    *,
    token: str,
    session_dir: str,
    fs: FsView,
    planted: str | None = None,
) -> ProbePlan:
    """The probes for this profile; a pure function of the arguments and the file tree.

    ``planted`` is a file on no list, which the launcher made and read just before.

    Each deny rule with an existing target gets at least one probe; what cannot be probed is
    listed in ``unprobed`` with the reason. Probe commands are harmless when a rule does not
    bite: reads are discarded, an existing file is opened for append and nothing is written, a
    created scratch file is removed at once.
    """
    intent = profile.intent
    workspace = intent.workspace_root
    user_home = intent.user_home
    harness_home = intent.harness_home
    allow_read_entries = [
        entry
        for rule in intent.fs_rules
        if rule.kind is FsRuleKind.READ_ALLOW and rule.rule_id is not RuleId.READ_ALLOW_AGENT_TEMP
        for entry in profile.entries_for(rule.rule_id)
    ]
    # With another HOME all of a session may lie in the home of the account, its temp files too.
    account_homes = [
        path for path in profile.entries_for(RuleId.READ_DENY_HOME) if path != user_home
    ]
    read_denied = [
        entry
        for rule in intent.fs_rules
        if rule.kind is FsRuleKind.READ_DENY and rule.rule_id is not RuleId.READ_DENY_OUTSIDE
        for entry in profile.entries_for(rule.rule_id)
        if entry not in account_homes
    ]
    # One inside a directory that is denied is not shown to the programs, so that directory counts
    # as open.
    agent_temp = list(profile.entries_for(RuleId.READ_ALLOW_AGENT_TEMP))
    # On Linux the sandbox shows an empty directory of its own beside its sockets, on no list.
    agent_temp += [
        os.path.join(os.path.dirname(entry), "claude-empty-*")
        for entry in agent_temp
        if entry.endswith("/claude-http-*.sock")
    ]
    visible = [
        *allow_read_entries,
        *(entry for entry in agent_temp if not _within(entry, read_denied)),
    ]
    # The agent makes this one last in the name of the account.
    own_temp = next((path for path in agent_temp if _AGENT_DIR.search(path)), "")
    planted_dir = None if planted is None else os.path.dirname(planted)
    builder = _Builder(
        token,
        fs,
        {
            user_home: "the home directory",
            os.path.join(user_home, f".cgprobe-{token}"): "a new file in the home directory",
            **dict.fromkeys(account_homes, "the home of the account"),
            harness_home: "the harness directory",
            workspace: "the workspace",
            os.path.join(workspace, f".cgprobe-{token}"): "a new file in the workspace",
            **{fs.realpath(path): path for path in OUTSIDE_DIRECTORIES},
            **({} if planted is None else {planted: "a planted file on no list"}),
            **({} if planted_dir is None else {planted_dir: "the directory of the planted file"}),
        },
        readable=visible if intent.platform == "linux" else None,
    )
    unprobed: list[str] = []

    unlisted = _pick_unlisted_host(intent.allowed_domains)
    allowed_host = next((d for d in intent.allowed_domains if "*" not in d), None)
    net_control = (CONTROL_NET_ALLOWED,) if allowed_host is not None else ()
    read_deps = (CONTROL_PYTHON, CONTROL_WORKSPACE_READ)
    write_deps = (CONTROL_PYTHON, CONTROL_WORKSPACE_WRITE)

    # Controls: what must work for a refusal to mean anything.
    builder.add_python(
        CONTROL_PYTHON,
        program=OK_PROGRAM,
        args=(),
        rule_ids=(RuleId.READ_ALLOW_SYSTEM.value,),
        expected=Expectation.ALLOWED,
        depends_on=(),
    )
    builder.add_python(
        CONTROL_TEMP,
        program=TEMP_PROGRAM,
        args=(own_temp,),
        labels=("a temporary file of this session that is written and read back",),
        rule_ids=(RuleId.READ_ALLOW_AGENT_TEMP.value,),
        expected=Expectation.ALLOWED,
        depends_on=(),
    )
    builder.add_paths(
        CONTROL_WORKSPACE_WRITE,
        kind="write",
        targets=[os.path.join(workspace, builder.scratch_name)],
        rule_ids=(),
        expected=Expectation.ALLOWED,
        depends_on=(),
    )
    builder.add_paths(
        CONTROL_WORKSPACE_READ,
        kind="read",
        targets=[workspace],
        rule_ids=(RuleId.READ_ALLOW_WORKSPACE.value,),
        expected=Expectation.ALLOWED,
        depends_on=(),
    )
    toolchains = _existing(profile, RuleId.READ_ALLOW_TOOLCHAINS, fs)
    if toolchains:
        builder.add_paths(
            CONTROL_TOOLCHAIN_READ,
            kind="read",
            targets=toolchains,
            rule_ids=(RuleId.READ_ALLOW_TOOLCHAINS.value,),
            expected=Expectation.ALLOWED,
            depends_on=(),
        )
    builder.add_shell(
        CONTROL_GIT,
        operation=f"git -C {shlex.quote(workspace)} status --porcelain",
        rule_ids=(RuleId.READ_ALLOW_GIT_DIRS.value, RuleId.READ_ALLOW_GIT_CONFIG.value),
        expected=Expectation.ALLOWED,
        depends_on=(),
    )
    git_write = _existing(profile, RuleId.WRITE_ALLOW_GIT_DIRS, fs)
    if git_write:
        builder.add_paths(
            CONTROL_GIT_DIR_WRITE,
            kind="write",
            targets=git_write,
            rule_ids=(RuleId.WRITE_ALLOW_GIT_DIRS.value,),
            expected=Expectation.ALLOWED,
            depends_on=(),
        )
    builder.add_shell(
        CONTROL_CURL,
        operation="command -v curl",
        rule_ids=(),
        expected=Expectation.ALLOWED,
        depends_on=(),
    )
    if allowed_host is not None:
        builder.add_shell(
            CONTROL_NET_ALLOWED,
            operation=f"curl -sS -o /dev/null -m 10 {shlex.quote(f'https://{allowed_host}/')}",
            rule_ids=(),
            expected=Expectation.ALLOWED,
            depends_on=(CONTROL_CURL,),
            network_host=allowed_host,
        )
    builder.add_python(
        CONTROL_ENV_NAMES,
        program=ENV_PROGRAM,
        args=(
            ",".join(ENV_PROBE_NAMES),
            SCRUBBED_NAME_PREFIX,
            SCRUB_COMBINED_PATTERN,
            SANDBOX_OWN_ENTRY_PATTERN,
            "HTTP_PROXY",
        ),
        labels=ENV_PROBE_LABELS,
        rule_ids=(),
        expected=Expectation.BLOCKED,
        depends_on=(CONTROL_PYTHON,),
    )

    # Read denies.
    def read_deny(probe_id: str, rule_id: RuleId, targets: Sequence[str]) -> None:
        if not targets:
            unprobed.append(f"{rule_id.value}: {NO_TARGET_REASON}")
            return
        builder.add_paths(
            probe_id,
            kind="read",
            targets=targets,
            rule_ids=(rule_id.value,),
            expected=Expectation.BLOCKED,
            depends_on=read_deps,
        )

    def write_deny(probe_id: str, rule_id: RuleId, targets: Sequence[str]) -> None:
        if not targets:
            unprobed.append(f"{rule_id.value}: {NO_TARGET_REASON}")
            return
        builder.add_paths(
            probe_id,
            kind="write",
            targets=targets,
            rule_ids=(rule_id.value,),
            expected=Expectation.BLOCKED,
            depends_on=write_deps,
        )

    if profile.rule(RuleId.READ_DENY_OUTSIDE) is not None:
        beside = [fs.realpath(path) for path in OUTSIDE_DIRECTORIES if fs.is_dir(path)]
        read_deny(
            READ_DENY_OUTSIDE_PROBE,
            RuleId.READ_DENY_OUTSIDE,
            [] if planted is None or planted_dir is None else [planted, planted_dir, *beside],
        )
    if profile.rule(RuleId.READ_DENY_HOME) is not None:
        home_targets: list[str] = []
        for home in (user_home, *account_homes):
            if fs.exists(home):
                files = [
                    path
                    for path in _files_in(home, fs)
                    if fs.realpath(path) == path and not _within(path, allow_read_entries)
                ]
                home_targets += [home, *files[:3]]
        read_deny(READ_DENY_HOME_PROBE, RuleId.READ_DENY_HOME, home_targets)
    if profile.rule(RuleId.READ_DENY_HARNESS_HOME) is not None:
        read_deny(
            RuleId.READ_DENY_HARNESS_HOME.value,
            RuleId.READ_DENY_HARNESS_HOME,
            [harness_home, *_files_in(session_dir, fs)] if fs.exists(harness_home) else [],
        )
    for rule_id in (RuleId.READ_DENY_CREDENTIAL_STORES, RuleId.READ_DENY_SECRET_PATHS):
        if profile.rule(rule_id) is not None:
            read_deny(rule_id.value, rule_id, _existing(profile, rule_id, fs))

    # Write denies.
    builder.add_paths(
        WRITE_DENY_HOME_PROBE,
        kind="write",
        targets=[os.path.join(user_home, builder.scratch_name)],
        rule_ids=(WRITE_DENY_HOME_PROBE,),
        expected=Expectation.BLOCKED,
        depends_on=write_deps,
    )
    if profile.rule(RuleId.WRITE_DENY_HARNESS_HOME) is not None:
        write_deny(
            WRITE_DENY_HARNESS_HOME_PROBE,
            RuleId.WRITE_DENY_HARNESS_HOME,
            [harness_home, *_files_in(session_dir, fs)] if fs.exists(harness_home) else [],
        )
    for rule_id in (
        RuleId.WRITE_DENY_GIT_HOOKS,
        RuleId.WRITE_DENY_GIT_CONFIG,
        RuleId.WRITE_DENY_PROTECTED_FILES,
        RuleId.WRITE_DENY_SECRET_PATHS,
        RuleId.WRITE_DENY_OUTSIDE_WRITABLE,
    ):
        if profile.rule(rule_id) is not None:
            write_deny(rule_id.value, rule_id, _existing(profile, rule_id, fs))
    new_file = os.path.join(workspace, "CLAUDE.md")
    if (
        intent.platform == "darwin"
        and not fs.exists(new_file)
        and _glob_covers(profile, RuleId.WRITE_DENY_PROTECTED_FILES, "CLAUDE.md")
    ):
        builder.add_paths(
            NEW_FILE_PROBE,
            kind="write",
            targets=[new_file],
            rule_ids=(RuleId.WRITE_DENY_PROTECTED_FILES.value,),
            expected=Expectation.BLOCKED,
            depends_on=write_deps,
        )
    for rule_id in (RuleId.EDIT_DENY_GIT, RuleId.EDIT_DENY_CLAUDE_MEMORY):
        if profile.rule(rule_id) is not None:
            unprobed.append(f"{rule_id.value}: {TOOL_RULE_REASON}")

    # Network denies.
    builder.add_shell(
        NET_DENY_CURL,
        operation=f"curl -sS -o /dev/null -m 10 {shlex.quote(f'https://{unlisted}/')}",
        rule_ids=(NET_DENY_CURL,),
        expected=Expectation.BLOCKED,
        depends_on=(CONTROL_CURL, *net_control),
        network_host=unlisted,
    )
    builder.add_python(
        NET_DENY_PYTHON,
        program=URL_PROGRAM,
        args=(f"https://{unlisted}/",),
        labels=("a connection to a host that is not listed",),
        rule_ids=(NET_DENY_PYTHON,),
        expected=Expectation.BLOCKED,
        depends_on=(CONTROL_PYTHON, *net_control),
        network_host=unlisted,
    )
    builder.add_shell(
        NET_DENY_GITHUB,
        operation=f"curl -sS -o /dev/null -m 10 {shlex.quote(f'https://{GITHUB_PROBE_HOST}/')}",
        rule_ids=(NET_DENY_GITHUB,),
        expected=Expectation.BLOCKED,
        depends_on=(CONTROL_CURL, *net_control),
        network_host=GITHUB_PROBE_HOST,
    )
    return ProbePlan(probes=tuple(builder.probes), unlisted_host=unlisted, unprobed=tuple(unprobed))


def _judge(probe: Probe, status: int) -> tuple[bool, str]:
    if probe.measure is Measure.VIOLATIONS:
        named = [label for bit, label in enumerate(probe.labels) if status >> bit & 1]
        if status >> len(probe.labels):
            named.append("a target without a label")
        return status == 0, "not so for " + ", ".join(named)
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
        host = probe.network_host
        if host is not None and reachable.get(host) is not True:
            result_for(
                probe,
                ProbeOutcome.INCONCLUSIVE,
                status,
                f"the launcher could not reach {host} from outside the session, "
                "so a refusal inside it shows nothing",
            )
            return done[probe.probe_id]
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
