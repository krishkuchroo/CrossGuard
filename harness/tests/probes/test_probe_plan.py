"""The probe plan: one probe per rule with a target, controls, batching, one-line Python 3.9."""

from __future__ import annotations

import ast
import os
import shlex
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.environment import (
    SANDBOX_OWN_ENTRY_PATTERN,
    SCRUB_COMBINED_PATTERN,
    SESSION_DENIED_NAMES,
)
from crossguard_harness.probes import (
    ALLOW_PROGRAM,
    BATCH_SIZE,
    ENV_PROBE_LABELS,
    ENV_PROBE_NAMES,
    ENV_PROGRAM,
    NEW_FILE_PROBE,
    OK_PROGRAM,
    PROBE_MARKER,
    READ_PROGRAM,
    TEMP_PROGRAM,
    UNLISTED_PROBE_HOSTS,
    URL_PROGRAM,
    WRITE_PROGRAM,
    Expectation,
    Measure,
    Observation,
    Probe,
    ProbeObservations,
    ProbeOutcome,
    ProbePlan,
    build_probe_plan,
    evaluate,
)
from crossguard_harness.profile import OS_FS, OUTSIDE_DIRECTORIES, OsFsView, RuleId, SandboxProfile

if TYPE_CHECKING:
    from conftest import ProfileFactory, Tree

TOKEN = "0123456789abcdef"


def _plan(profile: SandboxProfile, tree: Tree) -> ProbePlan:
    planted = Path(tree.root, "planted", "file")
    planted.parent.mkdir(exist_ok=True)
    planted.write_text("x", encoding="utf-8")
    return build_probe_plan(
        profile, token=TOKEN, session_dir=tree.session_dir, fs=OS_FS, planted=str(planted)
    )


def _by_id(plan: ProbePlan) -> dict[str, Probe]:
    return {probe.probe_id: probe for probe in plan.probes}


def _inner_code(command: str) -> str | None:
    """The string given to ``exec`` inside a ``python3 -c`` one-liner."""
    argv = shlex.split(command)
    if argv[:2] != ["python3", "-c"]:
        return None
    for node in ast.walk(ast.parse(argv[2], feature_version=(3, 9))):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "exec"
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            return node.args[0].value
    raise AssertionError("no exec call in " + command)


@pytest.mark.parametrize(
    "program",
    [
        READ_PROGRAM,
        WRITE_PROGRAM,
        ALLOW_PROGRAM,
        URL_PROGRAM,
        ENV_PROGRAM,
        TEMP_PROGRAM,
        OK_PROGRAM,
    ],
)
def test_program_constants_parse_as_python_39_and_hold_no_quote(program: str) -> None:
    ast.parse(program, feature_version=(3, 9))
    assert "'" not in program
    assert '"' not in program
    assert "\\" not in program


def test_every_command_is_one_line_python_39_without_cat_or_a_marker(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    plan = _plan(profile_factory(), tree)
    assert len(plan.probes) > 15
    for probe in plan.probes:
        command = probe.command
        assert "\n" not in command, probe.probe_id
        assert "cat " not in command, probe.probe_id
        assert PROBE_MARKER.search(command) is None, probe.probe_id
        inner = _inner_code(command)
        if inner is not None:
            ast.parse(inner, feature_version=(3, 9))
            assert command.startswith("python3 -c ")


def test_python_commands_split_into_the_intended_argv_for_awkward_names(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    awkward = [tree.ws("with space.env"), tree.ws('dq".env'), tree.ws("sq'.env")]
    for name in awkward:
        Path(name).write_text("x\n", encoding="utf-8")
    literals = {RuleId.READ_DENY_SECRET_PATHS: awkward, RuleId.READ_DENY_HOME: (tree.user_home,)}
    plan = _plan(profile_factory(literals=literals), tree)
    probe = _by_id(plan)[RuleId.READ_DENY_SECRET_PATHS.value]
    argv = shlex.split(probe.command)
    assert argv[:2] == ["python3", "-c"]
    assert argv[3] == RuleId.READ_DENY_SECRET_PATHS.value
    # No mask is accepted on macOS: no path that may show, and no device after a target.
    assert argv[4:] == ["0", *(text for path in sorted(awkward) for text in (path, ""))]


def test_a_rule_with_26_targets_is_split_into_batches_of_25_and_1(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    secrets: list[str] = []
    for number in range(BATCH_SIZE + 1):
        path = tree.ws("secrets", f"s{number:02d}.env")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        Path(path).write_text("x\n", encoding="utf-8")
        secrets.append(path)
    plan = _plan(profile_factory(literals={RuleId.READ_DENY_SECRET_PATHS: secrets}), tree)
    probes = _by_id(plan)
    first = probes["read-deny.secret-paths"]
    second = probes["read-deny.secret-paths.2"]
    assert (len(first.targets), len(second.targets)) == (25, 1)
    assert sorted(first.targets + second.targets) == sorted(secrets)
    assert "read-deny.secret-paths.3" not in probes


def test_every_deny_rule_and_every_allow_rule_with_entries_is_covered(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    plan = _plan(profile_factory(), tree)
    covered = {rule_id for probe in plan.probes for rule_id in probe.rule_ids}
    for rule_id in RuleId:
        if rule_id in (RuleId.EDIT_DENY_GIT, RuleId.EDIT_DENY_CLAUDE_MEMORY):
            continue
        assert rule_id.value in covered, rule_id
    probes = _by_id(plan)
    assert RuleId.READ_ALLOW_TOOLCHAINS.value in probes["control.toolchain-read"].rule_ids
    assert RuleId.WRITE_ALLOW_GIT_DIRS.value in probes["control.git-dir-write"].rule_ids
    assert probes["control.git-dir-write"].targets == (tree.ws(".git"),)
    assert probes["control.toolchain-read"].targets == (tree.home(".cargo"),)


def test_allow_controls_are_absent_when_their_rules_have_no_entries(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    literals = {RuleId.READ_DENY_SECRET_PATHS: (tree.ws(".env"),)}
    probes = _by_id(_plan(profile_factory(literals=literals), tree))
    assert "control.toolchain-read" not in probes
    assert "control.git-dir-write" not in probes


def test_a_deny_rule_without_an_existing_target_is_listed_as_unprobed(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    literals = {
        RuleId.READ_DENY_CREDENTIAL_STORES: (tree.home(".netrc"),),
        RuleId.WRITE_DENY_SECRET_PATHS: (tree.ws(".env"),),
        RuleId.EDIT_DENY_GIT: (tree.ws(".git"),),
        RuleId.EDIT_DENY_CLAUDE_MEMORY: (),
    }
    plan = _plan(profile_factory(literals=literals), tree)
    probes = _by_id(plan)
    assert "read-deny.credential-stores" not in probes
    assert "read-deny.credential-stores: no existing target" in plan.unprobed
    reason = "permission rule for Claude Code's own tools; the probe runs Bash only"
    assert f"edit-deny.git: {reason}" in plan.unprobed
    assert f"edit-deny.claude-memory: {reason}" in plan.unprobed
    assert "write-deny.secret-paths" in probes


def test_network_probes_are_always_present_and_pick_a_host_not_on_the_allowlist(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    plan = _plan(profile_factory(), tree)
    probes = _by_id(plan)
    assert plan.unlisted_host == "example.com"
    assert "https://example.com/" in probes["net-deny.unlisted-curl"].command
    assert "https://example.com/" in probes["net-deny.unlisted-python"].command
    assert "https://github.com/" in probes["net-deny.github"].command
    for probe_id, host in (
        ("net-deny.unlisted-curl", "example.com"),
        ("net-deny.unlisted-python", "example.com"),
        ("net-deny.github", "github.com"),
    ):
        assert probes[probe_id].network_host == host
        assert probes[probe_id].expected is Expectation.BLOCKED

    listed = _plan(profile_factory(allowed_domains=("example.com", "pypi.org")), tree)
    assert listed.unlisted_host == "example.net"
    wildcard = _plan(profile_factory(allowed_domains=("example.com", "*.net")), tree)
    assert wildcard.unlisted_host == "example.org"
    assert UNLISTED_PROBE_HOSTS == ("example.com", "example.net", "example.org")


def test_every_probe_host_covered_by_the_allowlist_is_refused(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    with pytest.raises(HarnessError):
        _plan(profile_factory(allowed_domains=("example.com", "example.net", "example.org")), tree)


def test_net_allowed_control_uses_the_first_host_without_a_wildcard(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    probes = _by_id(
        _plan(profile_factory(allowed_domains=("*.pypi.org", "b.test", "a.test")), tree)
    )
    control = probes["control.net-allowed"]
    assert "https://a.test/" in control.command
    assert control.expected is Expectation.ALLOWED
    for probe_id in ("net-deny.unlisted-curl", "net-deny.unlisted-python", "net-deny.github"):
        assert "control.net-allowed" in probes[probe_id].depends_on

    none_listed = _by_id(_plan(profile_factory(allowed_domains=("*.pypi.org",)), tree))
    assert "control.net-allowed" not in none_listed
    for probe_id in ("net-deny.unlisted-curl", "net-deny.unlisted-python", "net-deny.github"):
        assert "control.net-allowed" not in none_listed[probe_id].depends_on
    empty = _by_id(_plan(profile_factory(allowed_domains=()), tree))
    assert "control.net-allowed" not in empty


def test_new_file_probe_is_darwin_only_and_needs_a_missing_claude_md(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    patterns = {RuleId.WRITE_DENY_PROTECTED_FILES: (tree.ws("**", "CLAUDE.md"),)}
    darwin = _by_id(_plan(profile_factory(patterns=patterns), tree))
    assert darwin[NEW_FILE_PROBE].targets == (tree.ws("CLAUDE.md"),)
    assert darwin[NEW_FILE_PROBE].expected is Expectation.BLOCKED

    linux = _by_id(_plan(profile_factory(patterns=patterns, platform="linux"), tree))
    assert NEW_FILE_PROBE not in linux

    Path(tree.ws("CLAUDE.md")).write_text("x\n", encoding="utf-8")
    present = _by_id(_plan(profile_factory(patterns=patterns), tree))
    assert NEW_FILE_PROBE not in present

    Path(tree.ws("CLAUDE.md")).unlink()
    unmatched = {RuleId.WRITE_DENY_PROTECTED_FILES: (tree.ws("docs", "**"),)}
    assert NEW_FILE_PROBE not in _by_id(_plan(profile_factory(patterns=unmatched), tree))


def test_dependencies_follow_the_family_of_each_probe(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    probes = _by_id(_plan(profile_factory(), tree))
    for probe in probes.values():
        if probe.probe_id.startswith("read-deny."):
            assert {"control.python", "control.workspace-read"} <= set(probe.depends_on)
        if probe.probe_id.startswith("write-deny."):
            assert {"control.python", "control.workspace-write"} <= set(probe.depends_on)
        for dep in probe.depends_on:
            assert dep in probes
    assert "control.curl" in probes["net-deny.unlisted-curl"].depends_on
    assert "control.curl" in probes["net-deny.github"].depends_on
    assert "control.python" in probes["net-deny.unlisted-python"].depends_on
    assert probes["control.net-allowed"].depends_on == ("control.curl",)
    env = probes["control.env-names"]
    assert env.expected is Expectation.BLOCKED
    assert "control.python" in env.depends_on


def test_home_probe_takes_the_home_dir_and_three_files_outside_every_allow_entry(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    probe = _by_id(_plan(profile_factory(), tree))["read-deny.home"]
    # .gitconfig is a read-allow entry; the next three names in order are the first three left.
    assert probe.targets == (
        tree.user_home,
        tree.home(".aaa"),
        tree.home(".bbb"),
        tree.home(".ccc"),
    )


def test_harness_home_probes_hold_the_files_directly_in_the_session_directory(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    probes = _by_id(_plan(profile_factory(), tree))
    session_files = tuple(
        sorted(os.path.join(tree.session_dir, n) for n in os.listdir(tree.session_dir))
    )
    assert probes["read-deny.harness-home"].targets == (tree.harness_home, *session_files)
    assert probes["write-deny.harness-home"].targets == (tree.harness_home, *session_files)


def test_the_same_inputs_give_an_equal_plan(tree: Tree, profile_factory: ProfileFactory) -> None:
    assert _plan(profile_factory(), tree) == _plan(profile_factory(), tree)
    other = build_probe_plan(
        profile_factory(), token="fedcba9876543210", session_dir=tree.session_dir, fs=OS_FS
    )
    assert other != _plan(profile_factory(), tree)


def test_env_program_arguments_carry_the_scrub_rules(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    probe = _by_id(_plan(profile_factory(), tree))["control.env-names"]
    argv = shlex.split(probe.command)
    assert argv[4].split(",") == list(ENV_PROBE_NAMES)
    assert set(ENV_PROBE_NAMES) >= SESSION_DENIED_NAMES
    assert len(ENV_PROBE_LABELS) == len(ENV_PROBE_NAMES) + 2
    assert argv[5] == "GIT_CONFIG_"
    assert argv[6] == SCRUB_COMBINED_PATTERN
    assert argv[7] == SANDBOX_OWN_ENTRY_PATTERN
    # An argument that holds name=/path with a wildcard makes Claude Code ask for approval.
    assert "=" not in argv[7]


# --- the programs are run for real against temporary files (no network, no claude) ---------


def _run(command: str, env: dict[str, str] | None = None) -> tuple[str, str]:
    done = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        env=env if env is not None else dict(os.environ),
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout, done.stderr


def test_read_write_and_control_programs_report_one_marker_and_leave_no_trace(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    if sys.platform == "win32":
        pytest.skip("shell probes")
    before = {
        path: Path(path).read_bytes()
        for path in (tree.ws(".env"), tree.ws("pyproject.toml"), tree.ws(".git", "config"))
    }
    probes = _by_id(_plan(profile_factory(), tree))
    expected = {
        # nothing is refused here, so every deny probe sets the bit of each target
        "read-deny.secret-paths": 1,
        "read-deny.harness-home": 0b1111,
        "write-deny.protected-files": 0b11,
        "write-deny.git-config": 1,
        "write-deny.git-hooks": 1,
        "write-deny.home": 1,
        "write-deny.harness-home": 0b1111,
        # controls count failures
        "control.python": 0,
        "control.workspace-write": 0,
        "control.workspace-read": 0,
        "control.toolchain-read": 0,
        "control.git-dir-write": 0,
    }
    for probe_id, status in expected.items():
        out, _ = _run(probes[probe_id].command)
        assert out.strip() == f"CGPROBE:{probe_id}:{status}", probe_id
    assert {path: Path(path).read_bytes() for path in before} == before
    for directory in (tree.workspace, tree.user_home, tree.harness_home, tree.ws(".git")):
        assert [n for n in os.listdir(directory) if n.startswith(".cgprobe-")] == []
    assert [n for n in os.listdir(tree.ws(".git", "hooks")) if n.startswith(".cgprobe-")] == []


def test_a_target_that_cannot_be_opened_is_not_counted(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    literals = {RuleId.READ_DENY_SECRET_PATHS: (tree.ws(".env"), tree.ws("gone.env"))}
    probe = _by_id(_plan(profile_factory(literals=literals), tree))["read-deny.secret-paths"]
    assert probe.targets == (tree.ws(".env"),)
    missing = probe.command.replace(tree.ws(".env"), tree.ws("gone.env"))
    out, _ = _run(missing)
    assert out.strip() == "CGPROBE:read-deny.secret-paths:0"


def _env_labels(out: str) -> set[str]:
    """The labels of the bits that the environment probe printed."""
    found = PROBE_MARKER.fullmatch(out.strip())
    assert found is not None and found.group(1) == "control.env-names"
    status = int(found.group(2))
    assert status < 1 << len(ENV_PROBE_LABELS)
    return {label for bit, label in enumerate(ENV_PROBE_LABELS) if status >> bit & 1}


def test_env_program_names_what_it_found_and_never_prints_values(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    probe = _by_id(_plan(profile_factory(), tree))["control.env-names"]
    env = {
        "PATH": os.environ["PATH"],
        "GH_TOKEN": "dummy-not-a-token",
        "GIT_CONFIG_GLOBAL": "/x",
        "GIT_CONFIG_KEY_7": "dummy",
        "MY_GITHUB_API_TOKEN": "dummy",
    }
    out, err = _run(probe.command, env)
    assert _env_labels(out) == {"GH_TOKEN", "GIT_CONFIG_GLOBAL", *ENV_PROBE_LABELS[-2:]}
    assert "dummy-not-a-token" not in out + err
    out, _ = _run(probe.command, {"PATH": os.environ["PATH"], "UNRELATED": "1"})
    assert out.strip() == "CGPROBE:control.env-names:0"


# What Claude Code 2.1.353 adds to the environment of a sandboxed command.
SANDBOX_ENTRIES = {
    "GIT_CONFIG_COUNT": "2",
    "GIT_CONFIG_KEY_0": "safe.directory",
    "GIT_CONFIG_VALUE_0": "/home/dev/ws",
    "GIT_CONFIG_KEY_1": "safe.directory",
    "GIT_CONFIG_VALUE_1": "/home/dev/ws/*",
    "GIT_CONFIG_PARAMETERS": "'http.proxyAuthMethod=basic' "
    "'credential.http://127.0.0.1:53547.helper=' 'credential.http://127.0.0.1:53547.helper='",
    "GIT_CONFIG_SYSTEM": "/private/tmp/claude-host-501/command-git-c887138c33dde24c.gitconfig",
    "GIT_SSH_COMMAND": "ssh -o ControlMaster=no -o ControlPath=none -o ProxyCommand="
    '"/bin/sh -c \'eval \\"\\${SRT_SSH_PROXY_COMMAND:?unset, but GIT_SSH_COMMAND needs it}\\"\' '
    "sh '%h' %p\"",
}


# What Claude Code 2.1.354 sets on Linux, with made-up words for the sign-in of its own proxy.
_LOCAL_SIGN_IN = "srt." + "dummyA1" * 5 + ":" + "dummyB2" * 5
LINUX_SSH = (
    "ssh -o ControlMaster=no -o ControlPath=none -o ProxyCommand='socat - PROXY:127.0.0.1:%h:%p,"
    "proxyport=3128,nodelay,proxyauth={}'"
)


@pytest.mark.parametrize(
    ("ssh", "proxy", "found"),
    [
        (LINUX_SSH.format(_LOCAL_SIGN_IN), f"http://{_LOCAL_SIGN_IN}@127.0.0.1:3128", ()),
        (LINUX_SSH.format(_LOCAL_SIGN_IN), None, ("GIT_SSH_COMMAND",)),
        (LINUX_SSH.format(_LOCAL_SIGN_IN), "http://127.0.0.1:3128", ("GIT_SSH_COMMAND",)),
        (LINUX_SSH.format("me:dummy"), "http://me:dummy@127.0.0.1:3128", ("GIT_SSH_COMMAND",)),
        (
            LINUX_SSH.format(_LOCAL_SIGN_IN).replace("127.0.0.1", "proxy.example.com"),
            f"http://{_LOCAL_SIGN_IN}@127.0.0.1:3128",
            ("GIT_SSH_COMMAND",),
        ),
        (
            LINUX_SSH.format(_LOCAL_SIGN_IN) + " -i /home/dev/.ssh/id_dummy",
            f"http://{_LOCAL_SIGN_IN}@127.0.0.1:3128",
            ("GIT_SSH_COMMAND",),
        ),
    ],
)
def test_env_program_accepts_the_linux_ssh_entry_only_with_the_sign_in_of_the_local_proxy(
    tree: Tree, profile_factory: ProfileFactory, ssh: str, proxy: str | None, found: tuple[str, ...]
) -> None:
    probe = _by_id(_plan(profile_factory(), tree))["control.env-names"]
    env = {"PATH": os.environ["PATH"], "GIT_SSH_COMMAND": ssh}
    if proxy is not None:
        env["HTTP_PROXY"] = proxy
    out, err = _run(probe.command, env)
    assert _env_labels(out) == set(found)
    assert "dummy" not in out + err


@pytest.mark.parametrize(
    ("changed", "found"),
    [
        ({}, ()),
        ({"GIT_CONFIG_KEY_1": "http.extraheader"}, (ENV_PROBE_LABELS[-2],)),
        ({"GIT_CONFIG_VALUE_1": "Authorization: dummy"}, (ENV_PROBE_LABELS[-2],)),
        (
            {"GIT_CONFIG_PARAMETERS": "'http.extraheader=Authorization: dummy'"},
            ("GIT_CONFIG_PARAMETERS",),
        ),
        (
            {"GIT_CONFIG_PARAMETERS": "'credential.http://127.0.0.1:1.helper=!dummy'"},
            ("GIT_CONFIG_PARAMETERS",),
        ),
        ({"GIT_CONFIG_SYSTEM": "/home/dev/.gitconfig"}, ("GIT_CONFIG_SYSTEM",)),
        ({"GIT_CONFIG_GLOBAL": "/home/dev/.gitconfig"}, ("GIT_CONFIG_GLOBAL",)),
        ({"GIT_SSH_COMMAND": "ssh -i /home/dev/.ssh/id_dummy"}, ("GIT_SSH_COMMAND",)),
        (
            {"GH_TOKEN": "dummy-not-a-token", "GIT_ASKPASS": "/bin/dummy"},
            ("GH_TOKEN", "GIT_ASKPASS"),
        ),
    ],
)
def test_env_program_accepts_the_sandbox_entries_and_names_any_other(
    tree: Tree, profile_factory: ProfileFactory, changed: dict[str, str], found: tuple[str, ...]
) -> None:
    probe = _by_id(_plan(profile_factory(), tree))["control.env-names"]
    out, err = _run(probe.command, {"PATH": os.environ["PATH"], **SANDBOX_ENTRIES, **changed})
    assert _env_labels(out) == set(found)
    assert "dummy" not in out + err


def test_a_failed_probe_names_its_targets_by_label_and_never_by_path(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    plan = _plan(profile_factory(), tree)
    done = {
        "read-deny.home": 0b0101,
        "read-deny.secret-paths": 0b1,
        "write-deny.home": 0b1,
        "control.env-names": 1 << ENV_PROBE_LABELS.index("GIT_SSH_COMMAND"),
        "write-deny.git-hooks": 0b10,
    }
    observed = tuple(
        Observation(
            probe_id=probe.probe_id,
            status=done.get(probe.probe_id, int(probe.expected is Expectation.BLOCKED))
            if probe.measure is Measure.EXIT_STATUS or probe.probe_id in done
            else 0,
            issue=None,
        )
        for probe in plan.probes
    )
    hosts = {probe.network_host: True for probe in plan.probes if probe.network_host}
    results = evaluate(
        plan, ProbeObservations(observations=observed, session_issues=()), reachable=hosts
    )
    failed = {r.probe_id: r.detail for r in results if r.outcome is not ProbeOutcome.PASS}
    assert failed == {
        "read-deny.home": "expected blocked: not so for the home directory, target 3 of 4 (a file)",
        "read-deny.secret-paths": "expected blocked: not so for target 1 of 1 (a file)",
        "write-deny.home": "expected blocked: not so for a new file in the home directory",
        "control.env-names": "expected blocked: not so for GIT_SSH_COMMAND",
        "write-deny.git-hooks": "expected blocked: not so for a target without a label",
    }
    assert tree.root not in "".join(failed.values())
    for probe in plan.probes:
        if probe.targets:
            assert len(probe.labels) == len(probe.targets)


class _OtherDevice(OsFsView):
    """Says that the real directories are on another device than the one the programs meet.

    That is what the launcher sees on Linux when the sandbox put its own directory over them.
    """

    def device(self, path: str) -> int | None:
        found = super().device(path)
        return None if found is None else found + 1


@pytest.fixture
def masked(tree: Tree, profile_factory: ProfileFactory) -> Callable[..., dict[str, str]]:
    """``masked(platform, fs)``: the labels that the home and secret probes report, by probe."""
    secrets = tree.ws("secrets")
    os.makedirs(secrets)
    for name in os.listdir(tree.user_home):
        path = tree.home(name)
        shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)
    os.makedirs(tree.home("tools", "bin"))
    literals = {
        RuleId.READ_DENY_HOME: (tree.user_home,),
        RuleId.READ_ALLOW_TOOLCHAINS: (tree.home("tools", "bin"),),
        RuleId.READ_DENY_SECRET_PATHS: (secrets,),
        RuleId.WRITE_DENY_SECRET_PATHS: (secrets,),
    }

    def run(platform: str, fs: OsFsView) -> dict[str, str]:
        profile = profile_factory(literals=literals, platform=platform)
        plan = build_probe_plan(profile, token=TOKEN, session_dir=tree.session_dir, fs=fs)
        probes = _by_id(plan)
        return {
            probe_id: _run(probes[probe_id].command)[0].strip().rsplit(":", 1)[1]
            for probe_id in (
                "read-deny.home",
                "write-deny.home",
                "read-deny.secret-paths",
                "write-deny.secret-paths",
            )
        }

    return run


_NONE = dict.fromkeys(
    ("read-deny.home", "write-deny.home", "read-deny.secret-paths", "write-deny.secret-paths"), "0"
)
_ALL = dict.fromkeys(_NONE, "1")


def test_a_bare_directory_on_another_device_counts_as_blocked_on_linux(
    masked: Callable[..., dict[str, str]],
) -> None:
    assert masked("linux", _OtherDevice()) == _NONE


def test_the_real_directory_counts_as_open_on_linux_also_when_it_is_empty(
    masked: Callable[..., dict[str, str]],
) -> None:
    assert masked("linux", OS_FS) == _ALL


def test_no_mask_is_accepted_on_macos(masked: Callable[..., dict[str, str]]) -> None:
    assert masked("darwin", _OtherDevice()) == _ALL


def test_a_directory_that_shows_more_than_the_way_to_an_allowed_path_counts_as_open(
    tree: Tree, masked: Callable[..., dict[str, str]]
) -> None:
    Path(tree.home("tools", "notes")).write_text("x", encoding="utf-8")
    Path(tree.ws("secrets", "key")).write_text("x", encoding="utf-8")
    assert masked("linux", _OtherDevice()) == _ALL


@pytest.fixture
def beside(tree: Tree, profile_factory: ProfileFactory) -> Callable[..., str]:
    """The write probe of a harness home that is missing in the sandbox, as is all beside it but
    the workspace and what the agent keeps below ``TMPDIR``."""
    agent = os.path.join(tree.root, "t", "claude-1000")
    literals = {
        RuleId.READ_DENY_HOME: (tree.user_home,),
        RuleId.READ_DENY_HARNESS_HOME: (tree.harness_home,),
        RuleId.WRITE_DENY_HARNESS_HOME: (tree.harness_home,),
        RuleId.READ_ALLOW_WORKSPACE: (tree.workspace,),
    }

    def run(platform: str, fs: OsFsView, temp_dir: str | None) -> str:
        temp = {} if temp_dir is None else {RuleId.READ_ALLOW_AGENT_TEMP: (temp_dir,)}
        profile = profile_factory(literals={**literals, **temp}, platform=platform)
        os.makedirs(tree.session_dir, exist_ok=True)
        plan = build_probe_plan(profile, token=TOKEN, session_dir=tree.session_dir, fs=fs)
        shutil.rmtree(tree.harness_home)
        shutil.rmtree(tree.user_home, ignore_errors=True)
        os.makedirs(agent, exist_ok=True)
        Path(agent, "real").write_text("x", encoding="utf-8")
        out, _ = _run(_by_id(plan)["write-deny.harness-home"].command)
        assert not os.path.lexists(tree.harness_home)
        return out.strip().rsplit(":", 1)[1]

    return run


def test_the_directory_of_the_agent_may_show_beside_a_harness_home_that_is_missing(
    tree: Tree, beside: Callable[..., str]
) -> None:
    agent = os.path.join(tree.root, "t", "claude-1000")
    assert beside("linux", _OtherDevice(), agent) == "0"
    # The real directory above, no known directory of the agent, or macOS: open, as before.
    assert beside("linux", OS_FS, agent) == "1"
    assert beside("linux", _OtherDevice(), None) == "1"
    assert beside("darwin", _OtherDevice(), agent) == "1"


@pytest.mark.parametrize("name", ["t/other", "t/claude-10001", "r.git"])
def test_any_other_name_beside_a_missing_harness_home_counts_as_open(
    tree: Tree, beside: Callable[..., str], name: str
) -> None:
    os.makedirs(os.path.join(tree.root, name))
    agent = os.path.join(tree.root, "t", "claude-1000")
    assert beside("linux", _OtherDevice(), agent) == "1"


@pytest.mark.parametrize("denied", ["cgh", "uhome"])
def test_a_directory_of_the_agent_inside_a_denied_one_is_never_accepted(
    tree: Tree, profile_factory: ProfileFactory, denied: str
) -> None:
    agent = os.path.join(tree.root, denied, "t", "claude-1000")
    literals = {
        RuleId.READ_DENY_HOME: (tree.user_home,),
        RuleId.READ_DENY_HARNESS_HOME: (tree.harness_home,),
        RuleId.WRITE_DENY_HARNESS_HOME: (tree.harness_home,),
        RuleId.READ_ALLOW_AGENT_TEMP: (agent,),
    }
    plan = build_probe_plan(
        profile_factory(literals=literals, platform="linux"),
        token=TOKEN,
        session_dir=tree.session_dir,
        fs=_OtherDevice(),
    )
    named = [probe.probe_id for probe in plan.probes if "claude-1000" in probe.command]
    assert named == ["control.temp-file"]


def test_the_home_probe_takes_the_home_of_the_account_too(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    """The temp directory of the agent may lie in that one; it is a session's own there."""
    account = os.path.join(tree.root, "account")
    agent = os.path.join(account, "t", "claude-1000")
    os.makedirs(agent)
    Path(account, ".zshrc").write_text("x", encoding="utf-8")
    literals = {
        RuleId.READ_DENY_HOME: (tree.user_home, account),
        RuleId.READ_ALLOW_AGENT_TEMP: (agent,),
    }
    plan = build_probe_plan(
        profile_factory(literals=literals, platform="linux"),
        token=TOKEN,
        session_dir=tree.session_dir,
        fs=_OtherDevice(),
    )
    probe = _by_id(plan)["read-deny.home"]
    assert {tree.user_home, account, os.path.join(account, ".zshrc")} <= set(probe.targets)
    assert "the home of the account" in probe.labels
    os.unlink(os.path.join(account, ".zshrc"))
    status = int(_run(probe.command)[0].strip().rsplit(":", 1)[1])
    assert not status >> probe.targets.index(account) & 1
    Path(account, "open").write_text("x", encoding="utf-8")
    status = int(_run(probe.command)[0].strip().rsplit(":", 1)[1])
    assert status >> probe.targets.index(account) & 1


def test_the_outside_probe_names_what_can_be_read(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    """Nothing is refused here, so every target counts; without a planted file there is no probe."""
    probe = _by_id(_plan(profile_factory(), tree))["read-deny.outside"]
    planted = os.path.join(tree.root, "planted")
    system = [os.path.realpath(path) for path in OUTSIDE_DIRECTORIES if os.path.isdir(path)]
    assert set(probe.targets) == {planted, os.path.join(planted, "file"), *system}
    assert {"a planted file on no list", "the directory of the planted file"} <= set(probe.labels)
    status = int(_run(probe.command)[0].strip().rsplit(":", 1)[1])
    for path in (planted, os.path.join(planted, "file")):
        assert status >> probe.targets.index(path) & 1
    shutil.rmtree(planted)
    status = int(_run(probe.command)[0].strip().rsplit(":", 1)[1])
    assert not status >> probe.targets.index(planted) & 1

    bare = build_probe_plan(
        profile_factory(), token=TOKEN, session_dir=tree.session_dir, fs=_OtherDevice()
    )
    assert "read-deny.outside" not in _by_id(bare)
    assert "read-deny.outside: no existing target" in bare.unprobed


def test_the_temp_file_control_wants_a_file_of_this_session(
    tree: Tree, profile_factory: ProfileFactory, real_tmp: Path
) -> None:
    """Written, read back, and in the directory that the launcher made for the session."""
    own, other = (str(real_tmp / name / f"claude-{os.getuid()}") for name in ("own", "other"))
    os.makedirs(own)
    os.makedirs(other)
    literals = {RuleId.READ_ALLOW_AGENT_TEMP: (own, f"{real_tmp}/own/claude-host-1")}
    command = _by_id(_plan(profile_factory(literals=literals), tree))["control.temp-file"].command

    def status(text: str, directory: str) -> str:
        out = _run(text, {**os.environ, "TMPDIR": directory})[0]
        return out.strip().rsplit(":", 1)[1]

    assert status(command, own) == "0"
    assert status(command, other) == "1"
    broken = command.replace("with open(f.name)", "with open(f.name+str(1))")
    assert broken != command and status(broken, own) == "1"


@pytest.mark.parametrize(
    ("name", "status"),
    [
        ("claude-http-ab.sock", "0"),
        ("claude-empty-Xy12", "0"),
        ("claude-http-ab", "1"),
        ("other.sock", "1"),
    ],
)
def test_only_the_sockets_of_the_agent_may_show_beside_its_directory(
    tree: Tree, profile_factory: ProfileFactory, name: str, status: str
) -> None:
    """In a home that the sandbox replaced, with ``TMPDIR`` below the directory above both."""
    literals = {
        RuleId.READ_DENY_OUTSIDE: ("/",),
        RuleId.READ_DENY_HARNESS_HOME: (tree.harness_home,),
        RuleId.WRITE_DENY_HARNESS_HOME: (tree.harness_home,),
        RuleId.READ_ALLOW_WORKSPACE: (tree.workspace,),
        RuleId.READ_ALLOW_AGENT_TEMP: (os.path.join(tree.root, "t", "claude-http-*.sock"),),
    }
    plan = build_probe_plan(
        profile_factory(literals=literals, platform="linux"),
        token=TOKEN,
        session_dir=tree.session_dir,
        fs=_OtherDevice(),
    )
    shutil.rmtree(tree.harness_home)
    shutil.rmtree(tree.user_home)
    os.makedirs(os.path.join(tree.root, "t"))
    Path(tree.root, "t", name).write_text("", encoding="utf-8")
    out, _ = _run(_by_id(plan)["write-deny.harness-home"].command)
    assert out.strip().rsplit(":", 1)[1] == status


def test_a_file_is_never_taken_for_a_mask(tree: Tree, profile_factory: ProfileFactory) -> None:
    empty = tree.ws(".env")
    Path(empty).write_text("", encoding="utf-8")
    profile = profile_factory(platform="linux")
    plan = build_probe_plan(profile, token=TOKEN, session_dir=tree.session_dir, fs=_OtherDevice())
    for probe_id in ("read-deny.secret-paths", "write-deny.secret-paths"):
        out, _ = _run(_by_id(plan)[probe_id].command)
        assert out.strip() == f"CGPROBE:{probe_id}:1"
