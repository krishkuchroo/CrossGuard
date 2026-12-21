"""The whole ``init`` path on one workspace, with an injected probe runner."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import stat
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path

from crossguard_harness.claude import ClaudeBinary
from crossguard_harness.cli import (
    EXIT_OK,
    EXIT_PROBES_FAILED,
    EXIT_REFUSED,
    HarnessDeps,
    add_arguments,
    run,
)
from crossguard_harness.install import InstallRecord
from crossguard_harness.probes import (
    Expectation,
    Measure,
    Observation,
    Probe,
    ProbeLaunch,
    ProbeObservations,
    ProbeOutcome,
    ProbePlan,
)
from crossguard_harness.settings import ClaudeSettings
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

StubFactory = Callable[..., Path]


class AllReachable:
    def reachable(self, host: str) -> bool:
        return True


class AllPassRunner:
    """Reports the status that makes every probe pass and keeps what the launcher handed it."""

    failing: str | None = None

    def __init__(self) -> None:
        self.launch: ProbeLaunch | None = None
        self.settings: ClaudeSettings | None = None
        self.mcp: object = None
        self.session_dir: str = ""

    def run(self, plan: ProbePlan, launch: ProbeLaunch) -> ProbeObservations:
        self.launch = launch
        with open(launch.settings_path, encoding="utf-8") as handle:
            self.settings = ClaudeSettings.model_validate_json(handle.read())
        with open(launch.mcp_config_path, encoding="utf-8") as handle:
            self.mcp = json.load(handle)
        self.session_dir = os.path.dirname(launch.settings_path)
        return ProbeObservations(
            observations=tuple(
                Observation(
                    probe_id=probe.probe_id,
                    status=1 if probe.probe_id == self.failing or _blocked_by_status(probe) else 0,
                    issue=None,
                )
                for probe in plan.probes
            ),
            session_issues=(),
        )


def _blocked_by_status(probe: Probe) -> bool:
    """A blocked probe judged by an exit status passes on a non-zero status."""
    return probe.expected is Expectation.BLOCKED and probe.measure is Measure.EXIT_STATUS


class FailingRunner(AllPassRunner):
    failing = "read-deny.harness-home"


def _parse(*argv: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    add_arguments(parser)
    return parser.parse_args(list(argv))


def _deps(
    runner: AllPassRunner,
    *,
    home: str,
    environ: Mapping[str, str],
    user_home: str,
    claude: Path,
    out: io.StringIO,
    err: io.StringIO,
) -> HarnessDeps:
    binary = ClaudeBinary(path=str(claude), version=(2, 1, 353))
    return HarnessDeps(
        environ=environ,
        user_home=user_home,
        harness_home=home,
        allow_temp_home=True,
        platform="darwin",
        probe_runner=runner,
        reachability=AllReachable(),
        locate_claude=lambda _env, _workspace: binary,
        stdout=out,
        stderr=err,
    )


def _record(home: str, workspace: str) -> tuple[str, InstallRecord]:
    from crossguard_harness.install import install_record_path

    path = install_record_path(home, workspace, "default")
    with open(path, "rb") as handle:
        return path, InstallRecord.model_validate_json(handle.read())


def test_init_writes_install_record_after_all_probes_pass(
    harness_home: str,
    git_workspace: str,
    base_environ: dict[str, str],
    isolated_home: Path,
    make_stub_claude: StubFactory,
) -> None:
    runner = AllPassRunner()
    out, err = io.StringIO(), io.StringIO()
    environ = {**base_environ, "GH_TOKEN": "dummy-not-a-token"}
    deps = _deps(
        runner,
        home=harness_home,
        environ=environ,
        user_home=str(isolated_home),
        claude=make_stub_claude(),
        out=out,
        err=err,
    )
    status = run(_parse("init", "--profile", "default", "--workspace", git_workspace), deps)
    assert status == EXIT_OK, err.getvalue()

    path, record = _record(harness_home, git_workspace)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert record.manifest_digest == hashlib.sha256(EXAMPLE_MANIFEST.read_bytes()).hexdigest()
    assert record.probes
    assert all(item.outcome is ProbeOutcome.PASS for item in record.probes)

    assert runner.settings is not None
    assert runner.settings.sandbox.enabled is True
    filesystem = runner.settings.sandbox.filesystem
    assert harness_home in filesystem.deny_read
    assert harness_home in filesystem.deny_write
    for entries in (
        filesystem.deny_read,
        filesystem.allow_read,
        filesystem.allow_write,
        filesystem.deny_write,
    ):
        for entry in entries:
            assert entry.startswith("/")
            assert not entry.startswith("//")

    assert runner.launch is not None
    assert "GH_TOKEN" not in runner.launch.env
    assert runner.launch.env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"
    assert runner.mcp == {"mcpServers": {}}
    assert not os.path.exists(runner.session_dir)
    assert os.listdir(os.path.join(harness_home, "sessions")) == []


def test_init_ignores_working_tree_manifest(
    harness_home: str,
    git_workspace: str,
    base_environ: dict[str, str],
    isolated_home: Path,
    make_stub_claude: StubFactory,
) -> None:
    (Path(git_workspace) / "security-arch.yaml").write_text(
        "schema_version: '9'\n", encoding="utf-8"
    )
    out, err = io.StringIO(), io.StringIO()
    deps = _deps(
        AllPassRunner(),
        home=harness_home,
        environ=base_environ,
        user_home=str(isolated_home),
        claude=make_stub_claude(),
        out=out,
        err=err,
    )
    status = run(_parse("init", "--profile", "default", "--workspace", git_workspace), deps)
    assert status == EXIT_OK, err.getvalue()
    _, record = _record(harness_home, git_workspace)
    assert record.manifest_digest == hashlib.sha256(EXAMPLE_MANIFEST.read_bytes()).hexdigest()


def test_init_writes_no_record_when_a_probe_fails(
    harness_home: str,
    git_workspace: str,
    base_environ: dict[str, str],
    isolated_home: Path,
    make_stub_claude: StubFactory,
) -> None:
    out, err = io.StringIO(), io.StringIO()
    deps = _deps(
        FailingRunner(),
        home=harness_home,
        environ=base_environ,
        user_home=str(isolated_home),
        claude=make_stub_claude(),
        out=out,
        err=err,
    )
    status = run(_parse("init", "--profile", "default", "--workspace", git_workspace), deps)
    assert status == EXIT_PROBES_FAILED
    assert "probe read-deny.harness-home: fail" in err.getvalue()
    assert not os.path.exists(os.path.join(harness_home, "installs"))


def test_init_refuses_a_temp_home_without_the_test_allowance(
    harness_home: str,
    git_workspace: str,
    base_environ: dict[str, str],
    isolated_home: Path,
    make_stub_claude: StubFactory,
) -> None:
    out, err = io.StringIO(), io.StringIO()
    deps = replace(
        _deps(
            AllPassRunner(),
            home=harness_home,
            environ=base_environ,
            user_home=str(isolated_home),
            claude=make_stub_claude(),
            out=out,
            err=err,
        ),
        allow_temp_home=False,
    )
    status = run(_parse("init", "--profile", "default", "--workspace", git_workspace), deps)
    assert status == EXIT_REFUSED
    assert "temporary directory" in err.getvalue()
    assert "would change it: set CROSSGUARD_HOME" in err.getvalue()
    assert os.listdir(harness_home) == []
