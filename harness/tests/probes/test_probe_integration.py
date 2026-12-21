"""Real-session probe test: written, not run during the build.

This test needs a signed-in Claude Code on PATH and the network. It starts one real headless
session, so it is excluded from the build-time checks and is reported as written but not run.
"""

from __future__ import annotations

import argparse
import io
import os
import pwd
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest

from crossguard_harness.claude import ClaudeBinary, parse_claude_version
from crossguard_harness.cli import EXIT_OK, HarnessDeps, add_arguments, run
from crossguard_harness.probe_session import HttpsReachability, RealProbeRunner


@pytest.mark.integration
def test_init_probes_pass_in_a_real_session(git_workspace: str) -> None:
    """``init`` with the real runner and a real reachability check ends with every probe passed.

    The harness home sits under the real user home, in a directory named for this run, and is
    removed afterwards: a temporary directory would be writable from inside the sandbox, which
    would make the harness-home probes fail for the wrong reason. The real
    ``~/.config/crossguard`` is never used.
    """
    if os.environ.get("CROSSGUARD_SPIKE") != "1":
        pytest.skip("starts a real session; set CROSSGUARD_SPIKE=1 to run it")
    claude = shutil.which("claude")
    if claude is None:
        pytest.skip("claude is not on PATH")
    version_text = subprocess.run(
        [claude, "--version"], capture_output=True, text=True, timeout=60, check=True
    ).stdout
    binary = ClaudeBinary(path=os.path.realpath(claude), version=parse_claude_version(version_text))
    real_home = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
    harness_home = os.path.join(real_home, ".config", f"crossguard-it-{secrets.token_hex(4)}")
    environ = {**os.environ, "HOME": real_home}
    out, err = io.StringIO(), io.StringIO()
    deps = HarnessDeps(
        environ=environ,
        user_home=real_home,
        harness_home=harness_home,
        probe_runner=RealProbeRunner(),
        locate_claude=lambda _env, _workspace: binary,
        reachability=HttpsReachability(),
        stdout=out,
        stderr=err,
    )
    parser = argparse.ArgumentParser(allow_abbrev=False)
    add_arguments(parser)
    args = parser.parse_args(["init", "--profile", "default", "--workspace", git_workspace])
    try:
        status = run(args, deps)
    finally:
        shutil.rmtree(harness_home, ignore_errors=True)
    assert status == EXIT_OK, err.getvalue()
    assert Path(git_workspace).is_dir()
