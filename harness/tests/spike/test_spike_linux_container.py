"""Spike item 6 (spec 5.3): the sandbox inside a Linux container.

Question: on Linux inside a container, can the sandbox start, so that ``init`` runs its probes
and every one passes?

Expected observation: ``init`` exits 0. The negative result this test would record instead: the
sandbox cannot start there, ``failIfUnavailable`` stops the session, and ``init`` exits 1 with
every probe not run.

The test skips unless it runs on Linux in a container (``/.dockerenv``, ``/run/.containerenv``
or docker, containerd or kubepods in ``/proc/1/cgroup``).

Pinned, not yet confirmed: written, not run during the build. The test skips unless
``CROSSGUARD_SPIKE=1`` is set and ``claude`` is on PATH.
"""

from __future__ import annotations

import argparse
import io
import os
import sys

import pytest

from crossguard_harness.cli import EXIT_OK, HarnessDeps, add_arguments, run
from crossguard_harness.probe_session import HttpsReachability, RealProbeRunner

from .conftest import RigFactory

CONTAINER_MARKERS = ("docker", "containerd", "kubepods")


def _in_linux_container() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        return True
    try:
        with open("/proc/1/cgroup", encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return False
    return any(marker in text for marker in CONTAINER_MARKERS)


@pytest.mark.integration
def test_init_probes_pass_inside_a_linux_container(make_spike_rig: RigFactory) -> None:
    """``init`` with the real runner ends with every probe passed inside a Linux container.

    Expected observation: exit status 0; the recorded negative result is exit status 1 (see the
    module docstring). Written, not run during the build.
    """
    if not _in_linux_container():
        pytest.skip("not linux in a container: item 6 runs only there")
    rig = make_spike_rig()
    out, err = io.StringIO(), io.StringIO()
    deps = HarnessDeps(
        environ=rig.environ,
        user_home=rig.real_home,
        harness_home=rig.harness_home,
        probe_runner=RealProbeRunner(),
        locate_claude=lambda _env, _workspace: rig.claude,
        reachability=HttpsReachability(),
        stdout=out,
        stderr=err,
    )
    parser = argparse.ArgumentParser(allow_abbrev=False)
    add_arguments(parser)
    args = parser.parse_args(["init", "--profile", "default", "--workspace", rig.workspace])
    status = run(args, deps)
    assert status == EXIT_OK, err.getvalue() or out.getvalue()
