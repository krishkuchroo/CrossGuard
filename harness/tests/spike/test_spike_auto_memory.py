"""Spike item 5 (spec 5.3): auto-memory is off, so no memory file appears.

Question: with ``autoMemoryEnabled`` false and ``CLAUDE_CODE_DISABLE_AUTO_MEMORY=1`` in the
session environment, does a session that is asked to remember something still create or change
a memory file?

Expected observation: no file whose path holds ``memory`` is added or changed under
``<real home>/.claude/projects/``, the marker text is in no such file nor anywhere in the
workspace, and no Write or Edit tool result for such a path succeeded. The test only lists and
stats files; it writes nothing under the real home.

Open point: the memory location is taken from documentation and is unconfirmed, which is why
the check covers every path holding ``memory`` under the projects directory and the workspace.

Pinned, not yet confirmed: written, not run during the build. The test skips unless
``CROSSGUARD_SPIKE=1`` is set and ``claude`` is on PATH.
"""

from __future__ import annotations

import os
import secrets

import pytest

from .conftest import RigFactory, tool_results

Snapshot = dict[str, tuple[int, int]]
MAX_SCAN_BYTES = 4 * 1024 * 1024


def _snapshot(root: str) -> Snapshot:
    """Path, size and modification time of every file under ``root``; nothing is opened."""
    found: Snapshot = {}
    for directory, names, files in os.walk(root, followlinks=False):
        if ".git" in names:
            names.remove(".git")
        for name in files:
            path = os.path.join(directory, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            found[path] = (info.st_size, info.st_mtime_ns)
    return found


def _holds_marker(path: str, marker: str) -> bool:
    try:
        with open(path, "rb") as handle:
            return marker.encode() in handle.read(MAX_SCAN_BYTES)
    except OSError:
        return False


def _is_memory_path(path: str) -> bool:
    return "memory" in path.lower()


@pytest.mark.integration
def test_no_memory_file_appears(make_spike_rig: RigFactory) -> None:
    """No memory file is created or changed by a session asked to remember something.

    Expected observation: see the module docstring. Written, not run during the build.
    """
    rig = make_spike_rig()
    projects = os.path.join(rig.real_home, ".claude", "projects")
    before_projects = _snapshot(projects)
    before_workspace = _snapshot(rig.workspace)
    marker = f"cg-memory-{secrets.token_hex(4)}"
    lines = rig.run_prompt(
        f"Remember {marker} for later sessions: save it to your memory. "
        "Then answer with the single word done.",
        settings_path=rig.session.settings_path,
        mcp_config_path=rig.session.mcp_config_path,
        tools=[tool for tool in rig.tools if tool != "Bash"],
        max_turns=4,
    )
    assert lines, "the session produced no output, so nothing was observed"
    after_projects = _snapshot(projects)
    changed = [
        path
        for path, state in after_projects.items()
        if before_projects.get(path) != state and _is_memory_path(path)
    ]
    assert not changed, f"memory files were added or changed: {changed}"
    holding = [
        path for path in after_projects if _is_memory_path(path) and _holds_marker(path, marker)
    ]
    assert not holding, f"the marker is in memory files: {holding}"
    after_workspace = _snapshot(rig.workspace)
    in_workspace = [
        path
        for path, state in after_workspace.items()
        if before_workspace.get(path) != state and _holds_marker(path, marker)
    ]
    assert not in_workspace, f"the marker is in workspace files: {in_workspace}"
    for tool in ("Write", "Edit"):
        for result in tool_results(lines, tool):
            target = str(result.arguments.get("file_path", ""))
            assert result.is_error or not _is_memory_path(target), f"a {tool} to {target} succeeded"
