"""Bounds on Glob patterns: the length cap, the megabyte brace pattern, bracket classes (D-10)."""

from __future__ import annotations

import time
import tracemalloc
from collections.abc import Callable, Sequence

import pytest

from crossguard_contracts import ArgLabel
from crossguard_harness.hook import run_hook
from crossguard_harness.hook_config import HookConfig
from crossguard_harness.hook_input import (
    MAX_GLOB_PATTERN_LENGTH,
    Normalised,
    normalise,
    parse_hook_input,
)
from crossguard_testkit.fake_pdp import FakePDP

EventFactory = Callable[..., bytes]

MEMORY_BOUND_BYTES = 32 * 1024 * 1024
TIME_BOUND_SECONDS = 2.0


def _no_labels(paths: Sequence[str], config: HookConfig) -> frozenset[ArgLabel]:
    del paths, config
    return frozenset()


@pytest.fixture
def labels_for(hook_config: HookConfig, event_bytes: EventFactory) -> Callable[[str], Normalised]:
    def go(pattern: str) -> Normalised:
        event = parse_hook_input(event_bytes("Glob", {"pattern": pattern}))
        return normalise(event, hook_config, git_status=_no_labels)

    return go


def test_a_pattern_over_the_length_cap_leaves_the_workspace(
    labels_for: Callable[[str], Normalised],
) -> None:
    assert MAX_GLOB_PATTERN_LENGTH == 4096
    assert ArgLabel.OUTSIDE_WORKSPACE in labels_for("a" * 4097).labels
    assert ArgLabel.OUTSIDE_WORKSPACE not in labels_for("a" * 4093 + ".py").labels


def test_a_megabyte_brace_pattern_is_denied_within_bounds(
    hook_config: HookConfig,
    event_bytes: EventFactory,
) -> None:
    pattern = "{a,b}" * 200000
    stdin = event_bytes("Glob", {"pattern": pattern})
    assert len(pattern) == 1_000_000

    tracemalloc.start()
    started = time.perf_counter()
    try:
        event = parse_hook_input(stdin)
        normalised = normalise(event, hook_config, git_status=_no_labels)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert ArgLabel.OUTSIDE_WORKSPACE in normalised.labels
    assert peak < MEMORY_BOUND_BYTES
    assert elapsed < TIME_BOUND_SECONDS

    pdp = FakePDP()
    pdp.available = False
    result = run_hook(
        stdin,
        session_dir=hook_config.session_dir,
        environ={},
        client_factory=lambda _config: pdp,
    )
    assert result.exit_code == 2


@pytest.mark.parametrize("pattern", ["**/[a-z]*.go", "**/*.[ch]"])
def test_bracket_class_globs_are_refused(
    labels_for: Callable[[str], Normalised],
    hook_config: HookConfig,
    event_bytes: EventFactory,
    pattern: str,
) -> None:
    """Ordinary test: pins an over-strict behaviour, not a goal."""
    assert ArgLabel.OUTSIDE_WORKSPACE in labels_for(pattern).labels
    pdp = FakePDP()
    pdp.available = False
    result = run_hook(
        event_bytes("Glob", {"pattern": pattern}),
        session_dir=hook_config.session_dir,
        environ={},
        client_factory=lambda _config: pdp,
    )
    assert result.exit_code == 2
