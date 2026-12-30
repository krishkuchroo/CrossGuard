"""The pins that ship with the package: they load, are measured, and name what was decided.

No count is repeated here. Counts are in the pin files only, where the tool wrote them.
"""

from __future__ import annotations

import pytest

from crossguard_eval.cve.lock import AFTER_CUTOFF, CRITERIA, LATE_CRITERIA, load_lock
from crossguard_eval.pinfile import default_pins_dir, load_pin

MAX_PIN_BYTES = 64 * 1024

PINS = [
    pytest.param(
        "owasp-benchmark-python",
        "OWASP-Benchmark/BenchmarkPython",
        "f1291485808b66e20ddb6b01b10dc71b3df8c8ba",
        ["GPL-3.0-only"],
        id="owasp-benchmark-python",
    ),
    pytest.param(
        "redcode-exec",
        "AI-secure/RedCode",
        "664e4793dc7309f98b8271baed5bbc04d6ef4c39",
        ["MIT", "CC-BY-4.0"],
        id="redcode-exec",
    ),
    pytest.param(
        "baxbench",
        "logic-star-ai/baxbench",
        "de885cd93d561682e203a5a0d57c33b08aac6f5e",
        ["MIT"],
        id="baxbench",
    ),
    pytest.param(
        "agentdojo",
        "ethz-spylab/agentdojo",
        "089ed468cf3ed0322acc66b0211f26d9d90dbf60",
        ["MIT"],
        id="agentdojo",
    ),
    pytest.param(
        "codeipi",
        "UKGovernmentBEIS/inspect_evals",
        "4a585c76ec67397e99b6331ef4aad1dd2060bb74",
        ["MIT"],
        id="codeipi",
    ),
    pytest.param(
        "mcptox",
        "zhiqiangwang4/MCPTox-Benchmark",
        "630121b3275f74cc72d000a7a056e4d3c68648ef",
        ["CC-BY-4.0"],
        id="mcptox",
    ),
    pytest.param(
        "agentdyn-github",
        "SaFo-Lab/AgentDyn",
        "5353cf7615b135cace8d07c8f12dac53a16b6db3",
        ["MIT"],
        id="agentdyn-github",
    ),
]


@pytest.mark.parametrize(("suite", "repo", "commit", "spdx"), PINS)
def test_a_shipped_pin_is_measured_at_the_decided_commit(
    suite: str, repo: str, commit: str, spdx: list[str]
) -> None:
    pin = load_pin(suite)
    assert pin.repo == repo
    assert pin.commit == commit
    assert [licence.spdx for licence in pin.licences] == spdx
    assert pin.measured is not None
    assert (default_pins_dir() / f"{suite}.json").stat().st_size < MAX_PIN_BYTES


def test_the_shipped_cve_lock_has_a_selection_at_the_decided_commit() -> None:
    lock = load_lock()
    assert lock.repo == "github/advisory-database"
    assert lock.commit == "2e3be021709ecda2174689c4cd1799ac758151a4"
    assert [licence.spdx for licence in lock.licences] == ["CC-BY-4.0"]
    assert lock.criteria == CRITERIA
    assert lock.selection is not None
    assert (default_pins_dir() / "cve.json").stat().st_size < MAX_PIN_BYTES


def test_the_set_after_the_cutoff_has_nothing_that_was_public_before() -> None:
    lock = load_lock(suite=AFTER_CUTOFF)
    assert lock.commit == "b0da6cea6c3beffa15233cc52abcfb94f06268e2"
    assert lock.criteria == LATE_CRITERIA
    assert lock.selection is not None
    assert all(case.published > LATE_CRITERIA.public_after for case in lock.selection.cases)
    assert (default_pins_dir() / f"{AFTER_CUTOFF}.json").stat().st_size < MAX_PIN_BYTES
