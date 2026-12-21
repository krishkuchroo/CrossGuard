"""The pins that ship with the package: they load, are measured, and name what was decided.

No count is repeated here. Counts are in the pin files only, where the tool wrote them.
"""

from __future__ import annotations

import pytest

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
