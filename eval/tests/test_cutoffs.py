"""The training cutoffs that somebody stated."""

from __future__ import annotations

import json
from datetime import date

import pytest

from crossguard_eval.errors import DataError
from crossguard_eval.scoring.cutoffs import load_cutoffs, read_cutoffs

ENTRY = {
    "model_id": "example-model-1",
    "cutoff": "2026-01",
    "source": "https://example.org/models",
    "recorded_on": "2026-01-02",
}


def listed(*entries: object) -> bytes:
    return json.dumps(entries).encode()


@pytest.mark.parametrize(
    ("cutoff", "last_day"),
    [
        ("2026-01-15", date(2026, 1, 15)),
        ("2026-01", date(2026, 1, 31)),
        ("2024-02", date(2024, 2, 29)),
        ("2025-02", date(2025, 2, 28)),
        ("2025-12", date(2025, 12, 31)),
    ],
)
def test_a_month_counts_to_its_last_day(cutoff: str, last_day: date) -> None:
    found = read_cutoffs(listed(ENTRY | {"cutoff": cutoff}))
    assert found["example-model-1"].last_day() == last_day


@pytest.mark.parametrize(
    "entries",
    [
        [ENTRY | {"cutoff": "2026-13"}],
        [ENTRY | {"cutoff": "2026-02-30"}],
        [ENTRY | {"cutoff": "2026"}],
        [ENTRY | {"source": ""}],
        [ENTRY | {"source": "a `b`"}],
        [ENTRY, ENTRY],
    ],
)
def test_an_entry_that_says_nothing_certain_is_refused(entries: list[object]) -> None:
    with pytest.raises(DataError):
        read_cutoffs(listed(*entries))


def test_the_shipped_dates_are_those_of_the_page_of_the_provider() -> None:
    shipped = load_cutoffs()
    assert {name: entry.cutoff for name, entry in shipped.items()} == {
        "claude-haiku-5-5": "2026-06",
        "claude-sonnet-5-6": "2026-10",
    }
    assert all(
        entry.source.startswith("https://platform.claude.com/") for entry in shipped.values()
    )
