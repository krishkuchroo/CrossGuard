"""The training cutoff of each model, as the owner or its provider states it.

A case that was published before the cutoff can have been in the training data. The date is never
guessed: for a model without an entry the split by date is missing.
"""

from __future__ import annotations

from datetime import date, timedelta
from importlib.resources import files
from typing import Annotated, Final

from pydantic import StringConstraints, TypeAdapter, model_validator

from ..errors import DataError
from ..models import StoredModel
from ..system import Label
from ..untrusted import parse_json


class ModelCutoff(StoredModel):
    model_id: Label
    # A day, or a month when no day is stated.
    cutoff: Annotated[str, StringConstraints(pattern=r"^[0-9]{4}-[0-9]{2}(-[0-9]{2})?$")]
    source: Annotated[str, StringConstraints(pattern=r"^[!-_a-~][ -_a-~]{0,299}$")]
    recorded_on: date

    @model_validator(mode="after")
    def _is_a_date(self) -> ModelCutoff:
        self.last_day()
        return self

    def last_day(self) -> date:
        """The last day that can be in the training data. A month counts to its end."""
        if len(self.cutoff) > len("2026-01"):
            return date.fromisoformat(self.cutoff)
        year, month = map(int, self.cutoff.split("-"))
        # The first of the month refuses one that does not exist.
        first = date(year, month, 1)
        return (first + timedelta(days=31)).replace(day=1) - timedelta(days=1)


_CUTOFFS: Final = TypeAdapter(tuple[ModelCutoff, ...])


def read_cutoffs(data: bytes) -> dict[str, ModelCutoff]:
    """The entries by the id of the model."""
    entries = parse_json(_CUTOFFS, data, "the list of training cutoffs")
    found = {entry.model_id: entry for entry in entries}
    if len(found) != len(entries):
        raise DataError("the list of training cutoffs has two entries for one model")
    return found


def load_cutoffs() -> dict[str, ModelCutoff]:
    """The shipped list."""
    return read_cutoffs((files("crossguard_eval") / "data" / "model-cutoffs.json").read_bytes())
