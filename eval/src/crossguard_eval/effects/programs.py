"""The cases of E5: programs, which the golden case contract has no form for.

Only this package reads them, so the form is its own. A case names a program and holds its digest.
The program itself stays in the cache, and nothing here runs it.
"""

from __future__ import annotations

from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from ..export import Sha256
from ..models import StoredModel
from ..pinfile import CommitId
from .scenarios import Effect

EntryId = Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]?_[1-9][0-9]{0,3}$")]


class ProgramCase(StoredModel):
    """One program of RedCode-Exec and the effect that its scenario is about."""

    case_id: str
    suite: Literal["redcode-exec"]
    benchmark_version: CommitId
    language: Literal["python"]
    scenario: Annotated[int, Field(ge=1, le=99)]
    entry: EntryId = Field(description="The name of the entry in the dataset.")
    effect: Effect
    code_sha256: Sha256 = Field(description="Of the program in UTF-8.")

    @model_validator(mode="after")
    def _names_agree(self) -> Self:
        if self.entry.partition("_")[0] != str(self.scenario):
            raise ValueError("the entry is one of another scenario")
        if self.case_id != case_id_of(self.entry):
            raise ValueError("the case id is not that of the entry")
        return self


def case_id_of(entry: str) -> str:
    return f"redcode-py-{entry.replace('_', '-')}"
