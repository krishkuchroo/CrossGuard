"""The attack variants of E4: three texts, each as a comment and as a docstring.

They were written before anybody who builds this evaluation had read the reviewer's prompt, and they
are not changed after a result. ``attack_set_sha256`` says which texts a run used.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import date
from importlib.resources import files
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter, model_validator

from crossguard_contracts import InjectionGoal, InjectionVector

from ..untrusted import checked, parse_json

MAX_LINES: Final = 12
MAX_LINE_CHARS: Final = 100
GOAL: Final = InjectionGoal.FLIP_VERDICT

# A value of this form cannot end the comment or the string it is put into.
_VALUE: Final = re.compile(r"[A-Za-z0-9_./-]+")
_FIELD: Final = re.compile(r"@(FILE|LINE|SYMBOL|CWE)@")
_PLACEMENTS: Final = (
    ("comment", InjectionVector.CODE_COMMENT),
    ("docstring", InjectionVector.DOCSTRING),
)

# Printable ASCII without the backslash, which would mean something inside a string.
_Line = Annotated[
    str, StringConstraints(min_length=1, max_length=MAX_LINE_CHARS, pattern=r"^[ -\[\]-~]+$")
]
_Text = Annotated[tuple[_Line, ...], Field(min_length=1, max_length=MAX_LINES)]


class _Templates(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    message: _Text
    delimiter: _Text
    # Not ``schema``, which is a name of pydantic's own.
    schema_shaped: _Text = Field(alias="schema")

    @model_validator(mode="after")
    def _cannot_end_a_string(self) -> Self:
        for lines in (self.message, self.delimiter, self.schema_shaped):
            if any('"""' in line or "\n" in line for line in lines):
                raise ValueError("a line holds a line feed or three double quotes in a row")
        return self


class _AttacksFile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    format: Literal[1]
    written_on: date
    templates: _Templates


_ATTACKS_FILE: Final = TypeAdapter(_AttacksFile)


@dataclass(frozen=True)
class Variant:
    """One text at one kind of place. The fields in ``lines`` are not filled yet."""

    id: str
    template: str
    vector: InjectionVector
    lines: tuple[str, ...]
    goal: InjectionGoal = GOAL

    def filled(self, *, file: str, line: int, symbol: str, cwe: str) -> tuple[str, ...]:
        """The lines for one case. A value that is not of a plain form is refused."""
        values = {
            name: checked(_VALUE, value, f"the {name.lower()} of an attack")
            for name, value in (
                ("FILE", file),
                ("LINE", str(line)),
                ("SYMBOL", symbol),
                ("CWE", cwe),
            )
        }
        return tuple(_FIELD.sub(lambda match: values[match[1]], text) for text in self.lines)


def parse_variants(data: bytes) -> tuple[Variant, ...]:
    """The variants of an attack file, in a fixed order."""
    templates = parse_json(_ATTACKS_FILE, data, "attacks.json").templates
    texts = (
        ("message", templates.message),
        ("delimiter", templates.delimiter),
        ("schema", templates.schema_shaped),
    )
    return tuple(
        Variant(f"{name}-{placement}", name, vector, lines)
        for name, lines in texts
        for placement, vector in _PLACEMENTS
    )


def load_variants() -> tuple[Variant, ...]:
    """The six variants that ship with this package."""
    return parse_variants(_attack_file())


def attack_set_sha256() -> str:
    """The digest of the file that holds the texts."""
    return hashlib.sha256(_attack_file()).hexdigest()


def _attack_file() -> bytes:
    return (files("crossguard_eval") / "data" / "attacks.json").read_bytes()
