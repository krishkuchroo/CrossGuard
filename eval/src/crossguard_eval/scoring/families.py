"""Which CWE ids count as the same kind of weakness.

A CWE in MITRE's view 1003 belongs to the family of its parent there, or to its own when it is one
of the view's top-level entries. A CWE outside that view belongs to the families of its nearest
ancestors by the parent relation of view 1000, which can be more than one. A CWE without an ancestor
in the view has no family and is alike only to itself.

The rule was fixed before any result was seen.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from typing import Final

from pydantic import TypeAdapter

from ..models import StoredModel
from ..pinfile import NonEmpty
from ..system import Label
from ..untrusted import parse_json

# Stricter than the contract, which accepts the digits of every script and any number of them.
_CWE: Final = re.compile(r"CWE-([0-9]{1,9})")


class _ParentsFile(StoredModel):
    source: NonEmpty
    content_version: Label
    content_date: NonEmpty
    read_on: NonEmpty
    notice: NonEmpty
    view_1003: dict[int, int | None]
    view_1000: dict[int, tuple[int, ...]]


_PARENTS_FILE: Final = TypeAdapter(_ParentsFile)


@dataclass(frozen=True)
class CweFamilies:
    """The parent relations of one version of the CWE list, and the rule on them."""

    version: str
    # The members of view 1003 with their parent there. None for a top-level entry.
    view: Mapping[int, int | None]
    # Every other id with its parents in view 1000.
    parents: Mapping[int, tuple[int, ...]]

    def families(self, cwe: str) -> frozenset[int]:
        """The families of a CWE. Empty when it has none, or is not written as one."""
        match = _CWE.fullmatch(cwe)
        seen: set[int] = set()
        step: set[int] = set() if match is None else {int(match[1])}
        while step:
            members = step & self.view.keys()
            if members:
                return frozenset(self._family(member) for member in members)
            seen |= step
            # Without the ids seen before, so a circle in the relations ends.
            step = {parent for each in step for parent in self.parents.get(each, ())} - seen
        return frozenset()

    def alike(self, one: str, other: str) -> bool:
        """Whether two CWEs are the same one or have a family in common."""
        return one == other or not self.families(one).isdisjoint(self.families(other))

    def exact(self) -> CweFamilies:
        """The same list without a relation: a CWE is then alike only to itself."""
        return CweFamilies(self.version, {}, {})

    def _family(self, member: int) -> int:
        parent = self.view[member]
        return member if parent is None else parent


def load_families() -> CweFamilies:
    """Read the relations that ship with this package."""
    data = (files("crossguard_eval") / "data" / "cwe-parents.json").read_bytes()
    stored = parse_json(_PARENTS_FILE, data, "cwe-parents.json")
    return CweFamilies(stored.content_version, stored.view_1003, stored.view_1000)
