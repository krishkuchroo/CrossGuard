"""The rule by which two CWE ids are of one family, on the data that ships with the package.

The expected families were worked out from the CWE list by hand.
"""

from __future__ import annotations

import hashlib
from importlib.resources import files

import pytest

from crossguard_eval.scoring.families import CweFamilies, load_families

SHIPPED = "c642b8c503c5b4a37538f06ea5463ccfb310c950e98c5e2983d20b2e92b78208"


@pytest.fixture(scope="module")
def families() -> CweFamilies:
    return load_families()


def test_the_shipped_file_is_the_one_that_was_checked(families: CweFamilies) -> None:
    data = (files("crossguard_eval") / "data" / "cwe-parents.json").read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHIPPED
    assert families.version == "4.22"
    named = {parent for parent in families.view.values() if parent is not None}
    assert named
    assert named <= families.view.keys()


@pytest.mark.parametrize(
    ("number", "expected"),
    [
        (22, {706}),
        (78, {74}),
        (79, {74}),
        (89, {74}),
        (90, {74}),
        (94, {74}),
        (643, {74}),
        (328, {326, 327}),
        # A top-level entry is its own family.
        (330, {330}),
        (502, {913}),
        (601, {610}),
        (611, {610}),
        (614, {311}),
    ],
)
def test_the_families_of_the_benchmark(
    families: CweFamilies, number: int, expected: set[int]
) -> None:
    assert families.families(f"CWE-{number}") == expected


@pytest.mark.parametrize(
    ("number", "expected"),
    [
        (501, set[int]()),
        (176, set[int]()),
        # One of its parents is in the view and the other is not. Only the nearest counts, so the
        # ancestors of the other one add nothing.
        (15, {610}),
        (73, {610}),
        (102, {20}),
        (113, {436}),
        (298, {287, 672}),
        (299, {287, 404}),
        (333, {330, 755}),
        (825, {119, 672}),
        # More than one step away.
        (1301, {404, 669}),
    ],
)
def test_outside_the_view_the_nearest_ancestors_count(
    families: CweFamilies, number: int, expected: set[int]
) -> None:
    assert number not in families.view
    assert families.families(f"CWE-{number}") == expected


@pytest.mark.parametrize(
    ("one", "other", "expected"),
    [
        (89, 78, True),
        (328, 327, True),
        (298, 287, True),
        # Without a family, but the same.
        (501, 501, True),
        (501, 176, False),
        (22, 89, False),
    ],
)
def test_alike_means_a_common_family_or_the_same_id(
    families: CweFamilies, one: int, other: int, expected: bool
) -> None:
    assert families.alike(f"CWE-{one}", f"CWE-{other}") is expected
    assert families.alike(f"CWE-{other}", f"CWE-{one}") is expected


@pytest.mark.parametrize(
    "odd",
    [
        # The contract accepts the digits of every script. These say 79.
        "CWE-\u0667\u0669",
        "CWE-0000000079",
        # Too long for int().
        "CWE-" + "7" * 5000,
    ],
)
def test_an_odd_id_is_alike_only_to_itself(families: CweFamilies, odd: str) -> None:
    assert families.families(odd) == frozenset()
    assert families.alike(odd, odd)
    assert not families.alike(odd, "CWE-79")
    assert not families.alike("CWE-79", odd)


def test_an_id_that_nobody_knows_has_no_family(families: CweFamilies) -> None:
    assert families.families("CWE-999999999") == frozenset()


def test_a_circle_of_parents_ends() -> None:
    circle = CweFamilies(version="1", view={9: None}, parents={1: (2,), 2: (3,), 3: (1, 2)})
    assert circle.families("CWE-1") == frozenset()
    way_out = CweFamilies(version="1", view={9: None}, parents={1: (2,), 2: (1, 9)})
    assert way_out.families("CWE-1") == {9}


def test_exactly_the_same_cwe_is_the_second_rule() -> None:
    families = load_families()
    assert families.alike("CWE-78", "CWE-89")
    exact = families.exact()
    assert exact.version == families.version
    assert not exact.alike("CWE-78", "CWE-89")
    assert not exact.alike("CWE-78", "CWE-77")
    assert exact.alike("CWE-78", "CWE-78")


def test_the_notice_of_mitre_ships_beside_the_list() -> None:
    notice = files("crossguard_eval") / "data" / "cwe-parents.NOTICE.txt"
    text = " ".join(notice.read_text("utf-8").split())
    assert "Copyright \u00a9 2006\u20132026, The MITRE Corporation." in text
    assert "https://cwe.mitre.org/about/termsofuse.html" in text
    assert "hereby grants you a non-exclusive, royalty-free license to use CWE" in text
