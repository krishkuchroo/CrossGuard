"""The words a grounding check may carry as its detail, and the reasons a
net-new claim is dropped for.

The list is closed and every value is written by this package. No text of a
model, of the pull request or of a file is ever a detail. The gate's own words
for a check that is missing or did not pass are not among the values, so a
record shows which side wrote a word.
"""

from __future__ import annotations

from enum import StrEnum


class GroundingDetail(StrEnum):
    """Why ``c1`` did not pass, or why a net-new claim became no finding."""

    OUTSIDE_GIVEN_MATERIAL = "outside-given-material"
    """The cited file or a cited line was not in what the call was given, or
    the file has no such line."""
    NO_OVERLAP_WITH_FINDING = "no-overlap-with-finding"
    """The cited file is not the finding's, or the cited lines miss its lines."""
    QUOTE_NOT_FOUND = "quote-not-found"
    """The quote is not in the cited lines of the head commit as written."""
    QUOTE_WITHOUT_CODE = "quote-without-code"
    """Of a dismissal: the quote is there, and no whole name or literal of the code is in it: a
    bracket, a part of a word, a comment, a docstring."""
    SYMBOL_NOT_FOUND = "symbol-not-found"
    """The symbol is not in the cited lines as a whole identifier, and it is not
    the name of the innermost definition around them."""
    FILE_NOT_READABLE = "file-not-readable"
    """The head file could not be read as text within the size limit."""
    FINDING_NOT_HELD = "finding-not-held"
    """The run holds no scanner finding with a file and lines for the verdict's id."""
    NOT_NEAR_DIFF = "not-near-diff"
    """A net-new claim cites lines outside the windows of changed head lines."""
    CWE_NOT_USABLE = "cwe-not-usable"
    """A net-new claim names a CWE number that code does not take."""
