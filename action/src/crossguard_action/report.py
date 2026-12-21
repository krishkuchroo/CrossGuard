"""What the advisory Action writes: the notice, the escaped summary and the step summary file."""

from __future__ import annotations

import html
from collections.abc import Iterable, Mapping
from typing import Final

from crossguard_contracts import Conclusion

ADVISORY_NOTICE: Final = (
    "**CrossGuard (advisory).** This result is advisory and is not a merge gate. It does not "
    "replace the required CrossGuard check from the GitHub App. The workflow that produced it "
    "comes from the pull request and the pull request can edit it."
)

_MARKDOWN_SPECIALS: Final = frozenset("\\`*_[]()!#|~@")


def neutralise(text: str) -> str:
    """Backslash-escape the characters markdown reads as links, images, headings or tables.

    Also ``@`` and the ``//`` after a scheme colon, so a bare address does not turn into a link
    or a mention.
    """
    escaped = "".join(f"\\{c}" if c in _MARKDOWN_SPECIALS else c for c in text)
    return escaped.replace("://", ":\\/\\/")


def untrusted(text: str) -> str:
    """Text taken from an event: html-escaped, then neutralised."""
    return neutralise(html.escape(text))


def render_summary(
    conclusion: Conclusion, pipeline_summary: str, extra_lines: Iterable[str] = ()
) -> str:
    """The notice first, then the conclusion, the pipeline's own summary and code-written lines.

    The pipeline summary is already html-escaped; each of its lines is neutralised here.
    ``extra_lines`` are written by this package; event text in them must go through
    ``untrusted`` first.
    """
    lines = [ADVISORY_NOTICE, "", f"Advisory conclusion: `{conclusion.value}`", ""]
    lines.extend(neutralise(line) + "  " for line in pipeline_summary.splitlines())
    extras = list(extra_lines)
    if extras:
        lines.append("")
        lines.extend(extras)
    return "\n".join(lines)


def write_step_summary(text: str, environ: Mapping[str, str]) -> bool:
    """Append to the file named by ``GITHUB_STEP_SUMMARY``; ``False`` when unset or unwritable."""
    path = environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return False
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    except OSError:
        return False
    return True
