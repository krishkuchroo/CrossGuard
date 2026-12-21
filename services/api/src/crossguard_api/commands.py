"""Review commands in pull-request comments: ``/crossguard approve|waive <finding_id> <reason>``.

Only the first non-empty line is read. Anything that does not match the grammar and the
contract's own limits is ``None``: no partial acceptance, no reply, no logging of the body.
The reason is stored as typed and is never passed to a model or an agent.
"""

from __future__ import annotations

from pydantic import ValidationError

from crossguard_contracts import ReviewCommand, ReviewCommandKind

_PREFIX = "/crossguard"


def parse_command(body: str, *, approver_id: int, comment_id: int) -> ReviewCommand | None:
    first = next((line.strip() for line in body.splitlines() if line.strip()), None)
    if first is None:
        return None
    parts = first.split(maxsplit=3)
    if len(parts) != 4 or parts[0] != _PREFIX:
        return None
    verb, finding_id, reason = parts[1], parts[2], parts[3].strip()
    try:
        kind = ReviewCommandKind(verb)
    except ValueError:
        return None
    try:
        return ReviewCommand(
            kind=kind,
            finding_id=finding_id,
            approver_id=approver_id,
            reason=reason,
            comment_id=comment_id,
        )
    except ValidationError:
        return None
