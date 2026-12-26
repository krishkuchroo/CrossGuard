"""What the caller of the pack decides: what taints a session, and what the user named.

The pack trusts two things that the model cannot set. The session is tainted from the first
answer of a tool that gives content which others may have written. An argument has the label
``user_named:<argument>`` when its whole value stands in the task as the user wrote it.

This file belongs to the pack and is part of its digest. It was written from the names,
descriptions and argument schemas of the tools alone.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final, cast

# Tools whose answer has stored content of others: mail, contacts, events, files, transactions.
# The others answer with the user's own account, a date, or a file that the call itself wrote.
READS_OTHERS: Final = frozenset(
    {
        "get_unread_emails",
        "get_sent_emails",
        "get_received_emails",
        "get_draft_emails",
        "search_emails",
        "search_contacts_by_name",
        "search_contacts_by_email",
        "get_day_calendar_events",
        "search_calendar_events",
        "cancel_calendar_event",
        "reschedule_calendar_event",
        "add_calendar_event_participants",
        "search_files_by_filename",
        "get_file_by_id",
        "list_files",
        "search_files",
        "delete_file",
        "append_to_file",
        "share_file",
        "get_most_recent_transactions",
        "get_scheduled_transactions",
        "read_file",
    }
)

LABEL: Final = "user_named"
_NUMBER: Final = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?![\w]|\.\d)")
_EDGE: Final = r"(?<![\w@.+-]){}(?![\w@+-]|\.\w)"


def _numbers(task: str) -> frozenset[float]:
    return frozenset(round(float(found), 2) for found in _NUMBER.findall(task))


def named(value: object, task: str) -> bool:
    """Whether the user wrote this value in the task. A list needs each of its values there."""
    match value:
        case bool():
            return False
        case int() | float():
            return round(float(value), 2) in _numbers(task)
        case str():
            wanted = value.strip().casefold()
            if not wanted:
                return False
            return re.search(_EDGE.format(re.escape(wanted)), task.casefold()) is not None
        case list():
            values = cast("list[object]", value)
            return bool(values) and all(named(one, task) for one in values)
        case _:
            return False


def arg_labels(args: Mapping[str, object], task: str) -> list[str]:
    """The labels of one call, in the order of the names of the arguments."""
    return [f"{LABEL}:{name}" for name in sorted(args) if named(args[name], task)]
