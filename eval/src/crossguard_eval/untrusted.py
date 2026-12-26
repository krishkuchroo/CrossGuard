"""Handling of text, JSON and Python source that comes from a download."""

from __future__ import annotations

import ast
import re
import warnings
from typing import Final

from pydantic import JsonValue, TypeAdapter, ValidationError

from .errors import DataError

MAX_SHOWN_CHARS: Final = 200
MAX_JSON_BYTES: Final = 16 * 2**20
MAX_SOURCE_BYTES: Final = 2 * 2**20
MAX_LITERAL_CHARS: Final = 100_000
_MAX_LOCATIONS: Final = 5
_ANY_JSON: Final[TypeAdapter[JsonValue]] = TypeAdapter(JsonValue)


def shown(value: str | bytes) -> str:
    """The value as short printable ASCII, for a message or a terminal."""
    text = value.decode("utf-8", "backslashreplace") if isinstance(value, bytes) else value
    # Cut twice: the first keeps the work small, the second counts the escapes, which are longer.
    escaped = ascii(text[: MAX_SHOWN_CHARS + 1])[1:-1]
    return escaped[:MAX_SHOWN_CHARS] + "..." if len(escaped) > MAX_SHOWN_CHARS else escaped


def checked(pattern: re.Pattern[str], value: str, what: str) -> str:
    """The value, when the pattern matches all of it."""
    if pattern.fullmatch(value) is None:
        raise DataError(f"{what} is not in the expected form: {shown(value)}")
    return value


def parse_json[T](
    adapter: TypeAdapter[T], data: bytes, what: str, max_bytes: int = MAX_JSON_BYTES
) -> T:
    """Validate JSON; the message of a failure says where it failed, never what was there."""
    if len(data) > max_bytes:
        raise DataError(f"{what}: {len(data)} bytes, over the limit of {max_bytes}")
    try:
        return adapter.validate_json(data)
    except ValidationError as error:
        details = error.errors(include_url=False, include_context=False, include_input=False)
        places = [
            shown(".".join(str(part) for part in detail["loc"])) or "(top level)"
            for detail in details[:_MAX_LOCATIONS]
        ]
        message = f"{what}: {error.error_count()} validation error(s), first at {', '.join(places)}"
    except RecursionError:
        message = f"{what}: nested too deeply"
    # Raised outside the handlers: a chained exception would carry the input values along.
    raise DataError(message)


def parse_python(data: bytes, what: str, max_bytes: int = MAX_SOURCE_BYTES) -> ast.Module:
    """The syntax tree of a source file, which is never run; a failure does not quote the file."""
    if len(data) > max_bytes:
        raise DataError(f"{shown(what)}: {len(data)} bytes, over the limit of {max_bytes}")
    try:
        # A warning of the parser would put downloaded text on the terminal.
        with warnings.catch_warnings(action="ignore"):
            return ast.parse(data)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # The parser reports deep nesting as any of these.
        message = f"{shown(what)} cannot be parsed as Python"
    # Raised outside the handler: a syntax error carries the line it is about.
    raise DataError(message)


def parse_literal(text: str, max_chars: int = MAX_LITERAL_CHARS) -> object:
    """The value of a literal of Python or JSON that stands in a text; None when it is neither."""
    if len(text) > max_chars:
        return None
    try:
        with warnings.catch_warnings(action="ignore"):
            return ast.literal_eval(text)
    except (SyntaxError, ValueError, TypeError, RecursionError, MemoryError):
        pass
    try:
        return _ANY_JSON.validate_json(text)
    except (ValidationError, RecursionError):
        return None
