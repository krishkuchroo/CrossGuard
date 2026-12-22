"""The reason checkers of C2 (spec 5.2 step 6): for a dismissal, code tests the
claim its reason code names, at the scanner finding's own sink.

A checker is a pure function over the head file's ``ast``. It answers confirmed
or cannot-confirm and never raises. This package reads nothing of a verdict but
the reason code: no cited file, lines or symbol, no quote, no rationale. It
opens no file, starts no process and reads no environment; a file reaches it
as bytes or through the ``PythonTree`` it is handed, and no code of a checkout
is imported or run.
"""

from .dispatch import Trees, check_reason
from .outcome import ReasonDetail, ReasonOutcome
from .sinks import SINK_TABLE, SinkFamily, cwe_category

__all__ = [
    "SINK_TABLE",
    "ReasonDetail",
    "ReasonOutcome",
    "SinkFamily",
    "Trees",
    "check_reason",
    "cwe_category",
]
