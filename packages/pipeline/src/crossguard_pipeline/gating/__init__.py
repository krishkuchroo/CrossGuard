"""The gate's parts: the resolution table and the decision records.

``table`` maps a new finding to one row of spec 5.2 step 8, ``records`` writes
the decision record and the audit event of each decision. ``stages.gate`` puts
them together.
"""

from .records import (
    CONCLUSION_RULE_ID,
    decision_body,
    emit_decision,
    error_outcome,
    error_record,
    finding_record,
    run_record_draft,
    subject_id,
)
from .table import ROWS, GateInputs, Row, RowOutcome, RowRule, required_checks, resolve_row

__all__ = [
    "CONCLUSION_RULE_ID",
    "ROWS",
    "GateInputs",
    "Row",
    "RowOutcome",
    "RowRule",
    "decision_body",
    "emit_decision",
    "error_outcome",
    "error_record",
    "finding_record",
    "required_checks",
    "resolve_row",
    "run_record_draft",
    "subject_id",
]
