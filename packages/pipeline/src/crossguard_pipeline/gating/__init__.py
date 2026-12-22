"""The gate's parts: the resolution table, the decision records, and patches.

``table`` maps a new finding to one row of spec 5.2 step 8, ``records`` writes
the decision record and the audit event of each decision, and ``patches``
decides which patch and which proof go on a record. ``stages.gate`` puts them
together.
"""

from .patches import (
    AssignedPatch,
    HeldFindings,
    IgnoredInput,
    IgnoredReason,
    PatchAssignment,
    assign_patches,
    patch_paths,
    patch_release,
)
from .records import (
    CONCLUSION_RULE_ID,
    decision_body,
    emit_decision,
    error_outcome,
    error_record,
    finding_record,
    ignored_body,
    run_record_draft,
    subject_id,
)
from .table import ROWS, GateInputs, Row, RowOutcome, RowRule, required_checks, resolve_row

__all__ = [
    "CONCLUSION_RULE_ID",
    "ROWS",
    "AssignedPatch",
    "GateInputs",
    "HeldFindings",
    "IgnoredInput",
    "IgnoredReason",
    "PatchAssignment",
    "Row",
    "RowOutcome",
    "RowRule",
    "assign_patches",
    "decision_body",
    "emit_decision",
    "error_outcome",
    "error_record",
    "finding_record",
    "ignored_body",
    "patch_paths",
    "patch_release",
    "required_checks",
    "resolve_row",
    "run_record_draft",
    "subject_id",
]
