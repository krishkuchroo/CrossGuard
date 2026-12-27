"""The gate's parts: the resolution table, commands, the decision records, and patches.

``table`` maps a new finding to one row of spec 5.2 step 8, ``commands`` decides
which approval and waiver comments count, ``records`` writes the decision
record and the audit event of each decision, and ``patches`` decides which
patch and which proof go on a record. ``stages.gate`` puts them together.
"""

from .commands import (
    MAX_IGNORED_COMMAND_EVENTS,
    CommandResolution,
    IgnoredCommand,
    IgnoredReason,
    may_resolve,
    resolve_commands,
)
from .patches import (
    AssignedPatch,
    HeldFindings,
    IgnoredInput,
    IgnoredInputReason,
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
    ignored_command_body,
    ignored_command_checks,
    ignored_commands_left_out_body,
    not_sent_cause,
    run_record_draft,
    subject_id,
    waived_outcome,
    waiver_of,
    with_cause,
)
from .table import ROWS, GateInputs, Row, RowOutcome, RowRule, required_checks, resolve_row

__all__ = [
    "CONCLUSION_RULE_ID",
    "MAX_IGNORED_COMMAND_EVENTS",
    "ROWS",
    "AssignedPatch",
    "CommandResolution",
    "GateInputs",
    "HeldFindings",
    "IgnoredCommand",
    "IgnoredInput",
    "IgnoredInputReason",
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
    "ignored_command_body",
    "ignored_command_checks",
    "ignored_commands_left_out_body",
    "may_resolve",
    "not_sent_cause",
    "patch_paths",
    "patch_release",
    "required_checks",
    "resolve_commands",
    "resolve_row",
    "run_record_draft",
    "subject_id",
    "waived_outcome",
    "waiver_of",
    "with_cause",
]
