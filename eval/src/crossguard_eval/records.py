"""Whether a record belongs to the run it was given for."""

from __future__ import annotations

from crossguard_contracts import FindingSource, Novelty, RunAttempt, RunRecord

from .errors import EvalError
from .system import ModelIdentity, SystemIdentity
from .untrusted import shown


class RecordRefused(EvalError):
    """A record of another pull request or model than the run declares. It ends the run."""


def _same(what: str, named: object, declared: object) -> None:
    if named != declared:
        raise RecordRefused(
            f"the record names {what} {shown(str(named))}, not {shown(str(declared))}"
        )


def _check_model(record: RunRecord, model: ModelIdentity) -> None:
    for envelope in record.verdict_envelopes:
        _same("provider", envelope.provider, model.provider)
        _same("model", envelope.model_id, model.model_id)
        _same("prompt version", envelope.prompt_version, model.prompt_version)
    for decision in record.decisions:
        if decision.model_id is not None:
            _same("model", decision.model_id, model.model_id)
        if decision.prompt_version is not None:
            _same("prompt version", decision.prompt_version, model.prompt_version)


def _check_no_model(record: RunRecord) -> None:
    held = {
        "a verdict of a model": bool(record.verdict_envelopes),
        "an obtained analysis": record.analysis_obtained,
        "a finding of a model": any(
            finding.source is FindingSource.LLM for finding in record.findings
        ),
        "a decision that names a model": any(
            decision.model_id is not None or decision.prompt_version is not None
            for decision in record.decisions
        ),
    }
    for what, is_held in held.items():
        if is_held:
            raise RecordRefused(f"the record holds {what}, but the system declares no model")


def check_record(record: RunRecord, identity: SystemIdentity, given: RunAttempt) -> None:
    """Refuse a record that names something else than the run declares.

    ``identity`` and ``given`` come from ``run.json``, which was written before the first review.
    This is how a fallback between two providers or models inside a system is noticed: the answers
    of both would otherwise be counted as those of one.
    """
    _same("repository", record.run.repo, given.repo)
    _same("pull request", record.run.pr_number, given.pr_number)
    _same("head commit", record.run.head_sha, given.head_sha)
    _same("attempt", record.run.attempt, given.attempt)
    if identity.model is None:
        _check_no_model(record)
    else:
        _check_model(record, identity.model)
    if record.analysis_obtained and not record.verdict_envelopes:
        raise RecordRefused("the record says that an analysis was obtained, but has no verdict")
    # The gate decides nothing about what was there before the change, and leaves it as it is.
    new = [each for each in record.findings if each.novelty is not Novelty.PRE_EXISTING]
    if identity.has_gate and any(finding.resolution is None for finding in new):
        raise RecordRefused(
            "the record has a new finding without a resolution, but there is a gate"
        )
