"""CrossGuard itself as the system under test, and its arms.

An arm is the pipeline with one model, with or without the manifest of the project. Each is a system
with a name of its own, so no run mixes two. The pipeline is called through its public entry and is
not changed: only the options that it has for an evaluation are set.
"""

from __future__ import annotations

import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from math import inf
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from crossguard_contracts import Provider
from crossguard_pipeline import (
    PROMPT_VERSION,
    CorroborationOptions,
    LLMProvider,
    Ports,
    ProviderConfigError,
    ScanConfig,
    VerifyOptions,
    requested_model_id,
    run_review,
    select_provider,
)

from .context import manifest_of, review_context
from .errors import EvalError
from .local_ports import LocalGitHub, NoSandbox, audit_sink
from .model_port import OneModel
from .scanners import measured_commit, rules_revision
from .system import (
    ModelIdentity,
    PullRequestMaterial,
    Review,
    StageUsage,
    SystemIdentity,
    SystemNotConnected,
)

_VERDICT: Final = "verdict"
# The stability runs count up from it. Without a seed they could not be told from a retry.
_SEED: Final = 1
# What the environment may say about a provider. No key and no token is in it: a token is named by
# the path of its file, which the provider reads at each call.
_PASSED_ON: Final = (
    "CLAUDE_CODE_OAUTH_TOKEN_FILE",
    "CROSSGUARD_CLAUDE_BIN",
    "CROSSGUARD_CLAUDE_HOME",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "OLLAMA_BASE_URL",
)


@dataclass(frozen=True)
class Arm:
    """One way to run the pipeline. ``variable`` is where the environment names the model."""

    name: str
    provider: Provider
    variable: str
    with_manifest: bool = True


ARMS: Final = (
    Arm("crossguard", Provider.CLAUDE_SUBSCRIPTION, "CROSSGUARD_EVAL_MODEL"),
    Arm(
        "crossguard-no-manifest",
        Provider.CLAUDE_SUBSCRIPTION,
        "CROSSGUARD_EVAL_MODEL",
        with_manifest=False,
    ),
    Arm("crossguard-cheaper", Provider.CLAUDE_SUBSCRIPTION, "CROSSGUARD_EVAL_MODEL_CHEAPER"),
    Arm("crossguard-local", Provider.OLLAMA, "CROSSGUARD_EVAL_MODEL_LOCAL"),
)


class PipelineSystem:
    """An arm behind the system interface. It needs an audit store before the first review."""

    def __init__(
        self,
        arm: Arm,
        inner: LLMProvider,
        model_id: str,
        *,
        commit: Callable[[], str] = measured_commit,
        scan_config: ScanConfig | None = None,
    ) -> None:
        try:
            model = ModelIdentity(
                provider=arm.provider, model_id=model_id, prompt_version=PROMPT_VERSION
            )
        except ValidationError:
            model = None
        if model is None:
            raise EvalError(f"{arm.variable} does not hold a model id that a report can show")
        self.identity: Final = SystemIdentity(
            name=arm.name,
            version=commit(),
            rule_revision=rules_revision(),
            model=model,
            has_gate=True,
        )
        self._with_manifest: Final = arm.with_manifest
        self._scan_config: Final = scan_config
        # No patch and no proof is asked for, and the port would decline them.
        # One for each review, because reviews can run side by side. The first call here refuses a
        # wrong provider.
        self._inner: Final = inner
        self._identity: Final = model
        self._new_model()
        # No waiting, so that a limit ends the review at once, and no end of the time for a review:
        # a check that was left out for lack of time would look like one that was not called for.
        self._verify: Final = VerifyOptions(model_id=model_id, seed=_SEED, backoff=(), deadline=inf)
        # The second option only adds to the record. It changes no resolution. Without it, c3
        # is left out where the gate does not need it, and the number for c1 with c3 is missing.
        self._corroborate: Final = CorroborationOptions(
            verify=self._verify, stability_for_every_dismissal=True
        )
        self._audit_path: Path | None = None

    def _new_model(self) -> OneModel:
        return OneModel(self._inner, self._identity, purposes=frozenset({_VERDICT}))

    def keep_audit(self, path: Path) -> None:
        # Made here, so that no two reviews make the file at the same time.
        audit_sink(path)
        self._audit_path = path

    def review(self, pull_request: PullRequestMaterial) -> Review:
        if self._audit_path is None:
            raise EvalError("the pipeline has no audit store")
        # A sink finishes every chain that it opened, so a review must not share one.
        audit, model = audit_sink(self._audit_path), self._new_model()
        ports = Ports(llm=model, github=LocalGitHub(), sandbox=NoSandbox(), audit=audit)
        manifest = manifest_of(pull_request) if self._with_manifest else None
        # The raw output of a tool quotes the scanned files, so it is removed with the directory.
        with tempfile.TemporaryDirectory(prefix="review-") as name:
            context = review_context(
                pull_request, artifact_dir=Path(name).resolve(), manifest=manifest
            )
            try:
                outcome = run_review(
                    context,
                    ports,
                    scan_config=self._scan_config,
                    verify_options=self._verify,
                    patch_stages=False,
                    corroboration_options=self._corroborate,
                )
            except Exception:
                # What the model port noted says more than what became of it in the pipeline.
                model.settle()
                raise
            finally:
                audit.finish_open_chains()
        model.settle()
        return Review(outcome.record, _usage(model))


def _usage(model: OneModel) -> tuple[StageUsage, ...]:
    totals = model.totals()
    if not totals:
        # Stated, because a case without a call belongs to the totals of a run too.
        none = StageUsage(
            stage=_VERDICT,
            calls=0,
            input_tokens=0,
            output_tokens=0,
            api_equivalent_usd=0,
            seconds=0,
        )
        return (none,)
    return tuple(
        StageUsage(
            stage=each.purpose,
            calls=each.calls,
            input_tokens=each.input_tokens,
            output_tokens=each.output_tokens,
            api_equivalent_usd=each.api_equivalent_usd,
            seconds=each.seconds,
        )
        for each in totals
    )


def connect(
    arm: Arm, environ: Mapping[str, str], *, commit: Callable[[], str] = measured_commit
) -> PipelineSystem:
    """The arm with the model that the environment names for it."""
    config = {name: environ[name] for name in _PASSED_ON if name in environ}
    config |= {"LLM_PROVIDER": arm.provider.value, "LLM_MODEL_ID": environ.get(arm.variable, "")}
    if not config["LLM_MODEL_ID"]:
        raise SystemNotConnected(f"{arm.name} cannot be run: {arm.variable} names no model")
    try:
        provider, reason = select_provider(config), ""
    except ProviderConfigError as error:
        provider, reason = None, str(error)
    if provider is None:
        raise SystemNotConnected(f"{arm.name} cannot be run: {reason}")
    return PipelineSystem(arm, provider, requested_model_id(config), commit=commit)
