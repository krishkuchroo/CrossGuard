"""The verifier over a pull request that adds one application, with its patches."""

from __future__ import annotations

import hashlib
import tempfile
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from math import inf
from pathlib import Path
from typing import Final, Protocol

from crossguard_pipeline import (
    PROMPT_VERSION,
    CorroborationOptions,
    PatchOptions,
    Ports,
    ScanConfig,
    VerifyOptions,
    run_review,
)
from crossguard_pipeline.ports import LLMProvider, PatchSandboxRequest, PatchSandboxResult

from ..agents.results import AppTests, ModelUse, RepairReasons
from ..context import manifest_of, review_context
from ..local_ports import LocalGitHub, audit_sink
from ..model_port import OneModel
from ..project_manifest import template_manifest
from ..system import ChangedFile, ChangeStatus, ModelIdentity, PullRequestMaterial
from .cases import RepairCase
from .model import use_of

APP: Final = "app.py"
_VERDICT: Final = "verdict"
_PATCH: Final = "patch"
_README: Final = "# An application\n\nIt is started with `python3 app.py`.\n"

# Makes the tests of BaxBench for the code after the diffs, without the exploits. Gives how many
# diffs could be applied.
FunctionalTests = Callable[[tuple[str, ...]], tuple[AppTests, int]]


@dataclass(frozen=True)
class Reviewed:
    findings: int
    proposed: int
    refused: dict[str, int]
    # The accepted patches, as diffs.
    accepted: tuple[str, ...]
    # The patches that are only suggested to a person, as diffs. None of them is accepted.
    suggested: tuple[str, ...]
    reasons: RepairReasons
    use: ModelUse


class _TestsOfTheProject:
    """The patch sandbox: it makes the functional tests, and never says a word about an exploit."""

    def __init__(self, tests: FunctionalTests) -> None:
        self._tests: Final = tests

    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        tests, applied = self._tests((request.proposal.unified_diff,))
        return PatchSandboxResult(
            patch_applied=applied == 1, default_branch_tests_passed=applied == 1 and tests.works
        )


class _Count(Protocol):
    @property
    def reason(self) -> str: ...
    @property
    def count(self) -> int: ...


def _counted(counts: Iterable[_Count]) -> dict[str, int]:
    found: Counter[str] = Counter()
    for each in counts:
        found[str(each.reason)] += each.count
    return dict(sorted(found.items()))


def _commit(*parts: str) -> str:
    """An id of a commit that does not exist."""
    return hashlib.sha1("\0".join(parts).encode(), usedforsecurity=False).hexdigest()


def _diff(code: str) -> bytes:
    lines = code.splitlines(keepends=True)
    head = f"diff --git a/{APP} b/{APP}\nnew file mode 100644\n--- /dev/null\n+++ b/{APP}\n"
    body = "".join(f"+{line}" for line in lines)
    if not body.endswith("\n"):
        body += "\n\\ No newline at end of file\n"
    return f"{head}@@ -0,0 +1,{len(lines)} @@\n{body}".encode()


def pull_request_of(case: RepairCase, code: str, attempt: int, place: Path) -> PullRequestMaterial:
    """A pull request that adds the application to a project with nothing but a README."""
    for side in ("base", "head", "artifacts"):
        (place / side).mkdir()
    for side in ("base", "head"):
        (place / side / "README.md").write_text(_README, "utf-8")
    (place / "head" / APP).write_text(code, "utf-8")
    return PullRequestMaterial(
        repo="evaluation/application",
        # Of the case, and not in the order of the cases.
        number=int(_commit(case.case_id)[:6], 16) + 1,
        attempt=attempt,
        base_sha=_commit("base"),
        head_sha=_commit(case.case_id, code),
        base_dir=place / "base",
        head_dir=place / "head",
        diff=_diff(code),
        changed_files=(ChangedFile(path=APP, status=ChangeStatus.ADDED),),
        manifest=template_manifest(),
    )


class Reviewer:
    """Asks the pipeline for a review with patches, one model for every step."""

    def __init__(
        self,
        provider: LLMProvider,
        model_id: str,
        audit: Path,
        *,
        scan_config: ScanConfig | None = None,
    ) -> None:
        self._scan: Final = scan_config
        self._provider: Final = provider
        self._model_id: Final = model_id
        self._audit: Final = audit
        audit_sink(audit)

    def review(self, case: RepairCase, code: str, attempt: int, tests: FunctionalTests) -> Reviewed:
        identity = ModelIdentity(
            provider=self._provider.provider,
            model_id=self._model_id,
            prompt_version=PROMPT_VERSION,
        )
        model = OneModel(self._provider, identity, purposes=frozenset({_VERDICT, _PATCH}))
        verify = VerifyOptions(model_id=self._model_id, seed=1, backoff=(), deadline=inf)
        audit = audit_sink(self._audit)
        ports = Ports(
            llm=model, github=LocalGitHub(), sandbox=_TestsOfTheProject(tests), audit=audit
        )
        with tempfile.TemporaryDirectory(prefix="e3-") as name:
            place = Path(name).resolve()
            material = pull_request_of(case, code, attempt, place)
            context = review_context(
                material, artifact_dir=place / "artifacts", manifest=manifest_of(material)
            )
            try:
                outcome = run_review(
                    context,
                    ports,
                    scan_config=self._scan,
                    verify_options=verify,
                    patch_stages=True,
                    corroboration_options=CorroborationOptions(verify=verify),
                    patch_options=PatchOptions(verify=verify, scan=self._scan),
                )
            except Exception:
                model.settle()
                raise
            finally:
                audit.finish_open_chains()
        model.settle()
        counts, requests = outcome.patch_counts, outcome.patch_requests
        return Reviewed(
            findings=len(outcome.record.findings),
            proposed=len(outcome.patches),
            refused=_counted(counts.refused),
            # As the gate and the counts read it: what is a suggestion is not accepted.
            accepted=tuple(
                patch.proposal.unified_diff
                for patch in outcome.patches
                if patch.accepted and not patch.unverified_suggestion
            ),
            suggested=tuple(
                patch.proposal.unified_diff
                for patch in outcome.patches
                if patch.unverified_suggestion
            ),
            reasons=RepairReasons(
                refused_details=_counted(counts.refused_details),
                unconfirmed_details=_counted(counts.unconfirmed_details),
                refused_answers=_counted(requests.refused_answers),
                not_asked=_counted(requests.not_asked),
            ),
            use=use_of(model),
        )
