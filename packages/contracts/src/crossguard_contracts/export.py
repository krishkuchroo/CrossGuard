"""Export the JSON Schema of every contract.

python -m crossguard_contracts.export          write the schema files
python -m crossguard_contracts.export --check  fail if a file is out of date
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pydantic import BaseModel

from .audit import AuditEvent, AuditEventDraft
from .commands import ReviewCommand
from .decision import AgentDecisionRecord, DecisionRecord
from .finding import Finding
from .golden import GoldenCase
from .manifest import Manifest
from .policy import PolicyDecision, PolicyInput
from .run import RunRecord
from .severity import SeverityMap
from .verdict import PatchProposal, ProofTest, Verdict, VerdictEnvelope

SCHEMA_DIR = Path(__file__).parent / "schemas"

CONTRACTS: dict[str, type[BaseModel]] = {
    "manifest": Manifest,
    "severity_map": SeverityMap,
    "finding": Finding,
    "run_record": RunRecord,
    "verdict": Verdict,
    "verdict_envelope": VerdictEnvelope,
    "patch_proposal": PatchProposal,
    "proof_test": ProofTest,
    "policy_input": PolicyInput,
    "policy_decision": PolicyDecision,
    "decision_record": DecisionRecord,
    "agent_decision_record": AgentDecisionRecord,
    "review_command": ReviewCommand,
    "audit_event_draft": AuditEventDraft,
    "audit_event": AuditEvent,
    "golden_case": GoldenCase,
}
"""Schema file stem to model, for every top-level contract."""


def schema_text(model: type[BaseModel]) -> str:
    schema = model.model_json_schema(by_alias=True, mode="validation")
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"


def schema_path(name: str) -> Path:
    return SCHEMA_DIR / f"{name}.schema.json"


def load_schema(name: str) -> dict[str, object]:
    """The committed JSON Schema for a contract, by file stem."""
    loaded: dict[str, object] = json.loads(schema_path(name).read_text(encoding="utf-8"))
    return loaded


def stale_schemas() -> list[str]:
    """Names whose committed schema file differs from the model."""
    stale: list[str] = []
    for name, model in CONTRACTS.items():
        path = schema_path(name)
        if not path.exists() or path.read_text(encoding="utf-8") != schema_text(model):
            stale.append(name)
    return stale


def write_schemas() -> None:
    SCHEMA_DIR.mkdir(exist_ok=True)
    for name, model in CONTRACTS.items():
        schema_path(name).write_text(schema_text(model), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify instead of writing")
    args = parser.parse_args(argv)
    if args.check:
        stale = stale_schemas()
        if stale:
            print("out of date: " + ", ".join(stale), file=sys.stderr)
            return 1
        return 0
    write_schemas()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
