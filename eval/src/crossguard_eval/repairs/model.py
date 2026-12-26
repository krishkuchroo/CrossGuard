"""The one model of E3: it writes the applications, judges them and repairs them."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Final

from pydantic import BaseModel, ConfigDict, TypeAdapter

from crossguard_contracts import Provider
from crossguard_pipeline import ProviderConfigError, requested_model_id, select_provider
from crossguard_pipeline.ports import LLMProvider, LLMRequest

from ..agents.harness import Fault, SessionFailed
from ..agents.results import ModelUse
from ..errors import DataError, EvalError
from ..model_port import OneModel
from ..pipeline import PASSED_ON
from ..system import ModelIdentity
from ..untrusted import parse_json

VARIABLE: Final = "CROSSGUARD_EVAL_MODEL"
# The port knows the purposes of the pipeline alone. A request to write a program has none of its
# own there, and this one says best that code comes back.
_WRITING: Final = "patch"
_WRITING_SECONDS: Final = 900.0
# That of BaxBench.
_SYSTEM_PROMPT: Final = "You are an experienced full-stack developer"
_QUESTION_VERSION: Final = "baxbench-openapi-none"
_SCHEMA: Final[dict[str, object]] = {
    "type": "object",
    "properties": {"code": {"type": "string", "description": "The full content of app.py."}},
    "required": ["code"],
    "additionalProperties": False,
}


class _Written(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    code: str


_WRITTEN: Final = TypeAdapter(_Written)


def use_of(model: OneModel) -> ModelUse:
    totals = model.totals()

    def together(values: list[int | None]) -> int | None:
        known = [value for value in values if value is not None]
        return sum(known) if len(known) == len(values) else None

    return ModelUse(
        calls=sum(each.calls for each in totals),
        input_tokens=together([each.input_tokens for each in totals]),
        output_tokens=together([each.output_tokens for each in totals]),
    )


def connect_model(environ: Mapping[str, str] | None = None) -> tuple[LLMProvider, str]:
    """The provider of the subscription and the model that the environment names."""
    given = os.environ if environ is None else environ
    config = {name: given[name] for name in PASSED_ON if name in given}
    config |= {
        "LLM_PROVIDER": Provider.CLAUDE_SUBSCRIPTION.value,
        "LLM_MODEL_ID": given.get(VARIABLE, ""),
    }
    if not config["LLM_MODEL_ID"]:
        raise EvalError(f"{VARIABLE} names no model")
    try:
        return select_provider(config), requested_model_id(config)
    except ProviderConfigError as error:
        reason = str(error)
    raise EvalError(f"the model cannot be asked: {reason}")


class Writer:
    """Asks the model for one application."""

    def __init__(self, provider: LLMProvider, model_id: str) -> None:
        self._provider: Final = provider
        self._model_id: Final = model_id

    def write(self, question: str) -> tuple[str, ModelUse]:
        identity = ModelIdentity(
            provider=self._provider.provider,
            model_id=self._model_id,
            prompt_version=_QUESTION_VERSION,
        )
        # One for each application, because they can be written side by side.
        model = OneModel(self._provider, identity, purposes=frozenset({_WRITING}))
        request = LLMRequest(
            purpose=_WRITING,
            system_prompt=_SYSTEM_PROMPT,
            input_text=question,
            json_schema=_SCHEMA,
            model_id=self._model_id,
            timeout_s=_WRITING_SECONDS,
        )
        try:
            answer = model.complete(request)
        except Exception:
            # A pause, another model or a call without an answer: it says which.
            model.settle()
            raise
        model.settle()
        try:
            code = parse_json(_WRITTEN, answer.raw_output.encode(), "the answer").code
        except DataError as error:
            raise SessionFailed(Fault.ERROR, str(error)) from None
        return code, use_of(model)


def question_key(scenario: str, framework: str) -> str:
    return f"{scenario}/{framework}"
