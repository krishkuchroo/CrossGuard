"""The selection function: a mapping in, the provider of a run out.

Every provider built here gets an injected runner or transport, so no test
reaches a binary or the network.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import Provider, Verdict
from crossguard_pipeline.ports import LLMRequest
from crossguard_pipeline.providers import select
from crossguard_pipeline.providers.anthropic_api import AnthropicApiProvider
from crossguard_pipeline.providers.claude_cli import ClaudeSubscriptionProvider, Completed
from crossguard_pipeline.providers.ollama import OllamaProvider
from crossguard_pipeline.providers.select import (
    ProviderConfigError,
    requested_model_id,
    select_provider,
)

VERDICT_TEXT = Verdict().model_dump_json()
REQUEST = LLMRequest(
    purpose="verdict",
    system_prompt="system prompt of the test",
    input_text="input of the test",
    json_schema=Verdict.model_json_schema(),
    model_id="",
)


class RecordingRunner:
    def __init__(self, result: dict[str, Any]) -> None:
        self._result = result
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        argv: Sequence[str],
        stdin: bytes,
        env: Mapping[str, str],
        cwd: Path,
        timeout_s: float,
    ) -> Completed:
        self.calls.append({"argv": list(argv), "env": dict(env)})
        return Completed(returncode=0, stdout=json.dumps(self._result).encode())


class RecordingTransport:
    def __init__(self, reply: dict[str, Any]) -> None:
        self._reply = reply
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self, url: str, headers: Mapping[str, str], body: bytes, timeout_s: float
    ) -> tuple[int, bytes]:
        self.calls.append({"url": url, "headers": dict(headers), "body": json.loads(body)})
        return 200, json.dumps(self._reply).encode()


def _claude_result() -> dict[str, Any]:
    return {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "structured_output": Verdict().model_dump(mode="json"),
    }


OLLAMA_REPLY: dict[str, Any] = {"message": {"content": VERDICT_TEXT}, "done": True}
ANTHROPIC_REPLY: dict[str, Any] = {
    "content": [{"type": "text", "text": VERDICT_TEXT}],
    "stop_reason": "end_turn",
}


def _claude_config(**over: str) -> dict[str, str]:
    config = {
        "LLM_PROVIDER": "claude_subscription",
        "LLM_MODEL_ID": "model-of-the-config",
        "CROSSGUARD_CLAUDE_HOME": "/srv/claude-home",
    }
    config.update(over)
    return config


# --- which provider ---------------------------------------------------------------------------


def test_ollama_is_built_with_the_model_of_the_mapping() -> None:
    transport = RecordingTransport(OLLAMA_REPLY)

    provider = select_provider({"LLM_PROVIDER": "ollama", "LLM_MODEL_ID": "m"}, transport=transport)
    provider.complete(REQUEST)

    assert isinstance(provider, OllamaProvider)
    assert provider.provider is Provider.OLLAMA
    assert transport.calls[0]["url"] == "http://127.0.0.1:11434/api/chat"
    assert transport.calls[0]["body"]["model"] == "m"


def test_ollama_address_of_the_mapping_is_used() -> None:
    transport = RecordingTransport(OLLAMA_REPLY)
    config = {
        "LLM_PROVIDER": "ollama",
        "LLM_MODEL_ID": "m",
        "OLLAMA_BASE_URL": "http://ollama.internal:11434",
    }

    select_provider(config, transport=transport).complete(REQUEST)

    assert transport.calls[0]["url"] == "http://ollama.internal:11434/api/chat"


def test_anthropic_api_is_built_with_the_key_of_the_argument() -> None:
    key = secrets.token_hex(24)
    transport = RecordingTransport(ANTHROPIC_REPLY)
    config = {"LLM_PROVIDER": "anthropic_api", "LLM_MODEL_ID": "m"}

    provider = select_provider(config, api_key=key, transport=transport)
    provider.complete(REQUEST)

    assert isinstance(provider, AnthropicApiProvider)
    assert provider.provider is Provider.ANTHROPIC_API
    assert transport.calls[0]["headers"]["authorization"] == f"Bearer {key}"
    assert transport.calls[0]["body"]["model"] == "m"
    assert key not in repr(provider)


def test_key_is_never_looked_up_in_the_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    in_mapping = secrets.token_hex(24)
    monkeypatch.setenv("ANTHROPIC_API_KEY", secrets.token_hex(24))
    config = {
        "LLM_PROVIDER": "anthropic_api",
        "LLM_MODEL_ID": "m",
        "ANTHROPIC_API_KEY": in_mapping,
        "api_key": in_mapping,
    }

    with pytest.raises(ProviderConfigError) as caught:
        select_provider(config)

    assert str(caught.value) in select.CONFIG_TEXTS
    assert in_mapping not in str(caught.value)


def test_claude_subscription_is_built_with_home_and_executable_of_the_mapping() -> None:
    runner = RecordingRunner(_claude_result())
    config = _claude_config(CROSSGUARD_CLAUDE_BIN="/opt/tool/claude")

    provider = select_provider(config, runner=runner)
    provider.complete(REQUEST)

    assert isinstance(provider, ClaudeSubscriptionProvider)
    assert provider.provider is Provider.CLAUDE_SUBSCRIPTION
    assert runner.calls[0]["argv"][0] == "/opt/tool/claude"
    assert runner.calls[0]["argv"][-2:] == ["--model", "model-of-the-config"]
    assert runner.calls[0]["env"]["HOME"] == "/srv/claude-home"


@pytest.mark.parametrize("config", [_claude_config(LLM_PROVIDER=""), _claude_config()])
def test_absent_or_empty_name_means_claude_subscription(config: dict[str, str]) -> None:
    if not config["LLM_PROVIDER"]:
        absent = {k: v for k, v in config.items() if k != "LLM_PROVIDER"}
        assert isinstance(
            select_provider(absent, runner=RecordingRunner(_claude_result())),
            ClaudeSubscriptionProvider,
        )

    provider = select_provider(config, runner=RecordingRunner(_claude_result()))

    assert isinstance(provider, ClaudeSubscriptionProvider)
    assert select.DEFAULT_PROVIDER is Provider.CLAUDE_SUBSCRIPTION


# --- the requested model id (D-21) ---------------------------------------------------------------


@pytest.mark.parametrize(
    "config",
    [
        {"LLM_PROVIDER": "ollama", "LLM_MODEL_ID": "local-model:9b"},
        {"LLM_PROVIDER": "anthropic_api", "LLM_MODEL_ID": "hosted-model-1"},
        _claude_config(LLM_MODEL_ID="subscription-model-1"),
    ],
)
def test_model_id_of_the_provider_is_the_requested_one(config: dict[str, str]) -> None:
    provider = select_provider(config, api_key=secrets.token_hex(24))

    assert provider.model_id == requested_model_id(config) == config["LLM_MODEL_ID"]


def test_every_provider_reports_the_configured_model_when_a_reply_names_none() -> None:
    key = secrets.token_hex(24)
    built = [
        select_provider(
            {"LLM_PROVIDER": "ollama", "LLM_MODEL_ID": "configured"},
            transport=RecordingTransport(OLLAMA_REPLY),
        ),
        select_provider(
            {"LLM_PROVIDER": "anthropic_api", "LLM_MODEL_ID": "configured"},
            api_key=key,
            transport=RecordingTransport(ANTHROPIC_REPLY),
        ),
        select_provider(
            _claude_config(LLM_MODEL_ID="configured"), runner=RecordingRunner(_claude_result())
        ),
    ]

    for provider in built:
        response = provider.complete(REQUEST)
        assert response.model_id == "configured"
        assert response.provider is provider.provider
        assert response.raw_output == VERDICT_TEXT or json.loads(response.raw_output) == json.loads(
            VERDICT_TEXT
        )


# --- the environment of the claude child (D-30) --------------------------------------------------


def test_claude_child_gets_home_and_path_only_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", secrets.token_hex(24))
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    runner = RecordingRunner(_claude_result())
    config = _claude_config(
        ANTHROPIC_API_KEY=secrets.token_hex(24),
        CLAUDE_CODE_OAUTH_TOKEN=secrets.token_hex(24),
        ANTHROPIC_AUTH_TOKEN=secrets.token_hex(24),
        ALL_PROXY="http://proxy.invalid:3128",
        https_proxy="http://proxy.invalid:3128",
    )

    select_provider(config, runner=runner).complete(REQUEST)

    assert set(runner.calls[0]["env"]) == {"HOME", "PATH", "CLAUDE_CODE_MAX_RETRIES"}


def test_claude_child_gets_the_token_of_the_named_file_and_the_proxy_names(
    tmp_path: Path,
) -> None:
    token = secrets.token_hex(24)
    token_file = tmp_path / "oauth-token"
    token_file.write_text(f"{token}\n", encoding="ascii")
    runner = RecordingRunner(_claude_result())
    config = _claude_config(
        CLAUDE_CODE_OAUTH_TOKEN_FILE=str(token_file),
        HTTPS_PROXY="http://proxy.internal:3128",
        HTTP_PROXY="http://proxy.internal:3128",
        NO_PROXY="localhost",
        ANTHROPIC_API_KEY=secrets.token_hex(24),
    )

    provider = select_provider(config, runner=runner)
    provider.complete(REQUEST)

    env = runner.calls[0]["env"]
    assert set(env) == {
        "HOME",
        "PATH",
        "CLAUDE_CODE_MAX_RETRIES",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
    }
    assert env["CLAUDE_CODE_OAUTH_TOKEN"] == token
    assert env["NO_PROXY"] == "localhost"
    assert token not in repr(provider)
    assert all(token not in element for element in runner.calls[0]["argv"])


@pytest.mark.parametrize("name", ["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"])
def test_claude_child_gets_one_proxy_name_when_only_that_is_set(name: str) -> None:
    runner = RecordingRunner(_claude_result())

    select_provider(_claude_config(**{name: "http://proxy.internal:3128"}), runner=runner).complete(
        REQUEST
    )

    assert set(runner.calls[0]["env"]) == {"HOME", "PATH", "CLAUDE_CODE_MAX_RETRIES", name}


# --- mappings that describe no provider --------------------------------------------------------


@pytest.mark.parametrize(
    "config",
    [
        {"LLM_PROVIDER": "value-that-must-not-show", "LLM_MODEL_ID": "m"},
        {"LLM_PROVIDER": "OLLAMA", "LLM_MODEL_ID": "m"},
        {"LLM_PROVIDER": "ollama"},
        {"LLM_PROVIDER": "ollama", "LLM_MODEL_ID": ""},
        {"LLM_MODEL_ID": ""},
        {},
        {"LLM_PROVIDER": "anthropic_api", "LLM_MODEL_ID": "m"},
        {"LLM_PROVIDER": "claude_subscription", "LLM_MODEL_ID": "m"},
        {"LLM_MODEL_ID": "m", "CROSSGUARD_CLAUDE_HOME": ""},
        _claude_config(CROSSGUARD_CLAUDE_HOME="value-that-must-not-show/relative"),
        _claude_config(LLM_MODEL_ID="--value-that-must-not-show"),
        _claude_config(CLAUDE_CODE_OAUTH_TOKEN_FILE="value-that-must-not-show"),
        _claude_config(HTTPS_PROXY="http://value-that-must-not-show\n.invalid"),
        {
            "LLM_PROVIDER": "ollama",
            "LLM_MODEL_ID": "m",
            "OLLAMA_BASE_URL": "file:///value-that-must-not-show",
        },
    ],
)
def test_mapping_that_describes_no_provider_is_a_config_error(config: dict[str, str]) -> None:
    with pytest.raises(ProviderConfigError) as caught:
        select_provider(config)

    assert str(caught.value) in select.CONFIG_TEXTS
    assert "value-that-must-not-show" not in str(caught.value)
    assert "value-that-must-not-show" not in repr(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert isinstance(caught.value, ValueError)


def test_key_that_cannot_be_used_is_a_config_error_without_the_key() -> None:
    key = f"{secrets.token_hex(12)} {secrets.token_hex(12)}"

    with pytest.raises(ProviderConfigError) as caught:
        select_provider({"LLM_PROVIDER": "anthropic_api", "LLM_MODEL_ID": "m"}, api_key=key)

    assert str(caught.value) in select.CONFIG_TEXTS
    assert key not in repr(caught.value)
    assert caught.value.__context__ is None


def test_requested_model_id_without_a_model_is_a_config_error() -> None:
    for config in ({}, {"LLM_MODEL_ID": ""}):
        with pytest.raises(ProviderConfigError) as caught:
            requested_model_id(config)
        assert str(caught.value) in select.CONFIG_TEXTS


def test_key_names_of_the_mapping() -> None:
    assert (
        select.KEY_PROVIDER,
        select.KEY_MODEL,
        select.KEY_CLAUDE_HOME,
        select.KEY_CLAUDE_BIN,
        select.KEY_CLAUDE_TOKEN_FILE,
        select.KEY_OLLAMA_URL,
        select.KEYS_PROXY,
    ) == (
        "LLM_PROVIDER",
        "LLM_MODEL_ID",
        "CROSSGUARD_CLAUDE_HOME",
        "CROSSGUARD_CLAUDE_BIN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE",
        "OLLAMA_BASE_URL",
        ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"),
    )
