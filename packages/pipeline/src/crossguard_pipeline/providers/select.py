"""One function from a driver's configuration to the provider of a run (spec 5.6).

``select_provider`` takes a mapping and reads nothing else: not the environment
of the process, no file, no network. The driver decides which mapping to pass,
its environment or a configuration of its own. What the function anchors on is
therefore the driver's configuration, which a pull request cannot write: no
value here comes from the repository under review.

The key for the API is a separate argument and is never looked up in the
mapping. There is no default model id: the model always comes from the
mapping, and ``requested_model_id`` gives it back, as does the ``model_id``
property of the provider that was built.

For ``claude_subscription`` the mapping also names what the child process may
be given beyond ``HOME`` and ``PATH``: the path of a file with the OAuth token
(the provider reads the file at call time) and the three proxy variables.
Nothing else of the mapping reaches the child; a key or token under any other
name is ignored.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Protocol

from crossguard_contracts import Provider

from ..ports import LLMProvider
from .anthropic_api import AnthropicApiProvider
from .claude_cli import PROXY_VARIABLES, ClaudeSubscriptionProvider, Runner
from .http import Transport
from .ollama import OllamaProvider

KEY_PROVIDER = "LLM_PROVIDER"
KEY_MODEL = "LLM_MODEL_ID"
KEY_CLAUDE_HOME = "CROSSGUARD_CLAUDE_HOME"
KEY_CLAUDE_BIN = "CROSSGUARD_CLAUDE_BIN"
KEY_CLAUDE_TOKEN_FILE = "CLAUDE_CODE_OAUTH_TOKEN_FILE"
KEYS_PROXY = PROXY_VARIABLES
KEY_OLLAMA_URL = "OLLAMA_BASE_URL"

DEFAULT_PROVIDER = Provider.CLAUDE_SUBSCRIPTION

_UNKNOWN_PROVIDER = f"{KEY_PROVIDER} must be claude_subscription, ollama or anthropic_api"
_NO_MODEL = f"{KEY_MODEL} is missing or empty"
_NO_KEY = "anthropic_api needs an API key handed in by the driver"
_NO_HOME = f"claude_subscription needs {KEY_CLAUDE_HOME}"
_BAD_CLAUDE = "a setting of claude_subscription cannot be used"
_BAD_OLLAMA = "a setting of ollama cannot be used"
_BAD_ANTHROPIC = "a setting of anthropic_api cannot be used"
CONFIG_TEXTS = frozenset(
    {_UNKNOWN_PROVIDER, _NO_MODEL, _NO_KEY, _NO_HOME, _BAD_CLAUDE, _BAD_OLLAMA, _BAD_ANTHROPIC}
)
"""Every text a ``ProviderConfigError`` can have. None repeats a value of the mapping."""


class ProviderConfigError(ValueError):
    """The mapping does not describe a provider. The text is one of ``CONFIG_TEXTS``."""


class ConfiguredProvider(LLMProvider, Protocol):
    """An ``LLMProvider`` that also tells which model it was built with."""

    @property
    def model_id(self) -> str: ...


def requested_model_id(config: Mapping[str, str]) -> str:
    """The model id the mapping asks for; ``ProviderConfigError`` when it names none."""
    model_id = config.get(KEY_MODEL, "")
    if not model_id:
        raise ProviderConfigError(_NO_MODEL)
    return model_id


def select_provider(
    config: Mapping[str, str],
    *,
    api_key: str | None = None,
    runner: Runner | None = None,
    transport: Transport | None = None,
) -> ConfiguredProvider:
    """Build the provider ``config`` names. The default name is ``claude_subscription``.

    ``runner`` and ``transport`` are handed to the provider that is built, so a
    test reaches neither a binary nor the network.
    """
    name = config.get(KEY_PROVIDER, "") or DEFAULT_PROVIDER.value
    if name not in {member.value for member in Provider}:
        raise ProviderConfigError(_UNKNOWN_PROVIDER)
    provider = Provider(name)
    model_id = requested_model_id(config)
    if provider is Provider.ANTHROPIC_API and not api_key:
        raise ProviderConfigError(_NO_KEY)
    home = config.get(KEY_CLAUDE_HOME, "")
    if provider is Provider.CLAUDE_SUBSCRIPTION and not home:
        raise ProviderConfigError(_NO_HOME)

    built: ConfiguredProvider | None = None
    try:
        if provider is Provider.OLLAMA:
            url = config.get(KEY_OLLAMA_URL, "")
            built = (
                OllamaProvider(model_id=model_id, base_url=url, transport=transport)
                if url
                else OllamaProvider(model_id=model_id, transport=transport)
            )
        elif provider is Provider.ANTHROPIC_API:
            built = AnthropicApiProvider(
                api_key=api_key or "", model_id=model_id, transport=transport
            )
        else:
            token_file = config.get(KEY_CLAUDE_TOKEN_FILE, "")
            built = ClaudeSubscriptionProvider(
                model_id=model_id,
                home=Path(home),
                executable=config.get(KEY_CLAUDE_BIN, "") or "claude",
                runner=runner,
                oauth_token_file=Path(token_file) if token_file else None,
                proxy_env={key: config[key] for key in KEYS_PROXY if config.get(key)},
            )
    except ValueError:
        built = None
    if built is None:
        raise ProviderConfigError(_setting_text(provider))
    return built


def _setting_text(provider: Provider) -> str:
    if provider is Provider.OLLAMA:
        return _BAD_OLLAMA
    if provider is Provider.ANTHROPIC_API:
        return _BAD_ANTHROPIC
    return _BAD_CLAUDE
