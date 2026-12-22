"""Model providers behind ``LLMProvider`` (spec 5.2 step 5 and 5.6).

A provider makes one call for one request. It never waits and never tries
again, and every expected failure is an ``LLMError`` with one of four kinds
and a text from ``errors.TEXTS``. ``select_provider`` builds the provider a
driver's configuration names.
"""

from .anthropic_api import AnthropicApiProvider
from .claude_cli import ClaudeSubscriptionProvider, Completed, Runner
from .http import Transport, default_transport, post_json
from .ollama import OllamaProvider
from .select import (
    DEFAULT_PROVIDER,
    ConfiguredProvider,
    ProviderConfigError,
    requested_model_id,
    select_provider,
)

__all__ = [
    "DEFAULT_PROVIDER",
    "AnthropicApiProvider",
    "ClaudeSubscriptionProvider",
    "Completed",
    "ConfiguredProvider",
    "OllamaProvider",
    "ProviderConfigError",
    "Runner",
    "Transport",
    "default_transport",
    "post_json",
    "requested_model_id",
    "select_provider",
]
