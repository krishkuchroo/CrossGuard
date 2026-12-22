"""Model providers behind ``LLMProvider`` (spec 5.2 step 5 and 5.6).

A provider makes one call for one request. It never waits and never tries
again, and every expected failure is an ``LLMError`` with one of four kinds
and a text from ``errors.TEXTS``.
"""

from .claude_cli import ClaudeSubscriptionProvider, Completed, Runner

__all__ = ["ClaudeSubscriptionProvider", "Completed", "Runner"]
