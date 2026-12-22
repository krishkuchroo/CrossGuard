"""``claude_subscription``: one headless ``claude -p`` call for one request.

The argument list is the one of the design spec, 5.2 step 5, element by
element (``build_argv``). The input goes in on stdin, the call runs in a new
empty directory, and the environment is built from nothing (below).

Documentation read on 2026-12-22, and what this module relies on from it:

- ``https://code.claude.com/docs/en/headless`` (run Claude Code
  programmatically) and ``https://code.claude.com/docs/en/cli-reference``:
  with ``--output-format json`` the tool prints one JSON object, the result.
  With ``--json-schema`` the structured value is in its field
  ``structured_output``, and that field is absent when the run ended without a
  value that fits the schema. Exit status 0 means success and anything else a
  failed run, but some failures inside a run are printed as the result with
  ``is_error`` true while ``subtype`` still says ``success``. Without a prompt
  argument the prompt is read from stdin.
- ``https://code.claude.com/docs/en/agent-sdk/typescript`` (``SDKResultMessage``,
  ``Usage``, ``ModelUsage``) and ``.../agent-sdk/agent-loop`` (handle the
  result): the fields ``type`` (``result``), ``subtype`` (``success`` or an
  ``error_...`` value), ``is_error``, ``api_error_status`` (the HTTP status of
  the API error that ended the run, absent or null otherwise), ``result`` (the
  text; the error text on an error), ``total_cost_usd`` (an estimate made by
  the tool, not a bill), ``usage.input_tokens``, ``usage.output_tokens``,
  ``usage.cache_creation_input_tokens``, ``usage.cache_read_input_tokens`` and
  ``modelUsage`` (an object keyed by model name, each entry with
  ``outputTokens``).
- ``https://code.claude.com/docs/en/errors`` (usage limits): a usage limit of
  the subscription and a short throttle of the API are both a 429. The result
  object has no field that tells them apart; only the text in ``result`` does
  (the usage-limit messages say that a limit was hit). So ``_USAGE_LIMIT_WORDS``
  below are matched against that one field to choose the kind, and the text is
  copied nowhere. Status 529 means the API is overloaded.
- ``https://code.claude.com/docs/en/authentication`` and
  ``.../network-config``: ``CLAUDE_CODE_OAUTH_TOKEN`` carries a long-lived
  token; in ``-p`` mode ``ANTHROPIC_API_KEY`` is always used when present,
  which is why it is never passed; ``HTTPS_PROXY``, ``HTTP_PROXY`` and
  ``NO_PROXY`` name the proxy.

Differences between the documentation and the plan this was built from:

- The result has no single field for the model id. ``modelUsage`` is keyed by
  model name: with one key that key is the model id; with several, the
  requested id when it is a key, else the key with the most output tokens;
  with none, the requested id.
- ``usage.input_tokens`` leaves out tokens read from or written to the prompt
  cache. The API reference gives the total input as the sum of the three
  fields, so ``LLMResponse.input_tokens`` is that sum.
- Every flag of the spec's list is in the CLI reference and in the output of
  ``claude --help`` of version 2.1.353, the only two commands of the tool that
  were run. The reference describes ``--setting-sources`` as a comma-separated
  list and does not say what an empty value means; the list is kept as the
  spec has it.
- The tool retries failed API requests by itself inside one call, ten times by
  default. ``https://code.claude.com/docs/en/env-vars`` and the section "Tune
  retry behavior" of ``.../errors`` (read 2026-12-22) name
  ``CLAUDE_CODE_MAX_RETRIES`` for the number of retries and say to lower it to
  surface failures faster in scripts. This module always sets it to
  ``TOOL_RETRIES``, a fixed value, so the waiting stays with the stage and its
  budget. The call as a whole still ends at its timeout.

The environment of the child (context ruling D-30): ``HOME``, ``PATH`` and
``CLAUDE_CODE_MAX_RETRIES`` with its fixed value and,
only when the driver handed them to the constructor, ``CLAUDE_CODE_OAUTH_TOKEN``
(read from the named file at call time) and ``HTTPS_PROXY``, ``HTTP_PROXY``,
``NO_PROXY``. Nothing is inherited from this process, so a key or token in the
driver's own environment does not reach the tool. Without a token file the
login under ``HOME`` is what the tool finds. The token and the proxy address
(which can hold a password) are held only in the mapping given to the runner:
they are in no argument, no error and no ``repr``.

``cost_usd_estimate`` is the tool's own API-equivalent estimate of the call,
not an amount billed.

Nothing here has been run against the real tool or a model. The tests use a
stand-in executable and an injected runner.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import shutil
import signal
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from crossguard_contracts import Provider

from ..ports import LLMError, LLMErrorKind, LLMRequest, LLMResponse
from . import errors

DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
"""A fixed system path list. The ``PATH`` of this process is never used."""

DEFAULT_TIMEOUT_S = 180.0
MAX_STDOUT_BYTES = 8 * 1024 * 1024
MAX_TOKEN_FILE_BYTES = 4096

TOKEN_VARIABLE = "CLAUDE_CODE_OAUTH_TOKEN"
PROXY_VARIABLES = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")
RETRY_VARIABLE = "CLAUDE_CODE_MAX_RETRIES"
TOOL_RETRIES = "2"
"""How often the tool itself may send a failed API request again inside one call.

The tool's default is 10. Waiting on a limit is the stage's job, inside its own
time budget, so the tool is told to give up early and report.
"""

_BAD_MODEL = "model_id must be a non-empty id without spaces that does not start with a dash"
_BAD_HOME = "home must be an absolute path"
_BAD_EXECUTABLE = "executable must not be empty"
_BAD_PATH = "path must not be empty"
_BAD_TIMEOUT = "timeout_s must be a positive, finite number of seconds"
_BAD_TOKEN_FILE = "oauth_token_file must be an absolute path"
_BAD_PROXY_NAME = "proxy_env takes only HTTPS_PROXY, HTTP_PROXY and NO_PROXY"
_BAD_PROXY_VALUE = "a proxy_env value must be text without control characters"
CONSTRUCTOR_TEXTS = frozenset(
    {
        _BAD_MODEL,
        _BAD_HOME,
        _BAD_EXECUTABLE,
        _BAD_PATH,
        _BAD_TIMEOUT,
        _BAD_TOKEN_FILE,
        _BAD_PROXY_NAME,
        _BAD_PROXY_VALUE,
    }
)
"""Every text a ``ValueError`` of the constructor can have. None repeats a value."""

# Fixed words of the documented usage-limit messages, matched against the
# ``result`` text of a failed run and never copied from it.
_USAGE_LIMIT_WORDS: tuple[tuple[str, ...], ...] = (
    ("hit your", "limit"),
    ("usage limit reached",),
    ("spend limit reached",),
)
_RATE_LIMIT_STATUS = 429
_OVERLOADED_STATUS = 529

_Failure = tuple[LLMErrorKind, str]


@dataclass(frozen=True)
class Completed:
    """What a finished call left: its exit status and what it printed on stdout."""

    returncode: int
    stdout: bytes


Runner = Callable[[Sequence[str], bytes, Mapping[str, str], Path, float], Completed]
"""``(argv, stdin, env, cwd, timeout_s) -> Completed``.

A runner raises ``TimeoutError`` when the call ran past ``timeout_s`` (after
making sure the child is gone) and another ``OSError`` when it could not be
started. It hands back stdout only: what the tool prints as an error is never
held by this process.
"""


def run_subprocess(
    argv: Sequence[str],
    stdin: bytes,
    env: Mapping[str, str],
    cwd: Path,
    timeout_s: float,
) -> Completed:
    """Run ``argv`` as a child in its own session: no shell, no inherited environment.

    stdout goes to a temporary file, of which at most ``MAX_STDOUT_BYTES + 1``
    bytes are read back, and stderr to the null device. At the timeout the
    whole process group is killed, so nothing the tool started outlives the
    call.
    """
    timed_out = False
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen(
            list(argv),
            cwd=cwd,
            env=dict(env),
            stdin=subprocess.PIPE,
            stdout=out,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            proc.communicate(input=stdin, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
            if proc.stdin is not None:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
            proc.wait()
        if not timed_out:
            out.seek(0)
            return Completed(returncode=proc.returncode, stdout=out.read(MAX_STDOUT_BYTES + 1))
    raise TimeoutError


class ClaudeSubscriptionProvider:
    """``LLMProvider`` over the headless tool. One call for one request; it never waits."""

    def __init__(
        self,
        *,
        model_id: str,
        home: Path,
        executable: str = "claude",
        path: str = DEFAULT_PATH,
        runner: Runner | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        oauth_token_file: Path | None = None,
        proxy_env: Mapping[str, str] | None = None,
    ) -> None:
        if not _usable_id(model_id):
            raise ValueError(_BAD_MODEL)
        if not home.is_absolute():
            raise ValueError(_BAD_HOME)
        if not executable:
            raise ValueError(_BAD_EXECUTABLE)
        if not path:
            raise ValueError(_BAD_PATH)
        if not _usable_timeout(timeout_s):
            raise ValueError(_BAD_TIMEOUT)
        if oauth_token_file is not None and not oauth_token_file.is_absolute():
            raise ValueError(_BAD_TOKEN_FILE)
        self._model_id = model_id
        self._home = home
        self._executable = executable
        self._path = path
        self._runner: Runner = runner if runner is not None else run_subprocess
        self._timeout_s = float(timeout_s)
        self._token_file = oauth_token_file
        self._proxy_env = _checked_proxy_env(proxy_env)

    def __repr__(self) -> str:
        return (
            f"ClaudeSubscriptionProvider(model_id={self._model_id!r}, "
            f"token_file={self._token_file is not None}, "
            f"proxy_variables={sorted(self._proxy_env)!r})"
        )

    @property
    def provider(self) -> Provider:
        return Provider.CLAUDE_SUBSCRIPTION

    @property
    def model_id(self) -> str:
        """The model this provider was built with (the requested model id)."""
        return self._model_id

    def build_argv(self, request: LLMRequest) -> list[str]:
        """The argument list of spec 5.2 step 5. The input text is in no element."""
        return [
            self._executable,
            "-p",
            "--restricted",
            "--tools",
            "",
            "--strict-mcp-config",
            "--setting-sources",
            "",
            "--disable-slash-commands",
            "--permission-mode",
            "dontAsk",
            "--permission-prompts",
            "none",
            "--no-session-persistence",
            "--system-prompt",
            request.system_prompt,
            "--output-format",
            "json",
            "--json-schema",
            json.dumps(request.json_schema, sort_keys=True),
            "--model",
            request.model_id or self._model_id,
        ]

    def complete(self, request: LLMRequest) -> LLMResponse:
        """Make the one call. Every expected failure is an ``LLMError``; see ``errors``."""
        timeout_s = self._timeout_s if request.timeout_s is None else request.timeout_s
        if not _usable_timeout(timeout_s):
            raise errors.error(LLMErrorKind.TIMEOUT, errors.TIMED_OUT)
        requested = request.model_id or self._model_id
        stdin = _encoded(request.input_text)
        if stdin is None or not _usable_id(requested):
            raise errors.error(LLMErrorKind.UNAVAILABLE, errors.BAD_REQUEST)
        env = self._environment()
        completed = self._run(self.build_argv(request), stdin, env, timeout_s)
        return _response(completed, requested)

    def _environment(self) -> dict[str, str]:
        """The whole environment of the child, built from nothing (D-30)."""
        env = {"HOME": str(self._home), "PATH": self._path, RETRY_VARIABLE: TOOL_RETRIES}
        env.update(self._proxy_env)
        if self._token_file is not None:
            token = _read_token(self._token_file)
            if isinstance(token, LLMError):
                raise token
            env[TOKEN_VARIABLE] = token
        return env

    def _run(
        self, argv: Sequence[str], stdin: bytes, env: Mapping[str, str], timeout_s: float
    ) -> Completed:
        failure: _Failure | None = None
        completed: Completed | None = None
        workdir: str | None = None
        try:
            try:
                workdir = tempfile.mkdtemp(prefix="crossguard-llm-")
                completed = self._runner(argv, stdin, env, Path(workdir), timeout_s)
            except TimeoutError:
                failure = (LLMErrorKind.TIMEOUT, errors.TIMED_OUT)
            except OSError:
                failure = (LLMErrorKind.UNAVAILABLE, errors.TOOL_MISSING)
        finally:
            if workdir is not None:
                shutil.rmtree(workdir, ignore_errors=True)
        if completed is None:
            raise errors.error(*(failure or (LLMErrorKind.UNAVAILABLE, errors.TOOL_MISSING)))
        return completed


def _usable_id(value: str) -> bool:
    """A model id that can be one argument: printable ASCII, no space, no leading dash."""
    return bool(value) and not value.startswith("-") and all("!" <= ch <= "~" for ch in value)


def _usable_timeout(value: float) -> bool:
    return math.isfinite(value) and value > 0


def _encoded(text: str) -> bytes | None:
    data: bytes | None = None
    with contextlib.suppress(UnicodeEncodeError):
        data = text.encode("utf-8")
    return data


def _checked_proxy_env(proxy_env: Mapping[str, str] | None) -> dict[str, str]:
    checked: dict[str, str] = {}
    for name, value in (proxy_env or {}).items():
        if name not in PROXY_VARIABLES:
            raise ValueError(_BAD_PROXY_NAME)
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError(_BAD_PROXY_VALUE)
        if value:
            checked[name] = value
    return checked


def _read_token(path: Path) -> str | LLMError:
    """The one token in the file at ``path``, or the error to raise. No text of the file
    is in the error."""
    data: bytes | None = None
    with contextlib.suppress(OSError):
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as handle:
            if stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                data = handle.read(MAX_TOKEN_FILE_BYTES + 1)
    if data is None:
        return errors.error(LLMErrorKind.UNAVAILABLE, errors.TOKEN_FILE_UNREADABLE)
    token = ""
    if len(data) <= MAX_TOKEN_FILE_BYTES:
        with contextlib.suppress(UnicodeDecodeError):
            token = data.decode("ascii").strip()
    if not token or not all("!" <= ch <= "~" for ch in token):
        return errors.error(LLMErrorKind.UNAVAILABLE, errors.TOKEN_FILE_MALFORMED)
    return token


def _json_object(data: bytes) -> dict[str, object] | None:
    value: object = None
    with contextlib.suppress(ValueError, RecursionError):
        value = json.loads(data)
    return cast("dict[str, object]", value) if isinstance(value, dict) else None


def _count(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _limit_kind(result: Mapping[str, object]) -> _Failure | None:
    """The limit a failed run names, from ``result`` and ``api_error_status`` only."""
    text = result.get("result")
    words = text.casefold() if isinstance(text, str) else ""
    if any(all(word in words for word in group) for group in _USAGE_LIMIT_WORDS):
        return (LLMErrorKind.USAGE_LIMIT, errors.USAGE_LIMITED)
    status = result.get("api_error_status")
    if status == _RATE_LIMIT_STATUS:
        return (LLMErrorKind.RATE_LIMIT, errors.RATE_LIMITED)
    if status == _OVERLOADED_STATUS:
        return (LLMErrorKind.RATE_LIMIT, errors.OVERLOADED)
    return None


def _model_of(result: Mapping[str, object], requested: str) -> str:
    usage = result.get("modelUsage")
    if not isinstance(usage, dict):
        return requested
    entries = cast("dict[object, object]", usage)
    names = sorted(name for name in entries if isinstance(name, str) and name)
    if len(names) == 1:
        return names[0]
    if not names or requested in names:
        return requested

    def output_tokens(name: str) -> int:
        entry = entries[name]
        if not isinstance(entry, dict):
            return 0
        return _count(cast("dict[object, object]", entry).get("outputTokens"))

    return max(names, key=output_tokens)


def _response(completed: Completed, requested: str) -> LLMResponse:
    """Read the result object. Only the documented fields are looked at."""
    if len(completed.stdout) > MAX_STDOUT_BYTES:
        raise errors.error(LLMErrorKind.UNAVAILABLE, errors.BAD_OUTPUT)
    result = _json_object(completed.stdout)
    failed = completed.returncode != 0
    if result is None:
        code = errors.TOOL_FAILED if failed else errors.BAD_OUTPUT
        raise errors.error(LLMErrorKind.UNAVAILABLE, code)
    said_success = (
        result.get("type") == "result"
        and result.get("subtype") == "success"
        and result.get("is_error") is False
    )
    if failed or not said_success:
        raise errors.error(*(_limit_kind(result) or (LLMErrorKind.UNAVAILABLE, errors.TOOL_FAILED)))
    value = result.get("structured_output")
    if value is None:
        raise errors.error(LLMErrorKind.UNAVAILABLE, errors.NO_STRUCTURED_VALUE)
    usage_field = result.get("usage")
    usage = cast("dict[object, object]", usage_field) if isinstance(usage_field, dict) else {}
    cost = result.get("total_cost_usd")
    usable_cost = (
        isinstance(cost, int | float)
        and not isinstance(cost, bool)
        and math.isfinite(cost)
        and cost >= 0
    )
    return LLMResponse(
        raw_output=json.dumps(value),
        model_id=_model_of(result, requested),
        provider=Provider.CLAUDE_SUBSCRIPTION,
        input_tokens=_count(usage.get("input_tokens"))
        + _count(usage.get("cache_creation_input_tokens"))
        + _count(usage.get("cache_read_input_tokens")),
        output_tokens=_count(usage.get("output_tokens")),
        cost_usd_estimate=float(cast("float", cost)) if usable_cost else None,
    )
