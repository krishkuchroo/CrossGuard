"""The verify stage and the providers, joined: ``select_provider`` to a run record.

Every run here goes through ``run_review`` with the provider ``select_provider``
built, on stand-ins: the ``claude`` tool is an in-process runner that records
what it was given and returns a canned result, and the Ollama server is an
injected transport that records the body and returns a canned reply. No
executable is started, no socket is opened, and every run is handed a clock
and a sleep of the test.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    Disposition,
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingKind,
    LineRange,
    Manifest,
    NetNewFinding,
    Novelty,
    Provider,
    Resolution,
    Severity,
    Verdict,
)
from crossguard_pipeline import (
    PROMPT_VERSION,
    STAGE_ORDER,
    TOOL_PINS,
    ChangedFile,
    OllamaProvider,
    Ports,
    PullRequestRef,
    ReplayRunner,
    ReviewContext,
    ReviewOutcome,
    RunResult,
    ScanConfig,
    ServiceAllowlist,
    ToolCall,
    VerifyOptions,
    VerifyResult,
    case_context,
    materialize_case,
    requested_model_id,
    run_review,
    select_provider,
)
from crossguard_pipeline.ports import LLMProvider
from crossguard_pipeline.providers import Completed
from crossguard_pipeline.providers.claude_cli import DEFAULT_PATH
from crossguard_pipeline.types import NotSent, NotSentReason
from crossguard_pipeline.verifier import DIGEST_DELIMITER, SYSTEM_PROMPT
from crossguard_pipeline.verifier.options import (
    DEFAULT_CALL_TIMEOUT_S,
    DEFAULT_OLLAMA_MAX_BYTES,
)
from crossguard_pipeline.verifier.prompt import COUNTED_PROMPT_BYTES
from crossguard_testkit import FakeGitHub, FakePatchSandbox, RecordingAuditSink
from crossguard_testkit.fixtures import load_webhook

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
CASE = "python_differential"
MODEL = "model-of-the-test"
RESULT_MODEL = "model-named-by-the-result"
LOCAL_MODEL = "local-model-of-the-test"
PROMPT_BYTES = len(SYSTEM_PROMPT.encode("utf-8"))
NUM_CTX = 16384
REPLY_MARKER = "okapi-in-the-reply"
_BEGIN = re.compile(r"^([0-9a-f]{32}) BEGIN ", re.MULTILINE)

TOKEN_VARIABLE = "CLAUDE_CODE_OAUTH_TOKEN"
RETRIES = "CLAUDE_CODE_MAX_RETRIES"
PROXIES = {
    "HTTPS_PROXY": "http://proxy.invalid:3128",
    "HTTP_PROXY": "http://proxy.invalid:3128",
    "NO_PROXY": "localhost,127.0.0.1",
}


# --- the stand-ins ----------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolCallSeen:
    """What the runner was given for one call, and what its directory held then."""

    argv: tuple[str, ...]
    stdin: bytes
    env: dict[str, str]
    cwd: Path
    listing: tuple[str, ...]
    timeout_s: float

    @property
    def text(self) -> str:
        return self.stdin.decode("utf-8")

    def after(self, flag: str) -> str:
        return self.argv[self.argv.index(flag) + 1]


def _result(**over: Any) -> dict[str, Any]:
    """A result object in the documented shape of the tool's JSON output."""
    result: dict[str, Any] = {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "result": "",
        "stop_reason": "end_turn",
        "total_cost_usd": 0.0125,
        "usage": {
            "input_tokens": 1200,
            "output_tokens": 80,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        },
        "modelUsage": {RESULT_MODEL: {"inputTokens": 1200, "outputTokens": 80}},
        "structured_output": Verdict().model_dump(mode="json"),
    }
    result.update(over)
    return result


class ClaudeStandIn:
    """An in-process runner in place of the tool. Nothing is started."""

    def __init__(self, result: dict[str, Any] | None = None, *, returncode: int = 0) -> None:
        self._stdout = b"" if returncode else json.dumps(result or _result()).encode("utf-8")
        self._returncode = returncode
        self.calls: list[ToolCallSeen] = []

    def __call__(
        self, argv: Sequence[str], stdin: bytes, env: Mapping[str, str], cwd: Path, timeout_s: float
    ) -> Completed:
        listing = tuple(sorted(os.listdir(cwd)))
        self.calls.append(ToolCallSeen(tuple(argv), stdin, dict(env), cwd, listing, timeout_s))
        return Completed(returncode=self._returncode, stdout=self._stdout)


def _reply(**over: Any) -> dict[str, Any]:
    """A reply in the documented shape of a chat call that does not stream."""
    reply: dict[str, Any] = {
        "created_at": "2026-12-22T00:00:00Z",
        "message": {"role": "assistant", "content": Verdict().model_dump_json()},
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 900,
        "eval_count": 60,
    }
    reply.update(over)
    return reply


class OllamaStandIn:
    """An injected transport in place of the server. No socket is opened."""

    def __init__(self, reply: dict[str, Any] | None = None) -> None:
        self._reply = json.dumps(reply or _reply()).encode("utf-8")
        self.calls: list[dict[str, Any]] = []
        self.timeouts: list[float] = []

    def __call__(
        self, url: str, headers: Mapping[str, str], body: bytes, timeout_s: float
    ) -> tuple[int, bytes]:
        del url, headers
        self.calls.append(json.loads(body))
        self.timeouts.append(timeout_s)
        return 200, self._reply

    def together(self, index: int) -> int:
        """UTF-8 bytes of the system prompt and the input of one call."""
        system, user = self.calls[index]["messages"]
        assert (system["role"], user["role"]) == ("system", "user")
        return len(system["content"].encode("utf-8")) + len(user["content"].encode("utf-8"))

    def inputs(self) -> list[str]:
        return [call["messages"][1]["content"] for call in self.calls]


class _Time:
    """A clock that is a counter, and a sleep that moves it and notes its argument."""

    def __init__(self) -> None:
        self.now = 1_000.0
        self.slept: list[float] = []
        self.drawn: list[str] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def draw(self) -> str:
        """A delimiter as the stage's own source gives it, kept for the test to look for."""
        self.drawn.append(secrets.token_hex(16))
        return self.drawn[-1]

    def options(self, **over: Any) -> VerifyOptions:
        fields: dict[str, Any] = {
            "clock": self.clock,
            "sleep": self.sleep,
            "delimiter_source": self.draw,
            **over,
        }
        return VerifyOptions(**fields)


# --- the runs ---------------------------------------------------------------------------------


def _claude_config(tmp_path: Path, **over: str) -> dict[str, str]:
    return {
        "LLM_PROVIDER": "claude_subscription",
        "LLM_MODEL_ID": MODEL,
        "CROSSGUARD_CLAUDE_HOME": str(tmp_path / "home-of-the-tool"),
        **over,
    }


OLLAMA_CONFIG = {"LLM_PROVIDER": "ollama", "LLM_MODEL_ID": LOCAL_MODEL}


@dataclass(frozen=True)
class Recorded:
    """The recorded case as a context of an eligible pull request, with its replay."""

    ctx: ReviewContext
    replay: ReplayRunner

    @property
    def config(self) -> ScanConfig:
        return ScanConfig(runner=self.replay)


def _recorded(tmp_path: Path, *, manifest: Manifest | None) -> Recorded:
    case_dir = RECORDINGS / CASE
    case = materialize_case(case_dir, tmp_path / "case")
    ones = frozenset({1})
    ctx = dataclasses.replace(
        case_context(case, artifact_dir=tmp_path / "artifacts"),
        manifest=manifest,
        allowlist=ServiceAllowlist(installation_ids=ones, repository_ids=ones, user_ids=ones),
    )
    return Recorded(ctx=ctx, replay=ReplayRunner(case_dir))


@dataclass(frozen=True)
class Run:
    outcome: ReviewOutcome
    summary: str
    sink: RecordingAuditSink
    time: _Time

    @property
    def record(self) -> Any:
        return self.outcome.record

    @property
    def verified(self) -> VerifyResult:
        return self.outcome.verified

    def new(self, kind: FindingKind) -> list[Finding]:
        return [f for f in self.record.findings if f.kind is kind and f.novelty is Novelty.NEW]

    def row_of(self, finding: Finding) -> str:
        (decided,) = [d for d in self.record.decisions if d.subject.id == finding.finding_id]
        assert decided.decision is finding.resolution
        return decided.rule_id

    def stored(self) -> list[str]:
        """Everything the run left for others to read, as text."""
        return [
            self.record.model_dump_json(),
            *(event.model_dump_json() for event in self.sink.events),
            self.summary,
            TypeAdapter(VerifyResult).dump_json(self.verified).decode("utf-8"),
        ]


def _run(
    ctx: ReviewContext,
    llm: LLMProvider,
    config: ScanConfig,
    *,
    time: _Time | None = None,
    **options: Any,
) -> Run:
    time = time or _Time()
    github, sink = FakeGitHub(), RecordingAuditSink()
    ports = Ports(llm=llm, github=github, sandbox=FakePatchSandbox(), audit=sink)
    outcome = run_review(ctx, ports, scan_config=config, verify_options=time.options(**options))
    (check_run,) = github.check_runs
    assert check_run.summary is not None
    assert check_run.conclusion is outcome.conclusion
    assert sink.chain_is_intact()
    assert outcome.stages_run == STAGE_ORDER
    return Run(outcome=outcome, summary=check_run.summary, sink=sink, time=time)


def _high_sast(run: Run) -> list[Finding]:
    return [
        f
        for f in run.new(FindingKind.SCANNER_FINDING)
        if f.finding_class is FindingClass.SAST and f.severity in (Severity.HIGH, Severity.CRITICAL)
    ]


def _delimiter(input_text: str) -> str:
    found = set(_BEGIN.findall(input_text))
    assert len(found) == 1
    return found.pop()


# --- claude_subscription, selected by name ------------------------------------------------------


def test_a_selected_provider_answers_and_every_envelope_says_who_and_with_what(
    tmp_path: Path,
) -> None:
    """Roadmap criteria 2 and 3: the provider is chosen per run by a mapping, and the
    provider, the model id and the prompt version are on every envelope."""
    config = _claude_config(tmp_path)
    tool = ClaudeStandIn()
    llm = select_provider(config, runner=tool)
    assert llm.provider is Provider.CLAUDE_SUBSCRIPTION
    assert llm.model_id == requested_model_id(config) == MODEL
    recorded = _recorded(tmp_path, manifest=Manifest())

    run = _run(recorded.ctx, llm, recorded.config)

    assert recorded.replay.mismatches == []
    assert run.record.eligibility.eligible
    assert EscalationTrigger.NEW_SAST_FINDING in run.record.triggers_fired
    assert run.record.analysis_obtained and run.record.analysis_not_obtained_reason is None
    assert len(tool.calls) == len(run.record.verdict_envelopes) == 1
    for envelope in run.record.verdict_envelopes:
        assert envelope.provider is Provider.CLAUDE_SUBSCRIPTION
        assert envelope.model_id == RESULT_MODEL, "the id the result names"
        assert envelope.prompt_version == PROMPT_VERSION
    high = _high_sast(run)
    assert high
    (envelope,) = run.record.verdict_envelopes
    assert set(envelope.given_finding_ids) >= {f.finding_id for f in high}
    assert [v.finding_id for v in envelope.verdict.verdicts] == envelope.given_finding_ids
    assert {v.disposition for v in envelope.verdict.verdicts} == {Disposition.NEEDS_HUMAN}, (
        "the canned answer judged nothing, so code wrote needs_human for every given finding"
    )
    for finding in high:
        assert finding.resolution is Resolution.BLOCKING
        assert run.row_of(finding) == "gate.sast-high-open"
    assert run.outcome.conclusion is Conclusion.FAILURE
    assert run.time.slept == []

    unnamed = ClaudeStandIn(_result(modelUsage={}))
    again = _recorded(tmp_path / "again", manifest=Manifest())
    second = _run(again.ctx, select_provider(config, runner=unnamed), again.config)
    assert [e.model_id for e in second.record.verdict_envelopes] == [MODEL], (
        "the configured id when the result names none"
    )


def test_the_tool_is_called_with_the_specs_arguments_and_the_input_on_stdin(
    tmp_path: Path,
) -> None:
    """D-13, with one check for each of the three mistakes of Appendix A."""
    executable = "/opt/tools/claude-of-the-test"
    tool = ClaudeStandIn()
    llm = select_provider(_claude_config(tmp_path, CROSSGUARD_CLAUDE_BIN=executable), runner=tool)
    recorded = _recorded(tmp_path, manifest=Manifest())

    run = _run(recorded.ctx, llm, recorded.config, seed=3)

    (call,) = tool.calls
    assert call.argv[:3] == (executable, "-p", "--restricted")
    assert call.after("--setting-sources") == ""
    assert call.after("--system-prompt") == SYSTEM_PROMPT
    assert not any(element.startswith("--disallowed") for element in call.argv)
    assert call.after("--tools") == ""
    assert call.after("--model") == MODEL
    assert json.loads(call.after("--json-schema")) == Verdict.model_json_schema()
    assert call.after("--output-format") == "json"

    (envelope,) = run.record.verdict_envelopes
    (delimiter,) = run.time.drawn
    assert _delimiter(call.text) == delimiter
    digest = hashlib.sha256(call.text.replace(delimiter, DIGEST_DELIMITER).encode("utf-8"))
    assert envelope.input_digest == digest.hexdigest(), "stdin is the stage's input text"
    head_line = (recorded.ctx.head_dir or tmp_path).joinpath("app/codec.py").read_text("utf-8")
    shown = [line for line in head_line.splitlines() if line.strip() and line in call.text]
    assert shown, "lines of the head file are in the input"
    for element in call.argv:
        assert delimiter not in element
        assert not any(line in element for line in shown), "no input text is an argument"
    assert call.listing == (), "the call ran in a new, empty directory"
    assert not call.cwd.exists(), "which is gone afterwards"
    assert 0 < call.timeout_s <= DEFAULT_CALL_TIMEOUT_S


def test_the_child_gets_exactly_the_variables_the_mapping_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D-30: ``HOME`` and ``PATH``, the token from the named file, the three proxy
    variables, and nothing else, whatever else the mapping or this process holds."""
    token = secrets.token_urlsafe(32)
    stray_key, stray_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    token_file = tmp_path / "token-of-the-test"
    token_file.write_text(token + "\n", encoding="ascii")
    monkeypatch.setenv("ANTHROPIC_API_KEY", stray_key)
    monkeypatch.setenv(TOKEN_VARIABLE, stray_token)
    config = _claude_config(
        tmp_path,
        CLAUDE_CODE_OAUTH_TOKEN_FILE=str(token_file),
        **PROXIES,
        ANTHROPIC_API_KEY=stray_key,
        CLAUDE_CODE_OAUTH_TOKEN=stray_token,
        ALL_PROXY="http://other.invalid:1080",
    )
    tool = ClaudeStandIn()
    llm = select_provider(config, runner=tool)
    recorded = _recorded(tmp_path, manifest=Manifest())

    run = _run(recorded.ctx, llm, recorded.config)

    (call,) = tool.calls
    assert set(call.env) == {"HOME", "PATH", RETRIES, TOKEN_VARIABLE, *PROXIES}
    assert call.env[TOKEN_VARIABLE] == token
    assert call.env["HOME"] == config["CROSSGUARD_CLAUDE_HOME"]
    assert call.env["PATH"] == DEFAULT_PATH, "a fixed list, not the PATH of this process"
    assert {name: call.env[name] for name in PROXIES} == PROXIES
    assert run.record.analysis_obtained
    for value in (token, stray_key, stray_token):
        assert all(value not in element for element in call.argv)
        assert value not in call.text
        assert value not in repr(llm)
        assert all(value not in text for text in run.stored())
    assert stray_key not in call.env.values() and stray_token not in call.env.values()

    bare_tool = ClaudeStandIn()
    bare = _recorded(tmp_path / "bare", manifest=Manifest())
    _run(bare.ctx, select_provider(_claude_config(tmp_path), runner=bare_tool), bare.config)
    (bare_call,) = bare_tool.calls
    assert set(bare_call.env) == {"HOME", "PATH", RETRIES}, "without a token file and a proxy"


def test_a_token_file_that_cannot_be_read_starts_nothing_and_blocks_as_before(
    tmp_path: Path,
) -> None:
    missing = tmp_path / "no-such-token-file"
    tool = ClaudeStandIn()
    config = _claude_config(tmp_path, CLAUDE_CODE_OAUTH_TOKEN_FILE=str(missing))
    recorded = _recorded(tmp_path, manifest=Manifest())

    run = _run(recorded.ctx, select_provider(config, runner=tool), recorded.config)

    assert tool.calls == []
    assert not run.record.analysis_obtained
    assert run.record.analysis_not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert all(f.resolution is Resolution.BLOCKING for f in _high_sast(run))
    assert all(str(missing) not in text for text in run.stored())


# --- a failed tool, with and without a fallback ------------------------------------------------


def test_a_failed_tool_leaves_the_run_not_obtained_and_a_fallback_answers_when_given(
    tmp_path: Path,
) -> None:
    """D-12 and D-20: only the caller's provider is asked unless the options hold another."""
    config = _claude_config(tmp_path)
    failing = ClaudeStandIn(returncode=1)
    recorded = _recorded(tmp_path, manifest=Manifest())

    run = _run(recorded.ctx, select_provider(config, runner=failing), recorded.config)

    assert len(failing.calls) == 1 and run.time.slept == []
    assert not run.record.analysis_obtained
    assert run.record.analysis_not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert run.record.verdict_envelopes == []
    (missing,) = run.new(FindingKind.ANALYSIS_NOT_OBTAINED)
    assert missing.resolution is Resolution.ADVISORY
    assert run.row_of(missing) == "gate.analysis-not-obtained"
    high = _high_sast(run)
    assert high and all(f.resolution is Resolution.BLOCKING for f in high)
    assert run.outcome.conclusion is Conclusion.FAILURE
    assert {entry.reason for entry in run.verified.not_sent} == {NotSentReason.NO_ANSWER}

    server = OllamaStandIn()
    fallback = OllamaProvider(model_id=LOCAL_MODEL, transport=server)
    failing_again = ClaudeStandIn(returncode=1)
    again = _recorded(tmp_path / "again", manifest=Manifest())
    second = _run(
        again.ctx,
        select_provider(config, runner=failing_again),
        again.config,
        fallback=fallback,
        model_id=MODEL,
        seed=11,
    )

    assert len(failing_again.calls) == len(server.calls) == 1
    assert second.record.analysis_obtained and second.time.slept == []
    (envelope,) = second.record.verdict_envelopes
    assert envelope.provider is Provider.OLLAMA
    assert envelope.model_id == LOCAL_MODEL, "the fallback's own model, not the primary's"
    assert envelope.prompt_version == PROMPT_VERSION
    (body,) = server.calls
    assert body["model"] == LOCAL_MODEL
    assert body["format"] == Verdict.model_json_schema()
    assert body["options"] == {"temperature": 0, "num_ctx": NUM_CTX, "seed": 11}
    assert body["messages"][0]["content"] == SYSTEM_PROMPT
    assert body["messages"][1]["content"] == failing_again.calls[0].text
    assert not second.new(FindingKind.ANALYSIS_NOT_OBTAINED)
    assert all(f.resolution is Resolution.BLOCKING for f in _high_sast(second))


def test_an_ollama_fallback_is_not_asked_about_a_chunk_over_its_cap(tmp_path: Path) -> None:
    """D-28: a fallback never shrinks the chunks of a run, and a chunk over the cap is
    not sent to it."""
    config = _claude_config(tmp_path)
    probe_tool = ClaudeStandIn()
    probe = _recorded(tmp_path / "probe", manifest=Manifest())
    _run(probe.ctx, select_provider(config, runner=probe_tool), probe.config)
    whole = len(probe_tool.calls[0].stdin)

    def failing_run(name: str, cap: int) -> tuple[Run, ClaudeStandIn, OllamaStandIn]:
        tool, server = ClaudeStandIn(returncode=1), OllamaStandIn()
        fallback = OllamaProvider(model_id=LOCAL_MODEL, transport=server)
        recorded = _recorded(tmp_path / name, manifest=Manifest())
        run = _run(
            recorded.ctx,
            select_provider(config, runner=tool),
            recorded.config,
            fallback=fallback,
            ollama_max_bytes=cap,
        )
        return run, tool, server

    over, tool, server = failing_run("over", COUNTED_PROMPT_BYTES + whole - 1)
    assert server.calls == [], "the chunk is one byte over the cap"
    assert len(tool.calls) == 1 and len(tool.calls[0].stdin) == whole, "the chunk is not smaller"
    assert not over.record.analysis_obtained
    assert over.record.analysis_not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert over.record.verdict_envelopes == []
    assert {entry.reason for entry in over.verified.not_sent} == {NotSentReason.FALLBACK_OVER_CAP}
    assert over.new(FindingKind.ANALYSIS_NOT_OBTAINED)
    assert all(f.resolution is Resolution.BLOCKING for f in _high_sast(over))

    fits, tool, server = failing_run("fits", COUNTED_PROMPT_BYTES + whole)
    assert len(tool.calls) == len(server.calls) == 1
    assert server.together(0) == PROMPT_BYTES + whole
    assert fits.record.analysis_obtained


# --- no manifest (D-23) -------------------------------------------------------------------------


def test_without_a_manifest_the_model_step_and_the_gate_both_run(tmp_path: Path) -> None:
    tool = ClaudeStandIn()
    recorded = _recorded(tmp_path, manifest=None)

    run = _run(
        recorded.ctx, select_provider(_claude_config(tmp_path), runner=tool), recorded.config
    )

    assert recorded.replay.mismatches == []
    assert len(tool.calls) >= 1
    assert run.record.analysis_obtained
    assert run.record.verdict_envelopes, "the run record holds the envelopes"
    (missing,) = run.new(FindingKind.MANIFEST_MISSING)
    assert missing.resolution is Resolution.BLOCKING
    assert run.row_of(missing) == "gate.manifest-missing"
    assert run.outcome.conclusion is Conclusion.FAILURE
    assert all(f.resolution is Resolution.BLOCKING for f in _high_sast(run))


# --- ollama as the provider of the run (D-24) ----------------------------------------------------


def _no_hits(call: ToolCall) -> RunResult:
    """Well-formed output of the pinned version of each tool, with no result."""
    tool = call.argv[0]
    if call.argv[1:] == ("version",):
        return RunResult(exit_code=0, stdout=TOOL_PINS[tool].encode("ascii") + b"\n")
    targets = [arg for arg in call.argv if arg.startswith("tree/")]
    sarif: dict[str, object] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {"name": tool, "version": TOOL_PINS[tool], "rules": [{"id": "r1"}]}
                },
                "results": [],
                "properties": {"metrics": {**{t: {} for t in targets}, "_totals": {}}},
                "invocations": [{"executionSuccessful": True}],
            }
        ],
    }
    call.outputs["sarif"].write_text(json.dumps(sarif), encoding="utf-8")
    if tool == "semgrep":
        report: dict[str, object] = {
            "version": TOOL_PINS[tool],
            "results": [],
            "errors": [],
            "paths": {"scanned": targets},
        }
        call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
    return RunResult(exit_code=0)


NO_HITS = ScanConfig(runner=_no_hits, semgrep_rule_dirs=())


def _write(root: Path, files: Mapping[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _notes(name: str, lines: int) -> str:
    return "".join(f"{name} holds note {n:04d} about the signing keys\n" for n in range(lines))


def _sensitive_change(tmp_path: Path, added: Mapping[str, str]) -> ReviewContext:
    """An eligible pull request that adds text files under a sensitive path."""
    base = {"app/__init__.py": ""}
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    assert pr.installation_id is not None
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    return ReviewContext(
        pr=pr,
        manifest=Manifest.model_validate({"sensitive_paths": ["app/ser/**"]}),
        head_dir=_write(tmp_path / "head", {**base, **added}),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", base),
        changed_files=tuple(ChangedFile(path=name, status="added") for name in sorted(added)),
        allowlist=ServiceAllowlist(
            installation_ids=frozenset({pr.installation_id}),
            repository_ids=frozenset({pr.repo_id}),
            user_ids=frozenset({pr.author_id}),
        ),
        artifact_dir=artifacts,
    )


def test_with_ollama_selected_no_request_is_over_the_byte_cap(tmp_path: Path) -> None:
    added = {f"app/ser/part{n}.txt": _notes(f"part{n}", 180) for n in range(8)}
    material = sum(len(text.encode("utf-8")) for text in added.values())
    assert material > 2 * DEFAULT_OLLAMA_MAX_BYTES
    server = OllamaStandIn()
    llm = select_provider(OLLAMA_CONFIG, transport=server)
    assert (llm.provider, llm.model_id) == (Provider.OLLAMA, LOCAL_MODEL)

    run = _run(_sensitive_change(tmp_path, added), llm, NO_HITS, seed=5)

    assert len(server.calls) > 1
    for index, body in enumerate(server.calls):
        assert server.together(index) <= DEFAULT_OLLAMA_MAX_BYTES == 32_000
        assert body["model"] == LOCAL_MODEL
        assert body["options"] == {"temperature": 0, "num_ctx": NUM_CTX, "seed": 5}
        assert body["format"] == Verdict.model_json_schema()
    inputs = server.inputs()
    for text in added.values():
        for number, line in enumerate(text.splitlines(), start=1):
            holding = [sent for sent in inputs if f"\n{number}\t{line}\n" in sent]
            assert len(holding) == 1, "every line is in exactly one request"
    assert run.record.analysis_obtained
    assert len(run.record.verdict_envelopes) == len(server.calls)
    for envelope in run.record.verdict_envelopes:
        assert (envelope.provider, envelope.model_id) == (Provider.OLLAMA, LOCAL_MODEL)
        assert envelope.prompt_version == PROMPT_VERSION
    shown = [m.file for e in run.record.verdict_envelopes for m in e.given_material]
    assert sorted(shown) == sorted(added), "every file is in one request, whole"
    assert all(0 < limit <= DEFAULT_CALL_TIMEOUT_S for limit in server.timeouts)
    assert run.time.slept == []

    wide = {"app/ser/wide.txt": _notes("wide", 900), "app/ser/small.txt": _notes("small", 3)}
    assert len(wide["app/ser/wide.txt"].encode("utf-8")) > DEFAULT_OLLAMA_MAX_BYTES
    second_server = OllamaStandIn()
    second = _run(
        _sensitive_change(tmp_path / "wide", wide),
        select_provider(OLLAMA_CONFIG, transport=second_server),
        NO_HITS,
    )
    assert len(second_server.calls) == 1
    assert "wide holds note" not in second_server.inputs()[0], "no part of the file is sent"
    assert second.verified.not_sent == (
        NotSent(None, NotSentReason.FILE_OVER_LIMIT, "app/ser/wide.txt"),
    )
    assert not second.record.analysis_obtained
    assert second.record.analysis_not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED


def test_an_answer_from_a_full_context_window_leaves_the_run_not_obtained(
    tmp_path: Path,
) -> None:
    """D-24: a reply whose token counts reach the window may come from a cut prompt."""
    claim = NetNewFinding(
        cwe="CWE-639",
        cited_file="app/ser/notes.txt",
        cited_lines=LineRange(start=1, end=1),
        cited_symbol="notes",
        evidence_quote="notes holds note 0000 about the signing keys",
        rationale=REPLY_MARKER,
    )
    content = Verdict(net_new_findings=[claim]).model_dump_json()
    full = _reply(
        message={"role": "assistant", "content": content},
        prompt_eval_count=NUM_CTX - 60,
        eval_count=60,
    )
    server = OllamaStandIn(full)
    ctx = _sensitive_change(tmp_path, {"app/ser/notes.txt": _notes("notes", 3)})

    run = _run(ctx, select_provider(OLLAMA_CONFIG, transport=server), NO_HITS)

    assert len(server.calls) == 1 and run.time.slept == []
    assert not run.record.analysis_obtained
    assert run.record.analysis_not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert run.record.verdict_envelopes == [] and run.verified.envelopes == ()
    assert all(REPLY_MARKER not in text for text in run.stored())
    assert run.new(FindingKind.ANALYSIS_NOT_OBTAINED)

    under = OllamaStandIn(_reply(**{**full, "prompt_eval_count": NUM_CTX - 61}))
    kept = _run(
        _sensitive_change(tmp_path / "under", {"app/ser/notes.txt": _notes("notes", 3)}),
        select_provider(OLLAMA_CONFIG, transport=under),
        NO_HITS,
    )
    assert kept.record.analysis_obtained, "one token under the window is an answer"
    assert REPLY_MARKER in kept.record.model_dump_json()


# --- nothing of the prompt in what a run stores (D-26) -------------------------------------------


def _prompt_lines() -> list[str]:
    return [line for line in SYSTEM_PROMPT.splitlines() if line.strip()]


def _assert_nothing_of_the_prompt(run: Run, sent: Sequence[str]) -> None:
    assert run.time.drawn, "the test knows every delimiter that was drawn"
    assert len(sent) == len(run.time.drawn)
    for delimiter, text in zip(run.time.drawn, sent, strict=True):
        assert _delimiter(text) == delimiter, "and each of them was the one that was sent"
    for stored in run.stored():
        assert all(delimiter not in stored for delimiter in run.time.drawn)
        assert DIGEST_DELIMITER not in stored
        for line in _prompt_lines():
            assert line not in stored
            assert json.dumps(line)[1:-1] not in stored
            assert line[:60] not in stored


def test_the_record_the_events_and_the_summary_hold_no_prompt_text_and_no_delimiter(
    tmp_path: Path,
) -> None:
    tool = ClaudeStandIn()
    recorded = _recorded(tmp_path, manifest=Manifest())
    first = _run(
        recorded.ctx, select_provider(_claude_config(tmp_path), runner=tool), recorded.config
    )
    assert first.record.analysis_obtained and first.record.verdict_envelopes
    _assert_nothing_of_the_prompt(first, [call.text for call in tool.calls])

    added = {f"app/ser/part{n}.txt": _notes(f"part{n}", 180) for n in range(8)}
    server = OllamaStandIn()
    second = _run(
        _sensitive_change(tmp_path / "chunks", added),
        select_provider(OLLAMA_CONFIG, transport=server),
        NO_HITS,
    )
    assert len(second.time.drawn) > 1, "one delimiter for each request"
    _assert_nothing_of_the_prompt(second, server.inputs())

    failing = ClaudeStandIn(returncode=1)
    failed = _recorded(tmp_path / "failed", manifest=Manifest())
    third = _run(
        failed.ctx, select_provider(_claude_config(tmp_path), runner=failing), failed.config
    )
    assert not third.record.analysis_obtained
    _assert_nothing_of_the_prompt(third, [call.text for call in failing.calls])
