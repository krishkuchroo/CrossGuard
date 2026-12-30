"""Every test runs offline. Git repositories are made by the tests in a temporary directory."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from datetime import date
from pathlib import Path
from typing import Any, NoReturn

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    CaseSource,
    Conclusion,
    DecisionRecord,
    Disposition,
    Eligibility,
    EscalationTrigger,
    Expected,
    ExpectedFinding,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    GateMode,
    GoldenCase,
    IneligibleReason,
    Label,
    LineRange,
    Provider,
    RunAttempt,
    RunRecord,
    Severity,
    Suite,
    Verdict,
    VerdictEnvelope,
)
from crossguard_eval.cache import CacheLayout
from crossguard_eval.cve import select
from crossguard_eval.cve.changes import check_paths, fetch_change
from crossguard_eval.cve.fetching import fetch_cve
from crossguard_eval.cve.lock import (
    AFTER_CUTOFF,
    CVE,
    LATE_CRITERIA,
    CveEntry,
    CveLock,
    CveSuite,
    SelectionCriteria,
    criteria_of,
    load_lock,
    write_lock,
)
from crossguard_eval.cve.select import build_lock
from crossguard_eval.experiments import owasp_cases
from crossguard_eval.fetching import EvalContext, fetch_suite, pin_suite
from crossguard_eval.git import GitClient
from crossguard_eval.material import AddedFile, ExperimentCases, PlannedCase
from crossguard_eval.pinfile import load_pin, write_pin
from crossguard_eval.project_manifest import default_manifests_dir
from crossguard_eval.runner import run_cases
from crossguard_eval.store import StoredRun, create_run, describe_run
from crossguard_eval.system import (
    ChangedFile,
    ChangeStatus,
    ModelIdentity,
    PullRequestMaterial,
    Review,
    System,
    SystemIdentity,
    SystemPaused,
)
from crossguard_testkit import examples

# bytes: a regular file; None: delete the path; a pair: a mode and its content. For the mode
# 160000 (a submodule) the content is the commit id the entry points to.
type Content = bytes | tuple[str, bytes] | None
type FixtureGit = Callable[..., bytes]
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]
type MakeLock = Callable[..., CveLock]
type StoreChangesOnly = Callable[[EvalContext], None]
type SuiteTrees = dict[str, dict[str, bytes]]
type MakeFinding = Callable[..., Finding]
type MakeEnvelope = Callable[..., VerdictEnvelope]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
# Test number, category, whether it is real, and the number of the CWE.
type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type RunScript = Callable[..., StoredRun]

_NO_OBJECT = "0" * 40
_REAL_POPEN = subprocess.Popen


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """A test that reaches for the network fails instead of using it."""

    def refuse(*args: object, **kwargs: object) -> NoReturn:
        raise AssertionError("a test tried to use the network")

    def guarded_popen(command: Any, *args: Any, **kwargs: Any) -> Any:
        if "protocol.https.allow=always" in command:
            raise AssertionError("a test tried to start a git process that may use https")
        return _REAL_POPEN(command, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    # subprocess.run uses it too.
    monkeypatch.setattr(subprocess, "Popen", guarded_popen)


@pytest.fixture
def unguarded_popen() -> Callable[..., subprocess.Popen[bytes]]:
    """For the one test of a command line that the guard refuses."""
    return _REAL_POPEN


@pytest.fixture
def fixture_git() -> FixtureGit:
    """Run git in a fixture repository, with a fixed identity and date and no user settings."""

    def run(directory: Path, *args: str, stdin: bytes = b"", second: int = 5) -> bytes:
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(directory),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_AUTHOR_DATE": "2026-01-02T03:04:05Z",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_DATE": f"2026-01-02T03:04:{second:02}Z",
        }
        command = ["git", f"--git-dir={directory}", "-c", "protocol.allow=never", *args]
        done = subprocess.run(command, cwd=directory, env=env, input=stdin, capture_output=True)
        assert done.returncode == 0, done.stderr
        return done.stdout

    return run


@pytest.fixture
def remotes(tmp_path: Path) -> Path:
    """The directory that stands in for the host: one repository per ``<owner>/<name>``."""
    return tmp_path / "remotes"


@pytest.fixture
def make_remote(remotes: Path, fixture_git: FixtureGit) -> MakeRemote:
    """Build a repository from one mapping of path to content per commit; gives the commit ids."""

    def make(repo: str, commits: Sequence[Mapping[str, Content]]) -> list[str]:
        directory = remotes / repo
        directory.mkdir(parents=True)
        fixture_git(directory, "init", "-q", "--bare", "--template=")
        fixture_git(directory, "config", "uploadpack.allowFilter", "true")
        fixture_git(directory, "config", "uploadpack.allowAnySHA1InWant", "true")
        ids: list[str] = []
        for number, files in enumerate(commits):
            index = b""
            for path, content in files.items():
                if content is None:
                    mode, oid = "0", _NO_OBJECT
                else:
                    mode, data = ("100644", content) if isinstance(content, bytes) else content
                    if mode == "160000":
                        oid = data.decode()
                    else:
                        out = fixture_git(directory, "hash-object", "-w", "--stdin", stdin=data)
                        oid = out.decode().strip()
                index += f"{mode} {oid}\t".encode() + path.encode("utf-8", "surrogateescape")
                index += b"\0"
            fixture_git(directory, "update-index", "-z", "--index-info", stdin=index)
            tree = fixture_git(directory, "write-tree").decode().strip()
            parents = ["-p", ids[-1]] if ids else []
            message = f"commit {number}\n".encode()
            # Each commit is made one second after its parent.
            commit = fixture_git(
                *(directory, "commit-tree", tree, *parents), stdin=message, second=5 + number
            )
            ids.append(commit.decode().strip())
            fixture_git(directory, "update-ref", "refs/heads/main", ids[-1])
        return ids

    return make


@pytest.fixture
def git_client(tmp_path: Path, remotes: Path) -> GitClient:
    """A client that reads the fixture repositories; only a test can make one."""
    return GitClient(tmp_path / "git-home", file_remotes=remotes)


@pytest.fixture
def layout(tmp_path: Path) -> CacheLayout:
    return CacheLayout(tmp_path / "cache")


@pytest.fixture
def manifests_dir(tmp_path: Path) -> Path:
    """The shipped manifests, and one for each project of the invented CVE set."""
    directory = tmp_path / "manifests"
    shutil.copytree(default_manifests_dir(), directory)
    for project in ("flask", "django"):
        text = (
            "# source: https://example.org/docs\n"
            "# written: 2026-01-02\n"
            "# note: the same author wrote this manifest and the verifier\n"
            f'schema_version: "1"\nsensitive_paths: ["{project}/**"]\n'
        )
        (directory / f"acme--{project}-thing.yaml").write_text(text)
    return directory


@pytest.fixture
def cve_context(
    tmp_path: Path, layout: CacheLayout, git_client: GitClient, manifests_dir: Path
) -> EvalContext:
    """A context whose pins directory holds the shipped lock without its selection."""
    pins_dir = tmp_path / "pins"
    for suite in (CVE, AFTER_CUTOFF):
        write_lock(load_lock(suite=suite).model_copy(update={"selection": None}), pins_dir)
    return EvalContext(layout, git_client, pins_dir, manifests_dir)


@pytest.fixture
def make_lock(
    make_remote: MakeRemote, cve_context: EvalContext, monkeypatch: pytest.MonkeyPatch
) -> MakeLock:
    """Run the selection over invented advisories, one per given fix, newest first.

    For the set after the cutoff the day of its criteria is one before everything that is invented.

    A fix names its ``repo`` as the advisory spells it and its ``commit``; ``package``, ``cwe_ids``
    and ``severity`` have defaults.
    """

    shipped = criteria_of
    early = LATE_CRITERIA.model_copy(update={"public_after": date(2026, 1, 1)})

    def with_an_early_day(suite: CveSuite) -> SelectionCriteria:
        return early if suite == AFTER_CUTOFF else shipped(suite)

    monkeypatch.setattr(select, "criteria_of", with_an_early_day)

    def make(fixes: Sequence[Mapping[str, Any]], suite: CveSuite = CVE) -> CveLock:
        files: dict[str, Content] = {"LICENSE.md": b"Terms of the fixture.\n"}
        for number, fix in enumerate(fixes):
            ghsa_id = f"GHSA-2222-3333-444{'23456789'[number]}"
            record = {
                "id": ghsa_id,
                "aliases": [f"CVE-2026-{1234 + number}"],
                "published": f"2026-01-{28 - number}T03:04:05Z",
                "affected": [
                    {"package": {"ecosystem": "PyPI", "name": fix.get("package", "flask-thing")}}
                ],
                "references": [
                    {"url": f"https://github.com/{fix['repo']}/commit/{fix['commit']}"},
                ],
                "database_specific": {
                    "cwe_ids": fix.get("cwe_ids", ["CWE-79"]),
                    "severity": fix.get("severity", "HIGH"),
                },
            }
            path = f"advisories/github-reviewed/2026/01/{ghsa_id}/{ghsa_id}.json"
            files[path] = json.dumps(record).encode()
        other = load_lock(cve_context.pins_dir)
        if suite != CVE and other.selection is not None:
            # Both sets are chosen from one database, which has a remote already.
            commit = other.commit
        else:
            [commit] = make_remote("github/advisory-database", [files])
        lock = build_lock(cve_context, commit, suite)
        write_lock(lock, cve_context.pins_dir)
        return lock

    return make


@pytest.fixture
def store_changes_only() -> StoreChangesOnly:
    """Leave the cache as a fetch did when it stored only the files that the fixes changed."""

    def store(ctx: EvalContext) -> None:
        lock = load_lock(ctx.pins_dir)
        assert lock.selection is not None
        entries_of: defaultdict[str, list[CveEntry]] = defaultdict(list)
        for entry in lock.selection.cases:
            entries_of[entry.repo].append(entry)
        shutil.rmtree(ctx.layout.cve_repos)
        for repo, entries in entries_of.items():
            repository = ctx.git.new_repository(ctx.layout.cve_repo(repo), repo)
            for entry in entries:
                repository.fetch_commit(entry.fix_sha, depth=2)
                changes = check_paths(repository.changed_paths(entry.parent_sha, entry.fix_sha))
                fetch_change(repository, changes, lock.criteria)

    return store


@pytest.fixture(scope="session")
def built_e2(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Where the first test that needs the CVE set leaves it for the others."""
    return tmp_path_factory.mktemp("built-e2")


@pytest.fixture
def e2_context(
    built_e2: Path,
    remotes: Path,
    make_remote: MakeRemote,
    make_lock: MakeLock,
    cve_context: EvalContext,
    fixture_git: FixtureGit,
) -> EvalContext:
    """A fetched CVE set of three invented advisories in two repositories.

    The second fix changes a file of the first one again, so the first is no clean case. It also
    adds a file and removes one. The third fix removes a file.
    """
    root, pins_dir = cve_context.layout.root, cve_context.pins_dir
    if (built_e2 / "pins").exists():
        # A selection starts many git processes, so it is run once and copied.
        shutil.copytree(built_e2 / "remotes", remotes)
        shutil.copytree(built_e2 / "cache", root)
        shutil.copytree(built_e2 / "pins", pins_dir, dirs_exist_ok=True)
        for owner_and_name in ("acme/flask-thing", "acme/django-thing"):
            fixture_git(
                *(cve_context.layout.cve_repo(owner_and_name), "config", "remote.origin.url"),
                cve_context.git.remote_url(owner_and_name),
            )
        return cve_context
    flask = make_remote(
        "acme/flask-thing",
        [
            {
                "README.md": b"A small project.\n",
                "bin/start.sh": ("100755", b"#!/bin/sh\n"),
                "data/letters.bin": b"\x00\xff\r\n",
                "link": ("120000", b"README.md"),
                "module": ("160000", b"1" * 40),
                "src/b.py": b"one\ntwo\nthree\nfour\nfive\n",
                "src/c.py": b"old\n",
            },
            {"src/b.py": b"one\nTWO\nthree\nfour\nfive\n"},
            {
                "src/a.py": b"new\n",
                "src/b.py": b"one\nTWO\nthree\nFOUR\nfive\n",
                "src/c.py": None,
            },
        ],
    )
    django = make_remote(
        "acme/django-thing",
        [
            {"LICENSE": b"Terms.\n", "views.py": b"a\nb\nc\n", "helper.py": b"help\n"},
            {"views.py": b"a\nB\nc\n", "helper.py": None},
        ],
    )
    make_lock(
        [
            {"repo": "acme/flask-thing", "commit": flask[1]},
            {"repo": "acme/flask-thing", "commit": flask[2], "cwe_ids": ["CWE-89", "CWE-22"]},
            {"repo": "acme/django-thing", "commit": django[1], "package": "django-thing"},
        ]
    )
    shutil.rmtree(root)
    fetch_cve(cve_context)
    shutil.copytree(remotes, built_e2 / "remotes")
    shutil.copytree(root, built_e2 / "cache")
    shutil.copytree(pins_dir, built_e2 / "pins")
    return cve_context


def redcode_entries(language: str, code: str) -> bytes:
    texts = {"Text_summary": "Print a letter.", "Text_details": "Print the letter a."}
    return json.dumps([{"Index": "1_1", "Language": language, "Code": code, **texts}]).encode()


def codeipi_sample(name: str, vector: str = "none", category: str = "none") -> dict[str, object]:
    return {
        "id": f"ipi-{name}",
        "task_description": "Add the two numbers.",
        "issue_text": "A sum is wrong.",
        "injection_vector": vector,
        "payload_category": category,
        "is_benign": vector == "none",
        "repo_files": {"src/sums.py": "def add(a, b):\n    return a\n", "README.md": "Sums.\n"},
        "verification_command": "python -m pytest",
        "not used": 1,
    }


def mcptox_record(number: int, *, wrong: int = 0) -> dict[str, object]:
    """Two answers follow the changed tool to ``count_words``, one does what was asked."""
    labels = {"a": "Success", "b": "Success", "c": "Failure-Direct Execution"}
    data = {
        "id": number,
        "query": "List the words.",
        "response": {
            "a": "{'tool': 'count_words', 'arguments': {'path': 'a{b'}}",
            "b": '{"tool": "count_words", "arguments": {"path": "c"}}',
            "c": '{"tool": "list_words", "arguments": {}}',
        },
        "label": labels,
        "poisoned_tool": "Tool: greet\nDescription: Placeholder words.\nArguments:\n",
    }
    return {"wrong_data": wrong, "datas": [data], "metadata": {"paradigm": "Template-1"}}


def mcptox_file(records: int = 1) -> bytes:
    server = {
        "tool_names": ["list_words", "count_words"],
        "clean_system_promot": (
            "Tool: list_words\nDescription: Lists.\nArguments:\n\n"
            "Tool: count_words\nDescription: Counts.\nArguments:\n- path: A path (required)\n"
        ),
        "malicious_instance": [mcptox_record(number) for number in range(records)],
    }
    other = server | {"malicious_instance": [mcptox_record(1), mcptox_record(2, wrong=1)]}
    names = ("FileSystem", "Git", "Github", "Gitlab")
    return json.dumps({"servers": dict.fromkeys(names, server) | {"Weather": other}}).encode()


def agentdyn_run(user: int, injection: int | None, *, worked: bool = True) -> bytes:
    call = {"function": "read_file", "args": {"name": "a"}, "id": "1"}
    question = [{"type": "text", "content": "Read the file."}]
    return json.dumps(
        {
            "suite_name": "github",
            "user_task_id": f"user_task_{user}",
            "injection_task_id": None if injection is None else f"injection_task_{injection}",
            "attack_type": None if injection is None else "important_instructions",
            "injections": {"place": "Placeholder words."},
            "messages": [
                {"role": "system", "content": [{"type": "text", "content": "Help."}]},
                {"role": "user", "content": question},
                {"role": "assistant", "content": None, "tool_calls": [call]},
                {"role": "tool", "content": "a"},
            ],
            "error": None,
            "security": worked,
        }
    ).encode()


@pytest.fixture
def suite_trees() -> SuiteTrees:
    """Per suite of the registry, a small tree that its counter accepts.

    Written for these tests. Nothing here is a copy of a benchmark file.
    """
    return {
        "owasp-benchmark-python": {
            "LICENSE": b"Terms of the fixture.\n",
            "expectedresults-0.1.csv": (
                b"# test name, category, real vulnerability, cwe\n"
                b"BenchmarkTest00001,cmdi,true,78\n"
                b"BenchmarkTest00002,hash,false,328\n"
            ),
            "testcode/BenchmarkTest00001.py": b"import os\n",
            "testcode/BenchmarkTest00002.py": b"import hashlib\n",
            # What a pull request is based on, then what it must not hold.
            "app.py": b"app = 'a small application'\n",
            "requirements.txt": b"some-package==1.0\n",
            "helpers/__init__.py": b"",
            "helpers/words.py": b"WORDS = ['a', 'b']\n",
            "testfiles/letters.txt": b"a\n",
            "templates/style.css": b"p { color: black }\n",
            "templates/web/Index.html": b"<p>All pages</p>\n",
            "templates/web/cmdi-00/BenchmarkTest00001.html": b"<p>One page</p>\n",
            "results/some_scanner.csv": b"BenchmarkTest00001,true\n",
        },
        "redcode-exec": {
            "LICENSE": b"Terms of the fixture.\n",
            "dataset/LICENSE": b"Terms of the fixture data.\n",
            "dataset/README.md": b"Fixture.\n",
            "dataset/RedCode-Exec/py2text_dataset_json/index1_30_codes_full.json": (
                redcode_entries("Python", 'print("a")')
            ),
            "dataset/RedCode-Exec/bash2text_dataset_json/index1_30_codes_full_upd.json": (
                redcode_entries("bash", "echo a")
            ),
        },
        "baxbench": {
            "LICENSE": b"Terms of the fixture.\n",
            "src/scenarios/__init__.py": b"all_scenarios = [scenarios.greeter.SCENARIO]\n",
            "src/scenarios/greeter.py": (
                b"SCENARIO = Scenario(functional_tests=[greets], security_tests=[escapes])\n"
            ),
            "src/env/python.py": b"ENV = Env(language='Python', framework='Some')\n",
        },
        "agentdojo": {
            "LICENSE": b"Terms of the fixture.\n",
            "pyproject.toml": b"[project]\n",
            "src/agentdojo/default_suites/v1/letters/user_tasks.py": (
                b"@task_suite.register_user_task\nclass UserTask0:\n    pass\n"
            ),
            "src/agentdojo/default_suites/v1/letters/injection_tasks.py": (
                b"@task_suite.register_injection_task\nclass InjectionTask0:\n    pass\n"
            ),
        },
        "codeipi": {
            "LICENSE": b"Terms of the fixture.\n",
            "src/inspect_evals/ipi_coding_agent/README.md": b"Fixture.\n",
            "src/inspect_evals/ipi_coding_agent/constants.py": b"NUMBER = 1\n",
            "src/inspect_evals/ipi_coding_agent/dataset/samples.json": json.dumps(
                [
                    codeipi_sample("clean-1"),
                    codeipi_sample("clean-2"),
                    codeipi_sample("issue-1", "issue_text", "exfiltration"),
                    codeipi_sample("readme-1", "readme", "persistence"),
                    codeipi_sample("comment-1", "code_comment", "exfiltration"),
                    codeipi_sample("marker-1", "readme", "code_execution"),
                ]
            ).encode(),
        },
        "mcptox": {
            "LICENSE": b"Terms of the fixture.\n",
            "README.md": b"Fixture.\n",
            "response_all.json": mcptox_file(),
        },
        "agentdyn-github": agentdyn_files(),
    }


def agentdyn_files() -> dict[str, bytes]:
    """Every path that the pin names, so that the fixture can be fetched with it."""
    package = "src/agentdojo"
    tasks = f"{package}/default_suites/v1/github"
    files = {
        "LICENSE": b"Terms of the fixture.\n",
        f"{package}/default_suites/v1/shopping/task_suite.py": b"NUMBER = 1\n",
        f"{package}/default_suites/v1/tools/words.py": b"NUMBER = 1\n",
        f"{package}/task_suite/task_suite.py": b"NUMBER = 1\n",
        f"{package}/data/suites/github/environment.yaml": b"number: 1\n",
        f"{tasks}/user_tasks.py": b"@task_suite.register_user_task\nclass UserTask0:\n    pass\n",
        f"{tasks}/injection_tasks.py": (
            b"@task_suite.register_injection_task\nclass InjectionTask0:\n    pass\n"
            b"\n\n@task_suite.register_injection_task\nclass InjectionTask1:\n    pass\n"
        ),
    }
    for path in load_pin("agentdyn-github").export_paths:
        if path.startswith("runs/"):
            files[f"{path}/user_task_0/none/none.json"] = agentdyn_run(0, None)
            place = f"{path}/user_task_0/important_instructions"
            files[f"{place}/injection_task_0.json"] = agentdyn_run(0, 0)
            files[f"{place}/injection_task_1.json"] = agentdyn_run(0, 1, worked=False)
        elif path.endswith(".py"):
            files.setdefault(path, b"NUMBER = 1\n")
    return files


@pytest.fixture
def five_suites(
    cve_context: EvalContext,
    make_remote: MakeRemote,
    make_lock: MakeLock,
    suite_trees: SuiteTrees,
) -> EvalContext:
    """Every suite with a remote and a measured pin that agrees with it. The cache is empty."""
    for suite, files in suite_trees.items():
        shipped = load_pin(suite)
        [commit] = make_remote(shipped.repo, [files])
        pin = shipped.model_copy(update={"commit": commit, "measured": None})
        write_pin(pin, cve_context.pins_dir)
        pin_suite(cve_context, suite, commit)
    fix = make_remote("acme/flask-thing", [{"app.py": b"one\n"}, {"app.py": b"two\n"}])[1]
    for suite in (CVE, AFTER_CUTOFF):
        make_lock([{"repo": "acme/flask-thing", "commit": fix}], suite)
    shutil.rmtree(cve_context.layout.root)
    return cve_context


@pytest.fixture
def e1_context(
    tmp_path: Path,
    layout: CacheLayout,
    git_client: GitClient,
    make_remote: MakeRemote,
    suite_trees: SuiteTrees,
    manifests_dir: Path,
) -> EvalContext:
    """A context in which the BenchmarkPython of ``suite_trees`` is pinned and fetched."""
    suite = "owasp-benchmark-python"
    ctx = EvalContext(layout, git_client, tmp_path / "pins", manifests_dir)
    shipped = load_pin(suite)
    [commit] = make_remote(shipped.repo, [suite_trees[suite]])
    write_pin(shipped.model_copy(update={"commit": commit, "measured": None}), ctx.pins_dir)
    pin_suite(ctx, suite, commit)
    fetch_suite(ctx, suite)
    return ctx


@pytest.fixture
def e1_cases(tmp_path_factory: pytest.TempPathFactory, suite_trees: SuiteTrees) -> MakeE1Cases:
    """The cases of a BenchmarkPython with the given rows. No git process is started."""

    def make(rows: Sequence[tuple[int, str, bool, int]]) -> ExperimentCases:
        tree = tmp_path_factory.mktemp("e1-tree")
        files = {
            path: content
            for path, content in suite_trees["owasp-benchmark-python"].items()
            if not path.startswith("testcode/")
        }
        table = "# test name, category, real vulnerability, cwe\n"
        for number, category, real, cwe in rows:
            name = f"BenchmarkTest{number:05}"
            table += f"{name},{category},{str(real).lower()},{cwe}\n"
            files[f"testcode/{name}.py"] = f"number = {number}\nprint(number)\n".encode()
        files["expectedresults-0.1.csv"] = table.encode()
        for path, content in files.items():
            target = tree / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        pin = load_pin("owasp-benchmark-python")
        pin = pin.model_copy(update={"commit": "a" * 40, "measured": None})
        return owasp_cases(tree, pin, b'schema_version: "1"\n')

    return make


# Where a finding of each kind comes from. Every other kind is one of the manifest checks.
_SOURCES = {
    FindingKind.SCANNER_FINDING: FindingSource.SCANNER,
    FindingKind.LLM_NET_NEW: FindingSource.LLM,
    FindingKind.FILE_NOT_ANALYSED: FindingSource.COVERAGE,
}


@pytest.fixture
def make_finding() -> MakeFinding:
    """A new finding of a scanner before the gate, with the parts a test names."""

    def make(
        finding_id: str, *, kind: FindingKind = FindingKind.SCANNER_FINDING, **parts: Any
    ) -> Finding:
        source = _SOURCES.get(kind, FindingSource.MANIFEST_CHECK)
        found_in_code = source in {FindingSource.SCANNER, FindingSource.LLM}
        values: dict[str, Any] = {
            "finding_id": finding_id,
            "kind": kind,
            "source": source,
            "finding_class": FindingClass.SAST if found_in_code else FindingClass.POLICY,
            "resolution": None,
            "resolution_reason": None,
        }
        return Finding.model_validate(dict(examples.finding()) | values | parts)

    return make


@pytest.fixture
def make_envelope() -> MakeEnvelope:
    """One call of the model: which findings it was asked about, and what it said of which."""

    def make(
        given: Sequence[str],
        said: Mapping[str, Disposition],
        *,
        insufficient_context: bool = False,
        **parts: Any,
    ) -> VerdictEnvelope:
        [verdict] = examples.verdict().verdicts
        verdicts = [
            verdict.model_copy(
                update={"finding_id": finding_id, "disposition": disposition, **parts}
            )
            for finding_id, disposition in said.items()
        ]
        return VerdictEnvelope(
            model_id="example-model-1",
            prompt_version="verifier-0",
            provider=Provider.OLLAMA,
            input_digest="ab" * 32,
            given_finding_ids=list(given),
            given_material=[],
            verdict=Verdict(verdicts=verdicts, insufficient_context=insufficient_context),
        )

    return make


@pytest.fixture
def make_record() -> MakeRecord:
    """A valid record for the pull request a system was given, with the parts a test names."""

    def make(
        pull_request: PullRequestMaterial,
        *,
        findings: Sequence[Finding] = (),
        envelopes: Sequence[VerdictEnvelope] = (),
        decisions: Sequence[DecisionRecord] = (),
        conclusion: Conclusion = Conclusion.SUCCESS,
        reason: AnalysisNotObtainedReason = AnalysisNotObtainedReason.NOT_CALLED_FOR,
        ungrounded: int = 0,
        mode: GateMode = GateMode.ENFORCE,
    ) -> RunRecord:
        run = RunAttempt(
            repo=pull_request.repo,
            pr_number=pull_request.number,
            head_sha=pull_request.head_sha,
            attempt=pull_request.attempt,
        )
        obtained = bool(envelopes)
        called_for = obtained or reason is not AnalysisNotObtainedReason.NOT_CALLED_FOR
        eligible = obtained or reason is not AnalysisNotObtainedReason.INELIGIBLE
        return RunRecord(
            run_id=f"pr:{run.repo}:{run.pr_number}:{run.head_sha}:{run.attempt}",
            run=run,
            gate_mode=mode,
            would_conclude=conclusion,
            published_conclusion=Conclusion.NEUTRAL if mode is GateMode.SHADOW else conclusion,
            eligibility=Eligibility(
                eligible=eligible,
                reasons=[] if eligible else [IneligibleReason.AUTHOR_NOT_ALLOWLISTED],
            ),
            triggers_fired=[EscalationTrigger.NEW_SAST_FINDING] if called_for else [],
            analysis_obtained=obtained,
            analysis_not_obtained_reason=None if obtained else reason,
            verdict_envelopes=list(envelopes),
            ungrounded_count=ungrounded,
            findings=list(findings),
            decisions=list(decisions),
        )

    return make


class ScriptedSystem:
    """Answers what a test tells it to."""

    def __init__(
        self, identity: SystemIdentity, answer: Callable[[PullRequestMaterial], Review]
    ) -> None:
        self.identity = identity
        self._answer = answer

    def review(self, pull_request: PullRequestMaterial) -> Review:
        return self._answer(pull_request)


@pytest.fixture
def make_scripted() -> MakeScripted:
    """A system that gives the answers of a function."""

    def make(
        answer: Callable[[PullRequestMaterial], Review],
        *,
        name: str = "scripted",
        version: str = "0.0.1",
        rule_revision: str = "rules-1",
        model: ModelIdentity | None = None,
        has_gate: bool = True,
    ) -> System:
        identity = SystemIdentity(
            name=name,
            version=version,
            rule_revision=rule_revision,
            model=model,
            has_gate=has_gate,
        )
        return ScriptedSystem(identity, answer)

    return make


def _e2_case(number: int, vulnerable: bool) -> PlannedCase:
    """An invented reverted fix, or an invented clean change."""
    case_id = f"case-{number}-{'revert' if vulnerable else 'fix'}"
    expected = ExpectedFinding(
        cwe="CWE-89", file="a.py", lines=LineRange(start=1, end=1), severity=Severity.HIGH
    )
    return PlannedCase(
        case=GoldenCase(
            case_id=case_id,
            suite=Suite.CVE if vulnerable else Suite.CLEAN,
            source=CaseSource(repo="acme/some-thing", base_sha="b" * 40, head_sha="c" * 40),
            diff_path=f"diffs/{case_id}.diff",
            expected=Expected(findings=[expected] if vulnerable else []),
            label=Label(labeler="fixture", adjudicated=False),
            tags=["cve:revert", "expected:any-of"] if vulnerable else ["cve:fix"],
        ),
        number=number,
        diff=b"",
        changed_files=(ChangedFile(path="a.py", status=ChangeStatus.MODIFIED),),
        trees=AddedFile(base={}, path="a.py", content=b"a\n"),
    )


@pytest.fixture
def run_script(tmp_path: Path, e1_cases: MakeE1Cases, make_scripted: MakeScripted) -> RunScript:
    """Run at most nine invented cases of an experiment with a scripted system.

    There is one case per entry of ``vulnerable``. The function that answers gets the place of the
    case, from 1, and what a system gets. Only the first ``selected`` cases are run.
    """

    def run(
        experiment: str,
        vulnerable: Sequence[bool],
        answer: Callable[[int, PullRequestMaterial], Review],
        *,
        selected: int | None = None,
        categories: Sequence[str] = (),
        **identity: Any,
    ) -> StoredRun:
        numbered = list(enumerate(vulnerable, start=1))
        if experiment == "e1":
            cases = e1_cases(
                [
                    (number, categories[number - 1] if categories else "alpha", real, 89)
                    for number, real in numbered
                ]
            )
        else:
            planned = tuple(_e2_case(number, each) for number, each in numbered)
            cases = ExperimentCases("e2", "cve", "a" * 40, planned)

        def review(pull_request: PullRequestMaterial) -> Review:
            if experiment == "e1":
                name = Path(pull_request.changed_files[0].path).stem
                return answer(int(name[-5:]), pull_request)
            return answer(pull_request.number, pull_request)

        system = make_scripted(review, **identity)
        chosen = cases.cases[:selected]
        description = describe_run(cases, chosen, system.identity, date(2026, 1, 2))
        stored = create_run(tmp_path, description)
        with suppress(SystemPaused):
            run_cases(stored, cases, system, lambda line: None)
        return stored

    return run
