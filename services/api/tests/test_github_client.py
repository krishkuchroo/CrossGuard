"""GitHubAppClient and AppAuth against httpx.MockTransport. No network, no real key."""

from __future__ import annotations

import ast
import io
import json
import re
import secrets
import tarfile
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import crossguard_api.github_auth as auth_module
import crossguard_api.github_client as client_module
from crossguard_api.github_auth import AppAuth
from crossguard_api.github_client import GitHubAppClient, build_http_client
from crossguard_api.github_port import (
    NO_REPOSITORY,
    GitHubError,
    Refusal,
    ReviewRefusedError,
)
from crossguard_api.tarball import git_blob_id
from crossguard_contracts import Conclusion
from crossguard_ops import names
from crossguard_pipeline import EntryPoint, PullRequestLocator, PullRequestRef

API = "https://api.github.com"
REPO = "example-org/acme-ledger"
APP_ID = 4242
INSTALLATION = 55
SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40

Responder = Callable[[httpx.Request], httpx.Response]


def _json(body: object, status: int = 200, headers: Mapping[str, str] | None = None) -> Responder:
    def respond(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=body, headers=dict(headers or {}))

    return respond


def _status(status: int) -> Responder:
    def respond(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, text="boom")

    return respond


class Server:
    """Routes by method and path; each route answers its queue in order, the last one repeats."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self._routes: dict[tuple[str, str], list[Responder]] = {}

    def on(self, method: str, path: str, *responders: Responder) -> None:
        self._routes[(method, path)] = list(responders)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        queue = self._routes.get((request.method, request.url.path))
        if not queue:
            return httpx.Response(404, json={"message": "no route"})
        responder = queue.pop(0) if len(queue) > 1 else queue[0]
        return responder(request)

    def count(self, method: str, path: str) -> int:
        return sum(1 for r in self.requests if (r.method, r.url.path) == (method, path))

    def bodies(self, method: str, path: str) -> list[dict[str, Any]]:
        return [
            json.loads(r.content) for r in self.requests if (r.method, r.url.path) == (method, path)
        ]


@pytest.fixture(scope="module")
def pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


@pytest.fixture(scope="module")
def public_pem(pem: bytes) -> bytes:
    key = serialization.load_pem_private_key(pem, password=None)
    assert isinstance(key, rsa.RSAPrivateKey)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _token() -> str:
    return "".join(["gh", "s_", secrets.token_hex(16)])


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Rig:
    def __init__(self, pem: bytes) -> None:
        self.server = Server()
        self.now = 1_800_000_000.0
        self.token = _token()
        self.sleeps: list[float] = []
        http = build_http_client(API, transport=httpx.MockTransport(self.server.handle))
        self.observed: list[tuple[str, str, str]] = []
        self.auth = AppAuth(APP_ID, pem, http, clock=lambda: self.now, observe=self.observe)
        self.client = GitHubAppClient(
            self.auth,
            http,
            app_id=APP_ID,
            sleep=lambda s: self.sleeps.append(s),
            observe=self.observe,
        )
        self.server.on("GET", f"/repos/{REPO}/installation", _json({"id": INSTALLATION}))
        self.server.on(
            "POST",
            f"/app/installations/{INSTALLATION}/access_tokens",
            lambda _r: httpx.Response(
                201, json={"token": self.token, "expires_at": _iso(self.now + 3600)}
            ),
        )

    def observe(self, method: str, endpoint: str, outcome: str) -> None:
        self.observed.append((method, endpoint, outcome))


@pytest.fixture
def rig(pem: bytes) -> Rig:
    return Rig(pem)


def _pr(**changes: object) -> PullRequestRef:
    base: dict[str, Any] = {
        "repo": REPO,
        "repo_id": 7001,
        "pr_number": 12,
        "head_sha": SHA_A,
        "base_sha": SHA_B,
        "base_ref": "main",
        "head_repo_id": 7001,
        "author_id": 111,
        "installation_id": INSTALLATION,
    }
    base.update(changes)
    return PullRequestRef(**base)


# ---------------------------------------------------------------- auth


def test_app_jwt_claims_decode_with_the_public_key(pem: bytes, public_pem: bytes) -> None:
    auth = AppAuth(APP_ID, pem, build_http_client(API))
    now = time.time()
    claims = jwt.decode(auth.app_jwt(), public_pem, algorithms=["RS256"])
    assert claims["iss"] == str(APP_ID)
    assert abs(claims["iat"] - (now - 60)) <= 5
    assert 0 < claims["exp"] - claims["iat"] <= 600


def test_installation_token_is_cached_until_sixty_seconds_before_expiry(rig: Rig) -> None:
    path = f"/app/installations/{INSTALLATION}/access_tokens"
    assert rig.auth.installation_token(INSTALLATION) == rig.token
    assert rig.auth.installation_token(INSTALLATION) == rig.token
    assert rig.server.count("POST", path) == 1
    rig.now += 3600 - 61  # one second before the refresh margin
    rig.auth.installation_token(INSTALLATION)
    assert rig.server.count("POST", path) == 1
    rig.now += 2  # inside the margin
    rig.auth.installation_token(INSTALLATION)
    assert rig.server.count("POST", path) == 2


def test_token_exchange_uses_the_app_jwt_and_installation_calls_use_the_token(
    rig: Rig, public_pem: bytes
) -> None:
    rig.server.on("GET", f"/repos/{REPO}", _json({"id": 7001, "default_branch": "main"}))
    assert rig.client.default_branch(REPO) == "main"
    by_path = {r.url.path: r for r in rig.server.requests}
    install = by_path[f"/repos/{REPO}/installation"]
    scheme, _, app_token = install.headers["Authorization"].partition(" ")
    assert scheme == "Bearer"
    claims = jwt.decode(
        app_token,
        public_pem,
        algorithms=["RS256"],
        options={"verify_exp": False, "verify_iat": False},
    )
    assert claims["iss"] == str(APP_ID)
    assert by_path[f"/repos/{REPO}"].headers["Authorization"] == f"Bearer {rig.token}"


def test_a_failed_exchange_raises_without_the_reply(rig: Rig) -> None:
    rig.server.on(
        "POST",
        f"/app/installations/{INSTALLATION}/access_tokens",
        lambda _r: httpx.Response(401, text=rig.token),
    )
    with pytest.raises(GitHubError) as caught:
        rig.auth.installation_token(INSTALLATION)
    assert rig.token not in str(caught.value)
    assert "401" in str(caught.value)


# ---------------------------------------------------------------- check runs


def test_check_run_request_shapes(rig: Rig) -> None:
    rig.server.on("POST", f"/repos/{REPO}/check-runs", _json({"id": 901}, 201))
    rig.server.on("PATCH", f"/repos/{REPO}/check-runs/901", _json({"id": 901}))
    check_run_id = rig.client.create_check_run(_pr(), "CrossGuard")
    assert check_run_id == 901
    assert rig.server.bodies("POST", f"/repos/{REPO}/check-runs") == [
        {
            "name": "CrossGuard",
            "head_sha": SHA_A,
            "status": "in_progress",
            "external_id": _pr().run_id,
        }
    ]
    rig.client.conclude_check_run(901, Conclusion.FAILURE, "two findings")
    rig.client.abort_check_run(901, "timed_out", "ran out of time")
    first, second = rig.server.bodies("PATCH", f"/repos/{REPO}/check-runs/901")
    assert first == {
        "status": "completed",
        "conclusion": "failure",
        "output": {"title": "CrossGuard: failure", "summary": "two findings"},
    }
    assert second["conclusion"] == "timed_out"
    assert second["output"]["title"] == "CrossGuard: timed_out"


def test_an_unknown_check_run_id_raises_before_any_request(rig: Rig) -> None:
    with pytest.raises(GitHubError):
        rig.client.conclude_check_run(5, Conclusion.SUCCESS, "ok")
    assert rig.server.requests == []


def test_check_runs_keeps_only_this_apps_runs_and_remembers_them(rig: Rig) -> None:
    runs = {
        "check_runs": [
            {
                "id": 1,
                "status": "in_progress",
                "conclusion": None,
                "external_id": "pr:example-org/acme-ledger:12:" + "a" * 40 + ":2",
                "app": {"id": APP_ID},
            },
            {"id": 2, "status": "completed", "conclusion": "success", "app": {"id": 999}},
            {"id": 3, "status": "completed", "conclusion": "failure", "app": {"id": APP_ID}},
        ]
    }
    rig.server.on("GET", f"/repos/{REPO}/commits/{SHA_A}/check-runs", _json(runs))
    rig.server.on("PATCH", f"/repos/{REPO}/check-runs/1", _json({}))
    found = rig.client.check_runs(REPO, SHA_A, "CrossGuard")
    assert [(r.check_run_id, r.status, r.conclusion, r.external_id) for r in found] == [
        (1, "in_progress", None, "pr:example-org/acme-ledger:12:" + "a" * 40 + ":2"),
        (3, "completed", "failure", None),  # a run without an external_id reads as None
    ]
    query = rig.server.requests[-1].url.params
    assert query["check_name"] == "CrossGuard"
    assert query["per_page"] == "100"
    assert "filter" not in query  # the default listing is the latest run per name
    rig.client.check_runs(REPO, SHA_A, "CrossGuard", all_runs=True)
    assert rig.server.requests[-1].url.params["filter"] == "all"
    rig.client.abort_check_run(1, "cancelled", "stale")  # the id is known from check_runs
    assert rig.server.count("PATCH", f"/repos/{REPO}/check-runs/1") == 1


# ---------------------------------------------------------------- eligibility


def _eligibility_routes(rig: Rig, collaborator_pages: list[Responder]) -> None:
    rig.server.on(
        "GET",
        f"/repos/{REPO}/pulls/12",
        _json(
            {
                "number": 12,
                "user": {"id": 222},
                "head": {"sha": SHA_A, "repo": {"id": 8002}},
                "base": {"sha": SHA_B, "ref": "main", "repo": {"id": 7001}},
            }
        ),
    )
    rig.server.on("GET", f"/repos/{REPO}", _json({"id": 7001, "default_branch": "main"}))
    rig.server.on("GET", f"/repos/{REPO}/collaborators", *collaborator_pages)


def _page(ids: list[int], next_page: int | None = None) -> Responder:
    headers: dict[str, str] = {}
    if next_page is not None:
        url = f"{API}/repos/{REPO}/collaborators?page={next_page}&per_page=100"
        headers["Link"] = f'<{url}>; rel="next"'
    return _json([{"id": i} for i in ids], headers=headers)


def test_eligibility_facts_come_from_the_api_not_the_webhook_ref(rig: Rig) -> None:
    _eligibility_routes(rig, [_page([222, 333, 444], next_page=2), _page([555])])
    # the webhook-built ref claims another author, another head repo and no installation
    ref = _pr(author_id=111, head_repo_id=7001, installation_id=None)
    facts = rig.client.eligibility_facts(ref)
    assert facts.author_id == 222
    assert facts.head_repo_id == 8002
    assert facts.base_repo_id == 7001
    assert facts.repository_id == 7001
    assert facts.installation_id == INSTALLATION
    assert facts.write_collaborator_ids == frozenset({222, 333, 444, 555})
    first = next(r for r in rig.server.requests if r.url.path.endswith("/collaborators"))
    assert first.url.params["permission"] == "push"
    assert first.url.params["affiliation"] == "all"
    assert first.url.params["per_page"] == "100"


def test_twenty_one_pages_raise_and_nothing_is_guessed(rig: Rig) -> None:
    pages = [_page([i + 1], next_page=i + 2) for i in range(21)]
    _eligibility_routes(rig, pages)
    with pytest.raises(GitHubError, match="more than 20 pages"):
        rig.client.eligibility_facts(_pr())
    assert rig.server.count("GET", f"/repos/{REPO}/collaborators") == 20


def test_twenty_pages_that_end_are_accepted(rig: Rig) -> None:
    pages = [_page([i + 1], next_page=i + 2 if i < 19 else None) for i in range(20)]
    _eligibility_routes(rig, pages)
    assert len(rig.client.eligibility_facts(_pr()).write_collaborator_ids) == 20


def test_a_deleted_head_repository_is_no_repository(rig: Rig) -> None:
    _eligibility_routes(rig, [_page([222])])
    rig.server.on(
        "GET",
        f"/repos/{REPO}/pulls/12",
        _json(
            {
                "user": {"id": 222},
                "head": {"sha": SHA_A, "repo": None},
                "base": {"sha": SHA_B, "ref": "main", "repo": {"id": 7001}},
            }
        ),
    )
    locator = PullRequestLocator.for_reconciler(
        repo=REPO, repo_id=7001, pr_number=12, installation_id=INSTALLATION
    )
    assert rig.client.pull_request(locator).head_repo_id == NO_REPOSITORY
    facts = rig.client.eligibility_facts(_pr())
    assert facts.head_repo_id == NO_REPOSITORY
    assert facts.head_repo_id != facts.base_repo_id


@pytest.mark.parametrize("head", [{"sha": SHA_A}, {"sha": SHA_A, "repo": {"id": 0}}])
def test_a_head_repository_that_is_missing_or_numbered_zero_raises(
    rig: Rig, head: dict[str, object]
) -> None:
    _eligibility_routes(rig, [_page([222])])
    rig.server.on(
        "GET",
        f"/repos/{REPO}/pulls/12",
        _json(
            {
                "user": {"id": 222},
                "head": head,
                "base": {"sha": SHA_B, "ref": "main", "repo": {"id": 7001}},
            }
        ),
    )
    with pytest.raises(GitHubError, match="malformed"):
        rig.client.eligibility_facts(_pr())


def test_a_non_2xx_or_non_json_answer_raises(rig: Rig) -> None:
    _eligibility_routes(rig, [_page([222])])
    rig.server.on("GET", f"/repos/{REPO}", _status(403))
    with pytest.raises(GitHubError, match="403"):
        rig.client.eligibility_facts(_pr())
    rig.server.on("GET", f"/repos/{REPO}", lambda _r: httpx.Response(200, text="not json"))
    with pytest.raises(GitHubError, match="malformed"):
        rig.client.eligibility_facts(_pr())


def test_a_pagination_link_outside_the_api_base_is_refused(rig: Rig) -> None:
    other = f'<https://example.invalid/repos/{REPO}/collaborators?page=2>; rel="next"'
    _eligibility_routes(rig, [_json([{"id": 1}], headers={"Link": other})])
    with pytest.raises(GitHubError, match="pagination link"):
        rig.client.eligibility_facts(_pr())
    assert all(r.url.host == "api.github.com" for r in rig.server.requests)


# ---------------------------------------------------------------- retries and validation


def test_a_get_retries_a_502_then_succeeds(rig: Rig) -> None:
    rig.server.on("GET", f"/repos/{REPO}", _status(502), _json({"default_branch": "trunk"}))
    assert rig.client.default_branch(REPO) == "trunk"
    assert rig.server.count("GET", f"/repos/{REPO}") == 2
    assert len(rig.sleeps) == 1


def test_a_get_gives_up_after_three_attempts(rig: Rig) -> None:
    rig.server.on("GET", f"/repos/{REPO}", _status(503))
    with pytest.raises(GitHubError, match="503"):
        rig.client.default_branch(REPO)
    assert rig.server.count("GET", f"/repos/{REPO}") == 3


def test_a_transport_error_is_retried_then_reported_without_its_text(rig: Rig) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("secret-looking " + rig.token, request=request)

    rig.server.on("GET", f"/repos/{REPO}", refuse)
    with pytest.raises(GitHubError) as caught:
        rig.client.default_branch(REPO)
    assert rig.server.count("GET", f"/repos/{REPO}") == 3
    assert rig.token not in str(caught.value)
    assert caught.value.__cause__ is None


def test_a_post_is_never_retried(rig: Rig) -> None:
    rig.server.on("POST", f"/repos/{REPO}/check-runs", _status(502))
    with pytest.raises(GitHubError, match="502"):
        rig.client.create_check_run(_pr(), "CrossGuard")
    assert rig.server.count("POST", f"/repos/{REPO}/check-runs") == 1


@pytest.mark.parametrize("repo", ["no-slash", "a/b/c", "../x", "x/..", "a b/c", "a/b?x=1", ""])
def test_a_bad_repo_name_raises_before_any_request(rig: Rig, repo: str) -> None:
    with pytest.raises(GitHubError):
        rig.client.default_branch(repo)
    assert rig.server.requests == []


@pytest.mark.parametrize("sha", ["abc", "A" * 40, "g" * 40, SHA_A + "0", f"{SHA_A}/../x"])
def test_a_bad_sha_raises_before_any_request(rig: Rig, sha: str) -> None:
    with pytest.raises(GitHubError):
        rig.client.check_runs(REPO, sha, "CrossGuard")
    with pytest.raises(GitHubError):
        rig.client.compare(REPO, sha, SHA_A)
    assert rig.server.requests == []


def test_non_positive_numbers_and_bad_paths_raise_before_any_request(rig: Rig) -> None:
    with pytest.raises(GitHubError):
        rig.client.issue_comments(REPO, 0)
    with pytest.raises(GitHubError):
        rig.client.file_at(REPO, "main", "../etc/passwd")
    with pytest.raises(GitHubError):
        rig.client.file_at(REPO, "main", "a//b")
    assert rig.server.requests == []


def test_the_client_refuses_an_http_client_that_follows_redirects(pem: bytes) -> None:
    http = httpx.Client(base_url=API, follow_redirects=True)
    with pytest.raises(ValueError, match="redirect"):
        GitHubAppClient(AppAuth(APP_ID, pem, http), http, app_id=APP_ID)


# ---------------------------------------------------------------- content and listings


def test_file_at_returns_text_none_on_404_and_refuses_large_files(rig: Rig) -> None:
    rig.server.on(
        "GET",
        f"/repos/{REPO}/contents/security-arch.yaml",
        lambda _r: httpx.Response(200, text="schema_version: '1'\n"),
    )
    assert rig.client.file_at(REPO, "main", "security-arch.yaml") == "schema_version: '1'\n"
    request = rig.server.requests[-1]
    assert request.url.params["ref"] == "main"
    assert "raw" in request.headers["Accept"]
    rig.server.on("GET", f"/repos/{REPO}/contents/missing.yaml", _status(404))
    assert rig.client.file_at(REPO, "main", "missing.yaml") is None
    rig.server.on(
        "GET",
        f"/repos/{REPO}/contents/big.txt",
        lambda _r: httpx.Response(200, content=b"x" * (1024 * 1024 + 1)),
    )
    with pytest.raises(GitHubError, match="too large"):
        rig.client.file_at(REPO, "main", "big.txt")


def test_file_at_encodes_ref_and_path(rig: Rig) -> None:
    rig.server.on("GET", f"/repos/{REPO}/contents/dir/a b.txt", _status(404))
    assert rig.client.file_at(REPO, "feature/x&y=1", "dir/a b.txt") is None
    request = rig.server.requests[-1]
    assert request.url.params["ref"] == "feature/x&y=1"
    assert "&y=1" not in request.url.raw_path.decode()


def _compare_page(
    files: list[dict[str, str]], messages: list[str], total: int, next_page: int | None = None
) -> Responder:
    headers: dict[str, str] = {}
    if next_page is not None:
        url = f"{API}/repos/{REPO}/compare/{SHA_B}...{SHA_A}?page={next_page}&per_page=100"
        headers["Link"] = f'<{url}>; rel="next"'
    body = {
        "merge_base_commit": {"sha": SHA_C},
        "total_commits": total,
        "files": files,
        "commits": [{"commit": {"message": m}} for m in messages],
    }
    return _json(body, headers=headers)


def test_compare_maps_statuses_and_follows_commit_pages(rig: Rig) -> None:
    files = [
        {"filename": "a.py", "status": "added"},
        {"filename": "b.py", "status": "modified"},
        {"filename": "c.py", "status": "changed"},
        {"filename": "d.py", "status": "copied"},
        {"filename": "e.py", "status": "removed"},
        {"filename": "new.py", "status": "renamed", "previous_filename": "old.py"},
        {"filename": "same.py", "status": "unchanged"},
    ]
    rig.server.on(
        "GET",
        f"/repos/{REPO}/compare/{SHA_B}...{SHA_A}",
        _compare_page(files, ["first"], 2, next_page=2),
        _compare_page(files, ["second"], 2),
    )
    result = rig.client.compare(REPO, SHA_B, SHA_A)
    assert result.merge_base_sha == SHA_C
    assert result.commit_messages == ("first", "second")
    assert [(f.path, f.status, f.previous_path) for f in result.changed_files] == [
        ("a.py", "added", None),
        ("b.py", "modified", None),
        ("c.py", "modified", None),
        ("d.py", "added", None),
        ("e.py", "removed", None),
        ("new.py", "renamed", "old.py"),
    ]


def _refusal(call: Callable[[], object]) -> Refusal:
    with pytest.raises(ReviewRefusedError) as caught:
        call()
    return caught.value.reason


def test_compare_with_300_files_or_a_short_commit_list_is_refused(rig: Rig) -> None:
    many = [{"filename": f"f{i}.py", "status": "added"} for i in range(300)]
    path = f"/repos/{REPO}/compare/{SHA_B}...{SHA_A}"
    rig.server.on("GET", path, _compare_page(many, ["m"], 1))
    assert _refusal(lambda: rig.client.compare(REPO, SHA_B, SHA_A)) is Refusal.TOO_MANY_FILES
    rig.server.on("GET", path, _compare_page([], ["m"], 5))
    assert _refusal(lambda: rig.client.compare(REPO, SHA_B, SHA_A)) is Refusal.TOO_MANY_COMMITS


def test_an_answer_that_is_too_large_or_too_long_is_refused(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = f"/repos/{REPO}/issues/12/comments"
    url = f"{API}{path}?page=2&per_page=100"
    endless = _json([], headers={"Link": f'<{url}>; rel="next"'})
    rig.server.on("GET", path, *[endless] * 21)
    assert _refusal(lambda: rig.client.issue_comments(REPO, 12)) is Refusal.ANSWER_TOO_LARGE
    monkeypatch.setattr("crossguard_api.github_client.FILE_MAX_BYTES", 3)
    rig.server.on(
        "GET", f"/repos/{REPO}/contents/a.yaml", lambda _r: httpx.Response(200, content=b"four")
    )
    assert _refusal(lambda: rig.client.file_at(REPO, "main", "a.yaml")) is Refusal.ANSWER_TOO_LARGE


def test_an_error_answer_that_is_too_large_counts_by_its_status(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("crossguard_api.github_client.FILE_MAX_BYTES", 3)

    def answer(status: int) -> Responder:
        return lambda _r: httpx.Response(status, content=b"a long page")

    path = f"/repos/{REPO}/contents/a.yaml"
    rig.server.on("GET", path, answer(502), lambda _r: httpx.Response(200, content=b"yes"))
    assert rig.client.file_at(REPO, "main", "a.yaml") == "yes"
    rig.server.on("GET", path, answer(404))
    assert rig.client.file_at(REPO, "main", "a.yaml") is None
    for status in (403, 500):
        rig.server.on("GET", path, answer(status))
        with pytest.raises(GitHubError, match=f"status {status}") as caught:
            rig.client.file_at(REPO, "main", "a.yaml")
        assert not isinstance(caught.value, ReviewRefusedError)


def test_issue_comments_are_listed_in_api_order(rig: Rig) -> None:
    url = f"{API}/repos/{REPO}/issues/12/comments?page=2&per_page=100"
    rig.server.on(
        "GET",
        f"/repos/{REPO}/issues/12/comments",
        _json(
            [{"id": 1, "user": {"id": 10}, "body": "one"}],
            headers={"Link": f'<{url}>; rel="next"'},
        ),
        _json([{"id": 2, "user": {"id": 11}, "body": None}]),
    )
    comments = rig.client.issue_comments(REPO, 12)
    assert [(c.comment_id, c.author_id, c.body) for c in comments] == [(1, 10, "one"), (2, 11, "")]


def test_open_pull_requests_and_pull_request(rig: Rig) -> None:
    rig.server.on(
        "GET",
        f"/repos/{REPO}/pulls",
        _json([{"number": 3, "head": {"sha": SHA_A}}, {"number": 4, "head": {"sha": SHA_B}}]),
    )
    opened = rig.client.open_pull_requests(REPO)
    assert [(p.number, p.head_sha) for p in opened] == [(3, SHA_A), (4, SHA_B)]
    assert rig.server.requests[-1].url.params["state"] == "open"
    rig.server.on(
        "GET",
        f"/repos/{REPO}/pulls/12",
        _json(
            {
                "user": {"id": 222},
                "head": {"sha": SHA_A, "repo": {"id": 8002}},
                "base": {"sha": SHA_B, "ref": "main", "repo": {"id": 7001}},
                "labels": [{"name": "security"}],
                "body": None,
            }
        ),
    )
    locator = PullRequestLocator.for_reconciler(
        repo=REPO, repo_id=7001, pr_number=12, installation_id=INSTALLATION
    )
    pr = rig.client.pull_request(locator, attempt=3)
    assert (pr.head_sha, pr.base_sha, pr.base_ref) == (SHA_A, SHA_B, "main")
    assert (pr.author_id, pr.head_repo_id, pr.repo_id) == (222, 8002, 7001)
    assert (pr.labels, pr.body, pr.attempt) == (("security",), "", 3)
    assert (pr.entry, pr.installation_id) == (EntryPoint.RECONCILER, INSTALLATION)


# ---------------------------------------------------------------- redaction


def test_nothing_secret_reaches_str_or_repr(rig: Rig, pem: bytes) -> None:
    rig.auth.installation_token(INSTALLATION)
    rig.server.on(
        "GET",
        f"/repos/{REPO}",
        lambda _r: httpx.Response(500, text=f"{rig.token} {pem.decode()}"),
    )
    with pytest.raises(GitHubError) as caught:
        rig.client.default_branch(REPO)
    shown = [str(caught.value), repr(caught.value), repr(rig.auth), repr(rig.client)]
    secrets_ = [rig.token, *(line for line in pem.decode().splitlines() if len(line) > 10)]
    for text in shown:
        for secret in secrets_:
            assert secret not in text
    assert str(APP_ID) in repr(rig.auth)


# ---------------------------------------------------------------- the download address

PLAIN = "http://github.internal:8480"


def _archive_answer(text: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        entry = tarfile.TarInfo("repo-abc/a.txt")
        entry.size = len(text)
        tar.addfile(entry, io.BytesIO(text))
    return buffer.getvalue()


def _download(pem: bytes, api: str, location: str, dest: Path) -> tuple[str, list[httpx.Request]]:
    """Ask ``api`` for a tree whose archive it says is at ``location``."""
    rig = Rig(pem)
    http = build_http_client(api, transport=httpx.MockTransport(rig.server.handle))
    auth = AppAuth(APP_ID, pem, http, clock=lambda: rig.now)
    blob = {"path": "a.txt", "mode": "100644", "type": "blob", "sha": git_blob_id([b"hello"], 5)}
    listing = {"sha": SHA_A, "tree": [blob], "truncated": False}
    rig.server.on("GET", f"/repos/{REPO}/git/trees/{SHA_A}", _json(listing))
    rig.server.on("GET", f"/repos/{REPO}/tarball/{SHA_A}", _json({}, 302, {"Location": location}))
    answer = httpx.Response(200, content=_archive_answer(b"hello"))
    rig.server.on("GET", "/archive", lambda _r: answer)
    client = GitHubAppClient(auth, http, app_id=APP_ID)
    try:
        client.download_tree(REPO, SHA_A, dest)
        said = ""
    except GitHubError as exc:
        said = str(exc)
    return said, [r for r in rig.server.requests if r.url.path == "/archive"]


@pytest.mark.parametrize(
    ("api", "location"),
    [
        (PLAIN, f"{PLAIN}/archive"),
        ("http://github.internal", "http://GitHub.internal:80/archive"),
        (API, "https://codeload.example.invalid/archive"),
    ],
)
def test_a_download_on_the_api_origin_or_over_https_is_taken_without_the_token(
    pem: bytes, tmp_path: Path, api: str, location: str
) -> None:
    said, hops = _download(pem, api, location, tmp_path / "head")
    assert said == ""
    assert (tmp_path / "head" / "a.txt").read_bytes() == b"hello"
    assert len(hops) == 1
    assert "Authorization" not in hops[0].headers


@pytest.mark.parametrize(
    ("api", "location"),
    [
        (PLAIN, "http://github.internal:8481/archive"),
        (PLAIN, "http://github.internal/archive"),
        (PLAIN, "http://other.internal:8480/archive"),
        (PLAIN, "http://user@github.internal:8480/archive"),
        (PLAIN, "/archive"),
        (API, "http://api.github.com/archive"),
        (API, "http://api.github.com:443/archive"),
        (API, "https://user:word@codeload.example.invalid/archive"),
    ],
)
def test_any_other_download_address_is_refused_before_a_request(
    pem: bytes, tmp_path: Path, api: str, location: str
) -> None:
    said, hops = _download(pem, api, location, tmp_path / "head")
    assert "https" in said
    assert location not in said
    assert hops == []
    assert not (tmp_path / "head").exists()


# ---------------------------------------------------------------- the request observer


def test_every_request_is_observed_once_by_template_and_nothing_else(
    rig: Rig, tmp_path: Path
) -> None:
    text = b"hello"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        entry = tarfile.TarInfo("repo-abc/a.txt")
        entry.size = len(text)
        tar.addfile(entry, io.BytesIO(text))
    blob = {
        "path": "a.txt",
        "mode": "100644",
        "type": "blob",
        "sha": git_blob_id([text], len(text)),
    }
    listing = {"sha": SHA_A, "tree": [blob], "truncated": False}
    rig.server.on("GET", f"/repos/{REPO}/git/trees/{SHA_A}", _status(502), _json(listing))
    rig.server.on(
        "GET",
        f"/repos/{REPO}/tarball/{SHA_A}",
        _json({}, 302, {"Location": "https://codeload.example.invalid/tar/xyz?sig=abc"}),
    )
    rig.server.on("GET", "/tar/xyz", lambda _r: httpx.Response(200, content=buffer.getvalue()))
    rig.client.download_tree(REPO, SHA_A, tmp_path / "work" / "head")
    assert rig.observed == [
        ("GET", "/repos/{repo}/installation", "2xx"),
        ("POST", "/app/installations/{id}/access_tokens", "2xx"),
        ("GET", "/repos/{repo}/git/trees/{sha}", "5xx"),
        ("GET", "/repos/{repo}/git/trees/{sha}", "2xx"),
        ("GET", "/repos/{repo}/tarball/{ref}", "3xx"),
        ("GET", "tarball download", "2xx"),
    ]
    assert len(rig.observed) == len(rig.server.requests)
    told = json.dumps(rig.observed)
    sent = "".join(f"{r.url} {dict(r.headers)}" for r in rig.server.requests)
    for private in (rig.token, REPO, "codeload", "sig=abc"):
        assert private not in told
        assert private in sent  # control: the requests do hold it


def test_failed_requests_are_observed_too(rig: Rig) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    rig.server.on("GET", f"/repos/{REPO}", refuse)
    with pytest.raises(GitHubError):
        rig.client.default_branch(REPO)
    assert [outcome for _, _, outcome in rig.observed][2:] == ["transport"] * 3
    assert len(rig.observed) == len(rig.server.requests)


def test_the_listed_endpoints_are_the_templates_in_the_sources() -> None:
    found: set[str] = set()
    for module in (client_module, auth_module):
        tree = ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8"))
        found |= {
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and re.match(r"^/(repos|app)/.*\{", node.value)
        }
    assert set(names.GITHUB_ENDPOINTS) == found | {names.TARBALL_DOWNLOAD}
