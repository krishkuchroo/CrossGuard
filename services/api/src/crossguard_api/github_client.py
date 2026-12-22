"""The GitHub REST client: ``GitHubPort`` plus the service-only operations.

Every installation token is put on its request as an ``Authorization`` header; it is never a
client default, so a redirect or a second request cannot inherit it. Errors say which method
and endpoint template failed and with what status, and nothing else: no body, no header, no
URL with a query string.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Final, Literal, cast
from urllib.parse import quote, urlsplit

import httpx

from crossguard_contracts import Conclusion
from crossguard_ops.names import TARBALL_DOWNLOAD
from crossguard_pipeline import (
    ChangedFile,
    EligibilityFacts,
    PullRequestLocator,
    PullRequestRef,
)

from .github_auth import AppAuth
from .github_port import (
    NO_REPOSITORY,
    CheckRunInfo,
    Comparison,
    GitHubError,
    IssueComment,
    OpenPullRequest,
    Refusal,
    RequestObserver,
    ReviewRefusedError,
    ignore_request,
    observed,
)
from .tarball import (
    EXECUTABLE,
    FILE,
    MAX_BYTES,
    SUBMODULE,
    SYMLINK,
    TreeEntry,
    extract_tarball,
    git_blob_id,
)

_log = logging.getLogger(__name__)

API_VERSION: Final = "2022-11-28"
USER_AGENT: Final = "crossguard-service"
TIMEOUT_SECONDS: Final = 30.0
GET_ATTEMPTS: Final = 3
MAX_PAGES: Final = 20
PER_PAGE: Final = 100
JSON_MAX_BYTES: Final = 16 * 1024 * 1024
FILE_MAX_BYTES: Final = 1024 * 1024
BLOBS_KEPT: Final = 1000
BLOB_BYTES_KEPT: Final = 20 * 1024 * 1024
COMPARE_FILE_CAP: Final = 300

_REPO_RE: Final = re.compile(r"^[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$")
_SHA_RE: Final = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_JSON: Final = "application/vnd.github+json"
_RAW: Final = "application/vnd.github.raw+json"
_DIRECTORY: Final = "040000"
_GIT_MODE_RE: Final = re.compile(r"[0-7]{6}")
_PORTS: Final = {"http": 80, "https": 443}


def build_http_client(
    api_url: str, *, transport: httpx.BaseTransport | None = None
) -> httpx.Client:
    """The one client the service uses: base URL, timeout 30, no redirect following."""
    return httpx.Client(
        base_url=api_url,
        timeout=TIMEOUT_SECONDS,
        follow_redirects=False,
        headers={
            "Accept": _JSON,
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": USER_AGENT,
        },
        transport=transport,
    )


# ---------------------------------------------------------------- argument validation


def check_repo(repo: str) -> str:
    owner, _, name = repo.partition("/")
    if not _REPO_RE.fullmatch(repo) or owner in {".", ".."} or name in {".", ".."}:
        raise GitHubError("invalid repository name")
    return repo


def check_sha(sha: str) -> str:
    if not _SHA_RE.fullmatch(sha):
        raise GitHubError("invalid commit sha")
    return sha


def _check_number(value: int) -> int:
    if isinstance(value, bool) or value < 1:
        raise GitHubError("invalid number")
    return value


def _check_ref(ref: str) -> str:
    if not ref or len(ref) > 255 or any(ord(c) < 32 or ord(c) == 127 for c in ref):
        raise GitHubError("invalid ref")
    return ref


def _quote_path(path: str) -> str:
    segments = path.split("/")
    if not path or any(s in {"", ".", ".."} for s in segments) or len(path) > 1024:
        raise GitHubError("invalid file path")
    return "/".join(quote(s, safe="") for s in segments)


def _origin(url: str) -> tuple[str, str, int]:
    """Scheme, host and port of ``url``; ``ValueError`` without a host or with user info."""
    parts = urlsplit(url)
    if not parts.hostname or "@" in parts.netloc:
        raise ValueError
    port = parts.port
    return parts.scheme, parts.hostname, _PORTS.get(parts.scheme, 0) if port is None else port


def _may_download(location: str, api_base: str) -> bool:
    """Whether an archive may be fetched from ``location``.

    It must be ``https``, or have the scheme, host and port of the configured API address, and
    carry no user name. With the real GitHub, whose address is ``https``, that means ``https``
    only. The other case is the load test, whose fake GitHub speaks plain ``http``.
    """
    try:
        found = _origin(location)
        return found[0] == "https" or found == _origin(api_base)
    except ValueError:
        return False


# ---------------------------------------------------------------- reply shape helpers


class _ShapeError(Exception):
    pass


def _obj(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise _ShapeError
    return cast("dict[str, object]", value)


def _arr(value: object) -> list[object]:
    if not isinstance(value, list):
        raise _ShapeError
    return cast("list[object]", value)


def _str(value: object) -> str:
    if not isinstance(value, str):
        raise _ShapeError
    return value


def _int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _ShapeError
    return value


def _head_repo_id(pull: dict[str, object]) -> int:
    """The head repository's id, or ``NO_REPOSITORY`` where GitHub says that it is gone."""
    head = _obj(pull["head"])
    if "repo" not in head:
        raise _ShapeError
    repo = head["repo"]
    if repo is None:
        return NO_REPOSITORY
    found = _int(_obj(repo)["id"])
    if found == NO_REPOSITORY:
        raise _ShapeError
    return found


def _sha(value: object) -> str:
    text = _str(value)
    if not _SHA_RE.fullmatch(text):
        raise _ShapeError
    return text


@contextmanager
def _shape(method: str, template: str) -> Generator[None]:
    try:
        yield
    except _ShapeError:
        raise GitHubError(f"{method} {template}: malformed reply") from None


@dataclass(frozen=True)
class _Reply:
    status: int
    body: bytes
    next_url: str | None
    location: str | None


_STATUS_MAP: Final[Mapping[str, Literal["added", "modified", "removed", "renamed"]]] = {
    "added": "added",
    "removed": "removed",
    "renamed": "renamed",
    "modified": "modified",
    "changed": "modified",
    "copied": "added",
}


class GitHubAppClient:
    def __init__(
        self,
        auth: AppAuth,
        http: httpx.Client,
        *,
        app_id: int,
        sleep: Callable[[float], None] = time.sleep,
        observe: RequestObserver = ignore_request,
    ) -> None:
        if http.follow_redirects:
            raise ValueError("the GitHub client must be built without redirect following")
        self._auth = auth
        self._http = http
        self._app_id = app_id
        self._sleep = sleep
        self._observe = observe
        self._api_base = str(http.base_url).rstrip("/")
        self._lock = threading.Lock()
        self._installations: dict[str, int] = {}
        self._blobs: OrderedDict[tuple[str, str], bytes] = OrderedDict()
        self._check_run_repo: dict[int, str] = {}

    def __repr__(self) -> str:
        return f"GitHubAppClient(app_id={self._app_id})"

    # ------------------------------------------------------------ transport

    def _once(
        self,
        method: str,
        target: str,
        token: str | None,
        *,
        params: Mapping[str, str | int] | None,
        body: Mapping[str, object] | None,
        accept: str | None,
        max_bytes: int,
    ) -> _Reply:
        headers: dict[str, str] = {}
        if accept is not None:
            headers["Accept"] = accept
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        with self._http.stream(method, target, headers=headers, params=params, json=body) as r:
            chunks: list[bytes] = []
            total = 0
            for chunk in r.iter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    if r.is_success:
                        raise _TooLarge
                    break  # an error counts by its status; nothing reads its body
                chunks.append(chunk)
            link = r.links.get("next")
            return _Reply(
                status=r.status_code,
                body=b"".join(chunks),
                next_url=link.get("url") if link else None,
                location=r.headers.get("location"),
            )

    def _call(
        self,
        method: str,
        template: str,
        target: str,
        token: str | None,
        *,
        params: Mapping[str, str | int] | None = None,
        body: Mapping[str, object] | None = None,
        accept: str | None = None,
        max_bytes: int = JSON_MAX_BYTES,
        also_ok: frozenset[int] = frozenset(),
    ) -> _Reply:
        attempts = GET_ATTEMPTS if method == "GET" else 1
        for attempt in range(1, attempts + 1):
            try:
                with observed(self._observe, method, template) as sent:
                    try:
                        reply = self._once(
                            method,
                            target,
                            token,
                            params=params,
                            body=body,
                            accept=accept,
                            max_bytes=max_bytes,
                        )
                    except _TooLarge:
                        sent.status = 200  # only the body of a success is ever too large
                        raise
                    sent.status = reply.status
            except _TooLarge:
                raise ReviewRefusedError(
                    f"{method} {template}: reply too large", Refusal.ANSWER_TOO_LARGE
                ) from None
            except (httpx.HTTPError, httpx.InvalidURL):
                if attempt < attempts:
                    _log.warning("github_retry endpoint=%s reason=transport", template)
                    self._sleep(0.2 * attempt)
                    continue
                raise GitHubError(f"{method} {template}: transport error") from None
            if reply.status >= 500 and attempt < attempts:
                _log.warning("github_retry endpoint=%s status=%d", template, reply.status)
                self._sleep(0.2 * attempt)
                continue
            if 200 <= reply.status < 300 or reply.status in also_ok:
                return reply
            raise GitHubError(f"{method} {template}: status {reply.status}")
        raise GitHubError(f"{method} {template}: transport error")  # pragma: no cover

    def _json(self, method: str, template: str, reply: _Reply) -> object:
        try:
            return cast("object", json.loads(reply.body))
        except ValueError:
            raise GitHubError(f"{method} {template}: malformed reply") from None

    def _get_json(
        self,
        template: str,
        path: str,
        token: str,
        params: Mapping[str, str | int] | None = None,
    ) -> object:
        return self._json("GET", template, self._call("GET", template, path, token, params=params))

    def _paginate(
        self,
        template: str,
        path: str,
        token: str,
        params: Mapping[str, str | int],
    ) -> list[object]:
        """Every page's parsed body, following ``Link: rel="next"`` under the API base only."""
        pages: list[object] = []
        target = path
        query: Mapping[str, str | int] | None = {**params, "per_page": PER_PAGE}
        for _ in range(MAX_PAGES):
            reply = self._call("GET", template, target, token, params=query)
            pages.append(self._json("GET", template, reply))
            if reply.next_url is None:
                return pages
            if not reply.next_url.startswith(self._api_base + "/"):
                raise GitHubError(f"GET {template}: unexpected pagination link")
            target = reply.next_url
            query = None
        raise ReviewRefusedError(
            f"GET {template}: more than {MAX_PAGES} pages", Refusal.ANSWER_TOO_LARGE
        )

    # ------------------------------------------------------------ tokens

    def _installation_id(self, repo: str, *, refresh: bool = False) -> int:
        with self._lock:
            known = None if refresh else self._installations.get(repo)
        if known is not None:
            return known
        template = "/repos/{repo}/installation"
        data = self._get_json(template, f"/repos/{repo}/installation", self._auth.app_jwt())
        with _shape("GET", template):
            installation_id = _int(_obj(data)["id"])
        with self._lock:
            self._installations[repo] = installation_id
        return installation_id

    def _token(self, repo: str, *, refresh: bool = False) -> str:
        return self._auth.installation_token(self._installation_id(repo, refresh=refresh))

    def _remember_check_run(self, check_run_id: int, repo: str) -> None:
        with self._lock:
            self._check_run_repo[check_run_id] = repo

    def _repo_of_check_run(self, check_run_id: int) -> str:
        with self._lock:
            repo = self._check_run_repo.get(check_run_id)
        if repo is None:
            raise GitHubError("unknown check run id")
        return repo

    # ------------------------------------------------------------ check runs

    def create_check_run(self, pr: PullRequestRef, name: str) -> int:
        repo = check_repo(pr.repo)
        head_sha = check_sha(pr.head_sha)
        template = "/repos/{repo}/check-runs"
        reply = self._call(
            "POST",
            template,
            f"/repos/{repo}/check-runs",
            self._token(repo),
            body={
                "name": name,
                "head_sha": head_sha,
                "status": "in_progress",
                # a Check Run carries no other attempt identity: later steps match on this
                "external_id": pr.run_id,
            },
        )
        with _shape("POST", template):
            check_run_id = _int(_obj(self._json("POST", template, reply))["id"])
        self._remember_check_run(check_run_id, repo)
        return check_run_id

    def _finish_check_run(self, check_run_id: int, conclusion: str, summary: str) -> None:
        repo = self._repo_of_check_run(check_run_id)
        self._call(
            "PATCH",
            "/repos/{repo}/check-runs/{id}",
            f"/repos/{repo}/check-runs/{_check_number(check_run_id)}",
            self._token(repo),
            body={
                "status": "completed",
                "conclusion": conclusion,
                "output": {"title": f"CrossGuard: {conclusion}", "summary": summary},
            },
        )

    def conclude_check_run(self, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        self._finish_check_run(check_run_id, conclusion.value, summary)

    def abort_check_run(
        self, check_run_id: int, conclusion: Literal["cancelled", "timed_out"], summary: str
    ) -> None:
        if conclusion not in ("cancelled", "timed_out"):
            raise GitHubError("invalid abort conclusion")
        self._finish_check_run(check_run_id, conclusion, summary)

    def check_runs(
        self, repo: str, head_sha: str, name: str, *, all_runs: bool = False
    ) -> tuple[CheckRunInfo, ...]:
        repo = check_repo(repo)
        head_sha = check_sha(head_sha)
        template = "/repos/{repo}/commits/{sha}/check-runs"
        # the default filter returns the latest run per name, so a newer attempt shadows an
        # older one that was cancelled when it was superseded
        pages = self._paginate(
            template,
            f"/repos/{repo}/commits/{head_sha}/check-runs",
            self._token(repo),
            {"check_name": name, "filter": "all"} if all_runs else {"check_name": name},
        )
        found: list[CheckRunInfo] = []
        with _shape("GET", template):
            for page in pages:
                for item in _arr(_obj(page)["check_runs"]):
                    run = _obj(item)
                    if _int(_obj(run["app"])["id"]) != self._app_id:
                        continue
                    conclusion = run.get("conclusion")
                    external = run.get("external_id")
                    info = CheckRunInfo(
                        check_run_id=_int(run["id"]),
                        status=_str(run["status"]),
                        conclusion=None if conclusion is None else _str(conclusion),
                        external_id=external if isinstance(external, str) and external else None,
                    )
                    found.append(info)
        for info in found:
            self._remember_check_run(info.check_run_id, repo)
        return tuple(found)

    # ------------------------------------------------------------ pull requests

    def _pull_json(self, repo: str, number: int, token: str) -> dict[str, object]:
        data = self._get_json(
            "/repos/{repo}/pulls/{n}", f"/repos/{repo}/pulls/{_check_number(number)}", token
        )
        with _shape("GET", "/repos/{repo}/pulls/{n}"):
            return _obj(data)

    def eligibility_facts(self, pr: PullRequestRef) -> EligibilityFacts:
        """Everything from the API; nothing from the webhook payload that built ``pr``."""
        repo = check_repo(pr.repo)
        installation_id = self._installation_id(repo, refresh=True)
        token = self._auth.installation_token(installation_id)
        pull = self._pull_json(repo, pr.pr_number, token)
        repository = self._get_json("/repos/{repo}", f"/repos/{repo}", token)
        pages = self._paginate(
            "/repos/{repo}/collaborators",
            f"/repos/{repo}/collaborators",
            token,
            {"permission": "push", "affiliation": "all"},
        )
        with _shape("GET", "/repos/{repo}/pulls/{n}"):
            author_id = _int(_obj(pull["user"])["id"])
            head_repo_id = _head_repo_id(pull)
            base_repo_id = _int(_obj(_obj(_obj(pull["base"])["repo"]))["id"])
        with _shape("GET", "/repos/{repo}"):
            repository_id = _int(_obj(repository)["id"])
        with _shape("GET", "/repos/{repo}/collaborators"):
            collaborators = frozenset(_int(_obj(u)["id"]) for page in pages for u in _arr(page))
        return EligibilityFacts(
            installation_id=installation_id,
            repository_id=repository_id,
            author_id=author_id,
            head_repo_id=head_repo_id,
            base_repo_id=base_repo_id,
            write_collaborator_ids=collaborators,
        )

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        repo = check_repo(locator.repo)
        pull = self._pull_json(repo, locator.pr_number, self._token(repo))
        with _shape("GET", "/repos/{repo}/pulls/{n}"):
            head = _obj(pull["head"])
            base = _obj(pull["base"])
            body = pull.get("body")
            return PullRequestRef(
                repo=repo,
                repo_id=_int(_obj(base["repo"])["id"]),
                pr_number=locator.pr_number,
                head_sha=_sha(head["sha"]),
                base_sha=_sha(base["sha"]),
                base_ref=_str(base["ref"]),
                head_repo_id=_head_repo_id(pull),
                author_id=_int(_obj(pull["user"])["id"]),
                installation_id=locator.installation_id,
                labels=tuple(_str(_obj(label)["name"]) for label in _arr(pull.get("labels", []))),
                attempt=attempt,
                body="" if body is None else _str(body),
                entry=locator.entry,
            )

    def open_pull_requests(self, repo: str) -> tuple[OpenPullRequest, ...]:
        repo = check_repo(repo)
        template = "/repos/{repo}/pulls"
        pages = self._paginate(
            template, f"/repos/{repo}/pulls", self._token(repo), {"state": "open"}
        )
        with _shape("GET", template):
            return tuple(
                OpenPullRequest(
                    number=_int(_obj(item)["number"]),
                    head_sha=_sha(_obj(_obj(item)["head"])["sha"]),
                )
                for page in pages
                for item in _arr(page)
            )

    # ------------------------------------------------------------ repository content

    def default_branch(self, repo: str) -> str:
        repo = check_repo(repo)
        data = self._get_json("/repos/{repo}", f"/repos/{repo}", self._token(repo))
        with _shape("GET", "/repos/{repo}"):
            name = _str(_obj(data)["default_branch"])
        _check_ref(name)
        return name

    def file_at(self, repo: str, ref: str, path: str) -> str | None:
        repo = check_repo(repo)
        _check_ref(ref)
        template = "/repos/{repo}/contents/{path}"
        reply = self._call(
            "GET",
            template,
            f"/repos/{repo}/contents/{_quote_path(path)}",
            self._token(repo),
            params={"ref": ref},
            accept=_RAW,
            max_bytes=FILE_MAX_BYTES,
            also_ok=frozenset({404}),
        )
        if reply.status == 404:
            return None
        return reply.body.decode("utf-8", errors="replace")

    def compare(self, repo: str, base_sha: str, head_sha: str) -> Comparison:
        repo = check_repo(repo)
        base_sha = check_sha(base_sha)
        head_sha = check_sha(head_sha)
        template = "/repos/{repo}/compare/{base}...{head}"
        pages = self._paginate(
            template,
            f"/repos/{repo}/compare/{base_sha}...{head_sha}",
            self._token(repo),
            {},
        )
        files: dict[str, ChangedFile] = {}
        messages: list[str] = []
        with _shape("GET", template):
            first = _obj(pages[0])
            merge_base = _sha(_obj(first["merge_base_commit"])["sha"])
            total_commits = _int(first["total_commits"])
            for page in pages:
                body = _obj(page)
                for item in _arr(body.get("files", [])):
                    entry = _obj(item)
                    changed = _changed_file(entry)
                    if changed is not None:
                        files.setdefault(changed.path, changed)
                    elif _str(entry["status"]) != "unchanged":
                        raise _ShapeError
                for commit in _arr(body.get("commits", [])):
                    messages.append(_str(_obj(_obj(commit)["commit"])["message"]))
        if len(files) >= COMPARE_FILE_CAP:
            raise ReviewRefusedError(
                f"GET {template}: the file list may be truncated", Refusal.TOO_MANY_FILES
            )
        if len(messages) != total_commits:
            raise ReviewRefusedError(
                f"GET {template}: the commit list may be truncated", Refusal.TOO_MANY_COMMITS
            )
        return Comparison(
            merge_base_sha=merge_base,
            changed_files=tuple(files.values()),
            commit_messages=tuple(messages),
        )

    def issue_comments(self, repo: str, pr_number: int) -> tuple[IssueComment, ...]:
        repo = check_repo(repo)
        template = "/repos/{repo}/issues/{n}/comments"
        pages = self._paginate(
            template,
            f"/repos/{repo}/issues/{_check_number(pr_number)}/comments",
            self._token(repo),
            {},
        )
        with _shape("GET", template):
            return tuple(
                IssueComment(
                    comment_id=_int(_obj(item)["id"]),
                    author_id=_int(_obj(_obj(item)["user"])["id"]),
                    body="" if _obj(item).get("body") is None else _str(_obj(item)["body"]),
                )
                for page in pages
                for item in _arr(page)
            )

    def _branch_commit(self, repo: str, branch: str) -> str:
        template = "/repos/{repo}/git/ref/heads/{branch}"
        path = f"/repos/{repo}/git/ref/heads/{_quote_path(_check_ref(branch))}"
        data = self._get_json(template, path, self._token(repo))
        with _shape("GET", template):
            return _sha(_obj(_obj(data).get("object")).get("sha"))

    def _tree_entries(self, repo: str, commit: str) -> dict[str, TreeEntry]:
        """Every file, symbolic link and submodule in ``commit``, by path."""
        template = "/repos/{repo}/git/trees/{sha}"
        path = f"/repos/{repo}/git/trees/{commit}"
        data = self._get_json(template, path, self._token(repo), {"recursive": 1})
        found: dict[str, TreeEntry] = {}
        with _shape("GET", template):
            body = _obj(data)
            if body.get("truncated") is True:
                raise ReviewRefusedError(
                    f"GET {template}: the listing is truncated", Refusal.ANSWER_TOO_LARGE
                )
            if body.get("truncated") is not False:
                raise _ShapeError
            for item in _arr(body.get("tree")):
                entry = _obj(item)
                path = _str(entry.get("path"))
                mode = _str(entry.get("mode"))
                if mode == _DIRECTORY:
                    continue  # its content is listed by full path
                if not _GIT_MODE_RE.fullmatch(mode):
                    raise _ShapeError
                if mode not in {FILE, EXECUTABLE, SYMLINK, SUBMODULE} or path in found:
                    raise GitHubError(f"GET {template}: an entry that cannot be compared")
                object_id = _sha(entry.get("sha"))
                found[path] = TreeEntry(mode, None if mode == SUBMODULE else object_id)
        return found

    def _blob(self, repo: str, blob_id: str, max_bytes: int) -> bytes | None:
        """The blob's content, checked against its id; ``None`` if it is over ``max_bytes``.

        The last ones are kept: the trees of one review mostly need the same.
        """
        template = "/repos/{repo}/git/blobs/{sha}"
        key = (repo, blob_id)
        with self._lock:
            data = self._blobs.pop(key, None)
        if data is None:
            path = f"/repos/{repo}/git/blobs/{blob_id}"
            token = self._token(repo)  # not in the block below: it says nothing about the blob
            try:
                data = self._call(
                    "GET", template, path, token, accept=_RAW, max_bytes=max_bytes
                ).body
            except ReviewRefusedError:
                return None
            if git_blob_id((data,), len(data)) != blob_id:
                raise GitHubError(f"GET {template}: other bytes than the id names")
        with self._lock:
            self._blobs[key] = data
            while len(self._blobs) > BLOBS_KEPT or sum(map(len, self._blobs.values())) > (
                BLOB_BYTES_KEPT
            ):
                self._blobs.popitem(last=False)
        return data if len(data) <= max_bytes else None

    def download_tree(self, repo: str, sha: str, dest: Path) -> Path:
        """Download the tree at ``sha`` (a commit sha or a branch name) into the new ``dest``.

        A branch name is resolved to its commit first, and the listing and the archive are both
        asked for by that commit's id: a push in between cannot make them describe two commits.
        ``extract_tarball`` compares the two and says what counts as a difference.

        The API answers with one redirect to a download host. That hop is taken by hand: the
        second request is built fresh, carries none of the installation token, and is only made
        when ``_may_download`` accepts the address.
        """
        repo = check_repo(repo)
        # a commit sha, or a branch name for the default branch's tip
        commit = sha if _SHA_RE.fullmatch(sha) else self._branch_commit(repo, sha)
        expected = self._tree_entries(repo, commit)
        template = "/repos/{repo}/tarball/{ref}"
        first = self._call(
            "GET",
            template,
            f"/repos/{repo}/tarball/{commit}",
            self._token(repo),
            also_ok=frozenset({302}),
        )
        if first.status != 302 or first.location is None:
            raise GitHubError(f"GET {template}: expected a redirect")
        if not _may_download(first.location, self._api_base):
            raise GitHubError(
                f"GET {template}: the redirect is neither https nor on the API's own origin"
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(prefix=f".{dest.name}-download-", dir=dest.parent)
        archive = Path(name)
        try:
            with os.fdopen(handle, "wb") as out:
                self._stream_to(template, first.location, out)
            return extract_tarball(
                archive, dest, expected, lambda blob_id, limit: self._blob(repo, blob_id, limit)
            )
        finally:
            try:
                archive.unlink(missing_ok=True)
            except OSError as exc:  # it must not replace another error or undo a good tree
                _log.error("download not removed error=%s", type(exc).__name__)

    def _stream_to(self, template: str, url: str, out: BinaryIO) -> None:
        total = 0
        try:
            # a fresh request: only the client's non-secret default headers, no Authorization
            with (
                observed(self._observe, "GET", TARBALL_DOWNLOAD) as sent,
                self._http.stream("GET", url, headers={"Accept": "application/octet-stream"}) as r,
            ):
                sent.status = r.status_code
                if r.status_code != 200:
                    raise GitHubError(f"GET {template}: download answered status {r.status_code}")
                for chunk in r.iter_bytes():
                    total += len(chunk)
                    if total > MAX_BYTES:
                        raise GitHubError(f"GET {template}: download too large")
                    out.write(chunk)
        except (httpx.HTTPError, httpx.InvalidURL):
            raise GitHubError(f"GET {template}: transport error during download") from None


class _TooLarge(Exception):
    pass


def _changed_file(entry: dict[str, object]) -> ChangedFile | None:
    status = _str(entry["status"])
    mapped = _STATUS_MAP.get(status)
    if mapped is None:
        return None
    previous = entry.get("previous_filename")
    return ChangedFile(
        path=_str(entry["filename"]),
        status=mapped,
        previous_path=_str(previous) if mapped == "renamed" and previous is not None else None,
    )
