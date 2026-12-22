"""A fake GitHub over HTTP for the load test. It accepts any token.

It serves what ``GitHubAppClient`` and ``AppAuth`` ask for, in the shapes they read; it was not
compared with recorded answers of the real API. It has no rate limit and is never slow. Its state
is in memory. Every GitHub path is counted by the client's own endpoint template, so an endpoint
that only one of the two sides knows is seen.

Control endpoints for the measuring side are under ``/_fake/``. No pull request is open until the
sender opens it: the API's reconciler asks once at its start and would otherwise begin every
review before the first webhook.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final, cast

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse

from crossguard_ops.names import TARBALL_DOWNLOAD

from .synthetic import (
    AUTHOR_ID,
    DEFAULT_BRANCH,
    INSTALLATION_ID,
    Pull,
    Repository,
    World,
    changed_files,
)

SERVICE_NAME: Final = "crossguard-fake-github"
SUMMARY_KEPT: Final = 200


@dataclass
class StoredCheckRun:
    id: int
    name: str
    head_sha: str
    external_id: str
    created_at: float
    """Seconds since 1970 by this process's clock, as ``completed_at``."""
    status: str = "in_progress"
    conclusion: str | None = None
    completed_at: float | None = None
    """When it was first completed; a repeated update does not move it."""
    summary: str = ""
    """The first characters: enough to see that the service gave up on a review."""


@dataclass
class _State:
    world: World
    lock: threading.Lock = field(default_factory=threading.Lock)
    opened: set[tuple[str, int]] = field(default_factory=set[tuple[str, int]])
    check_runs: dict[int, StoredCheckRun] = field(default_factory=dict[int, StoredCheckRun])
    requests: Counter[str] = field(default_factory=Counter[str])
    unknown: int = 0
    tokens_on_archives: int = 0
    model_calls: int = 0


class _Answer(Exception):
    """Ends a request with this status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


Handler = Callable[[Request], Awaitable[Response]]


def _origin(request: Request) -> str:
    return str(request.base_url).rstrip("/")


async def _body(request: Request) -> dict[str, Any]:
    try:
        parsed: object = json.loads(await request.body())
    except ValueError:
        parsed = None
    if not isinstance(parsed, dict):
        raise _Answer(400, "expected a JSON object")
    return cast("dict[str, Any]", parsed)


def _number(text: str) -> int:
    if not text.isascii() or not text.isdecimal():
        raise _Answer(404, "Not Found")
    return int(text)


def _page(request: Request, items: list[Any], wrap: str | None = None) -> Response:
    """One page, with a ``Link`` header as long as there is another one."""
    size = min(max(int(request.query_params.get("per_page", "30")), 1), 100)
    page = max(int(request.query_params.get("page", "1")), 1)
    part = items[(page - 1) * size : page * size]
    headers: dict[str, str] = {}
    if page * size < len(items):
        following = request.url.include_query_params(page=page + 1)
        headers["Link"] = f'<{_origin(request)}{following.path}?{following.query}>; rel="next"'
    body: object = part if wrap is None else {"total_count": len(items), wrap: part}
    return JSONResponse(body, headers=headers)


def create_fake_app(world: World) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    state = _State(world)
    repositories = world.by_name

    def repository(request: Request) -> Repository:
        name = f"{request.path_params['owner']}/{request.path_params['name']}"
        found = repositories.get(name)
        if found is None:
            raise _Answer(404, "Not Found")
        return found

    def pull_json(repo: Repository, pull: Pull) -> dict[str, object]:
        side = {"id": repo.id, "full_name": repo.full_name}
        return {
            "number": pull.number,
            "state": "open",
            "title": f"Change {pull.number}",
            "draft": False,
            "body": "",
            "labels": [],
            "user": {"id": AUTHOR_ID, "login": "loadtest-author"},
            "head": {"ref": pull.head_ref, "sha": pull.head_sha, "repo": side},
            "base": {"ref": DEFAULT_BRANCH, "sha": pull.base_sha, "repo": side},
        }

    # ------------------------------------------------------------ GitHub's endpoints

    async def installation(request: Request) -> Response:
        repository(request)
        return JSONResponse({"id": INSTALLATION_ID})

    async def access_token(request: Request) -> Response:
        if _number(request.path_params["id"]) != INSTALLATION_ID:
            raise _Answer(404, "Not Found")
        expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat(timespec="seconds")
        return JSONResponse({"token": secrets.token_hex(16), "expires_at": expires}, 201)

    async def repo(request: Request) -> Response:
        found = repository(request)
        return JSONResponse(
            {"id": found.id, "full_name": found.full_name, "default_branch": DEFAULT_BRANCH}
        )

    async def one_pull(request: Request) -> Response:
        found = repository(request)
        number = _number(request.path_params["n"])
        with state.lock:
            is_open = (found.full_name, number) in state.opened
        if not is_open:
            raise _Answer(404, "Not Found")
        return JSONResponse(pull_json(found, found.pulls[number]))

    async def open_pulls(request: Request) -> Response:
        found = repository(request)
        with state.lock:
            numbers = sorted(n for name, n in state.opened if name == found.full_name)
        return _page(request, [pull_json(found, found.pulls[n]) for n in numbers])

    async def collaborators(request: Request) -> Response:
        repository(request)
        return _page(request, [{"id": AUTHOR_ID, "login": "loadtest-author"}])

    async def contents(request: Request) -> Response:
        commit = repository(request).resolve(request.query_params.get("ref", DEFAULT_BRANCH))
        file = None if commit is None else commit.files.get(request.path_params["path"])
        if file is None:
            raise _Answer(404, "Not Found")
        return Response(file.data, media_type="application/vnd.github.raw+json")

    async def compare(request: Request) -> Response:
        found = repository(request)
        base_name, _, head_name = str(request.path_params["basehead"]).partition("...")
        base, head = found.resolve(base_name), found.resolve(head_name)
        if base is None or head is None:
            raise _Answer(404, "Not Found")
        if head.parents != (base.sha,):
            raise _Answer(422, "this fake compares a pull request with its base only")
        files = [{"filename": path, "status": how} for path, how in changed_files(base, head)]
        return JSONResponse(
            {
                "merge_base_commit": {"sha": base.sha},
                "total_commits": 1,
                "commits": [{"sha": head.sha, "commit": {"message": head.message}}],
                "files": files,
            }
        )

    async def comments(request: Request) -> Response:
        repository(request)
        return _page(request, [])

    async def branch(request: Request) -> Response:
        name = request.path_params["branch"]
        found = repository(request)
        commit = None if name in found.commits else found.resolve(name)
        if commit is None:
            raise _Answer(404, "Not Found")
        return JSONResponse(
            {"ref": f"refs/heads/{name}", "object": {"type": "commit", "sha": commit.sha}}
        )

    async def tree(request: Request) -> Response:
        commit = repository(request).commits.get(request.path_params["sha"])
        if commit is None:
            raise _Answer(404, "Not Found")
        sha, entries = commit.tree
        if "recursive" not in request.query_params:
            entries = tuple(entry for entry in entries if "/" not in entry.path)
        return JSONResponse(
            {"sha": sha, "tree": [asdict(entry) for entry in entries], "truncated": False}
        )

    async def blob(request: Request) -> Response:
        data = repository(request).blobs.get(request.path_params["sha"])
        if data is None:
            raise _Answer(404, "Not Found")
        return Response(data, media_type="application/vnd.github.raw+json")

    async def tarball(request: Request) -> Response:
        found = repository(request)
        commit = found.resolve(request.path_params["ref"])
        if commit is None:
            raise _Answer(404, "Not Found")
        address = f"{_origin(request)}/_archive/{found.full_name}/{commit.sha}.tar.gz"
        return RedirectResponse(address, 302)

    async def archive(request: Request) -> Response:
        if "authorization" in request.headers:
            with state.lock:
                state.tokens_on_archives += 1
            raise _Answer(400, "a download address gets no token")
        found = repository(request)
        commit = found.commits.get(str(request.path_params["file"]).removesuffix(".tar.gz"))
        if commit is None:
            raise _Answer(404, "Not Found")
        top = f"{found.full_name.replace('/', '-')}-{commit.sha[:7]}"
        return Response(commit.archive(top), media_type="application/x-gzip")

    async def create_check_run(request: Request) -> Response:
        found = repository(request)
        body = await _body(request)
        if body.get("head_sha") not in found.commits:
            raise _Answer(422, "No commit found for SHA")
        with state.lock:
            run = StoredCheckRun(
                id=len(state.check_runs) + 1,
                name=str(body.get("name")),
                head_sha=str(body["head_sha"]),
                external_id=str(body.get("external_id", "")),
                created_at=time.time(),
            )
            state.check_runs[run.id] = run
        return JSONResponse({"id": run.id}, 201)

    async def update_check_run(request: Request) -> Response:
        repository(request)
        body = await _body(request)
        output: Any = body.get("output")
        with state.lock:
            run = state.check_runs.get(_number(request.path_params["id"]))
            if run is None:
                raise _Answer(404, "Not Found")
            run.status = str(body.get("status", run.status))
            conclusion = body.get("conclusion", run.conclusion)
            run.conclusion = None if conclusion is None else str(conclusion)
            if isinstance(output, dict):
                told = cast("dict[str, object]", output).get("summary", "")
                run.summary = str(told)[:SUMMARY_KEPT]
            if run.status == "completed" and run.completed_at is None:
                run.completed_at = time.time()
        return JSONResponse({"id": run.id})

    async def commit_check_runs(request: Request) -> Response:
        repository(request)
        name, sha = request.query_params.get("check_name"), request.path_params["sha"]
        with state.lock:
            runs = [
                run
                for run in state.check_runs.values()
                if run.head_sha == sha and name in (None, run.name)
            ]
            if request.query_params.get("filter", "latest") != "all":
                runs = list({run.name: run for run in runs}.values())  # ids grow
            listed = [
                {
                    "id": run.id,
                    "name": run.name,
                    "head_sha": run.head_sha,
                    "status": run.status,
                    "conclusion": run.conclusion,
                    "external_id": run.external_id,
                    "app": {"id": world.app_id},
                }
                for run in reversed(runs)
            ]
        return _page(request, listed, "check_runs")

    # ------------------------------------------------------------ control endpoints

    async def identity(request: Request) -> Response:
        del request
        with state.lock:
            return JSONResponse(
                {
                    "service": SERVICE_NAME,
                    "app_id": world.app_id,
                    "now": time.time(),
                    "requests": dict(state.requests),
                    "unknown": state.unknown,
                    "tokens_on_archives": state.tokens_on_archives,
                }
            )

    async def all_pulls(request: Request) -> Response:
        del request
        with state.lock:
            opened = set(state.opened)
        return JSONResponse(
            [
                {
                    "repository": {"id": found.id, "full_name": found.full_name},
                    "installation": {"id": INSTALLATION_ID},
                    "pull_request": pull_json(found, pull),
                    "opened": (found.full_name, pull.number) in opened,
                }
                for found in repositories.values()
                for pull in found.pulls.values()
            ]
        )

    async def open_one(request: Request) -> Response:
        body = await _body(request)
        found = repositories.get(str(body.get("repo")))
        if found is None or body.get("number") not in found.pulls:
            raise _Answer(404, "no such pull request")
        with state.lock:
            state.opened.add((found.full_name, int(body["number"])))
        return JSONResponse({"opened": True})

    async def all_check_runs(request: Request) -> Response:
        del request
        with state.lock:
            return JSONResponse([asdict(run) for run in state.check_runs.values()])

    async def model_calls(request: Request) -> Response:
        with state.lock:
            if request.method == "POST":
                state.model_calls += 1
            return JSONResponse({"count": state.model_calls})

    # ------------------------------------------------------------ routes

    async def answered(handler: Handler, request: Request) -> Response:
        try:
            return await handler(request)
        except _Answer as answer:
            return JSONResponse({"message": str(answer)}, answer.status)

    def serve(method: str, template: str, path: str, handler: Handler) -> None:
        async def endpoint(request: Request) -> Response:
            with state.lock:
                state.requests[template] += 1
            scheme = request.headers.get("authorization", "").partition(" ")
            if template != TARBALL_DOWNLOAD and (scheme[0] != "Bearer" or not scheme[2]):
                return JSONResponse({"message": "Requires authentication"}, 401)
            return await answered(handler, request)

        app.add_api_route(path, endpoint, methods=[method], response_model=None)

    def control(path: str, handler: Handler, *methods: str) -> None:
        async def endpoint(request: Request) -> Response:
            return await answered(handler, request)

        app.add_api_route(f"/_fake/{path}", endpoint, methods=[*methods], response_model=None)

    control("identity", identity, "GET")
    control("pulls", all_pulls, "GET")
    control("open", open_one, "POST")
    control("check-runs", all_check_runs, "GET")
    control("model-calls", model_calls, "GET", "POST")

    at = "/repos/{owner}/{name}"
    routes: Mapping[tuple[str, str], tuple[str, Handler]] = {
        ("POST", "/app/installations/{id}/access_tokens"): (
            "/app/installations/{id}/access_tokens",
            access_token,
        ),
        ("GET", "/repos/{repo}"): (at, repo),
        ("GET", "/repos/{repo}/installation"): (f"{at}/installation", installation),
        ("GET", "/repos/{repo}/pulls"): (f"{at}/pulls", open_pulls),
        ("GET", "/repos/{repo}/pulls/{n}"): (f"{at}/pulls/{{n}}", one_pull),
        ("GET", "/repos/{repo}/collaborators"): (f"{at}/collaborators", collaborators),
        ("GET", "/repos/{repo}/contents/{path}"): (f"{at}/contents/{{path:path}}", contents),
        ("GET", "/repos/{repo}/compare/{base}...{head}"): (f"{at}/compare/{{basehead}}", compare),
        ("GET", "/repos/{repo}/issues/{n}/comments"): (f"{at}/issues/{{n}}/comments", comments),
        ("GET", "/repos/{repo}/git/ref/heads/{branch}"): (
            f"{at}/git/ref/heads/{{branch:path}}",
            branch,
        ),
        ("GET", "/repos/{repo}/git/trees/{sha}"): (f"{at}/git/trees/{{sha}}", tree),
        ("GET", "/repos/{repo}/git/blobs/{sha}"): (f"{at}/git/blobs/{{sha}}", blob),
        ("GET", "/repos/{repo}/tarball/{ref}"): (f"{at}/tarball/{{ref:path}}", tarball),
        ("GET", TARBALL_DOWNLOAD): ("/_archive/{owner}/{name}/{file}", archive),
        ("POST", "/repos/{repo}/check-runs"): (f"{at}/check-runs", create_check_run),
        ("PATCH", "/repos/{repo}/check-runs/{id}"): (f"{at}/check-runs/{{id}}", update_check_run),
        ("GET", "/repos/{repo}/commits/{sha}/check-runs"): (
            f"{at}/commits/{{sha}}/check-runs",
            commit_check_runs,
        ),
    }
    for (method, template), (path, handler) in routes.items():
        serve(method, template, path, handler)
    app.state.templates = frozenset(template for _, template in routes)

    async def unknown(request: Request) -> Response:
        del request
        with state.lock:
            state.unknown += 1
        return JSONResponse({"message": "Not Found"}, 404)

    methods = ["GET", "POST", "PUT", "PATCH", "DELETE"]
    app.add_api_route("/{rest:path}", unknown, methods=methods, response_model=None)
    return app
