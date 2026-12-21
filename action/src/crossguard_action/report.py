"""What the advisory Action writes: the notice, the escaped summary and the step summary file."""

from __future__ import annotations

import html
import re
from collections.abc import Iterable, Mapping
from typing import Final

import httpx

from crossguard_contracts import Conclusion

ADVISORY_CHECK_NAME: Final = "CrossGuard (advisory)"
"""Never the pipeline's ``CHECK_RUN_NAME``: this check must not stand in for the App's."""

API_VERSION: Final = "2022-11-28"
USER_AGENT: Final = "crossguard-action"
TIMEOUT_SECONDS: Final = 30.0
_REPO_RE: Final = re.compile(r"[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}")
_SHA_RE: Final = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")

ADVISORY_NOTICE: Final = (
    "**CrossGuard (advisory).** This result is advisory and is not a merge gate. It does not "
    "replace the required CrossGuard check from the GitHub App. The workflow that produced it "
    "comes from the pull request and the pull request can edit it."
)

_MARKDOWN_SPECIALS: Final = frozenset("\\`*_[]()!#|~@")
_LEADING_COMMAND: Final = re.compile(r"(?m)^([ \t]*)::")


def neutralise(text: str) -> str:
    """Backslash-escape the characters markdown reads as links, images, headings or tables.

    Also ``@`` and the ``//`` after a scheme colon, so a bare address does not turn into a link
    or a mention.
    """
    escaped = "".join(f"\\{c}" if c in _MARKDOWN_SPECIALS else c for c in text)
    escaped = escaped.replace("://", ":\\/\\/")
    # a line that starts with "::" is a workflow command when printed in a job log
    return _LEADING_COMMAND.sub(r"\1:\\:", escaped)


def untrusted(text: str) -> str:
    """Text taken from an event: html-escaped, then neutralised."""
    return neutralise(html.escape(text))


def render_summary(
    conclusion: Conclusion, pipeline_summary: str, extra_lines: Iterable[str] = ()
) -> str:
    """The notice first, then the conclusion, the pipeline's own summary and code-written lines.

    The pipeline summary is already html-escaped; each of its lines is neutralised here.
    ``extra_lines`` are written by this package; event text in them must go through
    ``untrusted`` first.
    """
    lines = [ADVISORY_NOTICE, "", f"Advisory conclusion: `{conclusion.value}`", ""]
    lines.extend(neutralise(line) + "  " for line in pipeline_summary.splitlines())
    extras = list(extra_lines)
    if extras:
        lines.append("")
        lines.extend(extras)
    return "\n".join(lines)


def write_step_summary(text: str, environ: Mapping[str, str]) -> bool:
    """Append to the file named by ``GITHUB_STEP_SUMMARY``; ``False`` when unset or unwritable."""
    path = environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return False
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    except OSError:
        return False
    return True


class CheckRunRefused(Exception):
    """GitHub refused, or could not be asked. The message is built from the status alone.

    Never the response body, the request or the underlying exception's text: any of those
    could carry the token or text the pull request controls.
    """

    def __init__(self, status: int | None, reason: str = "") -> None:
        if reason:
            message = reason
        elif status is None:
            message = "transport error"
        else:
            message = f"HTTP {status}"
        super().__init__(message)
        self.status = status


class CheckRunClient:
    """Creates and concludes one advisory Check Run over the REST API.

    The token is sent only as an ``Authorization`` header and is kept out of ``repr``. Nothing
    is read from a response except the new run's id; no redirect is followed.
    """

    def __init__(
        self, base_url: str, token: str, transport: httpx.BaseTransport | None = None
    ) -> None:
        self._base_url = base_url
        self._token = token
        self._http = httpx.Client(
            base_url=base_url,
            timeout=TIMEOUT_SECONDS,
            follow_redirects=False,
            transport=transport,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": USER_AGENT,
            },
        )

    def __repr__(self) -> str:
        return f"CheckRunClient(base_url={self._base_url!r})"

    def close(self) -> None:
        self._http.close()

    def _send(self, method: str, path: str, body: dict[str, object]) -> httpx.Response:
        try:
            reply = self._http.request(
                method, path, json=body, headers={"Authorization": f"Bearer {self._token}"}
            )
        except (httpx.HTTPError, httpx.InvalidURL):
            # Dropped without chaining: its text can carry the request, and the request the token.
            raise CheckRunRefused(None) from None
        if not 200 <= reply.status_code < 300:
            raise CheckRunRefused(reply.status_code)
        return reply

    def create(self, repo: str, head_sha: str) -> int:
        _check_repo(repo)
        if not _SHA_RE.fullmatch(head_sha):
            raise CheckRunRefused(None, "invalid commit sha")
        reply = self._send(
            "POST",
            f"/repos/{repo}/check-runs",
            {"name": ADVISORY_CHECK_NAME, "head_sha": head_sha, "status": "in_progress"},
        )
        try:
            found = reply.json()["id"]
        except (ValueError, KeyError, TypeError):
            raise CheckRunRefused(reply.status_code, "unexpected reply") from None
        if isinstance(found, bool) or not isinstance(found, int) or found < 1:
            raise CheckRunRefused(reply.status_code, "unexpected reply")
        return found

    def conclude(self, repo: str, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        _check_repo(repo)
        if isinstance(check_run_id, bool) or check_run_id < 1:
            raise CheckRunRefused(None, "invalid check run id")
        self._send(
            "PATCH",
            f"/repos/{repo}/check-runs/{check_run_id}",
            {
                "status": "completed",
                "conclusion": conclusion.value,
                "output": {
                    "title": f"CrossGuard (advisory): {conclusion.value}",
                    "summary": summary,
                },
            },
        )


def _check_repo(repo: str) -> None:
    owner, _, name = repo.partition("/")
    if not _REPO_RE.fullmatch(repo) or owner in {".", ".."} or name in {".", ".."}:
        raise CheckRunRefused(None, "invalid repository name")
