# CrossGuard advisory action

A composite GitHub Action that runs `crossguard advisory` on a `pull_request` event. It runs
the pipeline's deterministic stages with no model call, no patch sandbox and no configured
secret, and labels the result advisory.

## What runs

- `astral-sh/setup-uv`, pinned by commit SHA, then
  `uv run --project <this repository> --package crossguard-cli --frozen --no-dev crossguard advisory`,
  so dependencies come from this repository's lockfile.
- The pipeline stages as they exist at the pinned commit. Several are stubs today, so the
  result says little yet; this action does not claim more than the stages do.
- The model and the patch sandbox are replaced by ports that refuse every call and count it.
  A non-zero count makes the command exit 1.
- The audit chain is written to a SQLite file under `RUNNER_TEMP`, finished and verified. A
  problem is reported in the step summary. Nothing is uploaded.

## Use

Copy `examples/crossguard-advisory.yml` into `.github/workflows/` and replace the zeros after
`@` with the full SHA of a commit you have reviewed. The workflow triggers on `pull_request`
only, with `contents: read` and `checks: write`, and its checkout uses
`persist-credentials: false`.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `fail-on` | `failure` | `failure` exits 1 when the conclusion is `failure` or `action_required`; `never` always exits 0 (except on a model or sandbox call). |
| `manifest` | none | Path of a `security-arch.yaml`, relative to the workspace. |

## Exit codes

- 0: done, or `fail-on: never`.
- 1: the conclusion is `failure` or `action_required` with `fail-on: failure`, or the model or
  sandbox was called.
- 2: usage error, an unreadable event or manifest, an audit store error, or an event other
  than `pull_request` (including `pull_request_target`, which is refused because it would run
  pull request code with the base repository's token).

## Reporting

- Same-repository pull request with the workflow's token: a Check Run named
  `CrossGuard (advisory)`, never the App's `CrossGuard`.
- The only credential used is the workflow's automatic `github.token`. No configured secret is
  read, and the example workflow grants it `contents: read` and `checks: write` and nothing else.
- On a fork pull request GitHub makes that token read-only, so no check is posted.
- Fork, no token, a non-https `GITHUB_API_URL`, a 403 or 404, or any transport error: the step
  summary only. Posting never changes the exit code, and the token is not written to output.
- Every summary starts with the advisory notice. Pull request titles and bodies are not
  rendered; other event text is escaped.

## Limits

- The workflow file, the pinned action reference and the `manifest` path come from the pull
  request, so the pull request can edit or remove them. The App's required check, which reads
  the manifest from the default branch, is separate.
- Advisory only: it is not a merge gate.

## Not built

- Installing pinned scanners in the runner.
- The scheduled full scan of the default branch: any event other than `pull_request` exits 2,
  and a strict expected-fail test records the gap.
