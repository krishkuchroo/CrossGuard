# Contributing

## Branches

- `main` is always in a working state. Nothing is committed to it directly.
- Each piece of work is built on its own branch and merged into `main` through a pull request.
- Branch names: `<area>/<short-description>`, for example `pipeline/gate-table` or `harness/policy-daemon`.

## Commits

```
<area>: <what changed, imperative, under 72 characters>

Why: <the reason for the change>
Upstream: <what this depends on or expects from what feeds it, or "none">
Downstream: <what changes for what consumes it, or "none">
```

## Pull requests

Every pull request fills in the template: **What**, **Why**, **Upstream impact**, **Downstream impact** and **Verification**. A check fails the pull request if any of the first four is empty.

Keep descriptions short and specific. State effects on other components plainly, including "None".

## Checks

| Workflow | Runs | Purpose |
|---|---|---|
| CI / Lint and format | every pull request | `ruff check`, `ruff format --check` |
| CI / Type check | every pull request | `pyright` |
| CI / Unit tests | every pull request | `pytest`, excluding integration tests; then the skeleton run |
| PR description | every pull request | required sections are filled in |
