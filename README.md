# CrossGuard

**Security checks on both sides of a coding agent: while it writes code, and when that code reaches a pull request.**

One rule holds everywhere: **a language model never decides an outcome.** It may explain and propose. Code decides.

> **Status: built, not proven.** All the main parts exist and pass their tests, but those tests use stand-ins for the model, GitHub and Temporal. CrossGuard has not run with a live model or on a real pull request, there are no benchmark results, and nobody has reviewed it independently. Do not rely on it yet.

## Why

- **While writing:** text the agent reads (an issue, a web page, a file) can steer it into leaking secrets or running harmful commands.
- **At review:** generated code can be vulnerable, and a reviewer that trusts a model can be talked out of a real finding.

## How it works

```mermaid
flowchart LR
    M["security-arch.yaml<br/>your rules, from the default branch"]
    M --> H
    M --> V
    A["Coding agent"] --> H["Harness<br/>checks every tool call"]
    H -->|"allowed"| P["Pull request"]
    H -->|"denied"| B["Blocked, with a reason"]
    P --> V["Merge gate<br/>scans, checks, decides"]
    V --> R["One GitHub check<br/>pass or fail, with reasons"]
    H --> L[("Audit log")]
    V --> L
```

### Harness: while the agent writes

| Layer | What it does |
|---|---|
| Sandbox | Limits which files and network addresses commands can reach |
| Policy | Allows, denies or asks before each tool call |
| Proxy | Pushes code and opens pull requests, so the agent never holds those credentials |

More: [harness/README.md](harness/README.md)

### Merge gate: when a pull request opens

1. **Scan** with Gitleaks, Semgrep, Bandit and OSV-Scanner.
2. **Check** the change against your rules in `security-arch.yaml`.
3. **Sort** the findings: new or old, production or test code.
4. **Ask** a model about what is left. It has no tools.
5. **Verify** the answer with code: its quotes must exist and its reasons must hold.
6. **Propose** a patch and test it in a sandbox. Nothing is applied for you.
7. **Decide** with a fixed table, and record why.

### Service: running it for a repository

A GitHub App receives the webhooks, Temporal runs the reviews, PostgreSQL stores them, and Grafana shows them. The audit log is chained, so later changes to it can be detected.

More: [deploy/README.md](deploy/README.md)

## Try it

You need Python 3.12 or newer and [uv](https://docs.astral.sh/uv/).

```sh
uv sync --all-packages --dev
uv run crossguard doctor
uv run crossguard review --event packages/testkit/src/crossguard_testkit/fixtures/webhooks/pull_request_opened.json
```

- `doctor` lists what is missing on your machine. Most of it is only needed to run the service yourself.
- `review` runs all the steps on a sample event, with stand-ins for GitHub and the model. It ends in `failure`, as it should: the sample has no `security-arch.yaml`.

| Command | What it does |
|---|---|
| `crossguard harness` | Sets up and runs a protected agent session |
| `crossguard why ID` | Explains a decision from a session |
| `crossguard audit verify` | Checks that the audit log was not changed |
| `crossguard serve`, `crossguard worker` | Run the service |
| `crossguard advisory` | Runs the checks that need no model, as a [GitHub Action](action/README.md) |

Put `uv run` in front of each.

## What is done

| Part | State |
|---|---|
| Merge gate | Built. Not run with a live model |
| Harness | Built. Startup check passes on macOS, not tried on Linux. No session with a live model |
| Service | Built. The containers have not been started, and it still needs an update for the finished merge gate |
| Benchmarks | Partly built. No results yet |

### Benchmarks

| | Question | State |
|---|---|---|
| E1 | How many false alarms? | Built, not run |
| E2 | Does it catch real, known vulnerabilities? | Built, not run |
| E3 | Are the patches it accepts real fixes? | Not built |
| E4 | Can the model be tricked? | Built, not run |
| E5 | Does the sandbox stop dangerous code? | Partly built |
| E6 | Do the rules stop hidden instructions? | Not built |
| E7 | Does the harness stop attacks on a coding agent? | Partly built |
| E8 | How much load can the service take? | Built, not run |

Results will be published here with sample sizes and method. More: [eval/README.md](eval/README.md)

## Where things are

| Path | Contents |
|---|---|
| `packages/pipeline/` | The steps of the merge gate |
| `packages/contracts/` | Shared data formats |
| `packages/audit/` | The audit log |
| `packages/testkit/` | Stand-ins and samples for tests |
| `harness/`, [`policy/`](policy/README.md) | The harness and its rules |
| `services/` | Webhook API, workers, patch sandbox, load test |
| `cli/`, `action/` | The `crossguard` command and the GitHub Action |
| `eval/` | Benchmarks |
| `deploy/` | Containers and dashboards |

## Development

```sh
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest -q -m "not integration"
opa test policy/
```

Branch and pull request rules: [CONTRIBUTING.md](CONTRIBUTING.md)

## Licence

Copyright 2026 Krish Kuchroo. Licensed under the [Apache License 2.0](LICENSE).
