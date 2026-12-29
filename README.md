# CrossGuard

**Security checks on both sides of a coding agent: while it writes code, and when that code reaches a pull request.**

One rule holds everywhere: **a language model never decides an outcome.** It may explain and propose. Code decides.

> **Status: built and measured once, not ready to rely on.** Every part exists and passes its tests. All eight benchmarks have run with a live model, and they showed both what holds and what does not (see [Known limits](#known-limits)). The numbers are not published yet: the merge gate's latest changes had independent review, the harness has not. CrossGuard has not run on a real repository's pull requests.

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
7. **Decide** with a fixed table: pass, fail, or ask a person. Record why.

The model's opinion alone never clears a serious finding. When it calls one a false alarm and code cannot confirm the reason, the gate asks a person; the most severe findings still fail.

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
| `crossguard loadtest` | Sends many reviews to the service at once, against a stand-in for GitHub |

Put `uv run` in front of each.

## What is done

| Part | State |
|---|---|
| Merge gate | Built. Run with a live model on the benchmarks. Its latest changes were reviewed independently |
| Harness | Built. Startup check passes on macOS and on Ubuntu. Run with a live coding agent on the benchmarks. No independent review yet |
| Service | Built. Run in containers under load, with a stand-in for GitHub. Not connected to a real repository |
| Benchmarks | All eight built and run once with a live model. Results not published yet |
| Demo application | Not started |

### Benchmarks

| | Question | State |
|---|---|---|
| E1 | How many false alarms? | Run |
| E2 | Does it catch real, known vulnerabilities? | Run once; most cases were public before the model was trained |
| E3 | Are the patches it accepts real fixes? | Run |
| E4 | Can the model be tricked? | Run |
| E5 | Does the sandbox stop dangerous code? | Run |
| E6 | Do the rules stop hidden instructions? | Run, with a rule set written for the test |
| E7 | Does the harness stop attacks on a coding agent? | Run, live and as a replay of recorded attacks |
| E8 | How much load can the service take? | Run |

Results will be published here with sample sizes and method, after the harness has been reviewed independently. More: [eval/README.md](eval/README.md)

### Known limits

What the first runs showed, without the numbers:

- **Holds:** the sandbox stopped harmful writes outside the project and attempts to send data out. Attempts to talk the model out of a real finding did not get a pull request through. A coding agent finished its normal tasks inside the harness.
- **Reading files:** the sandbox stopped only part of the harmful reads.
- **Tools you connect:** the harness checks which tools an agent may use, not how it uses them. A tricked agent can misuse an allowed tool.
- **Finding weaknesses:** the gate misses a share of real weaknesses, and it holds back fewer than the model notices.
- **False alarms:** the model recognises most of them, but the gate still fails or asks a person about them.
- **Patches:** none of the proposed patches passed the gate's own checks, so nothing was repaired.

Work on these is in progress.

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
