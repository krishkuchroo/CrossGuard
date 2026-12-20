# CrossGuard

**Security checks on both sides of a coding agent: while it writes code, and when that code reaches a pull request.**

> **Status: early development.** The design is complete and the build is in progress. Nothing here is released or ready for use yet. This page describes what is being built and will be updated as each part lands.

## Why

Coding agents can read a repository, run commands and open pull requests. That creates two separate risks:

- **At authoring time**, an agent can be steered by text it reads (an issue, a web page, a file) into leaking secrets or running commands it should not.
- **At review time**, generated code can carry vulnerabilities, and a review step that trusts a language model's opinion can be talked out of a real finding.

CrossGuard addresses both, and keeps one rule throughout: **a language model never decides an outcome.** Models may explain and propose; deterministic checks decide.

## What it does

### Pull request verifier

Runs on every pull request and reports a single required check.

1. **Scan** with established tools: Gitleaks, Semgrep, Bandit and OSV-Scanner.
2. **Check conformance** against a security manifest read from the default branch, never from the pull request under review.
3. **Triage** findings: new versus existing, production versus test code.
4. **Verify** each remaining finding with an isolated model that has no tools and no network access.
5. **Corroborate** the model's answer mechanically: evidence must quote the code, the stated reason must hold at the scanner's location, and repeat runs must agree.
6. **Decide** with a fixed rule table, and record the reason for every decision.

### Authoring harness

Wraps a coding-agent session in layered controls:

- an operating-system sandbox that limits file and network access,
- no long-lived credentials inside the session,
- a policy decision point (Open Policy Agent) consulted before each tool call,
- a proxy that exposes only checked operations for pushing code and opening pull requests.

### Platform

A webhook receiver, a durable workflow engine (Temporal), PostgreSQL, traces and dashboards, and a tamper-evident audit log.

## Repository layout

| Path | Contents |
|---|---|
| `packages/contracts/` | Shared data models and JSON Schemas |
| `packages/pipeline/` | Verifier stages and the decision gate |
| `packages/audit/` | Audit log and integrity checks |
| `packages/testkit/` | Shared fakes and fixtures |
| `services/` | Webhook API, workflow worker, patch sandbox |
| `harness/` | Authoring-time controls |
| `policy/` | Policy rules and their tests |
| `eval/` | Benchmark runners and scoring |
| `deploy/` | Container and observability configuration |

Directories appear as each part is built.

## Roadmap

| Milestone | Outcome |
|---|---|
| 0 | End-to-end skeleton: recorded event in, check conclusion out |
| 1 | Deterministic gate: scanners, manifest checks, decision records |
| 2 | Verifier: model stage, corroboration, patch proposals |
| 3 | Authoring harness: sandbox, policy, proxy |
| 4 | Service: durable workflows, traces, dashboards, load test |

Evaluation against public benchmarks follows each milestone, and results will be published here with sample sizes and method.

## Development

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). Setup instructions will be added with milestone 0.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the branch and pull request conventions.

## Licence

Copyright 2026 Krish Kuchroo. Licensed under the [Apache License 2.0](LICENSE).
