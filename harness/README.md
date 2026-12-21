# crossguard-harness

The launcher, sandbox profile, hook client, policy decision point and policy pack for
coding-agent sessions (lane H, phases 1 and 2). It is early development: this describes what the
code does today, not what the harness is meant to become.

## Commands

`crossguard-harness` is a console script; the same commands are meant to be reachable as
`crossguard harness ...` once the dispatcher registers them (see below).

### `init --profile NAME [--workspace DIR] [--manifest-ref REF] [--toolchain-dir DIR ...]`

1. Reads `security-arch.yaml` from the default branch (`refs/remotes/origin/HEAD`, or the ref given
   with `--manifest-ref`) with git. The working-tree copy is never read.
2. Generates the sandbox profile and the permission rules for the named agent profile and writes
   them into a throwaway session directory under the harness home (default
   `~/.config/crossguard`, or `CROSSGUARD_HOME`).
3. Starts one headless session with those settings and runs one probe per generated deny rule
   that has an existing target, plus control probes. A result is taken only from the tool result
   of the exact fixed command.
4. Writes an install record (`<harness home>/installs/<workspace id>/<profile>.json`) only when
   every probe passed and the session reported no issue. Otherwise it exits 1, prints one line per
   probe that did not pass (`not_run` and `inconclusive` are named as such) and writes nothing.
   There is no option to skip probes or accept part of the result.

It prints the manifest anchor (ref, commit, digest), the claude path and version, the limits below
and one line per probe saying what was observed ("observed blocked" or "observed allowed").

### `run --profile NAME [--workspace DIR] [--audit-only] [-- CLAUDE_ARGS...]`

Regenerates the profile from the default-branch manifest and refuses (exit 2, with the command that
fixes it) when there is no install record, when the regenerated `sandbox_digest` differs from the
recorded one, when the `claude` path or version differs from the recorded one, or when the version
is below 2.1.314. It also refuses when `opa` is not found on a `PATH` entry outside the workspace,
when the hook interpreter, the harness package or the policy directory lies inside the workspace,
and when the policy decision point does not listen within 5 s (nothing is started in that case).

Otherwise it writes `settings.json` (with the `hooks` entry), an empty `mcp.json`, `hook.json` and
`pdp.json` into a new 0700 session directory, starts the policy decision point as a child process
with an empty environment (only a minimal `PATH`), prints the layer list to stderr, starts
`claude` with `--setting-sources user`, `--settings`, `--strict-mcp-config`, `--mcp-config` and
`--tools`, with the credential variables removed from its environment, exits with the child's exit
code and stops the policy decision point afterwards. Arguments that would replace what the harness
fixes (for example `--settings`) are refused.

Mode and headless are fixed at launch in `pdp.json` and `hook.json` and shown in the layer line.
`--audit-only` sets mode `audit_only`: every decision is computed and recorded, and nothing is
denied. `-p`, `--print` or a short-flag group containing `p` among the pass-through arguments sets
headless; that detection is conservative, and a wrong "headless" only turns a prompt into a deny.
In a headless session a decision that would ask for approval is a deny.

Install records written before the hook registration became part of the sandbox digest no longer
match: `run` refuses them until `init` is run again.

Exit codes: 0 (init: all probes passed; run: the child's code), 1 (init: probes did not all pass),
2 (refused or usage error).

## Enforcement layers

| Layer | State |
| --- | --- |
| agent sandbox (generated settings) | built |
| credential scrub of the session environment | built |
| permission rules | built |
| hooks and policy decision point | built; `run` prints it as `active` with policy version, mode and headless |
| MCP proxy | not built (phase 3); `run` prints it as `not_built` |

## Hook, decision point and policy pack

What the code does today:

- **Hook client** (`python -I -m crossguard_harness.hook --session-dir DIR`): registered for
  `PreToolUse` on every tool (matcher `*`, timeout 10 s, `onFailure` block). It reads `hook.json`
  from the session directory, normalises and labels the call, takes a locked sequence number, asks
  the policy decision point over `pdp.sock` and prints a `deny`, an `ask` or nothing. It never
  prints `allow`. Any failure is a deny, except that a read of a workspace file that matches no
  secret path is allowed while the decision point cannot be reached.
- **Policy decision point** (`python -I -m crossguard_harness.pdp`): serves one connection at a
  time on a unix socket in the session directory. It adds taint labels (monotonic within the
  session, kept in `taint.jsonl`), asks the policy engine, applies mode and headless, and appends
  each decision to a hash-chained `audit.jsonl`. Other files it keeps in the session directory:
  `seq/` (hook sequence counters), `policy-bundle/` (a private copy of `policy/` taken at start)
  and `pdp.log` (its output, mode 0600).
- **Policy pack** (`policy/`, Rego, evaluated by `opa eval`): see `policy/README.md`. `opa` 1.x
  must be on `PATH`; `run` finds it only on entries outside the workspace.

## What was run

- Unit tests with fakes, plus `opa test policy/` for the Rego rules.
- One end-to-end test with real processes: the hook process, the policy decision point process
  over `pdp.sock` and real `opa` (a workspace read passes, a `.env` read is denied, an unlisted
  fetch is denied and taints the session, a protected-file edit then asks, or is denied in a
  headless run), and two `run` tests that use the same real processes in place of the coding agent (no `claude` is started).
- The hook has not run in a real Claude Code session. Its output shape follows the hooks
  reference and is first exercised in a real session in the later test campaign.
- Tests that need `opa` skip where it is absent. CI has no `opa` today, so they skip there.

## Real-session probe

`harness/tests/probes/test_probe_integration.py` runs `init` against a real session. It is written
and has not been run: the unit tests use a stub executable and injected runners, and nothing in the
build starts `claude`. Whether the generated settings do what they are meant to is untested until
that test is run.

## Limits `init` prints

- `~/.claude/settings.json` still merges into harness sessions (`--setting-sources user`); lists
  there can widen the sandbox, and only probed rules show it.
- Project settings are not loaded; project `CLAUDE.md` and rules may not load either.
- `unenforced_for_new_files`: manifest patterns the platform's sandbox cannot cover for files that
  do not exist yet (listed per pattern; `none` when there are none, as on macOS).
- `not probed`: generated rules with no existing target to probe, and the tool-permission rules.

## Registering the commands in the `crossguard` dispatcher

The `cli/` package owns the dispatcher; this package does not edit it. It needs one import and one
call, plus a dispatch branch:

```python
from crossguard_harness import cli as harness_cli

harness_cli.register(subcommands)  # in build_parser(), next to the review parser

if args.command == "harness":  # in main()
    return harness_cli.run(args)
```

`register(subcommands)` adds a `harness` subcommand with `init` and `run` below it; the chosen one
is in `args.harness_command`.

## Tests

```
uv run pytest harness -q -m "not integration"
```
