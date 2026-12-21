# crossguard-harness

The launcher, sandbox profile, hook client, policy decision point, policy pack and MCP proxy for
coding-agent sessions (lane H, phases 1 to 3). It is early development: this describes what the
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

Otherwise it writes `settings.json` (with the `hooks` entry), `mcp.json` (one server, `crossguard`,
see below), `hook.json`, `pdp.json` and `proxy.json` into a new 0700 session directory, starts the
policy decision point as a child process with an empty environment (only a minimal `PATH`), then
starts the MCP proxy, prints the layer list to stderr, starts `claude` with `--setting-sources
user`, `--settings`, `--strict-mcp-config`, `--mcp-config` and `--tools`, with the credential
variables removed from its environment, exits with the child's exit code and stops the proxy and
then the policy decision point afterwards. If `proxy.sock` does not accept a connection within
10 s plus 20 s per declared upstream server, `run` exits 2 and `claude` is not started. Arguments
that would replace what the harness fixes (for example `--settings`) are refused.

Mode and headless are fixed at launch in `pdp.json` and `hook.json` and shown in the layer line.
`--audit-only` sets mode `audit_only`: every decision is computed and recorded, and nothing is
denied. `-p`, `--print` or a short-flag group containing `p` among the pass-through arguments sets
headless; that detection is conservative, and a wrong "headless" only turns a prompt into a deny.
In a headless session a decision that would ask for approval is a deny.

Install records written before the hook registration, and again before the MCP proxy registration,
became part of the sandbox digest no longer match: `run` refuses them until `init` is run again.
`init`'s throwaway probe session still has an empty `mcp.json`.

### `mcp-hash`

Reads one MCP tool object as JSON on standard input (at most 1 MiB) and prints its descriptor hash:
the SHA-256 of the canonical JSON of the whole object. A manifest author pins a tool with that
value in `mcp_servers[].tools`. Input that is not one tool object with a string `name` exits 2
with "the input is not one MCP tool object".

Exit codes: 0 (init: all probes passed; run: the child's code; mcp-hash: printed), 1 (init: probes
did not all pass), 2 (refused or usage error).

## Enforcement layers

| Layer | State |
| --- | --- |
| agent sandbox (generated settings) | built |
| credential scrub of the session environment | built |
| permission rules | built |
| hooks and policy decision point | built; `run` prints it as `active` with policy version, mode and headless |
| MCP proxy | built; `run` prints it as `active` with the number of declared upstream servers and whether gitleaks was found |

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

## MCP proxy and git tools

What the code does today:

- **Registration.** `run` writes an `mcp.json` with one server, `crossguard`, whose command is
  `python -I -m crossguard_harness.proxy_relay --session-dir DIR` with an empty `env`. The relay
  imports the standard library only, parses nothing and copies bytes between its standard streams
  and `proxy.sock`. No `mcp__crossguard__*` entry is added to `permissions.allow`: the hook and the
  policy decision point decide, and the permission mode still prompts. The registration shape is
  part of the sandbox digest.
- **Proxy child** (`python -I -m crossguard_harness.proxy --session-dir DIR`). It reads
  `proxy.json`, starts the upstream servers, then listens on `proxy.sock` (mode 0600). It is the
  only process given the launcher's credentials: `GH_TOKEN` or `GITHUB_TOKEN` (else one `gh auth
  token` at start), the ssh agent socket and the git transport variables, through a fixed list of
  names. The token is held in memory and replaced by `[redacted]` in its audit events. Files it
  keeps in the session directory: `proxy.json` (written by `run`), `proxy.log` (its output, mode
  0600), `proxy-audit.jsonl` (its own hash chain, `harness-proxy:<root session>`, linked to the
  decision point's chain) and `proxy-status.json` (what started and what did not).
- **Wire.** Newline-delimited JSON-RPC 2.0, tools only: `initialize`, `ping`, `tools/list`,
  `tools/call`. The tool list is computed once at start and does not change in the session.
- **Descriptor pinning.** An upstream tool is exposed as `<server>__<tool>` only when the SHA-256
  of the canonical JSON of its whole `tools/list` object equals the pin in the manifest on the
  default branch. A tool with another hash, or one the manifest does not list, is not exposed; a
  call to it is refused with a code-written line naming the server, the tool and `descriptor hash
  mismatch` (or `not in profile`), and an audit event is written. Nothing from a refused
  descriptor reaches the session.
- **Upstream calls**, in this order: the tool is pinned; the arguments fit the pinned input schema
  (the refusal names the first failing path, not the value); the server's circuit breaker is
  closed (three failures in a row open it for 60 s); the decision point is asked as `source:
  proxy` with the label `mcp_call`, which taints the session before any contact; only an effective
  allow is forwarded, with a 30 s timeout. A timeout, a transport error or an upstream error gives
  `upstream <server> failed: timeout|transport|error` and never the upstream's text. A decision
  point that does not answer is a refusal. The proxy's requests carry the session id
  `proxy:<root session>` and their own sequence numbers.
- **Upstream servers** are started with `docker run --rm -i --network none --read-only --cap-drop
  ALL --security-opt no-new-privileges --pids-limit 256` and the manifest's mounts. A mount source
  must be absolute, exist, and not be or contain the harness home, the git directory or a
  credential store; a workspace root that holds the git directory therefore cannot be mounted.
  A server with an `egress` list is not started: the egress proxy for containers is not built,
  and `run` prints `MCP proxy: server NAME unavailable: ...`. A missing `docker` makes every
  upstream server unavailable and the git tools still work.
- **Git tools**, each asking the decision point first and acting only on an effective allow; a
  refusal is `<rule id>: <reason>; would change if: <...>` plus a `decision: <id>` line:
  - `git_push(remote, branch)`: remote by name only; the proxy reads the outgoing range from the
    remote, runs `gitleaks` over the patches of every commit in it, matches the changed paths
    against the manifest's protected, approval and secret lists, and sends the matching labels.
    Without `gitleaks` on `PATH`, every push is refused. On allow it pushes
    `refs/heads/<branch>:refs/heads/<branch>` without force.
  - `git_fetch(remote)`: `--no-tags --no-recurse-submodules`.
  - `open_pull_request(...)`: refused before the decision point unless the head branch was pushed
    with `git_push` in this session; title at most 256 and body at most 65536 characters.
  - `view_issue(repository, number)`: the decision point is asked with `issue_or_pr_view` first;
    the text comes back between delimiter lines, capped at 64 KiB.
  - `get_decision(id)`: the agent copy of a decision record from the session's two audit files,
    never the full record.
  Two Rego rules back these (see `policy/README.md`).
- **`mcp-hash`** prints the pin for a tool object (see above).

Known gaps:

- Upstream servers with an `egress` list are not started, because the container egress proxy is not
  built.
- The proxy cannot ask the user: a `require_approval` answer for a proxy tool is a refusal. An
  expected-fail test records this.
- Proxy tools are not usable in a headless (`-p`) session: no allow rule is generated for them, so
  the permission layer refuses them there.
- Every call to a `crossguard` tool taints the session through the `mcp_call` label.
- The platform's decision store is a seam: `get_decision` reads only the session's own files.
- `deny.pr_head_not_pushed` cannot be a Rego rule, because `PolicyInput` has no field for that
  fact; the proxy refuses under `proxy.pr_head_not_pushed` before the decision point.
- `git` reads the repository's own `.git/config`; the harness relies on the sandbox keeping that
  file from the session.
- Install records from before this change are refused until `init` is run again.

## What was run

- Unit tests with fakes, plus `opa test policy/` for the Rego rules.
- One end-to-end test with real processes: the hook process, the policy decision point process
  over `pdp.sock` and real `opa` (a workspace read passes, a `.env` read is denied, an unlisted
  fetch is denied and taints the session, a protected-file edit then asks, or is denied in a
  headless run), and two `run` tests that use the same real processes in place of the coding agent (no `claude` is started).
- Phase 3: unit tests with fakes for the proxy, its registry order and its service; a stand-in
  upstream server run as a local process in place of a container; the git tools against a local
  bare repository used as `origin`; real `gitleaks` and `opa`; one test that runs the relay, the
  proxy and the decision point class in one conversation, and `run` tests with a real proxy child.
  No Docker was used and no container was started; no GitHub call was made (a fake stands in for
  the API; the one test that calls it is marked `integration` and was not run); no real Claude Code
  session was started.
- The hook has not run in a real Claude Code session. Its output shape follows the hooks
  reference and is first exercised in a real session in the later test campaign.
- Tests that need `opa` or `gitleaks` skip where they are absent. CI has neither today, so they
  skip there.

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
