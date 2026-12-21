# crossguard-harness

The launcher and sandbox profile for coding-agent sessions (lane H, phase 1). It is early
development: this describes what the code does today, not what the harness is meant to become.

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

### `run --profile NAME [--workspace DIR] [-- CLAUDE_ARGS...]`

Regenerates the profile from the default-branch manifest and refuses (exit 2, with the command that
fixes it) when there is no install record, when the regenerated `sandbox_digest` differs from the
recorded one, when the `claude` path or version differs from the recorded one, or when the version
is below 2.1.314. Otherwise it writes `settings.json` and an empty `mcp.json` into a new 0700
session directory, prints the layer list to stderr, starts `claude` with `--setting-sources user`,
`--settings`, `--strict-mcp-config`, `--mcp-config` and `--tools`, with the credential variables
removed from its environment, and exits with the child's exit code. Arguments that would replace
what the harness fixes (for example `--settings`) are refused.

Exit codes: 0 (init: all probes passed; run: the child's code), 1 (init: probes did not all pass),
2 (refused or usage error).

## Enforcement layers

| Layer | State |
| --- | --- |
| agent sandbox (generated settings) | built |
| credential scrub of the session environment | built |
| permission rules | built |
| hooks and policy decision point | not built (phase 2); `run` prints it as `not_built` |
| MCP proxy | not built (phase 3); `run` prints it as `not_built` |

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
