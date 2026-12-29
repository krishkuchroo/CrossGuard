# CrossGuard harness

Runs a coding agent inside a protected session. Every tool call is checked before it runs, and every
decision is recorded.

> **Status:** built and tested with stand-ins. The startup check passes with the real Claude Code
> program and its sandbox on macOS and on Ubuntu 24.04. No session with a live model has been run.

## How it works

```mermaid
flowchart TD
    M["Project rules<br/>security-arch.yaml, default branch"] --> I["1. init<br/>build the sandbox and test it"]
    I -->|"a check fails"| X["Stop: no session"]
    I -->|"all checks pass"| R["2. run<br/>start the agent, protected"]
    R --> A["Coding agent wants to use a tool"]
    A --> H["3. Hook<br/>catches the call"]
    H --> P["4. Decision point<br/>applies the policy rules"]
    P -->|"deny"| D["Blocked, with a reason"]
    P -->|"ask"| U["You decide"]
    P -->|"allow"| T{"Which tool?"}
    U -->|"yes"| T
    T -->|"commands"| S["5. Sandbox<br/>limits files and network"]
    T -->|"push, pull request, outside tools"| G["6. Proxy<br/>checks again, holds the credentials"]
    P --> L[("Audit log")]
    G --> L
    L --> W["why<br/>explains any decision"]
```

- Commands read the project, the toolchains and a [short list](REFERENCE.md#what-commands-may-read) of
  system paths. Everything else is closed. For Linux this was tried on Ubuntu 24.04 only.
- Once the session has read something from outside (a web page, an issue, an answer of an MCP server),
  you are asked before a command that does more than look, and before an MCP tool that the manifest
  names in `asks_first`. See [Questions after outside content](REFERENCE.md#questions-after-outside-content).
- "Ask" becomes a deny when nobody is at the keyboard (`-p`), and for a push of protected files.
- If the decision point cannot be reached, the call is blocked. The one exception is reading an
  ordinary file in the project.

## Commands

| Command | What it does |
| --- | --- |
| `crossguard harness init --profile NAME` | Builds the sandbox and checks that it blocks what it should |
| `crossguard harness run --profile NAME` | Starts a protected session |
| `crossguard harness run --profile NAME --audit-only` | Records decisions but blocks nothing at the decision point |
| `crossguard harness run --unattended --report FILE --profile NAME -- -p PROMPT` | Runs one session with nobody watching and writes a report |
| `crossguard harness exec --profile NAME -- PROGRAM` | Runs one program inside the sandbox, without an agent |
| `crossguard harness replay --profile NAME --calls FILE` | Plays tool calls through a whole session, without a model |
| `crossguard harness decisions --all` | Lists recorded decisions, without what the calls contained |
| `crossguard why ID` | Explains a recorded decision |

You need `claude` 2.1.314 or newer and `opa` 1.x. Pushing also needs `gitleaks`; outside tools need
Docker.

On Linux you also need `bubblewrap` and `socat`. Ubuntu 24.04 and newer block bubblewrap at first; `init`
says what to do. See [On Linux](REFERENCE.md#on-linux) and
[In a container](REFERENCE.md#in-a-container).

## Where the code is

Everything is in `src/crossguard_harness/`. The rules are in [`policy/`](../policy/README.md).

| Step | Files |
| --- | --- |
| 1. Build and test the sandbox | `profile.py`, `system_reads.py`, `settings.py`, `probes.py` |
| 2. Start the session | `cli.py`, `launch.py`, `environment.py` |
| 3. Catch each tool call | `hook.py`, `hook_input.py`, `labels.py`, `outside.py`, `harmless.py`, `git_settings.py`, `hook_after.py` |
| 4. Decide | `pdp.py`, `policy_engine.py`, `taint_store.py`, `questions.py` |
| Git of the harness itself | `own_git.py` |
| 6. Proxy, git and outside tools | `proxy.py`, `git_tools.py`, `upstream.py` |
| Record and explain | `audit_sink.py`, `why.py`, `decisions.py`, `session_report.py` |
| Without a model | `scripted_model.py`, `sandbox_exec.py`, `replay.py` |

Step 5, the sandbox itself, is Claude Code's own; step 1 writes its settings.

## Not done yet

- No session with a live model has run. The startup check uses the real Claude Code program with a
  script in the place of the model. It has passed on macOS and on Ubuntu 24.04, there also in a container.
- Tests that need a live model, Docker or GitHub have not been run.
- Outside tools that need internet access cannot start.
- Known ways around the checks are listed, most with a test, in the reference.

## Tests

```bash
uv run pytest harness -q -m "not integration"
```

Every option, limit and known gap: [REFERENCE.md](REFERENCE.md)
