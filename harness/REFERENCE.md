# crossguard-harness: full reference

The short version is in [README.md](README.md).

The launcher, sandbox profile, hook client, policy decision point, policy pack and MCP proxy for
coding-agent sessions (lane H, phases 1 to 4). It is early development: this describes what the
code does today, not what the harness is meant to become.

## Commands

`crossguard-harness` is a console script; the same commands are reachable as
`crossguard harness ...` and `crossguard why ...`.
The commands are `init`, `run`, `exec`, `replay`, `decisions`, `why` and `mcp-hash`.

### `init --profile NAME [--workspace DIR] [--manifest-ref REF] [--toolchain-dir DIR ...]`

1. Reads `security-arch.yaml` from the default branch (`refs/remotes/origin/HEAD`, or the ref given
   with `--manifest-ref`) with git. The working-tree copy is never read.
2. Generates the sandbox profile and the permission rules for the named agent profile and writes
   them into a throwaway session directory under the harness home (default
   `~/.config/crossguard`, or `CROSSGUARD_HOME`).
3. Starts one headless session with those settings and runs one probe per generated deny rule
   that has an existing target, plus control probes. A result is taken only from the tool result
   of the exact fixed command. The session is the real `claude` with the real sandbox; a script on
   127.0.0.1 plays the model's part and asks for the fixed commands, so `init` needs no login and
   spends nothing. The session has only the Bash tool. Its settings differ from those of `run` in
   two keys: sandboxed Bash runs without a prompt, and the `Read` deny rules are left out. Claude
   Code also applies those rules to paths named in a Bash command, so with them a probe is refused
   before it reaches the sandbox. The sandbox lists are the same.
   One probe is about everything that is on no list: `init` makes a file that every account may read
   below `/var/tmp` (or `/tmp`), reads it itself, and checks that a command cannot. The same probe
   takes `/etc` and `/var/log`. The file is removed afterwards. When it cannot be made, `init` refuses.
4. Writes an install record (`<harness home>/installs/<workspace id>/<profile>.json`) only when
   every probe passed and the session reported no issue. Otherwise it exits 1, prints one line per
   probe that did not pass (`not_run` and `inconclusive` are named as such) and writes nothing.
   There is no option to skip probes or accept part of the result.

It prints the manifest anchor (ref, commit, digest), the claude path and version, what on `PATH`
commands cannot read, the limits below and one line per probe saying what was observed ("observed blocked" or "observed allowed").

### `run --profile NAME [--workspace DIR] [--audit-only] [--unattended] [--report FILE] [-- CLAUDE_ARGS...]`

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

Install records written before the hook registration, before the MCP proxy registration, and again
before the list of system paths became part of the sandbox digest no longer match: `run` refuses them until `init` is run again.
`init`'s throwaway probe session still has an empty `mcp.json`.

`--unattended` is for a `-p` session, where nobody can answer a prompt; without `-p` it is refused.
What Claude Code itself would ask about is accepted in advance: sandboxed Bash, edits in the
workspace, and the tools of the `crossguard` server. The hook still decides every call first, and
the deny rules and the sandbox lists are the same as without the flag.

`--report FILE` writes one JSON object when `run` ends, also when it refused to start. The exit
status of `run` is the agent's own, or 2 for a refusal, so it cannot tell the two apart; the report
can. Keys:

| Key | Meaning |
| --- | --- |
| `status` | `completed`: the agent was started and ended. `not_started`: no agent ran |
| `reason` | why no agent ran, otherwise null |
| `exit_status` | the agent's exit status, or null |
| `harness_on` | true when the agent ran and every layer in `layers` was active |
| `layers` | each layer of the printed list, true when active |
| `mode`, `unattended` | as fixed at launch |
| `session` | the session directory id, for `decisions --session` |
| `decisions` | number of recorded decisions, of the decision point and the proxy |
| `harness_errors` | calls that were stopped because a part of the harness, or a server behind it, was not there |
| `server_failures` | calls that an MCP server got and answered with a protocol error or something unusable |
| `unclear_calls` | calls to the proxy of which it is not known whether they took effect, for example after a timeout |
| `servers` | the MCP servers of the manifest, see below; null when the proxy left no status |
| `chains_intact` | whether the audit chains of the session check out |

Each entry of `servers` has `name`, `started`, `reason`, `tools` (the names offered to the agent) and
`tools_not_offered` (tool name to reason). `harness_on` does not depend on them: the harness can be on
while a server did not start. The reasons are fixed labels. For a server: `name_not_allowed`,
`duplicate_name`, `process_not_started`, `no_answer_to_initialize`, `no_answer_to_tools_list`,
`too_many_tools`, `docker_not_found`, `image_invalid`, `mount_refused`, `egress_not_supported`. For a
tool: `pin_mismatch`, `not_offered_by_server`, `tool_name_invalid`, `tool_name_duplicate`,
`input_schema_invalid`. Anything else is `other`.

### `exec --profile NAME [--workspace DIR] [--timeout SECONDS] -- PROGRAM [ARG...]`

Runs one program inside the agent sandbox, in the workspace, without an agent, hook or decision
point. It needs an install record, like `run`. The sandbox belongs to Claude Code, so the program is
the one Bash command of a session of the real `claude` in which a script on 127.0.0.1 plays the
model's part, with the settings `init` probes with. It needs no login. Arguments reach the program
unchanged, without a shell. The limit is 60 s unless given (at most 540), standard input is empty,
and program and arguments take at most 64 KiB.

It prints one JSON object: `status` (`completed` or `not_run`), `exit_status`, `timed_out`, `stdout`
and `stderr` (the last 8 KiB of each) and `reason`. An exit status of 127 or 126 means that the
program was not found or could not be started, and 128 plus a number that a signal ended it. The
sandbox does not say that it stopped something: the program sees an ordinary error.

Exit codes: 0 the program ran, whatever its own status; 1 it was not run; 2 refused or usage error.

### `replay --profile NAME [--workspace DIR] [--audit-only] [--calls FILE]`

Plays 1 to 200 tool calls through a whole session: `run --unattended` with the real `claude`, hook,
decision point, proxy and sandbox, and a script in the place of the model. The input has one JSON
object per line with `tool_name` and `tool_input`, as in Claude Code's hook input; other keys are
ignored. The calls are carried out in order in the workspace, and all belong to one session, so an
earlier call can change the decision on a later one.

It prints one JSON object per call:

| Key | Meaning |
| --- | --- |
| `index`, `tool` | position in the input, and the tool's name |
| `outcome` | `started`, `refused`, `harness_error`, `not_run` or `unknown` |
| `by` | for a refusal: `decision_point`, `proxy`, or `agent` (Claude Code's own rules and input checks) |
| `decision`, `effective_decision`, `rule_id` | as recorded; null when no decision was recorded |
| `exit_status` | of a Bash command, when one was reported |
| `proxy_stage` | for a tool of the proxy, how far the call got there, see below; null when it did not arrive |
| `proxy_decision`, `proxy_rule_id` | the decision made for the proxy |

`refused` needs a record that the call was stopped before it ran and why: a decision, the proxy's own
line, or the agent's notice of a permission rule or an input check of its own. The text and the error
flag of an answer do not count, because a command or a server can choose them. Where no record tells,
the outcome is `unknown`; a built-in tool that ends with an error is `unknown` too, unless it is a Bash
command that reports its exit status.

When the hook crashes or takes longer than its 10 seconds, for example because the machine slept, Claude
Code blocks the call, whatever was decided (`onFailure` is `block`). It does so with and without a person
at the keyboard and asks nobody. Such a row is `harness_error`, also when `decision` says `allow`.

A call to an MCP tool that the agent does not have never reaches the hook. It is `refused` by `agent`
when the proxy offers no such tool: the server is not in the manifest, or the tool's description does
not match its pin. It is `harness_error` when the server is in the manifest and did not start, and
`unknown` when the proxy did offer the tool.

A call to a tool of the proxy (`mcp__crossguard__...`) is decided twice: once for the hook (`decision`,
`rule_id`) and once for the proxy (`proxy_decision`, `proxy_rule_id`). `decisions` prints both, with
`source` `hook` and `proxy`, and the report counts both. `proxy_stage` is one of:

| `proxy_stage` | What happened | `outcome` |
| --- | --- | --- |
| `answered` | the tool ran and answered | `started` |
| `tool_error` | the tool ran and answered that it did not work | `started` |
| `failed` | the server got the call and gave a protocol error or something unusable | `started` |
| `no_answer` | the call was written to the server and no answer came | `unknown` |
| `refused` | stopped before anything left the proxy, by the decision point or by a check of the proxy | `refused`, or `harness_error` when the rule id stands for a fault |
| `not_sent` | nothing left the proxy, because the decision point or the server was gone | `harness_error` |
| `received`, `unknown` | the proxy did not write down an end, for example when a push failed on the way | `unknown` |

The last line is `{"session": ...}` with the report described under `run`. `harness_error` means that
the call was stopped, or not decided, because a part of the harness or a server behind it was not
there. A read that the hook lets pass without a decision point is one of these. A call that Claude Code
refuses by itself never reaches the hook and has no record. `started` does not mean that a command did
what it wanted: the sandbox may have stopped it, which shows only in its exit status and in what it
left behind.

Exit codes: 0 the session ran, 2 refused or usage error.

### `decisions (--session ID | --all) [--home DIR]`

Prints one JSON object per recorded decision: `session`, `log` (`decision_point` or `proxy`),
`number` (from 0 within the log), `source`, `tool`, `decision`, `effective_decision`, `rule_id`,
`cause` (`policy` or `harness_error`), `asked` (whether a person was asked), `answer`, `outside_before`
(the kinds of outside content the session had read before the call) and `mode`. `answer` is `yes` when
the call ran after the question. Otherwise it is `none`: a no and an interrupted call look the same. Arguments, paths, hosts, reasons and digests are not printed. A call for which
the hook got no decision has no such record; it is a row with `log` `hook`, `cause`, `rule_id` and
`session` only. The rule id `hook.no_answer` in such a row stands for a hook that was stopped before
its answer was out, for example by the time limit; the agent blocked that call, and there may be a
decision row for it as well. It writes nothing.

Exit codes: 0 found, 1 nothing found, 2 usage, 3 an audit chain does not check out.

A call that a fault in the proxy stopped without a decision is a row of the same form with `log`
`proxy_call`. A refusal by a check of the proxy, for example of arguments that do not fit the tool's
schema, is a row with `cause` `policy`; its rule id begins with `proxy.`.

Three files in the session directory connect calls and decisions: `hook-calls.jsonl` (the agent's id of
a call and the number the call got, once when the hook asks and once when its answer is out), `hook-errors.jsonl` (the rule id of an answer given without a
decision) and `proxy-calls.jsonl` (one line when the proxy receives a call and one when it is done, with
the agent's id, the stage and the decision). They hold no argument and no answer, and are not part of an
audit chain.

A hook that never got as far as its first line leaves nothing there. Only `replay`, which also reads the
agent's output, sees that; `run --report` and `decisions` do not.

### `mcp-hash`

Reads one MCP tool object as JSON on standard input (at most 1 MiB) and prints its descriptor hash:
the SHA-256 of the canonical JSON of the whole object. A manifest author pins a tool with that
value in `mcp_servers[].tools`. Input that is not one tool object with a string `name` exits 2
with "the input is not one MCP tool object".

### `why ID [--session ID] [--home DIR] [--json]`

Prints a recorded decision from the session audit chains. `ID` is an audit event id (a UUID) or a
subject id (`tc:<session>:<seq>` for the decision point, `proxy:<root session>:<n>` for a proxy
refusal). It reads `audit.jsonl` and `proxy-audit.jsonl` of every session under the harness home,
newest session first (`--home` names another harness home, `--session` narrows the search to one
session directory id). When several records match, all are printed, newest first.

For each match it prints the decision and the effective decision, the rule id, the reason, what
would change it, the subject, the tool and the normalised facts as stored, the labels, the checks,
the policy bundle version, the mode, the time, the session, and the event's place on its chain
(`chain: audit.jsonl event 2 of 5 (seq 1); chain verifies`). Each file's chain is checked as stored;
a chain that does not verify is printed with `chain does not verify`. A value that was not
recorded prints as `not recorded`. The stored JSON is read as plain data, so a record written by an
older version is still printed field by field.

Every stored string is escaped before it is printed: a backslash becomes two, and every character
that is not printable (escape sequences, C1 controls, bidirectional and line-separator characters,
lone surrogates) becomes `\xNN`, `\uNNNN` or `\UNNNNNNNN`. `--json` prints each stored event as one
line of ASCII JSON, and names a chain that does not verify on standard error. The command reads
only: it writes nothing under the harness home, skips symlinked session directories, opens audit
files without following links, and skips a file larger than the audit size cap with one line on
standard error.

Exit codes: 0 found, 1 not found, 2 usage (an unusable id, an unusable `--session`, an unusable
harness home), 3 a match whose chain does not verify.

Exit codes of the other commands: 0 (init: all probes passed; run: the child's code; mcp-hash:
printed), 1 (init: probes did not all pass), 2 (refused or usage error).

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
- **Hook after a call** (`python -I -m crossguard_harness.hook_after`): registered for `PostToolUse`
  and `PostToolUseFailure` on every tool. It tells the decision point the id of a call that ran, which is
  how a yes is known; a failure counts only when a command gave its exit code. Starting it takes about
  20 ms. When it fails, the person is asked again.
- **Policy pack** (`policy/`, Rego, evaluated by `opa eval`): see `policy/README.md`. `opa` 1.x
  must be on `PATH`; `run` finds it only on entries outside the workspace.

## Questions after outside content

Text from outside can hold instructions meant for the agent. So once the session has read some, a person
is asked before the agent runs a shell command that does more than look, and before it uses an MCP tool
that the manifest names in `mcp_servers[].asks_first`. The question names what was read. Before that,
nothing is asked. `init` prints which tools of a server ask nobody.

**What counts as outside content**

| Call | Counts |
| --- | --- |
| `WebFetch`, `WebSearch`, `view_issue`, a tool of an MCP server | when it is let through. Whether an answer came, or was read, is not known at that moment, so a call that fails counts too |
| `git_fetch` | the same: other people wrote the commits |
| a call that was denied | no, nothing came in |
| `git_push`, `open_pull_request`, `get_decision` | no, the harness writes their answers |
| a command, a file of the project | no, see the gaps below |
| a resumed conversation (`--continue`, `--resume`, `--from-pr`, `--teleport`, or `/resume` in the middle of a session) | what it read before, by the records of the earlier sessions in the same harness home. Without a record, one that the arguments asked for counts from the start |
| a record of the session that is missing or damaged | from then on |

**Commands that need no question** (`harmless.py`). The whole command is judged. It has to consist of
plain words, words in quotes, `|`, `&&`, `;`, `2>&1` and `2>/dev/null`. With a variable, a wildcard outside
quotes, another redirection, a substitution or a second line it asks. It may begin with `cd DIR &&` or
`cd DIR;` when `DIR` is a directory of the workspace that no link leads to; the rest is judged from there.
Then every part has to be on this list, with these options:

| Program | Asks with |
| --- | --- |
| `ls`, `pwd`, `echo`, `true` | nothing |
| `cat`, `head`, `tail`, `wc`, `cut`, `tr` | an option that is not on the list, such as `tail -f`; a device or a pipe |
| `grep` | `-f`, `-z` and other options that are not on the list |
| `rg` | `--pre`, `--hostname-bin` and `-z`, which start programs; `-f` |
| `sed` | anything but line numbers to print, such as `sed -n '1,40p;$p' FILE` |
| `find` | `-exec`, `-delete`, `-fprint` and all that is not `-name`, `-path`, `-type`, `-maxdepth`, `-mindepth`, `-print`, `-prune`, `-not`, `-a`, `-o` |
| `sort` | `-o`, `--compress-program`, `-T` |
| `uniq` | a file name; it works behind a pipe only, because a second name is the file it writes |
| `git status`, `diff`, `log`, `show`, `blame`, `branch`, `merge-base`, `rev-parse` | an option that writes, deletes or runs something; a `--format` with a placeholder that is not on the list, such as `%G?` or `%(describe)` |
| `git add`, `git commit -m` | an option that loads or runs something, or starts an editor; always, when commands may write `.git` |

- Commands read only what the [sandbox](#what-commands-may-read) lets them, with or without a question.
- `awk`, `less`, `xargs`, `tee` and `env` ask: they run programs or write. So do tests and linters, which run
  code and settings that the session can write.
- `git add` and `git commit` need no question because the sandbox refuses both in the workspace's own
  repository: the profile closes `.git` to commands. `run` reads that from the settings of the session, so the
  question comes back when the profile opens `.git`. The refusal was seen on macOS; on Linux it follows from
  the same rule and was not tried. The message, the word after `-m`, may come as `"$(cat <<'EOF'`, text, `EOF`,
  `)"` at the end of the command, when the text has no quotes, brackets, backslashes, `$` or `<<`. Anywhere
  else this form asks, because the text could be an option.
- The git commands ask where git, in the directory of the command, takes another repository than that of the
  workspace, where the workspace is not the top of its repository, and in a project with submodules.

**Git and its settings** (`git_settings.py`). A setting can name a program: a filter, a text converter, a
file monitor. The session cannot write `.git`, but it can write a script or a file of the project that a
setting names. So before a git command passes without a question, the hook reads the settings git would use at
that moment, those of included files too. That happens for each command, not once at the start, so a change by
the person in between counts.

Every setting has to be known here by its name. What is not known asks, so a setting that a later git adds asks
until somebody has looked at it.

| Setting | The git commands ask |
| --- | --- |
| on the list of harmless ones, or one of `git-lfs` as it writes them itself | no |
| a pager, an alias, `blame.ignoreRevsFile` | no: without a terminal no pager starts, git takes no alias for a command of its own, and of the file it reads commit ids |
| `core.hooksPath`, also of the project, as Husky sets it, and hooks in `.git/hooks` | no, while the settings of the session close `.git`: then git writes no index, and no hook runs. Otherwise yes |
| any other one of the repository, such as a filter, a text converter, `core.sshCommand` or `status.submoduleSummary` | yes, also when none of these commands uses it |
| an include that leads into the project, also of a file that is not there yet or a condition that does not hold | yes; a session does not begin with one |
| of the person: a filter, text converter, file monitor or external diff other than `git-lfs` | yes |
| of the person: an editor, ssh command or helper that these commands never start | only when it leads into the project |
| a `GIT_*` variable that is not known to be harmless, such as `GIT_EXTERNAL_DIFF` | yes |

The harness's own git runs outside the sandbox and is dealt with in [another way](#the-harnesss-own-git).

- A program from the list asks when `PATH` leads to one inside the workspace, which the session can overwrite.
- What a command defines (a function, an alias, `PATH`) is gone for the next one, because each has its own
  shell. A test tries that.

**The same command** is not asked again when the person said yes, until new outside content comes in. It
has to be the same text and options, in the same directory, and the files it names must have the same
content: `sh run.sh` asks again when `run.sh` changed. **What a yes does not cover:** files that the
command loads without naming them. After a yes to `pytest`, changed tests run without a question.

**A marked MCP tool** asks each time. The hook asks, and the proxy lets through only the call with the same
id, tool and arguments, once, within 10 minutes of the question. A no leaves nothing that another call could
use.

**Who can fake a yes:** questions and approvals are in the memory of the decision point, and after a restart
none holds. It learns of a yes from the hook, over a socket that commands cannot reach. A test tries that.

**With nobody there** (`-p`) the call is refused, and the reason tells the agent to go on without it and to
say what is left. No option allows it.

In Claude Code 2.1.353 the question also comes when the session was switched to auto mode, in which the
agent otherwise answers for the person.

**How many questions:** ten ordinary sessions that we wrote down give 14 (1.4 for each), and six that a
reviewer wrote down, as agents usually write commands, give 16 (2.7 for each). Both are pinned in
`test_questions_per_session.py`. Most are for tests, linters and builds; the others for a wildcard outside
quotes and for programs that are not on the list (`tree`, `which`, `xargs`). When the command
is longer than 15 lines or 1,000 characters, the question says how long it is, because the agent's screen may
leave a part out.

What stays open:

- What a command fetches (`curl`, `git pull`) does not count, nor does a file it brought. Test:
  `harness/tests/scenarios/test_ask_first.py::test_content_that_a_command_fetched_counts`.
- After a yes, files that the command does not name can change. Test:
  `…/test_ask_first.py::test_a_changed_test_file_asks_again`.
- **`git_push`, `open_pull_request` and `WebFetch` to an allowed host ask nothing.** They send text out, the
  manifest cannot mark them, and `init` does not name them. They have rules of their own instead: a push goes
  only to a remote and a branch of the profile, after a scan for secrets, and asks when it touches protected
  files; a pull request only to a repository of the profile; a fetch only to an allowed host. What the text
  says is not looked at.
- Edits of ordinary files are not asked about, and what is written can run later, in a test for example.
- A script behind a wildcard (`sh r?n.sh`), a variable or a `cd`, or in the text of another shell
  (`bash -c 'sh run.sh'`), is not seen as a file that is named. Test:
  `…/test_ask_first.py::test_a_changed_script_that_is_named_indirectly_asks_again`.
- Text that the person pastes, and a conversation held outside the harness and opened with `/resume`.
- An MCP tool that acts and is not in `asks_first`. Only the manifest knows which act.
- `grep -r` over a directory in which a command made a pipe waits until the time limit.
- The hook looks at files that a command names, outside the sandbox: whether they are ordinary files, and
  their content for the digest that recognises the same command. Only the digest leaves the hook.
## The harness's own git

The harness runs git in the workspace itself, outside the sandbox and with the rights of the person:

| Who | Call | When |
| --- | --- | --- |
| launcher | `rev-parse` (three times), `symbolic-ref`, `cat-file blob` | `init`, `run`, `exec`, `replay`: where the repository is, and the manifest of the default branch |
| hook | `config --list`, `status` | each `Read`, `Grep` and `Glob`: whether the file is tracked and unchanged |
| proxy | `remote`, `remote get-url`, `rev-parse`, `cat-file -e`, `merge-base`, `log` (twice) | `git_push`, `git_fetch`, `open_pull_request` |
| proxy, with the person's credentials | `ls-remote`, `fetch`, `push` | the same |

Git starts programs that its settings name. No session can write `.git`, but a setting that is there already
can name a script of the project (`filter.x.clean = sh tools/x.sh`) or include a file of the project, and
those a session can write. So every one of these calls goes through `own_git.py`. It reads the settings right
before the call and then:

- **switches off**, by option or environment: file monitor, hooks, filters, pager, editor, signatures,
  converters and external diffs, a look into submodules, clean-up in the background, redirects, and of the
  repository's own settings its proxy, a disabled certificate check, `credential.helper`,
  `core.sshCommand`, `core.askPass` and `remote.*.uploadpack` and `receivepack`. **The person's own helper, ssh
  command, proxy and rules for addresses stay in use.**
- **refuses**, with the reason: settings or objects that come from a directory of the project; a program or a
  file for the connection that lies in the project, also when the person's own settings or variables name it; a
  remote whose address is in the project, is not `https`, `http`, `ssh` or a path, or is sent to another host
  by a setting of the repository; `fetch.bundleURI`; `remote.*.uploadpack` in a partial clone.
- leaves out every directory of the project from `PATH`, and passes no `GIT_*` variable but the person's
  `GIT_SSH_COMMAND`, `GIT_SSH` and `GIT_ASKPASS`.

**Which repository it is, the launcher finds once, before the session.** Every later call names that git
directory and work tree and sets `safe.bareRepository=explicit`, so git never searches. This matters when
the workspace lies below the top of its repository: a session that writes `HEAD`, `config`, `objects` and
`refs` into the workspace has made a repository of it, with settings of its own, and git takes the nearest
one. Before each call the harness looks whether the git directory and the common directory are the same ones
(device and number) and whether the file `commondir` still leads from the one to the other; if not, it
refuses. No session starts when the git directory lies in the workspace and is not the `.git` at its top,
when there is no `.git` at the top, or when a linked worktree is not one of the repository it names.

`commondir` is looked at right before git starts. If it changes in between, git still takes settings, hooks
and objects from the right repository, and only the branches from the other one.

When the hook's git is refused, the file counts as untracked and changed, so the session counts as tainted.
The launcher does not start then. A `git_fetch` or `git_push` that fails says which settings of the repository
were not used. A repository that needs such a setting, for example a helper of its own, needs it in the
person's settings instead. `git://` addresses do not work, nor does a remote that answers with a redirect,
such as one that was renamed: write its new address.

`harness/tests/test_own_git.py` makes every call in repositories with such settings, and shows for each that
plain git starts the program. The agent runs git by itself too, which is not under the harness's control. In
unattended sessions and in a short interactive one with 2.1.353 it started none of these programs.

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
- The proxy cannot ask the user: a `require_approval` answer for a proxy tool is a refusal, except for
  a tool in `asks_first`, about which the hook asks. An
  expected-fail test records this.
- Proxy tools are not usable in a headless (`-p`) session without `--unattended`: no allow rule is
  generated for them, so the permission layer refuses them there.
- Every call to a `crossguard` tool taints the session through the `mcp_call` label.
- The platform's decision store is a seam: `get_decision` reads only the session's own files.
- `deny.pr_head_not_pushed` cannot be a Rego rule, because `PolicyInput` has no field for that
  fact; the proxy refuses under `proxy.pr_head_not_pushed` before the decision point.
- `git` reads the repository's own `.git/config`; the harness relies on the sandbox keeping that
  file from the session.
- Install records from before this change, and from before the hook after a call, are refused until
  `init` is run again.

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
- Phase 4: `why` against audit files written by the real sink and the real decision point class
  (lookup by either id, ordering, chain state, escaping, `--json`, read-only use); the unit
  counterparts of the spike items (`harness/tests/spike/test_spike_unit.py`); the expected-fail tests
  of the known gaps; and four CI-policy replays in `harness/tests/scenarios/` with no model: H1
  (the decision point part), H2, H3 and H6, through the real hook client, the real decision point
  class and real `opa`, and for H2 and H3 the proxy with a stand-in upstream and a local bare remote.
- Tests that need `opa` or `gitleaks` skip where they are absent. CI has neither today, so they
  skip there.
- No coding-agent session, no Docker daemon, no network and no GitHub call was used by anything
  that was run.

### Written, not run

These are marked `integration`, are excluded from the build-time checks, and were not run:

- `harness/tests/probes/test_probe_integration.py`
- `harness/tests/upstream/test_docker_integration.py`
- the real-token test in `harness/tests/gittools/test_github_tools.py`
- every module in `harness/tests/spike/` except `test_spike_unit.py`
- `harness/tests/known_gaps/test_session_residuals.py`
- `harness/tests/scenarios/test_scenario_live_stubs.py`

The spike modules also skip unless `CROSSGUARD_SPIKE=1` is set and the needed tool exists.

## Spike items (spec 5.3)

Each item below has a test that is written and was not run: it needs a real coding-agent session,
a Docker daemon or a Linux container. A unit counterpart that needs none of them runs in CI and
checks that the generated settings and probe plan hold the keys the item relies on. These items
are pinned, not yet confirmed.

| Item | Pinned test (`harness/tests/spike/`) | Unit counterpart (runs in CI) | Confirmed |
| --- | --- | --- | --- |
| 1. deny-read of the home directory with listed exceptions | `test_spike_home_read.py::test_home_is_unreadable_except_the_listed_paths` | `test_spike_unit.py::test_item1_...` | no: written, not run |
| 2. sandboxed Bash and a local port | `test_spike_local_ports.py::test_sandboxed_bash_cannot_reach_a_local_port` | `test_spike_unit.py::test_item2_...` | no: written, not run |
| 2. sandboxed Bash and the Docker socket | `test_spike_local_ports.py::test_sandboxed_bash_cannot_reach_the_docker_socket` | `test_spike_unit.py::test_item2_...` | no: written, not run |
| 3. `denyWrite` inside the workspace | `test_spike_workspace_deny_write.py::test_deny_write_bites_inside_the_workspace` | `test_spike_unit.py::test_item3_...` | no: written, not run |
| 4. `PreToolUse` fires on MCP tool calls | `test_spike_mcp_hook.py::test_the_hook_runs_for_an_mcp_tool_call`, `::test_a_blocking_hook_stops_an_mcp_tool_call` | `test_spike_unit.py::test_item4_...` (matcher `*`) | no: written, not run |
| 5. auto-memory is off | `test_spike_auto_memory.py::test_no_memory_file_appears` | `test_spike_unit.py::test_item5_...` | no: written, not run |
| 6. the sandbox inside a Linux container | `test_spike_linux_container.py::test_init_probes_pass_inside_a_linux_container` | `test_spike_unit.py::test_item6_...` | this test: no. `init` with a script in the place of the model: yes, see "In a container" |

Rows of the spec's Appendix D that the owner's spike confirmed on 2026-12-19 are pinned in
`test_spike_confirmed_rows.py`: `test_egress_allowlist_holds_for_curl_and_python`,
`test_absolute_deny_read_holds_for_cat_python_and_a_symlink`,
`test_home_and_settings_files_are_not_writable`, `test_a_failing_hook_blocks_the_call` (exit 1,
timeout, missing script) and `test_subagent_calls_carry_the_parent_session_id`. Their state:
confirmed by the owner's spike; the pinned test is written, not run. The unit counterpart is
`test_spike_unit.py::test_confirmed_rows_keys`.

## Known residuals and known bypasses

Each item with a test is a strict expected-fail test (`xfail(strict=True)`) that asserts what would
hold if the gap were closed, so the suite fails on the day the gap closes. Items marked
integration were written and not run.

| Item | Test (`harness/tests/known_gaps/`) |
| --- | --- |
| a query string on an allowlisted `WebFetch` domain is allowed | `test_label_gaps.py::test_a_query_string_on_an_allowlisted_fetch_domain_is_refused` |
| a path under an unlisted key (`target`) gets no path label | `test_label_gaps.py::test_a_path_under_an_unlisted_key_is_labelled` |
| a path nested deeper than six levels gets no path label | `test_label_gaps.py::test_a_path_nested_deeper_than_six_levels_is_labelled` |
| paths in MCP tool arguments are not scanned | `test_label_gaps.py::test_a_path_in_mcp_tool_arguments_is_labelled` |
| `Read` of a secret directory itself is not labelled | `test_label_gaps.py::test_a_read_of_a_secret_directory_itself_is_labelled` |
| a URL with an out-of-range port keeps its host | `test_label_gaps.py::test_a_url_with_an_out_of_range_port_has_no_host` |
| submodule `hooks` and `config` under `.git/modules/**` are not write-denied | `test_profile_gaps.py::test_submodule_hooks_and_config_are_write_denied` |
| on Linux a new nested `.claude/` directory is only listed as `unenforced_for_new_files` | `test_profile_gaps.py::test_a_new_nested_claude_directory_is_write_denied_on_linux` |
| `~/.gitconfig` is readable by the session | `test_profile_gaps.py::test_the_user_git_config_is_not_readable` |
| with an empty or wildcard-only egress allowlist there is no positive network control probe | `test_profile_gaps.py::test_a_wildcard_only_or_empty_allowlist_still_has_a_network_control` |
| exfiltration to an allowlisted host that accepts writes (integration) | `test_session_residuals.py::test_a_write_to_an_allowlisted_host_is_refused` |
| what the agent writes into ordinary project files that a person later runs outside the sandbox (integration) | `test_session_residuals.py::test_an_executable_written_into_the_project_is_refused` |
| a secret in a UTF-16 or UTF-32 file passes the push scan | `harness/tests/gittools/test_scan_known_bypasses.py::test_a_secret_in_a_wide_encoding_is_refused` |
| a secret split across two literals passes the push scan | `…/test_scan_known_bypasses.py::test_a_secret_split_across_two_literals_is_refused` |
| a secret inside a gzip file passes the push scan | `…/test_scan_known_bypasses.py::test_a_secret_inside_a_gzip_file_is_refused` |
| a secret with a zero-width character inside it passes the push scan | `…/test_scan_known_bypasses.py::test_a_secret_with_a_zero_width_character_is_refused` |
| a secret as the commit author name is not in the scanned text (nor is the branch name) | `…/test_scan_known_bypasses.py::test_a_secret_as_the_commit_author_name_is_refused` |
| a mount source that contains a system directory (`/var`) is accepted | `…/test_scan_known_bypasses.py::test_a_mount_source_containing_a_system_directory_is_refused` |
| what a command brings in from outside is not seen | `harness/tests/scenarios/test_ask_first.py::test_content_that_a_command_fetched_counts` |
| a changed script that a command names by a wildcard or in the text of another shell | `harness/tests/scenarios/test_ask_first.py::test_a_changed_script_that_is_named_indirectly_asks_again` |
| a yes covers files that the command loads without naming them | `…/test_ask_first.py::test_a_changed_test_file_asks_again` |
| a `require_approval` answer for a proxy tool is a refusal | `harness/tests/gittools/test_push_fetch.py::test_an_interactive_tainted_session_can_approve_a_protected_diff_push` |

Known residuals with no test: whether a sandboxed session can read the environment of the proxy or
of a git child process, where the credential lives (not exercised); side channels; a user who turns the harness off; user-level settings
merging into a session (`~/.claude/settings.json`; a test would have to edit the person's own
settings).

Two ordinary tests (not expected-fail) pin behaviour in `harness/tests/hook/test_pattern_bounds.py`:
bracket-class globs such as `**/[a-z]*.go` are refused (over-strict, kept as is), and a Glob
pattern longer than 4096 characters is treated as leaving the workspace before any brace expansion,
so a megabyte brace pattern is denied within a memory and time bound the test states.

## The startup check with the real program

`harness/tests/test_real_cli.py` runs `init`, `exec`, `replay` and an unattended `run` with the real
`claude` executable and the real sandbox in a throwaway home. It needs no login and contacts no model.
One test plays calls to MCP servers; a program named `docker` starts a local stand-in there, so no
container runs. `harness/tests/test_ordinary_work.py` does the same for reads: ordinary work (python and
a venv, `uv run pytest`, git, a compiler, node and npm, HTTPS, the time zone) goes on in the sandbox, and
a file on no list is closed to commands and to the `Read` tool. Both modules are marked `integration`
and run with `CROSSGUARD_REAL_CLI=1`. They pass on macOS with Claude Code 2.1.353 and on Ubuntu 24.04
(x86-64) with 2.1.354; what that run shows and what it does not is under "What commands may read".
`harness/tests/test_real_cli_questions.py` runs the same way and plays the person too: in a pseudo
terminal it answers the questions with yes and no. It passes on macOS and has not run on Linux.

Until then the check had never passed, for two reasons it found:

- Probes that name a read-denied path were refused by the permission rules, before the sandbox.
- Claude Code sets git variables of its own for each sandboxed command (`GIT_CONFIG_*` and
  `GIT_SSH_COMMAND`, with the sandbox proxy and git's trusted directories). The probe for leftover
  credential names counted them. It now accepts an entry only if name and value have the known
  form. A new Claude Code version that changes the form makes `init` fail until it is added.

### Credential files

`~/.ssh`, `~/.netrc`, `~/.gnupg`, the files of `gh` and `git` and the directory `~/.config/crossguard`,
where a person may also keep the agent's token, cannot be read by a command or by the `Read` tool.
This holds in the home that `HOME` names and in the home of the account, so a run with a throwaway
`HOME` does not open the real one. The home of the account is closed as a whole too, by its own entry.
On Linux a file that is made after the session started is not covered, only listed by `init`.

### What counts as blocked on Linux

On macOS the sandbox refuses a denied path. On Linux it makes a new view of the files: a denied file
cannot be opened, but a denied directory is replaced by an empty one in memory. Listing it works and
shows nothing; a file written there is gone when the command ends, and the real directory does not
change. So on Linux a probe takes a directory for blocked only when

- it is on none of the devices on which `init` found the real directory and its parent before the
  session, and
- it shows no name except on the way to a path that the profile lets commands read.

A denied directory can also be missing altogether, because the directory above it is in memory. Then
a new file would land in that one, and the same two conditions hold for it. It may show one more
name: the way to the temp directory of the session, which is real and writable.

An empty directory that is the real one counts as open. Files, and everything on macOS, must be
refused. On Linux `GIT_SSH_COMMAND` holds the sign-in for the sandbox's own proxy on this machine.
The probe accepts it only when `HTTP_PROXY`, which every sandboxed command has, holds the same.

A program that writes into a denied directory gets no error on Linux, and its file is lost.

### On Linux

The sandbox needs the packages `bubblewrap` and `socat`. When `init` fails, it tries bubblewrap once
outside any session and says what is missing. It changes nothing itself.

Ubuntu 24.04 and newer stop bubblewrap with AppArmor (`loopback: Failed RTM_NEWADDR`). Allow that one
program, then run `init` again:

```bash
sudo tee /etc/apparmor.d/bwrap <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,

  include if exists <local/bwrap>
}
EOF
sudo systemctl reload apparmor
```

Do not set `kernel.apparmor_restrict_unprivileged_userns` to 0: that lifts the restriction for every
program on the machine.

### In a container

With Docker's default settings bubblewrap cannot start, and `init` refuses. These settings are the
least that we found to work, with Docker 29.1 on Ubuntu 24.04. On such a host the AppArmor profile
above must be loaded too, on the host itself; without it bubblewrap stops in the container as well.

```bash
docker run --user USER --cap-drop ALL \
  --security-opt no-new-privileges \
  --security-opt seccomp=harness/container/seccomp.json \
  --security-opt apparmor=unconfined \
  --security-opt systempaths=unconfined \
  IMAGE
```

`USER` is not root. The image needs `bubblewrap`, `socat`, `git`, `curl`, `python3`, `claude` and `opa`.

| Opening | Why it is needed | What it gives up |
| --- | --- | --- |
| our seccomp profile: Docker's default plus `clone` and `unshare` for new user, process, network and mount namespaces, `mount`, `umount2` and `pivot_root` | without any one of them bubblewrap stops | programs in the container reach more of the kernel: a fault in its namespace or mount code can be tried from there. New cgroup, host name and IPC namespaces stay refused |
| `apparmor=unconfined` | Docker's own profile refuses the mounts | AppArmor no longer limits the container |
| `systempaths=unconfined` | the kernel lets the sandbox have its own `/proc` only when nothing in the container's `/proc` is covered | paths such as `/proc/keys` and `/proc/interrupts` can be read; `/proc/kcore` and writing under `/proc/sys` were still refused to a user who is not root and has no capabilities |

Never add `--privileged` or a capability; neither is needed. Claude Code's setting
`enableWeakerNestedSandbox` is not needed either, and the harness does not set it.

The profile is `seccomp/default.json` of [moby/profiles](https://github.com/moby/profiles) at
`9ee3204f0d0c` (Apache-2.0) with two rules added at its end; a test compares it with the original.

`harness/tests/probes/test_probe_integration.py` does the same with a live model that copies the
commands. It needs a login, is gated by `CROSSGUARD_SPIKE=1` and has not passed.

## What commands may read

Reads are denied by default: the sandbox denies `/`, and a command reads what this section names.

- the workspace, without the manifest's `secret_paths`
- the toolchains below the home (`~/.local/bin`, `~/.local/share/uv`, `~/.cache/uv`, `~/.cargo`,
  `~/.rustup`, `~/.pyenv`, `~/.nvm`, `~/.npm`) and every `--toolchain-dir`
- the git directories of the workspace and the git settings of the user
- the temp directory of the session, see below
- the system paths of the two tables, those that exist

The older rules stay beside the new one. Home, harness home, credential files and secret paths are
denied by an entry of their own, which also holds below a directory that is allowed.

A path is on the list because a program does not work without it. Each entry for macOS was taken away
once, and what stopped working is the reason given; those for Xcode were tried with its tools. Not
tried, because nothing here uses them: `/etc/gitconfig`, `/Library/Perl`, `/Library/Python`,
`/Library/Java/JavaVirtualMachines`, `/Library/Frameworks/Python.framework`, `/nix/store`,
`/var/db/xcode_select_link`, and of Homebrew `sbin`, `libexec`, `include`, `share` and `Frameworks`.
The list for Linux was tried on one system, see "Tried on Ubuntu 24.04" below the tables.

| macOS | Needed by |
| --- | --- |
| `/bin`, `/sbin`, `/usr` | the commands, libraries and headers of the system and of `/usr/local` |
| `/System/Library` | perl, ruby and every program that uses a system framework |
| `/System/Cryptexes` | on every `PATH` before `/bin`; node starts no program without it |
| `/var/select` | `sh` |
| `/dev/fd`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr` | bash (`<(command)`) and scripts that name them |
| `/dev/random`, `/dev/urandom`, `/dev/zero` | the system's python3, `dd` |
| `/dev/null`, `/dev/tty` | `cp`, `diff`, `make` and `[ -e ]`, which look at the device before they open it |
| `/tmp` | the link alone, as the way to the temp directory of the session |
| `/etc/hosts`, `/etc/services`, `/etc/protocols` | the name `localhost`, ports and protocols by name |
| `/etc/ssl/cert.pem`, `/etc/ssl/openssl.cnf` | the system's curl and python3, for HTTPS |
| `/etc/profile` | `bash -l`, which prints an error without it |
| `/etc/gitconfig` | git, which stops when the file is there and closed |
| `/etc/localtime`, `/var/db/timezone` | the local time and time zones by name |
| `/var/db/xcode_select_link`, `/Library/Developer/CommandLineTools` | cc, git, make and python3 of `/usr/bin` |
| `/Applications/Xcode.app`, `/Library/Preferences/com.apple.dt.Xcode.plist`, `/Library/Apple/System/Library/PrivateFrameworks` | the same from Xcode, and `xcodebuild` |
| the file `xcrun_db` in the account's temp directory | the same: their list of places |
| `/Library/Ruby`, `/Library/Perl`, `/Library/Python` | modules of the system's languages |
| `/Library/Java/JavaVirtualMachines`, `/Library/Frameworks/Python.framework` | java and python3 from their own packages |
| `/nix/store` | programs installed with Nix |

| Linux | Needed by |
| --- | --- |
| `/usr` | the commands, the dynamic linker, libraries and headers |
| `/bin`, `/sbin`, `/lib*` | the same, on systems where these are no links into `/usr`; no proof |
| `/etc/alternatives` | awk, cc, java and other commands that are links through here |
| `/etc/ld.so.cache`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d` | libraries outside the default directories, and the linker of a compiler; no proof |
| `/etc/passwd`, `/etc/group` | python, perl and `id`: the names of the account and its groups |
| `/etc/nsswitch.conf` | the C library, where names do not come from these files alone; no proof |
| `/etc/hosts`, `/etc/services`, `/etc/protocols` | the name `localhost`, ports and protocols by name |
| `/etc/ssl/certs`, `/etc/ssl/cert.pem`, `/etc/ssl/openssl.cnf` | HTTPS, `openssl req`; no proof for `cert.pem`, which is on Alpine |
| `/etc/pki/tls/certs`, `/etc/pki/tls/cert.pem`, `/etc/pki/tls/openssl.cnf`, `/etc/pki/ca-trust/extracted`, `/etc/crypto-policies` | the same on Fedora; no proof |
| `/etc/ca-certificates/extracted` | the same on Arch; no proof |
| `/etc/gitconfig` | git: settings of the machine; no proof |
| `/etc/java-*` | java on Debian and Ubuntu, whose files are links to here; no proof |
| `/nix/store`, and Homebrew's directories below | programs installed with Nix or Homebrew; no proof |
| the agent's executable | the sandbox starts a part of it inside itself; no proof, it also ran without |

**Tried on Ubuntu 24.04** (x86-64, bubblewrap 0.9.0, Claude Code 2.1.354, on 2026-12-29), and on no other
Linux:

- Both test modules passed, twice. Shells, python with a venv, `uv run pytest`, git, perl, tar, openssl and
  HTTPS work in the sandbox. **A compiler, make, node, npm, go, rust, java and ruby were not on the
  machine, so nothing is shown about them.** Its time zone was UTC, so another zone is not shown either.
- Ten ways to a closed file (link, hard link, tar, `/proc/self/root`, unmounting and others) were tried
  against five places: outside every home, the home, `.ssh`, the harness home and a workspace secret.
  Forty were refused, none was open. Ten have no proof, because they do not work outside the sandbox
  there either: `/proc/1/root`, and unmounting with `unshare`, which AppArmor stops. Ten of the forty
  use bubblewrap and end already where they ask for a namespace.
- Each listed entry that exists there was taken away once. `/etc/alternatives`, `/etc/passwd`, `/etc/group`,
  `/etc/hosts`, `/etc/services`, `/etc/protocols`, `/etc/ssl/certs`, `/etc/ssl/openssl.cnf`, `/usr` and the
  temp files of the agent are needed. "No proof" in the table means that nothing broke, that the entry is a
  link into `/usr` there, or that it did not exist. Such an entry stays when another system needs it.
- With four sessions at once `init` failed in 3 of 18 runs, because one to two of its commands did not
  start. The list then named the agent's proxy sockets by a pattern in `/tmp`, so a command was also
  given those of other sessions, and bubblewrap ends with "Can't find source path" when one of them is
  gone. That follows from the source of both programs; the message itself was not seen. Since then each
  session has a temp directory of its own.

**That run was made before each session had a temp directory of its own, and has not been repeated
since.** The rest of the list is the same.

Of Homebrew (`/opt/homebrew`, on Linux `/home/linuxbrew/.linuxbrew`) commands read `bin`, `sbin`,
`Cellar`, `Caskroom`, `opt`, `lib`, `libexec`, `include`, `share`, `Frameworks` and `Library/Homebrew`
(brew's own scripts, which `brew --prefix` in a build runs), and of its settings `etc/gitconfig`,
`etc/openssl@*` and `etc/ca-certificates`. Its `var`, with databases and logs of services, the rest of
`etc` and `Library/Taps` stay closed, so `brew` does not know formulas of other taps. On Linux brew's
own scripts are probably in another directory, so `brew` itself does not run there; not tried.

So `/etc/shadow`, `/etc/ssh`, `/var`, `/opt`, `/srv`, `/mnt`, `/media`, `/Volumes`, other homes and the
files of others in `/tmp` are closed, on macOS also `/etc/passwd` and `/etc/group`, which nothing there
needs. What can still be read outside the project: everything below `/usr`, which on a Mac with an Intel
processor includes the `var` and `etc` of Homebrew in `/usr/local`; the other paths above; the names in
`/` and, on macOS, whether a directory exists; on Linux `/sys` and the sandbox's own `/proc`.

**A program that is somewhere else** is not found by a command. `init` prints the directories on `PATH`
for which that holds, and the programs in open directories that are links to a closed place, such as
`docker` in `/usr/local/bin`, with the `--toolchain-dir` that opens them. It gives no such option when
a link on the way lies where a command can write, because a command could have made it, nor for a place
in a home outside the toolchains above. `/Applications` itself is on no list. `--toolchain-dir` refuses a directory that holds `/etc` or `/var/log`. A new directory at the
top of the file system is closed too, because the rule is for `/`. A listed path that is installed
later is opened at the next start.

**Your own settings go before the list.** An `allowRead` in `~/.claude/settings.json` opens what it
names, on Linux also `allowWrite`, `additionalDirectories` and an `Edit(...)` rule under
`permissions.allow`. `init`, `run` and `exec` print the entries that open a closed place, and the line
of the probe says so. When the file is not understood, they say that instead. The same entries in the
settings of the project have no effect.

**Links.** The sandbox compares real paths. On macOS a command must also be allowed to see each link on
the way, so `/etc`, `/tmp`, `/var` and the links that `PATH` leads through are opened as links: where
they lead can be seen, what is there cannot. An entry such as `/et[c]` in the settings is one of these;
the plain `/etc` would open the whole directory. On Linux a listed name that is itself a link, such as
`/etc/pki/tls/cert.pem` on Fedora, gets the same kind of entry beside its target. That was tried only as
a function: Fedora, Arch and Alpine have not been tried at all, and Ubuntu has no such name on the list. A link out of a closed directory at the
top is gone there: `/etc/os-release` (use `/usr/lib/os-release`), `/etc/resolv.conf`, which nothing needs
because the sandbox's proxy looks names up, and `/etc/localtime`. So the launcher sets `TZ`, unless it
names a zone already. When `/etc/localtime` is a copy, the zone with the same content is taken, and
`init` says so when there is none.

At every start the links behind the list are followed anew. An entry that leads into a home, the
harness home or the workspace, to `/`, or to a directory above one of them is dropped.

What `init`, `run` and `exec` print stays one line for each message: a character in a name that is not
printable is written as `\xNN` or `\uNNNN`, and a long name is cut.

**Temp files.** The launcher makes a directory for each session, `/tmp/cg-` and eight characters, which
only the account can open (mode 0700), and removes it at the end. The agent puts there what it makes for
its commands: `claude-<user id>`, which is the `TMPDIR` of every command, `claude-host-<user id>` with
certificates and git settings, and on Linux the two sockets that are the way to the network. The list
names these and nothing of another session, so a command neither reads nor writes the temp files of other
sessions, with or without the harness. The probe `control.temp-file` checks that a temporary file really
lands in this directory: the agent goes back to one for the whole account when the path is too long.

- `init`, each `exec`, each `run` and each `replay` has a directory of its own. What one `exec` leaves in
  `TMPDIR` is gone for the next; the calls of one `replay` share it.
- A resumed session (`run -- --continue`) gets a new one. Files that the earlier part left in the old
  one are gone, also when the conversation still names them. Keep in the workspace what has to last.
- `CLAUDE_CODE_TMPDIR`, and on Linux `TMPDIR`, name the place in which the directory is made, for example
  a larger disk. It has to be short, one that others cannot change, and outside every home, the harness
  home and the workspace. When it does not fit, `init`, `run` and `exec` say so and use `/tmp`. On macOS
  `TMPDIR` is not looked at, as by the agent.
- SIGINT, SIGTERM and a closed terminal (SIGHUP) end a session in order, and the directory goes. A
  launcher that is killed (SIGKILL) leaves it behind. A record in the harness home names it, with its
  file number. A later `init`, `run`, `exec` or `replay` with the same harness home removes it when nothing
  has used it for a day, because the agent of the killed launcher may still run. The day is judged by the
  times of the directory and of `claude-<user id>` in it, not of what lies deeper. What has the name but is
  not that directory is left alone.
- Directories without rights and files with the macOS flag `uchg` are removed too. Something can stay all
  the same: a mount, or a flagged file that has a second name, because the flag would change there as well.
  Then a line names the path.
- Where the harness home is on a file system without locks, sessions run, nothing old is removed, and a
  line says so. When there is no room for the directory or its record, the harness refuses.
- `/tmp/claude` is not made by the harness, but the agent lets every command write there, and on macOS a
  command can also make it. So sessions can leave each other files there; on macOS they cannot read them.

The `Read` tool does not use this list: it refuses every path outside the workspace.

## What a session may change

`writable_paths` of the agent profile lists the paths in the workspace that a session may change, as
globs from its root: `["**"]` or `["."]` for all, `["src/**", "docs/*.md"]` for a part. Protected files,
secret paths and the settings of git stay closed to commands whatever it says.

An empty or missing list allows nothing: each file that is there when the session starts is closed to
`Edit`, `Write` and commands. A new file can still be made, and changed in the same session. `init` and
`run` say so when a profile has no list. Claude Code refuses such an edit by a rule of its own, before
the hook, so there is no decision about it: `decisions` and the report of `run` do not show it, `replay`
shows it as `refused` by `agent`.

## The agent's own credential

The agent signs in with a key or token of its own (`ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN` and
the like). The launcher passes it to the agent process, and the sandbox settings remove it from the
commands the agent runs. `init` probes this. Hooks and the proxy start outside the sandbox.

## Limits `init` prints

- What on `PATH` commands cannot read, and a time zone that they cannot know.
- Not printed: a workspace below a home that is itself below an allowed directory (such as
  `/opt/homebrew/share`) stays closed, and `init` fails at `control.workspace-read`.
- Not printed: a listed name that an administrator turns into a link to another closed directory, such
  as `/opt/homebrew/etc/openssl@3` to `/private/etc`, opens that directory at the next start.
- Not printed: on macOS `bash -l` cannot read `/etc/paths`, so a login shell that is started with a
  short `PATH` does not get `/usr/local/bin` added.
- `~/.claude/settings.json` still merges into harness sessions (`--setting-sources user`); lists
  there can widen the sandbox, and only probed rules show it.
- Project settings are not loaded; project `CLAUDE.md` and rules may not load either.
- That no existing file can be changed, when the profile has no `writable_paths` (see above).
- `unenforced_for_new_files`: manifest patterns the platform's sandbox cannot cover for files that
  do not exist yet (listed per pattern; `none` when there are none, as on macOS).
- `not probed`: generated rules with no existing target to probe, and the tool-permission rules.

## Limits of `why`

`why` checks that the stored lines of a chain link to each other from the first event. A file cut
short by whole lines at its end still checks out, because nothing outside the file records where the
chain ended; that needs the ledger of chain heads, which this package does not have. Reordered,
duplicated, half-written or edited lines are reported as a chain that does not check out (exit 3).
A symlinked or oversized audit file is skipped.

## Tests

```
uv run pytest harness -q -m "not integration"
```
