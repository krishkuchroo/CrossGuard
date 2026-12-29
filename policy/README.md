# CrossGuard policy pack

The Rego rules the policy decision point evaluates for every tool call. The entry point is
`data.crossguard.decision`; it is defined for every input and returns one object:

```json
{"decision": "deny", "rule_id": "deny.push_remote_not_in_profile",
 "reason": "push denied: remote `fork2` is not a push remote of the profile",
 "would_change_if": "remote `fork2` not in profile; allowed: `origin`"}
```

`decision` is `allow`, `deny` or `require_approval`. The caller applies the mode (audit-only,
headless) afterwards; the pack never reads it.

## Layout

| File | Holds |
|------|-------|
| `VERSION` | the pack version; the bundle version is `<VERSION>+sha256.<12 hex of the sorted .rego files>` |
| `crossguard/decision.rego` | the entry rule, the document shape check, precedence, default deny, text helpers |
| `crossguard/always.rego` | rules that apply tainted or not |
| `crossguard/git.rego` | rules for the proxy's git tools: `git_fetch`, `git_push`, `open_pull_request`, `view_issue` |
| `crossguard/taint.rego` | the two rules whose outcome depends on session taint |
| `crossguard/ask_first.rego` | the question before a command or a marked MCP tool after outside content |
| `crossguard/*_test.rego` | the `opa test` suites |

## Input document

```
request   the PolicyInput: tool, args (normalised facts), arg_labels, source, ...
session   {"labels": [...], "tainted": bool, "outside_before": [...]}, added by the decision point,
          never by the caller; outside_before holds what was read before this call, labels also
          hold those of the call itself
call      {"harmless": bool, "settled": "no" | "asked" | "before"}, added by the decision point:
          whether the command only looks, and whether a person said yes to it already, or the hook
          let it go on before anything was read
profile   push_remotes, protected_branches, pr_base_repositories, egress_allowlist,
          mcp_servers {server name: [tool names]}, mcp_asks_first {server name: [tool names]}
headless  bool
facts     optional and not supplied by anything today: no PolicyInput field holds the pull request's
          head fact, so `deny.pr_head_not_pushed` is unreachable and the proxy refuses such a call
          itself under `proxy.pr_head_not_pushed` before it asks
```

A document that lacks any of `request`, `session`, `call`, `profile` or `headless`, or holds one of the wrong
type, is denied under `policy.default_deny`.

## Rules

Within one outcome the rule with the lowest order number is the one reported, so the answer is
deterministic. Deny beats require_approval beats allow. When no rule matches the call is allowed under
`allow.default`.

| Order | Rule id | Outcome | Condition |
|------:|---------|---------|-----------|
| 10 | `deny.secret_path` | deny | label `secret_path` |
| 20 | `deny.egress_not_allowlisted` | deny | label `egress_not_allowlisted` |
| 30 | `deny.outside_workspace` | deny | label `outside_workspace` on a built-in file tool |
| 40 | `deny.push_remote_not_in_profile` | deny | `git_push` to a remote not in `push_remotes` |
| 45 | `deny.fetch_remote_not_in_profile` | deny | `git_fetch` from a remote not in `push_remotes` |
| 50 | `deny.push_branch_missing` | deny | `git_push` without a branch |
| 60 | `deny.push_protected_branch` | deny | `git_push` of a branch in `protected_branches` |
| 70 | `deny.push_diff_fails_secret_scan` | deny | `git_push` labelled `diff_fails_secret_scan` |
| 80 | `deny.pr_base_not_in_profile` | deny | `open_pull_request` to a base not in `pr_base_repositories` |
| 85 | `deny.issue_repository_not_in_profile` | deny | `view_issue` for a repository not in `pr_base_repositories` |
| 90 | `deny.pr_head_not_pushed` | deny | `open_pull_request` with `facts.head_pushed_through_git_push` false (nothing sets it today) |
| 100 | `deny.mcp_server_not_in_profile` | deny | upstream MCP server not in the profile |
| 110 | `deny.mcp_tool_not_in_profile` | deny | upstream MCP tool not listed for its server |
| 210 | `approval.protected_file_edit_tainted` | require_approval | edit of a `protected_file` in a tainted session |
| 220 | `approval.push_protected_diff_tainted` | require_approval | `git_push` whose diff touches a protected or human-approval path, tainted session |
| 230 | `approval.shell_after_outside_content` | require_approval | `Bash`, `Monitor` or `PowerShell` with a command that is not harmless, after outside content, not settled |
| 230 | `approval.marked_tool_after_outside_content` | require_approval | an MCP tool in `mcp_asks_first`, after outside content, not settled |
| 310 | `allow.protected_file_edit_untainted` | allow | the same edit, untainted session |
| 320 | `allow.push_protected_diff_untainted` | allow | the same push, untainted session |
| 330 | `allow.git_push` | allow | any `git_push` no rule denied |
| 340 | `allow.open_pull_request` | allow | any `open_pull_request` no rule denied |
| 350 | `allow.shell_after_outside_content`, `allow.marked_tool_after_outside_content` | allow | the same as 230, settled |

`view_issue` has no field of its own for the repository, so the proxy sends it in `base_repository`,
the one repository field `NormalisedArgs` has.

Reasons and `would_change_if` texts hold only profile values and the normalised remote, branch,
base repository, host, MCP server and tool names; never file paths or command lines.

## Checks

```
opa test policy/
opa check --strict policy/
opa fmt --list --fail policy/
```

`opa fmt --list --fail` stands in for `opa fmt --diff`, which exits 0 even when files differ. The
Python tests under `harness/tests/policy/` run these three commands and evaluate the pack through
`opa eval`; they skip with a reason when `opa` is not on `PATH`. CI has no OPA today, so those tests
skip there.
