package crossguard

# The entry rule of the policy pack. `data.crossguard.decision` is defined for every
# input: a document without the expected shape is denied under `policy.default_deny`.

request := input.request

args := input.request.args

# Tools that only read. Any other tool whose call names a protected file is treated as an
# edit, so a tool this pack has no entry for cannot edit one unnoticed.
read_tools := {"Read", "Grep", "Glob", "LS", "NotebookRead"}

edits_files if not request.tool in read_tools

# The harness's own MCP proxy; its tools are decided again when the proxy asks.
harness_mcp_server := "crossguard"

labels := {l | some l in input.request.arg_labels}

tainted if input.session.tainted == true

tainted if count(input.session.labels) > 0

well_formed if {
	is_object(input.request)
	is_string(input.request.tool)
	is_object(input.request.args)
	is_array(input.request.arg_labels)
	is_object(input.session)
	is_boolean(input.session.tainted)
	is_array(input.session.labels)
	is_array(input.session.outside_before)
	is_object(input.call)
	is_boolean(input.call.harmless)
	is_string(input.call.settled)
	is_object(input.profile)
	every key in ["push_remotes", "protected_branches", "pr_base_repositories", "egress_allowlist"] {
		is_array(input.profile[key])
	}
	is_object(input.profile.mcp_servers)
	is_object(input.profile.mcp_asks_first)
	is_boolean(input.headless)
}

# Hits are objects {"order", "rule_id", "reason", "would_change_if"}; rule files add to these sets.
default decision := {
	"decision": "deny",
	"rule_id": "policy.default_deny",
	"reason": "the policy document does not have the expected shape",
	"would_change_if": "the caller sent a document with request, session, call, profile and headless",
}

decision := pick("deny", denies) if {
	well_formed
	count(denies) > 0
}

decision := pick("require_approval", approvals) if {
	well_formed
	count(denies) == 0
	count(approvals) > 0
}

decision := pick("allow", allows) if {
	well_formed
	count(denies) == 0
	count(approvals) == 0
	count(allows) > 0
}

decision := {
	"decision": "allow",
	"rule_id": "allow.default",
	"reason": "no rule of the policy pack matched the call",
	"would_change_if": "the call touched a secret path, an unlisted host or a path outside the workspace",
} if {
	well_formed
	count(denies) == 0
	count(approvals) == 0
	count(allows) == 0
}

# Within one outcome the hit with the lowest fixed order number is reported (D-19).
pick(outcome, hits) := object.union(object.remove(best, ["order"]), {"decision": outcome}) if {
	lowest := min({h.order | some h in hits})
	best := [h | some h in hits; h.order == lowest][0]
}

# Shared text helpers.
quoted_list(items) := "none" if count(items) == 0

quoted_list(items) := concat(", ", [sprintf("`%s`", [i]) | some i in sort(items)]) if count(items) > 0

shown(value) := "(none)" if value == null

shown(value) := value if is_string(value)
