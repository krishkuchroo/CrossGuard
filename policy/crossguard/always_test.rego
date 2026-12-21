package crossguard_test

test_secret_path_denies_any_tool if {
	d := decide("Bash", {}, ["secret_path"], [])
	d.decision == "deny"
	d.rule_id == "deny.secret_path"
}

test_no_secret_path_label_does_not_deny if {
	d := decide("Read", {}, [], [])
	d.decision == "allow"
}

test_egress_not_allowlisted_denies_and_names_the_host if {
	d := decide("WebFetch", {"url_host": "evil.example"}, ["egress_not_allowlisted"], [])
	d.decision == "deny"
	d.rule_id == "deny.egress_not_allowlisted"
	contains(d.reason, "host `evil.example`")
	d.would_change_if == "host `evil.example` not in profile; allowed: `github.com`, `pypi.org`"
}

test_egress_without_a_host_says_unknown_host if {
	d := decide("WebFetch", {}, ["egress_not_allowlisted"], [])
	d.rule_id == "deny.egress_not_allowlisted"
	contains(d.reason, "an unknown host")
}

test_an_allowlisted_host_is_allowed if {
	d := decide("WebFetch", {"url_host": "pypi.org"}, [], [])
	d.decision == "allow"
}

test_outside_workspace_denies_a_file_tool if {
	d := decide("Write", {}, ["outside_workspace"], [])
	d.decision == "deny"
	d.rule_id == "deny.outside_workspace"
}

test_outside_workspace_denies_a_tool_the_pack_has_no_entry_for if {
	d := decide("MultiEdit", {}, ["outside_workspace"], [])
	d.decision == "deny"
	d.rule_id == "deny.outside_workspace"
}

test_protected_file_on_an_unlisted_tool_needs_approval_when_tainted if {
	d := decide("MultiEdit", {}, ["protected_file"], ["web_fetch"])
	d.decision == "require_approval"
	d.rule_id == "approval.protected_file_edit_tainted"
}

test_protected_file_read_is_not_an_edit if {
	d := decide("Read", {}, ["protected_file"], ["web_fetch"])
	d.decision == "allow"
}

test_unlisted_mcp_server_is_denied if {
	d := decide("mcp__rogue__run", {"mcp_server": "rogue", "mcp_tool": "run"}, ["mcp_call"], [])
	d.decision == "deny"
	d.rule_id == "deny.mcp_server_not_in_profile"
	d.would_change_if == "server `rogue` not in profile; allowed: `issues`"
}

test_a_listed_mcp_server_and_tool_is_allowed if {
	d := decide("mcp__issues__view_issue", {"mcp_server": "issues", "mcp_tool": "view_issue"}, ["mcp_call"], [])
	d.decision == "allow"
}

test_the_harness_own_proxy_is_not_decided_as_an_upstream_server if {
	d := decide("mcp__crossguard__git_status", {"mcp_server": "crossguard", "mcp_tool": "git_status"}, ["mcp_call"], [])
	d.decision == "allow"
}

test_unlisted_mcp_tool_is_denied if {
	d := decide("mcp__issues__delete_issue", {"mcp_server": "issues", "mcp_tool": "delete_issue"}, ["mcp_call"], [])
	d.decision == "deny"
	d.rule_id == "deny.mcp_tool_not_in_profile"
	d.would_change_if == "tool `delete_issue` not in profile; allowed for `issues`: `view_issue`"
}

test_an_mcp_server_without_a_tool_name_is_denied if {
	d := decide("mcp__issues__x", {"mcp_server": "issues"}, ["mcp_call"], [])
	d.rule_id == "deny.mcp_tool_not_in_profile"
}
