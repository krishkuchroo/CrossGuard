package crossguard

# Rules that apply whether or not the session is tainted.

denies contains hit if {
	"secret_path" in labels
	hit := {
		"order": 10,
		"rule_id": "deny.secret_path",
		"reason": "the call touches a path the profile treats as a secret",
		"would_change_if": "the call did not touch a path listed in the secret paths of the manifest",
	}
}

denies contains hit if {
	"egress_not_allowlisted" in labels
	host := object.get(args, "url_host", null)
	hit := {
		"order": 20,
		"rule_id": "deny.egress_not_allowlisted",
		"reason": sprintf("the call reaches %s, which is not on the egress allowlist of the profile", [host_text(host)]),
		"would_change_if": egress_change(host),
	}
}

host_text(host) := sprintf("host `%s`", [host]) if is_string(host)

host_text(host) := "an unknown host" if not is_string(host)

egress_change(host) := sprintf("host `%s` not in profile; allowed: %s", [host, quoted_list(input.profile.egress_allowlist)]) if is_string(host)

egress_change(host) := sprintf("the host could not be determined; allowed: %s", [quoted_list(input.profile.egress_allowlist)]) if not is_string(host)

denies contains hit if {
	"outside_workspace" in labels
	request.tool in file_tools
	hit := {
		"order": 30,
		"rule_id": "deny.outside_workspace",
		"reason": sprintf("the %s tool was pointed outside the workspace", [request.tool]),
		"would_change_if": "every path of the call was inside the workspace",
	}
}

denies contains hit if {
	server := object.get(args, "mcp_server", null)
	is_string(server)
	server != harness_mcp_server
	not server in object.keys(input.profile.mcp_servers)
	hit := {
		"order": 100,
		"rule_id": "deny.mcp_server_not_in_profile",
		"reason": sprintf("MCP server `%s` is not in the profile", [server]),
		"would_change_if": sprintf("server `%s` not in profile; allowed: %s", [server, quoted_list(object.keys(input.profile.mcp_servers))]),
	}
}

denies contains hit if {
	server := object.get(args, "mcp_server", null)
	is_string(server)
	server != harness_mcp_server
	tools := input.profile.mcp_servers[server]
	tool := object.get(args, "mcp_tool", null)
	not tool in tools
	hit := {
		"order": 110,
		"rule_id": "deny.mcp_tool_not_in_profile",
		"reason": sprintf("tool `%s` of MCP server `%s` is not in the profile", [shown(tool), server]),
		"would_change_if": sprintf("tool `%s` not in profile; allowed for `%s`: %s", [shown(tool), server, quoted_list(tools)]),
	}
}
