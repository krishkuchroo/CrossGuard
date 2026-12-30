package crossguard

# After the session has read outside content, a person is asked before a shell command that is not
# harmless and before an MCP tool that the manifest marks in asks_first. The rules look at what was
# read before this call: session.labels also hold those of the call itself.

shell_tools := {"Bash", "Monitor", "PowerShell"}

outside_names := {
	"outside.git_fetch": "commits fetched from a remote",
	"outside.issue_or_pr_view": "an issue or a pull request",
	"outside.mcp_call": "an answer of an MCP server",
	"outside.resumed": "what an earlier conversation held",
	"outside.web_fetch": "a web page or a web search",
}

outside_name(kind) := object.get(outside_names, kind, "something the record does not name")

outside_text := concat(" and ", sort({outside_name(kind) | some kind in input.session.outside_before}))

after_outside_content if count(input.session.outside_before) > 0

runs_a_command if {
	request.tool in shell_tools
	not input.call.harmless
}

# The hook sees `crossguard` as the server and `<server>__<tool>` as the tool, the proxy the two parts.
marked_tool := name if {
	some server, tools in input.profile.mcp_asks_first
	some tool in tools
	name := sprintf("%s__%s", [server, tool])
	asked_tool == name
}

asked_tool := args.mcp_tool if args.mcp_server == harness_mcp_server

asked_tool := sprintf("%s__%s", [args.mcp_server, args.mcp_tool]) if {
	is_string(args.mcp_server)
	is_string(args.mcp_tool)
	args.mcp_server != harness_mcp_server
}

acts if runs_a_command

acts if marked_tool

settled := {"asked", "before"}

what_acts := "this shell command" if runs_a_command

what_acts := sprintf("the tool `%s`", [marked_tool]) if not runs_a_command

ask_first_rule := "shell_after_outside_content" if runs_a_command

ask_first_rule := "marked_tool_after_outside_content" if not runs_a_command

what_would_help := "a person said yes to it, or the session had read nothing from outside before" if not input.headless

what_would_help := "the session had a person to ask: nobody can answer in this one. Go on without this call and say in the result what is left to do, or start a session with a person at it" if input.headless

approvals contains hit if {
	after_outside_content
	acts
	not input.call.settled in settled
	hit := {
		"order": 230,
		"rule_id": sprintf("approval.%s", [ask_first_rule]),
		"reason": sprintf("%s needs a yes, because the session read %s before this", [what_acts, outside_text]),
		"would_change_if": what_would_help,
	}
}

settled_text := "a person said yes to it, and nothing from outside came in since" if input.call.settled == "asked"

settled_text := "the hook let it go on before the session read outside content" if input.call.settled == "before"

allows contains hit if {
	after_outside_content
	acts
	input.call.settled in settled
	hit := {
		"order": 350,
		"rule_id": sprintf("allow.%s", [ask_first_rule]),
		"reason": sprintf("%s is allowed: %s", [what_acts, settled_text]),
		"would_change_if": "the command, its directory or a file it names changed, or the session read outside content again",
	}
}
