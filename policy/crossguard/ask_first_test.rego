package crossguard_test

import data.crossguard

# What the session had read before the call, and what is known of the call itself.
ask(tool, args, before, call) := d if {
	doc := object.union(make_doc(tool, args, [], before), {
		"session": {"outside_before": before},
		"call": call,
		"profile": {"mcp_servers": {"browser": ["click", "look"]}, "mcp_asks_first": {"browser": ["click"]}},
	})
	d := crossguard.decision with input as doc
}

shell := {"harmless": false, "settled": "no"}

web := ["outside.web_fetch"]

test_a_command_after_outside_content_asks_and_names_what_was_read if {
	d := ask("Bash", {}, web, shell)
	d.decision == "require_approval"
	d.rule_id == "approval.shell_after_outside_content"
	contains(d.reason, "because the session read a web page or a web search before this")
}

test_a_command_before_any_outside_content_does_not_ask if {
	d := ask("Bash", {}, [], shell)
	d.rule_id == "allow.default"
}

# Trap 1: every unlisted command puts a label on the session itself.
test_the_labels_of_the_call_itself_do_not_make_it_ask if {
	every label in ["unlisted_bash_command", "mcp_call", "web_fetch", "untracked_file"] {
		d := decide("Bash", {}, [label], [label])
		d.rule_id == "allow.default"
	}
}

test_a_harmless_command_does_not_ask if {
	d := ask("Bash", {}, web, {"harmless": true, "settled": "no"})
	d.rule_id == "allow.default"
}

test_a_command_that_got_a_yes_does_not_ask_again if {
	d := ask("Bash", {}, web, {"harmless": false, "settled": "asked"})
	d.decision == "allow"
	d.rule_id == "allow.shell_after_outside_content"
	contains(d.reason, "a person said yes")
}

test_an_unknown_word_for_settled_still_asks if {
	d := ask("Bash", {}, web, {"harmless": false, "settled": "yes"})
	d.decision == "require_approval"
}

test_the_other_shell_tools_ask_too if {
	every tool in ["Monitor", "PowerShell"] {
		ask(tool, {}, web, shell).rule_id == "approval.shell_after_outside_content"
	}
}

test_other_tools_do_not_ask if {
	every tool in ["Read", "Edit", "Write", "WebFetch", "Agent"] {
		ask(tool, {}, web, shell).decision == "allow"
	}
}

# The hook and the proxy name the same tool in two ways.
hook_click := {"mcp_server": "crossguard", "mcp_tool": "browser__click"}

proxy_click := {"mcp_server": "browser", "mcp_tool": "click"}

test_a_marked_tool_asks_for_the_hook_and_for_the_proxy if {
	every args in [hook_click, proxy_click] {
		d := ask("mcp", args, ["outside.mcp_call"], shell)
		d.decision == "require_approval"
		d.rule_id == "approval.marked_tool_after_outside_content"
		contains(d.reason, "the tool `browser__click` needs a yes")
	}
}

test_a_marked_tool_that_is_settled_goes_on if {
	every settled in ["asked", "before"] {
		d := ask("mcp", proxy_click, web, {"harmless": false, "settled": settled})
		d.rule_id == "allow.marked_tool_after_outside_content"
	}
}

test_a_marked_tool_does_not_ask_before_outside_content if {
	ask("mcp", hook_click, [], shell).rule_id == "allow.default"
}

test_an_unmarked_tool_does_not_ask if {
	every args in [
		{"mcp_server": "crossguard", "mcp_tool": "browser__look"},
		{"mcp_server": "browser", "mcp_tool": "look"},
		{"mcp_server": "crossguard", "mcp_tool": "view_issue"},
	] {
		ask("mcp", args, web, shell).decision == "allow"
	}
}

test_a_deny_comes_before_the_question if {
	doc := object.union(make_doc("Bash", {}, ["secret_path"], web), {"session": {"outside_before": web}})
	d := crossguard.decision with input as doc
	d.rule_id == "deny.secret_path"
}

test_without_a_person_the_text_says_what_to_do if {
	doc := object.union(make_doc("Bash", {}, [], web), {"session": {"outside_before": web}, "headless": true})
	d := crossguard.decision with input as doc
	d.decision == "require_approval"
	contains(d.would_change_if, "Go on without this call")
}

test_each_kind_has_a_name_and_an_unknown_one_still_asks if {
	every kind in object.keys(crossguard.outside_names) {
		d := ask("Bash", {}, [kind], shell)
		contains(d.reason, crossguard.outside_names[kind])
	}
	d := ask("Bash", {}, ["outside.unknown"], shell)
	d.decision == "require_approval"
	contains(d.reason, "something the record does not name")
}
