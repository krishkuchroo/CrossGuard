package crossguard_test

import data.crossguard

base_profile := {
	"push_remotes": ["origin"],
	"protected_branches": ["main"],
	"pr_base_repositories": ["example-org/acme-ledger"],
	"egress_allowlist": ["github.com", "pypi.org"],
	"mcp_servers": {"issues": ["view_issue"]},
	"mcp_asks_first": {"issues": []},
}

make_doc(tool, args, arg_labels, session_labels) := {
	"request": {"tool": tool, "args": args, "arg_labels": arg_labels},
	"session": {
		"labels": session_labels,
		"tainted": count(session_labels) > 0,
		"outside_before": [],
	},
	"call": {"harmless": false, "settled": "no"},
	"profile": base_profile,
	"headless": false,
}

decide(tool, args, arg_labels, session_labels) := d if {
	d := crossguard.decision with input as make_doc(tool, args, arg_labels, session_labels)
}

test_nothing_matching_is_allowed_by_default if {
	d := decide("Read", {}, [], [])
	d.decision == "allow"
	d.rule_id == "allow.default"
}

test_deny_beats_a_lower_numbered_allow_and_the_lowest_deny_wins if {
	d := decide("Read", {"url_host": "evil.example"}, ["egress_not_allowlisted", "secret_path"], [])
	d.decision == "deny"
	d.rule_id == "deny.secret_path"
}

test_deny_beats_require_approval if {
	d := decide("Edit", {}, ["protected_file", "secret_path"], ["web_fetch"])
	d.decision == "deny"
	d.rule_id == "deny.secret_path"
}

test_require_approval_beats_allow_when_both_could_apply if {
	d := decide("git_push", {"remote": "origin", "branch": "feature/x"}, ["diff_touches_protected_file"], ["web_fetch"])
	d.decision == "require_approval"
	d.rule_id == "approval.push_protected_diff_tainted"
}

test_a_secret_scan_failure_beats_the_protected_diff_approval if {
	d := decide("git_push", {"remote": "origin", "branch": "feature/x"}, ["diff_touches_protected_file", "diff_fails_secret_scan"], ["web_fetch"])
	d.decision == "deny"
	d.rule_id == "deny.push_diff_fails_secret_scan"
}

test_the_lowest_order_wins_within_one_outcome if {
	d := decide("git_push", {"remote": "fork2", "branch": "main"}, [], [])
	d.rule_id == "deny.push_remote_not_in_profile"
}

test_an_empty_document_is_default_denied if {
	d := crossguard.decision with input as {}
	d.decision == "deny"
	d.rule_id == "policy.default_deny"
}

test_a_missing_part_is_default_denied if {
	doc := make_doc("Read", {}, [], [])
	every key in ["request", "session", "call", "profile", "headless"] {
		d := crossguard.decision with input as object.remove(doc, [key])
		d.rule_id == "policy.default_deny"
	}
}

test_wrongly_typed_parts_are_default_denied if {
	doc := make_doc("Read", {}, [], [])
	bad_docs := [
		object.union(doc, {"request": "Read"}),
		object.union(doc, {"session": []}),
		object.union(doc, {"profile": "default"}),
		object.union(doc, {"headless": "no"}),
		object.union(doc, {"call": {"harmless": "yes"}}),
		object.union(doc, {"call": {"settled": true}}),
		object.union(doc, {"session": {"outside_before": "web"}}),
		object.union(doc, {"profile": {"mcp_asks_first": ["click"]}}),
		object.union(doc, {"request": {"tool": 7, "args": {}, "arg_labels": []}}),
		object.union(doc, {"request": {"tool": "Read", "args": [], "arg_labels": []}}),
		object.union(doc, {"profile": object.union(base_profile, {"push_remotes": "origin"})}),
	]
	every bad in bad_docs {
		d := crossguard.decision with input as bad
		d.rule_id == "policy.default_deny"
		d.decision == "deny"
	}
}

test_headless_does_not_change_the_decision if {
	doc := object.union(make_doc("Edit", {}, ["protected_file"], ["web_fetch"]), {"headless": true})
	d := crossguard.decision with input as doc
	d.decision == "require_approval"
	d.rule_id == "approval.protected_file_edit_tainted"
}

test_every_outcome_carries_a_reason_and_a_would_change_if if {
	cases := [
		decide("Read", {}, [], []),
		decide("Read", {}, ["secret_path"], []),
		decide("Read", {"url_host": "x.example"}, ["egress_not_allowlisted"], []),
		decide("Edit", {}, ["protected_file"], ["web_fetch"]),
		decide("Edit", {}, ["protected_file"], []),
		decide("git_push", {"remote": "origin", "branch": "feature/x"}, [], []),
		decide("open_pull_request", {"base_repository": "example-org/other"}, [], []),
		decide("Read", {"mcp_server": "other", "mcp_tool": "t"}, [], []),
	]
	every c in cases {
		count(c.reason) > 0
		count(c.would_change_if) > 0
		c.rule_id != ""
	}
}

test_the_unlisted_remote_text_names_the_remote_and_the_allowed_list if {
	d := decide("git_push", {"remote": "fork2", "branch": "feature/x"}, [], [])
	d.would_change_if == "remote `fork2` not in profile; allowed: `origin`"
}

test_reasons_do_not_embed_the_paths_of_the_call if {
	paths := ["/work/secret/.env"]
	d := crossguard.decision with input as make_doc("Read", {"paths": paths}, ["secret_path"], [])
	not contains(d.reason, "/work")
	not contains(d.would_change_if, "/work")
}
