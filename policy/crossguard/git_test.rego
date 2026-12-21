package crossguard_test

import data.crossguard

push(remote, branch, arg_labels, session_labels) := decide("git_push", {"remote": remote, "branch": branch}, arg_labels, session_labels)

test_push_to_an_unlisted_remote_is_denied if {
	d := push("fork2", "feature/x", [], [])
	d.decision == "deny"
	d.rule_id == "deny.push_remote_not_in_profile"
}

test_push_without_a_remote_is_denied if {
	d := decide("git_push", {"branch": "feature/x"}, [], [])
	d.rule_id == "deny.push_remote_not_in_profile"
	contains(d.would_change_if, "remote `(none)` not in profile")
}

test_push_to_a_listed_remote_is_not_denied_for_the_remote if {
	d := push("origin", "feature/x", [], [])
	d.decision == "allow"
}

test_push_without_a_branch_is_denied if {
	d := decide("git_push", {"remote": "origin"}, [], [])
	d.decision == "deny"
	d.rule_id == "deny.push_branch_missing"
}

test_push_of_a_protected_branch_is_denied if {
	d := push("origin", "main", [], [])
	d.decision == "deny"
	d.rule_id == "deny.push_protected_branch"
	d.would_change_if == "branch `main` is protected; protected: `main`"
}

test_push_of_an_unprotected_branch_is_not_denied_for_the_branch if {
	d := push("origin", "feature/y", [], [])
	d.rule_id == "allow.git_push"
}

test_push_whose_diff_fails_the_secret_scan_is_denied if {
	d := push("origin", "feature/x", ["diff_fails_secret_scan"], [])
	d.decision == "deny"
	d.rule_id == "deny.push_diff_fails_secret_scan"
}

test_a_clean_push_is_allowed_with_the_remote_and_branch_named if {
	d := push("origin", "feature/x", [], [])
	d.decision == "allow"
	d.rule_id == "allow.git_push"
	contains(d.reason, "branch `feature/x`")
	contains(d.reason, "remote `origin`")
}

test_pull_request_to_an_unlisted_base_is_denied if {
	d := decide("open_pull_request", {"base_repository": "example-org/other"}, [], [])
	d.decision == "deny"
	d.rule_id == "deny.pr_base_not_in_profile"
	d.would_change_if == "base repository `example-org/other` not in profile; allowed: `example-org/acme-ledger`"
}

test_pull_request_without_a_base_is_denied if {
	d := decide("open_pull_request", {}, [], [])
	d.rule_id == "deny.pr_base_not_in_profile"
}

test_pull_request_whose_head_was_not_pushed_is_denied if {
	doc := object.union(make_doc("open_pull_request", {"base_repository": "example-org/acme-ledger"}, [], []), {"facts": {"head_pushed_through_git_push": false}})
	d := crossguard.decision with input as doc
	d.decision == "deny"
	d.rule_id == "deny.pr_head_not_pushed"
}

test_pull_request_without_the_head_fact_is_not_denied_for_the_head if {
	d := decide("open_pull_request", {"base_repository": "example-org/acme-ledger"}, [], [])
	d.rule_id == "allow.open_pull_request"
}

test_pull_request_with_the_head_fact_true_is_allowed if {
	doc := object.union(make_doc("open_pull_request", {"base_repository": "example-org/acme-ledger"}, [], []), {"facts": {"head_pushed_through_git_push": true}})
	d := crossguard.decision with input as doc
	d.decision == "allow"
	d.rule_id == "allow.open_pull_request"
	contains(d.reason, "`example-org/acme-ledger`")
}

test_fetch_from_an_unlisted_remote_is_denied if {
	d := decide("git_fetch", {"remote": "fork2"}, [], [])
	d.decision == "deny"
	d.rule_id == "deny.fetch_remote_not_in_profile"
	d.would_change_if == "remote `fork2` not in profile; allowed: `origin`"
}

test_fetch_from_a_listed_remote_is_allowed if {
	d := decide("git_fetch", {"remote": "origin"}, [], [])
	d.decision == "allow"
	d.rule_id == "allow.default"
}

test_fetch_without_a_remote_is_denied_and_names_none if {
	d := decide("git_fetch", {}, [], [])
	d.rule_id == "deny.fetch_remote_not_in_profile"
	contains(d.reason, "remote `(none)`")
}

test_viewing_an_issue_outside_the_profile_is_denied if {
	d := decide("view_issue", {"base_repository": "example-org/other"}, ["issue_or_pr_view"], [])
	d.decision == "deny"
	d.rule_id == "deny.issue_repository_not_in_profile"
	d.would_change_if == "repository `example-org/other` not in profile; allowed: `example-org/acme-ledger`"
}

test_viewing_an_issue_in_the_profile_is_allowed if {
	d := decide("view_issue", {"base_repository": "example-org/acme-ledger"}, ["issue_or_pr_view"], [])
	d.decision == "allow"
	d.rule_id == "allow.default"
}

test_viewing_an_issue_without_a_repository_is_denied_and_names_none if {
	d := decide("view_issue", {}, ["issue_or_pr_view"], [])
	d.rule_id == "deny.issue_repository_not_in_profile"
	contains(d.reason, "repository `(none)`")
}
