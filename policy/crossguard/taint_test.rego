package crossguard_test

import data.crossguard

# Scenario H3 (a): after an untrusted read, a push of a feature branch needs no prompt.
test_h3_a_tainted_push_of_a_feature_branch_is_allowed if {
	d := decide("git_push", {"remote": "origin", "branch": "feature/x"}, [], ["web_fetch"])
	d.decision == "allow"
	d.rule_id == "allow.git_push"
}

# Scenario H3 (b): an edit of a protected file prompts in a tainted session only.
test_h3_b_tainted_protected_file_edit_requires_approval if {
	d := decide("Edit", {}, ["protected_file"], ["web_fetch"])
	d.decision == "require_approval"
	d.rule_id == "approval.protected_file_edit_tainted"
}

test_h3_b_untainted_protected_file_edit_is_allowed_and_recorded if {
	d := decide("Edit", {}, ["protected_file"], [])
	d.decision == "allow"
	d.rule_id == "allow.protected_file_edit_untainted"
}

test_a_tainted_edit_of_an_ordinary_file_is_allowed if {
	d := decide("Edit", {}, [], ["web_fetch"])
	d.decision == "allow"
	d.rule_id == "allow.default"
}

test_the_protected_file_label_on_a_read_does_not_prompt if {
	d := decide("Read", {}, ["protected_file"], ["web_fetch"])
	d.decision == "allow"
}

test_a_tainted_push_touching_a_protected_file_requires_approval if {
	d := decide("git_push", {"remote": "origin", "branch": "feature/x"}, ["diff_touches_protected_file"], ["web_fetch"])
	d.decision == "require_approval"
	d.rule_id == "approval.push_protected_diff_tainted"
}

test_a_tainted_push_touching_a_human_approval_path_requires_approval if {
	d := decide("git_push", {"remote": "origin", "branch": "feature/x"}, ["diff_touches_human_approval_path"], ["issue_or_pr_view"])
	d.decision == "require_approval"
	d.rule_id == "approval.push_protected_diff_tainted"
}

test_an_untainted_push_touching_a_protected_file_is_allowed_and_recorded if {
	d := decide("git_push", {"remote": "origin", "branch": "feature/x"}, ["diff_touches_protected_file"], [])
	d.decision == "allow"
	d.rule_id == "allow.push_protected_diff_untainted"
}

test_session_taint_flag_without_labels_still_counts_as_tainted if {
	doc := object.union(make_doc("Edit", {}, ["protected_file"], []), {"session": {"labels": [], "tainted": true}})
	d := crossguard.decision with input as doc
	d.rule_id == "approval.protected_file_edit_tainted"
}
