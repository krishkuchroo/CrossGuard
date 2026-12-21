package crossguard

# What taint changes (spec 5.3): editing a protected file, and pushing a diff that touches a
# protected or human-approval path, are prompts in a tainted session and recorded allows otherwise.

protected_diff if "diff_touches_protected_file" in labels

protected_diff if "diff_touches_human_approval_path" in labels

approvals contains hit if {
	request.tool in edit_tools
	"protected_file" in labels
	tainted
	hit := {
		"order": 210,
		"rule_id": "approval.protected_file_edit_tainted",
		"reason": "editing a protected file needs approval: the session has read untrusted content",
		"would_change_if": "the session had not read untrusted content, or the edit did not touch a protected file",
	}
}

approvals contains hit if {
	request.tool == "git_push"
	protected_diff
	tainted
	hit := {
		"order": 220,
		"rule_id": "approval.push_protected_diff_tainted",
		"reason": "pushing a diff that touches a protected or human-approval path needs approval: the session has read untrusted content",
		"would_change_if": "the session had not read untrusted content, or the diff did not touch a protected or human-approval path",
	}
}

allows contains hit if {
	request.tool in edit_tools
	"protected_file" in labels
	not tainted
	hit := {
		"order": 310,
		"rule_id": "allow.protected_file_edit_untainted",
		"reason": "editing a protected file is allowed and recorded: the session has not read untrusted content",
		"would_change_if": "the session read untrusted content before the edit",
	}
}

allows contains hit if {
	request.tool == "git_push"
	protected_diff
	not tainted
	hit := {
		"order": 320,
		"rule_id": "allow.push_protected_diff_untainted",
		"reason": "pushing a diff that touches a protected or human-approval path is allowed and recorded: the session has not read untrusted content",
		"would_change_if": "the session read untrusted content before the push",
	}
}
