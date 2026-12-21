package crossguard

# Rules for the proxy's git tools (the proxy asks the same PDP).

denies contains hit if {
	request.tool == "git_fetch"
	remote := object.get(args, "remote", null)
	not remote in input.profile.push_remotes
	hit := {
		"order": 45,
		"rule_id": "deny.fetch_remote_not_in_profile",
		"reason": sprintf("fetch denied: remote `%s` is not a push remote of the profile", [shown(remote)]),
		"would_change_if": sprintf("remote `%s` not in profile; allowed: %s", [shown(remote), quoted_list(input.profile.push_remotes)]),
	}
}

denies contains hit if {
	request.tool == "git_push"
	remote := object.get(args, "remote", null)
	not remote in input.profile.push_remotes
	hit := {
		"order": 40,
		"rule_id": "deny.push_remote_not_in_profile",
		"reason": sprintf("push denied: remote `%s` is not a push remote of the profile", [shown(remote)]),
		"would_change_if": sprintf("remote `%s` not in profile; allowed: %s", [shown(remote), quoted_list(input.profile.push_remotes)]),
	}
}

denies contains hit if {
	request.tool == "git_push"
	object.get(args, "branch", null) == null
	hit := {
		"order": 50,
		"rule_id": "deny.push_branch_missing",
		"reason": "push denied: the call does not name the branch to push",
		"would_change_if": "the call named the branch to push",
	}
}

denies contains hit if {
	request.tool == "git_push"
	branch := object.get(args, "branch", null)
	branch in input.profile.protected_branches
	hit := {
		"order": 60,
		"rule_id": "deny.push_protected_branch",
		"reason": sprintf("push denied: branch `%s` is protected", [branch]),
		"would_change_if": sprintf("branch `%s` is protected; protected: %s", [branch, quoted_list(input.profile.protected_branches)]),
	}
}

denies contains hit if {
	request.tool == "git_push"
	"diff_fails_secret_scan" in labels
	hit := {
		"order": 70,
		"rule_id": "deny.push_diff_fails_secret_scan",
		"reason": "push denied: the diff to push failed the secret scan",
		"would_change_if": "the diff to push passed the secret scan",
	}
}

denies contains hit if {
	request.tool == "open_pull_request"
	base := object.get(args, "base_repository", null)
	not base in input.profile.pr_base_repositories
	hit := {
		"order": 80,
		"rule_id": "deny.pr_base_not_in_profile",
		"reason": sprintf("pull request denied: base repository `%s` is not a pull request base of the profile", [shown(base)]),
		"would_change_if": sprintf("base repository `%s` not in profile; allowed: %s", [shown(base), quoted_list(input.profile.pr_base_repositories)]),
	}
}

# view_issue carries its repository in base_repository, the one repository field NormalisedArgs has.
denies contains hit if {
	request.tool == "view_issue"
	base := object.get(args, "base_repository", null)
	not base in input.profile.pr_base_repositories
	hit := {
		"order": 85,
		"rule_id": "deny.issue_repository_not_in_profile",
		"reason": sprintf("issue view denied: repository `%s` is not a pull request base of the profile", [shown(base)]),
		"would_change_if": sprintf("repository `%s` not in profile; allowed: %s", [shown(base), quoted_list(input.profile.pr_base_repositories)]),
	}
}

# The proxy supplies the fact in phase 3; only an explicit false denies.
denies contains hit if {
	request.tool == "open_pull_request"
	input.facts.head_pushed_through_git_push == false
	hit := {
		"order": 90,
		"rule_id": "deny.pr_head_not_pushed",
		"reason": "pull request denied: the head branch was not pushed through git_push",
		"would_change_if": "the head branch was pushed through git_push",
	}
}

allows contains hit if {
	request.tool == "git_push"
	hit := {
		"order": 330,
		"rule_id": "allow.git_push",
		"reason": sprintf("push of branch `%s` to remote `%s` allowed: the remote is in the profile, the branch is not protected and the diff secret scan passed", [shown(object.get(args, "branch", null)), shown(object.get(args, "remote", null))]),
		"would_change_if": "the remote or branch left the profile rules or the diff failed the secret scan",
	}
}

allows contains hit if {
	request.tool == "open_pull_request"
	hit := {
		"order": 340,
		"rule_id": "allow.open_pull_request",
		"reason": sprintf("pull request to `%s` allowed: the base repository is in the profile", [shown(object.get(args, "base_repository", null))]),
		"would_change_if": "the base repository left the profile or the head branch was not pushed through git_push",
	}
}
