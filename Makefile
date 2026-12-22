# Developer shortcuts for CrossGuard.
# make audit-verify re-walks audit chains, the ledger and, with AUDIT_ANCHORS, the anchors.
# The store comes from AUDIT_DB or from CROSSGUARD_AUDIT_DB, CROSSGUARD_AUDIT_DSN_FILE or
# CROSSGUARD_AUDIT_DSN in the environment.
.PHONY: audit-verify eval
audit-verify:
	uv run crossguard audit verify $(if $(AUDIT_DB),--db $(AUDIT_DB)) $(if $(AUDIT_ANCHORS),--anchors $(AUDIT_ANCHORS))

# make eval SUITE=e1 runs an evaluation experiment, or goes on with the newest run of it. SYSTEM
# names what is asked to review the cases. Runs and reports go to eval/results, which git ignores.
eval:
	@test -n "$(strip $(SUITE))" || { echo "usage: make eval SUITE=e1 [SYSTEM=silent-control]" >&2; exit 2; }
	uv run crossguard-eval run $(SUITE) $(if $(SYSTEM),--system $(SYSTEM))
