# Developer shortcuts for CrossGuard.
# make audit-verify re-walks audit chains, the ledger and, with AUDIT_ANCHORS, the anchors.
# The store comes from AUDIT_DB or from CROSSGUARD_AUDIT_DB, CROSSGUARD_AUDIT_DSN_FILE or
# CROSSGUARD_AUDIT_DSN in the environment.
.PHONY: audit-verify
audit-verify:
	uv run crossguard audit verify $(if $(AUDIT_DB),--db $(AUDIT_DB)) $(if $(AUDIT_ANCHORS),--anchors $(AUDIT_ANCHORS))
