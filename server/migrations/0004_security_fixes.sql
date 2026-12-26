-- Fixes from the security review of 2026-12-09 (06-04-SECURITY-FIXES.md).

-- L2: the size limit of the upload token that created an upload; every later PATCH of the
-- resource is held to it.
ALTER TABLE gateway_uploads ADD COLUMN max_bytes INTEGER CHECK (max_bytes IS NULL OR max_bytes >= 0);

-- H1: due work is selected per account (fair scheduling).
CREATE INDEX gateway_uploads_due ON gateway_uploads (state, account_id, completed_at);
