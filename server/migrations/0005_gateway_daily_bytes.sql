-- Phase 18-02: body bytes the upload gateway received per account and UTC day, for
-- `gateway.account_bytes_per_day`. Written only while that quota is set; rows older than two
-- days are deleted by the hourly cleanup.
CREATE TABLE gateway_daily_bytes (
    account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    day        INTEGER NOT NULL,                       -- unix day number (UTC)
    bytes      INTEGER NOT NULL CHECK (bytes >= 0),
    PRIMARY KEY (account_id, day)
) STRICT;
