-- Amazon Ads MCP guardrail persistence: freeze state, staged outbox, mutation attempts,
-- 24-hour mutation ledger, TOTP replay & lockout tables, append-only spend receipts,
-- sealed FIDO2 hardware credentials, and single-use issued nonces.

CREATE TABLE IF NOT EXISTS runtime_state (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    global_freeze   INTEGER NOT NULL DEFAULT 0 CHECK (global_freeze IN (0, 1)),
    updated_at_utc  TEXT NOT NULL,
    updated_by      TEXT NOT NULL
);

INSERT OR IGNORE INTO runtime_state (id, global_freeze, updated_at_utc, updated_by)
VALUES (1, 0, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), 'system:init');

CREATE TABLE IF NOT EXISTS stage_outbox (
    stage_id                TEXT PRIMARY KEY,
    principal_id            TEXT NOT NULL,
    agent_group             TEXT NOT NULL,
    pinned_profile_id       TEXT NOT NULL,
    sealed_handle_id        TEXT NOT NULL,
    mcp_server              TEXT NOT NULL,
    tool_name               TEXT NOT NULL,
    header_profile_id       TEXT NOT NULL,
    canonical_args_json     TEXT NOT NULL,
    canonical_args_sha256   TEXT NOT NULL,
    policy_bundle_sha256    TEXT NOT NULL,
    schema_sha256           TEXT NOT NULL,
    matched_policy_ids_json     TEXT NOT NULL,
    challenge_sha256            TEXT NOT NULL UNIQUE,
    staged_current_amount_cents INTEGER NOT NULL CHECK (staged_current_amount_cents > 0),
    staged_highest_bid_cents    INTEGER CHECK (
        staged_highest_bid_cents IS NULL OR staged_highest_bid_cents > 0
    ),
    staged_rule_budget_cents    INTEGER CHECK (
        staged_rule_budget_cents IS NULL OR staged_rule_budget_cents > 0
    ),
    staged_bid_settings_json    TEXT,
    status                      TEXT NOT NULL CHECK (
        status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'EXECUTED', 'FAILED', 'UNKNOWN')
    ),
    created_at_utc          TEXT NOT NULL,
    expires_at_utc          TEXT NOT NULL,
    resolved_at_utc         TEXT,
    resolution_reason       TEXT
);

CREATE INDEX IF NOT EXISTS idx_stage_outbox_status_profile
    ON stage_outbox (status, pinned_profile_id, created_at_utc);

CREATE INDEX IF NOT EXISTS idx_stage_outbox_principal
    ON stage_outbox (principal_id, created_at_utc);

-- Committed right before sending any automatic or approved mutation so a crash mid-flight
-- recovers to UNKNOWN with a complete spend receipt and ledger entry without resending.
CREATE TABLE IF NOT EXISTS mutation_attempts (
    attempt_id              TEXT PRIMARY KEY,
    stage_id                TEXT UNIQUE REFERENCES stage_outbox (stage_id),
    tier                    TEXT NOT NULL CHECK (tier IN ('auto', 'stage')),
    decision                TEXT NOT NULL CHECK (decision IN ('AUTO_ALLOWED', 'STAGE_APPROVED')),
    principal_id            TEXT NOT NULL,
    agent_group             TEXT NOT NULL,
    pinned_profile_id       TEXT NOT NULL,
    sealed_handle_id        TEXT NOT NULL,
    mcp_server              TEXT NOT NULL,
    tool_name               TEXT NOT NULL,
    header_profile_id       TEXT NOT NULL,
    entity_type             TEXT NOT NULL CHECK (entity_type IN ('campaign', 'target')),
    entity_id               TEXT NOT NULL,
    delta_bps               INTEGER NOT NULL,
    delta_cents             INTEGER NOT NULL DEFAULT 0,
    canonical_args_json     TEXT NOT NULL,
    canonical_args_sha256   TEXT NOT NULL,
    policy_bundle_sha256    TEXT NOT NULL,
    schema_sha256           TEXT NOT NULL,
    matched_policy_ids_json TEXT NOT NULL,
    preflight_context_json  TEXT NOT NULL,
    approval_json           TEXT,
    status                  TEXT NOT NULL CHECK (
        status IN ('IN_FLIGHT', 'EXECUTED', 'FAILED', 'UNKNOWN')
    ),
    started_at_utc          TEXT NOT NULL,
    finished_at_utc         TEXT,
    receipt_id              TEXT
);

CREATE INDEX IF NOT EXISTS idx_mutation_attempts_status
    ON mutation_attempts (status, started_at_utc);

CREATE INDEX IF NOT EXISTS idx_mutation_attempts_profile_status_time
    ON mutation_attempts (pinned_profile_id, status, started_at_utc);

CREATE INDEX IF NOT EXISTS idx_mutation_attempts_entity_status_time
    ON mutation_attempts (pinned_profile_id, entity_type, entity_id, status, started_at_utc);

CREATE TABLE IF NOT EXISTS mutation_ledger_24h (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id      TEXT NOT NULL,
    entity_type     TEXT NOT NULL CHECK (entity_type IN ('campaign', 'target')),
    entity_id       TEXT NOT NULL,
    tool_name       TEXT NOT NULL,
    delta_bps       INTEGER NOT NULL,
    delta_cents     INTEGER NOT NULL DEFAULT 0,
    executed_at_utc TEXT NOT NULL,
    attempt_id      TEXT UNIQUE REFERENCES mutation_attempts (attempt_id)
);

CREATE INDEX IF NOT EXISTS idx_mutation_ledger_lookup
    ON mutation_ledger_24h (profile_id, entity_type, entity_id, executed_at_utc);

CREATE TABLE IF NOT EXISTS totp_used_windows (
    approver_id      TEXT NOT NULL,
    totp_window_unix INTEGER NOT NULL,
    stage_id         TEXT NOT NULL,
    PRIMARY KEY (approver_id, totp_window_unix)
);

CREATE TABLE IF NOT EXISTS totp_failures (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    approver_id    TEXT NOT NULL,
    failed_at_utc  TEXT NOT NULL,
    failed_at_unix INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_totp_failures_approver_time
    ON totp_failures (approver_id, failed_at_unix);

CREATE TABLE IF NOT EXISTS spend_receipts (
    seq                 INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt_id          TEXT NOT NULL UNIQUE,
    pinned_profile_id   TEXT NOT NULL,
    prev_receipt_sha256 TEXT,
    payload_sha256      TEXT NOT NULL UNIQUE,
    payload_jcs         TEXT NOT NULL,
    signature_json      TEXT NOT NULL,
    created_at_utc      TEXT NOT NULL,
    UNIQUE (pinned_profile_id, prev_receipt_sha256)
);

-- SQLite treats NULLs as distinct in UNIQUE constraints; enforce at most one genesis receipt per profile.
CREATE UNIQUE INDEX IF NOT EXISTS idx_spend_receipts_single_genesis
    ON spend_receipts (pinned_profile_id)
    WHERE prev_receipt_sha256 IS NULL;

CREATE INDEX IF NOT EXISTS idx_spend_receipts_profile_seq
    ON spend_receipts (pinned_profile_id, seq DESC);

CREATE TRIGGER IF NOT EXISTS trg_spend_receipts_no_update
BEFORE UPDATE ON spend_receipts
BEGIN
    SELECT RAISE(ABORT, 'spend_receipts are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_spend_receipts_no_delete
BEFORE DELETE ON spend_receipts
BEGIN
    SELECT RAISE(ABORT, 'spend_receipts are append-only');
END;

CREATE TABLE IF NOT EXISTS fido2_credentials (
    credential_id_b64url  TEXT PRIMARY KEY,
    approver_id           TEXT NOT NULL,
    aaguid                TEXT NOT NULL,
    attested_passkey_json TEXT NOT NULL,
    p256_pubkey_sec1_hex  TEXT NOT NULL,
    sign_count            INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    seal                  TEXT NOT NULL,
    revoked_at_utc        TEXT,
    created_at_utc        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fido2_credentials_approver
    ON fido2_credentials (approver_id)
    WHERE revoked_at_utc IS NULL;

CREATE TRIGGER IF NOT EXISTS trg_fido2_credentials_immutable_key
BEFORE UPDATE ON fido2_credentials
WHEN NEW.approver_id IS NOT OLD.approver_id
    OR NEW.aaguid IS NOT OLD.aaguid
    OR NEW.p256_pubkey_sec1_hex IS NOT OLD.p256_pubkey_sec1_hex
    OR NEW.created_at_utc IS NOT OLD.created_at_utc
    OR (
        NEW.seal IS NOT OLD.seal
        AND NOT (OLD.revoked_at_utc IS NULL AND NEW.revoked_at_utc IS NOT NULL)
    )
    OR (
        OLD.revoked_at_utc IS NULL
        AND NEW.revoked_at_utc IS NOT NULL
        AND (NEW.seal IS OLD.seal OR length(NEW.seal) = 0)
    )
    OR (
        OLD.revoked_at_utc IS NOT NULL
        AND NEW.revoked_at_utc IS NOT OLD.revoked_at_utc
    )
BEGIN
    SELECT RAISE(ABORT, 'fido2 credential identity and public key are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_fido2_credentials_no_unrevoke
BEFORE UPDATE ON fido2_credentials
WHEN OLD.revoked_at_utc IS NOT NULL
    AND NEW.revoked_at_utc IS NULL
BEGIN
    SELECT RAISE(ABORT, 'a revoked fido2 credential cannot be restored');
END;

CREATE TRIGGER IF NOT EXISTS trg_fido2_credentials_monotonic_count
BEFORE UPDATE ON fido2_credentials
WHEN NEW.sign_count < OLD.sign_count
BEGIN
    SELECT RAISE(ABORT, 'fido2 sign_count cannot decrease');
END;

CREATE TRIGGER IF NOT EXISTS trg_fido2_credentials_no_delete
BEFORE DELETE ON fido2_credentials
BEGIN
    SELECT RAISE(ABORT, 'fido2 credentials must be revoked, not deleted');
END;

CREATE TABLE IF NOT EXISTS ads_issued_nonces (
    nonce_b64url   TEXT PRIMARY KEY,
    purpose        TEXT NOT NULL CHECK (
        purpose IN (
            'stage_approve',
            'stage_reject',
            'control_unfreeze',
            'control_policy_reload',
            'key_enroll',
            'key_revoke'
        )
    ),
    subject        TEXT NOT NULL,
    approver_id    TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    used_at_utc    TEXT
);

CREATE INDEX IF NOT EXISTS idx_ads_issued_nonces_expires
    ON ads_issued_nonces (expires_at_utc);

CREATE TRIGGER IF NOT EXISTS trg_ads_issued_nonces_use_once
BEFORE UPDATE ON ads_issued_nonces
WHEN OLD.used_at_utc IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'an issued ads nonce is used once');
END;
