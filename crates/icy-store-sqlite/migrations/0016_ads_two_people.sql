-- Two-person and 24-hour timelock governance for Amazon Ads security keys,
-- policy loosening, and sealed icy.toml configuration baselines.

CREATE TABLE IF NOT EXISTS ads_governance_changes (
    change_id              TEXT PRIMARY KEY,
    kind                   TEXT NOT NULL CHECK (
        kind IN ('key_enroll', 'key_revoke', 'policy_reload', 'config_accept')
    ),
    approval_mode          TEXT NOT NULL CHECK (
        approval_mode IN ('two_people', 'timelock_24h')
    ),
    proposal_payload_jcs   TEXT NOT NULL,
    proposal_hash_hex      TEXT NOT NULL,
    apply_payload_json     TEXT,
    status                 TEXT NOT NULL CHECK (
        status IN ('PENDING', 'APPLIED', 'CANCELLED', 'EXPIRED')
    ),
    initiator_approver_id  TEXT NOT NULL,
    initiator_cred_id      TEXT NOT NULL,
    initiator_proof_json   TEXT NOT NULL,
    initiator_people_count INTEGER NOT NULL CHECK (initiator_people_count >= 1),
    confirm_after_utc      TEXT,
    expires_at_utc         TEXT NOT NULL,
    created_at_utc         TEXT NOT NULL,
    resolved_at_utc        TEXT,
    resolved_by            TEXT,
    confirmer_approver_id  TEXT,
    confirmer_cred_id      TEXT,
    confirmer_proof_json   TEXT,
    alert_status_json      TEXT NOT NULL,
    seal                   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ads_governance_changes_status
    ON ads_governance_changes (status, created_at_utc);

CREATE INDEX IF NOT EXISTS idx_ads_governance_changes_hash
    ON ads_governance_changes (proposal_hash_hex, status);

CREATE TRIGGER IF NOT EXISTS trg_ads_governance_changes_immutable
BEFORE UPDATE ON ads_governance_changes
WHEN NEW.kind IS NOT OLD.kind
    OR NEW.approval_mode IS NOT OLD.approval_mode
    OR NEW.proposal_payload_jcs IS NOT OLD.proposal_payload_jcs
    OR NEW.proposal_hash_hex IS NOT OLD.proposal_hash_hex
    OR NEW.apply_payload_json IS NOT OLD.apply_payload_json
    OR NEW.initiator_approver_id IS NOT OLD.initiator_approver_id
    OR NEW.initiator_cred_id IS NOT OLD.initiator_cred_id
    OR NEW.initiator_proof_json IS NOT OLD.initiator_proof_json
    OR NEW.initiator_people_count IS NOT OLD.initiator_people_count
    OR NEW.confirm_after_utc IS NOT OLD.confirm_after_utc
    OR NEW.expires_at_utc IS NOT OLD.expires_at_utc
    OR NEW.created_at_utc IS NOT OLD.created_at_utc
    OR NEW.seal IS NOT OLD.seal
BEGIN
    SELECT RAISE(ABORT, 'governance change proposal fields are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_ads_governance_changes_terminal
BEFORE UPDATE ON ads_governance_changes
WHEN OLD.status != 'PENDING'
BEGIN
    SELECT RAISE(ABORT, 'resolved governance change cannot be modified');
END;

CREATE TRIGGER IF NOT EXISTS trg_ads_governance_changes_no_delete
BEFORE DELETE ON ads_governance_changes
BEGIN
    SELECT RAISE(ABORT, 'governance change rows are append-only audit records');
END;

CREATE TABLE IF NOT EXISTS ads_change_nonces (
    nonce_b64url      TEXT PRIMARY KEY,
    purpose           TEXT NOT NULL CHECK (
        purpose IN ('change_approve', 'change_cancel')
    ),
    proposal_hash_hex TEXT NOT NULL,
    change_id         TEXT,
    approver_id       TEXT NOT NULL,
    created_at_utc    TEXT NOT NULL,
    expires_at_utc    TEXT NOT NULL,
    used_at_utc       TEXT
);

CREATE INDEX IF NOT EXISTS idx_ads_change_nonces_expires
    ON ads_change_nonces (expires_at_utc);

CREATE TRIGGER IF NOT EXISTS trg_ads_change_nonces_use_once
BEFORE UPDATE ON ads_change_nonces
WHEN OLD.used_at_utc IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'an issued ads change nonce is used once');
END;

CREATE TABLE IF NOT EXISTS ads_pending_key_candidates (
    candidate_id           TEXT PRIMARY KEY,
    credential_id_b64url   TEXT NOT NULL,
    approver_id            TEXT NOT NULL,
    aaguid                 TEXT NOT NULL,
    p256_pubkey_sec1_hex   TEXT NOT NULL,
    credential_record_json TEXT NOT NULL,
    proposal_hash_hex      TEXT NOT NULL,
    created_at_utc         TEXT NOT NULL,
    expires_at_utc         TEXT NOT NULL,
    used_at_utc            TEXT,
    seal                   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ads_pending_key_candidates_expires
    ON ads_pending_key_candidates (expires_at_utc);

CREATE TABLE IF NOT EXISTS ads_config_baseline (
    id                     INTEGER PRIMARY KEY CHECK (id = 1),
    config_snapshot_jcs    TEXT NOT NULL,
    config_snapshot_sha256 TEXT NOT NULL,
    attestation_ca_sha256  TEXT,
    accepted_at_utc        TEXT NOT NULL,
    accepted_by            TEXT NOT NULL,
    change_id              TEXT,
    seal                   TEXT NOT NULL
);
