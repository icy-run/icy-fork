-- Amazon Ads outside-change watch persistence: sealed per-account baseline pictures,
-- append-only watch run records, and immutable sealed outside-change findings.

CREATE TABLE IF NOT EXISTS ads_watch_pictures (
    account_handle        TEXT PRIMARY KEY,
    profile_id            TEXT NOT NULL,
    picture_id            TEXT NOT NULL UNIQUE,
    captured_at_utc       TEXT NOT NULL,
    watermark_receipt_seq INTEGER NOT NULL CHECK (watermark_receipt_seq >= 0),
    picture_sha256        TEXT NOT NULL,
    picture_json          TEXT NOT NULL,
    seal                  TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_ads_watch_pictures_no_delete
BEFORE DELETE ON ads_watch_pictures
BEGIN
    SELECT RAISE(ABORT, 'ads_watch_pictures cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_ads_watch_pictures_monotonic_watermark
BEFORE UPDATE ON ads_watch_pictures
WHEN NEW.watermark_receipt_seq < OLD.watermark_receipt_seq
BEGIN
    SELECT RAISE(ABORT, 'ads_watch_pictures watermark_receipt_seq cannot decrease');
END;

CREATE TABLE IF NOT EXISTS ads_watch_runs (
    seq                    INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id                 TEXT NOT NULL UNIQUE,
    account_handle         TEXT NOT NULL,
    profile_id             TEXT NOT NULL,
    status                 TEXT NOT NULL CHECK (
        status IN ('first_run', 'ok', 'changes_detected', 'incomplete', 'check_failed', 'tampered')
    ),
    started_at_utc         TEXT NOT NULL,
    finished_at_utc        TEXT NOT NULL,
    detail                 TEXT NOT NULL,
    last_full_check_at_utc TEXT,
    picture_id             TEXT,
    picture_sha256         TEXT,
    findings_count         INTEGER NOT NULL DEFAULT 0 CHECK (findings_count >= 0),
    seal                   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ads_watch_runs_account_seq
    ON ads_watch_runs (account_handle, seq DESC);

CREATE TRIGGER IF NOT EXISTS trg_ads_watch_runs_no_update
BEFORE UPDATE ON ads_watch_runs
BEGIN
    SELECT RAISE(ABORT, 'ads_watch_runs are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_ads_watch_runs_no_delete
BEFORE DELETE ON ads_watch_runs
BEGIN
    SELECT RAISE(ABORT, 'ads_watch_runs are append-only');
END;

CREATE TABLE IF NOT EXISTS ads_outside_changes (
    seq                      INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id               TEXT NOT NULL UNIQUE,
    account_handle           TEXT NOT NULL,
    profile_id               TEXT NOT NULL,
    entity_type              TEXT NOT NULL CHECK (entity_type IN ('campaign', 'ad_group', 'target')),
    entity_id                TEXT NOT NULL,
    field                    TEXT NOT NULL,
    old_value_json           TEXT,
    new_value_json           TEXT,
    seen_at_utc              TEXT NOT NULL,
    baseline_captured_at_utc TEXT NOT NULL,
    baseline_picture_id      TEXT NOT NULL,
    dedupe_key               TEXT NOT NULL UNIQUE,
    seal                     TEXT NOT NULL,
    alerted_at_utc           TEXT
);

CREATE INDEX IF NOT EXISTS idx_ads_outside_changes_account_seq
    ON ads_outside_changes (account_handle, seq DESC);

CREATE INDEX IF NOT EXISTS idx_ads_outside_changes_profile_seq
    ON ads_outside_changes (profile_id, seq DESC);

CREATE TRIGGER IF NOT EXISTS trg_ads_outside_changes_immutable
BEFORE UPDATE ON ads_outside_changes
WHEN NEW.finding_id IS NOT OLD.finding_id
    OR NEW.account_handle IS NOT OLD.account_handle
    OR NEW.profile_id IS NOT OLD.profile_id
    OR NEW.entity_type IS NOT OLD.entity_type
    OR NEW.entity_id IS NOT OLD.entity_id
    OR NEW.field IS NOT OLD.field
    OR NEW.old_value_json IS NOT OLD.old_value_json
    OR NEW.new_value_json IS NOT OLD.new_value_json
    OR NEW.seen_at_utc IS NOT OLD.seen_at_utc
    OR NEW.baseline_captured_at_utc IS NOT OLD.baseline_captured_at_utc
    OR NEW.baseline_picture_id IS NOT OLD.baseline_picture_id
    OR NEW.dedupe_key IS NOT OLD.dedupe_key
    OR NEW.seal IS NOT OLD.seal
    OR (OLD.alerted_at_utc IS NOT NULL AND NEW.alerted_at_utc IS NOT OLD.alerted_at_utc)
BEGIN
    SELECT RAISE(ABORT, 'ads_outside_changes findings are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_ads_outside_changes_no_delete
BEFORE DELETE ON ads_outside_changes
BEGIN
    SELECT RAISE(ABORT, 'ads_outside_changes are append-only');
END;
