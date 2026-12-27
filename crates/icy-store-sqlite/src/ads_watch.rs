//! Amazon Ads outside-change watch persistence and spend-receipt head queries.
//!
//! Manages migration `0017_amazon_ads_watch.sql` tables:
//! - `ads_watch_pictures`: externally sealed latest full baseline picture per account.
//! - `ads_watch_runs`: append-only externally sealed record of every watch run (including
//!   first runs, ok runs, detected changes, incomplete reads, failures, and tamper detections).
//! - `ads_outside_changes`: append-only externally sealed unexplained outside-change findings
//!   deduplicated by `dedupe_key`.
//!
//! Also provides read queries over `spend_receipts` and `mutation_attempts` needed by the
//! outside-change diff engine and the private GitHub spend-receipt outside copy.

use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use icy_guard::{AdsEntityType, ReceiptSignature, SpendReceiptRow};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, Sqlite, Transaction};

use crate::codec::{format_rfc3339_nanos, parse_rfc3339_utc, require_non_empty};
use crate::{SqliteStore, StoreError};

/// Maximum retries on transient `SQLITE_BUSY` before starting a `BEGIN IMMEDIATE` transaction.
const BEGIN_IMMEDIATE_MAX_RETRIES: u32 = 25;

/// Outcome status of one outside-change watch run for an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchRunStatus {
    /// First complete read saved the starting picture; earlier changes cannot be known.
    FirstRun,
    /// Full read completed and every difference was explained by icy's receipts or in-flight work.
    Ok,
    /// Full read completed and one or more unexplained outside changes were recorded.
    ChangesDetected,
    /// Read stopped partway through (pagination failure/cap or partial entity set); saved picture unchanged.
    Incomplete,
    /// Read failed before completion (network/HTTP/parse error); saved picture unchanged.
    CheckFailed,
    /// Saved baseline picture or prior run failed external seal verification.
    Tampered,
}

impl WatchRunStatus {
    /// Canonical database string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FirstRun => "first_run",
            Self::Ok => "ok",
            Self::ChangesDetected => "changes_detected",
            Self::Incomplete => "incomplete",
            Self::CheckFailed => "check_failed",
            Self::Tampered => "tampered",
        }
    }

    /// Strict parser from canonical database string.
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "first_run" => Some(Self::FirstRun),
            "ok" => Some(Self::Ok),
            "changes_detected" => Some(Self::ChangesDetected),
            "incomplete" => Some(Self::Incomplete),
            "check_failed" => Some(Self::CheckFailed),
            "tampered" => Some(Self::Tampered),
            _ => None,
        }
    }

    /// Returns `true` if this status represents a completed full check.
    #[must_use]
    pub const fn is_full_check(self) -> bool {
        matches!(self, Self::FirstRun | Self::Ok | Self::ChangesDetected)
    }
}

impl fmt::Display for WatchRunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Entity kind tracked by the outside-change watcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchEntityType {
    /// Campaign resource.
    Campaign,
    /// Ad group resource.
    AdGroup,
    /// Target resource.
    Target,
}

impl WatchEntityType {
    /// Canonical database string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Campaign => "campaign",
            Self::AdGroup => "ad_group",
            Self::Target => "target",
        }
    }

    /// Strict parser from canonical database string.
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "campaign" => Some(Self::Campaign),
            "ad_group" => Some(Self::AdGroup),
            "target" => Some(Self::Target),
            _ => None,
        }
    }
}

impl fmt::Display for WatchEntityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted sealed baseline picture row from `ads_watch_pictures`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchPictureRow {
    /// Account `sealed_handle_id`.
    pub account_handle: String,
    /// Pinned Amazon Ads profile ID.
    pub profile_id: String,
    /// Unique identifier for this picture snapshot.
    pub picture_id: String,
    /// UTC RFC 3339 timestamp when this full picture was captured.
    pub captured_at_utc: String,
    /// Max `spend_receipts.seq` observed BEFORE querying Amazon for this picture.
    pub watermark_receipt_seq: i64,
    /// Lowercase hex SHA-256 of canonical `picture_json`.
    pub picture_sha256: String,
    /// Canonical JSON representation of the saved account picture.
    pub picture_json: String,
    /// External HMAC-SHA256 seal (64 lowercase hex chars).
    pub seal: String,
}

/// Persisted sealed run record from `ads_watch_runs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchRunRow {
    /// Monotonic SQLite row sequence (ignored on insert).
    pub seq: i64,
    /// Unique run identifier.
    pub run_id: String,
    /// Account `sealed_handle_id`.
    pub account_handle: String,
    /// Pinned Amazon Ads profile ID.
    pub profile_id: String,
    /// Run outcome status.
    pub status: WatchRunStatus,
    /// UTC RFC 3339 timestamp when the check started.
    pub started_at_utc: String,
    /// UTC RFC 3339 timestamp when the check finished.
    pub finished_at_utc: String,
    /// Secret-free diagnostic summary.
    pub detail: String,
    /// UTC RFC 3339 timestamp of the latest completed full check as of this run.
    pub last_full_check_at_utc: Option<String>,
    /// Picture ID saved or referenced by this run.
    pub picture_id: Option<String>,
    /// SHA-256 of the picture saved or referenced by this run.
    pub picture_sha256: Option<String>,
    /// Number of new unexplained findings recorded by this run.
    pub findings_count: i64,
    /// External HMAC-SHA256 seal (64 lowercase hex chars).
    pub seal: String,
}

/// Persisted sealed unexplained outside-change finding from `ads_outside_changes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutsideChangeRow {
    /// Monotonic SQLite row sequence (ignored on insert).
    pub seq: i64,
    /// Unique finding identifier.
    pub finding_id: String,
    /// Account `sealed_handle_id`.
    pub account_handle: String,
    /// Pinned Amazon Ads profile ID.
    pub profile_id: String,
    /// Entity kind (`campaign`, `ad_group`, `target`).
    pub entity_type: WatchEntityType,
    /// Entity identifier.
    pub entity_id: String,
    /// Changed attribute (e.g. `budget`, `budget_rule_value`, `state`, `bid_strategy`,
    /// `bid_adjustments`, `default_bid`, `bid`, `existence`).
    pub field: String,
    /// Previous value serialized as canonical JSON (`None` if absent / entity added).
    pub old_value_json: Option<String>,
    /// Observed new value serialized as canonical JSON (`None` if absent / entity removed).
    pub new_value_json: Option<String>,
    /// UTC RFC 3339 timestamp when this difference was observed.
    pub seen_at_utc: String,
    /// UTC RFC 3339 timestamp of the baseline picture compared against.
    pub baseline_captured_at_utc: String,
    /// Picture ID of the baseline picture compared against.
    pub baseline_picture_id: String,
    /// Deterministic deduplication key preventing duplicate rows/alerts for the same diff.
    pub dedupe_key: String,
    /// External HMAC-SHA256 seal (64 lowercase hex chars).
    pub seal: String,
    /// UTC RFC 3339 timestamp when an alert was dispatched, or `None` if not yet alerted.
    pub alerted_at_utc: Option<String>,
}

/// Filter options for [`SqliteStore::list_outside_changes`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutsideChangeFilter {
    /// Optional account `sealed_handle_id` filter.
    pub account_handle: Option<String>,
    /// Optional Amazon Ads `profile_id` filter.
    pub profile_id: Option<String>,
    /// When `true`, returns only rows with `alerted_at_utc IS NULL`.
    pub unalerted_only: bool,
    /// Optional maximum number of rows returned.
    pub limit: Option<u32>,
}

/// Minimal in-flight mutation attempt summary used by the outside-change watcher so concurrent
/// icy writes during an unlocked watch read are never false-reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightAttemptBrief {
    /// Attempt identifier.
    pub attempt_id: String,
    /// Pinned Amazon Ads profile ID.
    pub pinned_profile_id: String,
    /// Target entity type (`campaign` or `target`).
    pub entity_type: AdsEntityType,
    /// Campaign ID or target ID.
    pub entity_id: String,
    /// Real Amazon Ads MCP tool name.
    pub tool_name: String,
    /// Canonical request arguments JSON.
    pub canonical_args_json: String,
    /// UTC RFC 3339 start time.
    pub started_at_utc: String,
}

/// Latest spend-receipt head for one Amazon Ads profile (used by the GitHub outside copy).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendReceiptProfileHead {
    /// Pinned Amazon Ads profile ID (hashed before leaving this computer).
    pub pinned_profile_id: String,
    /// Monotonic SQLite sequence number of the newest receipt for this profile.
    pub seq: i64,
    /// Lowercase hex SHA-256 of the receipt's canonical JCS payload.
    pub payload_sha256: String,
    /// Public key ID recorded in `signature_json`.
    pub key_id: String,
}

/// Lightweight index entry from `spend_receipts` used by `icy audit verify` to compare against
/// the outside GitHub copy without exposing raw payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendReceiptIndexEntry {
    /// Monotonic SQLite sequence number.
    pub seq: i64,
    /// Pinned Amazon Ads profile ID.
    pub pinned_profile_id: String,
    /// Lowercase hex SHA-256 of canonical JCS payload.
    pub payload_sha256: String,
    /// Public key ID recorded in `signature_json`.
    pub key_id: String,
}

fn is_sqlite_busy(err: &sqlx::Error) -> bool {
    let sqlx::Error::Database(db_err) = err else {
        return false;
    };
    db_err
        .code()
        .and_then(|code| code.parse::<i64>().ok())
        .is_some_and(|code| (code & 0xff) == 5)
}

fn validate_hex_64(field: &'static str, value: &str) -> Result<(), StoreError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StoreError::InvalidInput(format!(
            "{field} must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn validate_picture(pic: &WatchPictureRow) -> Result<(), StoreError> {
    require_non_empty("account_handle", &pic.account_handle)?;
    require_non_empty("profile_id", &pic.profile_id)?;
    require_non_empty("picture_id", &pic.picture_id)?;
    require_non_empty("captured_at_utc", &pic.captured_at_utc)?;
    require_non_empty("picture_json", &pic.picture_json)?;
    parse_rfc3339_utc(&pic.captured_at_utc)?;
    if pic.watermark_receipt_seq < 0 {
        return Err(StoreError::InvalidInput(
            "watermark_receipt_seq must be non-negative".to_owned(),
        ));
    }
    validate_hex_64("picture_sha256", &pic.picture_sha256)?;
    validate_hex_64("seal", &pic.seal)?;
    let _: serde_json::Value = serde_json::from_str(&pic.picture_json)?;
    Ok(())
}

fn validate_run(run: &WatchRunRow) -> Result<(), StoreError> {
    require_non_empty("run_id", &run.run_id)?;
    require_non_empty("account_handle", &run.account_handle)?;
    require_non_empty("profile_id", &run.profile_id)?;
    require_non_empty("started_at_utc", &run.started_at_utc)?;
    require_non_empty("finished_at_utc", &run.finished_at_utc)?;
    parse_rfc3339_utc(&run.started_at_utc)?;
    parse_rfc3339_utc(&run.finished_at_utc)?;
    if let Some(ts) = run.last_full_check_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }
    if let Some(sha) = run.picture_sha256.as_deref() {
        validate_hex_64("picture_sha256", sha)?;
    }
    if run.findings_count < 0 {
        return Err(StoreError::InvalidInput(
            "findings_count must be non-negative".to_owned(),
        ));
    }
    validate_hex_64("seal", &run.seal)?;
    Ok(())
}

fn validate_finding(finding: &OutsideChangeRow) -> Result<(), StoreError> {
    require_non_empty("finding_id", &finding.finding_id)?;
    require_non_empty("account_handle", &finding.account_handle)?;
    require_non_empty("profile_id", &finding.profile_id)?;
    require_non_empty("entity_id", &finding.entity_id)?;
    require_non_empty("field", &finding.field)?;
    require_non_empty("seen_at_utc", &finding.seen_at_utc)?;
    require_non_empty(
        "baseline_captured_at_utc",
        &finding.baseline_captured_at_utc,
    )?;
    require_non_empty("baseline_picture_id", &finding.baseline_picture_id)?;
    require_non_empty("dedupe_key", &finding.dedupe_key)?;
    parse_rfc3339_utc(&finding.seen_at_utc)?;
    parse_rfc3339_utc(&finding.baseline_captured_at_utc)?;
    if let Some(ts) = finding.alerted_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }
    validate_hex_64("seal", &finding.seal)?;
    if let Some(raw) = finding.old_value_json.as_deref() {
        let _: serde_json::Value = serde_json::from_str(raw)?;
    }
    if let Some(raw) = finding.new_value_json.as_deref() {
        let _: serde_json::Value = serde_json::from_str(raw)?;
    }
    Ok(())
}

fn decode_picture_row(row: &SqliteRow) -> Result<WatchPictureRow, StoreError> {
    let captured_at_utc: String = row.try_get("captured_at_utc")?;
    parse_rfc3339_utc(&captured_at_utc)?;
    Ok(WatchPictureRow {
        account_handle: row.try_get("account_handle")?,
        profile_id: row.try_get("profile_id")?,
        picture_id: row.try_get("picture_id")?,
        captured_at_utc,
        watermark_receipt_seq: row.try_get("watermark_receipt_seq")?,
        picture_sha256: row.try_get("picture_sha256")?,
        picture_json: row.try_get("picture_json")?,
        seal: row.try_get("seal")?,
    })
}

fn decode_run_row(row: &SqliteRow) -> Result<WatchRunRow, StoreError> {
    let status_raw: String = row.try_get("status")?;
    let status = WatchRunStatus::from_str_strict(&status_raw).ok_or_else(|| {
        StoreError::CorruptData(format!("unknown ads_watch_runs status `{status_raw}`"))
    })?;
    let started_at_utc: String = row.try_get("started_at_utc")?;
    let finished_at_utc: String = row.try_get("finished_at_utc")?;
    let last_full_check_at_utc: Option<String> = row.try_get("last_full_check_at_utc")?;
    parse_rfc3339_utc(&started_at_utc)?;
    parse_rfc3339_utc(&finished_at_utc)?;
    if let Some(ts) = last_full_check_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }
    Ok(WatchRunRow {
        seq: row.try_get("seq")?,
        run_id: row.try_get("run_id")?,
        account_handle: row.try_get("account_handle")?,
        profile_id: row.try_get("profile_id")?,
        status,
        started_at_utc,
        finished_at_utc,
        detail: row.try_get("detail")?,
        last_full_check_at_utc,
        picture_id: row.try_get("picture_id")?,
        picture_sha256: row.try_get("picture_sha256")?,
        findings_count: row.try_get("findings_count")?,
        seal: row.try_get("seal")?,
    })
}

fn decode_finding_row(row: &SqliteRow) -> Result<OutsideChangeRow, StoreError> {
    let entity_type_raw: String = row.try_get("entity_type")?;
    let entity_type = WatchEntityType::from_str_strict(&entity_type_raw).ok_or_else(|| {
        StoreError::CorruptData(format!(
            "unknown ads_outside_changes entity_type `{entity_type_raw}`"
        ))
    })?;
    let seen_at_utc: String = row.try_get("seen_at_utc")?;
    let baseline_captured_at_utc: String = row.try_get("baseline_captured_at_utc")?;
    let alerted_at_utc: Option<String> = row.try_get("alerted_at_utc")?;
    parse_rfc3339_utc(&seen_at_utc)?;
    parse_rfc3339_utc(&baseline_captured_at_utc)?;
    if let Some(ts) = alerted_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }
    Ok(OutsideChangeRow {
        seq: row.try_get("seq")?,
        finding_id: row.try_get("finding_id")?,
        account_handle: row.try_get("account_handle")?,
        profile_id: row.try_get("profile_id")?,
        entity_type,
        entity_id: row.try_get("entity_id")?,
        field: row.try_get("field")?,
        old_value_json: row.try_get("old_value_json")?,
        new_value_json: row.try_get("new_value_json")?,
        seen_at_utc,
        baseline_captured_at_utc,
        baseline_picture_id: row.try_get("baseline_picture_id")?,
        dedupe_key: row.try_get("dedupe_key")?,
        seal: row.try_get("seal")?,
        alerted_at_utc,
    })
}

fn decode_spend_receipt_row_raw(row: &SqliteRow) -> Result<SpendReceiptRow, StoreError> {
    let created_at_utc: String = row.try_get("created_at_utc")?;
    parse_rfc3339_utc(&created_at_utc)?;
    Ok(SpendReceiptRow {
        seq: row.try_get("seq")?,
        receipt_id: row.try_get("receipt_id")?,
        pinned_profile_id: row.try_get("pinned_profile_id")?,
        prev_receipt_sha256: row.try_get("prev_receipt_sha256")?,
        payload_sha256: row.try_get("payload_sha256")?,
        payload_jcs: row.try_get("payload_jcs")?,
        signature_json: row.try_get("signature_json")?,
        created_at_utc,
    })
}

fn parse_key_id_from_signature_json(seq: i64, signature_json: &str) -> Result<String, StoreError> {
    let sig: ReceiptSignature = serde_json::from_str(signature_json).map_err(|err| {
        StoreError::CorruptData(format!(
            "spend_receipts seq={seq} invalid signature_json: {err}"
        ))
    })?;
    if sig.key_id.trim().is_empty() {
        return Err(StoreError::CorruptData(format!(
            "spend_receipts seq={seq} has empty signature.key_id"
        )));
    }
    Ok(sig.key_id)
}

impl SqliteStore {
    async fn begin_watch_immediate(&self) -> Result<Transaction<'_, Sqlite>, StoreError> {
        let mut attempt = 0_u32;
        loop {
            match self.pool.begin_with("BEGIN IMMEDIATE").await {
                Ok(tx) => return Ok(tx),
                Err(err) if is_sqlite_busy(&err) && attempt < BEGIN_IMMEDIATE_MAX_RETRIES => {
                    attempt += 1;
                    let delay_ms = u64::from(attempt.min(10)) * 10;
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                }
                Err(err) => return Err(err.into()),
            }
        }
    }

    async fn has_table(&self, table: &str) -> Result<bool, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(table)
        .fetch_one(&self.pool)
        .await?;
        Ok(count > 0)
    }

    // -----------------------------------------------------------------------
    // Outside-change watch persistence (`0017_amazon_ads_watch.sql`)
    // -----------------------------------------------------------------------

    /// Loads the latest saved baseline picture for `account_handle`, if present.
    pub async fn get_watch_picture(
        &self,
        account_handle: &str,
    ) -> Result<Option<WatchPictureRow>, StoreError> {
        require_non_empty("account_handle", account_handle)?;
        if !self.has_table("ads_watch_pictures").await? {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT account_handle, profile_id, picture_id, captured_at_utc, \
                    watermark_receipt_seq, picture_sha256, picture_json, seal \
             FROM ads_watch_pictures WHERE account_handle = ?1",
        )
        .bind(account_handle)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_picture_row).transpose()
    }

    /// Lists all saved baseline pictures ordered by `account_handle`.
    pub async fn list_watch_pictures(&self) -> Result<Vec<WatchPictureRow>, StoreError> {
        if !self.has_table("ads_watch_pictures").await? {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT account_handle, profile_id, picture_id, captured_at_utc, \
                    watermark_receipt_seq, picture_sha256, picture_json, seal \
             FROM ads_watch_pictures ORDER BY account_handle ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_picture_row).collect()
    }

    /// Loads the most recent watch run for `account_handle`, if any.
    pub async fn get_latest_watch_run(
        &self,
        account_handle: &str,
    ) -> Result<Option<WatchRunRow>, StoreError> {
        require_non_empty("account_handle", account_handle)?;
        if !self.has_table("ads_watch_runs").await? {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT seq, run_id, account_handle, profile_id, status, started_at_utc, \
                    finished_at_utc, detail, last_full_check_at_utc, picture_id, \
                    picture_sha256, findings_count, seal \
             FROM ads_watch_runs \
             WHERE account_handle = ?1 \
             ORDER BY seq DESC LIMIT 1",
        )
        .bind(account_handle)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_run_row).transpose()
    }

    /// Lists the most recent watch run per account, ordered by `account_handle`.
    pub async fn list_latest_watch_runs(&self) -> Result<Vec<WatchRunRow>, StoreError> {
        if !self.has_table("ads_watch_runs").await? {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT r.seq, r.run_id, r.account_handle, r.profile_id, r.status, \
                    r.started_at_utc, r.finished_at_utc, r.detail, r.last_full_check_at_utc, \
                    r.picture_id, r.picture_sha256, r.findings_count, r.seal \
             FROM ads_watch_runs r \
             INNER JOIN ( \
                 SELECT account_handle, MAX(seq) AS max_seq \
                 FROM ads_watch_runs \
                 GROUP BY account_handle \
             ) latest ON r.account_handle = latest.account_handle AND r.seq = latest.max_seq \
             ORDER BY r.account_handle ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_run_row).collect()
    }

    /// Atomically commits a completed full watch check inside one `BEGIN IMMEDIATE` transaction:
    /// upserts `ads_watch_pictures`, appends the `ads_watch_runs` row, and inserts each finding
    /// deduplicated by `dedupe_key`.
    ///
    /// Returns the newly inserted [`OutsideChangeRow`] findings (deduplicated rows already stored
    /// are excluded so alerts never repeat for the exact same difference).
    pub async fn record_watch_full_check(
        &self,
        picture: &WatchPictureRow,
        run: &WatchRunRow,
        findings: &[OutsideChangeRow],
    ) -> Result<Vec<OutsideChangeRow>, StoreError> {
        validate_picture(picture)?;
        validate_run(run)?;
        if !run.status.is_full_check() {
            return Err(StoreError::InvalidInput(format!(
                "record_watch_full_check requires a full-check status, got `{}`",
                run.status
            )));
        }
        if picture.account_handle != run.account_handle || picture.profile_id != run.profile_id {
            return Err(StoreError::InvalidInput(
                "watch picture and run disagree on account_handle or profile_id".to_owned(),
            ));
        }
        for finding in findings {
            validate_finding(finding)?;
            if finding.account_handle != picture.account_handle
                || finding.profile_id != picture.profile_id
            {
                return Err(StoreError::InvalidInput(
                    "outside-change finding disagrees with watch picture account/profile"
                        .to_owned(),
                ));
            }
        }

        let mut tx = self.begin_watch_immediate().await?;

        sqlx::query(
            "INSERT INTO ads_watch_pictures ( \
                 account_handle, profile_id, picture_id, captured_at_utc, \
                 watermark_receipt_seq, picture_sha256, picture_json, seal \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT(account_handle) DO UPDATE SET \
                 profile_id = excluded.profile_id, \
                 picture_id = excluded.picture_id, \
                 captured_at_utc = excluded.captured_at_utc, \
                 watermark_receipt_seq = excluded.watermark_receipt_seq, \
                 picture_sha256 = excluded.picture_sha256, \
                 picture_json = excluded.picture_json, \
                 seal = excluded.seal",
        )
        .bind(&picture.account_handle)
        .bind(&picture.profile_id)
        .bind(&picture.picture_id)
        .bind(&picture.captured_at_utc)
        .bind(picture.watermark_receipt_seq)
        .bind(&picture.picture_sha256)
        .bind(&picture.picture_json)
        .bind(&picture.seal)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO ads_watch_runs ( \
                 run_id, account_handle, profile_id, status, started_at_utc, \
                 finished_at_utc, detail, last_full_check_at_utc, picture_id, \
                 picture_sha256, findings_count, seal \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .bind(&run.run_id)
        .bind(&run.account_handle)
        .bind(&run.profile_id)
        .bind(run.status.as_str())
        .bind(&run.started_at_utc)
        .bind(&run.finished_at_utc)
        .bind(&run.detail)
        .bind(&run.last_full_check_at_utc)
        .bind(&run.picture_id)
        .bind(&run.picture_sha256)
        .bind(run.findings_count)
        .bind(&run.seal)
        .execute(&mut *tx)
        .await?;

        let mut inserted = Vec::new();
        for finding in findings {
            let res = sqlx::query(
                "INSERT INTO ads_outside_changes ( \
                     finding_id, account_handle, profile_id, entity_type, entity_id, \
                     field, old_value_json, new_value_json, seen_at_utc, \
                     baseline_captured_at_utc, baseline_picture_id, dedupe_key, \
                     seal, alerted_at_utc \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL) \
                 ON CONFLICT(dedupe_key) DO NOTHING",
            )
            .bind(&finding.finding_id)
            .bind(&finding.account_handle)
            .bind(&finding.profile_id)
            .bind(finding.entity_type.as_str())
            .bind(&finding.entity_id)
            .bind(&finding.field)
            .bind(&finding.old_value_json)
            .bind(&finding.new_value_json)
            .bind(&finding.seen_at_utc)
            .bind(&finding.baseline_captured_at_utc)
            .bind(&finding.baseline_picture_id)
            .bind(&finding.dedupe_key)
            .bind(&finding.seal)
            .execute(&mut *tx)
            .await?;

            if res.rows_affected() == 1 {
                let mut stored = finding.clone();
                stored.seq = res.last_insert_rowid();
                stored.alerted_at_utc = None;
                inserted.push(stored);
            }
        }

        tx.commit().await?;
        Ok(inserted)
    }

    /// Records a failed, incomplete, or tamper-detected watch run WITHOUT modifying
    /// `ads_watch_pictures`.
    pub async fn record_watch_non_full_run(&self, run: &WatchRunRow) -> Result<i64, StoreError> {
        validate_run(run)?;
        if run.status.is_full_check() {
            return Err(StoreError::InvalidInput(format!(
                "record_watch_non_full_run forbids full-check status `{}`",
                run.status
            )));
        }

        let mut tx = self.begin_watch_immediate().await?;
        let res = sqlx::query(
            "INSERT INTO ads_watch_runs ( \
                 run_id, account_handle, profile_id, status, started_at_utc, \
                 finished_at_utc, detail, last_full_check_at_utc, picture_id, \
                 picture_sha256, findings_count, seal \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .bind(&run.run_id)
        .bind(&run.account_handle)
        .bind(&run.profile_id)
        .bind(run.status.as_str())
        .bind(&run.started_at_utc)
        .bind(&run.finished_at_utc)
        .bind(&run.detail)
        .bind(&run.last_full_check_at_utc)
        .bind(&run.picture_id)
        .bind(&run.picture_sha256)
        .bind(run.findings_count)
        .bind(&run.seal)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.last_insert_rowid())
    }

    /// Lists recorded unexplained outside-change findings, newest first (`seq DESC`).
    pub async fn list_outside_changes(
        &self,
        filter: &OutsideChangeFilter,
    ) -> Result<Vec<OutsideChangeRow>, StoreError> {
        if !self.has_table("ads_outside_changes").await? {
            return Ok(Vec::new());
        }
        if let Some(acct) = filter.account_handle.as_deref() {
            require_non_empty("account_handle", acct)?;
        }
        if let Some(profile) = filter.profile_id.as_deref() {
            require_non_empty("profile_id", profile)?;
        }

        let limit = filter.limit.map_or(i64::MAX, i64::from);
        let rows = sqlx::query(
            "SELECT seq, finding_id, account_handle, profile_id, entity_type, entity_id, \
                    field, old_value_json, new_value_json, seen_at_utc, \
                    baseline_captured_at_utc, baseline_picture_id, dedupe_key, \
                    seal, alerted_at_utc \
             FROM ads_outside_changes \
             WHERE (?1 IS NULL OR account_handle = ?1) \
               AND (?2 IS NULL OR profile_id = ?2) \
               AND (?3 = 0 OR alerted_at_utc IS NULL) \
             ORDER BY seq DESC \
             LIMIT ?4",
        )
        .bind(&filter.account_handle)
        .bind(&filter.profile_id)
        .bind(i64::from(filter.unalerted_only))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_finding_row).collect()
    }

    /// Marks an outside-change finding as alerted once (`WHERE alerted_at_utc IS NULL`).
    pub async fn mark_outside_change_alerted(
        &self,
        finding_id: &str,
        alerted_at: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        require_non_empty("finding_id", finding_id)?;
        let ts = format_rfc3339_nanos(alerted_at);
        let mut tx = self.begin_watch_immediate().await?;
        let changed = sqlx::query(
            "UPDATE ads_outside_changes \
             SET alerted_at_utc = ?2 \
             WHERE finding_id = ?1 AND alerted_at_utc IS NULL",
        )
        .bind(finding_id)
        .bind(&ts)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(changed == 1)
    }

    // -----------------------------------------------------------------------
    // Read queries supporting outside-change reconciliation & GitHub copy
    // -----------------------------------------------------------------------

    /// Returns the maximum `spend_receipts.seq` for `pinned_profile_id` (or `0` when none exist).
    pub async fn max_spend_receipt_seq(&self, pinned_profile_id: &str) -> Result<i64, StoreError> {
        require_non_empty("pinned_profile_id", pinned_profile_id)?;
        if !self.has_table("spend_receipts").await? {
            return Ok(0);
        }
        let max_seq: Option<i64> =
            sqlx::query_scalar("SELECT MAX(seq) FROM spend_receipts WHERE pinned_profile_id = ?1")
                .bind(pinned_profile_id)
                .fetch_one(&self.pool)
                .await?;
        Ok(max_seq.unwrap_or(0))
    }

    /// Lists `spend_receipts` rows for `pinned_profile_id` with `seq > after_seq`, ordered by
    /// ascending `seq`.
    pub async fn list_spend_receipts_after_seq(
        &self,
        pinned_profile_id: &str,
        after_seq: i64,
    ) -> Result<Vec<SpendReceiptRow>, StoreError> {
        require_non_empty("pinned_profile_id", pinned_profile_id)?;
        if !self.has_table("spend_receipts").await? {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT seq, receipt_id, pinned_profile_id, prev_receipt_sha256, \
                    payload_sha256, payload_jcs, signature_json, created_at_utc \
             FROM spend_receipts \
             WHERE pinned_profile_id = ?1 AND seq > ?2 \
             ORDER BY seq ASC",
        )
        .bind(pinned_profile_id)
        .bind(after_seq)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_spend_receipt_row_raw).collect()
    }

    /// Lists currently `IN_FLIGHT` `mutation_attempts` for `pinned_profile_id` (read-only).
    pub async fn list_in_flight_attempts_for_profile(
        &self,
        pinned_profile_id: &str,
    ) -> Result<Vec<InFlightAttemptBrief>, StoreError> {
        require_non_empty("pinned_profile_id", pinned_profile_id)?;
        if !self.has_table("mutation_attempts").await? {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT attempt_id, pinned_profile_id, entity_type, entity_id, \
                    tool_name, canonical_args_json, started_at_utc \
             FROM mutation_attempts \
             WHERE pinned_profile_id = ?1 AND status = 'IN_FLIGHT' \
             ORDER BY started_at_utc ASC, attempt_id ASC",
        )
        .bind(pinned_profile_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let entity_raw: String = row.try_get("entity_type")?;
            let entity_type = AdsEntityType::from_str_strict(&entity_raw).ok_or_else(|| {
                StoreError::CorruptData(format!(
                    "unknown mutation_attempts entity_type `{entity_raw}`"
                ))
            })?;
            let started_at_utc: String = row.try_get("started_at_utc")?;
            parse_rfc3339_utc(&started_at_utc)?;
            out.push(InFlightAttemptBrief {
                attempt_id: row.try_get("attempt_id")?,
                pinned_profile_id: row.try_get("pinned_profile_id")?,
                entity_type,
                entity_id: row.try_get("entity_id")?,
                tool_name: row.try_get("tool_name")?,
                canonical_args_json: row.try_get("canonical_args_json")?,
                started_at_utc,
            });
        }
        Ok(out)
    }

    /// Returns the newest spend receipt head for every profile in `spend_receipts`, ordered by
    /// `pinned_profile_id`. Returns empty if `spend_receipts` does not exist yet.
    pub async fn list_spend_receipt_heads(
        &self,
    ) -> Result<Vec<SpendReceiptProfileHead>, StoreError> {
        if !self.has_table("spend_receipts").await? {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT r.pinned_profile_id, r.seq, r.payload_sha256, r.signature_json \
             FROM spend_receipts r \
             INNER JOIN ( \
                 SELECT pinned_profile_id, MAX(seq) AS max_seq \
                 FROM spend_receipts \
                 GROUP BY pinned_profile_id \
             ) latest ON r.pinned_profile_id = latest.pinned_profile_id AND r.seq = latest.max_seq \
             ORDER BY r.pinned_profile_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut heads = Vec::with_capacity(rows.len());
        for row in rows {
            let seq: i64 = row.try_get("seq")?;
            let signature_json: String = row.try_get("signature_json")?;
            let key_id = parse_key_id_from_signature_json(seq, &signature_json)?;
            heads.push(SpendReceiptProfileHead {
                pinned_profile_id: row.try_get("pinned_profile_id")?,
                seq,
                payload_sha256: row.try_get("payload_sha256")?,
                key_id,
            });
        }
        Ok(heads)
    }

    /// Returns lightweight `(seq, pinned_profile_id, payload_sha256, key_id)` index rows for all
    /// persisted `spend_receipts`, ordered by `seq ASC`, for offline comparison against GitHub
    /// outside copies in `icy audit verify`.
    pub async fn list_spend_receipt_index(
        &self,
    ) -> Result<Vec<SpendReceiptIndexEntry>, StoreError> {
        if !self.has_table("spend_receipts").await? {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT seq, pinned_profile_id, payload_sha256, signature_json \
             FROM spend_receipts ORDER BY seq ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let seq: i64 = row.try_get("seq")?;
            let signature_json: String = row.try_get("signature_json")?;
            let key_id = parse_key_id_from_signature_json(seq, &signature_json)?;
            entries.push(SpendReceiptIndexEntry {
                seq,
                pinned_profile_id: row.try_get("pinned_profile_id")?,
                payload_sha256: row.try_get("payload_sha256")?,
                key_id,
            });
        }
        Ok(entries)
    }

    /// Returns sorted distinct `signature.key_id` values present in `spend_receipts`.
    pub async fn list_spend_receipt_key_ids(&self) -> Result<Vec<String>, StoreError> {
        let entries = self.list_spend_receipt_index().await?;
        let set: BTreeSet<String> = entries.into_iter().map(|e| e.key_id).collect();
        Ok(set.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use sqlx::migrate::Migrator;
    use tempfile::tempdir;

    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_picture(account: &str, pic_id: &str, watermark: i64) -> WatchPictureRow {
        WatchPictureRow {
            account_handle: account.to_owned(),
            profile_id: "123".to_owned(),
            picture_id: pic_id.to_owned(),
            captured_at_utc: "2026-12-27T04:00:00Z".to_owned(),
            watermark_receipt_seq: watermark,
            picture_sha256: hex64('a'),
            picture_json: r#"{"campaigns":{},"ad_groups":{},"targets":{}}"#.to_owned(),
            seal: hex64('b'),
        }
    }

    fn sample_run(
        run_id: &str,
        account: &str,
        status: WatchRunStatus,
        last_full: Option<&str>,
    ) -> WatchRunRow {
        WatchRunRow {
            seq: 0,
            run_id: run_id.to_owned(),
            account_handle: account.to_owned(),
            profile_id: "123".to_owned(),
            status,
            started_at_utc: "2026-12-27T04:00:00Z".to_owned(),
            finished_at_utc: "2026-12-27T04:00:02Z".to_owned(),
            detail: "test run".to_owned(),
            last_full_check_at_utc: last_full.map(str::to_owned),
            picture_id: last_full.map(|_| "pic-1".to_owned()),
            picture_sha256: last_full.map(|_| hex64('a')),
            findings_count: 0,
            seal: hex64('c'),
        }
    }

    fn sample_finding(finding_id: &str, dedupe_key: &str) -> OutsideChangeRow {
        OutsideChangeRow {
            seq: 0,
            finding_id: finding_id.to_owned(),
            account_handle: "acme".to_owned(),
            profile_id: "123".to_owned(),
            entity_type: WatchEntityType::Campaign,
            entity_id: "camp-1".to_owned(),
            field: "budget".to_owned(),
            old_value_json: Some("10000".to_owned()),
            new_value_json: Some("25000".to_owned()),
            seen_at_utc: "2026-12-27T04:30:00Z".to_owned(),
            baseline_captured_at_utc: "2026-12-27T04:00:00Z".to_owned(),
            baseline_picture_id: "pic-1".to_owned(),
            dedupe_key: dedupe_key.to_owned(),
            seal: hex64('d'),
            alerted_at_utc: None,
        }
    }

    #[tokio::test]
    async fn full_check_deduplicates_findings_and_non_full_preserves_picture() {
        let store = SqliteStore::open_in_memory().await.expect("open");

        let pic1 = sample_picture("acme", "pic-1", 5);
        let run1 = sample_run(
            "run-1",
            "acme",
            WatchRunStatus::FirstRun,
            Some("2026-12-27T04:00:00Z"),
        );
        let inserted = store
            .record_watch_full_check(&pic1, &run1, &[])
            .await
            .expect("first run");
        assert!(inserted.is_empty());

        let loaded_pic = store
            .get_watch_picture("acme")
            .await
            .expect("get picture")
            .expect("present");
        assert_eq!(loaded_pic.picture_id, "pic-1");

        // Failed / incomplete check must NOT replace the saved picture.
        let run_fail = sample_run(
            "run-fail",
            "acme",
            WatchRunStatus::Incomplete,
            Some("2026-12-27T04:00:00Z"),
        );
        store
            .record_watch_non_full_run(&run_fail)
            .await
            .expect("record incomplete");
        let after_fail = store
            .get_watch_picture("acme")
            .await
            .expect("get picture")
            .expect("present");
        assert_eq!(after_fail.picture_id, "pic-1");
        let latest_run = store
            .get_latest_watch_run("acme")
            .await
            .expect("latest run")
            .expect("present");
        assert_eq!(latest_run.status, WatchRunStatus::Incomplete);
        assert_eq!(
            latest_run.last_full_check_at_utc.as_deref(),
            Some("2026-12-27T04:00:00Z")
        );

        // Second full check with duplicate dedupe_key inserts only once.
        let pic2 = sample_picture("acme", "pic-2", 6);
        let mut run2 = sample_run(
            "run-2",
            "acme",
            WatchRunStatus::ChangesDetected,
            Some("2026-12-27T04:30:00Z"),
        );
        run2.picture_id = Some("pic-2".to_owned());
        run2.findings_count = 1;
        let f1 = sample_finding("find-1", "dedupe-same");
        let f1_dup = sample_finding("find-1-dup", "dedupe-same");

        let newly = store
            .record_watch_full_check(&pic2, &run2, &[f1, f1_dup])
            .await
            .expect("second full check");
        assert_eq!(newly.len(), 1);
        assert_eq!(newly[0].finding_id, "find-1");

        // Alert mark works once and refuses a second change via trigger / WHERE clause.
        assert!(
            store
                .mark_outside_change_alerted("find-1", Utc::now())
                .await
                .expect("mark alerted")
        );
        assert!(
            !store
                .mark_outside_change_alerted("find-1", Utc::now())
                .await
                .expect("second mark is no-op")
        );

        let unalerted = store
            .list_outside_changes(&OutsideChangeFilter {
                unalerted_only: true,
                ..OutsideChangeFilter::default()
            })
            .await
            .expect("list unalerted");
        assert!(unalerted.is_empty());
    }

    #[tokio::test]
    async fn triggers_enforce_append_only_and_no_rollback() {
        let store = SqliteStore::open_in_memory().await.expect("open");
        let pic1 = sample_picture("acme", "pic-1", 10);
        let run1 = sample_run(
            "run-1",
            "acme",
            WatchRunStatus::ChangesDetected,
            Some("2026-12-27T04:00:00Z"),
        );
        let f1 = sample_finding("find-1", "dedupe-1");
        store
            .record_watch_full_check(&pic1, &run1, &[f1])
            .await
            .expect("insert");

        // Deleting picture, runs, or findings must be rejected by triggers.
        assert!(
            sqlx::query("DELETE FROM ads_watch_pictures")
                .execute(store.pool())
                .await
                .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM ads_watch_runs")
                .execute(store.pool())
                .await
                .is_err()
        );
        assert!(
            sqlx::query("UPDATE ads_watch_runs SET status = 'ok'")
                .execute(store.pool())
                .await
                .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM ads_outside_changes")
                .execute(store.pool())
                .await
                .is_err()
        );
        assert!(
            sqlx::query("UPDATE ads_outside_changes SET new_value_json = '10000'")
                .execute(store.pool())
                .await
                .is_err()
        );
        // Watermark rollback must be rejected by trigger.
        let pic_rollback = sample_picture("acme", "pic-rollback", 5);
        let run_rollback = sample_run(
            "run-rollback",
            "acme",
            WatchRunStatus::Ok,
            Some("2026-12-27T04:10:00Z"),
        );
        assert!(
            store
                .record_watch_full_check(&pic_rollback, &run_rollback, &[])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn migration_0017_upgrades_cleanly_from_0014_and_passes_shape_check() {
        let tmp = tempdir().expect("tempdir");
        let db_path = tmp.path().join("upgrade-0014-to-0017.db");

        // Build a DB migrated only up to 0014.
        let migrations_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let staged_dir = tmp.path().join("migrations-0014");
        std::fs::create_dir_all(&staged_dir).expect("mkdir");
        for entry in std::fs::read_dir(&migrations_dir).expect("read_dir") {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("000")
                || name.starts_with("0010")
                || name.starts_with("0011")
                || name.starts_with("0012")
                || name.starts_with("0013")
                || name.starts_with("0014")
            {
                std::fs::copy(entry.path(), staged_dir.join(&name)).expect("copy migration");
            }
        }

        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .expect("connect");
        let migrator_0014 = Migrator::new(staged_dir.as_path())
            .await
            .expect("migrator 0014");
        migrator_0014.run(&pool).await.expect("run 0014");
        pool.close().await;

        // Re-open with full SqliteStore::open (applies 0015 + 0017) and verify shape.rs accepts it.
        let store = SqliteStore::open(&db_path).await.expect("upgrade open");
        let signer =
            icy_receipt::ReceiptSigner::new(icy_receipt::SigningKey::from_bytes(&[0x42u8; 32]));
        let signed_store = store
            .with_receipts(signer, false)
            .await
            .expect("shape check must pass after upgrade to 0017");

        // Watch tables are ready to use.
        let pic = sample_picture("acme", "pic-up", 0);
        let run = sample_run(
            "run-up",
            "acme",
            WatchRunStatus::FirstRun,
            Some("2026-12-27T04:00:00Z"),
        );
        signed_store
            .record_watch_full_check(&pic, &run, &[])
            .await
            .expect("write after upgrade");
        signed_store.close().await;
    }
}
