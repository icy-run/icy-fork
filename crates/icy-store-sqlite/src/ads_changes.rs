//! Persistence for Amazon Ads two-person and 24-hour timelock governance changes,
//! governance change single-use nonces, attested key candidates, and sealed `icy.toml`
//! configuration baselines (migration `0016_ads_two_people.sql`).

use std::fmt;

use chrono::{DateTime, Utc};
use icy_guard::Fido2CredentialRecord;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, Sqlite, Transaction};

use crate::codec::{format_rfc3339_nanos, parse_rfc3339_utc, require_non_empty};
use crate::{SqliteStore, StoreError};

/// Maximum retries on transient `SQLITE_BUSY` when starting `BEGIN IMMEDIATE`.
const BEGIN_IMMEDIATE_MAX_RETRIES: u32 = 25;

/// Kind of security-sensitive Amazon Ads governance change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceChangeKind {
    /// Adding an attested hardware security key (after first setup).
    KeyEnroll,
    /// Revoking an active hardware security key.
    KeyRevoke,
    /// Replacing a Cedar policy tier (when not proven to strictly tighten).
    PolicyReload,
    /// Accepting looser `[amazon_ads]` settings from `icy.toml`.
    ConfigAccept,
}

impl GovernanceChangeKind {
    /// Returns the canonical SQLite string for this change kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyEnroll => "key_enroll",
            Self::KeyRevoke => "key_revoke",
            Self::PolicyReload => "policy_reload",
            Self::ConfigAccept => "config_accept",
        }
    }

    /// Parses a strict canonical change kind string.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "key_enroll" => Some(Self::KeyEnroll),
            "key_revoke" => Some(Self::KeyRevoke),
            "policy_reload" => Some(Self::PolicyReload),
            "config_accept" => Some(Self::ConfigAccept),
            _ => None,
        }
    }
}

impl fmt::Display for GovernanceChangeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Approval path selected when a governance change is proposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceApprovalMode {
    /// Requires a second distinct active `approver_id` to co-sign the exact proposal hash.
    TwoPeople,
    /// Started by one enrolled person with an immediate alert; may be confirmed by that person
    /// after 24 hours (lapses 7 days after it becomes confirmable), or co-signed sooner by a
    /// second distinct active person.
    #[serde(rename = "timelock_24h")]
    Timelock24h,
}

impl GovernanceApprovalMode {
    /// Returns the canonical SQLite string for this approval mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TwoPeople => "two_people",
            Self::Timelock24h => "timelock_24h",
        }
    }

    /// Parses a strict canonical approval mode string.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "two_people" => Some(Self::TwoPeople),
            "timelock_24h" => Some(Self::Timelock24h),
            _ => None,
        }
    }
}

impl fmt::Display for GovernanceApprovalMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle status of a row in `ads_governance_changes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GovernanceChangeStatus {
    /// Awaiting a second person's proof or 24-hour confirmation.
    Pending,
    /// Confirmed and applied atomically.
    Applied,
    /// Cancelled by an enrolled person or admin password.
    Cancelled,
    /// Lapsed without confirmation.
    Expired,
}

impl GovernanceChangeStatus {
    /// Returns the exact SQLite `CHECK` string for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Applied => "APPLIED",
            Self::Cancelled => "CANCELLED",
            Self::Expired => "EXPIRED",
        }
    }

    /// Parses a strict SQLite status string.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "PENDING" => Some(Self::Pending),
            "APPLIED" => Some(Self::Applied),
            "CANCELLED" => Some(Self::Cancelled),
            "EXPIRED" => Some(Self::Expired),
            _ => None,
        }
    }
}

impl fmt::Display for GovernanceChangeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Purpose bound to a single-use nonce in `ads_change_nonces`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeNoncePurpose {
    /// Proposing or confirming/co-signing a governance change by exact `proposal_hash_hex`.
    ChangeApprove,
    /// Cancelling a pending governance change by `(change_id, proposal_hash_hex)`.
    ChangeCancel,
}

impl ChangeNoncePurpose {
    /// Returns the canonical SQLite string for this nonce purpose.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChangeApprove => "change_approve",
            Self::ChangeCancel => "change_cancel",
        }
    }

    /// Parses a strict canonical nonce purpose string.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "change_approve" => Some(Self::ChangeApprove),
            "change_cancel" => Some(Self::ChangeCancel),
            _ => None,
        }
    }
}

impl fmt::Display for ChangeNoncePurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted row of `ads_governance_changes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceChangeRow {
    /// Unique governance change identifier (UUIDv7).
    pub change_id: String,
    /// Kind of change (`key_enroll`, `key_revoke`, `policy_reload`, `config_accept`).
    pub kind: GovernanceChangeKind,
    /// Approval mode (`two_people` or `timelock_24h`).
    pub approval_mode: GovernanceApprovalMode,
    /// Canonical RFC 8785 JCS JSON describing the exact proposal.
    pub proposal_payload_jcs: String,
    /// Lowercase hex SHA-256 of the domain-separated proposal payload.
    pub proposal_hash_hex: String,
    /// Optional auxiliary sealed payload required at apply time (attested credential, policy source,
    /// or full config snapshot JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_payload_json: Option<String>,
    /// Current lifecycle status.
    pub status: GovernanceChangeStatus,
    /// Canonical `approver_id` of the first signer (sourced from sealed `fido2_credentials`).
    pub initiator_approver_id: String,
    /// Hardware credential ID used by the first signer.
    pub initiator_cred_id: String,
    /// Serialized hardware assertion record of the first signer.
    pub initiator_proof_json: String,
    /// Number of distinct active people observed when the proposal was created.
    pub initiator_people_count: u64,
    /// Earliest confirmation timestamp (`created_at + 24h`) for `timelock_24h` changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_after_utc: Option<String>,
    /// Expiration timestamp (`confirm_after + 7d` for timelock; `created_at + 7d` for two-people).
    pub expires_at_utc: String,
    /// Creation timestamp (UTC RFC 3339).
    pub created_at_utc: String,
    /// Resolution timestamp (UTC RFC 3339), if applied/cancelled/expired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_utc: Option<String>,
    /// Actor or system reason that resolved the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    /// Canonical `approver_id` of the confirming signer, if applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmer_approver_id: Option<String>,
    /// Hardware credential ID of the confirming signer, if applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmer_cred_id: Option<String>,
    /// Serialized hardware assertion record of the confirming signer, if applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmer_proof_json: Option<String>,
    /// Serialized alert delivery report (including any plain-text warning when no alert channel is set up).
    pub alert_status_json: String,
    /// External device-key HMAC-SHA256 seal covering all immutable proposal fields.
    pub seal: String,
}

/// Persisted row of `ads_change_nonces`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeNonceRow {
    /// Base64url-encoded (no pad) 32-byte random server nonce.
    pub nonce_b64url: String,
    /// Bound purpose (`change_approve` or `change_cancel`).
    pub purpose: ChangeNoncePurpose,
    /// Bound lowercase hex SHA-256 proposal hash.
    pub proposal_hash_hex: String,
    /// Bound `change_id` (required for `change_cancel`, optional otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    /// Bound `approver_id`.
    pub approver_id: String,
    /// Creation timestamp (UTC RFC 3339).
    pub created_at_utc: String,
    /// Expiration timestamp (UTC RFC 3339).
    pub expires_at_utc: String,
    /// Consumption timestamp (UTC RFC 3339), if already burned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at_utc: Option<String>,
}

/// Persisted row of `ads_pending_key_candidates`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingKeyCandidateRow {
    /// Unique candidate identifier (UUIDv7).
    pub candidate_id: String,
    /// Attested credential ID (base64url, no pad).
    pub credential_id_b64url: String,
    /// Target `approver_id` for the new hardware key.
    pub approver_id: String,
    /// Verified hardware AAGUID.
    pub aaguid: String,
    /// Uncompressed SEC1 P-256 public key in lowercase hex.
    pub p256_pubkey_sec1_hex: String,
    /// Serialized sealed [`Fido2CredentialRecord`] ready to insert upon approval.
    pub credential_record_json: String,
    /// Exact lowercase hex SHA-256 proposal hash binding this candidate.
    pub proposal_hash_hex: String,
    /// Creation timestamp (UTC RFC 3339).
    pub created_at_utc: String,
    /// Expiration timestamp (UTC RFC 3339).
    pub expires_at_utc: String,
    /// Consumption timestamp (UTC RFC 3339) once bound to a governance proposal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at_utc: Option<String>,
    /// External device-key HMAC-SHA256 seal covering all candidate fields.
    pub seal: String,
}

/// Persisted singleton row (`id = 1`) of `ads_config_baseline`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigBaselineRow {
    /// Canonical RFC 8785 JCS JSON snapshot of the last accepted `[amazon_ads]` configuration.
    pub config_snapshot_jcs: String,
    /// Lowercase hex SHA-256 of `config_snapshot_jcs`.
    pub config_snapshot_sha256: String,
    /// Optional lowercase hex SHA-256 of the trusted `attestation_ca_file` contents when accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_ca_sha256: Option<String>,
    /// Acceptance timestamp (UTC RFC 3339).
    pub accepted_at_utc: String,
    /// Actor summary (`first_setup`, `tightening:startup`, or `change:<id>:<p1>+<p2>`).
    pub accepted_by: String,
    /// Associated `ads_governance_changes.change_id`, if accepted through a governance change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    /// External device-key HMAC-SHA256 seal covering all columns.
    pub seal: String,
}

/// Confirmation metadata written when a governance change transitions `PENDING -> APPLIED`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmGovernanceMeta {
    /// Target `change_id`.
    pub change_id: String,
    /// Canonical `approver_id` of the confirming signer.
    pub confirmer_approver_id: String,
    /// Hardware credential ID of the confirming signer.
    pub confirmer_cred_id: String,
    /// Serialized hardware assertion record of the confirming signer.
    pub confirmer_proof_json: String,
    /// Resolution summary written to `resolved_by`.
    pub resolved_by: String,
}

/// Atomic database side effect applied inside the same `BEGIN IMMEDIATE` transaction that
/// re-checks active people count and marks the governance change `APPLIED`.
#[derive(Clone, Debug)]
pub enum GovernanceApplyEffect {
    /// Insert the attested, sealed hardware key into `fido2_credentials`.
    InsertCredential(Fido2CredentialRecord),
    /// Permanently revoke `credential_id_b64url` in `fido2_credentials` and update its external
    /// seal in the same transaction.
    RevokeCredential {
        /// Active credential ID to revoke.
        credential_id_b64url: String,
        /// Exact UTC RFC 3339 revocation timestamp covered by `revoked_seal`.
        revoked_at_utc: String,
        /// Updated external HMAC-SHA256 seal covering the revoked state (`revoked_at_utc`).
        revoked_seal: String,
    },
    /// Upsert the newly accepted sealed `[amazon_ads]` baseline in `ads_config_baseline`.
    UpdateConfigBaseline(ConfigBaselineRow),
    /// Mark the change `APPLIED` without mutating another SQLite table (used for `PolicyReload`,
    /// whose policy artifact is persisted atomically under `~/.icy/ads-policies/`).
    MarkAppliedOnly,
}

/// Outcome of attempting to confirm and apply a pending governance change inside `BEGIN IMMEDIATE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyGovernanceOutcome {
    /// Change was authorized under the live people count and applied atomically.
    Applied(Box<GovernanceChangeRow>),
    /// No governance change exists with `change_id`.
    NotFound,
    /// Governance change was already resolved (`APPLIED`, `CANCELLED`, or `EXPIRED`).
    AlreadyResolved(GovernanceChangeStatus),
    /// Governance change had passed `expires_at_utc` and was transitioned to `EXPIRED`.
    Expired,
    /// Confirmation was rejected by the in-transaction authorization check (reason is secret-free).
    Denied(String),
}

/// Outcome of attempting to cancel a pending governance change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelGovernanceOutcome {
    /// Transitioned `PENDING -> CANCELLED`.
    Cancelled,
    /// No governance change exists with `change_id`.
    NotFound,
    /// Already resolved (`APPLIED`, `CANCELLED`, or `EXPIRED`).
    AlreadyResolved(GovernanceChangeStatus),
    /// Had already passed `expires_at_utc` (transitioned to `EXPIRED`).
    Expired,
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

fn validate_hex64(field: &str, value: &str) -> Result<(), StoreError> {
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

fn validate_p256_sec1_hex(value: &str) -> Result<(), StoreError> {
    if value.len() != 130
        || !value.starts_with("04")
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StoreError::InvalidInput(
            "p256_pubkey_sec1_hex must be 130 lowercase hex chars starting with 04".to_owned(),
        ));
    }
    Ok(())
}

fn decode_fido2_row(row: &SqliteRow) -> Result<Fido2CredentialRecord, StoreError> {
    let sign_count_raw: i64 = row.try_get("sign_count")?;
    let sign_count = u32::try_from(sign_count_raw).map_err(|_| {
        StoreError::CorruptData(format!(
            "fido2_credentials.sign_count out of u32 range: {sign_count_raw}"
        ))
    })?;
    let created_at_utc: String = row.try_get("created_at_utc")?;
    let revoked_at_utc: Option<String> = row.try_get("revoked_at_utc")?;
    parse_rfc3339_utc(&created_at_utc)?;
    if let Some(ts) = revoked_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }
    Ok(Fido2CredentialRecord {
        credential_id_b64url: row.try_get("credential_id_b64url")?,
        approver_id: row.try_get("approver_id")?,
        aaguid: row.try_get("aaguid")?,
        attested_passkey_json: row.try_get("attested_passkey_json")?,
        p256_pubkey_sec1_hex: row.try_get("p256_pubkey_sec1_hex")?,
        sign_count,
        seal: row.try_get("seal")?,
        revoked_at_utc,
        created_at_utc,
    })
}

fn decode_governance_change_row(row: &SqliteRow) -> Result<GovernanceChangeRow, StoreError> {
    let kind_raw: String = row.try_get("kind")?;
    let kind = GovernanceChangeKind::from_str_strict(&kind_raw).ok_or_else(|| {
        StoreError::CorruptData(format!("unknown ads_governance_changes kind `{kind_raw}`"))
    })?;

    let mode_raw: String = row.try_get("approval_mode")?;
    let approval_mode = GovernanceApprovalMode::from_str_strict(&mode_raw).ok_or_else(|| {
        StoreError::CorruptData(format!(
            "unknown ads_governance_changes approval_mode `{mode_raw}`"
        ))
    })?;

    let status_raw: String = row.try_get("status")?;
    let status = GovernanceChangeStatus::from_str_strict(&status_raw).ok_or_else(|| {
        StoreError::CorruptData(format!(
            "unknown ads_governance_changes status `{status_raw}`"
        ))
    })?;

    let people_raw: i64 = row.try_get("initiator_people_count")?;
    let initiator_people_count = u64::try_from(people_raw).map_err(|_| {
        StoreError::CorruptData(format!("invalid initiator_people_count: {people_raw}"))
    })?;

    let created_at_utc: String = row.try_get("created_at_utc")?;
    let expires_at_utc: String = row.try_get("expires_at_utc")?;
    let confirm_after_utc: Option<String> = row.try_get("confirm_after_utc")?;
    let resolved_at_utc: Option<String> = row.try_get("resolved_at_utc")?;
    parse_rfc3339_utc(&created_at_utc)?;
    parse_rfc3339_utc(&expires_at_utc)?;
    if let Some(ts) = confirm_after_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }
    if let Some(ts) = resolved_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }

    Ok(GovernanceChangeRow {
        change_id: row.try_get("change_id")?,
        kind,
        approval_mode,
        proposal_payload_jcs: row.try_get("proposal_payload_jcs")?,
        proposal_hash_hex: row.try_get("proposal_hash_hex")?,
        apply_payload_json: row.try_get("apply_payload_json")?,
        status,
        initiator_approver_id: row.try_get("initiator_approver_id")?,
        initiator_cred_id: row.try_get("initiator_cred_id")?,
        initiator_proof_json: row.try_get("initiator_proof_json")?,
        initiator_people_count,
        confirm_after_utc,
        expires_at_utc,
        created_at_utc,
        resolved_at_utc,
        resolved_by: row.try_get("resolved_by")?,
        confirmer_approver_id: row.try_get("confirmer_approver_id")?,
        confirmer_cred_id: row.try_get("confirmer_cred_id")?,
        confirmer_proof_json: row.try_get("confirmer_proof_json")?,
        alert_status_json: row.try_get("alert_status_json")?,
        seal: row.try_get("seal")?,
    })
}

fn decode_change_nonce_row(row: &SqliteRow) -> Result<ChangeNonceRow, StoreError> {
    let purpose_raw: String = row.try_get("purpose")?;
    let purpose = ChangeNoncePurpose::from_str_strict(&purpose_raw).ok_or_else(|| {
        StoreError::CorruptData(format!("unknown ads_change_nonces purpose `{purpose_raw}`"))
    })?;
    let created_at_utc: String = row.try_get("created_at_utc")?;
    let expires_at_utc: String = row.try_get("expires_at_utc")?;
    let used_at_utc: Option<String> = row.try_get("used_at_utc")?;
    parse_rfc3339_utc(&created_at_utc)?;
    parse_rfc3339_utc(&expires_at_utc)?;
    if let Some(ts) = used_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }

    Ok(ChangeNonceRow {
        nonce_b64url: row.try_get("nonce_b64url")?,
        purpose,
        proposal_hash_hex: row.try_get("proposal_hash_hex")?,
        change_id: row.try_get("change_id")?,
        approver_id: row.try_get("approver_id")?,
        created_at_utc,
        expires_at_utc,
        used_at_utc,
    })
}

fn decode_candidate_row(row: &SqliteRow) -> Result<PendingKeyCandidateRow, StoreError> {
    let created_at_utc: String = row.try_get("created_at_utc")?;
    let expires_at_utc: String = row.try_get("expires_at_utc")?;
    let used_at_utc: Option<String> = row.try_get("used_at_utc")?;
    parse_rfc3339_utc(&created_at_utc)?;
    parse_rfc3339_utc(&expires_at_utc)?;
    if let Some(ts) = used_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }

    Ok(PendingKeyCandidateRow {
        candidate_id: row.try_get("candidate_id")?,
        credential_id_b64url: row.try_get("credential_id_b64url")?,
        approver_id: row.try_get("approver_id")?,
        aaguid: row.try_get("aaguid")?,
        p256_pubkey_sec1_hex: row.try_get("p256_pubkey_sec1_hex")?,
        credential_record_json: row.try_get("credential_record_json")?,
        proposal_hash_hex: row.try_get("proposal_hash_hex")?,
        created_at_utc,
        expires_at_utc,
        used_at_utc,
        seal: row.try_get("seal")?,
    })
}

fn decode_config_baseline_row(row: &SqliteRow) -> Result<ConfigBaselineRow, StoreError> {
    let accepted_at_utc: String = row.try_get("accepted_at_utc")?;
    parse_rfc3339_utc(&accepted_at_utc)?;
    Ok(ConfigBaselineRow {
        config_snapshot_jcs: row.try_get("config_snapshot_jcs")?,
        config_snapshot_sha256: row.try_get("config_snapshot_sha256")?,
        attestation_ca_sha256: row.try_get("attestation_ca_sha256")?,
        accepted_at_utc,
        accepted_by: row.try_get("accepted_by")?,
        change_id: row.try_get("change_id")?,
        seal: row.try_get("seal")?,
    })
}

fn validate_new_credential(record: &Fido2CredentialRecord) -> Result<(), StoreError> {
    require_non_empty("credential_id_b64url", &record.credential_id_b64url)?;
    require_non_empty("approver_id", &record.approver_id)?;
    require_non_empty("aaguid", &record.aaguid)?;
    require_non_empty("attested_passkey_json", &record.attested_passkey_json)?;
    require_non_empty("seal", &record.seal)?;
    require_non_empty("created_at_utc", &record.created_at_utc)?;
    validate_p256_sec1_hex(&record.p256_pubkey_sec1_hex)?;
    parse_rfc3339_utc(&record.created_at_utc)?;
    if record.revoked_at_utc.is_some() {
        return Err(StoreError::InvalidInput(
            "newly enrolled FIDO2 credential must not start revoked".to_owned(),
        ));
    }
    let _: serde_json::Value = serde_json::from_str(&record.attested_passkey_json)?;
    Ok(())
}

fn validate_config_baseline_row(row: &ConfigBaselineRow) -> Result<(), StoreError> {
    require_non_empty("config_snapshot_jcs", &row.config_snapshot_jcs)?;
    validate_hex64("config_snapshot_sha256", &row.config_snapshot_sha256)?;
    if let Some(ca_hash) = row.attestation_ca_sha256.as_deref() {
        validate_hex64("attestation_ca_sha256", ca_hash)?;
    }
    parse_rfc3339_utc(&row.accepted_at_utc)?;
    require_non_empty("accepted_by", &row.accepted_by)?;
    validate_hex64("seal", &row.seal)?;
    let _: serde_json::Value = serde_json::from_str(&row.config_snapshot_jcs)?;
    Ok(())
}

impl SqliteStore {
    async fn begin_immediate_changes(&self) -> Result<Transaction<'_, Sqlite>, StoreError> {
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

    // -----------------------------------------------------------------------
    // Governance change single-use nonces (`ads_change_nonces`)
    // -----------------------------------------------------------------------

    /// Persists a freshly generated 32-byte single-use nonce bound to a governance change.
    pub async fn insert_ads_change_nonce(&self, record: &ChangeNonceRow) -> Result<(), StoreError> {
        require_non_empty("nonce_b64url", &record.nonce_b64url)?;
        validate_hex64("proposal_hash_hex", &record.proposal_hash_hex)?;
        require_non_empty("approver_id", &record.approver_id)?;
        if record.used_at_utc.is_some() {
            return Err(StoreError::InvalidInput(
                "newly issued change nonce must not start consumed".to_owned(),
            ));
        }
        let created = parse_rfc3339_utc(&record.created_at_utc)?;
        let expires = parse_rfc3339_utc(&record.expires_at_utc)?;
        if expires <= created {
            return Err(StoreError::InvalidInput(
                "change nonce expires_at_utc must be after created_at_utc".to_owned(),
            ));
        }
        if record.purpose == ChangeNoncePurpose::ChangeCancel && record.change_id.is_none() {
            return Err(StoreError::InvalidInput(
                "change_cancel nonce must bind change_id".to_owned(),
            ));
        }

        let mut tx = self.begin_immediate_changes().await?;
        sqlx::query(
            "INSERT INTO ads_change_nonces ( \
                 nonce_b64url, purpose, proposal_hash_hex, change_id, approver_id, \
                 created_at_utc, expires_at_utc, used_at_utc \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
        )
        .bind(&record.nonce_b64url)
        .bind(record.purpose.as_str())
        .bind(&record.proposal_hash_hex)
        .bind(&record.change_id)
        .bind(&record.approver_id)
        .bind(&record.created_at_utc)
        .bind(&record.expires_at_utc)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Atomically burns an unused governance change nonce inside `BEGIN IMMEDIATE` and returns
    /// the consumed row, or `None` if unknown or already consumed.
    pub async fn take_ads_change_nonce(
        &self,
        nonce_b64url: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ChangeNonceRow>, StoreError> {
        require_non_empty("nonce_b64url", nonce_b64url)?;
        let now_str = format_rfc3339_nanos(now);

        let mut tx = self.begin_immediate_changes().await?;
        let Some(raw) = sqlx::query(
            "SELECT nonce_b64url, purpose, proposal_hash_hex, change_id, approver_id, \
                    created_at_utc, expires_at_utc, used_at_utc \
             FROM ads_change_nonces WHERE nonce_b64url = ?1",
        )
        .bind(nonce_b64url)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.commit().await?;
            return Ok(None);
        };

        let mut record = decode_change_nonce_row(&raw)?;
        if record.used_at_utc.is_some() {
            tx.commit().await?;
            return Ok(None);
        }

        let changed = sqlx::query(
            "UPDATE ads_change_nonces SET used_at_utc = ?2 \
             WHERE nonce_b64url = ?1 AND used_at_utc IS NULL",
        )
        .bind(nonce_b64url)
        .bind(&now_str)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        if changed == 1 {
            record.used_at_utc = Some(now_str);
            Ok(Some(record))
        } else {
            Ok(None)
        }
    }

    /// Prunes expired rows from `ads_change_nonces`.
    pub async fn prune_expired_ads_change_nonces(
        &self,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        let mut tx = self.begin_immediate_changes().await?;
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT nonce_b64url, expires_at_utc FROM ads_change_nonces")
                .fetch_all(&mut *tx)
                .await?;
        let mut deleted = 0_u64;
        for (nonce_b64url, expires_raw) in rows {
            if parse_rfc3339_utc(&expires_raw)? <= now {
                deleted += sqlx::query("DELETE FROM ads_change_nonces WHERE nonce_b64url = ?1")
                    .bind(&nonce_b64url)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            }
        }
        tx.commit().await?;
        Ok(deleted)
    }

    // -----------------------------------------------------------------------
    // Attested pending key candidates (`ads_pending_key_candidates`)
    // -----------------------------------------------------------------------

    /// Persists an attested, externally sealed candidate hardware key awaiting governance approval.
    pub async fn insert_pending_key_candidate(
        &self,
        row: &PendingKeyCandidateRow,
    ) -> Result<(), StoreError> {
        require_non_empty("candidate_id", &row.candidate_id)?;
        require_non_empty("credential_id_b64url", &row.credential_id_b64url)?;
        require_non_empty("approver_id", &row.approver_id)?;
        require_non_empty("aaguid", &row.aaguid)?;
        validate_p256_sec1_hex(&row.p256_pubkey_sec1_hex)?;
        require_non_empty("credential_record_json", &row.credential_record_json)?;
        validate_hex64("proposal_hash_hex", &row.proposal_hash_hex)?;
        validate_hex64("seal", &row.seal)?;
        let created = parse_rfc3339_utc(&row.created_at_utc)?;
        let expires = parse_rfc3339_utc(&row.expires_at_utc)?;
        if expires <= created {
            return Err(StoreError::InvalidInput(
                "candidate expires_at_utc must be after created_at_utc".to_owned(),
            ));
        }
        if row.used_at_utc.is_some() {
            return Err(StoreError::InvalidInput(
                "new candidate must not start consumed".to_owned(),
            ));
        }

        let mut tx = self.begin_immediate_changes().await?;
        sqlx::query(
            "INSERT INTO ads_pending_key_candidates ( \
                 candidate_id, credential_id_b64url, approver_id, aaguid, \
                 p256_pubkey_sec1_hex, credential_record_json, proposal_hash_hex, \
                 created_at_utc, expires_at_utc, used_at_utc, seal \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10)",
        )
        .bind(&row.candidate_id)
        .bind(&row.credential_id_b64url)
        .bind(&row.approver_id)
        .bind(&row.aaguid)
        .bind(&row.p256_pubkey_sec1_hex)
        .bind(&row.credential_record_json)
        .bind(&row.proposal_hash_hex)
        .bind(&row.created_at_utc)
        .bind(&row.expires_at_utc)
        .bind(&row.seal)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Reads an attested pending key candidate without consuming it.
    pub async fn get_pending_key_candidate(
        &self,
        candidate_id: &str,
    ) -> Result<Option<PendingKeyCandidateRow>, StoreError> {
        require_non_empty("candidate_id", candidate_id)?;
        let row = sqlx::query(
            "SELECT candidate_id, credential_id_b64url, approver_id, aaguid, \
                    p256_pubkey_sec1_hex, credential_record_json, proposal_hash_hex, \
                    created_at_utc, expires_at_utc, used_at_utc, seal \
             FROM ads_pending_key_candidates WHERE candidate_id = ?1",
        )
        .bind(candidate_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_candidate_row).transpose()
    }

    /// Atomically marks an unused, unexpired pending key candidate consumed and returns it.
    pub async fn take_pending_key_candidate(
        &self,
        candidate_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PendingKeyCandidateRow>, StoreError> {
        require_non_empty("candidate_id", candidate_id)?;
        let now_str = format_rfc3339_nanos(now);

        let mut tx = self.begin_immediate_changes().await?;
        let Some(raw) = sqlx::query(
            "SELECT candidate_id, credential_id_b64url, approver_id, aaguid, \
                    p256_pubkey_sec1_hex, credential_record_json, proposal_hash_hex, \
                    created_at_utc, expires_at_utc, used_at_utc, seal \
             FROM ads_pending_key_candidates WHERE candidate_id = ?1",
        )
        .bind(candidate_id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.commit().await?;
            return Ok(None);
        };
        let mut row = decode_candidate_row(&raw)?;
        if row.used_at_utc.is_some() || parse_rfc3339_utc(&row.expires_at_utc)? <= now {
            tx.commit().await?;
            return Ok(None);
        }
        let changed = sqlx::query(
            "UPDATE ads_pending_key_candidates SET used_at_utc = ?2 \
             WHERE candidate_id = ?1 AND used_at_utc IS NULL",
        )
        .bind(candidate_id)
        .bind(&now_str)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        if changed == 1 {
            row.used_at_utc = Some(now_str);
            Ok(Some(row))
        } else {
            Ok(None)
        }
    }

    // -----------------------------------------------------------------------
    // Governance change proposals (`ads_governance_changes`)
    // -----------------------------------------------------------------------

    /// Inserts a newly proposed, externally sealed `PENDING` governance change.
    pub async fn insert_governance_change(
        &self,
        row: &GovernanceChangeRow,
    ) -> Result<(), StoreError> {
        require_non_empty("change_id", &row.change_id)?;
        require_non_empty("proposal_payload_jcs", &row.proposal_payload_jcs)?;
        validate_hex64("proposal_hash_hex", &row.proposal_hash_hex)?;
        require_non_empty("initiator_approver_id", &row.initiator_approver_id)?;
        require_non_empty("initiator_cred_id", &row.initiator_cred_id)?;
        require_non_empty("initiator_proof_json", &row.initiator_proof_json)?;
        require_non_empty("alert_status_json", &row.alert_status_json)?;
        validate_hex64("seal", &row.seal)?;

        if row.status != GovernanceChangeStatus::Pending {
            return Err(StoreError::InvalidInput(
                "new governance change must start in PENDING status".to_owned(),
            ));
        }
        if row.initiator_people_count == 0 {
            return Err(StoreError::InvalidInput(
                "initiator_people_count must be >= 1".to_owned(),
            ));
        }
        let created = parse_rfc3339_utc(&row.created_at_utc)?;
        let expires = parse_rfc3339_utc(&row.expires_at_utc)?;
        if expires <= created {
            return Err(StoreError::InvalidInput(
                "governance change expires_at_utc must be after created_at_utc".to_owned(),
            ));
        }
        match (row.approval_mode, row.confirm_after_utc.as_deref()) {
            (GovernanceApprovalMode::Timelock24h, Some(ts)) => {
                let confirm_after = parse_rfc3339_utc(ts)?;
                if confirm_after <= created || expires <= confirm_after {
                    return Err(StoreError::InvalidInput(
                        "timelock confirm_after_utc must lie strictly between created_at and expires_at"
                            .to_owned(),
                    ));
                }
            }
            (GovernanceApprovalMode::Timelock24h, None) => {
                return Err(StoreError::InvalidInput(
                    "timelock_24h governance change must set confirm_after_utc".to_owned(),
                ));
            }
            (GovernanceApprovalMode::TwoPeople, Some(_)) => {
                return Err(StoreError::InvalidInput(
                    "two_people governance change must not set confirm_after_utc".to_owned(),
                ));
            }
            (GovernanceApprovalMode::TwoPeople, None) => {}
        }

        let mut tx = self.begin_immediate_changes().await?;
        sqlx::query(
            "INSERT INTO ads_governance_changes ( \
                 change_id, kind, approval_mode, proposal_payload_jcs, proposal_hash_hex, \
                 apply_payload_json, status, initiator_approver_id, initiator_cred_id, \
                 initiator_proof_json, initiator_people_count, confirm_after_utc, \
                 expires_at_utc, created_at_utc, resolved_at_utc, resolved_by, \
                 confirmer_approver_id, confirmer_cred_id, confirmer_proof_json, \
                 alert_status_json, seal \
             ) VALUES ( \
                 ?1, ?2, ?3, ?4, ?5, ?6, 'PENDING', ?7, ?8, ?9, ?10, ?11, ?12, ?13, \
                 NULL, NULL, NULL, NULL, NULL, ?14, ?15 \
             )",
        )
        .bind(&row.change_id)
        .bind(row.kind.as_str())
        .bind(row.approval_mode.as_str())
        .bind(&row.proposal_payload_jcs)
        .bind(&row.proposal_hash_hex)
        .bind(&row.apply_payload_json)
        .bind(&row.initiator_approver_id)
        .bind(&row.initiator_cred_id)
        .bind(&row.initiator_proof_json)
        .bind(i64::try_from(row.initiator_people_count).map_err(|_| {
            StoreError::InvalidInput("initiator_people_count overflows i64".to_owned())
        })?)
        .bind(&row.confirm_after_utc)
        .bind(&row.expires_at_utc)
        .bind(&row.created_at_utc)
        .bind(&row.alert_status_json)
        .bind(&row.seal)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Loads one governance change row by `change_id`.
    pub async fn get_governance_change(
        &self,
        change_id: &str,
    ) -> Result<Option<GovernanceChangeRow>, StoreError> {
        require_non_empty("change_id", change_id)?;
        let row = sqlx::query(
            "SELECT change_id, kind, approval_mode, proposal_payload_jcs, proposal_hash_hex, \
                    apply_payload_json, status, initiator_approver_id, initiator_cred_id, \
                    initiator_proof_json, initiator_people_count, confirm_after_utc, \
                    expires_at_utc, created_at_utc, resolved_at_utc, resolved_by, \
                    confirmer_approver_id, confirmer_cred_id, confirmer_proof_json, \
                    alert_status_json, seal \
             FROM ads_governance_changes WHERE change_id = ?1",
        )
        .bind(change_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_governance_change_row).transpose()
    }

    /// Lists governance changes ordered newest first, optionally filtered by status and limit.
    pub async fn list_governance_changes(
        &self,
        status: Option<GovernanceChangeStatus>,
        limit: Option<u32>,
    ) -> Result<Vec<GovernanceChangeRow>, StoreError> {
        let status_str = status.map(GovernanceChangeStatus::as_str);
        let limit_i64 = limit.map(i64::from).unwrap_or(200);
        let rows = sqlx::query(
            "SELECT change_id, kind, approval_mode, proposal_payload_jcs, proposal_hash_hex, \
                    apply_payload_json, status, initiator_approver_id, initiator_cred_id, \
                    initiator_proof_json, initiator_people_count, confirm_after_utc, \
                    expires_at_utc, created_at_utc, resolved_at_utc, resolved_by, \
                    confirmer_approver_id, confirmer_cred_id, confirmer_proof_json, \
                    alert_status_json, seal \
             FROM ads_governance_changes \
             WHERE (?1 IS NULL OR status = ?1) \
             ORDER BY created_at_utc DESC, change_id DESC \
             LIMIT ?2",
        )
        .bind(status_str)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_governance_change_row).collect()
    }

    /// Marks every `PENDING` governance change with `expires_at_utc <= now` as `EXPIRED`.
    pub async fn expire_pending_governance_changes(
        &self,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        let now_str = format_rfc3339_nanos(now);
        let mut tx = self.begin_immediate_changes().await?;
        let pending: Vec<(String, String)> = sqlx::query_as(
            "SELECT change_id, expires_at_utc FROM ads_governance_changes WHERE status = 'PENDING'",
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut expired = 0_u64;
        for (change_id, expires_raw) in pending {
            if parse_rfc3339_utc(&expires_raw)? <= now {
                expired += sqlx::query(
                    "UPDATE ads_governance_changes \
                     SET status = 'EXPIRED', resolved_at_utc = ?2, resolved_by = 'system:expired' \
                     WHERE change_id = ?1 AND status = 'PENDING'",
                )
                .bind(&change_id)
                .bind(&now_str)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            }
        }
        tx.commit().await?;
        Ok(expired)
    }

    /// Atomically transitions a `PENDING` governance change to `CANCELLED` (or `EXPIRED` if lapsed).
    pub async fn cancel_governance_change(
        &self,
        change_id: &str,
        cancelled_by: &str,
        now: DateTime<Utc>,
    ) -> Result<CancelGovernanceOutcome, StoreError> {
        require_non_empty("change_id", change_id)?;
        require_non_empty("cancelled_by", cancelled_by)?;
        let now_str = format_rfc3339_nanos(now);

        let mut tx = self.begin_immediate_changes().await?;
        let Some(raw) = sqlx::query(
            "SELECT status, expires_at_utc FROM ads_governance_changes WHERE change_id = ?1",
        )
        .bind(change_id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.commit().await?;
            return Ok(CancelGovernanceOutcome::NotFound);
        };

        let status_raw: String = raw.try_get("status")?;
        let status = GovernanceChangeStatus::from_str_strict(&status_raw).ok_or_else(|| {
            StoreError::CorruptData(format!("unknown governance change status `{status_raw}`"))
        })?;
        if status != GovernanceChangeStatus::Pending {
            tx.commit().await?;
            return Ok(CancelGovernanceOutcome::AlreadyResolved(status));
        }

        let expires_raw: String = raw.try_get("expires_at_utc")?;
        if parse_rfc3339_utc(&expires_raw)? <= now {
            sqlx::query(
                "UPDATE ads_governance_changes \
                 SET status = 'EXPIRED', resolved_at_utc = ?2, resolved_by = 'system:expired' \
                 WHERE change_id = ?1 AND status = 'PENDING'",
            )
            .bind(change_id)
            .bind(&now_str)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(CancelGovernanceOutcome::Expired);
        }

        let changed = sqlx::query(
            "UPDATE ads_governance_changes \
             SET status = 'CANCELLED', resolved_at_utc = ?2, resolved_by = ?3 \
             WHERE change_id = ?1 AND status = 'PENDING'",
        )
        .bind(change_id)
        .bind(&now_str)
        .bind(cancelled_by)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        if changed == 1 {
            Ok(CancelGovernanceOutcome::Cancelled)
        } else {
            Ok(CancelGovernanceOutcome::AlreadyResolved(
                GovernanceChangeStatus::Cancelled,
            ))
        }
    }

    /// Atomically verifies the live set of active hardware keys inside a `BEGIN IMMEDIATE`
    /// transaction, invokes `authorize_in_tx` to re-check seals and the active distinct-people
    /// count, applies the database effect (key insert, key revoke, or sealed config baseline
    /// update), and marks the governance change `APPLIED`.
    pub async fn confirm_and_apply_governance_change<F>(
        &self,
        meta: &ConfirmGovernanceMeta,
        now: DateTime<Utc>,
        authorize_in_tx: F,
    ) -> Result<ApplyGovernanceOutcome, StoreError>
    where
        F: FnOnce(
            &GovernanceChangeRow,
            &[Fido2CredentialRecord],
            &str,
        ) -> Result<GovernanceApplyEffect, String>,
    {
        require_non_empty("change_id", &meta.change_id)?;
        require_non_empty("confirmer_approver_id", &meta.confirmer_approver_id)?;
        require_non_empty("confirmer_cred_id", &meta.confirmer_cred_id)?;
        require_non_empty("confirmer_proof_json", &meta.confirmer_proof_json)?;
        require_non_empty("resolved_by", &meta.resolved_by)?;
        let now_str = format_rfc3339_nanos(now);

        let mut tx = self.begin_immediate_changes().await?;
        let Some(raw) = sqlx::query(
            "SELECT change_id, kind, approval_mode, proposal_payload_jcs, proposal_hash_hex, \
                    apply_payload_json, status, initiator_approver_id, initiator_cred_id, \
                    initiator_proof_json, initiator_people_count, confirm_after_utc, \
                    expires_at_utc, created_at_utc, resolved_at_utc, resolved_by, \
                    confirmer_approver_id, confirmer_cred_id, confirmer_proof_json, \
                    alert_status_json, seal \
             FROM ads_governance_changes WHERE change_id = ?1",
        )
        .bind(&meta.change_id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.commit().await?;
            return Ok(ApplyGovernanceOutcome::NotFound);
        };

        let mut row = decode_governance_change_row(&raw)?;
        if row.status != GovernanceChangeStatus::Pending {
            tx.commit().await?;
            return Ok(ApplyGovernanceOutcome::AlreadyResolved(row.status));
        }

        if parse_rfc3339_utc(&row.expires_at_utc)? <= now {
            sqlx::query(
                "UPDATE ads_governance_changes \
                 SET status = 'EXPIRED', resolved_at_utc = ?2, resolved_by = 'system:expired' \
                 WHERE change_id = ?1 AND status = 'PENDING'",
            )
            .bind(&meta.change_id)
            .bind(&now_str)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(ApplyGovernanceOutcome::Expired);
        }

        // Read all currently active hardware keys inside this BEGIN IMMEDIATE transaction so the
        // distinct people count cannot race with concurrent key enrolments or revocations.
        let cred_rows = sqlx::query(
            "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                    p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
             FROM fido2_credentials \
             WHERE revoked_at_utc IS NULL \
             ORDER BY created_at_utc ASC, credential_id_b64url ASC",
        )
        .fetch_all(&mut *tx)
        .await?;
        let active_creds: Vec<Fido2CredentialRecord> = cred_rows
            .iter()
            .map(decode_fido2_row)
            .collect::<Result<_, _>>()?;

        let effect = match authorize_in_tx(&row, &active_creds, &now_str) {
            Ok(effect) => effect,
            Err(reason) => {
                tx.rollback().await?;
                return Ok(ApplyGovernanceOutcome::Denied(reason));
            }
        };

        match effect {
            GovernanceApplyEffect::InsertCredential(record) => {
                validate_new_credential(&record)?;
                let exists: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM fido2_credentials WHERE credential_id_b64url = ?1",
                )
                .bind(&record.credential_id_b64url)
                .fetch_one(&mut *tx)
                .await?;
                if exists > 0 {
                    tx.rollback().await?;
                    return Ok(ApplyGovernanceOutcome::Denied(
                        "hardware credential ID is already registered".to_owned(),
                    ));
                }
                sqlx::query(
                    "INSERT INTO fido2_credentials ( \
                         credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                         p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8)",
                )
                .bind(&record.credential_id_b64url)
                .bind(&record.approver_id)
                .bind(&record.aaguid)
                .bind(&record.attested_passkey_json)
                .bind(&record.p256_pubkey_sec1_hex)
                .bind(i64::from(record.sign_count))
                .bind(&record.seal)
                .bind(&record.created_at_utc)
                .execute(&mut *tx)
                .await?;
            }
            GovernanceApplyEffect::RevokeCredential {
                credential_id_b64url,
                revoked_at_utc,
                revoked_seal,
            } => {
                require_non_empty("credential_id_b64url", &credential_id_b64url)?;
                require_non_empty("revoked_at_utc", &revoked_at_utc)?;
                parse_rfc3339_utc(&revoked_at_utc)?;
                require_non_empty("revoked_seal", &revoked_seal)?;
                let revoked = sqlx::query(
                    "UPDATE fido2_credentials \
                     SET revoked_at_utc = ?2, seal = ?3 \
                     WHERE credential_id_b64url = ?1 AND revoked_at_utc IS NULL",
                )
                .bind(&credential_id_b64url)
                .bind(&revoked_at_utc)
                .bind(&revoked_seal)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if revoked != 1 {
                    tx.rollback().await?;
                    return Ok(ApplyGovernanceOutcome::Denied(
                        "target hardware key not found or already revoked".to_owned(),
                    ));
                }
            }
            GovernanceApplyEffect::UpdateConfigBaseline(baseline) => {
                validate_config_baseline_row(&baseline)?;
                sqlx::query(
                    "INSERT INTO ads_config_baseline ( \
                         id, config_snapshot_jcs, config_snapshot_sha256, attestation_ca_sha256, \
                         accepted_at_utc, accepted_by, change_id, seal \
                     ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT(id) DO UPDATE SET \
                         config_snapshot_jcs = excluded.config_snapshot_jcs, \
                         config_snapshot_sha256 = excluded.config_snapshot_sha256, \
                         attestation_ca_sha256 = excluded.attestation_ca_sha256, \
                         accepted_at_utc = excluded.accepted_at_utc, \
                         accepted_by = excluded.accepted_by, \
                         change_id = excluded.change_id, \
                         seal = excluded.seal",
                )
                .bind(&baseline.config_snapshot_jcs)
                .bind(&baseline.config_snapshot_sha256)
                .bind(&baseline.attestation_ca_sha256)
                .bind(&baseline.accepted_at_utc)
                .bind(&baseline.accepted_by)
                .bind(&baseline.change_id)
                .bind(&baseline.seal)
                .execute(&mut *tx)
                .await?;
            }
            GovernanceApplyEffect::MarkAppliedOnly => {}
        }

        let updated = sqlx::query(
            "UPDATE ads_governance_changes \
             SET status = 'APPLIED', \
                 resolved_at_utc = ?2, \
                 resolved_by = ?3, \
                 confirmer_approver_id = ?4, \
                 confirmer_cred_id = ?5, \
                 confirmer_proof_json = ?6 \
             WHERE change_id = ?1 AND status = 'PENDING'",
        )
        .bind(&meta.change_id)
        .bind(&now_str)
        .bind(&meta.resolved_by)
        .bind(&meta.confirmer_approver_id)
        .bind(&meta.confirmer_cred_id)
        .bind(&meta.confirmer_proof_json)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if updated != 1 {
            tx.rollback().await?;
            return Ok(ApplyGovernanceOutcome::AlreadyResolved(
                GovernanceChangeStatus::Applied,
            ));
        }

        tx.commit().await?;

        row.status = GovernanceChangeStatus::Applied;
        row.resolved_at_utc = Some(now_str);
        row.resolved_by = Some(meta.resolved_by.clone());
        row.confirmer_approver_id = Some(meta.confirmer_approver_id.clone());
        row.confirmer_cred_id = Some(meta.confirmer_cred_id.clone());
        row.confirmer_proof_json = Some(meta.confirmer_proof_json.clone());
        Ok(ApplyGovernanceOutcome::Applied(Box::new(row)))
    }

    // -----------------------------------------------------------------------
    // Sealed `icy.toml` configuration baseline (`ads_config_baseline`)
    // -----------------------------------------------------------------------

    /// Loads the singleton sealed `[amazon_ads]` configuration baseline, if present.
    pub async fn get_ads_config_baseline(&self) -> Result<Option<ConfigBaselineRow>, StoreError> {
        let row = sqlx::query(
            "SELECT config_snapshot_jcs, config_snapshot_sha256, attestation_ca_sha256, \
                    accepted_at_utc, accepted_by, change_id, seal \
             FROM ads_config_baseline WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_config_baseline_row).transpose()
    }

    /// Replaces the singleton sealed `[amazon_ads]` configuration baseline atomically.
    pub async fn upsert_ads_config_baseline(
        &self,
        row: &ConfigBaselineRow,
    ) -> Result<(), StoreError> {
        validate_config_baseline_row(row)?;
        let mut tx = self.begin_immediate_changes().await?;
        sqlx::query(
            "INSERT INTO ads_config_baseline ( \
                 id, config_snapshot_jcs, config_snapshot_sha256, attestation_ca_sha256, \
                 accepted_at_utc, accepted_by, change_id, seal \
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(id) DO UPDATE SET \
                 config_snapshot_jcs = excluded.config_snapshot_jcs, \
                 config_snapshot_sha256 = excluded.config_snapshot_sha256, \
                 attestation_ca_sha256 = excluded.attestation_ca_sha256, \
                 accepted_at_utc = excluded.accepted_at_utc, \
                 accepted_by = excluded.accepted_by, \
                 change_id = excluded.change_id, \
                 seal = excluded.seal",
        )
        .bind(&row.config_snapshot_jcs)
        .bind(&row.config_snapshot_sha256)
        .bind(&row.attestation_ca_sha256)
        .bind(&row.accepted_at_utc)
        .bind(&row.accepted_by)
        .bind(&row.change_id)
        .bind(&row.seal)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Atomically accepts and seals the initial `[amazon_ads]` baseline ONLY when zero active
    /// FIDO2 keys exist (first setup). Returns `Ok(true)` if written, `Ok(false)` if active keys
    /// are already enrolled.
    pub async fn upsert_ads_config_baseline_if_no_active_keys(
        &self,
        row: &ConfigBaselineRow,
    ) -> Result<bool, StoreError> {
        validate_config_baseline_row(row)?;
        let mut tx = self.begin_immediate_changes().await?;
        let active_keys: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM fido2_credentials WHERE revoked_at_utc IS NULL",
        )
        .fetch_one(&mut *tx)
        .await?;
        if active_keys > 0 {
            tx.commit().await?;
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO ads_config_baseline ( \
                 id, config_snapshot_jcs, config_snapshot_sha256, attestation_ca_sha256, \
                 accepted_at_utc, accepted_by, change_id, seal \
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(id) DO UPDATE SET \
                 config_snapshot_jcs = excluded.config_snapshot_jcs, \
                 config_snapshot_sha256 = excluded.config_snapshot_sha256, \
                 attestation_ca_sha256 = excluded.attestation_ca_sha256, \
                 accepted_at_utc = excluded.accepted_at_utc, \
                 accepted_by = excluded.accepted_by, \
                 change_id = excluded.change_id, \
                 seal = excluded.seal",
        )
        .bind(&row.config_snapshot_jcs)
        .bind(&row.config_snapshot_sha256)
        .bind(&row.attestation_ca_sha256)
        .bind(&row.accepted_at_utc)
        .bind(&row.accepted_by)
        .bind(&row.change_id)
        .bind(&row.seal)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use chrono::{Duration, SecondsFormat, TimeZone, Utc};
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use tempfile::tempdir;

    use super::*;

    fn sample_hex64(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn sample_p256_hex(byte: u8) -> String {
        let mut out = String::from("04");
        out.push_str(&hex::encode([byte; 64]));
        out
    }

    fn sample_cred(cred_id: &str, approver_id: &str, now: DateTime<Utc>) -> Fido2CredentialRecord {
        Fido2CredentialRecord {
            credential_id_b64url: cred_id.to_owned(),
            approver_id: approver_id.to_owned(),
            aaguid: "2fc0579f-8113-47ea-b116-bb5a8db9202a".to_owned(),
            attested_passkey_json: "{}".to_owned(),
            p256_pubkey_sec1_hex: sample_p256_hex(0x22),
            sign_count: 1,
            seal: sample_hex64(0x33),
            revoked_at_utc: None,
            created_at_utc: now.to_rfc3339_opts(SecondsFormat::Secs, true),
        }
    }

    fn sample_change(
        change_id: &str,
        kind: GovernanceChangeKind,
        mode: GovernanceApprovalMode,
        initiator: &str,
        initiator_cred: &str,
        now: DateTime<Utc>,
    ) -> GovernanceChangeRow {
        let confirm_after = match mode {
            GovernanceApprovalMode::Timelock24h => {
                Some((now + Duration::hours(24)).to_rfc3339_opts(SecondsFormat::Secs, true))
            }
            GovernanceApprovalMode::TwoPeople => None,
        };
        let expires = match mode {
            GovernanceApprovalMode::Timelock24h => now + Duration::hours(24) + Duration::days(7),
            GovernanceApprovalMode::TwoPeople => now + Duration::days(7),
        };
        GovernanceChangeRow {
            change_id: change_id.to_owned(),
            kind,
            approval_mode: mode,
            proposal_payload_jcs: r#"{"kind":"key_revoke"}"#.to_owned(),
            proposal_hash_hex: sample_hex64(0x44),
            apply_payload_json: None,
            status: GovernanceChangeStatus::Pending,
            initiator_approver_id: initiator.to_owned(),
            initiator_cred_id: initiator_cred.to_owned(),
            initiator_proof_json: "{}".to_owned(),
            initiator_people_count: 1,
            confirm_after_utc: confirm_after,
            expires_at_utc: expires.to_rfc3339_opts(SecondsFormat::Secs, true),
            created_at_utc: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            resolved_at_utc: None,
            resolved_by: None,
            confirmer_approver_id: None,
            confirmer_cred_id: None,
            confirmer_proof_json: None,
            alert_status_json: "{}".to_owned(),
            seal: sample_hex64(0x55),
        }
    }

    #[tokio::test]
    async fn upgrade_from_0014_and_0015_migrates_0016_and_passes_shape() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("upgrade.db");

        // Build a DB stopping at migration 0014.
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .expect("connect");

        let migrator = sqlx::migrate!("./migrations");
        let mut upto_14 = migrator.migrations.to_vec();
        upto_14.retain(|m| m.version <= 14);
        let partial = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(upto_14),
            ..migrator
        };
        partial.run(&pool).await.expect("run 0001..0014");
        pool.close().await;

        // Opening through SqliteStore runs 0015 and 0016 and must match expected shape!
        let store = SqliteStore::open(&db_path).await.expect("upgrade to 0016");
        let expected = crate::shape::Shape::expected().await.expect("expected");
        let found = {
            let mut conn = store.pool().acquire().await.expect("conn");
            crate::shape::Shape::read(&mut conn).await.expect("read")
        };
        let diffs = expected.differences(&found);
        assert!(diffs.changed.is_empty(), "changed: {:?}", diffs.changed);
        assert!(diffs.missing.is_empty(), "missing: {:?}", diffs.missing);
        store.close().await;
    }

    #[tokio::test]
    async fn change_nonce_is_single_use_under_concurrency_and_trigger_blocks_reuse() {
        let dir = tempdir().expect("tempdir");
        let store = SqliteStore::open(dir.path().join("nonces.db"))
            .await
            .expect("open");
        let now = Utc.with_ymd_and_hms(2026, 12, 27, 4, 0, 0).unwrap();

        let nonce = ChangeNonceRow {
            nonce_b64url: "nonce-concurrent-1".to_owned(),
            purpose: ChangeNoncePurpose::ChangeApprove,
            proposal_hash_hex: sample_hex64(0x11),
            change_id: None,
            approver_id: "alice".to_owned(),
            created_at_utc: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at_utc: (now + Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true),
            used_at_utc: None,
        };
        store
            .insert_ads_change_nonce(&nonce)
            .await
            .expect("insert nonce");

        let shared = Arc::new(store);
        let mut handles = Vec::new();
        for _ in 0..20 {
            let s = Arc::clone(&shared);
            handles.push(tokio::spawn(async move {
                s.take_ads_change_nonce("nonce-concurrent-1", now)
                    .await
                    .expect("take")
                    .is_some()
            }));
        }
        let mut winners = 0usize;
        for h in handles {
            if h.await.expect("join") {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one concurrent taker may win a nonce");

        // Trigger forbids un-burning a used nonce.
        let trigger_err =
            sqlx::query("UPDATE ads_change_nonces SET used_at_utc = NULL WHERE nonce_b64url = ?1")
                .bind("nonce-concurrent-1")
                .execute(shared.pool())
                .await;
        assert!(trigger_err.is_err());
    }

    #[tokio::test]
    async fn concurrent_confirm_has_single_winner_and_immutable_triggers_hold() {
        let dir = tempdir().expect("tempdir");
        let store = SqliteStore::open(dir.path().join("changes.db"))
            .await
            .expect("open");
        let now = Utc.with_ymd_and_hms(2026, 12, 27, 4, 0, 0).unwrap();

        let alice = sample_cred("cred-alice", "alice", now);
        let bob = sample_cred("cred-bob", "bob", now);
        store.insert_fido2_credential(&alice).await.expect("alice");
        store.insert_fido2_credential(&bob).await.expect("bob");

        let row = sample_change(
            "chg-1",
            GovernanceChangeKind::KeyRevoke,
            GovernanceApprovalMode::TwoPeople,
            "alice",
            "cred-alice",
            now,
        );
        store.insert_governance_change(&row).await.expect("insert");

        // Trigger forbids editing immutable fields (like confirm_after_utc or initiator_approver_id).
        assert!(
            sqlx::query(
                "UPDATE ads_governance_changes SET initiator_approver_id = 'eve' WHERE change_id = 'chg-1'",
            )
            .execute(store.pool())
            .await
            .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM ads_governance_changes WHERE change_id = 'chg-1'")
                .execute(store.pool())
                .await
                .is_err()
        );

        let shared = Arc::new(store);
        let mut handles = Vec::new();
        for i in 0..12 {
            let s = Arc::clone(&shared);
            handles.push(tokio::spawn(async move {
                let meta = ConfirmGovernanceMeta {
                    change_id: "chg-1".to_owned(),
                    confirmer_approver_id: "bob".to_owned(),
                    confirmer_cred_id: "cred-bob".to_owned(),
                    confirmer_proof_json: format!(r#"{{"attempt":{i}}}"#),
                    resolved_by: "applied:bob".to_owned(),
                };
                s.confirm_and_apply_governance_change(
                    &meta,
                    now + Duration::seconds(5),
                    |r, creds, now_str| {
                        let people: BTreeSet<&str> =
                            creds.iter().map(|c| c.approver_id.as_str()).collect();
                        assert_eq!(people.len(), 2);
                        assert_eq!(r.change_id, "chg-1");
                        Ok(GovernanceApplyEffect::RevokeCredential {
                            credential_id_b64url: "cred-bob".to_owned(),
                            revoked_at_utc: now_str.to_owned(),
                            revoked_seal: "f".repeat(64),
                        })
                    },
                )
                .await
                .expect("confirm")
            }));
        }

        let mut applied = 0usize;
        for h in handles {
            if matches!(h.await.expect("join"), ApplyGovernanceOutcome::Applied(_)) {
                applied += 1;
            }
        }
        assert_eq!(applied, 1, "concurrent confirm must apply exactly once");

        // Trigger forbids modifying a resolved row.
        assert!(
            sqlx::query(
                "UPDATE ads_governance_changes SET status = 'PENDING' WHERE change_id = 'chg-1'",
            )
            .execute(shared.pool())
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn baseline_first_setup_helper_refuses_when_keys_already_enrolled() {
        let store = SqliteStore::open_in_memory().await.expect("open");
        let now = Utc.with_ymd_and_hms(2026, 12, 27, 4, 0, 0).unwrap();
        let baseline = ConfigBaselineRow {
            config_snapshot_jcs: r#"{"stage_ttl_secs":86400}"#.to_owned(),
            config_snapshot_sha256: sample_hex64(0x10),
            attestation_ca_sha256: None,
            accepted_at_utc: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            accepted_by: "first_setup".to_owned(),
            change_id: None,
            seal: sample_hex64(0x20),
        };
        assert!(
            store
                .upsert_ads_config_baseline_if_no_active_keys(&baseline)
                .await
                .expect("first setup")
        );

        store
            .insert_fido2_credential(&sample_cred("cred-alice", "alice", now))
            .await
            .expect("insert key");

        let looser = ConfigBaselineRow {
            config_snapshot_jcs: r#"{"stage_ttl_secs":99999}"#.to_owned(),
            config_snapshot_sha256: sample_hex64(0x11),
            ..baseline
        };
        assert!(
            !store
                .upsert_ads_config_baseline_if_no_active_keys(&looser)
                .await
                .expect("must not overwrite when keys exist")
        );
        let stored = store
            .get_ads_config_baseline()
            .await
            .expect("get")
            .expect("present");
        assert_eq!(stored.config_snapshot_sha256, sample_hex64(0x10));
    }
}
