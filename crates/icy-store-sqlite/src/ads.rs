//! Amazon Ads guard persistence: runtime freeze state, staged outbox, mutation attempts,
//! 24-hour ledger, TOTP replay/lockout state, sealed FIDO2 credentials, issued nonces,
//! and append-only spend receipts.

use std::collections::BTreeMap;

#[path = "ads_limits.rs"]
pub mod limits;

pub use limits::{
    AttemptLimitRejection, AttemptRateLimits, AutoAttemptRecordOutcome, TransactionalLedgerSnapshot,
};

use chrono::{DateTime, Duration, Utc};
use icy_guard::{
    AdsEntityType, ApprovalRecord, AttemptStatus, Fido2CredentialRecord, IssuedNonceRecord,
    MutationAttemptRow, NoncePurpose, PolicyTier, ReceiptSignature, RuntimeFreezeState,
    SignedSpendReceipt, SpendReceiptPayload, SpendReceiptRow, StageOutboxRow, StageStatus,
    TOTP_LOCKOUT_THRESHOLD, TOTP_LOCKOUT_WINDOW_SECS, UpstreamWriteOutcome, canonical_jcs_bytes,
    compute_stage_challenge_sha256, sha256_hex,
};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, Sqlite, SqliteConnection, Transaction};

use crate::codec::{format_rfc3339_nanos, parse_rfc3339_utc, require_non_empty};
use crate::{SqliteStore, StoreError};

/// Maximum retries on transient `SQLITE_BUSY` before starting a `BEGIN IMMEDIATE` transaction.
const BEGIN_IMMEDIATE_MAX_RETRIES: u32 = 25;

/// Optional filters for [`SqliteStore::list_stage_outbox`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageListFilter {
    /// Filter by lifecycle status.
    pub status: Option<StageStatus>,
    /// Filter by pinned Amazon Ads profile ID.
    pub pinned_profile_id: Option<String>,
    /// Filter by agent principal ID.
    pub principal_id: Option<String>,
    /// Maximum number of rows to return (`None` returns all matching rows).
    pub limit: Option<u32>,
}

/// Outcome of rejecting a pending `stage_outbox` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageTransitionOutcome {
    /// Row transitioned from `PENDING` to `REJECTED`.
    Transitioned,
    /// No `stage_outbox` row exists with this `stage_id`.
    NotFound,
    /// Row had already passed `expires_at_utc` (marked `EXPIRED`).
    Expired,
    /// Row was already in a non-`PENDING` state.
    AlreadyResolved(StageStatus),
}

/// Outcome of atomically claiming a `PENDING` stage row and recording an `IN_FLIGHT` attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StageClaimOutcome {
    /// Claim succeeded: `stage_outbox` is now `APPROVED` and the `IN_FLIGHT` attempt is committed.
    Claimed(Box<StageOutboxRow>),
    /// No `stage_outbox` row exists with this `stage_id`.
    NotFound,
    /// Row was already past `expires_at_utc` at claim time (marked `EXPIRED`).
    Expired,
    /// Active policy bundle or schema hash no longer matches the staged row's hashes.
    PolicyBundleChanged,
    /// Row was already claimed or resolved by another caller.
    AlreadyResolved(StageStatus),
    /// A whole-account, per-entity, or policy 24-hour limit was exceeded inside `BEGIN IMMEDIATE`;
    /// the stage row stays `PENDING`.
    LimitExceeded(AttemptLimitRejection),
}

/// Outcome of atomically checking TOTP lockout and consuming a 30-second window inside
/// `BEGIN IMMEDIATE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpWindowConsumeOutcome {
    /// Approver was not locked out and the `(approver_id, totp_window_unix)` pair was newly recorded.
    Consumed,
    /// The `(approver_id, totp_window_unix)` pair had already been consumed.
    WindowAlreadyUsed,
    /// Approver had already reached [`TOTP_LOCKOUT_THRESHOLD`] failures inside the lockout window.
    LockedOut {
        /// Number of recent failures observed inside the transaction.
        failures: u32,
    },
}

/// Outcome of atomically consuming a single-use server nonce from `ads_issued_nonces`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NonceConsumeOutcome {
    /// Nonce matched purpose, subject, and approver, was unexpired, and is now marked used.
    Consumed(IssuedNonceRecord),
    /// No nonce exists with this value.
    NotFound,
    /// Nonce was already consumed.
    AlreadyUsed,
    /// Nonce expired at or before `now`.
    Expired,
    /// Nonce exists and is unused/unexpired, but purpose, subject, or approver did not match.
    BindingMismatch,
}

/// Input row for [`SqliteStore::insert_mutation_ledger_entry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutationLedgerEntry {
    /// Pinned Amazon Ads profile ID.
    pub profile_id: String,
    /// Entity kind (`campaign` or `target`).
    pub entity_type: AdsEntityType,
    /// Campaign ID or target ID.
    pub entity_id: String,
    /// Real Amazon Ads MCP tool name.
    pub tool_name: String,
    /// Signed basis-point delta (`1500` = +15.00%).
    pub delta_bps: i64,
    /// Signed monetary change in cents (`> 0` for increases, `< 0` for decreases, `0` for no-op).
    pub delta_cents: i64,
    /// UTC RFC 3339 execution timestamp.
    pub executed_at_utc: String,
    /// Optional associated `mutation_attempts.attempt_id`.
    pub attempt_id: Option<String>,
}

/// Result of finalizing an `IN_FLIGHT` mutation attempt without a spend receipt (`NotSent`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedAttempt {
    /// Finalized attempt identifier.
    pub attempt_id: String,
    /// Associated `stage_id`, if this was a staged approval execution.
    pub stage_id: Option<String>,
    /// Final status recorded in `mutation_attempts`.
    pub attempt_status: AttemptStatus,
    /// Whether an entry was written to `mutation_ledger_24h`.
    pub ledger_recorded: bool,
}

/// Result of atomically finalizing an `IN_FLIGHT` mutation attempt together with a spend receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedAttemptWithReceipt {
    /// Attempt finalization summary.
    pub attempt: FinalizedAttempt,
    /// Persisted `spend_receipts` row (including assigned `seq` and `prev_receipt_sha256`).
    pub receipt_row: SpendReceiptRow,
    /// Signed spend receipt written to `spend_receipts`.
    pub signed_receipt: SignedSpendReceipt,
}

/// Pending mid-flight items discovered on startup that must be recovered to `UNKNOWN`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupRecoveryItems {
    /// Automatic and staged attempts left in `IN_FLIGHT`, oldest first.
    pub in_flight_attempts: Vec<MutationAttemptRow>,
    /// Any `APPROVED` `stage_outbox` rows lacking a `mutation_attempts` row, oldest first.
    pub orphaned_approved_stages: Vec<StageOutboxRow>,
}

/// Optional filters for [`SqliteStore::export_spend_receipts`] and
/// [`SqliteStore::export_spend_receipts_ndjson`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpendReceiptExportFilter {
    /// Export receipts for only this `pinned_profile_id`.
    pub pinned_profile_id: Option<String>,
    /// Include only receipts with `created_at_utc >= since`.
    pub since: Option<DateTime<Utc>>,
    /// Include only receipts with `created_at_utc <= until`.
    pub until: Option<DateTime<Utc>>,
    /// Include only receipts with `seq > after_seq`.
    pub after_seq: Option<i64>,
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

fn validate_p256_pubkey_sec1_hex(value: &str) -> Result<(), StoreError> {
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

fn decode_stage_row(row: &SqliteRow) -> Result<StageOutboxRow, StoreError> {
    let status_raw: String = row.try_get("status")?;
    let status = StageStatus::from_str_strict(&status_raw).ok_or_else(|| {
        StoreError::CorruptData(format!("unknown stage_outbox status `{status_raw}`"))
    })?;

    let created_at_utc: String = row.try_get("created_at_utc")?;
    let expires_at_utc: String = row.try_get("expires_at_utc")?;
    let resolved_at_utc: Option<String> = row.try_get("resolved_at_utc")?;

    parse_rfc3339_utc(&created_at_utc)?;
    parse_rfc3339_utc(&expires_at_utc)?;
    if let Some(ts) = resolved_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }

    let staged_current_amount_cents: i64 = row.try_get("staged_current_amount_cents")?;
    let staged_highest_bid_cents: Option<i64> = row.try_get("staged_highest_bid_cents")?;
    let staged_rule_budget_cents: Option<i64> = row.try_get("staged_rule_budget_cents")?;
    if staged_current_amount_cents <= 0
        || staged_highest_bid_cents.is_some_and(|v| v <= 0)
        || staged_rule_budget_cents.is_some_and(|v| v <= 0)
    {
        return Err(StoreError::CorruptData(
            "stage_outbox persisted staged amount must be strictly positive".to_owned(),
        ));
    }

    Ok(StageOutboxRow {
        stage_id: row.try_get("stage_id")?,
        principal_id: row.try_get("principal_id")?,
        agent_group: row.try_get("agent_group")?,
        pinned_profile_id: row.try_get("pinned_profile_id")?,
        sealed_handle_id: row.try_get("sealed_handle_id")?,
        mcp_server: row.try_get("mcp_server")?,
        tool_name: row.try_get("tool_name")?,
        header_profile_id: row.try_get("header_profile_id")?,
        canonical_args_json: row.try_get("canonical_args_json")?,
        canonical_args_sha256: row.try_get("canonical_args_sha256")?,
        policy_bundle_sha256: row.try_get("policy_bundle_sha256")?,
        schema_sha256: row.try_get("schema_sha256")?,
        matched_policy_ids_json: row.try_get("matched_policy_ids_json")?,
        challenge_sha256: row.try_get("challenge_sha256")?,
        staged_current_amount_cents,
        staged_highest_bid_cents,
        staged_rule_budget_cents,
        staged_bid_settings_json: row.try_get("staged_bid_settings_json")?,
        status,
        created_at_utc,
        expires_at_utc,
        resolved_at_utc,
        resolution_reason: row.try_get("resolution_reason")?,
    })
}

fn decode_attempt_row(row: &SqliteRow) -> Result<MutationAttemptRow, StoreError> {
    let tier_raw: String = row.try_get("tier")?;
    let tier = PolicyTier::from_str_strict(&tier_raw).ok_or_else(|| {
        StoreError::CorruptData(format!("unknown mutation_attempts tier `{tier_raw}`"))
    })?;

    let entity_type_raw: String = row.try_get("entity_type")?;
    let entity_type = AdsEntityType::from_str_strict(&entity_type_raw).ok_or_else(|| {
        StoreError::CorruptData(format!(
            "unknown mutation_attempts entity_type `{entity_type_raw}`"
        ))
    })?;

    let status_raw: String = row.try_get("status")?;
    let status = AttemptStatus::from_str_strict(&status_raw).ok_or_else(|| {
        StoreError::CorruptData(format!("unknown mutation_attempts status `{status_raw}`"))
    })?;

    let started_at_utc: String = row.try_get("started_at_utc")?;
    let finished_at_utc: Option<String> = row.try_get("finished_at_utc")?;
    parse_rfc3339_utc(&started_at_utc)?;
    if let Some(ts) = finished_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }

    Ok(MutationAttemptRow {
        attempt_id: row.try_get("attempt_id")?,
        stage_id: row.try_get("stage_id")?,
        tier,
        decision: row.try_get("decision")?,
        principal_id: row.try_get("principal_id")?,
        agent_group: row.try_get("agent_group")?,
        pinned_profile_id: row.try_get("pinned_profile_id")?,
        sealed_handle_id: row.try_get("sealed_handle_id")?,
        mcp_server: row.try_get("mcp_server")?,
        tool_name: row.try_get("tool_name")?,
        header_profile_id: row.try_get("header_profile_id")?,
        entity_type,
        entity_id: row.try_get("entity_id")?,
        delta_bps: row.try_get("delta_bps")?,
        delta_cents: row.try_get("delta_cents")?,
        canonical_args_json: row.try_get("canonical_args_json")?,
        canonical_args_sha256: row.try_get("canonical_args_sha256")?,
        policy_bundle_sha256: row.try_get("policy_bundle_sha256")?,
        schema_sha256: row.try_get("schema_sha256")?,
        matched_policy_ids_json: row.try_get("matched_policy_ids_json")?,
        preflight_context_json: row.try_get("preflight_context_json")?,
        approval_json: row.try_get("approval_json")?,
        status,
        started_at_utc,
        finished_at_utc,
        receipt_id: row.try_get("receipt_id")?,
    })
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

fn decode_nonce_row(row: &SqliteRow) -> Result<IssuedNonceRecord, StoreError> {
    let purpose_raw: String = row.try_get("purpose")?;
    let purpose = NoncePurpose::from_str_strict(&purpose_raw).ok_or_else(|| {
        StoreError::CorruptData(format!("unknown ads_issued_nonces purpose `{purpose_raw}`"))
    })?;

    let created_at_utc: String = row.try_get("created_at_utc")?;
    let expires_at_utc: String = row.try_get("expires_at_utc")?;
    let used_at_utc: Option<String> = row.try_get("used_at_utc")?;

    parse_rfc3339_utc(&created_at_utc)?;
    parse_rfc3339_utc(&expires_at_utc)?;
    if let Some(ts) = used_at_utc.as_deref() {
        parse_rfc3339_utc(ts)?;
    }

    Ok(IssuedNonceRecord {
        nonce_b64url: row.try_get("nonce_b64url")?,
        purpose,
        subject: row.try_get("subject")?,
        approver_id: row.try_get("approver_id")?,
        created_at_utc,
        expires_at_utc,
        used_at_utc,
    })
}

fn decode_receipt_row(row: &SqliteRow) -> Result<SpendReceiptRow, StoreError> {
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

/// Strictly decodes a persisted [`SpendReceiptRow`] into a [`SignedSpendReceipt`] and checks
/// that `payload_jcs` hashes to both `row.payload_sha256` and `signature.payload_sha256`.
pub fn decode_spend_receipt_row(row: &SpendReceiptRow) -> Result<SignedSpendReceipt, StoreError> {
    let payload: SpendReceiptPayload = serde_json::from_str(&row.payload_jcs).map_err(|e| {
        StoreError::CorruptData(format!(
            "invalid payload_jcs in spend_receipts seq={}: {e}",
            row.seq
        ))
    })?;
    let signature: ReceiptSignature = serde_json::from_str(&row.signature_json).map_err(|e| {
        StoreError::CorruptData(format!(
            "invalid signature_json in spend_receipts seq={}: {e}",
            row.seq
        ))
    })?;

    let computed = sha256_hex(row.payload_jcs.as_bytes());
    if row.payload_jcs.contains('\n') || row.payload_jcs.contains('\r') {
        return Err(StoreError::CorruptData(format!(
            "spend_receipts seq={} payload_jcs contains line breaks",
            row.seq
        )));
    }
    let recanon = canonical_jcs_bytes(&payload).map_err(|e| {
        StoreError::CorruptData(format!(
            "spend_receipts seq={} failed JCS recanonicalization: {e}",
            row.seq
        ))
    })?;
    if recanon.as_slice() != row.payload_jcs.as_bytes() {
        return Err(StoreError::CorruptData(format!(
            "spend_receipts seq={} payload_jcs is not canonical RFC 8785 JCS",
            row.seq
        )));
    }
    if computed != row.payload_sha256 || signature.payload_sha256 != row.payload_sha256 {
        return Err(StoreError::CorruptData(format!(
            "spend_receipts seq={} payload_sha256 mismatch",
            row.seq
        )));
    }
    if payload.receipt_id != row.receipt_id
        || payload.actor.pinned_profile_id != row.pinned_profile_id
        || payload.prev_receipt_sha256 != row.prev_receipt_sha256
    {
        return Err(StoreError::CorruptData(format!(
            "spend_receipts seq={} column metadata disagrees with payload_jcs",
            row.seq
        )));
    }

    Ok(SignedSpendReceipt { payload, signature })
}

fn validate_new_attempt(attempt: &MutationAttemptRow, is_stage: bool) -> Result<(), StoreError> {
    require_non_empty("attempt_id", &attempt.attempt_id)?;
    require_non_empty("principal_id", &attempt.principal_id)?;
    require_non_empty("agent_group", &attempt.agent_group)?;
    require_non_empty("pinned_profile_id", &attempt.pinned_profile_id)?;
    require_non_empty("sealed_handle_id", &attempt.sealed_handle_id)?;
    require_non_empty("mcp_server", &attempt.mcp_server)?;
    require_non_empty("tool_name", &attempt.tool_name)?;
    require_non_empty("header_profile_id", &attempt.header_profile_id)?;
    require_non_empty("entity_id", &attempt.entity_id)?;
    require_non_empty("canonical_args_json", &attempt.canonical_args_json)?;
    require_non_empty("canonical_args_sha256", &attempt.canonical_args_sha256)?;
    require_non_empty("policy_bundle_sha256", &attempt.policy_bundle_sha256)?;
    require_non_empty("schema_sha256", &attempt.schema_sha256)?;
    require_non_empty("matched_policy_ids_json", &attempt.matched_policy_ids_json)?;
    require_non_empty("preflight_context_json", &attempt.preflight_context_json)?;
    require_non_empty("started_at_utc", &attempt.started_at_utc)?;

    parse_rfc3339_utc(&attempt.started_at_utc)?;
    if (attempt.delta_bps > 0) != (attempt.delta_cents > 0)
        || (attempt.delta_bps < 0) != (attempt.delta_cents < 0)
    {
        return Err(StoreError::InvalidInput(format!(
            "mutation attempt delta_bps ({}) and delta_cents ({}) disagree on direction",
            attempt.delta_bps, attempt.delta_cents
        )));
    }
    if attempt.status != AttemptStatus::InFlight {
        return Err(StoreError::InvalidInput(
            "new mutation attempt must start in IN_FLIGHT status".to_owned(),
        ));
    }
    if attempt.finished_at_utc.is_some() || attempt.receipt_id.is_some() {
        return Err(StoreError::InvalidInput(
            "new IN_FLIGHT mutation attempt must not have finished_at_utc or receipt_id".to_owned(),
        ));
    }

    let _: Vec<String> = serde_json::from_str(&attempt.matched_policy_ids_json)?;
    let _: serde_json::Value = serde_json::from_str(&attempt.preflight_context_json)?;
    let _: serde_json::Value = serde_json::from_str(&attempt.canonical_args_json)?;

    if is_stage {
        if attempt.tier != PolicyTier::Stage || attempt.decision != "STAGE_APPROVED" {
            return Err(StoreError::InvalidInput(
                "staged attempt must have tier=stage and decision=STAGE_APPROVED".to_owned(),
            ));
        }
        let sid = attempt.stage_id.as_deref().ok_or_else(|| {
            StoreError::InvalidInput("staged attempt must specify stage_id".to_owned())
        })?;
        require_non_empty("stage_id", sid)?;
        let approval_raw = attempt.approval_json.as_deref().ok_or_else(|| {
            StoreError::InvalidInput("staged attempt must include approval_json".to_owned())
        })?;
        let _: ApprovalRecord = serde_json::from_str(approval_raw)?;
    } else {
        if attempt.tier != PolicyTier::Auto || attempt.decision != "AUTO_ALLOWED" {
            return Err(StoreError::InvalidInput(
                "automatic attempt must have tier=auto and decision=AUTO_ALLOWED".to_owned(),
            ));
        }
        if attempt.stage_id.is_some() || attempt.approval_json.is_some() {
            return Err(StoreError::InvalidInput(
                "automatic attempt must not set stage_id or approval_json".to_owned(),
            ));
        }
    }

    Ok(())
}

async fn insert_attempt_in_tx(
    conn: &mut SqliteConnection,
    attempt: &MutationAttemptRow,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO mutation_attempts ( \
             attempt_id, stage_id, tier, decision, principal_id, agent_group, \
             pinned_profile_id, sealed_handle_id, mcp_server, tool_name, header_profile_id, \
             entity_type, entity_id, delta_bps, delta_cents, canonical_args_json, \
             canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
             matched_policy_ids_json, preflight_context_json, approval_json, status, \
             started_at_utc, finished_at_utc, receipt_id \
         ) VALUES ( \
             ?1, ?2, ?3, ?4, ?5, ?6, \
             ?7, ?8, ?9, ?10, ?11, \
             ?12, ?13, ?14, ?15, ?16, \
             ?17, ?18, ?19, \
             ?20, ?21, ?22, ?23, \
             ?24, ?25, ?26 \
         )",
    )
    .bind(&attempt.attempt_id)
    .bind(&attempt.stage_id)
    .bind(attempt.tier.as_str())
    .bind(&attempt.decision)
    .bind(&attempt.principal_id)
    .bind(&attempt.agent_group)
    .bind(&attempt.pinned_profile_id)
    .bind(&attempt.sealed_handle_id)
    .bind(&attempt.mcp_server)
    .bind(&attempt.tool_name)
    .bind(&attempt.header_profile_id)
    .bind(attempt.entity_type.as_str())
    .bind(&attempt.entity_id)
    .bind(attempt.delta_bps)
    .bind(attempt.delta_cents)
    .bind(&attempt.canonical_args_json)
    .bind(&attempt.canonical_args_sha256)
    .bind(&attempt.policy_bundle_sha256)
    .bind(&attempt.schema_sha256)
    .bind(&attempt.matched_policy_ids_json)
    .bind(&attempt.preflight_context_json)
    .bind(&attempt.approval_json)
    .bind(attempt.status.as_str())
    .bind(&attempt.started_at_utc)
    .bind(&attempt.finished_at_utc)
    .bind(&attempt.receipt_id)
    .execute(conn)
    .await?;
    Ok(())
}

async fn insert_spend_receipt_in_tx<F, E>(
    conn: &mut SqliteConnection,
    pinned_profile_id: &str,
    build_signed_receipt: F,
) -> Result<(SpendReceiptRow, SignedSpendReceipt), E>
where
    F: FnOnce(Option<String>) -> Result<SignedSpendReceipt, E>,
    E: From<StoreError>,
{
    require_non_empty("pinned_profile_id", pinned_profile_id)?;

    let prev_receipt_sha256: Option<String> = sqlx::query_scalar(
        "SELECT payload_sha256 FROM spend_receipts \
         WHERE pinned_profile_id = ?1 \
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(pinned_profile_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(StoreError::from)?;

    let signed = build_signed_receipt(prev_receipt_sha256.clone())?;

    require_non_empty("receipt_id", &signed.payload.receipt_id)?;
    require_non_empty("signature.algorithm", &signed.signature.algorithm)?;
    require_non_empty(
        "signature.canonicalization",
        &signed.signature.canonicalization,
    )?;
    require_non_empty("signature.key_id", &signed.signature.key_id)?;
    require_non_empty(
        "signature.signature_b64url",
        &signed.signature.signature_b64url,
    )?;
    parse_rfc3339_utc(&signed.payload.timestamp_utc)?;

    if signed.payload.actor.pinned_profile_id != pinned_profile_id {
        return Err(StoreError::InvalidInput(format!(
            "spend receipt pinned_profile_id `{}` does not match target profile `{pinned_profile_id}`",
            signed.payload.actor.pinned_profile_id
        ))
        .into());
    }
    if signed.payload.prev_receipt_sha256 != prev_receipt_sha256 {
        return Err(StoreError::InvalidInput(
            "spend receipt prev_receipt_sha256 does not match current profile chain head"
                .to_owned(),
        )
        .into());
    }

    let jcs_bytes = canonical_jcs_bytes(&signed.payload).map_err(StoreError::from)?;
    let payload_jcs = String::from_utf8(jcs_bytes).map_err(|e| {
        StoreError::InvalidInput(format!("spend receipt JCS payload is not valid UTF-8: {e}"))
    })?;
    let computed_sha256 = sha256_hex(payload_jcs.as_bytes());
    if computed_sha256 != signed.signature.payload_sha256 {
        return Err(StoreError::InvalidInput(
            "spend receipt signature.payload_sha256 does not match SHA-256(JCS(payload))"
                .to_owned(),
        )
        .into());
    }

    let signature_json = serde_json::to_string(&signed.signature).map_err(StoreError::from)?;

    let inserted = sqlx::query(
        "INSERT INTO spend_receipts ( \
             receipt_id, pinned_profile_id, prev_receipt_sha256, \
             payload_sha256, payload_jcs, signature_json, created_at_utc \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(&signed.payload.receipt_id)
    .bind(pinned_profile_id)
    .bind(&prev_receipt_sha256)
    .bind(&computed_sha256)
    .bind(&payload_jcs)
    .bind(&signature_json)
    .bind(&signed.payload.timestamp_utc)
    .execute(&mut *conn)
    .await
    .map_err(StoreError::from)?;

    let row = SpendReceiptRow {
        seq: inserted.last_insert_rowid(),
        receipt_id: signed.payload.receipt_id.clone(),
        pinned_profile_id: pinned_profile_id.to_owned(),
        prev_receipt_sha256,
        payload_sha256: computed_sha256,
        payload_jcs,
        signature_json,
        created_at_utc: signed.payload.timestamp_utc.clone(),
    };

    Ok((row, signed))
}

fn validate_fido2_record(record: &Fido2CredentialRecord) -> Result<(), StoreError> {
    require_non_empty("credential_id_b64url", &record.credential_id_b64url)?;
    require_non_empty("approver_id", &record.approver_id)?;
    require_non_empty("aaguid", &record.aaguid)?;
    require_non_empty("attested_passkey_json", &record.attested_passkey_json)?;
    require_non_empty("seal", &record.seal)?;
    require_non_empty("created_at_utc", &record.created_at_utc)?;
    validate_p256_pubkey_sec1_hex(&record.p256_pubkey_sec1_hex)?;
    parse_rfc3339_utc(&record.created_at_utc)?;
    if record.revoked_at_utc.is_some() {
        return Err(StoreError::InvalidInput(
            "newly enrolled FIDO2 credential must not start revoked".to_owned(),
        ));
    }
    let _: serde_json::Value = serde_json::from_str(&record.attested_passkey_json)?;
    Ok(())
}

impl SqliteStore {
    /// Starts a `BEGIN IMMEDIATE` write transaction, retrying briefly on transient `SQLITE_BUSY`
    /// before any transaction state exists.
    async fn begin_immediate(&self) -> Result<Transaction<'_, Sqlite>, StoreError> {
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
    // Runtime freeze state (`runtime_state`)
    // -----------------------------------------------------------------------

    /// Reads the singleton `runtime_state` (`id = 1`) freeze row.
    ///
    /// Fails closed with [`StoreError::CorruptData`] if the row is missing or malformed.
    pub async fn get_ads_runtime_freeze(&self) -> Result<RuntimeFreezeState, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT global_freeze, updated_at_utc, updated_by \
             FROM runtime_state WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?
        else {
            return Err(StoreError::CorruptData(
                "runtime_state singleton row (id = 1) is missing".to_owned(),
            ));
        };

        let freeze_int: i64 = row.try_get("global_freeze")?;
        let global_freeze = match freeze_int {
            0 => false,
            1 => true,
            other => {
                return Err(StoreError::CorruptData(format!(
                    "invalid runtime_state.global_freeze value `{other}`"
                )));
            }
        };
        let updated_at_utc: String = row.try_get("updated_at_utc")?;
        let updated_by: String = row.try_get("updated_by")?;
        parse_rfc3339_utc(&updated_at_utc)?;
        if updated_by.trim().is_empty() {
            return Err(StoreError::CorruptData(
                "runtime_state.updated_by is empty".to_owned(),
            ));
        }

        Ok(RuntimeFreezeState {
            global_freeze,
            updated_at_utc,
            updated_by,
        })
    }

    /// Returns whether `runtime_state.global_freeze` is active, failing closed if the row is missing.
    pub async fn is_ads_global_freeze(&self) -> Result<bool, StoreError> {
        Ok(self.get_ads_runtime_freeze().await?.global_freeze)
    }

    /// Updates `runtime_state.global_freeze`.
    ///
    /// Freezing (`frozen == true`) recreates the singleton row if absent; unfreezing
    /// (`frozen == false`) fails closed if the singleton row is missing.
    pub async fn set_ads_global_freeze(
        &self,
        frozen: bool,
        updated_by: &str,
        now: DateTime<Utc>,
    ) -> Result<RuntimeFreezeState, StoreError> {
        require_non_empty("updated_by", updated_by)?;
        let now_str = format_rfc3339_nanos(now);
        let freeze_int = i64::from(frozen);

        let mut tx = self.begin_immediate().await?;
        if frozen {
            sqlx::query(
                "INSERT INTO runtime_state (id, global_freeze, updated_at_utc, updated_by) \
                 VALUES (1, 1, ?1, ?2) \
                 ON CONFLICT(id) DO UPDATE SET \
                     global_freeze = 1, \
                     updated_at_utc = excluded.updated_at_utc, \
                     updated_by = excluded.updated_by",
            )
            .bind(&now_str)
            .bind(updated_by)
            .execute(&mut *tx)
            .await?;
        } else {
            let changed = sqlx::query(
                "UPDATE runtime_state \
                 SET global_freeze = ?1, updated_at_utc = ?2, updated_by = ?3 \
                 WHERE id = 1",
            )
            .bind(freeze_int)
            .bind(&now_str)
            .bind(updated_by)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if changed != 1 {
                return Err(StoreError::CorruptData(
                    "runtime_state singleton row (id = 1) is missing".to_owned(),
                ));
            }
        }
        tx.commit().await?;

        Ok(RuntimeFreezeState {
            global_freeze: frozen,
            updated_at_utc: now_str,
            updated_by: updated_by.to_owned(),
        })
    }

    // -----------------------------------------------------------------------
    // Staged outbox (`stage_outbox`) and atomic claim
    // -----------------------------------------------------------------------

    /// Inserts a new `PENDING` Amazon Ads staged mutation into `stage_outbox`.
    pub async fn insert_stage_outbox(&self, row: &StageOutboxRow) -> Result<(), StoreError> {
        require_non_empty("stage_id", &row.stage_id)?;
        require_non_empty("principal_id", &row.principal_id)?;
        require_non_empty("agent_group", &row.agent_group)?;
        require_non_empty("pinned_profile_id", &row.pinned_profile_id)?;
        require_non_empty("sealed_handle_id", &row.sealed_handle_id)?;
        require_non_empty("mcp_server", &row.mcp_server)?;
        require_non_empty("tool_name", &row.tool_name)?;
        require_non_empty("header_profile_id", &row.header_profile_id)?;
        require_non_empty("canonical_args_json", &row.canonical_args_json)?;
        require_non_empty("canonical_args_sha256", &row.canonical_args_sha256)?;
        require_non_empty("policy_bundle_sha256", &row.policy_bundle_sha256)?;
        require_non_empty("schema_sha256", &row.schema_sha256)?;
        require_non_empty("matched_policy_ids_json", &row.matched_policy_ids_json)?;
        require_non_empty("challenge_sha256", &row.challenge_sha256)?;

        if row.status != StageStatus::Pending {
            return Err(StoreError::InvalidInput(
                "new stage_outbox row must start in PENDING status".to_owned(),
            ));
        }
        if row.resolved_at_utc.is_some() {
            return Err(StoreError::InvalidInput(
                "new PENDING stage_outbox row must not have resolved_at_utc".to_owned(),
            ));
        }

        let created = parse_rfc3339_utc(&row.created_at_utc)?;
        let expires = parse_rfc3339_utc(&row.expires_at_utc)?;
        if expires <= created {
            return Err(StoreError::InvalidInput(
                "stage_outbox expires_at_utc must be after created_at_utc".to_owned(),
            ));
        }

        if row.staged_current_amount_cents <= 0
            || row.staged_highest_bid_cents.is_some_and(|v| v <= 0)
            || row.staged_rule_budget_cents.is_some_and(|v| v <= 0)
        {
            return Err(StoreError::InvalidInput(
                "stage_outbox staged amounts must be strictly positive".to_owned(),
            ));
        }
        if let Some(bs_json) = row.staged_bid_settings_json.as_deref() {
            let _: icy_guard::CampaignBidSettings = serde_json::from_str(bs_json)?;
        }

        let expected_challenge = compute_stage_challenge_sha256(
            &row.stage_id,
            &row.canonical_args_sha256,
            &row.policy_bundle_sha256,
            &row.seen_values(),
        );
        if row.challenge_sha256 != expected_challenge {
            return Err(StoreError::InvalidInput(
                "stage_outbox challenge_sha256 does not match (stage_id, canonical_args_sha256, policy_bundle_sha256, seen_values)"
                    .to_owned(),
            ));
        }

        let _: Vec<String> = serde_json::from_str(&row.matched_policy_ids_json)?;
        let _: serde_json::Value = serde_json::from_str(&row.canonical_args_json)?;

        let mut tx = self.begin_immediate().await?;
        sqlx::query(
            "INSERT INTO stage_outbox ( \
                 stage_id, principal_id, agent_group, pinned_profile_id, sealed_handle_id, \
                 mcp_server, tool_name, header_profile_id, canonical_args_json, \
                 canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                 matched_policy_ids_json, challenge_sha256, \
                 staged_current_amount_cents, staged_highest_bid_cents, \
                 staged_rule_budget_cents, staged_bid_settings_json, status, \
                 created_at_utc, expires_at_utc, resolved_at_utc, resolution_reason \
             ) VALUES ( \
                 ?1, ?2, ?3, ?4, ?5, \
                 ?6, ?7, ?8, ?9, \
                 ?10, ?11, ?12, \
                 ?13, ?14, \
                 ?15, ?16, \
                 ?17, ?18, ?19, \
                 ?20, ?21, ?22, ?23 \
             )",
        )
        .bind(&row.stage_id)
        .bind(&row.principal_id)
        .bind(&row.agent_group)
        .bind(&row.pinned_profile_id)
        .bind(&row.sealed_handle_id)
        .bind(&row.mcp_server)
        .bind(&row.tool_name)
        .bind(&row.header_profile_id)
        .bind(&row.canonical_args_json)
        .bind(&row.canonical_args_sha256)
        .bind(&row.policy_bundle_sha256)
        .bind(&row.schema_sha256)
        .bind(&row.matched_policy_ids_json)
        .bind(&row.challenge_sha256)
        .bind(row.staged_current_amount_cents)
        .bind(row.staged_highest_bid_cents)
        .bind(row.staged_rule_budget_cents)
        .bind(&row.staged_bid_settings_json)
        .bind(row.status.as_str())
        .bind(&row.created_at_utc)
        .bind(&row.expires_at_utc)
        .bind(&row.resolved_at_utc)
        .bind(&row.resolution_reason)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Loads a `stage_outbox` row by `stage_id`.
    pub async fn get_stage_outbox(
        &self,
        stage_id: &str,
    ) -> Result<Option<StageOutboxRow>, StoreError> {
        require_non_empty("stage_id", stage_id)?;
        let row = sqlx::query(
            "SELECT stage_id, principal_id, agent_group, pinned_profile_id, sealed_handle_id, \
                    mcp_server, tool_name, header_profile_id, canonical_args_json, \
                    canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                    matched_policy_ids_json, challenge_sha256, \
                    staged_current_amount_cents, staged_highest_bid_cents, \
                    staged_rule_budget_cents, staged_bid_settings_json, status, \
                    created_at_utc, expires_at_utc, resolved_at_utc, resolution_reason \
             FROM stage_outbox WHERE stage_id = ?1",
        )
        .bind(stage_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_stage_row).transpose()
    }

    /// Loads a `stage_outbox` row scoped to `principal_id` so an agent can only read its own items.
    pub async fn get_stage_outbox_for_principal(
        &self,
        stage_id: &str,
        principal_id: &str,
    ) -> Result<Option<StageOutboxRow>, StoreError> {
        require_non_empty("stage_id", stage_id)?;
        require_non_empty("principal_id", principal_id)?;
        let row = sqlx::query(
            "SELECT stage_id, principal_id, agent_group, pinned_profile_id, sealed_handle_id, \
                    mcp_server, tool_name, header_profile_id, canonical_args_json, \
                    canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                    matched_policy_ids_json, challenge_sha256, \
                    staged_current_amount_cents, staged_highest_bid_cents, \
                    staged_rule_budget_cents, staged_bid_settings_json, status, \
                    created_at_utc, expires_at_utc, resolved_at_utc, resolution_reason \
             FROM stage_outbox WHERE stage_id = ?1 AND principal_id = ?2",
        )
        .bind(stage_id)
        .bind(principal_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_stage_row).transpose()
    }

    /// Lists `stage_outbox` rows matching `filter`, newest first.
    pub async fn list_stage_outbox(
        &self,
        filter: &StageListFilter,
    ) -> Result<Vec<StageOutboxRow>, StoreError> {
        if let Some(profile) = filter.pinned_profile_id.as_deref() {
            require_non_empty("pinned_profile_id", profile)?;
        }
        if let Some(principal) = filter.principal_id.as_deref() {
            require_non_empty("principal_id", principal)?;
        }
        let status_str = filter.status.map(StageStatus::as_str);
        let limit: i64 = filter.limit.map_or(-1, i64::from);
        let rows = sqlx::query(
            "SELECT stage_id, principal_id, agent_group, pinned_profile_id, sealed_handle_id, \
                    mcp_server, tool_name, header_profile_id, canonical_args_json, \
                    canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                    matched_policy_ids_json, challenge_sha256, \
                    staged_current_amount_cents, staged_highest_bid_cents, \
                    staged_rule_budget_cents, staged_bid_settings_json, status, \
                    created_at_utc, expires_at_utc, resolved_at_utc, resolution_reason \
             FROM stage_outbox \
             WHERE (?1 IS NULL OR status = ?1) \
               AND (?2 IS NULL OR pinned_profile_id = ?2) \
               AND (?3 IS NULL OR principal_id = ?3) \
             ORDER BY created_at_utc DESC, stage_id DESC \
             LIMIT ?4",
        )
        .bind(status_str)
        .bind(&filter.pinned_profile_id)
        .bind(&filter.principal_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_stage_row).collect()
    }

    /// Marks every `PENDING` `stage_outbox` row whose `expires_at_utc <= now` as `EXPIRED`.
    pub async fn expire_pending_stages(&self, now: DateTime<Utc>) -> Result<u64, StoreError> {
        let now_str = format_rfc3339_nanos(now);
        let mut tx = self.begin_immediate().await?;
        let pending: Vec<(String, String)> = sqlx::query_as(
            "SELECT stage_id, expires_at_utc FROM stage_outbox WHERE status = 'PENDING'",
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut expired = 0_u64;
        for (stage_id, expires_raw) in pending {
            let expires_at = parse_rfc3339_utc(&expires_raw)?;
            if expires_at <= now {
                let changed = sqlx::query(
                    "UPDATE stage_outbox \
                     SET status = 'EXPIRED', resolved_at_utc = ?2, resolution_reason = 'expired' \
                     WHERE stage_id = ?1 AND status = 'PENDING'",
                )
                .bind(&stage_id)
                .bind(&now_str)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                expired += changed;
            }
        }
        tx.commit().await?;
        Ok(expired)
    }

    /// Atomically transitions a `PENDING` stage row to `REJECTED` (or `EXPIRED` if past deadline).
    pub async fn reject_stage_outbox(
        &self,
        stage_id: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<StageTransitionOutcome, StoreError> {
        require_non_empty("stage_id", stage_id)?;
        require_non_empty("reason", reason)?;
        let now_str = format_rfc3339_nanos(now);

        let mut tx = self.begin_immediate().await?;
        let Some(row) =
            sqlx::query("SELECT status, expires_at_utc FROM stage_outbox WHERE stage_id = ?1")
                .bind(stage_id)
                .fetch_optional(&mut *tx)
                .await?
        else {
            tx.commit().await?;
            return Ok(StageTransitionOutcome::NotFound);
        };

        let status_raw: String = row.try_get("status")?;
        let status = StageStatus::from_str_strict(&status_raw).ok_or_else(|| {
            StoreError::CorruptData(format!("unknown stage_outbox status `{status_raw}`"))
        })?;
        if status != StageStatus::Pending {
            tx.commit().await?;
            return Ok(StageTransitionOutcome::AlreadyResolved(status));
        }

        let expires_raw: String = row.try_get("expires_at_utc")?;
        let expires_at = parse_rfc3339_utc(&expires_raw)?;
        if expires_at <= now {
            sqlx::query(
                "UPDATE stage_outbox \
                 SET status = 'EXPIRED', resolved_at_utc = ?2, resolution_reason = 'expired' \
                 WHERE stage_id = ?1 AND status = 'PENDING'",
            )
            .bind(stage_id)
            .bind(&now_str)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(StageTransitionOutcome::Expired);
        }

        let changed = sqlx::query(
            "UPDATE stage_outbox \
             SET status = 'REJECTED', resolved_at_utc = ?2, resolution_reason = ?3 \
             WHERE stage_id = ?1 AND status = 'PENDING'",
        )
        .bind(stage_id)
        .bind(&now_str)
        .bind(reason)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        if changed == 1 {
            Ok(StageTransitionOutcome::Transitioned)
        } else {
            Ok(StageTransitionOutcome::AlreadyResolved(status))
        }
    }

    /// Atomically claims a `PENDING` `stage_outbox` row (`PENDING -> APPROVED`) and inserts its
    /// `IN_FLIGHT` `mutation_attempts` row in one `BEGIN IMMEDIATE` transaction.
    ///
    /// Enforces `status == PENDING`, `expires_at > now`, intact `challenge_sha256` (including
    /// staged seen values), and matching `policy_bundle_sha256` and `schema_sha256`. Under
    /// concurrent claims of the same row, at most one caller receives [`StageClaimOutcome::Claimed`].
    ///
    /// Production callers should prefer [`Self::claim_stage_and_record_attempt_checked`] so
    /// whole-account and per-entity 24-hour limits are enforced atomically in the same transaction.
    pub async fn claim_stage_and_record_attempt(
        &self,
        attempt: &MutationAttemptRow,
        now: DateTime<Utc>,
    ) -> Result<StageClaimOutcome, StoreError> {
        self.claim_stage_and_record_attempt_inner(attempt, None, now, |_| Ok(()))
            .await
    }

    /// Atomically enforces whole-account, per-campaign, per-target, and optional Cedar policy
    /// 24-hour limits (counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` attempts) AND claims a
    /// `PENDING` `stage_outbox` row (`PENDING -> APPROVED`) + records its `IN_FLIGHT` attempt
    /// inside ONE `BEGIN IMMEDIATE` transaction so a second process sharing the SQLite file cannot
    /// slip past any 24-hour limit.
    pub async fn claim_stage_and_record_attempt_checked<F>(
        &self,
        attempt: &MutationAttemptRow,
        limits: &AttemptRateLimits,
        now: DateTime<Utc>,
        check_policy: F,
    ) -> Result<StageClaimOutcome, StoreError>
    where
        F: FnOnce(&TransactionalLedgerSnapshot) -> Result<(), AttemptLimitRejection>,
    {
        self.claim_stage_and_record_attempt_inner(attempt, Some(limits), now, check_policy)
            .await
    }

    async fn claim_stage_and_record_attempt_inner<F>(
        &self,
        attempt: &MutationAttemptRow,
        limits: Option<&AttemptRateLimits>,
        now: DateTime<Utc>,
        check_policy: F,
    ) -> Result<StageClaimOutcome, StoreError>
    where
        F: FnOnce(&TransactionalLedgerSnapshot) -> Result<(), AttemptLimitRejection>,
    {
        validate_new_attempt(attempt, true)?;
        let stage_id = attempt
            .stage_id
            .as_deref()
            .ok_or_else(|| StoreError::InvalidInput("stage_id is required".to_owned()))?;
        let now_str = format_rfc3339_nanos(now);

        let mut tx = self.begin_immediate().await?;
        let Some(raw_row) = sqlx::query(
            "SELECT stage_id, principal_id, agent_group, pinned_profile_id, sealed_handle_id, \
                    mcp_server, tool_name, header_profile_id, canonical_args_json, \
                    canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                    matched_policy_ids_json, challenge_sha256, \
                    staged_current_amount_cents, staged_highest_bid_cents, \
                    staged_rule_budget_cents, staged_bid_settings_json, status, \
                    created_at_utc, expires_at_utc, resolved_at_utc, resolution_reason \
             FROM stage_outbox WHERE stage_id = ?1",
        )
        .bind(stage_id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.commit().await?;
            return Ok(StageClaimOutcome::NotFound);
        };

        let mut stage_row = decode_stage_row(&raw_row)?;
        if stage_row.status != StageStatus::Pending {
            tx.commit().await?;
            return Ok(StageClaimOutcome::AlreadyResolved(stage_row.status));
        }

        let expected_challenge = compute_stage_challenge_sha256(
            &stage_row.stage_id,
            &stage_row.canonical_args_sha256,
            &stage_row.policy_bundle_sha256,
            &stage_row.seen_values(),
        );
        if stage_row.challenge_sha256 != expected_challenge {
            return Err(StoreError::CorruptData(format!(
                "stage_outbox `{stage_id}` challenge_sha256 integrity check failed"
            )));
        }

        if stage_row.policy_bundle_sha256 != attempt.policy_bundle_sha256
            || stage_row.schema_sha256 != attempt.schema_sha256
        {
            tx.commit().await?;
            return Ok(StageClaimOutcome::PolicyBundleChanged);
        }

        if stage_row.canonical_args_sha256 != attempt.canonical_args_sha256
            || stage_row.canonical_args_json != attempt.canonical_args_json
            || stage_row.pinned_profile_id != attempt.pinned_profile_id
            || stage_row.principal_id != attempt.principal_id
            || stage_row.agent_group != attempt.agent_group
            || stage_row.sealed_handle_id != attempt.sealed_handle_id
            || stage_row.mcp_server != attempt.mcp_server
            || stage_row.header_profile_id != attempt.header_profile_id
            || stage_row.tool_name != attempt.tool_name
        {
            return Err(StoreError::InvalidInput(format!(
                "mutation attempt fields disagree with stage_outbox `{stage_id}`"
            )));
        }

        let expires_at = parse_rfc3339_utc(&stage_row.expires_at_utc)?;
        if expires_at <= now {
            sqlx::query(
                "UPDATE stage_outbox \
                 SET status = 'EXPIRED', resolved_at_utc = ?2, resolution_reason = 'expired' \
                 WHERE stage_id = ?1 AND status = 'PENDING'",
            )
            .bind(stage_id)
            .bind(&now_str)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(StageClaimOutcome::Expired);
        }

        if let Some(rate_limits) = limits {
            let snapshot = limits::query_snapshot_for_attempt_in_tx(&mut tx, attempt, now).await?;
            if let Err(rej) = limits::enforce_attempt_limits_in_tx(attempt, &snapshot, rate_limits)
            {
                tx.commit().await?;
                return Ok(StageClaimOutcome::LimitExceeded(rej));
            }
            if let Err(rej) = check_policy(&snapshot) {
                tx.commit().await?;
                return Ok(StageClaimOutcome::LimitExceeded(rej));
            }
        }

        let changed = sqlx::query(
            "UPDATE stage_outbox \
             SET status = 'APPROVED' \
             WHERE stage_id = ?1 \
               AND status = 'PENDING' \
               AND policy_bundle_sha256 = ?2 \
               AND schema_sha256 = ?3",
        )
        .bind(stage_id)
        .bind(&attempt.policy_bundle_sha256)
        .bind(&attempt.schema_sha256)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if changed != 1 {
            tx.commit().await?;
            return Ok(StageClaimOutcome::AlreadyResolved(StageStatus::Approved));
        }

        insert_attempt_in_tx(&mut tx, attempt).await?;
        tx.commit().await?;

        stage_row.status = StageStatus::Approved;
        Ok(StageClaimOutcome::Claimed(Box::new(stage_row)))
    }

    // -----------------------------------------------------------------------
    // Mutation attempts (`mutation_attempts`), finalization, and startup recovery
    // -----------------------------------------------------------------------

    /// Commits an `IN_FLIGHT` `mutation_attempts` row for an automatic (`AUTO_ALLOWED`) mutation
    /// before sending the call to Amazon.
    ///
    /// Production callers should prefer [`Self::record_auto_mutation_attempt_checked`] so
    /// whole-account and per-entity 24-hour limits are enforced atomically in the same transaction.
    pub async fn record_auto_mutation_attempt(
        &self,
        attempt: &MutationAttemptRow,
    ) -> Result<(), StoreError> {
        validate_new_attempt(attempt, false)?;
        let mut tx = self.begin_immediate().await?;
        insert_attempt_in_tx(&mut tx, attempt).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Atomically enforces whole-account, per-campaign, per-target, and optional Cedar policy
    /// 24-hour limits (counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` attempts) AND inserts an
    /// `IN_FLIGHT` `mutation_attempts` row for an automatic mutation inside ONE `BEGIN IMMEDIATE`
    /// transaction.
    pub async fn record_auto_mutation_attempt_checked<F>(
        &self,
        attempt: &MutationAttemptRow,
        limits: &AttemptRateLimits,
        now: DateTime<Utc>,
        check_policy: F,
    ) -> Result<AutoAttemptRecordOutcome, StoreError>
    where
        F: FnOnce(&TransactionalLedgerSnapshot) -> Result<(), AttemptLimitRejection>,
    {
        validate_new_attempt(attempt, false)?;
        let mut tx = self.begin_immediate().await?;
        let snapshot = limits::query_snapshot_for_attempt_in_tx(&mut tx, attempt, now).await?;
        if let Err(rej) = limits::enforce_attempt_limits_in_tx(attempt, &snapshot, limits) {
            tx.commit().await?;
            return Ok(AutoAttemptRecordOutcome::LimitExceeded(rej));
        }
        if let Err(rej) = check_policy(&snapshot) {
            tx.commit().await?;
            return Ok(AutoAttemptRecordOutcome::LimitExceeded(rej));
        }
        insert_attempt_in_tx(&mut tx, attempt).await?;
        tx.commit().await?;
        Ok(AutoAttemptRecordOutcome::Recorded(snapshot))
    }

    /// Loads a `mutation_attempts` row by `attempt_id`.
    pub async fn get_mutation_attempt(
        &self,
        attempt_id: &str,
    ) -> Result<Option<MutationAttemptRow>, StoreError> {
        require_non_empty("attempt_id", attempt_id)?;
        let row = sqlx::query(
            "SELECT attempt_id, stage_id, tier, decision, principal_id, agent_group, \
                    pinned_profile_id, sealed_handle_id, mcp_server, tool_name, header_profile_id, \
                    entity_type, entity_id, delta_bps, delta_cents, canonical_args_json, \
                    canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                    matched_policy_ids_json, preflight_context_json, approval_json, status, \
                    started_at_utc, finished_at_utc, receipt_id \
             FROM mutation_attempts WHERE attempt_id = ?1",
        )
        .bind(attempt_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_attempt_row).transpose()
    }

    /// Loads the `mutation_attempts` row linked to `stage_id`, if any.
    pub async fn get_mutation_attempt_by_stage(
        &self,
        stage_id: &str,
    ) -> Result<Option<MutationAttemptRow>, StoreError> {
        require_non_empty("stage_id", stage_id)?;
        let row = sqlx::query(
            "SELECT attempt_id, stage_id, tier, decision, principal_id, agent_group, \
                    pinned_profile_id, sealed_handle_id, mcp_server, tool_name, header_profile_id, \
                    entity_type, entity_id, delta_bps, delta_cents, canonical_args_json, \
                    canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                    matched_policy_ids_json, preflight_context_json, approval_json, status, \
                    started_at_utc, finished_at_utc, receipt_id \
             FROM mutation_attempts WHERE stage_id = ?1",
        )
        .bind(stage_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_attempt_row).transpose()
    }

    /// Finalizes an `IN_FLIGHT` attempt when the call was certainly never sent (`NotSent`):
    /// marks the attempt (and linked stage row, if any) `FAILED` with no receipt and no ledger row.
    pub async fn finalize_attempt_not_sent(
        &self,
        attempt_id: &str,
        finished_at: DateTime<Utc>,
        reason: &str,
    ) -> Result<FinalizedAttempt, StoreError> {
        require_non_empty("attempt_id", attempt_id)?;
        require_non_empty("reason", reason)?;
        let finished_str = format_rfc3339_nanos(finished_at);

        let mut tx = self.begin_immediate().await?;
        let Some(raw) = sqlx::query(
            "SELECT attempt_id, stage_id, tier, decision, principal_id, agent_group, \
                    pinned_profile_id, sealed_handle_id, mcp_server, tool_name, header_profile_id, \
                    entity_type, entity_id, delta_bps, delta_cents, canonical_args_json, \
                    canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                    matched_policy_ids_json, preflight_context_json, approval_json, status, \
                    started_at_utc, finished_at_utc, receipt_id \
             FROM mutation_attempts WHERE attempt_id = ?1",
        )
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Err(StoreError::InvalidInput(format!(
                "mutation attempt `{attempt_id}` not found"
            )));
        };

        let attempt = decode_attempt_row(&raw)?;
        if attempt.status != AttemptStatus::InFlight {
            return Err(StoreError::InvalidInput(format!(
                "mutation attempt `{attempt_id}` is already finalized ({})",
                attempt.status
            )));
        }

        let updated = sqlx::query(
            "UPDATE mutation_attempts \
             SET status = 'FAILED', finished_at_utc = ?2 \
             WHERE attempt_id = ?1 AND status = 'IN_FLIGHT'",
        )
        .bind(attempt_id)
        .bind(&finished_str)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated != 1 {
            return Err(StoreError::InvalidInput(format!(
                "mutation attempt `{attempt_id}` was no longer IN_FLIGHT"
            )));
        }

        if let Some(stage_id) = attempt.stage_id.as_deref() {
            let stage_updated = sqlx::query(
                "UPDATE stage_outbox \
                 SET status = 'FAILED', resolved_at_utc = ?2, resolution_reason = ?3 \
                 WHERE stage_id = ?1 AND status = 'APPROVED'",
            )
            .bind(stage_id)
            .bind(&finished_str)
            .bind(reason)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if stage_updated != 1 {
                return Err(StoreError::CorruptData(format!(
                    "linked stage_outbox `{stage_id}` was not in APPROVED status"
                )));
            }
        }

        tx.commit().await?;
        Ok(FinalizedAttempt {
            attempt_id: attempt.attempt_id,
            stage_id: attempt.stage_id,
            attempt_status: AttemptStatus::Failed,
            ledger_recorded: false,
        })
    }

    /// Atomically finalizes an `IN_FLIGHT` attempt (`Succeeded`, `Refused`, or `Unknown`) inside
    /// one `BEGIN IMMEDIATE` transaction:
    /// 1. Reads the profile's previous receipt hash and invokes `build_signed_receipt(prev_hash)`.
    /// 2. Appends the receipt to `spend_receipts`.
    /// 3. Inserts a `mutation_ledger_24h` entry when `outcome.counts_in_ledger()` (`Succeeded` or
    ///    `Unknown`), and omits it for `Refused`.
    /// 4. Updates `mutation_attempts` and (for staged items) `stage_outbox` to the final status.
    pub async fn finalize_attempt_with_receipt<F, E>(
        &self,
        attempt_id: &str,
        outcome: UpstreamWriteOutcome,
        executed_at_utc: &str,
        finished_at: DateTime<Utc>,
        resolution_reason: Option<&str>,
        build_signed_receipt: F,
    ) -> Result<FinalizedAttemptWithReceipt, E>
    where
        F: FnOnce(Option<String>) -> Result<SignedSpendReceipt, E>,
        E: From<StoreError>,
    {
        require_non_empty("attempt_id", attempt_id)?;
        require_non_empty("executed_at_utc", executed_at_utc)?;
        parse_rfc3339_utc(executed_at_utc)?;

        let (attempt_status, stage_status) = match outcome {
            UpstreamWriteOutcome::Succeeded => (AttemptStatus::Executed, StageStatus::Executed),
            UpstreamWriteOutcome::Refused => (AttemptStatus::Failed, StageStatus::Failed),
            UpstreamWriteOutcome::Unknown => (AttemptStatus::Unknown, StageStatus::Unknown),
            UpstreamWriteOutcome::NotSent => {
                return Err(StoreError::InvalidInput(
                    "use finalize_attempt_not_sent for UpstreamWriteOutcome::NotSent".to_owned(),
                )
                .into());
            }
        };

        let finished_str = format_rfc3339_nanos(finished_at);
        let mut tx = self.begin_immediate().await?;

        let Some(raw) = sqlx::query(
            "SELECT attempt_id, stage_id, tier, decision, principal_id, agent_group, \
                    pinned_profile_id, sealed_handle_id, mcp_server, tool_name, header_profile_id, \
                    entity_type, entity_id, delta_bps, delta_cents, canonical_args_json, \
                    canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                    matched_policy_ids_json, preflight_context_json, approval_json, status, \
                    started_at_utc, finished_at_utc, receipt_id \
             FROM mutation_attempts WHERE attempt_id = ?1",
        )
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(StoreError::from)?
        else {
            return Err(StoreError::InvalidInput(format!(
                "mutation attempt `{attempt_id}` not found"
            ))
            .into());
        };

        let attempt = decode_attempt_row(&raw)?;
        if attempt.status != AttemptStatus::InFlight {
            return Err(StoreError::InvalidInput(format!(
                "mutation attempt `{attempt_id}` is already finalized ({})",
                attempt.status
            ))
            .into());
        }

        let (receipt_row, signed_receipt) =
            insert_spend_receipt_in_tx(&mut tx, &attempt.pinned_profile_id, build_signed_receipt)
                .await?;

        if signed_receipt.payload.upstream_response.outcome != outcome.as_receipt_outcome() {
            return Err(StoreError::InvalidInput(format!(
                "receipt upstream_response.outcome `{}` disagrees with expected `{}`",
                signed_receipt.payload.upstream_response.outcome,
                outcome.as_receipt_outcome()
            ))
            .into());
        }
        if signed_receipt.payload.actor.principal_id != attempt.principal_id
            || signed_receipt.payload.request.tool_name != attempt.tool_name
            || signed_receipt.payload.request.canonical_args_sha256 != attempt.canonical_args_sha256
            || signed_receipt.payload.policy_evaluation.tier != attempt.tier.as_str()
            || signed_receipt.payload.policy_evaluation.decision != attempt.decision
        {
            return Err(StoreError::InvalidInput(format!(
                "spend receipt fields disagree with mutation attempt `{attempt_id}`"
            ))
            .into());
        }
        match (
            attempt.stage_id.as_deref(),
            signed_receipt.payload.approval.as_ref(),
        ) {
            (Some(sid), Some(approval)) if approval.stage_id == sid => {}
            (None, None) => {}
            _ => {
                return Err(StoreError::InvalidInput(format!(
                    "spend receipt approval block disagrees with mutation attempt `{attempt_id}` stage_id"
                ))
                .into());
            }
        }

        let ledger_recorded = outcome.counts_in_ledger();
        if ledger_recorded {
            sqlx::query(
                "INSERT INTO mutation_ledger_24h ( \
                     profile_id, entity_type, entity_id, tool_name, \
                     delta_bps, delta_cents, executed_at_utc, attempt_id \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .bind(&attempt.pinned_profile_id)
            .bind(attempt.entity_type.as_str())
            .bind(&attempt.entity_id)
            .bind(&attempt.tool_name)
            .bind(attempt.delta_bps)
            .bind(attempt.delta_cents)
            .bind(executed_at_utc)
            .bind(&attempt.attempt_id)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::from)?;
        }

        let updated = sqlx::query(
            "UPDATE mutation_attempts \
             SET status = ?2, finished_at_utc = ?3, receipt_id = ?4 \
             WHERE attempt_id = ?1 AND status = 'IN_FLIGHT'",
        )
        .bind(attempt_id)
        .bind(attempt_status.as_str())
        .bind(&finished_str)
        .bind(&receipt_row.receipt_id)
        .execute(&mut *tx)
        .await
        .map_err(StoreError::from)?
        .rows_affected();
        if updated != 1 {
            return Err(StoreError::InvalidInput(format!(
                "mutation attempt `{attempt_id}` was no longer IN_FLIGHT"
            ))
            .into());
        }

        if let Some(stage_id) = attempt.stage_id.as_deref() {
            let stage_updated = sqlx::query(
                "UPDATE stage_outbox \
                 SET status = ?2, resolved_at_utc = ?3, resolution_reason = ?4 \
                 WHERE stage_id = ?1 AND status = 'APPROVED'",
            )
            .bind(stage_id)
            .bind(stage_status.as_str())
            .bind(&finished_str)
            .bind(resolution_reason)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .rows_affected();
            if stage_updated != 1 {
                return Err(StoreError::CorruptData(format!(
                    "linked stage_outbox `{stage_id}` was not in APPROVED status"
                ))
                .into());
            }
        }

        tx.commit().await.map_err(StoreError::from)?;

        Ok(FinalizedAttemptWithReceipt {
            attempt: FinalizedAttempt {
                attempt_id: attempt.attempt_id,
                stage_id: attempt.stage_id,
                attempt_status,
                ledger_recorded,
            },
            receipt_row,
            signed_receipt,
        })
    }

    /// Lists every `mutation_attempts` row left in `IN_FLIGHT` (both automatic and staged),
    /// oldest first, for crash recovery at startup.
    pub async fn list_in_flight_mutation_attempts(
        &self,
    ) -> Result<Vec<MutationAttemptRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT attempt_id, stage_id, tier, decision, principal_id, agent_group, \
                    pinned_profile_id, sealed_handle_id, mcp_server, tool_name, header_profile_id, \
                    entity_type, entity_id, delta_bps, delta_cents, canonical_args_json, \
                    canonical_args_sha256, policy_bundle_sha256, schema_sha256, \
                    matched_policy_ids_json, preflight_context_json, approval_json, status, \
                    started_at_utc, finished_at_utc, receipt_id \
             FROM mutation_attempts \
             WHERE status = 'IN_FLIGHT' \
             ORDER BY started_at_utc ASC, attempt_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_attempt_row).collect()
    }

    /// Lists any `stage_outbox` rows left in `APPROVED` with no matching `mutation_attempts` row,
    /// oldest first.
    pub async fn list_orphaned_approved_stages(&self) -> Result<Vec<StageOutboxRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT s.stage_id, s.principal_id, s.agent_group, s.pinned_profile_id, \
                    s.sealed_handle_id, s.mcp_server, s.tool_name, s.header_profile_id, \
                    s.canonical_args_json, s.canonical_args_sha256, s.policy_bundle_sha256, \
                    s.schema_sha256, s.matched_policy_ids_json, s.challenge_sha256, \
                    s.staged_current_amount_cents, s.staged_highest_bid_cents, \
                    s.staged_rule_budget_cents, s.staged_bid_settings_json, s.status, \
                    s.created_at_utc, s.expires_at_utc, s.resolved_at_utc, s.resolution_reason \
             FROM stage_outbox s \
             LEFT JOIN mutation_attempts a ON a.stage_id = s.stage_id \
             WHERE s.status = 'APPROVED' AND a.attempt_id IS NULL \
             ORDER BY s.created_at_utc ASC, s.stage_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_stage_row).collect()
    }

    /// Returns all mid-flight attempts and any orphaned `APPROVED` stages needing startup recovery.
    pub async fn find_startup_recovery_items(&self) -> Result<StartupRecoveryItems, StoreError> {
        let in_flight_attempts = self.list_in_flight_mutation_attempts().await?;
        let orphaned_approved_stages = self.list_orphaned_approved_stages().await?;
        Ok(StartupRecoveryItems {
            in_flight_attempts,
            orphaned_approved_stages,
        })
    }

    /// Marks an orphaned `APPROVED` `stage_outbox` row (one without a `mutation_attempts` row)
    /// as `UNKNOWN` during startup recovery.
    pub async fn mark_orphaned_approved_stage_unknown(
        &self,
        stage_id: &str,
        now: DateTime<Utc>,
        reason: &str,
    ) -> Result<bool, StoreError> {
        require_non_empty("stage_id", stage_id)?;
        require_non_empty("reason", reason)?;
        let now_str = format_rfc3339_nanos(now);

        let mut tx = self.begin_immediate().await?;
        let changed = sqlx::query(
            "UPDATE stage_outbox \
             SET status = 'UNKNOWN', resolved_at_utc = ?2, resolution_reason = ?3 \
             WHERE stage_id = ?1 \
               AND status = 'APPROVED' \
               AND NOT EXISTS (SELECT 1 FROM mutation_attempts a WHERE a.stage_id = ?1)",
        )
        .bind(stage_id)
        .bind(&now_str)
        .bind(reason)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(changed == 1)
    }

    // -----------------------------------------------------------------------
    // 24-hour mutation ledger (`mutation_ledger_24h`)
    // -----------------------------------------------------------------------

    /// Inserts a row into `mutation_ledger_24h` directly (production execution paths should prefer
    /// [`Self::finalize_attempt_with_receipt`] so receipt, ledger, and status commit atomically).
    pub async fn insert_mutation_ledger_entry(
        &self,
        entry: &MutationLedgerEntry,
    ) -> Result<i64, StoreError> {
        require_non_empty("profile_id", &entry.profile_id)?;
        require_non_empty("entity_id", &entry.entity_id)?;
        require_non_empty("tool_name", &entry.tool_name)?;
        require_non_empty("executed_at_utc", &entry.executed_at_utc)?;
        parse_rfc3339_utc(&entry.executed_at_utc)?;
        if let Some(attempt_id) = entry.attempt_id.as_deref() {
            require_non_empty("attempt_id", attempt_id)?;
        }

        let mut tx = self.begin_immediate().await?;
        let res = sqlx::query(
            "INSERT INTO mutation_ledger_24h ( \
                 profile_id, entity_type, entity_id, tool_name, \
                 delta_bps, delta_cents, executed_at_utc, attempt_id \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(&entry.profile_id)
        .bind(entry.entity_type.as_str())
        .bind(&entry.entity_id)
        .bind(&entry.tool_name)
        .bind(entry.delta_bps)
        .bind(entry.delta_cents)
        .bind(&entry.executed_at_utc)
        .bind(&entry.attempt_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.last_insert_rowid())
    }

    /// Computes the exact sum of positive `delta_bps` recorded for `(profile_id, campaign_id)`
    /// over the trailing 24 hours, counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` attempts plus
    /// standalone `mutation_ledger_24h` rows.
    ///
    /// Negative deltas never offset earlier increases. Malformed persisted timestamps fail closed
    /// with [`StoreError::CorruptData`]; integer overflow fails closed with
    /// [`StoreError::ArithmeticOverflow`].
    pub async fn rolling_24h_budget_increase_bps(
        &self,
        profile_id: &str,
        campaign_id: &str,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        let mut conn = self.pool.acquire().await?;
        limits::query_campaign_24h_increase_bps_in_tx(&mut conn, profile_id, campaign_id, now).await
    }

    /// Counts all bid updates (positive, zero, or negative delta) recorded for
    /// `(profile_id, target_id)` over the trailing 24 hours, counting `EXECUTED`, `UNKNOWN`, and
    /// `IN_FLIGHT` attempts plus standalone `mutation_ledger_24h` rows.
    pub async fn target_updates_24h(
        &self,
        profile_id: &str,
        target_id: &str,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        let mut conn = self.pool.acquire().await?;
        limits::query_target_24h_updates_in_tx(&mut conn, profile_id, target_id, now).await
    }

    /// Sums positive budget increase cents across the whole account over the trailing 24 hours,
    /// counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` attempts plus standalone ledger rows.
    /// Decreases never earn back room.
    pub async fn rolling_24h_account_budget_increase_cents(
        &self,
        profile_id: &str,
        sealed_handle_id: &str,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        let mut conn = self.pool.acquire().await?;
        limits::query_account_24h_budget_increase_cents_in_tx(
            &mut conn,
            profile_id,
            sealed_handle_id,
            now,
        )
        .await
    }

    /// Counts target bid increases across the whole account over the trailing 24 hours,
    /// counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` attempts plus standalone ledger rows.
    /// Bid decreases never earn back room.
    pub async fn rolling_24h_account_bid_increases(
        &self,
        profile_id: &str,
        sealed_handle_id: &str,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        let mut conn = self.pool.acquire().await?;
        limits::query_account_24h_bid_increases_in_tx(&mut conn, profile_id, sealed_handle_id, now)
            .await
    }

    // -----------------------------------------------------------------------
    // TOTP replay prevention & persistent lockout (`totp_used_windows`, `totp_failures`)
    // -----------------------------------------------------------------------

    /// Atomically records `(approver_id, totp_window_unix, stage_id)` in its own `BEGIN IMMEDIATE`
    /// transaction. Returns `Ok(true)` once for the first caller and `Ok(false)` on any replay.
    pub async fn consume_totp_window(
        &self,
        approver_id: &str,
        totp_window_unix: i64,
        stage_id: &str,
    ) -> Result<bool, StoreError> {
        require_non_empty("approver_id", approver_id)?;
        require_non_empty("stage_id", stage_id)?;
        if totp_window_unix < 0 {
            return Err(StoreError::InvalidInput(format!(
                "totp_window_unix must not be negative: {totp_window_unix}"
            )));
        }

        let mut tx = self.begin_immediate().await?;
        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO totp_used_windows (approver_id, totp_window_unix, stage_id) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(approver_id)
        .bind(totp_window_unix)
        .bind(stage_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(inserted == 1)
    }

    /// Atomically checks that `approver_id` has fewer than [`TOTP_LOCKOUT_THRESHOLD`] (5) failures
    /// within the trailing [`TOTP_LOCKOUT_WINDOW_SECS`] (15-minute) window AND records
    /// `(approver_id, totp_window_unix, stage_id)` inside ONE `BEGIN IMMEDIATE` transaction.
    ///
    /// Eliminates the TOCTOU window between checking `totp_failures` and inserting into
    /// `totp_used_windows` under concurrent or cross-process TOTP attempts.
    pub async fn consume_totp_window_checked(
        &self,
        approver_id: &str,
        totp_window_unix: i64,
        stage_id: &str,
        now: DateTime<Utc>,
    ) -> Result<TotpWindowConsumeOutcome, StoreError> {
        require_non_empty("approver_id", approver_id)?;
        require_non_empty("stage_id", stage_id)?;
        if totp_window_unix < 0 {
            return Err(StoreError::InvalidInput(format!(
                "totp_window_unix must not be negative: {totp_window_unix}"
            )));
        }

        let cutoff = now - Duration::seconds(TOTP_LOCKOUT_WINDOW_SECS);
        let loose_unix = cutoff.timestamp() - 1;

        let mut tx = self.begin_immediate().await?;
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT failed_at_utc FROM totp_failures \
             WHERE approver_id = ?1 AND failed_at_unix >= ?2",
        )
        .bind(approver_id)
        .bind(loose_unix)
        .fetch_all(&mut *tx)
        .await?;

        let mut failures = 0_u32;
        for ts_raw in rows {
            let ts = parse_rfc3339_utc(&ts_raw)?;
            if ts >= cutoff {
                failures = failures.saturating_add(1);
            }
        }
        if failures >= TOTP_LOCKOUT_THRESHOLD {
            tx.commit().await?;
            return Ok(TotpWindowConsumeOutcome::LockedOut { failures });
        }

        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO totp_used_windows (approver_id, totp_window_unix, stage_id) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(approver_id)
        .bind(totp_window_unix)
        .bind(stage_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        if inserted == 1 {
            Ok(TotpWindowConsumeOutcome::Consumed)
        } else {
            Ok(TotpWindowConsumeOutcome::WindowAlreadyUsed)
        }
    }

    /// Returns `true` if `(approver_id, totp_window_unix)` has already been consumed.
    pub async fn is_totp_window_used(
        &self,
        approver_id: &str,
        totp_window_unix: i64,
    ) -> Result<bool, StoreError> {
        require_non_empty("approver_id", approver_id)?;
        let exists: i64 = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM totp_used_windows \
                 WHERE approver_id = ?1 AND totp_window_unix = ?2 \
             )",
        )
        .bind(approver_id)
        .bind(totp_window_unix)
        .fetch_one(&self.pool)
        .await?;
        Ok(exists != 0)
    }

    /// Records a failed TOTP verification attempt for `approver_id` and returns the total number
    /// of failures within the trailing 15-minute lockout window.
    pub async fn record_totp_failure(
        &self,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> Result<u32, StoreError> {
        require_non_empty("approver_id", approver_id)?;
        let now_str = format_rfc3339_nanos(now);
        let now_unix = now.timestamp();
        let cutoff = now - Duration::seconds(TOTP_LOCKOUT_WINDOW_SECS);
        let loose_unix = cutoff.timestamp() - 1;

        let mut tx = self.begin_immediate().await?;
        sqlx::query(
            "INSERT INTO totp_failures (approver_id, failed_at_utc, failed_at_unix) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(approver_id)
        .bind(&now_str)
        .bind(now_unix)
        .execute(&mut *tx)
        .await?;

        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT failed_at_utc FROM totp_failures \
             WHERE approver_id = ?1 AND failed_at_unix >= ?2",
        )
        .bind(approver_id)
        .bind(loose_unix)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut count = 0_u32;
        for ts_raw in rows {
            let ts = parse_rfc3339_utc(&ts_raw)?;
            if ts >= cutoff {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    /// Counts TOTP failures for `approver_id` within the trailing 15-minute lockout window.
    pub async fn count_recent_totp_failures(
        &self,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> Result<u32, StoreError> {
        require_non_empty("approver_id", approver_id)?;
        let cutoff = now - Duration::seconds(TOTP_LOCKOUT_WINDOW_SECS);
        let loose_unix = cutoff.timestamp() - 1;

        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT failed_at_utc FROM totp_failures \
             WHERE approver_id = ?1 AND failed_at_unix >= ?2",
        )
        .bind(approver_id)
        .bind(loose_unix)
        .fetch_all(&self.pool)
        .await?;

        let mut count = 0_u32;
        for ts_raw in rows {
            let ts = parse_rfc3339_utc(&ts_raw)?;
            if ts >= cutoff {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    /// Returns `true` if `approver_id` has reached [`TOTP_LOCKOUT_THRESHOLD`] (5) failures within
    /// the trailing [`TOTP_LOCKOUT_WINDOW_SECS`] (15-minute) window.
    pub async fn is_totp_locked_out(
        &self,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        Ok(self.count_recent_totp_failures(approver_id, now).await? >= TOTP_LOCKOUT_THRESHOLD)
    }

    /// Deletes TOTP failure rows strictly older than the trailing 15-minute window.
    pub async fn prune_expired_totp_failures(&self, now: DateTime<Utc>) -> Result<u64, StoreError> {
        let cutoff = now - Duration::seconds(TOTP_LOCKOUT_WINDOW_SECS);
        let loose_unix = cutoff.timestamp() + 1;

        let mut tx = self.begin_immediate().await?;
        let candidates: Vec<(i64, String)> = sqlx::query_as(
            "SELECT id, failed_at_utc FROM totp_failures WHERE failed_at_unix <= ?1",
        )
        .bind(loose_unix)
        .fetch_all(&mut *tx)
        .await?;

        let mut deleted = 0_u64;
        for (id, ts_raw) in candidates {
            let ts = parse_rfc3339_utc(&ts_raw)?;
            if ts < cutoff {
                deleted += sqlx::query("DELETE FROM totp_failures WHERE id = ?1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            }
        }
        tx.commit().await?;
        Ok(deleted)
    }

    // -----------------------------------------------------------------------
    // Sealed FIDO2 hardware credentials (`fido2_credentials`)
    // -----------------------------------------------------------------------

    /// Inserts a newly enrolled, externally sealed FIDO2 hardware credential.
    pub async fn insert_fido2_credential(
        &self,
        record: &Fido2CredentialRecord,
    ) -> Result<(), StoreError> {
        validate_fido2_record(record)?;
        let mut tx = self.begin_immediate().await?;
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
        tx.commit().await?;
        Ok(())
    }

    /// Atomically enrols the very first active FIDO2 hardware key when no active key exists yet
    /// (bootstrap via admin password). Returns `Ok(false)` if an active key already exists.
    pub async fn insert_first_fido2_credential(
        &self,
        record: &Fido2CredentialRecord,
    ) -> Result<bool, StoreError> {
        validate_fido2_record(record)?;
        let mut tx = self.begin_immediate().await?;
        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM fido2_credentials WHERE revoked_at_utc IS NULL",
        )
        .fetch_one(&mut *tx)
        .await?;
        if active_count > 0 {
            tx.commit().await?;
            return Ok(false);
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
        tx.commit().await?;
        Ok(true)
    }

    /// Loads a `fido2_credentials` row (active or revoked) by `credential_id_b64url`.
    pub async fn get_fido2_credential(
        &self,
        credential_id_b64url: &str,
    ) -> Result<Option<Fido2CredentialRecord>, StoreError> {
        require_non_empty("credential_id_b64url", credential_id_b64url)?;
        let row = sqlx::query(
            "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                    p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
             FROM fido2_credentials WHERE credential_id_b64url = ?1",
        )
        .bind(credential_id_b64url)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_fido2_row).transpose()
    }

    /// Loads an unrevoked `fido2_credentials` row by `credential_id_b64url`.
    pub async fn get_active_fido2_credential(
        &self,
        credential_id_b64url: &str,
    ) -> Result<Option<Fido2CredentialRecord>, StoreError> {
        require_non_empty("credential_id_b64url", credential_id_b64url)?;
        let row = sqlx::query(
            "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                    p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
             FROM fido2_credentials \
             WHERE credential_id_b64url = ?1 AND revoked_at_utc IS NULL",
        )
        .bind(credential_id_b64url)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_fido2_row).transpose()
    }

    /// Lists enrolled FIDO2 credentials, optionally filtered by `approver_id` and revocation.
    pub async fn list_fido2_credentials(
        &self,
        approver_id: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<Fido2CredentialRecord>, StoreError> {
        if let Some(id) = approver_id {
            require_non_empty("approver_id", id)?;
        }
        let rows = sqlx::query(
            "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                    p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
             FROM fido2_credentials \
             WHERE (?1 IS NULL OR approver_id = ?1) \
               AND (?2 = 1 OR revoked_at_utc IS NULL) \
             ORDER BY created_at_utc ASC, credential_id_b64url ASC",
        )
        .bind(approver_id)
        .bind(i64::from(include_revoked))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_fido2_row).collect()
    }

    /// Returns the number of currently active (unrevoked) FIDO2 credentials.
    pub async fn count_active_fido2_credentials(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM fido2_credentials WHERE revoked_at_utc IS NULL",
        )
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| {
            StoreError::CorruptData(format!("negative active fido2 credential count: {count}"))
        })
    }

    /// Atomically advances a hardware key's `sign_count` in one conditional `UPDATE` inside
    /// `BEGIN IMMEDIATE`, committed before anything is sent upstream.
    ///
    /// Succeeds (`Ok(true)`) only when the key exists, is not revoked, and either
    /// `new_counter > sign_count` or both stored and received counters are `0`. Zero rows changed
    /// returns `Ok(false)` (a refusal).
    pub async fn advance_fido2_sign_count(
        &self,
        credential_id_b64url: &str,
        new_counter: u32,
    ) -> Result<bool, StoreError> {
        require_non_empty("credential_id_b64url", credential_id_b64url)?;
        let counter_i64 = i64::from(new_counter);

        let mut tx = self.begin_immediate().await?;
        let changed = sqlx::query(
            "UPDATE fido2_credentials \
             SET sign_count = ?2 \
             WHERE credential_id_b64url = ?1 \
               AND revoked_at_utc IS NULL \
               AND (?2 > sign_count OR (sign_count = 0 AND ?2 = 0))",
        )
        .bind(credential_id_b64url)
        .bind(counter_i64)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(changed == 1)
    }

    /// Permanently revokes an active FIDO2 credential and writes the updated external removal seal
    /// in the same `BEGIN IMMEDIATE` transaction (the row is kept for offline verification of
    /// historical receipts and cannot be unrevoked or deleted).
    pub async fn revoke_fido2_credential(
        &self,
        credential_id_b64url: &str,
        revoked_at_utc: &str,
        revoked_seal: &str,
    ) -> Result<bool, StoreError> {
        require_non_empty("credential_id_b64url", credential_id_b64url)?;
        require_non_empty("revoked_at_utc", revoked_at_utc)?;
        parse_rfc3339_utc(revoked_at_utc)?;
        require_non_empty("revoked_seal", revoked_seal)?;

        let mut tx = self.begin_immediate().await?;
        let changed = sqlx::query(
            "UPDATE fido2_credentials \
             SET revoked_at_utc = ?2, seal = ?3 \
             WHERE credential_id_b64url = ?1 AND revoked_at_utc IS NULL",
        )
        .bind(credential_id_b64url)
        .bind(revoked_at_utc)
        .bind(revoked_seal)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(changed == 1)
    }

    /// Returns a deterministic map of `credential_id_b64url -> p256_pubkey_sec1_hex` for offline
    /// receipt verification (`export-approver-keys`). Callers with access to the external seal key
    /// should verify each row's seal via [`Self::list_fido2_credentials`] before trusting it.
    pub async fn export_approver_public_keys(
        &self,
        include_revoked: bool,
    ) -> Result<BTreeMap<String, String>, StoreError> {
        let creds = self.list_fido2_credentials(None, include_revoked).await?;
        let mut map = BTreeMap::new();
        for cred in creds {
            map.insert(cred.credential_id_b64url, cred.p256_pubkey_sec1_hex);
        }
        Ok(map)
    }

    // -----------------------------------------------------------------------
    // Single-use server nonces (`ads_issued_nonces`)
    // -----------------------------------------------------------------------

    /// Persists a freshly issued single-use server nonce bound to `(purpose, subject, approver_id)`.
    pub async fn insert_issued_nonce(&self, record: &IssuedNonceRecord) -> Result<(), StoreError> {
        require_non_empty("nonce_b64url", &record.nonce_b64url)?;
        require_non_empty("subject", &record.subject)?;
        require_non_empty("approver_id", &record.approver_id)?;
        if record.used_at_utc.is_some() {
            return Err(StoreError::InvalidInput(
                "newly issued nonce must not start consumed".to_owned(),
            ));
        }
        let created = parse_rfc3339_utc(&record.created_at_utc)?;
        let expires = parse_rfc3339_utc(&record.expires_at_utc)?;
        if expires <= created {
            return Err(StoreError::InvalidInput(
                "issued nonce expires_at_utc must be after created_at_utc".to_owned(),
            ));
        }

        let mut tx = self.begin_immediate().await?;
        sqlx::query(
            "INSERT INTO ads_issued_nonces ( \
                 nonce_b64url, purpose, subject, approver_id, \
                 created_at_utc, expires_at_utc, used_at_utc \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
        )
        .bind(&record.nonce_b64url)
        .bind(record.purpose.as_str())
        .bind(&record.subject)
        .bind(&record.approver_id)
        .bind(&record.created_at_utc)
        .bind(&record.expires_at_utc)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Loads an `ads_issued_nonces` row by `nonce_b64url`.
    pub async fn get_issued_nonce(
        &self,
        nonce_b64url: &str,
    ) -> Result<Option<IssuedNonceRecord>, StoreError> {
        require_non_empty("nonce_b64url", nonce_b64url)?;
        let row = sqlx::query(
            "SELECT nonce_b64url, purpose, subject, approver_id, \
                    created_at_utc, expires_at_utc, used_at_utc \
             FROM ads_issued_nonces WHERE nonce_b64url = ?1",
        )
        .bind(nonce_b64url)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_nonce_row).transpose()
    }

    /// Atomically consumes a single-use issued nonce in its own `BEGIN IMMEDIATE` transaction
    /// (so it stays used even if a later verification or execution step fails).
    ///
    /// Checks existence, unused status, `expires_at > now`, and exact binding to
    /// `(expected_purpose, expected_subject, expected_approver_id)`. Under concurrent calls for
    /// the same nonce, at most one caller receives [`NonceConsumeOutcome::Consumed`].
    pub async fn consume_issued_nonce(
        &self,
        nonce_b64url: &str,
        expected_purpose: NoncePurpose,
        expected_subject: &str,
        expected_approver_id: &str,
        now: DateTime<Utc>,
    ) -> Result<NonceConsumeOutcome, StoreError> {
        require_non_empty("nonce_b64url", nonce_b64url)?;
        require_non_empty("expected_subject", expected_subject)?;
        require_non_empty("expected_approver_id", expected_approver_id)?;
        let now_str = format_rfc3339_nanos(now);

        let mut tx = self.begin_immediate().await?;
        let Some(raw) = sqlx::query(
            "SELECT nonce_b64url, purpose, subject, approver_id, \
                    created_at_utc, expires_at_utc, used_at_utc \
             FROM ads_issued_nonces WHERE nonce_b64url = ?1",
        )
        .bind(nonce_b64url)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.commit().await?;
            return Ok(NonceConsumeOutcome::NotFound);
        };

        let mut record = decode_nonce_row(&raw)?;
        if record.used_at_utc.is_some() {
            tx.commit().await?;
            return Ok(NonceConsumeOutcome::AlreadyUsed);
        }

        let expires_at = parse_rfc3339_utc(&record.expires_at_utc)?;
        if expires_at <= now {
            tx.commit().await?;
            return Ok(NonceConsumeOutcome::Expired);
        }

        if record.purpose != expected_purpose
            || record.subject != expected_subject
            || record.approver_id != expected_approver_id
        {
            tx.commit().await?;
            return Ok(NonceConsumeOutcome::BindingMismatch);
        }

        let changed = sqlx::query(
            "UPDATE ads_issued_nonces \
             SET used_at_utc = ?5 \
             WHERE nonce_b64url = ?1 \
               AND purpose = ?2 \
               AND subject = ?3 \
               AND approver_id = ?4 \
               AND used_at_utc IS NULL",
        )
        .bind(nonce_b64url)
        .bind(expected_purpose.as_str())
        .bind(expected_subject)
        .bind(expected_approver_id)
        .bind(&now_str)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        if changed == 1 {
            record.used_at_utc = Some(now_str);
            Ok(NonceConsumeOutcome::Consumed(record))
        } else {
            Ok(NonceConsumeOutcome::AlreadyUsed)
        }
    }

    /// Atomically burns an unused nonce (`used_at_utc = now WHERE nonce_b64url = ?1 AND used_at_utc IS NULL`)
    /// inside `BEGIN IMMEDIATE` and returns the consumed record, or `None` if unknown or already used.
    ///
    /// Unlike [`Self::consume_issued_nonce`], this burns the nonce BEFORE the caller checks expiry,
    /// purpose, subject, or approver binding so a mismatched attempt still consumes the nonce.
    pub async fn take_issued_nonce(
        &self,
        nonce_b64url: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<IssuedNonceRecord>, StoreError> {
        require_non_empty("nonce_b64url", nonce_b64url)?;
        let now_str = format_rfc3339_nanos(now);

        let mut tx = self.begin_immediate().await?;
        let Some(raw) = sqlx::query(
            "SELECT nonce_b64url, purpose, subject, approver_id, \
                    created_at_utc, expires_at_utc, used_at_utc \
             FROM ads_issued_nonces WHERE nonce_b64url = ?1",
        )
        .bind(nonce_b64url)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.commit().await?;
            return Ok(None);
        };

        let mut record = decode_nonce_row(&raw)?;
        if record.used_at_utc.is_some() {
            tx.commit().await?;
            return Ok(None);
        }

        let changed = sqlx::query(
            "UPDATE ads_issued_nonces \
             SET used_at_utc = ?2 \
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

    /// Removes expired nonces (`expires_at_utc <= now`). Active used nonces remain stored until
    /// their expiry passes so replay attempts are never mistaken for unknown nonces.
    pub async fn prune_expired_nonces(&self, now: DateTime<Utc>) -> Result<u64, StoreError> {
        let mut tx = self.begin_immediate().await?;
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT nonce_b64url, expires_at_utc FROM ads_issued_nonces")
                .fetch_all(&mut *tx)
                .await?;

        let mut deleted = 0_u64;
        for (nonce_b64url, expires_raw) in rows {
            let expires_at = parse_rfc3339_utc(&expires_raw)?;
            if expires_at <= now {
                deleted += sqlx::query("DELETE FROM ads_issued_nonces WHERE nonce_b64url = ?1")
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
    // Append-only spend receipts (`spend_receipts`) and export
    // -----------------------------------------------------------------------

    /// Appends a signed spend receipt to `spend_receipts` inside one `BEGIN IMMEDIATE`
    /// transaction, reading the profile's previous `payload_sha256` head inside that same write
    /// transaction and passing it to `build_signed_receipt`.
    pub async fn append_spend_receipt<F, E>(
        &self,
        pinned_profile_id: &str,
        build_signed_receipt: F,
    ) -> Result<(SpendReceiptRow, SignedSpendReceipt), E>
    where
        F: FnOnce(Option<String>) -> Result<SignedSpendReceipt, E>,
        E: From<StoreError>,
    {
        let mut tx = self.begin_immediate().await?;
        let res =
            insert_spend_receipt_in_tx(&mut tx, pinned_profile_id, build_signed_receipt).await?;
        tx.commit().await.map_err(StoreError::from)?;
        Ok(res)
    }

    /// Returns the most recent `spend_receipts` row for `pinned_profile_id`, if any.
    pub async fn get_spend_receipt_head(
        &self,
        pinned_profile_id: &str,
    ) -> Result<Option<SpendReceiptRow>, StoreError> {
        require_non_empty("pinned_profile_id", pinned_profile_id)?;
        let row = sqlx::query(
            "SELECT seq, receipt_id, pinned_profile_id, prev_receipt_sha256, \
                    payload_sha256, payload_jcs, signature_json, created_at_utc \
             FROM spend_receipts \
             WHERE pinned_profile_id = ?1 \
             ORDER BY seq DESC LIMIT 1",
        )
        .bind(pinned_profile_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_receipt_row).transpose()
    }

    /// Loads a `spend_receipts` row by `receipt_id`.
    pub async fn get_spend_receipt_by_id(
        &self,
        receipt_id: &str,
    ) -> Result<Option<SpendReceiptRow>, StoreError> {
        require_non_empty("receipt_id", receipt_id)?;
        let row = sqlx::query(
            "SELECT seq, receipt_id, pinned_profile_id, prev_receipt_sha256, \
                    payload_sha256, payload_jcs, signature_json, created_at_utc \
             FROM spend_receipts WHERE receipt_id = ?1",
        )
        .bind(receipt_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_receipt_row).transpose()
    }

    /// Exports persisted `spend_receipts` rows matching `filter` in ascending `seq` order
    /// (preserving per-profile hash-chain linkage).
    pub async fn export_spend_receipts(
        &self,
        filter: &SpendReceiptExportFilter,
    ) -> Result<Vec<SpendReceiptRow>, StoreError> {
        if let Some(profile) = filter.pinned_profile_id.as_deref() {
            require_non_empty("pinned_profile_id", profile)?;
        }

        let rows = sqlx::query(
            "SELECT seq, receipt_id, pinned_profile_id, prev_receipt_sha256, \
                    payload_sha256, payload_jcs, signature_json, created_at_utc \
             FROM spend_receipts \
             WHERE (?1 IS NULL OR pinned_profile_id = ?1) \
               AND (?2 IS NULL OR seq > ?2) \
             ORDER BY seq ASC",
        )
        .bind(&filter.pinned_profile_id)
        .bind(filter.after_seq)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for raw in &rows {
            let decoded = decode_receipt_row(raw)?;
            let created_at = parse_rfc3339_utc(&decoded.created_at_utc)?;
            if let Some(since) = filter.since
                && created_at < since
            {
                continue;
            }
            if let Some(until) = filter.until
                && created_at > until
            {
                continue;
            }
            out.push(decoded);
        }
        Ok(out)
    }

    /// Exports spend receipts matching `filter` as an NDJSON packet (one [`SignedSpendReceipt`]
    /// per line, ascending `seq` order), verifying each row's JCS integrity on read.
    pub async fn export_spend_receipts_ndjson(
        &self,
        filter: &SpendReceiptExportFilter,
    ) -> Result<String, StoreError> {
        let rows = self.export_spend_receipts(filter).await?;
        let mut ndjson = String::new();
        for row in &rows {
            let signed = decode_spend_receipt_row(row)?;
            let sig_compact = serde_json::to_string(&signed.signature)?;
            ndjson.push_str("{\"payload\":");
            ndjson.push_str(&row.payload_jcs);
            ndjson.push_str(",\"signature\":");
            ndjson.push_str(&sig_compact);
            ndjson.push_str("}\n");
        }
        Ok(ndjson)
    }
}
