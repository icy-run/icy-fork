#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use icy_guard::{
    ActorRecord, AdsEntityType, ApprovalRecord, AttemptStatus, Fido2AssertionRecord,
    Fido2CredentialRecord, IssuedNonceRecord, MutationAttemptRow, NoncePurpose, PolicyEvalRecord,
    PolicyTier, ReceiptSignature, RequestRecord, SPEND_RECEIPT_ALGORITHM,
    SPEND_RECEIPT_CANONICALIZATION, SPEND_RECEIPT_SCHEMA_VERSION, SignedSpendReceipt,
    SpendReceiptPayload, StageOutboxRow, StageSeenValues, StageStatus, TOTP_LOCKOUT_WINDOW_SECS,
    UpstreamResponseRecord, UpstreamWriteOutcome, canonical_jcs_bytes,
    compute_stage_challenge_sha256, sha256_hex,
};
use icy_receipt::{ReceiptSigner, SigningKey};
use icy_store_sqlite::ads::limits::{
    AttemptLimitRejection, AttemptRateLimits, AutoAttemptRecordOutcome,
};
use icy_store_sqlite::ads::{
    MutationLedgerEntry, NonceConsumeOutcome, SpendReceiptExportFilter, StageClaimOutcome,
    StageListFilter, StageTransitionOutcome, decode_spend_receipt_row,
};
use icy_store_sqlite::ads_changes::ConfigBaselineRow;
use icy_store_sqlite::ads_watch::{WatchPictureRow, WatchRunRow, WatchRunStatus};
use icy_store_sqlite::{SqliteStore, StoreError};
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use tempfile::tempdir;
use tokio::sync::Barrier;

const POLICY_BUNDLE_HASH: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SCHEMA_HASH: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const SAMPLE_PUBKEY_HEX: &str = "04aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
     bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn fmt_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

fn make_stage_row(
    stage_id: &str,
    principal_id: &str,
    profile_id: &str,
    tool_name: &str,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> StageOutboxRow {
    let args = serde_json::json!({
        "body": {
            "accessRequestedAccount": {"advertiserAccountId": "amzn1.ads-account.g.test"},
            "campaigns": [{"campaignId": "camp-1", "budgets": [{"budgetType": "MONETARY", "recurrenceTimePeriod": "DAILY", "budgetValue": {"monetaryBudgetValue": {"monetaryBudget": {"value": 120.5}}}}]}]
        }
    });
    let canonical_args_bytes = canonical_jcs_bytes(&args).expect("jcs");
    let canonical_args_json = String::from_utf8(canonical_args_bytes).expect("utf8");
    let canonical_args_sha256 = sha256_hex(canonical_args_json.as_bytes());
    let seen = StageSeenValues {
        current_amount_cents: 10_000,
        highest_bid_cents: None,
        rule_budget_cents: None,
    };
    let challenge_sha256 =
        compute_stage_challenge_sha256(stage_id, &canonical_args_sha256, POLICY_BUNDLE_HASH, &seen);

    StageOutboxRow {
        stage_id: stage_id.to_owned(),
        principal_id: principal_id.to_owned(),
        agent_group: "ppc_optimizer".to_owned(),
        pinned_profile_id: profile_id.to_owned(),
        sealed_handle_id: "acme".to_owned(),
        mcp_server: "amazon_ads_acme".to_owned(),
        tool_name: tool_name.to_owned(),
        header_profile_id: profile_id.to_owned(),
        canonical_args_json,
        canonical_args_sha256,
        policy_bundle_sha256: POLICY_BUNDLE_HASH.to_owned(),
        schema_sha256: SCHEMA_HASH.to_owned(),
        matched_policy_ids_json: r#"["stage-permit-elevated-budget-update"]"#.to_owned(),
        staged_current_amount_cents: seen.current_amount_cents,
        staged_highest_bid_cents: seen.highest_bid_cents,
        staged_rule_budget_cents: seen.rule_budget_cents,
        staged_bid_settings_json: None,
        challenge_sha256,
        status: StageStatus::Pending,
        created_at_utc: fmt_ts(created_at),
        expires_at_utc: fmt_ts(expires_at),
        resolved_at_utc: None,
        resolution_reason: None,
    }
}

fn make_approval_record(stage: &StageOutboxRow, approved_at: DateTime<Utc>) -> ApprovalRecord {
    ApprovalRecord {
        stage_id: stage.stage_id.clone(),
        method: "webauthn".to_owned(),
        approver_id: "alice".to_owned(),
        approved_at_utc: fmt_ts(approved_at),
        challenge_sha256: stage.challenge_sha256.clone(),
        fido2: Some(Fido2AssertionRecord {
            credential_id_b64url: "cred-alice-1".to_owned(),
            authenticator_data_b64url: "YXV0aGRhdGE".to_owned(),
            nonce_b64url: "bm9uY2UxMjM".to_owned(),
            client_data_json_b64url: Some("Y2xpZW50ZGF0YQ".to_owned()),
            signature_b64url: "c2lnbmF0dXJl".to_owned(),
        }),
        totp_window_unix: None,
        seen_values: Some(stage.seen_values()),
    }
}

fn make_staged_attempt(
    attempt_id: &str,
    stage: &StageOutboxRow,
    entity_type: AdsEntityType,
    entity_id: &str,
    delta_bps: i64,
    started_at: DateTime<Utc>,
) -> MutationAttemptRow {
    let approval = make_approval_record(stage, started_at);
    MutationAttemptRow {
        attempt_id: attempt_id.to_owned(),
        stage_id: Some(stage.stage_id.clone()),
        tier: PolicyTier::Stage,
        decision: "STAGE_APPROVED".to_owned(),
        principal_id: stage.principal_id.clone(),
        agent_group: stage.agent_group.clone(),
        pinned_profile_id: stage.pinned_profile_id.clone(),
        sealed_handle_id: stage.sealed_handle_id.clone(),
        mcp_server: stage.mcp_server.clone(),
        tool_name: stage.tool_name.clone(),
        header_profile_id: stage.header_profile_id.clone(),
        entity_type,
        entity_id: entity_id.to_owned(),
        delta_bps,
        delta_cents: delta_bps,
        canonical_args_json: stage.canonical_args_json.clone(),
        canonical_args_sha256: stage.canonical_args_sha256.clone(),
        policy_bundle_sha256: stage.policy_bundle_sha256.clone(),
        schema_sha256: stage.schema_sha256.clone(),
        matched_policy_ids_json: stage.matched_policy_ids_json.clone(),
        preflight_context_json: r#"{"delta_bps":1500}"#.to_owned(),
        approval_json: Some(serde_json::to_string(&approval).expect("approval json")),
        status: AttemptStatus::InFlight,
        started_at_utc: fmt_ts(started_at),
        finished_at_utc: None,
        receipt_id: None,
    }
}

fn make_auto_attempt(
    attempt_id: &str,
    profile_id: &str,
    entity_type: AdsEntityType,
    entity_id: &str,
    tool_name: &str,
    delta_bps: i64,
    started_at: DateTime<Utc>,
) -> MutationAttemptRow {
    let args = serde_json::json!({"entity": entity_id, "delta_bps": delta_bps});
    let canonical_args_json =
        String::from_utf8(canonical_jcs_bytes(&args).expect("jcs")).expect("utf8");
    let canonical_args_sha256 = sha256_hex(canonical_args_json.as_bytes());
    MutationAttemptRow {
        attempt_id: attempt_id.to_owned(),
        stage_id: None,
        tier: PolicyTier::Auto,
        decision: "AUTO_ALLOWED".to_owned(),
        principal_id: "ppc-bot".to_owned(),
        agent_group: "ppc_optimizer".to_owned(),
        pinned_profile_id: profile_id.to_owned(),
        sealed_handle_id: "acme".to_owned(),
        mcp_server: "amazon_ads_acme".to_owned(),
        tool_name: tool_name.to_owned(),
        header_profile_id: profile_id.to_owned(),
        entity_type,
        entity_id: entity_id.to_owned(),
        delta_bps,
        delta_cents: delta_bps,
        canonical_args_json,
        canonical_args_sha256,
        policy_bundle_sha256: POLICY_BUNDLE_HASH.to_owned(),
        schema_sha256: SCHEMA_HASH.to_owned(),
        matched_policy_ids_json: r#"["permit-safe-budget-update"]"#.to_owned(),
        preflight_context_json: r#"{"delta_bps":500}"#.to_owned(),
        approval_json: None,
        status: AttemptStatus::InFlight,
        started_at_utc: fmt_ts(started_at),
        finished_at_utc: None,
        receipt_id: None,
    }
}

fn build_signed_receipt_for_attempt(
    attempt: &MutationAttemptRow,
    receipt_id: &str,
    prev_receipt_sha256: Option<String>,
    outcome: UpstreamWriteOutcome,
    ts: DateTime<Utc>,
) -> SignedSpendReceipt {
    let args: serde_json::Value = serde_json::from_str(&attempt.canonical_args_json).expect("args");
    let matched: Vec<String> =
        serde_json::from_str(&attempt.matched_policy_ids_json).expect("matched");
    let preflight: serde_json::Value =
        serde_json::from_str(&attempt.preflight_context_json).expect("preflight");
    let approval: Option<ApprovalRecord> = attempt
        .approval_json
        .as_deref()
        .map(|s| serde_json::from_str(s).expect("approval"));

    let payload = SpendReceiptPayload {
        schema_version: SPEND_RECEIPT_SCHEMA_VERSION.to_owned(),
        receipt_id: receipt_id.to_owned(),
        prev_receipt_sha256,
        timestamp_utc: fmt_ts(ts),
        actor: ActorRecord {
            principal_id: attempt.principal_id.clone(),
            agent_group: attempt.agent_group.clone(),
            pinned_profile_id: attempt.pinned_profile_id.clone(),
            sealed_handle_id: attempt.sealed_handle_id.clone(),
        },
        request: RequestRecord {
            mcp_server: attempt.mcp_server.clone(),
            tool_name: attempt.tool_name.clone(),
            header_profile_id: attempt.header_profile_id.clone(),
            canonical_args_sha256: attempt.canonical_args_sha256.clone(),
            args,
        },
        policy_evaluation: PolicyEvalRecord {
            cedar_version: "4.16.0".to_owned(),
            policy_bundle_sha256: attempt.policy_bundle_sha256.clone(),
            schema_sha256: attempt.schema_sha256.clone(),
            tier: attempt.tier.as_str().to_owned(),
            decision: attempt.decision.clone(),
            matched_policy_ids: matched,
        },
        preflight_context: preflight,
        approval,
        upstream_response: UpstreamResponseRecord {
            executed_at_utc: fmt_ts(ts),
            http_status: match outcome {
                UpstreamWriteOutcome::Succeeded => Some(200),
                UpstreamWriteOutcome::Refused => Some(400),
                UpstreamWriteOutcome::Unknown | UpstreamWriteOutcome::NotSent => None,
            },
            amazon_request_id: match outcome {
                UpstreamWriteOutcome::Succeeded => Some(format!("req-{receipt_id}")),
                _ => None,
            },
            outcome: outcome.as_receipt_outcome().to_owned(),
            response_sha256: sha256_hex(receipt_id.as_bytes()),
        },
    };
    let jcs = canonical_jcs_bytes(&payload).expect("jcs");
    let payload_sha256 = sha256_hex(&jcs);
    SignedSpendReceipt {
        payload,
        signature: ReceiptSignature {
            algorithm: SPEND_RECEIPT_ALGORITHM.to_owned(),
            canonicalization: SPEND_RECEIPT_CANONICALIZATION.to_owned(),
            key_id: "test-spend-key-1".to_owned(),
            payload_sha256,
            signature_b64url: "dGVzdC1zaWduYXR1cmUtYnl0ZXM".to_owned(),
        },
    }
}

fn build_standalone_receipt(
    profile_id: &str,
    receipt_id: &str,
    prev_receipt_sha256: Option<String>,
    ts: DateTime<Utc>,
) -> SignedSpendReceipt {
    let attempt = make_auto_attempt(
        &format!("att-{receipt_id}"),
        profile_id,
        AdsEntityType::Campaign,
        "camp-1",
        "campaign_management-update_campaign_budget",
        250,
        ts,
    );
    build_signed_receipt_for_attempt(
        &attempt,
        receipt_id,
        prev_receipt_sha256,
        UpstreamWriteOutcome::Succeeded,
        ts,
    )
}

fn make_fido2_cred(
    cred_id: &str,
    approver_id: &str,
    sign_count: u32,
    created_at: DateTime<Utc>,
) -> Fido2CredentialRecord {
    Fido2CredentialRecord {
        credential_id_b64url: cred_id.to_owned(),
        approver_id: approver_id.to_owned(),
        aaguid: "fa2b99dc-9e39-4257-8f92-4a30d23c4118".to_owned(),
        attested_passkey_json: r#"{"stub":"passkey"}"#.to_owned(),
        p256_pubkey_sec1_hex: SAMPLE_PUBKEY_HEX.to_owned(),
        sign_count,
        seal: "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567".to_owned(),
        revoked_at_utc: None,
        created_at_utc: fmt_ts(created_at),
    }
}

/// Opens `count` independent 1-connection file-backed SQLite stores pointing at the same WAL
/// database so concurrency tests contend across real separate SQLite connections.
async fn open_independent_connections(db_path: &Path, count: usize) -> Vec<SqliteStore> {
    let mut stores = Vec::with_capacity(count);
    for _ in 0..count {
        let options = SqliteConnectOptions::new()
            .filename(db_path)
            .create_if_missing(false)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(StdDuration::from_secs(30));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .connect_with(options)
            .await
            .expect("open independent sqlite connection");
        stores.push(SqliteStore::from_pool(pool));
    }
    stores
}

// ---------------------------------------------------------------------------
// Runtime freeze state
// ---------------------------------------------------------------------------

#[tokio::test]
async fn runtime_freeze_seeded_toggle_and_missing_row_fails_closed() {
    let store = SqliteStore::open_in_memory().await.expect("open");

    let initial = store.get_ads_runtime_freeze().await.expect("seeded row");
    assert!(!initial.global_freeze);
    assert_eq!(initial.updated_by, "system:init");
    assert!(!store.is_ads_global_freeze().await.expect("not frozen"));

    let t1 = Utc::now();
    let frozen = store
        .set_ads_global_freeze(true, "cli:freeze", t1)
        .await
        .expect("freeze");
    assert!(frozen.global_freeze);
    assert_eq!(frozen.updated_by, "cli:freeze");
    assert!(store.is_ads_global_freeze().await.expect("is frozen"));

    let t2 = t1 + Duration::seconds(10);
    let unfrozen = store
        .set_ads_global_freeze(false, "fido2:alice", t2)
        .await
        .expect("unfreeze");
    assert!(!unfrozen.global_freeze);
    assert_eq!(unfrozen.updated_by, "fido2:alice");
    assert!(!store.is_ads_global_freeze().await.expect("unfrozen"));

    // Deleting the singleton row must make reads and unfreeze fail closed.
    sqlx::query("DELETE FROM runtime_state WHERE id = 1")
        .execute(store.pool())
        .await
        .expect("delete singleton");

    assert!(matches!(
        store.get_ads_runtime_freeze().await,
        Err(StoreError::CorruptData(_))
    ));
    assert!(matches!(
        store.is_ads_global_freeze().await,
        Err(StoreError::CorruptData(_))
    ));
    assert!(matches!(
        store
            .set_ads_global_freeze(false, "fido2:alice", t2 + Duration::seconds(1))
            .await,
        Err(StoreError::CorruptData(_))
    ));

    // Freezing still works defensively even if the singleton row was missing.
    let refrozen = store
        .set_ads_global_freeze(true, "emergency", t2 + Duration::seconds(2))
        .await
        .expect("emergency freeze");
    assert!(refrozen.global_freeze);
    assert!(store.is_ads_global_freeze().await.expect("frozen again"));
}

// ---------------------------------------------------------------------------
// Stage outbox & claim validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stage_outbox_insert_scoping_filter_reject_and_expire() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let t0 = Utc::now();

    let s1 = make_stage_row(
        "stage-1",
        "agent-a",
        "prof-1",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::minutes(10),
    );
    let s2 = make_stage_row(
        "stage-2",
        "agent-b",
        "prof-2",
        "campaign_management-update_target_bid",
        t0 + Duration::seconds(5),
        t0 + Duration::minutes(5),
    );
    let s3 = make_stage_row(
        "stage-3",
        "agent-a",
        "prof-1",
        "campaign_management-update_campaign_budget",
        t0 + Duration::seconds(10),
        t0 + Duration::minutes(20),
    );

    // Bad challenge hash is refused on insert.
    let mut bad_challenge = s1.clone();
    bad_challenge.challenge_sha256 = "0".repeat(64);
    assert!(matches!(
        store.insert_stage_outbox(&bad_challenge).await,
        Err(StoreError::InvalidInput(_))
    ));

    store.insert_stage_outbox(&s1).await.expect("insert s1");
    store.insert_stage_outbox(&s2).await.expect("insert s2");
    store.insert_stage_outbox(&s3).await.expect("insert s3");

    // Principal scoping prevents agents from reading another agent's stage items.
    assert_eq!(
        store
            .get_stage_outbox_for_principal("stage-1", "agent-a")
            .await
            .expect("get own")
            .expect("exists")
            .stage_id,
        "stage-1"
    );
    assert!(
        store
            .get_stage_outbox_for_principal("stage-1", "agent-b")
            .await
            .expect("get other")
            .is_none()
    );

    // Filtering & limit.
    let by_prof1 = store
        .list_stage_outbox(&StageListFilter {
            pinned_profile_id: Some("prof-1".to_owned()),
            ..Default::default()
        })
        .await
        .expect("list prof-1");
    assert_eq!(by_prof1.len(), 2);
    assert_eq!(by_prof1[0].stage_id, "stage-3");
    assert_eq!(by_prof1[1].stage_id, "stage-1");

    let limited = store
        .list_stage_outbox(&StageListFilter {
            limit: Some(1),
            ..Default::default()
        })
        .await
        .expect("list limit 1");
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].stage_id, "stage-3");

    // Rejecting s1 transitions PENDING -> REJECTED; rejecting again returns AlreadyResolved.
    assert_eq!(
        store
            .reject_stage_outbox("stage-1", "too large", t0 + Duration::minutes(1))
            .await
            .expect("reject s1"),
        StageTransitionOutcome::Transitioned
    );
    let s1_after = store
        .get_stage_outbox("stage-1")
        .await
        .expect("get s1")
        .expect("exists");
    assert_eq!(s1_after.status, StageStatus::Rejected);
    assert_eq!(s1_after.resolution_reason.as_deref(), Some("too large"));
    assert_eq!(
        store
            .reject_stage_outbox("stage-1", "again", t0 + Duration::minutes(2))
            .await
            .expect("reject s1 again"),
        StageTransitionOutcome::AlreadyResolved(StageStatus::Rejected)
    );
    assert_eq!(
        store
            .reject_stage_outbox("missing", "nope", t0)
            .await
            .expect("reject missing"),
        StageTransitionOutcome::NotFound
    );

    // Expiring at exact s2 expiry marks s2 EXPIRED and leaves s3 PENDING.
    let expired_count = store
        .expire_pending_stages(t0 + Duration::minutes(5))
        .await
        .expect("expire");
    assert_eq!(expired_count, 1);
    assert_eq!(
        store
            .get_stage_outbox("stage-2")
            .await
            .expect("get s2")
            .expect("exists")
            .status,
        StageStatus::Expired
    );
    assert_eq!(
        store
            .get_stage_outbox("stage-3")
            .await
            .expect("get s3")
            .expect("exists")
            .status,
        StageStatus::Pending
    );

    // Rejecting an already-expired pending item transitions it to EXPIRED instead of REJECTED.
    assert_eq!(
        store
            .reject_stage_outbox("stage-3", "late reject", t0 + Duration::minutes(25))
            .await
            .expect("reject expired"),
        StageTransitionOutcome::Expired
    );
    assert_eq!(
        store
            .get_stage_outbox("stage-3")
            .await
            .expect("get s3")
            .expect("exists")
            .status,
        StageStatus::Expired
    );
}

#[tokio::test]
async fn stage_claim_enforces_expiry_policy_hash_integrity_and_single_claim() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let t0 = Utc::now();

    // 1. Policy hash mismatch leaves row PENDING and writes no attempt.
    let s1 = make_stage_row(
        "stage-policy",
        "ppc-bot",
        "prof-1",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::minutes(10),
    );
    store.insert_stage_outbox(&s1).await.expect("insert");
    let mut wrong_policy_attempt = make_staged_attempt(
        "att-wrong-policy",
        &s1,
        AdsEntityType::Campaign,
        "camp-1",
        2500,
        t0 + Duration::seconds(5),
    );
    wrong_policy_attempt.policy_bundle_sha256 = "9".repeat(64);
    assert_eq!(
        store
            .claim_stage_and_record_attempt(&wrong_policy_attempt, t0 + Duration::seconds(5))
            .await
            .expect("claim wrong policy"),
        StageClaimOutcome::PolicyBundleChanged
    );
    assert_eq!(
        store
            .get_stage_outbox("stage-policy")
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Pending
    );
    assert!(
        store
            .get_mutation_attempt_by_stage("stage-policy")
            .await
            .unwrap()
            .is_none()
    );

    // 2. Exact expiry (now == expires_at) refuses claim and marks EXPIRED.
    let valid_attempt = make_staged_attempt(
        "att-expired",
        &s1,
        AdsEntityType::Campaign,
        "camp-1",
        2500,
        t0 + Duration::minutes(10),
    );
    assert_eq!(
        store
            .claim_stage_and_record_attempt(&valid_attempt, t0 + Duration::minutes(10))
            .await
            .expect("claim at exact expiry"),
        StageClaimOutcome::Expired
    );
    assert_eq!(
        store
            .get_stage_outbox("stage-policy")
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Expired
    );
    assert!(
        store
            .get_mutation_attempt("att-expired")
            .await
            .unwrap()
            .is_none()
    );

    // 3. Tampered challenge_sha256 in SQLite fails closed.
    let s2 = make_stage_row(
        "stage-tampered",
        "ppc-bot",
        "prof-1",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::minutes(10),
    );
    store.insert_stage_outbox(&s2).await.expect("insert s2");
    sqlx::query("UPDATE stage_outbox SET challenge_sha256 = ?1 WHERE stage_id = 'stage-tampered'")
        .bind("f".repeat(64))
        .execute(store.pool())
        .await
        .expect("tamper challenge");
    let att_tampered = make_staged_attempt(
        "att-tampered",
        &s2,
        AdsEntityType::Campaign,
        "camp-1",
        2500,
        t0 + Duration::seconds(1),
    );
    assert!(matches!(
        store
            .claim_stage_and_record_attempt(&att_tampered, t0 + Duration::seconds(1))
            .await,
        Err(StoreError::CorruptData(_))
    ));

    // 4. Happy-path claim succeeds once, records IN_FLIGHT attempt, and refuses second claim.
    let s3 = make_stage_row(
        "stage-ok",
        "ppc-bot",
        "prof-1",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::minutes(10),
    );
    store.insert_stage_outbox(&s3).await.expect("insert s3");
    let att1 = make_staged_attempt(
        "att-ok-1",
        &s3,
        AdsEntityType::Campaign,
        "camp-1",
        3000,
        t0 + Duration::seconds(10),
    );
    let claimed = store
        .claim_stage_and_record_attempt(&att1, t0 + Duration::seconds(10))
        .await
        .expect("claim ok");
    assert!(
        matches!(claimed, StageClaimOutcome::Claimed(ref row) if row.status == StageStatus::Approved)
    );
    let stored_att = store
        .get_mutation_attempt("att-ok-1")
        .await
        .unwrap()
        .expect("attempt saved");
    assert_eq!(stored_att.status, AttemptStatus::InFlight);
    assert_eq!(stored_att.stage_id.as_deref(), Some("stage-ok"));

    let att2 = make_staged_attempt(
        "att-ok-2",
        &s3,
        AdsEntityType::Campaign,
        "camp-1",
        3000,
        t0 + Duration::seconds(11),
    );
    assert_eq!(
        store
            .claim_stage_and_record_attempt(&att2, t0 + Duration::seconds(11))
            .await
            .expect("second claim"),
        StageClaimOutcome::AlreadyResolved(StageStatus::Approved)
    );
}

// ---------------------------------------------------------------------------
// Finalization outcomes & startup recovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn attempt_finalization_all_outcomes_auto_staged_budget_and_bid() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let t0 = Utc::now();

    // 1. Staged budget SUCCEEDED -> EXECUTED + receipt + ledger.
    let s_ok = make_stage_row(
        "stage-budget-ok",
        "ppc-bot",
        "prof-1",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::minutes(10),
    );
    store.insert_stage_outbox(&s_ok).await.unwrap();
    let att_ok = make_staged_attempt(
        "att-budget-ok",
        &s_ok,
        AdsEntityType::Campaign,
        "camp-1",
        2500,
        t0 + Duration::seconds(1),
    );
    assert!(matches!(
        store
            .claim_stage_and_record_attempt(&att_ok, t0 + Duration::seconds(1))
            .await
            .unwrap(),
        StageClaimOutcome::Claimed(_)
    ));

    // Callback error rolls back cleanly, leaving attempt IN_FLIGHT.
    let err_res: Result<_, StoreError> = store
        .finalize_attempt_with_receipt(
            "att-budget-ok",
            UpstreamWriteOutcome::Succeeded,
            &fmt_ts(t0 + Duration::seconds(2)),
            t0 + Duration::seconds(2),
            None,
            |_| Err(StoreError::InvalidInput("signer failed".to_owned())),
        )
        .await;
    assert!(err_res.is_err());
    assert_eq!(
        store
            .get_mutation_attempt("att-budget-ok")
            .await
            .unwrap()
            .unwrap()
            .status,
        AttemptStatus::InFlight
    );

    let fin_ok = store
        .finalize_attempt_with_receipt(
            "att-budget-ok",
            UpstreamWriteOutcome::Succeeded,
            &fmt_ts(t0 + Duration::seconds(2)),
            t0 + Duration::seconds(2),
            None,
            |prev| {
                assert!(prev.is_none(), "first receipt must be genesis");
                Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                    &att_ok,
                    "rcpt-1",
                    prev,
                    UpstreamWriteOutcome::Succeeded,
                    t0 + Duration::seconds(2),
                ))
            },
        )
        .await
        .expect("finalize ok");
    assert_eq!(fin_ok.attempt.attempt_status, AttemptStatus::Executed);
    assert!(fin_ok.attempt.ledger_recorded);
    assert!(fin_ok.receipt_row.prev_receipt_sha256.is_none());
    assert_eq!(
        store
            .get_stage_outbox("stage-budget-ok")
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Executed
    );
    assert_eq!(
        store
            .rolling_24h_budget_increase_bps("prof-1", "camp-1", t0 + Duration::seconds(5))
            .await
            .unwrap(),
        2500
    );

    // Double-finalizing fails closed.
    assert!(
        store
            .finalize_attempt_with_receipt(
                "att-budget-ok",
                UpstreamWriteOutcome::Succeeded,
                &fmt_ts(t0 + Duration::seconds(3)),
                t0 + Duration::seconds(3),
                None,
                |prev| {
                    Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                        &att_ok,
                        "rcpt-dup",
                        prev,
                        UpstreamWriteOutcome::Succeeded,
                        t0 + Duration::seconds(3),
                    ))
                },
            )
            .await
            .is_err()
    );

    // 2. Auto budget SUCCEEDED -> chains onto rcpt-1 and adds to ledger.
    let att_auto = make_auto_attempt(
        "att-auto-ok",
        "prof-1",
        AdsEntityType::Campaign,
        "camp-1",
        "campaign_management-update_campaign_budget",
        600,
        t0 + Duration::seconds(3),
    );
    store.record_auto_mutation_attempt(&att_auto).await.unwrap();
    let fin_auto = store
        .finalize_attempt_with_receipt(
            "att-auto-ok",
            UpstreamWriteOutcome::Succeeded,
            &fmt_ts(t0 + Duration::seconds(4)),
            t0 + Duration::seconds(4),
            None,
            |prev| {
                assert_eq!(
                    prev.as_deref(),
                    Some(fin_ok.receipt_row.payload_sha256.as_str())
                );
                Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                    &att_auto,
                    "rcpt-2",
                    prev,
                    UpstreamWriteOutcome::Succeeded,
                    t0 + Duration::seconds(4),
                ))
            },
        )
        .await
        .expect("finalize auto");
    assert_eq!(
        fin_auto.receipt_row.prev_receipt_sha256.as_deref(),
        Some(fin_ok.receipt_row.payload_sha256.as_str())
    );
    assert_eq!(
        store
            .rolling_24h_budget_increase_bps("prof-1", "camp-1", t0 + Duration::seconds(5))
            .await
            .unwrap(),
        3100
    );

    // 3. Staged NOT SENT -> FAILED, no receipt, no ledger.
    let s_ns = make_stage_row(
        "stage-not-sent",
        "ppc-bot",
        "prof-1",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::minutes(10),
    );
    store.insert_stage_outbox(&s_ns).await.unwrap();
    let att_ns = make_staged_attempt(
        "att-not-sent",
        &s_ns,
        AdsEntityType::Campaign,
        "camp-1",
        4000,
        t0 + Duration::seconds(5),
    );
    store
        .claim_stage_and_record_attempt(&att_ns, t0 + Duration::seconds(5))
        .await
        .unwrap();
    let fin_ns = store
        .finalize_attempt_not_sent(
            "att-not-sent",
            t0 + Duration::seconds(6),
            "upstream connect refused",
        )
        .await
        .expect("finalize not sent");
    assert_eq!(fin_ns.attempt_status, AttemptStatus::Failed);
    assert!(!fin_ns.ledger_recorded);
    let s_ns_after = store
        .get_stage_outbox("stage-not-sent")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s_ns_after.status, StageStatus::Failed);
    assert_eq!(
        s_ns_after.resolution_reason.as_deref(),
        Some("upstream connect refused")
    );
    assert_eq!(
        store
            .rolling_24h_budget_increase_bps("prof-1", "camp-1", t0 + Duration::seconds(7))
            .await
            .unwrap(),
        3100
    );

    // 4. Auto REFUSED -> FAILED, receipt written, NO ledger entry.
    let att_ref = make_auto_attempt(
        "att-refused",
        "prof-1",
        AdsEntityType::Campaign,
        "camp-1",
        "campaign_management-update_campaign_budget",
        900,
        t0 + Duration::seconds(7),
    );
    store.record_auto_mutation_attempt(&att_ref).await.unwrap();
    let fin_ref = store
        .finalize_attempt_with_receipt(
            "att-refused",
            UpstreamWriteOutcome::Refused,
            &fmt_ts(t0 + Duration::seconds(8)),
            t0 + Duration::seconds(8),
            Some("amazon returned 400"),
            |prev| {
                Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                    &att_ref,
                    "rcpt-3",
                    prev,
                    UpstreamWriteOutcome::Refused,
                    t0 + Duration::seconds(8),
                ))
            },
        )
        .await
        .expect("finalize refused");
    assert_eq!(fin_ref.attempt.attempt_status, AttemptStatus::Failed);
    assert!(!fin_ref.attempt.ledger_recorded);
    assert_eq!(
        store
            .rolling_24h_budget_increase_bps("prof-1", "camp-1", t0 + Duration::seconds(9))
            .await
            .unwrap(),
        3100
    );

    // 5. Staged bid UNKNOWN -> UNKNOWN, receipt written, AND counted in target_updates_24h!
    let s_bid = make_stage_row(
        "stage-bid-unk",
        "ppc-bot",
        "prof-1",
        "campaign_management-update_target_bid",
        t0,
        t0 + Duration::minutes(10),
    );
    store.insert_stage_outbox(&s_bid).await.unwrap();
    let att_bid = make_staged_attempt(
        "att-bid-unk",
        &s_bid,
        AdsEntityType::Target,
        "tgt-9",
        -750,
        t0 + Duration::seconds(9),
    );
    store
        .claim_stage_and_record_attempt(&att_bid, t0 + Duration::seconds(9))
        .await
        .unwrap();
    let fin_bid = store
        .finalize_attempt_with_receipt(
            "att-bid-unk",
            UpstreamWriteOutcome::Unknown,
            &fmt_ts(t0 + Duration::seconds(10)),
            t0 + Duration::seconds(10),
            Some("upstream timed out"),
            |prev| {
                Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                    &att_bid,
                    "rcpt-4",
                    prev,
                    UpstreamWriteOutcome::Unknown,
                    t0 + Duration::seconds(10),
                ))
            },
        )
        .await
        .expect("finalize unknown bid");
    assert_eq!(fin_bid.attempt.attempt_status, AttemptStatus::Unknown);
    assert!(fin_bid.attempt.ledger_recorded);
    assert_eq!(
        store
            .get_stage_outbox("stage-bid-unk")
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Unknown
    );
    assert_eq!(
        store
            .target_updates_24h("prof-1", "tgt-9", t0 + Duration::seconds(11))
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn startup_recovery_finds_and_recovers_in_flight_and_orphaned_rows() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let t0 = Utc::now();

    // Auto IN_FLIGHT attempt (oldest).
    let att_auto = make_auto_attempt(
        "att-crash-auto",
        "prof-1",
        AdsEntityType::Campaign,
        "camp-crash",
        "campaign_management-update_campaign_budget",
        1200,
        t0,
    );
    store.record_auto_mutation_attempt(&att_auto).await.unwrap();

    // Staged IN_FLIGHT bid attempt (newer).
    let s_crash = make_stage_row(
        "stage-crash-bid",
        "ppc-bot",
        "prof-1",
        "campaign_management-update_target_bid",
        t0,
        t0 + Duration::minutes(10),
    );
    store.insert_stage_outbox(&s_crash).await.unwrap();
    let att_staged = make_staged_attempt(
        "att-crash-bid",
        &s_crash,
        AdsEntityType::Target,
        "tgt-crash",
        800,
        t0 + Duration::seconds(5),
    );
    store
        .claim_stage_and_record_attempt(&att_staged, t0 + Duration::seconds(5))
        .await
        .unwrap();

    // Orphaned APPROVED stage row without an attempt row.
    let s_orphan = make_stage_row(
        "stage-orphan",
        "ppc-bot",
        "prof-1",
        "campaign_management-update_campaign_budget",
        t0 + Duration::seconds(6),
        t0 + Duration::minutes(10),
    );
    store.insert_stage_outbox(&s_orphan).await.unwrap();
    sqlx::query("UPDATE stage_outbox SET status = 'APPROVED' WHERE stage_id = 'stage-orphan'")
        .execute(store.pool())
        .await
        .unwrap();

    let recovery = store.find_startup_recovery_items().await.expect("recovery");
    assert_eq!(recovery.in_flight_attempts.len(), 2);
    assert_eq!(recovery.in_flight_attempts[0].attempt_id, "att-crash-auto");
    assert_eq!(recovery.in_flight_attempts[1].attempt_id, "att-crash-bid");
    assert_eq!(recovery.orphaned_approved_stages.len(), 1);
    assert_eq!(
        recovery.orphaned_approved_stages[0].stage_id,
        "stage-orphan"
    );

    let recover_at = t0 + Duration::seconds(30);
    for (idx, attempt) in recovery.in_flight_attempts.iter().enumerate() {
        store
            .finalize_attempt_with_receipt(
                &attempt.attempt_id,
                UpstreamWriteOutcome::Unknown,
                &fmt_ts(recover_at),
                recover_at,
                Some("recovered on startup"),
                |prev| {
                    Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                        attempt,
                        &format!("rcpt-recover-{idx}"),
                        prev,
                        UpstreamWriteOutcome::Unknown,
                        recover_at,
                    ))
                },
            )
            .await
            .expect("recover attempt");
    }

    assert!(
        store
            .mark_orphaned_approved_stage_unknown(
                "stage-orphan",
                recover_at,
                "orphaned approved row recovered on startup"
            )
            .await
            .unwrap()
    );

    // Recovered items count in the 24h ledger and leave zero items needing recovery.
    assert_eq!(
        store
            .rolling_24h_budget_increase_bps("prof-1", "camp-crash", recover_at)
            .await
            .unwrap(),
        1200
    );
    assert_eq!(
        store
            .target_updates_24h("prof-1", "tgt-crash", recover_at)
            .await
            .unwrap(),
        1
    );
    let after = store.find_startup_recovery_items().await.unwrap();
    assert!(after.in_flight_attempts.is_empty());
    assert!(after.orphaned_approved_stages.is_empty());
}

// ---------------------------------------------------------------------------
// 24-hour ledger exactness
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ledger_sums_over_exact_24h_boundary_mixed_formats_and_fail_closed_errors() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let now = DateTime::parse_from_rfc3339("2026-12-27T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let cutoff = now - Duration::hours(24); // 2026-12-26T12:00:00Z

    let entries = [
        // Excluded: 1ns before exact 24h boundary.
        (
            "prof-1",
            AdsEntityType::Campaign,
            "camp-1",
            500,
            fmt_ts(cutoff - Duration::nanoseconds(1)),
        ),
        // Excluded: 1s before boundary in whole-seconds RFC 3339 format.
        (
            "prof-1",
            AdsEntityType::Campaign,
            "camp-1",
            700,
            (cutoff - Duration::seconds(1)).to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
        // Included: exact 24h boundary in whole-seconds RFC 3339 format.
        (
            "prof-1",
            AdsEntityType::Campaign,
            "camp-1",
            300,
            cutoff.to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
        // Included: 1ns after boundary in nanoseconds format.
        (
            "prof-1",
            AdsEntityType::Campaign,
            "camp-1",
            400,
            fmt_ts(cutoff + Duration::nanoseconds(1)),
        ),
        // Negative decrease must NOT reduce cumulative budget increase.
        (
            "prof-1",
            AdsEntityType::Campaign,
            "camp-1",
            -1000,
            fmt_ts(now - Duration::hours(1)),
        ),
        // Included: non-Z timezone offset (+02:00 == 11:30:00Z).
        (
            "prof-1",
            AdsEntityType::Campaign,
            "camp-1",
            250,
            "2026-12-27T13:30:00+02:00".to_owned(),
        ),
        // Excluded: different campaign.
        (
            "prof-1",
            AdsEntityType::Campaign,
            "camp-other",
            999,
            fmt_ts(now - Duration::minutes(10)),
        ),
        // Excluded: different profile.
        (
            "prof-other",
            AdsEntityType::Campaign,
            "camp-1",
            888,
            fmt_ts(now - Duration::minutes(10)),
        ),
        // Target updates: 1ns before boundary excluded; exact boundary, negative, and positive included.
        (
            "prof-1",
            AdsEntityType::Target,
            "tgt-1",
            100,
            fmt_ts(cutoff - Duration::nanoseconds(1)),
        ),
        (
            "prof-1",
            AdsEntityType::Target,
            "tgt-1",
            -200,
            cutoff.to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
        (
            "prof-1",
            AdsEntityType::Target,
            "tgt-1",
            0,
            fmt_ts(now - Duration::hours(2)),
        ),
        (
            "prof-1",
            AdsEntityType::Target,
            "tgt-1",
            150,
            fmt_ts(now - Duration::minutes(5)),
        ),
    ];

    for (profile_id, entity_type, entity_id, delta_bps, executed_at_utc) in entries {
        store
            .insert_mutation_ledger_entry(&MutationLedgerEntry {
                profile_id: profile_id.to_owned(),
                entity_type,
                entity_id: entity_id.to_owned(),
                tool_name: match entity_type {
                    AdsEntityType::Campaign => {
                        "campaign_management-update_campaign_budget".to_owned()
                    }
                    AdsEntityType::Target => "campaign_management-update_target_bid".to_owned(),
                },
                delta_bps,
                delta_cents: delta_bps,
                executed_at_utc,
                attempt_id: None,
            })
            .await
            .expect("insert ledger entry");
    }

    assert_eq!(
        store
            .rolling_24h_budget_increase_bps("prof-1", "camp-1", now)
            .await
            .unwrap(),
        950
    );
    assert_eq!(
        store
            .target_updates_24h("prof-1", "tgt-1", now)
            .await
            .unwrap(),
        3
    );

    // Overflow fails closed.
    store
        .insert_mutation_ledger_entry(&MutationLedgerEntry {
            profile_id: "prof-1".to_owned(),
            entity_type: AdsEntityType::Campaign,
            entity_id: "camp-overflow".to_owned(),
            tool_name: "campaign_management-update_campaign_budget".to_owned(),
            delta_bps: i64::MAX,
            delta_cents: i64::MAX,
            executed_at_utc: fmt_ts(now - Duration::minutes(2)),
            attempt_id: None,
        })
        .await
        .unwrap();
    store
        .insert_mutation_ledger_entry(&MutationLedgerEntry {
            profile_id: "prof-1".to_owned(),
            entity_type: AdsEntityType::Campaign,
            entity_id: "camp-overflow".to_owned(),
            tool_name: "campaign_management-update_campaign_budget".to_owned(),
            delta_bps: 1,
            delta_cents: 1,
            executed_at_utc: fmt_ts(now - Duration::minutes(1)),
            attempt_id: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        store
            .rolling_24h_budget_increase_bps("prof-1", "camp-overflow", now)
            .await,
        Err(StoreError::ArithmeticOverflow(_))
    ));

    // Malformed timestamp fails closed with CorruptData.
    sqlx::query(
        "INSERT INTO mutation_ledger_24h \
         (profile_id, entity_type, entity_id, tool_name, delta_bps, executed_at_utc) \
         VALUES ('prof-1', 'campaign', 'camp-corrupt', 'update_campaign_budget', 100, 'not-a-date')",
    )
    .execute(store.pool())
    .await
    .unwrap();
    assert!(matches!(
        store
            .rolling_24h_budget_increase_bps("prof-1", "camp-corrupt", now)
            .await,
        Err(StoreError::CorruptData(_))
    ));
}

// ---------------------------------------------------------------------------
// FIDO2 credentials & triggers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fido2_credentials_lifecycle_counter_rules_and_triggers() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let t0 = Utc::now();

    assert_eq!(store.count_active_fido2_credentials().await.unwrap(), 0);

    let c1 = make_fido2_cred("cred-1", "alice", 0, t0);
    let c2 = make_fido2_cred("cred-2", "bob", 0, t0 + Duration::seconds(1));

    // Bootstrap first key succeeds once, then refuses a second bootstrap.
    assert!(store.insert_first_fido2_credential(&c1).await.unwrap());
    assert!(!store.insert_first_fido2_credential(&c2).await.unwrap());

    // Normal enrolment adds second key.
    store.insert_fido2_credential(&c2).await.unwrap();
    assert_eq!(store.count_active_fido2_credentials().await.unwrap(), 2);

    // Counter rules on cred-1: 0->0 allowed, 0->1 allowed, 1->1 refused, 1->0 refused, 1->42 allowed.
    assert!(store.advance_fido2_sign_count("cred-1", 0).await.unwrap());
    assert!(store.advance_fido2_sign_count("cred-1", 1).await.unwrap());
    assert!(!store.advance_fido2_sign_count("cred-1", 1).await.unwrap());
    assert!(!store.advance_fido2_sign_count("cred-1", 0).await.unwrap());
    assert!(store.advance_fido2_sign_count("cred-1", 42).await.unwrap());
    assert!(!store.advance_fido2_sign_count("cred-1", 41).await.unwrap());
    assert!(!store.advance_fido2_sign_count("cred-1", 42).await.unwrap());
    assert!(!store.advance_fido2_sign_count("unknown", 1).await.unwrap());

    // Revoking cred-2 (still at sign_count=0) updates seal atomically and blocks even 0->0 and higher counters.
    let revoked_seal = "feedface0123456789abcdef0123456789abcdef0123456789abcdef01234567";
    let revoked_ts = fmt_ts(t0 + Duration::seconds(5));
    assert!(
        store
            .revoke_fido2_credential("cred-2", &revoked_ts, revoked_seal)
            .await
            .unwrap()
    );
    assert!(
        !store
            .revoke_fido2_credential("cred-2", &fmt_ts(t0 + Duration::seconds(6)), revoked_seal)
            .await
            .unwrap()
    );
    assert!(
        store
            .get_active_fido2_credential("cred-2")
            .await
            .unwrap()
            .is_none()
    );
    let revoked_row = store
        .get_fido2_credential("cred-2")
        .await
        .unwrap()
        .expect("revoked row retained");
    assert_eq!(
        revoked_row.revoked_at_utc.as_deref(),
        Some(revoked_ts.as_str())
    );
    assert_eq!(revoked_row.seal, revoked_seal);
    assert!(!store.advance_fido2_sign_count("cred-2", 0).await.unwrap());
    assert!(!store.advance_fido2_sign_count("cred-2", 10).await.unwrap());

    // Export keys: active-only vs including revoked (for historical receipts).
    assert_eq!(
        store
            .export_approver_public_keys(false)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store.export_approver_public_keys(true).await.unwrap().len(),
        2
    );

    // SQLite defense-in-depth triggers must block tampering, unrevoking, unsealed revocation, regression, and deletion.
    assert!(
        sqlx::query(
            "UPDATE fido2_credentials SET approver_id = 'eve' WHERE credential_id_b64url = 'cred-1'"
        )
        .execute(store.pool())
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "UPDATE fido2_credentials SET seal = 'forged' WHERE credential_id_b64url = 'cred-1'"
        )
        .execute(store.pool())
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "UPDATE fido2_credentials SET revoked_at_utc = ?1 WHERE credential_id_b64url = 'cred-1'"
        )
        .bind(&revoked_ts)
        .execute(store.pool())
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "UPDATE fido2_credentials SET revoked_at_utc = ?1, seal = '' WHERE credential_id_b64url = 'cred-1'"
        )
        .bind(&revoked_ts)
        .execute(store.pool())
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "UPDATE fido2_credentials SET sign_count = 10 WHERE credential_id_b64url = 'cred-1'"
        )
        .execute(store.pool())
        .await
        .is_err()
    );
    assert!(
        sqlx::query("UPDATE fido2_credentials SET revoked_at_utc = NULL WHERE credential_id_b64url = 'cred-2'")
            .execute(store.pool())
            .await
            .is_err()
    );
    assert!(
        sqlx::query(
            "UPDATE fido2_credentials SET revoked_at_utc = ?1 WHERE credential_id_b64url = 'cred-2'"
        )
        .bind(fmt_ts(t0 + Duration::seconds(99)))
        .execute(store.pool())
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "UPDATE fido2_credentials SET seal = 'forged' WHERE credential_id_b64url = 'cred-2'"
        )
        .execute(store.pool())
        .await
        .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM fido2_credentials WHERE credential_id_b64url = 'cred-1'")
            .execute(store.pool())
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// Issued nonces & triggers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn issued_nonces_binding_expiry_use_once_prune_and_trigger() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let t0 = Utc::now();

    let nonce = IssuedNonceRecord {
        nonce_b64url: "nonce-alpha".to_owned(),
        purpose: NoncePurpose::StageApprove,
        subject: "stage-1".to_owned(),
        approver_id: "alice".to_owned(),
        created_at_utc: fmt_ts(t0),
        expires_at_utc: fmt_ts(t0 + Duration::minutes(5)),
        used_at_utc: None,
    };
    store.insert_issued_nonce(&nonce).await.expect("insert");

    // Wrong purpose, subject, or approver must be refused.
    assert_eq!(
        store
            .consume_issued_nonce(
                "nonce-alpha",
                NoncePurpose::ControlUnfreeze,
                "stage-1",
                "alice",
                t0 + Duration::seconds(1),
            )
            .await
            .unwrap(),
        NonceConsumeOutcome::BindingMismatch
    );
    assert_eq!(
        store
            .consume_issued_nonce(
                "nonce-alpha",
                NoncePurpose::StageApprove,
                "stage-2",
                "alice",
                t0 + Duration::seconds(1),
            )
            .await
            .unwrap(),
        NonceConsumeOutcome::BindingMismatch
    );
    assert_eq!(
        store
            .consume_issued_nonce(
                "nonce-alpha",
                NoncePurpose::StageApprove,
                "stage-1",
                "bob",
                t0 + Duration::seconds(1),
            )
            .await
            .unwrap(),
        NonceConsumeOutcome::BindingMismatch
    );
    assert_eq!(
        store
            .consume_issued_nonce(
                "missing",
                NoncePurpose::StageApprove,
                "stage-1",
                "alice",
                t0 + Duration::seconds(1),
            )
            .await
            .unwrap(),
        NonceConsumeOutcome::NotFound
    );

    // Exact expiry refuses consumption.
    assert_eq!(
        store
            .consume_issued_nonce(
                "nonce-alpha",
                NoncePurpose::StageApprove,
                "stage-1",
                "alice",
                t0 + Duration::minutes(5),
            )
            .await
            .unwrap(),
        NonceConsumeOutcome::Expired
    );

    // Valid consumption succeeds once, then reports AlreadyUsed.
    let consumed = store
        .consume_issued_nonce(
            "nonce-alpha",
            NoncePurpose::StageApprove,
            "stage-1",
            "alice",
            t0 + Duration::minutes(1),
        )
        .await
        .unwrap();
    assert!(matches!(consumed, NonceConsumeOutcome::Consumed(rec) if rec.used_at_utc.is_some()));
    assert_eq!(
        store
            .consume_issued_nonce(
                "nonce-alpha",
                NoncePurpose::StageApprove,
                "stage-1",
                "alice",
                t0 + Duration::minutes(2),
            )
            .await
            .unwrap(),
        NonceConsumeOutcome::AlreadyUsed
    );

    // Trigger prevents resetting used_at_utc back to NULL.
    assert!(
        sqlx::query(
            "UPDATE ads_issued_nonces SET used_at_utc = NULL WHERE nonce_b64url = 'nonce-alpha'"
        )
        .execute(store.pool())
        .await
        .is_err()
    );

    // Pruning before expiry keeps the used nonce; pruning at expiry removes it.
    assert_eq!(
        store
            .prune_expired_nonces(t0 + Duration::minutes(4))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .prune_expired_nonces(t0 + Duration::minutes(5))
            .await
            .unwrap(),
        1
    );
    assert!(
        store
            .get_issued_nonce("nonce-alpha")
            .await
            .unwrap()
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// TOTP windows & persistent lockout across restart
// ---------------------------------------------------------------------------

#[tokio::test]
async fn totp_windows_and_lockout_persist_across_restart() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy-totp.db");
    let t0 = Utc::now();

    {
        let store = SqliteStore::open(&db_path).await.expect("open");

        assert!(
            store
                .consume_totp_window("alice", 1_700_000_010, "stage-1")
                .await
                .unwrap()
        );
        // Same approver + window is rejected even for a different stage.
        assert!(
            !store
                .consume_totp_window("alice", 1_700_000_010, "stage-2")
                .await
                .unwrap()
        );
        // Different approver in the same window or same approver in the next window is allowed.
        assert!(
            store
                .consume_totp_window("bob", 1_700_000_010, "stage-1")
                .await
                .unwrap()
        );
        assert!(
            store
                .consume_totp_window("alice", 1_700_000_040, "stage-2")
                .await
                .unwrap()
        );

        for i in 0..4 {
            let count = store
                .record_totp_failure("alice", t0 + Duration::seconds(i * 10))
                .await
                .unwrap();
            assert_eq!(count, (i + 1) as u32);
            assert!(
                !store
                    .is_totp_locked_out("alice", t0 + Duration::seconds(i * 10))
                    .await
                    .unwrap()
            );
        }
        let fifth = store
            .record_totp_failure("alice", t0 + Duration::seconds(40))
            .await
            .unwrap();
        assert_eq!(fifth, 5);
        assert!(
            store
                .is_totp_locked_out("alice", t0 + Duration::seconds(40))
                .await
                .unwrap()
        );
        store.close().await;
    }

    // Reopen database to simulate process restart: used window and lockout must survive.
    let reopened = SqliteStore::open(&db_path).await.expect("reopen");
    assert!(
        reopened
            .is_totp_window_used("alice", 1_700_000_010)
            .await
            .unwrap()
    );
    assert!(
        !reopened
            .consume_totp_window("alice", 1_700_000_010, "stage-after-restart")
            .await
            .unwrap()
    );
    assert!(
        reopened
            .is_totp_locked_out("alice", t0 + Duration::seconds(60))
            .await
            .unwrap()
    );
    // Still locked out at exact 15 minutes from first failure.
    assert!(
        reopened
            .is_totp_locked_out("alice", t0 + Duration::seconds(TOTP_LOCKOUT_WINDOW_SECS))
            .await
            .unwrap()
    );
    // First failure ages out 1ns past 15 minutes, leaving 4 failures.
    let after_window = t0 + Duration::seconds(TOTP_LOCKOUT_WINDOW_SECS) + Duration::nanoseconds(1);
    assert_eq!(
        reopened
            .count_recent_totp_failures("alice", after_window)
            .await
            .unwrap(),
        4
    );
    assert!(
        !reopened
            .is_totp_locked_out("alice", after_window)
            .await
            .unwrap()
    );
    assert_eq!(
        reopened
            .prune_expired_totp_failures(after_window)
            .await
            .unwrap(),
        1
    );
    reopened.close().await;
}

// ---------------------------------------------------------------------------
// Spend receipts append, triggers, and NDJSON export
// ---------------------------------------------------------------------------

#[tokio::test]
async fn spend_receipts_chain_triggers_and_ndjson_export() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let t0 = Utc::now();

    let (r1, _) = store
        .append_spend_receipt("prof-a", |prev| {
            Ok::<_, StoreError>(build_standalone_receipt("prof-a", "rcpt-a1", prev, t0))
        })
        .await
        .expect("a1");
    let (rb1, _) = store
        .append_spend_receipt("prof-b", |prev| {
            assert!(prev.is_none(), "prof-b gets its own genesis");
            Ok::<_, StoreError>(build_standalone_receipt(
                "prof-b",
                "rcpt-b1",
                prev,
                t0 + Duration::seconds(1),
            ))
        })
        .await
        .expect("b1");
    let (r2, _) = store
        .append_spend_receipt("prof-a", |prev| {
            assert_eq!(prev.as_deref(), Some(r1.payload_sha256.as_str()));
            Ok::<_, StoreError>(build_standalone_receipt(
                "prof-a",
                "rcpt-a2",
                prev,
                t0 + Duration::seconds(2),
            ))
        })
        .await
        .expect("a2");

    assert_eq!(
        store
            .get_spend_receipt_head("prof-a")
            .await
            .unwrap()
            .unwrap()
            .receipt_id,
        "rcpt-a2"
    );
    assert_eq!(
        store
            .get_spend_receipt_by_id("rcpt-b1")
            .await
            .unwrap()
            .unwrap()
            .seq,
        rb1.seq
    );

    // Partial unique index must block a second genesis receipt for prof-a.
    assert!(
        sqlx::query(
            "INSERT INTO spend_receipts \
             (receipt_id, pinned_profile_id, prev_receipt_sha256, payload_sha256, payload_jcs, signature_json, created_at_utc) \
             VALUES ('rcpt-dup-genesis', 'prof-a', NULL, 'aaaa', '{}', '{}', ?1)",
        )
        .bind(fmt_ts(t0))
        .execute(store.pool())
        .await
        .is_err()
    );

    // Append-only triggers block UPDATE and DELETE.
    assert!(
        sqlx::query("UPDATE spend_receipts SET payload_jcs = '{}' WHERE receipt_id = 'rcpt-a1'")
            .execute(store.pool())
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM spend_receipts WHERE receipt_id = 'rcpt-a1'")
            .execute(store.pool())
            .await
            .is_err()
    );

    // Export NDJSON for prof-a only.
    let ndjson = store
        .export_spend_receipts_ndjson(&SpendReceiptExportFilter {
            pinned_profile_id: Some("prof-a".to_owned()),
            ..Default::default()
        })
        .await
        .expect("export ndjson");
    let lines: Vec<&str> = ndjson.lines().collect();
    assert_eq!(lines.len(), 2);
    let parsed1: SignedSpendReceipt = serde_json::from_str(lines[0]).expect("parse line 1");
    let parsed2: SignedSpendReceipt = serde_json::from_str(lines[1]).expect("parse line 2");
    assert_eq!(parsed1.payload.receipt_id, "rcpt-a1");
    assert!(parsed1.payload.prev_receipt_sha256.is_none());
    assert_eq!(parsed2.payload.receipt_id, "rcpt-a2");
    assert_eq!(
        parsed2.payload.prev_receipt_sha256.as_deref(),
        Some(r1.payload_sha256.as_str())
    );
    assert_eq!(parsed2.signature.payload_sha256, r2.payload_sha256);

    // Time-window and after_seq filtering.
    let filtered = store
        .export_spend_receipts(&SpendReceiptExportFilter {
            since: Some(t0 + Duration::seconds(1)),
            until: Some(t0 + Duration::seconds(1)),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].receipt_id, "rcpt-b1");
}

// ---------------------------------------------------------------------------
// Real concurrent connection stress tests (50 independent connections each)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_50_claims_of_one_stage_row_give_one_winner() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent-claims.db");
    let t0 = Utc::now();

    let setup = SqliteStore::open(&db_path).await.expect("setup");
    let stage = make_stage_row(
        "stage-race",
        "ppc-bot",
        "prof-race",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::minutes(10),
    );
    setup.insert_stage_outbox(&stage).await.expect("insert");

    let stores = open_independent_connections(&db_path, 50).await;
    let barrier = Arc::new(Barrier::new(50));
    let mut handles = Vec::with_capacity(50);

    for (idx, store) in stores.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        let stage = stage.clone();
        handles.push(tokio::spawn(async move {
            let attempt = make_staged_attempt(
                &format!("att-race-{idx}"),
                &stage,
                AdsEntityType::Campaign,
                "camp-1",
                2500,
                t0 + Duration::seconds(1),
            );
            barrier.wait().await;
            let outcome = store
                .claim_stage_and_record_attempt(&attempt, t0 + Duration::seconds(1))
                .await;
            store.close().await;
            outcome
        }));
    }

    let mut winners = 0usize;
    let mut losers = 0usize;
    for handle in handles {
        match handle.await.expect("join").expect("no sqlite error") {
            StageClaimOutcome::Claimed(_) => winners += 1,
            StageClaimOutcome::AlreadyResolved(StageStatus::Approved) => losers += 1,
            other => panic!("unexpected claim outcome: {other:?}"),
        }
    }

    assert_eq!(
        winners, 1,
        "exactly one concurrent caller may claim the row"
    );
    assert_eq!(losers, 49);

    let attempt_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mutation_attempts WHERE stage_id = 'stage-race'")
            .fetch_one(setup.pool())
            .await
            .unwrap();
    assert_eq!(attempt_count, 1);
    setup.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_50_receipt_appends_give_one_unbroken_chain() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent-receipts.db");
    let t0 = Utc::now();

    let setup = SqliteStore::open(&db_path).await.expect("setup");
    let stores = open_independent_connections(&db_path, 50).await;
    let barrier = Arc::new(Barrier::new(50));
    let mut handles = Vec::with_capacity(50);

    for (idx, store) in stores.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let ts = t0 + Duration::milliseconds(idx as i64);
            let receipt_id = format!("rcpt-concurrent-{idx:02}");
            barrier.wait().await;
            let res = store
                .append_spend_receipt("prof-chain", |prev| {
                    Ok::<_, StoreError>(build_standalone_receipt(
                        "prof-chain",
                        &receipt_id,
                        prev,
                        ts,
                    ))
                })
                .await;
            store.close().await;
            res
        }));
    }

    for handle in handles {
        handle
            .await
            .expect("join")
            .expect("receipt append must succeed under 50-way concurrency");
    }

    let rows = setup
        .export_spend_receipts(&SpendReceiptExportFilter {
            pinned_profile_id: Some("prof-chain".to_owned()),
            ..Default::default()
        })
        .await
        .expect("export");
    assert_eq!(rows.len(), 50);
    assert!(rows[0].prev_receipt_sha256.is_none());
    decode_spend_receipt_row(&rows[0]).expect("valid genesis");

    for pair in rows.windows(2) {
        assert!(pair[1].seq > pair[0].seq);
        assert_eq!(
            pair[1].prev_receipt_sha256.as_deref(),
            Some(pair[0].payload_sha256.as_str()),
            "chain link broken between seq {} and {}",
            pair[0].seq,
            pair[1].seq
        );
        decode_spend_receipt_row(&pair[1]).expect("valid receipt row");
    }

    let ndjson = setup
        .export_spend_receipts_ndjson(&SpendReceiptExportFilter {
            pinned_profile_id: Some("prof-chain".to_owned()),
            ..Default::default()
        })
        .await
        .expect("ndjson export");
    assert_eq!(ndjson.lines().count(), 50);
    setup.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_50_totp_window_uses_give_one_winner() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent-totp.db");

    let setup = SqliteStore::open(&db_path).await.expect("setup");
    let stores = open_independent_connections(&db_path, 50).await;
    let barrier = Arc::new(Barrier::new(50));
    let mut handles = Vec::with_capacity(50);

    for (idx, store) in stores.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let won = store
                .consume_totp_window("alice", 1_700_000_120, &format!("stage-{idx}"))
                .await;
            store.close().await;
            won
        }));
    }

    let mut winners = 0usize;
    for handle in handles {
        if handle.await.expect("join").expect("no error") {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM totp_used_windows WHERE approver_id = 'alice' AND totp_window_unix = 1700000120",
    )
    .fetch_one(setup.pool())
    .await
    .unwrap();
    assert_eq!(count, 1);
    setup.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_50_nonce_uses_give_one_winner() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent-nonces.db");
    let t0 = Utc::now();

    let setup = SqliteStore::open(&db_path).await.expect("setup");
    setup
        .insert_issued_nonce(&IssuedNonceRecord {
            nonce_b64url: "nonce-race".to_owned(),
            purpose: NoncePurpose::ControlUnfreeze,
            subject: "global_freeze".to_owned(),
            approver_id: "alice".to_owned(),
            created_at_utc: fmt_ts(t0),
            expires_at_utc: fmt_ts(t0 + Duration::minutes(5)),
            used_at_utc: None,
        })
        .await
        .expect("insert nonce");

    let stores = open_independent_connections(&db_path, 50).await;
    let barrier = Arc::new(Barrier::new(50));
    let mut handles = Vec::with_capacity(50);

    for store in stores {
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let outcome = store
                .consume_issued_nonce(
                    "nonce-race",
                    NoncePurpose::ControlUnfreeze,
                    "global_freeze",
                    "alice",
                    t0 + Duration::seconds(1),
                )
                .await;
            store.close().await;
            outcome
        }));
    }

    let mut consumed = 0usize;
    let mut already_used = 0usize;
    for handle in handles {
        match handle.await.expect("join").expect("no error") {
            NonceConsumeOutcome::Consumed(_) => consumed += 1,
            NonceConsumeOutcome::AlreadyUsed => already_used += 1,
            other => panic!("unexpected nonce outcome: {other:?}"),
        }
    }
    assert_eq!(consumed, 1);
    assert_eq!(already_used, 49);
    setup.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_50_fido2_counter_updates_accept_counter_once() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent-counter.db");
    let t0 = Utc::now();

    let setup = SqliteStore::open(&db_path).await.expect("setup");
    setup
        .insert_fido2_credential(&make_fido2_cred("cred-race", "alice", 10, t0))
        .await
        .expect("insert cred");

    let stores = open_independent_connections(&db_path, 50).await;
    let barrier = Arc::new(Barrier::new(50));
    let mut handles = Vec::with_capacity(50);

    for store in stores {
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let accepted = store.advance_fido2_sign_count("cred-race", 11).await;
            store.close().await;
            accepted
        }));
    }

    let mut accepted = 0usize;
    for handle in handles {
        if handle.await.expect("join").expect("no error") {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 1);
    assert_eq!(
        setup
            .get_fido2_credential("cred-race")
            .await
            .unwrap()
            .unwrap()
            .sign_count,
        11
    );
    setup.close().await;
}

// ---------------------------------------------------------------------------
// Upgrade from migration 0014 -> 0015
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upgrade_from_0014_preserves_existing_data_and_enables_ads_store() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("upgrade-0014.db");

    // Copy migrations 0001..=0014 into a temporary migrations directory.
    let mig_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let legacy_mig_dir = dir.path().join("mig-0014");
    fs::create_dir_all(&legacy_mig_dir).expect("mkdir legacy migrations");

    let mut copied = 0usize;
    for entry in fs::read_dir(&mig_dir).expect("read migrations dir") {
        let path = entry.expect("entry").path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.ends_with(".sql") && name.as_str() < "0015_" {
            fs::copy(&path, legacy_mig_dir.join(&name)).expect("copy migration");
            copied += 1;
        }
    }
    assert_eq!(copied, 14, "expected migrations 0001..=0014");

    // Apply migrations 0001..=0014 and seed pre-existing rows.
    {
        let options = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("connect 0014 db");

        let migrator = Migrator::new(legacy_mig_dir.as_path())
            .await
            .expect("load 0014 migrator");
        migrator.run(&pool).await.expect("run 0014 migrations");

        let versions: Vec<(i64, bool)> =
            sqlx::query_as("SELECT version, success FROM _sqlx_migrations ORDER BY version")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(versions, (1..=14).map(|v| (v, true)).collect::<Vec<_>>());

        // Pre-existing row in events table to verify upgrade preserves data.
        sqlx::query(
            "INSERT INTO events (call_id, session_id, agent_id, upstream, tool, namespaced_tool, verdict, created_at) \
             VALUES ('call-pre-0015', 'sess-1', 'agent-1', 'files', 'read', 'files__read', 'allow', 1700000000000)",
        )
        .execute(&pool)
        .await
        .expect("insert legacy event");

        // Confirm 0015 tables do not exist yet.
        let ads_tables: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('runtime_state', 'stage_outbox', 'spend_receipts')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(ads_tables, 0);

        pool.close().await;
    }

    // Upgrade via SqliteStore::open -> must apply 0015, 0016, and 0017 cleanly.
    let upgraded = SqliteStore::open(&db_path).await.expect("upgrade to 0017");
    let versions_after: Vec<(i64, bool)> =
        sqlx::query_as("SELECT version, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(upgraded.pool())
            .await
            .unwrap();
    assert_eq!(
        versions_after,
        (1..=17).map(|v| (v, true)).collect::<Vec<_>>()
    );

    // Pre-existing row survived untouched.
    let legacy_event_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE call_id = 'call-pre-0015'")
            .fetch_one(upgraded.pool())
            .await
            .unwrap();
    assert_eq!(legacy_event_count, 1);

    let (mode, ok) = upgraded.check_wal_integrity().await.unwrap();
    assert_eq!(mode, "wal");
    assert!(ok);

    // All 16 tables and 17 triggers across migrations 0015, 0016, and 0017 must exist.
    let expected_tables = [
        // 0015_amazon_ads_guard.sql
        "ads_issued_nonces",
        "fido2_credentials",
        "mutation_attempts",
        "mutation_ledger_24h",
        "runtime_state",
        "spend_receipts",
        "stage_outbox",
        "totp_failures",
        "totp_used_windows",
        // 0016_ads_two_people.sql
        "ads_governance_changes",
        "ads_change_nonces",
        "ads_pending_key_candidates",
        "ads_config_baseline",
        // 0017_amazon_ads_watch.sql
        "ads_watch_pictures",
        "ads_watch_runs",
        "ads_outside_changes",
    ];
    for table in expected_tables {
        let present: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(table)
        .fetch_one(upgraded.pool())
        .await
        .unwrap();
        assert_eq!(present, 1, "missing upgraded table `{table}`");
    }

    let expected_triggers = [
        // 0015
        "trg_ads_issued_nonces_use_once",
        "trg_fido2_credentials_immutable_key",
        "trg_fido2_credentials_monotonic_count",
        "trg_fido2_credentials_no_delete",
        "trg_fido2_credentials_no_unrevoke",
        "trg_spend_receipts_no_delete",
        "trg_spend_receipts_no_update",
        // 0016
        "trg_ads_governance_changes_immutable",
        "trg_ads_governance_changes_terminal",
        "trg_ads_governance_changes_no_delete",
        "trg_ads_change_nonces_use_once",
        // 0017
        "trg_ads_watch_pictures_no_delete",
        "trg_ads_watch_pictures_monotonic_watermark",
        "trg_ads_watch_runs_no_update",
        "trg_ads_watch_runs_no_delete",
        "trg_ads_outside_changes_immutable",
        "trg_ads_outside_changes_no_delete",
    ];
    for trigger in expected_triggers {
        let present: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
        )
        .bind(trigger)
        .fetch_one(upgraded.pool())
        .await
        .unwrap();
        assert_eq!(present, 1, "missing upgraded trigger `{trigger}`");
    }

    // Exercise upgraded ads store end-to-end.
    assert!(!upgraded.is_ads_global_freeze().await.unwrap());
    let t0 = Utc::now();
    let stage = make_stage_row(
        "stage-upgraded",
        "ppc-bot",
        "prof-up",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::minutes(10),
    );
    upgraded.insert_stage_outbox(&stage).await.unwrap();
    let attempt = make_staged_attempt(
        "att-upgraded",
        &stage,
        AdsEntityType::Campaign,
        "camp-up",
        1500,
        t0 + Duration::seconds(1),
    );
    assert!(matches!(
        upgraded
            .claim_stage_and_record_attempt(&attempt, t0 + Duration::seconds(1))
            .await
            .unwrap(),
        StageClaimOutcome::Claimed(_)
    ));
    upgraded
        .finalize_attempt_with_receipt(
            "att-upgraded",
            UpstreamWriteOutcome::Succeeded,
            &fmt_ts(t0 + Duration::seconds(2)),
            t0 + Duration::seconds(2),
            None,
            |prev| {
                Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                    &attempt,
                    "rcpt-upgraded",
                    prev,
                    UpstreamWriteOutcome::Succeeded,
                    t0 + Duration::seconds(2),
                ))
            },
        )
        .await
        .expect("finalize on upgraded db");

    // Exercise 0016 (ads_config_baseline) and 0017 (ads_watch_pictures + ads_watch_runs) on the upgraded DB.
    let baseline = ConfigBaselineRow {
        config_snapshot_jcs: r#"{"stage_ttl_secs":86400}"#.to_owned(),
        config_snapshot_sha256: sha256_hex(br#"{"stage_ttl_secs":86400}"#),
        attestation_ca_sha256: None,
        accepted_at_utc: fmt_ts(t0 + Duration::seconds(3)),
        accepted_by: "first_setup".to_owned(),
        change_id: None,
        seal: "ab".repeat(32),
    };
    assert!(
        upgraded
            .upsert_ads_config_baseline_if_no_active_keys(&baseline)
            .await
            .expect("upsert 0016 config baseline on upgraded db")
    );

    let pic_json = r#"{"campaigns":{}}"#.to_owned();
    let pic_sha = sha256_hex(pic_json.as_bytes());
    let picture = WatchPictureRow {
        account_handle: "acme".to_owned(),
        profile_id: "prof-up".to_owned(),
        picture_id: "pic-upgraded-1".to_owned(),
        captured_at_utc: fmt_ts(t0 + Duration::seconds(4)),
        watermark_receipt_seq: 1,
        picture_sha256: pic_sha.clone(),
        picture_json: pic_json,
        seal: "cd".repeat(32),
    };
    let watch_run = WatchRunRow {
        seq: 0,
        run_id: "run-upgraded-1".to_owned(),
        account_handle: "acme".to_owned(),
        profile_id: "prof-up".to_owned(),
        status: WatchRunStatus::FirstRun,
        started_at_utc: fmt_ts(t0 + Duration::seconds(4)),
        finished_at_utc: fmt_ts(t0 + Duration::seconds(4)),
        detail: "first run baseline captured after 0014->0017 upgrade".to_owned(),
        last_full_check_at_utc: Some(fmt_ts(t0 + Duration::seconds(4))),
        picture_id: Some("pic-upgraded-1".to_owned()),
        picture_sha256: Some(pic_sha),
        findings_count: 0,
        seal: "ef".repeat(32),
    };
    upgraded
        .record_watch_full_check(&picture, &watch_run, &[])
        .await
        .expect("record 0017 watch picture and run on upgraded db");

    upgraded.close().await;

    // Second open must be idempotent and retain all upgraded rows across 0015, 0016, and 0017.
    let reopened = SqliteStore::open(&db_path).await.expect("reopen upgraded");
    // Upgraded DB must pass icy's own shape check and receipt signing cleanly.
    let signer = ReceiptSigner::new(SigningKey::from_bytes(&[9; 32]));
    let vk = signer.verifying_key();
    let signed = reopened
        .with_receipts(signer, false)
        .await
        .expect("upgraded 0014->0017 db must pass shape.rs check");
    let report = signed
        .check_receipts(vec![vk], Vec::new(), &[])
        .await
        .expect("check receipts on upgraded db");
    assert!(
        report.problems.listed.is_empty(),
        "unexpected receipt/shape problems after 0014->0017 upgrade: {:?}",
        report.problems.listed
    );
    assert_eq!(
        signed
            .rolling_24h_budget_increase_bps("prof-up", "camp-up", t0 + Duration::seconds(5))
            .await
            .unwrap(),
        1500
    );
    assert_eq!(
        signed
            .get_spend_receipt_head("prof-up")
            .await
            .unwrap()
            .unwrap()
            .receipt_id,
        "rcpt-upgraded"
    );
    assert_eq!(
        signed
            .get_ads_config_baseline()
            .await
            .unwrap()
            .expect("0016 baseline persisted")
            .accepted_by,
        "first_setup"
    );
    assert_eq!(
        signed
            .get_watch_picture("acme")
            .await
            .unwrap()
            .expect("0017 picture persisted")
            .picture_id,
        "pic-upgraded-1"
    );
    assert_eq!(
        signed
            .get_latest_watch_run("acme")
            .await
            .unwrap()
            .expect("0017 watch run persisted")
            .status,
        WatchRunStatus::FirstRun
    );
    signed.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_50_first_fido2_enrolments_and_zero_to_one_counter_give_one_winner() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent-first-fido2.db");
    let t0 = Utc::now();

    let setup = SqliteStore::open(&db_path).await.expect("setup");
    let stores = open_independent_connections(&db_path, 50).await;
    let barrier = Arc::new(Barrier::new(50));
    let mut handles = Vec::with_capacity(50);

    for (idx, store) in stores.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let cred = make_fido2_cred(&format!("cred-boot-{idx}"), "alice", 0, t0);
            barrier.wait().await;
            let inserted = store.insert_first_fido2_credential(&cred).await;
            store.close().await;
            inserted
        }));
    }

    let mut winners = 0usize;
    for handle in handles {
        if handle.await.expect("join").expect("no error") {
            winners += 1;
        }
    }
    assert_eq!(
        winners, 1,
        "only one concurrent bootstrap enrolment may succeed"
    );
    assert_eq!(setup.count_active_fido2_credentials().await.unwrap(), 1);

    let enrolled = setup
        .list_fido2_credentials(None, false)
        .await
        .unwrap()
        .pop()
        .expect("one enrolled key");
    assert_eq!(enrolled.sign_count, 0);

    // 50 concurrent 0 -> 1 counter updates on that key must accept counter 1 exactly once.
    let stores2 = open_independent_connections(&db_path, 50).await;
    let barrier2 = Arc::new(Barrier::new(50));
    let mut handles2 = Vec::with_capacity(50);
    for store in stores2 {
        let barrier2 = Arc::clone(&barrier2);
        let cred_id = enrolled.credential_id_b64url.clone();
        handles2.push(tokio::spawn(async move {
            barrier2.wait().await;
            let accepted = store.advance_fido2_sign_count(&cred_id, 1).await;
            store.close().await;
            accepted
        }));
    }
    let mut counter_winners = 0usize;
    for handle in handles2 {
        if handle.await.expect("join").expect("no error") {
            counter_winners += 1;
        }
    }
    assert_eq!(counter_winners, 1);
    assert_eq!(
        setup
            .get_fido2_credential(&enrolled.credential_id_b64url)
            .await
            .unwrap()
            .unwrap()
            .sign_count,
        1
    );
    setup.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_50_receipt_appends_across_two_profiles_keep_two_unbroken_chains() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent-two-profiles.db");
    let t0 = Utc::now();

    let setup = SqliteStore::open(&db_path).await.expect("setup");
    let stores = open_independent_connections(&db_path, 50).await;
    let barrier = Arc::new(Barrier::new(50));
    let mut handles = Vec::with_capacity(50);

    for (idx, store) in stores.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let profile = if idx % 2 == 0 {
                "prof-even"
            } else {
                "prof-odd"
            };
            let ts = t0 + Duration::milliseconds(idx as i64);
            let receipt_id = format!("rcpt-{profile}-{idx:02}");
            barrier.wait().await;
            let res = store
                .append_spend_receipt(profile, |prev| {
                    Ok::<_, StoreError>(build_standalone_receipt(profile, &receipt_id, prev, ts))
                })
                .await;
            store.close().await;
            res
        }));
    }

    for handle in handles {
        handle.await.expect("join").expect("append ok");
    }

    for profile in ["prof-even", "prof-odd"] {
        let rows = setup
            .export_spend_receipts(&SpendReceiptExportFilter {
                pinned_profile_id: Some(profile.to_owned()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 25);
        assert!(rows[0].prev_receipt_sha256.is_none());
        for pair in rows.windows(2) {
            assert_eq!(
                pair[1].prev_receipt_sha256.as_deref(),
                Some(pair[0].payload_sha256.as_str())
            );
        }
    }
    setup.close().await;
}

#[tokio::test]
async fn decode_spend_receipt_row_fails_closed_on_tampered_jcs_or_metadata() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let t0 = Utc::now();
    let (row, _) = store
        .append_spend_receipt("prof-1", |prev| {
            Ok::<_, StoreError>(build_standalone_receipt("prof-1", "rcpt-tamper", prev, t0))
        })
        .await
        .expect("append");

    assert!(decode_spend_receipt_row(&row).is_ok());

    let mut bad_hash = row.clone();
    bad_hash.payload_sha256 = "0".repeat(64);
    assert!(matches!(
        decode_spend_receipt_row(&bad_hash),
        Err(StoreError::CorruptData(_))
    ));

    let mut bad_newline = row.clone();
    bad_newline.payload_jcs.push('\n');
    assert!(matches!(
        decode_spend_receipt_row(&bad_newline),
        Err(StoreError::CorruptData(_))
    ));

    let mut bad_profile = row.clone();
    bad_profile.pinned_profile_id = "other-profile".to_owned();
    assert!(matches!(
        decode_spend_receipt_row(&bad_profile),
        Err(StoreError::CorruptData(_))
    ));

    // Appending with wrong prev_receipt_sha256 or mismatched payload_sha256 is rejected.
    let bad_prev: Result<_, StoreError> = store
        .append_spend_receipt("prof-1", |_| {
            Ok(build_standalone_receipt(
                "prof-1",
                "rcpt-bad-prev",
                None,
                t0,
            ))
        })
        .await;
    assert!(matches!(bad_prev, Err(StoreError::InvalidInput(_))));
}

// ---------------------------------------------------------------------------
// Item D: Persisted staged seen values & tamper protection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn staged_seen_values_roundtrip_across_restart_and_tamper_fails_closed() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("seen-values.db");
    let t0 = Utc::now();

    let mut stage = make_stage_row(
        "stage-seen-bid",
        "ppc-bot",
        "prof-seen",
        "campaign_management-update_target_bid",
        t0,
        t0 + Duration::minutes(10),
    );
    let seen = StageSeenValues {
        current_amount_cents: 80,
        highest_bid_cents: Some(2000),
        rule_budget_cents: None,
    };
    stage.staged_current_amount_cents = seen.current_amount_cents;
    stage.staged_highest_bid_cents = seen.highest_bid_cents;
    stage.staged_rule_budget_cents = seen.rule_budget_cents;
    stage.staged_bid_settings_json = Some(
        r#"{"bid_strategy":"SALES_UP_AND_DOWN","placement_bid_adjustments":[{"placement":"TOP_OF_SEARCH","percentage":900}]}"#
            .to_owned(),
    );
    stage.challenge_sha256 = compute_stage_challenge_sha256(
        &stage.stage_id,
        &stage.canonical_args_sha256,
        &stage.policy_bundle_sha256,
        &seen,
    );

    {
        let store = SqliteStore::open(&db_path).await.expect("open");
        store.insert_stage_outbox(&stage).await.expect("insert");
        store.close().await;
    }

    // Reopen fresh handle to simulate service restart.
    let reopened = SqliteStore::open(&db_path).await.expect("reopen");
    let loaded = reopened
        .get_stage_outbox("stage-seen-bid")
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(loaded.seen_values(), seen);
    assert_eq!(
        loaded.staged_bid_settings_json,
        stage.staged_bid_settings_json
    );

    // Tampering staged_highest_bid_cents directly in SQLite breaks challenge_sha256 integrity.
    sqlx::query(
        "UPDATE stage_outbox SET staged_highest_bid_cents = 100 WHERE stage_id = 'stage-seen-bid'",
    )
    .execute(reopened.pool())
    .await
    .expect("tamper seen value");

    let attempt = make_staged_attempt(
        "att-tampered-seen",
        &stage,
        AdsEntityType::Target,
        "tgt-1",
        2500,
        t0 + Duration::seconds(1),
    );
    assert!(matches!(
        reopened
            .claim_stage_and_record_attempt(&attempt, t0 + Duration::seconds(1))
            .await,
        Err(StoreError::CorruptData(_))
    ));
    reopened.close().await;
}

// ---------------------------------------------------------------------------
// Item B: Transactional 24h whole-account & per-entity limits
// ---------------------------------------------------------------------------

#[tokio::test]
async fn transactional_whole_account_and_entity_limits_count_in_flight_executed_unknown_not_failed()
{
    let store = SqliteStore::open_in_memory().await.expect("open");
    let t0 = Utc::now();

    // 1. Unset max_account_budget_increase_24h_cents refuses EVERY budget or bid increase,
    //    while allowing decreases!
    let unset_limits = AttemptRateLimits {
        max_account_budget_increase_24h_cents: None,
        max_account_bid_increases_24h: 20,
        max_campaign_24h_increase_bps: Some(2500),
        max_target_prior_updates_24h: Some(0),
    };
    let mut b_inc = make_auto_attempt(
        "att-unset-b",
        "prof-1",
        AdsEntityType::Campaign,
        "camp-1",
        "campaign_management-update_campaign_budget",
        500,
        t0,
    );
    b_inc.delta_cents = 500;
    assert_eq!(
        store
            .record_auto_mutation_attempt_checked(&b_inc, &unset_limits, t0, |_| Ok(()))
            .await
            .unwrap(),
        AutoAttemptRecordOutcome::LimitExceeded(
            AttemptLimitRejection::AccountBudgetIncreaseCapUnset
        )
    );
    let mut bid_inc = make_auto_attempt(
        "att-unset-bid",
        "prof-1",
        AdsEntityType::Target,
        "tgt-1",
        "campaign_management-update_target_bid",
        500,
        t0,
    );
    bid_inc.delta_cents = 10;
    assert_eq!(
        store
            .record_auto_mutation_attempt_checked(&bid_inc, &unset_limits, t0, |_| Ok(()))
            .await
            .unwrap(),
        AutoAttemptRecordOutcome::LimitExceeded(
            AttemptLimitRejection::AccountBudgetIncreaseCapUnset
        )
    );

    // Budget decrease still works when unset (and never earns back room).
    let mut b_dec = make_auto_attempt(
        "att-unset-dec",
        "prof-1",
        AdsEntityType::Campaign,
        "camp-1",
        "campaign_management-update_campaign_budget",
        -1000,
        t0 + Duration::seconds(1),
    );
    b_dec.delta_cents = -5000;
    assert!(matches!(
        store
            .record_auto_mutation_attempt_checked(
                &b_dec,
                &unset_limits,
                t0 + Duration::seconds(1),
                |_| Ok(())
            )
            .await
            .unwrap(),
        AutoAttemptRecordOutcome::Recorded(_)
    ));
    store
        .finalize_attempt_with_receipt(
            "att-unset-dec",
            UpstreamWriteOutcome::Succeeded,
            &fmt_ts(t0 + Duration::seconds(2)),
            t0 + Duration::seconds(2),
            None,
            |prev| {
                Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                    &b_dec,
                    "rcpt-dec-1",
                    prev,
                    UpstreamWriteOutcome::Succeeded,
                    t0 + Duration::seconds(2),
                ))
            },
        )
        .await
        .unwrap();

    // 2. With cap = 3000 cents: IN_FLIGHT (1000) + EXECUTED (1000) + UNKNOWN (1000) = 3000.
    //    The prior -5000 decrease did NOT earn back room!
    let limits = AttemptRateLimits {
        max_account_budget_increase_24h_cents: Some(3000),
        max_account_bid_increases_24h: 2,
        max_campaign_24h_increase_bps: Some(2500),
        max_target_prior_updates_24h: Some(0),
    };

    // a) IN_FLIGHT (+1000 cents on camp-a)
    let mut a1 = make_auto_attempt(
        "att-if",
        "prof-1",
        AdsEntityType::Campaign,
        "camp-a",
        "campaign_management-update_campaign_budget",
        500,
        t0 + Duration::seconds(3),
    );
    a1.delta_cents = 1000;
    assert!(matches!(
        store
            .record_auto_mutation_attempt_checked(&a1, &limits, t0 + Duration::seconds(3), |_| Ok(()))
            .await
            .unwrap(),
        AutoAttemptRecordOutcome::Recorded(snap) if snap.account_budget_increase_24h_cents == 0
    ));

    // b) EXECUTED (+1000 cents on camp-b)
    let mut a2 = make_auto_attempt(
        "att-ex",
        "prof-1",
        AdsEntityType::Campaign,
        "camp-b",
        "campaign_management-update_campaign_budget",
        500,
        t0 + Duration::seconds(4),
    );
    a2.delta_cents = 1000;
    assert!(matches!(
        store
            .record_auto_mutation_attempt_checked(&a2, &limits, t0 + Duration::seconds(4), |_| Ok(()))
            .await
            .unwrap(),
        AutoAttemptRecordOutcome::Recorded(snap) if snap.account_budget_increase_24h_cents == 1000
    ));
    store
        .finalize_attempt_with_receipt(
            "att-ex",
            UpstreamWriteOutcome::Succeeded,
            &fmt_ts(t0 + Duration::seconds(5)),
            t0 + Duration::seconds(5),
            None,
            |prev| {
                Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                    &a2,
                    "rcpt-ex",
                    prev,
                    UpstreamWriteOutcome::Succeeded,
                    t0 + Duration::seconds(5),
                ))
            },
        )
        .await
        .unwrap();

    // c) UNKNOWN (+1000 cents on camp-c)
    let mut a3 = make_auto_attempt(
        "att-unk",
        "prof-1",
        AdsEntityType::Campaign,
        "camp-c",
        "campaign_management-update_campaign_budget",
        500,
        t0 + Duration::seconds(6),
    );
    a3.delta_cents = 1000;
    assert!(matches!(
        store
            .record_auto_mutation_attempt_checked(&a3, &limits, t0 + Duration::seconds(6), |_| Ok(()))
            .await
            .unwrap(),
        AutoAttemptRecordOutcome::Recorded(snap) if snap.account_budget_increase_24h_cents == 2000
    ));
    store
        .finalize_attempt_with_receipt(
            "att-unk",
            UpstreamWriteOutcome::Unknown,
            &fmt_ts(t0 + Duration::seconds(7)),
            t0 + Duration::seconds(7),
            Some("timeout"),
            |prev| {
                Ok::<_, StoreError>(build_signed_receipt_for_attempt(
                    &a3,
                    "rcpt-unk",
                    prev,
                    UpstreamWriteOutcome::Unknown,
                    t0 + Duration::seconds(7),
                ))
            },
        )
        .await
        .unwrap();

    // Now at 3000/3000 cents! A staged approval for +1 cent must be refused and stay PENDING!
    let stage = make_stage_row(
        "stage-over-cap",
        "ppc-bot",
        "prof-1",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::minutes(10),
    );
    store.insert_stage_outbox(&stage).await.unwrap();
    let mut att_stage = make_staged_attempt(
        "att-stage-over",
        &stage,
        AdsEntityType::Campaign,
        "camp-d",
        100,
        t0 + Duration::seconds(8),
    );
    att_stage.delta_cents = 1;
    let stage_limits = AttemptRateLimits {
        max_account_budget_increase_24h_cents: Some(3000),
        max_account_bid_increases_24h: 2,
        max_campaign_24h_increase_bps: None,
        max_target_prior_updates_24h: None,
    };
    assert_eq!(
        store
            .claim_stage_and_record_attempt_checked(
                &att_stage,
                &stage_limits,
                t0 + Duration::seconds(8),
                |_| Ok(()),
            )
            .await
            .unwrap(),
        StageClaimOutcome::LimitExceeded(AttemptLimitRejection::AccountBudgetIncrease24hExceeded {
            used_cents: 3000,
            requested_cents: 1,
            limit_cents: 3000,
        })
    );
    assert_eq!(
        store
            .get_stage_outbox("stage-over-cap")
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Pending
    );

    // Finalizing the IN_FLIGHT attempt as FAILED (not sent) releases its 1000 cents room!
    store
        .finalize_attempt_not_sent("att-if", t0 + Duration::seconds(9), "connect failed")
        .await
        .unwrap();
    assert_eq!(
        store
            .rolling_24h_account_budget_increase_cents("prof-1", "acme", t0 + Duration::seconds(10))
            .await
            .unwrap(),
        2000
    );
    // Now the staged +1 cent claim succeeds!
    assert!(matches!(
        store
            .claim_stage_and_record_attempt_checked(
                &att_stage,
                &stage_limits,
                t0 + Duration::seconds(10),
                |_| Ok(()),
            )
            .await
            .unwrap(),
        StageClaimOutcome::Claimed(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_two_pools_one_db_file_cannot_exceed_24h_limits() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("two-pools-limits.db");
    let t0 = Utc::now();

    let setup = SqliteStore::open(&db_path).await.expect("setup");
    setup.close().await;

    // Two completely separate SqliteStore pools pointing at the SAME SQLite file (as if two
    // separate services share one database).
    let pool_a = Arc::new(SqliteStore::open(&db_path).await.expect("pool A"));
    let pool_b = Arc::new(SqliteStore::open(&db_path).await.expect("pool B"));

    // 1. Whole-account budget cap = 5000 cents; 30 concurrent +1000 cent budget increases across
    //    separate campaigns split across pool A and pool B -> strictly 5 winners!
    let budget_limits = AttemptRateLimits {
        max_account_budget_increase_24h_cents: Some(5000),
        max_account_bid_increases_24h: 20,
        max_campaign_24h_increase_bps: Some(2500),
        max_target_prior_updates_24h: Some(0),
    };
    let barrier = Arc::new(Barrier::new(30));
    let mut handles = Vec::with_capacity(30);
    for idx in 0..30 {
        let store = if idx % 2 == 0 {
            Arc::clone(&pool_a)
        } else {
            Arc::clone(&pool_b)
        };
        let barrier = Arc::clone(&barrier);
        let limits = budget_limits.clone();
        handles.push(tokio::spawn(async move {
            let mut att = make_auto_attempt(
                &format!("att-acct-b-{idx}"),
                "prof-conc",
                AdsEntityType::Campaign,
                &format!("camp-{idx}"),
                "campaign_management-update_campaign_budget",
                1000,
                t0 + Duration::milliseconds(idx as i64),
            );
            att.delta_cents = 1000;
            barrier.wait().await;
            store
                .record_auto_mutation_attempt_checked(
                    &att,
                    &limits,
                    t0 + Duration::seconds(1),
                    |_| Ok(()),
                )
                .await
        }));
    }
    let mut budget_winners = 0usize;
    let mut budget_rejected = 0usize;
    for h in handles {
        match h.await.expect("join").expect("sqlite ok") {
            AutoAttemptRecordOutcome::Recorded(_) => budget_winners += 1,
            AutoAttemptRecordOutcome::LimitExceeded(
                AttemptLimitRejection::AccountBudgetIncrease24hExceeded { .. },
            ) => budget_rejected += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(budget_winners, 5, "exact whole-account budget cap");
    assert_eq!(budget_rejected, 25);

    // 2. Whole-account bid increase cap = 4; 20 concurrent bid increases across separate targets
    //    split across pool A and pool B -> strictly 4 winners!
    let bid_limits = AttemptRateLimits {
        max_account_budget_increase_24h_cents: Some(500_000),
        max_account_bid_increases_24h: 4,
        max_campaign_24h_increase_bps: Some(2500),
        max_target_prior_updates_24h: Some(0),
    };
    let barrier2 = Arc::new(Barrier::new(20));
    let mut handles2 = Vec::with_capacity(20);
    for idx in 0..20 {
        let store = if idx % 2 == 0 {
            Arc::clone(&pool_a)
        } else {
            Arc::clone(&pool_b)
        };
        let barrier2 = Arc::clone(&barrier2);
        let limits = bid_limits.clone();
        handles2.push(tokio::spawn(async move {
            let mut att = make_auto_attempt(
                &format!("att-acct-bid-{idx}"),
                "prof-conc-bid",
                AdsEntityType::Target,
                &format!("tgt-{idx}"),
                "campaign_management-update_target_bid",
                500,
                t0 + Duration::milliseconds(idx as i64),
            );
            att.delta_cents = 10;
            barrier2.wait().await;
            store
                .record_auto_mutation_attempt_checked(
                    &att,
                    &limits,
                    t0 + Duration::seconds(2),
                    |_| Ok(()),
                )
                .await
        }));
    }
    let mut bid_winners = 0usize;
    let mut bid_rejected = 0usize;
    for h in handles2 {
        match h.await.expect("join").expect("sqlite ok") {
            AutoAttemptRecordOutcome::Recorded(_) => bid_winners += 1,
            AutoAttemptRecordOutcome::LimitExceeded(
                AttemptLimitRejection::AccountBidIncreases24hExceeded { .. },
            ) => bid_rejected += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(bid_winners, 4, "exact whole-account bid increase cap");
    assert_eq!(bid_rejected, 16);

    // 3. Per-campaign 24h bps cap = 2500 bps; 12 concurrent +1000 bps calls on ONE campaign
    //    across both pools -> strictly 2 winners!
    let camp_limits = AttemptRateLimits {
        max_account_budget_increase_24h_cents: Some(500_000),
        max_account_bid_increases_24h: 20,
        max_campaign_24h_increase_bps: Some(2500),
        max_target_prior_updates_24h: Some(0),
    };
    let barrier3 = Arc::new(Barrier::new(12));
    let mut handles3 = Vec::with_capacity(12);
    for idx in 0..12 {
        let store = if idx % 2 == 0 {
            Arc::clone(&pool_a)
        } else {
            Arc::clone(&pool_b)
        };
        let barrier3 = Arc::clone(&barrier3);
        let limits = camp_limits.clone();
        handles3.push(tokio::spawn(async move {
            let mut att = make_auto_attempt(
                &format!("att-camp-bps-{idx}"),
                "prof-conc-camp",
                AdsEntityType::Campaign,
                "camp-single",
                "campaign_management-update_campaign_budget",
                1000,
                t0 + Duration::milliseconds(idx as i64),
            );
            att.delta_cents = 500;
            barrier3.wait().await;
            store
                .record_auto_mutation_attempt_checked(
                    &att,
                    &limits,
                    t0 + Duration::seconds(3),
                    |_| Ok(()),
                )
                .await
        }));
    }
    let mut camp_winners = 0usize;
    let mut camp_rejected = 0usize;
    for h in handles3 {
        match h.await.expect("join").expect("sqlite ok") {
            AutoAttemptRecordOutcome::Recorded(_) => camp_winners += 1,
            AutoAttemptRecordOutcome::LimitExceeded(
                AttemptLimitRejection::CampaignBudgetIncrease24hExceeded { .. },
            ) => camp_rejected += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(camp_winners, 2, "exact per-campaign 24h bps cap");
    assert_eq!(camp_rejected, 10);

    // 4. Per-target 24h update cap (max prior = 0); 12 concurrent calls on ONE target
    //    across both pools -> strictly 1 winner!
    let barrier4 = Arc::new(Barrier::new(12));
    let mut handles4 = Vec::with_capacity(12);
    for idx in 0..12 {
        let store = if idx % 2 == 0 {
            Arc::clone(&pool_a)
        } else {
            Arc::clone(&pool_b)
        };
        let barrier4 = Arc::clone(&barrier4);
        let limits = camp_limits.clone();
        handles4.push(tokio::spawn(async move {
            let mut att = make_auto_attempt(
                &format!("att-tgt-one-{idx}"),
                "prof-conc-tgt",
                AdsEntityType::Target,
                "tgt-single",
                "campaign_management-update_target_bid",
                500,
                t0 + Duration::milliseconds(idx as i64),
            );
            att.delta_cents = 10;
            barrier4.wait().await;
            store
                .record_auto_mutation_attempt_checked(
                    &att,
                    &limits,
                    t0 + Duration::seconds(4),
                    |_| Ok(()),
                )
                .await
        }));
    }
    let mut tgt_winners = 0usize;
    let mut tgt_rejected = 0usize;
    for h in handles4 {
        match h.await.expect("join").expect("sqlite ok") {
            AutoAttemptRecordOutcome::Recorded(_) => tgt_winners += 1,
            AutoAttemptRecordOutcome::LimitExceeded(
                AttemptLimitRejection::TargetUpdates24hExceeded { .. },
            ) => tgt_rejected += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(tgt_winners, 1, "exact per-target 24h update cap");
    assert_eq!(tgt_rejected, 11);

    pool_a.close().await;
    pool_b.close().await;
}

#[tokio::test]
async fn review_global_freeze_enforced_inside_begin_immediate_for_auto_and_staged() {
    let dir = tempdir().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("freeze_tx.db"))
        .await
        .expect("open store");
    let t0 = Utc::now();

    // Activate runtime_state.global_freeze = 1 (e.g. from another process after preflight read).
    store
        .set_ads_global_freeze(true, "ops:emergency", t0)
        .await
        .expect("activate freeze");

    let limits = AttemptRateLimits {
        max_account_budget_increase_24h_cents: Some(500_000),
        max_account_bid_increases_24h: 20,
        max_campaign_24h_increase_bps: Some(2500),
        max_target_prior_updates_24h: Some(0),
    };

    // 1. Automatic write (even a decrease!) MUST be refused inside BEGIN IMMEDIATE when frozen.
    let mut auto_att = make_auto_attempt(
        "att-frozen-auto-1",
        "prof-freeze",
        AdsEntityType::Campaign,
        "camp-1",
        "campaign_management-update_campaign_budget",
        -1000,
        t0 + Duration::seconds(1),
    );
    auto_att.delta_cents = -1000;
    let auto_out = store
        .record_auto_mutation_attempt_checked(&auto_att, &limits, t0 + Duration::seconds(1), |_| {
            Ok(())
        })
        .await
        .expect("checked auto call");
    assert_eq!(
        auto_out,
        AutoAttemptRecordOutcome::LimitExceeded(AttemptLimitRejection::GlobalFreezeActive),
        "frozen runtime_state must refuse auto IN_FLIGHT inside BEGIN IMMEDIATE"
    );
    assert!(
        store
            .get_mutation_attempt("att-frozen-auto-1")
            .await
            .unwrap()
            .is_none(),
        "frozen auto attempt must not be inserted"
    );

    // 2. Staged claim MUST also be refused inside BEGIN IMMEDIATE when frozen, leaving stage PENDING.
    let stage = make_stage_row(
        "stage-frozen-1",
        "ppc-bot",
        "prof-freeze",
        "campaign_management-update_campaign_budget",
        t0,
        t0 + Duration::hours(1),
    );
    store
        .insert_stage_outbox(&stage)
        .await
        .expect("insert stage");
    let mut staged_att = make_staged_attempt(
        "att-frozen-stage-1",
        &stage,
        AdsEntityType::Campaign,
        "camp-1",
        500,
        t0 + Duration::seconds(2),
    );
    staged_att.delta_cents = 500;
    let stage_out = store
        .claim_stage_and_record_attempt_checked(
            &staged_att,
            &limits,
            t0 + Duration::seconds(2),
            |_| Ok(()),
        )
        .await
        .expect("checked stage claim");
    assert_eq!(
        stage_out,
        StageClaimOutcome::LimitExceeded(AttemptLimitRejection::GlobalFreezeActive),
        "frozen runtime_state must refuse stage claim inside BEGIN IMMEDIATE"
    );
    assert_eq!(
        store
            .get_stage_outbox("stage-frozen-1")
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Pending,
        "refused frozen claim must leave stage PENDING"
    );
    assert!(
        store
            .get_mutation_attempt("att-frozen-stage-1")
            .await
            .unwrap()
            .is_none(),
        "frozen staged attempt must not be inserted"
    );

    // 3. Missing runtime_state row fails closed with CorruptData inside BEGIN IMMEDIATE.
    sqlx::query("DELETE FROM runtime_state WHERE id = 1")
        .execute(store.pool())
        .await
        .expect("delete runtime_state");
    let err = store
        .record_auto_mutation_attempt_checked(&auto_att, &limits, t0 + Duration::seconds(3), |_| {
            Ok(())
        })
        .await
        .expect_err("missing runtime_state row must fail closed");
    assert!(matches!(err, StoreError::CorruptData(_)), "got {err:?}");

    store.close().await;
}
