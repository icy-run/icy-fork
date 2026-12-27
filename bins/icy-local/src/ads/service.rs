//! Amazon Ads guard orchestration service, SQLite trait adapters, per-profile serialization,
//! automatic and staged execution pipelines, and crash-safe startup recovery.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use async_trait::async_trait;
use cedar_policy::Authorizer;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use icy_config::{AmazonAdsAccountConfig, AmazonAdsAgentConfig, AmazonAdsConfig};
use icy_guard::args::parse_guarded_args;
use icy_guard::fido2::HardwareFido2Verifier;
use icy_guard::policy::{Cvc5PolicyTierVerifier, evaluate_single_tier};
use icy_guard::preflight::hydrate_preflight;
use icy_guard::spend_receipt::sign_receipt;
use icy_guard::{
    ActorRecord, AdsAccountLimits, AdsAction, AdsAgentPrincipal, AdsPreflight, AmazonAdsClient,
    ApprovalMethod, ApprovalRecord, AttemptStatus, CEDAR_VERSION, CampaignBidSettings, FIDO2_RP_ID,
    Fido2CredentialRecord, GuardError, GuardOutcome, GuardStateSource, IssuedNonceRecord,
    MutationAttemptRow, NoncePurpose, ParsedAdsRequest, PolicyEvalRecord, PolicyTier,
    PolicyTierVerifier, RequestRecord, RetailContextSource, RuntimeFreezeState,
    SPEND_RECEIPT_SCHEMA_VERSION, SignedSpendReceipt, SpendReceiptPayload, SpendReceiptRow,
    StageOutboxRow, StageStatus, TOTP_LOCKOUT_WINDOW_SECS, UpstreamResponseRecord,
    UpstreamWriteOutcome, UpstreamWriteResult, canonical_jcs_bytes, compute_effective_budget,
    compute_stage_challenge_sha256, sha256_hex,
};
use icy_store_sqlite::ads::{
    AutoAttemptRecordOutcome, SpendReceiptExportFilter, StageClaimOutcome, StageListFilter,
    StageTransitionOutcome, TotpWindowConsumeOutcome,
};
use icy_store_sqlite::ads_changes::GovernanceChangeStatus;
use icy_store_sqlite::{AuditHmacKey, CallOutcome, EventRecord, SqliteStore};
use icy_types::{AuditRow, DecisionStatus, TaintState, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::ads::changes::{
    AdsAlertSink as GovernanceAdsAlertSink, AdsChangeManager, AttestKeyCandidateFinishBody,
    AttestedKeyCandidateView, CancelChangeBody, ConfigBaselineHealth, ConfigBaselineStatus,
    ConfirmChangeBody, ConfirmedGovernanceOutcome, GovernanceChangeView, GovernanceError,
    GovernanceOverviewResponse, GovernanceSealer, IssueChangeNonceBody, IssuedChangeNonceResponse,
    NoopAdsAlertSink, ProposeChangeBody, startup_reconcile_config_baseline,
};
use crate::ads::cli::AdsExportSource;
use crate::ads::client::HttpAmazonAdsClient;
use crate::ads::context::FileRetailContextSource;
use crate::ads::control::{
    ADS_POLICIES_DIRNAME, ActiveAdsPolicyBundle, AdsControlPlane, AdsPolicyManager, ControlError,
    ControlPlaneStore, CredentialSealVerifier, EMBEDDED_AMAZON_ADS_SCHEMA_SRC,
    EMBEDDED_AUTO_POLICY_SRC, EMBEDDED_STAGE_POLICY_SRC, PolicyDiskSealer,
    ReloadPolicyControlRequest, ReloadPolicyControlResult, UnfreezeControlRequest,
    UnfreezeControlResult,
};
use crate::ads::limits::{
    build_attempt_rate_limits, check_account_increase_limits_api,
    check_totp_allowed_for_live_preflight, map_limit_rejection_to_api_error,
    recheck_cedar_with_transactional_snapshot, verify_live_matches_staged,
};
use crate::ads::passkey::{
    CredentialSealKey, DEFAULT_WEBAUTHN_ORIGIN, EnrolledKeySummary, EnrolmentAuth,
    EnrolmentFinishRequest, EnrolmentStartResponse, HardwareAssertionProof, PasskeyManager,
    PasskeyStore, RevokeKeyRequest, SecurityKeyTrustConfig,
};
use crate::ads::token::LwaTokenManager;
use crate::ads::totp::{
    TOTP_SECRETS_FILENAME, TotpError, TotpReplayStore, TotpSecretStore, TotpVerifier,
    TotpWindowConsumeResult,
};
use crate::ads::usb::{IssuedAdsNonceResponse, StageDetailView};
use crate::ads::watch::{
    AccountCheckOutcome, AdsAlertSink as WatchAdsAlertSink, AdsOutsideWatcher, AdsWatchTaskHandle,
    IcyAlertChannels, OutsideChangesReport, WatchSealKey,
};
use crate::ads::watch_client::{AdsWatchClient, HttpAdsWatchClient};
use crate::error::{LocalError, LocalResult};
use crate::freeze::FreezeLatch;
use crate::keys::{DeviceKeyPair, SpendReceiptKeyPair};
use crate::upstream::UpstreamManager;

/// Reason recorded on crash-recovered `IN_FLIGHT` attempts and orphaned `APPROVED` stages.
const STARTUP_RECOVERY_REASON: &str = "recovered_in_flight_after_restart";

// ---------------------------------------------------------------------------
// SqliteStore adapters for parallel-branch traits
// ---------------------------------------------------------------------------

/// Adapter implementing [`PasskeyStore`] against [`SqliteStore`].
#[derive(Clone, Debug)]
pub struct SqlitePasskeyStore(pub SqliteStore);

#[async_trait]
impl PasskeyStore for SqlitePasskeyStore {
    async fn count_active_credentials(&self) -> LocalResult<u64> {
        Ok(self.0.count_active_fido2_credentials().await?)
    }

    async fn list_credentials(&self) -> LocalResult<Vec<Fido2CredentialRecord>> {
        Ok(self.0.list_fido2_credentials(None, true).await?)
    }

    async fn list_active_credentials_for_approver(
        &self,
        approver_id: &str,
    ) -> LocalResult<Vec<Fido2CredentialRecord>> {
        Ok(self
            .0
            .list_fido2_credentials(Some(approver_id), false)
            .await?)
    }

    async fn get_credential(
        &self,
        credential_id_b64url: &str,
    ) -> LocalResult<Option<Fido2CredentialRecord>> {
        Ok(self.0.get_fido2_credential(credential_id_b64url).await?)
    }

    async fn insert_credential(
        &self,
        record: &Fido2CredentialRecord,
        require_zero_active: bool,
    ) -> LocalResult<()> {
        if require_zero_active {
            let inserted = self.0.insert_first_fido2_credential(record).await?;
            if !inserted {
                return Err(LocalError::Denied(
                    "a hardware security key was already enrolled; admin-password bootstrap is no longer permitted"
                        .to_owned(),
                ));
            }
            Ok(())
        } else {
            Ok(self.0.insert_fido2_credential(record).await?)
        }
    }

    async fn advance_credential_counter(
        &self,
        credential_id_b64url: &str,
        new_sign_count: u32,
    ) -> LocalResult<bool> {
        Ok(self
            .0
            .advance_fido2_sign_count(credential_id_b64url, new_sign_count)
            .await?)
    }

    async fn revoke_credential(
        &self,
        credential_id_b64url: &str,
        revoked_at_utc: &str,
    ) -> LocalResult<bool> {
        let now = parse_rfc3339_utc(revoked_at_utc)?;
        Ok(self
            .0
            .revoke_fido2_credential(credential_id_b64url, now)
            .await?)
    }

    async fn insert_issued_nonce(&self, record: &IssuedNonceRecord) -> LocalResult<()> {
        Ok(self.0.insert_issued_nonce(record).await?)
    }

    async fn consume_issued_nonce(
        &self,
        nonce_b64url: &str,
        used_at_utc: &str,
    ) -> LocalResult<Option<IssuedNonceRecord>> {
        let now = parse_rfc3339_utc(used_at_utc)?;
        Ok(self.0.take_issued_nonce(nonce_b64url, now).await?)
    }
}

/// Adapter implementing [`TotpReplayStore`] against [`SqliteStore`].
#[derive(Clone, Debug)]
pub struct SqliteTotpStore(pub SqliteStore);

#[async_trait]
impl TotpReplayStore for SqliteTotpStore {
    async fn count_totp_failures_since(
        &self,
        approver_id: &str,
        since_unix: i64,
    ) -> LocalResult<u32> {
        let now_unix = since_unix.saturating_add(TOTP_LOCKOUT_WINDOW_SECS);
        let now = DateTime::from_timestamp(now_unix, 0).ok_or_else(|| {
            LocalError::Gateway(format!("invalid TOTP lockout cutoff unix={since_unix}"))
        })?;
        Ok(self.0.count_recent_totp_failures(approver_id, now).await?)
    }

    async fn record_totp_failure(
        &self,
        approver_id: &str,
        failed_at_utc: &str,
        _failed_at_unix: i64,
    ) -> LocalResult<()> {
        let now = parse_rfc3339_utc(failed_at_utc)?;
        let _ = self.0.record_totp_failure(approver_id, now).await?;
        Ok(())
    }

    async fn consume_totp_window(
        &self,
        approver_id: &str,
        totp_window_unix: i64,
        stage_id: &str,
    ) -> LocalResult<bool> {
        Ok(self
            .0
            .consume_totp_window(approver_id, totp_window_unix, stage_id)
            .await?)
    }

    async fn consume_totp_window_checked(
        &self,
        approver_id: &str,
        totp_window_unix: i64,
        stage_id: &str,
        since_unix: i64,
    ) -> LocalResult<TotpWindowConsumeResult> {
        let now_unix = since_unix.saturating_add(TOTP_LOCKOUT_WINDOW_SECS);
        let now = DateTime::from_timestamp(now_unix, 0).ok_or_else(|| {
            LocalError::Gateway(format!("invalid TOTP lockout cutoff unix={since_unix}"))
        })?;
        match self
            .0
            .consume_totp_window_checked(approver_id, totp_window_unix, stage_id, now)
            .await?
        {
            TotpWindowConsumeOutcome::Consumed => Ok(TotpWindowConsumeResult::Consumed),
            TotpWindowConsumeOutcome::WindowAlreadyUsed => {
                Ok(TotpWindowConsumeResult::WindowAlreadyUsed)
            }
            TotpWindowConsumeOutcome::LockedOut { failures } => {
                Ok(TotpWindowConsumeResult::LockedOut { failures })
            }
        }
    }
}

/// Adapter implementing [`ControlPlaneStore`] against [`SqliteStore`].
#[derive(Clone, Debug)]
pub struct SqliteControlStore(pub SqliteStore);

#[async_trait]
impl ControlPlaneStore for SqliteControlStore {
    async fn get_runtime_freeze(&self) -> LocalResult<Option<RuntimeFreezeState>> {
        Ok(Some(self.0.get_ads_runtime_freeze().await?))
    }

    async fn set_runtime_freeze(
        &self,
        global_freeze: bool,
        updated_at_utc: &str,
        updated_by: &str,
    ) -> LocalResult<RuntimeFreezeState> {
        let now = parse_rfc3339_utc(updated_at_utc)?;
        Ok(self
            .0
            .set_ads_global_freeze(global_freeze, updated_by, now)
            .await?)
    }

    async fn insert_issued_nonce(&self, record: &IssuedNonceRecord) -> LocalResult<()> {
        Ok(self.0.insert_issued_nonce(record).await?)
    }

    async fn consume_issued_nonce(
        &self,
        nonce_b64url: &str,
        purpose: NoncePurpose,
        subject: &str,
        approver_id: &str,
        now_rfc3339: &str,
    ) -> LocalResult<bool> {
        let now = parse_rfc3339_utc(now_rfc3339)?;
        // Burn the nonce unconditionally on first sight so a mismatched attempt cannot replay it.
        let Some(rec) = self.0.take_issued_nonce(nonce_b64url, now).await? else {
            return Ok(false);
        };
        let expires_at = parse_rfc3339_utc(&rec.expires_at_utc)?;
        Ok(expires_at > now
            && rec.purpose == purpose
            && rec.subject == subject
            && rec.approver_id == approver_id)
    }

    async fn get_fido2_credential(
        &self,
        credential_id_b64url: &str,
    ) -> LocalResult<Option<Fido2CredentialRecord>> {
        Ok(self.0.get_fido2_credential(credential_id_b64url).await?)
    }

    async fn advance_fido2_sign_count(
        &self,
        credential_id_b64url: &str,
        expected_stored_count: u32,
        new_sign_count: u32,
    ) -> LocalResult<bool> {
        if (expected_stored_count > 0 || new_sign_count > 0)
            && new_sign_count <= expected_stored_count
        {
            return Ok(false);
        }
        Ok(self
            .0
            .advance_fido2_sign_count(credential_id_b64url, new_sign_count)
            .await?)
    }
}

/// Adapts [`CredentialSealKey`] (used by [`PasskeyManager`] during enrolment) to
/// [`CredentialSealVerifier`] (used by [`AdsControlPlane`]), keeping one single seal derivation.
#[derive(Clone, Debug)]
pub struct PasskeySealVerifier(pub CredentialSealKey);

impl CredentialSealVerifier for PasskeySealVerifier {
    fn verify_credential_seal(&self, record: &Fido2CredentialRecord) -> bool {
        self.0.verify_record(record)
    }
}

/// Adapter implementing [`AdsExportSource`] against [`SqliteStore`], verifying external HMAC seals
/// on every FIDO2 credential row before exporting approver public keys.
#[derive(Clone, Debug)]
pub struct SqliteAdsExportSource {
    store: SqliteStore,
    seal_key: Option<CredentialSealKey>,
}

impl SqliteAdsExportSource {
    /// Creates an export source that verifies every exported credential's external seal.
    #[must_use]
    pub const fn new(store: SqliteStore, seal_key: CredentialSealKey) -> Self {
        Self {
            store,
            seal_key: Some(seal_key),
        }
    }

    /// Creates an export source for spend receipts only (no device key required to export receipts).
    #[must_use]
    pub const fn receipts_only(store: SqliteStore) -> Self {
        Self {
            store,
            seal_key: None,
        }
    }
}

#[async_trait]
impl AdsExportSource for SqliteAdsExportSource {
    async fn fetch_spend_receipts(
        &self,
        profile_id: Option<&str>,
    ) -> LocalResult<Vec<SpendReceiptRow>> {
        let filter = SpendReceiptExportFilter {
            pinned_profile_id: profile_id.map(str::to_owned),
            ..SpendReceiptExportFilter::default()
        };
        Ok(self.store.export_spend_receipts(&filter).await?)
    }

    async fn fetch_fido2_credentials(
        &self,
        include_revoked: bool,
    ) -> LocalResult<Vec<Fido2CredentialRecord>> {
        let rows = self
            .store
            .list_fido2_credentials(None, include_revoked)
            .await?;
        let seal_key = self.seal_key.as_ref().ok_or_else(|| {
            LocalError::Cli(
                "refusing to export approver keys without device.key.pem to verify credential seals"
                    .to_owned(),
            )
        })?;
        for row in &rows {
            if !seal_key.verify_record(row) {
                return Err(LocalError::Denied(format!(
                    "credential '{}' failed external seal verification (database tampering suspected)",
                    row.credential_id_b64url
                )));
            }
        }
        Ok(rows)
    }
}

/// Adapter implementing [`GuardStateSource`] by combining [`FreezeLatch`] and [`SqliteStore`].
#[derive(Clone, Debug)]
pub struct AdsGuardStateSource {
    store: SqliteStore,
    freeze_latch: Arc<FreezeLatch>,
    device_id: String,
}

#[async_trait]
impl GuardStateSource for AdsGuardStateSource {
    async fn is_global_freeze(
        &self,
        agent_id: &str,
        session_id: Option<&str>,
    ) -> Result<bool, GuardError> {
        let runtime_frozen = self
            .store
            .is_ads_global_freeze()
            .await
            .map_err(|e| GuardError::State(format!("runtime_state unavailable: {e}")))?;
        let latch_frozen = self
            .freeze_latch
            .check(&self.device_id, agent_id, session_id.unwrap_or(""))
            .is_some();
        Ok(latch_frozen || runtime_frozen)
    }

    async fn rolling_24h_budget_increase_bps(
        &self,
        profile_id: &str,
        campaign_id: &str,
    ) -> Result<i64, GuardError> {
        self.store
            .rolling_24h_budget_increase_bps(profile_id, campaign_id, Utc::now())
            .await
            .map_err(|e| GuardError::State(format!("24h budget ledger error: {e}")))
    }

    async fn target_updates_24h(
        &self,
        profile_id: &str,
        target_id: &str,
    ) -> Result<i64, GuardError> {
        self.store
            .target_updates_24h(profile_id, target_id, Utc::now())
            .await
            .map_err(|e| GuardError::State(format!("24h bid ledger error: {e}")))
    }

    async fn account_budget_increase_24h_cents(
        &self,
        profile_id: &str,
        sealed_handle_id: &str,
    ) -> Result<i64, GuardError> {
        self.store
            .rolling_24h_account_budget_increase_cents(profile_id, sealed_handle_id, Utc::now())
            .await
            .map_err(|e| GuardError::State(format!("24h account budget ledger error: {e}")))
    }

    async fn account_bid_increases_24h(
        &self,
        profile_id: &str,
        sealed_handle_id: &str,
    ) -> Result<i64, GuardError> {
        self.store
            .rolling_24h_account_bid_increases(profile_id, sealed_handle_id, Utc::now())
            .await
            .map_err(|e| GuardError::State(format!("24h account bid ledger error: {e}")))
    }
}

// ---------------------------------------------------------------------------
// Options, request/response DTOs, and error types
// ---------------------------------------------------------------------------

/// Optional Amazon Ads runtime configuration injected through [`crate::GatewayOptions`].
#[derive(Clone, Default)]
pub struct AdsGatewayOptions {
    /// Directory holding `spend_receipt.key`, `totp_secrets.json`, and `ads-policies/`.
    pub home_dir: Option<PathBuf>,
    /// Pre-loaded dedicated Ed25519 spend-receipt signing keypair.
    pub spend_receipt_key: Option<SpendReceiptKeyPair>,
    /// Shared Login with Amazon token manager (also passed to [`UpstreamManager`]).
    pub lwa_token_manager: Option<Arc<LwaTokenManager>>,
    /// Optional custom [`AmazonAdsClient`] override (defaults to [`HttpAmazonAdsClient`]).
    pub ads_client: Option<Arc<dyn AmazonAdsClient>>,
    /// Optional custom [`RetailContextSource`] override (defaults to [`FileRetailContextSource`]).
    pub retail_context: Option<Arc<dyn RetailContextSource>>,
    /// Optional custom [`PolicyTierVerifier`] override (defaults to [`Cvc5PolicyTierVerifier`]).
    pub policy_verifier: Option<Arc<dyn PolicyTierVerifier>>,
    /// Optional explicit WebAuthn origin (`http://localhost:<port>`).
    pub webauthn_origin: Option<String>,
    /// Admin password used ONLY to bootstrap the first enrolled hardware security key.
    pub admin_token: Option<String>,
    /// Optional explicit path for `totp_secrets.json`.
    pub totp_secrets_path: Option<PathBuf>,
    /// Optional explicit directory for persisted Cedar policy files.
    pub policy_dir: Option<PathBuf>,
    /// Optional pre-loaded hardware attestation trust configuration (overrides config file load).
    pub security_key_trust: Option<SecurityKeyTrustConfig>,
    /// Optional alert sink (Slack/Telegram/Discord) notified when a 24-hour governance wait starts.
    pub alert_sink: Option<Arc<dyn GovernanceAdsAlertSink>>,
    /// Optional custom read-only [`AdsWatchClient`] override for outside-change checks.
    pub watch_client: Option<Arc<dyn AdsWatchClient>>,
    /// Optional custom alert sink for outside-change notifications (defaults to icy's Slack/Telegram/Discord channels).
    pub watch_alert_sink: Option<Arc<dyn WatchAdsAlertSink>>,
    /// Whether `[receipts]` private GitHub outside copy is configured.
    pub outside_copy_configured: bool,
    /// Optional notifier waking the background GitHub copy loop when a new spend receipt commits.
    pub spend_receipt_notify: Option<Arc<tokio::sync::Notify>>,
    /// Optional initial delay before the first automatic background outside-change check.
    pub outside_check_initial_delay: Option<std::time::Duration>,
    /// Optional override for the periodic outside-change check interval (primarily for tests).
    pub outside_check_interval_override: Option<std::time::Duration>,
}

impl fmt::Debug for AdsGatewayOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdsGatewayOptions")
            .field("home_dir", &self.home_dir)
            .field("has_spend_receipt_key", &self.spend_receipt_key.is_some())
            .field("has_lwa_token_manager", &self.lwa_token_manager.is_some())
            .field("has_custom_ads_client", &self.ads_client.is_some())
            .field("has_custom_retail_context", &self.retail_context.is_some())
            .field("webauthn_origin", &self.webauthn_origin)
            .field("has_admin_token", &self.admin_token.is_some())
            .finish()
    }
}

/// Summary of crash-recovery actions completed during [`AdsService::recover_in_flight_on_startup`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdsStartupRecoveryReport {
    /// Number of `IN_FLIGHT` attempts finalized to `UNKNOWN` with a signed spend receipt + ledger entry.
    pub recovered_in_flight_attempts: usize,
    /// Number of orphaned `APPROVED` stages marked `UNKNOWN`.
    pub recovered_orphaned_stages: usize,
    /// Number of stale `PENDING` stages marked `EXPIRED`.
    pub expired_pending_stages: u64,
}

/// Result of routing a guarded Amazon Ads MCP write tool call through [`AdsService`].
#[derive(Clone, Debug)]
pub enum GuardedWriteOutcome {
    /// Automatically permitted by `auto.cedar`, sent to Amazon, and finalized.
    AutoExecuted {
        /// Classified upstream delivery/execution result.
        write_result: UpstreamWriteResult,
        /// Signed canonical spend receipt (`None` only when `write_result.outcome == NotSent`).
        signed_receipt: Option<Box<SignedSpendReceipt>>,
        /// Matched `@id` policy annotations from `auto.cedar`.
        matched_ids: Vec<String>,
        /// Canonical args SHA-256 bytes (raw unkeyed).
        canonical_args_sha256: [u8; 32],
    },
    /// Demoted to human approval and persisted as `PENDING` in `stage_outbox`.
    Staged {
        /// Stage outbox identifier (`stage_id`).
        stage_id: Uuid,
        /// Matched `@id` policy annotations from `stage.cedar`.
        matched_ids: Vec<String>,
        /// Canonical args SHA-256 bytes (raw unkeyed).
        canonical_args_sha256: [u8; 32],
        /// Expiration timestamp (UTC RFC 3339).
        expires_at_utc: String,
    },
    /// Denied fail-closed before contacting Amazon.
    Denied {
        /// Human-readable, secret-free denial explanation.
        reason: String,
        /// Machine-readable reason codes or Cedar `@id`s.
        reason_ids: Vec<String>,
        /// Optional structured error code.
        error_code: Option<String>,
        /// Canonical args SHA-256 bytes (raw unkeyed).
        canonical_args_sha256: [u8; 32],
    },
}

/// Approval proof submitted to `POST /v1/ads/stages/{id}/approve`.
#[derive(Clone, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApproveStageBody {
    /// Browser WebAuthn hardware security-key assertion.
    Webauthn {
        /// Optional claimed approver ID (must match sealed enrolled record if supplied).
        #[serde(default)]
        approver_id: Option<String>,
        /// Base64url (no pad) credential ID.
        credential_id_b64url: String,
        /// Base64url (no pad) raw `authenticatorData`.
        authenticator_data_b64url: String,
        /// Base64url (no pad) raw `clientDataJSON`.
        client_data_json_b64url: String,
        /// Base64url (no pad) DER ECDSA P-256 signature.
        signature_b64url: String,
        /// Base64url (no pad) 32-byte single-use server nonce.
        nonce_b64url: String,
    },
    /// Direct USB HID CTAP2 hardware security-key assertion.
    Ctap2 {
        /// Optional claimed approver ID (must match sealed enrolled record if supplied).
        #[serde(default)]
        approver_id: Option<String>,
        /// Base64url (no pad) credential ID.
        credential_id_b64url: String,
        /// Base64url (no pad) raw `authenticatorData`.
        authenticator_data_b64url: String,
        /// Base64url (no pad) DER ECDSA P-256 signature.
        signature_b64url: String,
        /// Base64url (no pad) 32-byte single-use server nonce.
        nonce_b64url: String,
    },
    /// TOTP fallback approval (staged items only; never permitted for control actions).
    Totp {
        /// Enrolled approver identifier.
        approver_id: String,
        /// 6-digit RFC 6238 TOTP code.
        code: String,
        /// Stage `challenge_sha256` echoed by the approver.
        challenge_sha256: String,
    },
}

impl fmt::Debug for ApproveStageBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Webauthn {
                credential_id_b64url,
                ..
            } => f
                .debug_struct("ApproveStageBody::Webauthn")
                .field("credential_id_b64url", credential_id_b64url)
                .finish_non_exhaustive(),
            Self::Ctap2 {
                credential_id_b64url,
                ..
            } => f
                .debug_struct("ApproveStageBody::Ctap2")
                .field("credential_id_b64url", credential_id_b64url)
                .finish_non_exhaustive(),
            Self::Totp { approver_id, .. } => f
                .debug_struct("ApproveStageBody::Totp")
                .field("approver_id", approver_id)
                .field("code", &"<REDACTED>")
                .finish_non_exhaustive(),
        }
    }
}

/// Optional proof/reason body accepted by `POST /v1/ads/stages/{id}/reject`.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectStageBody {
    /// Optional rejection method (`"webauthn"`, `"ctap2"`, `"totp"`); omitted when using admin password.
    #[serde(default)]
    pub method: Option<String>,
    /// Optional approver ID (required for TOTP; optional cross-check for hardware proof).
    #[serde(default)]
    pub approver_id: Option<String>,
    /// Optional hardware credential ID (base64url).
    #[serde(default)]
    pub credential_id_b64url: Option<String>,
    /// Optional hardware `authenticatorData` (base64url).
    #[serde(default)]
    pub authenticator_data_b64url: Option<String>,
    /// Optional WebAuthn `clientDataJSON` (base64url).
    #[serde(default)]
    pub client_data_json_b64url: Option<String>,
    /// Optional hardware DER P-256 signature (base64url).
    #[serde(default)]
    pub signature_b64url: Option<String>,
    /// Optional single-use server nonce (base64url).
    #[serde(default)]
    pub nonce_b64url: Option<String>,
    /// Optional TOTP code.
    #[serde(default)]
    pub code: Option<String>,
    /// Optional TOTP `challenge_sha256`.
    #[serde(default)]
    pub challenge_sha256: Option<String>,
    /// Optional human rejection reason.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request payload for `POST /v1/ads/nonces`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueNonceBody {
    /// Bound action purpose.
    pub purpose: NoncePurpose,
    /// Bound subject (`stage_id`, `"global_freeze"`, tier name, approver ID, or credential ID).
    pub subject: String,
    /// Enrolled approver identifier.
    pub approver_id: String,
    /// Optional SHA-256 hex digest of candidate policy source when requesting a browser WebAuthn
    /// challenge for `control_policy_reload`.
    #[serde(default)]
    pub policy_src_sha256: Option<String>,
}

/// Request payload for `POST /v1/ads/keys/enroll/start`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollKeyStartBody {
    /// Approver identifier being enrolled.
    pub approver_id: String,
    /// Hardware assertion from an existing enrolled key (required once at least one key exists).
    #[serde(default)]
    pub authorization: Option<HardwareAssertionProof>,
}

/// Agent-scoped status view of one staged Amazon Ads item (contains no secrets or other agents' data).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStageStatusView {
    /// Stage identifier.
    pub stage_id: String,
    /// Current lifecycle status (`PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`, `EXECUTED`, `FAILED`, `UNKNOWN`).
    pub status: StageStatus,
    /// Real Amazon Ads tool name.
    pub tool_name: String,
    /// Creation timestamp (UTC RFC 3339).
    pub created_at_utc: String,
    /// Expiration timestamp (UTC RFC 3339).
    pub expires_at_utc: String,
    /// Resolution timestamp (UTC RFC 3339), if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_utc: Option<String>,
    /// Secret-free resolution summary, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_reason: Option<String>,
}

/// Result of executing an approved staged Amazon Ads mutation.
#[derive(Clone, Debug)]
pub enum StageApprovalExecution {
    /// Amazon confirmed the change succeeded and the signed spend receipt + ledger committed.
    Succeeded(SignedSpendReceipt),
    /// Amazon explicitly refused the change; signed `failed` receipt recorded, no ledger entry.
    Refused {
        /// Secret-free summary.
        summary: String,
        /// Signed canonical spend receipt (`outcome = "failed"`).
        receipt: SignedSpendReceipt,
    },
    /// Upstream timed out or returned an unreadable reply; signed `unknown` receipt + ledger recorded.
    Unknown {
        /// Secret-free summary.
        summary: String,
        /// Signed canonical spend receipt (`outcome = "unknown"`).
        receipt: SignedSpendReceipt,
    },
    /// The call definitely never left icy; marked `FAILED` with no receipt and no ledger entry.
    NotSent {
        /// Secret-free summary.
        summary: String,
    },
}

/// Structured HTTP error returned by [`AdsService`] API operations.
#[derive(Clone, Debug)]
pub struct AdsApiError {
    /// HTTP status code.
    pub status: http::StatusCode,
    /// Stable machine-readable error code.
    pub error_code: String,
    /// Secret-free diagnostic message.
    pub message: String,
    /// Optional Cedar `@id` or policy reason codes.
    pub reason_ids: Vec<String>,
}

impl AdsApiError {
    fn new(
        status: http::StatusCode,
        error_code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            error_code: error_code.into(),
            message: message.into(),
            reason_ids: Vec::new(),
        }
    }

    fn with_reasons(mut self, reason_ids: Vec<String>) -> Self {
        self.reason_ids = reason_ids;
        self
    }

    pub(crate) fn with_code_and_reasons(
        status: http::StatusCode,
        error_code: impl Into<String>,
        message: impl Into<String>,
        reason_ids: Vec<String>,
    ) -> Self {
        Self {
            status,
            error_code: error_code.into(),
            message: message.into(),
            reason_ids,
        }
    }

    fn from_totp(err: TotpError) -> Self {
        let code = match &err {
            TotpError::LockedOut { .. } => "ICY_ADS_TOTP_LOCKED_OUT",
            TotpError::WindowAlreadyUsed { .. } => "ICY_ADS_TOTP_REPLAY",
            TotpError::ChallengeMismatch => "ICY_ADS_CHALLENGE_MISMATCH",
            TotpError::NotEnrolled | TotpError::InvalidCode => "ICY_ADS_TOTP_INVALID",
            _ => "ICY_ADS_TOTP_ERROR",
        };
        Self::new(err.status_code(), code, err.to_string())
    }

    fn from_control(err: ControlError) -> Self {
        let code = match &err {
            ControlError::TotpForbidden => "ICY_ADS_TOTP_FORBIDDEN",
            ControlError::PolicyRejected(_) => "ICY_ADS_POLICY_REJECTED",
            ControlError::TwoPeopleRequired(_) => "ICY_ADS_TWO_PEOPLE_REQUIRED",
            ControlError::Conflict(_) => "ICY_ADS_POLICY_CONFLICT",
            ControlError::PolicyDeniedOnStartup(_) => "ICY_ADS_POLICY_STARTUP_DENIED",
            ControlError::InvalidOrExpiredNonce => "ICY_ADS_INVALID_NONCE",
            ControlError::SignCountRejected => "ICY_ADS_SIGN_COUNT_REJECTED",
            _ => "ICY_ADS_CONTROL_ERROR",
        };
        Self::new(err.status_code(), code, err.to_string())
    }

    fn from_governance(err: GovernanceError) -> Self {
        let (status, code) = err.status_and_code();
        Self::new(status, code, err.to_string())
    }

    fn from_local(err: LocalError) -> Self {
        match err {
            LocalError::Denied(msg) => {
                let status = if msg.contains("admin password")
                    || msg.contains("unregistered")
                    || msg.contains("nonce")
                    || msg.contains("FIDO2 assertion rejected")
                {
                    http::StatusCode::UNAUTHORIZED
                } else {
                    http::StatusCode::FORBIDDEN
                };
                Self::new(status, "ICY_ADS_DENIED", msg)
            }
            LocalError::Store(e) => Self::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "ICY_ADS_STORE_ERROR",
                e.to_string(),
            ),
            other => Self::new(
                http::StatusCode::BAD_REQUEST,
                "ICY_ADS_ERROR",
                other.to_string(),
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// Core AdsService
// ---------------------------------------------------------------------------

/// Runtime coordinator for `[amazon_ads]` guardrails inside `icy-local`.
pub struct AdsService {
    config: AmazonAdsConfig,
    effective_config: RwLock<Arc<AmazonAdsConfig>>,
    config_baseline_status: RwLock<ConfigBaselineStatus>,
    store: SqliteStore,
    freeze_latch: Arc<FreezeLatch>,
    device_id: String,
    audit_hmac_key: AuditHmacKey,
    icy_policy_sha256: String,
    agent_upstream_allowlists: BTreeMap<String, Option<Vec<String>>>,
    upstreams: Arc<UpstreamManager>,
    has_custom_ads_client: bool,
    ads_client: RwLock<Arc<dyn AmazonAdsClient>>,
    has_custom_watch_client: bool,
    has_custom_retail_context: bool,
    retail_context: RwLock<Arc<dyn RetailContextSource>>,
    spend_receipt_key: SpendReceiptKeyPair,
    totp_secrets: Arc<TotpSecretStore>,
    seal_key: CredentialSealKey,
    has_custom_trust: bool,
    trust: RwLock<Option<SecurityKeyTrustConfig>>,
    admin_token: RwLock<Option<String>>,
    passkey: RwLock<Arc<PasskeyManager>>,
    policy_verifier: Arc<dyn PolicyTierVerifier>,
    policy_manager: Arc<AdsPolicyManager>,
    changes: Arc<AdsChangeManager>,
    profile_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    outside_watcher: Arc<AdsOutsideWatcher>,
    spend_receipt_notify: Option<Arc<tokio::sync::Notify>>,
    outside_check_initial_delay: Option<std::time::Duration>,
    outside_check_interval_override: Option<std::time::Duration>,
    _ephemeral_home: Option<tempfile::TempDir>,
}

impl fmt::Debug for AdsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdsService")
            .field("device_id", &self.device_id)
            .field("accounts", &self.config.accounts.keys().collect::<Vec<_>>())
            .field("agents", &self.config.agents.keys().collect::<Vec<_>>())
            .field("spend_receipt_key", &self.spend_receipt_key)
            .field("policy_manager", &self.policy_manager)
            .finish_non_exhaustive()
    }
}

impl AdsService {
    /// Initializes the Amazon Ads guard service, verifies persisted policy files on startup,
    /// mirrors any active global freeze latch into `runtime_state`, and recovers any in-flight
    /// mutation attempts left behind by a previous process crash.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        ads_config: AmazonAdsConfig,
        store: SqliteStore,
        upstreams: Arc<UpstreamManager>,
        freeze_latch: Arc<FreezeLatch>,
        device_keypair: &DeviceKeyPair,
        audit_hmac_key: AuditHmacKey,
        icy_policy_sha256: String,
        agent_upstream_allowlists: BTreeMap<String, Option<Vec<String>>>,
        options: AdsGatewayOptions,
    ) -> LocalResult<(Arc<Self>, AdsStartupRecoveryReport)> {
        Self::start_with_pre_reconciled_baseline(
            ads_config,
            store,
            upstreams,
            freeze_latch,
            device_keypair,
            audit_hmac_key,
            icy_policy_sha256,
            agent_upstream_allowlists,
            options,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start_with_pre_reconciled_baseline(
        ads_config: AmazonAdsConfig,
        store: SqliteStore,
        upstreams: Arc<UpstreamManager>,
        freeze_latch: Arc<FreezeLatch>,
        device_keypair: &DeviceKeyPair,
        audit_hmac_key: AuditHmacKey,
        icy_policy_sha256: String,
        agent_upstream_allowlists: BTreeMap<String, Option<Vec<String>>>,
        options: AdsGatewayOptions,
        pre_reconciled_baseline: Option<(AmazonAdsConfig, ConfigBaselineStatus)>,
    ) -> LocalResult<(Arc<Self>, AdsStartupRecoveryReport)> {
        let mut ephemeral_home = None;
        let resolved_home = match options.home_dir {
            Some(dir) => dir,
            None => {
                let tmp = tempfile::tempdir()?;
                let path = tmp.path().to_path_buf();
                ephemeral_home = Some(tmp);
                path
            }
        };

        let spend_receipt_key = match options.spend_receipt_key {
            Some(kp) => kp,
            None => SpendReceiptKeyPair::load_or_generate(&resolved_home)?.0,
        };

        let totp_path = options
            .totp_secrets_path
            .unwrap_or_else(|| resolved_home.join(TOTP_SECRETS_FILENAME));
        let totp_secrets = Arc::new(TotpSecretStore::open_file(totp_path)?);

        let governance_sealer = GovernanceSealer::from_device_key(device_keypair);
        let (effective_cfg, baseline_status) = match pre_reconciled_baseline {
            Some(pre) => pre,
            None => startup_reconcile_config_baseline(
                &store,
                &governance_sealer,
                &ads_config,
                Utc::now(),
            )
            .await
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        };

        let has_custom_trust = options.security_key_trust.is_some();
        let trust = if baseline_status.disable_new_enrolments {
            None
        } else {
            match options.security_key_trust {
                Some(trust) => Some(trust),
                None => effective_cfg
                    .security_keys
                    .as_ref()
                    .map(SecurityKeyTrustConfig::from_config)
                    .transpose()?,
            }
        };

        let seal_key = CredentialSealKey::from_device_key(device_keypair);
        let rp_origin = options
            .webauthn_origin
            .as_deref()
            .unwrap_or(DEFAULT_WEBAUTHN_ORIGIN);
        let passkey = Arc::new(PasskeyManager::new(
            rp_origin,
            trust.clone(),
            seal_key.clone(),
            options.admin_token.as_deref(),
        )?);

        let policy_verifier: Arc<dyn PolicyTierVerifier> = options
            .policy_verifier
            .unwrap_or_else(|| Arc::new(Cvc5PolicyTierVerifier::new()));
        let policy_dir = options
            .policy_dir
            .unwrap_or_else(|| resolved_home.join(ADS_POLICIES_DIRNAME));
        let disk_sealer = PolicyDiskSealer::from_device_key(device_keypair);
        let policy_manager = Arc::new(
            AdsPolicyManager::load_from_dir(
                policy_dir,
                EMBEDDED_AMAZON_ADS_SCHEMA_SRC.to_owned(),
                EMBEDDED_AUTO_POLICY_SRC.to_owned(),
                EMBEDDED_STAGE_POLICY_SRC.to_owned(),
                disk_sealer,
                policy_verifier.as_ref(),
            )
            .await,
        );

        let has_custom_ads_client = options.ads_client.is_some();
        let ads_client: Arc<dyn AmazonAdsClient> = match options.ads_client {
            Some(client) => client,
            None => Arc::new(
                HttpAmazonAdsClient::from_upstream_manager(&effective_cfg, Arc::clone(&upstreams))
                    .map_err(|e| LocalError::Gateway(e.to_string()))?,
            ),
        };

        let has_custom_retail_context = options.retail_context.is_some();
        let has_custom_watch_client = options.watch_client.is_some();

        let watch_client: Arc<dyn AdsWatchClient> = match options.watch_client {
            Some(client) => client,
            None => Arc::new(
                HttpAdsWatchClient::from_upstream_manager(&effective_cfg, Arc::clone(&upstreams))
                    .map_err(|e| LocalError::Gateway(e.to_string()))?,
            ),
        };

        let watch_seal_key = WatchSealKey::from_device_key(device_keypair);
        let watch_alert_sink: Arc<dyn WatchAdsAlertSink> = options
            .watch_alert_sink
            .unwrap_or_else(|| Arc::new(IcyAlertChannels::default()));
        let outside_watcher = Arc::new(AdsOutsideWatcher::new(
            effective_cfg.clone(),
            store.clone(),
            watch_client,
            watch_seal_key,
            spend_receipt_key.verifying_key(),
            watch_alert_sink,
            options.outside_copy_configured,
        ));

        let retail_context: Arc<dyn RetailContextSource> = match options.retail_context {
            Some(source) => source,
            None => Arc::new(
                FileRetailContextSource::from_config(&effective_cfg)
                    .map_err(|e| LocalError::Gateway(e.to_string()))?,
            ),
        };

        let governance_alert_sink: Arc<dyn GovernanceAdsAlertSink> = options
            .alert_sink
            .unwrap_or_else(|| Arc::new(NoopAdsAlertSink));
        let changes = Arc::new(AdsChangeManager::new(
            store.clone(),
            governance_sealer,
            seal_key.clone(),
            Arc::clone(&policy_verifier),
            Arc::clone(&policy_manager),
            governance_alert_sink,
        ));

        let service = Arc::new(Self {
            config: ads_config,
            effective_config: RwLock::new(Arc::new(effective_cfg)),
            config_baseline_status: RwLock::new(baseline_status),
            store,
            freeze_latch,
            device_id: device_keypair.device_id().to_owned(),
            audit_hmac_key,
            icy_policy_sha256,
            agent_upstream_allowlists,
            upstreams,
            has_custom_ads_client,
            ads_client: RwLock::new(ads_client),
            has_custom_watch_client,
            has_custom_retail_context,
            retail_context: RwLock::new(retail_context),
            spend_receipt_key,
            totp_secrets,
            seal_key,
            has_custom_trust,
            trust: RwLock::new(trust),
            admin_token: RwLock::new(options.admin_token),
            passkey: RwLock::new(passkey),
            policy_verifier,
            policy_manager,
            changes,
            profile_locks: Mutex::new(HashMap::new()),
            outside_watcher,
            spend_receipt_notify: options.spend_receipt_notify,
            outside_check_initial_delay: options.outside_check_initial_delay,
            outside_check_interval_override: options.outside_check_interval_override,
            _ephemeral_home: ephemeral_home,
        });

        // Mirror any active Global freeze latch into runtime_state.global_freeze on startup.
        if service
            .freeze_latch
            .active_entries()
            .iter()
            .any(|e| e.scope == icy_types::FreezeScope::Global)
        {
            let _ = service
                .freeze_ads("startup_freeze_latch", Utc::now())
                .await
                .map_err(|e| LocalError::Gateway(e.to_string()))?;
        }

        let recovery = service.recover_in_flight_on_startup(Utc::now()).await?;
        Ok((service, recovery))
    }

    /// Rebinds the WebAuthn origin (e.g. `http://localhost:<ephemeral_port>`) and admin bootstrap
    /// token once the HTTP listener has bound a concrete port.
    pub fn rebind_webauthn(&self, rp_origin: &str, admin_token: Option<&str>) -> LocalResult<()> {
        let trust = self
            .trust
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let rebuilt = Arc::new(PasskeyManager::new(
            rp_origin,
            trust,
            self.seal_key.clone(),
            admin_token,
        )?);
        *self
            .admin_token
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = admin_token.map(str::to_owned);
        let mut guard = self
            .passkey
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = rebuilt;
        Ok(())
    }

    /// Returns the configured [`AmazonAdsConfig`] from `icy.toml`.
    #[must_use]
    pub fn config(&self) -> &AmazonAdsConfig {
        &self.config
    }

    /// Returns the currently enforced (strictly clamped) [`AmazonAdsConfig`].
    #[must_use]
    pub fn effective_config(&self) -> Arc<AmazonAdsConfig> {
        Arc::clone(
            &self
                .effective_config
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    /// Returns the current sealed `[amazon_ads]` `icy.toml` baseline status.
    #[must_use]
    pub fn config_baseline_status(&self) -> ConfigBaselineStatus {
        self.config_baseline_status
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns the bound TCP port enforced by the Ads `Host` check and WebAuthn origin.
    #[must_use]
    pub fn bound_tcp_port(&self) -> u16 {
        self.passkey_manager().bound_port()
    }

    /// Returns the two-person / 24-hour governance change manager.
    #[must_use]
    pub fn change_manager(&self) -> &Arc<AdsChangeManager> {
        &self.changes
    }

    fn current_retail_context(&self) -> Arc<dyn RetailContextSource> {
        Arc::clone(
            &self
                .retail_context
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    fn check_config_baseline_allows_preflight(
        &self,
        preflight: &AdsPreflight,
    ) -> Result<(), String> {
        let status = self.config_baseline_status();
        if status.refuse_increases && preflight.delta_bps() > 0 {
            return Err(status.reason.unwrap_or_else(|| {
                "sealed [amazon_ads] config baseline is missing or damaged; budget and bid increases are refused until accepted"
                    .to_owned()
            }));
        }
        Ok(())
    }

    /// Returns `true` if `upstream` is bound to an `[amazon_ads.accounts.*]` guard (including
    /// newly added unaccepted accounts in `icy.toml`, so they cannot slip past unguarded).
    #[must_use]
    pub fn is_guarded_upstream(&self, upstream: &str) -> bool {
        self.config.is_guarded_upstream(upstream)
            || self.effective_config().is_guarded_upstream(upstream)
    }

    /// Returns the dedicated Ed25519 spend-receipt keypair.
    #[must_use]
    pub fn spend_receipt_key(&self) -> &SpendReceiptKeyPair {
        &self.spend_receipt_key
    }

    /// Returns the `0600` private TOTP secret store.
    #[must_use]
    pub fn totp_secrets(&self) -> &Arc<TotpSecretStore> {
        &self.totp_secrets
    }

    /// Returns the external HMAC key sealing `fido2_credentials` rows.
    #[must_use]
    pub fn seal_key(&self) -> &CredentialSealKey {
        &self.seal_key
    }

    /// Returns the current [`PasskeyManager`] snapshot.
    #[must_use]
    pub fn passkey_manager(&self) -> Arc<PasskeyManager> {
        Arc::clone(
            &self
                .passkey
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    /// Returns the active [`AdsPolicyManager`].
    #[must_use]
    pub fn policy_manager(&self) -> &Arc<AdsPolicyManager> {
        &self.policy_manager
    }

    /// Returns the current active immutable policy bundle, failing closed if startup verification failed.
    pub fn current_policy_bundle(&self) -> Result<Arc<ActiveAdsPolicyBundle>, ControlError> {
        self.policy_manager.current_bundle()
    }

    /// Returns the read-only outside-change watcher for this service.
    #[must_use]
    pub fn outside_watcher(&self) -> &Arc<AdsOutsideWatcher> {
        &self.outside_watcher
    }

    /// Returns whether `[receipts]` private GitHub outside copy is configured.
    #[must_use]
    pub fn outside_copy_configured(&self) -> bool {
        self.outside_watcher.outside_copy_configured()
    }

    /// Spawns the periodic background outside-change watch task (never holds profile locks).
    #[must_use]
    pub fn spawn_outside_watcher(&self) -> AdsWatchTaskHandle {
        let interval = self.outside_check_interval_override.unwrap_or_else(|| {
            std::time::Duration::from_secs(self.effective_config().outside_check_secs)
        });
        let initial_delay = self.outside_check_initial_delay.unwrap_or(interval);
        self.outside_watcher.spawn(initial_delay, interval)
    }

    /// Triggers an immediate read-only outside-change check across all configured accounts.
    pub async fn run_outside_check_now(&self) -> Vec<LocalResult<AccountCheckOutcome>> {
        self.outside_watcher.check_all_accounts().await
    }

    /// Returns the outside-change status and findings report for `GET /v1/ads/outside-changes`.
    pub async fn outside_changes_report(
        &self,
        account_filter: Option<&str>,
        limit: Option<u32>,
    ) -> Result<OutsideChangesReport, AdsApiError> {
        self.outside_changes_report_filtered(account_filter, None, limit)
            .await
    }

    /// Returns the outside-change status and findings report with optional `account` and
    /// `profile_id` SQL filters applied before `limit`.
    pub async fn outside_changes_report_filtered(
        &self,
        account_filter: Option<&str>,
        profile_filter: Option<&str>,
        limit: Option<u32>,
    ) -> Result<OutsideChangesReport, AdsApiError> {
        let mut report = self
            .outside_watcher
            .report_filtered(account_filter, profile_filter, limit)
            .await
            .map_err(AdsApiError::from_local)?;
        report.outside_check_secs = self.effective_config().outside_check_secs;
        Ok(report)
    }

    fn notify_spend_receipt(&self) {
        if let Some(notify) = &self.spend_receipt_notify {
            notify.notify_one();
        }
    }

    /// Returns the per-pinned-profile async serialization lock.
    fn profile_lock(&self, pinned_profile_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .profile_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(
            guard
                .entry(pinned_profile_id.to_owned())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn state_source(&self) -> AdsGuardStateSource {
        AdsGuardStateSource {
            store: self.store.clone(),
            freeze_latch: Arc::clone(&self.freeze_latch),
            device_id: self.device_id.clone(),
        }
    }

    fn is_agent_allowed_upstream(&self, agent_id: &str, upstream_name: &str) -> bool {
        match self.agent_upstream_allowlists.get(agent_id) {
            Some(Some(allowed)) => allowed.iter().any(|u| u == upstream_name),
            _ => true,
        }
    }

    // -----------------------------------------------------------------------
    // Startup recovery (point 12)
    // -----------------------------------------------------------------------

    /// Recovers all `IN_FLIGHT` attempts and orphaned `APPROVED` stages left behind by a crash:
    /// emits signed `UNKNOWN` spend receipts + 24-hour ledger entries without ever resending.
    pub async fn recover_in_flight_on_startup(
        &self,
        now: DateTime<Utc>,
    ) -> LocalResult<AdsStartupRecoveryReport> {
        let items = self.store.find_startup_recovery_items().await?;
        let mut report = AdsStartupRecoveryReport::default();

        for attempt in items.in_flight_attempts {
            let args: Value = serde_json::from_str(&attempt.canonical_args_json).map_err(|e| {
                LocalError::Gateway(format!(
                    "startup recovery: corrupt canonical_args_json in attempt '{}': {e}",
                    attempt.attempt_id
                ))
            })?;
            let matched_policy_ids: Vec<String> =
                serde_json::from_str(&attempt.matched_policy_ids_json).map_err(|e| {
                    LocalError::Gateway(format!(
                        "startup recovery: corrupt matched_policy_ids_json in attempt '{}': {e}",
                        attempt.attempt_id
                    ))
                })?;
            let preflight_context: Value = serde_json::from_str(&attempt.preflight_context_json)
                .map_err(|e| {
                    LocalError::Gateway(format!(
                        "startup recovery: corrupt preflight_context_json in attempt '{}': {e}",
                        attempt.attempt_id
                    ))
                })?;
            let approval: Option<ApprovalRecord> = attempt
                .approval_json
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|e| {
                    LocalError::Gateway(format!(
                        "startup recovery: corrupt approval_json in attempt '{}': {e}",
                        attempt.attempt_id
                    ))
                })?;

            let now_rfc3339 = format_utc(now);
            let empty_response_sha256 = sha256_hex(b"");
            let signing_key = self.spend_receipt_key.signing_key().clone();
            let key_id = self.spend_receipt_key.key_id();
            let attempt_id_for_log = attempt.attempt_id.clone();
            let stage_id_for_log = attempt.stage_id.clone();
            let profile_id_for_log = attempt.pinned_profile_id.clone();
            let started_at_for_tx = attempt.started_at_utc.clone();

            let finalize_res: LocalResult<icy_store_sqlite::ads::FinalizedAttemptWithReceipt> =
                self.store
                    .finalize_attempt_with_receipt(
                        &attempt_id_for_log,
                        UpstreamWriteOutcome::Unknown,
                        &started_at_for_tx,
                        now,
                        Some(STARTUP_RECOVERY_REASON),
                        move |prev_receipt_sha256| -> LocalResult<SignedSpendReceipt> {
                            let payload = SpendReceiptPayload {
                                schema_version: SPEND_RECEIPT_SCHEMA_VERSION.to_owned(),
                                receipt_id: Uuid::now_v7().to_string(),
                                prev_receipt_sha256,
                                timestamp_utc: now_rfc3339.clone(),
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
                                    args: args.clone(),
                                },
                                policy_evaluation: PolicyEvalRecord {
                                    cedar_version: CEDAR_VERSION.to_owned(),
                                    policy_bundle_sha256: attempt.policy_bundle_sha256.clone(),
                                    schema_sha256: attempt.schema_sha256.clone(),
                                    tier: attempt.tier.as_str().to_owned(),
                                    decision: attempt.decision.clone(),
                                    matched_policy_ids: matched_policy_ids.clone(),
                                },
                                preflight_context: preflight_context.clone(),
                                approval: approval.clone(),
                                upstream_response: UpstreamResponseRecord {
                                    executed_at_utc: attempt.started_at_utc.clone(),
                                    http_status: None,
                                    amazon_request_id: None,
                                    outcome: UpstreamWriteOutcome::Unknown
                                        .as_receipt_outcome()
                                        .to_owned(),
                                    response_sha256: empty_response_sha256.clone(),
                                },
                            };
                            sign_receipt(payload, &signing_key, &key_id).map_err(|e| {
                                LocalError::Gateway(format!("sign recovery receipt: {e}"))
                            })
                        },
                    )
                    .await;
            match finalize_res {
                Ok(_) => {
                    self.notify_spend_receipt();
                    tracing::warn!(
                        attempt_id = %attempt_id_for_log,
                        stage_id = ?stage_id_for_log,
                        profile_id = %profile_id_for_log,
                        "recovered in-flight Amazon Ads attempt to UNKNOWN on startup (counted in ledger, never resent)"
                    );
                    report.recovered_in_flight_attempts += 1;
                }
                Err(LocalError::Store(icy_store_sqlite::StoreError::InvalidInput(ref msg)))
                    if msg.contains("is already finalized") =>
                {
                    tracing::info!(
                        attempt_id = %attempt_id_for_log,
                        stage_id = ?stage_id_for_log,
                        profile_id = %profile_id_for_log,
                        "skipping startup recovery for attempt already finalized concurrently"
                    );
                }
                Err(err) => return Err(err),
            }
        }

        for stage in items.orphaned_approved_stages {
            if self
                .store
                .mark_orphaned_approved_stage_unknown(&stage.stage_id, now, STARTUP_RECOVERY_REASON)
                .await?
            {
                tracing::warn!(
                    stage_id = %stage.stage_id,
                    profile_id = %stage.pinned_profile_id,
                    "marked orphaned APPROVED Amazon Ads stage as UNKNOWN on startup"
                );
                report.recovered_orphaned_stages += 1;
            }
        }

        report.expired_pending_stages = self.store.expire_pending_stages(now).await?;
        let _ = self.store.prune_expired_nonces(now).await?;
        Ok(report)
    }

    // -----------------------------------------------------------------------
    // Gateway hot-path guarded write evaluation & execution (points 2-14, 20)
    // -----------------------------------------------------------------------

    /// Evaluates a guarded Amazon Ads MCP write tool call (`update_campaign_budget`,
    /// `update_target_bid`, or `delete_campaign`), either executing automatically (`AutoAllow`),
    /// staging into `stage_outbox` (`StageRequired`), or failing closed (`Denied`).
    pub async fn handle_guarded_write(
        self: &Arc<Self>,
        call_id: Uuid,
        session_id: &str,
        agent_id: &str,
        upstream_name: &str,
        raw_tool_name: &str,
        args_map: &serde_json::Map<String, Value>,
    ) -> GuardedWriteOutcome {
        let args_value = Value::Object(args_map.clone());
        let (canonical_args_json, canonical_args_sha256_hex, canonical_args_sha256_bytes) =
            match canonicalize_args_value(&args_value) {
                Ok(triple) => triple,
                Err(msg) => {
                    return GuardedWriteOutcome::Denied {
                        reason: msg,
                        reason_ids: vec!["ads_canonicalization_failed".to_owned()],
                        error_code: Some("ICY_ADS_INVALID_ARGS".to_owned()),
                        canonical_args_sha256: [0u8; 32],
                    };
                }
            };

        let eff_cfg = self.effective_config();
        let Some((sealed_handle_id, account_cfg)) = eff_cfg.account_for_upstream(upstream_name)
        else {
            return GuardedWriteOutcome::Denied {
                reason: format!(
                    "upstream '{upstream_name}' is not bound to an accepted Amazon Ads account"
                ),
                reason_ids: vec!["ads_unknown_upstream".to_owned()],
                error_code: Some("ICY_ADS_DENIED".to_owned()),
                canonical_args_sha256: canonical_args_sha256_bytes,
            };
        };

        let Some(agent_cfg) = eff_cfg.agent(agent_id) else {
            return GuardedWriteOutcome::Denied {
                reason: format!(
                    "agent '{agent_id}' is not configured under [amazon_ads.agents] (fail-closed)"
                ),
                reason_ids: vec!["ads_unknown_agent".to_owned()],
                error_code: Some("ICY_ADS_UNKNOWN_AGENT".to_owned()),
                canonical_args_sha256: canonical_args_sha256_bytes,
            };
        };

        if agent_cfg.account != sealed_handle_id {
            return GuardedWriteOutcome::Denied {
                reason: format!(
                    "agent '{agent_id}' is bound to account '{}', not '{sealed_handle_id}'",
                    agent_cfg.account
                ),
                reason_ids: vec!["ads_account_mismatch".to_owned()],
                error_code: Some("ICY_ADS_ACCOUNT_MISMATCH".to_owned()),
                canonical_args_sha256: canonical_args_sha256_bytes,
            };
        }

        let parsed_req = match parse_guarded_args(
            raw_tool_name,
            &args_value,
            &account_cfg.advertiser_account_id,
        ) {
            Ok(req) => req,
            Err(err) => {
                return GuardedWriteOutcome::Denied {
                    reason: err.to_string(),
                    reason_ids: vec!["ads_invalid_args".to_owned()],
                    error_code: Some("ICY_ADS_INVALID_ARGS".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                };
            }
        };

        let principal = build_principal(agent_id, agent_cfg);
        let limits = account_cfg.policy_limits(sealed_handle_id);
        let header_profile_id = account_cfg.profile_id.clone();

        // Hold one async lock per pinned profile from live preflight read through receipt + ledger
        // commit so concurrent changes can never both pass the 24-hour budget/bid limit.
        let profile_guard = self
            .profile_lock(&principal.pinned_profile_id)
            .lock_owned()
            .await;

        let active_bundle = match self.policy_manager.current_bundle() {
            Ok(bundle) => bundle,
            Err(err) => {
                return GuardedWriteOutcome::Denied {
                    reason: err.to_string(),
                    reason_ids: vec!["ads_policy_startup_denied".to_owned()],
                    error_code: Some("ICY_ADS_POLICY_STARTUP_DENIED".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                };
            }
        };

        let state_source = self.state_source();
        let retail_ctx = self.current_retail_context();
        let ads_client = self.current_ads_client();
        let preflight = match hydrate_preflight(
            &parsed_req,
            &principal,
            &limits,
            &header_profile_id,
            Some(session_id),
            &state_source,
            ads_client.as_ref(),
            retail_ctx.as_ref(),
        )
        .await
        {
            Ok(p) => p,
            Err(err) => {
                return GuardedWriteOutcome::Denied {
                    reason: format!("Amazon Ads pre-flight failed (fail-closed): {err}"),
                    reason_ids: vec!["ads_preflight_failed".to_owned()],
                    error_code: Some("ICY_ADS_PREFLIGHT_FAILED".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                };
            }
        };

        if let Err(reason) = self.check_config_baseline_allows_preflight(&preflight) {
            return GuardedWriteOutcome::Denied {
                reason,
                reason_ids: vec!["ads_config_baseline_required".to_owned()],
                error_code: Some("ICY_ADS_CONFIG_BASELINE_REQUIRED".to_owned()),
                canonical_args_sha256: canonical_args_sha256_bytes,
            };
        }

        let outcome = match active_bundle.guard_bundle.evaluate(&principal, &preflight) {
            Ok(outcome) => outcome,
            Err(err) => {
                return GuardedWriteOutcome::Denied {
                    reason: format!("Amazon Ads Cedar evaluation failed (fail-closed): {err}"),
                    reason_ids: vec!["ads_cedar_eval_error".to_owned()],
                    error_code: Some("ICY_ADS_POLICY_ERROR".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                };
            }
        };

        // Enforce Item B whole-account 24h limits for automatic and staged increases alike
        // (an approval cannot exceed them, and unset max_account_budget_increase_24h_cents refuses
        // every budget or bid increase).
        if matches!(
            outcome,
            GuardOutcome::AutoAllow { .. } | GuardOutcome::StageRequired { .. }
        ) && let Err(api_err) = check_account_increase_limits_api(&preflight, &limits)
        {
            return GuardedWriteOutcome::Denied {
                reason: api_err.message,
                reason_ids: api_err.reason_ids,
                error_code: Some(api_err.error_code),
                canonical_args_sha256: canonical_args_sha256_bytes,
            };
        }

        match outcome {
            GuardOutcome::HardDeny { reason_ids } => {
                let detail = if reason_ids.is_empty() {
                    "denied by Amazon Ads Cedar policy".to_owned()
                } else {
                    format!(
                        "denied by Amazon Ads Cedar policy: {}",
                        reason_ids.join(", ")
                    )
                };
                GuardedWriteOutcome::Denied {
                    reason: detail,
                    reason_ids,
                    error_code: Some("ICY_ADS_DENIED".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                }
            }
            GuardOutcome::StageRequired { matched_ids } => {
                let Some(seen) = preflight.seen_values() else {
                    return GuardedWriteOutcome::Denied {
                        reason: "refusing to stage action without live seen values".to_owned(),
                        reason_ids: vec!["ads_stage_missing_seen".to_owned()],
                        error_code: Some("ICY_ADS_STAGE_ERROR".to_owned()),
                        canonical_args_sha256: canonical_args_sha256_bytes,
                    };
                };
                let staged_bid_settings_json = match preflight
                    .bid_settings()
                    .map(serde_json::to_string)
                    .transpose()
                {
                    Ok(opt) => opt,
                    Err(e) => {
                        return GuardedWriteOutcome::Denied {
                            reason: format!("failed to serialize staged bid settings: {e}"),
                            reason_ids: vec!["ads_stage_serialize_error".to_owned()],
                            error_code: Some("ICY_ADS_STAGE_ERROR".to_owned()),
                            canonical_args_sha256: canonical_args_sha256_bytes,
                        };
                    }
                };

                let stage_uuid = Uuid::now_v7();
                let stage_id = stage_uuid.to_string();
                let now = Utc::now();
                let created_at_utc = format_utc(now);
                let expires_at_utc =
                    format_utc(now + Duration::seconds(eff_cfg.stage_ttl_secs as i64));
                let matched_policy_ids_json = match serde_json::to_string(&matched_ids) {
                    Ok(s) => s,
                    Err(e) => {
                        return GuardedWriteOutcome::Denied {
                            reason: format!("failed to serialize matched policy IDs: {e}"),
                            reason_ids: vec!["ads_stage_serialize_error".to_owned()],
                            error_code: Some("ICY_ADS_STAGE_ERROR".to_owned()),
                            canonical_args_sha256: canonical_args_sha256_bytes,
                        };
                    }
                };
                let challenge_sha256 = compute_stage_challenge_sha256(
                    &stage_id,
                    &canonical_args_sha256_hex,
                    &active_bundle.metadata.policy_bundle_sha256,
                    &seen,
                );

                let row = StageOutboxRow {
                    stage_id: stage_id.clone(),
                    principal_id: principal.principal_id,
                    agent_group: principal.agent_group,
                    pinned_profile_id: principal.pinned_profile_id,
                    sealed_handle_id: principal.sealed_handle_id,
                    mcp_server: upstream_name.to_owned(),
                    tool_name: raw_tool_name.to_owned(),
                    header_profile_id,
                    canonical_args_json,
                    canonical_args_sha256: canonical_args_sha256_hex,
                    policy_bundle_sha256: active_bundle.metadata.policy_bundle_sha256.clone(),
                    schema_sha256: active_bundle.metadata.schema_sha256.clone(),
                    matched_policy_ids_json,
                    challenge_sha256,
                    staged_current_amount_cents: seen.current_amount_cents,
                    staged_highest_bid_cents: seen.highest_bid_cents,
                    staged_rule_budget_cents: seen.rule_budget_cents,
                    staged_bid_settings_json,
                    status: StageStatus::Pending,
                    created_at_utc,
                    expires_at_utc: expires_at_utc.clone(),
                    resolved_at_utc: None,
                    resolution_reason: None,
                };

                if let Err(err) = self.store.insert_stage_outbox(&row).await {
                    return GuardedWriteOutcome::Denied {
                        reason: format!("failed to persist staged Amazon Ads item: {err}"),
                        reason_ids: vec!["ads_stage_persist_error".to_owned()],
                        error_code: Some("ICY_ADS_STAGE_ERROR".to_owned()),
                        canonical_args_sha256: canonical_args_sha256_bytes,
                    };
                }

                GuardedWriteOutcome::Staged {
                    stage_id: stage_uuid,
                    matched_ids,
                    canonical_args_sha256: canonical_args_sha256_bytes,
                    expires_at_utc,
                }
            }
            GuardOutcome::AutoAllow { matched_ids } => {
                // Run the commit -> send -> finalize critical section in a spawned task owning the
                // per-profile lock so a dropped client connection never leaves an in-flight call
                // unrecorded while still allowing startup recovery if the whole process crashes.
                let svc = Arc::clone(self);
                let session_owned = session_id.to_owned();
                let upstream_owned = upstream_name.to_owned();
                let tool_owned = raw_tool_name.to_owned();
                let joined = tokio::spawn(async move {
                    let _lock = profile_guard;
                    svc.execute_auto_mutation(
                        call_id,
                        session_owned,
                        principal,
                        limits,
                        upstream_owned,
                        tool_owned,
                        header_profile_id,
                        parsed_req,
                        preflight,
                        active_bundle,
                        matched_ids,
                        args_value,
                        canonical_args_json,
                        canonical_args_sha256_hex,
                        canonical_args_sha256_bytes,
                    )
                    .await
                })
                .await;

                match joined {
                    Ok(out) => out,
                    Err(err) => GuardedWriteOutcome::Denied {
                        reason: format!("Amazon Ads automatic execution task failed: {err}"),
                        reason_ids: vec!["ads_exec_task_error".to_owned()],
                        error_code: Some("ICY_ADS_EXEC_ERROR".to_owned()),
                        canonical_args_sha256: canonical_args_sha256_bytes,
                    },
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_auto_mutation(
        &self,
        call_id: Uuid,
        session_id: String,
        principal: AdsAgentPrincipal,
        limits: AdsAccountLimits,
        upstream_name: String,
        raw_tool_name: String,
        header_profile_id: String,
        parsed_req: ParsedAdsRequest,
        preflight: AdsPreflight,
        active_bundle: Arc<ActiveAdsPolicyBundle>,
        matched_ids: Vec<String>,
        args_value: Value,
        canonical_args_json: String,
        canonical_args_sha256_hex: String,
        canonical_args_sha256_bytes: [u8; 32],
    ) -> GuardedWriteOutcome {
        let attempt_id = Uuid::now_v7().to_string();
        let now = Utc::now();
        let started_at_utc = format_utc(now);
        let matched_policy_ids_json = match serde_json::to_string(&matched_ids) {
            Ok(s) => s,
            Err(e) => {
                return GuardedWriteOutcome::Denied {
                    reason: format!("failed to serialize matched policy IDs: {e}"),
                    reason_ids: vec!["ads_attempt_serialize_error".to_owned()],
                    error_code: Some("ICY_ADS_EXEC_ERROR".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                };
            }
        };
        let preflight_context = match serde_json::to_value(&preflight) {
            Ok(v) => v,
            Err(e) => {
                return GuardedWriteOutcome::Denied {
                    reason: format!("failed to serialize preflight context: {e}"),
                    reason_ids: vec!["ads_attempt_serialize_error".to_owned()],
                    error_code: Some("ICY_ADS_EXEC_ERROR".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                };
            }
        };
        let preflight_context_json = match serde_json::to_string(&preflight_context) {
            Ok(s) => s,
            Err(e) => {
                return GuardedWriteOutcome::Denied {
                    reason: format!("failed to encode preflight JSON: {e}"),
                    reason_ids: vec!["ads_attempt_serialize_error".to_owned()],
                    error_code: Some("ICY_ADS_EXEC_ERROR".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                };
            }
        };

        let attempt = MutationAttemptRow {
            attempt_id: attempt_id.clone(),
            stage_id: None,
            tier: PolicyTier::Auto,
            decision: "AUTO_ALLOWED".to_owned(),
            principal_id: principal.principal_id.clone(),
            agent_group: principal.agent_group.clone(),
            pinned_profile_id: principal.pinned_profile_id.clone(),
            sealed_handle_id: principal.sealed_handle_id.clone(),
            mcp_server: upstream_name.clone(),
            tool_name: raw_tool_name.clone(),
            header_profile_id: header_profile_id.clone(),
            entity_type: parsed_req.entity_type(),
            entity_id: parsed_req.entity_id().to_owned(),
            delta_bps: preflight.delta_bps(),
            delta_cents: preflight.delta_cents(),
            canonical_args_json,
            canonical_args_sha256: canonical_args_sha256_hex.clone(),
            policy_bundle_sha256: active_bundle.metadata.policy_bundle_sha256.clone(),
            schema_sha256: active_bundle.metadata.schema_sha256.clone(),
            matched_policy_ids_json,
            preflight_context_json,
            approval_json: None,
            status: AttemptStatus::InFlight,
            started_at_utc,
            finished_at_utc: None,
            receipt_id: None,
        };

        // 1. Atomically enforce whole-account + per-entity 24h limits (counting EXECUTED,
        // UNKNOWN, and IN_FLIGHT across processes) and commit IN_FLIGHT attempt BEFORE sending.
        let rate_limits = build_attempt_rate_limits(&limits);
        match self
            .store
            .record_auto_mutation_attempt_checked(&attempt, &rate_limits, now, |snapshot| {
                let latch_frozen = self
                    .freeze_latch
                    .check(&self.device_id, &principal.principal_id, &session_id)
                    .is_some();
                recheck_cedar_with_transactional_snapshot(
                    &active_bundle,
                    &principal,
                    &preflight,
                    PolicyTier::Auto,
                    snapshot,
                    latch_frozen,
                )
            })
            .await
        {
            Ok(AutoAttemptRecordOutcome::Recorded(_)) => {}
            Ok(AutoAttemptRecordOutcome::LimitExceeded(rej)) => {
                let api_err = map_limit_rejection_to_api_error(rej);
                return GuardedWriteOutcome::Denied {
                    reason: api_err.message,
                    reason_ids: api_err.reason_ids,
                    error_code: Some(api_err.error_code),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                };
            }
            Err(err) => {
                return GuardedWriteOutcome::Denied {
                    reason: format!("not sent: failed to record automatic mutation attempt: {err}"),
                    reason_ids: vec!["ads_attempt_persist_error".to_owned()],
                    error_code: Some("ICY_ADS_RECORD_FAILED".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                };
            }
        }

        // 2. Commit icy's own signed `sent` receipt BEFORE sending.
        if let Err(err) = self
            .store
            .record_call_started(call_id, &self.icy_policy_sha256)
            .await
        {
            let _ = self
                .store
                .finalize_attempt_not_sent(&attempt_id, Utc::now(), "failed to write icy sent log")
                .await;
            return GuardedWriteOutcome::Denied {
                reason: format!("not sent: failed to write icy call-started receipt: {err}"),
                reason_ids: vec!["ads_icy_receipt_failed".to_owned()],
                error_code: Some("ICY_ADS_RECORD_FAILED".to_owned()),
                canonical_args_sha256: canonical_args_sha256_bytes,
            };
        }

        // 3. Send to Amazon Ads MCP.
        let write_result = match self
            .current_ads_client()
            .invoke_mcp_write(
                &principal.sealed_handle_id,
                &header_profile_id,
                &raw_tool_name,
                &args_value,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => UpstreamWriteResult {
                executed_at_utc: format_utc(Utc::now()),
                outcome: UpstreamWriteOutcome::Unknown,
                http_status: None,
                amazon_request_id: None,
                response_sha256: sha256_hex(b""),
                summary: format!("upstream write error: {err}"),
            },
        };

        // 4. Record icy's own signed `result` receipt.
        let (icy_outcome, icy_detail) = map_write_outcome_to_icy(&write_result);
        if let Err(err) = self
            .store
            .record_call_result(call_id, icy_outcome, icy_detail.as_deref())
            .await
        {
            tracing::error!(call_id = %call_id, error = %err, "failed to record icy call result for automatic Ads call");
        }

        // 5. Finalize attempt + spend receipt + 24h ledger atomically.
        let finished_at = Utc::now();
        if write_result.outcome == UpstreamWriteOutcome::NotSent {
            if let Err(err) = self
                .store
                .finalize_attempt_not_sent(&attempt_id, finished_at, &write_result.summary)
                .await
            {
                tracing::error!(attempt_id = %attempt_id, error = %err, "failed to finalize NotSent automatic attempt");
            }
            return GuardedWriteOutcome::AutoExecuted {
                write_result,
                signed_receipt: None,
                matched_ids,
                canonical_args_sha256: canonical_args_sha256_bytes,
            };
        }

        let signing_key = self.spend_receipt_key.signing_key().clone();
        let key_id = self.spend_receipt_key.key_id();
        let timestamp_utc = format_utc(finished_at);
        let outcome_for_receipt = write_result.clone();
        let matched_for_receipt = matched_ids.clone();

        let finalized = self
            .store
            .finalize_attempt_with_receipt(
                &attempt_id,
                write_result.outcome,
                &write_result.executed_at_utc,
                finished_at,
                (write_result.outcome != UpstreamWriteOutcome::Succeeded)
                    .then_some(write_result.summary.as_str()),
                move |prev_receipt_sha256| -> LocalResult<SignedSpendReceipt> {
                    let payload = SpendReceiptPayload {
                        schema_version: SPEND_RECEIPT_SCHEMA_VERSION.to_owned(),
                        receipt_id: Uuid::now_v7().to_string(),
                        prev_receipt_sha256,
                        timestamp_utc: timestamp_utc.clone(),
                        actor: ActorRecord {
                            principal_id: principal.principal_id.clone(),
                            agent_group: principal.agent_group.clone(),
                            pinned_profile_id: principal.pinned_profile_id.clone(),
                            sealed_handle_id: principal.sealed_handle_id.clone(),
                        },
                        request: RequestRecord {
                            mcp_server: upstream_name.clone(),
                            tool_name: raw_tool_name.clone(),
                            header_profile_id: header_profile_id.clone(),
                            canonical_args_sha256: canonical_args_sha256_hex.clone(),
                            args: args_value.clone(),
                        },
                        policy_evaluation: PolicyEvalRecord {
                            cedar_version: CEDAR_VERSION.to_owned(),
                            policy_bundle_sha256: active_bundle
                                .metadata
                                .policy_bundle_sha256
                                .clone(),
                            schema_sha256: active_bundle.metadata.schema_sha256.clone(),
                            tier: PolicyTier::Auto.as_str().to_owned(),
                            decision: "AUTO_ALLOWED".to_owned(),
                            matched_policy_ids: matched_for_receipt.clone(),
                        },
                        preflight_context: preflight_context.clone(),
                        approval: None,
                        upstream_response: UpstreamResponseRecord {
                            executed_at_utc: outcome_for_receipt.executed_at_utc.clone(),
                            http_status: outcome_for_receipt.http_status,
                            amazon_request_id: outcome_for_receipt.amazon_request_id.clone(),
                            outcome: outcome_for_receipt.outcome.as_receipt_outcome().to_owned(),
                            response_sha256: outcome_for_receipt.response_sha256.clone(),
                        },
                    };
                    sign_receipt(payload, &signing_key, &key_id)
                        .map_err(|e| LocalError::Gateway(format!("sign spend receipt: {e}")))
                },
            )
            .await;

        match finalized {
            Ok(done) => {
                self.notify_spend_receipt();
                GuardedWriteOutcome::AutoExecuted {
                    write_result,
                    signed_receipt: Some(Box::new(done.signed_receipt)),
                    matched_ids,
                    canonical_args_sha256: canonical_args_sha256_bytes,
                }
            }
            Err(err) => {
                tracing::error!(attempt_id = %attempt_id, error = %err, "failed to finalize automatic Ads attempt with receipt");
                GuardedWriteOutcome::Denied {
                    reason: format!(
                        "Amazon Ads call was sent ({}) but spend receipt persistence failed: {err}",
                        write_result.outcome.as_receipt_outcome()
                    ),
                    reason_ids: vec!["ads_receipt_persist_failed".to_owned()],
                    error_code: Some("ICY_ADS_RECEIPT_FAILED".to_owned()),
                    canonical_args_sha256: canonical_args_sha256_bytes,
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Staged item listing, inspection, approval, and rejection (points 11, 14, 18, 20)
    // -----------------------------------------------------------------------

    /// Lists staged outbox items for operator inspection (`GET /v1/ads/stages`).
    pub async fn list_stages(
        &self,
        status: Option<StageStatus>,
        pinned_profile_id: Option<String>,
        limit: Option<u32>,
    ) -> Result<Vec<StageDetailView>, AdsApiError> {
        let now = Utc::now();
        let _ = self.store.expire_pending_stages(now).await;
        let rows = self
            .store
            .list_stage_outbox(&StageListFilter {
                status,
                pinned_profile_id,
                principal_id: None,
                limit,
            })
            .await
            .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?;

        Ok(rows
            .into_iter()
            .map(|row| self.stage_row_to_detail_view(row))
            .collect())
    }

    /// Loads one staged outbox item for operator/USB review (`GET /v1/ads/stages/{id}`).
    pub async fn get_stage_detail(&self, stage_id: &str) -> Result<StageDetailView, AdsApiError> {
        let now = Utc::now();
        let _ = self.store.expire_pending_stages(now).await;
        let row = self
            .store
            .get_stage_outbox(stage_id)
            .await
            .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?
            .ok_or_else(|| {
                AdsApiError::new(
                    http::StatusCode::NOT_FOUND,
                    "ICY_ADS_STAGE_NOT_FOUND",
                    "staged Amazon Ads item not found",
                )
            })?;
        Ok(self.stage_row_to_detail_view(row))
    }

    /// Returns the status of one staged item belonging to `agent_id` (`None` if missing or owned
    /// by another agent so IDs cannot be probed across agents).
    pub async fn get_stage_status_for_agent(
        &self,
        agent_id: &str,
        stage_id: &str,
    ) -> LocalResult<Option<AgentStageStatusView>> {
        let now = Utc::now();
        let _ = self.store.expire_pending_stages(now).await;
        let Some(row) = self
            .store
            .get_stage_outbox_for_principal(stage_id, agent_id)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(AgentStageStatusView {
            stage_id: row.stage_id,
            status: row.status,
            tool_name: row.tool_name,
            created_at_utc: row.created_at_utc,
            expires_at_utc: row.expires_at_utc,
            resolved_at_utc: row.resolved_at_utc,
            resolution_reason: row.resolution_reason,
        }))
    }

    fn stage_row_to_detail_view(&self, row: StageOutboxRow) -> StageDetailView {
        let action = AdsAction::from_tool_name(&row.tool_name);
        let eff_cfg = self.effective_config();
        let (entity_type, entity_id, new_amount_cents) = eff_cfg
            .account(&row.sealed_handle_id)
            .and_then(|acct| {
                icy_guard::args::parse_guarded_args_str(
                    &row.tool_name,
                    &row.canonical_args_json,
                    &acct.advertiser_account_id,
                )
                .ok()
            })
            .map(|parsed| {
                (
                    Some(parsed.entity_type()),
                    Some(parsed.entity_id().to_owned()),
                    parsed.new_amount_cents(),
                )
            })
            .unwrap_or_else(|| (action.map(AdsAction::entity_type), None, None));

        let current_amount_cents = Some(row.staged_current_amount_cents);
        let projected_rule_budget_cents =
            match (row.staged_rule_budget_cents, new_amount_cents, action) {
                (Some(rule_cents), Some(new_cents), Some(AdsAction::UpdateCampaignBudget)) => {
                    compute_effective_budget(
                        row.staged_current_amount_cents,
                        Some(rule_cents),
                        new_cents,
                    )
                    .ok()
                    .and_then(|calc| calc.projected_rule_budget_cents)
                }
                _ => None,
            };
        let bid_settings: Option<CampaignBidSettings> = row
            .staged_bid_settings_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        let is_decrease =
            new_amount_cents.is_some_and(|new_cents| new_cents < row.staged_current_amount_cents);

        StageDetailView {
            stage_id: row.stage_id,
            status: row.status,
            principal_id: row.principal_id,
            sealed_handle_id: row.sealed_handle_id,
            pinned_profile_id: row.pinned_profile_id,
            header_profile_id: row.header_profile_id,
            tool_name: row.tool_name,
            canonical_args_json: row.canonical_args_json,
            canonical_args_sha256: row.canonical_args_sha256,
            policy_bundle_sha256: row.policy_bundle_sha256,
            challenge_sha256: row.challenge_sha256,
            expires_at_utc: row.expires_at_utc,
            entity_type,
            entity_id,
            current_amount_cents,
            new_amount_cents,
            highest_bid_cents: row.staged_highest_bid_cents,
            rule_budget_cents: row.staged_rule_budget_cents,
            projected_rule_budget_cents,
            bid_settings,
            is_decrease: Some(is_decrease),
            totp_allowed: Some(is_decrease),
        }
    }

    /// Approves and executes a staged Amazon Ads mutation following the exact 6-step order:
    /// 1. Load row; check status, expiry, challenge, and active policy/schema hashes.
    /// 2. Verify proof (WebAuthn, CTAP2, or TOTP; consuming nonce/counter/TOTP window immediately).
    /// 3. Take per-profile lock; re-read live values; check freeze, agent still allowed, both Cedar tiers.
    /// 4. In one transaction set `PENDING -> APPROVED` (`WHERE status = 'PENDING' AND expires_at > now`)
    ///    and record the `IN_FLIGHT` attempt, plus icy's signed `sent` receipt.
    /// 5. Send to Amazon.
    /// 6. In one transaction write the spend receipt, ledger entry, and final status, plus icy's
    ///    signed `result` and `decision` receipts.
    pub async fn approve_stage(
        self: &Arc<Self>,
        stage_id: &str,
        body: ApproveStageBody,
    ) -> Result<StageApprovalExecution, AdsApiError> {
        let now = Utc::now();

        // STEP 1: Load row; check status, expiry, challenge, and policy/schema hashes.
        let row = self
            .store
            .get_stage_outbox(stage_id)
            .await
            .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?
            .ok_or_else(|| {
                AdsApiError::new(
                    http::StatusCode::NOT_FOUND,
                    "ICY_ADS_STAGE_NOT_FOUND",
                    "staged Amazon Ads item not found",
                )
            })?;

        match row.status {
            StageStatus::Pending => {}
            StageStatus::Expired => {
                return Err(AdsApiError::new(
                    http::StatusCode::GONE,
                    "ICY_ADS_STAGE_EXPIRED",
                    "staged Amazon Ads item has expired",
                ));
            }
            other => {
                return Err(AdsApiError::new(
                    http::StatusCode::CONFLICT,
                    "ICY_ADS_STAGE_ALREADY_RESOLVED",
                    format!("staged Amazon Ads item is already resolved ({other})"),
                ));
            }
        }

        let expires_at = parse_rfc3339_utc(&row.expires_at_utc).map_err(|_| {
            AdsApiError::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "ICY_ADS_CORRUPT_STAGE",
                "invalid expires_at_utc in stage_outbox",
            )
        })?;
        if expires_at <= now {
            let _ = self.store.expire_pending_stages(now).await;
            return Err(AdsApiError::new(
                http::StatusCode::GONE,
                "ICY_ADS_STAGE_EXPIRED",
                "staged Amazon Ads item has expired",
            ));
        }

        let expected_challenge = compute_stage_challenge_sha256(
            &row.stage_id,
            &row.canonical_args_sha256,
            &row.policy_bundle_sha256,
            &row.seen_values(),
        );
        if expected_challenge != row.challenge_sha256 {
            return Err(AdsApiError::new(
                http::StatusCode::CONFLICT,
                "ICY_ADS_CHALLENGE_MISMATCH",
                "stage challenge binding mismatch",
            ));
        }

        let initial_bundle = self
            .policy_manager
            .current_bundle()
            .map_err(AdsApiError::from_control)?;
        if initial_bundle.metadata.policy_bundle_sha256 != row.policy_bundle_sha256
            || initial_bundle.metadata.schema_sha256 != row.schema_sha256
        {
            return Err(AdsApiError::new(
                http::StatusCode::CONFLICT,
                "ICY_ADS_POLICY_CHANGED",
                "active Cedar policy bundle or schema changed since this item was staged",
            ));
        }

        // For hardware security keys, verify the proof and burn its single-use nonce/counter
        // immediately in Step 2. For TOTP (Item E), defer proof verification until AFTER reading
        // live numbers under the profile lock so increases are refused before any code is checked
        // or consumed.
        let mut deferred_totp: Option<ApproveStageBody> = None;
        let mut verified_approval: Option<ApprovalRecord> = None;
        match body {
            ApproveStageBody::Totp { .. } => {
                deferred_totp = Some(body);
            }
            hw_body => {
                verified_approval =
                    Some(self.verify_stage_approval_proof(&row, hw_body, now).await?);
            }
        }

        // STEP 3: Acquire per-pinned-profile async lock and re-validate live state + both Cedar tiers.
        let profile_guard = self.profile_lock(&row.pinned_profile_id).lock_owned().await;

        let now_locked = Utc::now();

        // Fast re-check of stage status under lock before making live Amazon reads.
        let latest_row = self
            .store
            .get_stage_outbox(stage_id)
            .await
            .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?
            .ok_or_else(|| {
                AdsApiError::new(
                    http::StatusCode::NOT_FOUND,
                    "ICY_ADS_STAGE_NOT_FOUND",
                    "staged Amazon Ads item not found",
                )
            })?;
        match latest_row.status {
            StageStatus::Pending => {}
            StageStatus::Expired => {
                return Err(AdsApiError::new(
                    http::StatusCode::GONE,
                    "ICY_ADS_STAGE_EXPIRED",
                    "staged Amazon Ads item has expired",
                ));
            }
            other => {
                return Err(AdsApiError::new(
                    http::StatusCode::CONFLICT,
                    "ICY_ADS_STAGE_ALREADY_RESOLVED",
                    format!("staged Amazon Ads item is already resolved ({other})"),
                ));
            }
        }

        let active_bundle = self
            .policy_manager
            .current_bundle()
            .map_err(AdsApiError::from_control)?;
        if active_bundle.metadata.policy_bundle_sha256 != latest_row.policy_bundle_sha256
            || active_bundle.metadata.schema_sha256 != latest_row.schema_sha256
        {
            return Err(AdsApiError::new(
                http::StatusCode::CONFLICT,
                "ICY_ADS_POLICY_CHANGED",
                "active Cedar policy bundle or schema changed before execution",
            ));
        }

        // Verify agent and account are still configured and allowed under effective config.
        let (agent_cfg, account_cfg) = self.verify_stage_agent_and_account(&latest_row)?;

        // Re-parse canonical arguments strictly and verify digest.
        let parsed_req = icy_guard::args::parse_guarded_args_str(
            &latest_row.tool_name,
            &latest_row.canonical_args_json,
            &account_cfg.advertiser_account_id,
        )
        .map_err(|err| {
            AdsApiError::new(
                http::StatusCode::FORBIDDEN,
                "ICY_ADS_INVALID_ARGS",
                format!("staged arguments failed re-validation: {err}"),
            )
        })?;
        let args_value: Value =
            serde_json::from_str(&latest_row.canonical_args_json).map_err(|e| {
                AdsApiError::new(
                    http::StatusCode::INTERNAL_SERVER_ERROR,
                    "ICY_ADS_CORRUPT_STAGE",
                    format!("invalid canonical_args_json: {e}"),
                )
            })?;
        let (_, recomputed_args_sha256, canonical_args_sha256_bytes) =
            canonicalize_args_value(&args_value).map_err(|msg| {
                AdsApiError::new(
                    http::StatusCode::INTERNAL_SERVER_ERROR,
                    "ICY_ADS_CORRUPT_STAGE",
                    msg,
                )
            })?;
        if recomputed_args_sha256 != latest_row.canonical_args_sha256 {
            return Err(AdsApiError::new(
                http::StatusCode::CONFLICT,
                "ICY_ADS_ARGS_MISMATCH",
                "staged canonical_args_sha256 disagrees with canonical_args_json",
            ));
        }

        let principal = build_principal(&latest_row.principal_id, &agent_cfg);
        let limits = account_cfg.policy_limits(&latest_row.sealed_handle_id);
        let state_source = self.state_source();
        let retail_ctx = self.current_retail_context();
        let ads_client = self.current_ads_client();

        // Re-read LIVE Amazon Ads value, LIVE retail context, LIVE freeze, and LIVE 24h ledger.
        // Failure here leaves the row PENDING so a retry could work once live state recovers.
        let preflight = hydrate_preflight(
            &parsed_req,
            &principal,
            &limits,
            &latest_row.header_profile_id,
            None,
            &state_source,
            ads_client.as_ref(),
            retail_ctx.as_ref(),
        )
        .await
        .map_err(|err| {
            AdsApiError::new(
                http::StatusCode::BAD_GATEWAY,
                "ICY_ADS_PREFLIGHT_FAILED",
                format!("live pre-flight re-hydration failed (stage kept PENDING): {err}"),
            )
        })?;

        // Item E: For TOTP approvals, decide from live numbers BEFORE checking or consuming the code.
        if let Some(totp_body) = deferred_totp {
            check_totp_allowed_for_live_preflight(&preflight)?;
            // Also verify Item D before consuming the TOTP window so stale items don't burn a code.
            verify_live_matches_staged(&latest_row, &preflight)?;
            verified_approval = Some(
                self.verify_stage_approval_proof(&latest_row, totp_body, now_locked)
                    .await?,
            );
        } else {
            // Item D: Refuse if any live value (current amount, highest bid, rule value) differs
            // from what the approver saw and signed.
            verify_live_matches_staged(&latest_row, &preflight)?;
        }

        let approval_record = verified_approval.expect("approval_record set above");

        if let Err(reason) = self.check_config_baseline_allows_preflight(&preflight) {
            return Err(AdsApiError::new(
                http::StatusCode::FORBIDDEN,
                "ICY_ADS_CONFIG_BASELINE_REQUIRED",
                format!("{reason} (stage kept PENDING)"),
            )
            .with_reasons(vec!["ads_config_baseline_required".to_owned()]));
        }
        if preflight.global_freeze() {
            return Err(AdsApiError::new(
                http::StatusCode::FORBIDDEN,
                "ICY_FROZEN",
                "blocked on re-validation: Amazon Ads freeze is active (stage kept PENDING)",
            )
            .with_reasons(vec!["global-freeze-all-writes".to_owned()]));
        }

        // Item B: Whole-account 24h caps apply to approved changes too; an approval can't exceed them.
        check_account_increase_limits_api(&preflight, &limits)?;

        // Re-evaluate BOTH Cedar tiers fail-closed.
        let (cedar_req, cedar_entities) = active_bundle
            .guard_bundle
            .build_request_and_entities(&principal, &preflight)
            .map_err(|err| {
                AdsApiError::new(
                    http::StatusCode::FORBIDDEN,
                    "ICY_ADS_POLICY_ERROR",
                    format!("Cedar request construction failed: {err}"),
                )
            })?;
        let authorizer = Authorizer::new();

        // Check `auto` tier: any error or explicit forbid (non-empty Err reasons) is a hard deny.
        if let Err(auto_reasons) = evaluate_single_tier(
            &authorizer,
            active_bundle.guard_bundle.auto(),
            &cedar_req,
            &cedar_entities,
        ) && !auto_reasons.is_empty()
        {
            return Err(AdsApiError::new(
                http::StatusCode::FORBIDDEN,
                "ICY_ADS_POLICY_DENIED",
                format!(
                    "blocked on re-validation (stage kept PENDING): {}",
                    auto_reasons.join(", ")
                ),
            )
            .with_reasons(auto_reasons));
        }

        // Check `stage` tier: must explicitly Allow with zero Cedar errors (leaving row PENDING on refusal).
        let stage_reasons = match evaluate_single_tier(
            &authorizer,
            active_bundle.guard_bundle.stage(),
            &cedar_req,
            &cedar_entities,
        ) {
            Ok(reasons) => reasons,
            Err(reasons) => {
                let detail = if reasons.is_empty() {
                    "blocked on re-validation: stage policy no longer permits this change (stage kept PENDING)"
                        .to_owned()
                } else {
                    format!(
                        "blocked on re-validation (stage kept PENDING): {}",
                        reasons.join(", ")
                    )
                };
                return Err(AdsApiError::new(
                    http::StatusCode::FORBIDDEN,
                    "ICY_ADS_POLICY_DENIED",
                    detail,
                )
                .with_reasons(reasons));
            }
        };

        // STEPS 4-6 run inside a detached task owning the per-profile lock so a client disconnect
        // mid-request never aborts receipt and ledger persistence.
        let svc = Arc::clone(self);
        let joined = tokio::spawn(async move {
            let _lock = profile_guard;
            svc.claim_send_and_finalize_stage(
                latest_row,
                principal,
                limits,
                parsed_req,
                preflight,
                active_bundle,
                stage_reasons,
                approval_record,
                args_value,
                canonical_args_sha256_bytes,
                now_locked,
            )
            .await
        })
        .await;

        match joined {
            Ok(result) => result,
            Err(err) => Err(AdsApiError::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "ICY_ADS_EXEC_ERROR",
                format!("stage execution task failed: {err}"),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn claim_send_and_finalize_stage(
        &self,
        row: StageOutboxRow,
        principal: AdsAgentPrincipal,
        limits: AdsAccountLimits,
        parsed_req: ParsedAdsRequest,
        preflight: AdsPreflight,
        active_bundle: Arc<ActiveAdsPolicyBundle>,
        matched_ids: Vec<String>,
        approval_record: ApprovalRecord,
        args_value: Value,
        canonical_args_sha256_bytes: [u8; 32],
        claim_now: DateTime<Utc>,
    ) -> Result<StageApprovalExecution, AdsApiError> {
        let started = Instant::now();
        let attempt_id = Uuid::now_v7().to_string();
        let icy_call_id = Uuid::now_v7();
        let started_at_utc = format_utc(claim_now);

        let matched_policy_ids_json = serde_json::to_string(&matched_ids).map_err(|e| {
            AdsApiError::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "ICY_ADS_SERIALIZE_ERROR",
                e.to_string(),
            )
        })?;
        let preflight_context = serde_json::to_value(&preflight).map_err(|e| {
            AdsApiError::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "ICY_ADS_SERIALIZE_ERROR",
                e.to_string(),
            )
        })?;
        let preflight_context_json = serde_json::to_string(&preflight_context).map_err(|e| {
            AdsApiError::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "ICY_ADS_SERIALIZE_ERROR",
                e.to_string(),
            )
        })?;
        let approval_json = serde_json::to_string(&approval_record).map_err(|e| {
            AdsApiError::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "ICY_ADS_SERIALIZE_ERROR",
                e.to_string(),
            )
        })?;

        let attempt = MutationAttemptRow {
            attempt_id: attempt_id.clone(),
            stage_id: Some(row.stage_id.clone()),
            tier: PolicyTier::Stage,
            decision: "STAGE_APPROVED".to_owned(),
            principal_id: row.principal_id.clone(),
            agent_group: row.agent_group.clone(),
            pinned_profile_id: row.pinned_profile_id.clone(),
            sealed_handle_id: row.sealed_handle_id.clone(),
            mcp_server: row.mcp_server.clone(),
            tool_name: row.tool_name.clone(),
            header_profile_id: row.header_profile_id.clone(),
            entity_type: parsed_req.entity_type(),
            entity_id: parsed_req.entity_id().to_owned(),
            delta_bps: preflight.delta_bps(),
            delta_cents: preflight.delta_cents(),
            canonical_args_json: row.canonical_args_json.clone(),
            canonical_args_sha256: row.canonical_args_sha256.clone(),
            policy_bundle_sha256: active_bundle.metadata.policy_bundle_sha256.clone(),
            schema_sha256: active_bundle.metadata.schema_sha256.clone(),
            matched_policy_ids_json,
            preflight_context_json,
            approval_json: Some(approval_json),
            status: AttemptStatus::InFlight,
            started_at_utc,
            finished_at_utc: None,
            receipt_id: None,
        };

        // STEP 4a: Atomic 24h limit enforcement + `PENDING -> APPROVED` + `IN_FLIGHT` attempt
        // in one `BEGIN IMMEDIATE` transaction (safe across multiple icy processes on one icy.db).
        let rate_limits = build_attempt_rate_limits(&limits);
        match self
            .store
            .claim_stage_and_record_attempt_checked(&attempt, &rate_limits, claim_now, |snapshot| {
                let latch_frozen = self
                    .freeze_latch
                    .check(&self.device_id, &principal.principal_id, "")
                    .is_some();
                recheck_cedar_with_transactional_snapshot(
                    &active_bundle,
                    &principal,
                    &preflight,
                    PolicyTier::Stage,
                    snapshot,
                    latch_frozen,
                )
            })
            .await
            .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?
        {
            StageClaimOutcome::Claimed(_) => {}
            StageClaimOutcome::NotFound => {
                return Err(AdsApiError::new(
                    http::StatusCode::NOT_FOUND,
                    "ICY_ADS_STAGE_NOT_FOUND",
                    "staged Amazon Ads item not found",
                ));
            }
            StageClaimOutcome::Expired => {
                return Err(AdsApiError::new(
                    http::StatusCode::GONE,
                    "ICY_ADS_STAGE_EXPIRED",
                    "staged Amazon Ads item expired before claim",
                ));
            }
            StageClaimOutcome::PolicyBundleChanged => {
                return Err(AdsApiError::new(
                    http::StatusCode::CONFLICT,
                    "ICY_ADS_POLICY_CHANGED",
                    "policy bundle or schema changed before claim",
                ));
            }
            StageClaimOutcome::AlreadyResolved(status) => {
                return Err(AdsApiError::new(
                    http::StatusCode::CONFLICT,
                    "ICY_ADS_STAGE_ALREADY_RESOLVED",
                    format!("staged Amazon Ads item was already claimed or resolved ({status})"),
                ));
            }
            StageClaimOutcome::LimitExceeded(rej) => {
                return Err(map_limit_rejection_to_api_error(rej));
            }
        }

        // STEP 4b: Commit icy's own signed `sent` receipt BEFORE sending to Amazon.
        if let Err(err) = self
            .store
            .record_call_started(icy_call_id, &self.icy_policy_sha256)
            .await
        {
            let _ = self
                .store
                .finalize_attempt_not_sent(
                    &attempt_id,
                    Utc::now(),
                    "failed to write icy sent receipt before upstream send",
                )
                .await;
            return Err(AdsApiError::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "ICY_ADS_RECORD_FAILED",
                format!("call not sent: failed to record icy sent receipt: {err}"),
            ));
        }

        // STEP 5: Send to Amazon Ads MCP.
        let write_result = match self
            .current_ads_client()
            .invoke_mcp_write(
                &row.sealed_handle_id,
                &row.header_profile_id,
                &row.tool_name,
                &args_value,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => UpstreamWriteResult {
                executed_at_utc: format_utc(Utc::now()),
                outcome: UpstreamWriteOutcome::Unknown,
                http_status: None,
                amazon_request_id: None,
                response_sha256: sha256_hex(b""),
                summary: format!("upstream write error: {err}"),
            },
        };

        // STEP 6a: Record icy's own signed `result` and `decision` receipts.
        let (icy_outcome, icy_detail) = map_write_outcome_to_icy(&write_result);
        if let Err(err) = self
            .store
            .record_call_result(icy_call_id, icy_outcome, icy_detail.as_deref())
            .await
        {
            tracing::error!(call_id = %icy_call_id, error = %err, "failed to record icy call result for approved Ads stage");
        }
        self.record_icy_stage_execution_audit(
            icy_call_id,
            &row,
            &approval_record,
            canonical_args_sha256_bytes,
            &write_result,
            started,
        )
        .await;

        // STEP 6b: In one BEGIN IMMEDIATE transaction write spend receipt, ledger entry, and final status.
        let finished_at = Utc::now();
        if write_result.outcome == UpstreamWriteOutcome::NotSent {
            self.store
                .finalize_attempt_not_sent(&attempt_id, finished_at, &write_result.summary)
                .await
                .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?;
            return Ok(StageApprovalExecution::NotSent {
                summary: write_result.summary,
            });
        }

        let signing_key = self.spend_receipt_key.signing_key().clone();
        let key_id = self.spend_receipt_key.key_id();
        let timestamp_utc = format_utc(finished_at);
        let write_for_receipt = write_result.clone();
        let approval_for_receipt = approval_record.clone();

        let finalized = self
            .store
            .finalize_attempt_with_receipt(
                &attempt_id,
                write_result.outcome,
                &write_result.executed_at_utc,
                finished_at,
                (write_result.outcome != UpstreamWriteOutcome::Succeeded)
                    .then_some(write_result.summary.as_str()),
                move |prev_receipt_sha256| -> LocalResult<SignedSpendReceipt> {
                    let payload = SpendReceiptPayload {
                        schema_version: SPEND_RECEIPT_SCHEMA_VERSION.to_owned(),
                        receipt_id: Uuid::now_v7().to_string(),
                        prev_receipt_sha256,
                        timestamp_utc: timestamp_utc.clone(),
                        actor: ActorRecord {
                            principal_id: row.principal_id.clone(),
                            agent_group: row.agent_group.clone(),
                            pinned_profile_id: row.pinned_profile_id.clone(),
                            sealed_handle_id: row.sealed_handle_id.clone(),
                        },
                        request: RequestRecord {
                            mcp_server: row.mcp_server.clone(),
                            tool_name: row.tool_name.clone(),
                            header_profile_id: row.header_profile_id.clone(),
                            canonical_args_sha256: row.canonical_args_sha256.clone(),
                            args: args_value.clone(),
                        },
                        policy_evaluation: PolicyEvalRecord {
                            cedar_version: CEDAR_VERSION.to_owned(),
                            policy_bundle_sha256: active_bundle
                                .metadata
                                .policy_bundle_sha256
                                .clone(),
                            schema_sha256: active_bundle.metadata.schema_sha256.clone(),
                            tier: PolicyTier::Stage.as_str().to_owned(),
                            decision: "STAGE_APPROVED".to_owned(),
                            matched_policy_ids: matched_ids.clone(),
                        },
                        preflight_context: preflight_context.clone(),
                        approval: Some(approval_for_receipt.clone()),
                        upstream_response: UpstreamResponseRecord {
                            executed_at_utc: write_for_receipt.executed_at_utc.clone(),
                            http_status: write_for_receipt.http_status,
                            amazon_request_id: write_for_receipt.amazon_request_id.clone(),
                            outcome: write_for_receipt.outcome.as_receipt_outcome().to_owned(),
                            response_sha256: write_for_receipt.response_sha256.clone(),
                        },
                    };
                    sign_receipt(payload, &signing_key, &key_id)
                        .map_err(|e| LocalError::Gateway(format!("sign spend receipt: {e}")))
                },
            )
            .await
            .map_err(AdsApiError::from_local)?;
        self.notify_spend_receipt();

        match write_result.outcome {
            UpstreamWriteOutcome::Succeeded => {
                Ok(StageApprovalExecution::Succeeded(finalized.signed_receipt))
            }
            UpstreamWriteOutcome::Refused => Ok(StageApprovalExecution::Refused {
                summary: write_result.summary,
                receipt: finalized.signed_receipt,
            }),
            UpstreamWriteOutcome::Unknown => Ok(StageApprovalExecution::Unknown {
                summary: write_result.summary,
                receipt: finalized.signed_receipt,
            }),
            UpstreamWriteOutcome::NotSent => unreachable!("handled above"),
        }
    }

    async fn record_icy_stage_execution_audit(
        &self,
        call_id: Uuid,
        row: &StageOutboxRow,
        approval: &ApprovalRecord,
        canonical_args_sha256_bytes: [u8; 32],
        write_result: &UpstreamWriteResult,
        started: Instant,
    ) {
        let now = Utc::now();
        let namespaced_tool = format!("{}__{}", row.mcp_server, row.tool_name);
        let session_id = format!("ads-stage:{}", row.stage_id);
        let approved_by = format!("ads:{}:{}", approval.method, approval.approver_id);
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let event = EventRecord {
            call_id,
            session_id: session_id.clone(),
            agent_id: row.principal_id.clone(),
            upstream: row.mcp_server.clone(),
            tool: row.tool_name.clone(),
            namespaced_tool: namespaced_tool.clone(),
            verdict: Verdict::Ask,
            target: Some(row.pinned_profile_id.clone()),
            metadata_json: json!({
                "ads_stage_id": row.stage_id,
                "approved_by": &approved_by,
                "outcome": write_result.outcome.as_receipt_outcome(),
                "http_status": write_result.http_status,
                "response_sha256": &write_result.response_sha256,
            }),
            created_at: now,
        };
        if let Err(err) = self.store.record_event(&event).await {
            tracing::warn!(call_id = %call_id, error = %err, "failed to record icy event for approved Ads stage");
        }

        let audit_args_hmac = self
            .audit_hmac_key
            .hmac_audit_args(&canonical_args_sha256_bytes);
        let audit_row = AuditRow {
            call_id,
            session_id,
            agent_id: row.principal_id.clone(),
            task_id: None,
            namespaced_tool,
            canonical_args_sha256: audit_args_hmac,
            ring0_verdict: Verdict::Allow,
            pdp_verdict: Verdict::Ask,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: Verdict::Ask,
            decision_status: DecisionStatus::Staged,
            taint_state: TaintState::clean(),
            latency_ms,
            approved_by: Some(approved_by),
            sealed_handles_count: 0,
            canary_tripped: None,
            created_at: now,
        };
        if let Err(err) = self.store.append_audit(&audit_row).await {
            tracing::error!(call_id = %call_id, error = %err, "failed to append icy audit_log row for approved Ads stage");
        }
    }

    async fn verify_stage_approval_proof(
        &self,
        row: &StageOutboxRow,
        body: ApproveStageBody,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord, AdsApiError> {
        match body {
            ApproveStageBody::Webauthn {
                approver_id,
                credential_id_b64url,
                authenticator_data_b64url,
                client_data_json_b64url,
                signature_b64url,
                nonce_b64url,
            } => {
                let proof = HardwareAssertionProof::WebAuthn {
                    credential_id_b64url,
                    authenticator_data_b64url,
                    client_data_json_b64url,
                    signature_b64url,
                    nonce_b64url,
                };
                self.verify_hardware_stage_approval(row, approver_id.as_deref(), &proof, now)
                    .await
            }
            ApproveStageBody::Ctap2 {
                approver_id,
                credential_id_b64url,
                authenticator_data_b64url,
                signature_b64url,
                nonce_b64url,
            } => {
                let proof = HardwareAssertionProof::Ctap2 {
                    credential_id_b64url,
                    authenticator_data_b64url,
                    signature_b64url,
                    nonce_b64url,
                };
                self.verify_hardware_stage_approval(row, approver_id.as_deref(), &proof, now)
                    .await
            }
            ApproveStageBody::Totp {
                approver_id,
                code,
                challenge_sha256,
            } => {
                let totp_store = SqliteTotpStore(self.store.clone());
                let verifier = TotpVerifier::new(&self.totp_secrets, &totp_store);
                let verified = verifier
                    .verify_stage_approval(
                        &approver_id,
                        &row.stage_id,
                        &row.challenge_sha256,
                        &challenge_sha256,
                        &code,
                        now,
                    )
                    .await
                    .map_err(AdsApiError::from_totp)?;
                let mut record = verified
                    .into_approval_record(row.stage_id.clone(), row.challenge_sha256.clone());
                record.seen_values = Some(row.seen_values());
                Ok(record)
            }
        }
    }

    async fn verify_hardware_stage_approval(
        &self,
        row: &StageOutboxRow,
        claimed_approver_id: Option<&str>,
        proof: &HardwareAssertionProof,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let passkey = self.passkey_manager();
        let verified = passkey
            .verify_stage_approval(
                &passkey_store,
                &row.stage_id,
                &row.challenge_sha256,
                proof,
                now,
            )
            .await
            .map_err(AdsApiError::from_local)?;

        if let Some(claimed) = claimed_approver_id
            && claimed != verified.approver_id
        {
            return Err(AdsApiError::new(
                http::StatusCode::FORBIDDEN,
                "ICY_ADS_APPROVER_MISMATCH",
                "claimed approver_id does not match enrolled hardware credential",
            ));
        }

        Ok(ApprovalRecord {
            stage_id: row.stage_id.clone(),
            method: verified.method.as_str().to_owned(),
            approver_id: verified.approver_id,
            approved_at_utc: format_utc(now),
            challenge_sha256: row.challenge_sha256.clone(),
            seen_values: Some(row.seen_values()),
            fido2: Some(verified.fido2),
            totp_window_unix: None,
        })
    }

    fn verify_stage_agent_and_account(
        &self,
        row: &StageOutboxRow,
    ) -> Result<(AmazonAdsAgentConfig, AmazonAdsAccountConfig), AdsApiError> {
        let eff_cfg = self.effective_config();
        let agent_cfg = eff_cfg.agent(&row.principal_id).ok_or_else(|| {
            AdsApiError::new(
                http::StatusCode::FORBIDDEN,
                "ICY_ADS_UNKNOWN_AGENT",
                format!(
                    "agent '{}' is no longer configured under accepted [amazon_ads.agents]",
                    row.principal_id
                ),
            )
        })?;
        let account_cfg = eff_cfg.account(&agent_cfg.account).ok_or_else(|| {
            AdsApiError::new(
                http::StatusCode::FORBIDDEN,
                "ICY_ADS_UNKNOWN_ACCOUNT",
                "accepted Amazon Ads account not found",
            )
        })?;
        if agent_cfg.group != row.agent_group
            || agent_cfg.pinned_profile_id != row.pinned_profile_id
            || agent_cfg.account != row.sealed_handle_id
            || account_cfg.upstream != row.mcp_server
            || account_cfg.profile_id != row.header_profile_id
            || !self.is_agent_allowed_upstream(&row.principal_id, &row.mcp_server)
        {
            return Err(AdsApiError::new(
                http::StatusCode::FORBIDDEN,
                "ICY_ADS_AGENT_CHANGED",
                "agent permissions or account bindings no longer allow this staged item",
            ));
        }
        Ok((agent_cfg.clone(), account_cfg.clone()))
    }

    /// Rejects a `PENDING` staged item. Requires either a valid proof (`webauthn`, `ctap2`, or
    /// `totp`) or an already-verified admin password (`admin_authenticated == true`).
    pub async fn reject_stage(
        &self,
        stage_id: &str,
        body: RejectStageBody,
        admin_authenticated: bool,
    ) -> Result<String, AdsApiError> {
        let now = Utc::now();
        let row = self
            .store
            .get_stage_outbox(stage_id)
            .await
            .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?
            .ok_or_else(|| {
                AdsApiError::new(
                    http::StatusCode::NOT_FOUND,
                    "ICY_ADS_STAGE_NOT_FOUND",
                    "staged Amazon Ads item not found",
                )
            })?;

        match row.status {
            StageStatus::Pending => {}
            StageStatus::Expired => {
                return Err(AdsApiError::new(
                    http::StatusCode::GONE,
                    "ICY_ADS_STAGE_EXPIRED",
                    "staged Amazon Ads item has expired",
                ));
            }
            other => {
                return Err(AdsApiError::new(
                    http::StatusCode::CONFLICT,
                    "ICY_ADS_STAGE_ALREADY_RESOLVED",
                    format!("staged Amazon Ads item is already resolved ({other})"),
                ));
            }
        }

        let actor_label = if let Some(method_raw) = body.method.as_deref() {
            match ApprovalMethod::from_str_strict(method_raw) {
                Some(ApprovalMethod::WebAuthn) => {
                    let proof = HardwareAssertionProof::WebAuthn {
                        credential_id_b64url: require_field(
                            body.credential_id_b64url,
                            "credential_id_b64url",
                        )?,
                        authenticator_data_b64url: require_field(
                            body.authenticator_data_b64url,
                            "authenticator_data_b64url",
                        )?,
                        client_data_json_b64url: require_field(
                            body.client_data_json_b64url,
                            "client_data_json_b64url",
                        )?,
                        signature_b64url: require_field(body.signature_b64url, "signature_b64url")?,
                        nonce_b64url: require_field(body.nonce_b64url, "nonce_b64url")?,
                    };
                    let passkey_store = SqlitePasskeyStore(self.store.clone());
                    let verified = self
                        .passkey_manager()
                        .verify_stage_rejection(
                            &passkey_store,
                            &row.stage_id,
                            &row.challenge_sha256,
                            &proof,
                            now,
                        )
                        .await
                        .map_err(AdsApiError::from_local)?;
                    format!("webauthn:{}", verified.approver_id)
                }
                Some(ApprovalMethod::Ctap2) => {
                    let proof = HardwareAssertionProof::Ctap2 {
                        credential_id_b64url: require_field(
                            body.credential_id_b64url,
                            "credential_id_b64url",
                        )?,
                        authenticator_data_b64url: require_field(
                            body.authenticator_data_b64url,
                            "authenticator_data_b64url",
                        )?,
                        signature_b64url: require_field(body.signature_b64url, "signature_b64url")?,
                        nonce_b64url: require_field(body.nonce_b64url, "nonce_b64url")?,
                    };
                    let passkey_store = SqlitePasskeyStore(self.store.clone());
                    let verified = self
                        .passkey_manager()
                        .verify_stage_rejection(
                            &passkey_store,
                            &row.stage_id,
                            &row.challenge_sha256,
                            &proof,
                            now,
                        )
                        .await
                        .map_err(AdsApiError::from_local)?;
                    format!("ctap2:{}", verified.approver_id)
                }
                Some(ApprovalMethod::Totp) => {
                    let approver_id = require_field(body.approver_id, "approver_id")?;
                    let code = require_field(body.code, "code")?;
                    let challenge = require_field(body.challenge_sha256, "challenge_sha256")?;
                    let totp_store = SqliteTotpStore(self.store.clone());
                    let verifier = TotpVerifier::new(&self.totp_secrets, &totp_store);
                    let verified = verifier
                        .verify_stage_approval(
                            &approver_id,
                            &row.stage_id,
                            &row.challenge_sha256,
                            &challenge,
                            &code,
                            now,
                        )
                        .await
                        .map_err(AdsApiError::from_totp)?;
                    format!("totp:{}", verified.approver_id)
                }
                None => {
                    return Err(AdsApiError::new(
                        http::StatusCode::BAD_REQUEST,
                        "ICY_ADS_INVALID_METHOD",
                        format!("unsupported reject proof method '{method_raw}'"),
                    ));
                }
            }
        } else if admin_authenticated {
            "admin".to_owned()
        } else {
            return Err(AdsApiError::new(
                http::StatusCode::UNAUTHORIZED,
                "ICY_ADS_AUTH_REQUIRED",
                "rejecting a staged Amazon Ads item requires a valid proof or the admin password",
            ));
        };

        let reason = match body.reason.as_deref().map(str::trim) {
            Some(r) if !r.is_empty() => format!("rejected by {actor_label}: {r}"),
            _ => format!("rejected by {actor_label}"),
        };

        match self
            .store
            .reject_stage_outbox(stage_id, &reason, now)
            .await
            .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?
        {
            StageTransitionOutcome::Transitioned => Ok(reason),
            StageTransitionOutcome::NotFound => Err(AdsApiError::new(
                http::StatusCode::NOT_FOUND,
                "ICY_ADS_STAGE_NOT_FOUND",
                "staged Amazon Ads item not found",
            )),
            StageTransitionOutcome::Expired => Err(AdsApiError::new(
                http::StatusCode::GONE,
                "ICY_ADS_STAGE_EXPIRED",
                "staged Amazon Ads item has expired",
            )),
            StageTransitionOutcome::AlreadyResolved(status) => Err(AdsApiError::new(
                http::StatusCode::CONFLICT,
                "ICY_ADS_STAGE_ALREADY_RESOLVED",
                format!("staged Amazon Ads item is already resolved ({status})"),
            )),
        }
    }

    // -----------------------------------------------------------------------
    // Single-use nonce issuance (unified for browser WebAuthn & USB CTAP2)
    // -----------------------------------------------------------------------

    /// Issues a fresh 32-byte single-use server nonce bound to `(purpose, subject, approver_id)`
    /// together with browser `PublicKeyCredentialRequestOptions` whenever the signing digest is known.
    pub async fn issue_nonce(
        &self,
        req: IssueNonceBody,
    ) -> Result<IssuedAdsNonceResponse, AdsApiError> {
        let now = Utc::now();
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let passkey = self.passkey_manager();

        let browser_challenge = match req.purpose {
            NoncePurpose::StageApprove => {
                let row = self.load_pending_stage_for_nonce(&req.subject, now).await?;
                Some(
                    passkey
                        .issue_stage_approve_challenge(
                            &passkey_store,
                            &row.stage_id,
                            &row.challenge_sha256,
                            &req.approver_id,
                            now,
                        )
                        .await
                        .map_err(AdsApiError::from_local)?,
                )
            }
            NoncePurpose::StageReject => {
                let row = self.load_pending_stage_for_nonce(&req.subject, now).await?;
                Some(
                    passkey
                        .issue_stage_reject_challenge(
                            &passkey_store,
                            &row.stage_id,
                            &row.challenge_sha256,
                            &req.approver_id,
                            now,
                        )
                        .await
                        .map_err(AdsApiError::from_local)?,
                )
            }
            NoncePurpose::ControlUnfreeze => {
                if req.subject != crate::ads::control::CONTROL_UNFREEZE_SUBJECT {
                    return Err(AdsApiError::new(
                        http::StatusCode::BAD_REQUEST,
                        "ICY_ADS_INVALID_SUBJECT",
                        "control_unfreeze subject must be 'global_freeze'",
                    ));
                }
                Some(
                    passkey
                        .issue_unfreeze_challenge(&passkey_store, &req.approver_id, now)
                        .await
                        .map_err(AdsApiError::from_local)?,
                )
            }
            NoncePurpose::ControlPolicyReload => {
                let tier = PolicyTier::from_str_strict(&req.subject).ok_or_else(|| {
                    AdsApiError::new(
                        http::StatusCode::BAD_REQUEST,
                        "ICY_ADS_INVALID_SUBJECT",
                        "control_policy_reload subject must be 'auto' or 'stage'",
                    )
                })?;
                if let Some(src_sha256) = req.policy_src_sha256.as_deref() {
                    Some(
                        passkey
                            .issue_policy_reload_challenge(
                                &passkey_store,
                                tier,
                                src_sha256,
                                &req.approver_id,
                                now,
                            )
                            .await
                            .map_err(AdsApiError::from_local)?,
                    )
                } else {
                    // USB client issuing a reload nonce before hashing policy_src locally:
                    // still verify approver has an active sealed hardware key.
                    let active_creds = self
                        .store
                        .list_fido2_credentials(Some(&req.approver_id), false)
                        .await
                        .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?;
                    if active_creds.is_empty() {
                        return Err(AdsApiError::new(
                            http::StatusCode::FORBIDDEN,
                            "ICY_ADS_NO_ACTIVE_KEY",
                            format!(
                                "approver '{}' has no active enrolled hardware security keys",
                                req.approver_id
                            ),
                        ));
                    }
                    for cred in &active_creds {
                        if !self.seal_key.verify_record(cred) {
                            return Err(AdsApiError::new(
                                http::StatusCode::FORBIDDEN,
                                "ICY_ADS_SEAL_INVALID",
                                "stored hardware security key failed seal verification",
                            ));
                        }
                    }
                    let control_store = SqliteControlStore(self.store.clone());
                    let seal_verifier = PasskeySealVerifier(self.seal_key.clone());
                    let fido2 = HardwareFido2Verifier;
                    let control = AdsControlPlane::new(
                        &control_store,
                        &fido2,
                        &seal_verifier,
                        self.policy_verifier.as_ref(),
                        &self.policy_manager,
                    );
                    let issued = control
                        .issue_policy_reload_nonce(&req.approver_id, tier, now)
                        .await
                        .map_err(AdsApiError::from_control)?;
                    let suggested_cred =
                        active_creds.first().map(|c| c.credential_id_b64url.clone());
                    return Ok(IssuedAdsNonceResponse {
                        nonce_b64url: issued.nonce_b64url,
                        rp_id: FIDO2_RP_ID.to_owned(),
                        expires_at_utc: issued.expires_at_utc,
                        credential_id_b64url: suggested_cred,
                        purpose: Some(issued.purpose),
                        subject: Some(issued.subject),
                        approver_id: Some(issued.approver_id),
                        public_key: None,
                    });
                }
            }
            NoncePurpose::KeyEnroll => Some(
                passkey
                    .issue_key_enroll_challenge(&passkey_store, &req.subject, &req.approver_id, now)
                    .await
                    .map_err(AdsApiError::from_local)?,
            ),
            NoncePurpose::KeyRevoke => Some(
                passkey
                    .issue_key_revoke_challenge(&passkey_store, &req.subject, &req.approver_id, now)
                    .await
                    .map_err(AdsApiError::from_local)?,
            ),
        };

        let ch = browser_challenge.expect("browser_challenge built for all other purposes");
        let suggested_cred = ch
            .public_key
            .allow_credentials
            .first()
            .map(|c| c.id.clone());

        Ok(IssuedAdsNonceResponse {
            nonce_b64url: ch.nonce_b64url,
            rp_id: ch.public_key.rp_id.clone(),
            expires_at_utc: ch.expires_at_utc,
            credential_id_b64url: suggested_cred,
            purpose: Some(ch.purpose),
            subject: Some(ch.subject),
            approver_id: Some(ch.approver_id),
            public_key: Some(ch.public_key),
        })
    }

    async fn load_pending_stage_for_nonce(
        &self,
        stage_id: &str,
        now: DateTime<Utc>,
    ) -> Result<StageOutboxRow, AdsApiError> {
        let row = self
            .store
            .get_stage_outbox(stage_id)
            .await
            .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))?
            .ok_or_else(|| {
                AdsApiError::new(
                    http::StatusCode::NOT_FOUND,
                    "ICY_ADS_STAGE_NOT_FOUND",
                    "staged Amazon Ads item not found",
                )
            })?;
        if row.status != StageStatus::Pending {
            return Err(AdsApiError::new(
                http::StatusCode::CONFLICT,
                "ICY_ADS_STAGE_ALREADY_RESOLVED",
                format!("staged Amazon Ads item is not PENDING ({})", row.status),
            ));
        }
        let expires_at = parse_rfc3339_utc(&row.expires_at_utc).map_err(|_| {
            AdsApiError::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                "ICY_ADS_CORRUPT_STAGE",
                "invalid expires_at_utc in stage_outbox",
            )
        })?;
        if expires_at <= now {
            let _ = self.store.expire_pending_stages(now).await;
            return Err(AdsApiError::new(
                http::StatusCode::GONE,
                "ICY_ADS_STAGE_EXPIRED",
                "staged Amazon Ads item has expired",
            ));
        }
        Ok(row)
    }

    // -----------------------------------------------------------------------
    // Hardware key enrolment, listing, and revocation (point 17)
    // -----------------------------------------------------------------------

    /// Lists all enrolled hardware security keys after verifying every row's external seal.
    pub async fn list_enrolled_keys(&self) -> Result<Vec<EnrolledKeySummary>, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        self.passkey_manager()
            .list_enrolled_keys(&passkey_store)
            .await
            .map_err(AdsApiError::from_local)
    }

    /// Starts attested hardware security-key enrolment.
    ///
    /// First key uses the admin password; every subsequent key requires an existing enrolled key.
    pub async fn start_key_enrolment(
        &self,
        body: EnrollKeyStartBody,
        admin_bearer_token: Option<&str>,
    ) -> Result<EnrolmentStartResponse, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let passkey = self.passkey_manager();
        let now = Utc::now();

        let auth = match &body.authorization {
            Some(proof) => EnrolmentAuth::ExistingKey(proof),
            None => EnrolmentAuth::AdminPassword(admin_bearer_token.unwrap_or("")),
        };
        passkey
            .start_enrolment(&passkey_store, &body.approver_id, auth, now)
            .await
            .map_err(AdsApiError::from_local)
    }

    /// Completes attested hardware security-key enrolment and persists the sealed row.
    pub async fn finish_key_enrolment(
        &self,
        body: EnrolmentFinishRequest,
    ) -> Result<EnrolledKeySummary, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let record = self
            .passkey_manager()
            .finish_enrolment(
                &passkey_store,
                &body.registration_id,
                &body.credential,
                Utc::now(),
            )
            .await
            .map_err(AdsApiError::from_local)?;
        Ok(EnrolledKeySummary::from(&record))
    }

    /// Revokes an enrolled hardware security key (requires an active enrolled key's assertion).
    pub async fn revoke_key(
        &self,
        body: RevokeKeyRequest,
    ) -> Result<(String, String), AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let verified = self
            .passkey_manager()
            .revoke_key(
                &passkey_store,
                &body.credential_id_b64url,
                &body.proof,
                Utc::now(),
            )
            .await
            .map_err(AdsApiError::from_local)?;
        Ok((body.credential_id_b64url, verified.approver_id))
    }

    // -----------------------------------------------------------------------
    // Hardware-only control actions & passwordless freeze (point 17a)
    // -----------------------------------------------------------------------

    /// Activates `runtime_state.global_freeze = 1`. Freezing never requires a hardware key.
    pub async fn freeze_ads(
        &self,
        updated_by: &str,
        now: DateTime<Utc>,
    ) -> Result<RuntimeFreezeState, ControlError> {
        let control_store = SqliteControlStore(self.store.clone());
        let seal_verifier = PasskeySealVerifier(self.seal_key.clone());
        let fido2 = HardwareFido2Verifier;
        let control = AdsControlPlane::new(
            &control_store,
            &fido2,
            &seal_verifier,
            self.policy_verifier.as_ref(),
            &self.policy_manager,
        );
        control.freeze_ads(updated_by, now).await
    }

    /// Clears `runtime_state.global_freeze` using a hardware FIDO2 assertion (TOTP refused with 403).
    pub async fn unfreeze_ads(
        &self,
        req: &UnfreezeControlRequest,
    ) -> Result<UnfreezeControlResult, AdsApiError> {
        let control_store = SqliteControlStore(self.store.clone());
        let seal_verifier = PasskeySealVerifier(self.seal_key.clone());
        let fido2 = HardwareFido2Verifier;
        let passkey = self.passkey_manager();
        let control = AdsControlPlane::new(
            &control_store,
            &fido2,
            &seal_verifier,
            self.policy_verifier.as_ref(),
            &self.policy_manager,
        );
        control
            .unfreeze_ads(req, Some(passkey.rp_origin()), Utc::now())
            .await
            .map_err(AdsApiError::from_control)
    }

    /// Formally proves (`cvc5`), persists (`0600` + seal), and hot-reloads one Cedar policy tier
    /// using a hardware FIDO2 assertion (TOTP refused with 403).
    pub async fn reload_policy(
        &self,
        req: &ReloadPolicyControlRequest,
    ) -> Result<ReloadPolicyControlResult, AdsApiError> {
        let control_store = SqliteControlStore(self.store.clone());
        let seal_verifier = PasskeySealVerifier(self.seal_key.clone());
        let fido2 = HardwareFido2Verifier;
        let passkey = self.passkey_manager();
        let control = AdsControlPlane::new(
            &control_store,
            &fido2,
            &seal_verifier,
            self.policy_verifier.as_ref(),
            &self.policy_manager,
        );
        control
            .reload_policy(req, Some(passkey.rp_origin()), Utc::now())
            .await
            .map_err(AdsApiError::from_control)
    }

    /// Returns the effective Amazon Ads freeze status (`FreezeLatch OR runtime_state`).
    pub async fn runtime_freeze_state(&self) -> Result<RuntimeFreezeState, AdsApiError> {
        self.store
            .get_ads_runtime_freeze()
            .await
            .map_err(|e| AdsApiError::from_local(LocalError::Store(e)))
    }

    // -----------------------------------------------------------------------
    // Two-person & 24-hour governance changes (Item F)
    // -----------------------------------------------------------------------

    /// Returns the full governance overview (distinct people, alert status, sealed config
    /// baseline status, and pending/recent changes).
    pub async fn governance_overview(
        &self,
        status: Option<GovernanceChangeStatus>,
        limit: Option<u32>,
    ) -> Result<GovernanceOverviewResponse, AdsApiError> {
        self.governance_overview_at(status, limit, Utc::now()).await
    }

    /// Timestamp-injectable variant of [`Self::governance_overview`].
    pub async fn governance_overview_at(
        &self,
        status: Option<GovernanceChangeStatus>,
        limit: Option<u32>,
        now: DateTime<Utc>,
    ) -> Result<GovernanceOverviewResponse, AdsApiError> {
        self.changes
            .overview(self.config_baseline_status(), status, limit, now)
            .await
            .map_err(AdsApiError::from_governance)
    }

    /// Loads one governance change by `change_id`.
    pub async fn get_governance_change(
        &self,
        change_id: &str,
    ) -> Result<GovernanceChangeView, AdsApiError> {
        self.changes
            .get_change(change_id, Utc::now())
            .await
            .map_err(AdsApiError::from_governance)
    }

    /// Starts attested WebAuthn registration for a candidate hardware key (after first setup).
    pub async fn attest_key_candidate_start(
        &self,
        approver_id: &str,
        admin_bearer_token: Option<&str>,
    ) -> Result<EnrolmentStartResponse, AdsApiError> {
        self.attest_key_candidate_start_at(approver_id, admin_bearer_token, Utc::now())
            .await
    }

    /// Timestamp-injectable variant of [`Self::attest_key_candidate_start`].
    pub async fn attest_key_candidate_start_at(
        &self,
        approver_id: &str,
        admin_bearer_token: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<EnrolmentStartResponse, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let passkey = self.passkey_manager();
        self.changes
            .attest_key_candidate_start(
                &passkey,
                &passkey_store,
                approver_id,
                admin_bearer_token.unwrap_or(""),
                now,
            )
            .await
            .map_err(AdsApiError::from_governance)
    }

    /// Finishes attested WebAuthn registration for a candidate key (NOT activated until approved).
    pub async fn attest_key_candidate_finish(
        &self,
        body: AttestKeyCandidateFinishBody,
    ) -> Result<AttestedKeyCandidateView, AdsApiError> {
        self.attest_key_candidate_finish_at(body, Utc::now()).await
    }

    /// Timestamp-injectable variant of [`Self::attest_key_candidate_finish`].
    pub async fn attest_key_candidate_finish_at(
        &self,
        body: AttestKeyCandidateFinishBody,
        now: DateTime<Utc>,
    ) -> Result<AttestedKeyCandidateView, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let passkey = self.passkey_manager();
        self.changes
            .attest_key_candidate_finish(
                &passkey,
                &passkey_store,
                &body.registration_id,
                &body.credential,
                now,
            )
            .await
            .map_err(AdsApiError::from_governance)
    }

    /// Issues a fresh single-use nonce bound to a governance proposal hash.
    pub async fn issue_change_nonce(
        &self,
        req: &IssueChangeNonceBody,
    ) -> Result<IssuedChangeNonceResponse, AdsApiError> {
        self.issue_change_nonce_at(req, Utc::now()).await
    }

    /// Timestamp-injectable variant of [`Self::issue_change_nonce`].
    pub async fn issue_change_nonce_at(
        &self,
        req: &IssueChangeNonceBody,
        now: DateTime<Utc>,
    ) -> Result<IssuedChangeNonceResponse, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let passkey = self.passkey_manager();
        self.changes
            .issue_change_nonce(&passkey, &passkey_store, req, now)
            .await
            .map_err(AdsApiError::from_governance)
    }

    /// Proposes a new governance change with Proof #1.
    pub async fn propose_governance_change(
        &self,
        body: ProposeChangeBody,
    ) -> Result<GovernanceChangeView, AdsApiError> {
        self.propose_governance_change_at(body, Utc::now()).await
    }

    /// Timestamp-injectable variant of [`Self::propose_governance_change`].
    pub async fn propose_governance_change_at(
        &self,
        body: ProposeChangeBody,
        now: DateTime<Utc>,
    ) -> Result<GovernanceChangeView, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let passkey = self.passkey_manager();
        self.changes
            .propose_change(&passkey, &passkey_store, &self.config, body, now)
            .await
            .map_err(AdsApiError::from_governance)
    }

    /// Confirms (Proof #2) and atomically applies a pending governance change.
    pub async fn confirm_governance_change(
        &self,
        change_id: &str,
        body: ConfirmChangeBody,
    ) -> Result<ConfirmedGovernanceOutcome, AdsApiError> {
        self.confirm_governance_change_at(change_id, body, Utc::now())
            .await
    }

    /// Timestamp-injectable variant of [`Self::confirm_governance_change`].
    pub async fn confirm_governance_change_at(
        &self,
        change_id: &str,
        body: ConfirmChangeBody,
        now: DateTime<Utc>,
    ) -> Result<ConfirmedGovernanceOutcome, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let passkey = self.passkey_manager();
        let outcome = self
            .changes
            .confirm_change_with_config_checks(
                &passkey,
                &passkey_store,
                &self.config,
                change_id,
                body.proof,
                now,
                !self.has_custom_trust,
                !self.has_custom_retail_context,
            )
            .await
            .map_err(AdsApiError::from_governance)?;

        if let ConfirmedGovernanceOutcome::ConfigAccepted {
            accepted_at_utc,
            accepted_by,
            ..
        } = &outcome
        {
            self.apply_accepted_config_in_memory(accepted_at_utc.clone(), accepted_by.clone())?;
        }

        Ok(outcome)
    }

    /// Cancels a pending governance change via enrolled hardware key or admin password.
    pub async fn cancel_governance_change(
        &self,
        change_id: &str,
        body: CancelChangeBody,
        admin_authenticated: bool,
    ) -> Result<String, AdsApiError> {
        self.cancel_governance_change_at(change_id, body, admin_authenticated, Utc::now())
            .await
    }

    /// Timestamp-injectable variant of [`Self::cancel_governance_change`].
    pub async fn cancel_governance_change_at(
        &self,
        change_id: &str,
        body: CancelChangeBody,
        admin_authenticated: bool,
        now: DateTime<Utc>,
    ) -> Result<String, AdsApiError> {
        let passkey_store = SqlitePasskeyStore(self.store.clone());
        let passkey = self.passkey_manager();
        self.changes
            .cancel_change(
                &passkey,
                &passkey_store,
                change_id,
                body.proof,
                admin_authenticated,
                now,
            )
            .await
            .map_err(AdsApiError::from_governance)
    }

    fn current_ads_client(&self) -> Arc<dyn AmazonAdsClient> {
        Arc::clone(
            &self
                .ads_client
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    fn apply_accepted_config_in_memory(
        &self,
        accepted_at_utc: String,
        accepted_by: String,
    ) -> Result<(), AdsApiError> {
        if !self.has_custom_retail_context {
            let next_ctx = FileRetailContextSource::from_config(&self.config).map_err(|e| {
                AdsApiError::new(
                    http::StatusCode::INTERNAL_SERVER_ERROR,
                    "ICY_ADS_CONFIG_APPLY_ERROR",
                    e.to_string(),
                )
            })?;
            *self
                .retail_context
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(next_ctx);
        }

        if !self.has_custom_ads_client {
            let next_ads_client: Arc<dyn AmazonAdsClient> = Arc::new(
                HttpAmazonAdsClient::from_upstream_manager(
                    &self.config,
                    Arc::clone(&self.upstreams),
                )
                .map_err(|e| {
                    AdsApiError::new(
                        http::StatusCode::INTERNAL_SERVER_ERROR,
                        "ICY_ADS_CONFIG_APPLY_ERROR",
                        e.to_string(),
                    )
                })?,
            );
            *self
                .ads_client
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = next_ads_client;
        }

        let next_watch_client = if !self.has_custom_watch_client {
            Some(Arc::new(
                HttpAdsWatchClient::from_upstream_manager(
                    &self.config,
                    Arc::clone(&self.upstreams),
                )
                .map_err(|e| {
                    AdsApiError::new(
                        http::StatusCode::INTERNAL_SERVER_ERROR,
                        "ICY_ADS_CONFIG_APPLY_ERROR",
                        e.to_string(),
                    )
                })?,
            ) as Arc<dyn AdsWatchClient>)
        } else {
            None
        };
        self.outside_watcher
            .update_config(self.config.clone(), next_watch_client);

        if !self.has_custom_trust {
            let next_trust = self
                .config
                .security_keys
                .as_ref()
                .map(SecurityKeyTrustConfig::from_config)
                .transpose()
                .map_err(AdsApiError::from_local)?;
            let rp_origin = self.passkey_manager().rp_origin().to_owned();
            let admin_tok = self
                .admin_token
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            let next_passkey = Arc::new(
                PasskeyManager::new(
                    &rp_origin,
                    next_trust.clone(),
                    self.seal_key.clone(),
                    admin_tok.as_deref(),
                )
                .map_err(AdsApiError::from_local)?,
            );
            *self
                .trust
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = next_trust;
            *self
                .passkey
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = next_passkey;
        }

        *self
            .effective_config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(self.config.clone());

        let mut status = self
            .config_baseline_status
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        status.health = ConfigBaselineHealth::Sealed;
        status.refuse_increases = false;
        status.disable_new_enrolments = false;
        status.reason = None;
        status.loosening_diffs.clear();
        status.tightened_paths.clear();
        status.accepted_at_utc = Some(accepted_at_utc);
        status.accepted_by = Some(accepted_by);
        Ok(())
    }
}

/// Derives the canonical `http://localhost:<port>` WebAuthn origin from a loopback listen address.
#[must_use]
pub fn localhost_origin_for_port(port: u16) -> String {
    format!("http://{FIDO2_RP_ID}:{port}")
}

/// Attempts to parse a `host:port` listen address and return `http://localhost:<port>`.
#[must_use]
pub fn localhost_origin_from_listen_addr(listen_addr: &str) -> Option<String> {
    let addr: std::net::SocketAddr = listen_addr.parse().ok()?;
    (addr.port() != 0).then(|| localhost_origin_for_port(addr.port()))
}

/// Builds a [`SqliteAdsExportSource`] for CLI export commands, loading `device.key.pem` from
/// `key_dir` to verify external credential seals before exporting approver keys.
pub fn open_cli_export_source_for_approver_keys(
    store: SqliteStore,
    key_dir: &Path,
) -> LocalResult<SqliteAdsExportSource> {
    let device_key = DeviceKeyPair::load_from_dir(key_dir)?;
    let seal_key = CredentialSealKey::from_device_key(&device_key);
    Ok(SqliteAdsExportSource::new(store, seal_key))
}

fn build_principal(agent_id: &str, cfg: &AmazonAdsAgentConfig) -> AdsAgentPrincipal {
    AdsAgentPrincipal {
        principal_id: agent_id.to_owned(),
        agent_group: cfg.group.clone(),
        pinned_profile_id: cfg.pinned_profile_id.clone(),
        sealed_handle_id: cfg.account.clone(),
    }
}

fn canonicalize_args_value(value: &Value) -> Result<(String, String, [u8; 32]), String> {
    let bytes = canonical_jcs_bytes(value)
        .map_err(|e| format!("failed to JCS-canonicalize Amazon Ads arguments: {e}"))?;
    let json_str = String::from_utf8(bytes.clone())
        .map_err(|e| format!("canonical Amazon Ads arguments were not valid UTF-8: {e}"))?;
    let digest = icy_guard::sha256_32(&bytes);
    let hex_str = hex::encode(digest);
    Ok((json_str, hex_str, digest))
}

fn map_write_outcome_to_icy(result: &UpstreamWriteResult) -> (CallOutcome, Option<String>) {
    match result.outcome {
        UpstreamWriteOutcome::Succeeded => (CallOutcome::Succeeded, None),
        UpstreamWriteOutcome::NotSent | UpstreamWriteOutcome::Refused => {
            (CallOutcome::Failed, Some(result.summary.clone()))
        }
        UpstreamWriteOutcome::Unknown => (CallOutcome::Unknown, Some(result.summary.clone())),
    }
}

fn require_field(val: Option<String>, name: &str) -> Result<String, AdsApiError> {
    match val {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(AdsApiError::new(
            http::StatusCode::BAD_REQUEST,
            "ICY_ADS_MISSING_FIELD",
            format!("missing required field '{name}'"),
        )),
    }
}

fn format_utc(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_rfc3339_utc(raw: &str) -> LocalResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| LocalError::Gateway(format!("invalid RFC 3339 timestamp '{raw}': {e}")))
}
