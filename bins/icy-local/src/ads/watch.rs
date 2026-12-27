//! Amazon Ads read-only outside-change watcher (`Item C`).
//!
//! Periodically reads each configured account's campaigns (budget, rule value, state, strategy,
//! adjustments), ad groups (state, default bid), and targets (state, bid) using query tools ONLY,
//! without holding any per-profile execution lock.
//!
//! Security & operational invariants:
//! - Strictly read-only on Amazon Ads: never reverses, repairs, or mutates any campaign, ad group,
//!   or target.
//! - Never holds the per-profile execution lock while querying Amazon; reconciles against both
//!   committed `spend_receipts` (`succeeded` and `unknown` outcomes) and concurrent `IN_FLIGHT`
//!   `mutation_attempts` so legitimate icy changes running during a read never cause false reports.
//! - First full run saves the starting picture and explicitly states that earlier changes cannot
//!   be known.
//! - Incomplete or failed reads record `incomplete` / `check_failed` (never "no changes") and
//!   NEVER overwrite the saved baseline picture, while reporting when the last full check was.
//! - Saved pictures, watch runs, and outside-change findings are HMAC-SHA256 sealed with a key
//!   derived from `~/.icy/device.key.pem` (outside `icy.db`), like held actions and FIDO2 keys.
//! - Findings are deduplicated by deterministic `dedupe_key` and alerted once through icy's
//!   configured Slack, Telegram, and/or Discord channels (plus surfaced on the Ads page, admin
//!   route, and `icy ads outside-changes`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use ed25519_dalek::VerifyingKey;
use hmac::{Hmac, KeyInit, Mac};
use icy_config::{AmazonAdsAccountConfig, AmazonAdsConfig};
use icy_guard::args::parse_guarded_args;
use icy_guard::spend_receipt::{receipt_from_row, verify_receipt};
use icy_guard::{ParsedAdsRequest, SpendReceiptRow, canonical_jcs_bytes, sha256_hex};
use icy_store_sqlite::SqliteStore;
use icy_store_sqlite::ads_watch::{
    InFlightAttemptBrief, OutsideChangeFilter, OutsideChangeRow, WatchEntityType, WatchPictureRow,
    WatchRunRow, WatchRunStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::ads::changes::{
    AdsAlertDelivery, AdsAlertSink as GovernanceAdsAlertSink, NO_ALERT_CHANNEL_WARNING,
};
use crate::ads::watch_client::{
    AccountWatchPicture, AdsWatchClient, CampaignBudgetSnapshot, CampaignSnapshot, WatchReadError,
};
use crate::discord::DiscordChannel;
use crate::error::{LocalError, LocalResult};
use crate::keys::DeviceKeyPair;
use crate::slack::SlackChannel;
use crate::telegram::TelegramChannel;

/// Domain separation label for deriving [`WatchSealKey`] from `device.key.pem`.
const DOMAIN_WATCH_SEAL_KEY: &[u8] = b"icy.v1.ads_watch_seal_key";
const DOMAIN_WATCH_PICTURE_SEAL: &[u8] = b"icy.v1.ads_watch_picture_seal\0";
const DOMAIN_WATCH_RUN_SEAL: &[u8] = b"icy.v1.ads_watch_run_seal\0";
const DOMAIN_WATCH_FINDING_SEAL: &[u8] = b"icy.v1.ads_watch_finding_seal\0";
const DOMAIN_WATCH_DEDUPE: &[u8] = b"icy.v1.ads_watch_dedupe\0";

/// Default maximum findings returned by admin / CLI queries when no limit is given.
pub const DEFAULT_OUTSIDE_CHANGES_LIMIT: u32 = 100;

/// Maximum age of an `IN_FLIGHT` attempt allowed to suppress a concurrent outside-change report
/// (5 minutes). Stale or forged old `IN_FLIGHT` rows cannot mask unexplained Amazon changes.
const MAX_IN_FLIGHT_EXPLAIN_AGE_SECS: i64 = 300;

/// External HMAC-SHA256 key (derived from `~/.icy/device.key.pem`, outside `icy.db`) used to seal
/// saved watch pictures, run records, and outside-change findings like held actions.
#[derive(Clone)]
pub struct WatchSealKey([u8; 32]);

impl fmt::Debug for WatchSealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WatchSealKey(<REDACTED>)")
    }
}

impl Drop for WatchSealKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl WatchSealKey {
    /// Derives the watch sealing key from the local Ed25519 device key outside `icy.db`.
    #[must_use]
    pub fn from_device_key(device_key: &DeviceKeyPair) -> Self {
        let mut raw = device_key.signing_key().to_bytes();
        let derived = hmac_sha256(&raw, DOMAIN_WATCH_SEAL_KEY);
        raw.zeroize();
        Self(derived)
    }

    /// Constructs directly from 32 bytes (primarily for deterministic tests).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Computes the 64-char lowercase hex seal for a [`WatchPictureRow`].
    #[must_use]
    pub fn seal_picture(&self, pic: &WatchPictureRow) -> String {
        let digest = picture_seal_digest(pic);
        hex::encode(hmac_sha256(&self.0, &digest))
    }

    /// Constant-time verification of a [`WatchPictureRow`] seal AND `picture_sha256`.
    #[must_use]
    pub fn verify_picture(&self, pic: &WatchPictureRow) -> bool {
        if sha256_hex(pic.picture_json.as_bytes()) != pic.picture_sha256 {
            return false;
        }
        let digest = picture_seal_digest(pic);
        verify_hex_mac(&self.0, &digest, &pic.seal)
    }

    /// Computes the 64-char lowercase hex seal for a [`WatchRunRow`].
    #[must_use]
    pub fn seal_run(&self, run: &WatchRunRow) -> String {
        let digest = run_seal_digest(run);
        hex::encode(hmac_sha256(&self.0, &digest))
    }

    /// Constant-time verification of a [`WatchRunRow`] seal.
    #[must_use]
    pub fn verify_run(&self, run: &WatchRunRow) -> bool {
        let digest = run_seal_digest(run);
        verify_hex_mac(&self.0, &digest, &run.seal)
    }

    /// Computes the 64-char lowercase hex seal for an [`OutsideChangeRow`].
    #[must_use]
    pub fn seal_finding(&self, finding: &OutsideChangeRow) -> String {
        let digest = finding_seal_digest(finding);
        hex::encode(hmac_sha256(&self.0, &digest))
    }

    /// Constant-time verification of an [`OutsideChangeRow`] seal.
    #[must_use]
    pub fn verify_finding(&self, finding: &OutsideChangeRow) -> bool {
        let digest = finding_seal_digest(finding);
        verify_hex_mac(&self.0, &digest, &finding.seal)
    }
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn verify_hex_mac(key: &[u8; 32], digest: &[u8; 32], seal_hex: &str) -> bool {
    if seal_hex.len() != 64 {
        return false;
    }
    let Ok(presented) = hex::decode(seal_hex) else {
        return false;
    };
    if presented.len() != 32 {
        return false;
    }
    let expected = hmac_sha256(key, digest);
    bool::from(expected.ct_eq(presented.as_slice()))
}

fn feed_lp_str(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

fn feed_lp_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update([1u8]);
            feed_lp_str(hasher, v);
        }
        None => hasher.update([0u8]),
    }
}

fn picture_seal_digest(pic: &WatchPictureRow) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_WATCH_PICTURE_SEAL);
    feed_lp_str(&mut h, &pic.account_handle);
    feed_lp_str(&mut h, &pic.profile_id);
    feed_lp_str(&mut h, &pic.picture_id);
    feed_lp_str(&mut h, &pic.captured_at_utc);
    h.update(pic.watermark_receipt_seq.to_be_bytes());
    feed_lp_str(&mut h, &pic.picture_sha256);
    feed_lp_str(&mut h, &pic.picture_json);
    h.finalize().into()
}

fn run_seal_digest(run: &WatchRunRow) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_WATCH_RUN_SEAL);
    feed_lp_str(&mut h, &run.run_id);
    feed_lp_str(&mut h, &run.account_handle);
    feed_lp_str(&mut h, &run.profile_id);
    feed_lp_str(&mut h, run.status.as_str());
    feed_lp_str(&mut h, &run.started_at_utc);
    feed_lp_str(&mut h, &run.finished_at_utc);
    feed_lp_str(&mut h, &run.detail);
    feed_lp_opt_str(&mut h, run.last_full_check_at_utc.as_deref());
    feed_lp_opt_str(&mut h, run.picture_id.as_deref());
    feed_lp_opt_str(&mut h, run.picture_sha256.as_deref());
    h.update(run.findings_count.to_be_bytes());
    h.finalize().into()
}

fn finding_seal_digest(f: &OutsideChangeRow) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_WATCH_FINDING_SEAL);
    feed_lp_str(&mut h, &f.finding_id);
    feed_lp_str(&mut h, &f.account_handle);
    feed_lp_str(&mut h, &f.profile_id);
    feed_lp_str(&mut h, f.entity_type.as_str());
    feed_lp_str(&mut h, &f.entity_id);
    feed_lp_str(&mut h, &f.field);
    feed_lp_opt_str(&mut h, f.old_value_json.as_deref());
    feed_lp_opt_str(&mut h, f.new_value_json.as_deref());
    feed_lp_str(&mut h, &f.seen_at_utc);
    feed_lp_str(&mut h, &f.baseline_captured_at_utc);
    feed_lp_str(&mut h, &f.baseline_picture_id);
    feed_lp_str(&mut h, &f.dedupe_key);
    h.finalize().into()
}

fn compute_finding_dedupe_key(
    account_handle: &str,
    baseline_picture_id: &str,
    entity_type: WatchEntityType,
    entity_id: &str,
    field: &str,
    old_value_json: Option<&str>,
    new_value_json: Option<&str>,
) -> String {
    let mut h = Sha256::new();
    h.update(DOMAIN_WATCH_DEDUPE);
    feed_lp_str(&mut h, account_handle);
    feed_lp_str(&mut h, baseline_picture_id);
    feed_lp_str(&mut h, entity_type.as_str());
    feed_lp_str(&mut h, entity_id);
    feed_lp_str(&mut h, field);
    feed_lp_opt_str(&mut h, old_value_json);
    feed_lp_opt_str(&mut h, new_value_json);
    hex::encode(h.finalize())
}

// ---------------------------------------------------------------------------
// Alert channels (Slack, Telegram, Discord)
// ---------------------------------------------------------------------------

/// Sink delivering secret-free outside-change alerts to configured chat channels.
#[async_trait]
pub trait AdsAlertSink: Send + Sync {
    /// Sends a plain-text alert message to all configured alert channels.
    ///
    /// Returns the list of channel names that succeeded, along with any per-channel failures
    /// (never aborts remaining channels on a single channel failure).
    async fn send_alert(&self, message: &str) -> AlertDispatchReport;

    /// Returns `true` if at least one alert channel is configured.
    fn has_channels(&self) -> bool;
}

/// Delivery outcome for one alert dispatch across icy's configured chat channels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlertDispatchReport {
    /// Names of channels that accepted the alert (`"slack"`, `"telegram"`, `"discord"`, etc.).
    pub delivered: Vec<String>,
    /// `(channel, error)` pairs for channels that failed.
    pub failed: Vec<(String, String)>,
}

/// Composite alert sink dispatching through icy's existing Slack, Telegram, and Discord channels.
#[derive(Clone, Default)]
pub struct IcyAlertChannels {
    /// Optional Slack channel (`[slack]`).
    pub slack: Option<Arc<SlackChannel>>,
    /// Optional Telegram channel (`[telegram]`).
    pub telegram: Option<Arc<TelegramChannel>>,
    /// Optional Discord channel (`[discord]`).
    pub discord: Option<Arc<DiscordChannel>>,
}

impl fmt::Debug for IcyAlertChannels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IcyAlertChannels")
            .field("slack", &self.slack.is_some())
            .field("telegram", &self.telegram.is_some())
            .field("discord", &self.discord.is_some())
            .finish()
    }
}

#[async_trait]
impl AdsAlertSink for IcyAlertChannels {
    async fn send_alert(&self, message: &str) -> AlertDispatchReport {
        let mut report = AlertDispatchReport::default();

        if let Some(slack) = &self.slack {
            match slack.send_alert(message).await {
                Ok(()) => report.delivered.push("slack".to_owned()),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to deliver Amazon Ads alert to Slack");
                    report.failed.push(("slack".to_owned(), err.to_string()));
                }
            }
        }
        if let Some(telegram) = &self.telegram {
            match telegram.send_alert(message).await {
                Ok(()) => report.delivered.push("telegram".to_owned()),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to deliver Amazon Ads alert to Telegram");
                    report.failed.push(("telegram".to_owned(), err.to_string()));
                }
            }
        }
        if let Some(discord) = &self.discord {
            match discord.send_alert(message).await {
                Ok(()) => report.delivered.push("discord".to_owned()),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to deliver Amazon Ads alert to Discord");
                    report.failed.push(("discord".to_owned(), err.to_string()));
                }
            }
        }

        report
    }

    fn has_channels(&self) -> bool {
        self.slack.is_some() || self.telegram.is_some() || self.discord.is_some()
    }
}

#[async_trait]
impl GovernanceAdsAlertSink for IcyAlertChannels {
    fn configured_channels(&self) -> Vec<String> {
        let mut channels = Vec::new();
        if self.slack.is_some() {
            channels.push("slack".to_owned());
        }
        if self.telegram.is_some() {
            channels.push("telegram".to_owned());
        }
        if self.discord.is_some() {
            channels.push("discord".to_owned());
        }
        channels
    }

    async fn send_alert(&self, title: &str, body: &str) -> AdsAlertDelivery {
        let configured_channels = self.configured_channels();
        if configured_channels.is_empty() {
            tracing::warn!(
                %title,
                %body,
                "{NO_ALERT_CHANNEL_WARNING}"
            );
            return AdsAlertDelivery {
                configured_channels,
                delivered_channels: Vec::new(),
                failed_channels: Vec::new(),
                warning: Some(NO_ALERT_CHANNEL_WARNING.to_owned()),
            };
        }

        let message = format!("{title}\n{body}");
        let report = <Self as AdsAlertSink>::send_alert(self, &message).await;
        let failed_channels: Vec<String> = report
            .failed
            .iter()
            .map(|(ch, err)| format!("{ch}: {err}"))
            .collect();
        let warning = if report.delivered.is_empty() {
            let msg = format!(
                "no alert could be delivered for 24-hour governance wait (failed channels: {})",
                failed_channels.join("; ")
            );
            tracing::warn!(%title, %msg);
            Some(msg)
        } else {
            None
        };

        AdsAlertDelivery {
            configured_channels,
            delivered_channels: report.delivered,
            failed_channels,
            warning,
        }
    }
}

// ---------------------------------------------------------------------------
// Views / API DTOs
// ---------------------------------------------------------------------------

/// Per-account outside-change watch status shown on the Ads page, admin route, and CLI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountWatchStatusView {
    /// Account `sealed_handle_id`.
    pub account_handle: String,
    /// Pinned Amazon Ads profile ID.
    pub profile_id: String,
    /// Latest run status (`"first_run"`, `"ok"`, `"changes_detected"`, `"incomplete"`,
    /// `"check_failed"`, `"tampered"`, or `"never_run"`).
    pub status: String,
    /// Secret-free diagnostic detail.
    pub detail: String,
    /// UTC timestamp of the most recent check attempt, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check_at_utc: Option<String>,
    /// UTC timestamp of the most recent completed full check, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_full_check_at_utc: Option<String>,
    /// UTC timestamp of the currently saved baseline picture, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_captured_at_utc: Option<String>,
    /// Number of unexplained findings recorded during the latest run.
    pub latest_findings_count: i64,
    /// Whether the saved picture and latest run passed external seal verification.
    pub seal_valid: bool,
}

/// Human- and machine-readable view of one unexplained outside change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutsideChangeView {
    /// Unique finding identifier.
    pub finding_id: String,
    /// Account `sealed_handle_id`.
    pub account_handle: String,
    /// Pinned Amazon Ads profile ID.
    pub profile_id: String,
    /// Entity kind (`"campaign"`, `"ad_group"`, `"target"`).
    pub entity_type: String,
    /// Entity ID.
    pub entity_id: String,
    /// Changed attribute name.
    pub field: String,
    /// Human-readable description of what changed (`"<entity_type> <entity_id> <field>"`).
    pub what: String,
    /// Human-readable old value (e.g. `"$100.00"` or `"PAUSED"` or `"<absent>"`).
    pub old_value: String,
    /// Human-readable new value.
    pub new_value: String,
    /// Raw canonical JSON of old value, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_value_json: Option<String>,
    /// Raw canonical JSON of new value, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_value_json: Option<String>,
    /// UTC RFC 3339 timestamp when this difference was observed.
    pub seen_at_utc: String,
    /// UTC RFC 3339 timestamp of the baseline picture compared against.
    pub baseline_captured_at_utc: String,
    /// Whether this row passed external HMAC seal verification.
    pub seal_valid: bool,
}

/// Combined payload returned by `GET /v1/ads/outside-changes` and `icy ads outside-changes --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutsideChangesReport {
    /// Configured check interval in seconds (0 when inspected offline without `icy.toml`).
    pub outside_check_secs: u64,
    /// Whether `[receipts]` private GitHub outside copy is configured (Item G).
    pub outside_copy_configured: bool,
    /// Plain-language status of the spend-receipt outside copy.
    pub outside_copy_notice: String,
    /// Per-account latest check status and last full check timestamp.
    pub accounts: Vec<AccountWatchStatusView>,
    /// Recorded unexplained outside changes, newest first.
    pub findings: Vec<OutsideChangeView>,
    /// Count of persisted pictures, runs, or findings that failed external seal verification.
    pub tampered_rows: usize,
}

/// Result of running one check pass for one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountCheckOutcome {
    /// Account `sealed_handle_id`.
    pub account_handle: String,
    /// Recorded watch run status.
    pub status: WatchRunStatus,
    /// Secret-free diagnostic detail.
    pub detail: String,
    /// Newly recorded (deduplicated) outside-change findings.
    pub new_findings: Vec<OutsideChangeRow>,
    /// Timestamp of the latest full check (preserved on failure/incomplete).
    pub last_full_check_at_utc: Option<String>,
}

/// Stops the background outside-change watch task when dropped.
#[derive(Debug)]
pub struct AdsWatchTaskHandle(JoinHandle<()>);

impl Drop for AdsWatchTaskHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// ---------------------------------------------------------------------------
// Watcher service
// ---------------------------------------------------------------------------

/// Coordinates read-only outside-change checks for all configured Amazon Ads accounts.
pub struct AdsOutsideWatcher {
    config: std::sync::RwLock<AmazonAdsConfig>,
    store: SqliteStore,
    client: std::sync::RwLock<Arc<dyn AdsWatchClient>>,
    seal_key: WatchSealKey,
    spend_verifying_key: VerifyingKey,
    alerts: Arc<dyn AdsAlertSink>,
    outside_copy_configured: bool,
    /// Serializes watch passes against each other (NEVER shared with `AdsService::profile_locks`
    /// so writes and approvals are never blocked while reading Amazon).
    check_mutex: AsyncMutex<()>,
}

impl fmt::Debug for AdsOutsideWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cfg = self.current_config();
        f.debug_struct("AdsOutsideWatcher")
            .field("accounts", &cfg.accounts.keys().collect::<Vec<_>>())
            .field("outside_check_secs", &cfg.outside_check_secs)
            .field("outside_copy_configured", &self.outside_copy_configured)
            .finish_non_exhaustive()
    }
}

impl AdsOutsideWatcher {
    /// Creates a new [`AdsOutsideWatcher`].
    #[must_use]
    pub fn new(
        config: AmazonAdsConfig,
        store: SqliteStore,
        client: Arc<dyn AdsWatchClient>,
        seal_key: WatchSealKey,
        spend_verifying_key: VerifyingKey,
        alerts: Arc<dyn AdsAlertSink>,
        outside_copy_configured: bool,
    ) -> Self {
        Self {
            config: std::sync::RwLock::new(config),
            store,
            client: std::sync::RwLock::new(client),
            seal_key,
            spend_verifying_key,
            alerts,
            outside_copy_configured,
            check_mutex: AsyncMutex::new(()),
        }
    }

    fn current_config(&self) -> AmazonAdsConfig {
        self.config
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn current_client(&self) -> Arc<dyn AdsWatchClient> {
        Arc::clone(
            &self
                .client
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    /// Atomically updates the effective `[amazon_ads]` configuration (and optionally the read-only
    /// watch client) after a governance `ConfigAccept`.
    pub fn update_config(&self, config: AmazonAdsConfig, client: Option<Arc<dyn AdsWatchClient>>) {
        *self
            .config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = config;
        if let Some(next_client) = client {
            *self
                .client
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = next_client;
        }
    }

    /// Returns whether `[receipts]` outside copy is configured.
    #[must_use]
    pub const fn outside_copy_configured(&self) -> bool {
        self.outside_copy_configured
    }

    /// Spawns the periodic background outside-change watcher task.
    ///
    /// Runs after `initial_delay`, then every `interval` (defaults to `config.outside_check_secs`).
    #[must_use]
    pub fn spawn(
        self: &Arc<Self>,
        initial_delay: Duration,
        interval: Duration,
    ) -> AdsWatchTaskHandle {
        let watcher = Arc::clone(self);
        AdsWatchTaskHandle(tokio::spawn(async move {
            tokio::time::sleep(initial_delay).await;
            loop {
                let outcomes = watcher.check_all_accounts().await;
                for outcome in outcomes {
                    match outcome {
                        Ok(res) => match res.status {
                            WatchRunStatus::FirstRun => tracing::info!(
                                account = %res.account_handle,
                                last_full = ?res.last_full_check_at_utc,
                                "Amazon Ads watch saved starting picture"
                            ),
                            WatchRunStatus::Ok => tracing::debug!(
                                account = %res.account_handle,
                                "Amazon Ads outside-change check found no unexplained differences"
                            ),
                            WatchRunStatus::ChangesDetected => tracing::warn!(
                                account = %res.account_handle,
                                findings = res.new_findings.len(),
                                "Amazon Ads outside-change check detected unexplained differences"
                            ),
                            WatchRunStatus::Incomplete
                            | WatchRunStatus::CheckFailed
                            | WatchRunStatus::Tampered => tracing::error!(
                                account = %res.account_handle,
                                status = %res.status,
                                detail = %res.detail,
                                last_full = ?res.last_full_check_at_utc,
                                "Amazon Ads outside-change check did not complete cleanly"
                            ),
                        },
                        Err(err) => tracing::error!(
                            error = %err,
                            "Amazon Ads outside-change check encountered store error"
                        ),
                    }
                }
                tokio::time::sleep(interval).await;
            }
        }))
    }

    /// Runs one read-only check pass across every configured Amazon Ads account.
    pub async fn check_all_accounts(&self) -> Vec<LocalResult<AccountCheckOutcome>> {
        let _guard = self.check_mutex.lock().await;
        let cfg = self.current_config();
        let mut results = Vec::with_capacity(cfg.accounts.len());
        for (handle, account) in &cfg.accounts {
            results.push(self.check_account_unlocked(handle, account).await);
        }
        results
    }

    /// Runs one read-only check pass for a single configured account.
    pub async fn check_account(&self, account_handle: &str) -> LocalResult<AccountCheckOutcome> {
        let _guard = self.check_mutex.lock().await;
        let cfg = self.current_config();
        let account = cfg.accounts.get(account_handle).ok_or_else(|| {
            LocalError::Gateway(format!(
                "unknown amazon_ads account handle '{account_handle}'"
            ))
        })?;
        self.check_account_unlocked(account_handle, account).await
    }

    async fn check_account_unlocked(
        &self,
        account_handle: &str,
        account: &AmazonAdsAccountConfig,
    ) -> LocalResult<AccountCheckOutcome> {
        let started_at = Utc::now();
        let started_at_utc = format_utc(started_at);

        let saved_pic = self.store.get_watch_picture(account_handle).await?;
        let latest_run = self.store.get_latest_watch_run(account_handle).await?;

        // 1. Verify seals and rollback/deletion integrity of persisted watch state.
        if let Some(tamper_reason) = self.verify_persisted_state(
            account_handle,
            &account.profile_id,
            saved_pic.as_ref(),
            latest_run.as_ref(),
        ) {
            let finished_at_utc = format_utc(Utc::now());
            let prev_last_full = saved_pic
                .as_ref()
                .filter(|p| self.seal_key.verify_picture(p))
                .map(|p| p.captured_at_utc.clone());
            let mut run = WatchRunRow {
                seq: 0,
                run_id: Uuid::now_v7().to_string(),
                account_handle: account_handle.to_owned(),
                profile_id: account.profile_id.clone(),
                status: WatchRunStatus::Tampered,
                started_at_utc,
                finished_at_utc,
                detail: tamper_reason.clone(),
                last_full_check_at_utc: prev_last_full.clone(),
                picture_id: None,
                picture_sha256: None,
                findings_count: 0,
                seal: String::new(),
            };
            run.seal = self.seal_key.seal_run(&run);
            self.store.record_watch_non_full_run(&run).await?;

            if latest_run.as_ref().map(|r| r.status) != Some(WatchRunStatus::Tampered) {
                let alert = format!(
                    "icy Amazon Ads watch TAMPER DETECTED for account '{account_handle}' (profile {}): {tamper_reason}",
                    account.profile_id
                );
                let _ = self.alerts.send_alert(&alert).await;
            }

            return Ok(AccountCheckOutcome {
                account_handle: account_handle.to_owned(),
                status: WatchRunStatus::Tampered,
                detail: tamper_reason,
                new_findings: Vec::new(),
                last_full_check_at_utc: prev_last_full,
            });
        }

        let prev_last_full = saved_pic.as_ref().map(|p| p.captured_at_utc.clone());

        // 2. Capture receipt sequence watermark BEFORE reading Amazon (no profile lock held!).
        let start_seq = self
            .store
            .max_spend_receipt_seq(&account.profile_id)
            .await?;

        // 3. Query Amazon Ads strictly read-only without holding any profile execution lock.
        let live_picture = match self
            .current_client()
            .read_account_picture(
                account_handle,
                &account.profile_id,
                &account.advertiser_account_id,
            )
            .await
        {
            Ok(pic) => pic,
            Err(read_err) => {
                let (status, detail) = match read_err {
                    WatchReadError::Incomplete(msg) => {
                        (WatchRunStatus::Incomplete, format!("incomplete: {msg}"))
                    }
                    WatchReadError::CheckFailed(msg) => {
                        (WatchRunStatus::CheckFailed, format!("check failed: {msg}"))
                    }
                };
                let finished_at_utc = format_utc(Utc::now());
                let mut run = WatchRunRow {
                    seq: 0,
                    run_id: Uuid::now_v7().to_string(),
                    account_handle: account_handle.to_owned(),
                    profile_id: account.profile_id.clone(),
                    status,
                    started_at_utc,
                    finished_at_utc,
                    detail: detail.clone(),
                    last_full_check_at_utc: prev_last_full.clone(),
                    picture_id: saved_pic.as_ref().map(|p| p.picture_id.clone()),
                    picture_sha256: saved_pic.as_ref().map(|p| p.picture_sha256.clone()),
                    findings_count: 0,
                    seal: String::new(),
                };
                run.seal = self.seal_key.seal_run(&run);
                // Never replaces ads_watch_pictures!
                self.store.record_watch_non_full_run(&run).await?;

                // Alert once when transitioning into incomplete / check_failed.
                if latest_run.as_ref().map(|r| r.status) != Some(status) {
                    let last_full_str = prev_last_full.as_deref().unwrap_or("never");
                    let alert = format!(
                        "icy Amazon Ads outside-change watch {status} for account '{account_handle}' \
                         (profile {}): {detail}. Saved baseline picture was NOT replaced. \
                         Last full check: {last_full_str}.",
                        account.profile_id
                    );
                    let _ = self.alerts.send_alert(&alert).await;
                }

                return Ok(AccountCheckOutcome {
                    account_handle: account_handle.to_owned(),
                    status,
                    detail,
                    new_findings: Vec::new(),
                    last_full_check_at_utc: prev_last_full,
                });
            }
        };

        let finished_at = Utc::now();
        let finished_at_utc = format_utc(finished_at);

        // 4. First run: save starting picture and explicitly state earlier changes cannot be known.
        let Some(prev_pic_row) = saved_pic else {
            let new_pic_row = build_sealed_picture_row(
                &self.seal_key,
                account_handle,
                &account.profile_id,
                &finished_at_utc,
                start_seq,
                &live_picture,
            )?;
            let detail = format!(
                "First run saved starting picture ({} campaign(s), {} ad group(s), {} target(s)); \
                 earlier changes cannot be known.",
                live_picture.campaigns.len(),
                live_picture.ad_groups.len(),
                live_picture.targets.len()
            );
            let mut run = WatchRunRow {
                seq: 0,
                run_id: Uuid::now_v7().to_string(),
                account_handle: account_handle.to_owned(),
                profile_id: account.profile_id.clone(),
                status: WatchRunStatus::FirstRun,
                started_at_utc,
                finished_at_utc: finished_at_utc.clone(),
                detail: detail.clone(),
                last_full_check_at_utc: Some(finished_at_utc.clone()),
                picture_id: Some(new_pic_row.picture_id.clone()),
                picture_sha256: Some(new_pic_row.picture_sha256.clone()),
                findings_count: 0,
                seal: String::new(),
            };
            run.seal = self.seal_key.seal_run(&run);
            self.store
                .record_watch_full_check(&new_pic_row, &run, &[])
                .await?;
            return Ok(AccountCheckOutcome {
                account_handle: account_handle.to_owned(),
                status: WatchRunStatus::FirstRun,
                detail,
                new_findings: Vec::new(),
                last_full_check_at_utc: Some(finished_at_utc),
            });
        };

        // 5. Subsequent full run: reconcile against previous picture, spend_receipts, and IN_FLIGHT.
        let prev_picture: AccountWatchPicture = serde_json::from_str(&prev_pic_row.picture_json)
            .map_err(|err| {
                LocalError::Gateway(format!(
                    "failed to decode sealed baseline picture for '{account_handle}': {err}"
                ))
            })?;

        let receipts = self
            .store
            .list_spend_receipts_after_seq(&account.profile_id, prev_pic_row.watermark_receipt_seq)
            .await?;
        let in_flight = self
            .store
            .list_in_flight_attempts_for_profile(&account.profile_id)
            .await?;

        let reconciled = reconcile_pictures(
            &prev_picture,
            &live_picture,
            &prev_pic_row.captured_at_utc,
            &receipts,
            &in_flight,
            start_seq,
            &account.advertiser_account_id,
            &self.spend_verifying_key,
            finished_at,
        );

        let mut finding_rows = Vec::with_capacity(reconciled.diffs.len());
        for diff in reconciled.diffs {
            let dedupe_key = compute_finding_dedupe_key(
                account_handle,
                &prev_pic_row.picture_id,
                diff.entity_type,
                &diff.entity_id,
                &diff.field,
                diff.old_value_json.as_deref(),
                diff.new_value_json.as_deref(),
            );
            let mut row = OutsideChangeRow {
                seq: 0,
                finding_id: Uuid::now_v7().to_string(),
                account_handle: account_handle.to_owned(),
                profile_id: account.profile_id.clone(),
                entity_type: diff.entity_type,
                entity_id: diff.entity_id,
                field: diff.field,
                old_value_json: diff.old_value_json,
                new_value_json: diff.new_value_json,
                seen_at_utc: finished_at_utc.clone(),
                baseline_captured_at_utc: prev_pic_row.captured_at_utc.clone(),
                baseline_picture_id: prev_pic_row.picture_id.clone(),
                dedupe_key,
                seal: String::new(),
                alerted_at_utc: None,
            };
            row.seal = self.seal_key.seal_finding(&row);
            finding_rows.push(row);
        }

        // Preserve monotonic watermark >= previous watermark (always true since spend_receipts.seq
        // is monotonic, but guard explicitly).
        let next_watermark = start_seq.max(prev_pic_row.watermark_receipt_seq);
        let next_pic_row = build_sealed_picture_row(
            &self.seal_key,
            account_handle,
            &account.profile_id,
            &finished_at_utc,
            next_watermark,
            &reconciled.next_baseline,
        )?;

        let status = if finding_rows.is_empty() {
            WatchRunStatus::Ok
        } else {
            WatchRunStatus::ChangesDetected
        };
        let detail = if finding_rows.is_empty() {
            format!(
                "Full check complete ({} campaign(s), {} ad group(s), {} target(s)): no unexplained outside changes.",
                live_picture.campaigns.len(),
                live_picture.ad_groups.len(),
                live_picture.targets.len()
            )
        } else {
            format!(
                "Detected {} unexplained outside change(s) since baseline {}.",
                finding_rows.len(),
                prev_pic_row.captured_at_utc
            )
        };

        let mut run = WatchRunRow {
            seq: 0,
            run_id: Uuid::now_v7().to_string(),
            account_handle: account_handle.to_owned(),
            profile_id: account.profile_id.clone(),
            status,
            started_at_utc,
            finished_at_utc: finished_at_utc.clone(),
            detail: detail.clone(),
            last_full_check_at_utc: Some(finished_at_utc.clone()),
            picture_id: Some(next_pic_row.picture_id.clone()),
            picture_sha256: Some(next_pic_row.picture_sha256.clone()),
            findings_count: i64::try_from(finding_rows.len()).unwrap_or(i64::MAX),
            seal: String::new(),
        };
        run.seal = self.seal_key.seal_run(&run);

        let newly_inserted = self
            .store
            .record_watch_full_check(&next_pic_row, &run, &finding_rows)
            .await?;

        // 6. Dispatch alerts for newly inserted findings AND retry any earlier sealed unalerted
        //    findings whose alert delivery previously failed during a transient outage.
        if !self.alerts.has_channels() {
            let now = Utc::now();
            for finding in &newly_inserted {
                let _ = self
                    .store
                    .mark_outside_change_alerted(&finding.finding_id, now)
                    .await;
            }
        } else {
            let unalerted = self
                .store
                .list_outside_changes(&OutsideChangeFilter {
                    account_handle: Some(account_handle.to_owned()),
                    profile_id: Some(account.profile_id.clone()),
                    unalerted_only: true,
                    limit: None,
                })
                .await?;
            let valid_unalerted: Vec<OutsideChangeRow> = unalerted
                .into_iter()
                .filter(|f| self.seal_key.verify_finding(f))
                .collect();
            if !valid_unalerted.is_empty() {
                let alert_text = format_outside_changes_alert(
                    account_handle,
                    &account.profile_id,
                    &valid_unalerted,
                );
                let dispatch = self.alerts.send_alert(&alert_text).await;
                if !dispatch.delivered.is_empty() {
                    let now = Utc::now();
                    for finding in &valid_unalerted {
                        let _ = self
                            .store
                            .mark_outside_change_alerted(&finding.finding_id, now)
                            .await;
                    }
                }
            }
        }

        Ok(AccountCheckOutcome {
            account_handle: account_handle.to_owned(),
            status,
            detail,
            new_findings: newly_inserted,
            last_full_check_at_utc: Some(finished_at_utc),
        })
    }

    fn verify_persisted_state(
        &self,
        account_handle: &str,
        expected_profile_id: &str,
        saved_pic: Option<&WatchPictureRow>,
        latest_run: Option<&WatchRunRow>,
    ) -> Option<String> {
        if let Some(run) = latest_run {
            if !self.seal_key.verify_run(run) {
                return Some(format!(
                    "latest watch run '{}' failed external seal verification (database tampering suspected)",
                    run.run_id
                ));
            }
            if run.account_handle != account_handle || run.profile_id != expected_profile_id {
                return Some("latest watch run account/profile binding mismatch".to_owned());
            }
        }

        match (saved_pic, latest_run) {
            (Some(pic), latest) => {
                if !self.seal_key.verify_picture(pic) {
                    return Some(format!(
                        "saved watch picture '{}' failed external seal or hash verification (database tampering suspected)",
                        pic.picture_id
                    ));
                }
                if pic.account_handle != account_handle || pic.profile_id != expected_profile_id {
                    return Some("saved watch picture account/profile binding mismatch".to_owned());
                }
                if let Some(run) = latest
                    && (run.status.is_full_check()
                        || run.picture_id.is_some()
                        || run.picture_sha256.is_some())
                    && (run.picture_id.as_deref() != Some(pic.picture_id.as_str())
                        || run.picture_sha256.as_deref() != Some(pic.picture_sha256.as_str()))
                {
                    return Some(
                        "saved watch picture disagrees with latest sealed watch run (possible picture rollback)".to_owned(),
                    );
                }
                None
            }
            (None, Some(run)) if run.last_full_check_at_utc.is_some() => Some(
                "saved watch picture is missing even though a prior full check was recorded (database tampering suspected)".to_owned(),
            ),
            (None, _) => None,
        }
    }

    /// Builds the full status + findings report for `GET /v1/ads/outside-changes`.
    pub async fn report(
        &self,
        account_filter: Option<&str>,
        limit: Option<u32>,
    ) -> LocalResult<OutsideChangesReport> {
        self.report_filtered(account_filter, None, limit).await
    }

    /// Builds the full status + findings report applying optional `account` and `profile_id`
    /// filters inside SQLite BEFORE applying `limit`.
    pub async fn report_filtered(
        &self,
        account_filter: Option<&str>,
        profile_filter: Option<&str>,
        limit: Option<u32>,
    ) -> LocalResult<OutsideChangesReport> {
        let cfg = self.current_config();
        let accounts: Vec<(String, String)> = cfg
            .accounts
            .iter()
            .filter(|(handle, _)| account_filter.is_none_or(|f| f == handle.as_str()))
            .filter(|(_, acct)| profile_filter.is_none_or(|p| p == acct.profile_id.as_str()))
            .map(|(handle, acct)| (handle.clone(), acct.profile_id.clone()))
            .collect();

        build_outside_changes_report(
            &self.store,
            &self.seal_key,
            &accounts,
            cfg.outside_check_secs,
            self.outside_copy_configured,
            account_filter,
            profile_filter,
            limit.or(Some(DEFAULT_OUTSIDE_CHANGES_LIMIT)),
        )
        .await
    }
}

/// Builds an [`OutsideChangesReport`] directly from SQLite and a [`WatchSealKey`] (used by both
/// the running gateway admin route and offline `icy ads outside-changes --db`).
#[allow(clippy::too_many_arguments)]
pub async fn build_outside_changes_report(
    store: &SqliteStore,
    seal_key: &WatchSealKey,
    configured_accounts: &[(String, String)],
    outside_check_secs: u64,
    outside_copy_configured: bool,
    account_filter: Option<&str>,
    profile_filter: Option<&str>,
    limit: Option<u32>,
) -> LocalResult<OutsideChangesReport> {
    let pictures = store.list_watch_pictures().await?;
    let latest_runs = store.list_latest_watch_runs().await?;

    let pic_by_acct: BTreeMap<String, WatchPictureRow> = pictures
        .into_iter()
        .map(|p| (p.account_handle.clone(), p))
        .collect();
    let run_by_acct: BTreeMap<String, WatchRunRow> = latest_runs
        .into_iter()
        .map(|r| (r.account_handle.clone(), r))
        .collect();

    let mut account_map: BTreeMap<String, String> = BTreeMap::new();
    for (handle, profile) in configured_accounts {
        account_map.insert(handle.clone(), profile.clone());
    }
    for (handle, pic) in &pic_by_acct {
        account_map
            .entry(handle.clone())
            .or_insert_with(|| pic.profile_id.clone());
    }
    for (handle, run) in &run_by_acct {
        account_map
            .entry(handle.clone())
            .or_insert_with(|| run.profile_id.clone());
    }

    let mut tampered_rows: usize = 0;
    let mut account_views = Vec::new();

    for (handle, profile_id) in account_map {
        if let Some(af) = account_filter
            && af != handle
        {
            continue;
        }
        if let Some(pf) = profile_filter
            && pf != profile_id
        {
            continue;
        }

        let pic = pic_by_acct.get(&handle);
        let run = run_by_acct.get(&handle);

        let pic_ok = pic.is_none_or(|p| seal_key.verify_picture(p));
        let run_ok = run.is_none_or(|r| seal_key.verify_run(r));
        let rollback_bad = match (pic, run) {
            (Some(p), Some(r))
                if r.status.is_full_check()
                    || r.picture_id.is_some()
                    || r.picture_sha256.is_some() =>
            {
                r.picture_id.as_deref() != Some(p.picture_id.as_str())
                    || r.picture_sha256.as_deref() != Some(p.picture_sha256.as_str())
            }
            (None, Some(r)) if r.last_full_check_at_utc.is_some() => true,
            _ => false,
        };

        if !pic_ok {
            tampered_rows += 1;
        }
        if !run_ok {
            tampered_rows += 1;
        }
        if rollback_bad {
            tampered_rows += 1;
        }
        let seal_valid = pic_ok && run_ok && !rollback_bad;

        let view = match run {
            Some(r) => AccountWatchStatusView {
                account_handle: handle,
                profile_id,
                status: if seal_valid {
                    r.status.as_str().to_owned()
                } else {
                    WatchRunStatus::Tampered.as_str().to_owned()
                },
                detail: if seal_valid {
                    r.detail.clone()
                } else {
                    "watch state failed external seal verification (database tampering suspected)"
                        .to_owned()
                },
                last_check_at_utc: Some(r.finished_at_utc.clone()),
                last_full_check_at_utc: r
                    .last_full_check_at_utc
                    .clone()
                    .or_else(|| pic.map(|p| p.captured_at_utc.clone())),
                baseline_captured_at_utc: pic.map(|p| p.captured_at_utc.clone()),
                latest_findings_count: r.findings_count,
                seal_valid,
            },
            None => AccountWatchStatusView {
                account_handle: handle,
                profile_id,
                status: if seal_valid {
                    "never_run".to_owned()
                } else {
                    WatchRunStatus::Tampered.as_str().to_owned()
                },
                detail: if seal_valid {
                    "No outside-change check has completed yet.".to_owned()
                } else {
                    "saved watch picture failed external seal verification".to_owned()
                },
                last_check_at_utc: None,
                last_full_check_at_utc: pic.map(|p| p.captured_at_utc.clone()),
                baseline_captured_at_utc: pic.map(|p| p.captured_at_utc.clone()),
                latest_findings_count: 0,
                seal_valid,
            },
        };
        account_views.push(view);
    }

    let findings_raw = store
        .list_outside_changes(&OutsideChangeFilter {
            account_handle: account_filter.map(str::to_owned),
            profile_id: profile_filter.map(str::to_owned),
            unalerted_only: false,
            limit,
        })
        .await?;

    let mut findings = Vec::with_capacity(findings_raw.len());
    for row in findings_raw {
        let valid = seal_key.verify_finding(&row);
        if !valid {
            tampered_rows += 1;
        }
        findings.push(finding_row_to_view(&row, valid));
    }

    let outside_copy_notice = if outside_copy_configured {
        "Outside copy of spend receipts is configured ([receipts]).".to_owned()
    } else {
        "No outside copy of spend receipts is set up ([receipts] is not configured in icy.toml)."
            .to_owned()
    };

    Ok(OutsideChangesReport {
        outside_check_secs,
        outside_copy_configured,
        outside_copy_notice,
        accounts: account_views,
        findings,
        tampered_rows,
    })
}

/// Renders [`OutsideChangesReport`] as concise human-readable text for `icy ads outside-changes`.
#[must_use]
pub fn format_outside_changes_report(report: &OutsideChangesReport) -> String {
    let mut lines = Vec::new();
    lines.push("Amazon Ads Outside-Change Watch".to_owned());
    lines.push(format!("Outside copy: {}", report.outside_copy_notice));
    if report.tampered_rows > 0 {
        lines.push(format!(
            "WARNING: {} watch record(s) failed external seal verification (database tampering suspected).",
            report.tampered_rows
        ));
    }
    if report.accounts.is_empty() {
        lines.push("Accounts: none recorded yet.".to_owned());
    } else {
        lines.push("Accounts:".to_owned());
        for acct in &report.accounts {
            let last_full = acct.last_full_check_at_utc.as_deref().unwrap_or("never");
            let last_check = acct.last_check_at_utc.as_deref().unwrap_or("never");
            let seal_tag = if acct.seal_valid {
                ""
            } else {
                " [SEAL INVALID]"
            };
            lines.push(format!(
                "  - {} (profile {}): status={}{} | last_full_check={} | last_check={} | {}",
                acct.account_handle,
                acct.profile_id,
                acct.status,
                seal_tag,
                last_full,
                last_check,
                acct.detail
            ));
        }
    }

    if report.findings.is_empty() {
        lines.push("Outside changes: none recorded.".to_owned());
    } else {
        lines.push(format!("Outside changes ({}):", report.findings.len()));
        for f in &report.findings {
            let seal_tag = if f.seal_valid { "" } else { " [SEAL INVALID]" };
            lines.push(format!(
                "  - [{}] account={} profile={} | {}: {} -> {}{}",
                f.seen_at_utc,
                f.account_handle,
                f.profile_id,
                f.what,
                f.old_value,
                f.new_value,
                seal_tag
            ));
        }
    }

    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Reconciliation & diff engine
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawDiff {
    entity_type: WatchEntityType,
    entity_id: String,
    field: String,
    old_value_json: Option<String>,
    new_value_json: Option<String>,
}

struct ReconcileResult {
    diffs: Vec<RawDiff>,
    next_baseline: AccountWatchPicture,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiptOutcomeKind {
    Succeeded,
    Unknown,
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservedReceiptTransition {
    outcome: ReceiptOutcomeKind,
    observed_before_cents: Option<i64>,
    new_cents: i64,
    timestamp_utc: String,
}

#[derive(Clone, Debug)]
struct ExtractedIcyChange {
    seq: i64,
    entity_type: WatchEntityType,
    entity_id: String,
    observed_before_cents: Option<i64>,
    new_cents: i64,
    outcome: ReceiptOutcomeKind,
    timestamp_utc: String,
}

fn extract_receipt_change(
    row: &SpendReceiptRow,
    advertiser_account_id: &str,
    spend_verifying_key: &VerifyingKey,
) -> Option<ExtractedIcyChange> {
    // Strictly verify the Ed25519 spend-receipt signature and JCS digest so an attacker with
    // write access to SQLite cannot forge an unsigned receipt to hide an outside change.
    let signed = match receipt_from_row(row) {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(
                seq = row.seq,
                receipt_id = %row.receipt_id,
                error = %err,
                "ignoring malformed spend_receipts row during outside-change reconciliation"
            );
            return None;
        }
    };
    if let Err(err) = verify_receipt(&signed, spend_verifying_key) {
        tracing::error!(
            seq = row.seq,
            receipt_id = %row.receipt_id,
            error = %err,
            "ignoring spend_receipts row that failed Ed25519 signature verification during outside-change reconciliation"
        );
        return None;
    }
    let payload = signed.payload;
    let outcome = match payload.upstream_response.outcome.as_str() {
        "succeeded" => ReceiptOutcomeKind::Succeeded,
        "unknown" => ReceiptOutcomeKind::Unknown,
        // Refused writes never explain their requested new_cents, but their signed
        // preflight_context still proves what live value Amazon held right before the attempt.
        "failed" => ReceiptOutcomeKind::Refused,
        _ => return None,
    };
    let parsed = parse_guarded_args(
        &payload.request.tool_name,
        &payload.request.args,
        advertiser_account_id,
    )
    .ok()?;
    match parsed {
        ParsedAdsRequest::UpdateCampaignBudget(b) => {
            let observed_before_cents = payload
                .preflight_context
                .get("current_budget_cents")
                .and_then(Value::as_i64)
                .filter(|&v| v > 0);
            Some(ExtractedIcyChange {
                seq: row.seq,
                entity_type: WatchEntityType::Campaign,
                entity_id: b.campaign_id,
                observed_before_cents,
                new_cents: b.new_budget_cents,
                outcome,
                timestamp_utc: payload.timestamp_utc,
            })
        }
        ParsedAdsRequest::UpdateTargetBid(b) => {
            let observed_before_cents = payload
                .preflight_context
                .get("current_bid_cents")
                .and_then(Value::as_i64)
                .filter(|&v| v > 0);
            Some(ExtractedIcyChange {
                seq: row.seq,
                entity_type: WatchEntityType::Target,
                entity_id: b.target_id,
                observed_before_cents,
                new_cents: b.new_bid_cents,
                outcome,
                timestamp_utc: payload.timestamp_utc,
            })
        }
        ParsedAdsRequest::DeleteCampaign(_) => None,
    }
}

fn extract_in_flight_change(
    attempt: &InFlightAttemptBrief,
    advertiser_account_id: &str,
    now: DateTime<Utc>,
) -> Option<(WatchEntityType, String, i64)> {
    let started_at = DateTime::parse_from_rfc3339(&attempt.started_at_utc)
        .ok()?
        .with_timezone(&Utc);
    let age = now.signed_duration_since(started_at);
    if age > ChronoDuration::seconds(MAX_IN_FLIGHT_EXPLAIN_AGE_SECS)
        || age < ChronoDuration::seconds(-60)
    {
        return None;
    }
    let args: Value = serde_json::from_str(&attempt.canonical_args_json).ok()?;
    let parsed = parse_guarded_args(&attempt.tool_name, &args, advertiser_account_id).ok()?;
    match parsed {
        ParsedAdsRequest::UpdateCampaignBudget(b) => {
            Some((WatchEntityType::Campaign, b.campaign_id, b.new_budget_cents))
        }
        ParsedAdsRequest::UpdateTargetBid(b) => {
            Some((WatchEntityType::Target, b.target_id, b.new_bid_cents))
        }
        ParsedAdsRequest::DeleteCampaign(_) => None,
    }
}

enum FieldReconcile {
    /// Explained by baseline + finalized `r_before` or `r_during` receipts; update baseline to `live`.
    Explained,
    /// Explained ONLY by a concurrent `IN_FLIGHT` attempt; suppress finding now AND keep `keep_baseline`
    /// in the saved picture so the next check verifies once the attempt finalizes.
    ExplainedByInFlight { keep_baseline: Option<i64> },
    /// Unexplained outside change: report `expected_old -> live` and advance baseline to `live`.
    Unexplained { expected_old: Option<i64> },
}

struct FieldReconcileResult {
    intermediate_outside_changes: Vec<(Option<i64>, i64)>,
    final_outcome: FieldReconcile,
}

/// Evaluates whether a guarded numeric field (campaign daily `budget` or target `bid`) transitioning
/// from `prev_val` to `live_val` is explained by finalized receipts or concurrent in-flight attempts.
///
/// Also inspects each signed receipt's `observed_before_cents` (from `preflight_context`) in sequence
/// order so a later legitimate icy write can NEVER mask an earlier outside change on Amazon.
fn reconcile_icy_mutable_amount(
    prev_val: Option<i64>,
    live_val: Option<i64>,
    prev_captured_at_utc: &str,
    r_before: &[ObservedReceiptTransition],
    r_during: &[ObservedReceiptTransition],
    in_flight_targets: &[i64],
) -> FieldReconcileResult {
    let mut intermediate_outside_changes = Vec::new();
    // Compute E = set of valid states after all receipts committed before read started.
    let mut expected_set: BTreeSet<Option<i64>> = BTreeSet::new();
    expected_set.insert(prev_val);
    let mut latest_deterministic: Option<i64> = prev_val;
    let mut saw_transition_after_baseline = false;

    for tr in r_before {
        // When the previous watch check read Amazon concurrently with an in-progress icy write
        // (`r_during`), the saved baseline already holds that write's `new_cents` while keeping
        // the earlier `watermark_receipt_seq`. Skip re-checking `observed_before_cents` on that
        // already-incorporated leading receipt so it never triggers a false positive on the next run.
        if !saw_transition_after_baseline
            && tr.outcome == ReceiptOutcomeKind::Succeeded
            && Some(tr.new_cents) == prev_val
            && receipt_not_after_baseline(&tr.timestamp_utc, prev_captured_at_utc)
        {
            continue;
        }
        saw_transition_after_baseline = true;
        if let Some(obs) = tr.observed_before_cents
            && !expected_set.contains(&Some(obs))
        {
            intermediate_outside_changes.push((latest_deterministic, obs));
            expected_set.clear();
            expected_set.insert(Some(obs));
            latest_deterministic = Some(obs);
        }
        match tr.outcome {
            ReceiptOutcomeKind::Succeeded => {
                expected_set.clear();
                expected_set.insert(Some(tr.new_cents));
                latest_deterministic = Some(tr.new_cents);
            }
            ReceiptOutcomeKind::Unknown => {
                expected_set.insert(Some(tr.new_cents));
            }
            ReceiptOutcomeKind::Refused => {}
        }
    }

    // Check receipts that committed while our unlocked Amazon read was in progress too, so any
    // outside change seen in their preflight_context is still reported.
    let mut during_expected = expected_set.clone();
    let mut during_latest = latest_deterministic;
    let mut possible_during_live = expected_set.clone();
    for tr in r_during {
        if let Some(obs) = tr.observed_before_cents
            && !during_expected.contains(&Some(obs))
        {
            intermediate_outside_changes.push((during_latest, obs));
            during_expected.clear();
            during_expected.insert(Some(obs));
            during_latest = Some(obs);
            possible_during_live.insert(Some(obs));
        }
        match tr.outcome {
            ReceiptOutcomeKind::Succeeded => {
                during_expected.clear();
                during_expected.insert(Some(tr.new_cents));
                during_latest = Some(tr.new_cents);
                possible_during_live.insert(Some(tr.new_cents));
            }
            ReceiptOutcomeKind::Unknown => {
                during_expected.insert(Some(tr.new_cents));
                possible_during_live.insert(Some(tr.new_cents));
            }
            ReceiptOutcomeKind::Refused => {}
        }
    }

    if expected_set.contains(&live_val) || possible_during_live.contains(&live_val) {
        return FieldReconcileResult {
            intermediate_outside_changes,
            final_outcome: FieldReconcile::Explained,
        };
    }

    // Check concurrent IN_FLIGHT attempts that have not finalized into spend_receipts yet.
    if let Some(live_cents) = live_val
        && in_flight_targets.contains(&live_cents)
    {
        return FieldReconcileResult {
            intermediate_outside_changes,
            final_outcome: FieldReconcile::ExplainedByInFlight {
                keep_baseline: latest_deterministic,
            },
        };
    }

    FieldReconcileResult {
        intermediate_outside_changes,
        final_outcome: FieldReconcile::Unexplained {
            expected_old: during_latest,
        },
    }
}

fn receipt_not_after_baseline(receipt_ts: &str, baseline_ts: &str) -> bool {
    match (
        DateTime::parse_from_rfc3339(receipt_ts),
        DateTime::parse_from_rfc3339(baseline_ts),
    ) {
        (Ok(r), Ok(b)) => r.with_timezone(&Utc) <= b.with_timezone(&Utc),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile_pictures(
    prev: &AccountWatchPicture,
    live: &AccountWatchPicture,
    prev_captured_at_utc: &str,
    receipts: &[SpendReceiptRow],
    in_flight: &[InFlightAttemptBrief],
    start_seq: i64,
    advertiser_account_id: &str,
    spend_verifying_key: &VerifyingKey,
    now: DateTime<Utc>,
) -> ReconcileResult {
    let mut r_before_map: BTreeMap<(WatchEntityType, String), Vec<ObservedReceiptTransition>> =
        BTreeMap::new();
    let mut r_during_map: BTreeMap<(WatchEntityType, String), Vec<ObservedReceiptTransition>> =
        BTreeMap::new();
    for row in receipts {
        if let Some(ch) = extract_receipt_change(row, advertiser_account_id, spend_verifying_key) {
            let key = (ch.entity_type, ch.entity_id);
            let tr = ObservedReceiptTransition {
                outcome: ch.outcome,
                observed_before_cents: ch.observed_before_cents,
                new_cents: ch.new_cents,
                timestamp_utc: ch.timestamp_utc,
            };
            if ch.seq <= start_seq {
                r_before_map.entry(key).or_default().push(tr);
            } else {
                r_during_map.entry(key).or_default().push(tr);
            }
        }
    }

    let mut in_flight_map: BTreeMap<(WatchEntityType, String), Vec<i64>> = BTreeMap::new();
    for attempt in in_flight {
        if let Some((etype, eid, cents)) =
            extract_in_flight_change(attempt, advertiser_account_id, now)
        {
            in_flight_map.entry((etype, eid)).or_default().push(cents);
        }
    }

    let mut diffs = Vec::new();
    let mut next_baseline = live.clone();

    // 1. Campaigns
    let campaign_ids: BTreeSet<&String> =
        prev.campaigns.keys().chain(live.campaigns.keys()).collect();
    for cid in campaign_ids {
        match (prev.campaigns.get(cid), live.campaigns.get(cid)) {
            (None, Some(new_c)) => {
                diffs.push(RawDiff {
                    entity_type: WatchEntityType::Campaign,
                    entity_id: cid.clone(),
                    field: "existence".to_owned(),
                    old_value_json: None,
                    new_value_json: Some(canonical_json_str(new_c)),
                });
            }
            (Some(old_c), None) => {
                diffs.push(RawDiff {
                    entity_type: WatchEntityType::Campaign,
                    entity_id: cid.clone(),
                    field: "existence".to_owned(),
                    old_value_json: Some(canonical_json_str(old_c)),
                    new_value_json: None,
                });
            }
            (Some(old_c), Some(new_c)) => {
                if old_c.state != new_c.state {
                    diffs.push(RawDiff {
                        entity_type: WatchEntityType::Campaign,
                        entity_id: cid.clone(),
                        field: "state".to_owned(),
                        old_value_json: Some(canonical_json_str(&old_c.state)),
                        new_value_json: Some(canonical_json_str(&new_c.state)),
                    });
                }
                if old_c.bid_strategy != new_c.bid_strategy {
                    diffs.push(RawDiff {
                        entity_type: WatchEntityType::Campaign,
                        entity_id: cid.clone(),
                        field: "bid_strategy".to_owned(),
                        old_value_json: old_c.bid_strategy.as_ref().map(canonical_json_str),
                        new_value_json: new_c.bid_strategy.as_ref().map(canonical_json_str),
                    });
                }

                diff_adjustment_map(
                    cid,
                    "bid_adjustments.placement",
                    &old_c.bid_adjustments.placement,
                    &new_c.bid_adjustments.placement,
                    &mut diffs,
                );
                diff_adjustment_map(
                    cid,
                    "bid_adjustments.audience",
                    &old_c.bid_adjustments.audience,
                    &new_c.bid_adjustments.audience,
                    &mut diffs,
                );
                diff_adjustment_map(
                    cid,
                    "bid_adjustments.creative",
                    &old_c.bid_adjustments.creative,
                    &new_c.bid_adjustments.creative,
                    &mut diffs,
                );

                // Budgets: reconcile primary MONETARY/DAILY budget value against icy receipts/in-flight;
                // report any unexplained ruleValue, marketplaceSettings, or non-daily budget changes.
                let key = (WatchEntityType::Campaign, cid.clone());
                let r_before = r_before_map.get(&key).map(Vec::as_slice).unwrap_or(&[]);
                let r_during = r_during_map.get(&key).map(Vec::as_slice).unwrap_or(&[]);
                let inf = in_flight_map.get(&key).map(Vec::as_slice).unwrap_or(&[]);

                diff_campaign_budgets(
                    cid,
                    old_c,
                    new_c,
                    prev_captured_at_utc,
                    r_before,
                    r_during,
                    inf,
                    &mut diffs,
                    next_baseline.campaigns.get_mut(cid),
                );
            }
            (None, None) => {}
        }
    }

    // 2. Ad groups (icy never modifies ad groups; every change is an outside change)
    let ad_group_ids: BTreeSet<&String> =
        prev.ad_groups.keys().chain(live.ad_groups.keys()).collect();
    for agid in ad_group_ids {
        match (prev.ad_groups.get(agid), live.ad_groups.get(agid)) {
            (None, Some(new_ag)) => {
                diffs.push(RawDiff {
                    entity_type: WatchEntityType::AdGroup,
                    entity_id: agid.clone(),
                    field: "existence".to_owned(),
                    old_value_json: None,
                    new_value_json: Some(canonical_json_str(new_ag)),
                });
            }
            (Some(old_ag), None) => {
                diffs.push(RawDiff {
                    entity_type: WatchEntityType::AdGroup,
                    entity_id: agid.clone(),
                    field: "existence".to_owned(),
                    old_value_json: Some(canonical_json_str(old_ag)),
                    new_value_json: None,
                });
            }
            (Some(old_ag), Some(new_ag)) => {
                if old_ag.state != new_ag.state {
                    diffs.push(RawDiff {
                        entity_type: WatchEntityType::AdGroup,
                        entity_id: agid.clone(),
                        field: "state".to_owned(),
                        old_value_json: Some(canonical_json_str(&old_ag.state)),
                        new_value_json: Some(canonical_json_str(&new_ag.state)),
                    });
                }
                if old_ag.default_bid_cents != new_ag.default_bid_cents {
                    diffs.push(RawDiff {
                        entity_type: WatchEntityType::AdGroup,
                        entity_id: agid.clone(),
                        field: "default_bid".to_owned(),
                        old_value_json: old_ag.default_bid_cents.map(|c| c.to_string()),
                        new_value_json: new_ag.default_bid_cents.map(|c| c.to_string()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    // 3. Targets
    let target_ids: BTreeSet<&String> = prev.targets.keys().chain(live.targets.keys()).collect();
    for tid in target_ids {
        match (prev.targets.get(tid), live.targets.get(tid)) {
            (None, Some(new_t)) => {
                diffs.push(RawDiff {
                    entity_type: WatchEntityType::Target,
                    entity_id: tid.clone(),
                    field: "existence".to_owned(),
                    old_value_json: None,
                    new_value_json: Some(canonical_json_str(new_t)),
                });
            }
            (Some(old_t), None) => {
                diffs.push(RawDiff {
                    entity_type: WatchEntityType::Target,
                    entity_id: tid.clone(),
                    field: "existence".to_owned(),
                    old_value_json: Some(canonical_json_str(old_t)),
                    new_value_json: None,
                });
            }
            (Some(old_t), Some(new_t)) => {
                if old_t.state != new_t.state {
                    diffs.push(RawDiff {
                        entity_type: WatchEntityType::Target,
                        entity_id: tid.clone(),
                        field: "state".to_owned(),
                        old_value_json: Some(canonical_json_str(&old_t.state)),
                        new_value_json: Some(canonical_json_str(&new_t.state)),
                    });
                }

                let key = (WatchEntityType::Target, tid.clone());
                let r_before = r_before_map.get(&key).map(Vec::as_slice).unwrap_or(&[]);
                let r_during = r_during_map.get(&key).map(Vec::as_slice).unwrap_or(&[]);
                let inf = in_flight_map.get(&key).map(Vec::as_slice).unwrap_or(&[]);

                let rec = reconcile_icy_mutable_amount(
                    old_t.bid_cents,
                    new_t.bid_cents,
                    prev_captured_at_utc,
                    r_before,
                    r_during,
                    inf,
                );
                for (old_exp, obs_new) in rec.intermediate_outside_changes {
                    diffs.push(RawDiff {
                        entity_type: WatchEntityType::Target,
                        entity_id: tid.clone(),
                        field: "bid".to_owned(),
                        old_value_json: old_exp.map(|c| c.to_string()),
                        new_value_json: Some(obs_new.to_string()),
                    });
                }
                match rec.final_outcome {
                    FieldReconcile::Explained => {}
                    FieldReconcile::ExplainedByInFlight { keep_baseline } => {
                        if let Some(target_base) = next_baseline.targets.get_mut(tid) {
                            target_base.bid_cents = keep_baseline;
                        }
                    }
                    FieldReconcile::Unexplained { expected_old } => {
                        diffs.push(RawDiff {
                            entity_type: WatchEntityType::Target,
                            entity_id: tid.clone(),
                            field: "bid".to_owned(),
                            old_value_json: expected_old.map(|c| c.to_string()),
                            new_value_json: new_t.bid_cents.map(|c| c.to_string()),
                        });
                    }
                }
            }
            (None, None) => {}
        }
    }

    ReconcileResult {
        diffs,
        next_baseline,
    }
}

fn diff_adjustment_map(
    campaign_id: &str,
    prefix: &str,
    old_map: &BTreeMap<String, i64>,
    new_map: &BTreeMap<String, i64>,
    diffs: &mut Vec<RawDiff>,
) {
    let keys: BTreeSet<&String> = old_map.keys().chain(new_map.keys()).collect();
    for k in keys {
        let old_v = old_map.get(k).copied();
        let new_v = new_map.get(k).copied();
        if old_v != new_v {
            diffs.push(RawDiff {
                entity_type: WatchEntityType::Campaign,
                entity_id: campaign_id.to_owned(),
                field: format!("{prefix}.{k}"),
                old_value_json: old_v.map(|v| v.to_string()),
                new_value_json: new_v.map(|v| v.to_string()),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_campaign_budgets(
    campaign_id: &str,
    old_c: &CampaignSnapshot,
    new_c: &CampaignSnapshot,
    prev_captured_at_utc: &str,
    r_before: &[ObservedReceiptTransition],
    r_during: &[ObservedReceiptTransition],
    in_flight_targets: &[i64],
    diffs: &mut Vec<RawDiff>,
    next_baseline_campaign: Option<&mut CampaignSnapshot>,
) {
    let old_daily = old_c.primary_daily_budget();
    let new_daily = new_c.primary_daily_budget();

    if old_daily.is_some() || new_daily.is_some() {
        let old_val = old_daily.and_then(|b| b.value_cents);
        let new_val = new_daily.and_then(|b| b.value_cents);
        let rec = reconcile_icy_mutable_amount(
            old_val,
            new_val,
            prev_captured_at_utc,
            r_before,
            r_during,
            in_flight_targets,
        );
        for (old_exp, obs_new) in rec.intermediate_outside_changes {
            diffs.push(RawDiff {
                entity_type: WatchEntityType::Campaign,
                entity_id: campaign_id.to_owned(),
                field: "budget".to_owned(),
                old_value_json: old_exp.map(|c| c.to_string()),
                new_value_json: Some(obs_new.to_string()),
            });
        }
        match rec.final_outcome {
            FieldReconcile::Explained => {}
            FieldReconcile::ExplainedByInFlight { keep_baseline } => {
                if let Some(camp) = next_baseline_campaign
                    && let Some(b) = camp.budgets.iter_mut().find(|b| {
                        b.budget_type == "MONETARY" && b.recurrence_time_period == "DAILY"
                    })
                {
                    b.value_cents = keep_baseline;
                }
            }
            FieldReconcile::Unexplained { expected_old } => {
                diffs.push(RawDiff {
                    entity_type: WatchEntityType::Campaign,
                    entity_id: campaign_id.to_owned(),
                    field: "budget".to_owned(),
                    old_value_json: expected_old.map(|c| c.to_string()),
                    new_value_json: new_val.map(|c| c.to_string()),
                });
            }
        }

        let old_rule = old_daily.and_then(|b| b.rule_value_cents);
        let new_rule = new_daily.and_then(|b| b.rule_value_cents);
        if old_rule != new_rule {
            diffs.push(RawDiff {
                entity_type: WatchEntityType::Campaign,
                entity_id: campaign_id.to_owned(),
                field: "budget_rule_value".to_owned(),
                old_value_json: old_rule.map(|c| c.to_string()),
                new_value_json: new_rule.map(|c| c.to_string()),
            });
        }

        let old_ms = old_daily.map(|b| &b.marketplace_budgets);
        let new_ms = new_daily.map(|b| &b.marketplace_budgets);
        let ms_changed = match (old_ms, new_ms) {
            (Some(a), Some(b)) => a != b,
            (Some(a), None) => !a.is_empty(),
            (None, Some(b)) => !b.is_empty(),
            (None, None) => false,
        };
        if ms_changed {
            diffs.push(RawDiff {
                entity_type: WatchEntityType::Campaign,
                entity_id: campaign_id.to_owned(),
                field: "budget_marketplace_settings".to_owned(),
                old_value_json: old_ms.filter(|m| !m.is_empty()).map(canonical_json_str),
                new_value_json: new_ms.filter(|m| !m.is_empty()).map(canonical_json_str),
            });
        }
    }

    // Any non-primary-daily budgets (e.g. LIFETIME / MONTHLY / duplicate daily).
    fn other_budgets(c: &CampaignSnapshot) -> Vec<&CampaignBudgetSnapshot> {
        let primary = c.primary_daily_budget();
        c.budgets
            .iter()
            .filter(|b| !primary.is_some_and(|p| std::ptr::eq(*b, p)))
            .collect()
    }
    let old_other = other_budgets(old_c);
    let new_other = other_budgets(new_c);
    if old_other != new_other {
        diffs.push(RawDiff {
            entity_type: WatchEntityType::Campaign,
            entity_id: campaign_id.to_owned(),
            field: "other_budgets".to_owned(),
            old_value_json: (!old_other.is_empty()).then(|| canonical_json_str(&old_other)),
            new_value_json: (!new_other.is_empty()).then(|| canonical_json_str(&new_other)),
        });
    }
}

fn build_sealed_picture_row(
    seal_key: &WatchSealKey,
    account_handle: &str,
    profile_id: &str,
    captured_at_utc: &str,
    watermark_receipt_seq: i64,
    picture: &AccountWatchPicture,
) -> LocalResult<WatchPictureRow> {
    let jcs_bytes = canonical_jcs_bytes(picture)
        .map_err(|e| LocalError::Gateway(format!("failed to canonicalize watch picture: {e}")))?;
    let picture_json = String::from_utf8(jcs_bytes)
        .map_err(|e| LocalError::Gateway(format!("watch picture JCS is not UTF-8: {e}")))?;
    let picture_sha256 = sha256_hex(picture_json.as_bytes());

    let mut row = WatchPictureRow {
        account_handle: account_handle.to_owned(),
        profile_id: profile_id.to_owned(),
        picture_id: Uuid::now_v7().to_string(),
        captured_at_utc: captured_at_utc.to_owned(),
        watermark_receipt_seq,
        picture_sha256,
        picture_json,
        seal: String::new(),
    };
    row.seal = seal_key.seal_picture(&row);
    Ok(row)
}

fn canonical_json_str<T: Serialize>(value: &T) -> String {
    canonical_jcs_bytes(value)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| serde_json::to_string(value).unwrap_or_else(|_| "null".to_owned()))
}

fn format_utc(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn is_money_field(field: &str) -> bool {
    matches!(
        field,
        "budget" | "budget_rule_value" | "default_bid" | "bid"
    )
}

fn format_cents_human(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.unsigned_abs();
    format!("{sign}${}.{:02}", abs / 100, abs % 100)
}

fn format_field_value(field: &str, raw_json: Option<&str>) -> String {
    let Some(raw) = raw_json else {
        return "<absent>".to_owned();
    };
    if is_money_field(field)
        && let Ok(cents) = raw.parse::<i64>()
    {
        return format_cents_human(cents);
    }
    if field.starts_with("bid_adjustments.")
        && let Ok(pct) = raw.parse::<i64>()
    {
        return format!("{pct}%");
    }
    if let Ok(Value::String(s)) = serde_json::from_str::<Value>(raw) {
        return s;
    }
    raw.to_owned()
}

fn finding_row_to_view(row: &OutsideChangeRow, seal_valid: bool) -> OutsideChangeView {
    let what = format!("{} {} {}", row.entity_type, row.entity_id, row.field);
    OutsideChangeView {
        finding_id: row.finding_id.clone(),
        account_handle: row.account_handle.clone(),
        profile_id: row.profile_id.clone(),
        entity_type: row.entity_type.as_str().to_owned(),
        entity_id: row.entity_id.clone(),
        field: row.field.clone(),
        what,
        old_value: format_field_value(&row.field, row.old_value_json.as_deref()),
        new_value: format_field_value(&row.field, row.new_value_json.as_deref()),
        old_value_json: row.old_value_json.clone(),
        new_value_json: row.new_value_json.clone(),
        seen_at_utc: row.seen_at_utc.clone(),
        baseline_captured_at_utc: row.baseline_captured_at_utc.clone(),
        seal_valid,
    }
}

fn format_outside_changes_alert(
    account_handle: &str,
    profile_id: &str,
    findings: &[OutsideChangeRow],
) -> String {
    let mut lines = Vec::with_capacity(findings.len() + 2);
    lines.push(format!(
        "icy Amazon Ads: {} outside change(s) detected on account '{}' (profile {})",
        findings.len(),
        account_handle,
        profile_id
    ));
    for row in findings {
        let old_val = format_field_value(&row.field, row.old_value_json.as_deref());
        let new_val = format_field_value(&row.field, row.new_value_json.as_deref());
        lines.push(format!(
            "- {} {} {}: {} -> {} (seen {})",
            row.entity_type, row.entity_id, row.field, old_val, new_val, row.seen_at_utc
        ));
    }
    lines.push("Read-only report: icy made no changes to Amazon Ads.".to_owned());
    lines.join("\n")
}

/// Helper building an example JSON payload for tests and diagnostics without leaking secrets.
#[must_use]
pub fn outside_copy_status_json(configured: bool) -> Value {
    json!({
        "outside_copy_configured": configured,
        "notice": if configured {
            "Outside copy of spend receipts is configured ([receipts])."
        } else {
            "No outside copy of spend receipts is set up ([receipts] is not configured in icy.toml)."
        }
    })
}
