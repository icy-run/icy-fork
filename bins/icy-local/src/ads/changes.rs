//! Two-person and 24-hour timelock governance for Amazon Ads security keys, policy loosening,
//! sealed `icy.toml` configuration baselines, alert dispatching, and TCP `Host` validation.
//!
//! Security model (honest threat boundary):
//! - A **person** is an `approver_id`. Multiple hardware keys enrolled under the same
//!   `approver_id` still count as ONE person.
//! - Adding a key (after first setup), removing a key, and loosening Cedar policies or
//!   `icy.toml` limits/lists require proofs from two different active people signing the exact
//!   same proposal hash, each with its own fresh single-use 32-byte server nonce.
//! - When only one person is enrolled, their key starts the change, an alert goes out at once,
//!   and after 24 hours they confirm with their key again (the wait survives restarts and lapses
//!   7 days after it becomes confirmable). Anyone enrolled, or the admin password, can cancel.
//! - When two or more people are enrolled, removing a key may still use the 24-hour wait (so a
//!   lost key does not cause permanent lockout); adding a key and loosening rules may NOT.
//! - The distinct active people count and all external HMAC seals are re-checked inside the
//!   `BEGIN IMMEDIATE` transaction that applies the change.
//! - Someone with full control of this computer can still replace `icy`, its keys, or its clock.
//!   This stops one person at the Ads page or with one security key, not the machine's owner.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use axum::http::{HeaderMap, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use hmac::{Hmac, KeyInit, Mac};
use icy_config::AmazonAdsConfig;
use icy_guard::{
    DEFAULT_NONCE_TTL_SECS, FIDO2_RP_ID, Fido2AssertionRecord, Fido2CredentialRecord, PolicyTier,
    PolicyTierVerifier, canonical_jcs_bytes, sha256_32, sha256_hex,
};
use icy_store_sqlite::SqliteStore;
use icy_store_sqlite::ads_changes::{
    ApplyGovernanceOutcome, CancelGovernanceOutcome, ChangeNoncePurpose, ChangeNonceRow,
    ConfigBaselineRow, ConfirmGovernanceMeta, GovernanceApplyEffect, GovernanceApprovalMode,
    GovernanceChangeKind, GovernanceChangeRow, GovernanceChangeStatus, PendingKeyCandidateRow,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;
use webauthn_rs::prelude::RegisterPublicKeyCredential;
use zeroize::Zeroizing;

use crate::ads::config_limits::{
    ConfigLooseningDiff, canonical_config_snapshot, reconcile_amazon_ads_config,
};
use crate::ads::context::FileRetailContextSource;
use crate::ads::control::{ActiveAdsPolicyBundle, AdsPolicyManager, PolicyProofRecord};
use crate::ads::passkey::{
    BrowserAssertionOptions, CredentialSealKey, EnrolmentStartResponse, HardwareAssertionProof,
    PasskeyManager, PasskeyStore, SecurityKeyTrustConfig, VerifiedHardwareApproval,
};
use crate::keys::DeviceKeyPair;

/// Waiting period before a solo-person or lost-key timelock proposal can be confirmed (24 hours).
pub const TIMELOCK_WAIT_SECS: i64 = 24 * 3_600;

/// Window after `confirm_after_utc` before a timelock proposal lapses (7 days).
pub const TIMELOCK_LAPSE_AFTER_CONFIRMABLE_SECS: i64 = 7 * 24 * 3_600;

/// Lifetime for an unconfirmed two-person proposal (7 days).
pub const TWO_PEOPLE_PROPOSAL_TTL_SECS: i64 = 7 * 24 * 3_600;

/// Lifetime for an attested candidate key awaiting Proposal Proof #1 (15 minutes).
pub const KEY_CANDIDATE_TTL_SECS: i64 = 15 * 60;

/// Maximum attestation CA file size hashed for baseline drift detection (1 MiB).
const MAX_CA_HASH_BYTES: usize = 1024 * 1024;

/// Domain prefix for hashing canonical governance proposal payloads.
pub const DOMAIN_ADS_CHANGE_PROPOSAL: &[u8] = b"icy.v1.ads_change_proposal\0";

/// Domain prefix for hardware FIDO2 signatures approving (proposing or confirming) a change.
pub const DOMAIN_ADS_CHANGE_APPROVE: &[u8] = b"icy.v1.ads_change_approve\0";

/// Domain prefix for hardware FIDO2 signatures cancelling a pending governance change.
pub const DOMAIN_ADS_CHANGE_CANCEL: &[u8] = b"icy.v1.ads_change_cancel\0";

/// Domain prefix for deriving the external HMAC sealing key for governance rows.
const DOMAIN_GOVERNANCE_SEAL_KEY: &[u8] = b"icy.v1.ads_governance_seal_key\0";

const SEAL_TAG_CHANGE: &[u8] = b"icy.v1.ads_governance_change_seal\0";
const SEAL_TAG_CANDIDATE: &[u8] = b"icy.v1.ads_key_candidate_seal\0";
const SEAL_TAG_CONFIG_BASELINE: &[u8] = b"icy.v1.ads_config_baseline_seal\0";

pub(crate) const NO_ALERT_CHANNEL_WARNING: &str = "No alert channel (Slack, Telegram, or Discord) is set up; no alert could be sent. The 24-hour wait is still active and shown on the Ads page and in the log.";

// ---------------------------------------------------------------------------
// Item H: Strict TCP Host header validation for `/ads` and `/v1/ads/*`
// ---------------------------------------------------------------------------

/// Error returned when an inbound TCP request to `/ads` or `/v1/ads/*` violates Item H's `Host`
/// header check (`localhost`, `127.0.0.1`, or `[::1]` with the exact bound port).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum HostCheckError {
    /// No `Host` header was sent on a TCP request.
    #[error("missing Host header on TCP request to Amazon Ads route")]
    MissingHost,
    /// Multiple `Host` headers were sent (potential request smuggling).
    #[error("multiple Host headers are not permitted")]
    MultipleHostHeaders,
    /// `Host` header was not valid ASCII/UTF-8.
    #[error("malformed Host header encoding")]
    InvalidEncoding,
    /// `Host` header did not match `localhost:<port>`, `127.0.0.1:<port>`, or `[::1]:<port>`.
    #[error(
        "forbidden Host header '{host}': TCP requests to Amazon Ads routes must use localhost:{bound_port}, 127.0.0.1:{bound_port}, or [::1]:{bound_port}"
    )]
    ForbiddenHost {
        /// Sanitized offending host text (bounded length).
        host: String,
        /// Exact bound TCP port required.
        bound_port: u16,
    },
}

/// Validates every `Host` header on a TCP request to `/ads` or `/v1/ads/*` against `bound_port`.
///
/// Accepts ONLY a single `Host` header equal to:
/// - `localhost:<bound_port>` (case-insensitive hostname)
/// - `127.0.0.1:<bound_port>`
/// - `[::1]:<bound_port>`
///
/// Rejects missing `Host`, duplicate `Host`, wrong port, missing port, leading-zero ports,
/// trailing dots (`localhost.`), obfuscated loopback IPs (`2130706433`, `127.0.0.2`), non-compact
/// IPv6 literals, subdomains (`evil.localhost`), evil suffixes (`localhost.evil.com`), userinfo,
/// whitespace, and control characters.
pub fn validate_ads_tcp_host_headers(
    headers: &HeaderMap,
    bound_port: u16,
) -> Result<(), HostCheckError> {
    let mut values = headers.get_all(header::HOST).iter();
    let Some(first) = values.next() else {
        return Err(HostCheckError::MissingHost);
    };
    if values.next().is_some() {
        return Err(HostCheckError::MultipleHostHeaders);
    }
    let raw = first
        .to_str()
        .map_err(|_| HostCheckError::InvalidEncoding)?;
    validate_ads_tcp_host_value(raw, bound_port)
}

/// Validates BOTH the `Host` header AND any absolute-form request URI authority on a TCP request
/// to `/ads` or `/v1/ads/*` against `bound_port`.
pub fn validate_ads_tcp_request_host(
    headers: &HeaderMap,
    uri: &axum::http::Uri,
    bound_port: u16,
) -> Result<(), HostCheckError> {
    validate_ads_tcp_host_headers(headers, bound_port)?;
    if let Some(authority) = uri.authority() {
        let auth_str = authority.as_str();
        validate_ads_tcp_host_value(auth_str, bound_port)?;
        let host_raw = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .ok_or(HostCheckError::MissingHost)?;
        if !auth_str.eq_ignore_ascii_case(host_raw) {
            return Err(HostCheckError::ForbiddenHost {
                host: auth_str.chars().take(64).collect(),
                bound_port,
            });
        }
    }
    Ok(())
}

/// Validates one raw `Host` header string against `bound_port`.
pub fn validate_ads_tcp_host_value(raw: &str, bound_port: u16) -> Result<(), HostCheckError> {
    let bad = || HostCheckError::ForbiddenHost {
        host: raw.chars().take(64).collect(),
        bound_port,
    };

    if bound_port == 0
        || raw.is_empty()
        || raw.len() > 128
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '@' || c == '\\')
    {
        return Err(bad());
    }

    let (host, port_str) = if let Some(rest) = raw.strip_prefix("[::1]") {
        let Some(p) = rest.strip_prefix(':') else {
            return Err(bad());
        };
        ("[::1]", p)
    } else if raw.starts_with('[') {
        return Err(bad());
    } else {
        let Some((h, p)) = raw.split_once(':') else {
            return Err(bad());
        };
        (h, p)
    };

    let host_ok = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
    if !host_ok {
        return Err(bad());
    }

    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(bad());
    }
    let parsed_port: u16 = port_str.parse().map_err(|_| bad())?;
    if parsed_port != bound_port {
        return Err(bad());
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Proposal payloads & canonical signing digests
// ---------------------------------------------------------------------------

/// Exact canonical proposal payload hashed and signed by both hardware proofs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GovernanceProposalPayload {
    /// Adding an attested hardware security key for `approver_id`.
    KeyEnroll {
        /// Target enrolled approver ID.
        approver_id: String,
        /// Exact attested credential ID (base64url, no pad).
        credential_id_b64url: String,
        /// Verified authenticator AAGUID.
        aaguid: String,
        /// Uncompressed SEC1 P-256 public key in lowercase hex.
        p256_pubkey_sec1_hex: String,
    },
    /// Permanently revoking an active hardware security key.
    KeyRevoke {
        /// Credential ID to revoke.
        credential_id_b64url: String,
        /// Enrolled approver ID owning that key.
        target_approver_id: String,
    },
    /// Replacing a Cedar policy tier (passes all fixed `cvc5` safety invariants).
    PolicyReload {
        /// Target policy tier (`"auto"` or `"stage"`).
        tier: PolicyTier,
        /// Lowercase hex SHA-256 of the exact replacement Cedar policy source text.
        policy_src_sha256: String,
    },
    /// Accepting looser (or recovering missing/damaged) `[amazon_ads]` settings from `icy.toml`.
    ConfigAccept {
        /// Lowercase hex SHA-256 of canonical RFC 8785 JCS of the candidate `[amazon_ads]` config.
        config_snapshot_sha256: String,
        /// Optional lowercase hex SHA-256 of `security_keys.attestation_ca_file` contents.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attestation_ca_sha256: Option<String>,
    },
}

impl GovernanceProposalPayload {
    /// Returns the corresponding [`GovernanceChangeKind`].
    #[must_use]
    pub const fn kind(&self) -> GovernanceChangeKind {
        match self {
            Self::KeyEnroll { .. } => GovernanceChangeKind::KeyEnroll,
            Self::KeyRevoke { .. } => GovernanceChangeKind::KeyRevoke,
            Self::PolicyReload { .. } => GovernanceChangeKind::PolicyReload,
            Self::ConfigAccept { .. } => GovernanceChangeKind::ConfigAccept,
        }
    }
}

/// Serializes `payload` via RFC 8785 JCS and computes the domain-separated 32-byte proposal hash:
/// `SHA-256("icy.v1.ads_change_proposal\0" || JCS(payload))`.
pub fn compute_proposal_jcs_and_hash(
    payload: &GovernanceProposalPayload,
) -> Result<(String, String, [u8; 32]), GovernanceError> {
    let jcs_bytes = canonical_jcs_bytes(payload)
        .map_err(|e| GovernanceError::Internal(format!("JCS proposal encode failed: {e}")))?;
    let jcs = String::from_utf8(jcs_bytes.clone())
        .map_err(|e| GovernanceError::Internal(format!("proposal JCS not UTF-8: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_ADS_CHANGE_PROPOSAL);
    hasher.update(&jcs_bytes);
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((jcs, hex::encode(digest), digest))
}

/// Builds the domain-separated signing preimage for proposing or confirming a governance change:
/// `"icy.v1.ads_change_approve\0" || proposal_hash_bytes || nonce_bytes`.
#[must_use]
pub fn change_approve_signing_preimage(
    proposal_hash_32: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ADS_CHANGE_APPROVE.len() + 64);
    buf.extend_from_slice(DOMAIN_ADS_CHANGE_APPROVE);
    buf.extend_from_slice(proposal_hash_32);
    buf.extend_from_slice(nonce_bytes);
    buf
}

/// Computes the 32-byte digest signed by hardware FIDO2 keys to propose or confirm a change.
#[must_use]
pub fn compute_change_approve_signing_digest(
    proposal_hash_32: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> [u8; 32] {
    sha256_32(&change_approve_signing_preimage(
        proposal_hash_32,
        nonce_bytes,
    ))
}

/// Builds the domain-separated signing preimage for cancelling a pending governance change:
/// `"icy.v1.ads_change_cancel\0" || change_id || "\0" || proposal_hash_bytes || nonce_bytes`.
#[must_use]
pub fn change_cancel_signing_preimage(
    change_id: &str,
    proposal_hash_32: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ADS_CHANGE_CANCEL.len() + change_id.len() + 1 + 64);
    buf.extend_from_slice(DOMAIN_ADS_CHANGE_CANCEL);
    buf.extend_from_slice(change_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(proposal_hash_32);
    buf.extend_from_slice(nonce_bytes);
    buf
}

/// Computes the 32-byte digest signed by hardware FIDO2 keys to cancel a pending change.
#[must_use]
pub fn compute_change_cancel_signing_digest(
    change_id: &str,
    proposal_hash_32: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> [u8; 32] {
    sha256_32(&change_cancel_signing_preimage(
        change_id,
        proposal_hash_32,
        nonce_bytes,
    ))
}

// ---------------------------------------------------------------------------
// Out-of-database HMAC sealer for governance changes, candidates, & config baseline
// ---------------------------------------------------------------------------

/// External device-key HMAC-SHA256 sealer protecting `ads_governance_changes`,
/// `ads_pending_key_candidates`, and `ads_config_baseline` rows against SQLite tampering.
#[derive(Clone)]
pub struct GovernanceSealer {
    key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for GovernanceSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GovernanceSealer(<REDACTED>)")
    }
}

impl GovernanceSealer {
    /// Derives the governance sealing key from the local `0600` [`DeviceKeyPair`] outside `icy.db`.
    #[must_use]
    pub fn from_device_key(device: &DeviceKeyPair) -> Self {
        let derived = hmac_sha256_32(&device.signing_key().to_bytes(), DOMAIN_GOVERNANCE_SEAL_KEY);
        Self {
            key: Zeroizing::new(derived),
        }
    }

    /// Creates a sealer from explicit 32-byte key material (for tests).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(bytes),
        }
    }

    /// Computes the lowercase hex HMAC-SHA256 seal covering all immutable fields of a governance
    /// change row (including `approval_mode`, `confirm_after_utc`, `expires_at_utc`,
    /// `proposal_hash_hex`, `apply_payload_json`, and initiator fields).
    #[must_use]
    pub fn seal_change(&self, row: &GovernanceChangeRow) -> String {
        let mut h = Sha256::new();
        h.update(SEAL_TAG_CHANGE);
        len_prefix(&mut h, row.change_id.as_bytes());
        len_prefix(&mut h, row.kind.as_str().as_bytes());
        len_prefix(&mut h, row.approval_mode.as_str().as_bytes());
        len_prefix(&mut h, row.proposal_payload_jcs.as_bytes());
        len_prefix(&mut h, row.proposal_hash_hex.as_bytes());
        opt_len_prefix(&mut h, row.apply_payload_json.as_deref());
        len_prefix(&mut h, row.initiator_approver_id.as_bytes());
        len_prefix(&mut h, row.initiator_cred_id.as_bytes());
        len_prefix(&mut h, row.initiator_proof_json.as_bytes());
        h.update(row.initiator_people_count.to_be_bytes());
        opt_len_prefix(&mut h, row.confirm_after_utc.as_deref());
        len_prefix(&mut h, row.expires_at_utc.as_bytes());
        len_prefix(&mut h, row.created_at_utc.as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        hex::encode(hmac_sha256_32(&self.key, &digest))
    }

    /// Constant-time check that `row.seal` matches [`Self::seal_change`].
    #[must_use]
    pub fn verify_change_seal(&self, row: &GovernanceChangeRow) -> bool {
        verify_hex_hmac(&row.seal, &self.seal_change(row))
    }

    /// Computes the lowercase hex HMAC-SHA256 seal covering a pending attested key candidate.
    #[must_use]
    pub fn seal_candidate(&self, row: &PendingKeyCandidateRow) -> String {
        let mut h = Sha256::new();
        h.update(SEAL_TAG_CANDIDATE);
        len_prefix(&mut h, row.candidate_id.as_bytes());
        len_prefix(&mut h, row.credential_id_b64url.as_bytes());
        len_prefix(&mut h, row.approver_id.as_bytes());
        len_prefix(&mut h, row.aaguid.as_bytes());
        len_prefix(&mut h, row.p256_pubkey_sec1_hex.as_bytes());
        len_prefix(&mut h, row.credential_record_json.as_bytes());
        len_prefix(&mut h, row.proposal_hash_hex.as_bytes());
        len_prefix(&mut h, row.created_at_utc.as_bytes());
        len_prefix(&mut h, row.expires_at_utc.as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        hex::encode(hmac_sha256_32(&self.key, &digest))
    }

    /// Constant-time check that `row.seal` matches [`Self::seal_candidate`].
    #[must_use]
    pub fn verify_candidate_seal(&self, row: &PendingKeyCandidateRow) -> bool {
        verify_hex_hmac(&row.seal, &self.seal_candidate(row))
    }

    /// Computes the lowercase hex HMAC-SHA256 seal covering the singleton `ads_config_baseline` row.
    #[must_use]
    pub fn seal_config_baseline(&self, row: &ConfigBaselineRow) -> String {
        let mut h = Sha256::new();
        h.update(SEAL_TAG_CONFIG_BASELINE);
        len_prefix(&mut h, row.config_snapshot_jcs.as_bytes());
        len_prefix(&mut h, row.config_snapshot_sha256.as_bytes());
        opt_len_prefix(&mut h, row.attestation_ca_sha256.as_deref());
        len_prefix(&mut h, row.accepted_at_utc.as_bytes());
        len_prefix(&mut h, row.accepted_by.as_bytes());
        opt_len_prefix(&mut h, row.change_id.as_deref());
        let digest: [u8; 32] = h.finalize().into();
        hex::encode(hmac_sha256_32(&self.key, &digest))
    }

    /// Constant-time check that `row.seal` matches [`Self::seal_config_baseline`].
    #[must_use]
    pub fn verify_config_baseline_seal(&self, row: &ConfigBaselineRow) -> bool {
        verify_hex_hmac(&row.seal, &self.seal_config_baseline(row))
    }
}

// ---------------------------------------------------------------------------
// Alert channel abstraction for 24-hour timelock notifications
// ---------------------------------------------------------------------------

/// Delivery outcome recorded when a 24-hour timelock alert is dispatched.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdsAlertDelivery {
    /// Configured external alert channel names (e.g. `["slack", "telegram"]`).
    #[serde(default)]
    pub configured_channels: Vec<String>,
    /// Channels that accepted the alert message.
    #[serde(default)]
    pub delivered_channels: Vec<String>,
    /// Channels where alert delivery failed (secret-free summaries).
    #[serde(default)]
    pub failed_channels: Vec<String>,
    /// Plain-language warning when no alert channel is set up or no alert could be sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Sink used to broadcast immediate security alerts (e.g. Slack, Telegram, Discord) whenever a
/// 24-hour solo-person or lost-key governance change starts.
#[async_trait]
pub trait AdsAlertSink: Send + Sync {
    /// Returns the list of configured alert channel names (empty if none configured).
    fn configured_channels(&self) -> Vec<String>;

    /// Attempts to send a plain-text security alert to all configured channels.
    ///
    /// Must never fail the wait creation itself; returns per-channel status and a plain warning
    /// if no alert could be sent.
    async fn send_alert(&self, title: &str, body: &str) -> AdsAlertDelivery;
}

/// Default alert sink used when no Slack, Telegram, or Discord channel is configured.
///
/// Logs plainly that no alert could be sent while still letting the 24-hour wait proceed.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopAdsAlertSink;

#[async_trait]
impl AdsAlertSink for NoopAdsAlertSink {
    fn configured_channels(&self) -> Vec<String> {
        Vec::new()
    }

    async fn send_alert(&self, title: &str, body: &str) -> AdsAlertDelivery {
        tracing::warn!(
            %title,
            %body,
            "{NO_ALERT_CHANNEL_WARNING}"
        );
        AdsAlertDelivery {
            configured_channels: Vec::new(),
            delivered_channels: Vec::new(),
            failed_channels: Vec::new(),
            warning: Some(NO_ALERT_CHANNEL_WARNING.to_owned()),
        }
    }
}

// ---------------------------------------------------------------------------
// Sealed `icy.toml` config baseline status & startup reconciliation
// ---------------------------------------------------------------------------

/// High-level state of the sealed `[amazon_ads]` `icy.toml` baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigBaselineHealth {
    /// Sealed baseline exists, verified, and matches (or was just tightened to) `icy.toml`.
    Sealed,
    /// `icy.toml` loosened one or more settings; stricter clamped values are active until accepted.
    ClampedLooser,
    /// Sealed baseline is missing or failed integrity/seal verification while hardware keys are
    /// enrolled; all budget and bid increases are refused until accepted again.
    MissingOrDamaged,
}

/// Public, secret-free summary of the `[amazon_ads]` config baseline shown on `/ads` and
/// `/v1/ads/changes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigBaselineStatus {
    /// Health state (`sealed`, `clamped_looser`, `missing_or_damaged`).
    pub health: ConfigBaselineHealth,
    /// Whether all budget and bid increases are currently refused until config acceptance.
    pub refuse_increases: bool,
    /// Whether new hardware key enrolments are currently blocked due to unaccepted `security_keys`
    /// or CA changes.
    pub disable_new_enrolments: bool,
    /// Human-readable status explanation (when clamped or missing/damaged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Specific loosening differences held back until accepted.
    #[serde(default)]
    pub loosening_diffs: Vec<ConfigLooseningDiff>,
    /// Settings where tightening was applied immediately at startup.
    #[serde(default)]
    pub tightened_paths: Vec<String>,
    /// Canonical JCS SHA-256 of the currently loaded `icy.toml` `[amazon_ads]` config.
    pub candidate_snapshot_sha256: String,
    /// Optional SHA-256 of `security_keys.attestation_ca_file` contents on disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_attestation_ca_sha256: Option<String>,
    /// Precomputed `proposal_hash_hex` for proposing `ConfigAccept` for the loaded `icy.toml`.
    pub candidate_proposal_hash_hex: String,
    /// Timestamp of last accepted baseline, if valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at_utc: Option<String>,
    /// Actor summary of last accepted baseline, if valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_by: Option<String>,
}

/// Computes the SHA-256 hex digest of `security_keys.attestation_ca_file` when configured and
/// readable as a regular non-symlink file (<= 1 MiB).
#[must_use]
pub fn compute_attestation_ca_sha256(cfg: &AmazonAdsConfig) -> Option<String> {
    let path = &cfg.security_keys.as_ref()?.attestation_ca_file;
    read_regular_file_sha256(path)
}

fn read_regular_file_sha256(path: &Path) -> Option<String> {
    let lstat = fs::symlink_metadata(path).ok()?;
    if lstat.file_type().is_symlink()
        || !lstat.file_type().is_file()
        || lstat.len() > MAX_CA_HASH_BYTES as u64
    {
        return None;
    }
    let file = File::open(path).ok()?;
    let fstat = file.metadata().ok()?;
    if !fstat.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
        return None;
    }
    let mut buf = Vec::new();
    file.take((MAX_CA_HASH_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_CA_HASH_BYTES {
        return None;
    }
    Some(sha256_hex(&buf))
}

/// Reconciles `configured` (`icy.toml`) against `ads_config_baseline` at startup.
///
/// - When zero active hardware keys are enrolled (first setup): accepts `configured` as-is and
///   atomically seals it into `ads_config_baseline`.
/// - When active hardware keys are enrolled and the sealed copy is missing or damaged: keeps
///   running with `refuse_increases = true` until accepted via two-person / 24-hour governance.
/// - When active hardware keys are enrolled and the sealed copy is valid:
///   - Equal -> active as-is.
///   - Pure tightening -> applies immediately and updates the sealed baseline to the tighter copy.
///   - Looser anywhere -> clamps every loosened field/list to the stricter value (while applying
///     any tightenings immediately) and reports all loosening diffs until accepted.
pub async fn startup_reconcile_config_baseline(
    store: &SqliteStore,
    sealer: &GovernanceSealer,
    configured: &AmazonAdsConfig,
    now: DateTime<Utc>,
) -> Result<(AmazonAdsConfig, ConfigBaselineStatus), GovernanceError> {
    let (cand_jcs, cand_sha) =
        canonical_config_snapshot(configured).map_err(GovernanceError::Internal)?;
    let cand_ca_sha = compute_attestation_ca_sha256(configured);
    let (_, cand_proposal_hash, _) =
        compute_proposal_jcs_and_hash(&GovernanceProposalPayload::ConfigAccept {
            config_snapshot_sha256: cand_sha.clone(),
            attestation_ca_sha256: cand_ca_sha.clone(),
        })?;
    let now_str = format_utc(now);

    let active_keys = store
        .count_active_fido2_credentials()
        .await
        .map_err(|e| GovernanceError::Storage(e.to_string()))?;

    if active_keys == 0 {
        let mut row = ConfigBaselineRow {
            config_snapshot_jcs: cand_jcs.clone(),
            config_snapshot_sha256: cand_sha.clone(),
            attestation_ca_sha256: cand_ca_sha.clone(),
            accepted_at_utc: now_str.clone(),
            accepted_by: "first_setup".to_owned(),
            change_id: None,
            seal: String::new(),
        };
        row.seal = sealer.seal_config_baseline(&row);

        let accepted_as_first_setup = store
            .upsert_ads_config_baseline_if_no_active_keys(&row)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?;
        if accepted_as_first_setup {
            return Ok((
                configured.clone(),
                ConfigBaselineStatus {
                    health: ConfigBaselineHealth::Sealed,
                    refuse_increases: false,
                    disable_new_enrolments: false,
                    reason: None,
                    loosening_diffs: Vec::new(),
                    tightened_paths: Vec::new(),
                    candidate_snapshot_sha256: cand_sha,
                    candidate_attestation_ca_sha256: cand_ca_sha,
                    candidate_proposal_hash_hex: cand_proposal_hash,
                    accepted_at_utc: Some(now_str),
                    accepted_by: Some("first_setup".to_owned()),
                },
            ));
        }
    }

    // Active hardware keys exist: sealed baseline MUST be present and valid.
    let missing_or_damaged = |reason: String| {
        tracing::warn!(%reason, "Amazon Ads config baseline missing or damaged while hardware keys are enrolled; refusing all budget/bid increases until accepted");
        (
            configured.clone(),
            ConfigBaselineStatus {
                health: ConfigBaselineHealth::MissingOrDamaged,
                refuse_increases: true,
                disable_new_enrolments: true,
                reason: Some(reason),
                loosening_diffs: Vec::new(),
                tightened_paths: Vec::new(),
                candidate_snapshot_sha256: cand_sha.clone(),
                candidate_attestation_ca_sha256: cand_ca_sha.clone(),
                candidate_proposal_hash_hex: cand_proposal_hash.clone(),
                accepted_at_utc: None,
                accepted_by: None,
            },
        )
    };

    let baseline = match store.get_ads_config_baseline().await {
        Ok(Some(row)) => row,
        Ok(None) => {
            return Ok(missing_or_damaged(
                "sealed copy of accepted [amazon_ads] settings is missing while hardware keys are enrolled; budget and bid increases are refused until accepted".to_owned(),
            ));
        }
        Err(err) => {
            return Ok(missing_or_damaged(format!(
                "sealed [amazon_ads] config baseline could not be read ({err}); budget and bid increases are refused until accepted"
            )));
        }
    };

    let actual_jcs_sha = sha256_hex(baseline.config_snapshot_jcs.as_bytes());
    if actual_jcs_sha != baseline.config_snapshot_sha256
        || !sealer.verify_config_baseline_seal(&baseline)
    {
        return Ok(missing_or_damaged(
            "sealed copy of accepted [amazon_ads] settings is damaged or failed HMAC seal verification; budget and bid increases are refused until accepted again".to_owned(),
        ));
    }

    let reconciled = match reconcile_amazon_ads_config(
        &baseline.config_snapshot_jcs,
        configured,
        baseline.attestation_ca_sha256.as_deref(),
        cand_ca_sha.as_deref(),
    ) {
        Ok(outcome) => outcome,
        Err(err) => {
            return Ok(missing_or_damaged(format!(
                "sealed [amazon_ads] config baseline failed reconciliation ({err}); budget and bid increases are refused until accepted"
            )));
        }
    };

    if !reconciled.is_looser() {
        if reconciled.is_pure_tightening() {
            // Tightening applies immediately AND advances the sealed baseline so raising it back
            // later requires two-person / 24-hour approval.
            let mut tighter_row = ConfigBaselineRow {
                config_snapshot_jcs: cand_jcs,
                config_snapshot_sha256: cand_sha.clone(),
                attestation_ca_sha256: cand_ca_sha.clone(),
                accepted_at_utc: now_str.clone(),
                accepted_by: "tightening:startup".to_owned(),
                change_id: None,
                seal: String::new(),
            };
            tighter_row.seal = sealer.seal_config_baseline(&tighter_row);
            store
                .upsert_ads_config_baseline(&tighter_row)
                .await
                .map_err(|e| GovernanceError::Storage(e.to_string()))?;
            tracing::info!(
                tightened = ?reconciled.tightened_paths,
                "applied [amazon_ads] config tightening immediately and updated sealed baseline"
            );
            return Ok((
                reconciled.effective_config,
                ConfigBaselineStatus {
                    health: ConfigBaselineHealth::Sealed,
                    refuse_increases: false,
                    disable_new_enrolments: reconciled.disable_new_enrolments,
                    reason: None,
                    loosening_diffs: Vec::new(),
                    tightened_paths: reconciled.tightened_paths,
                    candidate_snapshot_sha256: cand_sha,
                    candidate_attestation_ca_sha256: cand_ca_sha,
                    candidate_proposal_hash_hex: cand_proposal_hash,
                    accepted_at_utc: Some(now_str),
                    accepted_by: Some("tightening:startup".to_owned()),
                },
            ));
        }

        return Ok((
            reconciled.effective_config,
            ConfigBaselineStatus {
                health: ConfigBaselineHealth::Sealed,
                refuse_increases: false,
                disable_new_enrolments: reconciled.disable_new_enrolments,
                reason: None,
                loosening_diffs: Vec::new(),
                tightened_paths: Vec::new(),
                candidate_snapshot_sha256: cand_sha,
                candidate_attestation_ca_sha256: cand_ca_sha,
                candidate_proposal_hash_hex: cand_proposal_hash,
                accepted_at_utc: Some(baseline.accepted_at_utc),
                accepted_by: Some(baseline.accepted_by),
            },
        ));
    }

    let summary_paths: Vec<&str> = reconciled
        .loosening_diffs
        .iter()
        .map(|d| d.path.as_str())
        .collect();
    let reason = format!(
        "icy.toml loosened {} setting(s) ({}); stricter accepted values remain in effect until approved",
        reconciled.loosening_diffs.len(),
        summary_paths.join(", ")
    );
    tracing::warn!(%reason, "holding back unaccepted [amazon_ads] config loosenings");

    Ok((
        reconciled.effective_config,
        ConfigBaselineStatus {
            health: ConfigBaselineHealth::ClampedLooser,
            refuse_increases: reconciled.must_refuse_increases,
            disable_new_enrolments: reconciled.disable_new_enrolments,
            reason: Some(reason),
            loosening_diffs: reconciled.loosening_diffs,
            tightened_paths: reconciled.tightened_paths,
            candidate_snapshot_sha256: cand_sha,
            candidate_attestation_ca_sha256: cand_ca_sha,
            candidate_proposal_hash_hex: cand_proposal_hash,
            accepted_at_utc: Some(baseline.accepted_at_utc),
            accepted_by: Some(baseline.accepted_by),
        },
    ))
}

// ---------------------------------------------------------------------------
// API Request / Response DTOs & Error type
// ---------------------------------------------------------------------------

/// Errors produced by two-person / 24-hour governance operations.
#[derive(Debug, Error)]
pub enum GovernanceError {
    /// TOTP was submitted to a hardware-only governance endpoint.
    #[error("governance changes require a hardware FIDO2 security key; TOTP is forbidden")]
    TotpForbidden,
    /// Invalid request parameter or malformed encoding.
    #[error("invalid governance request: {0}")]
    BadRequest(String),
    /// Missing or invalid authentication / hardware proof / nonce.
    #[error("governance authentication failed: {0}")]
    Unauthorized(String),
    /// Policy, people-count, timelock, or seal rule refused the action.
    #[error("governance change refused: {0}")]
    Forbidden(String),
    /// Change or candidate not found.
    #[error("governance item not found: {0}")]
    NotFound(String),
    /// Change was already resolved or conflicts with current state.
    #[error("governance state conflict: {0}")]
    Conflict(String),
    /// Change or candidate has lapsed / expired.
    #[error("governance change expired: {0}")]
    Gone(String),
    /// Storage error.
    #[error("governance storage error: {0}")]
    Storage(String),
    /// Internal error.
    #[error("governance internal error: {0}")]
    Internal(String),
}

impl GovernanceError {
    /// Maps this error to an HTTP status code and stable error code.
    #[must_use]
    pub const fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::TotpForbidden => (StatusCode::FORBIDDEN, "ICY_ADS_TOTP_FORBIDDEN"),
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "ICY_ADS_CHANGE_BAD_REQUEST"),
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "ICY_ADS_CHANGE_UNAUTHORIZED"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "ICY_ADS_CHANGE_FORBIDDEN"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "ICY_ADS_CHANGE_NOT_FOUND"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "ICY_ADS_CHANGE_CONFLICT"),
            Self::Gone(_) => (StatusCode::GONE, "ICY_ADS_CHANGE_EXPIRED"),
            Self::Storage(_) | Self::Internal(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "ICY_ADS_CHANGE_ERROR")
            }
        }
    }
}

/// Hardware proof accepted by governance change endpoints (TOTP explicitly refused with 403).
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangeAuthProof {
    /// Browser WebAuthn hardware assertion (`rpId = "localhost"`).
    Webauthn {
        /// Base64url (no pad) credential ID.
        credential_id_b64url: String,
        /// Base64url (no pad) raw `authenticatorData`.
        authenticator_data_b64url: String,
        /// Base64url (no pad) raw `clientDataJSON`.
        client_data_json_b64url: String,
        /// Base64url (no pad) DER ECDSA P-256 signature.
        signature_b64url: String,
        /// Base64url (no pad) 32-byte single-use server nonce from `/v1/ads/changes/nonces`.
        nonce_b64url: String,
    },
    /// Direct USB HID CTAP2 hardware assertion (`rpId = "localhost"`).
    Ctap2 {
        /// Base64url (no pad) credential ID.
        credential_id_b64url: String,
        /// Base64url (no pad) raw `authenticatorData`.
        authenticator_data_b64url: String,
        /// Base64url (no pad) DER ECDSA P-256 signature.
        signature_b64url: String,
        /// Base64url (no pad) 32-byte single-use server nonce from `/v1/ads/changes/nonces`.
        nonce_b64url: String,
    },
    /// Always refused (`GovernanceError::TotpForbidden`).
    Totp {
        /// Ignored; redacted in Debug.
        #[serde(default)]
        code: Option<String>,
        /// Ignored.
        #[serde(default)]
        challenge_sha256: Option<String>,
    },
}

impl fmt::Debug for ChangeAuthProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Webauthn {
                credential_id_b64url,
                ..
            } => f
                .debug_struct("ChangeAuthProof::Webauthn")
                .field("credential_id_b64url", credential_id_b64url)
                .finish_non_exhaustive(),
            Self::Ctap2 {
                credential_id_b64url,
                ..
            } => f
                .debug_struct("ChangeAuthProof::Ctap2")
                .field("credential_id_b64url", credential_id_b64url)
                .finish_non_exhaustive(),
            Self::Totp { .. } => f
                .debug_struct("ChangeAuthProof::Totp")
                .field("code", &"<REDACTED>")
                .finish(),
        }
    }
}

impl ChangeAuthProof {
    fn into_hardware_proof(self) -> Result<HardwareAssertionProof, GovernanceError> {
        match self {
            Self::Totp { .. } => Err(GovernanceError::TotpForbidden),
            Self::Webauthn {
                credential_id_b64url,
                authenticator_data_b64url,
                client_data_json_b64url,
                signature_b64url,
                nonce_b64url,
            } => Ok(HardwareAssertionProof::WebAuthn {
                credential_id_b64url,
                authenticator_data_b64url,
                client_data_json_b64url,
                signature_b64url,
                nonce_b64url,
            }),
            Self::Ctap2 {
                credential_id_b64url,
                authenticator_data_b64url,
                signature_b64url,
                nonce_b64url,
            } => Ok(HardwareAssertionProof::Ctap2 {
                credential_id_b64url,
                authenticator_data_b64url,
                signature_b64url,
                nonce_b64url,
            }),
        }
    }
}

/// Request payload for `POST /v1/ads/changes/key-enroll/attest/start`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestKeyCandidateStartBody {
    /// Target `approver_id` for the new hardware key.
    pub approver_id: String,
}

/// Request payload for `POST /v1/ads/changes/key-enroll/attest/finish`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestKeyCandidateFinishBody {
    /// Ceremony ID returned by `attest/start`.
    pub registration_id: String,
    /// Browser WebAuthn registration response.
    pub credential: RegisterPublicKeyCredential,
}

/// Public response returned after attesting a candidate hardware key (not yet active!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedKeyCandidateView {
    /// Candidate identifier to pass to `POST /v1/ads/changes`.
    pub candidate_id: String,
    /// Target `approver_id`.
    pub approver_id: String,
    /// Attested credential ID (base64url).
    pub credential_id_b64url: String,
    /// Verified authenticator AAGUID.
    pub aaguid: String,
    /// Uncompressed SEC1 P-256 public key in lowercase hex.
    pub p256_pubkey_sec1_hex: String,
    /// Exact lowercase hex SHA-256 proposal hash bound to this candidate key.
    pub proposal_hash_hex: String,
    /// Expiration timestamp (UTC RFC 3339) for proposing this candidate.
    pub expires_at_utc: String,
}

/// Request payload for `POST /v1/ads/changes/nonces`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueChangeNonceBody {
    /// `"change_approve"` or `"change_cancel"`.
    pub purpose: ChangeNoncePurpose,
    /// Exact lowercase hex SHA-256 proposal hash to bind into the hardware signature.
    pub proposal_hash_hex: String,
    /// Required when `purpose = "change_cancel"`.
    #[serde(default)]
    pub change_id: Option<String>,
    /// Enrolled active `approver_id` whose hardware key will sign this nonce.
    pub approver_id: String,
}

/// Response returned by `POST /v1/ads/changes/nonces`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedChangeNonceResponse {
    /// Base64url-encoded 32-byte single-use server nonce.
    pub nonce_b64url: String,
    /// Bound purpose.
    pub purpose: ChangeNoncePurpose,
    /// Bound proposal hash (hex).
    pub proposal_hash_hex: String,
    /// Bound `change_id`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    /// Bound `approver_id`.
    pub approver_id: String,
    /// Relying party ID (`"localhost"`).
    pub rp_id: String,
    /// Expiration timestamp (UTC RFC 3339).
    pub expires_at_utc: String,
    /// Suggested active credential ID for USB clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id_b64url: Option<String>,
    /// Browser `PublicKeyCredentialRequestOptions` signing the exact domain-separated digest.
    pub public_key: BrowserAssertionOptions,
}

/// Request payload for `POST /v1/ads/changes` (Proof #1: propose a governance change).
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProposeChangeBody {
    /// Propose activating a previously attested hardware key candidate.
    KeyEnroll {
        /// Candidate ID returned by `attest/finish`.
        candidate_id: String,
        /// Hardware assertion from an active enrolled person signing `proposal_hash_hex`.
        proof: ChangeAuthProof,
    },
    /// Propose permanently revoking an active hardware key.
    KeyRevoke {
        /// Active credential ID to revoke.
        credential_id_b64url: String,
        /// When two or more people are enrolled and one lost their key, set `true` to use the
        /// 24-hour alert + solo confirmation path.
        #[serde(default)]
        use_timelock: bool,
        /// Hardware assertion from an active enrolled person signing `proposal_hash_hex`.
        proof: ChangeAuthProof,
    },
    /// Propose replacing a Cedar policy tier (must still pass all fixed `cvc5` safety proofs).
    PolicyReload {
        /// Target tier (`"auto"` or `"stage"`).
        tier: PolicyTier,
        /// Full replacement Cedar policy source text.
        policy_src: String,
        /// Hardware assertion from an active enrolled person signing `proposal_hash_hex`.
        proof: ChangeAuthProof,
    },
    /// Propose accepting the currently loaded `icy.toml` `[amazon_ads]` configuration as the new
    /// sealed baseline.
    ConfigAccept {
        /// Exact `candidate_snapshot_sha256` shown by `GET /v1/ads/changes`.
        config_snapshot_sha256: String,
        /// Hardware assertion from an active enrolled person signing `proposal_hash_hex`.
        proof: ChangeAuthProof,
    },
}

/// Request payload for `POST /v1/ads/changes/{change_id}/confirm` (Proof #2).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmChangeBody {
    /// Second hardware assertion signing the exact `proposal_hash_hex` with its own fresh nonce.
    pub proof: ChangeAuthProof,
}

/// Request payload for `POST /v1/ads/changes/{change_id}/cancel`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelChangeBody {
    /// Optional hardware assertion from any active enrolled person (`change_cancel`).
    /// If omitted, the request MUST carry the valid admin bearer password.
    #[serde(default)]
    pub proof: Option<ChangeAuthProof>,
}

/// Public view of one governance change proposal returned by `GET /v1/ads/changes*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceChangeView {
    /// Unique change ID.
    pub change_id: String,
    /// Change kind.
    pub kind: GovernanceChangeKind,
    /// `"two_people"` or `"timelock_24h"`.
    pub approval_mode: GovernanceApprovalMode,
    /// Lifecycle status.
    pub status: GovernanceChangeStatus,
    /// Parsed canonical proposal payload.
    pub proposal: GovernanceProposalPayload,
    /// Exact lowercase hex SHA-256 proposal hash signed by both proofs.
    pub proposal_hash_hex: String,
    /// Canonical `approver_id` of initiator.
    pub initiator_approver_id: String,
    /// Credential ID used by initiator.
    pub initiator_cred_id: String,
    /// Distinct active people count when proposed.
    pub initiator_people_count: u64,
    /// Earliest solo confirmation timestamp (for `timelock_24h`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_after_utc: Option<String>,
    /// Expiration timestamp.
    pub expires_at_utc: String,
    /// Creation timestamp.
    pub created_at_utc: String,
    /// Resolution timestamp, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_utc: Option<String>,
    /// Resolution actor/summary, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    /// Canonical `approver_id` of confirming signer, if applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmer_approver_id: Option<String>,
    /// Alert delivery status (includes plain warning when no alert channel is set up).
    pub alert_status: AdsAlertDelivery,
    /// Whether a solo timelock confirmation window is currently open (`now >= confirm_after_utc`).
    pub timelock_ready: bool,
}

/// Combined governance overview returned by `GET /v1/ads/changes` for the Ads page and operators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceOverviewResponse {
    /// Count of distinct active sealed `approver_id`s currently enrolled.
    pub active_people_count: u64,
    /// Sorted list of distinct active enrolled `approver_id`s.
    pub active_people: Vec<String>,
    /// Configured external alert channel names (Slack, Telegram, Discord).
    pub alert_channels: Vec<String>,
    /// Plain-language warning when no alert channel is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_warning: Option<String>,
    /// Current status of the sealed `[amazon_ads]` `icy.toml` baseline.
    pub config_baseline: ConfigBaselineStatus,
    /// Recent and pending governance changes, newest first.
    pub changes: Vec<GovernanceChangeView>,
}

/// Side effect returned to [`crate::ads::service::AdsService`] after a governance change applies.
#[derive(Clone, Debug)]
pub enum ConfirmedGovernanceOutcome {
    /// Hardware key was inserted into `fido2_credentials` atomically.
    KeyEnrolled {
        /// Applied change view.
        change: GovernanceChangeView,
        /// Newly activated credential ID.
        credential_id_b64url: String,
        /// Enrolled `approver_id`.
        approver_id: String,
    },
    /// Hardware key was permanently revoked in `fido2_credentials` atomically.
    KeyRevoked {
        /// Applied change view.
        change: GovernanceChangeView,
        /// Revoked credential ID.
        credential_id_b64url: String,
    },
    /// Policy tier passed fixed `cvc5` proofs and was persisted + swapped atomically.
    PolicyReloaded {
        /// Applied change view.
        change: GovernanceChangeView,
        /// New active immutable policy bundle.
        bundle: Arc<ActiveAdsPolicyBundle>,
    },
    /// Sealed `[amazon_ads]` config baseline was updated atomically in SQLite; caller must swap
    /// runtime `effective_config`, `trust`, and `retail_context` to `configured_config`.
    ConfigAccepted {
        /// Applied change view.
        change: GovernanceChangeView,
        /// Newly accepted baseline timestamp.
        accepted_at_utc: String,
        /// Newly accepted baseline actor label.
        accepted_by: String,
    },
}

/// Stored hardware assertion envelope embedded in `initiator_proof_json` / `confirmer_proof_json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGovernanceProof {
    method: String,
    approver_id: String,
    sign_count: u32,
    fido2: Fido2AssertionRecord,
}

// ---------------------------------------------------------------------------
// Core AdsChangeManager
// ---------------------------------------------------------------------------

/// Coordinates two-person and 24-hour timelock governance changes for keys, policy loosening,
/// and sealed `icy.toml` configuration baselines.
pub struct AdsChangeManager {
    store: SqliteStore,
    sealer: GovernanceSealer,
    credential_seal_key: CredentialSealKey,
    policy_verifier: Arc<dyn PolicyTierVerifier>,
    policy_manager: Arc<AdsPolicyManager>,
    alert_sink: Arc<dyn AdsAlertSink>,
    policy_apply_lock: tokio::sync::Mutex<()>,
}

impl fmt::Debug for AdsChangeManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdsChangeManager")
            .field("sealer", &self.sealer)
            .field("alert_channels", &self.alert_sink.configured_channels())
            .finish_non_exhaustive()
    }
}

impl AdsChangeManager {
    /// Creates a new [`AdsChangeManager`].
    #[must_use]
    pub fn new(
        store: SqliteStore,
        sealer: GovernanceSealer,
        credential_seal_key: CredentialSealKey,
        policy_verifier: Arc<dyn PolicyTierVerifier>,
        policy_manager: Arc<AdsPolicyManager>,
        alert_sink: Arc<dyn AdsAlertSink>,
    ) -> Self {
        Self {
            store,
            sealer,
            credential_seal_key,
            policy_verifier,
            policy_manager,
            alert_sink,
            policy_apply_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Returns a reference to the external governance sealer.
    #[must_use]
    pub fn sealer(&self) -> &GovernanceSealer {
        &self.sealer
    }

    /// Returns the configured alert channel names.
    #[must_use]
    pub fn configured_alert_channels(&self) -> Vec<String> {
        self.alert_sink.configured_channels()
    }

    /// Counts distinct active sealed people (`approver_id`s) currently enrolled.
    ///
    /// Fails closed if any active row in `fido2_credentials` fails external HMAC seal verification.
    pub async fn active_distinct_people(&self) -> Result<Vec<String>, GovernanceError> {
        let creds = self
            .store
            .list_fido2_credentials(None, false)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?;
        distinct_sealed_people(&creds, &self.credential_seal_key)
    }

    /// Builds the full governance overview for `GET /v1/ads/changes`.
    pub async fn overview(
        &self,
        config_baseline: ConfigBaselineStatus,
        status: Option<GovernanceChangeStatus>,
        limit: Option<u32>,
        now: DateTime<Utc>,
    ) -> Result<GovernanceOverviewResponse, GovernanceError> {
        let _ = self.store.expire_pending_governance_changes(now).await;
        let active_people = self.active_distinct_people().await?;
        let rows = self
            .store
            .list_governance_changes(status, limit)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?;

        let mut changes = Vec::with_capacity(rows.len());
        for row in &rows {
            if !self.sealer.verify_change_seal(row) {
                return Err(GovernanceError::Forbidden(format!(
                    "governance change '{}' failed external HMAC seal verification",
                    row.change_id
                )));
            }
            changes.push(row_to_view(row, now)?);
        }

        let alert_channels = self.alert_sink.configured_channels();
        let alert_warning = alert_channels
            .is_empty()
            .then(|| NO_ALERT_CHANNEL_WARNING.to_owned());

        Ok(GovernanceOverviewResponse {
            active_people_count: active_people.len() as u64,
            active_people,
            alert_channels,
            alert_warning,
            config_baseline,
            changes,
        })
    }

    /// Loads and verifies one governance change view (`GET /v1/ads/changes/{change_id}`).
    pub async fn get_change(
        &self,
        change_id: &str,
        now: DateTime<Utc>,
    ) -> Result<GovernanceChangeView, GovernanceError> {
        let _ = self.store.expire_pending_governance_changes(now).await;
        let row = self
            .store
            .get_governance_change(change_id)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?
            .ok_or_else(|| {
                GovernanceError::NotFound(format!("governance change '{change_id}' not found"))
            })?;
        if !self.sealer.verify_change_seal(&row) {
            return Err(GovernanceError::Forbidden(format!(
                "governance change '{}' failed external HMAC seal verification",
                row.change_id
            )));
        }
        row_to_view(&row, now)
    }

    /// Starts attested WebAuthn registration for a candidate hardware key (after first setup).
    /// Does NOT activate any key in `fido2_credentials`.
    pub async fn attest_key_candidate_start<S: PasskeyStore>(
        &self,
        passkey: &PasskeyManager,
        passkey_store: &S,
        approver_id: &str,
        admin_password: &str,
        now: DateTime<Utc>,
    ) -> Result<EnrolmentStartResponse, GovernanceError> {
        passkey
            .start_candidate_attestation(passkey_store, approver_id, admin_password, now)
            .await
            .map_err(map_passkey_error)
    }

    /// Completes hardware attestation for a candidate key, computes its exact `KeyEnroll`
    /// `proposal_hash_hex`, seals and persists the candidate in `ads_pending_key_candidates`
    /// (never `fido2_credentials`), and returns the candidate view ready for Proof #1.
    pub async fn attest_key_candidate_finish<S: PasskeyStore>(
        &self,
        passkey: &PasskeyManager,
        passkey_store: &S,
        registration_id: &str,
        credential: &RegisterPublicKeyCredential,
        now: DateTime<Utc>,
    ) -> Result<AttestedKeyCandidateView, GovernanceError> {
        let record = passkey
            .finish_candidate_attestation(passkey_store, registration_id, credential, now)
            .await
            .map_err(map_passkey_error)?;

        let payload = GovernanceProposalPayload::KeyEnroll {
            approver_id: record.approver_id.clone(),
            credential_id_b64url: record.credential_id_b64url.clone(),
            aaguid: record.aaguid.clone(),
            p256_pubkey_sec1_hex: record.p256_pubkey_sec1_hex.clone(),
        };
        let (_, proposal_hash_hex, _) = compute_proposal_jcs_and_hash(&payload)?;
        let credential_record_json = serde_json::to_string(&record)
            .map_err(|e| GovernanceError::Internal(format!("serialize candidate cred: {e}")))?;

        let candidate_id = Uuid::now_v7().to_string();
        let created_at_utc = format_utc(now);
        let expires_at_utc = format_utc(now + Duration::seconds(KEY_CANDIDATE_TTL_SECS));

        let mut row = PendingKeyCandidateRow {
            candidate_id: candidate_id.clone(),
            credential_id_b64url: record.credential_id_b64url.clone(),
            approver_id: record.approver_id.clone(),
            aaguid: record.aaguid.clone(),
            p256_pubkey_sec1_hex: record.p256_pubkey_sec1_hex.clone(),
            credential_record_json,
            proposal_hash_hex: proposal_hash_hex.clone(),
            created_at_utc,
            expires_at_utc: expires_at_utc.clone(),
            used_at_utc: None,
            seal: String::new(),
        };
        row.seal = self.sealer.seal_candidate(&row);

        self.store
            .insert_pending_key_candidate(&row)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?;

        Ok(AttestedKeyCandidateView {
            candidate_id,
            approver_id: record.approver_id,
            credential_id_b64url: record.credential_id_b64url,
            aaguid: record.aaguid,
            p256_pubkey_sec1_hex: record.p256_pubkey_sec1_hex,
            proposal_hash_hex,
            expires_at_utc,
        })
    }

    /// Issues a fresh 32-byte single-use nonce in `ads_change_nonces` bound to
    /// `(purpose, proposal_hash_hex, change_id, approver_id)` and builds browser WebAuthn
    /// `PublicKeyCredentialRequestOptions` signing the exact domain-separated digest.
    pub async fn issue_change_nonce<S: PasskeyStore>(
        &self,
        passkey: &PasskeyManager,
        passkey_store: &S,
        req: &IssueChangeNonceBody,
        now: DateTime<Utc>,
    ) -> Result<IssuedChangeNonceResponse, GovernanceError> {
        let proposal_hash_32 = decode_hex_32(&req.proposal_hash_hex, "proposal_hash_hex")?;
        if req.purpose == ChangeNoncePurpose::ChangeCancel {
            let cid = req.change_id.as_deref().ok_or_else(|| {
                GovernanceError::BadRequest(
                    "change_id is required when issuing a change_cancel nonce".to_owned(),
                )
            })?;
            let row = self
                .store
                .get_governance_change(cid)
                .await
                .map_err(|e| GovernanceError::Storage(e.to_string()))?
                .ok_or_else(|| {
                    GovernanceError::NotFound(format!("governance change '{cid}' not found"))
                })?;
            if row.status != GovernanceChangeStatus::Pending {
                return Err(GovernanceError::Conflict(format!(
                    "governance change '{cid}' is already resolved ({})",
                    row.status
                )));
            }
            if row.proposal_hash_hex != req.proposal_hash_hex {
                return Err(GovernanceError::BadRequest(
                    "proposal_hash_hex does not match target governance change".to_owned(),
                ));
            }
        }

        let mut nonce_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce_b64url = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let created_at_utc = format_utc(now);
        let expires_at_utc = format_utc(now + Duration::seconds(DEFAULT_NONCE_TTL_SECS));

        let signing_digest = match req.purpose {
            ChangeNoncePurpose::ChangeApprove => {
                compute_change_approve_signing_digest(&proposal_hash_32, &nonce_bytes)
            }
            ChangeNoncePurpose::ChangeCancel => {
                let cid = req.change_id.as_deref().expect("checked above");
                compute_change_cancel_signing_digest(cid, &proposal_hash_32, &nonce_bytes)
            }
        };

        let public_key = passkey
            .build_browser_assertion_options(passkey_store, &req.approver_id, signing_digest)
            .await
            .map_err(map_passkey_error)?;
        let suggested_cred = public_key.allow_credentials.first().map(|c| c.id.clone());

        self.store
            .insert_ads_change_nonce(&ChangeNonceRow {
                nonce_b64url: nonce_b64url.clone(),
                purpose: req.purpose,
                proposal_hash_hex: req.proposal_hash_hex.clone(),
                change_id: req.change_id.clone(),
                approver_id: req.approver_id.clone(),
                created_at_utc,
                expires_at_utc: expires_at_utc.clone(),
                used_at_utc: None,
            })
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?;

        Ok(IssuedChangeNonceResponse {
            nonce_b64url,
            purpose: req.purpose,
            proposal_hash_hex: req.proposal_hash_hex.clone(),
            change_id: req.change_id.clone(),
            approver_id: req.approver_id.clone(),
            rp_id: FIDO2_RP_ID.to_owned(),
            expires_at_utc,
            credential_id_b64url: suggested_cred,
            public_key,
        })
    }

    /// Creates a new `PENDING` governance change proposal after verifying Proof #1 from an active
    /// enrolled hardware key.
    ///
    /// - If only 1 distinct person is enrolled: ALWAYS starts the 24-hour wait and sends an alert
    ///   immediately (or records and logs plainly that no alert could be sent).
    /// - If >= 2 distinct people are enrolled:
    ///   - `KeyRevoke` with `use_timelock = true`: starts the 24-hour wait + immediate alert (lost
    ///     key recovery path).
    ///   - `KeyEnroll`, `PolicyReload`, `ConfigAccept`, or `KeyRevoke` with `use_timelock = false`:
    ///     starts `two_people` mode requiring a second distinct `approver_id`.
    #[allow(clippy::too_many_arguments)]
    pub async fn propose_change<S: PasskeyStore>(
        &self,
        passkey: &PasskeyManager,
        passkey_store: &S,
        configured_config: &AmazonAdsConfig,
        body: ProposeChangeBody,
        now: DateTime<Utc>,
    ) -> Result<GovernanceChangeView, GovernanceError> {
        let active_people = self.active_distinct_people().await?;
        let people_count = active_people.len() as u64;
        if people_count == 0 {
            return Err(GovernanceError::Forbidden(
                "no active hardware security keys are enrolled yet; complete first-key bootstrap first"
                    .to_owned(),
            ));
        }

        let (payload, apply_payload_json, requested_timelock, proof, candidate_id_to_consume) =
            match body {
                ProposeChangeBody::KeyEnroll {
                    candidate_id,
                    proof,
                } => {
                    let cand = self
                        .store
                        .get_pending_key_candidate(&candidate_id)
                        .await
                        .map_err(|e| GovernanceError::Storage(e.to_string()))?
                        .ok_or_else(|| {
                            GovernanceError::NotFound(format!(
                                "attested key candidate '{candidate_id}' not found"
                            ))
                        })?;
                    if cand.used_at_utc.is_some() {
                        return Err(GovernanceError::Conflict(
                            "attested key candidate was already used".to_owned(),
                        ));
                    }
                    if parse_utc(&cand.expires_at_utc)? <= now {
                        return Err(GovernanceError::Gone(
                            "attested key candidate has expired; attest the key again".to_owned(),
                        ));
                    }
                    if !self.sealer.verify_candidate_seal(&cand) {
                        return Err(GovernanceError::Forbidden(
                            "attested key candidate failed external seal verification".to_owned(),
                        ));
                    }
                    let cred_rec: Fido2CredentialRecord =
                        serde_json::from_str(&cand.credential_record_json).map_err(|e| {
                            GovernanceError::Internal(format!(
                                "corrupt candidate credential JSON: {e}"
                            ))
                        })?;
                    if !self.credential_seal_key.verify_record(&cred_rec) {
                        return Err(GovernanceError::Forbidden(
                            "candidate hardware credential failed external seal verification"
                                .to_owned(),
                        ));
                    }
                    if self
                        .store
                        .get_fido2_credential(&cand.credential_id_b64url)
                        .await
                        .map_err(|e| GovernanceError::Storage(e.to_string()))?
                        .is_some()
                    {
                        return Err(GovernanceError::Conflict(
                            "candidate hardware credential ID is already registered".to_owned(),
                        ));
                    }
                    let payload = GovernanceProposalPayload::KeyEnroll {
                        approver_id: cand.approver_id,
                        credential_id_b64url: cand.credential_id_b64url,
                        aaguid: cand.aaguid,
                        p256_pubkey_sec1_hex: cand.p256_pubkey_sec1_hex,
                    };
                    (
                        payload,
                        Some(cand.credential_record_json),
                        false,
                        proof,
                        Some(candidate_id),
                    )
                }
                ProposeChangeBody::KeyRevoke {
                    credential_id_b64url,
                    use_timelock,
                    proof,
                } => {
                    let target = self
                        .store
                        .get_fido2_credential(&credential_id_b64url)
                        .await
                        .map_err(|e| GovernanceError::Storage(e.to_string()))?
                        .ok_or_else(|| {
                            GovernanceError::NotFound("target hardware key not found".to_owned())
                        })?;
                    if target.revoked_at_utc.is_some() {
                        return Err(GovernanceError::Conflict(
                            "target hardware key is already revoked".to_owned(),
                        ));
                    }
                    if !self.credential_seal_key.verify_record(&target) {
                        return Err(GovernanceError::Forbidden(
                            "target hardware key failed external seal verification".to_owned(),
                        ));
                    }
                    let active_count = self
                        .store
                        .count_active_fido2_credentials()
                        .await
                        .map_err(|e| GovernanceError::Storage(e.to_string()))?;
                    if active_count <= 1 {
                        return Err(GovernanceError::Forbidden(
                            "cannot revoke the last remaining active hardware security key; enroll a replacement key first"
                                .to_owned(),
                        ));
                    }
                    let payload = GovernanceProposalPayload::KeyRevoke {
                        credential_id_b64url: target.credential_id_b64url,
                        target_approver_id: target.approver_id,
                    };
                    (payload, None, use_timelock, proof, None)
                }
                ProposeChangeBody::PolicyReload {
                    tier,
                    policy_src,
                    proof,
                } => {
                    // Build payload hash first so Proof #1 is verified BEFORE invoking cvc5
                    // (prevents unauthenticated loopback callers from triggering solver DoS).
                    let actual_sha = sha256_hex(policy_src.as_bytes());
                    let payload = GovernanceProposalPayload::PolicyReload {
                        tier,
                        policy_src_sha256: actual_sha,
                    };
                    (payload, Some(policy_src), false, proof, None)
                }
                ProposeChangeBody::ConfigAccept {
                    config_snapshot_sha256,
                    proof,
                } => {
                    let (cand_jcs, cand_sha) = canonical_config_snapshot(configured_config)
                        .map_err(GovernanceError::Internal)?;
                    if config_snapshot_sha256 != cand_sha {
                        return Err(GovernanceError::Conflict(format!(
                            "config_snapshot_sha256 '{config_snapshot_sha256}' does not match currently loaded icy.toml ('{cand_sha}')"
                        )));
                    }
                    let cand_ca_sha = compute_attestation_ca_sha256(configured_config);
                    let payload = GovernanceProposalPayload::ConfigAccept {
                        config_snapshot_sha256: cand_sha,
                        attestation_ca_sha256: cand_ca_sha,
                    };
                    (payload, Some(cand_jcs), false, proof, None)
                }
            };

        let (proposal_jcs, proposal_hash_hex, proposal_hash_32) =
            compute_proposal_jcs_and_hash(&payload)?;

        // Verify Proof #1 (consumes single-use nonce FIRST; refuses TOTP with 403).
        let verified = self
            .verify_change_proof(
                passkey,
                passkey_store,
                ChangeNoncePurpose::ChangeApprove,
                &proposal_hash_hex,
                &proposal_hash_32,
                None,
                proof,
                now,
            )
            .await?;

        // Run expensive fixed cvc5 safety proofs ONLY after Proof #1 authenticates an enrolled key.
        if let GovernanceProposalPayload::PolicyReload {
            tier,
            ref policy_src_sha256,
        } = payload
        {
            let policy_src = apply_payload_json.as_deref().ok_or_else(|| {
                GovernanceError::Internal("policy_reload proposal missing policy_src".to_owned())
            })?;
            let verified_sha = self
                .policy_verifier
                .verify_candidate_policy(tier, policy_src)
                .await
                .map_err(|e| {
                    GovernanceError::BadRequest(format!(
                        "candidate policy failed fixed safety verification: {e}"
                    ))
                })?;
            if verified_sha != *policy_src_sha256 {
                return Err(GovernanceError::BadRequest(
                    "policy verifier returned mismatched SHA-256".to_owned(),
                ));
            }
        }

        // Re-check distinct people count after Proof #1 to choose approval mode accurately.
        let current_people = self.active_distinct_people().await?;
        let current_people_count = current_people.len() as u64;
        if current_people_count == 0 {
            return Err(GovernanceError::Forbidden(
                "no active hardware security keys enrolled".to_owned(),
            ));
        }

        let kind = payload.kind();
        let use_timelock = current_people_count == 1
            || (kind == GovernanceChangeKind::KeyRevoke && requested_timelock);
        let (approval_mode, confirm_after_utc, expires_at_utc) = if use_timelock {
            let confirm_after = now + Duration::seconds(TIMELOCK_WAIT_SECS);
            let expires_at =
                confirm_after + Duration::seconds(TIMELOCK_LAPSE_AFTER_CONFIRMABLE_SECS);
            (
                GovernanceApprovalMode::Timelock24h,
                Some(format_utc(confirm_after)),
                format_utc(expires_at),
            )
        } else {
            let expires_at = now + Duration::seconds(TWO_PEOPLE_PROPOSAL_TTL_SECS);
            (
                GovernanceApprovalMode::TwoPeople,
                None,
                format_utc(expires_at),
            )
        };

        // Atomically consume candidate_id if this is a KeyEnroll proposal.
        if let Some(cid) = candidate_id_to_consume.as_deref()
            && self
                .store
                .take_pending_key_candidate(cid, now)
                .await
                .map_err(|e| GovernanceError::Storage(e.to_string()))?
                .is_none()
        {
            return Err(GovernanceError::Conflict(
                "attested key candidate was concurrently used or expired".to_owned(),
            ));
        }

        let change_id = Uuid::now_v7().to_string();
        let created_at_utc = format_utc(now);

        let alert_delivery = if approval_mode == GovernanceApprovalMode::Timelock24h {
            let title = format!(
                "icy Amazon Ads: 24-hour security change started ({kind}) by {}",
                verified.approver_id
            );
            let body = format!(
                "Change ID: {change_id}\nKind: {kind}\nInitiated by: {}\nProposal hash: {proposal_hash_hex}\nConfirmable after: {}\nLapses at: {}\nCancel anytime before confirmation with any enrolled security key or the admin password.",
                verified.approver_id,
                confirm_after_utc.as_deref().unwrap_or("n/a"),
                expires_at_utc
            );
            let delivery = self.alert_sink.send_alert(&title, &body).await;
            if let Some(warning) = &delivery.warning {
                tracing::warn!(
                    change_id = %change_id,
                    kind = %kind,
                    initiator = %verified.approver_id,
                    confirm_after = ?confirm_after_utc,
                    %warning,
                    "24-hour Amazon Ads governance wait started without alert delivery"
                );
            } else {
                tracing::info!(
                    change_id = %change_id,
                    kind = %kind,
                    initiator = %verified.approver_id,
                    delivered = ?delivery.delivered_channels,
                    confirm_after = ?confirm_after_utc,
                    "24-hour Amazon Ads governance wait started and alert sent"
                );
            }
            delivery
        } else {
            AdsAlertDelivery {
                configured_channels: self.alert_sink.configured_channels(),
                delivered_channels: Vec::new(),
                failed_channels: Vec::new(),
                warning: None,
            }
        };

        let initiator_proof = StoredGovernanceProof {
            method: verified.method.as_str().to_owned(),
            approver_id: verified.approver_id.clone(),
            sign_count: verified.sign_count,
            fido2: verified.fido2,
        };
        let initiator_proof_json = serde_json::to_string(&initiator_proof)
            .map_err(|e| GovernanceError::Internal(format!("serialize proof: {e}")))?;
        let alert_status_json = serde_json::to_string(&alert_delivery)
            .map_err(|e| GovernanceError::Internal(format!("serialize alert status: {e}")))?;

        let mut row = GovernanceChangeRow {
            change_id,
            kind,
            approval_mode,
            proposal_payload_jcs: proposal_jcs,
            proposal_hash_hex,
            apply_payload_json,
            status: GovernanceChangeStatus::Pending,
            initiator_approver_id: verified.approver_id,
            initiator_cred_id: initiator_proof.fido2.credential_id_b64url,
            initiator_proof_json,
            initiator_people_count: current_people_count,
            confirm_after_utc,
            expires_at_utc,
            created_at_utc,
            resolved_at_utc: None,
            resolved_by: None,
            confirmer_approver_id: None,
            confirmer_cred_id: None,
            confirmer_proof_json: None,
            alert_status_json,
            seal: String::new(),
        };
        row.seal = self.sealer.seal_change(&row);

        self.store
            .insert_governance_change(&row)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?;

        row_to_view(&row, now)
    }

    /// Confirms (Proof #2) and atomically applies a `PENDING` governance change.
    ///
    /// - Verifies the change's external HMAC seal and checks that Proof #2 signed the exact same
    ///   `proposal_hash_hex` using its own fresh single-use nonce.
    /// - Re-counts active distinct sealed people INSIDE the `BEGIN IMMEDIATE` transaction right as
    ///   the change is applied, enforcing:
    ///   - Two different active `approver_id`s: allowed immediately.
    ///   - Same `approver_id` (even via a second key for that person): allowed ONLY when
    ///     `approval_mode == Timelock24h`, `now >= confirm_after_utc`, `now < expires_at_utc`,
    ///     AND `(active_distinct_people == 1 || kind == KeyRevoke)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn confirm_change<S: PasskeyStore>(
        &self,
        passkey: &PasskeyManager,
        passkey_store: &S,
        configured_config: &AmazonAdsConfig,
        change_id: &str,
        proof: ChangeAuthProof,
        now: DateTime<Utc>,
    ) -> Result<ConfirmedGovernanceOutcome, GovernanceError> {
        self.confirm_change_with_config_checks(
            passkey,
            passkey_store,
            configured_config,
            change_id,
            proof,
            now,
            true,
            true,
        )
        .await
    }

    /// Confirms (Proof #2) and atomically applies a `PENDING` governance change, optionally
    /// pre-validating runtime `security_keys` trust CA PEM and retail context file configuration
    /// before committing `ConfigAccept` to SQLite.
    #[allow(clippy::too_many_arguments)]
    pub async fn confirm_change_with_config_checks<S: PasskeyStore>(
        &self,
        passkey: &PasskeyManager,
        passkey_store: &S,
        configured_config: &AmazonAdsConfig,
        change_id: &str,
        proof: ChangeAuthProof,
        now: DateTime<Utc>,
        validate_trust: bool,
        validate_retail_context: bool,
    ) -> Result<ConfirmedGovernanceOutcome, GovernanceError> {
        let row = self
            .store
            .get_governance_change(change_id)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?
            .ok_or_else(|| {
                GovernanceError::NotFound(format!("governance change '{change_id}' not found"))
            })?;

        match row.status {
            GovernanceChangeStatus::Pending => {}
            GovernanceChangeStatus::Expired => {
                return Err(GovernanceError::Gone(
                    "governance change has expired".to_owned(),
                ));
            }
            other => {
                return Err(GovernanceError::Conflict(format!(
                    "governance change is already resolved ({other})"
                )));
            }
        }

        if !self.sealer.verify_change_seal(&row) {
            return Err(GovernanceError::Forbidden(
                "governance change failed external HMAC seal verification (tampering suspected)"
                    .to_owned(),
            ));
        }

        let expires_at = parse_utc(&row.expires_at_utc)?;
        if now >= expires_at {
            let _ = self.store.expire_pending_governance_changes(now).await;
            return Err(GovernanceError::Gone(
                "governance change lapsed (more than 7 days after confirmable time)".to_owned(),
            ));
        }

        let proposal: GovernanceProposalPayload =
            serde_json::from_str(&row.proposal_payload_jcs)
                .map_err(|e| GovernanceError::Internal(format!("corrupt proposal JCS: {e}")))?;
        let (_, recomputed_hash_hex, proposal_hash_32) = compute_proposal_jcs_and_hash(&proposal)?;
        if recomputed_hash_hex != row.proposal_hash_hex {
            return Err(GovernanceError::Forbidden(
                "governance change proposal hash mismatch".to_owned(),
            ));
        }

        // Verify Proof #2 against the EXACT same proposal_hash_hex with its own fresh nonce.
        let verified = self
            .verify_change_proof(
                passkey,
                passkey_store,
                ChangeNoncePurpose::ChangeApprove,
                &row.proposal_hash_hex,
                &proposal_hash_32,
                None,
                proof,
                now,
            )
            .await?;

        // Pre-validate async/config preconditions before committing the DB transaction.
        let mut prepared_policy: Option<(PolicyTier, String, String)> = None;
        let mut prepared_baseline: Option<ConfigBaselineRow> = None;

        match &proposal {
            GovernanceProposalPayload::PolicyReload {
                tier,
                policy_src_sha256,
            } => {
                // Ensure the policy manager is healthy before committing.
                let _ = self
                    .policy_manager
                    .current_bundle()
                    .map_err(|e| GovernanceError::Forbidden(e.to_string()))?;
                let src = row.apply_payload_json.as_deref().ok_or_else(|| {
                    GovernanceError::Internal("policy_reload change missing policy_src".to_owned())
                })?;
                let actual_sha = sha256_hex(src.as_bytes());
                if actual_sha != *policy_src_sha256 {
                    return Err(GovernanceError::Forbidden(
                        "persisted policy source digest disagrees with signed proposal".to_owned(),
                    ));
                }
                // Re-run fixed cvc5 safety proofs at confirm time too (BRIEF.md point 10).
                let verified_sha = self
                    .policy_verifier
                    .verify_candidate_policy(*tier, src)
                    .await
                    .map_err(|e| {
                        GovernanceError::BadRequest(format!(
                            "candidate policy failed fixed safety proofs at confirmation: {e}"
                        ))
                    })?;
                if verified_sha != actual_sha {
                    return Err(GovernanceError::BadRequest(
                        "policy verifier returned mismatched SHA-256".to_owned(),
                    ));
                }
                prepared_policy = Some((*tier, src.to_owned(), actual_sha));
            }
            GovernanceProposalPayload::ConfigAccept {
                config_snapshot_sha256,
                attestation_ca_sha256,
            } => {
                let (live_jcs, live_sha) = canonical_config_snapshot(configured_config)
                    .map_err(GovernanceError::Internal)?;
                let live_ca_sha = compute_attestation_ca_sha256(configured_config);
                if live_sha != *config_snapshot_sha256 || live_ca_sha != *attestation_ca_sha256 {
                    return Err(GovernanceError::Conflict(
                        "icy.toml or attestation CA changed after this proposal was created; create a new proposal"
                            .to_owned(),
                    ));
                }
                let stored_jcs = row.apply_payload_json.as_deref().ok_or_else(|| {
                    GovernanceError::Internal(
                        "config_accept change missing config snapshot payload".to_owned(),
                    )
                })?;
                if stored_jcs != live_jcs {
                    return Err(GovernanceError::Forbidden(
                        "stored config snapshot disagrees with signed hash".to_owned(),
                    ));
                }
                if validate_retail_context {
                    FileRetailContextSource::from_config(configured_config).map_err(|e| {
                        GovernanceError::BadRequest(format!(
                            "candidate icy.toml retail context configuration is invalid: {e}"
                        ))
                    })?;
                }
                if validate_trust {
                    configured_config
                        .security_keys
                        .as_ref()
                        .map(SecurityKeyTrustConfig::from_config)
                        .transpose()
                        .map_err(|e| {
                            GovernanceError::BadRequest(format!(
                                "candidate icy.toml security_keys configuration is invalid: {e}"
                            ))
                        })?;
                }
                let accepted_by = if verified.approver_id == row.initiator_approver_id {
                    format!("change:{}:timelock:{}", row.change_id, verified.approver_id)
                } else {
                    format!(
                        "change:{}:{}+{}",
                        row.change_id, row.initiator_approver_id, verified.approver_id
                    )
                };
                let mut baseline = ConfigBaselineRow {
                    config_snapshot_jcs: live_jcs,
                    config_snapshot_sha256: live_sha,
                    attestation_ca_sha256: live_ca_sha,
                    accepted_at_utc: format_utc(now),
                    accepted_by,
                    change_id: Some(row.change_id.clone()),
                    seal: String::new(),
                };
                baseline.seal = self.sealer.seal_config_baseline(&baseline);
                prepared_baseline = Some(baseline);
            }
            GovernanceProposalPayload::KeyEnroll { .. }
            | GovernanceProposalPayload::KeyRevoke { .. } => {}
        }

        let confirmer_proof = StoredGovernanceProof {
            method: verified.method.as_str().to_owned(),
            approver_id: verified.approver_id.clone(),
            sign_count: verified.sign_count,
            fido2: verified.fido2.clone(),
        };
        let confirmer_proof_json = serde_json::to_string(&confirmer_proof)
            .map_err(|e| GovernanceError::Internal(format!("serialize confirmer proof: {e}")))?;

        let resolved_by = if verified.approver_id == row.initiator_approver_id {
            format!("confirmed_after_24h:{}", verified.approver_id)
        } else {
            format!(
                "co_signed:{}+{}",
                row.initiator_approver_id, verified.approver_id
            )
        };
        let meta = ConfirmGovernanceMeta {
            change_id: row.change_id.clone(),
            confirmer_approver_id: verified.approver_id.clone(),
            confirmer_cred_id: verified.fido2.credential_id_b64url.clone(),
            confirmer_proof_json,
            resolved_by,
        };

        // Serialize policy-file swaps with DB commit so concurrent PolicyReload changes never race.
        let _policy_guard = if matches!(proposal, GovernanceProposalPayload::PolicyReload { .. }) {
            Some(self.policy_apply_lock.lock().await)
        } else {
            None
        };

        let sealer = self.sealer.clone();
        let cred_seal_key = self.credential_seal_key.clone();
        let confirmer_approver = verified.approver_id.clone();
        let confirmer_cred_id = verified.fido2.credential_id_b64url.clone();
        let proposal_for_tx = proposal.clone();
        let baseline_for_tx = prepared_baseline.clone();

        let apply_outcome = self
            .store
            .confirm_and_apply_governance_change(&meta, now, move |tx_row, active_creds, now_str| {
                // 1. Re-verify change row seal inside BEGIN IMMEDIATE.
                if !sealer.verify_change_seal(tx_row) {
                    return Err(
                        "governance change failed external seal verification inside transaction"
                            .to_owned(),
                    );
                }

                // 2. Verify EVERY active credential seal and count distinct active people RIGHT NOW.
                let people = distinct_sealed_people(active_creds, &cred_seal_key)
                    .map_err(|e| e.to_string())?;
                let live_people_count = people.len();
                if live_people_count == 0 {
                    return Err("no active hardware security keys enrolled".to_owned());
                }

                // 3. Ensure BOTH the initiator's credential AND confirmer's credential are still active.
                let initiator_still_active = active_creds
                    .iter()
                    .any(|c| c.credential_id_b64url == tx_row.initiator_cred_id);
                if !initiator_still_active {
                    return Err(
                        "initiator's hardware key was revoked before confirmation; create a new proposal"
                            .to_owned(),
                    );
                }
                let confirmer_still_active = active_creds
                    .iter()
                    .any(|c| c.credential_id_b64url == confirmer_cred_id);
                if !confirmer_still_active {
                    return Err("confirmer's hardware key is no longer active".to_owned());
                }

                // 4. Enforce two-person vs 24-hour timelock rules under the LIVE people count.
                let same_person = confirmer_approver == tx_row.initiator_approver_id;
                if same_person {
                    if tx_row.approval_mode != GovernanceApprovalMode::Timelock24h {
                        return Err(
                            "a second different person (distinct approver_id) is required; a second key for the same person does not count"
                                .to_owned(),
                        );
                    }
                    if live_people_count >= 2 && tx_row.kind != GovernanceChangeKind::KeyRevoke {
                        return Err(format!(
                            "{live_people_count} distinct people are now enrolled; solo 24-hour confirmation is only permitted for removing a key (another enrolled person must co-sign this change)"
                        ));
                    }
                    let confirm_after_raw = tx_row.confirm_after_utc.as_deref().ok_or_else(|| {
                        "timelock proposal missing confirm_after_utc".to_owned()
                    })?;
                    let confirm_after = parse_utc(confirm_after_raw).map_err(|e| e.to_string())?;
                    if now < confirm_after {
                        let remaining_secs = (confirm_after - now).num_seconds().max(1);
                        return Err(format!(
                            "24-hour wait has not elapsed yet ({remaining_secs}s remaining; confirmable at {confirm_after_raw})"
                        ));
                    }
                }

                // 5. Build the exact atomic DB effect for this proposal.
                match &proposal_for_tx {
                    GovernanceProposalPayload::KeyEnroll {
                        approver_id,
                        credential_id_b64url,
                        aaguid,
                        p256_pubkey_sec1_hex,
                    } => {
                        let raw_rec = tx_row.apply_payload_json.as_deref().ok_or_else(|| {
                            "key_enroll change missing attested credential payload".to_owned()
                        })?;
                        let rec: Fido2CredentialRecord = serde_json::from_str(raw_rec)
                            .map_err(|e| format!("corrupt attested credential JSON: {e}"))?;
                        if !cred_seal_key.verify_record(&rec) {
                            return Err(
                                "attested credential payload failed external seal verification"
                                    .to_owned(),
                            );
                        }
                        if rec.approver_id != *approver_id
                            || rec.credential_id_b64url != *credential_id_b64url
                            || rec.aaguid != *aaguid
                            || rec.p256_pubkey_sec1_hex != *p256_pubkey_sec1_hex
                        {
                            return Err(
                                "attested credential payload disagrees with signed proposal"
                                    .to_owned(),
                            );
                        }
                        Ok(GovernanceApplyEffect::InsertCredential(rec))
                    }
                    GovernanceProposalPayload::KeyRevoke {
                        credential_id_b64url,
                        ..
                    } => {
                        let target_cred = active_creds
                            .iter()
                            .find(|c| c.credential_id_b64url == *credential_id_b64url)
                            .ok_or_else(|| {
                                "target hardware key not found or already revoked".to_owned()
                            })?;
                        let remaining_active = active_creds
                            .iter()
                            .filter(|c| c.credential_id_b64url != *credential_id_b64url)
                            .count();
                        if remaining_active == 0 {
                            return Err(
                                "cannot revoke the last remaining active hardware security key; enroll a replacement key first"
                                    .to_owned(),
                            );
                        }
                        let revoked_seal = cred_seal_key.seal_fields(
                            &target_cred.credential_id_b64url,
                            &target_cred.approver_id,
                            &target_cred.aaguid,
                            &target_cred.p256_pubkey_sec1_hex,
                            &target_cred.created_at_utc,
                            Some(now_str),
                        );
                        Ok(GovernanceApplyEffect::RevokeCredential {
                            credential_id_b64url: credential_id_b64url.clone(),
                            revoked_at_utc: now_str.to_owned(),
                            revoked_seal,
                        })
                    }
                    GovernanceProposalPayload::ConfigAccept { .. } => {
                        let baseline = baseline_for_tx.ok_or_else(|| {
                            "missing prepared config baseline".to_owned()
                        })?;
                        Ok(GovernanceApplyEffect::UpdateConfigBaseline(baseline))
                    }
                    GovernanceProposalPayload::PolicyReload { .. } => {
                        Ok(GovernanceApplyEffect::MarkAppliedOnly)
                    }
                }
            })
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?;

        let applied_row = match apply_outcome {
            ApplyGovernanceOutcome::Applied(r) => *r,
            ApplyGovernanceOutcome::NotFound => {
                return Err(GovernanceError::NotFound(format!(
                    "governance change '{change_id}' not found"
                )));
            }
            ApplyGovernanceOutcome::AlreadyResolved(status) => {
                return Err(GovernanceError::Conflict(format!(
                    "governance change was already resolved ({status})"
                )));
            }
            ApplyGovernanceOutcome::Expired => {
                return Err(GovernanceError::Gone(
                    "governance change lapsed before confirmation".to_owned(),
                ));
            }
            ApplyGovernanceOutcome::Denied(reason) => {
                return Err(GovernanceError::Forbidden(reason));
            }
        };

        let view = row_to_view(&applied_row, now)?;

        match proposal {
            GovernanceProposalPayload::KeyEnroll {
                approver_id,
                credential_id_b64url,
                ..
            } => Ok(ConfirmedGovernanceOutcome::KeyEnrolled {
                change: view,
                credential_id_b64url,
                approver_id,
            }),
            GovernanceProposalPayload::KeyRevoke {
                credential_id_b64url,
                ..
            } => Ok(ConfirmedGovernanceOutcome::KeyRevoked {
                change: view,
                credential_id_b64url,
            }),
            GovernanceProposalPayload::PolicyReload { .. } => {
                let (tier, policy_src, policy_src_sha256) =
                    prepared_policy.expect("prepared above");
                let init_proof: StoredGovernanceProof =
                    serde_json::from_str(&applied_row.initiator_proof_json).map_err(|e| {
                        GovernanceError::Internal(format!("corrupt initiator_proof_json: {e}"))
                    })?;
                let proof_record = PolicyProofRecord {
                    verifier: "cedar-policy-symcc+cvc5".to_owned(),
                    invariants_checked: crate::ads::control::REQUIRED_INVARIANTS_LIST
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect(),
                    proven_at_utc: format_utc(now),
                    approved_by: init_proof.approver_id,
                    credential_id_b64url: init_proof.fido2.credential_id_b64url,
                    nonce_b64url: init_proof.fido2.nonce_b64url,
                    authenticator_data_b64url: init_proof.fido2.authenticator_data_b64url,
                    signature_b64url: init_proof.fido2.signature_b64url,
                    client_data_json_b64url: init_proof.fido2.client_data_json_b64url,
                    second_approved_by: Some(verified.approver_id),
                    second_credential_id_b64url: Some(verified.fido2.credential_id_b64url),
                    second_nonce_b64url: Some(verified.fido2.nonce_b64url),
                    second_authenticator_data_b64url: Some(
                        verified.fido2.authenticator_data_b64url,
                    ),
                    second_signature_b64url: Some(verified.fido2.signature_b64url),
                    second_client_data_json_b64url: verified.fido2.client_data_json_b64url,
                    governance_change_id: Some(applied_row.change_id),
                    disk_seal_hex: None,
                };
                let bundle = self
                    .policy_manager
                    .apply_approved_tier_reload(tier, policy_src, policy_src_sha256, proof_record)
                    .await
                    .map_err(|e| {
                        GovernanceError::Internal(format!("persist policy failed: {e}"))
                    })?;

                Ok(ConfirmedGovernanceOutcome::PolicyReloaded {
                    change: view,
                    bundle,
                })
            }
            GovernanceProposalPayload::ConfigAccept { .. } => {
                let baseline = prepared_baseline.expect("prepared above");
                Ok(ConfirmedGovernanceOutcome::ConfigAccepted {
                    change: view,
                    accepted_at_utc: baseline.accepted_at_utc,
                    accepted_by: baseline.accepted_by,
                })
            }
        }
    }

    /// Cancels a `PENDING` governance change (whether `timelock_24h` or `two_people`).
    ///
    /// Authorized by EITHER any active enrolled person's hardware proof (`change_cancel`) OR the
    /// admin password. TOTP proofs are unconditionally refused.
    pub async fn cancel_change<S: PasskeyStore>(
        &self,
        passkey: &PasskeyManager,
        passkey_store: &S,
        change_id: &str,
        proof: Option<ChangeAuthProof>,
        admin_authenticated: bool,
        now: DateTime<Utc>,
    ) -> Result<String, GovernanceError> {
        let row = self
            .store
            .get_governance_change(change_id)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?
            .ok_or_else(|| {
                GovernanceError::NotFound(format!("governance change '{change_id}' not found"))
            })?;

        match row.status {
            GovernanceChangeStatus::Pending => {}
            GovernanceChangeStatus::Expired => {
                return Err(GovernanceError::Gone(
                    "governance change has already expired".to_owned(),
                ));
            }
            other => {
                return Err(GovernanceError::Conflict(format!(
                    "governance change is already resolved ({other})"
                )));
            }
        }

        let cancelled_by = if let Some(auth_proof) = proof {
            let proposal_hash_32 = decode_hex_32(&row.proposal_hash_hex, "proposal_hash_hex")?;
            let verified = self
                .verify_change_proof(
                    passkey,
                    passkey_store,
                    ChangeNoncePurpose::ChangeCancel,
                    &row.proposal_hash_hex,
                    &proposal_hash_32,
                    Some(&row.change_id),
                    auth_proof,
                    now,
                )
                .await?;
            format!("key:{}", verified.approver_id)
        } else if admin_authenticated {
            "admin_password".to_owned()
        } else {
            return Err(GovernanceError::Unauthorized(
                "cancelling a pending governance change requires an enrolled hardware key or the admin password"
                    .to_owned(),
            ));
        };

        match self
            .store
            .cancel_governance_change(change_id, &cancelled_by, now)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?
        {
            CancelGovernanceOutcome::Cancelled => Ok(cancelled_by),
            CancelGovernanceOutcome::NotFound => Err(GovernanceError::NotFound(format!(
                "governance change '{change_id}' not found"
            ))),
            CancelGovernanceOutcome::Expired => Err(GovernanceError::Gone(
                "governance change has already expired".to_owned(),
            )),
            CancelGovernanceOutcome::AlreadyResolved(status) => Err(GovernanceError::Conflict(
                format!("governance change is already resolved ({status})"),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_change_proof<S: PasskeyStore>(
        &self,
        passkey: &PasskeyManager,
        passkey_store: &S,
        expected_purpose: ChangeNoncePurpose,
        expected_proposal_hash_hex: &str,
        expected_proposal_hash_32: &[u8; 32],
        expected_change_id: Option<&str>,
        proof: ChangeAuthProof,
        now: DateTime<Utc>,
    ) -> Result<VerifiedHardwareApproval, GovernanceError> {
        let hw_proof = proof.into_hardware_proof()?;
        let nonce_b64url = hw_proof.nonce_b64url();
        let nonce_bytes = decode_b64url_32(nonce_b64url, "nonce_b64url")?;

        // 1. Burn the single-use nonce atomically FIRST so even a failed check permanently consumes it.
        let nonce_row = self
            .store
            .take_ads_change_nonce(nonce_b64url, now)
            .await
            .map_err(|e| GovernanceError::Storage(e.to_string()))?
            .ok_or_else(|| {
                GovernanceError::Unauthorized(
                    "unknown, expired, or already-used governance nonce".to_owned(),
                )
            })?;

        if parse_utc(&nonce_row.expires_at_utc)? <= now {
            return Err(GovernanceError::Unauthorized(
                "governance nonce has expired".to_owned(),
            ));
        }
        if nonce_row.purpose != expected_purpose {
            return Err(GovernanceError::Unauthorized(
                "governance nonce purpose mismatch".to_owned(),
            ));
        }
        if nonce_row.proposal_hash_hex != expected_proposal_hash_hex {
            return Err(GovernanceError::Unauthorized(
                "governance nonce was issued for a different proposal hash".to_owned(),
            ));
        }
        if let Some(cid) = expected_change_id
            && nonce_row.change_id.as_deref() != Some(cid)
        {
            return Err(GovernanceError::Unauthorized(
                "governance cancel nonce was issued for a different change_id".to_owned(),
            ));
        }

        // 2. Compute exact domain-separated signing digest and verify through the unified FIDO2 check.
        let expected_digest = match expected_purpose {
            ChangeNoncePurpose::ChangeApprove => {
                compute_change_approve_signing_digest(expected_proposal_hash_32, &nonce_bytes)
            }
            ChangeNoncePurpose::ChangeCancel => {
                let cid = expected_change_id.ok_or_else(|| {
                    GovernanceError::BadRequest("missing change_id for cancel proof".to_owned())
                })?;
                compute_change_cancel_signing_digest(cid, expected_proposal_hash_32, &nonce_bytes)
            }
        };

        passkey
            .verify_hardware_proof_against_digest(
                passkey_store,
                &nonce_row.approver_id,
                &expected_digest,
                &hw_proof,
            )
            .await
            .map_err(map_passkey_error)
    }
}

fn distinct_sealed_people(
    active_creds: &[Fido2CredentialRecord],
    seal_key: &CredentialSealKey,
) -> Result<Vec<String>, GovernanceError> {
    let mut people = BTreeSet::new();
    for cred in active_creds {
        if cred.revoked_at_utc.is_some() {
            continue;
        }
        if !seal_key.verify_record(cred) {
            return Err(GovernanceError::Forbidden(format!(
                "stored hardware key '{}' failed external seal verification (database tampering suspected)",
                cred.credential_id_b64url
            )));
        }
        people.insert(cred.approver_id.clone());
    }
    Ok(people.into_iter().collect())
}

fn row_to_view(
    row: &GovernanceChangeRow,
    now: DateTime<Utc>,
) -> Result<GovernanceChangeView, GovernanceError> {
    let proposal: GovernanceProposalPayload = serde_json::from_str(&row.proposal_payload_jcs)
        .map_err(|e| GovernanceError::Internal(format!("corrupt proposal JCS: {e}")))?;
    let alert_status: AdsAlertDelivery = serde_json::from_str(&row.alert_status_json)
        .map_err(|e| GovernanceError::Internal(format!("corrupt alert_status_json: {e}")))?;
    let timelock_ready = match (row.status, row.confirm_after_utc.as_deref()) {
        (GovernanceChangeStatus::Pending, Some(ts)) => {
            let confirm_after = parse_utc(ts)?;
            let expires_at = parse_utc(&row.expires_at_utc)?;
            now >= confirm_after && now < expires_at
        }
        _ => false,
    };

    Ok(GovernanceChangeView {
        change_id: row.change_id.clone(),
        kind: row.kind,
        approval_mode: row.approval_mode,
        status: row.status,
        proposal,
        proposal_hash_hex: row.proposal_hash_hex.clone(),
        initiator_approver_id: row.initiator_approver_id.clone(),
        initiator_cred_id: row.initiator_cred_id.clone(),
        initiator_people_count: row.initiator_people_count,
        confirm_after_utc: row.confirm_after_utc.clone(),
        expires_at_utc: row.expires_at_utc.clone(),
        created_at_utc: row.created_at_utc.clone(),
        resolved_at_utc: row.resolved_at_utc.clone(),
        resolved_by: row.resolved_by.clone(),
        confirmer_approver_id: row.confirmer_approver_id.clone(),
        alert_status,
        timelock_ready,
    })
}

fn map_passkey_error(err: crate::error::LocalError) -> GovernanceError {
    match err {
        crate::error::LocalError::Denied(msg) => {
            if msg.contains("admin password")
                || msg.contains("unregistered")
                || msg.contains("nonce")
                || msg.contains("FIDO2 assertion rejected")
                || msg.contains("different approver")
            {
                GovernanceError::Unauthorized(msg)
            } else {
                GovernanceError::Forbidden(msg)
            }
        }
        crate::error::LocalError::Store(e) => GovernanceError::Storage(e.to_string()),
        other => GovernanceError::BadRequest(other.to_string()),
    }
}

fn decode_hex_32(raw: &str, field: &str) -> Result<[u8; 32], GovernanceError> {
    let bytes = hex::decode(raw)
        .map_err(|_| GovernanceError::BadRequest(format!("invalid hex for {field}")))?;
    bytes.try_into().map_err(|_| {
        GovernanceError::BadRequest(format!("{field} must be 32 bytes (64 hex chars)"))
    })
}

fn decode_b64url_32(raw: &str, field: &str) -> Result<[u8; 32], GovernanceError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| GovernanceError::BadRequest(format!("invalid base64url for {field}")))?;
    bytes
        .try_into()
        .map_err(|_| GovernanceError::BadRequest(format!("{field} must decode to 32 bytes")))
}

fn format_utc(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_utc(raw: &str) -> Result<DateTime<Utc>, GovernanceError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| GovernanceError::Internal(format!("invalid RFC 3339 timestamp '{raw}'")))
}

fn hmac_sha256_32(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn verify_hex_hmac(presented_hex: &str, expected_hex: &str) -> bool {
    if presented_hex.len() != 64 || expected_hex.len() != 64 {
        return false;
    }
    let (Ok(a), Ok(b)) = (hex::decode(presented_hex), hex::decode(expected_hex)) else {
        return false;
    };
    a.len() == 32 && b.len() == 32 && bool::from(a.as_slice().ct_eq(b.as_slice()))
}

fn len_prefix(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn opt_len_prefix(hasher: &mut Sha256, opt: Option<&str>) {
    match opt {
        Some(s) => {
            hasher.update([1u8]);
            len_prefix(hasher, s.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn tcp_host_check_accepts_only_loopback_with_exact_bound_port() {
        for ok in [
            "localhost:8737",
            "LOCALHOST:8737",
            "LocalHost:8737",
            "127.0.0.1:8737",
            "[::1]:8737",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_str(ok).unwrap());
            assert!(
                validate_ads_tcp_host_headers(&h, 8737).is_ok(),
                "expected '{ok}' to be accepted on bound port 8737"
            );
        }

        // Missing Host
        assert_eq!(
            validate_ads_tcp_host_headers(&HeaderMap::new(), 8737),
            Err(HostCheckError::MissingHost)
        );

        // Duplicate Host headers
        let mut dup = HeaderMap::new();
        dup.append(header::HOST, HeaderValue::from_static("localhost:8737"));
        dup.append(header::HOST, HeaderValue::from_static("evil.example:8737"));
        assert_eq!(
            validate_ads_tcp_host_headers(&dup, 8737),
            Err(HostCheckError::MultipleHostHeaders)
        );

        for bad in [
            "",
            "localhost",
            "127.0.0.1",
            "[::1]",
            "localhost:8738",
            "127.0.0.1:8738",
            "[::1]:8738",
            "localhost:08737",
            "localhost:0",
            "localhost.:8737",
            "evil.example:8737",
            "evil.localhost:8737",
            "localhost.evil.example:8737",
            "127.0.0.2:8737",
            "0.0.0.0:8737",
            "2130706433:8737",
            "[0:0:0:0:0:0:0:1]:8737",
            "localhost@evil.com:8737",
            "localhost:8737/ads",
            " localhost:8737",
        ] {
            assert!(
                validate_ads_tcp_host_value(bad, 8737).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn proposal_hash_changes_on_any_mutation_and_digests_are_domain_separated() {
        let p1 = GovernanceProposalPayload::PolicyReload {
            tier: PolicyTier::Auto,
            policy_src_sha256: hex::encode([0x11; 32]),
        };
        let p2 = GovernanceProposalPayload::PolicyReload {
            tier: PolicyTier::Auto,
            policy_src_sha256: hex::encode([0x12; 32]),
        };
        let (_, h1, d1) = compute_proposal_jcs_and_hash(&p1).unwrap();
        let (_, h2, d2) = compute_proposal_jcs_and_hash(&p2).unwrap();
        assert_ne!(h1, h2);

        let nonce = [0xAA; 32];
        let approve_1 = compute_change_approve_signing_digest(&d1, &nonce);
        let approve_2 = compute_change_approve_signing_digest(&d2, &nonce);
        let cancel_1 = compute_change_cancel_signing_digest("chg-1", &d1, &nonce);
        let cancel_other = compute_change_cancel_signing_digest("chg-2", &d1, &nonce);

        assert_ne!(approve_1, approve_2);
        assert_ne!(approve_1, cancel_1);
        assert_ne!(cancel_1, cancel_other);
    }
}
