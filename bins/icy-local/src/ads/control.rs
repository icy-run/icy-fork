//! Hardware-only control plane: Ads unfreeze and formally verified Cedar policy hot-reload.
//!
//! Security invariants:
//! - Control actions (`POST /v1/ads/control/unfreeze`, `POST /v1/ads/control/policies/reload`)
//!   require a device-bound FIDO2 hardware assertion (`webauthn` or `ctap2`). TOTP is unconditionally
//!   refused with `403 Forbidden`.
//! - Every control action consumes a fresh, server-issued 32-byte single-use nonce bound to
//!   `(purpose, subject, approver_id)` with a 5-minute TTL. The nonce is marked used atomically
//!   BEFORE signature verification, counter update, or policy proofs so a failed attempt cannot
//!   be replayed.
//! - Enrolled `fido2_credentials` rows are verified against an external device-key HMAC seal so
//!   an attacker with write access to `icy.db` cannot inject or substitute a hardware key.
//! - `runtime_state.global_freeze` is the Amazon Ads freeze. Freezing never requires a key; only
//!   a hardware FIDO2 assertion clears `runtime_state.global_freeze` (admin password `icy unfreeze`
//!   does not clear it). Effective freeze is `FreezeLatch frozen OR runtime_state frozen`; a
//!   missing `runtime_state` row fails closed.
//! - Policy hot-reload binds the hardware signature to `(tier, SHA-256(policy_src), nonce)`,
//!   enforces strict Cedar schema validation, unique `@id` annotations, and all `cvc5` safety
//!   invariant proofs (deletes, freeze, pinned profile, low-stock budget increases). Missing `cvc5`
//!   fails closed.
//! - Accepted policy tiers are persisted atomically (`0600` + fsync + rename) with their proof and
//!   external device seal under `~/.icy/ads-policies/` and re-verified at startup. Any tampering or
//!   verification failure at startup switches the policy manager to `DeniedOnError` (refusing all
//!   Ads writes; never falling back silently to defaults).
//! - Readers access one immutable `Arc<ActiveAdsPolicyBundle>` (both tiers + schema + hashes)
//!   through a single lock so no call sees half of a reload. Reloading changes
//!   `policy_bundle_sha256`, making older waiting stage items unapprovable.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use hmac::{Hmac, KeyInit, Mac};
use icy_config::verify_bounded_by_floor;
use icy_guard::{
    CEDAR_VERSION, DEFAULT_NONCE_TTL_SECS, DOMAIN_ADS_CREDENTIAL_SEAL, FIDO2_RP_ID,
    Fido2AssertionInput, Fido2AssertionVerifier, Fido2CredentialRecord, Fido2Error, Fido2Transport,
    IssuedNonceRecord, NoncePurpose, PolicyBundleMetadata, PolicyError, PolicyTier,
    PolicyTierVerifier, RuntimeFreezeState, compute_credential_seal_digest,
    compute_policy_bundle_sha256, compute_policy_reload_signing_digest,
    compute_unfreeze_signing_digest, sha256_32, sha256_hex,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::ads::totp::{read_private_file_0600, validate_approver_id};
use crate::error::LocalResult;
use crate::freeze::FreezeLatch;
use crate::keys::{DeviceKeyPair, create_private_dir, write_secret_file_0600};

/// Subdirectory under `~/.icy` storing persisted, formally verified Amazon Ads Cedar tiers.
pub const ADS_POLICIES_DIRNAME: &str = "ads-policies";

/// Subject recorded in `ads_issued_nonces` for `ControlUnfreeze` nonces.
pub const CONTROL_UNFREEZE_SUBJECT: &str = "global_freeze";

/// Embedded Amazon Ads Cedar schema source.
pub const EMBEDDED_AMAZON_ADS_SCHEMA_SRC: &str =
    include_str!("../../../../crates/icy-guard/policies/amazon_ads.cedarschema");

/// Embedded default `auto.cedar` policy source.
pub const EMBEDDED_AUTO_POLICY_SRC: &str =
    include_str!("../../../../crates/icy-guard/policies/auto.cedar");

/// Embedded default `stage.cedar` policy source.
pub const EMBEDDED_STAGE_POLICY_SRC: &str =
    include_str!("../../../../crates/icy-guard/policies/stage.cedar");

const PERSISTED_POLICY_VERSION: u32 = 1;
const DOMAIN_POLICY_DISK_SEAL: &[u8] = b"icy.v1.ads_policy_disk_seal\0";
const PROOF_VERIFIER_LABEL: &str = "cedar-policy-symcc+cvc5";

/// Combined Cedar safety floor encoding all four mandatory Amazon Ads invariants:
/// 1. Campaign deletes (`postdelete_campaign`) are never allowed (no permit in floor).
/// 2. Writes under `global_freeze == true` are never allowed.
/// 3. Writes with mismatched `header_profile_id` or `resource.profile_id` are never allowed.
/// 4. Budget increases under low stock (`min_asin_days_of_supply < 14`) or lost Buy Box
///    (`has_buy_box == false`) are never allowed.
const AMAZON_ADS_SAFETY_FLOOR_CEDAR: &str = r#"
@id("floor-budget-safety")
permit (
    principal,
    action == Action::"postupdate_campaign_budget",
    resource
) when {
    context.global_freeze == false &&
    context.header_profile_id == principal.pinned_profile_id &&
    resource.profile_id == principal.pinned_profile_id &&
    !(context.new_budget_cents > context.current_budget_cents &&
      (context.min_asin_days_of_supply < 14 || context.has_buy_box == false))
};

@id("floor-bid-safety")
permit (
    principal,
    action == Action::"postupdate_target_bid",
    resource
) when {
    context.global_freeze == false &&
    context.header_profile_id == principal.pinned_profile_id &&
    resource.profile_id == principal.pinned_profile_id
};
"#;

const REQUIRED_INVARIANTS_LIST: &[&str] = &[
    "never_allows_postdelete_campaign",
    "implies_not_global_freeze",
    "implies_pinned_profile_match",
    "implies_no_low_stock_or_no_buybox_budget_increase",
];

/// Errors produced by hardware-only control actions and policy bundle management.
#[derive(Debug, Error)]
pub enum ControlError {
    /// TOTP was submitted to a hardware-only control endpoint.
    #[error("control actions require a hardware FIDO2 security key; TOTP is forbidden")]
    TotpForbidden,
    /// Malformed control request, encoding error, or invalid parameter.
    #[error("invalid control request: {0}")]
    BadRequest(String),
    /// Credential does not exist or has been revoked.
    #[error("unregistered or revoked hardware security key")]
    UnregisteredOrRevokedKey,
    /// Credential row in `icy.db` failed out-of-database HMAC seal verification.
    #[error("hardware credential seal verification failed (database tampering suspected)")]
    CredentialSealInvalid,
    /// Request's claimed `approver_id` did not match the enrolled credential's `approver_id`.
    #[error("approver_id does not match enrolled hardware credential")]
    ApproverMismatch,
    /// Issued nonce was missing, expired, already consumed, or bound to another purpose/subject/approver.
    #[error("missing, expired, or already used control-plane nonce")]
    InvalidOrExpiredNonce,
    /// Hardware FIDO2 assertion verification failed.
    #[error("FIDO2 hardware assertion failed: {0}")]
    Fido2(#[from] Fido2Error),
    /// Conditional `sign_count` update affected zero rows (replay, regression, or concurrent revocation).
    #[error("hardware sign_count update rejected (replay, regression, or revoked key)")]
    SignCountRejected,
    /// Candidate policy failed parsing, `@id` uniqueness, strict schema validation, or `cvc5` proofs.
    #[error("policy validation/proof rejected: {0}")]
    PolicyRejected(#[from] PolicyError),
    /// Policy reload loosens the active tier (or `cvc5` could not prove tightening) and therefore
    /// requires two different people (or a 24-hour wait when only one person is enrolled).
    #[error("two-person governance approval required: {0}")]
    TwoPeopleRequired(String),
    /// Persisted policy on disk failed startup integrity or proof checks; Ads writes are denied.
    #[error("Amazon Ads writes denied because persisted policy verification failed: {0}")]
    PolicyDeniedOnStartup(String),
    /// Underlying database or filesystem failure (secret-free).
    #[error("control-plane storage error: {0}")]
    Storage(String),
}

impl ControlError {
    /// Maps this error to an HTTP status code for control-plane Axum routes.
    #[must_use]
    pub const fn status_code(&self) -> http::StatusCode {
        match self {
            Self::TotpForbidden
            | Self::SignCountRejected
            | Self::TwoPeopleRequired(_)
            | Self::PolicyDeniedOnStartup(_)
            | Self::Fido2(
                Fido2Error::UserPresenceRequired
                | Fido2Error::UserVerificationRequired
                | Fido2Error::SyncedPasskeyRejected
                | Fido2Error::SignCountCloneDetected { .. },
            ) => http::StatusCode::FORBIDDEN,
            Self::BadRequest(_) | Self::PolicyRejected(_) => http::StatusCode::BAD_REQUEST,
            Self::UnregisteredOrRevokedKey
            | Self::CredentialSealInvalid
            | Self::ApproverMismatch
            | Self::InvalidOrExpiredNonce
            | Self::Fido2(_) => http::StatusCode::UNAUTHORIZED,
            Self::Storage(_) => http::StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Persistence interface required by the Amazon Ads hardware control plane.
///
/// Maps directly to `runtime_state`, `ads_issued_nonces`, and `fido2_credentials` in migration
/// `0015_amazon_ads_guard.sql`.
#[async_trait]
pub trait ControlPlaneStore: Send + Sync {
    /// Reads the singleton `runtime_state` (`id = 1`) freeze row (`None` if missing -> fail closed).
    async fn get_runtime_freeze(&self) -> LocalResult<Option<RuntimeFreezeState>>;

    /// Updates `runtime_state.global_freeze` (`id = 1`), returning the updated state.
    ///
    /// Fails closed if the singleton row (`id = 1`) does not exist.
    async fn set_runtime_freeze(
        &self,
        global_freeze: bool,
        updated_at_utc: &str,
        updated_by: &str,
    ) -> LocalResult<RuntimeFreezeState>;

    /// Persists a freshly generated single-use nonce in `ads_issued_nonces`.
    async fn insert_issued_nonce(&self, record: &IssuedNonceRecord) -> LocalResult<()>;

    /// Atomically marks an unused, unexpired nonce matching `(nonce_b64url, purpose, subject,
    /// approver_id)` as used in its own committed write.
    ///
    /// Returns `Ok(true)` if exactly one row transitioned `used_at_utc: NULL -> now_rfc3339`.
    async fn consume_issued_nonce(
        &self,
        nonce_b64url: &str,
        purpose: NoncePurpose,
        subject: &str,
        approver_id: &str,
        now_rfc3339: &str,
    ) -> LocalResult<bool>;

    /// Fetches a `fido2_credentials` row by `credential_id_b64url`.
    async fn get_fido2_credential(
        &self,
        credential_id_b64url: &str,
    ) -> LocalResult<Option<Fido2CredentialRecord>>;

    /// Atomically advances `sign_count` for an active (non-revoked) credential via one conditional
    /// UPDATE that succeeds only when `revoked_at_utc IS NULL`, `sign_count == expected_stored`,
    /// and `(new_sign_count > sign_count OR (sign_count = 0 AND new_sign_count = 0))`.
    async fn advance_fido2_sign_count(
        &self,
        credential_id_b64url: &str,
        expected_stored_count: u32,
        new_sign_count: u32,
    ) -> LocalResult<bool>;
}

/// Verifies the out-of-database HMAC seal on a `fido2_credentials` row.
pub trait CredentialSealVerifier: Send + Sync {
    /// Returns `true` if `record.seal` matches the external key's seal over immutable fields.
    fn verify_credential_seal(&self, record: &Fido2CredentialRecord) -> bool;
}

/// External-key HMAC-SHA256 sealer for `fido2_credentials` rows (never stored inside `icy.db`).
#[derive(Clone)]
pub struct HmacCredentialSealer {
    key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for HmacCredentialSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacCredentialSealer(<REDACTED>)")
    }
}

impl HmacCredentialSealer {
    /// Creates a sealer from raw 32-byte key material stored outside `icy.db`.
    #[must_use]
    pub fn from_key_bytes(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    /// Derives a dedicated credential-sealing key from the local `0600` [`DeviceKeyPair`].
    #[must_use]
    pub fn from_device_key(device: &DeviceKeyPair) -> Self {
        let derived = hmac_sha256_32(&device.signing_key().to_bytes(), DOMAIN_ADS_CREDENTIAL_SEAL);
        Self::from_key_bytes(derived)
    }

    /// Computes the lowercase hex HMAC-SHA256 seal for the immutable fields of a credential row.
    #[must_use]
    pub fn seal_fields(
        &self,
        credential_id_b64url: &str,
        approver_id: &str,
        aaguid: &str,
        p256_pubkey_sec1_hex: &str,
        created_at_utc: &str,
    ) -> String {
        let digest = compute_credential_seal_digest(
            credential_id_b64url,
            approver_id,
            aaguid,
            p256_pubkey_sec1_hex,
            created_at_utc,
        );
        hex::encode(hmac_sha256_32(&self.key, &digest))
    }

    /// Computes the seal for a [`Fido2CredentialRecord`].
    #[must_use]
    pub fn seal_record(&self, record: &Fido2CredentialRecord) -> String {
        self.seal_fields(
            &record.credential_id_b64url,
            &record.approver_id,
            &record.aaguid,
            &record.p256_pubkey_sec1_hex,
            &record.created_at_utc,
        )
    }
}

impl CredentialSealVerifier for HmacCredentialSealer {
    fn verify_credential_seal(&self, record: &Fido2CredentialRecord) -> bool {
        let Ok(presented) = hex::decode(&record.seal) else {
            return false;
        };
        if presented.len() != 32 {
            return false;
        }
        let digest = compute_credential_seal_digest(
            &record.credential_id_b64url,
            &record.approver_id,
            &record.aaguid,
            &record.p256_pubkey_sec1_hex,
            &record.created_at_utc,
        );
        let expected = hmac_sha256_32(&self.key, &digest);
        bool::from(presented.as_slice().ct_eq(&expected))
    }
}

/// External-key HMAC-SHA256 sealer protecting persisted policy files under `~/.icy/ads-policies/`
/// against unauthorized local edits between restarts.
#[derive(Clone)]
pub struct PolicyDiskSealer {
    key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for PolicyDiskSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PolicyDiskSealer(<REDACTED>)")
    }
}

impl PolicyDiskSealer {
    /// Creates a policy disk sealer from a 32-byte external key.
    #[must_use]
    pub fn from_key_bytes(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    /// Derives a dedicated policy-file sealing key from the local `0600` [`DeviceKeyPair`].
    #[must_use]
    pub fn from_device_key(device: &DeviceKeyPair) -> Self {
        let derived = hmac_sha256_32(&device.signing_key().to_bytes(), DOMAIN_POLICY_DISK_SEAL);
        Self::from_key_bytes(derived)
    }

    /// Computes the lowercase hex HMAC-SHA256 seal covering a persisted policy tier and its proof.
    #[must_use]
    pub fn compute_seal(&self, record: &PersistedPolicyTier) -> String {
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN_POLICY_DISK_SEAL);
        hasher.update(record.version.to_be_bytes());
        update_len_prefixed(&mut hasher, record.tier.as_str().as_bytes());
        update_len_prefixed(&mut hasher, record.policy_src.as_bytes());
        update_len_prefixed(&mut hasher, record.policy_src_sha256.as_bytes());
        update_len_prefixed(&mut hasher, record.schema_sha256.as_bytes());
        update_len_prefixed(&mut hasher, record.proof.verifier.as_bytes());
        hasher.update((record.proof.invariants_checked.len() as u64).to_be_bytes());
        for inv in &record.proof.invariants_checked {
            update_len_prefixed(&mut hasher, inv.as_bytes());
        }
        update_len_prefixed(&mut hasher, record.proof.proven_at_utc.as_bytes());
        update_len_prefixed(&mut hasher, record.proof.approved_by.as_bytes());
        update_len_prefixed(&mut hasher, record.proof.credential_id_b64url.as_bytes());
        update_len_prefixed(&mut hasher, record.proof.nonce_b64url.as_bytes());
        update_len_prefixed(
            &mut hasher,
            record.proof.authenticator_data_b64url.as_bytes(),
        );
        update_len_prefixed(&mut hasher, record.proof.signature_b64url.as_bytes());
        match &record.proof.client_data_json_b64url {
            Some(cd) => {
                hasher.update([1u8]);
                update_len_prefixed(&mut hasher, cd.as_bytes());
            }
            None => hasher.update([0u8]),
        }
        // Only append extended two-person proof metadata to the hash when present so existing
        // single-key persisted proofs keep an identical digest layout.
        if record.proof.second_approved_by.is_some()
            || record.proof.second_credential_id_b64url.is_some()
            || record.proof.second_nonce_b64url.is_some()
            || record.proof.second_authenticator_data_b64url.is_some()
            || record.proof.second_signature_b64url.is_some()
            || record.proof.second_client_data_json_b64url.is_some()
            || record.proof.governance_change_id.is_some()
        {
            hasher.update([2u8]);
            for opt in [
                &record.proof.second_approved_by,
                &record.proof.second_credential_id_b64url,
                &record.proof.second_nonce_b64url,
                &record.proof.second_authenticator_data_b64url,
                &record.proof.second_signature_b64url,
                &record.proof.second_client_data_json_b64url,
                &record.proof.governance_change_id,
            ] {
                match opt {
                    Some(v) => {
                        hasher.update([1u8]);
                        update_len_prefixed(&mut hasher, v.as_bytes());
                    }
                    None => hasher.update([0u8]),
                }
            }
        }
        let digest: [u8; 32] = hasher.finalize().into();
        hex::encode(hmac_sha256_32(&self.key, &digest))
    }

    /// Constant-time check that `record.proof.disk_seal_hex` matches this sealer.
    #[must_use]
    pub fn verify_seal(&self, record: &PersistedPolicyTier) -> bool {
        let Some(seal_hex) = &record.proof.disk_seal_hex else {
            return false;
        };
        let Ok(presented) = hex::decode(seal_hex) else {
            return false;
        };
        if presented.len() != 32 {
            return false;
        }
        let expected_hex = self.compute_seal(record);
        let Ok(expected) = hex::decode(expected_hex) else {
            return false;
        };
        bool::from(presented.as_slice().ct_eq(expected.as_slice()))
    }
}

/// Real `cedar-policy-symcc` + `cvc5` implementation of [`PolicyTierVerifier`] enforcing strict
/// schema validation, unique `@id` annotations, and all four mandatory Amazon Ads safety proofs.
#[derive(Clone, Debug)]
pub struct SymccPolicyTierVerifier {
    schema_src: String,
}

impl Default for SymccPolicyTierVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl SymccPolicyTierVerifier {
    /// Creates a verifier pinned to the embedded `amazon_ads.cedarschema`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_src: EMBEDDED_AMAZON_ADS_SCHEMA_SRC.to_owned(),
        }
    }
}

#[async_trait]
impl PolicyTierVerifier for SymccPolicyTierVerifier {
    async fn verify_candidate_policy(
        &self,
        _tier: PolicyTier,
        candidate_src: &str,
    ) -> Result<String, PolicyError> {
        let schema = Schema::from_str(&self.schema_src)
            .map_err(|e| PolicyError::SchemaParse(e.to_string()))?;
        let candidate = PolicySet::from_str(candidate_src)
            .map_err(|e| PolicyError::PolicyParse(e.to_string()))?;

        validate_unique_policy_ids(&candidate)?;

        let validator = Validator::new(schema.clone());
        let validation = validator.validate(&candidate, ValidationMode::Strict);
        if !validation.validation_passed() {
            let errs: Vec<String> = validation
                .validation_errors()
                .map(ToString::to_string)
                .collect();
            return Err(PolicyError::Validation(errs.join("; ")));
        }

        let floor = PolicySet::from_str(AMAZON_ADS_SAFETY_FLOOR_CEDAR)
            .map_err(|e| PolicyError::PolicyParse(format!("embedded safety floor invalid: {e}")))?;

        verify_bounded_by_floor(&schema, &candidate, &floor)
            .await
            .map_err(|e| PolicyError::ProofFailed(e.to_string()))?;

        Ok(sha256_hex(candidate_src.as_bytes()))
    }
}

/// Proves with `cvc5` whether `candidate_src` allows nothing that `current_src` refused
/// (`A(candidate) ⊆ A(current)` across every `RequestEnv` in `schema`).
///
/// Fails closed: returns `true` ONLY when `cvc5` proves containment across every request
/// environment. Counterexamples, `unknown` results, or solver errors return `false` so the
/// candidate is conservatively treated as loosening (requiring two people / 24-hour wait).
#[async_trait]
pub trait PolicyTighteningProver: Send + Sync {
    /// Returns `true` iff `candidate_src` is formally proven to only tighten (or equal)
    /// `current_src` under `schema`.
    async fn is_proven_tightening(
        &self,
        schema: &Schema,
        current_src: &str,
        candidate_src: &str,
    ) -> bool;
}

/// Real `cedar-policy-symcc` + `cvc5` implementation of [`PolicyTighteningProver`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SymccPolicyTighteningProver;

/// Default global instance of [`SymccPolicyTighteningProver`].
pub static DEFAULT_TIGHTENING_PROVER: SymccPolicyTighteningProver = SymccPolicyTighteningProver;

#[async_trait]
impl PolicyTighteningProver for SymccPolicyTighteningProver {
    async fn is_proven_tightening(
        &self,
        schema: &Schema,
        current_src: &str,
        candidate_src: &str,
    ) -> bool {
        let Ok(current) = PolicySet::from_str(current_src) else {
            return false;
        };
        let Ok(candidate) = PolicySet::from_str(candidate_src) else {
            return false;
        };
        match verify_bounded_by_floor(schema, &candidate, &current).await {
            Ok(_) => true,
            Err(err) => {
                tracing::info!(
                    reason = %err,
                    "cvc5 did not prove candidate policy strictly tightens current tier; treating as loosening"
                );
                false
            }
        }
    }
}

/// Validates that every policy in `pset` carries a non-empty, unique `@id` annotation.
pub fn validate_unique_policy_ids(pset: &PolicySet) -> Result<(), PolicyError> {
    let mut seen = BTreeSet::new();
    for policy in pset.policies() {
        let Some(id) = policy.annotation("id") else {
            return Err(PolicyError::PolicyId(format!(
                "policy '{}' is missing required @id annotation",
                policy.id()
            )));
        };
        if id.trim().is_empty() {
            return Err(PolicyError::PolicyId(format!(
                "policy '{}' has empty @id annotation",
                policy.id()
            )));
        }
        if !seen.insert(id.to_owned()) {
            return Err(PolicyError::PolicyId(format!(
                "duplicate @id annotation '{id}'"
            )));
        }
    }
    Ok(())
}

/// Proof attestation persisted alongside an accepted Cedar policy tier under `~/.icy/ads-policies/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyProofRecord {
    /// Formal verifier label (e.g. `"cedar-policy-symcc+cvc5"`).
    pub verifier: String,
    /// List of safety invariants proved before acceptance.
    pub invariants_checked: Vec<String>,
    /// UTC RFC 3339 timestamp when the proof succeeded.
    pub proven_at_utc: String,
    /// Enrolled approver identifier that authorized the reload.
    pub approved_by: String,
    /// Hardware credential ID (base64url) that signed the reload.
    pub credential_id_b64url: String,
    /// Single-use server nonce (base64url) bound to the reload signature.
    pub nonce_b64url: String,
    /// Raw `authenticatorData` (base64url) from the authorizing hardware proof.
    pub authenticator_data_b64url: String,
    /// Raw DER ECDSA P-256 signature (base64url) from the authorizing hardware proof.
    pub signature_b64url: String,
    /// Raw `clientDataJSON` (base64url) if authorized via browser WebAuthn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_data_json_b64url: Option<String>,
    /// Second enrolled approver identifier when applied via two-person / 24-hour governance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_approved_by: Option<String>,
    /// Second hardware credential ID (base64url) when applied via governance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_credential_id_b64url: Option<String>,
    /// Second single-use nonce (base64url) when applied via governance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_nonce_b64url: Option<String>,
    /// Second raw `authenticatorData` (base64url) when applied via governance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_authenticator_data_b64url: Option<String>,
    /// Second DER ECDSA P-256 signature (base64url) when applied via governance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_signature_b64url: Option<String>,
    /// Second raw `clientDataJSON` (base64url) when applied via governance over WebAuthn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_client_data_json_b64url: Option<String>,
    /// Governance change ID under `ads_governance_changes`, if applied via two-person / 24h flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance_change_id: Option<String>,
    /// Out-of-database device-key HMAC-SHA256 seal protecting the persisted file against disk edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_seal_hex: Option<String>,
}

/// Persisted on-disk policy tier artifact (`~/.icy/ads-policies/{auto,stage}.policy.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedPolicyTier {
    /// Format version (`1`).
    pub version: u32,
    /// Policy tier (`"auto"` or `"stage"`).
    pub tier: PolicyTier,
    /// Accepted Cedar policy source text.
    pub policy_src: String,
    /// Lowercase hex SHA-256 of `policy_src`.
    pub policy_src_sha256: String,
    /// Lowercase hex SHA-256 of `amazon_ads.cedarschema`.
    pub schema_sha256: String,
    /// Formal verification and hardware authorization proof record.
    pub proof: PolicyProofRecord,
}

/// Immutable snapshot of both Amazon Ads Cedar policy tiers, schema, and cryptographic hashes.
///
/// Always obtained atomically as an `Arc<ActiveAdsPolicyBundle>` through one lock so no call
/// ever observes half of a policy reload.
#[derive(Clone, Debug)]
pub struct ActiveAdsPolicyBundle {
    /// Active `auto.cedar` source text.
    pub auto_src: String,
    /// Active `stage.cedar` source text.
    pub stage_src: String,
    /// Embedded `amazon_ads.cedarschema` source text.
    pub schema_src: String,
    /// Parsed and validated `auto.cedar` policy set.
    pub auto_policies: PolicySet,
    /// Parsed and validated `stage.cedar` policy set.
    pub stage_policies: PolicySet,
    /// Parsed Amazon Ads Cedar schema.
    pub schema: Schema,
    /// Two-tier `icy-guard` evaluator bundle kept strictly in sync with `auto_src`/`stage_src`.
    pub guard_bundle: icy_guard::policy::AdsPolicyBundle,
    /// Cryptographic bundle metadata (`policy_bundle_sha256`, `schema_sha256`, `cedar_version`).
    pub metadata: PolicyBundleMetadata,
}

impl ActiveAdsPolicyBundle {
    /// Builds an immutable [`ActiveAdsPolicyBundle`] from already-verified sources.
    pub fn from_verified_sources(
        schema_src: String,
        auto_src: String,
        stage_src: String,
    ) -> Result<Self, PolicyError> {
        let guard_bundle = icy_guard::policy::AdsPolicyBundle::from_sources_with_schema(
            &schema_src,
            &auto_src,
            &stage_src,
        )?;
        let schema =
            Schema::from_str(&schema_src).map_err(|e| PolicyError::SchemaParse(e.to_string()))?;
        let auto_policies =
            PolicySet::from_str(&auto_src).map_err(|e| PolicyError::PolicyParse(e.to_string()))?;
        let stage_policies =
            PolicySet::from_str(&stage_src).map_err(|e| PolicyError::PolicyParse(e.to_string()))?;
        validate_unique_policy_ids(&auto_policies)?;
        validate_unique_policy_ids(&stage_policies)?;

        let validator = Validator::new(schema.clone());
        for (label, pset) in [("auto", &auto_policies), ("stage", &stage_policies)] {
            let res = validator.validate(pset, ValidationMode::Strict);
            if !res.validation_passed() {
                let errs: Vec<String> = res.validation_errors().map(ToString::to_string).collect();
                return Err(PolicyError::Validation(format!(
                    "{label}: {}",
                    errs.join("; ")
                )));
            }
        }

        let policy_bundle_sha256 = compute_policy_bundle_sha256(&auto_src, &stage_src);
        let schema_sha256 = sha256_hex(schema_src.as_bytes());
        Ok(Self {
            auto_src,
            stage_src,
            schema_src,
            auto_policies,
            stage_policies,
            schema,
            guard_bundle,
            metadata: PolicyBundleMetadata {
                cedar_version: CEDAR_VERSION.to_owned(),
                policy_bundle_sha256,
                schema_sha256,
            },
        })
    }
}

/// Internal state behind the single policy lock.
#[derive(Clone, Debug)]
pub enum AdsPolicyState {
    /// Both tiers are verified and active.
    Active(Arc<ActiveAdsPolicyBundle>),
    /// Persisted policy file failed verification at startup; all Amazon Ads writes must deny.
    DeniedOnError {
        /// Secret-free diagnostic describing why startup verification failed.
        reason: String,
    },
}

/// Manages the single immutable Amazon Ads Cedar policy bundle and its atomic disk persistence.
pub struct AdsPolicyManager {
    policy_dir: PathBuf,
    schema_src: String,
    schema_sha256: String,
    disk_sealer: PolicyDiskSealer,
    reload_lock: tokio::sync::Mutex<()>,
    state: RwLock<AdsPolicyState>,
}

impl fmt::Debug for AdsPolicyManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdsPolicyManager")
            .field("policy_dir", &self.policy_dir)
            .field("schema_sha256", &self.schema_sha256)
            .field("disk_sealer", &self.disk_sealer)
            .finish()
    }
}

impl AdsPolicyManager {
    /// Returns the path of the persisted file for `tier` inside `policy_dir`.
    #[must_use]
    pub fn tier_file_path(policy_dir: &Path, tier: PolicyTier) -> PathBuf {
        match tier {
            PolicyTier::Auto => policy_dir.join("auto.policy.json"),
            PolicyTier::Stage => policy_dir.join("stage.policy.json"),
        }
    }

    /// Loads persisted policy tiers from `home_dir/ads-policies/` (falling back to embedded
    /// defaults ONLY when no persisted file exists for a tier) and re-verifies every persisted
    /// tier with `policy_verifier` (`cvc5` + strict validation + integrity + device disk seal).
    ///
    /// If any persisted file exists and fails verification, this does NOT silently fall back to
    /// defaults: it initializes the manager in [`AdsPolicyState::DeniedOnError`] so all Amazon
    /// Ads writes fail closed.
    pub async fn load_from_home(
        home_dir: &Path,
        disk_sealer: PolicyDiskSealer,
        policy_verifier: &dyn PolicyTierVerifier,
    ) -> Self {
        Self::load_from_dir(
            home_dir.join(ADS_POLICIES_DIRNAME),
            EMBEDDED_AMAZON_ADS_SCHEMA_SRC.to_owned(),
            EMBEDDED_AUTO_POLICY_SRC.to_owned(),
            EMBEDDED_STAGE_POLICY_SRC.to_owned(),
            disk_sealer,
            policy_verifier,
        )
        .await
    }

    /// Loads persisted tiers from an explicit `policy_dir` using the provided embedded default
    /// sources and verifier.
    pub async fn load_from_dir(
        policy_dir: PathBuf,
        schema_src: String,
        default_auto_src: String,
        default_stage_src: String,
        disk_sealer: PolicyDiskSealer,
        policy_verifier: &dyn PolicyTierVerifier,
    ) -> Self {
        let schema_sha256 = sha256_hex(schema_src.as_bytes());
        let state = match load_verified_bundle(
            &policy_dir,
            &schema_src,
            &schema_sha256,
            &default_auto_src,
            &default_stage_src,
            &disk_sealer,
            policy_verifier,
        )
        .await
        {
            Ok(bundle) => AdsPolicyState::Active(Arc::new(bundle)),
            Err(reason) => {
                tracing::error!(
                    policy_dir = %policy_dir.display(),
                    %reason,
                    "persisted Amazon Ads policy verification failed at startup; denying all Ads writes"
                );
                AdsPolicyState::DeniedOnError { reason }
            }
        };

        Self {
            policy_dir,
            schema_src,
            schema_sha256,
            disk_sealer,
            reload_lock: tokio::sync::Mutex::new(()),
            state: RwLock::new(state),
        }
    }

    /// Returns the directory holding persisted policy files.
    #[must_use]
    pub fn policy_dir(&self) -> &Path {
        &self.policy_dir
    }

    /// Reads the current immutable policy bundle under one lock, or fails closed if startup
    /// verification failed (or if the lock was poisoned).
    pub fn current_bundle(&self) -> Result<Arc<ActiveAdsPolicyBundle>, ControlError> {
        let guard = self.state.read().map_err(|_| {
            ControlError::PolicyDeniedOnStartup("policy state lock poisoned".to_owned())
        })?;
        match &*guard {
            AdsPolicyState::Active(bundle) => Ok(Arc::clone(bundle)),
            AdsPolicyState::DeniedOnError { reason } => {
                Err(ControlError::PolicyDeniedOnStartup(reason.clone()))
            }
        }
    }

    /// Returns whether a staged item's recorded policy and schema hashes still match the active
    /// immutable bundle. Returns `Err(PolicyDeniedOnStartup)` if policies are in fail-closed state.
    pub fn matches_current_hashes(
        &self,
        policy_bundle_sha256: &str,
        schema_sha256: &str,
    ) -> Result<bool, ControlError> {
        let bundle = self.current_bundle()?;
        Ok(bundle.metadata.policy_bundle_sha256 == policy_bundle_sha256
            && bundle.metadata.schema_sha256 == schema_sha256)
    }

    /// Persists and atomically swaps a policy tier that has already passed fixed `cvc5` safety
    /// proofs and two-person / 24-hour governance authorization.
    pub async fn apply_approved_tier_reload(
        &self,
        tier: PolicyTier,
        policy_src: String,
        policy_src_sha256: String,
        proof: PolicyProofRecord,
    ) -> Result<Arc<ActiveAdsPolicyBundle>, ControlError> {
        self.persist_and_swap(tier, policy_src, policy_src_sha256, proof)
            .await
    }

    /// Atomically persists a verified policy tier to disk (`0600` + fsync + rename) and swaps
    /// the single immutable [`ActiveAdsPolicyBundle`] in memory.
    async fn persist_and_swap(
        &self,
        tier: PolicyTier,
        policy_src: String,
        policy_src_sha256: String,
        mut proof: PolicyProofRecord,
    ) -> Result<Arc<ActiveAdsPolicyBundle>, ControlError> {
        let _serial = self.reload_lock.lock().await;

        let (next_auto_src, next_stage_src) = {
            let guard = self.state.read().map_err(|_| {
                ControlError::PolicyDeniedOnStartup("policy state lock poisoned".to_owned())
            })?;
            match &*guard {
                AdsPolicyState::Active(current) => match tier {
                    PolicyTier::Auto => (policy_src.clone(), current.stage_src.clone()),
                    PolicyTier::Stage => (current.auto_src.clone(), policy_src.clone()),
                },
                AdsPolicyState::DeniedOnError { reason } => {
                    return Err(ControlError::PolicyDeniedOnStartup(reason.clone()));
                }
            }
        };

        let next_bundle = Arc::new(ActiveAdsPolicyBundle::from_verified_sources(
            self.schema_src.clone(),
            next_auto_src,
            next_stage_src,
        )?);

        proof.disk_seal_hex = None;
        let mut persisted = PersistedPolicyTier {
            version: PERSISTED_POLICY_VERSION,
            tier,
            policy_src,
            policy_src_sha256,
            schema_sha256: self.schema_sha256.clone(),
            proof,
        };
        let seal = self.disk_sealer.compute_seal(&persisted);
        persisted.proof.disk_seal_hex = Some(seal);

        create_private_dir(&self.policy_dir)
            .map_err(|e| ControlError::Storage(format!("create policy dir failed: {e}")))?;
        let target_path = Self::tier_file_path(&self.policy_dir, tier);
        let serialized = serde_json::to_string_pretty(&persisted)
            .map_err(|e| ControlError::Storage(format!("serialize policy file failed: {e}")))?;
        write_secret_file_0600(&target_path, serialized.as_bytes())
            .map_err(|e| ControlError::Storage(format!("atomic policy write failed: {e}")))?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| ControlError::Storage("policy state lock poisoned".to_owned()))?;
        *guard = AdsPolicyState::Active(Arc::clone(&next_bundle));
        Ok(next_bundle)
    }
}

async fn load_verified_bundle(
    policy_dir: &Path,
    schema_src: &str,
    expected_schema_sha256: &str,
    default_auto_src: &str,
    default_stage_src: &str,
    disk_sealer: &PolicyDiskSealer,
    policy_verifier: &dyn PolicyTierVerifier,
) -> Result<ActiveAdsPolicyBundle, String> {
    let auto_src = load_tier_source(
        policy_dir,
        PolicyTier::Auto,
        expected_schema_sha256,
        default_auto_src,
        disk_sealer,
        policy_verifier,
    )
    .await?;

    let stage_src = load_tier_source(
        policy_dir,
        PolicyTier::Stage,
        expected_schema_sha256,
        default_stage_src,
        disk_sealer,
        policy_verifier,
    )
    .await?;

    ActiveAdsPolicyBundle::from_verified_sources(schema_src.to_owned(), auto_src, stage_src)
        .map_err(|e| format!("failed to assemble policy bundle: {e}"))
}

async fn load_tier_source(
    policy_dir: &Path,
    tier: PolicyTier,
    expected_schema_sha256: &str,
    default_src: &str,
    disk_sealer: &PolicyDiskSealer,
    policy_verifier: &dyn PolicyTierVerifier,
) -> Result<String, String> {
    let path = AdsPolicyManager::tier_file_path(policy_dir, tier);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(default_src.to_owned());
        }
        Err(err) => {
            return Err(format!(
                "cannot stat persisted {tier} policy {}: {err}",
                path.display()
            ));
        }
        Ok(_) => {}
    }

    let raw = read_private_file_0600(&path)
        .map_err(|e| format!("persisted {tier} policy file check failed: {e}"))?;
    let persisted: PersistedPolicyTier = serde_json::from_str(&raw)
        .map_err(|e| format!("persisted {tier} policy JSON is malformed: {e}"))?;

    if persisted.version != PERSISTED_POLICY_VERSION {
        return Err(format!(
            "unsupported persisted {tier} policy version {}",
            persisted.version
        ));
    }
    if persisted.tier != tier {
        return Err(format!(
            "persisted policy file tier mismatch: expected '{tier}', found '{}'",
            persisted.tier
        ));
    }
    if persisted.schema_sha256 != expected_schema_sha256 {
        return Err(format!(
            "persisted {tier} policy schema_sha256 does not match active schema"
        ));
    }
    let actual_src_sha256 = sha256_hex(persisted.policy_src.as_bytes());
    if actual_src_sha256 != persisted.policy_src_sha256 {
        return Err(format!(
            "persisted {tier} policy source SHA-256 mismatch (file modified on disk)"
        ));
    }
    if !disk_sealer.verify_seal(&persisted) {
        return Err(format!(
            "persisted {tier} policy disk seal invalid (unauthorized modification on disk)"
        ));
    }
    validate_proof_record_non_empty(&persisted.proof)
        .map_err(|msg| format!("persisted {tier} policy proof metadata invalid: {msg}"))?;

    let verified_hash = policy_verifier
        .verify_candidate_policy(tier, &persisted.policy_src)
        .await
        .map_err(|e| format!("persisted {tier} policy failed startup re-verification: {e}"))?;
    if verified_hash != actual_src_sha256 {
        return Err(format!(
            "persisted {tier} policy verifier returned mismatched digest"
        ));
    }

    Ok(persisted.policy_src)
}

fn validate_proof_record_non_empty(proof: &PolicyProofRecord) -> Result<(), &'static str> {
    if proof.verifier.trim().is_empty()
        || proof.invariants_checked.is_empty()
        || proof.proven_at_utc.trim().is_empty()
        || proof.approved_by.trim().is_empty()
        || proof.credential_id_b64url.trim().is_empty()
        || proof.nonce_b64url.trim().is_empty()
        || proof.authenticator_data_b64url.trim().is_empty()
        || proof.signature_b64url.trim().is_empty()
    {
        return Err("required proof field is empty");
    }
    Ok(())
}

/// Hardware authentication proof accepted by control-plane endpoints.
///
/// Explicitly matches `method = "totp"` so callers receive a clear `403 Forbidden` refusal instead
/// of a generic parse error, while rejecting unknown fields on every variant.
#[derive(Clone, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlAuthProof {
    /// Browser WebAuthn hardware assertion (`rpId = "localhost"`).
    Webauthn {
        /// Base64url-encoded (no pad) credential ID.
        credential_id_b64url: String,
        /// Base64url-encoded (no pad) raw `authenticatorData`.
        authenticator_data_b64url: String,
        /// Base64url-encoded (no pad) raw `clientDataJSON`.
        client_data_json_b64url: String,
        /// Base64url-encoded (no pad) DER ECDSA P-256 signature.
        signature_b64url: String,
    },
    /// Direct USB HID CTAP2 hardware assertion (`rpId = "localhost"`).
    Ctap2 {
        /// Base64url-encoded (no pad) credential ID.
        credential_id_b64url: String,
        /// Base64url-encoded (no pad) raw `authenticatorData`.
        authenticator_data_b64url: String,
        /// Base64url-encoded (no pad) DER ECDSA P-256 signature.
        signature_b64url: String,
    },
    /// Always refused on control-plane endpoints (`ControlError::TotpForbidden`).
    Totp {
        /// Ignored; redacted from `Debug`.
        #[serde(default)]
        code: Option<String>,
        /// Ignored.
        #[serde(default)]
        challenge_sha256: Option<String>,
    },
}

impl fmt::Debug for ControlAuthProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Webauthn {
                credential_id_b64url,
                ..
            } => f
                .debug_struct("ControlAuthProof::Webauthn")
                .field("credential_id_b64url", credential_id_b64url)
                .finish_non_exhaustive(),
            Self::Ctap2 {
                credential_id_b64url,
                ..
            } => f
                .debug_struct("ControlAuthProof::Ctap2")
                .field("credential_id_b64url", credential_id_b64url)
                .finish_non_exhaustive(),
            Self::Totp { .. } => f
                .debug_struct("ControlAuthProof::Totp")
                .field("code", &"<REDACTED>")
                .finish(),
        }
    }
}

/// Request payload for issuing a fresh single-use control-plane nonce.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueControlNonceRequest {
    /// Control-plane purpose (`control_unfreeze` or `control_policy_reload`).
    pub purpose: NoncePurpose,
    /// Subject (`"global_freeze"` for unfreeze, `"auto"` or `"stage"` for policy reload).
    pub subject: String,
    /// Approver identifier bound to this nonce.
    pub approver_id: String,
}

/// Response returned when issuing a fresh single-use server nonce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedControlNonce {
    /// Base64url-encoded (no pad) 32-byte CSPRNG nonce.
    pub nonce_b64url: String,
    /// Bound purpose.
    pub purpose: NoncePurpose,
    /// Bound subject.
    pub subject: String,
    /// Bound approver identifier.
    pub approver_id: String,
    /// Relying Party ID (`"localhost"`).
    pub rp_id: String,
    /// UTC RFC 3339 issuance timestamp.
    pub created_at_utc: String,
    /// UTC RFC 3339 expiration timestamp (5 minutes from issuance).
    pub expires_at_utc: String,
    /// Optional base64url-encoded 32-byte signing digest (populated when known at issuance time,
    /// such as `control_unfreeze`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_b64url: Option<String>,
}

/// Request payload for `POST /v1/ads/control/unfreeze`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnfreezeControlRequest {
    /// Server-issued single-use nonce (base64url, 32 bytes).
    #[serde(default)]
    pub nonce_b64url: String,
    /// Optional approver ID; if supplied it must equal the enrolled credential's `approver_id`.
    #[serde(default)]
    pub approver_id: Option<String>,
    /// Hardware FIDO2 assertion proof (TOTP is rejected with `403 Forbidden`).
    pub proof: ControlAuthProof,
}

/// Result returned after clearing `runtime_state.global_freeze`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnfreezeControlResult {
    /// Updated `runtime_state` row (`global_freeze = false`).
    pub runtime_state: RuntimeFreezeState,
    /// Canonical enrolled approver ID that authorized the unfreeze.
    pub approved_by: String,
    /// Credential ID (base64url) used to sign the unfreeze.
    pub credential_id_b64url: String,
    /// Accepted hardware `sign_count`.
    pub sign_count: u32,
}

/// Request payload for `POST /v1/ads/control/policies/reload`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReloadPolicyControlRequest {
    /// Target policy tier (`"auto"` or `"stage"`).
    pub tier: PolicyTier,
    /// Replacement Cedar policy source text.
    pub policy_src: String,
    /// Server-issued single-use nonce (base64url, 32 bytes).
    #[serde(default)]
    pub nonce_b64url: String,
    /// Optional approver ID; if supplied it must equal the enrolled credential's `approver_id`.
    #[serde(default)]
    pub approver_id: Option<String>,
    /// Hardware FIDO2 assertion proof (TOTP is rejected with `403 Forbidden`).
    pub proof: ControlAuthProof,
}

/// Result returned after a formally verified, hardware-authorized policy reload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReloadPolicyControlResult {
    /// Reloaded policy tier.
    pub tier: PolicyTier,
    /// Lowercase hex SHA-256 of the newly accepted policy source.
    pub policy_src_sha256: String,
    /// New active bundle metadata (updated `policy_bundle_sha256`).
    pub bundle_metadata: PolicyBundleMetadata,
    /// Canonical enrolled approver ID that authorized the reload.
    pub approved_by: String,
    /// Hardware credential ID (base64url) used to sign the reload.
    pub credential_id_b64url: String,
    /// Accepted hardware `sign_count`.
    pub sign_count: u32,
}

/// Coordinates hardware-only Amazon Ads control actions (`unfreeze`, `policies/reload`),
/// passwordless Ads freezing, and single-use nonce issuance.
pub struct AdsControlPlane<'a, S: ControlPlaneStore + ?Sized> {
    store: &'a S,
    fido2: &'a dyn Fido2AssertionVerifier,
    credential_sealer: &'a dyn CredentialSealVerifier,
    policy_verifier: &'a dyn PolicyTierVerifier,
    tightening_prover: &'a dyn PolicyTighteningProver,
    policy_manager: &'a AdsPolicyManager,
}

impl<'a, S: ControlPlaneStore + ?Sized> AdsControlPlane<'a, S> {
    /// Constructs a new [`AdsControlPlane`] from its contract dependencies, using `cvc5`
    /// ([`SymccPolicyTighteningProver`]) to prove whether a single-key policy reload only tightens.
    #[must_use]
    pub const fn new(
        store: &'a S,
        fido2: &'a dyn Fido2AssertionVerifier,
        credential_sealer: &'a dyn CredentialSealVerifier,
        policy_verifier: &'a dyn PolicyTierVerifier,
        policy_manager: &'a AdsPolicyManager,
    ) -> Self {
        Self {
            store,
            fido2,
            credential_sealer,
            policy_verifier,
            tightening_prover: &DEFAULT_TIGHTENING_PROVER,
            policy_manager,
        }
    }

    /// Overrides the tightening prover (used in tests to verify fail-closed handling when `cvc5`
    /// cannot prove tightening or returns `unknown`).
    #[must_use]
    pub const fn with_tightening_prover(
        mut self,
        tightening_prover: &'a dyn PolicyTighteningProver,
    ) -> Self {
        self.tightening_prover = tightening_prover;
        self
    }

    /// Evaluates effective Amazon Ads freeze state:
    /// `FreezeLatch says frozen (global, device, agent, or session) OR runtime_state.global_freeze`.
    ///
    /// Fails closed if the `runtime_state` row is missing.
    pub async fn is_effective_global_freeze(
        &self,
        freeze_latch: &FreezeLatch,
        device_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
    ) -> Result<bool, ControlError> {
        let runtime = self
            .store
            .get_runtime_freeze()
            .await
            .map_err(|e| ControlError::Storage(e.to_string()))?
            .ok_or_else(|| {
                ControlError::Storage("runtime_state row missing (fail-closed)".to_owned())
            })?;

        let latch_frozen = freeze_latch
            .check(device_id, agent_id, session_id.unwrap_or(""))
            .is_some();
        Ok(latch_frozen || runtime.global_freeze)
    }

    /// Activates the Amazon Ads freeze (`runtime_state.global_freeze = 1`).
    ///
    /// Freezing never requires a hardware key (and is also invoked when a global `icy freeze`
    /// runs while `[amazon_ads]` is enabled).
    pub async fn freeze_ads(
        &self,
        updated_by: &str,
        now: DateTime<Utc>,
    ) -> Result<RuntimeFreezeState, ControlError> {
        if updated_by.trim().is_empty() {
            return Err(ControlError::BadRequest(
                "updated_by must be non-empty".to_owned(),
            ));
        }
        let now_rfc3339 = now.to_rfc3339_opts(SecondsFormat::Secs, true);
        self.store
            .set_runtime_freeze(true, &now_rfc3339, updated_by)
            .await
            .map_err(|e| ControlError::Storage(e.to_string()))
    }

    /// Issues a random 32-byte single-use server nonce bound to `ControlUnfreeze`.
    pub async fn issue_unfreeze_nonce(
        &self,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> Result<IssuedControlNonce, ControlError> {
        self.issue_nonce(
            NoncePurpose::ControlUnfreeze,
            CONTROL_UNFREEZE_SUBJECT,
            approver_id,
            now,
        )
        .await
    }

    /// Issues a random 32-byte single-use server nonce bound to `ControlPolicyReload` for `tier`.
    pub async fn issue_policy_reload_nonce(
        &self,
        approver_id: &str,
        tier: PolicyTier,
        now: DateTime<Utc>,
    ) -> Result<IssuedControlNonce, ControlError> {
        self.issue_nonce(
            NoncePurpose::ControlPolicyReload,
            tier.as_str(),
            approver_id,
            now,
        )
        .await
    }

    /// Issues a random 32-byte single-use server nonce for a control-plane purpose.
    pub async fn issue_nonce(
        &self,
        purpose: NoncePurpose,
        subject: &str,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> Result<IssuedControlNonce, ControlError> {
        validate_approver_id(approver_id).map_err(|e| ControlError::BadRequest(e.to_string()))?;
        match purpose {
            NoncePurpose::ControlUnfreeze if subject == CONTROL_UNFREEZE_SUBJECT => {}
            NoncePurpose::ControlPolicyReload if PolicyTier::from_str_strict(subject).is_some() => {
            }
            _ => {
                return Err(ControlError::BadRequest(format!(
                    "unsupported control nonce purpose/subject ({purpose}, '{subject}')"
                )));
            }
        }

        let mut nonce_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce_b64url = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let created_at_utc = now.to_rfc3339_opts(SecondsFormat::Secs, true);
        let expires_at_utc = (now + Duration::seconds(DEFAULT_NONCE_TTL_SECS))
            .to_rfc3339_opts(SecondsFormat::Secs, true);

        let record = IssuedNonceRecord {
            nonce_b64url: nonce_b64url.clone(),
            purpose,
            subject: subject.to_owned(),
            approver_id: approver_id.to_owned(),
            created_at_utc: created_at_utc.clone(),
            expires_at_utc: expires_at_utc.clone(),
            used_at_utc: None,
        };
        self.store
            .insert_issued_nonce(&record)
            .await
            .map_err(|e| ControlError::Storage(e.to_string()))?;

        let challenge_b64url = match purpose {
            NoncePurpose::ControlUnfreeze => {
                Some(URL_SAFE_NO_PAD.encode(compute_unfreeze_signing_digest(&nonce_bytes)))
            }
            _ => None,
        };

        Ok(IssuedControlNonce {
            nonce_b64url,
            purpose,
            subject: subject.to_owned(),
            approver_id: approver_id.to_owned(),
            rp_id: FIDO2_RP_ID.to_owned(),
            created_at_utc,
            expires_at_utc,
            challenge_b64url,
        })
    }

    /// Clears `runtime_state.global_freeze` after verifying a hardware FIDO2 assertion over a
    /// freshly issued single-use server nonce.
    ///
    /// TOTP proofs are unconditionally refused (`ControlError::TotpForbidden`).
    pub async fn unfreeze_ads(
        &self,
        req: &UnfreezeControlRequest,
        expected_origin: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<UnfreezeControlResult, ControlError> {
        if matches!(req.proof, ControlAuthProof::Totp { .. }) {
            return Err(ControlError::TotpForbidden);
        }
        let now_rfc3339 = now.to_rfc3339_opts(SecondsFormat::Secs, true);
        let nonce_bytes = decode_nonce_32(&req.nonce_b64url)?;
        let expected_digest = compute_unfreeze_signing_digest(&nonce_bytes);

        let verified = self
            .verify_and_consume_hardware_proof(
                &req.proof,
                req.approver_id.as_deref(),
                &req.nonce_b64url,
                NoncePurpose::ControlUnfreeze,
                CONTROL_UNFREEZE_SUBJECT,
                &expected_digest,
                expected_origin,
                &now_rfc3339,
            )
            .await?;

        let runtime_state = self
            .store
            .set_runtime_freeze(false, &now_rfc3339, &verified.approver_id)
            .await
            .map_err(|e| ControlError::Storage(e.to_string()))?;

        tracing::info!(
            approver_id = %verified.approver_id,
            credential_id = %verified.credential_id_b64url,
            "Amazon Ads runtime_state.global_freeze cleared via hardware FIDO2 key"
        );

        Ok(UnfreezeControlResult {
            runtime_state,
            approved_by: verified.approver_id,
            credential_id_b64url: verified.credential_id_b64url,
            sign_count: verified.sign_count,
        })
    }

    /// Validates, formally proves with `cvc5`, atomically persists under `~/.icy/ads-policies/`,
    /// and hot-reloads one Cedar policy tier (`auto` or `stage`) after verifying a hardware FIDO2
    /// assertion covering `(tier, SHA-256(policy_src), nonce)`.
    ///
    /// TOTP proofs are unconditionally refused (`ControlError::TotpForbidden`).
    pub async fn reload_policy(
        &self,
        req: &ReloadPolicyControlRequest,
        expected_origin: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<ReloadPolicyControlResult, ControlError> {
        if matches!(req.proof, ControlAuthProof::Totp { .. }) {
            return Err(ControlError::TotpForbidden);
        }
        let now_rfc3339 = now.to_rfc3339_opts(SecondsFormat::Secs, true);
        let nonce_bytes = decode_nonce_32(&req.nonce_b64url)?;
        let policy_src_sha256_bytes = sha256_32(req.policy_src.as_bytes());
        let policy_src_sha256 = hex::encode(policy_src_sha256_bytes);
        let expected_digest =
            compute_policy_reload_signing_digest(req.tier, &policy_src_sha256_bytes, &nonce_bytes);

        // Authenticate and consume the single-use nonce BEFORE invoking cvc5.
        let verified = self
            .verify_and_consume_hardware_proof(
                &req.proof,
                req.approver_id.as_deref(),
                &req.nonce_b64url,
                NoncePurpose::ControlPolicyReload,
                req.tier.as_str(),
                &expected_digest,
                expected_origin,
                &now_rfc3339,
            )
            .await?;

        // Parse, enforce unique @id, strict schema validate, and prove all safety invariants with cvc5.
        let verified_digest = self
            .policy_verifier
            .verify_candidate_policy(req.tier, &req.policy_src)
            .await?;
        if verified_digest != policy_src_sha256 {
            return Err(ControlError::PolicyRejected(PolicyError::ProofFailed(
                "policy verifier returned mismatched source SHA-256".to_owned(),
            )));
        }

        // Prove with cvc5 that the replacement policy allows nothing the active tier refused.
        // If not proven (or cvc5 cannot decide), treat as loosening and require two-person / 24h
        // governance approval rather than a single hardware key.
        let current_bundle = self.policy_manager.current_bundle()?;
        let current_src = match req.tier {
            PolicyTier::Auto => current_bundle.auto_src.as_str(),
            PolicyTier::Stage => current_bundle.stage_src.as_str(),
        };
        if !self
            .tightening_prover
            .is_proven_tightening(&current_bundle.schema, current_src, &req.policy_src)
            .await
        {
            return Err(ControlError::TwoPeopleRequired(format!(
                "reloading '{}' policy loosens rules (or cvc5 could not prove it only tightens); propose a governance change requiring two different people (or a 24-hour wait when only one person is enrolled)",
                req.tier
            )));
        }

        let proof_record = PolicyProofRecord {
            verifier: PROOF_VERIFIER_LABEL.to_owned(),
            invariants_checked: REQUIRED_INVARIANTS_LIST
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            proven_at_utc: now_rfc3339,
            approved_by: verified.approver_id.clone(),
            credential_id_b64url: verified.credential_id_b64url.clone(),
            nonce_b64url: req.nonce_b64url.clone(),
            authenticator_data_b64url: verified.authenticator_data_b64url,
            signature_b64url: verified.signature_b64url,
            client_data_json_b64url: verified.client_data_json_b64url,
            second_approved_by: None,
            second_credential_id_b64url: None,
            second_nonce_b64url: None,
            second_authenticator_data_b64url: None,
            second_signature_b64url: None,
            second_client_data_json_b64url: None,
            governance_change_id: None,
            disk_seal_hex: None,
        };

        let bundle = self
            .policy_manager
            .persist_and_swap(
                req.tier,
                req.policy_src.clone(),
                policy_src_sha256.clone(),
                proof_record,
            )
            .await?;

        tracing::info!(
            tier = %req.tier,
            approver_id = %verified.approver_id,
            policy_bundle_sha256 = %bundle.metadata.policy_bundle_sha256,
            "Amazon Ads Cedar policy tier formally verified, persisted, and reloaded"
        );

        Ok(ReloadPolicyControlResult {
            tier: req.tier,
            policy_src_sha256,
            bundle_metadata: bundle.metadata.clone(),
            approved_by: verified.approver_id,
            credential_id_b64url: verified.credential_id_b64url,
            sign_count: verified.sign_count,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_and_consume_hardware_proof(
        &self,
        proof: &ControlAuthProof,
        claimed_approver_id: Option<&str>,
        nonce_b64url: &str,
        purpose: NoncePurpose,
        subject: &str,
        expected_digest: &[u8; 32],
        expected_origin: Option<&str>,
        now_rfc3339: &str,
    ) -> Result<VerifiedHardwareControlProof, ControlError> {
        let (cred_id_b64url, auth_data_b64url, sig_b64url, client_data_b64url) = match proof {
            ControlAuthProof::Totp { .. } => return Err(ControlError::TotpForbidden),
            ControlAuthProof::Webauthn {
                credential_id_b64url,
                authenticator_data_b64url,
                client_data_json_b64url,
                signature_b64url,
            } => (
                credential_id_b64url.as_str(),
                authenticator_data_b64url.as_str(),
                signature_b64url.as_str(),
                Some(client_data_json_b64url.as_str()),
            ),
            ControlAuthProof::Ctap2 {
                credential_id_b64url,
                authenticator_data_b64url,
                signature_b64url,
            } => (
                credential_id_b64url.as_str(),
                authenticator_data_b64url.as_str(),
                signature_b64url.as_str(),
                None,
            ),
        };

        if cred_id_b64url.is_empty() {
            return Err(ControlError::BadRequest(
                "credential_id_b64url must be non-empty".to_owned(),
            ));
        }

        let auth_data = URL_SAFE_NO_PAD.decode(auth_data_b64url).map_err(|_| {
            ControlError::BadRequest("invalid authenticator_data_b64url".to_owned())
        })?;
        let sig_der = URL_SAFE_NO_PAD
            .decode(sig_b64url)
            .map_err(|_| ControlError::BadRequest("invalid signature_b64url".to_owned()))?;
        let client_data_bytes = client_data_b64url
            .map(|raw| {
                URL_SAFE_NO_PAD.decode(raw).map_err(|_| {
                    ControlError::BadRequest("invalid client_data_json_b64url".to_owned())
                })
            })
            .transpose()?;

        // 1. Resolve enrolled hardware credential and verify its out-of-DB seal first.
        let cred = self
            .store
            .get_fido2_credential(cred_id_b64url)
            .await
            .map_err(|e| ControlError::Storage(e.to_string()))?
            .ok_or(ControlError::UnregisteredOrRevokedKey)?;

        if cred.revoked_at_utc.is_some() {
            return Err(ControlError::UnregisteredOrRevokedKey);
        }
        if !self.credential_sealer.verify_credential_seal(&cred) {
            return Err(ControlError::CredentialSealInvalid);
        }
        if let Some(claimed) = claimed_approver_id
            && claimed != cred.approver_id
        {
            return Err(ControlError::ApproverMismatch);
        }

        // 2. Atomically consume the single-use nonce BEFORE verifying signature/counter/policy
        //    so a nonce is strictly used once even if any later step fails.
        let consumed = self
            .store
            .consume_issued_nonce(
                nonce_b64url,
                purpose,
                subject,
                &cred.approver_id,
                now_rfc3339,
            )
            .await
            .map_err(|e| ControlError::Storage(e.to_string()))?;
        if !consumed {
            return Err(ControlError::InvalidOrExpiredNonce);
        }

        let pubkey_sec1 = hex::decode(&cred.p256_pubkey_sec1_hex)
            .map_err(|_| ControlError::Fido2(Fido2Error::InvalidPublicKey))?;

        let transport = match &client_data_bytes {
            Some(bytes) => Fido2Transport::WebAuthn {
                client_data_json: bytes,
                expected_origin,
            },
            None => Fido2Transport::Ctap2,
        };

        // 3. Run the single unified hardware FIDO2 assertion verifier.
        let assertion = self.fido2.verify_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &cred.credential_id_b64url,
            credential_id: cred_id_b64url,
            expected_challenge: expected_digest,
            p256_pubkey_sec1: &pubkey_sec1,
            authenticator_data: &auth_data,
            signature_der: &sig_der,
            transport,
        })?;

        // 4. Reject counter regressions and commit monotonic sign_count before acting.
        if (cred.sign_count > 0 || assertion.sign_count > 0)
            && assertion.sign_count <= cred.sign_count
        {
            return Err(ControlError::Fido2(Fido2Error::SignCountCloneDetected {
                stored: cred.sign_count,
                received: assertion.sign_count,
            }));
        }

        let advanced = self
            .store
            .advance_fido2_sign_count(
                &cred.credential_id_b64url,
                cred.sign_count,
                assertion.sign_count,
            )
            .await
            .map_err(|e| ControlError::Storage(e.to_string()))?;
        if !advanced {
            return Err(ControlError::SignCountRejected);
        }

        Ok(VerifiedHardwareControlProof {
            approver_id: cred.approver_id,
            credential_id_b64url: cred.credential_id_b64url,
            sign_count: assertion.sign_count,
            authenticator_data_b64url: auth_data_b64url.to_owned(),
            signature_b64url: sig_b64url.to_owned(),
            client_data_json_b64url: client_data_b64url.map(str::to_owned),
        })
    }
}

struct VerifiedHardwareControlProof {
    approver_id: String,
    credential_id_b64url: String,
    sign_count: u32,
    authenticator_data_b64url: String,
    signature_b64url: String,
    client_data_json_b64url: Option<String>,
}

fn decode_nonce_32(nonce_b64url: &str) -> Result<[u8; 32], ControlError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(nonce_b64url)
        .map_err(|_| ControlError::BadRequest("invalid nonce_b64url encoding".to_owned()))?;
    bytes
        .try_into()
        .map_err(|_| ControlError::BadRequest("nonce_b64url must decode to 32 bytes".to_owned()))
}

fn hmac_sha256_32(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}
