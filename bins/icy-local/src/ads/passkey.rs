//! Browser WebAuthn hardware security-key enrolment, credential row sealing,
//! single-use nonce issuance, custom browser assertion requests, unified hardware
//! assertion verification, and the local HTML approval UI page.
//!
//! Security invariants:
//! - Relying party ID is strictly `"localhost"` for both browser WebAuthn and direct USB CTAP2,
//!   and the browser origin must be `http(s)://localhost[:port]` (never `127.0.0.1`).
//! - `webauthn-rs` is used for attested enrolment ONLY (requiring trusted attestation root CA(s)
//!   and an explicit AAGUID allowlist; unattested, self-attested, and synced keys are refused).
//! - All live assertions (browser WebAuthn and USB CTAP2) are verified through the single unified
//!   `icy_guard::fido2::verify_fido2_assertion` check.
//! - Every `fido2_credentials` row is HMAC-SHA256 sealed with a key derived from the device key
//!   stored outside `icy.db`, so write access to SQLite alone cannot inject or alter a key.
//! - Every attempt uses a fresh 32-byte single-use server nonce (5-minute TTL, bound to purpose,
//!   subject, and approver) consumed BEFORE signature and counter verification so even failed
//!   attempts permanently burn the nonce.
//! - First-key enrolment requires the admin password (and atomically fails if any active key
//!   exists); adding or revoking any key thereafter requires an existing enrolled hardware key.
//! - `approver_id` in verification results ALWAYS comes from the sealed enrolled record, never
//!   from the caller's request body.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use hmac::{Hmac, KeyInit, Mac};
use icy_config::AmazonAdsSecurityKeysConfig;
use icy_guard::fido2::{
    HardwareFido2Verifier, assert_monotonic_sign_count, validate_localhost_origin,
};
use icy_guard::{
    ApprovalMethod, DEFAULT_NONCE_TTL_SECS, FIDO2_RP_ID, Fido2AssertionInput, Fido2AssertionRecord,
    Fido2AssertionVerifier, Fido2CredentialRecord, Fido2Transport, IssuedNonceRecord, NoncePurpose,
    PolicyTier, compute_approval_signing_digest, compute_credential_seal_digest,
    compute_key_enroll_signing_digest, compute_key_revoke_signing_digest,
    compute_policy_reload_signing_digest, compute_stage_reject_signing_digest,
    compute_unfreeze_signing_digest,
};
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AttestationCaList, AttestationCaListBuilder, AttestationMetadata, AttestedPasskey,
    AttestedPasskeyRegistration, AuthenticatorAttachment, COSEAlgorithm, COSEKeyType,
    CreationChallengeResponse, Credential, ECDSACurve, ParsedAttestationData,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{LocalError, LocalResult};
use crate::keys::DeviceKeyPair;

/// Default local WebAuthn origin (`localhost`, never `127.0.0.1`).
pub const DEFAULT_WEBAUTHN_ORIGIN: &str = "http://localhost:8737";

/// Default browser WebAuthn assertion timeout in milliseconds (2 minutes).
pub const DEFAULT_BROWSER_ASSERTION_TIMEOUT_MS: u32 = 120_000;

/// Lifetime for an in-progress browser WebAuthn enrolment ceremony (5 minutes).
pub const DEFAULT_REGISTRATION_TTL_SECS: i64 = 300;

/// Maximum concurrent pending enrolment ceremonies held in memory.
pub const MAX_PENDING_REGISTRATIONS: usize = 64;

/// Maximum accepted size of `attestation_ca_file` (1 MiB).
const MAX_CA_FILE_BYTES: usize = 1024 * 1024;

/// Domain separation label for deriving the `fido2_credentials` seal key from `device.key.pem`.
const DOMAIN_SEAL_KEY_DERIVATION: &[u8] = b"icy.v1.ads_fido2_credential_seal_key";

/// Placeholder inside [`ADS_APPROVAL_PAGE_HTML`] replaced with a fresh per-response CSP nonce.
const CSP_NONCE_PLACEHOLDER: &str = "__ICY_CSP_NONCE__";

/// Plain self-contained HTML approval and security-key enrolment page (no frameworks, no external
/// files, strict per-response CSP nonce, all dynamic values rendered with `textContent`).
pub const ADS_APPROVAL_PAGE_HTML: &str = include_str!("page.html");

/// Key derived from a secret outside `icy.db` used to HMAC-SHA256 seal `fido2_credentials` rows.
#[derive(Clone)]
pub struct CredentialSealKey([u8; 32]);

impl fmt::Debug for CredentialSealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialSealKey(<REDACTED>)")
    }
}

impl Drop for CredentialSealKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl CredentialSealKey {
    /// Derives a dedicated credential-sealing key from the local device Ed25519 key stored
    /// outside `icy.db` (`~/.icy/device.key.pem`).
    #[must_use]
    pub fn from_device_key(device_key: &DeviceKeyPair) -> Self {
        let mut raw = device_key.signing_key().to_bytes();
        let derived = hmac_sha256(&raw, DOMAIN_SEAL_KEY_DERIVATION);
        raw.zeroize();
        Self(derived)
    }

    /// Constructs a [`CredentialSealKey`] directly from 32 secret bytes (for dedicated key files
    /// or deterministic tests).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw 32-byte derived sealing key for internal cross-module consistency.
    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Computes the lowercase 64-char hex HMAC-SHA256 seal over the sealed fields of a
    /// `fido2_credentials` row, including its removal state (`revoked_at_utc`) and excluding
    /// `sign_count`.
    #[must_use]
    pub fn seal_fields(
        &self,
        credential_id_b64url: &str,
        approver_id: &str,
        aaguid: &str,
        p256_pubkey_sec1_hex: &str,
        created_at_utc: &str,
        revoked_at_utc: Option<&str>,
    ) -> String {
        let digest = compute_credential_seal_digest(
            credential_id_b64url,
            approver_id,
            aaguid,
            p256_pubkey_sec1_hex,
            created_at_utc,
            revoked_at_utc,
        );
        hex::encode(hmac_sha256(&self.0, &digest))
    }

    /// Computes the seal for an existing [`Fido2CredentialRecord`].
    #[must_use]
    pub fn seal_record(&self, record: &Fido2CredentialRecord) -> String {
        self.seal_fields(
            &record.credential_id_b64url,
            &record.approver_id,
            &record.aaguid,
            &record.p256_pubkey_sec1_hex,
            &record.created_at_utc,
            record.revoked_at_utc.as_deref(),
        )
    }

    /// Constant-time verification that `record.seal` matches the credential fields and removal state.
    #[must_use]
    pub fn verify_record(&self, record: &Fido2CredentialRecord) -> bool {
        if record.seal.len() != 64 {
            return false;
        }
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
            record.revoked_at_utc.as_deref(),
        );
        let expected = hmac_sha256(&self.0, &digest);
        bool::from(expected.ct_eq(presented.as_slice()))
    }
}

/// Trusted FIDO2 hardware attestation roots and AAGUID allowlist loaded from
/// `[amazon_ads.security_keys]`.
#[derive(Clone, Debug)]
pub struct SecurityKeyTrustConfig {
    allowed_aaguids: BTreeSet<Uuid>,
    attestation_ca_list: AttestationCaList,
}

impl SecurityKeyTrustConfig {
    /// Loads and strictly validates `[amazon_ads.security_keys]` (`attestation_ca_file` +
    /// `allowed_aaguids`). Fails closed on missing/symlink/oversized/malformed PEM files or empty
    /// or nil AAGUIDs.
    pub fn from_config(cfg: &AmazonAdsSecurityKeysConfig) -> LocalResult<Self> {
        let pem_bytes = read_regular_ca_file(&cfg.attestation_ca_file)?;
        Self::from_pem_and_aaguids(&pem_bytes, &cfg.allowed_aaguids)
    }

    /// Constructs a [`SecurityKeyTrustConfig`] from PEM-encoded root CA certificate(s) and an
    /// AAGUID allowlist.
    pub fn from_pem_and_aaguids(pem_bytes: &[u8], allowed_aaguids: &[String]) -> LocalResult<Self> {
        if allowed_aaguids.is_empty() {
            return Err(LocalError::Key(
                "security_keys.allowed_aaguids must contain at least one trusted AAGUID".to_owned(),
            ));
        }

        let mut parsed_aaguids = BTreeSet::new();
        for raw in allowed_aaguids {
            let uuid = Uuid::parse_str(raw).map_err(|err| {
                LocalError::Key(format!("invalid AAGUID '{raw}' in allowed_aaguids: {err}"))
            })?;
            if uuid.is_nil() {
                return Err(LocalError::Key(
                    "nil AAGUID (00000000-0000-0000-0000-000000000000) is forbidden".to_owned(),
                ));
            }
            parsed_aaguids.insert(uuid);
        }

        let pem_blocks = split_pem_certificate_blocks(pem_bytes)?;
        let mut builder = AttestationCaListBuilder::new();
        for pem_block in &pem_blocks {
            for &aaguid in &parsed_aaguids {
                builder
                    .insert_device_pem(
                        pem_block.as_bytes(),
                        aaguid,
                        format!("allowed-hardware-key-{aaguid}"),
                        BTreeMap::new(),
                    )
                    .map_err(|err| {
                        LocalError::Key(format!(
                            "invalid X.509 attestation CA certificate PEM: {err}"
                        ))
                    })?;
            }
        }

        let attestation_ca_list = builder.build();
        if attestation_ca_list.is_empty() {
            return Err(LocalError::Key(
                "attestation CA list is empty after parsing PEM bundle".to_owned(),
            ));
        }

        Ok(Self {
            allowed_aaguids: parsed_aaguids,
            attestation_ca_list,
        })
    }

    /// Returns the set of trusted hardware authenticator AAGUIDs.
    #[must_use]
    pub fn allowed_aaguids(&self) -> &BTreeSet<Uuid> {
        &self.allowed_aaguids
    }
}

/// Persistence interface for `fido2_credentials` and `ads_issued_nonces`.
///
/// Implemented against `icy_store_sqlite::SqliteStore` during integration and against a real
/// migrated SQLite database in `bins/icy-local/tests/ads_passkey.rs`.
#[async_trait]
pub trait PasskeyStore: Send + Sync {
    /// Returns the count of active (non-revoked) credentials in `fido2_credentials`.
    async fn count_active_credentials(&self) -> LocalResult<u64>;

    /// Lists all credentials (active and revoked) ordered by creation time.
    async fn list_credentials(&self) -> LocalResult<Vec<Fido2CredentialRecord>>;

    /// Lists active (non-revoked) credentials for `approver_id`.
    async fn list_active_credentials_for_approver(
        &self,
        approver_id: &str,
    ) -> LocalResult<Vec<Fido2CredentialRecord>>;

    /// Looks up one credential by its base64url credential ID.
    async fn get_credential(
        &self,
        credential_id_b64url: &str,
    ) -> LocalResult<Option<Fido2CredentialRecord>>;

    /// Inserts a newly enrolled credential row.
    ///
    /// When `require_zero_active` is `true` (first-key admin-password bootstrap), the store MUST
    /// atomically verify that zero active credentials exist before inserting and fail closed if
    /// another key was enrolled concurrently.
    async fn insert_credential(
        &self,
        record: &Fido2CredentialRecord,
        require_zero_active: bool,
    ) -> LocalResult<()>;

    /// Executes a single conditional update that succeeds ONLY if the credential is not revoked
    /// and either `(sign_count == 0 && new_sign_count == 0)` or `new_sign_count > sign_count`.
    ///
    /// Returns `Ok(true)` iff exactly one row was updated.
    async fn advance_credential_counter(
        &self,
        credential_id_b64url: &str,
        new_sign_count: u32,
    ) -> LocalResult<bool>;

    /// Marks an active credential revoked (`revoked_at_utc = ?, seal = ? WHERE revoked_at_utc IS NULL`).
    ///
    /// Returns `Ok(true)` iff exactly one row was updated.
    async fn revoke_credential(
        &self,
        credential_id_b64url: &str,
        revoked_at_utc: &str,
        revoked_seal: &str,
    ) -> LocalResult<bool>;

    /// Persists a freshly issued single-use server nonce in `ads_issued_nonces`.
    async fn insert_issued_nonce(&self, record: &IssuedNonceRecord) -> LocalResult<()>;

    /// Atomically marks an unused nonce as used (`used_at_utc = ? WHERE nonce_b64url = ? AND
    /// used_at_utc IS NULL`) and returns the consumed record, or `None` if unknown or already used.
    async fn consume_issued_nonce(
        &self,
        nonce_b64url: &str,
        used_at_utc: &str,
    ) -> LocalResult<Option<IssuedNonceRecord>>;
}

/// Hardware FIDO2 assertion proof submitted for browser WebAuthn or direct USB CTAP2.
///
/// Intentionally omits `approver_id`: the verified approver identity is always sourced from the
/// sealed enrolled `fido2_credentials` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum HardwareAssertionProof {
    /// Browser WebAuthn hardware assertion (`navigator.credentials.get`).
    #[serde(rename = "webauthn")]
    WebAuthn {
        /// Base64url (no pad) credential ID.
        credential_id_b64url: String,
        /// Base64url (no pad) raw `authenticatorData`.
        authenticator_data_b64url: String,
        /// Base64url (no pad) raw `clientDataJSON`.
        client_data_json_b64url: String,
        /// Base64url (no pad) ASN.1 DER ECDSA P-256 signature.
        signature_b64url: String,
        /// Base64url (no pad) 32-byte server-issued single-use nonce.
        nonce_b64url: String,
    },
    /// Direct USB HID CTAP2 hardware assertion (`icy ads approve`).
    #[serde(rename = "ctap2")]
    Ctap2 {
        /// Base64url (no pad) credential ID.
        credential_id_b64url: String,
        /// Base64url (no pad) raw `authenticatorData`.
        authenticator_data_b64url: String,
        /// Base64url (no pad) ASN.1 DER ECDSA P-256 signature.
        signature_b64url: String,
        /// Base64url (no pad) 32-byte server-issued single-use nonce.
        nonce_b64url: String,
    },
}

impl HardwareAssertionProof {
    /// Returns the presented credential ID.
    #[must_use]
    pub fn credential_id_b64url(&self) -> &str {
        match self {
            Self::WebAuthn {
                credential_id_b64url,
                ..
            }
            | Self::Ctap2 {
                credential_id_b64url,
                ..
            } => credential_id_b64url,
        }
    }

    /// Returns the presented server-issued nonce.
    #[must_use]
    pub fn nonce_b64url(&self) -> &str {
        match self {
            Self::WebAuthn { nonce_b64url, .. } | Self::Ctap2 { nonce_b64url, .. } => nonce_b64url,
        }
    }

    /// Returns [`ApprovalMethod::WebAuthn`] or [`ApprovalMethod::Ctap2`].
    #[must_use]
    pub const fn method(&self) -> ApprovalMethod {
        match self {
            Self::WebAuthn { .. } => ApprovalMethod::WebAuthn,
            Self::Ctap2 { .. } => ApprovalMethod::Ctap2,
        }
    }
}

/// Allowed credential descriptor inside [`BrowserAssertionOptions`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrowserAllowCredential {
    /// Always `"public-key"`.
    #[serde(rename = "type")]
    pub cred_type: String,
    /// Base64url (no pad) credential ID.
    pub id: String,
    /// Optional authenticator transport hints (`"usb"`, `"nfc"`, `"ble"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<String>,
}

/// Custom WebAuthn `PublicKeyCredentialRequestOptions` built directly by `icy` so the browser
/// signs our exact domain-separated `(challenge || nonce)` digest rather than a random
/// `webauthn-rs` authentication challenge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrowserAssertionOptions {
    /// Base64url (no pad) 32-byte digest (`SHA-256(domain || subject || nonce)`).
    pub challenge: String,
    /// Interaction timeout in milliseconds.
    pub timeout: u32,
    /// Relying party ID (always `"localhost"`).
    pub rp_id: String,
    /// Enrolled active credentials belonging to the requested approver.
    pub allow_credentials: Vec<BrowserAllowCredential>,
    /// Always `"required"`.
    pub user_verification: String,
    /// WebAuthn Level 3 UI hints (`["security-key"]`).
    pub hints: Vec<String>,
}

/// Response returned when issuing a single-use hardware nonce and browser assertion request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserAssertionChallenge {
    /// Base64url (no pad) 32-byte single-use server nonce.
    pub nonce_b64url: String,
    /// Bound purpose.
    pub purpose: NoncePurpose,
    /// Bound subject (`stage_id`, `"global_freeze"`, tier, approver ID, or credential ID).
    pub subject: String,
    /// Bound approver identifier.
    pub approver_id: String,
    /// UTC RFC 3339 expiration timestamp (5 minutes from issuance).
    pub expires_at_utc: String,
    /// Options passed to `navigator.credentials.get({ publicKey })`.
    pub public_key: BrowserAssertionOptions,
}

/// Authorization presented when starting browser enrolment of a new hardware security key.
#[derive(Clone, Debug)]
pub enum EnrolmentAuth<'a> {
    /// Admin bearer password; accepted ONLY when zero active hardware keys are enrolled.
    AdminPassword(&'a str),
    /// Hardware assertion from an existing enrolled key; required once at least one key exists.
    ExistingKey(&'a HardwareAssertionProof),
}

/// Response returned by [`PasskeyManager::start_enrolment`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrolmentStartResponse {
    /// Server-side single-use registration ceremony identifier.
    pub registration_id: String,
    /// Approver ID being enrolled.
    pub approver_id: String,
    /// UTC RFC 3339 expiration timestamp for completing this ceremony.
    pub expires_at_utc: String,
    /// W3C `PublicKeyCredentialCreationOptions` envelope from `webauthn-rs`.
    pub creation_options: CreationChallengeResponse,
}

/// Inbound JSON body for `POST /v1/ads/keys/enroll/finish`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentFinishRequest {
    /// Ceremony ID returned by `start_enrolment`.
    pub registration_id: String,
    /// Browser response from `navigator.credentials.create`.
    pub credential: RegisterPublicKeyCredential,
}

/// Inbound JSON body for `POST /v1/ads/keys/revoke`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeKeyRequest {
    /// Credential ID to revoke.
    pub credential_id_b64url: String,
    /// Hardware assertion proof signed by an active enrolled key (`NoncePurpose::KeyRevoke`).
    pub proof: HardwareAssertionProof,
}

/// Public, non-secret summary of an enrolled hardware security key for UI listing and audit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledKeySummary {
    /// Base64url (no pad) credential ID.
    pub credential_id_b64url: String,
    /// Enrolled approver identifier.
    pub approver_id: String,
    /// Verified authenticator AAGUID.
    pub aaguid: String,
    /// Uncompressed SEC1 P-256 public key in lowercase hex (65 bytes / 130 hex chars).
    pub p256_pubkey_sec1_hex: String,
    /// Last accepted hardware signature counter.
    pub sign_count: u32,
    /// Enrolment timestamp (UTC RFC 3339).
    pub created_at_utc: String,
    /// Revocation timestamp (UTC RFC 3339), if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_utc: Option<String>,
}

impl From<&Fido2CredentialRecord> for EnrolledKeySummary {
    fn from(rec: &Fido2CredentialRecord) -> Self {
        Self {
            credential_id_b64url: rec.credential_id_b64url.clone(),
            approver_id: rec.approver_id.clone(),
            aaguid: rec.aaguid.clone(),
            p256_pubkey_sec1_hex: rec.p256_pubkey_sec1_hex.clone(),
            sign_count: rec.sign_count,
            created_at_utc: rec.created_at_utc.clone(),
            revoked_at_utc: rec.revoked_at_utc.clone(),
        }
    }
}

/// Verified hardware approval result ready to embed in a canonical spend receipt or control log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedHardwareApproval {
    /// `"webauthn"` or `"ctap2"`.
    pub method: ApprovalMethod,
    /// Enrolled approver ID sourced strictly from the sealed database record.
    pub approver_id: String,
    /// Verified monotonic `sign_count` committed before returning.
    pub sign_count: u32,
    /// Complete assertion record suitable for offline receipt verification.
    pub fido2: Fido2AssertionRecord,
}

struct PendingRegistration {
    approver_id: String,
    state: AttestedPasskeyRegistration,
    expires_at: DateTime<Utc>,
    bootstrapped_with_admin_password: bool,
    for_candidate_only: bool,
}

/// Coordinates hardware FIDO2 enrolment (`webauthn-rs`), credential sealing, single-use nonce
/// issuance, custom browser WebAuthn requests, and unified hardware assertion verification.
pub struct PasskeyManager {
    webauthn: Webauthn,
    rp_origin: String,
    trust: Option<SecurityKeyTrustConfig>,
    seal_key: CredentialSealKey,
    admin_token: Option<Zeroizing<Vec<u8>>>,
    verifier: HardwareFido2Verifier,
    pending_registrations: Mutex<BTreeMap<String, PendingRegistration>>,
}

impl fmt::Debug for PasskeyManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyManager")
            .field("rp_id", &FIDO2_RP_ID)
            .field("rp_origin", &self.rp_origin)
            .field("has_trust_config", &self.trust.is_some())
            .field("seal_key", &self.seal_key)
            .field("has_admin_token", &self.admin_token.is_some())
            .finish()
    }
}

impl PasskeyManager {
    /// Creates a new [`PasskeyManager`] bound strictly to `rp_id = "localhost"` and `rp_origin`
    /// (`http(s)://localhost[:port]`; refuses `127.0.0.1` or non-localhost origins).
    pub fn new(
        rp_origin: &str,
        trust: Option<SecurityKeyTrustConfig>,
        seal_key: CredentialSealKey,
        admin_token: Option<&str>,
    ) -> LocalResult<Self> {
        validate_localhost_origin(rp_origin).map_err(|err| {
            LocalError::Key(format!(
                "invalid WebAuthn origin '{rp_origin}' (must be http(s)://localhost[:port], not 127.0.0.1): {err}"
            ))
        })?;

        let origin_url = Url::parse(rp_origin)?;
        let webauthn = WebauthnBuilder::new(FIDO2_RP_ID, &origin_url)
            .map_err(|err| LocalError::Key(format!("failed to configure WebAuthn RP: {err}")))?
            .rp_name("icy Amazon Ads Guard")
            .build()
            .map_err(|err| LocalError::Key(format!("failed to build WebAuthn RP: {err}")))?;

        let admin_token = admin_token
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| Zeroizing::new(t.as_bytes().to_vec()));

        Ok(Self {
            webauthn,
            rp_origin: rp_origin.to_owned(),
            trust,
            seal_key,
            admin_token,
            verifier: HardwareFido2Verifier,
            pending_registrations: Mutex::new(BTreeMap::new()),
        })
    }

    /// Returns the configured canonical `localhost` WebAuthn origin.
    #[must_use]
    pub fn rp_origin(&self) -> &str {
        &self.rp_origin
    }

    /// Returns the bound TCP port implied by `rp_origin` (defaults to 80/443 if omitted).
    #[must_use]
    pub fn bound_port(&self) -> u16 {
        Url::parse(&self.rp_origin)
            .ok()
            .and_then(|u| u.port_or_known_default())
            .unwrap_or(8737)
    }

    /// Returns whether trusted attestation CA roots and AAGUIDs are active for enrolment.
    #[must_use]
    pub fn has_trust_config(&self) -> bool {
        self.trust.is_some()
    }

    /// Constant-time verification of the configured admin password.
    pub fn verify_admin_password_str(&self, provided: &str) -> LocalResult<()> {
        self.verify_admin_password(provided)
    }

    /// Returns a reference to the external credential seal key.
    #[must_use]
    pub fn seal_key(&self) -> &CredentialSealKey {
        &self.seal_key
    }

    /// Builds browser `PublicKeyCredentialRequestOptions` for `approver_id` signing `signing_digest`,
    /// verifying every active credential's external seal first.
    pub async fn build_browser_assertion_options<S: PasskeyStore>(
        &self,
        store: &S,
        approver_id: &str,
        signing_digest: [u8; 32],
    ) -> LocalResult<BrowserAssertionOptions> {
        validate_approver_id(approver_id)?;
        let active_creds = store
            .list_active_credentials_for_approver(approver_id)
            .await?;
        if active_creds.is_empty() {
            return Err(LocalError::Denied(format!(
                "approver '{approver_id}' has no active enrolled hardware security keys"
            )));
        }

        let mut allow_credentials = Vec::with_capacity(active_creds.len());
        for cred in &active_creds {
            if cred.revoked_at_utc.is_some() {
                continue;
            }
            if !self.seal_key.verify_record(cred) {
                return Err(LocalError::Denied(
                    "stored hardware security key failed seal verification".to_owned(),
                ));
            }
            let transports = extract_stored_transports(&cred.attested_passkey_json);
            allow_credentials.push(BrowserAllowCredential {
                cred_type: "public-key".to_owned(),
                id: cred.credential_id_b64url.clone(),
                transports,
            });
        }
        if allow_credentials.is_empty() {
            return Err(LocalError::Denied(format!(
                "approver '{approver_id}' has no active enrolled hardware security keys"
            )));
        }

        Ok(BrowserAssertionOptions {
            challenge: URL_SAFE_NO_PAD.encode(signing_digest),
            timeout: DEFAULT_BROWSER_ASSERTION_TIMEOUT_MS,
            rp_id: FIDO2_RP_ID.to_owned(),
            allow_credentials,
            user_verification: "required".to_owned(),
            hints: vec!["security-key".to_owned()],
        })
    }

    /// Issues a fresh 32-byte single-use server nonce bound to `(purpose, subject, approver_id)`
    /// and constructs a custom browser WebAuthn assertion request signing `expected_digest_fn(&nonce)`.
    pub async fn issue_nonce_and_browser_challenge<S: PasskeyStore>(
        &self,
        store: &S,
        purpose: NoncePurpose,
        subject: &str,
        approver_id: &str,
        expected_digest_fn: impl FnOnce(&[u8; 32]) -> [u8; 32],
        now: DateTime<Utc>,
    ) -> LocalResult<BrowserAssertionChallenge> {
        validate_approver_id(approver_id)?;
        validate_subject(subject)?;

        let active_creds = store
            .list_active_credentials_for_approver(approver_id)
            .await?;
        if active_creds.is_empty() {
            return Err(LocalError::Denied(format!(
                "approver '{approver_id}' has no active enrolled hardware security keys"
            )));
        }

        let mut allow_credentials = Vec::with_capacity(active_creds.len());
        for cred in &active_creds {
            if cred.revoked_at_utc.is_some() {
                continue;
            }
            if !self.seal_key.verify_record(cred) {
                return Err(LocalError::Denied(
                    "stored hardware security key failed seal verification".to_owned(),
                ));
            }
            let transports = extract_stored_transports(&cred.attested_passkey_json);
            allow_credentials.push(BrowserAllowCredential {
                cred_type: "public-key".to_owned(),
                id: cred.credential_id_b64url.clone(),
                transports,
            });
        }
        if allow_credentials.is_empty() {
            return Err(LocalError::Denied(format!(
                "approver '{approver_id}' has no active enrolled hardware security keys"
            )));
        }

        let mut nonce_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce_b64url = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let created_at_utc = format_utc(now);
        let expires_at_utc = format_utc(now + Duration::seconds(DEFAULT_NONCE_TTL_SECS));

        store
            .insert_issued_nonce(&IssuedNonceRecord {
                nonce_b64url: nonce_b64url.clone(),
                purpose,
                subject: subject.to_owned(),
                approver_id: approver_id.to_owned(),
                created_at_utc,
                expires_at_utc: expires_at_utc.clone(),
                used_at_utc: None,
            })
            .await?;

        let signing_digest = expected_digest_fn(&nonce_bytes);
        let public_key = BrowserAssertionOptions {
            challenge: URL_SAFE_NO_PAD.encode(signing_digest),
            timeout: DEFAULT_BROWSER_ASSERTION_TIMEOUT_MS,
            rp_id: FIDO2_RP_ID.to_owned(),
            allow_credentials,
            user_verification: "required".to_owned(),
            hints: vec!["security-key".to_owned()],
        };

        Ok(BrowserAssertionChallenge {
            nonce_b64url,
            purpose,
            subject: subject.to_owned(),
            approver_id: approver_id.to_owned(),
            expires_at_utc,
            public_key,
        })
    }

    /// Issues a single-use nonce and browser challenge for approving a staged Amazon Ads item.
    pub async fn issue_stage_approve_challenge<S: PasskeyStore>(
        &self,
        store: &S,
        stage_id: &str,
        challenge_sha256_hex: &str,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> LocalResult<BrowserAssertionChallenge> {
        let challenge_32 = decode_hex_32(challenge_sha256_hex, "challenge_sha256")?;
        self.issue_nonce_and_browser_challenge(
            store,
            NoncePurpose::StageApprove,
            stage_id,
            approver_id,
            |nonce| compute_approval_signing_digest(&challenge_32, nonce),
            now,
        )
        .await
    }

    /// Issues a single-use nonce and browser challenge for rejecting a staged Amazon Ads item.
    pub async fn issue_stage_reject_challenge<S: PasskeyStore>(
        &self,
        store: &S,
        stage_id: &str,
        challenge_sha256_hex: &str,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> LocalResult<BrowserAssertionChallenge> {
        let challenge_32 = decode_hex_32(challenge_sha256_hex, "challenge_sha256")?;
        self.issue_nonce_and_browser_challenge(
            store,
            NoncePurpose::StageReject,
            stage_id,
            approver_id,
            |nonce| compute_stage_reject_signing_digest(&challenge_32, nonce),
            now,
        )
        .await
    }

    /// Issues a single-use nonce and browser challenge for unfreezing the Amazon Ads guard.
    pub async fn issue_unfreeze_challenge<S: PasskeyStore>(
        &self,
        store: &S,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> LocalResult<BrowserAssertionChallenge> {
        self.issue_nonce_and_browser_challenge(
            store,
            NoncePurpose::ControlUnfreeze,
            "global_freeze",
            approver_id,
            compute_unfreeze_signing_digest,
            now,
        )
        .await
    }

    /// Issues a single-use nonce and browser challenge for reloading a Cedar policy tier.
    pub async fn issue_policy_reload_challenge<S: PasskeyStore>(
        &self,
        store: &S,
        tier: PolicyTier,
        policy_src_sha256_hex: &str,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> LocalResult<BrowserAssertionChallenge> {
        let src_hash_32 = decode_hex_32(policy_src_sha256_hex, "policy_src_sha256")?;
        self.issue_nonce_and_browser_challenge(
            store,
            NoncePurpose::ControlPolicyReload,
            tier.as_str(),
            approver_id,
            |nonce| compute_policy_reload_signing_digest(tier, &src_hash_32, nonce),
            now,
        )
        .await
    }

    /// Issues a single-use nonce and browser challenge allowing an enrolled key to authorize
    /// enrolling `target_approver_id`.
    pub async fn issue_key_enroll_challenge<S: PasskeyStore>(
        &self,
        store: &S,
        target_approver_id: &str,
        authorizing_approver_id: &str,
        now: DateTime<Utc>,
    ) -> LocalResult<BrowserAssertionChallenge> {
        validate_approver_id(target_approver_id)?;
        self.issue_nonce_and_browser_challenge(
            store,
            NoncePurpose::KeyEnroll,
            target_approver_id,
            authorizing_approver_id,
            |nonce| compute_key_enroll_signing_digest(target_approver_id, nonce),
            now,
        )
        .await
    }

    /// Issues a single-use nonce and browser challenge allowing an enrolled key to revoke
    /// `target_credential_id_b64url`.
    pub async fn issue_key_revoke_challenge<S: PasskeyStore>(
        &self,
        store: &S,
        target_credential_id_b64url: &str,
        authorizing_approver_id: &str,
        now: DateTime<Utc>,
    ) -> LocalResult<BrowserAssertionChallenge> {
        validate_subject(target_credential_id_b64url)?;
        self.issue_nonce_and_browser_challenge(
            store,
            NoncePurpose::KeyRevoke,
            target_credential_id_b64url,
            authorizing_approver_id,
            |nonce| compute_key_revoke_signing_digest(target_credential_id_b64url, nonce),
            now,
        )
        .await
    }

    /// Verifies a browser WebAuthn or direct USB CTAP2 hardware assertion against a single-use
    /// server nonce, a sealed non-revoked credential row, the unified `icy_guard::fido2` check,
    /// and a conditional monotonic `sign_count` update committed before returning.
    ///
    /// The nonce is consumed FIRST so that even a failed check burns it permanently.
    pub async fn verify_hardware_assertion<S: PasskeyStore>(
        &self,
        store: &S,
        purpose: NoncePurpose,
        subject: &str,
        expected_digest_fn: impl FnOnce(&[u8; 32]) -> [u8; 32],
        proof: &HardwareAssertionProof,
        now: DateTime<Utc>,
    ) -> LocalResult<VerifiedHardwareApproval> {
        let nonce_b64url = proof.nonce_b64url();
        let nonce_bytes = decode_b64url_32(nonce_b64url, "nonce_b64url")?;
        let now_utc = format_utc(now);

        // 1. Consume the nonce atomically FIRST so any subsequent failure still leaves it burned.
        let nonce_row = store
            .consume_issued_nonce(nonce_b64url, &now_utc)
            .await?
            .ok_or_else(|| {
                LocalError::Denied("unknown, expired, or already-used hardware nonce".to_owned())
            })?;

        let expires_at = parse_utc(&nonce_row.expires_at_utc)?;
        if now >= expires_at {
            return Err(LocalError::Denied("hardware nonce has expired".to_owned()));
        }
        if nonce_row.purpose != purpose {
            return Err(LocalError::Denied(
                "hardware nonce purpose does not match requested action".to_owned(),
            ));
        }
        if nonce_row.subject != subject {
            return Err(LocalError::Denied(
                "hardware nonce subject does not match requested item".to_owned(),
            ));
        }

        // 2-5. Verify sealed credential, unified FIDO2 signature, and commit monotonic sign_count.
        let expected_challenge = expected_digest_fn(&nonce_bytes);
        self.verify_hardware_proof_against_digest(
            store,
            &nonce_row.approver_id,
            &expected_challenge,
            proof,
        )
        .await
    }

    /// Verifies a browser WebAuthn or direct USB CTAP2 hardware assertion against an already-consumed
    /// single-use server nonce bound to `expected_approver_id` and `expected_challenge`.
    ///
    /// Loads the credential, enforces non-revoked + external HMAC seal + approver binding, runs the
    /// single unified `icy_guard::fido2` cryptographic verifier, enforces monotonic `sign_count`,
    /// and commits the conditional counter update before returning.
    pub async fn verify_hardware_proof_against_digest<S: PasskeyStore>(
        &self,
        store: &S,
        expected_approver_id: &str,
        expected_challenge: &[u8; 32],
        proof: &HardwareAssertionProof,
    ) -> LocalResult<VerifiedHardwareApproval> {
        let nonce_b64url = proof.nonce_b64url();

        // 2. Load the enrolled credential, enforce non-revoked, and verify external HMAC seal.
        let cred_id = proof.credential_id_b64url();
        if cred_id.is_empty() {
            return Err(LocalError::Denied(
                "missing hardware credential_id_b64url".to_owned(),
            ));
        }
        let cred = store
            .get_credential(cred_id)
            .await?
            .ok_or_else(|| LocalError::Denied("unregistered hardware security key".to_owned()))?;
        if cred.revoked_at_utc.is_some() {
            return Err(LocalError::Denied(
                "hardware security key has been revoked".to_owned(),
            ));
        }
        if !self.seal_key.verify_record(&cred) {
            return Err(LocalError::Denied(
                "hardware security key failed external seal verification".to_owned(),
            ));
        }
        if cred.approver_id != expected_approver_id {
            return Err(LocalError::Denied(
                "hardware security key belongs to a different approver than the issued nonce"
                    .to_owned(),
            ));
        }

        // 3. Decode assertion fields and run the single unified FIDO2 cryptographic check.
        let pubkey_sec1 = hex::decode(&cred.p256_pubkey_sec1_hex).map_err(|_| {
            LocalError::Denied("stored hardware public key is malformed".to_owned())
        })?;

        let (auth_data_b64, sig_b64, client_data_b64_opt) = match proof {
            HardwareAssertionProof::WebAuthn {
                authenticator_data_b64url,
                client_data_json_b64url,
                signature_b64url,
                ..
            } => (
                authenticator_data_b64url.as_str(),
                signature_b64url.as_str(),
                Some(client_data_json_b64url.as_str()),
            ),
            HardwareAssertionProof::Ctap2 {
                authenticator_data_b64url,
                signature_b64url,
                ..
            } => (
                authenticator_data_b64url.as_str(),
                signature_b64url.as_str(),
                None,
            ),
        };

        let authenticator_data = URL_SAFE_NO_PAD
            .decode(auth_data_b64)
            .map_err(|_| LocalError::Denied("invalid authenticator_data_b64url".to_owned()))?;
        let signature_der = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| LocalError::Denied("invalid signature_b64url".to_owned()))?;
        let client_data_bytes =
            match client_data_b64_opt {
                Some(b64) => Some(URL_SAFE_NO_PAD.decode(b64).map_err(|_| {
                    LocalError::Denied("invalid client_data_json_b64url".to_owned())
                })?),
                None => None,
            };

        let transport = match client_data_bytes.as_deref() {
            Some(cd) => Fido2Transport::WebAuthn {
                client_data_json: cd,
                expected_origin: Some(self.rp_origin.as_str()),
            },
            None => Fido2Transport::Ctap2,
        };

        let verified = self
            .verifier
            .verify_assertion(&Fido2AssertionInput {
                rp_id: FIDO2_RP_ID,
                expected_credential_id: &cred.credential_id_b64url,
                credential_id: cred_id,
                expected_challenge,
                p256_pubkey_sec1: &pubkey_sec1,
                authenticator_data: &authenticator_data,
                signature_der: &signature_der,
                transport,
            })
            .map_err(|err| LocalError::Denied(format!("FIDO2 assertion rejected: {err}")))?;

        // 4. Enforce monotonic hardware sign_count and commit via one conditional UPDATE.
        assert_monotonic_sign_count(cred.sign_count, verified.sign_count)
            .map_err(|err| LocalError::Denied(err.to_string()))?;

        let updated = store
            .advance_credential_counter(&cred.credential_id_b64url, verified.sign_count)
            .await?;
        if !updated {
            return Err(LocalError::Denied(
                "hardware sign_count update rejected (concurrent replay or revoked key)".to_owned(),
            ));
        }

        // 5. Return approver_id strictly from the sealed enrolled record.
        Ok(VerifiedHardwareApproval {
            method: proof.method(),
            approver_id: cred.approver_id,
            sign_count: verified.sign_count,
            fido2: Fido2AssertionRecord {
                credential_id_b64url: cred.credential_id_b64url,
                authenticator_data_b64url: auth_data_b64.to_owned(),
                nonce_b64url: nonce_b64url.to_owned(),
                client_data_json_b64url: client_data_b64_opt.map(str::to_owned),
                signature_b64url: sig_b64.to_owned(),
            },
        })
    }

    /// Verifies a hardware approval proof for a staged Amazon Ads mutation.
    pub async fn verify_stage_approval<S: PasskeyStore>(
        &self,
        store: &S,
        stage_id: &str,
        challenge_sha256_hex: &str,
        proof: &HardwareAssertionProof,
        now: DateTime<Utc>,
    ) -> LocalResult<VerifiedHardwareApproval> {
        let challenge_32 = decode_hex_32(challenge_sha256_hex, "challenge_sha256")?;
        self.verify_hardware_assertion(
            store,
            NoncePurpose::StageApprove,
            stage_id,
            |nonce| compute_approval_signing_digest(&challenge_32, nonce),
            proof,
            now,
        )
        .await
    }

    /// Verifies a hardware rejection proof for a staged Amazon Ads mutation.
    pub async fn verify_stage_rejection<S: PasskeyStore>(
        &self,
        store: &S,
        stage_id: &str,
        challenge_sha256_hex: &str,
        proof: &HardwareAssertionProof,
        now: DateTime<Utc>,
    ) -> LocalResult<VerifiedHardwareApproval> {
        let challenge_32 = decode_hex_32(challenge_sha256_hex, "challenge_sha256")?;
        self.verify_hardware_assertion(
            store,
            NoncePurpose::StageReject,
            stage_id,
            |nonce| compute_stage_reject_signing_digest(&challenge_32, nonce),
            proof,
            now,
        )
        .await
    }

    /// Verifies a hardware proof for unfreezing `runtime_state.global_freeze`.
    pub async fn verify_unfreeze<S: PasskeyStore>(
        &self,
        store: &S,
        proof: &HardwareAssertionProof,
        now: DateTime<Utc>,
    ) -> LocalResult<VerifiedHardwareApproval> {
        self.verify_hardware_assertion(
            store,
            NoncePurpose::ControlUnfreeze,
            "global_freeze",
            compute_unfreeze_signing_digest,
            proof,
            now,
        )
        .await
    }

    /// Verifies a hardware proof for reloading a Cedar policy tier.
    pub async fn verify_policy_reload<S: PasskeyStore>(
        &self,
        store: &S,
        tier: PolicyTier,
        policy_src_sha256_hex: &str,
        proof: &HardwareAssertionProof,
        now: DateTime<Utc>,
    ) -> LocalResult<VerifiedHardwareApproval> {
        let src_hash_32 = decode_hex_32(policy_src_sha256_hex, "policy_src_sha256")?;
        self.verify_hardware_assertion(
            store,
            NoncePurpose::ControlPolicyReload,
            tier.as_str(),
            |nonce| compute_policy_reload_signing_digest(tier, &src_hash_32, nonce),
            proof,
            now,
        )
        .await
    }

    /// Starts attested browser WebAuthn enrolment for the **first** hardware security key
    /// (first setup, when zero active keys are enrolled).
    ///
    /// - When zero active hardware keys exist: requires [`EnrolmentAuth::AdminPassword`] matching
    ///   the configured admin password in constant time.
    /// - Once at least one active hardware key exists: direct enrolment is unconditionally refused;
    ///   additional keys must go through [`Self::start_candidate_attestation`] + two-person (or
    ///   24-hour solo) governance approval.
    pub async fn start_enrolment<S: PasskeyStore>(
        &self,
        store: &S,
        approver_id: &str,
        auth: EnrolmentAuth<'_>,
        now: DateTime<Utc>,
    ) -> LocalResult<EnrolmentStartResponse> {
        validate_approver_id(approver_id)?;
        let trust = self.trust.as_ref().ok_or_else(|| {
            LocalError::Denied(
                "hardware key enrolment is unavailable: [amazon_ads.security_keys] is not configured"
                    .to_owned(),
            )
        })?;

        let active_count = store.count_active_credentials().await?;
        if active_count > 0 {
            return Err(LocalError::Denied(
                "adding a hardware security key after first setup requires two different people (or a 24-hour wait when only one person is enrolled); use the governance change flow"
                    .to_owned(),
            ));
        }

        match auth {
            EnrolmentAuth::AdminPassword(password) => {
                self.verify_admin_password(password)?;
            }
            EnrolmentAuth::ExistingKey(_) => {
                return Err(LocalError::Denied(
                    "no active hardware key is enrolled yet; the first key requires the admin password"
                        .to_owned(),
                ));
            }
        }

        self.begin_registration_ceremony(store, trust, approver_id, true, false, now)
            .await
    }

    /// Starts attested WebAuthn registration for a **candidate** hardware key (after first setup)
    /// that will be submitted to two-person (or 24-hour solo) governance approval.
    ///
    /// Requires the admin password so unauthenticated local callers cannot exhaust ceremony slots,
    /// and never activates or inserts the key into `fido2_credentials`.
    pub async fn start_candidate_attestation<S: PasskeyStore>(
        &self,
        store: &S,
        approver_id: &str,
        admin_password: &str,
        now: DateTime<Utc>,
    ) -> LocalResult<EnrolmentStartResponse> {
        validate_approver_id(approver_id)?;
        let trust = self.trust.as_ref().ok_or_else(|| {
            LocalError::Denied(
                "hardware key attestation is unavailable: [amazon_ads.security_keys] is not configured or has unaccepted changes"
                    .to_owned(),
            )
        })?;
        self.verify_admin_password(admin_password)?;

        let active_count = store.count_active_credentials().await?;
        if active_count == 0 {
            return Err(LocalError::Denied(
                "no active hardware key exists yet; enrol the first key via /v1/ads/keys/enroll/start"
                    .to_owned(),
            ));
        }

        self.begin_registration_ceremony(store, trust, approver_id, false, true, now)
            .await
    }

    async fn begin_registration_ceremony<S: PasskeyStore>(
        &self,
        store: &S,
        trust: &SecurityKeyTrustConfig,
        approver_id: &str,
        bootstrapped_with_admin_password: bool,
        for_candidate_only: bool,
        now: DateTime<Utc>,
    ) -> LocalResult<EnrolmentStartResponse> {
        let existing = store
            .list_active_credentials_for_approver(approver_id)
            .await?;
        let mut exclude_ids = Vec::with_capacity(existing.len());
        for cred in &existing {
            if !self.seal_key.verify_record(cred) {
                return Err(LocalError::Denied(
                    "stored hardware security key failed external seal verification".to_owned(),
                ));
            }
            if let Ok(raw) = URL_SAFE_NO_PAD.decode(&cred.credential_id_b64url) {
                exclude_ids.push(raw);
            }
        }
        let exclude = (!exclude_ids.is_empty()).then_some(exclude_ids);

        let (mut ccr, reg_state) = self
            .webauthn
            .start_attested_passkey_registration(
                Uuid::new_v4(),
                approver_id,
                approver_id,
                exclude,
                trust.attestation_ca_list.clone(),
                Some(AuthenticatorAttachment::CrossPlatform),
            )
            .map_err(|err| {
                LocalError::Key(format!(
                    "failed to start attested WebAuthn enrolment: {err}"
                ))
            })?;

        // Restrict browser registration to ES256 (NIST P-256) so enrolled keys match the unified
        // P-256 verifier and offline spend-receipt format.
        ccr.public_key
            .pub_key_cred_params
            .retain(|param| param.cose_alg() == Some(COSEAlgorithm::ES256));
        if ccr.public_key.pub_key_cred_params.is_empty() {
            return Err(LocalError::Key(
                "WebAuthn registration options omitted ES256 (P-256)".to_owned(),
            ));
        }

        let registration_id = Uuid::now_v7().to_string();
        let expires_at = now + Duration::seconds(DEFAULT_REGISTRATION_TTL_SECS);

        {
            let mut pending = self
                .pending_registrations
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            pending.retain(|_, entry| entry.expires_at > now);
            if pending.len() >= MAX_PENDING_REGISTRATIONS {
                return Err(LocalError::Denied(
                    "too many pending hardware key enrolments; retry shortly".to_owned(),
                ));
            }
            pending.insert(
                registration_id.clone(),
                PendingRegistration {
                    approver_id: approver_id.to_owned(),
                    state: reg_state,
                    expires_at,
                    bootstrapped_with_admin_password,
                    for_candidate_only,
                },
            );
        }

        Ok(EnrolmentStartResponse {
            registration_id,
            approver_id: approver_id.to_owned(),
            expires_at_utc: format_utc(expires_at),
            creation_options: ccr,
        })
    }

    /// Completes attested browser WebAuthn enrolment for the **first** hardware key, enforcing
    /// trusted CA attestation, AAGUID allowlist membership, `UV=1`, `BE=0`, `BS=0`, ES256 P-256
    /// public key extraction, external sealing, and atomic zero-active-key insertion.
    pub async fn finish_enrolment<S: PasskeyStore>(
        &self,
        store: &S,
        registration_id: &str,
        reg: &RegisterPublicKeyCredential,
        now: DateTime<Utc>,
    ) -> LocalResult<Fido2CredentialRecord> {
        let (record, bootstrapped) = self
            .verify_registration_ceremony(store, registration_id, reg, false, now)
            .await?;

        store.insert_credential(&record, bootstrapped).await?;

        Ok(record)
    }

    /// Completes attested WebAuthn registration for a **candidate** key without activating it in
    /// `fido2_credentials`. The returned sealed record is bound into a two-person / 24-hour
    /// governance proposal before activation.
    pub async fn finish_candidate_attestation<S: PasskeyStore>(
        &self,
        store: &S,
        registration_id: &str,
        reg: &RegisterPublicKeyCredential,
        now: DateTime<Utc>,
    ) -> LocalResult<Fido2CredentialRecord> {
        let (record, _) = self
            .verify_registration_ceremony(store, registration_id, reg, true, now)
            .await?;
        Ok(record)
    }

    async fn verify_registration_ceremony<S: PasskeyStore>(
        &self,
        store: &S,
        registration_id: &str,
        reg: &RegisterPublicKeyCredential,
        expect_candidate_only: bool,
        now: DateTime<Utc>,
    ) -> LocalResult<(Fido2CredentialRecord, bool)> {
        let trust = self.trust.as_ref().ok_or_else(|| {
            LocalError::Denied(
                "hardware key enrolment is unavailable: [amazon_ads.security_keys] is not configured"
                    .to_owned(),
            )
        })?;

        // Remove registration state immediately so any failed attempt burns the ceremony.
        let pending = {
            let mut map = self
                .pending_registrations
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.retain(|_, entry| entry.expires_at > now);
            map.remove(registration_id)
        }
        .ok_or_else(|| {
            LocalError::Denied("unknown, expired, or already-used enrolment session".to_owned())
        })?;

        if pending.for_candidate_only != expect_candidate_only {
            return Err(LocalError::Denied(
                "enrolment session mode mismatch (candidate attestation cannot directly enrol)"
                    .to_owned(),
            ));
        }

        if now >= pending.expires_at {
            return Err(LocalError::Denied(
                "hardware key enrolment session expired".to_owned(),
            ));
        }

        let attested = self
            .webauthn
            .finish_attested_passkey_registration(reg, &pending.state)
            .map_err(|err| {
                tracing::debug!(error = ?err, "hardware key attestation verification failed");
                LocalError::Denied(format!(
                    "hardware key attestation or registration rejected: {err}"
                ))
            })?;

        let cred: Credential = attested.clone().into();

        // Explicit belt-and-suspenders hardware checks on the parsed credential.
        if !cred.user_verified {
            return Err(LocalError::Denied(
                "hardware key registration requires user verification (UV=1)".to_owned(),
            ));
        }
        if cred.backup_eligible || cred.backup_state {
            return Err(LocalError::Denied(
                "synced passkey rejected during enrolment (BE/BS must be clear)".to_owned(),
            ));
        }
        if !matches!(
            cred.attestation.data,
            ParsedAttestationData::Basic(_) | ParsedAttestationData::AttCa(_)
        ) {
            return Err(LocalError::Denied(
                "unattested or self-attested hardware key rejected".to_owned(),
            ));
        }

        let aaguid = match &cred.attestation.metadata {
            AttestationMetadata::Packed { aaguid } | AttestationMetadata::Tpm { aaguid, .. } => {
                *aaguid
            }
            _ => {
                return Err(LocalError::Denied(
                    "hardware key attestation did not convey a verified AAGUID".to_owned(),
                ));
            }
        };
        if aaguid.is_nil() || !trust.allowed_aaguids.contains(&aaguid) {
            return Err(LocalError::Denied(format!(
                "hardware key AAGUID '{aaguid}' is not in allowed_aaguids"
            )));
        }

        let p256_pubkey_sec1_hex = extract_p256_sec1_hex(&cred)?;

        if cred.cred_id.is_empty() {
            return Err(LocalError::Denied(
                "hardware key returned an empty credential ID".to_owned(),
            ));
        }
        let credential_id_b64url = URL_SAFE_NO_PAD.encode(&cred.cred_id);
        if store.get_credential(&credential_id_b64url).await?.is_some() {
            return Err(LocalError::Denied(
                "hardware credential ID is already registered".to_owned(),
            ));
        }

        let attested_passkey_json = serde_json::to_string(&attested)?;
        let aaguid_str = aaguid.to_string();
        let created_at_utc = format_utc(now);
        let seal = self.seal_key.seal_fields(
            &credential_id_b64url,
            &pending.approver_id,
            &aaguid_str,
            &p256_pubkey_sec1_hex,
            &created_at_utc,
            None,
        );

        let record = Fido2CredentialRecord {
            credential_id_b64url,
            approver_id: pending.approver_id,
            aaguid: aaguid_str,
            attested_passkey_json,
            p256_pubkey_sec1_hex,
            sign_count: cred.counter,
            seal,
            revoked_at_utc: None,
            created_at_utc,
        };

        Ok((record, pending.bootstrapped_with_admin_password))
    }

    /// Direct single-key revocation is disabled under two-person governance: removing a hardware
    /// security key requires two different people or a 24-hour wait through `/v1/ads/changes`.
    pub async fn revoke_key<S: PasskeyStore>(
        &self,
        _store: &S,
        _target_credential_id_b64url: &str,
        _proof: &HardwareAssertionProof,
        _now: DateTime<Utc>,
    ) -> LocalResult<VerifiedHardwareApproval> {
        Err(LocalError::Denied(
            "revoking a hardware security key requires two different people (or a 24-hour wait); use the governance change flow"
                .to_owned(),
        ))
    }

    /// Lists all enrolled hardware keys, failing closed if any row fails external seal validation.
    pub async fn list_enrolled_keys<S: PasskeyStore>(
        &self,
        store: &S,
    ) -> LocalResult<Vec<EnrolledKeySummary>> {
        let rows = store.list_credentials().await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            if !self.seal_key.verify_record(row) {
                return Err(LocalError::Denied(
                    "stored hardware security key failed external seal verification".to_owned(),
                ));
            }
            out.push(EnrolledKeySummary::from(row));
        }
        Ok(out)
    }

    /// Exports `credential_id_b64url -> uncompressed SEC1 P-256 hex` for offline spend-receipt
    /// verification (`icy ads export-approver-keys`), verifying every row's external seal first.
    ///
    /// Includes revoked keys so historical receipts signed before revocation still verify offline.
    pub async fn export_approver_keys_map<S: PasskeyStore>(
        &self,
        store: &S,
    ) -> LocalResult<BTreeMap<String, String>> {
        let rows = store.list_credentials().await?;
        let mut map = BTreeMap::new();
        for row in &rows {
            if !self.seal_key.verify_record(row) {
                return Err(LocalError::Denied(
                    "stored hardware security key failed external seal verification".to_owned(),
                ));
            }
            map.insert(
                row.credential_id_b64url.clone(),
                row.p256_pubkey_sec1_hex.clone(),
            );
        }
        Ok(map)
    }

    fn verify_admin_password(&self, provided: &str) -> LocalResult<()> {
        let expected = self.admin_token.as_ref().ok_or_else(|| {
            LocalError::Denied(
                "admin password is not configured; cannot bootstrap first hardware key".to_owned(),
            )
        })?;
        let trimmed = provided.trim();
        if trimmed.is_empty() {
            return Err(LocalError::Denied("missing admin password".to_owned()));
        }
        if !bool::from(trimmed.as_bytes().ct_eq(expected.as_slice())) {
            return Err(LocalError::Denied("invalid admin password".to_owned()));
        }
        Ok(())
    }
}

/// Renders [`ADS_APPROVAL_PAGE_HTML`] with a fresh per-response 128-bit CSP nonce and returns
/// `(html, content_security_policy_header)`.
#[must_use]
pub fn render_approval_page() -> (String, String) {
    let mut nonce_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
    let html = ADS_APPROVAL_PAGE_HTML.replace(CSP_NONCE_PLACEHOLDER, &nonce);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; img-src 'none'; font-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );
    (html, csp)
}

/// Builds the HTTP response for serving the local Ads approval and enrolment page.
///
/// - If `host_header` uses an IP loopback literal (`127.0.0.1[:port]` or `[::1][:port]`),
///   redirects (`307 Temporary Redirect`) to `http://localhost[:port]{path}` so browser WebAuthn
///   can use `rpId = "localhost"`.
/// - If `host_header` is a non-loopback or malformed host, fails closed with `403 Forbidden`.
/// - Otherwise serves the self-contained HTML page with a strict per-response CSP nonce and
///   hardening headers (`nosniff`, `DENY`, `no-referrer`, `no-store`).
#[must_use]
pub fn approval_page_response(host_header: Option<&str>, path: &str) -> Response {
    let safe_path = sanitize_redirect_path(path);

    if let Some(raw_host) = host_header {
        match classify_page_host(raw_host) {
            PageHostKind::Localhost => {}
            PageHostKind::IpLoopback { port } => {
                let location = match port {
                    Some(p) => format!("http://localhost:{p}{safe_path}"),
                    None => format!("http://localhost{safe_path}"),
                };
                if let Ok(loc_val) = HeaderValue::from_str(&location) {
                    return (
                        StatusCode::TEMPORARY_REDIRECT,
                        [
                            (header::LOCATION, loc_val),
                            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                        ],
                    )
                        .into_response();
                }
                return StatusCode::FORBIDDEN.into_response();
            }
            PageHostKind::Forbidden => {
                return (
                    StatusCode::FORBIDDEN,
                    "Forbidden Host header: open http://localhost:<port>",
                )
                    .into_response();
            }
        }
    }

    let (html, csp) = render_approval_page();
    let csp_header = HeaderValue::from_str(&csp).expect("ASCII base64url CSP header");
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CONTENT_SECURITY_POLICY, csp_header),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        html,
    )
        .into_response()
}

#[derive(Debug, PartialEq, Eq)]
enum PageHostKind {
    Localhost,
    IpLoopback { port: Option<u16> },
    Forbidden,
}

fn classify_page_host(raw_host: &str) -> PageHostKind {
    let trimmed = raw_host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '@' || c == '\\')
    {
        return PageHostKind::Forbidden;
    }

    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        let port = match parse_optional_host_port(rest) {
            Ok(p) => p,
            Err(()) => return PageHostKind::Forbidden,
        };
        return PageHostKind::IpLoopback { port };
    }

    let (host, port_suffix) = match trimmed.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (trimmed, None),
    };
    let port = match port_suffix {
        None => None,
        Some(p) => match parse_host_port(p) {
            Ok(num) => Some(num),
            Err(()) => return PageHostKind::Forbidden,
        },
    };

    if host.eq_ignore_ascii_case("localhost") {
        PageHostKind::Localhost
    } else if host == "127.0.0.1" {
        PageHostKind::IpLoopback { port }
    } else {
        PageHostKind::Forbidden
    }
}

fn parse_optional_host_port(rest: &str) -> Result<Option<u16>, ()> {
    if rest.is_empty() {
        Ok(None)
    } else if let Some(p) = rest.strip_prefix(':') {
        parse_host_port(p).map(Some)
    } else {
        Err(())
    }
}

fn parse_host_port(raw: &str) -> Result<u16, ()> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    let port: u16 = raw.parse().map_err(|_| ())?;
    if port == 0 { Err(()) } else { Ok(port) }
}

fn sanitize_redirect_path(path: &str) -> &str {
    if path.starts_with('/')
        && !path.starts_with("//")
        && !path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        path
    } else {
        "/ads"
    }
}

fn extract_p256_sec1_hex(cred: &Credential) -> LocalResult<String> {
    if cred.cred.type_ != COSEAlgorithm::ES256 {
        return Err(LocalError::Denied(format!(
            "hardware key algorithm {:?} is not supported; ES256 (P-256) is required",
            cred.cred.type_
        )));
    }
    let COSEKeyType::EC_EC2(ec) = &cred.cred.key else {
        return Err(LocalError::Denied(
            "hardware key is not an EC2 P-256 key".to_owned(),
        ));
    };
    if ec.curve != ECDSACurve::SECP256R1 || ec.x.len() != 32 || ec.y.len() != 32 {
        return Err(LocalError::Denied(
            "hardware key curve is not NIST P-256 (SECP256R1)".to_owned(),
        ));
    }

    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&ec.x);
    sec1[33..65].copy_from_slice(&ec.y);

    // Validate that (x, y) is a valid point on the NIST P-256 curve.
    P256VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| {
        LocalError::Denied("hardware key public point is not valid on NIST P-256".to_owned())
    })?;

    Ok(hex::encode(sec1))
}

fn extract_stored_transports(attested_passkey_json: &str) -> Vec<String> {
    let Ok(passkey) = serde_json::from_str::<AttestedPasskey>(attested_passkey_json) else {
        return Vec::new();
    };
    let cred: Credential = passkey.into();
    cred.transports
        .unwrap_or_default()
        .into_iter()
        .filter_map(|t| {
            let s = t.as_ref();
            (s != "unknown").then(|| s.to_owned())
        })
        .collect()
}

fn read_regular_ca_file(path: &Path) -> LocalResult<Vec<u8>> {
    let lstat = fs::symlink_metadata(path).map_err(|err| {
        LocalError::Key(format!(
            "cannot stat attestation CA file '{}': {err}",
            path.display()
        ))
    })?;
    if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
        return Err(LocalError::Key(format!(
            "refusing to read attestation CA file '{}': must be a regular non-symlink file",
            path.display()
        )));
    }
    if lstat.len() > MAX_CA_FILE_BYTES as u64 {
        return Err(LocalError::Key(format!(
            "attestation CA file '{}' exceeds maximum size ({MAX_CA_FILE_BYTES} bytes)",
            path.display()
        )));
    }

    let file = File::open(path)?;
    let fstat = file.metadata()?;
    if !fstat.file_type().is_file() {
        return Err(LocalError::Key(format!(
            "attestation CA file '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
        return Err(LocalError::Key(format!(
            "refusing to read attestation CA file '{}': concurrent file swap detected",
            path.display()
        )));
    }

    let mut buf = Vec::new();
    file.take((MAX_CA_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_CA_FILE_BYTES {
        return Err(LocalError::Key(format!(
            "attestation CA file '{}' exceeds maximum size ({MAX_CA_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

fn split_pem_certificate_blocks(pem_bytes: &[u8]) -> LocalResult<Vec<String>> {
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|err| LocalError::Key(format!("attestation CA PEM is not valid UTF-8: {err}")))?;

    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut blocks = Vec::new();
    let mut current: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        match &mut current {
            None => {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if line == BEGIN {
                    let mut block = String::from(BEGIN);
                    block.push('\n');
                    current = Some(block);
                } else {
                    return Err(LocalError::Key(
                        "unexpected content outside CERTIFICATE PEM block in attestation CA file"
                            .to_owned(),
                    ));
                }
            }
            Some(block) => {
                block.push_str(line);
                block.push('\n');
                if line == END {
                    blocks.push(current.take().expect("active PEM block"));
                }
            }
        }
    }

    if current.is_some() {
        return Err(LocalError::Key(
            "unterminated CERTIFICATE PEM block in attestation CA file".to_owned(),
        ));
    }
    if blocks.is_empty() {
        return Err(LocalError::Key(
            "attestation CA file contains no CERTIFICATE PEM blocks".to_owned(),
        ));
    }

    Ok(blocks)
}

fn validate_approver_id(approver_id: &str) -> LocalResult<()> {
    if approver_id.is_empty() || approver_id.len() > 64 {
        return Err(LocalError::Denied(
            "approver_id must be 1..=64 characters".to_owned(),
        ));
    }
    let mut chars = approver_id.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'));
    if !first_ok || !rest_ok {
        return Err(LocalError::Denied(
            "approver_id contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_subject(subject: &str) -> LocalResult<()> {
    if subject.is_empty()
        || subject.len() > 256
        || subject.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(LocalError::Denied(
            "nonce subject must be non-empty without whitespace or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn decode_hex_32(raw: &str, field: &str) -> LocalResult<[u8; 32]> {
    let bytes = hex::decode(raw)
        .map_err(|_| LocalError::Denied(format!("invalid hex encoding for {field}")))?;
    bytes
        .try_into()
        .map_err(|_| LocalError::Denied(format!("{field} must be 32 bytes (64 hex characters)")))
}

fn decode_b64url_32(raw: &str, field: &str) -> LocalResult<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| LocalError::Denied(format!("invalid base64url encoding for {field}")))?;
    bytes
        .try_into()
        .map_err(|_| LocalError::Denied(format!("{field} must decode to 32 bytes")))
}

fn format_utc(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_utc(raw: &str) -> LocalResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| LocalError::Denied(format!("invalid RFC 3339 timestamp '{raw}'")))
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random_token_hex() -> String {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    }

    #[test]
    fn verify_admin_password_matches_in_constant_time_and_redacts_debug() {
        let device = DeviceKeyPair::generate("dev-passkey-pw");
        let seal_key = CredentialSealKey::from_device_key(&device);
        let token = random_token_hex();
        let other = random_token_hex();
        assert!(token != other, "two random test tokens must differ");

        let mgr = PasskeyManager::new(
            DEFAULT_WEBAUTHN_ORIGIN,
            None,
            seal_key.clone(),
            Some(&format!("  {token}  ")),
        )
        .expect("passkey manager");

        mgr.verify_admin_password_str(&token)
            .expect("exact match succeeds");
        mgr.verify_admin_password_str(&format!("\t{token}\n"))
            .expect("trimmed match succeeds");
        assert!(
            mgr.verify_admin_password_str(&other)
                .expect_err("wrong same-length token rejected")
                .to_string()
                .contains("invalid admin password")
        );
        assert!(
            mgr.verify_admin_password_str(&token[..16])
                .expect_err("wrong short token rejected")
                .to_string()
                .contains("invalid admin password")
        );
        assert!(
            mgr.verify_admin_password_str("   ")
                .expect_err("empty token rejected")
                .to_string()
                .contains("missing admin password")
        );
        let dbg = format!("{mgr:?}");
        assert!(dbg.contains("has_admin_token: true"));
        assert!(!dbg.contains(&token));

        let unconfigured =
            PasskeyManager::new(DEFAULT_WEBAUTHN_ORIGIN, None, seal_key, Some("   "))
                .expect("unconfigured manager");
        assert!(
            unconfigured
                .verify_admin_password_str(&token)
                .expect_err("unconfigured token rejected")
                .to_string()
                .contains("admin password is not configured")
        );
    }
}
