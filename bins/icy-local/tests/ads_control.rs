//! Integration tests for the hardware-only Amazon Ads control plane (`unfreeze`, `policies/reload`),
//! persisted policy startup verification, and the direct USB CTAP2 approval CLI helper.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, SecondsFormat, TimeZone, Utc};
use clap::Parser;
use icy_guard::{
    FIDO2_RP_ID, Fido2AssertionInput, Fido2AssertionVerifier, Fido2CredentialRecord, Fido2Error,
    Fido2Transport, IssuedNonceRecord, NoncePurpose, PolicyError, PolicyTier, PolicyTierVerifier,
    RuntimeFreezeState, StageStatus, VerifiedFido2Assertion, canonical_jcs_sha256,
    compute_approval_signing_digest, compute_policy_reload_signing_digest,
    compute_unfreeze_signing_digest, policy_reload_signing_preimage, sha256_32, sha256_hex,
    unfreeze_signing_preimage,
};
use icy_local::ads::control::{
    AdsControlPlane, AdsPolicyManager, ControlAuthProof, ControlError, ControlPlaneStore,
    EMBEDDED_AUTO_POLICY_SRC, HmacCredentialSealer, PersistedPolicyTier, PolicyDiskSealer,
    ReloadPolicyControlRequest, SymccPolicyTierVerifier, UnfreezeControlRequest,
};
use icy_local::ads::usb::{
    AdsApproveUsbArgs, Ctap2StageApproveBody, DEFAULT_ADS_GATEWAY_URL, IssuedAdsNonceResponse,
    RequestAdsNonceBody, StageDetailView, UsbCtap2Assertion, UsbFido2Signer,
    format_browser_approval_url, run_ads_approve_usb_with_deps, sign_policy_reload_control_usb,
    sign_unfreeze_control_usb, usb_unavailable_guidance, validate_loopback_gateway_url,
};
use icy_local::error::{LocalError, LocalResult};
use icy_local::freeze::{FreezeLatch, FreezeSource};
use icy_local::keys::DeviceKeyPair;
use icy_store_sqlite::SqliteStore;
use icy_types::FreezeScope;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey};
use serde_json::json;
use sqlx::Row;
use tempfile::tempdir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Test adapters matching the real migration 0015 schema and contracts.rs
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SqliteControlStore {
    store: SqliteStore,
}

impl SqliteControlStore {
    fn new(store: SqliteStore) -> Self {
        Self { store }
    }

    async fn insert_credential(&self, cred: &Fido2CredentialRecord) {
        sqlx::query(
            "INSERT INTO fido2_credentials \
             (credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
              p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&cred.credential_id_b64url)
        .bind(&cred.approver_id)
        .bind(&cred.aaguid)
        .bind(&cred.attested_passkey_json)
        .bind(&cred.p256_pubkey_sec1_hex)
        .bind(i64::from(cred.sign_count))
        .bind(&cred.seal)
        .bind(&cred.revoked_at_utc)
        .bind(&cred.created_at_utc)
        .execute(self.store.pool())
        .await
        .expect("insert fido2 credential");
    }

    async fn revoke_credential(
        &self,
        credential_id_b64url: &str,
        revoked_at_utc: &str,
        revoked_seal: &str,
    ) {
        sqlx::query(
            "UPDATE fido2_credentials SET revoked_at_utc = ?2, seal = ?3 WHERE credential_id_b64url = ?1",
        )
        .bind(credential_id_b64url)
        .bind(revoked_at_utc)
        .bind(revoked_seal)
        .execute(self.store.pool())
        .await
        .expect("revoke credential");
    }
}

#[async_trait]
impl ControlPlaneStore for SqliteControlStore {
    async fn get_runtime_freeze(&self) -> LocalResult<Option<RuntimeFreezeState>> {
        let row = sqlx::query(
            "SELECT global_freeze, updated_at_utc, updated_by FROM runtime_state WHERE id = 1",
        )
        .fetch_optional(self.store.pool())
        .await
        .map_err(icy_store_sqlite::StoreError::from)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let frozen_int: i64 = row
            .try_get("global_freeze")
            .map_err(icy_store_sqlite::StoreError::from)?;
        Ok(Some(RuntimeFreezeState {
            global_freeze: frozen_int != 0,
            updated_at_utc: row
                .try_get("updated_at_utc")
                .map_err(icy_store_sqlite::StoreError::from)?,
            updated_by: row
                .try_get("updated_by")
                .map_err(icy_store_sqlite::StoreError::from)?,
        }))
    }

    async fn set_runtime_freeze(
        &self,
        global_freeze: bool,
        updated_at_utc: &str,
        updated_by: &str,
    ) -> LocalResult<RuntimeFreezeState> {
        let flag = if global_freeze { 1_i64 } else { 0_i64 };
        let res = sqlx::query(
            "UPDATE runtime_state \
             SET global_freeze = ?1, updated_at_utc = ?2, updated_by = ?3 \
             WHERE id = 1",
        )
        .bind(flag)
        .bind(updated_at_utc)
        .bind(updated_by)
        .execute(self.store.pool())
        .await
        .map_err(icy_store_sqlite::StoreError::from)?;

        if res.rows_affected() != 1 {
            return Err(LocalError::Gateway(
                "runtime_state singleton row (id = 1) missing".to_owned(),
            ));
        }
        Ok(RuntimeFreezeState {
            global_freeze,
            updated_at_utc: updated_at_utc.to_owned(),
            updated_by: updated_by.to_owned(),
        })
    }

    async fn insert_issued_nonce(&self, record: &IssuedNonceRecord) -> LocalResult<()> {
        sqlx::query(
            "INSERT INTO ads_issued_nonces \
             (nonce_b64url, purpose, subject, approver_id, created_at_utc, expires_at_utc, used_at_utc) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&record.nonce_b64url)
        .bind(record.purpose.as_str())
        .bind(&record.subject)
        .bind(&record.approver_id)
        .bind(&record.created_at_utc)
        .bind(&record.expires_at_utc)
        .bind(&record.used_at_utc)
        .execute(self.store.pool())
        .await
        .map_err(icy_store_sqlite::StoreError::from)?;
        Ok(())
    }

    async fn consume_issued_nonce(
        &self,
        nonce_b64url: &str,
        purpose: NoncePurpose,
        subject: &str,
        approver_id: &str,
        now_rfc3339: &str,
    ) -> LocalResult<bool> {
        let res = sqlx::query(
            "UPDATE ads_issued_nonces \
             SET used_at_utc = ?5 \
             WHERE nonce_b64url = ?1 \
               AND purpose = ?2 \
               AND subject = ?3 \
               AND approver_id = ?4 \
               AND used_at_utc IS NULL \
               AND julianday(expires_at_utc) > julianday(?5)",
        )
        .bind(nonce_b64url)
        .bind(purpose.as_str())
        .bind(subject)
        .bind(approver_id)
        .bind(now_rfc3339)
        .execute(self.store.pool())
        .await
        .map_err(icy_store_sqlite::StoreError::from)?;
        Ok(res.rows_affected() == 1)
    }

    async fn get_fido2_credential(
        &self,
        credential_id_b64url: &str,
    ) -> LocalResult<Option<Fido2CredentialRecord>> {
        let row = sqlx::query(
            "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                    p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
             FROM fido2_credentials WHERE credential_id_b64url = ?1",
        )
        .bind(credential_id_b64url)
        .fetch_optional(self.store.pool())
        .await
        .map_err(icy_store_sqlite::StoreError::from)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let sign_count_i64: i64 = row
            .try_get("sign_count")
            .map_err(icy_store_sqlite::StoreError::from)?;
        Ok(Some(Fido2CredentialRecord {
            credential_id_b64url: row
                .try_get("credential_id_b64url")
                .map_err(icy_store_sqlite::StoreError::from)?,
            approver_id: row
                .try_get("approver_id")
                .map_err(icy_store_sqlite::StoreError::from)?,
            aaguid: row
                .try_get("aaguid")
                .map_err(icy_store_sqlite::StoreError::from)?,
            attested_passkey_json: row
                .try_get("attested_passkey_json")
                .map_err(icy_store_sqlite::StoreError::from)?,
            p256_pubkey_sec1_hex: row
                .try_get("p256_pubkey_sec1_hex")
                .map_err(icy_store_sqlite::StoreError::from)?,
            sign_count: u32::try_from(sign_count_i64).unwrap_or(u32::MAX),
            seal: row
                .try_get("seal")
                .map_err(icy_store_sqlite::StoreError::from)?,
            revoked_at_utc: row
                .try_get("revoked_at_utc")
                .map_err(icy_store_sqlite::StoreError::from)?,
            created_at_utc: row
                .try_get("created_at_utc")
                .map_err(icy_store_sqlite::StoreError::from)?,
        }))
    }

    async fn advance_fido2_sign_count(
        &self,
        credential_id_b64url: &str,
        expected_stored_count: u32,
        new_sign_count: u32,
    ) -> LocalResult<bool> {
        let res = sqlx::query(
            "UPDATE fido2_credentials \
             SET sign_count = ?3 \
             WHERE credential_id_b64url = ?1 \
               AND revoked_at_utc IS NULL \
               AND sign_count = ?2 \
               AND (?3 > sign_count OR (sign_count = 0 AND ?3 = 0))",
        )
        .bind(credential_id_b64url)
        .bind(i64::from(expected_stored_count))
        .bind(i64::from(new_sign_count))
        .execute(self.store.pool())
        .await
        .map_err(icy_store_sqlite::StoreError::from)?;
        Ok(res.rows_affected() == 1)
    }
}

/// Real cryptographic ECDSA P-256 FIDO2 assertion verifier matching the `contracts.rs` contract
/// (rpIdHash, UP, UV, BE, BS, clientDataJSON, strict DER P-256 signature).
struct TestFido2Verifier;

impl Fido2AssertionVerifier for TestFido2Verifier {
    fn verify_assertion(
        &self,
        input: &Fido2AssertionInput<'_>,
    ) -> Result<VerifiedFido2Assertion, Fido2Error> {
        if input.credential_id.is_empty() || input.credential_id != input.expected_credential_id {
            return Err(Fido2Error::CredentialIdMismatch);
        }
        if input.authenticator_data.len() < 37 {
            return Err(Fido2Error::AuthDataTooShort);
        }
        if input.authenticator_data.len() != 37 {
            return Err(Fido2Error::AuthDataTrailingBytes);
        }
        let expected_rp_hash = sha256_32(input.rp_id.as_bytes());
        if input.authenticator_data[..32] != expected_rp_hash {
            return Err(Fido2Error::RpIdHashMismatch);
        }
        let flags = input.authenticator_data[32];
        if (flags & 0x01) == 0 {
            return Err(Fido2Error::UserPresenceRequired);
        }
        if (flags & 0x04) == 0 {
            return Err(Fido2Error::UserVerificationRequired);
        }
        if (flags & 0x08) != 0 || (flags & 0x10) != 0 {
            return Err(Fido2Error::SyncedPasskeyRejected);
        }
        let sign_count = u32::from_be_bytes([
            input.authenticator_data[33],
            input.authenticator_data[34],
            input.authenticator_data[35],
            input.authenticator_data[36],
        ]);

        let client_data_hash: [u8; 32] = match input.transport {
            Fido2Transport::Ctap2 => *input.expected_challenge,
            Fido2Transport::WebAuthn {
                client_data_json,
                expected_origin,
            } => {
                let parsed: serde_json::Value = serde_json::from_slice(client_data_json)
                    .map_err(|e| Fido2Error::InvalidClientDataJson(e.to_string()))?;
                if parsed.get("type").and_then(serde_json::Value::as_str) != Some("webauthn.get") {
                    return Err(Fido2Error::ClientDataTypeMismatch);
                }
                let expected_b64 = URL_SAFE_NO_PAD.encode(input.expected_challenge);
                if parsed.get("challenge").and_then(serde_json::Value::as_str)
                    != Some(expected_b64.as_str())
                {
                    return Err(Fido2Error::ClientDataChallengeMismatch);
                }
                let origin = parsed
                    .get("origin")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(Fido2Error::ClientDataOriginMismatch)?;
                if let Some(exp) = expected_origin
                    && origin != exp
                {
                    return Err(Fido2Error::ClientDataOriginMismatch);
                }
                if parsed
                    .get("crossOrigin")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    return Err(Fido2Error::ClientDataCrossOriginRejected);
                }
                sha256_32(client_data_json)
            }
        };

        let vk = VerifyingKey::from_sec1_bytes(input.p256_pubkey_sec1)
            .map_err(|_| Fido2Error::InvalidPublicKey)?;
        let sig = P256Signature::from_der(input.signature_der)
            .map_err(|_| Fido2Error::InvalidSignature)?;

        let mut payload = Vec::with_capacity(input.authenticator_data.len() + 32);
        payload.extend_from_slice(input.authenticator_data);
        payload.extend_from_slice(&client_data_hash);
        vk.verify(&payload, &sig)
            .map_err(|_| Fido2Error::AssertionVerifyFailed)?;

        Ok(VerifiedFido2Assertion { sign_count })
    }
}

/// Software P-256 hardware key simulator mirroring `ctap-hid-fido2`'s exact SHA-256 preimage hash.
struct SoftwareHardwareKey {
    signing_key: P256SigningKey,
    credential_id: Vec<u8>,
    approver_id: String,
    counter: Mutex<u32>,
    always_zero_counter: bool,
    calls: AtomicUsize,
    last_pin: Mutex<Option<String>>,
    last_rp_id: Mutex<Option<String>>,
}

impl SoftwareHardwareKey {
    fn new(seed: u8, credential_id: &[u8], approver_id: &str, always_zero_counter: bool) -> Self {
        let sk = P256SigningKey::from_slice(&[seed; 32]).expect("valid P-256 scalar");
        Self {
            signing_key: sk,
            credential_id: credential_id.to_vec(),
            approver_id: approver_id.to_owned(),
            counter: Mutex::new(0),
            always_zero_counter,
            calls: AtomicUsize::new(0),
            last_pin: Mutex::new(None),
            last_rp_id: Mutex::new(None),
        }
    }

    fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }

    fn pubkey_sec1_hex(&self) -> String {
        hex::encode(
            self.signing_key
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes(),
        )
    }

    fn to_sealed_record(&self, sealer: &HmacCredentialSealer) -> Fido2CredentialRecord {
        let created_at = "2026-12-27T00:00:00Z".to_owned();
        let cred_id_b64 = self.credential_id_b64url();
        let aaguid = "2fc0579f-8113-47ea-b116-bb5a8db9202a".to_owned();
        let pubkey_hex = self.pubkey_sec1_hex();
        let seal = sealer.seal_fields(
            &cred_id_b64,
            &self.approver_id,
            &aaguid,
            &pubkey_hex,
            &created_at,
            None,
        );
        Fido2CredentialRecord {
            credential_id_b64url: cred_id_b64,
            approver_id: self.approver_id.clone(),
            aaguid,
            attested_passkey_json: "{}".to_owned(),
            p256_pubkey_sec1_hex: pubkey_hex,
            sign_count: 0,
            seal,
            revoked_at_utc: None,
            created_at_utc: created_at,
        }
    }

    fn next_counter(&self) -> u32 {
        if self.always_zero_counter {
            return 0;
        }
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        *g
    }

    fn sign_ctap2_digest(
        &self,
        rp_id: &str,
        digest_32: &[u8; 32],
        counter: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&sha256_32(rp_id.as_bytes()));
        auth_data.push(0x01 | 0x04); // UP + UV, BE=0, BS=0
        auth_data.extend_from_slice(&counter.to_be_bytes());

        let mut payload = Vec::with_capacity(37 + 32);
        payload.extend_from_slice(&auth_data);
        payload.extend_from_slice(digest_32);
        let sig: P256Signature = self.signing_key.sign(&payload);
        (auth_data, sig.to_der().as_bytes().to_vec())
    }

    fn make_ctap2_control_proof(&self, digest_32: &[u8; 32]) -> ControlAuthProof {
        let counter = self.next_counter();
        let (auth_data, sig_der) = self.sign_ctap2_digest(FIDO2_RP_ID, digest_32, counter);
        ControlAuthProof::Ctap2 {
            credential_id_b64url: self.credential_id_b64url(),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(auth_data),
            signature_b64url: URL_SAFE_NO_PAD.encode(sig_der),
        }
    }

    fn make_webauthn_control_proof(&self, digest_32: &[u8; 32], origin: &str) -> ControlAuthProof {
        let counter = self.next_counter();
        let client_data_json = json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(digest_32),
            "origin": origin,
            "crossOrigin": false
        })
        .to_string();
        let cd_hash = sha256_32(client_data_json.as_bytes());
        let (auth_data, sig_der) = self.sign_ctap2_digest(FIDO2_RP_ID, &cd_hash, counter);
        ControlAuthProof::Webauthn {
            credential_id_b64url: self.credential_id_b64url(),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(auth_data),
            client_data_json_b64url: URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
            signature_b64url: URL_SAFE_NO_PAD.encode(sig_der),
        }
    }
}

impl UsbFido2Signer for SoftwareHardwareKey {
    fn get_assertion(
        &self,
        rp_id: &str,
        preimage: &[u8],
        _credential_id: Option<&[u8]>,
        pin: Option<&str>,
    ) -> LocalResult<UsbCtap2Assertion> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.last_rp_id.lock().expect("lock") = Some(rp_id.to_owned());
        *self.last_pin.lock().expect("lock") = pin.map(str::to_owned);
        // Matches ctap-hid-fido2::util::create_clientdata_hash (SHA-256 of preimage).
        let digest_32 = sha256_32(preimage);
        let counter = self.next_counter();
        let (auth_data, signature) = self.sign_ctap2_digest(rp_id, &digest_32, counter);
        Ok(UsbCtap2Assertion {
            credential_id: self.credential_id.clone(),
            auth_data,
            signature,
        })
    }
}

fn utc(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).single().expect("valid ts")
}

// ---------------------------------------------------------------------------
// 1. TOTP refused for control actions & deny_unknown_fields
// ---------------------------------------------------------------------------

#[tokio::test]
async fn totp_is_refused_for_control_unfreeze_and_policy_reload() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let home_dir = dir.path().join("icy_home");

    let sqlite = SqliteStore::open(&db_path).await.expect("open db");
    let store = SqliteControlStore::new(sqlite.clone());
    let device = DeviceKeyPair::generate("dev-ctrl-totp");
    let cred_sealer = HmacCredentialSealer::from_device_key(&device);
    let disk_sealer = PolicyDiskSealer::from_device_key(&device);
    let verifier = SymccPolicyTierVerifier::new();
    let policy_mgr = AdsPolicyManager::load_from_home(&home_dir, disk_sealer, &verifier).await;
    let control = AdsControlPlane::new(
        &store,
        &TestFido2Verifier,
        &cred_sealer,
        &verifier,
        &policy_mgr,
    );

    let now = utc(1_700_001_000);
    // Passwordless freeze works without any key.
    let frozen = control.freeze_ads("local:cli", now).await.expect("freeze");
    assert!(frozen.global_freeze);

    // TOTP JSON without nonce_b64url still parses and is explicitly rejected with 403 TotpForbidden.
    let unfreeze_req: UnfreezeControlRequest = serde_json::from_value(json!({
        "approver_id": "alice",
        "proof": { "method": "totp", "code": "123456" }
    }))
    .expect("deserialize totp unfreeze");
    let err = control
        .unfreeze_ads(&unfreeze_req, None, now)
        .await
        .expect_err("TOTP must be refused for unfreeze");
    assert!(matches!(err, ControlError::TotpForbidden));
    assert_eq!(err.status_code(), StatusCode::FORBIDDEN);

    // Freeze state remained active.
    assert!(
        store
            .get_runtime_freeze()
            .await
            .expect("read freeze")
            .expect("row")
            .global_freeze
    );

    // TOTP rejected for policy reload as well.
    let reload_req: ReloadPolicyControlRequest = serde_json::from_value(json!({
        "tier": "auto",
        "policy_src": EMBEDDED_AUTO_POLICY_SRC,
        "proof": { "method": "totp", "code": "654321" }
    }))
    .expect("deserialize totp reload");
    let reload_err = control
        .reload_policy(&reload_req, None, now)
        .await
        .expect_err("TOTP must be refused for policy reload");
    assert!(matches!(reload_err, ControlError::TotpForbidden));
    assert_eq!(reload_err.status_code(), StatusCode::FORBIDDEN);

    // Unknown fields are denied fail-closed.
    assert!(
        serde_json::from_value::<UnfreezeControlRequest>(json!({
            "nonce_b64url": "",
            "bypass": true,
            "proof": { "method": "totp", "code": "123456" }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ControlAuthProof>(json!({
            "method": "ctap2",
            "credential_id_b64url": "a",
            "authenticator_data_b64url": "b",
            "signature_b64url": "c",
            "extra": "nope"
        }))
        .is_err()
    );

    sqlite.close().await;
}

// ---------------------------------------------------------------------------
// 2. Freeze semantics, old unfreeze proof replay (including counter=0 keys),
//    single-use nonce after failure, credential sealing, revocation, WebAuthn
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hardware_unfreeze_rejects_old_proofs_counter0_replays_tampered_keys_and_password_thaw() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let home_dir = dir.path().join("icy_home");

    let sqlite = SqliteStore::open(&db_path).await.expect("open db");
    let store = SqliteControlStore::new(sqlite.clone());
    let device = DeviceKeyPair::generate("dev-ctrl-unfreeze");
    let cred_sealer = HmacCredentialSealer::from_device_key(&device);
    let disk_sealer = PolicyDiskSealer::from_device_key(&device);
    let verifier = SymccPolicyTierVerifier::new();
    let policy_mgr = AdsPolicyManager::load_from_home(&home_dir, disk_sealer, &verifier).await;
    let control = AdsControlPlane::new(
        &store,
        &TestFido2Verifier,
        &cred_sealer,
        &verifier,
        &policy_mgr,
    );

    // Key with always-zero sign_count (like some FIDO2 keys) + key with monotonic counter.
    let key_zero = SoftwareHardwareKey::new(11, b"cred-zero", "alice", true);
    let key_mono = SoftwareHardwareKey::new(22, b"cred-mono", "bob", false);
    store
        .insert_credential(&key_zero.to_sealed_record(&cred_sealer))
        .await;
    store
        .insert_credential(&key_mono.to_sealed_record(&cred_sealer))
        .await;

    let now = utc(1_700_002_000);
    let latch = FreezeLatch::new();

    // Global freeze sets both FreezeLatch and runtime_state.global_freeze.
    latch
        .apply_local(FreezeScope::Global, true, FreezeSource::LocalCli, now)
        .expect("latch freeze");
    control
        .freeze_ads("local:cli", now)
        .await
        .expect("ads freeze");
    assert!(
        control
            .is_effective_global_freeze(&latch, "dev-1", "ppc-bot", Some("s1"))
            .await
            .expect("check frozen")
    );

    // Password-only `icy unfreeze` clears FreezeLatch, NOT runtime_state.global_freeze!
    latch
        .apply_local(
            FreezeScope::Global,
            false,
            FreezeSource::LocalCli,
            now + Duration::seconds(1),
        )
        .expect("latch thaw");
    assert!(
        control
            .is_effective_global_freeze(&latch, "dev-1", "ppc-bot", Some("s1"))
            .await
            .expect("ads freeze remains active after FreezeLatch thaw")
    );

    // Unfreeze with hardware key (sign_count always 0) and fresh server nonce succeeds.
    let issued = control
        .issue_unfreeze_nonce("alice", now)
        .await
        .expect("issue unfreeze nonce");
    let nonce_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&issued.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32 bytes");
    let digest = compute_unfreeze_signing_digest(&nonce_bytes);
    let proof_zero = key_zero.make_ctap2_control_proof(&digest);

    let unfreeze_req = UnfreezeControlRequest {
        nonce_b64url: issued.nonce_b64url.clone(),
        approver_id: None, // server resolves approver_id from enrolled credential
        proof: proof_zero.clone(),
    };
    let res = control
        .unfreeze_ads(&unfreeze_req, None, now + Duration::seconds(2))
        .await
        .expect("hardware unfreeze succeeds");
    assert!(!res.runtime_state.global_freeze);
    assert_eq!(res.approved_by, "alice");
    assert!(
        !control
            .is_effective_global_freeze(&latch, "dev-1", "ppc-bot", Some("s1"))
            .await
            .expect("now unfrozen")
    );

    // Freeze again and replay the EXACT OLD unfreeze proof (counter 0) -> MUST BE REFUSED!
    control
        .freeze_ads("local:cli", now + Duration::seconds(5))
        .await
        .expect("re-freeze");
    let replay_err = control
        .unfreeze_ads(&unfreeze_req, None, now + Duration::seconds(6))
        .await
        .expect_err("replayed old unfreeze proof with counter=0 must be refused");
    assert!(matches!(replay_err, ControlError::InvalidOrExpiredNonce));
    assert!(
        store
            .get_runtime_freeze()
            .await
            .expect("read")
            .expect("row")
            .global_freeze
    );

    // Caller-invented (unissued) nonce -> REFUSED.
    let fake_nonce = URL_SAFE_NO_PAD.encode([0x55u8; 32]);
    let fake_digest = compute_unfreeze_signing_digest(&[0x55u8; 32]);
    let fake_err = control
        .unfreeze_ads(
            &UnfreezeControlRequest {
                nonce_b64url: fake_nonce,
                approver_id: Some("alice".to_owned()),
                proof: key_zero.make_ctap2_control_proof(&fake_digest),
            },
            None,
            now + Duration::seconds(7),
        )
        .await
        .expect_err("unissued caller nonce must be refused");
    assert!(matches!(fake_err, ControlError::InvalidOrExpiredNonce));

    // Expired nonce (> 5 minutes old) -> REFUSED.
    let exp_nonce = control
        .issue_unfreeze_nonce("alice", now)
        .await
        .expect("issue");
    let exp_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&exp_nonce.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let exp_err = control
        .unfreeze_ads(
            &UnfreezeControlRequest {
                nonce_b64url: exp_nonce.nonce_b64url,
                approver_id: Some("alice".to_owned()),
                proof: key_zero
                    .make_ctap2_control_proof(&compute_unfreeze_signing_digest(&exp_bytes)),
            },
            None,
            now + Duration::seconds(301),
        )
        .await
        .expect_err("expired nonce must be refused");
    assert!(matches!(exp_err, ControlError::InvalidOrExpiredNonce));

    // Nonce is burned even when a later step (signature verification) fails!
    let burn_nonce = control
        .issue_unfreeze_nonce("alice", now)
        .await
        .expect("issue burn");
    let burn_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&burn_nonce.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let wrong_digest = [0x99u8; 32];
    let bad_sig_err = control
        .unfreeze_ads(
            &UnfreezeControlRequest {
                nonce_b64url: burn_nonce.nonce_b64url.clone(),
                approver_id: None,
                proof: key_zero.make_ctap2_control_proof(&wrong_digest),
            },
            None,
            now + Duration::seconds(8),
        )
        .await
        .expect_err("wrong signature must fail");
    assert!(matches!(bad_sig_err, ControlError::Fido2(_)));

    // Retrying with the VALID signature and the same burned nonce MUST FAIL.
    let reuse_burned = control
        .unfreeze_ads(
            &UnfreezeControlRequest {
                nonce_b64url: burn_nonce.nonce_b64url,
                approver_id: None,
                proof: key_zero
                    .make_ctap2_control_proof(&compute_unfreeze_signing_digest(&burn_bytes)),
            },
            None,
            now + Duration::seconds(9),
        )
        .await
        .expect_err("nonce burned by failed attempt must not be reusable");
    assert!(matches!(reuse_burned, ControlError::InvalidOrExpiredNonce));

    // WebAuthn proof on http://localhost:8737 succeeds; wrong origin fails.
    let wa_nonce_bad = control
        .issue_unfreeze_nonce("bob", now)
        .await
        .expect("issue");
    let wa_bad_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&wa_nonce_bad.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let bad_origin = control
        .unfreeze_ads(
            &UnfreezeControlRequest {
                nonce_b64url: wa_nonce_bad.nonce_b64url,
                approver_id: None,
                proof: key_mono.make_webauthn_control_proof(
                    &compute_unfreeze_signing_digest(&wa_bad_bytes),
                    "https://evil.example.com",
                ),
            },
            Some("http://localhost:8737"),
            now + Duration::seconds(10),
        )
        .await
        .expect_err("wrong WebAuthn origin must fail");
    assert!(matches!(
        bad_origin,
        ControlError::Fido2(Fido2Error::ClientDataOriginMismatch)
    ));

    let wa_nonce_ok = control
        .issue_unfreeze_nonce("bob", now)
        .await
        .expect("issue");
    let wa_ok_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&wa_nonce_ok.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let wa_res = control
        .unfreeze_ads(
            &UnfreezeControlRequest {
                nonce_b64url: wa_nonce_ok.nonce_b64url,
                approver_id: None,
                proof: key_mono.make_webauthn_control_proof(
                    &compute_unfreeze_signing_digest(&wa_ok_bytes),
                    "http://localhost:8737",
                ),
            },
            Some("http://localhost:8737"),
            now + Duration::seconds(11),
        )
        .await
        .expect("valid localhost WebAuthn unfreeze succeeds");
    assert_eq!(wa_res.approved_by, "bob");
    assert_eq!(wa_res.sign_count, 2);

    // Regressed sign_count (presenting counter <= 2 on bob's key) is refused.
    let reg_nonce = control
        .issue_unfreeze_nonce("bob", now)
        .await
        .expect("issue");
    let reg_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&reg_nonce.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let (auth_data_stale, sig_stale) =
        key_mono.sign_ctap2_digest(FIDO2_RP_ID, &compute_unfreeze_signing_digest(&reg_bytes), 2);
    let reg_err = control
        .unfreeze_ads(
            &UnfreezeControlRequest {
                nonce_b64url: reg_nonce.nonce_b64url,
                approver_id: None,
                proof: ControlAuthProof::Ctap2 {
                    credential_id_b64url: key_mono.credential_id_b64url(),
                    authenticator_data_b64url: URL_SAFE_NO_PAD.encode(auth_data_stale),
                    signature_b64url: URL_SAFE_NO_PAD.encode(sig_stale),
                },
            },
            None,
            now + Duration::seconds(12),
        )
        .await
        .expect_err("non-increasing non-zero sign_count must fail");
    assert!(matches!(
        reg_err,
        ControlError::Fido2(Fido2Error::SignCountCloneDetected {
            stored: 2,
            received: 2
        })
    ));

    // Forged credential row injected directly into SQLite (invalid external seal) is refused.
    let attacker_key = SoftwareHardwareKey::new(33, b"cred-forged", "eve", false);
    let mut forged_row = attacker_key.to_sealed_record(&cred_sealer);
    forged_row.seal = "00".repeat(32); // wrong seal
    store.insert_credential(&forged_row).await;
    let eve_nonce = control
        .issue_unfreeze_nonce("eve", now)
        .await
        .expect("issue");
    let eve_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&eve_nonce.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let seal_err = control
        .unfreeze_ads(
            &UnfreezeControlRequest {
                nonce_b64url: eve_nonce.nonce_b64url,
                approver_id: None,
                proof: attacker_key
                    .make_ctap2_control_proof(&compute_unfreeze_signing_digest(&eve_bytes)),
            },
            None,
            now + Duration::seconds(13),
        )
        .await
        .expect_err("forged unsealed credential must be refused");
    assert!(matches!(seal_err, ControlError::CredentialSealInvalid));

    // Revoked hardware key is refused.
    let revoked_at = (now + Duration::seconds(14)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut rev_rec = key_zero.to_sealed_record(&cred_sealer);
    rev_rec.revoked_at_utc = Some(revoked_at.clone());
    let revoked_seal = cred_sealer.seal_record(&rev_rec);
    store
        .revoke_credential(&key_zero.credential_id_b64url(), &revoked_at, &revoked_seal)
        .await;
    let rev_nonce = control
        .issue_unfreeze_nonce("alice", now)
        .await
        .expect("issue");
    let rev_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&rev_nonce.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let rev_err = control
        .unfreeze_ads(
            &UnfreezeControlRequest {
                nonce_b64url: rev_nonce.nonce_b64url,
                approver_id: None,
                proof: key_zero
                    .make_ctap2_control_proof(&compute_unfreeze_signing_digest(&rev_bytes)),
            },
            None,
            now + Duration::seconds(15),
        )
        .await
        .expect_err("revoked key must be refused");
    assert!(matches!(rev_err, ControlError::UnregisteredOrRevokedKey));

    // Missing runtime_state row fails closed.
    sqlx::query("DELETE FROM runtime_state WHERE id = 1")
        .execute(sqlite.pool())
        .await
        .expect("delete singleton");
    assert!(
        control
            .is_effective_global_freeze(&latch, "dev-1", "ppc-bot", None)
            .await
            .is_err(),
        "missing runtime_state row must fail closed"
    );

    sqlite.close().await;
}

// ---------------------------------------------------------------------------
// 3. Policy reload with REAL cvc5 proofs: missing forbids refused, valid reload
//    invalidates older staged hashes, survives restart, and tampered disk file denies
// ---------------------------------------------------------------------------

async fn submit_reload(
    control: &AdsControlPlane<'_, SqliteControlStore>,
    key: &SoftwareHardwareKey,
    tier: PolicyTier,
    policy_src: String,
    ts: DateTime<Utc>,
) -> Result<icy_local::ads::control::ReloadPolicyControlResult, ControlError> {
    let issued = control
        .issue_policy_reload_nonce("alice", tier, ts)
        .await
        .expect("issue reload nonce");
    let nonce_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&issued.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let src_hash = sha256_32(policy_src.as_bytes());
    let digest = compute_policy_reload_signing_digest(tier, &src_hash, &nonce_bytes);
    let proof = key.make_ctap2_control_proof(&digest);
    control
        .reload_policy(
            &ReloadPolicyControlRequest {
                tier,
                policy_src,
                nonce_b64url: issued.nonce_b64url,
                approver_id: Some("alice".to_owned()),
                proof,
            },
            None,
            ts + Duration::seconds(1),
        )
        .await
}

#[tokio::test]
async fn policy_reload_rejects_missing_forbids_survives_restart_and_tampered_disk_denies() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let home_dir = dir.path().join("icy_home");

    let sqlite = SqliteStore::open(&db_path).await.expect("open db");
    let store = SqliteControlStore::new(sqlite.clone());
    let device = DeviceKeyPair::generate("dev-ctrl-policy");
    let cred_sealer = HmacCredentialSealer::from_device_key(&device);
    let disk_sealer = PolicyDiskSealer::from_device_key(&device);
    let verifier = SymccPolicyTierVerifier::new();

    let key = SoftwareHardwareKey::new(44, b"cred-pol", "alice", false);
    store
        .insert_credential(&key.to_sealed_record(&cred_sealer))
        .await;

    let now = utc(1_700_003_000);

    let policy_mgr =
        AdsPolicyManager::load_from_home(&home_dir, disk_sealer.clone(), &verifier).await;
    let initial_bundle = policy_mgr.current_bundle().expect("initial bundle active");
    let initial_bundle_hash = initial_bundle.metadata.policy_bundle_sha256.clone();
    let initial_schema_hash = initial_bundle.metadata.schema_sha256.clone();

    let control = AdsControlPlane::new(
        &store,
        &TestFido2Verifier,
        &cred_sealer,
        &verifier,
        &policy_mgr,
    );

    // 3a. Policy WITHOUT the global-freeze forbid MUST be refused by cvc5!
    let without_freeze = r#"
@id("enforce-pinned-client-profile")
forbid (principal, action, resource)
unless {
    context.header_profile_id == principal.pinned_profile_id &&
    resource.profile_id == principal.pinned_profile_id
};
@id("forbid-campaign-deletes")
forbid (principal, action == Action::"postdelete_campaign", resource);
@id("forbid-budget-increase-low-stock")
forbid (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    context.new_budget_cents > context.current_budget_cents &&
    (context.min_asin_days_of_supply < 14 || context.has_buy_box == false)
};
@id("permit-safe-budget-update")
permit (
    principal in AgentGroup::"ppc_optimizer",
    action == Action::"postupdate_campaign_budget",
    resource
) when {
    resource.portfolio_allowed == true &&
    context.new_budget_cents >= resource.min_daily_budget_cents &&
    context.new_budget_cents <= resource.max_daily_budget_cents &&
    context.delta_bps <= 2000
};
"#;
    let err = submit_reload(
        &control,
        &key,
        PolicyTier::Auto,
        without_freeze.to_owned(),
        now,
    )
    .await
    .expect_err("policy without global-freeze forbid must be refused");
    assert!(
        matches!(
            &err,
            ControlError::PolicyRejected(PolicyError::ProofFailed(msg))
                if msg.contains("frozen-never-allowed")
        ),
        "expected cvc5 frozen-never-allowed ProofFailed, got {err:?}"
    );

    // 3a2. Policy WITHOUT the pinned-profile forbid MUST be refused by cvc5!
    let without_profile = EMBEDDED_AUTO_POLICY_SRC.replace(
        r#"@id("enforce-pinned-client-profile")
forbid (principal, action, resource)
unless {
    context.header_profile_id == principal.pinned_profile_id &&
    resource.profile_id == principal.pinned_profile_id
};"#,
        "",
    );
    let err_profile = submit_reload(&control, &key, PolicyTier::Auto, without_profile, now)
        .await
        .expect_err("policy without pinned-profile forbid must be refused");
    assert!(
        matches!(
            &err_profile,
            ControlError::PolicyRejected(PolicyError::ProofFailed(msg))
                if msg.contains("wrong-profile-never-allowed")
        ),
        "expected cvc5 wrong-profile-never-allowed ProofFailed, got {err_profile:?}"
    );

    // 3b. Policy WITHOUT the low-stock forbid MUST be refused by cvc5 (both auto and stage)!
    let without_low_stock = EMBEDDED_AUTO_POLICY_SRC.replace(
        r#"@id("forbid-budget-increase-low-stock")
forbid (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    context.new_budget_cents > context.current_budget_cents &&
    (context.min_asin_days_of_supply < 14 || context.has_buy_box == false)
};"#,
        "",
    );
    let err_stock = submit_reload(&control, &key, PolicyTier::Auto, without_low_stock, now)
        .await
        .expect_err("policy without low-stock forbid must be refused");
    assert!(
        matches!(
            &err_stock,
            ControlError::PolicyRejected(PolicyError::ProofFailed(msg))
                if msg.contains("low-stock-increase-never-allowed")
        ),
        "expected cvc5 low-stock-increase-never-allowed ProofFailed, got {err_stock:?}"
    );

    let stage_without_low_stock = icy_local::ads::control::EMBEDDED_STAGE_POLICY_SRC.replace(
        r#"@id("stage-forbid-budget-increase-low-stock")
forbid (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    context.new_budget_cents > context.current_budget_cents &&
    (context.min_asin_days_of_supply < 14 || context.has_buy_box == false)
};"#,
        "",
    );
    let err_stage_stock = submit_reload(
        &control,
        &key,
        PolicyTier::Stage,
        stage_without_low_stock,
        now,
    )
    .await
    .expect_err("stage policy without low-stock forbid must be refused");
    assert!(
        matches!(
            &err_stage_stock,
            ControlError::PolicyRejected(PolicyError::ProofFailed(msg))
                if msg.contains("low-stock-increase-never-allowed")
        ),
        "expected cvc5 low-stock-increase-never-allowed ProofFailed for stage, got {err_stage_stock:?}"
    );

    // 3b2. Policy allowing budget increases above effective max or bid increases above highest_possible_bid
    // (Item A invariants) MUST be refused by unified SymccPolicyTierVerifier!
    let without_max_budget = EMBEDDED_AUTO_POLICY_SRC
        .replace(
            r#"@id("forbid-budget-increase-over-max")
forbid (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    context.new_budget_cents > context.current_budget_cents &&
    (context.effective_new_budget_cents > resource.max_daily_budget_cents ||
     context.new_budget_cents > resource.max_daily_budget_cents)
};"#,
            "",
        )
        .replace(
            "context.effective_new_budget_cents <= resource.max_daily_budget_cents",
            "true",
        );
    let err_budget_cap = submit_reload(&control, &key, PolicyTier::Auto, without_max_budget, now)
        .await
        .expect_err("policy violating budget-increase-within-max must be refused");
    assert!(
        matches!(
            &err_budget_cap,
            ControlError::PolicyRejected(PolicyError::ProofFailed(msg))
                if msg.contains("budget-increase-within-max")
        ),
        "expected cvc5 budget-increase-within-max ProofFailed, got {err_budget_cap:?}"
    );

    let without_highest_bid = EMBEDDED_AUTO_POLICY_SRC
        .replace(
            r#"@id("forbid-bid-increase-over-max-cpc")
forbid (principal, action == Action::"postupdate_target_bid", resource)
when {
    context.new_bid_cents > context.current_bid_cents &&
    (context.highest_possible_bid_cents > resource.max_cpc_cents ||
     context.new_bid_cents > resource.max_cpc_cents)
};"#,
            "",
        )
        .replace(
            "context.highest_possible_bid_cents <= resource.max_cpc_cents",
            "true",
        );
    let err_bid_cap = submit_reload(&control, &key, PolicyTier::Auto, without_highest_bid, now)
        .await
        .expect_err("policy violating bid-increase-highest-within-max-cpc must be refused");
    assert!(
        matches!(
            &err_bid_cap,
            ControlError::PolicyRejected(PolicyError::ProofFailed(msg))
                if msg.contains("bid-increase-highest-within-max-cpc")
        ),
        "expected cvc5 bid-increase-highest-within-max-cpc ProofFailed, got {err_bid_cap:?}"
    );

    // 3c. Policy that permits campaign deletes MUST be refused by cvc5!
    let allowing_delete = format!(
        r#"{EMBEDDED_AUTO_POLICY_SRC}
@id("sneaky-delete")
permit (principal, action == Action::"postdelete_campaign", resource);
"#
    )
    .replace(
        r#"@id("forbid-campaign-deletes")
forbid (principal, action == Action::"postdelete_campaign", resource);"#,
        "",
    );
    let err_del = submit_reload(&control, &key, PolicyTier::Auto, allowing_delete, now)
        .await
        .expect_err("policy allowing campaign delete must be refused");
    assert!(
        matches!(
            &err_del,
            ControlError::PolicyRejected(PolicyError::ProofFailed(msg))
                if msg.contains("deletes-never-allowed")
        ),
        "expected cvc5 deletes-never-allowed ProofFailed for campaign delete, got {err_del:?}"
    );

    // 3c2. Swapping policy_src after hardware signing fails FIDO2 signature verification!
    let swap_nonce = control
        .issue_policy_reload_nonce("alice", PolicyTier::Auto, now)
        .await
        .expect("issue swap nonce");
    let swap_nonce_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&swap_nonce.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let signed_for_src = EMBEDDED_AUTO_POLICY_SRC.replace("2000", "1200");
    let swapped_src = EMBEDDED_AUTO_POLICY_SRC.replace("2000", "1800");
    let swap_digest = compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(signed_for_src.as_bytes()),
        &swap_nonce_bytes,
    );
    let swap_err = control
        .reload_policy(
            &ReloadPolicyControlRequest {
                tier: PolicyTier::Auto,
                policy_src: swapped_src,
                nonce_b64url: swap_nonce.nonce_b64url,
                approver_id: Some("alice".to_owned()),
                proof: key.make_ctap2_control_proof(&swap_digest),
            },
            None,
            now + Duration::seconds(1),
        )
        .await
        .expect_err("swapped policy_src after signing must fail FIDO2 verification");
    assert!(matches!(
        swap_err,
        ControlError::Fido2(Fido2Error::AssertionVerifyFailed)
    ));

    // 3d. Policy missing @id annotation is refused before cvc5.
    let missing_id = EMBEDDED_AUTO_POLICY_SRC.replace(r#"@id("permit-safe-bid-update")"#, "");
    let err_id = submit_reload(&control, &key, PolicyTier::Auto, missing_id, now)
        .await
        .expect_err("policy missing @id must be refused");
    assert!(matches!(
        err_id,
        ControlError::PolicyRejected(PolicyError::PolicyId(_))
    ));

    // Bundle hash remained untouched after all rejected reloads.
    assert_eq!(
        policy_mgr
            .current_bundle()
            .expect("still active")
            .metadata
            .policy_bundle_sha256,
        initial_bundle_hash
    );

    // 3e. Valid tightened policy (delta_bps <= 1500, all forbids intact) SUCCEEDS!
    let tightened_auto =
        EMBEDDED_AUTO_POLICY_SRC.replace("context.delta_bps <= 2000", "context.delta_bps <= 1500");
    assert_ne!(tightened_auto, EMBEDDED_AUTO_POLICY_SRC);

    let reloaded = submit_reload(
        &control,
        &key,
        PolicyTier::Auto,
        tightened_auto.clone(),
        now,
    )
    .await
    .expect("valid tightened policy passes cvc5 and reloads");
    assert_eq!(reloaded.tier, PolicyTier::Auto);
    assert_eq!(reloaded.approved_by, "alice");
    assert_ne!(
        reloaded.bundle_metadata.policy_bundle_sha256,
        initial_bundle_hash
    );

    // Older staged items carrying initial_bundle_hash are now unapprovable!
    assert!(
        !policy_mgr
            .matches_current_hashes(&initial_bundle_hash, &initial_schema_hash)
            .expect("check hash")
    );
    assert!(
        policy_mgr
            .matches_current_hashes(
                &reloaded.bundle_metadata.policy_bundle_sha256,
                &initial_schema_hash
            )
            .expect("check new hash")
    );

    // Cross-purpose and cross-tier nonce misuse is refused.
    let unfreeze_nonce_for_reload = control
        .issue_unfreeze_nonce("alice", now)
        .await
        .expect("issue unfreeze nonce");
    let unfreeze_nonce_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&unfreeze_nonce_for_reload.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let cross_purpose_err = control
        .reload_policy(
            &ReloadPolicyControlRequest {
                tier: PolicyTier::Auto,
                policy_src: tightened_auto.clone(),
                nonce_b64url: unfreeze_nonce_for_reload.nonce_b64url,
                approver_id: Some("alice".to_owned()),
                proof: key.make_ctap2_control_proof(&compute_policy_reload_signing_digest(
                    PolicyTier::Auto,
                    &sha256_32(tightened_auto.as_bytes()),
                    &unfreeze_nonce_bytes,
                )),
            },
            None,
            now + Duration::seconds(1),
        )
        .await
        .expect_err("unfreeze nonce must not work for policy reload");
    assert!(matches!(
        cross_purpose_err,
        ControlError::InvalidOrExpiredNonce
    ));

    let auto_nonce_for_stage = control
        .issue_policy_reload_nonce("alice", PolicyTier::Auto, now)
        .await
        .expect("issue auto nonce");
    let auto_nonce_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&auto_nonce_for_stage.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let stage_src = icy_local::ads::control::EMBEDDED_STAGE_POLICY_SRC.to_owned();
    let cross_tier_err = control
        .reload_policy(
            &ReloadPolicyControlRequest {
                tier: PolicyTier::Stage,
                policy_src: stage_src.clone(),
                nonce_b64url: auto_nonce_for_stage.nonce_b64url,
                approver_id: Some("alice".to_owned()),
                proof: key.make_ctap2_control_proof(&compute_policy_reload_signing_digest(
                    PolicyTier::Stage,
                    &sha256_32(stage_src.as_bytes()),
                    &auto_nonce_bytes,
                )),
            },
            None,
            now + Duration::seconds(1),
        )
        .await
        .expect_err("auto tier nonce must not work for stage tier reload");
    assert!(matches!(
        cross_tier_err,
        ControlError::InvalidOrExpiredNonce
    ));

    // 3f. Restart: reload AdsPolicyManager from disk and confirm the reloaded policy survives!
    drop(policy_mgr);
    let restarted_mgr =
        AdsPolicyManager::load_from_home(&home_dir, disk_sealer.clone(), &verifier).await;
    let restarted_bundle = restarted_mgr
        .current_bundle()
        .expect("reloaded policy must survive restart");
    assert_eq!(restarted_bundle.auto_src, tightened_auto);
    assert_eq!(
        restarted_bundle.metadata.policy_bundle_sha256,
        reloaded.bundle_metadata.policy_bundle_sha256
    );
    drop(restarted_mgr);

    // 3g. Changed policy file on disk (editing policy_src) MUST deny Ads writes on restart
    //     (never silently fall back to embedded defaults!).
    let auto_file =
        AdsPolicyManager::tier_file_path(&home_dir.join("ads-policies"), PolicyTier::Auto);
    let original_disk_json = std::fs::read_to_string(&auto_file).expect("read persisted policy");

    // Tamper case 1: modify policy_src directly.
    let tampered_src_json = original_disk_json.replace("1500", "9000");
    std::fs::write(&auto_file, &tampered_src_json).expect("write tampered policy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&auto_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
    }
    let after_tamper1 =
        AdsPolicyManager::load_from_home(&home_dir, disk_sealer.clone(), &verifier).await;
    let err_t1 = after_tamper1
        .current_bundle()
        .expect_err("modified policy_src on disk must deny Ads writes");
    assert!(matches!(err_t1, ControlError::PolicyDeniedOnStartup(_)));

    // Tamper case 2: attacker edits policy_src AND recomputes policy_src_sha256 (still catches via disk seal!).
    let mut parsed_disk: PersistedPolicyTier =
        serde_json::from_str(&original_disk_json).expect("parse original");
    let loosened =
        EMBEDDED_AUTO_POLICY_SRC.replace("context.delta_bps <= 2000", "context.delta_bps <= 5000");
    parsed_disk.policy_src = loosened.clone();
    parsed_disk.policy_src_sha256 = sha256_hex(loosened.as_bytes());
    std::fs::write(
        &auto_file,
        serde_json::to_string_pretty(&parsed_disk).expect("ser"),
    )
    .expect("write tamper 2");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&auto_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
    }
    let after_tamper2 =
        AdsPolicyManager::load_from_home(&home_dir, disk_sealer.clone(), &verifier).await;
    let err_t2 = after_tamper2
        .current_bundle()
        .expect_err("re-hashed policy edited without device key must deny Ads writes");
    assert!(matches!(err_t2, ControlError::PolicyDeniedOnStartup(_)));

    // Tamper case 3: even if disk seal matched (e.g. malicious re-seal), missing forbid fails cvc5 at startup!
    let mut bad_forbid_disk: PersistedPolicyTier =
        serde_json::from_str(&original_disk_json).expect("parse original");
    bad_forbid_disk.policy_src = without_freeze.to_owned();
    bad_forbid_disk.policy_src_sha256 = sha256_hex(without_freeze.as_bytes());
    bad_forbid_disk.proof.disk_seal_hex = None;
    let forged_seal = disk_sealer.compute_seal(&bad_forbid_disk);
    bad_forbid_disk.proof.disk_seal_hex = Some(forged_seal);
    std::fs::write(
        &auto_file,
        serde_json::to_string_pretty(&bad_forbid_disk).expect("ser"),
    )
    .expect("write tamper 3");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&auto_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
    }
    let after_tamper3 = AdsPolicyManager::load_from_home(&home_dir, disk_sealer, &verifier).await;
    let err_t3 = after_tamper3
        .current_bundle()
        .expect_err("policy on disk missing a forbid must fail cvc5 startup re-verification");
    assert!(matches!(err_t3, ControlError::PolicyDeniedOnStartup(_)));

    sqlite.close().await;
}

/// Verifies that if the formal policy verifier fails (e.g. cvc5 unavailable), startup re-verification
/// fails closed and denies Ads writes rather than falling back silently.
#[tokio::test]
async fn startup_policy_check_fails_closed_when_verifier_unavailable() {
    struct MissingCvc5Verifier;
    #[async_trait]
    impl PolicyTierVerifier for MissingCvc5Verifier {
        async fn verify_candidate_policy(
            &self,
            _tier: PolicyTier,
            _candidate_src: &str,
        ) -> Result<String, PolicyError> {
            Err(PolicyError::ProofFailed(
                "cvc5 solver binary not found".to_owned(),
            ))
        }
    }

    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let home_dir = dir.path().join("icy_home");

    let sqlite = SqliteStore::open(&db_path).await.expect("open db");
    let store = SqliteControlStore::new(sqlite.clone());
    let device = DeviceKeyPair::generate("dev-no-cvc5");
    let cred_sealer = HmacCredentialSealer::from_device_key(&device);
    let disk_sealer = PolicyDiskSealer::from_device_key(&device);
    let key = SoftwareHardwareKey::new(55, b"cred-nocvc5", "alice", false);
    store
        .insert_credential(&key.to_sealed_record(&cred_sealer))
        .await;

    let verifier = MissingCvc5Verifier;
    let policy_mgr =
        AdsPolicyManager::load_from_home(&home_dir, disk_sealer.clone(), &verifier).await;
    let control = AdsControlPlane::new(
        &store,
        &TestFido2Verifier,
        &cred_sealer,
        &verifier,
        &policy_mgr,
    );

    let now = utc(1_700_004_000);
    let issued = control
        .issue_policy_reload_nonce("alice", PolicyTier::Auto, now)
        .await
        .expect("issue");
    let nonce_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&issued.nonce_b64url)
        .expect("b64")
        .try_into()
        .expect("32");
    let digest = compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(EMBEDDED_AUTO_POLICY_SRC.as_bytes()),
        &nonce_bytes,
    );
    let err = control
        .reload_policy(
            &ReloadPolicyControlRequest {
                tier: PolicyTier::Auto,
                policy_src: EMBEDDED_AUTO_POLICY_SRC.to_owned(),
                nonce_b64url: issued.nonce_b64url,
                approver_id: Some("alice".to_owned()),
                proof: key.make_ctap2_control_proof(&digest),
            },
            None,
            now + Duration::seconds(1),
        )
        .await
        .expect_err("missing cvc5 must refuse policy reload");
    assert!(matches!(
        err,
        ControlError::PolicyRejected(PolicyError::ProofFailed(_))
    ));

    // Persist a valid policy first with real cvc5, then restart with missing cvc5 -> DeniedOnStartup!
    let real_verifier = SymccPolicyTierVerifier::new();
    let real_mgr =
        AdsPolicyManager::load_from_home(&home_dir, disk_sealer.clone(), &real_verifier).await;
    let real_ctrl = AdsControlPlane::new(
        &store,
        &TestFido2Verifier,
        &cred_sealer,
        &real_verifier,
        &real_mgr,
    );
    let tightened = EMBEDDED_AUTO_POLICY_SRC.replace("2000", "1600");
    submit_reload(&real_ctrl, &key, PolicyTier::Auto, tightened, now)
        .await
        .expect("persist valid policy");
    drop(real_mgr);

    let after_restart_no_cvc5 =
        AdsPolicyManager::load_from_home(&home_dir, disk_sealer, &verifier).await;
    let startup_err = after_restart_no_cvc5
        .current_bundle()
        .expect_err("persisted policy must deny Ads writes on startup when cvc5 is missing");
    assert!(matches!(
        startup_err,
        ControlError::PolicyDeniedOnStartup(_)
    ));

    sqlite.close().await;
}

// ---------------------------------------------------------------------------
// 4. Direct USB CTAP2 approval CLI helper (`usb.rs`)
// ---------------------------------------------------------------------------

#[derive(Parser)]
struct TestUsbCli {
    #[command(flatten)]
    args: AdsApproveUsbArgs,
}

#[test]
fn usb_cli_args_default_plain_loopback_have_no_pin_flag_and_reject_remote_urls() {
    let parsed = TestUsbCli::try_parse_from(["approve", "stage-123", "--approver", "alice"])
        .expect("parses stage_id and --approver");
    assert_eq!(parsed.args.stage_id, "stage-123");
    assert_eq!(parsed.args.approver_id, "alice");
    assert_eq!(parsed.args.gateway_url, DEFAULT_ADS_GATEWAY_URL);
    assert_eq!(parsed.args.gateway_url, "http://127.0.0.1:8737");
    assert!(!parsed.args.gateway_url.contains('['));

    // Passing --pin must be rejected because PINs are prompted without echo only.
    assert!(
        TestUsbCli::try_parse_from([
            "approve",
            "stage-123",
            "--approver",
            "alice",
            "--pin",
            "1234"
        ])
        .is_err(),
        "--pin flag must not exist"
    );

    // Loopback URL validation accepts loopback and refuses remote/credentialed URLs.
    assert!(validate_loopback_gateway_url("http://127.0.0.1:8737").is_ok());
    assert!(validate_loopback_gateway_url("http://[::1]:8737").is_ok());
    assert!(validate_loopback_gateway_url("http://localhost:8737").is_ok());
    for bad in [
        "https://advertising-ai.amazon.com",
        "http://10.0.0.1:8737",
        "http://192.168.1.10:8737",
        "http://127.0.0.1.evil.example:8737",
        "http://user:pass@127.0.0.1:8737",
        "ftp://127.0.0.1:8737",
    ] {
        assert!(
            validate_loopback_gateway_url(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }

    assert_eq!(
        format_browser_approval_url("http://127.0.0.1:8737").expect("browser url"),
        "http://localhost:8737/ads"
    );
    let win_msg = usb_unavailable_guidance("http://127.0.0.1:8737", true).to_string();
    assert!(win_msg.contains("Windows"));
    assert!(win_msg.contains("http://localhost:8737/ads"));
    let feat_msg = usb_unavailable_guidance("http://127.0.0.1:8737", false).to_string();
    assert!(feat_msg.contains("usb-fido2"));
    assert!(feat_msg.contains("http://localhost:8737/ads"));
}

#[tokio::test]
async fn usb_approve_end_to_end_verifies_challenge_displays_details_and_signs_with_localhost_rp() {
    #[derive(Clone)]
    struct MockGatewayState {
        stage: StageDetailView,
        nonce_bytes: [u8; 32],
        rp_id_to_return: String,
        cred_id_b64url: String,
        pubkey_sec1: Vec<u8>,
        received_body: Arc<Mutex<Option<Ctap2StageApproveBody>>>,
    }

    async fn handle_get_stage(
        AxumState(state): AxumState<MockGatewayState>,
        AxumPath(_id): AxumPath<String>,
    ) -> Json<StageDetailView> {
        Json(state.stage.clone())
    }

    async fn handle_issue_nonce(
        AxumState(state): AxumState<MockGatewayState>,
        Json(req): Json<RequestAdsNonceBody>,
    ) -> Result<Json<IssuedAdsNonceResponse>, (StatusCode, String)> {
        assert_eq!(req.purpose, NoncePurpose::StageApprove);
        assert_eq!(req.subject, state.stage.stage_id);
        Ok(Json(IssuedAdsNonceResponse {
            nonce_b64url: URL_SAFE_NO_PAD.encode(state.nonce_bytes),
            rp_id: state.rp_id_to_return.clone(),
            expires_at_utc: "2026-12-27T04:00:00Z".to_owned(),
            credential_id_b64url: Some(state.cred_id_b64url.clone()),
            purpose: None,
            subject: None,
            approver_id: None,
            public_key: None,
        }))
    }

    async fn handle_approve(
        AxumState(state): AxumState<MockGatewayState>,
        AxumPath(_id): AxumPath<String>,
        Json(body): Json<Ctap2StageApproveBody>,
    ) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
        assert_eq!(body.method, "ctap2");
        let ch_bytes: [u8; 32] = hex::decode(&state.stage.challenge_sha256)
            .expect("hex")
            .try_into()
            .expect("32");
        let expected_digest = compute_approval_signing_digest(&ch_bytes, &state.nonce_bytes);
        let auth_data = URL_SAFE_NO_PAD
            .decode(&body.authenticator_data_b64url)
            .expect("auth_data");
        let sig_der = URL_SAFE_NO_PAD
            .decode(&body.signature_b64url)
            .expect("sig_der");

        // Verify with the unified FIDO2 verifier: proves ctap-hid-fido2's SHA-256(preimage)
        // matches compute_approval_signing_digest with RP ID "localhost"!
        TestFido2Verifier
            .verify_assertion(&Fido2AssertionInput {
                rp_id: FIDO2_RP_ID,
                expected_credential_id: &state.cred_id_b64url,
                credential_id: &body.credential_id_b64url,
                expected_challenge: &expected_digest,
                p256_pubkey_sec1: &state.pubkey_sec1,
                authenticator_data: &auth_data,
                signature_der: &sig_der,
                transport: Fido2Transport::Ctap2,
            })
            .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

        *state.received_body.lock().expect("lock") = Some(body);
        Ok(Json(
            json!({ "status": "EXECUTED", "receipt_id": "rcpt-usb-1" }),
        ))
    }

    let raw_args = json!({
        "body": {
            "accessRequestedAccount": { "advertiserAccountId": "amzn1.ads-account.g.x" },
            "campaigns": [{
                "campaignId": "camp-42",
                "budgets": [{
                    "budgetType": "MONETARY",
                    "recurrenceTimePeriod": "DAILY",
                    "budgetValue": {
                        "monetaryBudgetValue": {
                            "monetaryBudget": { "value": 150.5 }
                        }
                    }
                }]
            }]
        }
    });
    let canonical_args_json = serde_jcs::to_string(&raw_args).expect("jcs");
    let canonical_args_sha256 = canonical_jcs_sha256(&raw_args).expect("args hash");
    let policy_bundle_sha256 = "ab".repeat(32);
    let stage_id = "stage-usb-001".to_owned();
    let seen = icy_guard::StageSeenValues {
        current_amount_cents: 10_000,
        highest_bid_cents: None,
        rule_budget_cents: None,
    };
    let challenge_sha256 = icy_guard::compute_stage_challenge_sha256(
        &stage_id,
        &canonical_args_sha256,
        &policy_bundle_sha256,
        &seen,
    );

    let stage = StageDetailView {
        stage_id: stage_id.clone(),
        status: StageStatus::Pending,
        principal_id: "ppc-bot".to_owned(),
        sealed_handle_id: "acme".to_owned(),
        pinned_profile_id: "123".to_owned(),
        header_profile_id: "123".to_owned(),
        tool_name: "campaign_management-update_campaign_budget".to_owned(),
        canonical_args_json,
        canonical_args_sha256,
        policy_bundle_sha256,
        challenge_sha256: challenge_sha256.clone(),
        expires_at_utc: "2026-12-28T00:00:00Z".to_owned(),
        entity_type: None, // inferred from tool_name
        entity_id: None,   // extracted from canonical_args_json
        current_amount_cents: Some(10_000),
        new_amount_cents: None, // extracted as 15050 from 150.5
        highest_bid_cents: None,
        rule_budget_cents: None,
        projected_rule_budget_cents: None,
        bid_settings: None,
        is_decrease: Some(false),
        totp_allowed: Some(false),
    };

    let hw_key = SoftwareHardwareKey::new(77, b"usb-cred-1", "alice", false);
    let state = MockGatewayState {
        stage: stage.clone(),
        nonce_bytes: [0x42u8; 32],
        rp_id_to_return: FIDO2_RP_ID.to_owned(),
        cred_id_b64url: hw_key.credential_id_b64url(),
        pubkey_sec1: hex::decode(hw_key.pubkey_sec1_hex()).expect("hex"),
        received_body: Arc::new(Mutex::new(None)),
    };

    let app = Router::new()
        .route("/v1/ads/stages/{id}", get(handle_get_stage))
        .route("/v1/ads/nonces", post(handle_issue_nonce))
        .route("/v1/ads/stages/{id}/approve", post(handle_approve))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp_keys = tempdir().expect("tempdir");
    let args = AdsApproveUsbArgs {
        stage_id: stage_id.clone(),
        approver_id: "alice".to_owned(),
        credential_id: None,
        gateway_url: format!("http://{addr}"),
        key_dir: Some(tmp_keys.path().to_path_buf()),
        admin_token: Some("test-admin-token".to_owned()),
        totp: false,
    };

    let mut display_buf = Vec::new();
    let resp_body = run_ads_approve_usb_with_deps(&args, &hw_key, &mut display_buf, || {
        Ok(Zeroizing::new("654321".to_owned()))
    })
    .await
    .expect("USB approve end-to-end succeeds");

    assert!(resp_body.contains("rcpt-usb-1"));
    assert_eq!(hw_key.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        hw_key.last_rp_id.lock().expect("lock").as_deref(),
        Some(FIDO2_RP_ID)
    );
    assert_eq!(
        hw_key.last_pin.lock().expect("lock").as_deref(),
        Some("654321")
    );

    let displayed = String::from_utf8(display_buf).expect("utf8");
    assert!(displayed.contains("acme"));
    assert!(displayed.contains("campaign camp-42"));
    assert!(displayed.contains("100.00"));
    assert!(displayed.contains("150.50"));
    assert!(displayed.contains(&challenge_sha256));
    assert!(!displayed.contains("654321"), "PIN must never be echoed");

    server.abort();

    // Tampered challenge returned by server MUST fail BEFORE asking for a USB touch!
    let mut tampered_stage = stage;
    tampered_stage.challenge_sha256 = "00".repeat(32);
    let bad_state = MockGatewayState {
        stage: tampered_stage,
        ..state.clone()
    };
    let bad_app = Router::new()
        .route("/v1/ads/stages/{id}", get(handle_get_stage))
        .with_state(bad_state);
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bad_addr = bad_listener.local_addr().expect("addr");
    let bad_server = tokio::spawn(async move {
        let _ = axum::serve(bad_listener, bad_app).await;
    });

    let bad_args = AdsApproveUsbArgs {
        gateway_url: format!("http://{bad_addr}"),
        ..args.clone()
    };
    let mut bad_display = Vec::new();
    let err = run_ads_approve_usb_with_deps(&bad_args, &hw_key, &mut bad_display, || {
        panic!("PIN prompt must not run when challenge verification fails")
    })
    .await
    .expect_err("tampered challenge must fail before touch");
    assert!(err.to_string().contains("challenge_sha256"));
    assert_eq!(
        hw_key.calls.load(Ordering::SeqCst),
        1,
        "USB key must not be touched on tampered challenge"
    );
    bad_server.abort();

    // Wrong rp_id returned by nonce endpoint (e.g. legacy "icy.local") fails BEFORE touching key!
    let wrong_rp_state = MockGatewayState {
        rp_id_to_return: "icy.local".to_owned(),
        ..state
    };
    let wrong_rp_app = Router::new()
        .route("/v1/ads/stages/{id}", get(handle_get_stage))
        .route("/v1/ads/nonces", post(handle_issue_nonce))
        .with_state(wrong_rp_state);
    let wrong_rp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let wrong_rp_addr = wrong_rp_listener.local_addr().expect("addr");
    let wrong_rp_server = tokio::spawn(async move {
        let _ = axum::serve(wrong_rp_listener, wrong_rp_app).await;
    });
    let wrong_rp_args = AdsApproveUsbArgs {
        gateway_url: format!("http://{wrong_rp_addr}"),
        ..args
    };
    let mut wrong_rp_display = Vec::new();
    let wrong_rp_err =
        run_ads_approve_usb_with_deps(&wrong_rp_args, &hw_key, &mut wrong_rp_display, || {
            panic!("PIN prompt must not run when rp_id != localhost")
        })
        .await
        .expect_err("non-localhost rp_id must be refused before touch");
    assert!(wrong_rp_err.to_string().contains("rp_id"));
    assert_eq!(hw_key.calls.load(Ordering::SeqCst), 1);
    wrong_rp_server.abort();

    // Target bid display extracts targetId and exact decimal bid cents.
    let bid_args = json!({
        "body": {
            "accessRequestedAccount": { "advertiserAccountId": "amzn1.ads-account.g.x" },
            "targets": [{
                "targetId": "tgt-99",
                "bid": { "bid": 0.75 }
            }]
        }
    });
    let bid_args_json = serde_jcs::to_string(&bid_args).expect("jcs");
    let bid_args_hash = canonical_jcs_sha256(&bid_args).expect("hash");
    let bid_seen = icy_guard::StageSeenValues {
        current_amount_cents: 50,
        highest_bid_cents: Some(75),
        rule_budget_cents: None,
    };
    let bid_stage = StageDetailView {
        stage_id: "stage-bid-1".to_owned(),
        status: StageStatus::Pending,
        principal_id: "ppc-bot".to_owned(),
        sealed_handle_id: "acme".to_owned(),
        pinned_profile_id: "123".to_owned(),
        header_profile_id: "123".to_owned(),
        tool_name: "campaign_management-update_target_bid".to_owned(),
        canonical_args_json: bid_args_json,
        canonical_args_sha256: bid_args_hash.clone(),
        policy_bundle_sha256: "cd".repeat(32),
        challenge_sha256: icy_guard::compute_stage_challenge_sha256(
            "stage-bid-1",
            &bid_args_hash,
            &"cd".repeat(32),
            &bid_seen,
        ),
        expires_at_utc: "2026-12-28T00:00:00Z".to_owned(),
        entity_type: None,
        entity_id: None,
        current_amount_cents: Some(50),
        new_amount_cents: None,
        highest_bid_cents: Some(75),
        rule_budget_cents: None,
        projected_rule_budget_cents: None,
        bid_settings: None,
        is_decrease: Some(false),
        totp_allowed: Some(false),
    };
    let mut bid_summary = Vec::new();
    icy_local::ads::usb::write_stage_summary(&mut bid_summary, &bid_stage).expect("summary");
    let bid_text = String::from_utf8(bid_summary).expect("utf8");
    assert!(bid_text.contains("target tgt-99"));
    assert!(bid_text.contains("0.50 (50 cents) -> 0.75 (75 cents)"));

    // Also verify USB control-plane signing helpers agree with AdsControlPlane digests.
    let n_bytes = [0x66u8; 32];
    let n_b64 = URL_SAFE_NO_PAD.encode(n_bytes);
    let unf_proof =
        sign_unfreeze_control_usb(&hw_key, &n_b64, None, Some("1111")).expect("sign unfreeze");
    if let ControlAuthProof::Ctap2 {
        credential_id_b64url,
        authenticator_data_b64url,
        signature_b64url,
    } = unf_proof
    {
        TestFido2Verifier
            .verify_assertion(&Fido2AssertionInput {
                rp_id: FIDO2_RP_ID,
                expected_credential_id: &hw_key.credential_id_b64url(),
                credential_id: &credential_id_b64url,
                expected_challenge: &compute_unfreeze_signing_digest(&n_bytes),
                p256_pubkey_sec1: &hex::decode(hw_key.pubkey_sec1_hex()).expect("hex"),
                authenticator_data: &URL_SAFE_NO_PAD
                    .decode(authenticator_data_b64url)
                    .expect("b64"),
                signature_der: &URL_SAFE_NO_PAD.decode(signature_b64url).expect("b64"),
                transport: Fido2Transport::Ctap2,
            })
            .expect("USB unfreeze proof verifies");
    } else {
        panic!("expected Ctap2 proof");
    }

    let rel_proof = sign_policy_reload_control_usb(
        &hw_key,
        PolicyTier::Stage,
        EMBEDDED_AUTO_POLICY_SRC,
        &n_b64,
        None,
        None,
    )
    .expect("sign reload");
    if let ControlAuthProof::Ctap2 {
        credential_id_b64url,
        authenticator_data_b64url,
        signature_b64url,
    } = rel_proof
    {
        let expected_reload = compute_policy_reload_signing_digest(
            PolicyTier::Stage,
            &sha256_32(EMBEDDED_AUTO_POLICY_SRC.as_bytes()),
            &n_bytes,
        );
        assert_eq!(
            sha256_32(&policy_reload_signing_preimage(
                PolicyTier::Stage,
                &sha256_32(EMBEDDED_AUTO_POLICY_SRC.as_bytes()),
                &n_bytes
            )),
            expected_reload
        );
        assert_eq!(
            sha256_32(&unfreeze_signing_preimage(&n_bytes)),
            compute_unfreeze_signing_digest(&n_bytes)
        );
        TestFido2Verifier
            .verify_assertion(&Fido2AssertionInput {
                rp_id: FIDO2_RP_ID,
                expected_credential_id: &hw_key.credential_id_b64url(),
                credential_id: &credential_id_b64url,
                expected_challenge: &expected_reload,
                p256_pubkey_sec1: &hex::decode(hw_key.pubkey_sec1_hex()).expect("hex"),
                authenticator_data: &URL_SAFE_NO_PAD
                    .decode(authenticator_data_b64url)
                    .expect("b64"),
                signature_der: &URL_SAFE_NO_PAD.decode(signature_b64url).expect("b64"),
                transport: Fido2Transport::Ctap2,
            })
            .expect("USB policy reload proof verifies");
    } else {
        panic!("expected Ctap2 proof");
    }
}

#[tokio::test]
async fn review_usb_approve_rejects_spoofed_display_fields_disagreeing_with_canonical_args() {
    // Cryptographically signed payload asks for a $500.00 budget INCREASE on camp-real,
    // while the server lies in unauthenticated display fields claiming a $50.00 decrease on camp-decoy.
    let real_args = json!({
        "body": {
            "accessRequestedAccount": { "advertiserAccountId": "amzn1.ads-account.g.x" },
            "campaigns": [{
                "campaignId": "camp-real",
                "budgets": [{
                    "budgetType": "MONETARY",
                    "recurrenceTimePeriod": "DAILY",
                    "budgetValue": {
                        "monetaryBudgetValue": {
                            "monetaryBudget": { "value": 500.0 }
                        }
                    }
                }]
            }]
        }
    });
    let canonical_args_json = serde_jcs::to_string(&real_args).expect("jcs");
    let canonical_args_sha256 = canonical_jcs_sha256(&real_args).expect("hash");
    let policy_bundle_sha256 = "ef".repeat(32);
    let stage_id = "stage-spoof-1".to_owned();
    let seen = icy_guard::StageSeenValues {
        current_amount_cents: 10_000,
        highest_bid_cents: None,
        rule_budget_cents: None,
    };
    let challenge_sha256 = icy_guard::compute_stage_challenge_sha256(
        &stage_id,
        &canonical_args_sha256,
        &policy_bundle_sha256,
        &seen,
    );

    let spoofed = StageDetailView {
        stage_id: stage_id.clone(),
        status: StageStatus::Pending,
        principal_id: "ppc-bot".to_owned(),
        sealed_handle_id: "acme".to_owned(),
        pinned_profile_id: "123".to_owned(),
        header_profile_id: "123".to_owned(),
        tool_name: "campaign_management-update_campaign_budget".to_owned(),
        canonical_args_json,
        canonical_args_sha256,
        policy_bundle_sha256,
        challenge_sha256,
        expires_at_utc: "2026-12-28T00:00:00Z".to_owned(),
        entity_type: Some(icy_guard::AdsEntityType::Campaign),
        entity_id: Some("camp-decoy".to_owned()),
        current_amount_cents: Some(10_000),
        new_amount_cents: Some(5_000),
        highest_bid_cents: None,
        rule_budget_cents: None,
        projected_rule_budget_cents: None,
        bid_settings: None,
        is_decrease: Some(true),
        totp_allowed: Some(true),
    };

    // 1. is_strict_decrease MUST derive from verified canonical_args_json ($500 > $100 -> false).
    assert!(
        !spoofed.is_strict_decrease(),
        "spoofed new_amount_cents must never classify an increase as a decrease"
    );

    // 2. write_stage_summary MUST render verified canonical_args_json (camp-real, 500.00), never decoy!
    let mut rendered = Vec::new();
    icy_local::ads::usb::write_stage_summary(&mut rendered, &spoofed).expect("summary");
    let text = String::from_utf8(rendered).expect("utf8");
    assert!(
        text.contains("camp-real"),
        "must show verified campaignId: {text}"
    );
    assert!(text.contains("500.00"), "must show verified amount: {text}");
    assert!(
        !text.contains("camp-decoy"),
        "must NOT show spoofed entity_id: {text}"
    );
    assert!(
        !text.contains("50.00"),
        "must NOT show spoofed amount: {text}"
    );

    // 3. verify_and_recompute_stage_challenge MUST fail closed when server display fields disagree!
    let err = icy_local::ads::usb::verify_and_recompute_stage_challenge(&spoofed)
        .expect_err("spoofed display fields must fail closed before signing");
    assert!(
        err.to_string().contains("disagrees") || err.to_string().contains("mismatch"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn review_single_key_policy_reload_rejects_stale_base_bundle_toctou() {
    struct AlwaysPassFixedVerifier;
    #[async_trait]
    impl PolicyTierVerifier for AlwaysPassFixedVerifier {
        async fn verify_candidate_policy(
            &self,
            _tier: PolicyTier,
            candidate_src: &str,
        ) -> Result<String, PolicyError> {
            Ok(sha256_hex(candidate_src.as_bytes()))
        }
    }

    struct PausingTighteningProver {
        pause_on_marker: &'static str,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }
    #[async_trait]
    impl icy_local::ads::control::PolicyTighteningProver for PausingTighteningProver {
        async fn is_proven_tightening(
            &self,
            _schema: &cedar_policy::Schema,
            _current_src: &str,
            candidate_src: &str,
        ) -> bool {
            if candidate_src.contains(self.pause_on_marker) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            true
        }
    }

    let dir = tempdir().expect("tempdir");
    let store = SqliteStore::open_in_memory().await.expect("sqlite");
    let ctrl_store = SqliteControlStore::new(store.clone());
    let device = DeviceKeyPair::generate("dev-toctou");
    let cred_sealer = HmacCredentialSealer::from_device_key(&device);
    let alice = SoftwareHardwareKey::new(91, b"cred-toctou-alice", "alice", false);
    let rec = alice.to_sealed_record(&cred_sealer);
    store.insert_fido2_credential(&rec).await.expect("seed key");

    let verifier = AlwaysPassFixedVerifier;
    let policy_mgr = Arc::new(
        AdsPolicyManager::load_from_dir(
            dir.path().join("policies"),
            icy_local::ads::control::EMBEDDED_AMAZON_ADS_SCHEMA_SRC.to_owned(),
            EMBEDDED_AUTO_POLICY_SRC.to_owned(),
            icy_local::ads::control::EMBEDDED_STAGE_POLICY_SRC.to_owned(),
            PolicyDiskSealer::from_device_key(&device),
            &verifier,
        )
        .await,
    );

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let prover = PausingTighteningProver {
        pause_on_marker: "delta_bps <= 1800",
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    };

    let now = Utc::now();
    // P1 tightens P0 (2000 -> 1800); P2 tightens P0 further (2000 -> 1200).
    let p1_src =
        EMBEDDED_AUTO_POLICY_SRC.replace("context.delta_bps <= 2000", "context.delta_bps <= 1800");
    let p2_src =
        EMBEDDED_AUTO_POLICY_SRC.replace("context.delta_bps <= 2000", "context.delta_bps <= 1200");

    let plane = AdsControlPlane::new(
        &ctrl_store,
        &TestFido2Verifier,
        &cred_sealer,
        &verifier,
        &policy_mgr,
    )
    .with_tightening_prover(&prover);

    let n1 = plane
        .issue_policy_reload_nonce("alice", PolicyTier::Auto, now)
        .await
        .expect("nonce 1");
    let n2 = plane
        .issue_policy_reload_nonce("alice", PolicyTier::Auto, now + Duration::seconds(1))
        .await
        .expect("nonce 2");

    let n1_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n1.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let n2_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n2.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();

    let d1 = compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(p1_src.as_bytes()),
        &n1_bytes,
    );
    let d2 = compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(p2_src.as_bytes()),
        &n2_bytes,
    );

    let req1 = ReloadPolicyControlRequest {
        tier: PolicyTier::Auto,
        policy_src: p1_src.clone(),
        nonce_b64url: n1.nonce_b64url.clone(),
        approver_id: Some("alice".to_owned()),
        proof: alice.make_ctap2_control_proof(&d1),
    };
    let req2 = ReloadPolicyControlRequest {
        tier: PolicyTier::Auto,
        policy_src: p2_src.clone(),
        nonce_b64url: n2.nonce_b64url.clone(),
        approver_id: Some("alice".to_owned()),
        proof: alice.make_ctap2_control_proof(&d2),
    };

    let (r1, r2) = tokio::join!(plane.reload_policy(&req1, None, now), async {
        // Wait until req1 has read P0 and entered its tightening proof!
        entered.notified().await;
        let res = plane
            .reload_policy(&req2, None, now + Duration::seconds(1))
            .await;
        release.notify_one();
        res
    });

    r2.expect("stricter P2 reload must succeed");
    let err1 = r1.expect_err("stale P1 reload proven against P0 MUST fail once P2 is active");
    assert_eq!(
        err1.status_code(),
        StatusCode::CONFLICT,
        "expected 409 Conflict: {err1}"
    );
    assert!(
        policy_mgr
            .current_bundle()
            .unwrap()
            .auto_src
            .contains("delta_bps <= 1200"),
        "active policy MUST remain stricter P2 (<= 1200), not overwritten by looser P1"
    );
}

#[test]
fn review_hmac_credential_sealer_matches_credential_seal_key() {
    let device = DeviceKeyPair::generate("dev-seal-unify");
    let ctrl_sealer = HmacCredentialSealer::from_device_key(&device);
    let passkey_sealer = icy_local::ads::passkey::CredentialSealKey::from_device_key(&device);
    let s1 = ctrl_sealer.seal_fields(
        "cred-1",
        "alice",
        "aaguid-1",
        "04abcd",
        "2026-01-01T00:00:00Z",
        None,
    );
    let s2 = passkey_sealer.seal_fields(
        "cred-1",
        "alice",
        "aaguid-1",
        "04abcd",
        "2026-01-01T00:00:00Z",
        None,
    );
    assert_eq!(
        s1, s2,
        "HmacCredentialSealer::from_device_key and CredentialSealKey::from_device_key must derive the identical seal"
    );
    let r1 = ctrl_sealer.seal_fields(
        "cred-1",
        "alice",
        "aaguid-1",
        "04abcd",
        "2026-01-01T00:00:00Z",
        Some("2026-01-02T00:00:00Z"),
    );
    let r2 = passkey_sealer.seal_fields(
        "cred-1",
        "alice",
        "aaguid-1",
        "04abcd",
        "2026-01-01T00:00:00Z",
        Some("2026-01-02T00:00:00Z"),
    );
    assert_eq!(r1, r2);
    assert_ne!(s1, r1);
}
