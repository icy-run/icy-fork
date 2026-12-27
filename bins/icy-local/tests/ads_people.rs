//! Adversarial integration tests for Items F (Two People) and H (Host Check).
//!
//! Covers every requirement in `BRIEF-2-added.md` Items F and H:
//! - Distinct `approver_id` counting (a second key for the same person is NOT a second person)
//! - First-key bootstrap via admin password only + automatic `icy.toml` baseline sealing
//! - Two-person key enrolment (attested candidate -> Proof #1 -> Proof #2) & key revocation
//! - Solo-person 24-hour wait, immediate alert, restart persistence, 7-day lapse after confirmable,
//!   cancellation via enrolled key or admin password, and plain warning when no alert channel exists
//! - Two+ people lost-key revocation via 24h timelock (while add-key / loosen-rules refuse 24h)
//! - Re-checking distinct people count inside `BEGIN IMMEDIATE` when applying
//! - Replayed nonces, changed proposals, revoked initiator, TOTP rejection, SQLite tampering
//! - `cvc5` tightening (1 key) vs loosening (2 people) vs `cvc5` unknown/error (treated as loosening)
//!   while fixed safety forbids still apply to everyone, and unfreeze stays 1 key / freeze keyless
//! - Sealed `icy.toml` baseline: clamping looser values/lists/agents/accounts/security_keys,
//!   applying tightenings immediately, refusing increases (allowing decreases) when sealed copy
//!   is missing or damaged while keys are enrolled, and accepting via two people
//! - TCP `Host` check (Item H) over real TCP and Unix domain socket listeners on `/ads` and all
//!   `/v1/ads/*` routes.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use cedar_policy::Schema;
use chrono::{DateTime, Duration, SecondsFormat, TimeZone, Utc};
use icy_config::{
    AmazonAdsAccountConfig, AmazonAdsAgentConfig, AmazonAdsConfig, AmazonAdsSecurityKeysConfig,
    compile_and_verify,
};
use icy_guard::fido2::{
    AUTH_DATA_FLAG_AT, AUTH_DATA_FLAG_UP, AUTH_DATA_FLAG_UV, HardwareFido2Verifier,
};
use icy_guard::{
    AmazonAdsClient, CampaignBidSettings, CampaignRetailState, FIDO2_RP_ID, Fido2CredentialRecord,
    GuardError, IssuedNonceRecord, LiveCampaignBudget, LiveTargetBid, NoncePurpose, PolicyError,
    PolicyTier, PolicyTierVerifier, RetailContextSource, StageStatus, TargetRetailState,
    UpstreamWriteOutcome, UpstreamWriteResult, compute_approval_signing_digest,
    compute_unfreeze_signing_digest, sha256_32, sha256_hex,
};
use icy_local::ads::changes::{
    AdsAlertDelivery, AdsAlertSink, AttestKeyCandidateFinishBody, CancelChangeBody,
    ChangeAuthProof, ConfigBaselineHealth, ConfirmChangeBody, ConfirmedGovernanceOutcome,
    GovernanceProposalPayload, IssueChangeNonceBody, ProposeChangeBody,
    compute_change_approve_signing_digest, compute_change_cancel_signing_digest,
    compute_proposal_jcs_and_hash,
};
use icy_local::ads::control::{
    AdsControlPlane, AdsPolicyManager, ControlAuthProof, ControlError, EMBEDDED_AUTO_POLICY_SRC,
    PolicyDiskSealer, PolicyTighteningProver, ReloadPolicyControlRequest, SymccPolicyTierVerifier,
    UnfreezeControlRequest,
};
use icy_local::ads::passkey::SecurityKeyTrustConfig;
use icy_local::ads::service::{
    AdsGatewayOptions, AdsService, ApproveStageBody, EnrollKeyStartBody, GuardedWriteOutcome,
    IssueNonceBody, PasskeySealVerifier, SqliteControlStore,
};
use icy_local::ads::token::{LwaTokenManager, MapEnvLookup};
use icy_local::freeze::FreezeLatch;
use icy_local::keys::DeviceKeyPair;
use icy_local::server::{ServerConfig, serve_on_listener};
use icy_local::upstream::UpstreamManager;
use icy_local::{Gateway, GatewayOptions};
use icy_store_sqlite::ads_changes::{
    ChangeNoncePurpose, ChangeNonceRow, GovernanceApprovalMode, GovernanceChangeStatus,
};
use icy_store_sqlite::{AuditHmacKey, SqliteStore};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Sig, SigningKey as P256SigningKey};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use uuid::Uuid;
use webauthn_rs::prelude::RegisterPublicKeyCredential;

const TEST_ADMIN_TOKEN: &str = "people-test-admin-secret-token";
const ALLOWED_AAGUID_1: &str = "2fc0579f-8113-47ea-b116-bb5a8db9202a";
const ALLOWED_AAGUID_2: &str = "f8a011f3-8c0a-4d15-8006-17111f9edc7d";
const TEST_ORIGIN: &str = "http://localhost:8737";
const ADVERTISER_ACCOUNT_ID: &str = "amzn1.ads-account.g.people";

fn utc(ts: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(ts, 0).single().expect("valid ts")
}

// ---------------------------------------------------------------------------
// Minimal DER X.509 packed attestation + software FIDO2 key helpers
// ---------------------------------------------------------------------------

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xff {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        out.push(0x82);
        out.push((value.len() >> 8) as u8);
        out.push((value.len() & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let raw = v.to_be_bytes();
    let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
    let mut bytes = raw[first_nz..].to_vec();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0x00);
    }
    der_tlv(0x02, &bytes)
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut stack = vec![(arc & 0x7f) as u8];
        let mut rem = arc >> 7;
        while rem > 0 {
            stack.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        stack.reverse();
        body.extend_from_slice(&stack);
    }
    der_tlv(0x06, &body)
}

fn der_rdn(oid: &[u32], tag: u8, text: &str) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let val_der = der_tlv(tag, text.as_bytes());
    let atv = der_seq(&[&oid_der, &val_der]);
    der_set(&[&atv])
}

fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_ext(oid: &[u32], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let oct = der_tlv(0x04, value_der);
    if critical {
        let crit = der_tlv(0x01, &[0xff]);
        der_seq(&[&oid_der, &crit, &oct])
    } else {
        der_seq(&[&oid_der, &oct])
    }
}

fn build_cert(
    serial: u64,
    issuer_der: &[u8],
    subject_der: &[u8],
    subject_key: &P256SigningKey,
    issuer_key: &P256SigningKey,
    exts: &[Vec<u8>],
) -> Vec<u8> {
    let v3 = der_tlv(0xa0, &der_int_u64(2));
    let serial_der = der_int_u64(serial);
    let sig_alg = der_seq(&[&der_oid(&[1, 2, 840, 10045, 4, 3, 2])]);
    let validity = der_seq(&[
        &der_tlv(0x17, b"200101000000Z"),
        &der_tlv(0x18, b"20500101000000Z"),
    ]);
    let spki_alg = der_seq(&[
        &der_oid(&[1, 2, 840, 10045, 2, 1]),
        &der_oid(&[1, 2, 840, 10045, 3, 1, 7]),
    ]);
    let sec1 = subject_key.verifying_key().to_sec1_point(false);
    let spki = der_seq(&[&spki_alg, &der_bit_string(sec1.as_bytes(), 0)]);
    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let ext_wrapped = der_tlv(0xa3, &der_seq(&ext_refs));
    let tbs = der_seq(&[
        &v3,
        &serial_der,
        &sig_alg,
        issuer_der,
        &validity,
        subject_der,
        &spki,
        &ext_wrapped,
    ]);
    let sig: P256Sig = issuer_key.sign(&tbs);
    der_seq(&[&tbs, &sig_alg, &der_bit_string(sig.to_der().as_bytes(), 0)])
}

struct TestCa {
    root_key: P256SigningKey,
    root_subject: Vec<u8>,
    root_pem: String,
    leaf_key: P256SigningKey,
}

impl TestCa {
    fn new(seed: u8) -> Self {
        let root_key = P256SigningKey::from_bytes(&[seed; 32].into()).unwrap();
        let leaf_key = P256SigningKey::from_bytes(&[seed.wrapping_add(1); 32].into()).unwrap();
        let cn = der_rdn(&[2, 5, 4, 3], 0x0c, "People Test Attestation CA");
        let root_subject = der_seq(&[&cn]);
        let bc = der_ext(&[2, 5, 29, 19], true, &der_seq(&[&der_tlv(0x01, &[0xff])]));
        let ku = der_ext(&[2, 5, 29, 15], true, &der_bit_string(&[0x04], 2));
        let der = build_cert(
            1,
            &root_subject,
            &root_subject,
            &root_key,
            &root_key,
            &[bc, ku],
        );
        let b64 = B64_STD.encode(&der);
        let mut root_pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            root_pem.push_str(std::str::from_utf8(chunk).unwrap());
            root_pem.push('\n');
        }
        root_pem.push_str("-----END CERTIFICATE-----\n");
        Self {
            root_key,
            root_subject,
            root_pem,
            leaf_key,
        }
    }

    fn issue_leaf(&self, aaguid: Uuid) -> Vec<u8> {
        let subject = der_seq(&[
            &der_rdn(&[2, 5, 4, 6], 0x13, "US"),
            &der_rdn(&[2, 5, 4, 10], 0x0c, "Test Keys"),
            &der_rdn(&[2, 5, 4, 11], 0x0c, "Authenticator Attestation"),
            &der_rdn(&[2, 5, 4, 3], 0x0c, "Key Model"),
        ]);
        let exts = vec![
            der_ext(&[2, 5, 29, 19], true, &der_seq(&[])),
            der_ext(&[2, 5, 29, 15], true, &der_bit_string(&[0x80], 7)),
            der_ext(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4],
                false,
                &der_tlv(0x04, aaguid.as_bytes()),
            ),
        ];
        build_cert(
            42,
            &self.root_subject,
            &subject,
            &self.leaf_key,
            &self.root_key,
            &exts,
        )
    }
}

fn cbor_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let hi = major << 5;
    if val < 24 {
        out.push(hi | (val as u8));
    } else if val <= 0xff {
        out.push(hi | 24);
        out.push(val as u8);
    } else {
        out.push(hi | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    }
}

fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    cbor_head(2, b.len() as u64, &mut o);
    o.extend_from_slice(b);
    o
}

fn cbor_text(s: &str) -> Vec<u8> {
    let mut o = Vec::new();
    cbor_head(3, s.len() as u64, &mut o);
    o.extend_from_slice(s.as_bytes());
    o
}

fn cbor_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut o = Vec::new();
    cbor_head(5, entries.len() as u64, &mut o);
    for (k, v) in entries {
        o.extend_from_slice(k);
        o.extend_from_slice(v);
    }
    o
}

struct TestHwKey {
    approver_id: String,
    cred_id_raw: Vec<u8>,
    cred_id_b64url: String,
    sk: P256SigningKey,
    counter: Mutex<u32>,
}

impl TestHwKey {
    fn new(approver_id: &str, cred_id: &str, seed: u8) -> Self {
        let cred_id_raw = cred_id.as_bytes().to_vec();
        Self {
            approver_id: approver_id.to_owned(),
            cred_id_b64url: URL_SAFE_NO_PAD.encode(&cred_id_raw),
            cred_id_raw,
            sk: P256SigningKey::from_bytes(&[seed; 32].into()).unwrap(),
            counter: Mutex::new(0),
        }
    }

    fn pubkey_sec1_hex(&self) -> String {
        hex::encode(self.sk.verifying_key().to_sec1_point(false).as_bytes())
    }

    fn make_attested_reg(
        &self,
        challenge_bytes: &[u8],
        origin: &str,
        ca: &TestCa,
        aaguid: Uuid,
    ) -> RegisterPublicKeyCredential {
        let client_data_json = json!({
            "type": "webauthn.create",
            "challenge": URL_SAFE_NO_PAD.encode(challenge_bytes),
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes();
        let cd_hash = sha256_32(&client_data_json);

        let sec1 = self.sk.verifying_key().to_sec1_point(false);
        let raw = sec1.as_bytes();
        let uint = |v: u64| {
            let mut o = Vec::new();
            cbor_head(0, v, &mut o);
            o
        };
        let nint = |v: i64| {
            let mut o = Vec::new();
            cbor_head(1, (-1 - v) as u64, &mut o);
            o
        };
        let cose_pk = cbor_map(&[
            (uint(1), uint(2)),
            (uint(3), nint(-7)),
            (nint(-1), uint(1)),
            (nint(-2), cbor_bytes(&raw[1..33])),
            (nint(-3), cbor_bytes(&raw[33..65])),
        ]);

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256_32(FIDO2_RP_ID.as_bytes()));
        auth_data.push(AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(aaguid.as_bytes());
        auth_data.extend_from_slice(&(self.cred_id_raw.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id_raw);
        auth_data.extend_from_slice(&cose_pk);

        let mut to_sign = auth_data.clone();
        to_sign.extend_from_slice(&cd_hash);
        let leaf_der = ca.issue_leaf(aaguid);
        let sig: P256Sig = ca.leaf_key.sign(&to_sign);

        let mut x5c = Vec::new();
        cbor_head(4, 1, &mut x5c);
        x5c.extend_from_slice(&cbor_bytes(&leaf_der));

        let att_stmt = cbor_map(&[
            (cbor_text("alg"), nint(-7)),
            (cbor_text("sig"), cbor_bytes(sig.to_der().as_bytes())),
            (cbor_text("x5c"), x5c),
        ]);
        let att_obj = cbor_map(&[
            (cbor_text("fmt"), cbor_text("packed")),
            (cbor_text("attStmt"), att_stmt),
            (cbor_text("authData"), cbor_bytes(&auth_data)),
        ]);

        serde_json::from_value(json!({
            "id": self.cred_id_b64url,
            "rawId": self.cred_id_b64url,
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data_json),
                "transports": ["usb"],
            },
            "extensions": {},
        }))
        .unwrap()
    }

    async fn seed_in_db(&self, store: &SqliteStore, ads: &AdsService, now: DateTime<Utc>) {
        let created_at_utc = now.to_rfc3339_opts(SecondsFormat::Secs, true);
        let pk_hex = self.pubkey_sec1_hex();
        let seal = ads.seal_key().seal_fields(
            &self.cred_id_b64url,
            &self.approver_id,
            ALLOWED_AAGUID_1,
            &pk_hex,
            &created_at_utc,
            None,
        );
        store
            .insert_fido2_credential(&Fido2CredentialRecord {
                credential_id_b64url: self.cred_id_b64url.clone(),
                approver_id: self.approver_id.clone(),
                aaguid: ALLOWED_AAGUID_1.to_owned(),
                attested_passkey_json: "{}".to_owned(),
                p256_pubkey_sec1_hex: pk_hex,
                sign_count: 0,
                seal,
                revoked_at_utc: None,
                created_at_utc,
            })
            .await
            .expect("seed credential");
    }

    fn next_auth_data(&self) -> Vec<u8> {
        let mut c = self.counter.lock().unwrap();
        *c += 1;
        let mut ad = Vec::with_capacity(37);
        ad.extend_from_slice(&sha256_32(FIDO2_RP_ID.as_bytes()));
        ad.push(AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV);
        ad.extend_from_slice(&c.to_be_bytes());
        ad
    }

    fn sign_ctap2_digest(&self, digest_32: &[u8; 32]) -> (String, String) {
        let ad = self.next_auth_data();
        let mut payload = Vec::with_capacity(ad.len() + 32);
        payload.extend_from_slice(&ad);
        payload.extend_from_slice(digest_32);
        let sig: P256Sig = self.sk.sign(&payload);
        (
            URL_SAFE_NO_PAD.encode(&ad),
            URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        )
    }

    fn sign_change_approve(&self, proposal_hash_hex: &str, nonce_b64url: &str) -> ChangeAuthProof {
        let prop_32: [u8; 32] = hex::decode(proposal_hash_hex).unwrap().try_into().unwrap();
        let nonce_32: [u8; 32] = URL_SAFE_NO_PAD
            .decode(nonce_b64url)
            .unwrap()
            .try_into()
            .unwrap();
        let digest = compute_change_approve_signing_digest(&prop_32, &nonce_32);
        let (ad, sig) = self.sign_ctap2_digest(&digest);
        ChangeAuthProof::Ctap2 {
            credential_id_b64url: self.cred_id_b64url.clone(),
            authenticator_data_b64url: ad,
            signature_b64url: sig,
            nonce_b64url: nonce_b64url.to_owned(),
        }
    }

    fn sign_change_cancel(
        &self,
        change_id: &str,
        proposal_hash_hex: &str,
        nonce_b64url: &str,
    ) -> ChangeAuthProof {
        let prop_32: [u8; 32] = hex::decode(proposal_hash_hex).unwrap().try_into().unwrap();
        let nonce_32: [u8; 32] = URL_SAFE_NO_PAD
            .decode(nonce_b64url)
            .unwrap()
            .try_into()
            .unwrap();
        let digest = compute_change_cancel_signing_digest(change_id, &prop_32, &nonce_32);
        let (ad, sig) = self.sign_ctap2_digest(&digest);
        ChangeAuthProof::Ctap2 {
            credential_id_b64url: self.cred_id_b64url.clone(),
            authenticator_data_b64url: ad,
            signature_b64url: sig,
            nonce_b64url: nonce_b64url.to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// Recording Alert Sink + Mock Amazon Ads Client + Mock Retail Context
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RecordingAlertSink {
    alerts: Mutex<Vec<(String, String)>>,
}

impl RecordingAlertSink {
    fn count(&self) -> usize {
        self.alerts.lock().unwrap().len()
    }

    fn all(&self) -> Vec<(String, String)> {
        self.alerts.lock().unwrap().clone()
    }
}

#[async_trait]
impl AdsAlertSink for RecordingAlertSink {
    fn configured_channels(&self) -> Vec<String> {
        vec!["slack".to_owned(), "telegram".to_owned()]
    }

    async fn send_alert(&self, title: &str, body: &str) -> AdsAlertDelivery {
        self.alerts
            .lock()
            .unwrap()
            .push((title.to_owned(), body.to_owned()));
        AdsAlertDelivery {
            configured_channels: vec!["slack".to_owned(), "telegram".to_owned()],
            delivered_channels: vec!["slack".to_owned(), "telegram".to_owned()],
            failed_channels: Vec::new(),
            warning: None,
        }
    }
}

struct MockAdsClient {
    campaign_budget_cents: Mutex<i64>,
    campaign_portfolio_id: Mutex<Option<String>>,
    target_bid_cents: Mutex<i64>,
    writes_sent: Mutex<usize>,
}

impl MockAdsClient {
    fn new(budget_cents: i64, bid_cents: i64) -> Self {
        Self {
            campaign_budget_cents: Mutex::new(budget_cents),
            campaign_portfolio_id: Mutex::new(Some("port-1".to_owned())),
            target_bid_cents: Mutex::new(bid_cents),
            writes_sent: Mutex::new(0),
        }
    }

    fn set_portfolio(&self, portfolio: Option<&str>) {
        *self.campaign_portfolio_id.lock().unwrap() = portfolio.map(str::to_owned);
    }

    fn writes_sent(&self) -> usize {
        *self.writes_sent.lock().unwrap()
    }
}

#[async_trait]
impl AmazonAdsClient for MockAdsClient {
    async fn get_campaign_budget(
        &self,
        _sealed_handle_id: &str,
        header_profile_id: &str,
        _advertiser_account_id: &str,
        campaign_id: &str,
    ) -> Result<LiveCampaignBudget, GuardError> {
        Ok(LiveCampaignBudget {
            campaign_id: campaign_id.to_owned(),
            profile_id: header_profile_id.to_owned(),
            portfolio_id: self.campaign_portfolio_id.lock().unwrap().clone(),
            current_budget_cents: *self.campaign_budget_cents.lock().unwrap(),
            current_rule_budget_cents: None,
        })
    }

    async fn get_target_bid(
        &self,
        _sealed_handle_id: &str,
        header_profile_id: &str,
        _advertiser_account_id: &str,
        target_id: &str,
    ) -> Result<LiveTargetBid, GuardError> {
        Ok(LiveTargetBid {
            target_id: target_id.to_owned(),
            campaign_id: "camp-1".to_owned(),
            ad_group_id: None,
            profile_id: header_profile_id.to_owned(),
            current_bid_cents: *self.target_bid_cents.lock().unwrap(),
            bid_settings: Some(CampaignBidSettings::manual_no_adjustments()),
        })
    }

    async fn invoke_mcp_write(
        &self,
        _sealed_handle_id: &str,
        _header_profile_id: &str,
        _tool_name: &str,
        _args: &Value,
    ) -> Result<UpstreamWriteResult, GuardError> {
        *self.writes_sent.lock().unwrap() += 1;
        Ok(UpstreamWriteResult {
            executed_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            outcome: UpstreamWriteOutcome::Succeeded,
            http_status: Some(200),
            amazon_request_id: Some("req-mock".to_owned()),
            response_sha256: sha256_hex(b"{}"),
            summary: "ok".to_owned(),
        })
    }
}

struct MockRetailContext;

#[async_trait]
impl RetailContextSource for MockRetailContext {
    async fn get_campaign_retail_state(
        &self,
        _profile_id: &str,
        _campaign_id: &str,
    ) -> Result<CampaignRetailState, GuardError> {
        Ok(CampaignRetailState {
            min_asin_days_of_supply: 30,
            has_buy_box: true,
        })
    }

    async fn get_target_retail_state(
        &self,
        _profile_id: &str,
        _target_id: &str,
    ) -> Result<TargetRetailState, GuardError> {
        Ok(TargetRetailState {
            lookback_14d_clicks: 40,
        })
    }
}

struct AlwaysAllowFixedVerifier;

#[async_trait]
impl PolicyTierVerifier for AlwaysAllowFixedVerifier {
    async fn verify_candidate_policy(
        &self,
        _tier: PolicyTier,
        candidate_src: &str,
    ) -> Result<String, PolicyError> {
        Ok(sha256_hex(candidate_src.as_bytes()))
    }
}

struct UnknownTighteningProver;

#[async_trait]
impl PolicyTighteningProver for UnknownTighteningProver {
    async fn is_proven_tightening(
        &self,
        _schema: &Schema,
        _current_src: &str,
        _candidate_src: &str,
    ) -> bool {
        false
    }
}

fn base_ads_config(ca_path: &Path) -> AmazonAdsConfig {
    let mut accounts = BTreeMap::new();
    accounts.insert(
        "acme".to_owned(),
        AmazonAdsAccountConfig {
            upstream: "amazon_ads_acme".to_owned(),
            profile_id: "123".to_owned(),
            advertiser_account_id: ADVERTISER_ACCOUNT_ID.to_owned(),
            client_id_env: "AMZ_CID".to_owned(),
            client_secret_env: "AMZ_CS".to_owned(),
            refresh_token_env: "AMZ_RT".to_owned(),
            allowed_portfolio_ids: vec!["port-1".to_owned()],
            min_daily_budget_cents: 100,
            max_daily_budget_cents: 50_000,
            max_cpc_cents: 300,
            max_account_budget_increase_24h_cents: Some(200_000),
            max_account_bid_increases_24h: 20,
        },
    );
    let mut agents = BTreeMap::new();
    agents.insert(
        "ppc-bot".to_owned(),
        AmazonAdsAgentConfig {
            group: "ppc_optimizer".to_owned(),
            account: "acme".to_owned(),
            pinned_profile_id: "123".to_owned(),
        },
    );
    AmazonAdsConfig {
        context_file: ca_path.with_file_name("ads-context.json"),
        context_max_age_secs: 3600,
        stage_ttl_secs: 86_400,
        outside_check_secs: 1800,
        accounts,
        agents,
        security_keys: Some(AmazonAdsSecurityKeysConfig {
            allowed_aaguids: vec![ALLOWED_AAGUID_1.to_owned()],
            attestation_ca_file: ca_path.to_path_buf(),
        }),
    }
}

async fn start_service(
    home_dir: &Path,
    store: SqliteStore,
    device: &DeviceKeyPair,
    ads_cfg: AmazonAdsConfig,
    ads_client: Arc<dyn AmazonAdsClient>,
    alert_sink: Option<Arc<dyn AdsAlertSink>>,
    policy_verifier: Option<Arc<dyn PolicyTierVerifier>>,
) -> Arc<AdsService> {
    let upstreams = Arc::new(UpstreamManager::empty());
    let freeze = Arc::new(FreezeLatch::new());
    let (svc, _) = AdsService::start(
        ads_cfg,
        store,
        upstreams,
        freeze,
        device,
        AuditHmacKey::from_bytes([0x42; 32]),
        "a".repeat(64),
        BTreeMap::new(),
        AdsGatewayOptions {
            home_dir: Some(home_dir.to_path_buf()),
            ads_client: Some(ads_client),
            retail_context: Some(Arc::new(MockRetailContext)),
            policy_verifier,
            webauthn_origin: Some(TEST_ORIGIN.to_owned()),
            admin_token: Some(TEST_ADMIN_TOKEN.to_owned()),
            alert_sink,
            ..AdsGatewayOptions::default()
        },
    )
    .await
    .expect("start AdsService");
    svc
}

async fn issue_change_nonce(
    ads: &AdsService,
    purpose: ChangeNoncePurpose,
    proposal_hash_hex: &str,
    change_id: Option<&str>,
    approver_id: &str,
    now: DateTime<Utc>,
) -> String {
    ads.issue_change_nonce_at(
        &IssueChangeNonceBody {
            purpose,
            proposal_hash_hex: proposal_hash_hex.to_owned(),
            change_id: change_id.map(str::to_owned),
            approver_id: approver_id.to_owned(),
        },
        now,
    )
    .await
    .expect("issue change nonce")
    .nonce_b64url
}

fn budget_args_map(campaign_id: &str, value: f64) -> serde_json::Map<String, Value> {
    json!({
        "body": {
            "accessRequestedAccount": { "advertiserAccountId": ADVERTISER_ACCOUNT_ID },
            "campaigns": [{
                "campaignId": campaign_id,
                "budgets": [{
                    "budgetType": "MONETARY",
                    "recurrenceTimePeriod": "DAILY",
                    "budgetValue": {
                        "monetaryBudgetValue": {
                            "monetaryBudget": { "value": value }
                        }
                    }
                }]
            }]
        }
    })
    .as_object()
    .unwrap()
    .clone()
}

fn bid_args_map(target_id: &str, bid: f64) -> serde_json::Map<String, Value> {
    json!({
        "body": {
            "accessRequestedAccount": { "advertiserAccountId": ADVERTISER_ACCOUNT_ID },
            "targets": [{
                "targetId": target_id,
                "bid": { "bid": bid }
            }]
        }
    })
    .as_object()
    .unwrap()
    .clone()
}

// ---------------------------------------------------------------------------
// 1. First setup + same person with two keys is STILL one person
// ---------------------------------------------------------------------------

#[tokio::test]
async fn same_person_with_two_keys_is_one_person_and_first_setup_uses_admin_password() {
    let dir = TempDir::new().unwrap();
    let ca = TestCa::new(10);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca.root_pem).unwrap();

    let store = SqliteStore::open(dir.path().join("icy.db")).await.unwrap();
    let device = DeviceKeyPair::generate("dev-people-1");
    let alerts = Arc::new(RecordingAlertSink::default());
    let ads_cfg = base_ads_config(&ca_path);
    let ads = start_service(
        dir.path(),
        store.clone(),
        &device,
        ads_cfg.clone(),
        Arc::new(MockAdsClient::new(10_000, 100)),
        Some(alerts.clone()),
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;

    // First setup sealed icy.toml automatically.
    assert_eq!(
        ads.config_baseline_status().health,
        ConfigBaselineHealth::Sealed
    );
    assert!(store.get_ads_config_baseline().await.unwrap().is_some());

    // First key enrols with admin password only.
    let start_1 = ads
        .start_key_enrolment(
            EnrollKeyStartBody {
                approver_id: "alice".to_owned(),
                authorization: None,
            },
            Some(TEST_ADMIN_TOKEN),
        )
        .await
        .expect("first key start");
    let alice_k1 = TestHwKey::new("alice", "cred-alice-1", 21);
    let reg_1 = alice_k1.make_attested_reg(
        &start_1.creation_options.public_key.challenge,
        TEST_ORIGIN,
        &ca,
        Uuid::parse_str(ALLOWED_AAGUID_1).unwrap(),
    );
    let enrolled_1 = ads
        .finish_key_enrolment(icy_local::ads::passkey::EnrolmentFinishRequest {
            registration_id: start_1.registration_id,
            credential: reg_1,
        })
        .await
        .expect("first key finish");
    assert_eq!(enrolled_1.approver_id, "alice");

    // Seed a SECOND key for the SAME person ("alice").
    let t0 = utc(1_700_100_000);
    let alice_k2 = TestHwKey::new("alice", "cred-alice-2", 22);
    alice_k2.seed_in_db(&store, &ads, t0).await;

    // Distinct people count MUST STILL BE 1 even though 2 keys exist!
    let overview = ads.governance_overview_at(None, None, t0).await.unwrap();
    assert_eq!(overview.active_people_count, 1);
    assert_eq!(overview.active_people, vec!["alice".to_owned()]);

    // Alice proposes revoking cred-alice-2 with cred-alice-1 -> enters 24h timelock (NOT 2 people).
    let rev_payload = GovernanceProposalPayload::KeyRevoke {
        credential_id_b64url: alice_k2.cred_id_b64url.clone(),
        target_approver_id: "alice".to_owned(),
    };
    let (_, rev_hash, _) = compute_proposal_jcs_and_hash(&rev_payload).unwrap();
    let n1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_hash,
        None,
        "alice",
        t0,
    )
    .await;
    let chg = ads
        .propose_governance_change_at(
            ProposeChangeBody::KeyRevoke {
                credential_id_b64url: alice_k2.cred_id_b64url.clone(),
                use_timelock: false,
                proof: alice_k1.sign_change_approve(&rev_hash, &n1),
            },
            t0,
        )
        .await
        .expect("propose revoke");
    assert_eq!(chg.approval_mode, GovernanceApprovalMode::Timelock24h);
    assert_eq!(alerts.count(), 1, "alert must go out immediately");

    // Alice tries to confirm immediately using her SECOND key (cred-alice-2) -> MUST FAIL!
    let n2 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_hash,
        None,
        "alice",
        t0 + Duration::seconds(10),
    )
    .await;
    let err = ads
        .confirm_governance_change_at(
            &chg.change_id,
            ConfirmChangeBody {
                proof: alice_k2.sign_change_approve(&rev_hash, &n2),
            },
            t0 + Duration::seconds(10),
        )
        .await
        .expect_err("second key for same person cannot bypass 24h wait");
    assert_eq!(err.status, StatusCode::FORBIDDEN);

    // Even when Bob is ALSO enrolled (2 distinct people), Alice cannot use cred-alice-1 + cred-alice-2
    // to approve a two-person KeyEnroll!
    let bob_k1 = TestHwKey::new("bob", "cred-bob-1", 23);
    bob_k1.seed_in_db(&store, &ads, t0).await;

    let cand_start = ads
        .attest_key_candidate_start_at("carol", Some(TEST_ADMIN_TOKEN), t0)
        .await
        .expect("attest carol start");
    let carol_k1 = TestHwKey::new("carol", "cred-carol-1", 24);
    let carol_reg = carol_k1.make_attested_reg(
        &cand_start.creation_options.public_key.challenge,
        TEST_ORIGIN,
        &ca,
        Uuid::parse_str(ALLOWED_AAGUID_1).unwrap(),
    );
    let cand = ads
        .attest_key_candidate_finish_at(
            AttestKeyCandidateFinishBody {
                registration_id: cand_start.registration_id,
                credential: carol_reg,
            },
            t0,
        )
        .await
        .expect("attest carol finish");

    // Carol's key MUST NOT be active in fido2_credentials yet!
    assert!(
        store
            .get_fido2_credential(&carol_k1.cred_id_b64url)
            .await
            .unwrap()
            .is_none()
    );

    let n_p1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &cand.proposal_hash_hex,
        None,
        "alice",
        t0,
    )
    .await;
    let enroll_chg = ads
        .propose_governance_change_at(
            ProposeChangeBody::KeyEnroll {
                candidate_id: cand.candidate_id,
                proof: alice_k1.sign_change_approve(&cand.proposal_hash_hex, &n_p1),
            },
            t0,
        )
        .await
        .expect("propose carol enroll");
    assert_eq!(enroll_chg.approval_mode, GovernanceApprovalMode::TwoPeople);

    // Alice tries to co-sign with cred-alice-2 -> REFUSED (same person!).
    let n_same = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &cand.proposal_hash_hex,
        None,
        "alice",
        t0 + Duration::hours(25),
    )
    .await;
    let same_err = ads
        .confirm_governance_change_at(
            &enroll_chg.change_id,
            ConfirmChangeBody {
                proof: alice_k2.sign_change_approve(&cand.proposal_hash_hex, &n_same),
            },
            t0 + Duration::hours(25),
        )
        .await
        .expect_err("second key for alice must not count as second person even after 24h");
    assert_eq!(same_err.status, StatusCode::FORBIDDEN);

    // TOTP is forbidden on confirm.
    let totp_err = ads
        .confirm_governance_change_at(
            &enroll_chg.change_id,
            ConfirmChangeBody {
                proof: ChangeAuthProof::Totp {
                    code: Some("123456".to_owned()),
                    challenge_sha256: None,
                },
            },
            t0 + Duration::seconds(5),
        )
        .await
        .expect_err("TOTP forbidden");
    assert_eq!(totp_err.status, StatusCode::FORBIDDEN);

    // Replaying Alice's Proof #1 nonce is refused.
    let replay_err = ads
        .confirm_governance_change_at(
            &enroll_chg.change_id,
            ConfirmChangeBody {
                proof: bob_k1.sign_change_approve(&cand.proposal_hash_hex, &n_p1),
            },
            t0 + Duration::seconds(5),
        )
        .await
        .expect_err("replayed nonce refused");
    assert_eq!(replay_err.status, StatusCode::UNAUTHORIZED);

    // Signing a DIFFERENT proposal hash is refused.
    let wrong_hash = hex::encode([0xEE; 32]);
    let n_wrong = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &wrong_hash,
        None,
        "bob",
        t0 + Duration::seconds(5),
    )
    .await;
    let wrong_err = ads
        .confirm_governance_change_at(
            &enroll_chg.change_id,
            ConfirmChangeBody {
                proof: bob_k1.sign_change_approve(&wrong_hash, &n_wrong),
            },
            t0 + Duration::seconds(5),
        )
        .await
        .expect_err("changed proposal hash must fail");
    assert_eq!(wrong_err.status, StatusCode::UNAUTHORIZED);

    // Bob (second distinct person) co-signs the exact proposal hash -> Carol's key is now active!
    let n_bob = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &cand.proposal_hash_hex,
        None,
        "bob",
        t0 + Duration::seconds(10),
    )
    .await;
    let applied = ads
        .confirm_governance_change_at(
            &enroll_chg.change_id,
            ConfirmChangeBody {
                proof: bob_k1.sign_change_approve(&cand.proposal_hash_hex, &n_bob),
            },
            t0 + Duration::seconds(10),
        )
        .await
        .expect("bob co-signs carol enrolment");
    assert!(matches!(
        applied,
        ConfirmedGovernanceOutcome::KeyEnrolled { ref approver_id, .. } if approver_id == "carol"
    ));
    assert!(
        store
            .get_fido2_credential(&carol_k1.cred_id_b64url)
            .await
            .unwrap()
            .is_some()
    );

    // Direct single-key revoke endpoint is refused.
    assert!(
        ads.revoke_key(icy_local::ads::passkey::RevokeKeyRequest {
            credential_id_b64url: carol_k1.cred_id_b64url.clone(),
            proof: icy_local::ads::passkey::HardwareAssertionProof::Ctap2 {
                credential_id_b64url: alice_k1.cred_id_b64url.clone(),
                authenticator_data_b64url: "AA".to_owned(),
                signature_b64url: "AA".to_owned(),
                nonce_b64url: URL_SAFE_NO_PAD.encode([1u8; 32]),
            },
        })
        .await
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// 2. Solo person 24h wait, immediate alert, restart, 7-day lapse, cancel, no alert channel
// ---------------------------------------------------------------------------

#[tokio::test]
async fn solo_person_24h_wait_alert_restart_lapse_cancel_and_no_alert_warning() {
    let dir = TempDir::new().unwrap();
    let ca = TestCa::new(30);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca.root_pem).unwrap();

    let db_path = dir.path().join("icy.db");
    let store = SqliteStore::open(&db_path).await.unwrap();
    let device = DeviceKeyPair::generate("dev-solo");
    let alerts = Arc::new(RecordingAlertSink::default());
    let ads_cfg = base_ads_config(&ca_path);
    let ads = start_service(
        dir.path(),
        store.clone(),
        &device,
        ads_cfg.clone(),
        Arc::new(MockAdsClient::new(10_000, 100)),
        Some(alerts.clone()),
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;

    let t0 = utc(1_700_200_000);
    let alice = TestHwKey::new("alice", "cred-alice-solo", 31);
    alice.seed_in_db(&store, &ads, t0).await;

    // Attest bob candidate and propose KeyEnroll (only 1 person enrolled -> 24h wait + alert).
    let cand_start = ads
        .attest_key_candidate_start_at("bob", Some(TEST_ADMIN_TOKEN), t0)
        .await
        .unwrap();
    let bob = TestHwKey::new("bob", "cred-bob-solo", 32);
    let bob_reg = bob.make_attested_reg(
        &cand_start.creation_options.public_key.challenge,
        TEST_ORIGIN,
        &ca,
        Uuid::parse_str(ALLOWED_AAGUID_1).unwrap(),
    );
    let cand = ads
        .attest_key_candidate_finish_at(
            AttestKeyCandidateFinishBody {
                registration_id: cand_start.registration_id,
                credential: bob_reg,
            },
            t0,
        )
        .await
        .unwrap();

    let n1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &cand.proposal_hash_hex,
        None,
        "alice",
        t0,
    )
    .await;
    let chg = ads
        .propose_governance_change_at(
            ProposeChangeBody::KeyEnroll {
                candidate_id: cand.candidate_id,
                proof: alice.sign_change_approve(&cand.proposal_hash_hex, &n1),
            },
            t0,
        )
        .await
        .expect("propose solo enroll");
    assert_eq!(chg.approval_mode, GovernanceApprovalMode::Timelock24h);
    assert_eq!(alerts.count(), 1);
    assert!(alerts.all()[0].1.contains(&chg.change_id));

    // 1 second before 24 hours -> REFUSED.
    let too_early = t0 + Duration::hours(24) - Duration::seconds(1);
    let n_early = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &cand.proposal_hash_hex,
        None,
        "alice",
        too_early,
    )
    .await;
    let early_err = ads
        .confirm_governance_change_at(
            &chg.change_id,
            ConfirmChangeBody {
                proof: alice.sign_change_approve(&cand.proposal_hash_hex, &n_early),
            },
            too_early,
        )
        .await
        .expect_err("must not confirm before 24h");
    assert_eq!(early_err.status, StatusCode::FORBIDDEN);

    // RESTART AdsService from disk -> pending 24h change survives!
    drop(ads);
    let store2 = SqliteStore::open(&db_path).await.unwrap();
    let ads_restarted = start_service(
        dir.path(),
        store2.clone(),
        &device,
        ads_cfg.clone(),
        Arc::new(MockAdsClient::new(10_000, 100)),
        None, // Test NoopAdsAlertSink on restarted service too!
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;

    // Verify no-alert-channel warning is shown on overview AND still allows 24h wait!
    let ov_no_alert = ads_restarted
        .governance_overview_at(None, None, too_early)
        .await
        .unwrap();
    assert!(
        ov_no_alert
            .alert_warning
            .as_deref()
            .is_some_and(|w| w.contains("no alert could be sent"))
    );

    // At exactly T0 + 24h -> Alice confirms with fresh nonce -> Bob is now enrolled!
    let ready_at = t0 + Duration::hours(24);
    let n_ok = issue_change_nonce(
        &ads_restarted,
        ChangeNoncePurpose::ChangeApprove,
        &cand.proposal_hash_hex,
        None,
        "alice",
        ready_at,
    )
    .await;
    let confirmed = ads_restarted
        .confirm_governance_change_at(
            &chg.change_id,
            ConfirmChangeBody {
                proof: alice.sign_change_approve(&cand.proposal_hash_hex, &n_ok),
            },
            ready_at,
        )
        .await
        .expect("solo confirmation succeeds after 24h and restart");
    assert!(matches!(
        confirmed,
        ConfirmedGovernanceOutcome::KeyEnrolled { ref approver_id, .. } if approver_id == "bob"
    ));

    // Test 7-day lapse after confirmable (T + 24h + 7d = T + 8d) AND no-alert-channel warning persisted.
    // Revoke bob's key directly in test setup to return to 1 person for lapse & cancel checks.
    let bob_row = store2
        .get_fido2_credential(&bob.cred_id_b64url)
        .await
        .unwrap()
        .expect("bob credential present");
    let ready_str = ready_at.to_rfc3339_opts(SecondsFormat::Nanos, true);
    let bob_revoked_seal = ads_restarted.seal_key().seal_fields(
        &bob_row.credential_id_b64url,
        &bob_row.approver_id,
        &bob_row.aaguid,
        &bob_row.p256_pubkey_sec1_hex,
        &bob_row.created_at_utc,
        Some(&ready_str),
    );
    store2
        .revoke_fido2_credential(&bob.cred_id_b64url, &ready_str, &bob_revoked_seal)
        .await
        .unwrap();
    let t1 = ready_at + Duration::seconds(10);
    let pol_src = EMBEDDED_AUTO_POLICY_SRC.replace("2000", "2500");
    let pol_payload = GovernanceProposalPayload::PolicyReload {
        tier: PolicyTier::Auto,
        policy_src_sha256: sha256_hex(pol_src.as_bytes()),
    };
    let (_, pol_hash, _) = compute_proposal_jcs_and_hash(&pol_payload).unwrap();
    let n_lapse_start = issue_change_nonce(
        &ads_restarted,
        ChangeNoncePurpose::ChangeApprove,
        &pol_hash,
        None,
        "alice",
        t1,
    )
    .await;
    let lapse_chg = ads_restarted
        .propose_governance_change_at(
            ProposeChangeBody::PolicyReload {
                tier: PolicyTier::Auto,
                policy_src: pol_src.clone(),
                proof: alice.sign_change_approve(&pol_hash, &n_lapse_start),
            },
            t1,
        )
        .await
        .expect("propose with no alert channel");
    assert!(
        lapse_chg
            .alert_status
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("no alert could be sent")),
        "missing alert channel must still wait and record plain warning"
    );

    let lapsed_at = t1 + Duration::hours(24) + Duration::days(7);
    let n_lapsed = issue_change_nonce(
        &ads_restarted,
        ChangeNoncePurpose::ChangeApprove,
        &pol_hash,
        None,
        "alice",
        lapsed_at,
    )
    .await;
    let lapsed_err = ads_restarted
        .confirm_governance_change_at(
            &lapse_chg.change_id,
            ConfirmChangeBody {
                proof: alice.sign_change_approve(&pol_hash, &n_lapsed),
            },
            lapsed_at,
        )
        .await
        .expect_err("must lapse 7 days after confirmable time");
    assert_eq!(lapsed_err.status, StatusCode::GONE);
    assert_eq!(
        store2
            .get_governance_change(&lapse_chg.change_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        GovernanceChangeStatus::Expired
    );

    // Cancellation: enrolled key cancels Proposal A; admin password cancels Proposal B; unauth fails.
    let n_ca = issue_change_nonce(
        &ads_restarted,
        ChangeNoncePurpose::ChangeApprove,
        &pol_hash,
        None,
        "alice",
        t1 + Duration::seconds(5),
    )
    .await;
    let chg_a = ads_restarted
        .propose_governance_change_at(
            ProposeChangeBody::PolicyReload {
                tier: PolicyTier::Auto,
                policy_src: pol_src.clone(),
                proof: alice.sign_change_approve(&pol_hash, &n_ca),
            },
            t1 + Duration::seconds(5),
        )
        .await
        .unwrap();

    // Unauthenticated cancel refused.
    assert_eq!(
        ads_restarted
            .cancel_governance_change_at(
                &chg_a.change_id,
                CancelChangeBody::default(),
                false,
                t1 + Duration::seconds(6)
            )
            .await
            .expect_err("unauth cancel must fail")
            .status,
        StatusCode::UNAUTHORIZED
    );

    // Enrolled key cancels chg_a.
    let n_cancel = issue_change_nonce(
        &ads_restarted,
        ChangeNoncePurpose::ChangeCancel,
        &pol_hash,
        Some(&chg_a.change_id),
        "alice",
        t1 + Duration::seconds(7),
    )
    .await;
    let cancelled_by = ads_restarted
        .cancel_governance_change_at(
            &chg_a.change_id,
            CancelChangeBody {
                proof: Some(alice.sign_change_cancel(&chg_a.change_id, &pol_hash, &n_cancel)),
            },
            false,
            t1 + Duration::seconds(7),
        )
        .await
        .expect("enrolled key cancels");
    assert_eq!(cancelled_by, "key:alice");

    // Cancelled change CANNOT be confirmed even after 24h!
    let n_after_cancel = issue_change_nonce(
        &ads_restarted,
        ChangeNoncePurpose::ChangeApprove,
        &pol_hash,
        None,
        "alice",
        t1 + Duration::hours(25),
    )
    .await;
    assert_eq!(
        ads_restarted
            .confirm_governance_change_at(
                &chg_a.change_id,
                ConfirmChangeBody {
                    proof: alice.sign_change_approve(&pol_hash, &n_after_cancel),
                },
                t1 + Duration::hours(25),
            )
            .await
            .expect_err("cancelled change cannot confirm")
            .status,
        StatusCode::CONFLICT
    );

    // Admin password cancels chg_b.
    let n_cb = issue_change_nonce(
        &ads_restarted,
        ChangeNoncePurpose::ChangeApprove,
        &pol_hash,
        None,
        "alice",
        t1 + Duration::seconds(10),
    )
    .await;
    let chg_b = ads_restarted
        .propose_governance_change_at(
            ProposeChangeBody::PolicyReload {
                tier: PolicyTier::Auto,
                policy_src: pol_src,
                proof: alice.sign_change_approve(&pol_hash, &n_cb),
            },
            t1 + Duration::seconds(10),
        )
        .await
        .unwrap();
    let by_admin = ads_restarted
        .cancel_governance_change_at(
            &chg_b.change_id,
            CancelChangeBody::default(),
            true,
            t1 + Duration::seconds(11),
        )
        .await
        .expect("admin password cancels");
    assert_eq!(by_admin, "admin_password");
}

// ---------------------------------------------------------------------------
// 3. Lost-key 24h revoke with 2+ people + in-transaction people-count re-check
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_people_lost_key_revoke_24h_and_in_tx_people_count_recheck() {
    let dir = TempDir::new().unwrap();
    let ca = TestCa::new(40);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca.root_pem).unwrap();

    let store = SqliteStore::open(dir.path().join("icy.db")).await.unwrap();
    let device = DeviceKeyPair::generate("dev-lost");
    let alerts = Arc::new(RecordingAlertSink::default());
    let ads = start_service(
        dir.path(),
        store.clone(),
        &device,
        base_ads_config(&ca_path),
        Arc::new(MockAdsClient::new(10_000, 100)),
        Some(alerts.clone()),
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;

    let t0 = utc(1_700_300_000);
    let alice = TestHwKey::new("alice", "cred-alice-lost", 41);
    alice.seed_in_db(&store, &ads, t0).await;

    // Step A: In-transaction people-count re-check!
    // While ONLY Alice is enrolled (1 person), Alice proposes a 24h PolicyReload (loosening).
    let looser_src = EMBEDDED_AUTO_POLICY_SRC.replace("2000", "2800");
    let pol_payload = GovernanceProposalPayload::PolicyReload {
        tier: PolicyTier::Auto,
        policy_src_sha256: sha256_hex(looser_src.as_bytes()),
    };
    let (_, pol_hash, _) = compute_proposal_jcs_and_hash(&pol_payload).unwrap();
    let n_pol_1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &pol_hash,
        None,
        "alice",
        t0,
    )
    .await;
    let pol_chg = ads
        .propose_governance_change_at(
            ProposeChangeBody::PolicyReload {
                tier: PolicyTier::Auto,
                policy_src: looser_src.clone(),
                proof: alice.sign_change_approve(&pol_hash, &n_pol_1),
            },
            t0,
        )
        .await
        .expect("solo alice proposes policy loosening");
    assert_eq!(pol_chg.approval_mode, GovernanceApprovalMode::Timelock24h);

    // Before Alice confirms, Bob is enrolled so there are now 2 distinct active people!
    let bob = TestHwKey::new("bob", "cred-bob-lost", 42);
    bob.seed_in_db(&store, &ads, t0 + Duration::hours(1)).await;

    // After 24h, Alice tries to confirm her OWN solo-started loosening -> MUST FAIL inside tx
    // because 2 people are now enrolled!
    let t_24h = t0 + Duration::hours(24) + Duration::seconds(5);
    let n_pol_solo = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &pol_hash,
        None,
        "alice",
        t_24h,
    )
    .await;
    let recheck_err = ads
        .confirm_governance_change_at(
            &pol_chg.change_id,
            ConfirmChangeBody {
                proof: alice.sign_change_approve(&pol_hash, &n_pol_solo),
            },
            t_24h,
        )
        .await
        .expect_err("in-tx people re-check must refuse solo confirmation once 2nd person enrolled");
    assert_eq!(recheck_err.status, StatusCode::FORBIDDEN);
    assert!(
        recheck_err.message.contains("2 distinct people"),
        "{}",
        recheck_err.message
    );

    // Bob (the 2nd person) co-signing the exact same proposal hash SUCCEEDS!
    let n_pol_bob = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &pol_hash,
        None,
        "bob",
        t_24h + Duration::seconds(1),
    )
    .await;
    let applied_pol = ads
        .confirm_governance_change_at(
            &pol_chg.change_id,
            ConfirmChangeBody {
                proof: bob.sign_change_approve(&pol_hash, &n_pol_bob),
            },
            t_24h + Duration::seconds(1),
        )
        .await
        .expect("bob co-signs loosening");
    assert!(matches!(
        applied_pol,
        ConfirmedGovernanceOutcome::PolicyReloaded { .. }
    ));

    // Step B: Bob loses his key while 2 people are enrolled -> Alice may remove Bob's key via 24h wait!
    let t2 = t_24h + Duration::seconds(10);
    let rev_payload = GovernanceProposalPayload::KeyRevoke {
        credential_id_b64url: bob.cred_id_b64url.clone(),
        target_approver_id: "bob".to_owned(),
    };
    let (_, rev_hash, _) = compute_proposal_jcs_and_hash(&rev_payload).unwrap();
    let alerts_before = alerts.count();
    let n_rev1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_hash,
        None,
        "alice",
        t2,
    )
    .await;
    let rev_chg = ads
        .propose_governance_change_at(
            ProposeChangeBody::KeyRevoke {
                credential_id_b64url: bob.cred_id_b64url.clone(),
                use_timelock: true,
                proof: alice.sign_change_approve(&rev_hash, &n_rev1),
            },
            t2,
        )
        .await
        .expect("2-person lost-key revoke timelock allowed");
    assert_eq!(rev_chg.approval_mode, GovernanceApprovalMode::Timelock24h);
    assert_eq!(alerts.count(), alerts_before + 1);

    // Too early -> refused.
    let n_rev_early = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_hash,
        None,
        "alice",
        t2 + Duration::hours(12),
    )
    .await;
    assert_eq!(
        ads.confirm_governance_change_at(
            &rev_chg.change_id,
            ConfirmChangeBody {
                proof: alice.sign_change_approve(&rev_hash, &n_rev_early),
            },
            t2 + Duration::hours(12),
        )
        .await
        .expect_err("too early")
        .status,
        StatusCode::FORBIDDEN
    );

    // After 24h -> Alice confirms alone and Bob's lost key is revoked!
    let t3 = t2 + Duration::hours(24);
    let n_rev_ok = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_hash,
        None,
        "alice",
        t3,
    )
    .await;
    let revoked = ads
        .confirm_governance_change_at(
            &rev_chg.change_id,
            ConfirmChangeBody {
                proof: alice.sign_change_approve(&rev_hash, &n_rev_ok),
            },
            t3,
        )
        .await
        .expect("lost key revoked after 24h");
    assert!(matches!(
        revoked,
        ConfirmedGovernanceOutcome::KeyRevoked { .. }
    ));
    assert!(
        store
            .get_fido2_credential(&bob.cred_id_b64url)
            .await
            .unwrap()
            .unwrap()
            .revoked_at_utc
            .is_some()
    );
}

// ---------------------------------------------------------------------------
// 4. cvc5 tightening (1 key) vs loosening (2 people) vs unknown + unfreeze (1 key)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn policy_tightening_one_key_vs_loosening_two_people_cvc5_unknown_and_unfreeze_one_key() {
    let dir = TempDir::new().unwrap();
    let ca = TestCa::new(50);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca.root_pem).unwrap();

    let db_path = dir.path().join("icy.db");
    let store = SqliteStore::open(&db_path).await.unwrap();
    let device = DeviceKeyPair::generate("dev-pol-2p");
    // Use real default Cvc5PolicyTierVerifier (`policy_verifier: None`).
    let ads = start_service(
        dir.path(),
        store.clone(),
        &device,
        base_ads_config(&ca_path),
        Arc::new(MockAdsClient::new(10_000, 100)),
        None,
        None,
    )
    .await;

    let t0 = utc(1_700_400_000);
    let alice = TestHwKey::new("alice", "cred-alice-pol", 51);
    let bob = TestHwKey::new("bob", "cred-bob-pol", 52);
    alice.seed_in_db(&store, &ads, t0).await;
    bob.seed_in_db(&store, &ads, t0).await;

    // 4a. Freeze needs no key; unfreeze stays 1 key even with 2 people enrolled!
    ads.freeze_ads("local:test", t0).await.expect("freeze");
    assert!(store.is_ads_global_freeze().await.unwrap());
    let unf_nonce = ads
        .issue_nonce(IssueNonceBody {
            purpose: NoncePurpose::ControlUnfreeze,
            subject: "global_freeze".to_owned(),
            approver_id: "alice".to_owned(),
            policy_src_sha256: None,
        })
        .await
        .expect("unfreeze nonce");
    let unf_nonce_32: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&unf_nonce.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let (unf_ad, unf_sig) =
        alice.sign_ctap2_digest(&compute_unfreeze_signing_digest(&unf_nonce_32));
    ads.unfreeze_ads(&UnfreezeControlRequest {
        nonce_b64url: unf_nonce.nonce_b64url,
        approver_id: Some("alice".to_owned()),
        proof: ControlAuthProof::Ctap2 {
            credential_id_b64url: alice.cred_id_b64url.clone(),
            authenticator_data_b64url: unf_ad,
            signature_b64url: unf_sig,
        },
    })
    .await
    .expect("unfreeze works with 1 hardware key even when 2 people are enrolled");
    assert!(!store.is_ads_global_freeze().await.unwrap());

    // 4b. Strictly tightening policy (delta_bps <= 2000 -> <= 1500) succeeds with 1 key via cvc5!
    let tighter =
        EMBEDDED_AUTO_POLICY_SRC.replace("context.delta_bps <= 2000", "context.delta_bps <= 1500");
    let n_tight = ads
        .issue_nonce(IssueNonceBody {
            purpose: NoncePurpose::ControlPolicyReload,
            subject: "auto".to_owned(),
            approver_id: "alice".to_owned(),
            policy_src_sha256: Some(sha256_hex(tighter.as_bytes())),
        })
        .await
        .unwrap();
    let n_tight_32: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n_tight.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let tight_digest = icy_guard::compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(tighter.as_bytes()),
        &n_tight_32,
    );
    let (t_ad, t_sig) = alice.sign_ctap2_digest(&tight_digest);
    ads.reload_policy(&ReloadPolicyControlRequest {
        tier: PolicyTier::Auto,
        policy_src: tighter.clone(),
        nonce_b64url: n_tight.nonce_b64url,
        approver_id: Some("alice".to_owned()),
        proof: ControlAuthProof::Ctap2 {
            credential_id_b64url: alice.cred_id_b64url.clone(),
            authenticator_data_b64url: t_ad,
            signature_b64url: t_sig,
        },
    })
    .await
    .expect("cvc5-proven tightening succeeds with 1 key");

    // 4c. Loosening policy (delta_bps <= 1500 -> <= 2500, all fixed forbids intact) is REFUSED for 1 key!
    let looser =
        EMBEDDED_AUTO_POLICY_SRC.replace("context.delta_bps <= 2000", "context.delta_bps <= 2500");
    let n_loose = ads
        .issue_nonce(IssueNonceBody {
            purpose: NoncePurpose::ControlPolicyReload,
            subject: "auto".to_owned(),
            approver_id: "alice".to_owned(),
            policy_src_sha256: Some(sha256_hex(looser.as_bytes())),
        })
        .await
        .unwrap();
    let n_loose_32: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n_loose.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let loose_digest = icy_guard::compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(looser.as_bytes()),
        &n_loose_32,
    );
    let (l_ad, l_sig) = alice.sign_ctap2_digest(&loose_digest);
    let loose_err = ads
        .reload_policy(&ReloadPolicyControlRequest {
            tier: PolicyTier::Auto,
            policy_src: looser.clone(),
            nonce_b64url: n_loose.nonce_b64url,
            approver_id: Some("alice".to_owned()),
            proof: ControlAuthProof::Ctap2 {
                credential_id_b64url: alice.cred_id_b64url.clone(),
                authenticator_data_b64url: l_ad,
                signature_b64url: l_sig,
            },
        })
        .await
        .expect_err("loosening policy MUST be refused for 1 key");
    assert_eq!(loose_err.status, StatusCode::FORBIDDEN);
    assert_eq!(loose_err.error_code, "ICY_ADS_TWO_PEOPLE_REQUIRED");

    // 4d. If cvc5 tightening prover returns false ("can't say"), even a tightening policy is treated
    //     as loosening and refused for 1 key!
    let control_store = SqliteControlStore(store.clone());
    let seal_verifier = PasskeySealVerifier(ads.seal_key().clone());
    let fido2 = HardwareFido2Verifier;
    let fixed_verifier = SymccPolicyTierVerifier::new();
    let control_unknown = AdsControlPlane::new(
        &control_store,
        &fido2,
        &seal_verifier,
        &fixed_verifier,
        ads.policy_manager(),
    )
    .with_tightening_prover(&UnknownTighteningProver);
    let n_unk = control_unknown
        .issue_policy_reload_nonce("alice", PolicyTier::Auto, Utc::now())
        .await
        .unwrap();
    let n_unk_32: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n_unk.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let unk_digest = icy_guard::compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(tighter.as_bytes()),
        &n_unk_32,
    );
    let (u_ad, u_sig) = alice.sign_ctap2_digest(&unk_digest);
    let unk_err = control_unknown
        .reload_policy(
            &ReloadPolicyControlRequest {
                tier: PolicyTier::Auto,
                policy_src: tighter,
                nonce_b64url: n_unk.nonce_b64url,
                approver_id: Some("alice".to_owned()),
                proof: ControlAuthProof::Ctap2 {
                    credential_id_b64url: alice.cred_id_b64url.clone(),
                    authenticator_data_b64url: u_ad,
                    signature_b64url: u_sig,
                },
            },
            None,
            Utc::now(),
        )
        .await
        .expect_err("cvc5 unknown must be treated as loosening");
    assert!(matches!(unk_err, ControlError::TwoPeopleRequired(_)));

    // 4e. Policy violating a fixed safety forbid is REFUSED EVEN FOR TWO PEOPLE!
    let bad_forbid = EMBEDDED_AUTO_POLICY_SRC.replace(
        "@id(\"forbid-campaign-deletes\")\nforbid (principal, action == Action::\"postdelete_campaign\", resource);",
        "@id(\"permit-campaign-deletes\")\npermit (principal, action == Action::\"postdelete_campaign\", resource);",
    );
    let bad_payload = GovernanceProposalPayload::PolicyReload {
        tier: PolicyTier::Auto,
        policy_src_sha256: sha256_hex(bad_forbid.as_bytes()),
    };
    let (_, bad_hash, _) = compute_proposal_jcs_and_hash(&bad_payload).unwrap();
    let n_bad = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &bad_hash,
        None,
        "alice",
        t0,
    )
    .await;
    let bad_err = ads
        .propose_governance_change_at(
            ProposeChangeBody::PolicyReload {
                tier: PolicyTier::Auto,
                policy_src: bad_forbid,
                proof: alice.sign_change_approve(&bad_hash, &n_bad),
            },
            t0,
        )
        .await
        .expect_err("fixed safety forbids still apply to two people");
    assert_eq!(bad_err.status, StatusCode::BAD_REQUEST);

    // 4f. The valid loosening policy SUCCEEDS via Alice + Bob and survives restart!
    let loose_payload = GovernanceProposalPayload::PolicyReload {
        tier: PolicyTier::Auto,
        policy_src_sha256: sha256_hex(looser.as_bytes()),
    };
    let (_, loose_hash, _) = compute_proposal_jcs_and_hash(&loose_payload).unwrap();
    let n_l1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &loose_hash,
        None,
        "alice",
        t0,
    )
    .await;
    let l_chg = ads
        .propose_governance_change_at(
            ProposeChangeBody::PolicyReload {
                tier: PolicyTier::Auto,
                policy_src: looser.clone(),
                proof: alice.sign_change_approve(&loose_hash, &n_l1),
            },
            t0,
        )
        .await
        .expect("alice proposes loosening");
    let n_l2 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &loose_hash,
        None,
        "bob",
        t0 + Duration::seconds(2),
    )
    .await;
    let applied = ads
        .confirm_governance_change_at(
            &l_chg.change_id,
            ConfirmChangeBody {
                proof: bob.sign_change_approve(&loose_hash, &n_l2),
            },
            t0 + Duration::seconds(2),
        )
        .await
        .expect("bob co-signs loosening");
    assert!(matches!(
        applied,
        ConfirmedGovernanceOutcome::PolicyReloaded { .. }
    ));

    // Restart AdsPolicyManager and confirm two-person loosened policy survives with valid disk seal!
    let restarted_mgr = AdsPolicyManager::load_from_home(
        dir.path(),
        PolicyDiskSealer::from_device_key(&device),
        &fixed_verifier,
    )
    .await;
    assert_eq!(restarted_mgr.current_bundle().unwrap().auto_src, looser);
}

// ---------------------------------------------------------------------------
// 5. Sealed icy.toml baseline: clamp looser, apply tighter, refuse increases on missing/damaged
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sealed_config_clamps_looser_applies_tighter_and_refuses_increases_when_missing_or_damaged()
{
    let dir = TempDir::new().unwrap();
    let ca = TestCa::new(60);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca.root_pem).unwrap();

    let db_path = dir.path().join("icy.db");
    let device = DeviceKeyPair::generate("dev-cfg-seal");
    let base_cfg = base_ads_config(&ca_path);
    let t0 = utc(1_700_500_000);

    // 5a. First setup (0 keys): accepts icy.toml as-is and seals baseline.
    let store = SqliteStore::open(&db_path).await.unwrap();
    let ads1 = start_service(
        dir.path(),
        store.clone(),
        &device,
        base_cfg.clone(),
        Arc::new(MockAdsClient::new(10_000, 100)),
        None,
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;
    let alice = TestHwKey::new("alice", "cred-alice-cfg", 61);
    let bob = TestHwKey::new("bob", "cred-bob-cfg", 62);
    alice.seed_in_db(&store, &ads1, t0).await;
    bob.seed_in_db(&store, &ads1, t0).await;
    drop(ads1);

    // 5b. Edit icy.toml: LOOSEN max_daily_budget_cents (50000 -> 100000), add port-2, add rogue-bot,
    //     add extra AAGUID, AND TIGHTEN max_cpc_cents (300 -> 200). Restart!
    let mut edited_cfg = base_cfg.clone();
    {
        let acct = edited_cfg.accounts.get_mut("acme").unwrap();
        acct.max_daily_budget_cents = 100_000;
        acct.max_cpc_cents = 200; // tightened!
        acct.allowed_portfolio_ids.push("port-2".to_owned());
    }
    edited_cfg.agents.insert(
        "rogue-bot".to_owned(),
        AmazonAdsAgentConfig {
            group: "ppc_optimizer".to_owned(),
            account: "acme".to_owned(),
            pinned_profile_id: "123".to_owned(),
        },
    );
    edited_cfg
        .security_keys
        .as_mut()
        .unwrap()
        .allowed_aaguids
        .push(ALLOWED_AAGUID_2.to_owned());

    let mock_client = Arc::new(MockAdsClient::new(45_000, 100));
    let ads2 = start_service(
        dir.path(),
        store.clone(),
        &device,
        edited_cfg.clone(),
        mock_client.clone(),
        None,
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;

    let st2 = ads2.config_baseline_status();
    assert_eq!(st2.health, ConfigBaselineHealth::ClampedLooser);
    assert!(!st2.loosening_diffs.is_empty());
    let eff = ads2.effective_config();
    assert_eq!(eff.accounts["acme"].max_daily_budget_cents, 50_000);
    assert_eq!(eff.accounts["acme"].max_cpc_cents, 200);
    assert_eq!(
        eff.accounts["acme"].allowed_portfolio_ids,
        vec!["port-1".to_owned()]
    );
    assert!(!eff.agents.contains_key("rogue-bot"));

    // Budget $700 (70_000 cents) is DENIED by clamped $500 ceiling!
    let over_cap = ads2
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &budget_args_map("camp-1", 700.0),
        )
        .await;
    assert!(
        matches!(over_cap, GuardedWriteOutcome::Denied { .. }),
        "looser $1000 max must be clamped at $500 until accepted: {over_cap:?}"
    );

    // Unaccepted rogue-bot is DENIED!
    let rogue_call = ads2
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "rogue-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &budget_args_map("camp-1", 460.0),
        )
        .await;
    assert!(matches!(rogue_call, GuardedWriteOutcome::Denied { .. }));

    // Unaccepted port-2 is DENIED!
    mock_client.set_portfolio(Some("port-2"));
    let port2_call = ads2
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &budget_args_map("camp-1", 460.0),
        )
        .await;
    assert!(matches!(port2_call, GuardedWriteOutcome::Denied { .. }));
    mock_client.set_portfolio(Some("port-1"));

    // Accept the looser config via two people (Alice + Bob)!
    let n_c1 = issue_change_nonce(
        &ads2,
        ChangeNoncePurpose::ChangeApprove,
        &st2.candidate_proposal_hash_hex,
        None,
        "alice",
        t0,
    )
    .await;
    let cfg_chg = ads2
        .propose_governance_change_at(
            ProposeChangeBody::ConfigAccept {
                config_snapshot_sha256: st2.candidate_snapshot_sha256.clone(),
                proof: alice.sign_change_approve(&st2.candidate_proposal_hash_hex, &n_c1),
            },
            t0,
        )
        .await
        .expect("propose config accept");
    let n_c2 = issue_change_nonce(
        &ads2,
        ChangeNoncePurpose::ChangeApprove,
        &st2.candidate_proposal_hash_hex,
        None,
        "bob",
        t0 + Duration::seconds(2),
    )
    .await;
    let accepted = ads2
        .confirm_governance_change_at(
            &cfg_chg.change_id,
            ConfirmChangeBody {
                proof: bob.sign_change_approve(&st2.candidate_proposal_hash_hex, &n_c2),
            },
            t0 + Duration::seconds(2),
        )
        .await
        .expect("bob co-signs config accept");
    assert!(matches!(
        accepted,
        ConfirmedGovernanceOutcome::ConfigAccepted { .. }
    ));
    assert_eq!(
        ads2.config_baseline_status().health,
        ConfigBaselineHealth::Sealed
    );

    // Now $700 is permitted (staged since +55% > auto +20%, within accepted $1000 cap)!
    let after_accept = ads2
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &budget_args_map("camp-1", 700.0),
        )
        .await;
    assert!(
        matches!(after_accept, GuardedWriteOutcome::Staged { .. }),
        "expected Staged after accepting $1000 cap, got {after_accept:?}"
    );
    drop(ads2);

    // 5c. Pure tightening applies AT ONCE and updates sealed baseline!
    let mut tighter_cfg = edited_cfg.clone();
    tighter_cfg
        .accounts
        .get_mut("acme")
        .unwrap()
        .max_daily_budget_cents = 30_000;
    let ads3 = start_service(
        dir.path(),
        store.clone(),
        &device,
        tighter_cfg.clone(),
        Arc::new(MockAdsClient::new(10_000, 100)),
        None,
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;
    assert_eq!(
        ads3.config_baseline_status().health,
        ConfigBaselineHealth::Sealed
    );
    assert_eq!(
        ads3.effective_config().accounts["acme"].max_daily_budget_cents,
        30_000
    );
    drop(ads3);

    // Raising it back to 50_000 on next restart is now caught as loosening and held at 30_000!
    let mut back_up = tighter_cfg.clone();
    back_up
        .accounts
        .get_mut("acme")
        .unwrap()
        .max_daily_budget_cents = 50_000;
    let ads3b = start_service(
        dir.path(),
        store.clone(),
        &device,
        back_up,
        Arc::new(MockAdsClient::new(10_000, 100)),
        None,
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;
    assert_eq!(
        ads3b.config_baseline_status().health,
        ConfigBaselineHealth::ClampedLooser
    );
    assert_eq!(
        ads3b.effective_config().accounts["acme"].max_daily_budget_cents,
        30_000
    );
    drop(ads3b);

    // 5d. Missing sealed baseline while keys enrolled -> REFUSE INCREASES, ALLOW DECREASES!
    sqlx::query("DELETE FROM ads_config_baseline")
        .execute(store.pool())
        .await
        .unwrap();
    let mock4 = Arc::new(MockAdsClient::new(10_000, 100));
    let ads4 = start_service(
        dir.path(),
        store.clone(),
        &device,
        tighter_cfg.clone(),
        mock4.clone(),
        None,
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;
    let st4 = ads4.config_baseline_status();
    assert_eq!(st4.health, ConfigBaselineHealth::MissingOrDamaged);
    assert!(st4.refuse_increases);

    // Small auto-allowable budget increase ($100 -> $110) MUST BE REFUSED!
    let inc_budget = ads4
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &budget_args_map("camp-1", 110.0),
        )
        .await;
    assert!(
        matches!(
            inc_budget,
            GuardedWriteOutcome::Denied {
                error_code: Some(ref code),
                ..
            } if code == "ICY_ADS_CONFIG_BASELINE_REQUIRED"
        ),
        "budget increase must be refused when baseline missing: {inc_budget:?}"
    );

    // Small auto-allowable bid increase ($1.00 -> $1.05) MUST BE REFUSED!
    let inc_bid = ads4
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_target_bid",
            &bid_args_map("tgt-1", 1.05),
        )
        .await;
    assert!(
        matches!(
            inc_bid,
            GuardedWriteOutcome::Denied {
                error_code: Some(ref code),
                ..
            } if code == "ICY_ADS_CONFIG_BASELINE_REQUIRED"
        ),
        "bid increase must be refused when baseline missing: {inc_bid:?}"
    );
    assert_eq!(mock4.writes_sent(), 0);

    // Budget DECREASE ($100 -> $90) and bid DECREASE ($1.00 -> $0.90) STILL WORK!
    let dec_budget = ads4
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &budget_args_map("camp-1", 90.0),
        )
        .await;
    assert!(
        matches!(dec_budget, GuardedWriteOutcome::AutoExecuted { .. }),
        "budget decrease must still succeed when baseline missing: {dec_budget:?}"
    );
    let dec_bid = ads4
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_target_bid",
            &bid_args_map("tgt-2", 0.90),
        )
        .await;
    assert!(
        matches!(dec_bid, GuardedWriteOutcome::AutoExecuted { .. }),
        "bid decrease must still succeed when baseline missing: {dec_bid:?}"
    );
    assert_eq!(mock4.writes_sent(), 2);

    // Accept baseline via Alice + Bob -> increases work again!
    let n_r1 = issue_change_nonce(
        &ads4,
        ChangeNoncePurpose::ChangeApprove,
        &st4.candidate_proposal_hash_hex,
        None,
        "alice",
        t0 + Duration::seconds(20),
    )
    .await;
    let rec_chg = ads4
        .propose_governance_change_at(
            ProposeChangeBody::ConfigAccept {
                config_snapshot_sha256: st4.candidate_snapshot_sha256.clone(),
                proof: alice.sign_change_approve(&st4.candidate_proposal_hash_hex, &n_r1),
            },
            t0 + Duration::seconds(20),
        )
        .await
        .unwrap();
    let n_r2 = issue_change_nonce(
        &ads4,
        ChangeNoncePurpose::ChangeApprove,
        &st4.candidate_proposal_hash_hex,
        None,
        "bob",
        t0 + Duration::seconds(21),
    )
    .await;
    ads4.confirm_governance_change_at(
        &rec_chg.change_id,
        ConfirmChangeBody {
            proof: bob.sign_change_approve(&st4.candidate_proposal_hash_hex, &n_r2),
        },
        t0 + Duration::seconds(21),
    )
    .await
    .expect("recover missing baseline");

    let inc_now_ok = ads4
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &budget_args_map("camp-1", 110.0),
        )
        .await;
    assert!(matches!(
        inc_now_ok,
        GuardedWriteOutcome::AutoExecuted { .. }
    ));
    drop(ads4);

    // 5e. Damaged sealed baseline (tampered HMAC seal in SQLite) -> refuses increases!
    sqlx::query("UPDATE ads_config_baseline SET seal = ?1 WHERE id = 1")
        .bind(hex::encode([0xFF; 32]))
        .execute(store.pool())
        .await
        .unwrap();
    let ads5 = start_service(
        dir.path(),
        store.clone(),
        &device,
        tighter_cfg,
        Arc::new(MockAdsClient::new(10_000, 100)),
        None,
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;
    assert_eq!(
        ads5.config_baseline_status().health,
        ConfigBaselineHealth::MissingOrDamaged
    );
    assert!(ads5.config_baseline_status().refuse_increases);
    let inc_damaged = ads5
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &budget_args_map("camp-1", 110.0),
        )
        .await;
    assert!(matches!(inc_damaged, GuardedWriteOutcome::Denied { .. }));
}

// ---------------------------------------------------------------------------
// 6. Item H: TCP Host header enforcement on `/ads` and ALL `/v1/ads/*` routes
// ---------------------------------------------------------------------------

async fn send_raw_http_tcp(addr: std::net::SocketAddr, raw_request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect tcp");
    stream
        .write_all(raw_request.as_bytes())
        .await
        .expect("write req");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read resp");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

fn toml_path(path: &Path) -> String {
    toml::Value::String(path.to_str().expect("utf8 path").to_owned()).to_string()
}

#[tokio::test]
async fn tcp_host_check_enforces_loopback_with_bound_port_on_ads_page_and_all_ads_routes() {
    let dir = TempDir::new().unwrap();
    let ca = TestCa::new(70);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca.root_pem).unwrap();
    let ctx_path = dir.path().join("ads-context.json");
    std::fs::write(
        &ctx_path,
        json!({ "as_of": Utc::now().to_rfc3339(), "profiles": {} }).to_string(),
    )
    .unwrap();

    // Minimal local loopback fake LwA + fake MCP servers so Gateway::start succeeds offline.
    let lwa_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lwa_addr = lwa_listener.local_addr().unwrap();
    let lwa_app = axum::Router::new().route(
        "/auth/o2/token",
        axum::routing::post(|| async {
            axum::Json(json!({
                "access_token": "fake-access-token",
                "token_type": "bearer",
                "expires_in": 3600
            }))
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(lwa_listener, lwa_app).await;
    });

    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    let mcp_app = axum::Router::new().route(
        "/mcp",
        axum::routing::post(|axum::Json(req): axum::Json<Value>| async move {
            let id = req.get("id").cloned().unwrap_or(json!(1));
            axum::Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": [] }
            }))
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(mcp_listener, mcp_app).await;
    });

    let toml_str = format!(
        r#"
version = 1

[upstreams.amazon_ads_acme]
transport = "http"
url = "http://{mcp_addr}/mcp"

[amazon_ads]
context_file = {ctx}
context_max_age_secs = 3600
stage_ttl_secs = 86400

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "123"
advertiser_account_id = "{acct}"
client_id_env = "AMZ_HOST_CID"
client_secret_env = "AMZ_HOST_CS"
refresh_token_env = "AMZ_HOST_RT"
allowed_portfolio_ids = ["port-1"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300

[amazon_ads.agents.ppc-bot]
group = "ppc_optimizer"
account = "acme"
pinned_profile_id = "123"
"#,
        mcp_addr = mcp_addr,
        ctx = toml_path(&ctx_path),
        acct = ADVERTISER_ACCOUNT_ID,
    );

    let bundle = compile_and_verify(&toml_str, None)
        .await
        .expect("compile config");
    let ads_cfg = bundle.config.amazon_ads.clone().expect("amazon_ads config");
    let env_lookup = Arc::new(MapEnvLookup::from_pairs([
        ("AMZ_HOST_CID", "fake-cid"),
        ("AMZ_HOST_CS", "fake-cs"),
        ("AMZ_HOST_RT", "fake-rt"),
    ]));
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(
            &ads_cfg,
            &format!("http://{lwa_addr}/auth/o2/token"),
            env_lookup,
            StdDuration::from_secs(5),
        )
        .expect("lwa token manager"),
    );
    let store = SqliteStore::open(dir.path().join("icy.db")).await.unwrap();
    let device = DeviceKeyPair::generate("dev-host-h");
    let options = GatewayOptions::new(device).with_ads_options(AdsGatewayOptions {
        home_dir: Some(dir.path().to_path_buf()),
        lwa_token_manager: Some(token_mgr),
        ads_client: Some(Arc::new(MockAdsClient::new(10_000, 100))),
        retail_context: Some(Arc::new(MockRetailContext)),
        policy_verifier: Some(Arc::new(AlwaysAllowFixedVerifier)),
        security_key_trust: Some(
            SecurityKeyTrustConfig::from_pem_and_aaguids(
                ca.root_pem.as_bytes(),
                &[ALLOWED_AAGUID_1.to_owned()],
            )
            .unwrap(),
        ),
        ..AdsGatewayOptions::default()
    });
    let (gateway, mut runtime) = Gateway::start(bundle, store, options)
        .await
        .expect("start gateway");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    let wrong_port = if port == 65535 { port - 1 } else { port + 1 };

    #[cfg(unix)]
    let sock_path = dir.path().join("icy-ads-test.sock");
    let server_cfg =
        ServerConfig::for_gateway(&gateway).with_admin_token(Some(TEST_ADMIN_TOKEN.to_owned()));
    #[cfg(unix)]
    let server_cfg = server_cfg.with_unix_socket_path(Some(sock_path.clone()));
    let (tx, rx) = oneshot::channel();
    let gw_clone = Arc::clone(&gateway);
    let server_task = tokio::spawn(async move {
        let _ = serve_on_listener(listener, gw_clone, server_cfg, async move {
            let _ = rx.await;
        })
        .await;
        runtime.shutdown().await;
    });
    tokio::time::sleep(StdDuration::from_millis(40)).await;

    // 1. Forbidden Host headers MUST return 403 Forbidden on /ads AND on every /v1/ads/* route!
    let bad_hosts = vec![
        format!("evil.example:{port}"),
        format!("localhost.evil.example:{port}"),
        format!("evil.localhost:{port}"),
        format!("127.0.0.2:{port}"),
        format!("0.0.0.0:{port}"),
        format!("2130706433:{port}"),
        format!("localhost:{wrong_port}"),
        format!("127.0.0.1:{wrong_port}"),
        format!("[::1]:{wrong_port}"),
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "[::1]".to_owned(),
    ];

    for (method, path) in [
        ("GET", "/ads"),
        ("GET", "/v1/ads/stages"),
        ("GET", "/v1/ads/keys"),
        ("GET", "/v1/ads/changes"),
        ("GET", "/v1/ads/stages/fake-id/status"),
        ("POST", "/v1/ads/control/freeze"),
    ] {
        for bad_host in &bad_hosts {
            let req = format!(
                "{method} {path} HTTP/1.1\r\nHost: {bad_host}\r\nAuthorization: Bearer {TEST_ADMIN_TOKEN}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let (status, body) = send_raw_http_tcp(addr, &req).await;
            assert_eq!(
                status, 403,
                "expected 403 for {method} {path} Host='{bad_host}', got {status}: {body}"
            );
            assert!(
                body.contains("ICY_ADS_FORBIDDEN_HOST"),
                "expected ICY_ADS_FORBIDDEN_HOST for {method} {path} Host='{bad_host}': {body}"
            );
        }

        // Duplicate Host header (smuggling) -> 403.
        let dup_req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nHost: evil.example:{port}\r\nAuthorization: Bearer {TEST_ADMIN_TOKEN}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (dup_status, _) = send_raw_http_tcp(addr, &dup_req).await;
        assert_eq!(dup_status, 403, "duplicate Host must fail on {path}");

        // Absolute-form URI with evil authority even when Host header is localhost:<port> -> 403!
        let abs_req = format!(
            "{method} http://evil.example:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {TEST_ADMIN_TOKEN}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (abs_status, abs_body) = send_raw_http_tcp(addr, &abs_req).await;
        assert_eq!(
            abs_status, 403,
            "mismatched absolute-form URI authority must fail on {path}: {abs_body}"
        );
        assert!(
            abs_body.contains("ICY_ADS_FORBIDDEN_HOST"),
            "expected ICY_ADS_FORBIDDEN_HOST on absolute-form URI {path}: {abs_body}"
        );
    }

    // 2. Valid Host headers (localhost:<port>, 127.0.0.1:<port>, [::1]:<port>) succeed!
    let (s_page, page_resp) = send_raw_http_tcp(
        addr,
        &format!("GET /ads HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(s_page, 200, "{page_resp}");

    let (s_redir_v4, v4_resp) = send_raw_http_tcp(
        addr,
        &format!("GET /ads HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(s_redir_v4, 307, "{v4_resp}");
    assert!(
        v4_resp
            .to_ascii_lowercase()
            .contains(&format!("location: http://localhost:{port}/ads")),
        "{v4_resp}"
    );

    let (s_redir_v6, v6_resp) = send_raw_http_tcp(
        addr,
        &format!("GET /ads HTTP/1.1\r\nHost: [::1]:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(s_redir_v6, 307, "{v6_resp}");

    for ok_host in [
        format!("localhost:{port}"),
        format!("127.0.0.1:{port}"),
        format!("[::1]:{port}"),
    ] {
        let (s_api, api_resp) = send_raw_http_tcp(
            addr,
            &format!(
                "GET /v1/ads/changes HTTP/1.1\r\nHost: {ok_host}\r\nAuthorization: Bearer {TEST_ADMIN_TOKEN}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(
            s_api, 200,
            "expected 200 for valid Host='{ok_host}': {api_resp}"
        );
        assert!(
            api_resp.contains("\"active_people_count\":0")
                && api_resp.contains("\"alert_warning\"")
                && api_resp.contains("\"config_baseline\""),
            "expected governance overview JSON fields: {api_resp}"
        );
    }

    // 2b. HTTP roundtrip on governance routes over valid localhost:<port>:
    //     First key enrols via admin password; second key direct enrol fails HTTP 403;
    //     candidate attestation -> propose (solo 24h) -> GET /v1/ads/changes/{id} -> cancel via HTTP.
    let http = reqwest::Client::new();
    let base = format!("http://localhost:{port}");
    let auth = format!("Bearer {TEST_ADMIN_TOKEN}");
    let origin = format!("http://localhost:{port}");

    let start_resp: Value = http
        .post(format!("{base}/v1/ads/keys/enroll/start"))
        .header("Authorization", &auth)
        .json(&json!({ "approver_id": "alice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reg_id = start_resp["registration_id"].as_str().unwrap().to_owned();
    let challenge_b64 = start_resp["creation_options"]["publicKey"]["challenge"]
        .as_str()
        .unwrap();
    let challenge = URL_SAFE_NO_PAD.decode(challenge_b64).unwrap();
    let aaguid_uuid = Uuid::parse_str(ALLOWED_AAGUID_1).unwrap();
    let alice_key = TestHwKey::new("alice", "cred-http-alice", 101);
    let reg_cred = alice_key.make_attested_reg(&challenge, &origin, &ca, aaguid_uuid);
    let finish_status = http
        .post(format!("{base}/v1/ads/keys/enroll/finish"))
        .header("Authorization", &auth)
        .json(&json!({ "registration_id": reg_id, "credential": reg_cred }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(finish_status, StatusCode::OK);

    // Second key direct enrol via admin password MUST fail 403 over HTTP!
    let direct_second = http
        .post(format!("{base}/v1/ads/keys/enroll/start"))
        .header("Authorization", &auth)
        .json(&json!({ "approver_id": "bob" }))
        .send()
        .await
        .unwrap();
    assert_eq!(direct_second.status(), StatusCode::FORBIDDEN);

    // Candidate attest -> nonce -> propose -> GET by id -> cancel via admin password over HTTP!
    let cand_start: Value = http
        .post(format!("{base}/v1/ads/changes/key-enroll/attest/start"))
        .header("Authorization", &auth)
        .json(&json!({ "approver_id": "bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cand_reg_id = cand_start["registration_id"].as_str().unwrap().to_owned();
    let cand_chal = URL_SAFE_NO_PAD
        .decode(
            cand_start["creation_options"]["publicKey"]["challenge"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let bob_key = TestHwKey::new("bob", "cred-http-bob", 102);
    let bob_reg = bob_key.make_attested_reg(&cand_chal, &origin, &ca, aaguid_uuid);
    let cand_finish: Value = http
        .post(format!("{base}/v1/ads/changes/key-enroll/attest/finish"))
        .header("Authorization", &auth)
        .json(&json!({ "registration_id": cand_reg_id, "credential": bob_reg }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cand_id = cand_finish["candidate_id"].as_str().unwrap().to_owned();
    let prop_hash = cand_finish["proposal_hash_hex"]
        .as_str()
        .unwrap()
        .to_owned();

    let nonce_resp: Value = http
        .post(format!("{base}/v1/ads/changes/nonces"))
        .header("Authorization", &auth)
        .json(&json!({
            "purpose": "change_approve",
            "proposal_hash_hex": prop_hash,
            "approver_id": "alice",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let nonce_b64 = nonce_resp["nonce_b64url"].as_str().unwrap().to_owned();
    let proof = alice_key.sign_change_approve(&prop_hash, &nonce_b64);

    let prop_resp = http
        .post(format!("{base}/v1/ads/changes"))
        .header("Authorization", &auth)
        .json(&json!({
            "kind": "key_enroll",
            "candidate_id": cand_id,
            "proof": proof,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop_val: Value = prop_resp.json().await.unwrap();
    let change_id = prop_val["change_id"].as_str().unwrap().to_owned();
    assert_eq!(prop_val["approval_mode"], "timelock_24h");
    assert!(
        prop_val["alert_status"]["warning"]
            .as_str()
            .unwrap_or("")
            .contains("No alert channel"),
        "expected plain no-alert warning: {prop_val}"
    );
    assert_eq!(prop_val["alert_status"]["delivered_channels"], json!([]));

    let get_resp: Value = http
        .get(format!("{base}/v1/ads/changes/{change_id}"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(get_resp["status"], "PENDING");

    let cancel_resp = http
        .post(format!("{base}/v1/ads/changes/{change_id}/cancel"))
        .header("Authorization", &auth)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);
    let cancel_val: Value = cancel_resp.json().await.unwrap();
    assert_eq!(cancel_val["status"], "CANCELLED");

    // 3. Unix domain socket request (not TCP) with `Host: localhost` (no TCP port) is NOT blocked!
    #[cfg(unix)]
    {
        use tokio::net::UnixStream;

        for _ in 0..40 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        assert!(sock_path.exists(), "dual UDS socket must be bound");

        let mut ustream = UnixStream::connect(&sock_path).await.unwrap();
        let req = format!(
            "GET /v1/ads/changes HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TEST_ADMIN_TOKEN}\r\nConnection: close\r\n\r\n"
        );
        ustream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        ustream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "UDS request with Host: localhost should not be blocked by TCP bound-port check: {text}"
        );
    }

    let _ = tx.send(());
    let _ = server_task.await;
}

#[tokio::test]
async fn review_governance_proof_before_cvc5_refuses_zero_keys_and_prevalidates_config() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingPolicyVerifier {
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl PolicyTierVerifier for CountingPolicyVerifier {
        async fn verify_candidate_policy(
            &self,
            _tier: PolicyTier,
            candidate_src: &str,
        ) -> Result<String, PolicyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(sha256_hex(candidate_src.as_bytes()))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new(0x55);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca.root_pem).unwrap();
    let cfg = base_ads_config(&ca_path);

    let store = SqliteStore::open_in_memory().await.unwrap();
    let device = DeviceKeyPair::generate("dev-f07-gov");
    let verifier_calls = Arc::new(AtomicUsize::new(0));
    let counting_verifier = Arc::new(CountingPolicyVerifier {
        calls: Arc::clone(&verifier_calls),
    });

    let ads = start_service(
        dir.path(),
        store.clone(),
        &device,
        cfg.clone(),
        Arc::new(MockAdsClient::new(10_000, 100)),
        Some(Arc::new(RecordingAlertSink::default())),
        Some(counting_verifier),
    )
    .await;

    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let alice = TestHwKey::new("alice", "cred-f07-alice", 51);
    alice.seed_in_db(&store, &ads, t0).await;

    // 1. Proposing PolicyReload with a bogus nonce/proof MUST NOT invoke cvc5 / PolicyTierVerifier!
    verifier_calls.store(0, Ordering::SeqCst);
    let bogus_err = ads
        .propose_governance_change_at(
            ProposeChangeBody::PolicyReload {
                tier: PolicyTier::Auto,
                policy_src: EMBEDDED_AUTO_POLICY_SRC.to_owned(),
                proof: ChangeAuthProof::Ctap2 {
                    credential_id_b64url: alice.cred_id_b64url.clone(),
                    authenticator_data_b64url: URL_SAFE_NO_PAD.encode([0u8; 37]),
                    signature_b64url: URL_SAFE_NO_PAD.encode([0u8; 64]),
                    nonce_b64url: URL_SAFE_NO_PAD.encode([0xAA; 32]),
                },
            },
            t0,
        )
        .await
        .expect_err("bogus proof must fail");
    assert_eq!(bogus_err.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        verifier_calls.load(Ordering::SeqCst),
        0,
        "invalid proof on PolicyReload proposal must NEVER invoke policy verifier / cvc5"
    );

    // 2. Revoking the sole remaining active hardware key MUST be refused (cannot drop to 0 keys).
    let revoke_sole = GovernanceProposalPayload::KeyRevoke {
        credential_id_b64url: alice.cred_id_b64url.clone(),
        target_approver_id: "alice".to_owned(),
    };
    let (_, rev_sole_hash, _) = compute_proposal_jcs_and_hash(&revoke_sole).unwrap();
    let n_sole = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_sole_hash,
        None,
        "alice",
        t0,
    )
    .await;
    let sole_err = ads
        .propose_governance_change_at(
            ProposeChangeBody::KeyRevoke {
                credential_id_b64url: alice.cred_id_b64url.clone(),
                use_timelock: false,
                proof: alice.sign_change_approve(&rev_sole_hash, &n_sole),
            },
            t0,
        )
        .await
        .expect_err("must refuse proposing revocation of sole remaining hardware key");
    assert!(
        matches!(
            sole_err.status,
            StatusCode::FORBIDDEN | StatusCode::CONFLICT
        ),
        "unexpected status: {sole_err:?}"
    );

    // Also test the race: 2 keys exist (alice + bob), both revocations are proposed concurrently;
    // confirming bob's revocation succeeds (leaving 1 key: alice), then confirming alice's
    // revocation MUST be refused inside BEGIN IMMEDIATE so active keys never reach 0!
    let bob = TestHwKey::new("bob", "cred-f07-bob", 52);
    bob.seed_in_db(&store, &ads, t0).await;

    let rev_bob = GovernanceProposalPayload::KeyRevoke {
        credential_id_b64url: bob.cred_id_b64url.clone(),
        target_approver_id: "bob".to_owned(),
    };
    let (_, rev_bob_hash, _) = compute_proposal_jcs_and_hash(&rev_bob).unwrap();
    let nb1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_bob_hash,
        None,
        "alice",
        t0,
    )
    .await;
    let chg_bob = ads
        .propose_governance_change_at(
            ProposeChangeBody::KeyRevoke {
                credential_id_b64url: bob.cred_id_b64url.clone(),
                use_timelock: false,
                proof: alice.sign_change_approve(&rev_bob_hash, &nb1),
            },
            t0,
        )
        .await
        .expect("propose bob revoke while 2 keys exist");

    let na1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_sole_hash,
        None,
        "alice",
        t0,
    )
    .await;
    let chg_alice = ads
        .propose_governance_change_at(
            ProposeChangeBody::KeyRevoke {
                credential_id_b64url: alice.cred_id_b64url.clone(),
                use_timelock: true,
                proof: alice.sign_change_approve(&rev_sole_hash, &na1),
            },
            t0,
        )
        .await
        .expect("propose alice revoke while 2 keys exist");

    // Bob co-signs his own revocation -> 1 key left (alice).
    let nb2 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_bob_hash,
        None,
        "bob",
        t0 + Duration::seconds(5),
    )
    .await;
    ads.confirm_governance_change_at(
        &chg_bob.change_id,
        ConfirmChangeBody {
            proof: bob.sign_change_approve(&rev_bob_hash, &nb2),
        },
        t0 + Duration::seconds(5),
    )
    .await
    .expect("bob revoked cleanly leaving alice");

    // 24h later, Alice tries to confirm revoking herself (the last remaining key) -> MUST FAIL!
    let t_24h = t0 + Duration::hours(24) + Duration::seconds(10);
    let na2 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_sole_hash,
        None,
        "alice",
        t_24h,
    )
    .await;
    let last_err = ads
        .confirm_governance_change_at(
            &chg_alice.change_id,
            ConfirmChangeBody {
                proof: alice.sign_change_approve(&rev_sole_hash, &na2),
            },
            t_24h,
        )
        .await
        .expect_err("confirming revocation of last remaining active key MUST be refused");
    assert_eq!(last_err.status, StatusCode::FORBIDDEN);
    assert_eq!(store.count_active_fido2_credentials().await.unwrap(), 1);

    // 3. ConfigAccept with an invalid/unreadable attestation CA PEM MUST fail BEFORE committing
    //    ads_config_baseline or marking the governance change APPLIED!
    drop(ads);
    let bad_ca_path = dir.path().join("corrupt-ca.pem");
    std::fs::write(&bad_ca_path, b"NOT A VALID PEM CERTIFICATE").unwrap();
    let mut bad_cfg = cfg.clone();
    bad_cfg.security_keys.as_mut().unwrap().attestation_ca_file = bad_ca_path;
    let ads_bad = start_service(
        dir.path(),
        store.clone(),
        &device,
        bad_cfg,
        Arc::new(MockAdsClient::new(10_000, 100)),
        Some(Arc::new(RecordingAlertSink::default())),
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;
    let st_bad = ads_bad.config_baseline_status();
    let n_cfg1 = issue_change_nonce(
        &ads_bad,
        ChangeNoncePurpose::ChangeApprove,
        &st_bad.candidate_proposal_hash_hex,
        None,
        "alice",
        t_24h,
    )
    .await;
    let chg_cfg = ads_bad
        .propose_governance_change_at(
            ProposeChangeBody::ConfigAccept {
                config_snapshot_sha256: st_bad.candidate_snapshot_sha256.clone(),
                proof: alice.sign_change_approve(&st_bad.candidate_proposal_hash_hex, &n_cfg1),
            },
            t_24h,
        )
        .await
        .expect("propose config accept");

    let t_48h = t_24h + Duration::hours(24) + Duration::seconds(10);
    let n_cfg2 = issue_change_nonce(
        &ads_bad,
        ChangeNoncePurpose::ChangeApprove,
        &st_bad.candidate_proposal_hash_hex,
        None,
        "alice",
        t_48h,
    )
    .await;
    let bad_cfg_err = ads_bad
        .confirm_governance_change_at(
            &chg_cfg.change_id,
            ConfirmChangeBody {
                proof: alice.sign_change_approve(&st_bad.candidate_proposal_hash_hex, &n_cfg2),
            },
            t_48h,
        )
        .await
        .expect_err("ConfigAccept with corrupt CA PEM must fail before committing baseline");
    assert!(
        bad_cfg_err.status.is_client_error(),
        "expected 4xx validation error, got {bad_cfg_err:?}"
    );
    let row_after = store
        .get_governance_change(&chg_cfg.change_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row_after.status,
        GovernanceChangeStatus::Pending,
        "failed ConfigAccept validation MUST leave governance change PENDING, never APPLIED"
    );
}

#[tokio::test]
async fn f13_removed_key_with_cleared_revoked_at_and_dropped_triggers_is_refused_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new(0x61);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca.root_pem).unwrap();
    let cfg = base_ads_config(&ca_path);

    let store = SqliteStore::open_in_memory().await.unwrap();
    let device = DeviceKeyPair::generate("dev-f13");
    let client = Arc::new(MockAdsClient::new(10_000, 100));
    let ads = start_service(
        dir.path(),
        store.clone(),
        &device,
        cfg,
        Arc::clone(&client) as Arc<dyn AmazonAdsClient>,
        Some(Arc::new(RecordingAlertSink::default())),
        Some(Arc::new(AlwaysAllowFixedVerifier)),
    )
    .await;

    let now = Utc::now();
    let alice = TestHwKey::new("alice", "cred-f13-alice", 61);
    let bob = TestHwKey::new("bob", "cred-f13-bob", 62);
    let carol = TestHwKey::new("carol", "cred-f13-carol", 63);
    alice.seed_in_db(&store, &ads, now).await;
    bob.seed_in_db(&store, &ads, now).await;
    carol.seed_in_db(&store, &ads, now).await;

    // Confirm sign_count is NOT part of the seal: advancing Alice's counter leaves her seal valid.
    let alice_seal_before = store
        .get_fido2_credential(&alice.cred_id_b64url)
        .await
        .unwrap()
        .unwrap()
        .seal;
    assert!(
        store
            .advance_fido2_sign_count(&alice.cred_id_b64url, 1)
            .await
            .unwrap()
    );
    *alice.counter.lock().unwrap() = 1;
    let alice_after_counter = store
        .get_fido2_credential(&alice.cred_id_b64url)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice_after_counter.sign_count, 1);
    assert_eq!(alice_after_counter.seal, alice_seal_before);
    assert!(
        ads.seal_key().verify_record(&alice_after_counter),
        "advancing sign_count must not invalidate the credential seal"
    );

    // 1. Remove Bob's key cleanly via real two-person governance (Alice proposes, Carol confirms).
    let revoke_bob = GovernanceProposalPayload::KeyRevoke {
        credential_id_b64url: bob.cred_id_b64url.clone(),
        target_approver_id: "bob".to_owned(),
    };
    let (_, rev_bob_hash, _) = compute_proposal_jcs_and_hash(&revoke_bob).unwrap();
    let n_rev_1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_bob_hash,
        None,
        "alice",
        now,
    )
    .await;
    let rev_chg = ads
        .propose_governance_change_at(
            ProposeChangeBody::KeyRevoke {
                credential_id_b64url: bob.cred_id_b64url.clone(),
                use_timelock: false,
                proof: alice.sign_change_approve(&rev_bob_hash, &n_rev_1),
            },
            now,
        )
        .await
        .expect("propose bob revocation");
    let n_rev_2 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_bob_hash,
        Some(&rev_chg.change_id),
        "carol",
        now,
    )
    .await;
    let rev_done = ads
        .confirm_governance_change_at(
            &rev_chg.change_id,
            ConfirmChangeBody {
                proof: carol.sign_change_approve(&rev_bob_hash, &n_rev_2),
            },
            now,
        )
        .await
        .expect("confirm bob revocation");
    assert!(matches!(
        rev_done,
        ConfirmedGovernanceOutcome::KeyRevoked { .. }
    ));

    // Legitimately revoked key row stays readable & seal-valid for historical key listing/export.
    let bob_revoked_row = store
        .get_fido2_credential(&bob.cred_id_b64url)
        .await
        .unwrap()
        .expect("bob row retained");
    assert!(bob_revoked_row.revoked_at_utc.is_some());
    assert_eq!(ads.list_enrolled_keys().await.expect("list keys").len(), 3);

    // Stage a budget increase (+50%: $100 -> $150) and create a pending key-change proposal
    // BEFORE tampering so we can test both proposing and confirming key changes.
    let staged = ads
        .handle_guarded_write(
            Uuid::now_v7(),
            "sess-f13",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &budget_args_map("camp-1", 150.0),
        )
        .await;
    let stage_id = match staged {
        GuardedWriteOutcome::Staged { stage_id, .. } => stage_id.to_string(),
        other => panic!("expected staged budget increase, got {other:?}"),
    };
    let stage_row = store
        .get_stage_outbox(&stage_id)
        .await
        .unwrap()
        .expect("stage row");
    let challenge_32: [u8; 32] = hex::decode(&stage_row.challenge_sha256)
        .unwrap()
        .try_into()
        .unwrap();

    // Alice proposes revoking Carol (pending second person confirmation).
    let revoke_carol = GovernanceProposalPayload::KeyRevoke {
        credential_id_b64url: carol.cred_id_b64url.clone(),
        target_approver_id: "carol".to_owned(),
    };
    let (_, rev_carol_hash, _) = compute_proposal_jcs_and_hash(&revoke_carol).unwrap();
    let n_carol_1 = issue_change_nonce(
        &ads,
        ChangeNoncePurpose::ChangeApprove,
        &rev_carol_hash,
        None,
        "alice",
        now,
    )
    .await;
    let pending_key_change = ads
        .propose_governance_change_at(
            ProposeChangeBody::KeyRevoke {
                credential_id_b64url: carol.cred_id_b64url.clone(),
                use_timelock: false,
                proof: alice.sign_change_approve(&rev_carol_hash, &n_carol_1),
            },
            now,
        )
        .await
        .expect("propose carol revocation");

    // Freeze Ads before the DB attack so we can test unfreezing with the resurrected key.
    ads.freeze_ads("test:f13", now).await.expect("freeze ads");
    assert!(store.get_ads_runtime_freeze().await.unwrap().global_freeze);

    // 2. Attack: drop all triggers on fido2_credentials and clear Bob's revoked_at_utc directly.
    for trigger in [
        "trg_fido2_credentials_immutable_key",
        "trg_fido2_credentials_no_unrevoke",
        "trg_fido2_credentials_monotonic_count",
        "trg_fido2_credentials_no_delete",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP TRIGGER IF EXISTS {trigger}"
        )))
        .execute(store.pool())
        .await
        .expect("drop trigger");
    }
    sqlx::query(
        "UPDATE fido2_credentials SET revoked_at_utc = NULL WHERE credential_id_b64url = ?1",
    )
    .bind(&bob.cred_id_b64url)
    .execute(store.pool())
    .await
    .expect("clear revoked_at_utc directly");
    assert!(
        store
            .get_fido2_credential(&bob.cred_id_b64url)
            .await
            .unwrap()
            .unwrap()
            .revoked_at_utc
            .is_none()
    );

    // 3a. APPROVING a staged item with Bob's resurrected key MUST be refused (nonce + direct proof).
    assert!(
        ads.issue_nonce(IssueNonceBody {
            purpose: NoncePurpose::StageApprove,
            subject: stage_id.clone(),
            approver_id: "bob".to_owned(),
            policy_src_sha256: None,
        })
        .await
        .is_err(),
        "removed key with cleared revoked_at_utc must not be issued an approval nonce"
    );
    let injected_stage_nonce = [0x71u8; 32];
    let injected_stage_nonce_b64 = URL_SAFE_NO_PAD.encode(injected_stage_nonce);
    store
        .insert_issued_nonce(&IssuedNonceRecord {
            nonce_b64url: injected_stage_nonce_b64.clone(),
            purpose: NoncePurpose::StageApprove,
            subject: stage_id.clone(),
            approver_id: "bob".to_owned(),
            created_at_utc: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at_utc: (now + Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true),
            used_at_utc: None,
        })
        .await
        .expect("inject stage nonce");
    let stage_digest = compute_approval_signing_digest(&challenge_32, &injected_stage_nonce);
    let (stage_ad, stage_sig) = bob.sign_ctap2_digest(&stage_digest);
    assert!(
        ads.approve_stage(
            &stage_id,
            ApproveStageBody::Ctap2 {
                approver_id: Some("bob".to_owned()),
                credential_id_b64url: bob.cred_id_b64url.clone(),
                authenticator_data_b64url: stage_ad,
                signature_b64url: stage_sig,
                nonce_b64url: injected_stage_nonce_b64,
            },
        )
        .await
        .is_err(),
        "removed key with cleared revoked_at_utc must be refused when approving a stage item"
    );
    assert_eq!(*client.writes_sent.lock().unwrap(), 0);
    assert_eq!(
        store
            .get_stage_outbox(&stage_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Pending
    );

    // 3b. UNFREEZING with Bob's resurrected key MUST be refused (nonce + direct proof).
    assert!(
        ads.issue_nonce(IssueNonceBody {
            purpose: NoncePurpose::ControlUnfreeze,
            subject: "global_freeze".to_owned(),
            approver_id: "bob".to_owned(),
            policy_src_sha256: None,
        })
        .await
        .is_err(),
        "removed key with cleared revoked_at_utc must not be issued an unfreeze nonce"
    );
    let injected_unfreeze_nonce = [0x72u8; 32];
    let injected_unfreeze_nonce_b64 = URL_SAFE_NO_PAD.encode(injected_unfreeze_nonce);
    store
        .insert_issued_nonce(&IssuedNonceRecord {
            nonce_b64url: injected_unfreeze_nonce_b64.clone(),
            purpose: NoncePurpose::ControlUnfreeze,
            subject: "global_freeze".to_owned(),
            approver_id: "bob".to_owned(),
            created_at_utc: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at_utc: (now + Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true),
            used_at_utc: None,
        })
        .await
        .expect("inject unfreeze nonce");
    let unfreeze_digest = compute_unfreeze_signing_digest(&injected_unfreeze_nonce);
    let (unf_ad, unf_sig) = bob.sign_ctap2_digest(&unfreeze_digest);
    assert!(
        ads.unfreeze_ads(&UnfreezeControlRequest {
            nonce_b64url: injected_unfreeze_nonce_b64,
            approver_id: Some("bob".to_owned()),
            proof: ControlAuthProof::Ctap2 {
                credential_id_b64url: bob.cred_id_b64url.clone(),
                authenticator_data_b64url: unf_ad,
                signature_b64url: unf_sig,
            },
        })
        .await
        .is_err(),
        "removed key with cleared revoked_at_utc must be refused when unfreezing"
    );
    assert!(
        store.get_ads_runtime_freeze().await.unwrap().global_freeze,
        "global_freeze must remain active after refused unfreeze"
    );

    // 3c. CHANGING KEYS with Bob's resurrected key MUST be refused (nonce, propose, and confirm).
    let revoke_alice = GovernanceProposalPayload::KeyRevoke {
        credential_id_b64url: alice.cred_id_b64url.clone(),
        target_approver_id: "alice".to_owned(),
    };
    let (_, rev_alice_hash, _) = compute_proposal_jcs_and_hash(&revoke_alice).unwrap();
    assert!(
        ads.issue_change_nonce_at(
            &IssueChangeNonceBody {
                purpose: ChangeNoncePurpose::ChangeApprove,
                proposal_hash_hex: rev_alice_hash.clone(),
                change_id: None,
                approver_id: "bob".to_owned(),
            },
            now,
        )
        .await
        .is_err(),
        "removed key with cleared revoked_at_utc must not be issued a key-change nonce"
    );
    let injected_propose_nonce = URL_SAFE_NO_PAD.encode([0x73u8; 32]);
    store
        .insert_ads_change_nonce(&ChangeNonceRow {
            nonce_b64url: injected_propose_nonce.clone(),
            purpose: ChangeNoncePurpose::ChangeApprove,
            proposal_hash_hex: rev_alice_hash.clone(),
            change_id: None,
            approver_id: "bob".to_owned(),
            created_at_utc: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at_utc: (now + Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true),
            used_at_utc: None,
        })
        .await
        .expect("inject propose nonce");
    assert!(
        ads.propose_governance_change_at(
            ProposeChangeBody::KeyRevoke {
                credential_id_b64url: alice.cred_id_b64url.clone(),
                use_timelock: false,
                proof: bob.sign_change_approve(&rev_alice_hash, &injected_propose_nonce),
            },
            now,
        )
        .await
        .is_err(),
        "removed key with cleared revoked_at_utc must be refused when proposing a key change"
    );

    let injected_confirm_nonce = URL_SAFE_NO_PAD.encode([0x74u8; 32]);
    store
        .insert_ads_change_nonce(&ChangeNonceRow {
            nonce_b64url: injected_confirm_nonce.clone(),
            purpose: ChangeNoncePurpose::ChangeApprove,
            proposal_hash_hex: rev_carol_hash.clone(),
            change_id: Some(pending_key_change.change_id.clone()),
            approver_id: "bob".to_owned(),
            created_at_utc: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at_utc: (now + Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true),
            used_at_utc: None,
        })
        .await
        .expect("inject confirm nonce");
    assert!(
        ads.confirm_governance_change_at(
            &pending_key_change.change_id,
            ConfirmChangeBody {
                proof: bob.sign_change_approve(&rev_carol_hash, &injected_confirm_nonce),
            },
            now,
        )
        .await
        .is_err(),
        "removed key with cleared revoked_at_utc must be refused when confirming a key change"
    );
    assert!(
        store
            .get_fido2_credential(&carol.cred_id_b64url)
            .await
            .unwrap()
            .unwrap()
            .revoked_at_utc
            .is_none(),
        "Carol's key must stay active after Bob's tampered confirmation was refused"
    );
    assert!(
        ads.list_enrolled_keys().await.is_err(),
        "listing keys must fail closed when a row has cleared revoked_at_utc"
    );

    // 4. Missing or bad seal also fails closed.
    for bad_seal in ["", &"0".repeat(64)] {
        sqlx::query("UPDATE fido2_credentials SET seal = ?1 WHERE credential_id_b64url = ?2")
            .bind(bad_seal)
            .bind(&bob.cred_id_b64url)
            .execute(store.pool())
            .await
            .expect("write bad seal");
        assert!(
            ads.list_enrolled_keys().await.is_err(),
            "missing/bad seal '{bad_seal}' must fail closed"
        );
    }
}
