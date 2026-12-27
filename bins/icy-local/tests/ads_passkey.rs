//! Integration and adversarial tests for `icy_local::ads::passkey`.
//!
//! Uses a real migrated SQLite database (`0015_amazon_ads_guard.sql` with all triggers active)
//! and a software FIDO2 authenticator capable of real X.509 v3 packed attestation and of lying
//! about every registration and assertion field.

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::{StatusCode, header};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD},
};
use chrono::{Duration, Utc};
use icy_config::AmazonAdsSecurityKeysConfig;
use icy_guard::fido2::{
    AUTH_DATA_FLAG_AT, AUTH_DATA_FLAG_BE, AUTH_DATA_FLAG_BS, AUTH_DATA_FLAG_UP, AUTH_DATA_FLAG_UV,
    verify_receipt_fido2_approval,
};
use icy_guard::{
    ApprovalMethod, ApprovalRecord, FIDO2_RP_ID, Fido2CredentialRecord, IssuedNonceRecord,
    NoncePurpose, approval_signing_preimage, compute_approval_challenge_sha256,
    compute_approval_signing_digest, compute_key_enroll_signing_digest,
    compute_key_revoke_signing_digest, sha256_32,
};
use icy_local::ads::passkey::{
    ADS_APPROVAL_PAGE_HTML, CredentialSealKey, EnrolmentAuth, HardwareAssertionProof,
    PasskeyManager, PasskeyStore, SecurityKeyTrustConfig, approval_page_response,
    render_approval_page,
};
use icy_local::{DeviceKeyPair, LocalError, LocalResult};
use icy_store_sqlite::SqliteStore;
use p256::ecdsa::{Signature as P256Sig, SigningKey as P256SigningKey, signature::Signer as _};
use sqlx::Row;
use uuid::Uuid;
use webauthn_rs::prelude::RegisterPublicKeyCredential;

const ALLOWED_AAGUID: &str = "2fc0579f-8113-47ea-b116-bb5a8db9202a";
const DISALLOWED_AAGUID: &str = "f8a011f3-8c0a-4d15-8006-17111f9edc7d";
const TEST_ORIGIN: &str = "http://localhost:8737";
const TEST_ADMIN_TOKEN: &str = "test-admin-secret-token-for-fido2-bootstrap";

// ---------------------------------------------------------------------------
// Real SQLite PasskeyStore backed by migration 0015_amazon_ads_guard.sql
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SqliteTestPasskeyStore {
    store: SqliteStore,
}

impl SqliteTestPasskeyStore {
    async fn open_temp() -> (tempfile::TempDir, Self) {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("icy-test.db");
        let store = SqliteStore::open(&db_path)
            .await
            .expect("open migrated sqlite store");
        (dir, Self { store })
    }

    fn pool(&self) -> &sqlx::SqlitePool {
        self.store.pool()
    }
}

fn row_to_credential(row: &sqlx::sqlite::SqliteRow) -> LocalResult<Fido2CredentialRecord> {
    let sign_count_i64: i64 = row
        .try_get("sign_count")
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
    let sign_count = u32::try_from(sign_count_i64)
        .map_err(|_| LocalError::Gateway("negative or out-of-range sign_count".to_owned()))?;
    Ok(Fido2CredentialRecord {
        credential_id_b64url: row
            .try_get("credential_id_b64url")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        approver_id: row
            .try_get("approver_id")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        aaguid: row
            .try_get("aaguid")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        attested_passkey_json: row
            .try_get("attested_passkey_json")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        p256_pubkey_sec1_hex: row
            .try_get("p256_pubkey_sec1_hex")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        sign_count,
        seal: row
            .try_get("seal")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        revoked_at_utc: row
            .try_get("revoked_at_utc")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        created_at_utc: row
            .try_get("created_at_utc")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
    })
}

fn row_to_nonce(row: &sqlx::sqlite::SqliteRow) -> LocalResult<IssuedNonceRecord> {
    let purpose_str: String = row
        .try_get("purpose")
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
    let purpose = NoncePurpose::from_str_strict(&purpose_str)
        .ok_or_else(|| LocalError::Gateway(format!("unknown nonce purpose '{purpose_str}'")))?;
    Ok(IssuedNonceRecord {
        nonce_b64url: row
            .try_get("nonce_b64url")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        purpose,
        subject: row
            .try_get("subject")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        approver_id: row
            .try_get("approver_id")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        created_at_utc: row
            .try_get("created_at_utc")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        expires_at_utc: row
            .try_get("expires_at_utc")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
        used_at_utc: row
            .try_get("used_at_utc")
            .map_err(|e| LocalError::Gateway(e.to_string()))?,
    })
}

#[async_trait]
impl PasskeyStore for SqliteTestPasskeyStore {
    async fn count_active_credentials(&self) -> LocalResult<u64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM fido2_credentials WHERE revoked_at_utc IS NULL",
        )
        .fetch_one(self.pool())
        .await
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn list_credentials(&self) -> LocalResult<Vec<Fido2CredentialRecord>> {
        let rows = sqlx::query(
            "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
             p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
             FROM fido2_credentials ORDER BY created_at_utc ASC, credential_id_b64url ASC",
        )
        .fetch_all(self.pool())
        .await
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
        rows.iter().map(row_to_credential).collect()
    }

    async fn list_active_credentials_for_approver(
        &self,
        approver_id: &str,
    ) -> LocalResult<Vec<Fido2CredentialRecord>> {
        let rows = sqlx::query(
            "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
             p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
             FROM fido2_credentials WHERE approver_id = ?1 AND revoked_at_utc IS NULL \
             ORDER BY created_at_utc ASC",
        )
        .bind(approver_id)
        .fetch_all(self.pool())
        .await
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
        rows.iter().map(row_to_credential).collect()
    }

    async fn get_credential(
        &self,
        credential_id_b64url: &str,
    ) -> LocalResult<Option<Fido2CredentialRecord>> {
        let row = sqlx::query(
            "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
             p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
             FROM fido2_credentials WHERE credential_id_b64url = ?1",
        )
        .bind(credential_id_b64url)
        .fetch_optional(self.pool())
        .await
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
        row.as_ref().map(row_to_credential).transpose()
    }

    async fn insert_credential(
        &self,
        record: &Fido2CredentialRecord,
        require_zero_active: bool,
    ) -> LocalResult<()> {
        let mut conn = self
            .pool()
            .acquire()
            .await
            .map_err(|e| LocalError::Gateway(e.to_string()))?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| LocalError::Gateway(e.to_string()))?;

        let result: LocalResult<()> = async {
            if require_zero_active {
                let active: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM fido2_credentials WHERE revoked_at_utc IS NULL",
                )
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| LocalError::Gateway(e.to_string()))?;
                if active > 0 {
                    return Err(LocalError::Denied(
                        "a hardware key is already enrolled; admin-password bootstrap refused"
                            .to_owned(),
                    ));
                }
            }

            sqlx::query(
                "INSERT INTO fido2_credentials \
                 (credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                  p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .bind(&record.credential_id_b64url)
            .bind(&record.approver_id)
            .bind(&record.aaguid)
            .bind(&record.attested_passkey_json)
            .bind(&record.p256_pubkey_sec1_hex)
            .bind(i64::from(record.sign_count))
            .bind(&record.seal)
            .bind(&record.revoked_at_utc)
            .bind(&record.created_at_utc)
            .execute(&mut *conn)
            .await
            .map_err(|e| LocalError::Denied(format!("failed to insert credential: {e}")))?;

            Ok(())
        }
        .await;

        match result {
            Ok(()) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| LocalError::Gateway(e.to_string()))?;
                Ok(())
            }
            Err(err) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(err)
            }
        }
    }

    async fn advance_credential_counter(
        &self,
        credential_id_b64url: &str,
        new_sign_count: u32,
    ) -> LocalResult<bool> {
        let count_i64 = i64::from(new_sign_count);
        let res = sqlx::query(
            "UPDATE fido2_credentials \
             SET sign_count = ?1 \
             WHERE credential_id_b64url = ?2 \
               AND revoked_at_utc IS NULL \
               AND ((sign_count = 0 AND ?1 = 0) OR ?1 > sign_count)",
        )
        .bind(count_i64)
        .bind(credential_id_b64url)
        .execute(self.pool())
        .await
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
        Ok(res.rows_affected() == 1)
    }

    async fn revoke_credential(
        &self,
        credential_id_b64url: &str,
        revoked_at_utc: &str,
        revoked_seal: &str,
    ) -> LocalResult<bool> {
        let res = sqlx::query(
            "UPDATE fido2_credentials \
             SET revoked_at_utc = ?1, seal = ?2 \
             WHERE credential_id_b64url = ?3 AND revoked_at_utc IS NULL",
        )
        .bind(revoked_at_utc)
        .bind(revoked_seal)
        .bind(credential_id_b64url)
        .execute(self.pool())
        .await
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
        Ok(res.rows_affected() == 1)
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
        .execute(self.pool())
        .await
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
        Ok(())
    }

    async fn consume_issued_nonce(
        &self,
        nonce_b64url: &str,
        used_at_utc: &str,
    ) -> LocalResult<Option<IssuedNonceRecord>> {
        let row = sqlx::query(
            "UPDATE ads_issued_nonces \
             SET used_at_utc = ?1 \
             WHERE nonce_b64url = ?2 AND used_at_utc IS NULL \
             RETURNING nonce_b64url, purpose, subject, approver_id, created_at_utc, expires_at_utc, used_at_utc",
        )
        .bind(used_at_utc)
        .bind(nonce_b64url)
        .fetch_optional(self.pool())
        .await
        .map_err(|e| LocalError::Gateway(e.to_string()))?;
        row.as_ref().map(row_to_nonce).transpose()
    }
}

// ---------------------------------------------------------------------------
// Minimal DER X.509 v3 + CBOR builders for real attested software authenticators
// ---------------------------------------------------------------------------

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 4);
    out.push(tag);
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

fn der_bool_true() -> Vec<u8> {
    der_tlv(0x01, &[0xff])
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    assert!(arcs.len() >= 2);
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

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, inner)
}

fn der_rdn(oid: &[u32], tag: u8, text: &str) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let val_der = der_tlv(tag, text.as_bytes());
    let atv = der_seq(&[&oid_der, &val_der]);
    der_set(&[&atv])
}

fn der_ecdsa_sha256_alg_id() -> Vec<u8> {
    let oid = der_oid(&[1, 2, 840, 10045, 4, 3, 2]);
    der_seq(&[&oid])
}

fn der_p256_spki(sk: &P256SigningKey) -> Vec<u8> {
    let ec_pub_oid = der_oid(&[1, 2, 840, 10045, 2, 1]);
    let p256_oid = der_oid(&[1, 2, 840, 10045, 3, 1, 7]);
    let alg = der_seq(&[&ec_pub_oid, &p256_oid]);
    let sec1 = sk.verifying_key().to_sec1_point(false);
    let bits = der_bit_string(sec1.as_bytes(), 0);
    der_seq(&[&alg, &bits])
}

fn der_extension(oid: &[u32], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let oct = der_octet_string(value_der);
    if critical {
        let crit = der_bool_true();
        der_seq(&[&oid_der, &crit, &oct])
    } else {
        der_seq(&[&oid_der, &oct])
    }
}

fn der_validity() -> Vec<u8> {
    // RFC 5280 §4.1.2.5: dates through 2049 MUST use UTCTime (0x17); >= 2050 use GeneralizedTime (0x18).
    let not_before = der_tlv(0x17, b"200101000000Z");
    let not_after = der_tlv(0x18, b"20500101000000Z");
    der_seq(&[&not_before, &not_after])
}

fn build_x509_cert_der(
    serial: u64,
    issuer_der: &[u8],
    subject_der: &[u8],
    subject_key: &P256SigningKey,
    issuer_key: &P256SigningKey,
    extensions: &[Vec<u8>],
) -> Vec<u8> {
    let v3 = der_explicit(0, &der_int_u64(2));
    let serial_der = der_int_u64(serial);
    let sig_alg = der_ecdsa_sha256_alg_id();
    let validity = der_validity();
    let spki = der_p256_spki(subject_key);

    let ext_refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    let ext_seq = der_seq(&ext_refs);
    let ext_wrapped = der_explicit(3, &ext_seq);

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
    let sig_bits = der_bit_string(sig.to_der().as_bytes(), 0);
    der_seq(&[&tbs, &sig_alg, &sig_bits])
}

fn der_to_pem(cert_der: &[u8]) -> String {
    let b64 = B64_STD.encode(cert_der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("ascii b64"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

struct TestAttestationCa {
    root_key: P256SigningKey,
    root_subject_der: Vec<u8>,
    root_pem: String,
}

impl TestAttestationCa {
    fn new(seed: u8, common_name: &str) -> Self {
        let root_key = P256SigningKey::from_bytes(&[seed; 32].into()).expect("valid root P-256");
        let cn = der_rdn(&[2, 5, 4, 3], 0x0c, common_name);
        let root_subject_der = der_seq(&[&cn]);

        let bc_ca = der_extension(&[2, 5, 29, 19], true, &der_seq(&[&der_bool_true()]));
        // KeyUsage: keyCertSign (bit 5 = 0x04, 2 unused trailing bits)
        let ku_ca = der_extension(&[2, 5, 29, 15], true, &der_bit_string(&[0x04], 2));

        let root_der = build_x509_cert_der(
            1,
            &root_subject_der,
            &root_subject_der,
            &root_key,
            &root_key,
            &[bc_ca, ku_ca],
        );
        let root_pem = der_to_pem(&root_der);
        Self {
            root_key,
            root_subject_der,
            root_pem,
        }
    }

    fn issue_packed_attestation_leaf(
        &self,
        leaf_key: &P256SigningKey,
        cert_aaguid: Option<Uuid>,
    ) -> Vec<u8> {
        // W3C WebAuthn §8.2.1 Packed Attestation Subject: C, O, OU="Authenticator Attestation", CN
        let c = der_rdn(&[2, 5, 4, 6], 0x13, "US");
        let o = der_rdn(&[2, 5, 4, 10], 0x0c, "Test Hardware Keys Inc");
        let ou = der_rdn(&[2, 5, 4, 11], 0x0c, "Authenticator Attestation");
        let cn = der_rdn(&[2, 5, 4, 3], 0x0c, "Test Security Key Model 5");
        let subject_der = der_seq(&[&c, &o, &ou, &cn]);

        let mut exts = vec![
            // BasicConstraints CA:FALSE (empty SEQUENCE in DER)
            der_extension(&[2, 5, 29, 19], true, &der_seq(&[])),
            // KeyUsage: digitalSignature (bit 0 = 0x80, 7 unused bits)
            der_extension(&[2, 5, 29, 15], true, &der_bit_string(&[0x80], 7)),
        ];
        if let Some(aaguid) = cert_aaguid {
            exts.push(der_extension(
                &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4],
                false,
                &der_octet_string(aaguid.as_bytes()),
            ));
        }

        build_x509_cert_der(
            42,
            &self.root_subject_der,
            &subject_der,
            leaf_key,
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
    } else if val <= 0xffff {
        out.push(hi | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else {
        out.push(hi | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    }
}

fn cbor_uint(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_head(0, v, &mut out);
    out
}

fn cbor_nint(v: i64) -> Vec<u8> {
    assert!(v < 0);
    let mut out = Vec::new();
    cbor_head(1, (-1 - v) as u64, &mut out);
    out
}

fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_head(2, b.len() as u64, &mut out);
    out.extend_from_slice(b);
    out
}

fn cbor_text(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_head(3, s.len() as u64, &mut out);
    out.extend_from_slice(s.as_bytes());
    out
}

fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_head(4, items.len() as u64, &mut out);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn cbor_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_head(5, entries.len() as u64, &mut out);
    for (k, v) in entries {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

fn encode_cose_es256_pubkey(sk: &P256SigningKey) -> Vec<u8> {
    let pt = sk.verifying_key().to_sec1_point(false);
    let raw = pt.as_bytes();
    assert_eq!(raw.len(), 65);
    cbor_map(&[
        (cbor_uint(1), cbor_uint(2)),  // kty: EC2
        (cbor_uint(3), cbor_nint(-7)), // alg: ES256
        (cbor_nint(-1), cbor_uint(1)), // crv: P-256
        (cbor_nint(-2), cbor_bytes(&raw[1..33])),
        (cbor_nint(-3), cbor_bytes(&raw[33..65])),
    ])
}

// ---------------------------------------------------------------------------
// Software FIDO2 authenticator (registration + WebAuthn & CTAP2 assertions)
// ---------------------------------------------------------------------------

enum AttestationMode<'a> {
    TrustedPacked {
        ca: &'a TestAttestationCa,
        leaf_key: &'a P256SigningKey,
        cert_aaguid: Option<Uuid>,
    },
    SelfAttestedPacked,
    None,
}

struct RegistrationLie<'a> {
    rp_id: &'a str,
    origin: &'a str,
    flags: u8,
    aaguid: Uuid,
    attestation: AttestationMode<'a>,
}

#[derive(Clone)]
struct AssertionLie {
    rp_id: String,
    flags: u8,
    counter_override: Option<u32>,
    origin: String,
    tamper_client_data: bool,
    challenge_override: Option<String>,
}

impl Default for AssertionLie {
    fn default() -> Self {
        Self {
            rp_id: FIDO2_RP_ID.to_owned(),
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            counter_override: None,
            origin: TEST_ORIGIN.to_owned(),
            tamper_client_data: false,
            challenge_override: None,
        }
    }
}

struct SoftwareHardwareKey {
    cred_key: P256SigningKey,
    cred_id: Vec<u8>,
    sign_count: u32,
    always_zero_counter: bool,
}

impl SoftwareHardwareKey {
    fn new(seed: u8, cred_id: &[u8]) -> Self {
        Self {
            cred_key: P256SigningKey::from_bytes(&[seed; 32].into()).expect("valid P-256 key"),
            cred_id: cred_id.to_vec(),
            sign_count: 0,
            always_zero_counter: false,
        }
    }

    fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.cred_id)
    }

    fn pubkey_sec1(&self) -> Vec<u8> {
        self.cred_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    fn make_credential(
        &self,
        challenge_bytes: &[u8],
        lie: &RegistrationLie<'_>,
    ) -> RegisterPublicKeyCredential {
        let client_data_json = serde_json::json!({
            "type": "webauthn.create",
            "challenge": URL_SAFE_NO_PAD.encode(challenge_bytes),
            "origin": lie.origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes();
        let client_data_hash = sha256_32(&client_data_json);

        let cose_pk = encode_cose_es256_pubkey(&self.cred_key);
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256_32(lie.rp_id.as_bytes()));
        auth_data.push(lie.flags);
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());
        auth_data.extend_from_slice(lie.aaguid.as_bytes());
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&cose_pk);

        let mut to_sign = Vec::with_capacity(auth_data.len() + 32);
        to_sign.extend_from_slice(&auth_data);
        to_sign.extend_from_slice(&client_data_hash);

        let (fmt_str, att_stmt) = match &lie.attestation {
            AttestationMode::TrustedPacked {
                ca,
                leaf_key,
                cert_aaguid,
            } => {
                let leaf_der = ca.issue_packed_attestation_leaf(leaf_key, *cert_aaguid);
                let sig: P256Sig = leaf_key.sign(&to_sign);
                let stmt = cbor_map(&[
                    (cbor_text("alg"), cbor_nint(-7)),
                    (cbor_text("sig"), cbor_bytes(sig.to_der().as_bytes())),
                    (cbor_text("x5c"), cbor_array(&[cbor_bytes(&leaf_der)])),
                ]);
                ("packed", stmt)
            }
            AttestationMode::SelfAttestedPacked => {
                let sig: P256Sig = self.cred_key.sign(&to_sign);
                let stmt = cbor_map(&[
                    (cbor_text("alg"), cbor_nint(-7)),
                    (cbor_text("sig"), cbor_bytes(sig.to_der().as_bytes())),
                ]);
                ("packed", stmt)
            }
            AttestationMode::None => ("none", cbor_map(&[])),
        };

        let att_obj = cbor_map(&[
            (cbor_text("fmt"), cbor_text(fmt_str)),
            (cbor_text("attStmt"), att_stmt),
            (cbor_text("authData"), cbor_bytes(&auth_data)),
        ]);

        let raw = serde_json::json!({
            "id": self.credential_id_b64url(),
            "rawId": self.credential_id_b64url(),
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data_json),
                "transports": ["usb"],
            },
            "extensions": {},
        });
        serde_json::from_value(raw).expect("valid RegisterPublicKeyCredential JSON")
    }

    fn next_counter(&mut self, override_counter: Option<u32>) -> u32 {
        if let Some(c) = override_counter {
            return c;
        }
        if self.always_zero_counter {
            return 0;
        }
        self.sign_count = self.sign_count.saturating_add(1);
        self.sign_count
    }

    fn sign_webauthn_proof(
        &mut self,
        digest: &[u8; 32],
        nonce_b64url: &str,
        lie: &AssertionLie,
    ) -> HardwareAssertionProof {
        let counter = self.next_counter(lie.counter_override);
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&sha256_32(lie.rp_id.as_bytes()));
        auth_data.push(lie.flags);
        auth_data.extend_from_slice(&counter.to_be_bytes());

        let chal = lie
            .challenge_override
            .clone()
            .unwrap_or_else(|| URL_SAFE_NO_PAD.encode(digest));
        let mut client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": chal,
            "origin": lie.origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes();

        let cdh = sha256_32(&client_data);
        let mut payload = Vec::with_capacity(auth_data.len() + 32);
        payload.extend_from_slice(&auth_data);
        payload.extend_from_slice(&cdh);
        let sig: P256Sig = self.cred_key.sign(&payload);

        if lie.tamper_client_data {
            client_data.push(b' ');
        }

        HardwareAssertionProof::WebAuthn {
            credential_id_b64url: self.credential_id_b64url(),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
            client_data_json_b64url: URL_SAFE_NO_PAD.encode(&client_data),
            signature_b64url: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
            nonce_b64url: nonce_b64url.to_owned(),
        }
    }

    /// Emulates `ctap-hid-fido2` USB assertion where `clientDataHash = SHA-256(preimage)`.
    fn sign_ctap2_proof(
        &mut self,
        preimage: &[u8],
        nonce_b64url: &str,
        lie: &AssertionLie,
    ) -> HardwareAssertionProof {
        let counter = self.next_counter(lie.counter_override);
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&sha256_32(lie.rp_id.as_bytes()));
        auth_data.push(lie.flags);
        auth_data.extend_from_slice(&counter.to_be_bytes());

        let cdh = sha256_32(preimage);
        let mut payload = Vec::with_capacity(auth_data.len() + 32);
        payload.extend_from_slice(&auth_data);
        payload.extend_from_slice(&cdh);
        let sig: P256Sig = self.cred_key.sign(&payload);

        HardwareAssertionProof::Ctap2 {
            credential_id_b64url: self.credential_id_b64url(),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
            signature_b64url: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
            nonce_b64url: nonce_b64url.to_owned(),
        }
    }
}

fn setup_manager(
    ca: &TestAttestationCa,
    tmp_dir: &tempfile::TempDir,
) -> (PasskeyManager, DeviceKeyPair) {
    let ca_file = tmp_dir.path().join("attestation-ca.pem");
    std::fs::write(&ca_file, &ca.root_pem).expect("write CA PEM");
    let trust = SecurityKeyTrustConfig::from_config(&AmazonAdsSecurityKeysConfig {
        allowed_aaguids: vec![ALLOWED_AAGUID.to_owned()],
        attestation_ca_file: ca_file,
    })
    .expect("load trust config");

    let device_key = DeviceKeyPair::generate("dev-fido2-test");
    let seal_key = CredentialSealKey::from_device_key(&device_key);
    let mgr = PasskeyManager::new(TEST_ORIGIN, Some(trust), seal_key, Some(TEST_ADMIN_TOKEN))
        .expect("build PasskeyManager");
    (mgr, device_key)
}

async fn enrol_first_key(
    mgr: &PasskeyManager,
    store: &SqliteTestPasskeyStore,
    ca: &TestAttestationCa,
    leaf_key: &P256SigningKey,
    hw: &SoftwareHardwareKey,
    approver_id: &str,
) -> Fido2CredentialRecord {
    let now = Utc::now();
    let start = mgr
        .start_enrolment(
            store,
            approver_id,
            EnrolmentAuth::AdminPassword(TEST_ADMIN_TOKEN),
            now,
        )
        .await
        .expect("start first enrolment");
    assert_eq!(
        start.creation_options.public_key.pub_key_cred_params.len(),
        1
    );
    assert_eq!(
        start.creation_options.public_key.pub_key_cred_params[0].alg,
        -7
    );

    let aaguid = Uuid::parse_str(ALLOWED_AAGUID).expect("uuid");
    let reg = hw.make_credential(
        &start.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid,
            attestation: AttestationMode::TrustedPacked {
                ca,
                leaf_key,
                cert_aaguid: Some(aaguid),
            },
        },
    );
    mgr.finish_enrolment(store, &start.registration_id, &reg, now)
        .await
        .expect("finish first enrolment")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn enrol_first_key_with_admin_password_and_approve_via_browser_and_usb() {
    let (dir, store) = SqliteTestPasskeyStore::open_temp().await;
    let ca = TestAttestationCa::new(1, "Test FIDO2 Root CA");
    let leaf_key = P256SigningKey::from_bytes(&[2u8; 32].into()).expect("leaf key");
    let (mgr, _) = setup_manager(&ca, &dir);

    let mut alice_key = SoftwareHardwareKey::new(3, b"alice-yubikey-cred-1");
    let record = enrol_first_key(&mgr, &store, &ca, &leaf_key, &alice_key, "alice").await;
    assert_eq!(record.approver_id, "alice");
    assert_eq!(record.aaguid, ALLOWED_AAGUID);
    assert_eq!(
        record.p256_pubkey_sec1_hex,
        hex::encode(alice_key.pubkey_sec1())
    );
    assert!(mgr.seal_key().verify_record(&record));

    let now = Utc::now();
    let stage_id = "stage-budget-001";
    let challenge_hex = compute_approval_challenge_sha256(stage_id, "args-sha", "bundle-sha");
    let challenge_32: [u8; 32] = hex::decode(&challenge_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes");

    // 1. Browser WebAuthn approval.
    let issued_web = mgr
        .issue_stage_approve_challenge(&store, stage_id, &challenge_hex, "alice", now)
        .await
        .expect("issue browser challenge");
    assert_eq!(issued_web.public_key.rp_id, FIDO2_RP_ID);
    assert_eq!(issued_web.public_key.user_verification, "required");
    assert_eq!(issued_web.public_key.allow_credentials.len(), 1);
    assert_eq!(
        issued_web.public_key.allow_credentials[0].id,
        alice_key.credential_id_b64url()
    );

    let nonce_web: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&issued_web.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32 bytes");
    let digest_web = compute_approval_signing_digest(&challenge_32, &nonce_web);
    assert_eq!(
        issued_web.public_key.challenge,
        URL_SAFE_NO_PAD.encode(digest_web)
    );

    let web_proof = alice_key.sign_webauthn_proof(
        &digest_web,
        &issued_web.nonce_b64url,
        &AssertionLie::default(),
    );
    let verified_web = mgr
        .verify_stage_approval(&store, stage_id, &challenge_hex, &web_proof, now)
        .await
        .expect("browser webauthn approval succeeds");
    assert_eq!(verified_web.method, ApprovalMethod::WebAuthn);
    assert_eq!(verified_web.approver_id, "alice");
    assert_eq!(verified_web.sign_count, 1);
    assert!(verified_web.fido2.client_data_json_b64url.is_some());

    // Offline verification of the receipt's Fido2AssertionRecord succeeds.
    let exported = mgr
        .export_approver_keys_map(&store)
        .await
        .expect("export approver keys");
    let exported_pk = hex::decode(
        exported
            .get(&alice_key.credential_id_b64url())
            .expect("alice key exported"),
    )
    .expect("hex pk");
    verify_receipt_fido2_approval(
        &ApprovalRecord {
            stage_id: stage_id.to_owned(),
            method: "webauthn".to_owned(),
            approver_id: verified_web.approver_id.clone(),
            approved_at_utc: "2026-12-27T00:00:00Z".to_owned(),
            challenge_sha256: challenge_hex.clone(),
            fido2: Some(verified_web.fido2),
            totp_window_unix: None,
            seen_values: None,
        },
        &exported_pk,
        None,
    )
    .expect("offline receipt verification for webauthn succeeds");

    // 2. Direct USB CTAP2 approval using the SAME enrolled key (rp_id = "localhost").
    let stage_id_2 = "stage-bid-002";
    let challenge_hex_2 = compute_approval_challenge_sha256(stage_id_2, "args-sha-2", "bundle-sha");
    let challenge_32_2: [u8; 32] = hex::decode(&challenge_hex_2)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let issued_usb = mgr
        .issue_stage_approve_challenge(&store, stage_id_2, &challenge_hex_2, "alice", now)
        .await
        .expect("issue usb nonce");
    let nonce_usb: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&issued_usb.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32 bytes");
    let preimage = approval_signing_preimage(&challenge_32_2, &nonce_usb);
    let usb_proof = alice_key.sign_ctap2_proof(
        &preimage,
        &issued_usb.nonce_b64url,
        &AssertionLie::default(),
    );

    let verified_usb = mgr
        .verify_stage_approval(&store, stage_id_2, &challenge_hex_2, &usb_proof, now)
        .await
        .expect("usb ctap2 approval succeeds with same key");
    assert_eq!(verified_usb.method, ApprovalMethod::Ctap2);
    assert_eq!(verified_usb.approver_id, "alice");
    assert_eq!(verified_usb.sign_count, 2);
    assert!(verified_usb.fido2.client_data_json_b64url.is_none());

    verify_receipt_fido2_approval(
        &ApprovalRecord {
            stage_id: stage_id_2.to_owned(),
            method: "ctap2".to_owned(),
            approver_id: verified_usb.approver_id,
            approved_at_utc: "2026-12-27T00:01:00Z".to_owned(),
            challenge_sha256: challenge_hex_2,
            fido2: Some(verified_usb.fido2),
            totp_window_unix: None,
            seen_values: None,
        },
        &exported_pk,
        None,
    )
    .expect("offline receipt verification for ctap2 succeeds");
}

#[tokio::test]
async fn enrolment_rejects_self_made_unattested_untrusted_ca_bad_aaguid_synced_and_no_uv() {
    let (dir, store) = SqliteTestPasskeyStore::open_temp().await;
    let trusted_ca = TestAttestationCa::new(10, "Trusted Hardware CA");
    let rogue_ca = TestAttestationCa::new(11, "Rogue Self-Made CA");
    let leaf_key = P256SigningKey::from_bytes(&[12u8; 32].into()).expect("leaf key");
    let (mgr, device_key) = setup_manager(&trusted_ca, &dir);

    // 127.0.0.1 origin is rejected at PasskeyManager construction.
    assert!(
        PasskeyManager::new(
            "http://127.0.0.1:8737",
            None,
            CredentialSealKey::from_device_key(&device_key),
            Some(TEST_ADMIN_TOKEN),
        )
        .is_err()
    );

    let allowed = Uuid::parse_str(ALLOWED_AAGUID).expect("allowed uuid");
    let disallowed = Uuid::parse_str(DISALLOWED_AAGUID).expect("disallowed uuid");
    let hw = SoftwareHardwareKey::new(13, b"test-enroll-reject-key");
    let now = Utc::now();

    let bad_registrations: Vec<(&str, RegistrationLie<'_>)> = vec![
        (
            "self-made surrogate packed attestation (no x5c)",
            RegistrationLie {
                rp_id: FIDO2_RP_ID,
                origin: TEST_ORIGIN,
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
                aaguid: allowed,
                attestation: AttestationMode::SelfAttestedPacked,
            },
        ),
        (
            "self-made untrusted X.509 attestation CA",
            RegistrationLie {
                rp_id: FIDO2_RP_ID,
                origin: TEST_ORIGIN,
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
                aaguid: allowed,
                attestation: AttestationMode::TrustedPacked {
                    ca: &rogue_ca,
                    leaf_key: &leaf_key,
                    cert_aaguid: Some(allowed),
                },
            },
        ),
        (
            "unattested (fmt=none)",
            RegistrationLie {
                rp_id: FIDO2_RP_ID,
                origin: TEST_ORIGIN,
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
                aaguid: allowed,
                attestation: AttestationMode::None,
            },
        ),
        (
            "trusted CA but disallowed AAGUID",
            RegistrationLie {
                rp_id: FIDO2_RP_ID,
                origin: TEST_ORIGIN,
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
                aaguid: disallowed,
                attestation: AttestationMode::TrustedPacked {
                    ca: &trusted_ca,
                    leaf_key: &leaf_key,
                    cert_aaguid: Some(disallowed),
                },
            },
        ),
        (
            "trusted CA with mismatched X.509 AAGUID extension",
            RegistrationLie {
                rp_id: FIDO2_RP_ID,
                origin: TEST_ORIGIN,
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
                aaguid: allowed,
                attestation: AttestationMode::TrustedPacked {
                    ca: &trusted_ca,
                    leaf_key: &leaf_key,
                    cert_aaguid: Some(disallowed),
                },
            },
        ),
        (
            "synced passkey BE=1 during registration",
            RegistrationLie {
                rp_id: FIDO2_RP_ID,
                origin: TEST_ORIGIN,
                flags: AUTH_DATA_FLAG_UP
                    | AUTH_DATA_FLAG_UV
                    | AUTH_DATA_FLAG_BE
                    | AUTH_DATA_FLAG_AT,
                aaguid: allowed,
                attestation: AttestationMode::TrustedPacked {
                    ca: &trusted_ca,
                    leaf_key: &leaf_key,
                    cert_aaguid: Some(allowed),
                },
            },
        ),
        (
            "synced passkey BS=1 during registration",
            RegistrationLie {
                rp_id: FIDO2_RP_ID,
                origin: TEST_ORIGIN,
                flags: AUTH_DATA_FLAG_UP
                    | AUTH_DATA_FLAG_UV
                    | AUTH_DATA_FLAG_BS
                    | AUTH_DATA_FLAG_AT,
                aaguid: allowed,
                attestation: AttestationMode::TrustedPacked {
                    ca: &trusted_ca,
                    leaf_key: &leaf_key,
                    cert_aaguid: Some(allowed),
                },
            },
        ),
        (
            "UV clear during registration",
            RegistrationLie {
                rp_id: FIDO2_RP_ID,
                origin: TEST_ORIGIN,
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_AT,
                aaguid: allowed,
                attestation: AttestationMode::TrustedPacked {
                    ca: &trusted_ca,
                    leaf_key: &leaf_key,
                    cert_aaguid: Some(allowed),
                },
            },
        ),
        (
            "wrong origin during registration",
            RegistrationLie {
                rp_id: FIDO2_RP_ID,
                origin: "http://127.0.0.1:8737",
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
                aaguid: allowed,
                attestation: AttestationMode::TrustedPacked {
                    ca: &trusted_ca,
                    leaf_key: &leaf_key,
                    cert_aaguid: Some(allowed),
                },
            },
        ),
    ];

    for (label, lie) in bad_registrations {
        let start = mgr
            .start_enrolment(
                &store,
                "alice",
                EnrolmentAuth::AdminPassword(TEST_ADMIN_TOKEN),
                now,
            )
            .await
            .expect("start enrolment");
        let reg = hw.make_credential(&start.creation_options.public_key.challenge, &lie);
        let res = mgr
            .finish_enrolment(&store, &start.registration_id, &reg, now)
            .await;
        assert!(
            res.is_err(),
            "expected registration '{label}' to be refused"
        );
    }

    assert_eq!(store.count_active_credentials().await.expect("count"), 0);

    // Registration ceremony is single-use (burned on first finish failure) and expires after 5m.
    let burned = mgr
        .start_enrolment(
            &store,
            "alice",
            EnrolmentAuth::AdminPassword(TEST_ADMIN_TOKEN),
            now,
        )
        .await
        .expect("start burned");
    let bad_reg = hw.make_credential(
        &burned.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid: allowed,
            attestation: AttestationMode::None,
        },
    );
    assert!(
        mgr.finish_enrolment(&store, &burned.registration_id, &bad_reg, now)
            .await
            .is_err()
    );
    let good_reg_late = hw.make_credential(
        &burned.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid: allowed,
            attestation: AttestationMode::TrustedPacked {
                ca: &trusted_ca,
                leaf_key: &leaf_key,
                cert_aaguid: Some(allowed),
            },
        },
    );
    assert!(
        mgr.finish_enrolment(&store, &burned.registration_id, &good_reg_late, now)
            .await
            .is_err(),
        "failed finish_enrolment must burn registration_id"
    );

    let expiring = mgr
        .start_enrolment(
            &store,
            "alice",
            EnrolmentAuth::AdminPassword(TEST_ADMIN_TOKEN),
            now,
        )
        .await
        .expect("start expiring");
    let valid_reg = hw.make_credential(
        &expiring.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid: allowed,
            attestation: AttestationMode::TrustedPacked {
                ca: &trusted_ca,
                leaf_key: &leaf_key,
                cert_aaguid: Some(allowed),
            },
        },
    );
    assert!(
        mgr.finish_enrolment(
            &store,
            &expiring.registration_id,
            &valid_reg,
            now + Duration::seconds(301),
        )
        .await
        .is_err(),
        "expired registration_id must be rejected"
    );
}

#[test]
fn trust_config_supports_multi_ca_pem_and_rejects_bad_pem_nil_aaguid_and_symlinks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_1 = TestAttestationCa::new(60, "Vendor One Root CA");
    let ca_2 = TestAttestationCa::new(61, "Vendor Two Root CA");
    let bundle = format!("# Trusted roots\n{}\n{}\n", ca_1.root_pem, ca_2.root_pem);

    let bundle_path = dir.path().join("bundle.pem");
    std::fs::write(&bundle_path, &bundle).expect("write bundle");

    let trust = SecurityKeyTrustConfig::from_config(&AmazonAdsSecurityKeysConfig {
        allowed_aaguids: vec![ALLOWED_AAGUID.to_owned(), DISALLOWED_AAGUID.to_owned()],
        attestation_ca_file: bundle_path.clone(),
    })
    .expect("multi-CA bundle loads");
    assert_eq!(trust.allowed_aaguids().len(), 2);

    // Rejects nil AAGUID, empty AAGUIDs, empty PEM, trailing garbage, and invalid PEM.
    assert!(
        SecurityKeyTrustConfig::from_pem_and_aaguids(
            bundle.as_bytes(),
            &["00000000-0000-0000-0000-000000000000".to_owned()],
        )
        .is_err()
    );
    assert!(SecurityKeyTrustConfig::from_pem_and_aaguids(bundle.as_bytes(), &[]).is_err());
    assert!(
        SecurityKeyTrustConfig::from_pem_and_aaguids(b"", &[ALLOWED_AAGUID.to_owned()]).is_err()
    );
    let garbage = format!("{bundle}\nNOT A PEM LINE\n");
    assert!(
        SecurityKeyTrustConfig::from_pem_and_aaguids(
            garbage.as_bytes(),
            &[ALLOWED_AAGUID.to_owned()],
        )
        .is_err()
    );

    #[cfg(unix)]
    {
        let link_path = dir.path().join("ca-symlink.pem");
        std::os::unix::fs::symlink(&bundle_path, &link_path).expect("symlink");
        assert!(
            SecurityKeyTrustConfig::from_config(&AmazonAdsSecurityKeysConfig {
                allowed_aaguids: vec![ALLOWED_AAGUID.to_owned()],
                attestation_ca_file: link_path,
            })
            .is_err(),
            "symlink attestation_ca_file must be refused"
        );
    }
}

#[tokio::test]
async fn enrolment_and_revocation_authorization_rules_and_bootstrap_race() {
    let (dir, store) = SqliteTestPasskeyStore::open_temp().await;
    let ca = TestAttestationCa::new(20, "Test Root CA");
    let leaf_key = P256SigningKey::from_bytes(&[21u8; 32].into()).expect("leaf key");
    let (mgr, device_key) = setup_manager(&ca, &dir);
    let seal_key = CredentialSealKey::from_device_key(&device_key);
    let now = Utc::now();
    let aaguid = Uuid::parse_str(ALLOWED_AAGUID).expect("uuid");

    // Wrong admin password is refused for first key.
    assert!(
        mgr.start_enrolment(
            &store,
            "alice",
            EnrolmentAuth::AdminPassword("wrong-pw"),
            now
        )
        .await
        .is_err()
    );

    // Simulate two concurrent admin-password bootstrap starts while 0 keys exist.
    let start_1 = mgr
        .start_enrolment(
            &store,
            "alice",
            EnrolmentAuth::AdminPassword(TEST_ADMIN_TOKEN),
            now,
        )
        .await
        .expect("bootstrap start 1");
    let start_2 = mgr
        .start_enrolment(
            &store,
            "mallory",
            EnrolmentAuth::AdminPassword(TEST_ADMIN_TOKEN),
            now,
        )
        .await
        .expect("bootstrap start 2");

    let mut alice_key = SoftwareHardwareKey::new(22, b"alice-first-key");
    let mallory_key = SoftwareHardwareKey::new(23, b"mallory-raced-key");
    let reg_1 = alice_key.make_credential(
        &start_1.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid,
            attestation: AttestationMode::TrustedPacked {
                ca: &ca,
                leaf_key: &leaf_key,
                cert_aaguid: Some(aaguid),
            },
        },
    );
    let reg_2 = mallory_key.make_credential(
        &start_2.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid,
            attestation: AttestationMode::TrustedPacked {
                ca: &ca,
                leaf_key: &leaf_key,
                cert_aaguid: Some(aaguid),
            },
        },
    );

    mgr.finish_enrolment(&store, &start_1.registration_id, &reg_1, now)
        .await
        .expect("first bootstrap completes");
    assert!(
        mgr.finish_enrolment(&store, &start_2.registration_id, &reg_2, now)
            .await
            .is_err(),
        "second raced admin-password bootstrap must fail atomically"
    );

    // After first key exists, admin password CANNOT enrol another key, and a single existing
    // hardware key CANNOT directly enrol or revoke a key (two-person / 24h governance required).
    assert!(
        mgr.start_enrolment(
            &store,
            "bob",
            EnrolmentAuth::AdminPassword(TEST_ADMIN_TOKEN),
            now,
        )
        .await
        .is_err()
    );

    let enroll_chal = mgr
        .issue_key_enroll_challenge(&store, "bob", "alice", now)
        .await
        .expect("issue key_enroll nonce");
    let enroll_nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&enroll_chal.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32 bytes");
    let enroll_digest = compute_key_enroll_signing_digest("bob", &enroll_nonce);
    let alice_enroll_proof = alice_key.sign_webauthn_proof(
        &enroll_digest,
        &enroll_chal.nonce_b64url,
        &AssertionLie::default(),
    );
    assert!(
        mgr.start_enrolment(
            &store,
            "bob",
            EnrolmentAuth::ExistingKey(&alice_enroll_proof),
            now,
        )
        .await
        .is_err(),
        "single existing hardware key must not bypass two-person / 24h governance to enrol bob"
    );

    // Candidate attestation verifies hardware attestation WITHOUT inserting into fido2_credentials.
    let bob_start = mgr
        .start_candidate_attestation(&store, "bob", TEST_ADMIN_TOKEN, now)
        .await
        .expect("start bob candidate attestation");
    let mut bob_key = SoftwareHardwareKey::new(24, b"bob-second-key");
    let bob_reg = bob_key.make_credential(
        &bob_start.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid,
            attestation: AttestationMode::TrustedPacked {
                ca: &ca,
                leaf_key: &leaf_key,
                cert_aaguid: Some(aaguid),
            },
        },
    );
    // Candidate ceremony cannot be passed to finish_enrolment directly.
    assert!(
        mgr.finish_enrolment(&store, &bob_start.registration_id, &bob_reg, now)
            .await
            .is_err()
    );

    // Re-run candidate attestation and finish as a candidate (still not active in DB).
    let bob_start = mgr
        .start_candidate_attestation(&store, "bob", TEST_ADMIN_TOKEN, now)
        .await
        .expect("start bob candidate attestation 2");
    let bob_reg = bob_key.make_credential(
        &bob_start.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid,
            attestation: AttestationMode::TrustedPacked {
                ca: &ca,
                leaf_key: &leaf_key,
                cert_aaguid: Some(aaguid),
            },
        },
    );
    let bob_rec = mgr
        .finish_candidate_attestation(&store, &bob_start.registration_id, &bob_reg, now)
        .await
        .expect("finish bob candidate attestation");
    assert_eq!(bob_rec.approver_id, "bob");
    assert_eq!(
        store.count_active_credentials().await.expect("count"),
        1,
        "candidate attestation must not activate key in fido2_credentials"
    );

    // Simulate governance approval inserting bob's sealed credential.
    store
        .insert_credential(&bob_rec, false)
        .await
        .expect("insert approved bob key");
    assert_eq!(store.count_active_credentials().await.expect("count"), 2);

    // Direct single-key revocation is refused under two-person governance.
    let revoke_chal = mgr
        .issue_key_revoke_challenge(&store, &bob_rec.credential_id_b64url, "alice", now)
        .await
        .expect("issue key_revoke nonce");
    let revoke_nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&revoke_chal.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32 bytes");
    let revoke_digest =
        compute_key_revoke_signing_digest(&bob_rec.credential_id_b64url, &revoke_nonce);
    let alice_revoke_proof = alice_key.sign_webauthn_proof(
        &revoke_digest,
        &revoke_chal.nonce_b64url,
        &AssertionLie::default(),
    );
    assert!(
        mgr.revoke_key(
            &store,
            &bob_rec.credential_id_b64url,
            &alice_revoke_proof,
            now,
        )
        .await
        .is_err(),
        "direct single-key revoke_key must be refused"
    );

    // Simulate governance-approved revocation at the store layer to verify triggers & enforcement.
    let revoked_at = now.to_rfc3339();
    let bob_revoked_seal = seal_key.seal_fields(
        &bob_rec.credential_id_b64url,
        &bob_rec.approver_id,
        &bob_rec.aaguid,
        &bob_rec.p256_pubkey_sec1_hex,
        &bob_rec.created_at_utc,
        Some(&revoked_at),
    );
    assert!(
        store
            .revoke_credential(
                &bob_rec.credential_id_b64url,
                &revoked_at,
                &bob_revoked_seal
            )
            .await
            .expect("revoke in store")
    );
    assert_eq!(store.count_active_credentials().await.expect("count"), 1);

    // SQLite trigger forbids un-revoking bob's key.
    let unrevoke_err = sqlx::query(
        "UPDATE fido2_credentials SET revoked_at_utc = NULL WHERE credential_id_b64url = ?1",
    )
    .bind(&bob_rec.credential_id_b64url)
    .execute(store.pool())
    .await;
    assert!(
        unrevoke_err.is_err(),
        "migration 0015 trigger must forbid un-revoking a credential"
    );

    // Bob's revoked key cannot request a nonce or verify a stage approval (even with an existing nonce).
    assert!(
        mgr.issue_unfreeze_challenge(&store, "bob", now)
            .await
            .is_err()
    );
    let fake_nonce = [0x61u8; 32];
    let fake_nonce_b64 = URL_SAFE_NO_PAD.encode(fake_nonce);
    store
        .insert_issued_nonce(&IssuedNonceRecord {
            nonce_b64url: fake_nonce_b64.clone(),
            purpose: NoncePurpose::ControlUnfreeze,
            subject: "global_freeze".to_owned(),
            approver_id: "bob".to_owned(),
            created_at_utc: now.to_rfc3339(),
            expires_at_utc: (now + Duration::minutes(5)).to_rfc3339(),
            used_at_utc: None,
        })
        .await
        .expect("insert test nonce");
    let bob_proof = bob_key.sign_webauthn_proof(
        &icy_guard::compute_unfreeze_signing_digest(&fake_nonce),
        &fake_nonce_b64,
        &AssertionLie::default(),
    );
    assert!(mgr.verify_unfreeze(&store, &bob_proof, now).await.is_err());

    // Re-attesting the same revoked credential ID must be refused.
    let re_start = mgr
        .start_candidate_attestation(&store, "bob", TEST_ADMIN_TOKEN, now)
        .await
        .expect("start re-attest");
    let re_reg = bob_key.make_credential(
        &re_start.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid,
            attestation: AttestationMode::TrustedPacked {
                ca: &ca,
                leaf_key: &leaf_key,
                cert_aaguid: Some(aaguid),
            },
        },
    );
    assert!(
        mgr.finish_candidate_attestation(&store, &re_start.registration_id, &re_reg, now)
            .await
            .is_err(),
        "duplicate credential ID (even revoked) must not be re-registered"
    );
}

#[tokio::test]
async fn credential_row_sealing_blocks_direct_sqlite_injection_and_tampering() {
    let (dir, store) = SqliteTestPasskeyStore::open_temp().await;
    let ca = TestAttestationCa::new(30, "Seal Test Root CA");
    let leaf_key = P256SigningKey::from_bytes(&[31u8; 32].into()).expect("leaf key");
    let (mgr, _) = setup_manager(&ca, &dir);
    let now = Utc::now();

    let alice_key = SoftwareHardwareKey::new(32, b"alice-sealed-key");
    let alice_rec = enrol_first_key(&mgr, &store, &ca, &leaf_key, &alice_key, "alice").await;

    // A PasskeyManager with a different device seal key rejects the sealed DB row.
    let other_device = DeviceKeyPair::generate("other-device");
    let other_mgr = PasskeyManager::new(
        TEST_ORIGIN,
        None,
        CredentialSealKey::from_device_key(&other_device),
        Some(TEST_ADMIN_TOKEN),
    )
    .expect("other manager");
    assert!(other_mgr.list_enrolled_keys(&store).await.is_err());
    assert!(other_mgr.export_approver_keys_map(&store).await.is_err());
    assert!(
        other_mgr
            .issue_unfreeze_challenge(&store, "alice", now)
            .await
            .is_err()
    );

    // SQLite triggers reject direct UPDATE on immutable identity columns or DELETE.
    for sql in [
        "UPDATE fido2_credentials SET approver_id = 'eve' WHERE credential_id_b64url = ?1",
        "UPDATE fido2_credentials SET p256_pubkey_sec1_hex = '0400' WHERE credential_id_b64url = ?1",
        "UPDATE fido2_credentials SET seal = '0000' WHERE credential_id_b64url = ?1",
        "DELETE FROM fido2_credentials WHERE credential_id_b64url = ?1",
    ] {
        assert!(
            sqlx::query(sql)
                .bind(&alice_rec.credential_id_b64url)
                .execute(store.pool())
                .await
                .is_err(),
            "trigger must reject: {sql}"
        );
    }

    // Attacker with direct SQLite write access injects a brand-new unsealed / forged-seal row.
    let mut attacker_key = SoftwareHardwareKey::new(33, b"attacker-injected-key");
    let forged_seal = "0".repeat(64);
    sqlx::query(
        "INSERT INTO fido2_credentials \
         (credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
          p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc) \
         VALUES (?1, 'mallory', ?2, '{}', ?3, 0, ?4, NULL, '2026-12-27T00:00:00Z')",
    )
    .bind(attacker_key.credential_id_b64url())
    .bind(ALLOWED_AAGUID)
    .bind(hex::encode(attacker_key.pubkey_sec1()))
    .bind(&forged_seal)
    .execute(store.pool())
    .await
    .expect("direct sqlite insert succeeds at SQL level");

    // PasskeyManager MUST fail closed on the forged row everywhere!
    assert!(mgr.list_enrolled_keys(&store).await.is_err());
    assert!(mgr.export_approver_keys_map(&store).await.is_err());
    assert!(
        mgr.issue_unfreeze_challenge(&store, "mallory", now)
            .await
            .is_err()
    );

    // Even if attacker also injects a nonce directly into SQLite, seal verification stops them.
    let nonce = [0x42u8; 32];
    let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
    store
        .insert_issued_nonce(&IssuedNonceRecord {
            nonce_b64url: nonce_b64.clone(),
            purpose: NoncePurpose::ControlUnfreeze,
            subject: "global_freeze".to_owned(),
            approver_id: "mallory".to_owned(),
            created_at_utc: now.to_rfc3339(),
            expires_at_utc: (now + Duration::minutes(5)).to_rfc3339(),
            used_at_utc: None,
        })
        .await
        .expect("insert nonce");
    let attacker_proof = attacker_key.sign_webauthn_proof(
        &icy_guard::compute_unfreeze_signing_digest(&nonce),
        &nonce_b64,
        &AssertionLie::default(),
    );
    let err = mgr
        .verify_unfreeze(&store, &attacker_proof, now)
        .await
        .expect_err("forged DB key must be rejected by external seal check");
    assert!(err.to_string().contains("seal"));
}

#[tokio::test]
async fn lying_software_authenticator_rejected_on_every_assertion_field() {
    let (dir, store) = SqliteTestPasskeyStore::open_temp().await;
    let ca = TestAttestationCa::new(40, "Lie Test Root CA");
    let leaf_key = P256SigningKey::from_bytes(&[41u8; 32].into()).expect("leaf key");
    let (mgr, _) = setup_manager(&ca, &dir);
    let now = Utc::now();
    let aaguid = Uuid::parse_str(ALLOWED_AAGUID).expect("uuid");

    // Enrol alice (normal counter key) and bob (second approver) and charlie (always-zero counter key).
    let mut alice_key = SoftwareHardwareKey::new(42, b"alice-lie-key");
    enrol_first_key(&mgr, &store, &ca, &leaf_key, &alice_key, "alice").await;

    // Attest and insert bob as a second approver for cross-approver assertion testing.
    let bob_start = mgr
        .start_candidate_attestation(&store, "bob", TEST_ADMIN_TOKEN, now)
        .await
        .expect("start bob candidate");
    let mut bob_key = SoftwareHardwareKey::new(43, b"bob-lie-key");
    let bob_reg = bob_key.make_credential(
        &bob_start.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid,
            attestation: AttestationMode::TrustedPacked {
                ca: &ca,
                leaf_key: &leaf_key,
                cert_aaguid: Some(aaguid),
            },
        },
    );
    let bob_rec = mgr
        .finish_candidate_attestation(&store, &bob_start.registration_id, &bob_reg, now)
        .await
        .expect("finish bob candidate");
    store
        .insert_credential(&bob_rec, false)
        .await
        .expect("insert bob");

    // Attest and insert charlie with an authenticator whose sign_count is always 0.
    let charlie_start = mgr
        .start_candidate_attestation(&store, "charlie", TEST_ADMIN_TOKEN, now)
        .await
        .expect("start charlie candidate");
    let mut charlie_zero_key = SoftwareHardwareKey::new(44, b"charlie-zero-counter-key");
    charlie_zero_key.always_zero_counter = true;
    let charlie_reg = charlie_zero_key.make_credential(
        &charlie_start.creation_options.public_key.challenge,
        &RegistrationLie {
            rp_id: FIDO2_RP_ID,
            origin: TEST_ORIGIN,
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
            aaguid,
            attestation: AttestationMode::TrustedPacked {
                ca: &ca,
                leaf_key: &leaf_key,
                cert_aaguid: Some(aaguid),
            },
        },
    );
    let charlie_rec = mgr
        .finish_candidate_attestation(&store, &charlie_start.registration_id, &charlie_reg, now)
        .await
        .expect("finish charlie candidate");
    store
        .insert_credential(&charlie_rec, false)
        .await
        .expect("insert charlie");

    let stage_a = "stage-item-A";
    let chal_a = compute_approval_challenge_sha256(stage_a, "args-a", "bundle");
    let chal_a_32: [u8; 32] = hex::decode(&chal_a).expect("hex").try_into().expect("32b");
    let stage_b = "stage-item-B";
    let chal_b = compute_approval_challenge_sha256(stage_b, "args-b", "bundle");

    // Advance alice's counter to 5 first via a legitimate approval.
    let init_chal = mgr
        .issue_stage_approve_challenge(&store, stage_a, &chal_a, "alice", now)
        .await
        .expect("issue init nonce");
    let init_nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&init_chal.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32b");
    let init_proof = alice_key.sign_webauthn_proof(
        &compute_approval_signing_digest(&chal_a_32, &init_nonce),
        &init_chal.nonce_b64url,
        &AssertionLie {
            counter_override: Some(5),
            ..Default::default()
        },
    );
    alice_key.sign_count = 5;
    mgr.verify_stage_approval(&store, stage_a, &chal_a, &init_proof, now)
        .await
        .expect("legitimate approval sets counter to 5");

    // 1. Reusing the exact same nonce twice MUST fail.
    assert!(
        mgr.verify_stage_approval(&store, stage_a, &chal_a, &init_proof, now)
            .await
            .is_err(),
        "reused nonce must be rejected"
    );

    // 2. Every field-level lie is rejected AND burns its nonce permanently.
    let field_lies: Vec<(&str, AssertionLie)> = vec![
        (
            "wrong rpId",
            AssertionLie {
                rp_id: "icy.local".to_owned(),
                ..Default::default()
            },
        ),
        (
            "UP clear",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UV,
                ..Default::default()
            },
        ),
        (
            "UV clear",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP,
                ..Default::default()
            },
        ),
        (
            "BE set",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_BE,
                ..Default::default()
            },
        ),
        (
            "BS set",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_BS,
                ..Default::default()
            },
        ),
        (
            "counter equal (5 == 5)",
            AssertionLie {
                counter_override: Some(5),
                ..Default::default()
            },
        ),
        (
            "counter lower (4 < 5)",
            AssertionLie {
                counter_override: Some(4),
                ..Default::default()
            },
        ),
        (
            "wrong origin (127.0.0.1)",
            AssertionLie {
                origin: "http://127.0.0.1:8737".to_owned(),
                ..Default::default()
            },
        ),
        (
            "wrong origin (evil.example)",
            AssertionLie {
                origin: "https://evil.example".to_owned(),
                ..Default::default()
            },
        ),
        (
            "wrong origin (wrong port)",
            AssertionLie {
                origin: "http://localhost:9999".to_owned(),
                ..Default::default()
            },
        ),
        (
            "changed clientDataJSON after signing",
            AssertionLie {
                tamper_client_data: true,
                ..Default::default()
            },
        ),
    ];

    for (label, lie) in field_lies {
        let issued = mgr
            .issue_stage_approve_challenge(&store, stage_a, &chal_a, "alice", now)
            .await
            .expect("issue nonce");
        let nonce_bytes: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&issued.nonce_b64url)
            .expect("nonce")
            .try_into()
            .expect("32b");
        let digest = compute_approval_signing_digest(&chal_a_32, &nonce_bytes);
        let bad_proof = alice_key.sign_webauthn_proof(&digest, &issued.nonce_b64url, &lie);

        assert!(
            mgr.verify_stage_approval(&store, stage_a, &chal_a, &bad_proof, now)
                .await
                .is_err(),
            "expected lie '{label}' to be rejected"
        );

        // Even retrying immediately with a GOOD proof on that same nonce MUST fail (nonce burned!).
        let retry_good =
            alice_key.sign_webauthn_proof(&digest, &issued.nonce_b64url, &AssertionLie::default());
        assert!(
            mgr.verify_stage_approval(&store, stage_a, &chal_a, &retry_good, now)
                .await
                .is_err(),
            "nonce from failed attempt '{label}' must stay burned"
        );
    }

    // 3. Nonce issued for stage-A submitted for stage-B MUST fail (and burn nonce).
    let stage_a_issued = mgr
        .issue_stage_approve_challenge(&store, stage_a, &chal_a, "alice", now)
        .await
        .expect("issue stage-A nonce");
    let stage_a_nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&stage_a_issued.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32b");
    let chal_b_32: [u8; 32] = hex::decode(&chal_b).expect("hex").try_into().expect("32b");
    let wrong_item_proof = alice_key.sign_webauthn_proof(
        &compute_approval_signing_digest(&chal_b_32, &stage_a_nonce),
        &stage_a_issued.nonce_b64url,
        &AssertionLie::default(),
    );
    assert!(
        mgr.verify_stage_approval(&store, stage_b, &chal_b, &wrong_item_proof, now)
            .await
            .is_err(),
        "nonce issued for stage-A must not approve stage-B"
    );

    // 4. Nonce issued for StageApprove submitted for ControlUnfreeze MUST fail.
    let approve_issued = mgr
        .issue_stage_approve_challenge(&store, stage_a, &chal_a, "alice", now)
        .await
        .expect("issue approve nonce");
    let approve_nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&approve_issued.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32b");
    let wrong_purpose_proof = alice_key.sign_webauthn_proof(
        &icy_guard::compute_unfreeze_signing_digest(&approve_nonce),
        &approve_issued.nonce_b64url,
        &AssertionLie::default(),
    );
    assert!(
        mgr.verify_unfreeze(&store, &wrong_purpose_proof, now)
            .await
            .is_err(),
        "stage_approve nonce must not unfreeze"
    );

    // 5. Expired nonce (> 5 minutes old) MUST fail.
    let exp_issued = mgr
        .issue_stage_approve_challenge(&store, stage_a, &chal_a, "alice", now)
        .await
        .expect("issue exp nonce");
    let exp_nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&exp_issued.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32b");
    let exp_proof = alice_key.sign_webauthn_proof(
        &compute_approval_signing_digest(&chal_a_32, &exp_nonce),
        &exp_issued.nonce_b64url,
        &AssertionLie::default(),
    );
    assert!(
        mgr.verify_stage_approval(
            &store,
            stage_a,
            &chal_a,
            &exp_proof,
            now + Duration::seconds(301),
        )
        .await
        .is_err(),
        "expired nonce must be rejected"
    );

    // 6. Another approver's key: nonce issued for alice signed with bob's key MUST fail.
    let alice_nonce_issued = mgr
        .issue_stage_approve_challenge(&store, stage_a, &chal_a, "alice", now)
        .await
        .expect("issue alice nonce");
    let alice_n: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&alice_nonce_issued.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32b");
    let bob_stealing_proof = bob_key.sign_webauthn_proof(
        &compute_approval_signing_digest(&chal_a_32, &alice_n),
        &alice_nonce_issued.nonce_b64url,
        &AssertionLie::default(),
    );
    assert!(
        mgr.verify_stage_approval(&store, stage_a, &chal_a, &bob_stealing_proof, now)
            .await
            .is_err(),
        "bob's key must not redeem alice's nonce"
    );

    // 7. Counter always 0 with an old proof: fresh proof works, old proof cannot be replayed
    // either with the old nonce OR spliced onto a new nonce!
    let c1 = mgr
        .issue_stage_approve_challenge(&store, stage_a, &chal_a, "charlie", now)
        .await
        .expect("charlie nonce 1");
    let c1_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&c1.nonce_b64url)
        .expect("nonce")
        .try_into()
        .expect("32b");
    let old_zero_proof = charlie_zero_key.sign_webauthn_proof(
        &compute_approval_signing_digest(&chal_a_32, &c1_bytes),
        &c1.nonce_b64url,
        &AssertionLie::default(),
    );
    let verified_zero = mgr
        .verify_stage_approval(&store, stage_a, &chal_a, &old_zero_proof, now)
        .await
        .expect("zero-counter key succeeds once with fresh nonce");
    assert_eq!(verified_zero.approver_id, "charlie");
    assert_eq!(verified_zero.sign_count, 0);

    // Replaying exact old proof fails (nonce 1 already consumed).
    assert!(
        mgr.verify_stage_approval(&store, stage_a, &chal_a, &old_zero_proof, now)
            .await
            .is_err(),
        "zero-counter old proof replay with old nonce must fail"
    );

    // Splicing old proof onto a brand-new nonce 2 fails (signature was over nonce 1!).
    let c2 = mgr
        .issue_stage_approve_challenge(&store, stage_a, &chal_a, "charlie", now)
        .await
        .expect("charlie nonce 2");
    let spliced_old_proof = match old_zero_proof {
        HardwareAssertionProof::WebAuthn {
            credential_id_b64url,
            authenticator_data_b64url,
            client_data_json_b64url,
            signature_b64url,
            ..
        } => HardwareAssertionProof::WebAuthn {
            credential_id_b64url,
            authenticator_data_b64url,
            client_data_json_b64url,
            signature_b64url,
            nonce_b64url: c2.nonce_b64url.clone(),
        },
        HardwareAssertionProof::Ctap2 { .. } => unreachable!(),
    };
    assert!(
        mgr.verify_stage_approval(&store, stage_a, &chal_a, &spliced_old_proof, now)
            .await
            .is_err(),
        "zero-counter old proof spliced onto a fresh nonce must fail"
    );
}

#[tokio::test]
async fn concurrent_same_counter_race_accepts_only_one() {
    let (dir, store) = SqliteTestPasskeyStore::open_temp().await;
    let ca = TestAttestationCa::new(50, "Race Test Root CA");
    let leaf_key = P256SigningKey::from_bytes(&[51u8; 32].into()).expect("leaf key");
    let (mgr, _) = setup_manager(&ca, &dir);
    let mgr = Arc::new(mgr);
    let now = Utc::now();

    let mut alice_key = SoftwareHardwareKey::new(52, b"alice-race-key");
    enrol_first_key(&mgr, &store, &ca, &leaf_key, &alice_key, "alice").await;

    let stage_id = "stage-race-1";
    let chal_hex = compute_approval_challenge_sha256(stage_id, "args", "bundle");
    let chal_32: [u8; 32] = hex::decode(&chal_hex)
        .expect("hex")
        .try_into()
        .expect("32b");

    // Two distinct valid nonces, both signed with the exact same hardware counter = 7.
    let n1 = mgr
        .issue_stage_approve_challenge(&store, stage_id, &chal_hex, "alice", now)
        .await
        .expect("nonce 1");
    let n2 = mgr
        .issue_stage_approve_challenge(&store, stage_id, &chal_hex, "alice", now)
        .await
        .expect("nonce 2");
    let b1: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n1.nonce_b64url)
        .expect("b1")
        .try_into()
        .expect("32b");
    let b2: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n2.nonce_b64url)
        .expect("b2")
        .try_into()
        .expect("32b");

    let lie = AssertionLie {
        counter_override: Some(7),
        ..Default::default()
    };
    let p1 = alice_key.sign_webauthn_proof(
        &compute_approval_signing_digest(&chal_32, &b1),
        &n1.nonce_b64url,
        &lie,
    );
    let p2 = alice_key.sign_webauthn_proof(
        &compute_approval_signing_digest(&chal_32, &b2),
        &n2.nonce_b64url,
        &lie,
    );

    let (r1, r2) = tokio::join!(
        mgr.verify_stage_approval(&store, stage_id, &chal_hex, &p1, now),
        mgr.verify_stage_approval(&store, stage_id, &chal_hex, &p2, now),
    );
    let successes = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    assert_eq!(
        successes, 1,
        "conditional UPDATE must allow only one of two same-counter assertions to succeed"
    );
}

#[test]
fn approval_page_has_strict_csp_escaped_dom_and_localhost_redirect() {
    // 1. HTML source hygiene: no unsafe DOM sinks, no external scripts/stylesheets, no inline handlers.
    for forbidden in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "onclick=",
        "onsubmit=",
        "http://",
        "https://",
    ] {
        if forbidden == "http://" {
            // Only allowed inside the plain-text localhost hint message string, never in src/href.
            assert!(
                !ADS_APPROVAL_PAGE_HTML.contains("src=\"http")
                    && !ADS_APPROVAL_PAGE_HTML.contains("href=\"http"),
                "page must not load external resources"
            );
            continue;
        }
        assert!(
            !ADS_APPROVAL_PAGE_HTML.contains(forbidden),
            "page.html must not contain '{forbidden}'"
        );
    }

    // 2. Per-response random CSP nonce, no unsafe-inline/unsafe-eval.
    let (html_1, csp_1) = render_approval_page();
    let (_html_2, csp_2) = render_approval_page();
    assert_ne!(csp_1, csp_2, "each response must get a fresh CSP nonce");
    assert!(!html_1.contains("__ICY_CSP_NONCE__"));
    assert!(csp_1.contains("default-src 'none'"));
    assert!(csp_1.contains("connect-src 'self'"));
    assert!(csp_1.contains("frame-ancestors 'none'"));
    assert!(!csp_1.contains("unsafe-inline"));
    assert!(!csp_1.contains("unsafe-eval"));

    let nonce_1 = csp_1
        .split("script-src 'nonce-")
        .nth(1)
        .and_then(|s| s.split('\'').next())
        .expect("script-src nonce");
    assert!(html_1.contains(&format!("<style nonce=\"{nonce_1}\">")));
    assert!(html_1.contains(&format!("<script nonce=\"{nonce_1}\">")));

    // 3. HTTP response on localhost:8737 succeeds with hardening headers.
    let ok_resp = approval_page_response(Some("localhost:8737"), "/ads");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        ok_resp
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert!(
        ok_resp
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY)
    );

    // 4. 127.0.0.1 and [::1] redirect to http://localhost:<port>.
    let v4_redir = approval_page_response(Some("127.0.0.1:8737"), "/ads");
    assert_eq!(v4_redir.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        v4_redir
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("http://localhost:8737/ads")
    );

    let v6_redir = approval_page_response(Some("[::1]:9000"), "/ads");
    assert_eq!(v6_redir.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        v6_redir
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("http://localhost:9000/ads")
    );

    // 5. Non-loopback or evil Host header is rejected 403 Forbidden.
    for bad_host in [
        "evil.example:8737",
        "evil.localhost:8737",
        "127.0.0.2:8737",
        "localhost:0",
    ] {
        let resp = approval_page_response(Some(bad_host), "/ads");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected host '{bad_host}' to be rejected"
        );
    }
}

#[cfg(feature = "usb-fido2")]
#[test]
fn ctap_hid_fido2_verifier_agrees_with_unified_verifier_on_preimage() {
    use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Assertion;
    use ctap_hid_fido2::public_key::{PublicKey, PublicKeyType};
    use icy_guard::fido2::verify_fido2_assertion;
    use icy_guard::{Fido2AssertionInput, Fido2Transport};

    let mut key = SoftwareHardwareKey::new(77, b"usb-compat-cred");
    let challenge_32 = [0x12u8; 32];
    let nonce_32 = [0x34u8; 32];
    let preimage = approval_signing_preimage(&challenge_32, &nonce_32);
    let expected_digest = compute_approval_signing_digest(&challenge_32, &nonce_32);

    let proof = key.sign_ctap2_proof(
        &preimage,
        &URL_SAFE_NO_PAD.encode(nonce_32),
        &AssertionLie::default(),
    );
    let HardwareAssertionProof::Ctap2 {
        credential_id_b64url,
        authenticator_data_b64url,
        signature_b64url,
        ..
    } = proof
    else {
        unreachable!();
    };

    let auth_data = URL_SAFE_NO_PAD
        .decode(&authenticator_data_b64url)
        .expect("auth_data");
    let sig_der = URL_SAFE_NO_PAD.decode(&signature_b64url).expect("sig");
    let pubkey_sec1 = key.pubkey_sec1();

    // 1. Verify with icy-guard's unified verifier.
    verify_fido2_assertion(&Fido2AssertionInput {
        rp_id: FIDO2_RP_ID,
        expected_credential_id: &credential_id_b64url,
        credential_id: &credential_id_b64url,
        expected_challenge: &expected_digest,
        p256_pubkey_sec1: &pubkey_sec1,
        authenticator_data: &auth_data,
        signature_der: &sig_der,
        transport: Fido2Transport::Ctap2,
    })
    .expect("icy-guard verifier passes");

    // 2. Verify with ctap-hid-fido2's own verifier passing `preimage` as `challenge`.
    let ctap_pk = PublicKey::with_der(&pubkey_sec1, PublicKeyType::Ecdsa256);
    let ctap_assertion = Assertion {
        rpid_hash: auth_data[..32].to_vec(),
        auth_data,
        signature: sig_der,
        ..Default::default()
    };
    assert!(
        ctap_hid_fido2::verifier::verify_assertion(
            FIDO2_RP_ID,
            &ctap_pk,
            &preimage,
            &ctap_assertion
        ),
        "ctap-hid-fido2 verifier must agree with icy-guard verifier when preimage is passed"
    );
}
