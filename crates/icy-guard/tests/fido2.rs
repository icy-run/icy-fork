//! Unit and adversarial tests for `icy_guard::fido2`.
//!
//! Includes the three FIDO2 verification tests from the specification plus a controllable software
//! authenticator capable of lying about every WebAuthn and CTAP2 field.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use icy_guard::fido2::{
    AUTH_DATA_FLAG_AT, AUTH_DATA_FLAG_BE, AUTH_DATA_FLAG_BS, AUTH_DATA_FLAG_ED, AUTH_DATA_FLAG_UP,
    AUTH_DATA_FLAG_UV, HardwareFido2Verifier, assert_device_bound_hardware_flags,
    assert_monotonic_sign_count, validate_localhost_origin, verify_fido2_assertion,
    verify_fido2_p256_assertion, verify_receipt_fido2_approval,
};
use icy_guard::{
    ApprovalRecord, FIDO2_RP_ID, Fido2AssertionInput, Fido2AssertionRecord, Fido2AssertionVerifier,
    Fido2Error, Fido2Transport, PolicyTier, approval_signing_preimage,
    compute_approval_challenge_sha256, compute_approval_signing_digest,
    compute_policy_reload_signing_digest, compute_stage_reject_signing_digest,
    compute_unfreeze_signing_digest, sha256_32,
};
use p256::ecdsa::{Signature as P256Sig, SigningKey as P256SigningKey, signature::Signer as _};

/// Controllable software FIDO2 authenticator for adversarial assertion testing.
struct SoftwareAuthenticator {
    signing_key: P256SigningKey,
    credential_id_b64url: String,
    sign_count: u32,
    always_zero_counter: bool,
}

#[derive(Clone)]
struct AssertionLie {
    rp_id: String,
    flags: u8,
    counter_override: Option<u32>,
    auth_data_tail: Vec<u8>,
    client_data_type: String,
    client_data_origin: String,
    client_data_challenge_override: Option<String>,
    cross_origin: Option<bool>,
    top_origin: Option<String>,
    extra_client_data_field: Option<(String, String)>,
    tamper_client_data_after_sign: bool,
    tamper_signature_tail: Vec<u8>,
    wrong_signer: bool,
}

impl Default for AssertionLie {
    fn default() -> Self {
        Self {
            rp_id: FIDO2_RP_ID.to_owned(),
            flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
            counter_override: None,
            auth_data_tail: Vec::new(),
            client_data_type: "webauthn.get".to_owned(),
            client_data_origin: "http://localhost:8737".to_owned(),
            client_data_challenge_override: None,
            cross_origin: Some(false),
            top_origin: None,
            extra_client_data_field: None,
            tamper_client_data_after_sign: false,
            tamper_signature_tail: Vec::new(),
            wrong_signer: false,
        }
    }
}

struct GeneratedWebAuthnAssertion {
    credential_id_b64url: String,
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature_der: Vec<u8>,
}

struct GeneratedCtap2Assertion {
    credential_id_b64url: String,
    authenticator_data: Vec<u8>,
    signature_der: Vec<u8>,
}

impl SoftwareAuthenticator {
    fn new(seed: u8, cred_id_bytes: &[u8]) -> Self {
        let signing_key =
            P256SigningKey::from_bytes(&[seed; 32].into()).expect("valid test P-256 key");
        Self {
            signing_key,
            credential_id_b64url: URL_SAFE_NO_PAD.encode(cred_id_bytes),
            sign_count: 0,
            always_zero_counter: false,
        }
    }

    fn pubkey_sec1(&self) -> Vec<u8> {
        self.signing_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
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

    fn build_auth_data(&mut self, lie: &AssertionLie) -> Vec<u8> {
        let counter = self.next_counter(lie.counter_override);
        let mut auth_data = Vec::with_capacity(37 + lie.auth_data_tail.len());
        auth_data.extend_from_slice(&sha256_32(lie.rp_id.as_bytes()));
        auth_data.push(lie.flags);
        auth_data.extend_from_slice(&counter.to_be_bytes());
        auth_data.extend_from_slice(&lie.auth_data_tail);
        auth_data
    }

    fn sign_raw(
        &self,
        auth_data: &[u8],
        client_data_hash: &[u8; 32],
        lie: &AssertionLie,
    ) -> Vec<u8> {
        let mut payload = Vec::with_capacity(auth_data.len() + 32);
        payload.extend_from_slice(auth_data);
        payload.extend_from_slice(client_data_hash);

        let sig: P256Sig = if lie.wrong_signer {
            let other = P256SigningKey::from_bytes(&[0x55u8; 32].into()).expect("other key");
            other.sign(&payload)
        } else {
            self.signing_key.sign(&payload)
        };
        let mut der = sig.to_der().as_bytes().to_vec();
        der.extend_from_slice(&lie.tamper_signature_tail);
        der
    }

    fn sign_webauthn(
        &mut self,
        expected_challenge: &[u8; 32],
        lie: &AssertionLie,
    ) -> GeneratedWebAuthnAssertion {
        let auth_data = self.build_auth_data(lie);
        let challenge_str = lie
            .client_data_challenge_override
            .clone()
            .unwrap_or_else(|| URL_SAFE_NO_PAD.encode(expected_challenge));

        let mut map = serde_json::Map::new();
        map.insert(
            "type".to_owned(),
            serde_json::Value::String(lie.client_data_type.clone()),
        );
        map.insert(
            "challenge".to_owned(),
            serde_json::Value::String(challenge_str),
        );
        map.insert(
            "origin".to_owned(),
            serde_json::Value::String(lie.client_data_origin.clone()),
        );
        if let Some(co) = lie.cross_origin {
            map.insert("crossOrigin".to_owned(), serde_json::Value::Bool(co));
        }
        if let Some(top) = &lie.top_origin {
            map.insert(
                "topOrigin".to_owned(),
                serde_json::Value::String(top.clone()),
            );
        }
        if let Some((k, v)) = &lie.extra_client_data_field {
            map.insert(k.clone(), serde_json::Value::String(v.clone()));
        }

        let mut client_data_json =
            serde_json::to_vec(&serde_json::Value::Object(map)).expect("serialize clientDataJSON");
        let cdh = sha256_32(&client_data_json);
        let signature_der = self.sign_raw(&auth_data, &cdh, lie);

        if lie.tamper_client_data_after_sign {
            client_data_json.push(b' ');
        }

        GeneratedWebAuthnAssertion {
            credential_id_b64url: self.credential_id_b64url.clone(),
            authenticator_data: auth_data,
            client_data_json,
            signature_der,
        }
    }

    /// Emulates `ctap-hid-fido2::GetAssertionArgsBuilder::new(rp_id, &preimage)`, which computes
    /// `clientDataHash = SHA-256(preimage)` before asking the CTAP2 authenticator to sign
    /// `authenticatorData || clientDataHash`.
    fn sign_ctap2_preimage(
        &mut self,
        preimage: &[u8],
        lie: &AssertionLie,
    ) -> GeneratedCtap2Assertion {
        let auth_data = self.build_auth_data(lie);
        let client_data_hash = sha256_32(preimage);
        let signature_der = self.sign_raw(&auth_data, &client_data_hash, lie);
        GeneratedCtap2Assertion {
            credential_id_b64url: self.credential_id_b64url.clone(),
            authenticator_data: auth_data,
            signature_der,
        }
    }
}

// ---------------------------------------------------------------------------
// Specification §10 required FIDO2 tests
// ---------------------------------------------------------------------------

#[test]
fn rejects_synced_passkey_flags() {
    let mut auth_data = vec![0u8; 37];
    auth_data[32] = 0x01 | 0x04 | 0x08; // UP + UV + BE (synced!)
    assert_eq!(
        assert_device_bound_hardware_flags(&auth_data),
        Err(Fido2Error::SyncedPasskeyRejected)
    );
}

#[test]
fn rejects_cloned_sign_count() {
    assert_eq!(
        assert_monotonic_sign_count(42, 42),
        Err(Fido2Error::SignCountCloneDetected {
            stored: 42,
            received: 42
        })
    );
    assert!(assert_monotonic_sign_count(42, 43).is_ok());
}

#[test]
fn verifies_offline_p256_hardware_assertion() {
    let sk = P256SigningKey::from_bytes(&[7u8; 32].into()).expect("valid P-256 signing key");
    let pubkey_sec1 = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();

    let mut auth_data = vec![0u8; 37];
    auth_data[32] = 0x01 | 0x04; // UP + UV, BE=0, BS=0
    auth_data[36] = 1; // sign_count = 1
    let challenge = [0xABu8; 32];

    let mut payload = auth_data.clone();
    payload.extend_from_slice(&challenge);
    let sig: P256Sig = sk.sign(&payload);

    assert!(
        verify_fido2_p256_assertion(
            &pubkey_sec1,
            &auth_data,
            &challenge,
            sig.to_der().as_bytes()
        )
        .is_ok()
    );
}

// ---------------------------------------------------------------------------
// Unified verifier: WebAuthn + CTAP2 + lying software authenticator
// ---------------------------------------------------------------------------

#[test]
fn unified_verifier_accepts_valid_webauthn_and_ctap2_assertions_for_same_key() {
    let mut key = SoftwareAuthenticator::new(11, b"cred-hardware-key-001");
    let pubkey = key.pubkey_sec1();
    let stage_challenge = [0x22u8; 32];
    let nonce = [0x33u8; 32];
    let preimage = approval_signing_preimage(&stage_challenge, &nonce);
    let expected_digest = compute_approval_signing_digest(&stage_challenge, &nonce);

    // 1. Browser WebAuthn path (online exact origin + offline localhost check).
    let web = key.sign_webauthn(&expected_digest, &AssertionLie::default());
    let verifier = HardwareFido2Verifier;
    let verified_web = verifier
        .verify_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &web.credential_id_b64url,
            expected_challenge: &expected_digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &web.authenticator_data,
            signature_der: &web.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &web.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        })
        .expect("valid webauthn assertion passes");
    assert_eq!(verified_web.sign_count, 1);

    // Offline verification (expected_origin = None) still enforces valid localhost origin.
    verify_fido2_assertion(&Fido2AssertionInput {
        rp_id: FIDO2_RP_ID,
        expected_credential_id: &key.credential_id_b64url,
        credential_id: &web.credential_id_b64url,
        expected_challenge: &expected_digest,
        p256_pubkey_sec1: &pubkey,
        authenticator_data: &web.authenticator_data,
        signature_der: &web.signature_der,
        transport: Fido2Transport::WebAuthn {
            client_data_json: &web.client_data_json,
            expected_origin: None,
        },
    })
    .expect("offline webauthn assertion passes");

    // 2. Direct USB CTAP2 path using the exact same credential and rpId = "localhost".
    let usb = key.sign_ctap2_preimage(&preimage, &AssertionLie::default());
    let verified_usb = verifier
        .verify_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &usb.credential_id_b64url,
            expected_challenge: &expected_digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &usb.authenticator_data,
            signature_der: &usb.signature_der,
            transport: Fido2Transport::Ctap2,
        })
        .expect("valid ctap2 assertion passes");
    assert_eq!(verified_usb.sign_count, 2);
}

#[test]
fn rejects_wrong_rp_id_and_wrong_credential_id() {
    let mut key = SoftwareAuthenticator::new(13, b"cred-alice");
    let pubkey = key.pubkey_sec1();
    let digest = compute_approval_signing_digest(&[0x10; 32], &[0x20; 32]);

    // Wrong rpId ("icy.local" instead of "localhost") on both WebAuthn and CTAP2.
    let bad_rp = AssertionLie {
        rp_id: "icy.local".to_owned(),
        ..Default::default()
    };
    let web = key.sign_webauthn(&digest, &bad_rp);
    assert_eq!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &web.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &web.authenticator_data,
            signature_der: &web.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &web.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::RpIdHashMismatch)
    );

    let usb = key.sign_ctap2_preimage(
        &approval_signing_preimage(&[0x10; 32], &[0x20; 32]),
        &bad_rp,
    );
    assert_eq!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &usb.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &usb.authenticator_data,
            signature_der: &usb.signature_der,
            transport: Fido2Transport::Ctap2,
        }),
        Err(Fido2Error::RpIdHashMismatch)
    );

    // Wrong credential ID presented.
    let good = key.sign_webauthn(&digest, &AssertionLie::default());
    assert_eq!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: "different-cred-id",
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &good.authenticator_data,
            signature_der: &good.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &good.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::CredentialIdMismatch)
    );
}

#[test]
fn rejects_missing_up_missing_uv_be_bs_short_and_trailing_auth_data() {
    let mut key = SoftwareAuthenticator::new(17, b"cred-flags");
    let pubkey = key.pubkey_sec1();
    let digest = compute_unfreeze_signing_digest(&[0x44; 32]);

    let cases = [
        (
            "UP clear (UV only)",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UV,
                ..Default::default()
            },
            Fido2Error::UserPresenceRequired,
        ),
        (
            "UV clear (UP only)",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP,
                ..Default::default()
            },
            Fido2Error::UserVerificationRequired,
        ),
        (
            "BE set",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_BE,
                ..Default::default()
            },
            Fido2Error::SyncedPasskeyRejected,
        ),
        (
            "BS set",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_BS,
                ..Default::default()
            },
            Fido2Error::SyncedPasskeyRejected,
        ),
        (
            "BE + BS set",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP
                    | AUTH_DATA_FLAG_UV
                    | AUTH_DATA_FLAG_BE
                    | AUTH_DATA_FLAG_BS,
                ..Default::default()
            },
            Fido2Error::SyncedPasskeyRejected,
        ),
        (
            "AT set on assertion",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_AT,
                ..Default::default()
            },
            Fido2Error::AuthDataTrailingBytes,
        ),
        (
            "trailing byte without ED",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV,
                auth_data_tail: vec![0x00],
                ..Default::default()
            },
            Fido2Error::AuthDataTrailingBytes,
        ),
        (
            "ED set but empty extensions",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_ED,
                auth_data_tail: Vec::new(),
                ..Default::default()
            },
            Fido2Error::AuthDataTrailingBytes,
        ),
        (
            "ED set with non-map CBOR (integer)",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_ED,
                auth_data_tail: vec![0x01],
                ..Default::default()
            },
            Fido2Error::AuthDataTrailingBytes,
        ),
        (
            "ED set with valid CBOR map plus 1 trailing garbage byte",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_ED,
                // 0xa1 0x61 'a' 0x01 = {"a": 1}, followed by extra 0x00
                auth_data_tail: vec![0xa1, 0x61, b'a', 0x01, 0x00],
                ..Default::default()
            },
            Fido2Error::AuthDataTrailingBytes,
        ),
        (
            "ED set with truncated CBOR map",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_ED,
                auth_data_tail: vec![0xa1, 0x61, b'a'],
                ..Default::default()
            },
            Fido2Error::AuthDataTrailingBytes,
        ),
        (
            "ED set with indefinite-length CBOR map",
            AssertionLie {
                flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_ED,
                auth_data_tail: vec![0xbf, 0xff],
                ..Default::default()
            },
            Fido2Error::AuthDataTrailingBytes,
        ),
    ];

    for (label, lie, expected_err) in cases {
        let assertion = key.sign_webauthn(&digest, &lie);
        let res = verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &assertion.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &assertion.authenticator_data,
            signature_der: &assertion.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &assertion.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        });
        assert_eq!(res, Err(expected_err), "case '{label}' failed");
    }

    // Valid ED=1 with an exact definite-length CBOR map {"uvm": [1]} succeeds.
    let valid_ed = AssertionLie {
        flags: AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV | AUTH_DATA_FLAG_ED,
        auth_data_tail: vec![0xa1, 0x63, b'u', b'v', b'm', 0x81, 0x01],
        ..Default::default()
    };
    let ok_ed = key.sign_webauthn(&digest, &valid_ed);
    assert!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &ok_ed.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &ok_ed.authenticator_data,
            signature_der: &ok_ed.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &ok_ed.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        })
        .is_ok()
    );

    // Too short authenticatorData (< 37 bytes).
    assert_eq!(
        assert_device_bound_hardware_flags(&[0u8; 36]),
        Err(Fido2Error::AuthDataTooShort)
    );
}

#[test]
fn rejects_wrong_origin_type_challenge_cross_origin_changed_and_malformed_client_data() {
    let mut key = SoftwareAuthenticator::new(19, b"cred-webauthn");
    let pubkey = key.pubkey_sec1();
    let digest = compute_approval_signing_digest(&[0x55; 32], &[0x66; 32]);

    // Wrong origins (including 127.0.0.1, subdomains, suffixes, wrong port, path, null).
    for bad_origin in [
        "http://127.0.0.1:8737",
        "https://127.0.0.1:8737",
        "http://[::1]:8737",
        "https://evil.example",
        "http://evil.localhost:8737",
        "http://localhost.evil.com:8737",
        "http://localhost:9999",
        "http://localhost:0",
        "http://localhost:08737",
        "http://localhost:8737/",
        "http://localhost:8737/ads",
        "http://user@localhost:8737",
        "null",
        "",
    ] {
        let lie = AssertionLie {
            client_data_origin: bad_origin.to_owned(),
            ..Default::default()
        };
        let a = key.sign_webauthn(&digest, &lie);
        let res = verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &a.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &a.authenticator_data,
            signature_der: &a.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &a.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        });
        assert_eq!(
            res,
            Err(Fido2Error::ClientDataOriginMismatch),
            "expected bad origin '{bad_origin}' to be rejected"
        );
    }

    // Offline origin validator also rejects 127.0.0.1 and accepts localhost[:port].
    assert!(validate_localhost_origin("http://localhost:8737").is_ok());
    assert!(validate_localhost_origin("https://localhost:8443").is_ok());
    assert!(validate_localhost_origin("http://localhost").is_ok());
    assert!(validate_localhost_origin("http://127.0.0.1:8737").is_err());
    assert!(validate_localhost_origin("http://evil.localhost:8737").is_err());

    // Wrong type ("webauthn.create").
    let bad_type = key.sign_webauthn(
        &digest,
        &AssertionLie {
            client_data_type: "webauthn.create".to_owned(),
            ..Default::default()
        },
    );
    assert_eq!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &bad_type.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &bad_type.authenticator_data,
            signature_der: &bad_type.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &bad_type.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::ClientDataTypeMismatch)
    );

    // Wrong challenge (including padded base64url).
    let padded_challenge = format!("{}=", URL_SAFE_NO_PAD.encode(digest));
    for bad_chal in [
        URL_SAFE_NO_PAD.encode([0x99u8; 32]),
        padded_challenge,
        "not-valid-base64!!!".to_owned(),
    ] {
        let a = key.sign_webauthn(
            &digest,
            &AssertionLie {
                client_data_challenge_override: Some(bad_chal),
                ..Default::default()
            },
        );
        assert_eq!(
            verify_fido2_assertion(&Fido2AssertionInput {
                rp_id: FIDO2_RP_ID,
                expected_credential_id: &key.credential_id_b64url,
                credential_id: &a.credential_id_b64url,
                expected_challenge: &digest,
                p256_pubkey_sec1: &pubkey,
                authenticator_data: &a.authenticator_data,
                signature_der: &a.signature_der,
                transport: Fido2Transport::WebAuthn {
                    client_data_json: &a.client_data_json,
                    expected_origin: Some("http://localhost:8737"),
                },
            }),
            Err(Fido2Error::ClientDataChallengeMismatch)
        );
    }

    // crossOrigin = true and topOrigin present.
    let cross = key.sign_webauthn(
        &digest,
        &AssertionLie {
            cross_origin: Some(true),
            ..Default::default()
        },
    );
    assert_eq!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &cross.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &cross.authenticator_data,
            signature_der: &cross.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &cross.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::ClientDataCrossOriginRejected)
    );

    let top_origin = key.sign_webauthn(
        &digest,
        &AssertionLie {
            top_origin: Some("https://evil.example".to_owned()),
            ..Default::default()
        },
    );
    assert_eq!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &top_origin.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &top_origin.authenticator_data,
            signature_der: &top_origin.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &top_origin.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::ClientDataCrossOriginRejected)
    );

    // Changed clientDataJSON after signing fails P-256 verification.
    let tampered = key.sign_webauthn(
        &digest,
        &AssertionLie {
            tamper_client_data_after_sign: true,
            ..Default::default()
        },
    );
    assert_eq!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &tampered.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &tampered.authenticator_data,
            signature_der: &tampered.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &tampered.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::AssertionVerifyFailed)
    );

    // Extra browser-added keys in clientDataJSON (per WebAuthn §5.8.1) still pass when signed.
    let extra_ok = key.sign_webauthn(
        &digest,
        &AssertionLie {
            extra_client_data_field: Some((
                "other_keys_can_be_added_here".to_owned(),
                "do not compare against a template".to_owned(),
            )),
            ..Default::default()
        },
    );
    assert!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &extra_ok.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &extra_ok.authenticator_data,
            signature_der: &extra_ok.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &extra_ok.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        })
        .is_ok()
    );

    // Duplicate key in clientDataJSON or trailing garbage after JSON is rejected.
    let dup_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://evil.example","origin":"http://localhost:8737"}}"#,
        URL_SAFE_NO_PAD.encode(digest)
    );
    let auth_data = key.build_auth_data(&AssertionLie::default());
    let dup_sig = key.sign_raw(
        &auth_data,
        &sha256_32(dup_json.as_bytes()),
        &AssertionLie::default(),
    );
    assert!(matches!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &key.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &auth_data,
            signature_der: &dup_sig,
            transport: Fido2Transport::WebAuthn {
                client_data_json: dup_json.as_bytes(),
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::InvalidClientDataJson(_))
    ));

    let trailing_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"http://localhost:8737"}}junk"#,
        URL_SAFE_NO_PAD.encode(digest)
    );
    let tr_sig = key.sign_raw(
        &auth_data,
        &sha256_32(trailing_json.as_bytes()),
        &AssertionLie::default(),
    );
    assert!(matches!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &key.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &auth_data,
            signature_der: &tr_sig,
            transport: Fido2Transport::WebAuthn {
                client_data_json: trailing_json.as_bytes(),
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::InvalidClientDataJson(_))
    ));
}

#[test]
fn rejects_trailing_signature_bytes_non_der_signature_and_bad_pubkey() {
    let mut key = SoftwareAuthenticator::new(23, b"cred-sig");
    let pubkey = key.pubkey_sec1();
    let digest = compute_policy_reload_signing_digest(PolicyTier::Auto, &[0x77; 32], &[0x88; 32]);

    // Trailing byte appended to a valid DER signature.
    let trailed = key.sign_webauthn(
        &digest,
        &AssertionLie {
            tamper_signature_tail: vec![0x00],
            ..Default::default()
        },
    );
    assert_eq!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &trailed.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &trailed.authenticator_data,
            signature_der: &trailed.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &trailed.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::InvalidSignature)
    );

    // Non-canonical DER length encoding.
    let non_canonical_der = [0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    assert_eq!(
        verify_fido2_p256_assertion(
            &pubkey,
            &trailed.authenticator_data,
            &digest,
            &non_canonical_der
        ),
        Err(Fido2Error::InvalidSignature)
    );

    // Wrong signing key.
    let wrong_sig = key.sign_webauthn(
        &digest,
        &AssertionLie {
            wrong_signer: true,
            ..Default::default()
        },
    );
    assert_eq!(
        verify_fido2_assertion(&Fido2AssertionInput {
            rp_id: FIDO2_RP_ID,
            expected_credential_id: &key.credential_id_b64url,
            credential_id: &wrong_sig.credential_id_b64url,
            expected_challenge: &digest,
            p256_pubkey_sec1: &pubkey,
            authenticator_data: &wrong_sig.authenticator_data,
            signature_der: &wrong_sig.signature_der,
            transport: Fido2Transport::WebAuthn {
                client_data_json: &wrong_sig.client_data_json,
                expected_origin: Some("http://localhost:8737"),
            },
        }),
        Err(Fido2Error::AssertionVerifyFailed)
    );

    // Compressed SEC1 point (33 bytes) and truncated key must be rejected.
    let compressed = key
        .signing_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();
    let valid = key.sign_webauthn(&digest, &AssertionLie::default());
    assert_eq!(
        verify_fido2_p256_assertion(
            &compressed,
            &valid.authenticator_data,
            &digest,
            &valid.signature_der
        ),
        Err(Fido2Error::InvalidPublicKey)
    );
    assert_eq!(
        verify_fido2_p256_assertion(
            &pubkey[..64],
            &valid.authenticator_data,
            &digest,
            &valid.signature_der
        ),
        Err(Fido2Error::InvalidPublicKey)
    );
}

#[test]
fn counter_monotonicity_covers_equal_lower_regression_and_zero_counter_devices() {
    // Zero-to-zero is allowed at counter layer (server single-use nonce stops replay).
    assert!(assert_monotonic_sign_count(0, 0).is_ok());
    assert!(assert_monotonic_sign_count(0, 1).is_ok());
    assert!(assert_monotonic_sign_count(1, 2).is_ok());

    assert_eq!(
        assert_monotonic_sign_count(1, 0),
        Err(Fido2Error::SignCountCloneDetected {
            stored: 1,
            received: 0
        })
    );
    assert_eq!(
        assert_monotonic_sign_count(5, 5),
        Err(Fido2Error::SignCountCloneDetected {
            stored: 5,
            received: 5
        })
    );
    assert_eq!(
        assert_monotonic_sign_count(5, 4),
        Err(Fido2Error::SignCountCloneDetected {
            stored: 5,
            received: 4
        })
    );
}

#[test]
fn receipt_fido2_approval_offline_check_verifies_webauthn_and_ctap2_and_rejects_cross_purpose() {
    let mut key = SoftwareAuthenticator::new(29, b"cred-offline-receipt");
    let pubkey = key.pubkey_sec1();
    let challenge_hex = compute_approval_challenge_sha256("stage-1", "args-hash", "bundle-hash");
    let challenge_32: [u8; 32] = hex::decode(&challenge_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let nonce = [0x9Au8; 32];
    let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
    let approve_digest = compute_approval_signing_digest(&challenge_32, &nonce);

    // WebAuthn receipt record passes offline verification.
    let web = key.sign_webauthn(&approve_digest, &AssertionLie::default());
    let web_approval = ApprovalRecord {
        stage_id: "stage-1".to_owned(),
        method: "webauthn".to_owned(),
        approver_id: "alice".to_owned(),
        approved_at_utc: "2026-12-27T00:00:00Z".to_owned(),
        challenge_sha256: challenge_hex.clone(),
        fido2: Some(Fido2AssertionRecord {
            credential_id_b64url: web.credential_id_b64url.clone(),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&web.authenticator_data),
            nonce_b64url: nonce_b64.clone(),
            client_data_json_b64url: Some(URL_SAFE_NO_PAD.encode(&web.client_data_json)),
            signature_b64url: URL_SAFE_NO_PAD.encode(&web.signature_der),
        }),
        totp_window_unix: None,
        seen_values: None,
    };
    assert_eq!(
        verify_receipt_fido2_approval(&web_approval, &pubkey, None)
            .expect("offline webauthn receipt passes")
            .sign_count,
        1
    );

    // Missing client_data_json_b64url on a webauthn receipt is refused.
    let mut missing_cd = web_approval.clone();
    missing_cd
        .fido2
        .as_mut()
        .expect("fido2")
        .client_data_json_b64url = None;
    assert!(verify_receipt_fido2_approval(&missing_cd, &pubkey, None).is_err());

    // CTAP2 receipt record passes offline verification.
    let preimage = approval_signing_preimage(&challenge_32, &nonce);
    let usb = key.sign_ctap2_preimage(&preimage, &AssertionLie::default());
    let usb_approval = ApprovalRecord {
        stage_id: "stage-1".to_owned(),
        method: "ctap2".to_owned(),
        approver_id: "alice".to_owned(),
        approved_at_utc: "2026-12-27T00:00:00Z".to_owned(),
        challenge_sha256: challenge_hex.clone(),
        fido2: Some(Fido2AssertionRecord {
            credential_id_b64url: usb.credential_id_b64url.clone(),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&usb.authenticator_data),
            nonce_b64url: nonce_b64.clone(),
            client_data_json_b64url: None,
            signature_b64url: URL_SAFE_NO_PAD.encode(&usb.signature_der),
        }),
        totp_window_unix: None,
        seen_values: None,
    };
    assert_eq!(
        verify_receipt_fido2_approval(&usb_approval, &pubkey, None)
            .expect("offline ctap2 receipt passes")
            .sign_count,
        2
    );

    // Cross-purpose replay: a signature over stage_reject cannot verify as stage_approve.
    let reject_digest = compute_stage_reject_signing_digest(&challenge_32, &nonce);
    let reject_web = key.sign_webauthn(&reject_digest, &AssertionLie::default());
    let cross_purpose = ApprovalRecord {
        stage_id: "stage-1".to_owned(),
        method: "webauthn".to_owned(),
        approver_id: "alice".to_owned(),
        approved_at_utc: "2026-12-27T00:00:00Z".to_owned(),
        challenge_sha256: challenge_hex,
        fido2: Some(Fido2AssertionRecord {
            credential_id_b64url: reject_web.credential_id_b64url,
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&reject_web.authenticator_data),
            nonce_b64url: nonce_b64,
            client_data_json_b64url: Some(URL_SAFE_NO_PAD.encode(&reject_web.client_data_json)),
            signature_b64url: URL_SAFE_NO_PAD.encode(&reject_web.signature_der),
        }),
        totp_window_unix: None,
        seen_values: None,
    };
    assert_eq!(
        verify_receipt_fido2_approval(&cross_purpose, &pubkey, None),
        Err(Fido2Error::ClientDataChallengeMismatch)
    );
}
