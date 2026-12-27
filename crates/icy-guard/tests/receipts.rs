#![forbid(unsafe_code)]

//! Comprehensive tests for canonical RFC 8785 JCS spend receipts, strict Ed25519 verification,
//! per-profile hash-chain integrity, offline hardware FIDO2 / TOTP / auto accounting, and
//! published RFC 8785 test vectors.

use std::collections::BTreeMap;
use std::fs;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use icy_guard::contracts::{
    ActorRecord, ApprovalRecord, CEDAR_VERSION, FIDO2_RP_ID, Fido2AssertionInput,
    Fido2AssertionRecord, Fido2AssertionVerifier, Fido2Error, Fido2Transport, PacketVerifyExit,
    PolicyEvalRecord, ReceiptError, ReceiptSignature, RequestRecord, SPEND_RECEIPT_ALGORITHM,
    SPEND_RECEIPT_CANONICALIZATION, SPEND_RECEIPT_SCHEMA_VERSION, SignedSpendReceipt,
    SpendReceiptPayload, SpendReceiptRow, StageSeenValues, UpstreamResponseRecord,
    VerifiedFido2Assertion, canonical_jcs_bytes, canonical_jcs_sha256,
    compute_approval_challenge_sha256, compute_approval_signing_digest,
    compute_stage_challenge_sha256, sha256_32, sha256_hex,
};
use icy_guard::packet::{
    PacketVerifyOptions, decode_p256_pubkey_sec1_hex, format_receipts_ndjson,
    format_verification_report, parse_approver_keys_json, verify_packet_file, verify_packet_str,
};
use icy_guard::spend_receipt::{
    decode_verifying_key_b64url, encode_verifying_key_b64url, receipt_from_row, sign_receipt,
    sign_receipt_with_jcs, spend_receipt_key_id, verify_receipt,
};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{
    DerSignature, Signature as P256Signature, SigningKey as P256SigningKey,
    VerifyingKey as P256VerifyingKey,
};
use serde_json::{Value, json};
use tempfile::tempdir;

/// Complete software P-256 FIDO2 assertion verifier used to exercise the `Fido2AssertionVerifier`
/// contract end to end in `icy-guard` receipt tests.
struct SoftwareFido2Verifier;

impl Fido2AssertionVerifier for SoftwareFido2Verifier {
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
        if input.authenticator_data[..32] != sha256_32(input.rp_id.as_bytes()) {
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

        let client_data_hash = match input.transport {
            Fido2Transport::Ctap2 => *input.expected_challenge,
            Fido2Transport::WebAuthn {
                client_data_json,
                expected_origin,
            } => {
                let parsed: Value = serde_json::from_slice(client_data_json)
                    .map_err(|e| Fido2Error::InvalidClientDataJson(e.to_string()))?;
                if parsed.get("type").and_then(Value::as_str) != Some("webauthn.get") {
                    return Err(Fido2Error::ClientDataTypeMismatch);
                }
                let expected_b64 = URL_SAFE_NO_PAD.encode(input.expected_challenge);
                if parsed.get("challenge").and_then(Value::as_str) != Some(expected_b64.as_str()) {
                    return Err(Fido2Error::ClientDataChallengeMismatch);
                }
                let origin = parsed
                    .get("origin")
                    .and_then(Value::as_str)
                    .ok_or(Fido2Error::ClientDataOriginMismatch)?;
                if let Some(expected) = expected_origin {
                    if origin != expected {
                        return Err(Fido2Error::ClientDataOriginMismatch);
                    }
                } else if !origin.starts_with("http://localhost:") && origin != "http://localhost" {
                    return Err(Fido2Error::ClientDataOriginMismatch);
                }
                if parsed.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
                    return Err(Fido2Error::ClientDataCrossOriginRejected);
                }
                sha256_32(client_data_json)
            }
        };

        let vk = P256VerifyingKey::from_sec1_bytes(input.p256_pubkey_sec1)
            .map_err(|_| Fido2Error::InvalidPublicKey)?;
        let der = DerSignature::from_bytes(input.signature_der)
            .map_err(|_| Fido2Error::InvalidSignature)?;
        let mut signed = Vec::with_capacity(input.authenticator_data.len() + 32);
        signed.extend_from_slice(input.authenticator_data);
        signed.extend_from_slice(&client_data_hash);
        vk.verify(&signed, &der)
            .map_err(|_| Fido2Error::AssertionVerifyFailed)?;

        Ok(VerifiedFido2Assertion { sign_count })
    }
}

fn gateway_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn p256_key(seed: u8) -> (P256SigningKey, String) {
    let sk = P256SigningKey::from_bytes(&[seed; 32].into()).expect("valid P-256 seed");
    let pubkey_hex = hex::encode(sk.verifying_key().to_sec1_point(false).as_bytes());
    (sk, pubkey_hex)
}

fn make_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&sha256_32(rp_id.as_bytes()));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

fn make_auto_payload(
    receipt_id: &str,
    profile_id: &str,
    prev: Option<String>,
    new_budget_cents: i64,
) -> SpendReceiptPayload {
    let args = json!({
        "campaign_id": "camp-100",
        "new_budget_cents": new_budget_cents
    });
    let canonical_args_sha256 = canonical_jcs_sha256(&args).unwrap();

    SpendReceiptPayload {
        schema_version: SPEND_RECEIPT_SCHEMA_VERSION.to_owned(),
        receipt_id: receipt_id.to_owned(),
        prev_receipt_sha256: prev,
        timestamp_utc: "2026-12-27T01:00:00Z".to_owned(),
        actor: ActorRecord {
            principal_id: "ppc-bot".to_owned(),
            agent_group: "ppc_optimizer".to_owned(),
            pinned_profile_id: profile_id.to_owned(),
            sealed_handle_id: "acme".to_owned(),
        },
        request: RequestRecord {
            mcp_server: "amazon_ads_acme".to_owned(),
            tool_name: "campaign_management-update_campaign_budget".to_owned(),
            header_profile_id: profile_id.to_owned(),
            canonical_args_sha256,
            args,
        },
        policy_evaluation: PolicyEvalRecord {
            cedar_version: CEDAR_VERSION.to_owned(),
            policy_bundle_sha256: sha256_hex(b"policy-bundle-v1"),
            schema_sha256: sha256_hex(b"schema-v1"),
            tier: "auto".to_owned(),
            decision: "AUTO_ALLOWED".to_owned(),
            matched_policy_ids: vec!["permit-safe-budget-update".to_owned()],
        },
        preflight_context: json!({
            "current_budget_cents": 10000,
            "new_budget_cents": new_budget_cents,
            "delta_bps": 1000
        }),
        approval: None,
        upstream_response: UpstreamResponseRecord {
            executed_at_utc: "2026-12-27T01:00:00Z".to_owned(),
            http_status: Some(200),
            amazon_request_id: Some("amzn-req-1".to_owned()),
            outcome: "succeeded".to_owned(),
            response_sha256: sha256_hex(b"{\"status\":\"ok\"}"),
        },
    }
}

struct HardwareApprovalParams<'a> {
    stage_id: &'a str,
    args_sha256: &'a str,
    policy_bundle_sha256: &'a str,
    cred_id: &'a str,
    p256_sk: &'a P256SigningKey,
    nonce: [u8; 32],
    flags: u8,
    sign_count: u32,
}

fn make_webauthn_approval(params: &HardwareApprovalParams<'_>) -> ApprovalRecord {
    let challenge_hex = compute_approval_challenge_sha256(
        params.stage_id,
        params.args_sha256,
        params.policy_bundle_sha256,
    );
    let challenge_32: [u8; 32] = hex::decode(&challenge_hex).unwrap().try_into().unwrap();
    let expected_digest = compute_approval_signing_digest(&challenge_32, &params.nonce);

    let client_data_json = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(expected_digest),
        "origin": "http://localhost:8737",
        "crossOrigin": false
    }))
    .unwrap();
    let client_data_hash = sha256_32(&client_data_json);

    let auth_data = make_auth_data(FIDO2_RP_ID, params.flags, params.sign_count);
    let mut msg = auth_data.clone();
    msg.extend_from_slice(&client_data_hash);
    let sig: P256Signature = params.p256_sk.sign(&msg);

    ApprovalRecord {
        stage_id: params.stage_id.to_owned(),
        method: "webauthn".to_owned(),
        approver_id: "alice".to_owned(),
        approved_at_utc: "2026-12-27T01:01:00Z".to_owned(),
        challenge_sha256: challenge_hex,
        fido2: Some(Fido2AssertionRecord {
            credential_id_b64url: params.cred_id.to_owned(),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
            nonce_b64url: URL_SAFE_NO_PAD.encode(params.nonce),
            client_data_json_b64url: Some(URL_SAFE_NO_PAD.encode(&client_data_json)),
            signature_b64url: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        }),
        totp_window_unix: None,
        seen_values: None,
    }
}

fn make_ctap2_approval(params: &HardwareApprovalParams<'_>) -> ApprovalRecord {
    let challenge_hex = compute_approval_challenge_sha256(
        params.stage_id,
        params.args_sha256,
        params.policy_bundle_sha256,
    );
    let challenge_32: [u8; 32] = hex::decode(&challenge_hex).unwrap().try_into().unwrap();
    let expected_digest = compute_approval_signing_digest(&challenge_32, &params.nonce);

    let auth_data = make_auth_data(FIDO2_RP_ID, params.flags, params.sign_count);
    let mut msg = auth_data.clone();
    msg.extend_from_slice(&expected_digest);
    let sig: P256Signature = params.p256_sk.sign(&msg);

    ApprovalRecord {
        stage_id: params.stage_id.to_owned(),
        method: "ctap2".to_owned(),
        approver_id: "bob".to_owned(),
        approved_at_utc: "2026-12-27T01:02:00Z".to_owned(),
        challenge_sha256: challenge_hex,
        fido2: Some(Fido2AssertionRecord {
            credential_id_b64url: params.cred_id.to_owned(),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
            nonce_b64url: URL_SAFE_NO_PAD.encode(params.nonce),
            client_data_json_b64url: None,
            signature_b64url: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        }),
        totp_window_unix: None,
        seen_values: None,
    }
}

fn make_staged_payload(
    receipt_id: &str,
    profile_id: &str,
    prev: Option<String>,
    new_budget_cents: i64,
    approval: ApprovalRecord,
) -> SpendReceiptPayload {
    let mut payload = make_auto_payload(receipt_id, profile_id, prev, new_budget_cents);
    payload.policy_evaluation.tier = "stage".to_owned();
    payload.policy_evaluation.decision = "STAGE_APPROVED".to_owned();
    payload.policy_evaluation.matched_policy_ids = vec!["stage-permit-elevated-budget".to_owned()];
    payload.approval = Some(approval);
    payload
}

fn make_chain(
    sk: &SigningKey,
    profile_id: &str,
    prefix: &str,
    count: usize,
) -> Vec<SignedSpendReceipt> {
    let key_id = spend_receipt_key_id(&sk.verifying_key());
    let mut prev: Option<String> = None;
    let mut receipts = Vec::with_capacity(count);
    for i in 1..=count {
        let payload = make_auto_payload(
            &format!("{prefix}-{i}"),
            profile_id,
            prev.clone(),
            10_000 + (i as i64) * 500,
        );
        let signed = sign_receipt(payload, sk, &key_id).expect("sign receipt");
        prev = Some(signed.signature.payload_sha256.clone());
        receipts.push(signed);
    }
    receipts
}

// ---------------------------------------------------------------------------
// Spec checklist item 3 (exact)
// ---------------------------------------------------------------------------

#[test]
fn spec_checklist_item_3_two_chained_receipts_and_single_byte_flip_in_new_budget_cents() {
    let sk = gateway_key(0x42);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;

    let r1 = sign_receipt(
        make_auto_payload("rec-001", "profile-123", None, 10500),
        &sk,
        &key_id,
    )
    .expect("sign r1");
    let r2 = sign_receipt(
        make_auto_payload(
            "rec-002",
            "profile-123",
            Some(r1.signature.payload_sha256.clone()),
            12500,
        ),
        &sk,
        &key_id,
    )
    .expect("sign r2");

    let dir = tempdir().expect("tempdir");
    let packet_path = dir.path().join("client-packet.jsonl");
    let ndjson = format_receipts_ndjson(&[r1.clone(), r2.clone()]).expect("ndjson");
    fs::write(&packet_path, &ndjson).expect("write jsonl");

    // 1. Valid two-receipt chain verifies cleanly.
    let report = verify_packet_file(
        &packet_path,
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect("two chained receipts must verify");
    assert_eq!(report.exit, PacketVerifyExit::Verified);
    assert_eq!(report.verified_count, 2);
    assert_eq!(report.profile_count, 1);
    assert!(!report.started_mid_chain);
    assert_eq!(
        report.head_hashes.get("profile-123"),
        Some(&r2.signature.payload_sha256)
    );

    // 2. Flip 1 byte in args.new_budget_cents (12500 -> 12501) -> PayloadHashMismatch.
    let mut tampered_r2 = r2.clone();
    tampered_r2.payload.request.args["new_budget_cents"] = json!(12501);
    let tampered_path = dir.path().join("tampered-hash.jsonl");
    fs::write(
        &tampered_path,
        format_receipts_ndjson(&[r1.clone(), tampered_r2.clone()]).unwrap(),
    )
    .unwrap();

    let err = verify_packet_file(
        &tampered_path,
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("1-byte flip in args.new_budget_cents must fail");
    assert!(
        matches!(err.receipt_error(), Some(ReceiptError::PayloadHashMismatch)),
        "expected PayloadHashMismatch, got {err:?}"
    );

    // 3. Attacker also updates signature.payload_sha256 without the signing key -> VerificationFailed.
    let new_jcs = canonical_jcs_bytes(&tampered_r2.payload).unwrap();
    tampered_r2.signature.payload_sha256 = sha256_hex(&new_jcs);
    let forged_hash_path = dir.path().join("tampered-sig.jsonl");
    fs::write(
        &forged_hash_path,
        format_receipts_ndjson(&[r1, tampered_r2]).unwrap(),
    )
    .unwrap();

    let err = verify_packet_file(
        &forged_hash_path,
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("forged payload_sha256 without valid Ed25519 signature must fail");
    assert!(
        matches!(err.receipt_error(), Some(ReceiptError::VerificationFailed)),
        "expected VerificationFailed, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Chain tampering: removed, reordered, inserted, duplicated, cut-off, mixed profiles
// ---------------------------------------------------------------------------

#[test]
fn rejects_removed_middle_receipt_and_marks_removed_genesis_as_mid_chain() {
    let sk = gateway_key(0x10);
    let vk = sk.verifying_key();
    let verifier = SoftwareFido2Verifier;
    let chain = make_chain(&sk, "prof-a", "r", 3);

    // Remove middle receipt (R2).
    let removed_middle = format_receipts_ndjson(&[chain[0].clone(), chain[2].clone()]).unwrap();
    let err = verify_packet_str(
        &removed_middle,
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("removed middle receipt must break chain");
    assert!(matches!(err, ReceiptError::BrokenChain { line_no: 2, .. }));

    // Remove genesis receipt (R1): verifies remaining chain but explicitly reports mid-chain start.
    let mid_chain = format_receipts_ndjson(&[chain[1].clone(), chain[2].clone()]).unwrap();
    let report = verify_packet_str(&mid_chain, &vk, &verifier, &PacketVerifyOptions::default())
        .expect("mid-chain packet verifies remaining links");
    assert!(report.started_mid_chain);
    assert_eq!(report.verified_count, 2);
    let text = format_verification_report(&report, false);
    let final_line = text.lines().last().expect("final line");
    assert!(
        final_line.contains("started mid-chain"),
        "final line must disclose mid-chain start: {final_line}"
    );
}

#[test]
fn rejects_reordered_receipts() {
    let sk = gateway_key(0x11);
    let vk = sk.verifying_key();
    let verifier = SoftwareFido2Verifier;
    let chain = make_chain(&sk, "prof-a", "r", 3);

    // [R2, R1]
    let reversed_two = format_receipts_ndjson(&[chain[1].clone(), chain[0].clone()]).unwrap();
    let err = verify_packet_str(
        &reversed_two,
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("reversed pair must fail");
    assert!(matches!(err, ReceiptError::BrokenChain { line_no: 2, .. }));

    // [R1, R3, R2]
    let swapped_tail =
        format_receipts_ndjson(&[chain[0].clone(), chain[2].clone(), chain[1].clone()]).unwrap();
    let err = verify_packet_str(
        &swapped_tail,
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("swapped tail must fail");
    assert!(matches!(err, ReceiptError::BrokenChain { line_no: 2, .. }));
}

#[test]
fn rejects_inserted_receipt_both_unlinked_and_forked() {
    let sk = gateway_key(0x12);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;
    let chain = make_chain(&sk, "prof-a", "r", 2);

    // Inserted genesis receipt between R1 and R2.
    let inserted_genesis = sign_receipt(
        make_auto_payload("inserted-genesis", "prof-a", None, 9999),
        &sk,
        &key_id,
    )
    .unwrap();
    let packet1 =
        format_receipts_ndjson(&[chain[0].clone(), inserted_genesis, chain[1].clone()]).unwrap();
    let err = verify_packet_str(&packet1, &vk, &verifier, &PacketVerifyOptions::default())
        .expect_err("inserted unlinked receipt must fail");
    assert!(matches!(err, ReceiptError::BrokenChain { line_no: 2, .. }));

    // Inserted forked receipt linking off R1 between R1 and R2: breaks at line 3 (R2).
    let inserted_fork = sign_receipt(
        make_auto_payload(
            "inserted-fork",
            "prof-a",
            Some(chain[0].signature.payload_sha256.clone()),
            8888,
        ),
        &sk,
        &key_id,
    )
    .unwrap();
    let packet2 =
        format_receipts_ndjson(&[chain[0].clone(), inserted_fork, chain[1].clone()]).unwrap();
    let err = verify_packet_str(&packet2, &vk, &verifier, &PacketVerifyOptions::default())
        .expect_err("inserted forked receipt must fail at R2");
    assert!(matches!(err, ReceiptError::BrokenChain { line_no: 3, .. }));
}

#[test]
fn rejects_duplicated_receipt() {
    let sk = gateway_key(0x13);
    let vk = sk.verifying_key();
    let verifier = SoftwareFido2Verifier;
    let chain = make_chain(&sk, "prof-a", "r", 2);

    let dup_genesis = format_receipts_ndjson(&[chain[0].clone(), chain[0].clone()]).unwrap();
    let err = verify_packet_str(
        &dup_genesis,
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("duplicate genesis receipt must fail");
    assert!(matches!(err, ReceiptError::BrokenChain { line_no: 2, .. }));

    let dup_tail =
        format_receipts_ndjson(&[chain[0].clone(), chain[1].clone(), chain[1].clone()]).unwrap();
    let err = verify_packet_str(&dup_tail, &vk, &verifier, &PacketVerifyOptions::default())
        .expect_err("duplicate tail receipt must fail");
    assert!(matches!(err, ReceiptError::BrokenChain { line_no: 3, .. }));
}

#[test]
fn detects_cut_off_receipt_with_expect_head() {
    let sk = gateway_key(0x14);
    let vk = sk.verifying_key();
    let verifier = SoftwareFido2Verifier;
    let chain = make_chain(&sk, "prof-a", "r", 3);

    // Truncated packet missing R3.
    let truncated = format_receipts_ndjson(&[chain[0].clone(), chain[1].clone()]).unwrap();

    // Without --expect-head, report warns that truncated tails cannot be detected.
    let report = verify_packet_str(&truncated, &vk, &verifier, &PacketVerifyOptions::default())
        .expect("prefix without expect_head verifies");
    let text = format_verification_report(&report, false);
    assert!(text.contains("--expect-head"));

    // With --expect-head set to R3's hash, truncation is caught immediately.
    let err = verify_packet_str(
        &truncated,
        &vk,
        &verifier,
        &PacketVerifyOptions {
            expect_head: Some(chain[2].signature.payload_sha256.clone()),
            ..PacketVerifyOptions::default()
        },
    )
    .expect_err("cut-off tail must fail when --expect-head is given");
    match err {
        ReceiptError::HeadHashMismatch { expected, found } => {
            assert_eq!(expected, chain[2].signature.payload_sha256);
            assert_eq!(found, chain[1].signature.payload_sha256);
        }
        other => panic!("expected HeadHashMismatch, got {other:?}"),
    }

    // Full chain passes with --expect-head = R3.
    let full = format_receipts_ndjson(&chain).unwrap();
    let full_report = verify_packet_str(
        &full,
        &vk,
        &verifier,
        &PacketVerifyOptions {
            expect_head: Some(chain[2].signature.payload_sha256.clone()),
            ..PacketVerifyOptions::default()
        },
    )
    .expect("full chain matches expect_head");
    assert_eq!(full_report.verified_count, 3);
    let full_text = format_verification_report(&full_report, true);
    assert!(!full_text.contains("without --expect-head"));
}

#[test]
fn handles_two_profiles_mixed_in_one_packet_and_rejects_profile_mismatch_or_splice() {
    let sk = gateway_key(0x15);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;

    let chain_a = make_chain(&sk, "prof-a", "a", 2);
    let chain_b = make_chain(&sk, "prof-b", "b", 2);

    // Interleaved valid receipts from two profiles.
    let mixed = format_receipts_ndjson(&[
        chain_a[0].clone(),
        chain_b[0].clone(),
        chain_a[1].clone(),
        chain_b[1].clone(),
    ])
    .unwrap();

    // Without --profile-id, verifies both independent chains.
    let report = verify_packet_str(&mixed, &vk, &verifier, &PacketVerifyOptions::default())
        .expect("interleaved multi-profile packet verifies both chains");
    assert_eq!(report.verified_count, 4);
    assert_eq!(report.profile_count, 2);
    assert_eq!(
        report.head_hashes.get("prof-a"),
        Some(&chain_a[1].signature.payload_sha256)
    );
    assert_eq!(
        report.head_hashes.get("prof-b"),
        Some(&chain_b[1].signature.payload_sha256)
    );

    // With --profile-id prof-a, rejects prof-b on line 2.
    let err = verify_packet_str(
        &mixed,
        &vk,
        &verifier,
        &PacketVerifyOptions {
            profile_id: Some("prof-a".to_owned()),
            ..PacketVerifyOptions::default()
        },
    )
    .expect_err("mixed profile must be rejected when --profile-id is specified");
    assert!(matches!(
        err,
        ReceiptError::UnexpectedProfile {
            ref found,
            ref expected
        } if found == "prof-b" && expected == "prof-a"
    ));

    // With --expect-head on a multi-profile packet without --profile-id, fails closed.
    let err = verify_packet_str(
        &mixed,
        &vk,
        &verifier,
        &PacketVerifyOptions {
            expect_head: Some(chain_a[1].signature.payload_sha256.clone()),
            ..PacketVerifyOptions::default()
        },
    )
    .expect_err("expect_head on multi-profile packet without --profile-id must fail closed");
    assert!(matches!(err, ReceiptError::HeadHashMismatch { .. }));

    // Cross-profile splice: prof-b receipt points prev_receipt_sha256 at prof-a's receipt hash.
    let spliced_b = sign_receipt(
        make_auto_payload(
            "b-splice",
            "prof-b",
            Some(chain_a[0].signature.payload_sha256.clone()),
            14000,
        ),
        &sk,
        &key_id,
    )
    .unwrap();
    let spliced = format_receipts_ndjson(&[chain_a[0].clone(), spliced_b]).unwrap();
    let err = verify_packet_str(&spliced, &vk, &verifier, &PacketVerifyOptions::default())
        .expect_err("cross-profile chain splice must be rejected");
    assert!(matches!(err, ReceiptError::BrokenChain { line_no: 2, .. }));
}

#[test]
fn rejects_wrong_gateway_key_wrong_approver_key_and_empty_packet() {
    let sk_real = gateway_key(0x20);
    let sk_wrong = gateway_key(0x21);
    let verifier = SoftwareFido2Verifier;

    // Empty and whitespace-only packets fail closed.
    assert!(matches!(
        verify_packet_str(
            "",
            &sk_real.verifying_key(),
            &verifier,
            &PacketVerifyOptions::default()
        ),
        Err(ReceiptError::EmptyPacket)
    ));
    assert!(matches!(
        verify_packet_str(
            "   \n\t\n",
            &sk_real.verifying_key(),
            &verifier,
            &PacketVerifyOptions::default()
        ),
        Err(ReceiptError::EmptyPacket)
    ));

    // Signed by sk_real, verified with sk_wrong -> VerificationFailed.
    let chain = make_chain(&sk_real, "prof-1", "r", 1);
    let ndjson = format_receipts_ndjson(&chain).unwrap();
    let err = verify_packet_str(
        &ndjson,
        &sk_wrong.verifying_key(),
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("wrong Ed25519 key must fail");
    assert!(matches!(err, ReceiptError::VerificationFailed));

    // Hardware approval signed by p256_sk_1, verified with p256_pk_2 -> AssertionVerifyFailed.
    let (p256_sk_1, _) = p256_key(0x31);
    let (_, p256_pk_2_hex) = p256_key(0x32);
    let cred_id = URL_SAFE_NO_PAD.encode(b"hardware-cred-1");
    let args = json!({"campaign_id": "camp-100", "new_budget_cents": 20000});
    let args_sha = canonical_jcs_sha256(&args).unwrap();
    let bundle_sha = sha256_hex(b"policy-bundle-v1");
    let approval = make_webauthn_approval(&HardwareApprovalParams {
        stage_id: "stage-hw-1",
        args_sha256: &args_sha,
        policy_bundle_sha256: &bundle_sha,
        cred_id: &cred_id,
        p256_sk: &p256_sk_1,
        nonce: [0x55u8; 32],
        flags: 0x01 | 0x04,
        sign_count: 1,
    });
    let payload = make_staged_payload("rec-hw-1", "prof-1", None, 20000, approval);
    let signed = sign_receipt(
        payload,
        &sk_real,
        &spend_receipt_key_id(&sk_real.verifying_key()),
    )
    .unwrap();

    let mut approver_keys = BTreeMap::new();
    approver_keys.insert(cred_id, p256_pk_2_hex);
    let err = verify_packet_str(
        &format_receipts_ndjson(&[signed]).unwrap(),
        &sk_real.verifying_key(),
        &verifier,
        &PacketVerifyOptions {
            approver_keys,
            ..PacketVerifyOptions::default()
        },
    )
    .expect_err("wrong approver P-256 key must fail");
    assert!(matches!(
        err,
        ReceiptError::Fido2(Fido2Error::AssertionVerifyFailed)
    ));
}

// ---------------------------------------------------------------------------
// Approval kind counting, exit codes (0 / 1 / 2), dual-root hardware binding
// ---------------------------------------------------------------------------

#[test]
fn counts_approvals_by_kind_and_enforces_exit_codes_0_1_and_2() {
    let sk = gateway_key(0x40);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;
    let bundle_sha = sha256_hex(b"policy-bundle-v1");

    let (sk_webauthn, pk_webauthn_hex) = p256_key(0x51);
    let (sk_ctap2, pk_ctap2_hex) = p256_key(0x52);
    let cred_webauthn = URL_SAFE_NO_PAD.encode(b"cred-webauthn");
    let cred_ctap2 = URL_SAFE_NO_PAD.encode(b"cred-ctap2");

    // 1. Automatic receipt (with optional http_status and amazon_request_id omitted -> stays None).
    let mut p1 = make_auto_payload("rec-1", "prof-1", None, 11000);
    p1.upstream_response.http_status = None;
    p1.upstream_response.amazon_request_id = None;
    p1.upstream_response.outcome = "unknown".to_owned();
    let r1 = sign_receipt(p1, &sk, &key_id).unwrap();
    let r1_json = serde_json::to_string(&r1).unwrap();
    assert!(!r1_json.contains("http_status"));
    assert!(!r1_json.contains("amazon_request_id"));

    // 2. WebAuthn hardware approval receipt.
    let args2 = json!({"campaign_id": "camp-100", "new_budget_cents": 15000});
    let args2_sha = canonical_jcs_sha256(&args2).unwrap();
    let approval2 = make_webauthn_approval(&HardwareApprovalParams {
        stage_id: "stage-2",
        args_sha256: &args2_sha,
        policy_bundle_sha256: &bundle_sha,
        cred_id: &cred_webauthn,
        p256_sk: &sk_webauthn,
        nonce: [0x11u8; 32],
        flags: 0x01 | 0x04,
        sign_count: 10,
    });
    let r2 = sign_receipt(
        make_staged_payload(
            "rec-2",
            "prof-1",
            Some(r1.signature.payload_sha256.clone()),
            15000,
            approval2,
        ),
        &sk,
        &key_id,
    )
    .unwrap();

    // 3. Direct USB CTAP2 hardware approval receipt.
    let args3 = json!({"campaign_id": "camp-100", "new_budget_cents": 16000});
    let args3_sha = canonical_jcs_sha256(&args3).unwrap();
    let approval3 = make_ctap2_approval(&HardwareApprovalParams {
        stage_id: "stage-3",
        args_sha256: &args3_sha,
        policy_bundle_sha256: &bundle_sha,
        cred_id: &cred_ctap2,
        p256_sk: &sk_ctap2,
        nonce: [0x22u8; 32],
        flags: 0x01 | 0x04,
        sign_count: 20,
    });
    let r3 = sign_receipt(
        make_staged_payload(
            "rec-3",
            "prof-1",
            Some(r2.signature.payload_sha256.clone()),
            16000,
            approval3,
        ),
        &sk,
        &key_id,
    )
    .unwrap();

    // 4. TOTP approval receipt (must be a decrease — Item E forbids TOTP for increases).
    let args4 = json!({"campaign_id": "camp-100", "new_budget_cents": 6000});
    let approval4 = ApprovalRecord {
        stage_id: "stage-4".to_owned(),
        method: "totp".to_owned(),
        approver_id: "carol".to_owned(),
        approved_at_utc: "2026-12-27T01:04:00Z".to_owned(),
        challenge_sha256: compute_approval_challenge_sha256(
            "stage-4",
            &canonical_jcs_sha256(&args4).unwrap(),
            &bundle_sha,
        ),
        fido2: None,
        totp_window_unix: Some(1_798_333_440),
        seen_values: None,
    };
    let mut payload4 = make_staged_payload(
        "rec-4",
        "prof-1",
        Some(r3.signature.payload_sha256.clone()),
        6000,
        approval4,
    );
    payload4.preflight_context = json!({
        "current_budget_cents": 10000,
        "new_budget_cents": 6000,
        "delta_bps": -4000
    });
    let r4 = sign_receipt(payload4, &sk, &key_id).unwrap();

    let packet = format_receipts_ndjson(&[r1.clone(), r2, r3, r4.clone()]).unwrap();

    // Case A: Both hardware keys provided -> exit 0.
    let mut all_keys = BTreeMap::new();
    all_keys.insert(cred_webauthn.clone(), pk_webauthn_hex.clone());
    all_keys.insert(cred_ctap2, pk_ctap2_hex);
    let full = verify_packet_str(
        &packet,
        &vk,
        &verifier,
        &PacketVerifyOptions {
            approver_keys: all_keys,
            ..PacketVerifyOptions::default()
        },
    )
    .expect("all keys present must pass");
    assert_eq!(full.exit, PacketVerifyExit::Verified);
    assert_eq!(full.exit.exit_code(), 0);
    assert_eq!(full.approvals.hardware_verified, 2);
    assert_eq!(full.approvals.hardware_unchecked, 0);
    assert_eq!(full.approvals.totp, 1);
    assert_eq!(full.approvals.automatic, 1);

    let full_text = format_verification_report(&full, false);
    assert!(full_text.contains("hardware signature checked: 2"));
    assert!(full_text.contains("hardware signature NOT checked (no key given): 0"));
    assert!(full_text.contains("TOTP (no hardware proof possible): 1"));
    assert!(full_text.contains("automatic: 1"));

    // Case B: Only one hardware key provided -> exit 2 (HardwareUnchecked).
    let mut one_key = BTreeMap::new();
    one_key.insert(cred_webauthn, pk_webauthn_hex);
    let partial = verify_packet_str(
        &packet,
        &vk,
        &verifier,
        &PacketVerifyOptions {
            approver_keys: one_key,
            ..PacketVerifyOptions::default()
        },
    )
    .expect("missing second key reports HardwareUnchecked");
    assert_eq!(partial.exit, PacketVerifyExit::HardwareUnchecked);
    assert_eq!(partial.exit.exit_code(), 2);
    assert_eq!(partial.approvals.hardware_verified, 1);
    assert_eq!(partial.approvals.hardware_unchecked, 1);
    assert_eq!(partial.approvals.totp, 1);
    assert_eq!(partial.approvals.automatic, 1);
    let partial_text = format_verification_report(&partial, false);
    assert!(partial_text.contains("INCOMPLETE:"));

    // Case C: TOTP + automatic only (zero hardware approvals) with NO approver_keys -> exit 0!
    let r4_standalone = sign_receipt(
        {
            let mut p = r4.payload;
            p.prev_receipt_sha256 = Some(r1.signature.payload_sha256.clone());
            p
        },
        &sk,
        &key_id,
    )
    .unwrap();
    let totp_only_packet = format_receipts_ndjson(&[r1, r4_standalone]).unwrap();
    let totp_report = verify_packet_str(
        &totp_only_packet,
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect("TOTP approvals do not fail check when no hardware approvals are unchecked");
    assert_eq!(totp_report.exit, PacketVerifyExit::Verified);
    assert_eq!(totp_report.approvals.totp, 1);
    assert_eq!(totp_report.approvals.automatic, 1);
    assert!(
        format_verification_report(&totp_report, false)
            .contains("TOTP (no hardware proof possible): 1")
    );
}

#[test]
fn compromised_gateway_cannot_forge_hardware_approved_amount() {
    // Even if an attacker steals the gateway Ed25519 key and re-signs a receipt with a larger
    // budget + updated canonical_args_sha256 + updated challenge_sha256, offline verification
    // with the operator's hardware P-256 key catches the mismatch via clientDataJSON.challenge.
    let sk = gateway_key(0x60);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;
    let bundle_sha = sha256_hex(b"policy-bundle-v1");

    let (p256_sk, p256_pk_hex) = p256_key(0x61);
    let cred_id = URL_SAFE_NO_PAD.encode(b"operator-yubikey");

    // Operator genuinely approved 15000 cents.
    let orig_args = json!({"campaign_id": "camp-100", "new_budget_cents": 15000});
    let orig_args_sha = canonical_jcs_sha256(&orig_args).unwrap();
    let orig_approval = make_webauthn_approval(&HardwareApprovalParams {
        stage_id: "stage-99",
        args_sha256: &orig_args_sha,
        policy_bundle_sha256: &bundle_sha,
        cred_id: &cred_id,
        p256_sk: &p256_sk,
        nonce: [0x77u8; 32],
        flags: 0x01 | 0x04,
        sign_count: 1,
    });

    // Compromised gateway mutates the amount to 999900 cents and re-signs the receipt envelope.
    let mut forged_approval = orig_approval;
    let forged_args = json!({"campaign_id": "camp-100", "new_budget_cents": 999_900});
    let forged_args_sha = canonical_jcs_sha256(&forged_args).unwrap();
    forged_approval.challenge_sha256 =
        compute_approval_challenge_sha256("stage-99", &forged_args_sha, &bundle_sha);

    let forged_payload =
        make_staged_payload("rec-forged", "prof-1", None, 999_900, forged_approval);
    let forged_receipt = sign_receipt(forged_payload, &sk, &key_id).unwrap();

    // Gateway-only verification passes (gateway key itself was compromised)...
    verify_receipt(&forged_receipt, &vk).expect("gateway signature itself is valid");

    // ...but offline dual-root verification with operator's hardware key REJECTS it!
    let mut approver_keys = BTreeMap::new();
    approver_keys.insert(cred_id, p256_pk_hex);
    let err = verify_packet_str(
        &format_receipts_ndjson(&[forged_receipt]).unwrap(),
        &vk,
        &verifier,
        &PacketVerifyOptions {
            approver_keys,
            ..PacketVerifyOptions::default()
        },
    )
    .expect_err("offline hardware verification must reject gateway-forged amount");
    assert!(matches!(
        err,
        ReceiptError::Fido2(Fido2Error::ClientDataChallengeMismatch)
    ));
}

#[test]
fn rejects_synced_passkey_even_when_no_approver_keys_supplied() {
    let sk = gateway_key(0x62);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;
    let bundle_sha = sha256_hex(b"policy-bundle-v1");

    let (p256_sk, _) = p256_key(0x63);
    let cred_id = URL_SAFE_NO_PAD.encode(b"synced-cred");
    let args = json!({"campaign_id": "camp-100", "new_budget_cents": 15000});
    let args_sha = canonical_jcs_sha256(&args).unwrap();
    let approval = make_ctap2_approval(&HardwareApprovalParams {
        stage_id: "stage-sync",
        args_sha256: &args_sha,
        policy_bundle_sha256: &bundle_sha,
        cred_id: &cred_id,
        p256_sk: &p256_sk,
        nonce: [0x88u8; 32],
        flags: 0x01 | 0x04 | 0x08, // UP + UV + BE (synced passkey!)
        sign_count: 1,
    });
    let signed = sign_receipt(
        make_staged_payload("rec-sync", "prof-1", None, 15000, approval),
        &sk,
        &key_id,
    )
    .unwrap();

    let err = verify_packet_str(
        &format_receipts_ndjson(&[signed]).unwrap(),
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("synced passkey must fail closed (exit 1), not exit 2");
    assert!(matches!(
        err,
        ReceiptError::Fido2(Fido2Error::SyncedPasskeyRejected)
    ));
}

#[test]
fn bad_hardware_signature_still_fails_with_exit_1_when_another_hardware_key_is_missing() {
    let sk = gateway_key(0x64);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;
    let bundle_sha = sha256_hex(b"policy-bundle-v1");

    let (sk_missing, _) = p256_key(0x65);
    let (sk_real, _) = p256_key(0x66);
    let (_, pk_wrong_hex) = p256_key(0x67);

    let cred_missing = URL_SAFE_NO_PAD.encode(b"cred-missing-key");
    let cred_bad = URL_SAFE_NO_PAD.encode(b"cred-bad-sig");

    // Line 1: hardware approval whose key is not provided (would be exit 2 alone).
    let args1 = json!({"campaign_id": "camp-100", "new_budget_cents": 15000});
    let args1_sha = canonical_jcs_sha256(&args1).unwrap();
    let app1 = make_ctap2_approval(&HardwareApprovalParams {
        stage_id: "stage-m1",
        args_sha256: &args1_sha,
        policy_bundle_sha256: &bundle_sha,
        cred_id: &cred_missing,
        p256_sk: &sk_missing,
        nonce: [0x12u8; 32],
        flags: 0x01 | 0x04,
        sign_count: 1,
    });
    let r1 = sign_receipt(
        make_staged_payload("rec-m1", "prof-1", None, 15000, app1),
        &sk,
        &key_id,
    )
    .unwrap();

    // Line 2: hardware approval whose key IS provided, but does not match the signer (bad sig!).
    let args2 = json!({"campaign_id": "camp-100", "new_budget_cents": 16000});
    let args2_sha = canonical_jcs_sha256(&args2).unwrap();
    let app2 = make_ctap2_approval(&HardwareApprovalParams {
        stage_id: "stage-m2",
        args_sha256: &args2_sha,
        policy_bundle_sha256: &bundle_sha,
        cred_id: &cred_bad,
        p256_sk: &sk_real,
        nonce: [0x34u8; 32],
        flags: 0x01 | 0x04,
        sign_count: 2,
    });
    let r2 = sign_receipt(
        make_staged_payload(
            "rec-m2",
            "prof-1",
            Some(r1.signature.payload_sha256.clone()),
            16000,
            app2,
        ),
        &sk,
        &key_id,
    )
    .unwrap();

    let mut approver_keys = BTreeMap::new();
    approver_keys.insert(cred_bad, pk_wrong_hex);

    let err = verify_packet_str(
        &format_receipts_ndjson(&[r1, r2]).unwrap(),
        &vk,
        &verifier,
        &PacketVerifyOptions {
            approver_keys,
            ..PacketVerifyOptions::default()
        },
    )
    .expect_err("bad hardware signature must fail hard (exit 1), never return exit 2");
    assert!(matches!(
        err,
        ReceiptError::Fido2(Fido2Error::AssertionVerifyFailed)
    ));
}

#[test]
fn verify_strict_rejects_non_canonical_ed25519_signature_and_malformed_prev_hash() {
    let sk = gateway_key(0x68);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;

    let signed = sign_receipt(
        make_auto_payload("rec-strict", "prof-1", None, 12000),
        &sk,
        &key_id,
    )
    .unwrap();

    // Construct a 64-byte signature with non-canonical scalar S >= L (all 0xFF in S) and
    // small-order identity R (0x01 followed by 31 zero bytes). verify_strict must reject it.
    let mut non_canonical_sig = [0u8; 64];
    non_canonical_sig[0] = 0x01;
    for byte in &mut non_canonical_sig[32..] {
        *byte = 0xFF;
    }
    let mut forged = signed.clone();
    forged.signature.signature_b64url = URL_SAFE_NO_PAD.encode(non_canonical_sig);
    assert!(matches!(
        verify_receipt(&forged, &vk),
        Err(ReceiptError::VerificationFailed)
    ));

    // Malformed prev_receipt_sha256 (not 64 lowercase hex chars) must be rejected by packet check.
    let bad_prev = sign_receipt(
        make_auto_payload("rec-bad-prev", "prof-1", Some("not-hex".to_owned()), 12000),
        &sk,
        &key_id,
    )
    .unwrap();
    let err = verify_packet_str(
        &format_receipts_ndjson(&[bad_prev]).unwrap(),
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("malformed prev_receipt_sha256 must be rejected");
    assert!(matches!(err, ReceiptError::BrokenChain { line_no: 1, .. }));
}

// ---------------------------------------------------------------------------
// Envelope validation: algorithm, canonicalization, args hash, approval consistency, rows
// ---------------------------------------------------------------------------

#[test]
fn verifies_envelope_fields_args_hash_and_strict_base64url() {
    let sk = gateway_key(0x70);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);

    let signed = sign_receipt(
        make_auto_payload("rec-env", "prof-1", None, 12000),
        &sk,
        &key_id,
    )
    .unwrap();
    verify_receipt(&signed, &vk).expect("valid receipt passes");

    // Wrong algorithm.
    let mut bad_alg = signed.clone();
    bad_alg.signature.algorithm = "none".to_owned();
    assert!(matches!(
        verify_receipt(&bad_alg, &vk),
        Err(ReceiptError::UnsupportedAlgorithm(_))
    ));

    // Wrong canonicalization.
    let mut bad_canon = signed.clone();
    bad_canon.signature.canonicalization = "JSON".to_owned();
    assert!(matches!(
        verify_receipt(&bad_canon, &vk),
        Err(ReceiptError::UnsupportedCanonicalization(_))
    ));

    // Padded base64url signature must be rejected.
    let mut padded = signed.clone();
    padded.signature.signature_b64url.push('=');
    assert!(matches!(
        verify_receipt(&padded, &vk),
        Err(ReceiptError::InvalidBase64(_))
    ));

    // Re-signed with mismatched canonical_args_sha256 -> CanonicalArgsHashMismatch.
    let mut bad_args_hash = make_auto_payload("rec-bad-args", "prof-1", None, 12000);
    bad_args_hash.request.canonical_args_sha256 = sha256_hex(b"wrong-args");
    let signed_bad_args = sign_receipt(bad_args_hash, &sk, &key_id).unwrap();
    assert!(matches!(
        verify_receipt(&signed_bad_args, &vk),
        Err(ReceiptError::CanonicalArgsHashMismatch)
    ));

    // Re-signed with mismatched approval.challenge_sha256 -> ApprovalChallengeMismatch.
    let mut bad_challenge = make_auto_payload("rec-bad-chal", "prof-1", None, 6000);
    bad_challenge.preflight_context = json!({
        "current_budget_cents": 10000,
        "new_budget_cents": 6000,
        "delta_bps": -4000
    });
    bad_challenge.policy_evaluation.tier = "stage".to_owned();
    bad_challenge.policy_evaluation.decision = "STAGE_APPROVED".to_owned();
    bad_challenge.approval = Some(ApprovalRecord {
        stage_id: "stage-x".to_owned(),
        method: "totp".to_owned(),
        approver_id: "alice".to_owned(),
        approved_at_utc: "2026-12-27T01:00:00Z".to_owned(),
        challenge_sha256: sha256_hex(b"wrong-challenge"),
        fido2: None,
        totp_window_unix: Some(1_700_000_000),
        seen_values: None,
    });
    let signed_bad_challenge = sign_receipt(bad_challenge, &sk, &key_id).unwrap();
    assert!(matches!(
        verify_receipt(&signed_bad_challenge, &vk),
        Err(ReceiptError::ApprovalChallengeMismatch)
    ));

    // Stage decision without approval -> MalformedApproval.
    let mut missing_approval = make_auto_payload("rec-no-app", "prof-1", None, 12000);
    missing_approval.policy_evaluation.tier = "stage".to_owned();
    missing_approval.policy_evaluation.decision = "STAGE_APPROVED".to_owned();
    let signed_missing_app = sign_receipt(missing_approval, &sk, &key_id).unwrap();
    assert!(matches!(
        verify_receipt(&signed_missing_app, &vk),
        Err(ReceiptError::MalformedApproval(_))
    ));

    // Unknown schema version cannot be signed or verified.
    let mut bad_schema = make_auto_payload("rec-schema", "prof-1", None, 12000);
    bad_schema.schema_version = "icy.spend_receipt.v99".to_owned();
    assert!(matches!(
        sign_receipt(bad_schema.clone(), &sk, &key_id),
        Err(ReceiptError::UnsupportedSchemaVersion(_))
    ));
    let raw_bytes = canonical_jcs_bytes(&bad_schema).unwrap();
    let raw_signed = SignedSpendReceipt {
        payload: bad_schema,
        signature: ReceiptSignature {
            algorithm: SPEND_RECEIPT_ALGORITHM.to_owned(),
            canonicalization: SPEND_RECEIPT_CANONICALIZATION.to_owned(),
            key_id: key_id.clone(),
            payload_sha256: sha256_hex(&raw_bytes),
            signature_b64url: URL_SAFE_NO_PAD.encode(sk.sign(&raw_bytes).to_bytes()),
        },
    };
    assert!(matches!(
        verify_receipt(&raw_signed, &vk),
        Err(ReceiptError::UnsupportedSchemaVersion(_))
    ));

    // Unknown fields in receipt JSON are rejected (deny_unknown_fields).
    let mut obj: Value = serde_json::to_value(&signed).unwrap();
    obj["extra_field"] = json!("unexpected");
    assert!(serde_json::from_value::<SignedSpendReceipt>(obj).is_err());

    // Verifying key base64url roundtrip and rejection of bad lengths/padding.
    let encoded_vk = encode_verifying_key_b64url(&vk);
    assert_eq!(decode_verifying_key_b64url(&encoded_vk).unwrap(), vk);
    assert!(decode_verifying_key_b64url(&format!("{encoded_vk}=")).is_err());
    assert!(decode_verifying_key_b64url("AAAA").is_err());
}

#[test]
fn receipt_from_row_and_approver_keys_parsing_fail_closed() {
    let sk = gateway_key(0x75);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);

    let payload = make_auto_payload("rec-row-1", "prof-1", None, 12000);
    let (signed, payload_jcs, signature_json) =
        sign_receipt_with_jcs(payload, &sk, &key_id).unwrap();

    let row = SpendReceiptRow {
        seq: 1,
        receipt_id: signed.payload.receipt_id.clone(),
        pinned_profile_id: signed.payload.actor.pinned_profile_id.clone(),
        prev_receipt_sha256: signed.payload.prev_receipt_sha256.clone(),
        payload_sha256: signed.signature.payload_sha256.clone(),
        payload_jcs: payload_jcs.clone(),
        signature_json,
        created_at_utc: signed.payload.timestamp_utc.clone(),
    };
    assert_eq!(receipt_from_row(&row).expect("valid row"), signed);

    // Non-canonical whitespace in stored payload_jcs is rejected.
    let mut bad_ws = row.clone();
    bad_ws.payload_jcs = format!(" {payload_jcs} ");
    assert!(matches!(
        receipt_from_row(&bad_ws),
        Err(ReceiptError::PayloadHashMismatch)
    ));

    // Database column disagreement with signed payload is rejected.
    let mut bad_profile = row.clone();
    bad_profile.pinned_profile_id = "prof-other".to_owned();
    assert!(matches!(
        receipt_from_row(&bad_profile),
        Err(ReceiptError::BrokenChain { .. })
    ));

    // Approver keys JSON validation: valid, duplicate key rejected, invalid SEC1 rejected.
    let (_, valid_pk_hex) = p256_key(0x76);
    let cred = URL_SAFE_NO_PAD.encode(b"cred-ok");
    let valid_json = format!(r#"{{"{cred}":"{valid_pk_hex}"}}"#);
    let parsed = parse_approver_keys_json(&valid_json).expect("valid approver keys");
    assert_eq!(parsed.get(&cred), Some(&valid_pk_hex));

    let dup_json = format!(r#"{{"{cred}":"{valid_pk_hex}","{cred}":"{valid_pk_hex}"}}"#);
    assert!(
        parse_approver_keys_json(&dup_json).is_err(),
        "duplicate credential IDs in approver keys JSON must fail"
    );

    assert!(decode_p256_pubkey_sec1_hex("02").is_err());
    assert!(decode_p256_pubkey_sec1_hex(&"00".repeat(65)).is_err());
}

// ---------------------------------------------------------------------------
// RFC 8785 published test vectors
// ---------------------------------------------------------------------------

fn assert_jcs_vector(input_json: &str, expected_output: &str) {
    let val: Value = serde_json::from_str(input_json).expect("valid JSON test vector");
    let actual_bytes = canonical_jcs_bytes(&val).expect("JCS canonicalization");
    let actual = String::from_utf8(actual_bytes).expect("UTF-8 JCS");
    assert_eq!(actual, expected_output);
}

fn assert_jcs_hex_vector(input_json: &str, expected_hex_spaced: &str) {
    let val: Value = serde_json::from_str(input_json).expect("valid JSON test vector");
    let actual_bytes = canonical_jcs_bytes(&val).expect("JCS canonicalization");
    let expected_hex: String = expected_hex_spaced
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert_eq!(hex::encode(&actual_bytes), expected_hex);
}

#[test]
fn rfc8785_published_test_vectors() {
    // RFC 8785 Section 3.2.2.2 string escaping.
    assert_eq!(
        String::from_utf8(
            canonical_jcs_bytes("\u{0008}\u{0009}\u{000A}\u{000C}\u{000D}\u{005C}\u{0022}")
                .unwrap()
        )
        .unwrap(),
        r#""\b\t\n\f\r\\\"""#
    );

    // RFC 8785 Section 3.2.3 prefixes.
    assert_jcs_vector(
        r#"{"ab":"ab","a":"a","":"","aa":"aa"}"#,
        r#"{"":"","a":"a","aa":"aa","ab":"ab"}"#,
    );

    // RFC 8785 Section 3.2.3 UTF-16 code unit key sorting:
    // U+1F600 (UTF-16 surrogate pair 0xD83D 0xDE00) MUST sort before U+FB33 (0xFB33).
    assert_jcs_vector(
        r#"{
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            "\ud83d\ude00": "Emoji: Grinning Face",
            "\u0080": "Control",
            "\u00f6": "Latin Small Letter O With Diaeresis"
        }"#,
        "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{0080}\":\"Control\",\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}",
    );

    // RFC 8785 Section 3.2.3 & 3.2.4 values + exact UTF-8 hex bytes.
    let values_input = r#"{
        "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
        "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
        "literals": [null, true, false]
    }"#;
    assert_jcs_vector(
        values_input,
        "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"\u{20ac}$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}",
    );
    assert_jcs_hex_vector(
        values_input,
        "7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72 \
         75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a \
         5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31 \
         65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37 \
         5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30 \
         30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d",
    );

    // RFC 8785 Appendix B IEEE-754 number serialization vectors.
    let appendix_b_numbers: &[(u64, &str)] = &[
        (0x0000_0000_0000_0000, "0"),
        (0x8000_0000_0000_0000, "0"), // -0.0 -> "0"
        (0x0000_0000_0000_0001, "5e-324"),
        (0x8000_0000_0000_0001, "-5e-324"),
        (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
        (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
        (0x4340_0000_0000_0000, "9007199254740992"),
        (0xc340_0000_0000_0000, "-9007199254740992"),
        (0x4430_0000_0000_0000, "295147905179352830000"),
        (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
        (0x44b5_2d02_c7e1_4af6, "1e+23"),
        (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
        (0x444b_1ae4_d6e2_ef4e, "999999999999999700000"),
        (0x444b_1ae4_d6e2_ef4f, "999999999999999900000"),
        (0x444b_1ae4_d6e2_ef50, "1e+21"),
        (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
        (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
        (0x41b3_de43_5555_5553, "333333333.3333332"),
        (0x41b3_de43_5555_5554, "333333333.33333325"),
        (0x41b3_de43_5555_5555, "333333333.3333333"),
        (0x41b3_de43_5555_5556, "333333333.3333334"),
        (0x41b3_de43_5555_5557, "333333333.33333343"),
        (0xbecb_f647_612f_3696, "-0.0000033333333333333333"),
        (0x4314_3ff3_c1cb_0959, "1424953923781206.2"),
    ];
    for &(bits, expected) in appendix_b_numbers {
        let num = f64::from_bits(bits);
        let actual = String::from_utf8(canonical_jcs_bytes(&num).unwrap()).unwrap();
        assert_eq!(
            actual, expected,
            "Appendix B mismatch for bits 0x{bits:016x}"
        );
    }
    assert!(canonical_jcs_bytes(&f64::NAN).is_err());
    assert!(canonical_jcs_bytes(&f64::INFINITY).is_err());
    assert!(canonical_jcs_bytes(&f64::NEG_INFINITY).is_err());

    // RFC 8785 Appendix C (address) and Appendix E (subtypes).
    assert_jcs_vector(
        r#"{
            "name": "John Doe",
            "address": "2000 Sunset Boulevard",
            "city": "Los Angeles",
            "zip": "90001",
            "state": "CA"
        }"#,
        r#"{"address":"2000 Sunset Boulevard","city":"Los Angeles","name":"John Doe","state":"CA","zip":"90001"}"#,
    );
    assert_jcs_vector(
        r#"{"time":"2019-01-28T07:45:10Z","big":"055","val":3.5}"#,
        r#"{"big":"055","time":"2019-01-28T07:45:10Z","val":3.5}"#,
    );

    // RFC 8785 / Cyberphone reference vectors (arrays, french, structures, unicode, weird).
    assert_jcs_vector(
        r#"[56, {"d": true, "10": null, "1": [ ]}]"#,
        r#"[56,{"1":[],"10":null,"d":true}]"#,
    );
    assert_jcs_vector(
        r#"{
            "peach": "This sorting order",
            "péché": "is wrong according to French",
            "pêche": "but canonicalization MUST",
            "sin":   "ignore locale"
        }"#,
        r#"{"peach":"This sorting order","péché":"is wrong according to French","pêche":"but canonicalization MUST","sin":"ignore locale"}"#,
    );
    assert_jcs_vector(
        r#"{
            "1": {"f": {"f": "hi","F": 5} ,"\n": 56.0},
            "10": { },
            "": "empty",
            "a": { },
            "111": [ {"e": "yes","E": "no" } ],
            "A": { }
        }"#,
        r#"{"":"empty","1":{"\n":56,"f":{"F":5,"f":"hi"}},"10":{},"111":[{"E":"no","e":"yes"}],"A":{},"a":{}}"#,
    );
    assert_jcs_vector(
        r#"{"Unnormalized Unicode":"A\u030a"}"#,
        "{\"Unnormalized Unicode\":\"A\u{030a}\"}",
    );
    assert_jcs_hex_vector(
        r#"{
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "\u000a": "Newline",
            "1": "One",
            "\u0080": "Control\u007f",
            "\ud83d\ude02": "Smiley",
            "\u00f6": "Latin Small Letter O With Diaeresis",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
            "</script>": "Browser Challenge"
        }"#,
        "7b 22 5c 6e 22 3a 22 4e 65 77 6c 69 6e 65 22 2c 22 5c 72 22 3a 22 43 61 72 72 69 61 67 65 20 52 \
         65 74 75 72 6e 22 2c 22 31 22 3a 22 4f 6e 65 22 2c 22 3c 2f 73 63 72 69 70 74 3e 22 3a 22 42 72 \
         6f 77 73 65 72 20 43 68 61 6c 6c 65 6e 67 65 22 2c 22 c2 80 22 3a 22 43 6f 6e 74 72 6f 6c 7f 22 \
         2c 22 c3 b6 22 3a 22 4c 61 74 69 6e 20 53 6d 61 6c 6c 20 4c 65 74 74 65 72 20 4f 20 57 69 74 68 \
         20 44 69 61 65 72 65 73 69 73 22 2c 22 e2 82 ac 22 3a 22 45 75 72 6f 20 53 69 67 6e 22 2c 22 f0 \
         9f 98 82 22 3a 22 53 6d 69 6c 65 79 22 2c 22 ef ac b3 22 3a 22 48 65 62 72 65 77 20 4c 65 74 74 \
         65 72 20 44 61 6c 65 74 20 57 69 74 68 20 44 61 67 65 73 68 22 7d",
    );

    // Receipt signatures are invariant to JSON object key insertion order (even with
    // serde_json's preserve_order feature enabled in the workspace).
    let sk = gateway_key(0x88);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);

    let args_order_a: Value =
        serde_json::from_str(r#"{"z": 1, "nested": {"b": 2, "a": 1}, "a": 2}"#).unwrap();
    let args_order_b: Value =
        serde_json::from_str(r#"{"a": 2, "nested": {"a": 1, "b": 2}, "z": 1}"#).unwrap();

    let mut p_a = make_auto_payload("rec-order", "prof-1", None, 10000);
    p_a.request.args = args_order_a;
    p_a.request.canonical_args_sha256 = canonical_jcs_sha256(&p_a.request.args).unwrap();

    let mut p_b = make_auto_payload("rec-order", "prof-1", None, 10000);
    p_b.request.args = args_order_b;
    p_b.request.canonical_args_sha256 = canonical_jcs_sha256(&p_b.request.args).unwrap();

    let signed_a = sign_receipt(p_a, &sk, &key_id).unwrap();
    let signed_b = sign_receipt(p_b, &sk, &key_id).unwrap();
    assert_eq!(signed_a.signature, signed_b.signature);
    verify_receipt(&signed_a, &vk).expect("order A verifies");
    verify_receipt(&signed_b, &vk).expect("order B verifies");
}

// ---------------------------------------------------------------------------
// Item D & Item E: StageSeenValues challenge binding and TOTP decrease-only check
// ---------------------------------------------------------------------------

#[test]
fn verify_receipt_and_packet_reject_totp_increase_with_exit_1_and_missing_amounts_with_exit_2() {
    let sk = gateway_key(0x90);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;
    let bundle_sha = sha256_hex(b"policy-bundle-v1");

    // 1. TOTP-approved budget increase -> TotpIncreaseForbidden (exit 1).
    let inc_args = json!({"campaign_id": "camp-100", "new_budget_cents": 15000});
    let inc_approval = ApprovalRecord {
        stage_id: "stage-totp-inc".to_owned(),
        method: "totp".to_owned(),
        approver_id: "carol".to_owned(),
        approved_at_utc: "2026-12-27T02:00:00Z".to_owned(),
        challenge_sha256: compute_approval_challenge_sha256(
            "stage-totp-inc",
            &canonical_jcs_sha256(&inc_args).unwrap(),
            &bundle_sha,
        ),
        fido2: None,
        totp_window_unix: Some(1_798_333_440),
        seen_values: None,
    };
    let mut inc_payload = make_staged_payload("rec-totp-inc", "prof-1", None, 15000, inc_approval);
    inc_payload.preflight_context = json!({
        "current_budget_cents": 10000,
        "new_budget_cents": 15000,
        "delta_bps": 5000
    });
    let r_inc = sign_receipt(inc_payload, &sk, &key_id).unwrap();
    assert!(matches!(
        verify_receipt(&r_inc, &vk),
        Err(ReceiptError::TotpIncreaseForbidden { .. })
    ));
    let err = verify_packet_str(
        &format_receipts_ndjson(&[r_inc]).unwrap(),
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect_err("TOTP-approved budget increase must fail verification (exit 1)");
    assert!(matches!(err, ReceiptError::TotpIncreaseForbidden { .. }));

    // 2. TOTP-approved bid increase -> TotpIncreaseForbidden (exit 1).
    let bid_args = json!({"target_id": "tgt-1", "new_bid_cents": 150});
    let bid_seen = StageSeenValues {
        current_amount_cents: 100,
        highest_bid_cents: Some(300),
        rule_budget_cents: None,
    };
    let bid_approval = ApprovalRecord {
        stage_id: "stage-totp-bid-inc".to_owned(),
        method: "totp".to_owned(),
        approver_id: "carol".to_owned(),
        approved_at_utc: "2026-12-27T02:01:00Z".to_owned(),
        challenge_sha256: compute_stage_challenge_sha256(
            "stage-totp-bid-inc",
            &canonical_jcs_sha256(&bid_args).unwrap(),
            &bundle_sha,
            &bid_seen,
        ),
        fido2: None,
        totp_window_unix: Some(1_798_333_470),
        seen_values: Some(bid_seen),
    };
    let mut bid_payload =
        make_staged_payload("rec-totp-bid-inc", "prof-1", None, 150, bid_approval);
    bid_payload.request.tool_name = "campaign_management-update_target_bid".to_owned();
    bid_payload.request.args = bid_args.clone();
    bid_payload.request.canonical_args_sha256 = canonical_jcs_sha256(&bid_args).unwrap();
    bid_payload.preflight_context = json!({
        "current_bid_cents": 100,
        "new_bid_cents": 150,
        "highest_possible_bid_cents": 300,
        "delta_bps": 5000
    });
    let r_bid_inc = sign_receipt(bid_payload, &sk, &key_id).unwrap();
    assert!(matches!(
        verify_receipt(&r_bid_inc, &vk),
        Err(ReceiptError::TotpIncreaseForbidden { .. })
    ));

    // 3. TOTP-approved receipt missing preflight amounts -> PacketVerifyExit::Unknown (exit 2).
    let unknown_args = json!({"campaign_id": "camp-100", "new_budget_cents": 6000});
    let unknown_approval = ApprovalRecord {
        stage_id: "stage-totp-unk".to_owned(),
        method: "totp".to_owned(),
        approver_id: "carol".to_owned(),
        approved_at_utc: "2026-12-27T02:02:00Z".to_owned(),
        challenge_sha256: compute_approval_challenge_sha256(
            "stage-totp-unk",
            &canonical_jcs_sha256(&unknown_args).unwrap(),
            &bundle_sha,
        ),
        fido2: None,
        totp_window_unix: Some(1_798_333_500),
        seen_values: None,
    };
    let mut unknown_payload =
        make_staged_payload("rec-totp-unk", "prof-1", None, 6000, unknown_approval);
    unknown_payload.preflight_context = json!({});
    let r_unk = sign_receipt(unknown_payload, &sk, &key_id).unwrap();
    verify_receipt(&r_unk, &vk).expect("signature itself verifies");
    let unk_report = verify_packet_str(
        &format_receipts_ndjson(&[r_unk]).unwrap(),
        &vk,
        &verifier,
        &PacketVerifyOptions::default(),
    )
    .expect("missing amounts produces Unknown report (exit 2)");
    assert_eq!(unk_report.exit, PacketVerifyExit::Unknown);
    assert_eq!(unk_report.exit.exit_code(), 2);
    assert_eq!(unk_report.approvals.totp, 1);
    assert_eq!(unk_report.approvals.totp_amount_unknown, 1);
    let unk_text = format_verification_report(&unk_report, false);
    assert!(
        unk_text.contains("UNKNOWN:"),
        "expected UNKNOWN report line, got:\n{unk_text}"
    );
}

#[test]
fn stage_seen_values_bound_to_hardware_challenge_and_preflight_context() {
    let sk = gateway_key(0x95);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;
    let bundle_sha = sha256_hex(b"policy-bundle-v1");

    let (p256_sk, p256_pk_hex) = p256_key(0x96);
    let cred_id = URL_SAFE_NO_PAD.encode(b"yubikey-seen");

    let args = json!({"target_id": "tgt-1", "new_bid_cents": 100});
    let args_sha = canonical_jcs_sha256(&args).unwrap();
    let seen = StageSeenValues {
        current_amount_cents: 80,
        highest_bid_cents: Some(2000),
        rule_budget_cents: None,
    };
    let challenge_hex =
        compute_stage_challenge_sha256("stage-seen-1", &args_sha, &bundle_sha, &seen);
    let challenge_32: [u8; 32] = hex::decode(&challenge_hex).unwrap().try_into().unwrap();
    let nonce = [0x44u8; 32];
    let expected_digest = compute_approval_signing_digest(&challenge_32, &nonce);

    let auth_data = make_auth_data(FIDO2_RP_ID, 0x01 | 0x04, 1);
    let mut msg = auth_data.clone();
    msg.extend_from_slice(&expected_digest);
    let sig: P256Signature = p256_sk.sign(&msg);

    let approval = ApprovalRecord {
        stage_id: "stage-seen-1".to_owned(),
        method: "ctap2".to_owned(),
        approver_id: "alice".to_owned(),
        approved_at_utc: "2026-12-27T02:10:00Z".to_owned(),
        challenge_sha256: challenge_hex,
        fido2: Some(Fido2AssertionRecord {
            credential_id_b64url: cred_id.clone(),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
            nonce_b64url: URL_SAFE_NO_PAD.encode(nonce),
            client_data_json_b64url: None,
            signature_b64url: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        }),
        totp_window_unix: None,
        seen_values: Some(seen),
    };

    let mut payload = make_staged_payload("rec-seen-1", "prof-1", None, 100, approval);
    payload.request.tool_name = "campaign_management-update_target_bid".to_owned();
    payload.request.args = args.clone();
    payload.request.canonical_args_sha256 = args_sha;
    payload.preflight_context = json!({
        "current_bid_cents": 80,
        "new_bid_cents": 100,
        "highest_possible_bid_cents": 2000,
        "delta_bps": 2500
    });

    let signed = sign_receipt(payload.clone(), &sk, &key_id).unwrap();
    let mut approver_keys = BTreeMap::new();
    approver_keys.insert(cred_id.clone(), p256_pk_hex.clone());
    let report = verify_packet_str(
        &format_receipts_ndjson(&[signed]).unwrap(),
        &vk,
        &verifier,
        &PacketVerifyOptions {
            approver_keys: approver_keys.clone(),
            ..PacketVerifyOptions::default()
        },
    )
    .expect("receipt with StageSeenValues bound into challenge must verify");
    assert_eq!(report.exit, PacketVerifyExit::Verified);

    // Tampering preflight_context.highest_possible_bid_cents (even with gateway re-signing) fails!
    let mut tampered = payload.clone();
    tampered.preflight_context["highest_possible_bid_cents"] = json!(100);
    let signed_tampered = sign_receipt(tampered, &sk, &key_id).unwrap();
    assert!(matches!(
        verify_receipt(&signed_tampered, &vk),
        Err(ReceiptError::ApprovalChallengeMismatch)
    ));

    // Tampering seen_values AND recomputing challenge_sha256 without hardware key fails offline FIDO2 check!
    let mut forged = payload;
    let fake_seen = StageSeenValues {
        current_amount_cents: 80,
        highest_bid_cents: Some(100),
        rule_budget_cents: None,
    };
    forged.preflight_context["highest_possible_bid_cents"] = json!(100);
    let forged_app = forged.approval.as_mut().unwrap();
    forged_app.challenge_sha256 = compute_stage_challenge_sha256(
        "stage-seen-1",
        &forged.request.canonical_args_sha256,
        &bundle_sha,
        &fake_seen,
    );
    forged_app.seen_values = Some(fake_seen);
    let signed_forged = sign_receipt(forged, &sk, &key_id).unwrap();
    let err = verify_packet_str(
        &format_receipts_ndjson(&[signed_forged]).unwrap(),
        &vk,
        &verifier,
        &PacketVerifyOptions {
            approver_keys,
            ..PacketVerifyOptions::default()
        },
    )
    .expect_err("hardware signature must reject gateway-forged seen_values");
    assert!(matches!(
        err,
        ReceiptError::Fido2(Fido2Error::AssertionVerifyFailed)
    ));
}

#[test]
fn review_packet_without_approver_keys_rejects_at_flag_trailing_bytes_and_bad_client_data() {
    let sk = gateway_key(0x7A);
    let vk = sk.verifying_key();
    let key_id = spend_receipt_key_id(&vk);
    let verifier = SoftwareFido2Verifier;
    let bundle_sha = sha256_hex(b"policy-bundle-v1");
    let (p256_sk, _) = p256_key(0x7B);
    let cred_id = URL_SAFE_NO_PAD.encode(b"cred-envelope-check");

    let args = json!({"campaign_id": "camp-100", "new_budget_cents": 15000});
    let args_sha = canonical_jcs_sha256(&args).unwrap();
    let base_approval = make_webauthn_approval(&HardwareApprovalParams {
        stage_id: "stage-env-1",
        args_sha256: &args_sha,
        policy_bundle_sha256: &bundle_sha,
        cred_id: &cred_id,
        p256_sk: &p256_sk,
        nonce: [0x33u8; 32],
        flags: 0x01 | 0x04,
        sign_count: 1,
    });

    // Helper: verify packet WITHOUT --approver-keys (empty map) and require Err (exit 1, NOT exit 2).
    let verify_no_keys = |approval: ApprovalRecord| {
        let payload = make_staged_payload("rec-env", "prof-1", None, 15000, approval);
        let signed = sign_receipt(payload, &sk, &key_id).unwrap();
        let ndjson = format_receipts_ndjson(&[signed]).unwrap();
        verify_packet_str(&ndjson, &vk, &verifier, &PacketVerifyOptions::default())
    };

    // 1. AT=1 (0x40) flag set in authenticatorData MUST fail with exit 1 even without approver keys!
    let mut at_approval = base_approval.clone();
    let mut bad_ad = URL_SAFE_NO_PAD
        .decode(
            &at_approval
                .fido2
                .as_ref()
                .unwrap()
                .authenticator_data_b64url,
        )
        .unwrap();
    bad_ad[32] |= 0x40; // AT flag
    at_approval
        .fido2
        .as_mut()
        .unwrap()
        .authenticator_data_b64url = URL_SAFE_NO_PAD.encode(&bad_ad);
    assert!(
        verify_no_keys(at_approval).is_err(),
        "AT=1 flag must fail closed even without --approver-keys"
    );

    // 2. Trailing junk bytes on authenticatorData (with ED=0) MUST fail with exit 1!
    let mut trailing_approval = base_approval.clone();
    let mut trailing_ad = URL_SAFE_NO_PAD
        .decode(
            &trailing_approval
                .fido2
                .as_ref()
                .unwrap()
                .authenticator_data_b64url,
        )
        .unwrap();
    trailing_ad.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    trailing_approval
        .fido2
        .as_mut()
        .unwrap()
        .authenticator_data_b64url = URL_SAFE_NO_PAD.encode(&trailing_ad);
    assert!(
        verify_no_keys(trailing_approval).is_err(),
        "trailing authData bytes must fail closed even without --approver-keys"
    );

    // 3. Evil clientDataJSON (wrong origin / wrong challenge / wrong type / crossOrigin) MUST fail!
    for bad_cd in [
        json!({
            "type": "webauthn.create",
            "challenge": URL_SAFE_NO_PAD.encode([0x11u8; 32]),
            "origin": "http://localhost:8737",
            "crossOrigin": false
        }),
        json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode([0x11u8; 32]),
            "origin": "https://evil.example",
            "crossOrigin": false
        }),
        json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode([0x00u8; 32]),
            "origin": "http://localhost:8737",
            "crossOrigin": false
        }),
    ] {
        let mut cd_approval = base_approval.clone();
        cd_approval.fido2.as_mut().unwrap().client_data_json_b64url =
            Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&bad_cd).unwrap()));
        assert!(
            verify_no_keys(cd_approval).is_err(),
            "malformed/mismatched clientDataJSON {bad_cd} must fail closed without --approver-keys"
        );
    }

    // 4. Non-DER signature bytes MUST fail with exit 1 even without --approver-keys!
    let mut bad_sig_approval = base_approval;
    bad_sig_approval.fido2.as_mut().unwrap().signature_b64url =
        URL_SAFE_NO_PAD.encode([0x01, 0x02, 0x03]);
    assert!(
        verify_no_keys(bad_sig_approval).is_err(),
        "non-DER signature must fail closed without --approver-keys"
    );
}
