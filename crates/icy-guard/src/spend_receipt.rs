//! Canonical RFC 8785 JCS spend receipt signing and Ed25519 verification.
//!
//! Spend receipts sign the exact RFC 8785 JCS UTF-8 JSON bytes of [`SpendReceiptPayload`] with a
//! dedicated Ed25519 key (`~/.icy/spend_receipt.key`) and no domain prefix, matching the offline
//! brand-client verification format.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};

use crate::contracts::{
    ApprovalMethod, ReceiptError, ReceiptSignature, SPEND_RECEIPT_ALGORITHM,
    SPEND_RECEIPT_CANONICALIZATION, SPEND_RECEIPT_SCHEMA_VERSION, SignedSpendReceipt,
    SpendReceiptPayload, SpendReceiptRow, canonical_jcs_bytes, canonical_jcs_sha256,
    compute_approval_challenge_sha256, sha256_hex,
};

/// Encodes a 32-byte Ed25519 verifying key as base64url without padding.
#[must_use]
pub fn encode_verifying_key_b64url(verifying_key: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(verifying_key.as_bytes())
}

/// Decodes a base64url (no padding) 32-byte Ed25519 verifying key.
pub fn decode_verifying_key_b64url(encoded: &str) -> Result<VerifyingKey, ReceiptError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| ReceiptError::InvalidBase64(format!("verifying key: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        ReceiptError::InvalidBase64(format!(
            "Ed25519 verifying key must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    VerifyingKey::from_bytes(&arr).map_err(|_| ReceiptError::VerificationFailed)
}

/// Computes the deterministic key identifier (lowercase hex SHA-256 fingerprint of the 32-byte
/// Ed25519 verifying key) recorded in [`ReceiptSignature::key_id`].
#[must_use]
pub fn spend_receipt_key_id(verifying_key: &VerifyingKey) -> String {
    sha256_hex(verifying_key.as_bytes())
}

/// Canonicalizes `payload` with RFC 8785 JCS and signs the canonical bytes with `signing_key`
/// using Ed25519.
pub fn sign_receipt(
    payload: SpendReceiptPayload,
    signing_key: &SigningKey,
    key_id: &str,
) -> Result<SignedSpendReceipt, ReceiptError> {
    let (signed, _, _) = sign_receipt_with_jcs(payload, signing_key, key_id)?;
    Ok(signed)
}

/// Canonicalizes `payload` with RFC 8785 JCS, signs the canonical bytes with `signing_key`, and
/// returns `(signed_receipt, payload_jcs, signature_json)` ready for SQLite persistence.
pub fn sign_receipt_with_jcs(
    payload: SpendReceiptPayload,
    signing_key: &SigningKey,
    key_id: &str,
) -> Result<(SignedSpendReceipt, String, String), ReceiptError> {
    if payload.schema_version != SPEND_RECEIPT_SCHEMA_VERSION {
        return Err(ReceiptError::UnsupportedSchemaVersion(
            payload.schema_version,
        ));
    }

    let canonical_bytes = canonical_jcs_bytes(&payload)?;
    let payload_jcs = String::from_utf8(canonical_bytes.clone()).map_err(|e| {
        ReceiptError::MalformedApproval(format!("JCS output was not valid UTF-8: {e}"))
    })?;
    let payload_sha256 = sha256_hex(&canonical_bytes);
    let sig: Signature = signing_key.sign(&canonical_bytes);

    let signature = ReceiptSignature {
        algorithm: SPEND_RECEIPT_ALGORITHM.to_owned(),
        canonicalization: SPEND_RECEIPT_CANONICALIZATION.to_owned(),
        key_id: key_id.to_owned(),
        payload_sha256,
        signature_b64url: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
    };
    let signature_json = serde_json::to_string(&signature)?;

    Ok((
        SignedSpendReceipt { payload, signature },
        payload_jcs,
        signature_json,
    ))
}

/// Verifies a single [`SignedSpendReceipt`] against `verifying_key`, failing closed on any
/// mismatch or malformed structure:
///
/// - `payload.schema_version`, `signature.algorithm`, and `signature.canonicalization`
/// - `signature.payload_sha256 == SHA-256(RFC8785-JCS(payload))`
/// - strict Ed25519 signature verification (`verify_strict`) over `RFC8785-JCS(payload)`
/// - `payload.request.canonical_args_sha256 == SHA-256(RFC8785-JCS(payload.request.args))`
/// - `policy_evaluation` tier/decision consistency with `approval` presence
/// - `approval.challenge_sha256` binding and method-specific approval field structure
pub fn verify_receipt(
    receipt: &SignedSpendReceipt,
    verifying_key: &VerifyingKey,
) -> Result<(), ReceiptError> {
    if receipt.payload.schema_version != SPEND_RECEIPT_SCHEMA_VERSION {
        return Err(ReceiptError::UnsupportedSchemaVersion(
            receipt.payload.schema_version.clone(),
        ));
    }
    if receipt.signature.algorithm != SPEND_RECEIPT_ALGORITHM {
        return Err(ReceiptError::UnsupportedAlgorithm(
            receipt.signature.algorithm.clone(),
        ));
    }
    if receipt.signature.canonicalization != SPEND_RECEIPT_CANONICALIZATION {
        return Err(ReceiptError::UnsupportedCanonicalization(
            receipt.signature.canonicalization.clone(),
        ));
    }

    let canonical_bytes = canonical_jcs_bytes(&receipt.payload)?;
    if sha256_hex(&canonical_bytes) != receipt.signature.payload_sha256 {
        return Err(ReceiptError::PayloadHashMismatch);
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(&receipt.signature.signature_b64url)
        .map_err(|e| ReceiptError::InvalidBase64(format!("receipt signature: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ReceiptError::InvalidSignatureBytes)?;
    verifying_key
        .verify_strict(&canonical_bytes, &Signature::from_bytes(&sig_arr))
        .map_err(|_| ReceiptError::VerificationFailed)?;

    let recomputed_args_sha256 = canonical_jcs_sha256(&receipt.payload.request.args)?;
    if recomputed_args_sha256 != receipt.payload.request.canonical_args_sha256 {
        return Err(ReceiptError::CanonicalArgsHashMismatch);
    }

    validate_approval_and_policy_consistency(&receipt.payload)?;

    Ok(())
}

/// Reconstructs a [`SignedSpendReceipt`] from a persisted `spend_receipts` row, verifying that
/// `payload_jcs` is exact RFC 8785 JCS and that every indexed SQLite column matches the signed
/// payload and signature envelope.
pub fn receipt_from_row(row: &SpendReceiptRow) -> Result<SignedSpendReceipt, ReceiptError> {
    let payload: SpendReceiptPayload = serde_json::from_str(&row.payload_jcs)?;
    let signature: ReceiptSignature = serde_json::from_str(&row.signature_json)?;

    let canonical_bytes = canonical_jcs_bytes(&payload)?;
    if canonical_bytes != row.payload_jcs.as_bytes() {
        return Err(ReceiptError::PayloadHashMismatch);
    }
    let computed_sha256 = sha256_hex(&canonical_bytes);
    if computed_sha256 != row.payload_sha256 || row.payload_sha256 != signature.payload_sha256 {
        return Err(ReceiptError::PayloadHashMismatch);
    }

    let line_no = usize::try_from(row.seq).unwrap_or(0);
    if row.receipt_id != payload.receipt_id {
        return Err(ReceiptError::BrokenChain {
            profile_id: row.pinned_profile_id.clone(),
            line_no,
            detail: format!(
                "database receipt_id '{}' disagrees with signed payload '{}'",
                row.receipt_id, payload.receipt_id
            ),
        });
    }
    if row.pinned_profile_id != payload.actor.pinned_profile_id {
        return Err(ReceiptError::BrokenChain {
            profile_id: row.pinned_profile_id.clone(),
            line_no,
            detail: format!(
                "database pinned_profile_id '{}' disagrees with signed payload '{}'",
                row.pinned_profile_id, payload.actor.pinned_profile_id
            ),
        });
    }
    if row.prev_receipt_sha256 != payload.prev_receipt_sha256 {
        return Err(ReceiptError::BrokenChain {
            profile_id: row.pinned_profile_id.clone(),
            line_no,
            detail: "database prev_receipt_sha256 disagrees with signed payload".to_owned(),
        });
    }
    if row.created_at_utc != payload.timestamp_utc {
        return Err(ReceiptError::BrokenChain {
            profile_id: row.pinned_profile_id.clone(),
            line_no,
            detail: "database created_at_utc disagrees with signed payload".to_owned(),
        });
    }

    Ok(SignedSpendReceipt { payload, signature })
}

fn validate_approval_and_policy_consistency(
    payload: &SpendReceiptPayload,
) -> Result<(), ReceiptError> {
    let tier = payload.policy_evaluation.tier.as_str();
    let decision = payload.policy_evaluation.decision.as_str();

    match &payload.approval {
        None => {
            if tier != "auto" || decision != "AUTO_ALLOWED" {
                return Err(ReceiptError::MalformedApproval(format!(
                    "receipt without approval must have tier='auto' and decision='AUTO_ALLOWED', \
                     got tier='{tier}' decision='{decision}'"
                )));
            }
        }
        Some(approval) => {
            if tier != "stage" || decision != "STAGE_APPROVED" {
                return Err(ReceiptError::MalformedApproval(format!(
                    "receipt with approval must have tier='stage' and decision='STAGE_APPROVED', \
                     got tier='{tier}' decision='{decision}'"
                )));
            }
            if approval.stage_id.trim().is_empty() {
                return Err(ReceiptError::MalformedApproval(
                    "approval.stage_id must not be empty".to_owned(),
                ));
            }
            if approval.approver_id.trim().is_empty() {
                return Err(ReceiptError::MalformedApproval(
                    "approval.approver_id must not be empty".to_owned(),
                ));
            }

            let expected_challenge = compute_approval_challenge_sha256(
                &approval.stage_id,
                &payload.request.canonical_args_sha256,
                &payload.policy_evaluation.policy_bundle_sha256,
            );
            if expected_challenge != approval.challenge_sha256 {
                return Err(ReceiptError::ApprovalChallengeMismatch);
            }

            let method = ApprovalMethod::from_str_strict(&approval.method).ok_or_else(|| {
                ReceiptError::MalformedApproval(format!(
                    "unsupported approval method '{}'",
                    approval.method
                ))
            })?;

            match method {
                ApprovalMethod::WebAuthn => {
                    if approval.totp_window_unix.is_some() {
                        return Err(ReceiptError::MalformedApproval(
                            "webauthn approval must not set totp_window_unix".to_owned(),
                        ));
                    }
                    let fido2 = approval.fido2.as_ref().ok_or_else(|| {
                        ReceiptError::MalformedApproval(
                            "webauthn approval missing fido2 assertion record".to_owned(),
                        )
                    })?;
                    validate_fido2_record_shape(fido2, true)?;
                }
                ApprovalMethod::Ctap2 => {
                    if approval.totp_window_unix.is_some() {
                        return Err(ReceiptError::MalformedApproval(
                            "ctap2 approval must not set totp_window_unix".to_owned(),
                        ));
                    }
                    let fido2 = approval.fido2.as_ref().ok_or_else(|| {
                        ReceiptError::MalformedApproval(
                            "ctap2 approval missing fido2 assertion record".to_owned(),
                        )
                    })?;
                    validate_fido2_record_shape(fido2, false)?;
                }
                ApprovalMethod::Totp => {
                    if approval.fido2.is_some() {
                        return Err(ReceiptError::MalformedApproval(
                            "totp approval must not contain a fido2 assertion record".to_owned(),
                        ));
                    }
                    if approval.totp_window_unix.is_none() {
                        return Err(ReceiptError::MalformedApproval(
                            "totp approval missing totp_window_unix".to_owned(),
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

fn validate_fido2_record_shape(
    fido2: &crate::contracts::Fido2AssertionRecord,
    expect_client_data_json: bool,
) -> Result<(), ReceiptError> {
    if fido2.credential_id_b64url.is_empty() {
        return Err(ReceiptError::MalformedApproval(
            "fido2.credential_id_b64url must not be empty".to_owned(),
        ));
    }
    if fido2.authenticator_data_b64url.is_empty() {
        return Err(ReceiptError::MalformedApproval(
            "fido2.authenticator_data_b64url must not be empty".to_owned(),
        ));
    }
    if fido2.signature_b64url.is_empty() {
        return Err(ReceiptError::MalformedApproval(
            "fido2.signature_b64url must not be empty".to_owned(),
        ));
    }

    let nonce_bytes = URL_SAFE_NO_PAD
        .decode(&fido2.nonce_b64url)
        .map_err(|e| ReceiptError::InvalidBase64(format!("fido2.nonce_b64url: {e}")))?;
    if nonce_bytes.len() != 32 {
        return Err(ReceiptError::MalformedApproval(format!(
            "fido2.nonce_b64url must decode to 32 bytes, got {}",
            nonce_bytes.len()
        )));
    }

    if expect_client_data_json {
        if fido2
            .client_data_json_b64url
            .as_deref()
            .is_none_or(str::is_empty)
        {
            return Err(ReceiptError::MalformedApproval(
                "webauthn approval must include client_data_json_b64url".to_owned(),
            ));
        }
    } else if fido2.client_data_json_b64url.is_some() {
        return Err(ReceiptError::MalformedApproval(
            "ctap2 approval must not include client_data_json_b64url".to_owned(),
        ));
    }

    Ok(())
}
