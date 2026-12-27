//! Offline spend-receipt NDJSON packet and per-profile hash-chain verification.
//!
//! Verifies exported spend-receipt packets offline against:
//! 1. The agency's Ed25519 spend-receipt verifying key (strict Ed25519 + RFC 8785 JCS + args hash
//!    + approval challenge binding).
//! 2. Linear per-profile hash-chain continuity (detecting removed, reordered, inserted, duplicated,
//!    and cross-profile spliced receipts; detecting cut-off tails when `--expect-head` is given).
//! 3. Enrolled operator FIDO2 P-256 hardware signatures via [`Fido2AssertionVerifier`], never
//!    claiming more than was actually verified (exits 2 if any hardware approval lacked a key,
//!    lists TOTP approvals explicitly as not hardware-backed, and notes mid-chain starts).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use thiserror::Error;

use crate::contracts::{
    ApprovalCounts, ApprovalMethod, ApprovalRecord, FIDO2_RP_ID, Fido2AssertionInput,
    Fido2AssertionRecord, Fido2AssertionVerifier, Fido2CredentialRecord, Fido2Error,
    Fido2Transport, PacketVerificationReport, PacketVerifyExit, ReceiptError, SignedSpendReceipt,
    compute_approval_signing_digest, sha256_32,
};
use crate::spend_receipt::{TotpReceiptDirection, classify_totp_receipt_direction, verify_receipt};

/// Options controlling offline spend-receipt packet verification.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketVerifyOptions {
    /// Map of `credential_id_b64url -> uncompressed SEC1 P-256 public key hex` (130 hex chars).
    pub approver_keys: BTreeMap<String, String>,
    /// Optional filter requiring every receipt in the packet to belong to this `pinned_profile_id`.
    pub profile_id: Option<String>,
    /// Optional expected final `payload_sha256` head hash (detects receipts cut off the end).
    pub expect_head: Option<String>,
}

/// Error returned when reading or verifying an NDJSON spend-receipt packet from a file or reader.
#[derive(Debug, Error)]
pub enum PacketVerifyError {
    /// Failed to open or read the packet stream.
    #[error("failed to read receipt packet: {0}")]
    Io(#[from] std::io::Error),
    /// A specific NDJSON line failed parsing, cryptographic verification, or chain linkage.
    #[error("line {line_no}: {source}")]
    Line {
        /// 1-based NDJSON line number.
        line_no: usize,
        /// Underlying receipt verification error.
        #[source]
        source: ReceiptError,
    },
    /// Packet-level verification error (empty packet, head hash mismatch, etc.).
    #[error(transparent)]
    Receipt(#[from] ReceiptError),
}

impl PacketVerifyError {
    /// Returns the underlying [`ReceiptError`], if this was not an I/O failure.
    #[must_use]
    pub fn receipt_error(&self) -> Option<&ReceiptError> {
        match self {
            Self::Io(_) => None,
            Self::Line { source, .. } | Self::Receipt(source) => Some(source),
        }
    }
}

/// Verifies an exported NDJSON spend-receipt packet file offline.
pub fn verify_packet_file(
    path: &Path,
    verifying_key: &VerifyingKey,
    fido2_verifier: &dyn Fido2AssertionVerifier,
    options: &PacketVerifyOptions,
) -> Result<PacketVerificationReport, PacketVerifyError> {
    let file = File::open(path)?;
    verify_packet_reader(BufReader::new(file), verifying_key, fido2_verifier, options)
}

/// Verifies an exported NDJSON spend-receipt packet from an in-memory string.
pub fn verify_packet_str(
    ndjson: &str,
    verifying_key: &VerifyingKey,
    fido2_verifier: &dyn Fido2AssertionVerifier,
    options: &PacketVerifyOptions,
) -> Result<PacketVerificationReport, ReceiptError> {
    match verify_packet_reader(
        BufReader::new(Cursor::new(ndjson.as_bytes())),
        verifying_key,
        fido2_verifier,
        options,
    ) {
        Ok(report) => Ok(report),
        Err(PacketVerifyError::Line { source, .. } | PacketVerifyError::Receipt(source)) => {
            Err(source)
        }
        Err(PacketVerifyError::Io(err)) => {
            unreachable!("in-memory Cursor read cannot fail with I/O error: {err}")
        }
    }
}

/// Verifies an exported NDJSON spend-receipt packet stream line by line.
pub fn verify_packet_reader<R: BufRead>(
    reader: R,
    verifying_key: &VerifyingKey,
    fido2_verifier: &dyn Fido2AssertionVerifier,
    options: &PacketVerifyOptions,
) -> Result<PacketVerificationReport, PacketVerifyError> {
    let mut chain_heads: BTreeMap<String, String> = BTreeMap::new();
    let mut hash_to_profile: HashMap<String, String> = HashMap::new();
    let mut seen_receipt_ids: HashSet<String> = HashSet::new();
    let mut seen_payload_hashes: HashSet<String> = HashSet::new();
    let mut started_mid_chain_profiles: BTreeSet<String> = BTreeSet::new();
    let mut approvals = ApprovalCounts::default();
    let mut verified_count: usize = 0;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }

        let receipt: SignedSpendReceipt =
            serde_json::from_str(&line).map_err(|err| PacketVerifyError::Line {
                line_no,
                source: ReceiptError::Canonicalization(err),
            })?;

        let profile = receipt.payload.actor.pinned_profile_id.clone();
        if profile.trim().is_empty() {
            return Err(PacketVerifyError::Line {
                line_no,
                source: ReceiptError::BrokenChain {
                    profile_id: profile,
                    line_no,
                    detail: "pinned_profile_id must not be empty".to_owned(),
                },
            });
        }
        if let Some(expected_profile) = &options.profile_id
            && &profile != expected_profile
        {
            return Err(PacketVerifyError::Line {
                line_no,
                source: ReceiptError::UnexpectedProfile {
                    found: profile,
                    expected: expected_profile.clone(),
                },
            });
        }

        // 1. Verify gateway Ed25519 signature (strict), JCS digest, args digest, and challenge binding.
        verify_receipt(&receipt, verifying_key)
            .map_err(|source| PacketVerifyError::Line { line_no, source })?;

        // 2. Reject duplicate receipt IDs or payload hashes anywhere in the packet.
        if !seen_receipt_ids.insert(receipt.payload.receipt_id.clone()) {
            return Err(PacketVerifyError::Line {
                line_no,
                source: ReceiptError::BrokenChain {
                    profile_id: profile,
                    line_no,
                    detail: format!("duplicate receipt_id '{}'", receipt.payload.receipt_id),
                },
            });
        }
        if !seen_payload_hashes.insert(receipt.signature.payload_sha256.clone()) {
            return Err(PacketVerifyError::Line {
                line_no,
                source: ReceiptError::BrokenChain {
                    profile_id: profile,
                    line_no,
                    detail: format!(
                        "duplicate payload_sha256 '{}'",
                        receipt.signature.payload_sha256
                    ),
                },
            });
        }

        // 3. Verify linear per-profile hash chain continuity and forbid malformed/self-loop/cross-profile links.
        if let Some(prev) = &receipt.payload.prev_receipt_sha256
            && !is_lower_hex_sha256(prev)
        {
            return Err(PacketVerifyError::Line {
                line_no,
                source: ReceiptError::BrokenChain {
                    profile_id: profile,
                    line_no,
                    detail: format!(
                        "prev_receipt_sha256 '{prev}' is not a 64-char lowercase hex SHA-256"
                    ),
                },
            });
        }
        if receipt.payload.prev_receipt_sha256.as_deref()
            == Some(receipt.signature.payload_sha256.as_str())
        {
            return Err(PacketVerifyError::Line {
                line_no,
                source: ReceiptError::BrokenChain {
                    profile_id: profile,
                    line_no,
                    detail: "receipt prev_receipt_sha256 references itself".to_owned(),
                },
            });
        }
        if let Some(prev) = &receipt.payload.prev_receipt_sha256
            && let Some(other_profile) = hash_to_profile.get(prev)
            && other_profile != &profile
        {
            return Err(PacketVerifyError::Line {
                line_no,
                source: ReceiptError::BrokenChain {
                    profile_id: profile,
                    line_no,
                    detail: format!(
                        "prev_receipt_sha256 '{prev}' belongs to different profile '{other_profile}'"
                    ),
                },
            });
        }

        match chain_heads.get(&profile) {
            Some(expected_prev) => {
                if receipt.payload.prev_receipt_sha256.as_deref() != Some(expected_prev.as_str()) {
                    return Err(PacketVerifyError::Line {
                        line_no,
                        source: ReceiptError::BrokenChain {
                            profile_id: profile,
                            line_no,
                            detail: format!(
                                "expected prev_receipt_sha256 '{expected_prev}', got {:?}",
                                receipt.payload.prev_receipt_sha256
                            ),
                        },
                    });
                }
            }
            None => {
                if receipt.payload.prev_receipt_sha256.is_some() {
                    started_mid_chain_profiles.insert(profile.clone());
                }
            }
        }

        // 4. Verify hardware FIDO2 assertion (when key is available) and tally approvals by kind.
        match &receipt.payload.approval {
            None => {
                approvals.automatic += 1;
            }
            Some(approval) => {
                verify_and_count_approval(
                    &receipt.payload,
                    approval,
                    fido2_verifier,
                    &options.approver_keys,
                    &mut approvals,
                )
                .map_err(|source| PacketVerifyError::Line { line_no, source })?;
            }
        }

        hash_to_profile.insert(receipt.signature.payload_sha256.clone(), profile.clone());
        chain_heads.insert(profile, receipt.signature.payload_sha256);
        verified_count += 1;
    }

    if verified_count == 0 {
        return Err(PacketVerifyError::Receipt(ReceiptError::EmptyPacket));
    }

    if let Some(expected_head_raw) = &options.expect_head {
        let expected_head = expected_head_raw.trim();
        if chain_heads.len() != 1 {
            return Err(PacketVerifyError::Receipt(ReceiptError::HeadHashMismatch {
                expected: expected_head.to_owned(),
                found: format!(
                    "{} profile chains present; specify --profile-id alongside --expect-head",
                    chain_heads.len()
                ),
            }));
        }
        let (_, actual_head) = chain_heads
            .iter()
            .next()
            .expect("chain_heads has exactly one entry");
        if actual_head != expected_head {
            return Err(PacketVerifyError::Receipt(ReceiptError::HeadHashMismatch {
                expected: expected_head.to_owned(),
                found: actual_head.clone(),
            }));
        }
    }

    let exit = if approvals.hardware_unchecked > 0 {
        PacketVerifyExit::HardwareUnchecked
    } else if approvals.totp_amount_unknown > 0 {
        PacketVerifyExit::Unknown
    } else {
        PacketVerifyExit::Verified
    };

    Ok(PacketVerificationReport {
        verified_count,
        profile_count: chain_heads.len(),
        started_mid_chain: !started_mid_chain_profiles.is_empty(),
        head_hashes: chain_heads,
        approvals,
        exit,
    })
}

fn verify_and_count_approval(
    payload: &crate::contracts::SpendReceiptPayload,
    approval: &ApprovalRecord,
    fido2_verifier: &dyn Fido2AssertionVerifier,
    approver_keys: &BTreeMap<String, String>,
    approvals: &mut ApprovalCounts,
) -> Result<(), ReceiptError> {
    let method = ApprovalMethod::from_str_strict(&approval.method).ok_or_else(|| {
        ReceiptError::MalformedApproval(format!(
            "unsupported approval method '{}'",
            approval.method
        ))
    })?;

    match method {
        ApprovalMethod::Totp => {
            match classify_totp_receipt_direction(payload) {
                TotpReceiptDirection::ConfirmedDecrease => {
                    approvals.totp += 1;
                }
                TotpReceiptDirection::MissingAmounts => {
                    approvals.totp += 1;
                    approvals.totp_amount_unknown += 1;
                }
                TotpReceiptDirection::IncreaseOrForbidden(detail) => {
                    return Err(ReceiptError::TotpIncreaseForbidden { detail });
                }
            }
            Ok(())
        }
        ApprovalMethod::WebAuthn | ApprovalMethod::Ctap2 => {
            let fido2 = approval.fido2.as_ref().ok_or_else(|| {
                ReceiptError::MalformedApproval(format!(
                    "{method} approval missing fido2 assertion record"
                ))
            })?;

            let auth_data = URL_SAFE_NO_PAD
                .decode(&fido2.authenticator_data_b64url)
                .map_err(|e| {
                    ReceiptError::Fido2(Fido2Error::InvalidBase64(format!(
                        "authenticator_data_b64url: {e}"
                    )))
                })?;
            let sig_der = URL_SAFE_NO_PAD
                .decode(&fido2.signature_b64url)
                .map_err(|e| {
                    ReceiptError::Fido2(Fido2Error::InvalidBase64(format!("signature_b64url: {e}")))
                })?;
            let nonce_vec = URL_SAFE_NO_PAD.decode(&fido2.nonce_b64url).map_err(|e| {
                ReceiptError::Fido2(Fido2Error::InvalidBase64(format!("nonce_b64url: {e}")))
            })?;
            let nonce_bytes: [u8; 32] = nonce_vec.try_into().map_err(|v: Vec<u8>| {
                ReceiptError::MalformedApproval(format!(
                    "fido2.nonce_b64url must be 32 bytes, got {}",
                    v.len()
                ))
            })?;
            let challenge_vec = hex::decode(&approval.challenge_sha256).map_err(|e| {
                ReceiptError::Fido2(Fido2Error::InvalidHex(format!("challenge_sha256: {e}")))
            })?;
            let challenge_bytes: [u8; 32] = challenge_vec.try_into().map_err(|v: Vec<u8>| {
                ReceiptError::Fido2(Fido2Error::InvalidHex(format!(
                    "challenge_sha256 must be 32 bytes, got {}",
                    v.len()
                )))
            })?;
            let expected_challenge =
                compute_approval_signing_digest(&challenge_bytes, &nonce_bytes);

            let client_data_json = match method {
                ApprovalMethod::WebAuthn => {
                    let b64 = fido2.client_data_json_b64url.as_deref().ok_or_else(|| {
                        ReceiptError::MalformedApproval(
                            "webauthn approval missing client_data_json_b64url".to_owned(),
                        )
                    })?;
                    let bytes = URL_SAFE_NO_PAD.decode(b64).map_err(|e| {
                        ReceiptError::Fido2(Fido2Error::InvalidBase64(format!(
                            "client_data_json_b64url: {e}"
                        )))
                    })?;
                    Some(bytes)
                }
                ApprovalMethod::Ctap2 => None,
                ApprovalMethod::Totp => unreachable!(),
            };

            match approver_keys.get(&fido2.credential_id_b64url) {
                Some(pubkey_hex) => {
                    let pubkey_sec1 = decode_p256_pubkey_sec1_hex(pubkey_hex)?;
                    let transport = match method {
                        ApprovalMethod::WebAuthn => Fido2Transport::WebAuthn {
                            client_data_json: client_data_json.as_deref().unwrap_or(&[]),
                            expected_origin: None,
                        },
                        ApprovalMethod::Ctap2 => Fido2Transport::Ctap2,
                        ApprovalMethod::Totp => unreachable!(),
                    };
                    let input = Fido2AssertionInput {
                        rp_id: FIDO2_RP_ID,
                        expected_credential_id: &fido2.credential_id_b64url,
                        credential_id: &fido2.credential_id_b64url,
                        expected_challenge: &expected_challenge,
                        p256_pubkey_sec1: &pubkey_sec1,
                        authenticator_data: &auth_data,
                        signature_der: &sig_der,
                        transport,
                    };
                    fido2_verifier.verify_assertion(&input)?;
                    approvals.hardware_verified += 1;
                }
                None => {
                    // Even without the approver public key, reject blatantly non-hardware flags,
                    // wrong rpIdHash, or malformed transport data fail-closed (exit 1), and then
                    // record the signature as unchecked (exit 2).
                    check_hardware_envelope_without_key(
                        fido2,
                        &auth_data,
                        &expected_challenge,
                        &sig_der,
                        client_data_json.as_deref(),
                    )?;
                    approvals.hardware_unchecked += 1;
                }
            }
            Ok(())
        }
    }
}

fn check_hardware_envelope_without_key(
    fido2: &Fido2AssertionRecord,
    auth_data: &[u8],
    expected_challenge: &[u8; 32],
    sig_der: &[u8],
    client_data_json: Option<&[u8]>,
) -> Result<(), Fido2Error> {
    if fido2.credential_id_b64url.is_empty() {
        return Err(Fido2Error::CredentialIdMismatch);
    }
    if auth_data.len() < 37 {
        return Err(Fido2Error::AuthDataTooShort);
    }
    if auth_data[..32] != sha256_32(FIDO2_RP_ID.as_bytes()) {
        return Err(Fido2Error::RpIdHashMismatch);
    }
    // Enforce all device-bound hardware flags (UP=1, UV=1, BE=0, BS=0, AT=0) and reject
    // unexpected trailing bytes or malformed CBOR extensions even without the approver pubkey.
    let _ = crate::fido2::assert_device_bound_hardware_flags(auth_data)?;
    // Validate strict canonical ASN.1 DER P-256 signature encoding with no trailing bytes.
    let der_sig =
        p256::ecdsa::DerSignature::from_bytes(sig_der).map_err(|_| Fido2Error::InvalidSignature)?;
    let _ = p256::ecdsa::Signature::try_from(der_sig).map_err(|_| Fido2Error::InvalidSignature)?;
    if let Some(cd_bytes) = client_data_json {
        crate::fido2::verify_webauthn_client_data(cd_bytes, expected_challenge, FIDO2_RP_ID, None)?;
    }
    Ok(())
}

/// Validates and decodes an uncompressed SEC1 P-256 public key in hex (65 bytes starting with `0x04`).
pub fn decode_p256_pubkey_sec1_hex(hex_str: &str) -> Result<Vec<u8>, Fido2Error> {
    let trimmed = hex_str.trim();
    let bytes = hex::decode(trimmed).map_err(|e| Fido2Error::InvalidHex(e.to_string()))?;
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(Fido2Error::InvalidPublicKey);
    }
    P256VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| Fido2Error::InvalidPublicKey)?;
    Ok(bytes)
}

/// Parses an `--approver-keys` JSON file (`{"<credential_id_b64url>": "<uncompressed SEC1 P-256 hex>"}`),
/// rejecting duplicate keys, invalid base64url credential IDs, and invalid SEC1 P-256 keys.
pub fn parse_approver_keys_json(raw: &str) -> Result<BTreeMap<String, String>, ReceiptError> {
    struct UniqueMap(BTreeMap<String, String>);

    impl<'de> Deserialize<'de> for UniqueMap {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            struct UniqueMapVisitor;

            impl<'de> Visitor<'de> for UniqueMapVisitor {
                type Value = UniqueMap;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a JSON object mapping credential_id_b64url to SEC1 P-256 hex")
                }

                fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
                where
                    A: MapAccess<'de>,
                {
                    let mut map = BTreeMap::new();
                    while let Some((key, value)) = access.next_entry::<String, String>()? {
                        if map.contains_key(&key) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate credential_id_b64url '{key}' in approver keys JSON"
                            )));
                        }
                        map.insert(key, value);
                    }
                    Ok(UniqueMap(map))
                }
            }

            deserializer.deserialize_map(UniqueMapVisitor)
        }
    }

    let UniqueMap(raw_map) = serde_json::from_str(raw)?;
    let mut validated = BTreeMap::new();
    for (cred_id, pubkey_hex) in raw_map {
        validate_approver_key_entry(&cred_id, &pubkey_hex)?;
        validated.insert(cred_id, pubkey_hex.trim().to_ascii_lowercase());
    }
    Ok(validated)
}

/// Builds the exported `credential_id_b64url -> uncompressed SEC1 P-256 hex` map from enrolled
/// `fido2_credentials` rows.
///
/// When `include_revoked` is `true`, revoked credentials are included so historical receipts signed
/// before revocation can still be verified offline.
pub fn approver_keys_map_from_records(
    records: &[Fido2CredentialRecord],
    include_revoked: bool,
) -> Result<BTreeMap<String, String>, ReceiptError> {
    let mut map = BTreeMap::new();
    for record in records {
        if !include_revoked && record.revoked_at_utc.is_some() {
            continue;
        }
        validate_approver_key_entry(&record.credential_id_b64url, &record.p256_pubkey_sec1_hex)?;
        let normalized = record.p256_pubkey_sec1_hex.trim().to_ascii_lowercase();
        if let Some(existing) = map.insert(record.credential_id_b64url.clone(), normalized.clone())
            && existing != normalized
        {
            return Err(ReceiptError::Fido2(Fido2Error::CredentialIdMismatch));
        }
    }
    Ok(map)
}

/// Serializes an approver public keys map as deterministic pretty JSON.
pub fn format_approver_keys_json(keys: &BTreeMap<String, String>) -> Result<String, ReceiptError> {
    for (cred_id, pubkey_hex) in keys {
        validate_approver_key_entry(cred_id, pubkey_hex)?;
    }
    Ok(serde_json::to_string_pretty(keys)?)
}

/// Serializes receipts into an NDJSON packet (one compact JSON object per line, trailing newline).
pub fn format_receipts_ndjson(receipts: &[SignedSpendReceipt]) -> Result<String, ReceiptError> {
    let mut buf = Vec::new();
    write_receipts_ndjson(&mut buf, receipts).map_err(|e| {
        ReceiptError::MalformedApproval(format!("failed writing NDJSON buffer: {e}"))
    })?;
    String::from_utf8(buf).map_err(|e| {
        ReceiptError::MalformedApproval(format!("NDJSON output was not valid UTF-8: {e}"))
    })
}

/// Writes receipts into `writer` as NDJSON (one compact JSON line per receipt).
pub fn write_receipts_ndjson<W: Write>(
    mut writer: W,
    receipts: &[SignedSpendReceipt],
) -> Result<(), PacketVerifyError> {
    for receipt in receipts {
        let line = serde_json::to_string(receipt)
            .map_err(|e| PacketVerifyError::Receipt(ReceiptError::Canonicalization(e)))?;
        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\n")?;
    }
    Ok(())
}

/// Formats the human-readable report for `icy ads verify-receipts`.
///
/// The final lines report approval counts by kind (hardware checked, hardware NOT checked, TOTP,
/// automatic) followed by the final summary line indicating OK/INCOMPLETE and whether the packet
/// started mid-chain.
#[must_use]
pub fn format_verification_report(
    report: &PacketVerificationReport,
    expect_head_checked: bool,
) -> String {
    let mut lines = Vec::new();
    for (profile_id, head) in &report.head_hashes {
        lines.push(format!("Profile {profile_id} head: {head}"));
    }
    if !expect_head_checked {
        lines.push(
            "Note: without --expect-head, receipts cut off the end of a chain cannot be detected."
                .to_owned(),
        );
    }
    lines.push(format!(
        "hardware signature checked: {}",
        report.approvals.hardware_verified
    ));
    lines.push(format!(
        "hardware signature NOT checked (no key given): {}",
        report.approvals.hardware_unchecked
    ));
    lines.push(format!(
        "TOTP (no hardware proof possible): {}",
        report.approvals.totp
    ));
    if report.approvals.totp_amount_unknown > 0 {
        lines.push(format!(
            "TOTP direction unknown (missing amounts): {}",
            report.approvals.totp_amount_unknown
        ));
    }
    lines.push(format!("automatic: {}", report.approvals.automatic));

    let mid_chain_suffix = if report.started_mid_chain {
        " (started mid-chain; earlier receipts were not checked)"
    } else {
        ""
    };

    let final_line = match report.exit {
        PacketVerifyExit::Verified => format!(
            "OK: verified {} receipt(s) across {} profile chain(s){mid_chain_suffix}.",
            report.verified_count, report.profile_count
        ),
        PacketVerifyExit::HardwareUnchecked => {
            let totp_note = if report.approvals.totp_amount_unknown > 0 {
                format!(
                    ", and {} TOTP approval(s) lacked amount numbers to verify decrease-only rule",
                    report.approvals.totp_amount_unknown
                )
            } else {
                String::new()
            };
            format!(
                "INCOMPLETE: verified {} receipt(s) across {} profile chain(s), but {} hardware \
                 approval(s) were NOT checked (no approver key given; pass --approver-keys){totp_note}{mid_chain_suffix}.",
                report.verified_count, report.profile_count, report.approvals.hardware_unchecked
            )
        }
        PacketVerifyExit::Unknown => format!(
            "UNKNOWN: verified {} receipt(s) across {} profile chain(s), but {} TOTP approval(s) \
             lacked amount numbers to confirm they were decreases{mid_chain_suffix}.",
            report.verified_count, report.profile_count, report.approvals.totp_amount_unknown
        ),
        PacketVerifyExit::Failed => {
            format!("FAILED: spend-receipt packet verification failed{mid_chain_suffix}.")
        }
    };
    lines.push(final_line);
    lines.join("\n")
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_approver_key_entry(cred_id: &str, pubkey_hex: &str) -> Result<(), ReceiptError> {
    if cred_id.is_empty() {
        return Err(ReceiptError::Fido2(Fido2Error::CredentialIdMismatch));
    }
    let decoded = URL_SAFE_NO_PAD.decode(cred_id).map_err(|e| {
        ReceiptError::Fido2(Fido2Error::InvalidBase64(format!(
            "credential_id_b64url '{cred_id}': {e}"
        )))
    })?;
    if decoded.is_empty() {
        return Err(ReceiptError::Fido2(Fido2Error::CredentialIdMismatch));
    }
    decode_p256_pubkey_sec1_hex(pubkey_hex)?;
    Ok(())
}
