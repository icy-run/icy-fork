//! Hardware FIDO2 assertion verification for browser WebAuthn, direct USB CTAP2,
//! and offline receipt verification.
//!
//! Every hardware assertion path (live browser WebAuthn, direct USB HID CTAP2, control-plane
//! actions, and offline spend-receipt verification) flows through [`verify_fido2_assertion`]
//! (also exposed via [`HardwareFido2Verifier`] implementing [`Fido2AssertionVerifier`]).

use std::collections::BTreeSet;
use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{
    DerSignature as P256DerSignature, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
    signature::Verifier as _,
};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use url::Url;

use crate::contracts::{
    ApprovalRecord, FIDO2_RP_ID, Fido2AssertionInput, Fido2AssertionVerifier, Fido2Error,
    Fido2Transport, VerifiedFido2Assertion, compute_approval_signing_digest, sha256_32,
};

/// Minimum length of a WebAuthn / CTAP2 `authenticatorData` header:
/// `rpIdHash` (32) + `flags` (1) + `signCount` (4).
pub const MIN_AUTHENTICATOR_DATA_LEN: usize = 37;

/// Authenticator data flag bit 0: User Present (`UP`).
pub const AUTH_DATA_FLAG_UP: u8 = 0x01;
/// Authenticator data flag bit 2: User Verified (`UV`).
pub const AUTH_DATA_FLAG_UV: u8 = 0x04;
/// Authenticator data flag bit 3: Backup Eligible (`BE`).
pub const AUTH_DATA_FLAG_BE: u8 = 0x08;
/// Authenticator data flag bit 4: Backup State (`BS`).
pub const AUTH_DATA_FLAG_BS: u8 = 0x10;
/// Authenticator data flag bit 6: Attested Credential Data included (`AT`).
pub const AUTH_DATA_FLAG_AT: u8 = 0x40;
/// Authenticator data flag bit 7: Extension Data included (`ED`).
pub const AUTH_DATA_FLAG_ED: u8 = 0x80;

const EXPECTED_WEBAUTHN_GET_TYPE: &str = "webauthn.get";
const MAX_ORIGIN_LEN: usize = 256;
const MAX_CBOR_DEPTH: usize = 16;

/// Stateless hardware FIDO2 assertion verifier implementing [`Fido2AssertionVerifier`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HardwareFido2Verifier;

impl Fido2AssertionVerifier for HardwareFido2Verifier {
    fn verify_assertion(
        &self,
        input: &Fido2AssertionInput<'_>,
    ) -> Result<VerifiedFido2Assertion, Fido2Error> {
        verify_fido2_assertion(input)
    }
}

/// Validates WebAuthn Level 3 / CTAP2 hardware flags at `authenticator_data[32]`, enforces strict
/// framing (refusing attested credential data on assertions, trailing bytes, or malformed
/// extension CBOR), and extracts the big-endian `sign_count`.
///
/// Requires `UP = 1`, `UV = 1`, `BE = 0`, `BS = 0`, and `AT = 0`.
pub fn assert_device_bound_hardware_flags(auth_data: &[u8]) -> Result<u32, Fido2Error> {
    if auth_data.len() < MIN_AUTHENTICATOR_DATA_LEN {
        return Err(Fido2Error::AuthDataTooShort);
    }

    let flags = auth_data[32];
    let up = (flags & AUTH_DATA_FLAG_UP) != 0;
    let uv = (flags & AUTH_DATA_FLAG_UV) != 0;
    let be = (flags & AUTH_DATA_FLAG_BE) != 0;
    let bs = (flags & AUTH_DATA_FLAG_BS) != 0;
    let at = (flags & AUTH_DATA_FLAG_AT) != 0;
    let ed = (flags & AUTH_DATA_FLAG_ED) != 0;

    if !up {
        return Err(Fido2Error::UserPresenceRequired);
    }
    if !uv {
        return Err(Fido2Error::UserVerificationRequired);
    }
    if be || bs {
        return Err(Fido2Error::SyncedPasskeyRejected);
    }
    if at {
        return Err(Fido2Error::AuthDataTrailingBytes);
    }

    let tail = &auth_data[MIN_AUTHENTICATOR_DATA_LEN..];
    if ed {
        if !is_exact_cbor_map(tail) {
            return Err(Fido2Error::AuthDataTrailingBytes);
        }
    } else if !tail.is_empty() {
        return Err(Fido2Error::AuthDataTrailingBytes);
    }

    Ok(u32::from_be_bytes([
        auth_data[33],
        auth_data[34],
        auth_data[35],
        auth_data[36],
    ]))
}

/// Rejects cloned or replayed authenticators when a non-zero hardware `sign_count` fails to
/// strictly advance.
///
/// Authenticators that do not implement a signature counter report `0` on every assertion;
/// `(stored == 0, received == 0)` is permitted here because single-use server nonces prevent
/// replay.
pub fn assert_monotonic_sign_count(stored: u32, received: u32) -> Result<(), Fido2Error> {
    if (stored > 0 || received > 0) && received <= stored {
        return Err(Fido2Error::SignCountCloneDetected { stored, received });
    }
    Ok(())
}

/// Verifies a raw ECDSA P-256 ASN.1 DER assertion signature over
/// `authenticator_data || client_data_hash_32`.
///
/// Requires an uncompressed 65-byte SEC1 P-256 public key (`0x04 || x || y`) and strict canonical
/// ASN.1 DER signature encoding with no trailing bytes.
pub fn verify_fido2_p256_assertion(
    p256_pubkey_sec1: &[u8],
    authenticator_data: &[u8],
    client_data_hash_32: &[u8; 32],
    signature_der: &[u8],
) -> Result<(), Fido2Error> {
    if p256_pubkey_sec1.len() != 65 || p256_pubkey_sec1[0] != 0x04 {
        return Err(Fido2Error::InvalidPublicKey);
    }

    let verifying_key = P256VerifyingKey::from_sec1_bytes(p256_pubkey_sec1)
        .map_err(|_| Fido2Error::InvalidPublicKey)?;

    let der_sig =
        P256DerSignature::from_bytes(signature_der).map_err(|_| Fido2Error::InvalidSignature)?;
    let sig = P256Signature::try_from(der_sig).map_err(|_| Fido2Error::InvalidSignature)?;

    let mut signed_payload = Vec::with_capacity(authenticator_data.len() + 32);
    signed_payload.extend_from_slice(authenticator_data);
    signed_payload.extend_from_slice(client_data_hash_32);

    verifying_key
        .verify(&signed_payload, &sig)
        .map_err(|_| Fido2Error::AssertionVerifyFailed)
}

/// Unified hardware FIDO2 assertion verification used by browser WebAuthn, direct USB CTAP2,
/// control-plane actions, and the offline receipt verifier.
///
/// Verifies:
/// 1. Non-empty, constant-time matching credential ID.
/// 2. `authenticatorData` length, `rpIdHash == SHA-256(rp_id)`, hardware flags (`UP=1`, `UV=1`,
///    `BE=0`, `BS=0`, `AT=0`), and absence of trailing or malformed extension bytes.
/// 3. For browser WebAuthn: strict `clientDataJSON` parsing (duplicate-key and trailing-byte
///    rejection), `type == "webauthn.get"`, unpadded base64url `challenge == expected_challenge`,
///    strict `origin` matching `expected_origin` and `rp_id`, and `crossOrigin != true` (and no
///    `topOrigin`).
/// 4. Strict ASN.1 DER ECDSA P-256 signature over `authenticatorData || clientDataHash`.
pub fn verify_fido2_assertion(
    input: &Fido2AssertionInput<'_>,
) -> Result<VerifiedFido2Assertion, Fido2Error> {
    if input.expected_credential_id.is_empty()
        || input.credential_id.is_empty()
        || !ct_eq(
            input.expected_credential_id.as_bytes(),
            input.credential_id.as_bytes(),
        )
    {
        return Err(Fido2Error::CredentialIdMismatch);
    }

    if input.rp_id.is_empty() {
        return Err(Fido2Error::RpIdHashMismatch);
    }

    if input.authenticator_data.len() < MIN_AUTHENTICATOR_DATA_LEN {
        return Err(Fido2Error::AuthDataTooShort);
    }

    let expected_rp_id_hash = sha256_32(input.rp_id.as_bytes());
    if !ct_eq(&input.authenticator_data[..32], &expected_rp_id_hash) {
        return Err(Fido2Error::RpIdHashMismatch);
    }

    let sign_count = assert_device_bound_hardware_flags(input.authenticator_data)?;

    let client_data_hash = match input.transport {
        Fido2Transport::WebAuthn {
            client_data_json,
            expected_origin,
        } => {
            verify_webauthn_client_data(
                client_data_json,
                input.expected_challenge,
                input.rp_id,
                expected_origin,
            )?;
            sha256_32(client_data_json)
        }
        Fido2Transport::Ctap2 => *input.expected_challenge,
    };

    verify_fido2_p256_assertion(
        input.p256_pubkey_sec1,
        input.authenticator_data,
        &client_data_hash,
        input.signature_der,
    )?;

    Ok(VerifiedFido2Assertion { sign_count })
}

/// Verifies a hardware FIDO2 [`ApprovalRecord`] from a spend receipt offline using the unified
/// [`verify_fido2_assertion`] check.
///
/// Recomputes `SHA-256("icy.v1.ads_approval\0" || challenge_sha256_bytes || nonce_bytes)` from
/// the receipt fields, checks `rpId = "localhost"`, hardware flags, WebAuthn `clientDataJSON`
/// (when `method == "webauthn"`), and the ECDSA P-256 signature.
pub fn verify_receipt_fido2_approval(
    approval: &ApprovalRecord,
    p256_pubkey_sec1: &[u8],
    expected_origin: Option<&str>,
) -> Result<VerifiedFido2Assertion, Fido2Error> {
    let fido2 = approval.fido2.as_ref().ok_or_else(|| {
        Fido2Error::InvalidClientDataJson("missing fido2 assertion block".to_owned())
    })?;

    let challenge_bytes = decode_hex_32(&approval.challenge_sha256)?;
    let nonce_bytes = decode_b64url_32(&fido2.nonce_b64url)?;
    let expected_challenge = compute_approval_signing_digest(&challenge_bytes, &nonce_bytes);

    let authenticator_data = URL_SAFE_NO_PAD
        .decode(&fido2.authenticator_data_b64url)
        .map_err(|e| Fido2Error::InvalidBase64(format!("authenticator_data_b64url: {e}")))?;
    let signature_der = URL_SAFE_NO_PAD
        .decode(&fido2.signature_b64url)
        .map_err(|e| Fido2Error::InvalidBase64(format!("signature_b64url: {e}")))?;

    let decoded_client_data = match approval.method.as_str() {
        "webauthn" => {
            let b64 = fido2.client_data_json_b64url.as_deref().ok_or_else(|| {
                Fido2Error::InvalidClientDataJson(
                    "webauthn approval is missing client_data_json_b64url".to_owned(),
                )
            })?;
            let bytes = URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|e| Fido2Error::InvalidBase64(format!("client_data_json_b64url: {e}")))?;
            Some(bytes)
        }
        "ctap2" => {
            if fido2.client_data_json_b64url.is_some() {
                return Err(Fido2Error::InvalidClientDataJson(
                    "ctap2 approval must not contain client_data_json_b64url".to_owned(),
                ));
            }
            None
        }
        other => {
            return Err(Fido2Error::InvalidClientDataJson(format!(
                "unsupported hardware approval method '{other}'"
            )));
        }
    };

    let transport = match decoded_client_data.as_deref() {
        Some(client_data_json) => Fido2Transport::WebAuthn {
            client_data_json,
            expected_origin,
        },
        None => Fido2Transport::Ctap2,
    };

    verify_fido2_assertion(&Fido2AssertionInput {
        rp_id: FIDO2_RP_ID,
        expected_credential_id: &fido2.credential_id_b64url,
        credential_id: &fido2.credential_id_b64url,
        expected_challenge: &expected_challenge,
        p256_pubkey_sec1,
        authenticator_data: &authenticator_data,
        signature_der: &signature_der,
        transport,
    })
}

/// Validates that `origin` is a strict `localhost` WebAuthn origin (`http://localhost[:port]` or
/// `https://localhost[:port]`), rejecting `127.0.0.1`, `[::1]`, subdomains, paths, userinfo, and
/// port `0`.
pub fn validate_localhost_origin(origin: &str) -> Result<(), Fido2Error> {
    validate_origin_for_rp_id(origin, FIDO2_RP_ID)
}

fn validate_origin_for_rp_id(origin: &str, rp_id: &str) -> Result<(), Fido2Error> {
    if origin.is_empty()
        || origin.len() > MAX_ORIGIN_LEN
        || origin.chars().any(|c| c.is_control() || c.is_whitespace())
        || origin.eq_ignore_ascii_case("null")
    {
        return Err(Fido2Error::ClientDataOriginMismatch);
    }

    let authority = if let Some(rest) = origin.strip_prefix("https://") {
        rest
    } else if rp_id == FIDO2_RP_ID {
        origin
            .strip_prefix("http://")
            .ok_or(Fido2Error::ClientDataOriginMismatch)?
    } else {
        return Err(Fido2Error::ClientDataOriginMismatch);
    };

    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.contains('\\')
    {
        return Err(Fido2Error::ClientDataOriginMismatch);
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };

    if host != rp_id {
        return Err(Fido2Error::ClientDataOriginMismatch);
    }

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.starts_with('0')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Fido2Error::ClientDataOriginMismatch);
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| Fido2Error::ClientDataOriginMismatch)?;
        if port == 0 {
            return Err(Fido2Error::ClientDataOriginMismatch);
        }
    }

    let parsed = Url::parse(origin).map_err(|_| Fido2Error::ClientDataOriginMismatch)?;
    if parsed.host_str() != Some(rp_id)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.path() != "/"
        || parsed.port() == Some(0)
    {
        return Err(Fido2Error::ClientDataOriginMismatch);
    }

    Ok(())
}

struct ParsedClientData {
    typ: String,
    challenge: String,
    origin: String,
    cross_origin: Option<bool>,
    has_top_origin: bool,
}

fn parse_client_data_json_strict(bytes: &[u8]) -> Result<ParsedClientData, Fido2Error> {
    if bytes.is_empty() {
        return Err(Fido2Error::InvalidClientDataJson(
            "clientDataJSON is empty".to_owned(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| Fido2Error::InvalidClientDataJson(format!("invalid UTF-8: {e}")))?;

    let mut de = serde_json::Deserializer::from_str(text);
    let parsed = ClientDataSeed
        .deserialize(&mut de)
        .map_err(|e| Fido2Error::InvalidClientDataJson(e.to_string()))?;
    de.end()
        .map_err(|e| Fido2Error::InvalidClientDataJson(format!("trailing data: {e}")))?;

    Ok(parsed)
}

struct ClientDataSeed;

impl<'de> DeserializeSeed<'de> for ClientDataSeed {
    type Value = ParsedClientData;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(ClientDataVisitor)
    }
}

struct ClientDataVisitor;

impl<'de> Visitor<'de> for ClientDataVisitor {
    type Value = ParsedClientData;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a WebAuthn CollectedClientData JSON object")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut seen = BTreeSet::new();
        let mut typ: Option<String> = None;
        let mut challenge: Option<String> = None;
        let mut origin: Option<String> = None;
        let mut cross_origin: Option<bool> = None;
        let mut has_top_origin = false;

        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!(
                    "duplicate key '{key}' in clientDataJSON"
                )));
            }
            match key.as_str() {
                "type" => {
                    typ = Some(map.next_value::<String>()?);
                }
                "challenge" => {
                    challenge = Some(map.next_value::<String>()?);
                }
                "origin" => {
                    origin = Some(map.next_value::<String>()?);
                }
                "crossOrigin" => {
                    cross_origin = Some(map.next_value::<bool>()?);
                }
                "topOrigin" => {
                    let val: Option<String> = map.next_value()?;
                    if val.is_some() {
                        has_top_origin = true;
                    }
                }
                _ => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }

        let typ = typ.ok_or_else(|| de::Error::missing_field("type"))?;
        let challenge = challenge.ok_or_else(|| de::Error::missing_field("challenge"))?;
        let origin = origin.ok_or_else(|| de::Error::missing_field("origin"))?;

        Ok(ParsedClientData {
            typ,
            challenge,
            origin,
            cross_origin,
            has_top_origin,
        })
    }
}

pub(crate) fn verify_webauthn_client_data(
    client_data_json: &[u8],
    expected_challenge: &[u8; 32],
    rp_id: &str,
    expected_origin: Option<&str>,
) -> Result<(), Fido2Error> {
    let parsed = parse_client_data_json_strict(client_data_json)?;

    if parsed.typ != EXPECTED_WEBAUTHN_GET_TYPE {
        return Err(Fido2Error::ClientDataTypeMismatch);
    }

    let presented_challenge = URL_SAFE_NO_PAD
        .decode(&parsed.challenge)
        .map_err(|_| Fido2Error::ClientDataChallengeMismatch)?;
    if presented_challenge.len() != 32 || !ct_eq(&presented_challenge, expected_challenge) {
        return Err(Fido2Error::ClientDataChallengeMismatch);
    }

    validate_origin_for_rp_id(&parsed.origin, rp_id)?;
    if let Some(expected) = expected_origin {
        validate_origin_for_rp_id(expected, rp_id)?;
        if parsed.origin != expected {
            return Err(Fido2Error::ClientDataOriginMismatch);
        }
    }

    if parsed.cross_origin == Some(true) || parsed.has_top_origin {
        return Err(Fido2Error::ClientDataCrossOriginRejected);
    }

    Ok(())
}

/// Decodes a 64-character hex digest into 32 bytes.
fn decode_hex_32(raw: &str) -> Result<[u8; 32], Fido2Error> {
    let bytes = hex::decode(raw).map_err(|e| Fido2Error::InvalidHex(e.to_string()))?;
    bytes
        .try_into()
        .map_err(|_| Fido2Error::InvalidHex("expected 32-byte (64 hex char) digest".to_owned()))
}

/// Decodes an unpadded base64url 32-byte value (such as a server-issued nonce).
fn decode_b64url_32(raw: &str) -> Result<[u8; 32], Fido2Error> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|e| Fido2Error::InvalidBase64(e.to_string()))?;
    bytes
        .try_into()
        .map_err(|_| Fido2Error::InvalidBase64("expected 32-byte base64url value".to_owned()))
}

/// Constant-time equality for byte slices.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates that `bytes` is a non-empty definite-length CBOR map (RFC 8949 major type 5)
/// consuming every byte with zero trailing data.
fn is_exact_cbor_map(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let major = bytes[0] >> 5;
    if major != 5 {
        return false;
    }
    let mut cursor = bytes;
    consume_cbor_item(&mut cursor, 0) && cursor.is_empty()
}

fn consume_cbor_item(cursor: &mut &[u8], depth: usize) -> bool {
    if depth > MAX_CBOR_DEPTH || cursor.is_empty() {
        return false;
    }
    let initial = cursor[0];
    *cursor = &cursor[1..];
    let major = initial >> 5;
    let ai = initial & 0x1f;

    let arg = match read_cbor_arg(cursor, major, ai) {
        Some(v) => v,
        None => return false,
    };

    match major {
        0 | 1 => true,
        2 => {
            let Ok(len) = usize::try_from(arg) else {
                return false;
            };
            if cursor.len() < len {
                return false;
            }
            *cursor = &cursor[len..];
            true
        }
        3 => {
            let Ok(len) = usize::try_from(arg) else {
                return false;
            };
            if cursor.len() < len {
                return false;
            }
            let (slice, rest) = cursor.split_at(len);
            if std::str::from_utf8(slice).is_err() {
                return false;
            }
            *cursor = rest;
            true
        }
        4 => {
            let Ok(count) = usize::try_from(arg) else {
                return false;
            };
            if count > cursor.len() {
                return false;
            }
            for _ in 0..count {
                if !consume_cbor_item(cursor, depth + 1) {
                    return false;
                }
            }
            true
        }
        5 => {
            let Ok(pairs) = usize::try_from(arg) else {
                return false;
            };
            if pairs > cursor.len() / 2 {
                return false;
            }
            for _ in 0..pairs {
                if !consume_cbor_item(cursor, depth + 1) || !consume_cbor_item(cursor, depth + 1) {
                    return false;
                }
            }
            true
        }
        6 => consume_cbor_item(cursor, depth + 1),
        7 => true,
        _ => false,
    }
}

fn read_cbor_arg(cursor: &mut &[u8], major: u8, ai: u8) -> Option<u64> {
    match ai {
        0..=23 => Some(u64::from(ai)),
        24 => {
            let (&b, rest) = cursor.split_first()?;
            if major == 7 && b < 32 {
                return None;
            }
            *cursor = rest;
            Some(u64::from(b))
        }
        25 => {
            if cursor.len() < 2 {
                return None;
            }
            let (head, rest) = cursor.split_at(2);
            *cursor = rest;
            Some(u64::from(u16::from_be_bytes([head[0], head[1]])))
        }
        26 => {
            if cursor.len() < 4 {
                return None;
            }
            let (head, rest) = cursor.split_at(4);
            *cursor = rest;
            Some(u64::from(u32::from_be_bytes([
                head[0], head[1], head[2], head[3],
            ])))
        }
        27 => {
            if cursor.len() < 8 {
                return None;
            }
            let (head, rest) = cursor.split_at(8);
            *cursor = rest;
            Some(u64::from_be_bytes([
                head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7],
            ]))
        }
        // Reject reserved additional info (28..=30) and indefinite-length markers (31).
        _ => None,
    }
}
