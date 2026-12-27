//! Direct USB HID CTAP2 approval CLI helper (`icy ads approve <stage_id> --approver <id>`).
//!
//! Security invariants:
//! - Uses the single shared Relying Party ID [`icy_guard::FIDO2_RP_ID`] (`"localhost"`), matching
//!   browser WebAuthn so one enrolled hardware security key works both ways.
//! - Fetches the staged item from the loopback gateway, displays account, target entity, old and
//!   new amounts, and independently recomputes `canonical_args_sha256` and `challenge_sha256`
//!   before prompting for the security key touch.
//! - Requests a fresh 32-byte single-use server nonce and passes the domain-separated signing
//!   preimage (`approval_signing_preimage`) to `ctap-hid-fido2`, which hashes it with SHA-256 so
//!   the hardware key signs the exact digest expected by `icy-guard::fido2`.
//! - Prompts for the FIDO2 PIN without terminal echo via safe `rustix::termios` (`#![forbid(unsafe_code)]`)
//!   with RAII echo restoration and `Zeroizing` wiping; provides NO `--pin` CLI option.
//! - Refuses any non-loopback `--gateway-url`, disables proxies and HTTP redirects.
//! - On Windows (where raw USB FIDO2 requires Administrator) or when built without the optional
//!   `usb-fido2` feature (which requires `libudev` and breaks static musl builds), returns clear
//!   guidance pointing to the browser approval page on `http://localhost:<port>/ads`.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Args;
use icy_guard::{
    AdsAction, AdsEntityType, CampaignBidSettings, FIDO2_RP_ID, NoncePurpose, PolicyTier,
    StageSeenValues, StageStatus, approval_signing_preimage, canonical_jcs_sha256,
    compute_stage_challenge_sha256, policy_reload_signing_preimage, sha256_32,
    unfreeze_signing_preimage,
};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::ads::control::ControlAuthProof;
use crate::ads::totp::validate_approver_id;
use crate::error::{LocalError, LocalResult};
use crate::keys::{default_icy_home_dir, load_admin_token};

/// Plain default loopback gateway address for `icy ads approve`.
pub const DEFAULT_ADS_GATEWAY_URL: &str = "http://127.0.0.1:8737";

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// CLI arguments for `icy ads approve <stage_id> --approver <id>`.
///
/// Intentionally exposes NO `--pin` flag; PINs are read interactively without echo.
#[derive(Clone, Debug, Args)]
pub struct AdsApproveUsbArgs {
    /// Staged outbox item identifier to approve.
    pub stage_id: String,
    /// Enrolled approver identifier.
    #[arg(long = "approver")]
    pub approver_id: String,
    /// Optional base64url credential ID when selecting one of multiple enrolled keys.
    #[arg(long)]
    pub credential_id: Option<String>,
    /// Loopback URL of the running `icy-local` gateway.
    #[arg(long, default_value = DEFAULT_ADS_GATEWAY_URL)]
    pub gateway_url: String,
    /// Directory holding `admin.token` (`0600`) for reading staged items.
    #[arg(long)]
    pub key_dir: Option<PathBuf>,
    /// Admin password for the loopback gateway (defaults to `ICY_ADMIN_TOKEN` or saved `admin.token`).
    #[arg(long, env = "ICY_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
    /// Approve a budget or bid DECREASE with a 6-digit TOTP code (refused for increases).
    #[arg(long, default_value_t = false)]
    pub totp: bool,
}

/// Staged outbox item payload returned by `GET /v1/ads/stages/{id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageDetailView {
    /// Staged outbox item identifier.
    pub stage_id: String,
    /// Current stage lifecycle status (must be `PENDING` to approve).
    pub status: StageStatus,
    /// Agent principal that requested the mutation.
    pub principal_id: String,
    /// Account `sealed_handle_id`.
    pub sealed_handle_id: String,
    /// Agent's pinned Amazon Ads profile ID.
    pub pinned_profile_id: String,
    /// Profile ID sent in `Amazon-Advertising-API-Scope`.
    pub header_profile_id: String,
    /// Real Amazon Ads MCP tool name.
    pub tool_name: String,
    /// Canonical RFC 8785 JCS JSON of the tool arguments.
    pub canonical_args_json: String,
    /// Hex SHA-256 of `canonical_args_json`.
    pub canonical_args_sha256: String,
    /// Hex SHA-256 of the policy bundle at staging time.
    pub policy_bundle_sha256: String,
    /// Hex SHA-256 binding `(stage_id, canonical_args_sha256, policy_bundle_sha256)`.
    pub challenge_sha256: String,
    /// UTC RFC 3339 expiration timestamp.
    pub expires_at_utc: String,
    /// Optional entity kind (`campaign` or `target`); inferred from `tool_name` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<AdsEntityType>,
    /// Optional campaign or target identifier; extracted from `canonical_args_json` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    /// Optional live current amount in integer cents captured at staging time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_amount_cents: Option<i64>,
    /// Optional requested new amount in integer cents; extracted from `canonical_args_json` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_amount_cents: Option<i64>,
    /// Highest possible effective bid in cents captured at staging time (for bid changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest_bid_cents: Option<i64>,
    /// Live `monetaryBudget.ruleValue` in cents captured at staging time (when a budget rule is active).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_budget_cents: Option<i64>,
    /// Projected effective daily budget in cents when a budget rule is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_rule_budget_cents: Option<i64>,
    /// Live campaign `optimizations.bidSettings` captured at staging time (for bid changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bid_settings: Option<CampaignBidSettings>,
    /// Whether this staged change is a strict decrease (`new_amount_cents < current_amount_cents`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_decrease: Option<bool>,
    /// Whether 6-digit TOTP approval is offered (`true` only for strict decreases).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_allowed: Option<bool>,
}

impl StageDetailView {
    /// Returns `true` strictly when the current amount and the new amount parsed from
    /// `canonical_args_json` are both known positive values, `new < current`, and any
    /// server-supplied `new_amount_cents` agrees with `canonical_args_json`.
    #[must_use]
    pub fn is_strict_decrease(&self) -> bool {
        let inferred = infer_entity_and_new_amount(self);
        let Some(new_cents) = inferred.new_amount_cents else {
            return false;
        };
        if let Some(reported) = self.new_amount_cents
            && reported != new_cents
        {
            return false;
        }
        match self.current_amount_cents {
            Some(cur) if cur > 0 && new_cents > 0 => {
                new_cents < cur && self.totp_allowed != Some(false)
            }
            _ => false,
        }
    }
}

/// Request sent to `POST /v1/ads/nonces` to obtain a fresh 32-byte single-use nonce.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestAdsNonceBody {
    /// Action purpose (`"stage_approve"`, `"control_unfreeze"`, `"control_policy_reload"`, etc.).
    pub purpose: NoncePurpose,
    /// Bound subject (`stage_id`, `"global_freeze"`, or policy tier).
    pub subject: String,
    /// Enrolled approver identifier.
    pub approver_id: String,
}

/// Response returned by `POST /v1/ads/nonces`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedAdsNonceResponse {
    /// Base64url-encoded (no pad) 32-byte server nonce.
    pub nonce_b64url: String,
    /// Expected Relying Party ID (must equal [`FIDO2_RP_ID`] = `"localhost"`).
    pub rp_id: String,
    /// UTC RFC 3339 expiration timestamp.
    pub expires_at_utc: String,
    /// Optional enrolled credential ID (base64url) suggested by the server for this approver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id_b64url: Option<String>,
    /// Bound nonce purpose (present when returned by the unified `/v1/ads/nonces` endpoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<NoncePurpose>,
    /// Bound nonce subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Bound approver identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_id: Option<String>,
    /// Browser WebAuthn `PublicKeyCredentialRequestOptions` when the signing digest is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<crate::ads::passkey::BrowserAssertionOptions>,
}

/// Request payload posted to `POST /v1/ads/stages/{id}/approve` for USB CTAP2 approvals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ctap2StageApproveBody {
    /// Always `"ctap2"`.
    pub method: String,
    /// Enrolled approver identifier.
    pub approver_id: String,
    /// Server-issued single-use nonce (base64url, 32 bytes).
    pub nonce_b64url: String,
    /// Base64url-encoded (no pad) credential ID.
    pub credential_id_b64url: String,
    /// Base64url-encoded (no pad) raw `authenticatorData`.
    pub authenticator_data_b64url: String,
    /// Base64url-encoded (no pad) DER ECDSA P-256 assertion signature.
    pub signature_b64url: String,
}

/// Raw assertion returned by a USB HID CTAP2 authenticator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbCtap2Assertion {
    /// Credential ID returned by the authenticator (or echoed from the allowlist).
    pub credential_id: Vec<u8>,
    /// Raw `authenticatorData` bytes (`>= 37` bytes).
    pub auth_data: Vec<u8>,
    /// Raw DER ECDSA P-256 signature bytes.
    pub signature: Vec<u8>,
}

/// Abstraction over physical USB HID CTAP2 hardware keys (`ctap-hid-fido2`) so the entire
/// client flow, preimage hashing contract, and HTTP exchange can be tested deterministically.
pub trait UsbFido2Signer: Send + Sync {
    /// Requests a CTAP2 `authenticatorGetAssertion` for `rp_id` over `preimage`.
    ///
    /// Matches `ctap-hid-fido2::fidokey::GetAssertionArgsBuilder::new(rp_id, preimage)`, which
    /// computes `clientDataHash = SHA-256(preimage)` before asking the authenticator to sign
    /// `authData || clientDataHash`.
    fn get_assertion(
        &self,
        rp_id: &str,
        preimage: &[u8],
        credential_id: Option<&[u8]>,
        pin: Option<&str>,
    ) -> LocalResult<UsbCtap2Assertion>;
}

/// Physical USB HID CTAP2 signer backed by `ctap-hid-fido2` (available on non-Windows platforms
/// when compiled with `--features usb-fido2`).
#[cfg(all(feature = "usb-fido2", not(windows)))]
#[derive(Clone, Copy, Debug, Default)]
pub struct HidFido2Signer;

#[cfg(all(feature = "usb-fido2", not(windows)))]
impl UsbFido2Signer for HidFido2Signer {
    fn get_assertion(
        &self,
        rp_id: &str,
        preimage: &[u8],
        credential_id: Option<&[u8]>,
        pin: Option<&str>,
    ) -> LocalResult<UsbCtap2Assertion> {
        use ctap_hid_fido2::fidokey::GetAssertionArgsBuilder;
        use ctap_hid_fido2::{Cfg, FidoKeyHidFactory};

        let cfg = Cfg::init().with_keep_alive_msg_to_stderr(true);
        let device = FidoKeyHidFactory::create(&cfg)
            .map_err(|e| LocalError::Cli(format!("no USB FIDO2 security key detected: {e}")))?;

        let mut builder = GetAssertionArgsBuilder::new(rp_id, preimage);
        if let Some(cred_id) = credential_id {
            builder = builder.credential_id(cred_id);
        }
        if let Some(pin_val) = pin.filter(|p| !p.is_empty()) {
            builder = builder.pin(pin_val);
        }
        let args = builder.build();
        let assertions = device
            .get_assertion_with_args(&args)
            .map_err(|e| LocalError::Cli(format!("FIDO2 USB assertion failed: {e}")))?;
        let assertion = assertions.into_iter().next().ok_or_else(|| {
            LocalError::Cli("FIDO2 security key returned no assertion".to_owned())
        })?;

        let cred_id = if assertion.credential_id.is_empty() {
            credential_id.unwrap_or_default().to_vec()
        } else {
            assertion.credential_id.clone()
        };
        if cred_id.is_empty() {
            return Err(LocalError::Cli(
                "FIDO2 assertion did not include a credential_id; pass --credential-id".to_owned(),
            ));
        }

        Ok(UsbCtap2Assertion {
            credential_id: cred_id,
            auth_data: assertion.auth_data.clone(),
            signature: assertion.signature.clone(),
        })
    }
}

/// Validates that `gateway_url` strictly targets a loopback address (`127.0.0.0/8`, `::1`, or
/// `localhost`) using `http://` or `https://` without embedded credentials.
pub fn validate_loopback_gateway_url(raw_url: &str) -> LocalResult<Url> {
    if raw_url.is_empty()
        || raw_url.contains('\\')
        || raw_url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(LocalError::Cli(format!(
            "invalid gateway_url '{raw_url}': contains illegal characters"
        )));
    }
    let parsed = Url::parse(raw_url)
        .map_err(|e| LocalError::Cli(format!("invalid gateway_url '{raw_url}': {e}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(LocalError::Cli(format!(
            "refusing gateway_url '{raw_url}': scheme must be http or https"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(LocalError::Cli(
            "refusing gateway_url with embedded credentials".to_owned(),
        ));
    }
    let is_loopback = match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if !is_loopback {
        return Err(LocalError::Cli(format!(
            "refusing to connect to non-loopback gateway_url '{raw_url}'; only 127.0.0.1, [::1], or localhost are allowed"
        )));
    }
    Ok(parsed)
}

/// Formats the browser approval page URL (`http://localhost:<port>/ads`) corresponding to a
/// loopback `gateway_url`, always using `localhost` to match [`FIDO2_RP_ID`].
pub fn format_browser_approval_url(gateway_url: &str) -> LocalResult<String> {
    let mut parsed = validate_loopback_gateway_url(gateway_url)?;
    parsed
        .set_host(Some(FIDO2_RP_ID))
        .map_err(|_| LocalError::Cli("failed to construct localhost browser URL".to_owned()))?;
    parsed.set_path("/ads");
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed.to_string())
}

/// Returns platform/feature guidance error when direct USB FIDO2 is unavailable (Windows or
/// build without `--features usb-fido2`).
pub fn usb_unavailable_guidance(gateway_url: &str, is_windows: bool) -> LocalError {
    let browser_url = format_browser_approval_url(gateway_url)
        .unwrap_or_else(|_| "http://localhost:8737/ads".to_owned());
    if is_windows {
        LocalError::Cli(format!(
            "Windows restricts raw USB FIDO2 access to Administrator accounts; approve in your browser at {browser_url} instead"
        ))
    } else {
        LocalError::Cli(format!(
            "direct USB FIDO2 support is disabled in this build (the 'usb-fido2' feature is off by default because hidapi requires libudev); approve in your browser at {browser_url} or rebuild icy-local with --features usb-fido2"
        ))
    }
}

/// Runs `icy ads approve <stage_id> --approver <id>` using the default platform USB signer and
/// echo-less terminal PIN prompt (or 6-digit TOTP when `--totp` is passed for a decrease).
pub async fn run_ads_approve_usb(args: AdsApproveUsbArgs) -> LocalResult<String> {
    validate_loopback_gateway_url(&args.gateway_url)?;

    if args.totp {
        let mut stderr = std::io::stderr();
        #[cfg(all(unix, not(target_os = "wasi")))]
        {
            return run_ads_approve_totp_with_deps(&args, &mut stderr, || {
                prompt_pin_without_echo("6-digit TOTP code: ")
            })
            .await;
        }
        #[cfg(not(all(unix, not(target_os = "wasi"))))]
        {
            let _ = &mut stderr;
            let browser_url = format_browser_approval_url(&args.gateway_url)
                .unwrap_or_else(|_| "http://localhost:8737/ads".to_owned());
            return Err(LocalError::Cli(format!(
                "interactive TOTP entry is not supported on this platform; use the browser page at {browser_url}"
            )));
        }
    }

    #[cfg(windows)]
    {
        Err(usb_unavailable_guidance(&args.gateway_url, true))
    }

    #[cfg(all(not(windows), not(feature = "usb-fido2")))]
    {
        Err(usb_unavailable_guidance(&args.gateway_url, false))
    }

    #[cfg(all(not(windows), feature = "usb-fido2"))]
    {
        let signer = HidFido2Signer;
        let mut stderr = std::io::stderr();
        run_ads_approve_usb_with_deps(&args, &signer, &mut stderr, || {
            prompt_pin_without_echo("FIDO2 PIN (press Enter if your key uses built-in UV): ")
        })
        .await
    }
}

/// Request payload posted to `POST /v1/ads/stages/{id}/approve` for TOTP decrease approvals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpStageApproveBody {
    /// Always `"totp"`.
    pub method: String,
    /// Enrolled approver identifier.
    pub approver_id: String,
    /// 6-digit RFC 6238 TOTP code.
    pub code: String,
    /// Independently verified stage challenge digest.
    pub challenge_sha256: String,
}

/// Core testable implementation of `icy ads approve --totp` (Item E: refuses increases before
/// prompting for a 6-digit code; only allows verified decreases).
pub async fn run_ads_approve_totp_with_deps<W, F>(
    args: &AdsApproveUsbArgs,
    display: &mut W,
    prompt_code: F,
) -> LocalResult<String>
where
    W: Write,
    F: FnOnce() -> LocalResult<Zeroizing<String>>,
{
    let base_url = validate_loopback_gateway_url(&args.gateway_url)?;
    validate_path_segment("stage_id", &args.stage_id)?;
    validate_approver_id(&args.approver_id).map_err(|e| LocalError::Cli(e.to_string()))?;

    let admin_token = resolve_admin_token(args)?;
    let client = build_loopback_http_client()?;

    let stage_url = join_path(&base_url, &format!("/v1/ads/stages/{}", args.stage_id))?;
    let mut stage_req = client.get(stage_url);
    if let Some(tok) = admin_token.as_deref() {
        stage_req = stage_req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let stage_resp = stage_req.send().await?;
    if !stage_resp.status().is_success() {
        let status = stage_resp.status();
        let body = stage_resp.text().await.unwrap_or_default();
        return Err(LocalError::Cli(format!(
            "failed to fetch stage item ({status}): {body}"
        )));
    }
    let stage: StageDetailView = stage_resp.json().await?;

    if stage.stage_id != args.stage_id {
        return Err(LocalError::Cli(
            "gateway returned mismatched stage_id (fail-closed)".to_owned(),
        ));
    }
    if stage.status != StageStatus::Pending {
        return Err(LocalError::Cli(format!(
            "stage item '{}' is not PENDING (status: {})",
            stage.stage_id, stage.status
        )));
    }
    let _ = verify_and_recompute_stage_challenge(&stage)?;

    if !stage.is_strict_decrease() {
        return Err(LocalError::Cli(
            "6-digit TOTP codes are only permitted for budget or bid decreases; approve this increase with a hardware security key"
                .to_owned(),
        ));
    }

    write_stage_summary(display, &stage)?;
    display.flush()?;

    let code = prompt_code()?;
    let approve_url = join_path(
        &base_url,
        &format!("/v1/ads/stages/{}/approve", args.stage_id),
    )?;
    let approve_body = TotpStageApproveBody {
        method: "totp".to_owned(),
        approver_id: args.approver_id.clone(),
        code: code.as_str().to_owned(),
        challenge_sha256: stage.challenge_sha256,
    };
    drop(code);

    let mut approve_req = client.post(approve_url).json(&approve_body);
    if let Some(tok) = admin_token.as_deref() {
        approve_req = approve_req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let approve_resp = approve_req.send().await?;
    let status = approve_resp.status();
    let body = approve_resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(LocalError::Cli(format!(
            "approval rejected ({status}): {body}"
        )));
    }
    Ok(body)
}

/// Core testable implementation of `icy ads approve` accepting an injected [`UsbFido2Signer`],
/// display output sink, and PIN prompt closure.
pub async fn run_ads_approve_usb_with_deps<W, F>(
    args: &AdsApproveUsbArgs,
    signer: &dyn UsbFido2Signer,
    display: &mut W,
    prompt_pin: F,
) -> LocalResult<String>
where
    W: Write,
    F: FnOnce() -> LocalResult<Zeroizing<String>>,
{
    let base_url = validate_loopback_gateway_url(&args.gateway_url)?;
    validate_path_segment("stage_id", &args.stage_id)?;
    validate_approver_id(&args.approver_id).map_err(|e| LocalError::Cli(e.to_string()))?;

    let admin_token = resolve_admin_token(args)?;
    let client = build_loopback_http_client()?;

    // 1. Fetch staged item details from the loopback gateway.
    let stage_url = join_path(&base_url, &format!("/v1/ads/stages/{}", args.stage_id))?;
    let mut stage_req = client.get(stage_url.clone());
    if let Some(tok) = admin_token.as_deref() {
        stage_req = stage_req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let stage_resp = stage_req.send().await?;
    if !stage_resp.status().is_success() {
        let status = stage_resp.status();
        let body = stage_resp.text().await.unwrap_or_default();
        return Err(LocalError::Cli(format!(
            "failed to fetch stage item ({status}): {body}"
        )));
    }
    let stage: StageDetailView = stage_resp.json().await?;

    // 2. Verify pending status and independently recompute canonical_args_sha256 and challenge_sha256.
    if stage.stage_id != args.stage_id {
        return Err(LocalError::Cli(
            "gateway returned mismatched stage_id (fail-closed)".to_owned(),
        ));
    }
    if stage.status != StageStatus::Pending {
        return Err(LocalError::Cli(format!(
            "stage item '{}' is not PENDING (status: {})",
            stage.stage_id, stage.status
        )));
    }
    let challenge_bytes = verify_and_recompute_stage_challenge(&stage)?;

    // 3. Display account, entity, old/new amounts, and recomputed challenge BEFORE asking for touch.
    write_stage_summary(display, &stage)?;
    display.flush()?;

    // 4. Request a fresh 32-byte single-use server nonce bound to this stage item and approver.
    let nonce_url = join_path(&base_url, "/v1/ads/nonces")?;
    let mut nonce_req = client.post(nonce_url).json(&RequestAdsNonceBody {
        purpose: NoncePurpose::StageApprove,
        subject: stage.stage_id.clone(),
        approver_id: args.approver_id.clone(),
    });
    if let Some(tok) = admin_token.as_deref() {
        nonce_req = nonce_req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let nonce_resp = nonce_req.send().await?;
    if !nonce_resp.status().is_success() {
        let status = nonce_resp.status();
        let body = nonce_resp.text().await.unwrap_or_default();
        return Err(LocalError::Cli(format!(
            "failed to issue approval nonce ({status}): {body}"
        )));
    }
    let issued_nonce: IssuedAdsNonceResponse = nonce_resp.json().await?;
    if issued_nonce.rp_id != FIDO2_RP_ID {
        return Err(LocalError::Cli(format!(
            "gateway returned unexpected FIDO2 rp_id '{}' (expected '{FIDO2_RP_ID}')",
            issued_nonce.rp_id
        )));
    }
    let nonce_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&issued_nonce.nonce_b64url)
        .map_err(|_| LocalError::Cli("gateway returned invalid nonce_b64url".to_owned()))?
        .try_into()
        .map_err(|_| LocalError::Cli("gateway nonce must be 32 bytes".to_owned()))?;

    let selected_cred_b64 = args
        .credential_id
        .as_deref()
        .or(issued_nonce.credential_id_b64url.as_deref());
    let cred_id_bytes = selected_cred_b64
        .map(|raw| {
            URL_SAFE_NO_PAD
                .decode(raw)
                .map_err(|_| LocalError::Cli("invalid base64url credential_id".to_owned()))
        })
        .transpose()?;

    // 5. Build the exact domain-separated signing preimage hashed by ctap-hid-fido2.
    let preimage = approval_signing_preimage(&challenge_bytes, &nonce_bytes);

    // 6. Prompt PIN without echo, ask for physical touch, and wipe PIN immediately after signing.
    let pin = prompt_pin()?;
    writeln!(
        display,
        "Touch your FIDO2 security key to approve stage {}...",
        sanitize_terminal_text(&stage.stage_id)
    )?;
    display.flush()?;

    let pin_opt = (!pin.is_empty()).then_some(pin.as_str());
    let assertion =
        signer.get_assertion(FIDO2_RP_ID, &preimage, cred_id_bytes.as_deref(), pin_opt)?;
    drop(pin);

    let assertion_cred_b64 = if !assertion.credential_id.is_empty() {
        URL_SAFE_NO_PAD.encode(&assertion.credential_id)
    } else if let Some(selected) = selected_cred_b64 {
        selected.to_owned()
    } else {
        return Err(LocalError::Cli(
            "USB FIDO2 assertion returned no credential_id; pass --credential-id".to_owned(),
        ));
    };

    // 7. Submit CTAP2 proof to the loopback gateway.
    let approve_url = join_path(
        &base_url,
        &format!("/v1/ads/stages/{}/approve", args.stage_id),
    )?;
    let approve_body = Ctap2StageApproveBody {
        method: "ctap2".to_owned(),
        approver_id: args.approver_id.clone(),
        nonce_b64url: issued_nonce.nonce_b64url,
        credential_id_b64url: assertion_cred_b64,
        authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&assertion.auth_data),
        signature_b64url: URL_SAFE_NO_PAD.encode(&assertion.signature),
    };
    let mut approve_req = client.post(approve_url).json(&approve_body);
    if let Some(tok) = admin_token.as_deref() {
        approve_req = approve_req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let approve_resp = approve_req.send().await?;
    let status = approve_resp.status();
    let body = approve_resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(LocalError::Cli(format!(
            "approval rejected ({status}): {body}"
        )));
    }
    Ok(body)
}

/// Builds a [`ControlAuthProof::Ctap2`] for `POST /v1/ads/control/unfreeze` using a USB FIDO2
/// signer and the shared [`FIDO2_RP_ID`] (`"localhost"`).
pub fn sign_unfreeze_control_usb(
    signer: &dyn UsbFido2Signer,
    nonce_b64url: &str,
    credential_id_b64url: Option<&str>,
    pin: Option<&str>,
) -> LocalResult<ControlAuthProof> {
    let nonce_bytes = decode_nonce_32_cli(nonce_b64url)?;
    let preimage = unfreeze_signing_preimage(&nonce_bytes);
    sign_control_preimage_usb(signer, &preimage, credential_id_b64url, pin)
}

/// Builds a [`ControlAuthProof::Ctap2`] for `POST /v1/ads/control/policies/reload` using a USB
/// FIDO2 signer and the shared [`FIDO2_RP_ID`] (`"localhost"`).
pub fn sign_policy_reload_control_usb(
    signer: &dyn UsbFido2Signer,
    tier: PolicyTier,
    policy_src: &str,
    nonce_b64url: &str,
    credential_id_b64url: Option<&str>,
    pin: Option<&str>,
) -> LocalResult<ControlAuthProof> {
    let nonce_bytes = decode_nonce_32_cli(nonce_b64url)?;
    let src_hash = sha256_32(policy_src.as_bytes());
    let preimage = policy_reload_signing_preimage(tier, &src_hash, &nonce_bytes);
    sign_control_preimage_usb(signer, &preimage, credential_id_b64url, pin)
}

fn sign_control_preimage_usb(
    signer: &dyn UsbFido2Signer,
    preimage: &[u8],
    credential_id_b64url: Option<&str>,
    pin: Option<&str>,
) -> LocalResult<ControlAuthProof> {
    let cred_bytes = credential_id_b64url
        .map(|raw| {
            URL_SAFE_NO_PAD
                .decode(raw)
                .map_err(|_| LocalError::Cli("invalid base64url credential_id".to_owned()))
        })
        .transpose()?;
    let assertion = signer.get_assertion(FIDO2_RP_ID, preimage, cred_bytes.as_deref(), pin)?;
    let cred_b64 = if !assertion.credential_id.is_empty() {
        URL_SAFE_NO_PAD.encode(&assertion.credential_id)
    } else if let Some(raw) = credential_id_b64url {
        raw.to_owned()
    } else {
        return Err(LocalError::Cli(
            "USB FIDO2 assertion returned no credential_id".to_owned(),
        ));
    };
    Ok(ControlAuthProof::Ctap2 {
        credential_id_b64url: cred_b64,
        authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&assertion.auth_data),
        signature_b64url: URL_SAFE_NO_PAD.encode(&assertion.signature),
    })
}

/// Independently recomputes `canonical_args_sha256` from `canonical_args_json` and
/// `challenge_sha256` from `(stage_id, canonical_args_sha256, policy_bundle_sha256, seen_values)`.
///
/// Fails closed if required live seen values are missing or if either digest disagrees with the
/// gateway's response.
pub fn verify_and_recompute_stage_challenge(stage: &StageDetailView) -> LocalResult<[u8; 32]> {
    let parsed_args: serde_json::Value =
        serde_json::from_str(&stage.canonical_args_json).map_err(|e| {
            LocalError::Cli(format!(
                "stage item canonical_args_json is invalid JSON: {e}"
            ))
        })?;
    let recomputed_args_sha256 = canonical_jcs_sha256(&parsed_args)
        .map_err(|e| LocalError::Cli(format!("failed to canonicalize stage args: {e}")))?;
    if recomputed_args_sha256 != stage.canonical_args_sha256 {
        return Err(LocalError::Cli(
            "stage item canonical_args_sha256 does not match canonical_args_json (refusing to sign)"
                .to_owned(),
        ));
    }

    let current_amount_cents = stage
        .current_amount_cents
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            LocalError::Cli(
                "stage item missing valid current_amount_cents (refusing to sign)".to_owned(),
            )
        })?;
    if AdsAction::from_tool_name(&stage.tool_name) == Some(AdsAction::UpdateTargetBid)
        && stage.highest_bid_cents.is_none_or(|v| v <= 0)
    {
        return Err(LocalError::Cli(
            "staged bid item missing valid highest_bid_cents (refusing to sign)".to_owned(),
        ));
    }
    let seen = StageSeenValues {
        current_amount_cents,
        highest_bid_cents: stage.highest_bid_cents,
        rule_budget_cents: stage.rule_budget_cents,
    };

    let recomputed_challenge = compute_stage_challenge_sha256(
        &stage.stage_id,
        &recomputed_args_sha256,
        &stage.policy_bundle_sha256,
        &seen,
    );
    if recomputed_challenge != stage.challenge_sha256 {
        return Err(LocalError::Cli(
            "stage item challenge_sha256 does not match recomputed challenge (refusing to sign)"
                .to_owned(),
        ));
    }

    // Cross-check every unauthenticated server display field against verified canonical_args_json
    // so a compromised or buggy gateway cannot show a benign target/amount while signing another.
    let inferred = infer_entity_and_new_amount(stage);
    let action = AdsAction::from_tool_name(&stage.tool_name).ok_or_else(|| {
        LocalError::Cli(format!(
            "stage item has unsupported tool_name '{}' (refusing to sign)",
            stage.tool_name
        ))
    })?;
    if inferred.entity_type != Some(action.entity_type()) || inferred.entity_id.is_none() {
        return Err(LocalError::Cli(
            "stage item canonical_args_json missing verifiable target entity (refusing to sign)"
                .to_owned(),
        ));
    }
    if matches!(
        action,
        AdsAction::UpdateCampaignBudget | AdsAction::UpdateTargetBid
    ) && inferred.new_amount_cents.is_none_or(|v| v <= 0)
    {
        return Err(LocalError::Cli(
            "stage item canonical_args_json missing valid positive new amount (refusing to sign)"
                .to_owned(),
        ));
    }
    if let Some(et) = stage.entity_type
        && Some(et) != inferred.entity_type
    {
        return Err(LocalError::Cli(
            "stage item entity_type disagrees with canonical_args_json (refusing to sign)"
                .to_owned(),
        ));
    }
    if let Some(eid) = stage.entity_id.as_deref()
        && Some(eid) != inferred.entity_id.as_deref()
    {
        return Err(LocalError::Cli(
            "stage item entity_id disagrees with canonical_args_json (refusing to sign)".to_owned(),
        ));
    }
    if let Some(reported_new) = stage.new_amount_cents
        && Some(reported_new) != inferred.new_amount_cents
    {
        return Err(LocalError::Cli(
            "stage item new_amount_cents disagrees with canonical_args_json (refusing to sign)"
                .to_owned(),
        ));
    }
    if let Some(inferred_new) = inferred.new_amount_cents {
        let verified_decrease = inferred_new < current_amount_cents;
        if (stage.is_decrease == Some(true) || stage.totp_allowed == Some(true))
            && !verified_decrease
        {
            return Err(LocalError::Cli(
                "stage item decrease/TOTP flag disagrees with verified canonical_args_json amounts (refusing to sign)"
                    .to_owned(),
            ));
        }
    }

    let bytes = hex::decode(&recomputed_challenge)
        .map_err(|_| LocalError::Cli("recomputed challenge hex decode failed".to_owned()))?;
    bytes
        .try_into()
        .map_err(|_| LocalError::Cli("recomputed challenge must be 32 bytes".to_owned()))
}

/// Formats and writes the human-readable review summary shown before asking for a hardware touch.
pub fn write_stage_summary<W: Write>(out: &mut W, stage: &StageDetailView) -> LocalResult<()> {
    let inferred = infer_entity_and_new_amount(stage);
    let entity_kind = inferred
        .entity_type
        .or(stage.entity_type)
        .map(AdsEntityType::as_str)
        .unwrap_or("unknown");
    let entity_id = inferred
        .entity_id
        .as_deref()
        .or(stage.entity_id.as_deref())
        .unwrap_or("(unknown)");
    let old_amount = stage
        .current_amount_cents
        .map(format_cents)
        .unwrap_or_else(|| "(unknown)".to_owned());
    let new_amount = inferred
        .new_amount_cents
        .or(stage.new_amount_cents)
        .map(format_cents)
        .unwrap_or_else(|| "(unknown)".to_owned());

    writeln!(out, "Amazon Ads staged action:")?;
    writeln!(
        out,
        "  Stage ID:    {}",
        sanitize_terminal_text(&stage.stage_id)
    )?;
    writeln!(
        out,
        "  Account:     {} (profile {})",
        sanitize_terminal_text(&stage.sealed_handle_id),
        sanitize_terminal_text(&stage.pinned_profile_id)
    )?;
    writeln!(
        out,
        "  Tool:        {}",
        sanitize_terminal_text(&stage.tool_name)
    )?;
    writeln!(
        out,
        "  Target:      {} {}",
        sanitize_terminal_text(entity_kind),
        sanitize_terminal_text(entity_id)
    )?;
    writeln!(out, "  Amount:      {old_amount} -> {new_amount}")?;
    if let Some(highest) = stage.highest_bid_cents {
        writeln!(out, "  Highest bid: {}", format_cents(highest))?;
    }
    if let Some(settings) = &stage.bid_settings {
        writeln!(
            out,
            "  Bid rules:   {}",
            sanitize_terminal_text(&settings.summary())
        )?;
    }
    if let Some(rule_budget) = stage.rule_budget_cents {
        writeln!(out, "  Rule budget: {}", format_cents(rule_budget))?;
    }
    if let Some(projected_rule) = stage.projected_rule_budget_cents {
        writeln!(out, "  Effective:   {}", format_cents(projected_rule))?;
    }
    if !stage.is_strict_decrease() {
        writeln!(
            out,
            "  Approval:    security key required (increase; 6-digit codes not permitted)"
        )?;
    }
    writeln!(
        out,
        "  Challenge:   {}",
        sanitize_terminal_text(&stage.challenge_sha256)
    )?;
    writeln!(
        out,
        "  Expires at:  {}",
        sanitize_terminal_text(&stage.expires_at_utc)
    )?;
    Ok(())
}

/// Prompts for a FIDO2 PIN on Unix without terminal echo using safe `rustix::termios`,
/// restoring terminal echo unconditionally via an RAII guard.
#[cfg(all(unix, not(target_os = "wasi")))]
pub fn prompt_pin_without_echo(prompt: &str) -> LocalResult<Zeroizing<String>> {
    use std::io::BufRead;

    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

    let stdin = std::io::stdin();
    let mut stderr = std::io::stderr();

    let orig = tcgetattr(&stdin).map_err(|e| {
        LocalError::Cli(format!(
            "stdin is not an interactive terminal; refusing to prompt for PIN with echo enabled: {e}"
        ))
    })?;
    let mut no_echo = orig.clone();
    no_echo.local_modes.remove(LocalModes::ECHO);
    tcsetattr(&stdin, OptionalActions::Now, &no_echo)
        .map_err(|e| LocalError::Cli(format!("failed to disable terminal echo: {e}")))?;

    struct EchoRestoreGuard<'a> {
        stdin: &'a std::io::Stdin,
        orig: rustix::termios::Termios,
    }
    impl Drop for EchoRestoreGuard<'_> {
        fn drop(&mut self) {
            let _ = tcsetattr(self.stdin, OptionalActions::Now, &self.orig);
        }
    }
    let _guard = EchoRestoreGuard {
        stdin: &stdin,
        orig,
    };

    write!(stderr, "{prompt}")?;
    stderr.flush()?;

    let mut raw = Zeroizing::new(String::new());
    stdin.lock().read_line(&mut raw)?;
    writeln!(stderr)?;
    let trimmed = raw.trim_end_matches(['\r', '\n']).to_owned();
    Ok(Zeroizing::new(trimmed))
}

#[derive(Default)]
struct InferredDisplay {
    entity_type: Option<AdsEntityType>,
    entity_id: Option<String>,
    new_amount_cents: Option<i64>,
}

fn infer_entity_and_new_amount(stage: &StageDetailView) -> InferredDisplay {
    let action = AdsAction::from_tool_name(&stage.tool_name);
    let mut out = InferredDisplay {
        entity_type: action.map(AdsAction::entity_type),
        ..Default::default()
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stage.canonical_args_json) else {
        return out;
    };
    let Some(body) = val.get("body").and_then(serde_json::Value::as_object) else {
        return out;
    };

    match action {
        Some(AdsAction::UpdateCampaignBudget) => {
            if let Some(camp) = body
                .get("campaigns")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_object)
            {
                out.entity_id = camp
                    .get("campaignId")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                out.new_amount_cents = camp
                    .get("budgets")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|b| {
                        b.pointer("/budgetValue/monetaryBudgetValue/monetaryBudget/value")
                    })
                    .and_then(json_number_to_cents);
            }
        }
        Some(AdsAction::UpdateTargetBid) => {
            if let Some(target) = body
                .get("targets")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_object)
            {
                out.entity_id = target
                    .get("targetId")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                out.new_amount_cents = target
                    .get("bid")
                    .and_then(|b| b.get("bid"))
                    .and_then(json_number_to_cents);
            }
        }
        Some(AdsAction::DeleteCampaign) => {
            out.entity_id = body
                .get("campaignIds")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
        }
        None => {}
    }
    out
}

fn json_number_to_cents(value: &serde_json::Value) -> Option<i64> {
    let raw = match value {
        serde_json::Value::Number(num) => num.to_string(),
        _ => return None,
    };
    let dec = Decimal::from_str_exact(&raw).ok()?;
    if dec.scale() > 2 || dec.is_sign_negative() {
        return None;
    }
    let hundredths = dec.checked_mul(Decimal::from(100))?;
    if !hundredths.fract().is_zero() {
        return None;
    }
    i64::try_from(hundredths.trunc()).ok()
}

/// Formats integer cents cleanly as exact decimal (e.g. `2550` -> `"25.50 (2550 cents)"`).
#[must_use]
pub fn format_cents(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.unsigned_abs();
    let major = abs / 100;
    let minor = abs % 100;
    format!("{sign}{major}.{minor:02} ({cents} cents)")
}

fn sanitize_terminal_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn validate_path_segment(name: &str, value: &str) -> LocalResult<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(LocalError::Cli(format!(
            "invalid {name} '{value}': must be a single safe identifier"
        )));
    }
    Ok(())
}

fn join_path(base: &Url, path: &str) -> LocalResult<Url> {
    let mut url = base.clone();
    url.set_path(path);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

fn build_loopback_http_client() -> LocalResult<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(HTTP_TIMEOUT)
        .build()?)
}

fn resolve_admin_token(args: &AdsApproveUsbArgs) -> LocalResult<Option<String>> {
    if let Some(tok) = args.admin_token.as_deref().filter(|t| !t.trim().is_empty()) {
        return Ok(Some(tok.to_owned()));
    }
    let home = args.key_dir.clone().unwrap_or_else(default_icy_home_dir);
    load_admin_token(&home)
}

fn decode_nonce_32_cli(nonce_b64url: &str) -> LocalResult<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(nonce_b64url)
        .map_err(|_| LocalError::Cli("invalid base64url nonce".to_owned()))?;
    bytes
        .try_into()
        .map_err(|_| LocalError::Cli("nonce must be 32 bytes".to_owned()))
}
