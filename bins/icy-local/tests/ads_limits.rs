#![forbid(unsafe_code)]

//! End-to-end integration tests for round-2 Amazon Ads guardrail limits:
//! - Item A: Highest possible bid (including `AD_GROUP` target -> `query_ad_group` ->
//!   `query_campaign` `optimizations.bidSettings`) and budget `ruleValue` ratio scaling.
//! - Item B: Whole-account 24h limits (unset `max_account_budget_increase_24h_cents` blocks all
//!   increases; applies to auto and approved; decreases never earn back room; transactional
//!   `BEGIN IMMEDIATE` enforcement across TWO separate Gateway services on ONE SQLite DB file).
//! - Item D: Persisted staged seen values (`current_amount_cents`, `highest_bid_cents`,
//!   `rule_budget_cents`, `bid_settings`) surviving restart and refusing live drift with 409.
//! - Item E: 6-digit TOTP codes allowed ONLY for decreases, decided from server's own live
//!   numbers BEFORE checking or consuming TOTP, with UI & CLI gating and auto increases preserved.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{SecondsFormat, Utc};
use clap::Parser as _;
use icy_config::compile_and_verify;
use icy_guard::fido2::{AUTH_DATA_FLAG_UP, AUTH_DATA_FLAG_UV};
use icy_guard::{
    ERROR_CODE_ADS_ACTION_STAGED, FIDO2_RP_ID, Fido2CredentialRecord, NoncePurpose,
    SignedSpendReceipt, StageStatus, sha256_32,
};
use icy_local::ads::token::{LwaTokenManager, MapEnvLookup};
use icy_local::ads::totp::generate_totp_code;
use icy_local::ads::usb::{
    AdsApproveUsbArgs, IssuedAdsNonceResponse, StageDetailView, run_ads_approve_totp_with_deps,
    write_stage_summary,
};
use icy_local::ads::{AdsGatewayOptions, AdsService};
use icy_local::ingress::sha256_token_hex;
use icy_local::{
    Cli, DEVICE_KEY_FILENAME, DeviceKeyPair, FreezeLatch, Gateway, GatewayOptions,
    SPEND_RECEIPT_KEY_FILENAME, ServerConfig, SpendReceiptKeyPair, execute_cli, serve_on_listener,
};
use icy_store_sqlite::SqliteStore;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Sig, SigningKey as P256SigningKey};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Barrier, oneshot};
use zeroize::Zeroizing;

const PROFILE_ID: &str = "1234567890";
const ADVERTISER_ACCOUNT_ID: &str = "amzn1.ads-account.g.limits";
const ALLOWED_PORTFOLIO_ID: &str = "port-core";
const CLIENT_ID_SENTINEL: &str = "amzn1-limits-client-id";
const CLIENT_SECRET_SENTINEL: &str = "limits-client-secret";
const REFRESH_TOKEN_SENTINEL: &str = "Atzr-limits-refresh-token";
const ACCESS_TOKEN_SENTINEL: &str = "Atza-limits-access-token";
const ADMIN_TOKEN: &str = "limits-admin-secret-token";
const BOT_TOKEN: &str = "limits-ppc-bot-token";
const TEST_AAGUID: &str = "2fc0579f-8113-47ea-b116-bb5a8db9202a";

// ---------------------------------------------------------------------------
// Configurable Fake Amazon Ads MCP + LwA server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct FakeCampaign {
    portfolio_id: Option<String>,
    budget_cents: i64,
    rule_budget_cents: Option<i64>,
    bid_settings: Value,
}

#[derive(Clone)]
struct FakeTarget {
    campaign_id: Option<String>,
    ad_group_id: Option<String>,
    bid_cents: i64,
}

struct FakeAmazonState {
    campaigns: Mutex<BTreeMap<String, FakeCampaign>>,
    ad_groups: Mutex<BTreeMap<String, String>>, // adGroupId -> campaignId
    targets: Mutex<BTreeMap<String, FakeTarget>>,
    write_calls: Mutex<Vec<(String, Value)>>,
    write_delay: Mutex<Duration>,
    req_counter: AtomicU64,
}

impl FakeAmazonState {
    fn new() -> Self {
        let mut campaigns = BTreeMap::new();
        campaigns.insert(
            "camp-1".to_owned(),
            FakeCampaign {
                portfolio_id: Some(ALLOWED_PORTFOLIO_ID.to_owned()),
                budget_cents: 10_000,
                rule_budget_cents: None,
                bid_settings: json!({
                    "bidStrategy": "MANUAL",
                    "bidAdjustments": {}
                }),
            },
        );
        let mut targets = BTreeMap::new();
        targets.insert(
            "tgt-1".to_owned(),
            FakeTarget {
                campaign_id: Some("camp-1".to_owned()),
                ad_group_id: None,
                bid_cents: 100,
            },
        );
        Self {
            campaigns: Mutex::new(campaigns),
            ad_groups: Mutex::new(BTreeMap::new()),
            targets: Mutex::new(targets),
            write_calls: Mutex::new(Vec::new()),
            write_delay: Mutex::new(Duration::ZERO),
            req_counter: AtomicU64::new(1),
        }
    }

    fn upsert_campaign(&self, id: &str, camp: FakeCampaign) {
        self.campaigns.lock().unwrap().insert(id.to_owned(), camp);
    }

    fn upsert_ad_group(&self, ad_group_id: &str, campaign_id: &str) {
        self.ad_groups
            .lock()
            .unwrap()
            .insert(ad_group_id.to_owned(), campaign_id.to_owned());
    }

    fn upsert_target(&self, id: &str, target: FakeTarget) {
        self.targets.lock().unwrap().insert(id.to_owned(), target);
    }

    fn set_campaign_budget(&self, id: &str, budget_cents: i64, rule_budget_cents: Option<i64>) {
        let mut g = self.campaigns.lock().unwrap();
        let entry = g.get_mut(id).expect("campaign exists");
        entry.budget_cents = budget_cents;
        entry.rule_budget_cents = rule_budget_cents;
    }

    fn set_campaign_bid_settings(&self, id: &str, bid_settings: Value) {
        let mut g = self.campaigns.lock().unwrap();
        g.get_mut(id).expect("campaign exists").bid_settings = bid_settings;
    }

    fn set_target_bid(&self, id: &str, bid_cents: i64) {
        self.targets
            .lock()
            .unwrap()
            .get_mut(id)
            .expect("target exists")
            .bid_cents = bid_cents;
    }

    fn campaign_budget_cents(&self, id: &str) -> i64 {
        self.campaigns.lock().unwrap()[id].budget_cents
    }

    fn target_bid_cents(&self, id: &str) -> i64 {
        self.targets.lock().unwrap()[id].bid_cents
    }

    fn write_call_count(&self) -> usize {
        self.write_calls.lock().unwrap().len()
    }

    fn set_write_delay(&self, delay: Duration) {
        *self.write_delay.lock().unwrap() = delay;
    }
}

struct FakeAmazonServers {
    lwa_url: String,
    mcp_url: String,
    state: Arc<FakeAmazonState>,
}

impl FakeAmazonServers {
    async fn start() -> Self {
        let state = Arc::new(FakeAmazonState::new());
        let lwa_app = Router::new().route(
            "/auth/o2/token",
            post(|| async {
                (
                    StatusCode::OK,
                    axum::Json(json!({
                        "access_token": ACCESS_TOKEN_SENTINEL,
                        "refresh_token": REFRESH_TOKEN_SENTINEL,
                        "token_type": "bearer",
                        "expires_in": 3600,
                    })),
                )
            }),
        );
        let lwa_addr = spawn_router(lwa_app).await;

        let mcp_app = Router::new()
            .route("/mcp", post(handle_fake_amazon_mcp))
            .with_state(Arc::clone(&state));
        let mcp_addr = spawn_router(mcp_app).await;

        Self {
            lwa_url: format!("http://{lwa_addr}/auth/o2/token"),
            mcp_url: format!("http://{mcp_addr}/mcp"),
            state,
        }
    }
}

fn format_cents_decimal(cents: i64) -> Value {
    let major = cents / 100;
    let minor = (cents % 100).abs();
    serde_json::from_str(&format!("{major}.{minor:02}")).expect("decimal")
}

fn decimal_value_to_cents(val: &Value) -> i64 {
    let raw = val.as_number().expect("number").to_string();
    let dec = rust_decimal::Decimal::from_str_exact(&raw).expect("decimal");
    let scaled = dec * rust_decimal::Decimal::from(100);
    i64::try_from(scaled.trunc()).expect("cents")
}

async fn handle_fake_amazon_mcp(
    State(state): State<Arc<FakeAmazonState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth_ok = headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {ACCESS_TOKEN_SENTINEL}"));
    if !auth_ok {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }

    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned().unwrap_or(json!(1));
    let req_num = state.req_counter.fetch_add(1, Ordering::SeqCst);
    let amz_req_id = format!("amz-limits-{req_num:04}");

    let reply_body = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "fake-amazon-limits", "version": "1.0" }
            }
        }),
        "notifications/initialized" => return StatusCode::ACCEPTED.into_response(),
        "tools/list" => {
            let names = [
                "campaign_management-query_campaign",
                "campaign_management-query_ad_group",
                "campaign_management-query_target",
                "campaign_management-update_campaign_budget",
                "campaign_management-update_target_bid",
                "campaign_management-delete_campaign",
            ];
            let tools: Vec<Value> = names
                .iter()
                .map(|name| {
                    json!({
                        "name": name,
                        "description": format!("Fake tool {name}"),
                        "inputSchema": {
                            "type": "object",
                            "required": ["body"],
                            "properties": { "body": { "type": "object" } }
                        }
                    })
                })
                .collect();
            json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": tools } })
        }
        "tools/call" => {
            let tool = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(Value::Null);
            match tool {
                "campaign_management-query_campaign" | "query_campaign" => {
                    let cid = args
                        .pointer("/body/campaignIdFilter/include/0")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let camp = state.campaigns.lock().unwrap().get(cid).cloned();
                    let campaigns = match camp {
                        Some(c) => {
                            let mut monetary = json!({
                                "value": format_cents_decimal(c.budget_cents)
                            });
                            if let Some(rv) = c.rule_budget_cents {
                                monetary["ruleValue"] = format_cents_decimal(rv);
                            }
                            let mut obj = json!({
                                "campaignId": cid,
                                "budgets": [{
                                    "budgetType": "MONETARY",
                                    "recurrenceTimePeriod": "DAILY",
                                    "budgetValue": {
                                        "monetaryBudgetValue": {
                                            "monetaryBudget": monetary
                                        }
                                    }
                                }],
                                "optimizations": {
                                    "bidSettings": c.bid_settings
                                }
                            });
                            if let Some(pid) = c.portfolio_id {
                                obj["portfolioId"] = json!(pid);
                            }
                            vec![obj]
                        }
                        None => Vec::new(),
                    };
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string(&json!({ "campaigns": campaigns })).unwrap()
                            }]
                        }
                    })
                }
                "campaign_management-query_ad_group" | "query_ad_group" => {
                    let ag_id = args
                        .pointer("/body/adGroupIdFilter/include/0")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let ad_groups = match state.ad_groups.lock().unwrap().get(ag_id).cloned() {
                        Some(cid) => vec![json!({ "adGroupId": ag_id, "campaignId": cid })],
                        None => Vec::new(),
                    };
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string(&json!({ "adGroups": ad_groups })).unwrap()
                            }]
                        }
                    })
                }
                "campaign_management-query_target" | "query_target" => {
                    let tid = args
                        .pointer("/body/targetIdFilter/include/0")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let target = state.targets.lock().unwrap().get(tid).cloned();
                    let targets = match target {
                        Some(t) => {
                            let mut obj = json!({
                                "targetId": tid,
                                "negative": false,
                                "bid": { "bid": format_cents_decimal(t.bid_cents) }
                            });
                            if let Some(cid) = t.campaign_id {
                                obj["targetLevel"] = json!("CAMPAIGN");
                                obj["campaignId"] = json!(cid);
                            } else if let Some(ag_id) = t.ad_group_id {
                                obj["targetLevel"] = json!("AD_GROUP");
                                obj["adGroupId"] = json!(ag_id);
                            }
                            vec![obj]
                        }
                        None => Vec::new(),
                    };
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string(&json!({ "targets": targets })).unwrap()
                            }]
                        }
                    })
                }
                "campaign_management-update_campaign_budget" | "update_campaign_budget" => {
                    let delay = *state.write_delay.lock().unwrap();
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    state
                        .write_calls
                        .lock()
                        .unwrap()
                        .push((tool.to_owned(), args.clone()));
                    if let (Some(cid), Some(val)) = (
                        args.pointer("/body/campaigns/0/campaignId")
                            .and_then(Value::as_str),
                        args.pointer(
                            "/body/campaigns/0/budgets/0/budgetValue/monetaryBudgetValue/monetaryBudget/value",
                        ),
                    ) {
                        let new_cents = decimal_value_to_cents(val);
                        if let Some(c) = state.campaigns.lock().unwrap().get_mut(cid) {
                            c.budget_cents = new_cents;
                        }
                    }
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": "{\"success\":[{\"index\":0}],\"error\":[]}"
                            }]
                        }
                    })
                }
                "campaign_management-update_target_bid" | "update_target_bid" => {
                    let delay = *state.write_delay.lock().unwrap();
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    state
                        .write_calls
                        .lock()
                        .unwrap()
                        .push((tool.to_owned(), args.clone()));
                    if let (Some(tid), Some(val)) = (
                        args.pointer("/body/targets/0/targetId")
                            .and_then(Value::as_str),
                        args.pointer("/body/targets/0/bid/bid"),
                    ) {
                        let new_cents = decimal_value_to_cents(val);
                        if let Some(t) = state.targets.lock().unwrap().get_mut(tid) {
                            t.bid_cents = new_cents;
                        }
                    }
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": "{\"success\":[{\"index\":0}],\"error\":[]}"
                            }]
                        }
                    })
                }
                _ => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": "unsupported tool" }
                }),
            }
        }
        _ => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "unknown" } })
        }
    };

    let mut resp = (StatusCode::OK, axum::Json(reply_body)).into_response();
    resp.headers_mut().insert(
        "x-amzn-requestid",
        HeaderValue::from_str(&amz_req_id).expect("hdr"),
    );
    resp.headers_mut().insert(
        "mcp-session-id",
        HeaderValue::from_static("fake-amazon-limits-session"),
    );
    resp
}

async fn spawn_router(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

// ---------------------------------------------------------------------------
// Software FIDO2 hardware key + Gateway harness helpers
// ---------------------------------------------------------------------------

struct SoftwareHardwareKey {
    approver_id: String,
    cred_id_b64url: String,
    signing_key: P256SigningKey,
    pubkey_sec1_hex: String,
    counter: AtomicU64,
}

impl SoftwareHardwareKey {
    fn new(approver_id: &str, cred_label: &str, seed: u8) -> Self {
        let signing_key = P256SigningKey::from_slice(&[seed; 32]).expect("P-256");
        let pubkey_sec1 = signing_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        Self {
            approver_id: approver_id.to_owned(),
            cred_id_b64url: URL_SAFE_NO_PAD.encode(cred_label.as_bytes()),
            signing_key,
            pubkey_sec1_hex: hex::encode(pubkey_sec1),
            counter: AtomicU64::new(0),
        }
    }

    async fn seed_in_db(&self, store: &SqliteStore, ads: &AdsService) {
        let created_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let seal = ads.seal_key().seal_fields(
            &self.cred_id_b64url,
            &self.approver_id,
            TEST_AAGUID,
            &self.pubkey_sec1_hex,
            &created_at,
            None,
        );
        store
            .insert_fido2_credential(&Fido2CredentialRecord {
                credential_id_b64url: self.cred_id_b64url.clone(),
                approver_id: self.approver_id.clone(),
                aaguid: TEST_AAGUID.to_owned(),
                attested_passkey_json: "{}".to_owned(),
                p256_pubkey_sec1_hex: self.pubkey_sec1_hex.clone(),
                sign_count: 0,
                seal,
                revoked_at_utc: None,
                created_at_utc: created_at,
            })
            .await
            .expect("seed credential");
    }

    fn sign_webauthn(&self, origin: &str, challenge_b64url: &str, nonce_b64url: &str) -> Value {
        let next = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge_b64url}","origin":"{origin}","crossOrigin":false}}"#
        );
        let client_data_hash = sha256_32(client_data_json.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&sha256_32(FIDO2_RP_ID.as_bytes()));
        auth_data.push(AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV);
        auth_data.extend_from_slice(&(next as u32).to_be_bytes());
        let mut payload = Vec::with_capacity(auth_data.len() + 32);
        payload.extend_from_slice(&auth_data);
        payload.extend_from_slice(&client_data_hash);
        let sig: P256Sig = self.signing_key.sign(&payload);

        json!({
            "method": "webauthn",
            "credential_id_b64url": self.cred_id_b64url,
            "authenticator_data_b64url": URL_SAFE_NO_PAD.encode(&auth_data),
            "client_data_json_b64url": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
            "signature_b64url": URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
            "nonce_b64url": nonce_b64url,
        })
    }
}

#[derive(Clone)]
struct LimitsConfigParams {
    max_daily_budget_cents: i64,
    max_cpc_cents: i64,
    max_account_budget_increase_24h_cents: Option<i64>,
    max_account_bid_increases_24h: Option<i64>,
}

impl Default for LimitsConfigParams {
    fn default() -> Self {
        Self {
            max_daily_budget_cents: 50_000,
            max_cpc_cents: 300,
            max_account_budget_increase_24h_cents: Some(500_000),
            max_account_bid_increases_24h: None,
        }
    }
}

fn toml_path(path: &Path) -> String {
    toml::Value::String(path.to_str().expect("utf8 path").to_owned()).to_string()
}

fn build_toml(mcp_url: &str, context_file: &str, params: &LimitsConfigParams) -> String {
    let context_file = toml_path(Path::new(context_file));
    let acct_budget_line = match params.max_account_budget_increase_24h_cents {
        Some(v) => format!("max_account_budget_increase_24h_cents = {v}\n"),
        None => String::new(),
    };
    let acct_bid_line = match params.max_account_bid_increases_24h {
        Some(v) => format!("max_account_bid_increases_24h = {v}\n"),
        None => String::new(),
    };
    format!(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"
approval_timeout_secs = 30
fatigue_cap_15m = 10

[upstreams.amazon_ads_acme]
transport = "http"
url = "{mcp_url}"

[agents.ppc-bot]
token_sha256 = "{bot_hash}"
allowed_upstreams = ["amazon_ads_acme"]

[amazon_ads]
context_file = {context_file}
context_max_age_secs = 3600
stage_ttl_secs = 86400

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "{PROFILE_ID}"
advertiser_account_id = "{ADVERTISER_ACCOUNT_ID}"
client_id_env = "AMZ_ACME_CLIENT_ID"
client_secret_env = "AMZ_ACME_CLIENT_SECRET"
refresh_token_env = "AMZ_ACME_REFRESH_TOKEN"
allowed_portfolio_ids = ["{ALLOWED_PORTFOLIO_ID}"]
min_daily_budget_cents = 100
max_daily_budget_cents = {max_daily}
max_cpc_cents = {max_cpc}
{acct_budget_line}{acct_bid_line}
[amazon_ads.agents.ppc-bot]
group = "ppc_optimizer"
account = "acme"
pinned_profile_id = "{PROFILE_ID}"
"#,
        bot_hash = sha256_token_hex(BOT_TOKEN),
        max_daily = params.max_daily_budget_cents,
        max_cpc = params.max_cpc_cents,
    )
}

fn write_context_file(path: &Path, campaign_ids: &[&str], target_ids: &[&str]) {
    let as_of = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut camps = serde_json::Map::new();
    for cid in campaign_ids {
        camps.insert(
            (*cid).to_owned(),
            json!({ "min_asin_days_of_supply": 30, "has_buy_box": true }),
        );
    }
    let mut tgts = serde_json::Map::new();
    for tid in target_ids {
        tgts.insert((*tid).to_owned(), json!({ "lookback_14d_clicks": 40 }));
    }
    let doc = json!({
        "as_of": as_of,
        "profiles": {
            PROFILE_ID: {
                "campaigns": camps,
                "targets": tgts,
            }
        }
    });
    std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap()).expect("write context");
}

/// Copies a key/state file to `dst` with owner-only permissions on every platform,
/// using `icy-sandbox`'s Windows private-file creator on Windows and `0600` on Unix.
fn copy_private_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    let bytes = std::fs::read(src)?;
    #[cfg(windows)]
    let mut out = icy_sandbox::win_handle::create_private_file(dst)?;
    #[cfg(not(windows))]
    let mut out = {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(dst)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file
    };
    if let Err(err) = out.write_all(&bytes).and_then(|()| out.sync_all()) {
        drop(out);
        let _ = std::fs::remove_file(dst);
        return Err(err);
    }
    Ok(())
}

struct RunningGateway {
    addr: SocketAddr,
    gateway: Arc<Gateway>,
    http: reqwest::Client,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl RunningGateway {
    async fn start(toml_str: &str, home_dir: &Path, db_path: &Path, lwa_url: &str) -> Self {
        let bundle = compile_and_verify(toml_str, None)
            .await
            .expect("compile config");
        let ads_cfg = bundle.config.amazon_ads.clone().expect("amazon_ads");

        let (device_keypair, _) =
            DeviceKeyPair::load_or_generate(home_dir, Some("dev-limits")).expect("device key");
        let freeze_latch = Arc::new(
            FreezeLatch::with_state_file(home_dir.join("freeze-state.json")).expect("freeze"),
        );
        let raw_store = SqliteStore::open(db_path).await.expect("open sqlite");
        let store = raw_store
            .with_receipts(
                icy_receipt::ReceiptSigner::new(device_keypair.signing_key().clone()),
                false,
            )
            .await
            .expect("enable icy receipts");

        let env = Arc::new(MapEnvLookup::from_pairs([
            ("AMZ_ACME_CLIENT_ID", CLIENT_ID_SENTINEL),
            ("AMZ_ACME_CLIENT_SECRET", CLIENT_SECRET_SENTINEL),
            ("AMZ_ACME_REFRESH_TOKEN", REFRESH_TOKEN_SENTINEL),
        ]));
        let token_mgr = Arc::new(
            LwaTokenManager::with_options(&ads_cfg, lwa_url, env, Duration::from_secs(5))
                .expect("token mgr"),
        );

        let options = GatewayOptions::new(device_keypair)
            .with_freeze_latch(freeze_latch)
            .with_upstream_timeout(Duration::from_secs(5))
            .with_db_path(db_path.to_path_buf())
            .with_ads_options(AdsGatewayOptions {
                home_dir: Some(home_dir.to_path_buf()),
                lwa_token_manager: Some(token_mgr),
                admin_token: Some(ADMIN_TOKEN.to_owned()),
                ..AdsGatewayOptions::default()
            });

        let (gateway, mut runtime) = Gateway::start(bundle, store, options)
            .await
            .expect("start gateway");
        let server_cfg =
            ServerConfig::for_gateway(&gateway).with_admin_token(Some(ADMIN_TOKEN.to_owned()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let gw_clone = Arc::clone(&gateway);
        let task = tokio::spawn(async move {
            let _ = serve_on_listener(listener, gw_clone, server_cfg, async {
                let _ = shutdown_rx.await;
            })
            .await;
            runtime.shutdown().await;
        });

        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .expect("http client");

        Self {
            addr,
            gateway,
            http,
            shutdown_tx: Some(shutdown_tx),
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn localhost_origin(&self) -> String {
        format!("http://localhost:{}", self.addr.port())
    }

    fn ads(&self) -> &Arc<AdsService> {
        self.gateway.ads_service().expect("ads enabled")
    }

    async fn mcp_call(&self, tool: &str, args: Value) -> Value {
        let resp = self
            .http
            .post(format!("{}/mcp", self.base_url()))
            .header("Authorization", format!("Bearer {BOT_TOKEN}"))
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": format!("amazon_ads_acme__{tool}"),
                    "arguments": args,
                }
            }))
            .send()
            .await
            .expect("mcp post");
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json::<Value>().await.expect("mcp json")
    }

    async fn get_stage_detail(&self, stage_id: &str) -> Value {
        let resp = self
            .http
            .get(format!("{}/v1/ads/stages/{stage_id}", self.base_url()))
            .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
            .send()
            .await
            .expect("get stage");
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json::<Value>().await.expect("stage detail json")
    }

    async fn issue_nonce(
        &self,
        purpose: NoncePurpose,
        subject: &str,
        approver_id: &str,
    ) -> IssuedAdsNonceResponse {
        let resp = self
            .http
            .post(format!("{}/v1/ads/nonces", self.base_url()))
            .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
            .json(&json!({
                "purpose": purpose,
                "subject": subject,
                "approver_id": approver_id,
            }))
            .send()
            .await
            .expect("issue nonce");
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json::<IssuedAdsNonceResponse>().await.expect("nonce")
    }

    async fn approve_stage(&self, stage_id: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .http
            .post(format!(
                "{}/v1/ads/stages/{stage_id}/approve",
                self.base_url()
            ))
            .json(&body)
            .send()
            .await
            .expect("approve");
        let status = resp.status();
        let val = resp.json::<Value>().await.expect("approve json");
        (status, val)
    }

    async fn approve_webauthn(
        &self,
        stage_id: &str,
        key: &SoftwareHardwareKey,
    ) -> (StatusCode, Value) {
        let nonce = self
            .issue_nonce(NoncePurpose::StageApprove, stage_id, &key.approver_id)
            .await;
        let pk = nonce.public_key.as_ref().expect("public_key");
        let proof = key.sign_webauthn(&self.localhost_origin(), &pk.challenge, &nonce.nonce_b64url);
        self.approve_stage(stage_id, proof).await
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
    }
}

fn budget_args(campaign_id: &str, value: f64) -> Value {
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
}

fn bid_args(target_id: &str, bid: f64) -> Value {
    json!({
        "body": {
            "accessRequestedAccount": { "advertiserAccountId": ADVERTISER_ACCOUNT_ID },
            "targets": [{
                "targetId": target_id,
                "bid": { "bid": bid }
            }]
        }
    })
}

// ---------------------------------------------------------------------------
// Item A: Highest possible bid ($1.00 +900% SALES_UP_AND_DOWN = $20.00),
// AD_GROUP target resolution, decrease above max_cpc, RULE_BASED refusal,
// and spend receipt recording + offline verification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_item_a_highest_possible_bid_20_dollars_ad_group_target_decrease_and_receipt() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&home_dir).unwrap();
    let db_path = tmp.path().join("icy.db");
    let ctx_path = tmp.path().join("ctx.json");
    write_context_file(&ctx_path, &["camp-ag"], &["tgt-ag", "tgt-rule"]);

    let amazon = FakeAmazonServers::start().await;
    // Campaign with +900% TOP_OF_SEARCH and SALES_UP_AND_DOWN -> 20x multiplier ($1.00 -> $20.00).
    amazon.state.upsert_campaign(
        "camp-ag",
        FakeCampaign {
            portfolio_id: Some(ALLOWED_PORTFOLIO_ID.to_owned()),
            budget_cents: 10_000,
            rule_budget_cents: None,
            bid_settings: json!({
                "bidStrategy": "SALES_UP_AND_DOWN",
                "bidAdjustments": {
                    "placementBidAdjustments": [
                        { "placement": "TOP_OF_SEARCH", "percentage": 900 }
                    ]
                }
            }),
        },
    );
    // AD_GROUP-level target (has adGroupId, NO campaignId) resolved via query_ad_group.
    amazon.state.upsert_ad_group("ag-1", "camp-ag");
    amazon.state.upsert_target(
        "tgt-ag",
        FakeTarget {
            campaign_id: None,
            ad_group_id: Some("ag-1".to_owned()),
            bid_cents: 90,
        },
    );

    // Campaign with RULE_BASED strategy -> must be refused fail-closed.
    amazon.state.upsert_campaign(
        "camp-rule-strat",
        FakeCampaign {
            portfolio_id: Some(ALLOWED_PORTFOLIO_ID.to_owned()),
            budget_cents: 10_000,
            rule_budget_cents: None,
            bid_settings: json!({ "bidStrategy": "RULE_BASED" }),
        },
    );
    amazon.state.upsert_target(
        "tgt-rule",
        FakeTarget {
            campaign_id: Some("camp-rule-strat".to_owned()),
            ad_group_id: None,
            bid_cents: 50,
        },
    );

    // Phase 1: max_cpc_cents = 1999 ($19.99).
    let toml_1999 = build_toml(
        &amazon.mcp_url,
        ctx_path.to_str().unwrap(),
        &LimitsConfigParams {
            max_cpc_cents: 1_999,
            ..Default::default()
        },
    );
    let gw = RunningGateway::start(&toml_1999, &home_dir, &db_path, &amazon.lwa_url).await;

    // 1. Increase $0.90 -> $1.00 (highest = $20.00 > $19.99): REFUSED (HardDeny, NOT staged)!
    let denied = gw
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-ag", 1.00),
        )
        .await;
    assert!(denied.get("error").is_some(), "expected denial: {denied}");
    assert_ne!(
        denied["error"]["data"]["error_code"], ERROR_CODE_ADS_ACTION_STAGED,
        "over-cap highest bid must NEVER be staged: {denied}"
    );
    assert_eq!(amazon.state.write_call_count(), 0);

    // 2. RULE_BASED strategy is refused fail-closed.
    let rule_denied = gw
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-rule", 0.55),
        )
        .await;
    assert!(
        rule_denied.get("error").is_some(),
        "RULE_BASED must be refused: {rule_denied}"
    );
    assert_eq!(amazon.state.write_call_count(), 0);

    // 3. Decrease $1.10 -> $1.00 (highest = $20.00 > $19.99): ALLOWED!
    amazon.state.set_target_bid("tgt-ag", 110);
    let dec_ok = gw
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-ag", 1.00),
        )
        .await;
    assert!(
        dec_ok.get("error").is_none(),
        "decrease above max_cpc_cents must be allowed: {dec_ok}"
    );
    assert_eq!(amazon.state.target_bid_cents("tgt-ag"), 100);
    assert_eq!(amazon.state.write_call_count(), 1);
    gw.shutdown().await;

    // Phase 2: Raise max_cpc_cents to 2000 ($20.00) and stage an increase ($0.70 -> $1.00).
    amazon.state.set_target_bid("tgt-ag", 70);
    let home_dir2 = tmp.path().join("home2");
    std::fs::create_dir_all(&home_dir2).unwrap();
    let db_path2 = tmp.path().join("icy2.db");
    let toml_2000 = build_toml(
        &amazon.mcp_url,
        ctx_path.to_str().unwrap(),
        &LimitsConfigParams {
            max_cpc_cents: 2_000,
            ..Default::default()
        },
    );
    let gw2 = RunningGateway::start(&toml_2000, &home_dir2, &db_path2, &amazon.lwa_url).await;
    let hw_key = SoftwareHardwareKey::new("alice", "cred-item-a", 0x31);
    hw_key.seed_in_db(gw2.gateway.store(), gw2.ads()).await;

    let staged = gw2
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-ag", 1.00),
        )
        .await;
    assert_eq!(
        staged["error"]["data"]["error_code"], ERROR_CODE_ADS_ACTION_STAGED,
        "{staged}"
    );
    let stage_id = staged["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Approver sees base bid, highest possible bid ($20.00), strategy, and adjustments.
    let detail = gw2.get_stage_detail(&stage_id).await;
    assert_eq!(detail["current_amount_cents"], 70);
    assert_eq!(detail["new_amount_cents"], 100);
    assert_eq!(detail["highest_bid_cents"], 2000);
    assert_eq!(detail["bid_settings"]["bid_strategy"], "SALES_UP_AND_DOWN");
    assert_eq!(detail["totp_allowed"], false);

    let view: StageDetailView = serde_json::from_value(detail).expect("StageDetailView");
    let mut summary = Vec::new();
    write_stage_summary(&mut summary, &view).expect("write summary");
    let summary_text = String::from_utf8(summary).unwrap();
    assert!(summary_text.contains("20.00"), "{summary_text}");
    assert!(summary_text.contains("SALES_UP_AND_DOWN"), "{summary_text}");
    assert!(summary_text.contains("TOP_OF_SEARCH"), "{summary_text}");

    // Approve with hardware key -> spend receipt records base bid, highest bid, adjustments, and seen_values!
    let (status, receipt_val) = gw2.approve_webauthn(&stage_id, &hw_key).await;
    assert_eq!(status, StatusCode::OK, "{receipt_val}");
    let receipt: SignedSpendReceipt = serde_json::from_value(receipt_val).expect("receipt");
    assert_eq!(receipt.payload.preflight_context["current_bid_cents"], 70);
    assert_eq!(receipt.payload.preflight_context["new_bid_cents"], 100);
    assert_eq!(
        receipt.payload.preflight_context["highest_possible_bid_cents"],
        2000
    );
    assert_eq!(
        receipt.payload.preflight_context["bid_settings"]["bid_strategy"],
        "SALES_UP_AND_DOWN"
    );
    assert_eq!(
        receipt.payload.preflight_context["bid_settings"]["placement_bid_adjustments"][0]["percentage"],
        900
    );
    let seen = receipt
        .payload
        .approval
        .as_ref()
        .unwrap()
        .seen_values
        .as_ref()
        .expect("seen_values present in receipt");
    assert_eq!(seen.current_amount_cents, 70);
    assert_eq!(seen.highest_bid_cents, Some(2000));

    // Offline verify-receipts verifies the receipt including seen_values & hardware proof!
    let packet_path = tmp.path().join("item-a.jsonl");
    let keys_path = tmp.path().join("item-a-keys.json");
    let pubkey = execute_cli(Cli::parse_from([
        "icy",
        "ads",
        "public-key",
        "--key-dir",
        home_dir2.to_str().unwrap(),
    ]))
    .await
    .unwrap();
    execute_cli(Cli::parse_from([
        "icy",
        "ads",
        "export-receipts",
        "--db",
        db_path2.to_str().unwrap(),
        "--out",
        packet_path.to_str().unwrap(),
    ]))
    .await
    .unwrap();
    execute_cli(Cli::parse_from([
        "icy",
        "ads",
        "export-approver-keys",
        "--db",
        db_path2.to_str().unwrap(),
        "--key-dir",
        home_dir2.to_str().unwrap(),
        "--out",
        keys_path.to_str().unwrap(),
    ]))
    .await
    .unwrap();
    let verified = execute_cli(Cli::parse_from([
        "icy",
        "ads",
        "verify-receipts",
        "--packet",
        packet_path.to_str().unwrap(),
        "--pubkey-b64url",
        &pubkey,
        "--approver-keys",
        keys_path.to_str().unwrap(),
    ]))
    .await
    .expect("verify-receipts must succeed on Item A bid receipt");
    assert!(verified.contains("OK: verified 1 receipt(s)"), "{verified}");

    gw2.shutdown().await;
}

#[tokio::test]
async fn e2e_item_a_budget_rule_value_scales_cap_on_increase_allows_decrease_and_records_in_receipt()
 {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&home_dir).unwrap();
    let db_path = tmp.path().join("icy.db");
    let ctx_path = tmp.path().join("ctx.json");
    write_context_file(&ctx_path, &["camp-1"], &["tgt-1"]);

    let amazon = FakeAmazonServers::start().await;
    // Live budget $300.00, active ruleValue $450.00 (1.5x). max_daily_budget_cents = $500.00.
    amazon
        .state
        .set_campaign_budget("camp-1", 30_000, Some(45_000));

    let toml = build_toml(
        &amazon.mcp_url,
        ctx_path.to_str().unwrap(),
        &LimitsConfigParams {
            max_daily_budget_cents: 50_000,
            ..Default::default()
        },
    );
    let gw = RunningGateway::start(&toml, &home_dir, &db_path, &amazon.lwa_url).await;
    let hw_key = SoftwareHardwareKey::new("alice", "cred-rv", 0x32);
    hw_key.seed_in_db(gw.gateway.store(), gw.ads()).await;

    // 1. Increase $300 -> $350: raw $350 <= $500, but scaled $525 > $500 -> HardDeny (NOT staged)!
    let denied = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 350.0),
        )
        .await;
    assert!(denied.get("error").is_some(), "{denied}");
    assert_ne!(
        denied["error"]["data"]["error_code"],
        ERROR_CODE_ADS_ACTION_STAGED
    );
    assert_eq!(amazon.state.write_call_count(), 0);

    // 2. Increase $300 -> $320 (scaled $480 <= $500) -> auto-executes; receipt records ruleValue!
    let auto_ok = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 320.0),
        )
        .await;
    assert!(auto_ok.get("error").is_none(), "{auto_ok}");
    assert_eq!(amazon.state.write_call_count(), 1);

    let rows = gw
        .gateway
        .store()
        .export_spend_receipts(&icy_store_sqlite::ads::SpendReceiptExportFilter::default())
        .await
        .unwrap();
    let rec = icy_guard::spend_receipt::receipt_from_row(&rows[0]).unwrap();
    assert_eq!(
        rec.payload.preflight_context["current_budget_cents"],
        30_000
    );
    assert_eq!(
        rec.payload.preflight_context["current_rule_budget_cents"],
        45_000
    );
    assert_eq!(
        rec.payload.preflight_context["projected_rule_budget_cents"],
        48_000
    );
    assert_eq!(
        rec.payload.preflight_context["effective_new_budget_cents"],
        48_000
    );

    // 3. Decrease $400 -> $380 when ruleValue = $600 (scaled $570 > $500 max): ALLOWED!
    amazon
        .state
        .set_campaign_budget("camp-1", 40_000, Some(60_000));
    let dec_ok = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 380.0),
        )
        .await;
    assert!(
        dec_ok.get("error").is_none(),
        "budget decrease above max with ruleValue must be allowed: {dec_ok}"
    );
    assert_eq!(amazon.state.write_call_count(), 2);

    // 4. Staged increase with active ruleValue ($200 -> $300, ruleValue $300 -> projected $450 <= $500)
    //    shows rule_budget_cents & projected_rule_budget_cents to approver and binds into receipt.
    amazon
        .state
        .set_campaign_budget("camp-1", 20_000, Some(30_000));
    let staged = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 300.0),
        )
        .await;
    assert_eq!(
        staged["error"]["data"]["error_code"], ERROR_CODE_ADS_ACTION_STAGED,
        "{staged}"
    );
    let stage_id = staged["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let detail = gw.get_stage_detail(&stage_id).await;
    assert_eq!(detail["rule_budget_cents"], 30_000);
    assert_eq!(detail["projected_rule_budget_cents"], 45_000);

    let (status, rcpt_val) = gw.approve_webauthn(&stage_id, &hw_key).await;
    assert_eq!(status, StatusCode::OK, "{rcpt_val}");
    let rcpt: SignedSpendReceipt = serde_json::from_value(rcpt_val).unwrap();
    assert_eq!(
        rcpt.payload
            .approval
            .as_ref()
            .unwrap()
            .seen_values
            .as_ref()
            .unwrap()
            .rule_budget_cents,
        Some(30_000)
    );

    gw.shutdown().await;
}

// ---------------------------------------------------------------------------
// Item B: Unset cap blocks all increases (allows decreases), whole-account limits
// apply to auto + approved, decreases never earn room, and TWO separate services
// on ONE SQLite DB file enforce 24h limits under concurrency
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_item_b_unset_account_budget_cap_refuses_all_increases_and_allows_decreases() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&home_dir).unwrap();
    let db_path = tmp.path().join("icy.db");
    let ctx_path = tmp.path().join("ctx.json");
    write_context_file(&ctx_path, &["camp-1"], &["tgt-1"]);

    let amazon = FakeAmazonServers::start().await;
    let toml = build_toml(
        &amazon.mcp_url,
        ctx_path.to_str().unwrap(),
        &LimitsConfigParams {
            max_account_budget_increase_24h_cents: None, // UNSET!
            ..Default::default()
        },
    );
    let gw = RunningGateway::start(&toml, &home_dir, &db_path, &amazon.lwa_url).await;

    // 1. Small auto budget increase -> refused, message names max_account_budget_increase_24h_cents.
    let b_auto = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 110.0),
        )
        .await;
    assert!(
        b_auto["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("max_account_budget_increase_24h_cents"),
        "{b_auto}"
    );

    // 2. Elevated staged budget increase -> refused (NOT staged), names setting.
    let b_stage = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 150.0),
        )
        .await;
    assert_ne!(
        b_stage["error"]["data"]["error_code"],
        ERROR_CODE_ADS_ACTION_STAGED
    );
    assert!(
        b_stage["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("max_account_budget_increase_24h_cents"),
        "{b_stage}"
    );

    // 3. Bid increase -> refused, names max_account_budget_increase_24h_cents.
    let bid_inc = gw
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-1", 1.10),
        )
        .await;
    assert!(
        bid_inc["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("max_account_budget_increase_24h_cents"),
        "{bid_inc}"
    );
    assert_eq!(amazon.state.write_call_count(), 0);

    // 4. Budget DECREASE ($100 -> $90) still works!
    let b_dec = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 90.0),
        )
        .await;
    assert!(b_dec.get("error").is_none(), "{b_dec}");
    assert_eq!(amazon.state.campaign_budget_cents("camp-1"), 9_000);

    // 5. Bid DECREASE ($1.00 -> $0.90) still works!
    let bid_dec = gw
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-1", 0.90),
        )
        .await;
    assert!(bid_dec.get("error").is_none(), "{bid_dec}");
    assert_eq!(amazon.state.target_bid_cents("tgt-1"), 90);
    assert_eq!(amazon.state.write_call_count(), 2);

    gw.shutdown().await;
}

#[tokio::test]
async fn e2e_item_b_whole_account_limits_block_auto_and_approved_and_decreases_never_earn_room() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&home_dir).unwrap();
    let db_path = tmp.path().join("icy.db");
    let ctx_path = tmp.path().join("ctx.json");
    write_context_file(
        &ctx_path,
        &["camp-1", "camp-2"],
        &["tgt-1", "tgt-2", "tgt-3"],
    );

    let amazon = FakeAmazonServers::start().await;
    amazon.state.upsert_campaign(
        "camp-2",
        FakeCampaign {
            portfolio_id: Some(ALLOWED_PORTFOLIO_ID.to_owned()),
            budget_cents: 10_000,
            rule_budget_cents: None,
            bid_settings: json!({ "bidStrategy": "MANUAL", "bidAdjustments": {} }),
        },
    );
    for tid in ["tgt-2", "tgt-3"] {
        amazon.state.upsert_target(
            tid,
            FakeTarget {
                campaign_id: Some("camp-1".to_owned()),
                ad_group_id: None,
                bid_cents: 100,
            },
        );
    }

    let toml = build_toml(
        &amazon.mcp_url,
        ctx_path.to_str().unwrap(),
        &LimitsConfigParams {
            max_account_budget_increase_24h_cents: Some(4_000), // $40.00 whole-account cap
            max_account_bid_increases_24h: Some(2),             // 2 bid increases / 24h
            ..Default::default()
        },
    );
    let gw = RunningGateway::start(&toml, &home_dir, &db_path, &amazon.lwa_url).await;
    let hw_key = SoftwareHardwareKey::new("alice", "cred-acct-lim", 0x33);
    hw_key.seed_in_db(gw.gateway.store(), gw.ads()).await;

    // 1. Decrease camp-1 ($100 -> $80, -$20) -> succeeds, MUST NOT earn back budget cap room.
    let dec = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 80.0),
        )
        .await;
    assert!(dec.get("error").is_none(), "{dec}");

    // 2. Stage camp-2 increase (+$30: $100 -> $130, within $40 cap).
    let staged = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-2", 130.0),
        )
        .await;
    assert_eq!(
        staged["error"]["data"]["error_code"], ERROR_CODE_ADS_ACTION_STAGED,
        "{staged}"
    );
    let stage_id = staged["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Auto-increase camp-1 (+$15: $80 -> $95 -> $15/$40 used).
    let auto_inc = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 95.0),
        )
        .await;
    assert!(auto_inc.get("error").is_none(), "{auto_inc}");

    // 4. Attempting to hardware-approve camp-2 (+$30 -> $15+$30 = $45 > $40) MUST BE REFUSED!
    //    (The earlier -$20 decrease did not create room, and approval cannot exceed the cap.)
    let (status, err_body) = gw.approve_webauthn(&stage_id, &hw_key).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{err_body}");
    assert_eq!(err_body["error_code"], "ICY_ADS_ACCOUNT_LIMIT_EXCEEDED");
    assert_eq!(amazon.state.campaign_budget_cents("camp-2"), 10_000);

    // 5. Whole-account bid increase count limit = 2:
    assert!(
        gw.mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-1", 1.10),
        )
        .await
        .get("error")
        .is_none()
    );
    assert!(
        gw.mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-2", 1.10),
        )
        .await
        .get("error")
        .is_none()
    );
    // 3rd bid increase is refused!
    let bid3 = gw
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-3", 1.10),
        )
        .await;
    assert!(
        bid3["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("max_account_bid_increases_24h"),
        "{bid3}"
    );
    // Bid DECREASE on tgt-3 still succeeds and does not earn back room!
    assert!(
        gw.mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-3", 0.90),
        )
        .await
        .get("error")
        .is_none()
    );
    let bid3_again = gw
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-3", 1.00),
        )
        .await;
    assert!(bid3_again.get("error").is_some(), "{bid3_again}");

    gw.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn e2e_item_b_two_separate_services_on_one_db_file_enforce_24h_limits_under_concurrency() {
    let tmp = TempDir::new().expect("tempdir");
    let home_a = tmp.path().join("home-a");
    let home_b = tmp.path().join("home-b");
    std::fs::create_dir_all(&home_a).unwrap();
    std::fs::create_dir_all(&home_b).unwrap();
    // ONE shared SQLite DB file used by TWO completely independent Gateway/AdsService instances!
    let shared_db_path = tmp.path().join("shared.db");
    let ctx_path = tmp.path().join("ctx.json");

    let camp_names: Vec<String> = (0..16).map(|i| format!("camp-{i}")).collect();
    let tgt_names: Vec<String> = (0..12).map(|i| format!("tgt-{i}")).collect();
    let camp_refs: Vec<&str> = camp_names.iter().map(String::as_str).collect();
    let tgt_refs: Vec<&str> = tgt_names.iter().map(String::as_str).collect();
    write_context_file(&ctx_path, &camp_refs, &tgt_refs);

    let amazon = FakeAmazonServers::start().await;
    for cid in &camp_names {
        amazon.state.upsert_campaign(
            cid,
            FakeCampaign {
                portfolio_id: Some(ALLOWED_PORTFOLIO_ID.to_owned()),
                budget_cents: 10_000, // $100.00
                rule_budget_cents: None,
                bid_settings: json!({ "bidStrategy": "MANUAL", "bidAdjustments": {} }),
            },
        );
    }
    for tid in &tgt_names {
        amazon.state.upsert_target(
            tid,
            FakeTarget {
                campaign_id: Some("camp-0".to_owned()),
                ad_group_id: None,
                bid_cents: 100, // $1.00
            },
        );
    }
    // Slight write delay guarantees overlap across the two separate services.
    amazon.state.set_write_delay(Duration::from_millis(35));

    // Share the same device key directory for icy receipt chain compatibility on shared_db_path,
    // while each service has its own independent Gateway, AdsService, HTTP listener, and in-memory locks!
    let toml = build_toml(
        &amazon.mcp_url,
        ctx_path.to_str().unwrap(),
        &LimitsConfigParams {
            max_account_budget_increase_24h_cents: Some(5_000), // $50.00 -> max 5 x +$10.00!
            max_account_bid_increases_24h: Some(3),             // max 3 bid increases!
            ..Default::default()
        },
    );
    let gw_a =
        Arc::new(RunningGateway::start(&toml, &home_a, &shared_db_path, &amazon.lwa_url).await);
    // Copy key files from home_a to home_b so the two separate services share NO directory
    // and NO in-memory state — only the single shared SQLite database file!
    for entry in std::fs::read_dir(&home_a).expect("read home_a") {
        let entry = entry.expect("dir entry");
        if entry.path().is_file() {
            copy_private_file(&entry.path(), &home_b.join(entry.file_name()))
                .expect("copy key file");
        }
    }
    let gw_b =
        Arc::new(RunningGateway::start(&toml, &home_b, &shared_db_path, &amazon.lwa_url).await);

    // 1. Fire 16 concurrent +$10.00 budget increases across camp-0..camp-15 split across gw_a and gw_b.
    //    Whole-account cap is $50.00 -> STRICTLY 5 may succeed, 11 must be refused!
    let barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::with_capacity(16);
    for idx in 0..16 {
        let gw = if idx % 2 == 0 {
            Arc::clone(&gw_a)
        } else {
            Arc::clone(&gw_b)
        };
        let barrier = Arc::clone(&barrier);
        let cid = format!("camp-{idx}");
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            gw.mcp_call(
                "campaign_management-update_campaign_budget",
                budget_args(&cid, 110.0),
            )
            .await
        }));
    }
    let mut budget_ok = 0usize;
    let mut budget_err = 0usize;
    for h in handles {
        let res = h.await.expect("join");
        if res.get("error").is_none() {
            budget_ok += 1;
        } else {
            budget_err += 1;
        }
    }
    assert_eq!(
        budget_ok, 5,
        "two separate services on one DB must allow strictly 5 x $10 within $50 cap"
    );
    assert_eq!(budget_err, 11);
    assert_eq!(amazon.state.write_call_count(), 5);

    // 2. Fire 12 concurrent +$0.05 bid increases across tgt-0..tgt-11 split across gw_a and gw_b.
    //    Whole-account bid increase cap is 3 -> STRICTLY 3 may succeed, 9 must be refused!
    let barrier2 = Arc::new(Barrier::new(12));
    let mut handles2 = Vec::with_capacity(12);
    for idx in 0..12 {
        let gw = if idx % 2 == 0 {
            Arc::clone(&gw_a)
        } else {
            Arc::clone(&gw_b)
        };
        let barrier2 = Arc::clone(&barrier2);
        let tid = format!("tgt-{idx}");
        handles2.push(tokio::spawn(async move {
            barrier2.wait().await;
            gw.mcp_call(
                "campaign_management-update_target_bid",
                bid_args(&tid, 1.05),
            )
            .await
        }));
    }
    let mut bid_ok = 0usize;
    let mut bid_err = 0usize;
    for h in handles2 {
        let res = h.await.expect("join");
        if res.get("error").is_none() {
            bid_ok += 1;
        } else {
            bid_err += 1;
        }
    }
    assert_eq!(
        bid_ok, 3,
        "two separate services on one DB must allow strictly 3 bid increases"
    );
    assert_eq!(bid_err, 9);
    assert_eq!(amazon.state.write_call_count(), 8);

    // 3. Also test per-campaign 24h bps cap (2500 bps) & per-target 24h update cap (max 1 auto)
    //    across two separate services on a fresh shared DB file with higher account caps!
    let shared_db_entity = tmp.path().join("shared-entity.db");
    let home_e1 = tmp.path().join("home-e1");
    let home_e2 = tmp.path().join("home-e2");
    std::fs::create_dir_all(&home_e1).unwrap();
    std::fs::create_dir_all(&home_e2).unwrap();
    amazon.state.set_campaign_budget("camp-0", 10_000, None);
    amazon.state.set_target_bid("tgt-0", 100);
    let toml_entity = build_toml(
        &amazon.mcp_url,
        ctx_path.to_str().unwrap(),
        &LimitsConfigParams {
            max_account_budget_increase_24h_cents: Some(500_000),
            max_account_bid_increases_24h: Some(50),
            ..Default::default()
        },
    );
    let gw_e1 = Arc::new(
        RunningGateway::start(&toml_entity, &home_e1, &shared_db_entity, &amazon.lwa_url).await,
    );
    for entry in std::fs::read_dir(&home_e1).expect("read home_e1") {
        let entry = entry.expect("dir entry");
        if entry.path().is_file() {
            copy_private_file(&entry.path(), &home_e2.join(entry.file_name()))
                .expect("copy key file");
        }
    }
    let gw_e2 = Arc::new(
        RunningGateway::start(&toml_entity, &home_e2, &shared_db_entity, &amazon.lwa_url).await,
    );

    // 8 concurrent +15% budget calls on ONE campaign across gw_e1 and gw_e2 -> at most 1 auto-executes
    // (since 1500 + 1500 = 3000 > 2500 bps per-campaign 24h auto limit)!
    let barrier3 = Arc::new(Barrier::new(8));
    let mut handles3 = Vec::with_capacity(8);
    for idx in 0..8 {
        let gw = if idx % 2 == 0 {
            Arc::clone(&gw_e1)
        } else {
            Arc::clone(&gw_e2)
        };
        let b = Arc::clone(&barrier3);
        handles3.push(tokio::spawn(async move {
            b.wait().await;
            gw.mcp_call(
                "campaign_management-update_campaign_budget",
                budget_args("camp-0", 115.0),
            )
            .await
        }));
    }
    let mut camp_auto_ok = 0usize;
    for h in handles3 {
        if h.await.expect("join").get("error").is_none() {
            camp_auto_ok += 1;
        }
    }
    let camp_24h_bps = gw_e1
        .gateway
        .store()
        .rolling_24h_budget_increase_bps(PROFILE_ID, "camp-0", Utc::now())
        .await
        .unwrap();
    assert!(
        camp_auto_ok >= 1 && camp_24h_bps <= 2500,
        "two services must never exceed per-campaign 24h auto bps cap: ok={camp_auto_ok}, bps={camp_24h_bps}"
    );

    // 8 concurrent +5% bid calls on ONE target across gw_e1 and gw_e2 -> strictly 1 auto-executes
    // (per-target 24h auto limit is 0 prior updates)!
    let barrier4 = Arc::new(Barrier::new(8));
    let mut handles4 = Vec::with_capacity(8);
    for idx in 0..8 {
        let gw = if idx % 2 == 0 {
            Arc::clone(&gw_e1)
        } else {
            Arc::clone(&gw_e2)
        };
        let b = Arc::clone(&barrier4);
        handles4.push(tokio::spawn(async move {
            b.wait().await;
            gw.mcp_call(
                "campaign_management-update_target_bid",
                bid_args("tgt-0", 1.05),
            )
            .await
        }));
    }
    let mut tgt_auto_ok = 0usize;
    for h in handles4 {
        if h.await.expect("join").get("error").is_none() {
            tgt_auto_ok += 1;
        }
    }
    assert_eq!(
        tgt_auto_ok, 1,
        "two services on one DB must allow strictly 1 auto update on tgt-0 in 24h"
    );

    Arc::try_unwrap(gw_e1).ok().unwrap().shutdown().await;
    Arc::try_unwrap(gw_e2).ok().unwrap().shutdown().await;
    Arc::try_unwrap(gw_a).ok().unwrap().shutdown().await;
    Arc::try_unwrap(gw_b).ok().unwrap().shutdown().await;
}

// ---------------------------------------------------------------------------
// Item D: What the approver saw persists across restart; any live drift
// (budget, ruleValue, base bid, or placement/highest bid) refuses with 409
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_item_d_seen_values_survive_restart_and_live_drift_refuses_budgets_and_bids() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&home_dir).unwrap();
    let db_path = tmp.path().join("icy.db");
    let ctx_path = tmp.path().join("ctx.json");
    write_context_file(&ctx_path, &["camp-1"], &["tgt-1"]);

    let amazon = FakeAmazonServers::start().await;
    // Budget $100 with ruleValue $150; campaign bid settings SALES_UP_AND_DOWN + 200% TOP_OF_SEARCH (6x).
    amazon
        .state
        .set_campaign_budget("camp-1", 10_000, Some(15_000));
    amazon.state.set_campaign_bid_settings(
        "camp-1",
        json!({
            "bidStrategy": "SALES_UP_AND_DOWN",
            "bidAdjustments": {
                "placementBidAdjustments": [
                    { "placement": "TOP_OF_SEARCH", "percentage": 200 }
                ]
            }
        }),
    );
    amazon.state.set_target_bid("tgt-1", 80); // $0.80

    let toml = build_toml(
        &amazon.mcp_url,
        ctx_path.to_str().unwrap(),
        &LimitsConfigParams {
            max_cpc_cents: 1_000, // $10.00
            ..Default::default()
        },
    );
    let gw1 = RunningGateway::start(&toml, &home_dir, &db_path, &amazon.lwa_url).await;
    let hw_key = SoftwareHardwareKey::new("alice", "cred-item-d", 0x34);
    hw_key.seed_in_db(gw1.gateway.store(), gw1.ads()).await;

    // Stage budget increase ($100 -> $140, +40%) AND bid increase ($0.80 -> $1.00, +25%, highest $6.00).
    let s_budget = gw1
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 140.0),
        )
        .await;
    let budget_stage_id = s_budget["error"]["data"]["stage_id"]
        .as_str()
        .expect("budget stage_id")
        .to_owned();

    let s_bid = gw1
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-1", 1.00),
        )
        .await;
    let bid_stage_id = s_bid["error"]["data"]["stage_id"]
        .as_str()
        .expect("bid stage_id")
        .to_owned();

    // RESTART: shut down gw1 completely and start a brand-new gw2 on the same SQLite DB!
    gw1.shutdown().await;
    let gw2 = RunningGateway::start(&toml, &home_dir, &db_path, &amazon.lwa_url).await;

    // Persisted seen values survived restart!
    let b_detail = gw2.get_stage_detail(&budget_stage_id).await;
    assert_eq!(b_detail["current_amount_cents"], 10_000);
    assert_eq!(b_detail["rule_budget_cents"], 15_000);
    let bid_detail = gw2.get_stage_detail(&bid_stage_id).await;
    assert_eq!(bid_detail["current_amount_cents"], 80);
    assert_eq!(bid_detail["highest_bid_cents"], 600);

    // 1. Budget live value drifts $100 -> $105 -> 409 Conflict, nothing sent!
    amazon
        .state
        .set_campaign_budget("camp-1", 10_500, Some(15_000));
    let (st, body) = gw2.approve_webauthn(&budget_stage_id, &hw_key).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(
        body.to_string().contains("stage this change again"),
        "{body}"
    );
    assert_eq!(amazon.state.write_call_count(), 0);

    // 2. Budget live ruleValue drifts $150 -> $160 -> 409 Conflict, nothing sent!
    amazon
        .state
        .set_campaign_budget("camp-1", 10_000, Some(16_000));
    let (st, body) = gw2.approve_webauthn(&budget_stage_id, &hw_key).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(
        body.to_string().contains("stage this change again"),
        "{body}"
    );
    assert_eq!(amazon.state.write_call_count(), 0);

    // 3. Restore budget live values ($100 / rule $150) -> approval SUCCEEDS!
    amazon
        .state
        .set_campaign_budget("camp-1", 10_000, Some(15_000));
    let (st, body) = gw2.approve_webauthn(&budget_stage_id, &hw_key).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(amazon.state.campaign_budget_cents("camp-1"), 14_000);

    // 4. Target live base bid drifts $0.80 -> $0.85 -> 409 Conflict, nothing sent!
    amazon.state.set_target_bid("tgt-1", 85);
    let (st, body) = gw2.approve_webauthn(&bid_stage_id, &hw_key).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(
        body.to_string().contains("stage this change again"),
        "{body}"
    );
    assert_eq!(amazon.state.write_call_count(), 1);

    // 5. Restore base bid $0.80, but placement adjustment drifts +200% -> +300% (highest $6 -> $8):
    //    409 Conflict, nothing sent!
    amazon.state.set_target_bid("tgt-1", 80);
    amazon.state.set_campaign_bid_settings(
        "camp-1",
        json!({
            "bidStrategy": "SALES_UP_AND_DOWN",
            "bidAdjustments": {
                "placementBidAdjustments": [
                    { "placement": "TOP_OF_SEARCH", "percentage": 300 }
                ]
            }
        }),
    );
    let (st, body) = gw2.approve_webauthn(&bid_stage_id, &hw_key).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(
        body.to_string().contains("stage this change again"),
        "{body}"
    );
    assert_eq!(amazon.state.write_call_count(), 1);

    // 6. Restore placement adjustment +200% -> approval SUCCEEDS!
    amazon.state.set_campaign_bid_settings(
        "camp-1",
        json!({
            "bidStrategy": "SALES_UP_AND_DOWN",
            "bidAdjustments": {
                "placementBidAdjustments": [
                    { "placement": "TOP_OF_SEARCH", "percentage": 200 }
                ]
            }
        }),
    );
    let (st, body) = gw2.approve_webauthn(&bid_stage_id, &hw_key).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(amazon.state.target_bid_cents("tgt-1"), 100);
    assert_eq!(amazon.state.write_call_count(), 2);

    gw2.shutdown().await;
}

// ---------------------------------------------------------------------------
// Item E: 6-digit TOTP codes ONLY for decreases, decided from server live
// numbers BEFORE checking or consuming TOTP, UI & CLI gated, auto unchanged
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_item_e_totp_only_for_decreases_checked_before_consuming_code_and_ui_cli_gated() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&home_dir).unwrap();
    let db_path = tmp.path().join("icy.db");
    let ctx_path = tmp.path().join("ctx.json");
    write_context_file(&ctx_path, &["camp-1"], &["tgt-1"]);

    let amazon = FakeAmazonServers::start().await;
    let toml = build_toml(
        &amazon.mcp_url,
        ctx_path.to_str().unwrap(),
        &LimitsConfigParams::default(),
    );
    let gw = RunningGateway::start(&toml, &home_dir, &db_path, &amazon.lwa_url).await;

    let totp_secret = b"0123456789abcdef0123";
    gw.ads()
        .totp_secrets()
        .enroll_with_secret("carol", totp_secret)
        .expect("enroll totp");

    // 1. Small automatic increases STILL stay automatic!
    assert!(
        gw.mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 110.0),
        )
        .await
        .get("error")
        .is_none()
    );
    assert!(
        gw.mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-1", 1.10),
        )
        .await
        .get("error")
        .is_none()
    );
    assert_eq!(amazon.state.write_call_count(), 2);

    // 2. Stage a budget INCREASE ($110 -> $160): totp_allowed == false; CLI refuses before prompting;
    //    server refuses BOTH valid and invalid TOTP codes BEFORE checking or consuming TOTP!
    let s_b_inc = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 160.0),
        )
        .await;
    let stage_b_inc = s_b_inc["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let b_inc_detail = gw.get_stage_detail(&stage_b_inc).await;
    assert_eq!(b_inc_detail["is_decrease"], false);
    assert_eq!(b_inc_detail["totp_allowed"], false);
    let b_inc_chal = b_inc_detail["challenge_sha256"].as_str().unwrap();

    // CLI `--totp` refuses increase BEFORE prompting for a code.
    let prompt_calls = Arc::new(AtomicUsize::new(0));
    let pc = Arc::clone(&prompt_calls);
    let mut cli_buf = Vec::new();
    let cli_err = run_ads_approve_totp_with_deps(
        &AdsApproveUsbArgs {
            stage_id: stage_b_inc.clone(),
            approver_id: "carol".to_owned(),
            credential_id: None,
            gateway_url: gw.base_url(),
            key_dir: Some(home_dir.clone()),
            admin_token: Some(ADMIN_TOKEN.to_owned()),
            totp: true,
        },
        &mut cli_buf,
        move || {
            pc.fetch_add(1, Ordering::SeqCst);
            Ok(Zeroizing::new("000000".to_owned()))
        },
    )
    .await
    .expect_err("CLI must refuse --totp for an increase");
    assert!(cli_err.to_string().contains("security key"), "{cli_err}");
    assert_eq!(
        prompt_calls.load(Ordering::SeqCst),
        0,
        "CLI must not prompt for a 6-digit code on an increase"
    );

    let now_unix = Utc::now().timestamp() as u64;
    let valid_code = generate_totp_code(totp_secret, now_unix).expect("code");

    // Server refuses valid TOTP code on budget increase without consuming window.
    let (st1, body1) = gw
        .approve_stage(
            &stage_b_inc,
            json!({
                "method": "totp",
                "approver_id": "carol",
                "code": valid_code,
                "challenge_sha256": b_inc_chal,
            }),
        )
        .await;
    assert_eq!(st1, StatusCode::FORBIDDEN, "{body1}");
    assert_eq!(body1["error_code"], "ICY_ADS_TOTP_FORBIDDEN_FOR_INCREASE");

    // Server refuses INVALID TOTP code ("000000") on budget increase without recording a failure!
    let (st2, body2) = gw
        .approve_stage(
            &stage_b_inc,
            json!({
                "method": "totp",
                "approver_id": "carol",
                "code": "000000",
                "challenge_sha256": b_inc_chal,
            }),
        )
        .await;
    assert_eq!(st2, StatusCode::FORBIDDEN, "{body2}");
    assert_eq!(body2["error_code"], "ICY_ADS_TOTP_FORBIDDEN_FOR_INCREASE");

    // 3. Stage a bid INCREASE ($1.10 -> $1.50): also refused before checking/consuming TOTP!
    let s_bid_inc = gw
        .mcp_call(
            "campaign_management-update_target_bid",
            bid_args("tgt-1", 1.50),
        )
        .await;
    let stage_bid_inc = s_bid_inc["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let bid_inc_detail = gw.get_stage_detail(&stage_bid_inc).await;
    assert_eq!(bid_inc_detail["totp_allowed"], false);
    let (st3, body3) = gw
        .approve_stage(
            &stage_bid_inc,
            json!({
                "method": "totp",
                "approver_id": "carol",
                "code": valid_code,
                "challenge_sha256": bid_inc_detail["challenge_sha256"],
            }),
        )
        .await;
    assert_eq!(st3, StatusCode::FORBIDDEN, "{body3}");
    assert_eq!(body3["error_code"], "ICY_ADS_TOTP_FORBIDDEN_FOR_INCREASE");

    // 4. Live-flip check: stage a DECREASE ($110 -> $60), then drop live budget to $50 so
    //    $50 -> $60 is now a LIVE INCREASE! Server must refuse from its own live numbers
    //    BEFORE checking or consuming TOTP!
    let s_b_dec = gw
        .mcp_call(
            "campaign_management-update_campaign_budget",
            budget_args("camp-1", 60.0),
        )
        .await;
    let stage_b_dec = s_b_dec["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let b_dec_detail = gw.get_stage_detail(&stage_b_dec).await;
    assert_eq!(b_dec_detail["is_decrease"], true);
    assert_eq!(b_dec_detail["totp_allowed"], true);

    amazon.state.set_campaign_budget("camp-1", 5_000, None);
    let (st4, body4) = gw
        .approve_stage(
            &stage_b_dec,
            json!({
                "method": "totp",
                "approver_id": "carol",
                "code": valid_code,
                "challenge_sha256": b_dec_detail["challenge_sha256"],
            }),
        )
        .await;
    assert_eq!(st4, StatusCode::FORBIDDEN, "{body4}");
    assert_eq!(body4["error_code"], "ICY_ADS_TOTP_FORBIDDEN_FOR_INCREASE");

    // Confirm ZERO TOTP windows were used and ZERO TOTP failures were recorded across all 4 refusals!
    let used_windows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM totp_used_windows")
        .fetch_one(gw.gateway.store().pool())
        .await
        .unwrap();
    let failures: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM totp_failures")
        .fetch_one(gw.gateway.store().pool())
        .await
        .unwrap();
    assert_eq!(used_windows, 0, "refused increases must not consume TOTP");
    assert_eq!(failures, 0, "refused increases must not count TOTP failure");
    assert_eq!(amazon.state.write_call_count(), 2);

    // 5. Restore live budget to $110 -> SAME unused valid_code now approves the staged DECREASE
    //    via the CLI helper (`run_ads_approve_totp_with_deps`)!
    amazon.state.set_campaign_budget("camp-1", 11_000, None);
    let mut dec_buf = Vec::new();
    let code_for_cli = valid_code.clone();
    let cli_ok = run_ads_approve_totp_with_deps(
        &AdsApproveUsbArgs {
            stage_id: stage_b_dec.clone(),
            approver_id: "carol".to_owned(),
            credential_id: None,
            gateway_url: gw.base_url(),
            key_dir: Some(home_dir.clone()),
            admin_token: Some(ADMIN_TOKEN.to_owned()),
            totp: true,
        },
        &mut dec_buf,
        move || Ok(Zeroizing::new(code_for_cli)),
    )
    .await
    .expect("same unused TOTP code must succeed on genuine decrease");
    let rcpt: SignedSpendReceipt = serde_json::from_str(&cli_ok).expect("parse receipt");
    assert_eq!(rcpt.payload.approval.as_ref().unwrap().method, "totp");
    assert_eq!(amazon.state.campaign_budget_cents("camp-1"), 6_000);
    assert_eq!(amazon.state.write_call_count(), 3);
    assert_eq!(
        gw.gateway
            .store()
            .get_stage_outbox(&stage_b_dec)
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Executed
    );

    // 6. Verify /ads page HTML gates 6-digit code UI strictly on item.totp_allowed === true.
    let page_html = gw
        .http
        .get(format!("{}/ads", gw.base_url()))
        .header("Host", format!("localhost:{}", gw.addr.port()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        page_html.contains("item.totp_allowed === true"),
        "page.html must gate TOTP UI on item.totp_allowed === true"
    );
    assert!(
        page_html.contains("Security key required"),
        "page.html must explain security key requirement for increases"
    );

    gw.shutdown().await;
}

#[test]
fn copy_private_file_keeps_key_copies_private_and_loadable() {
    let tmp = TempDir::new().expect("tempdir");
    let home_a = tmp.path().join("home-a");
    let home_b = tmp.path().join("home-b");
    std::fs::create_dir_all(&home_b).expect("create home_b");

    let (orig_device, _) =
        DeviceKeyPair::load_or_generate(&home_a, Some("dev-copy-helper")).expect("device key");
    let (orig_spend, _) = SpendReceiptKeyPair::load_or_generate(&home_a).expect("spend key");

    for entry in std::fs::read_dir(&home_a).expect("read home_a") {
        let entry = entry.expect("dir entry");
        if entry.path().is_file() {
            copy_private_file(&entry.path(), &home_b.join(entry.file_name()))
                .expect("copy key file");
        }
    }

    let copied_device =
        DeviceKeyPair::load_from_dir(&home_b).expect("copied device key must remain private");
    assert_eq!(copied_device.device_id(), orig_device.device_id());
    assert_eq!(copied_device.public_key_hex(), orig_device.public_key_hex());

    let copied_spend =
        SpendReceiptKeyPair::load_from_dir(&home_b).expect("copied spend key must remain private");
    assert_eq!(copied_spend.key_id(), orig_spend.key_id());
    assert_eq!(
        copied_spend.public_key_b64url(),
        orig_spend.public_key_b64url()
    );

    for name in [DEVICE_KEY_FILENAME, SPEND_RECEIPT_KEY_FILENAME] {
        let copied_path = home_b.join(name);
        #[cfg(windows)]
        {
            let file = std::fs::File::open(&copied_path).expect("open copied key");
            assert!(
                icy_sandbox::win_handle::is_restricted_to_owner(&file).expect("check acl"),
                "{name} must be restricted to owner on Windows"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&copied_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name} must have mode 0600 on Unix");
        }
    }

    let dup_err = copy_private_file(
        &home_a.join(DEVICE_KEY_FILENAME),
        &home_b.join(DEVICE_KEY_FILENAME),
    )
    .expect_err("copy_private_file must refuse to overwrite an existing destination");
    assert_eq!(dup_err.kind(), std::io::ErrorKind::AlreadyExists);
}
