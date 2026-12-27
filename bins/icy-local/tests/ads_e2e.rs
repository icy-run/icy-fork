#![forbid(unsafe_code)]

//! Full end-to-end integration tests for the Amazon Ads MCP guardrail.
//!
//! Runs the real `icy-local` HTTP gateway (`Gateway::start` + `serve_on_listener` + `icy` signed
//! audit receipts) against a local loopback fake Amazon Ads MCP server and fake Login with Amazon
//! (LwA) OAuth2 server, exercising every scenario required by the specification:
//! - Automatic campaign budget and target bid changes
//! - Staged changes approved via TOTP, browser WebAuthn hardware key, and USB CTAP2 proof format
//! - Concurrent duplicate approvals sending exactly one upstream call
//! - Replayed TOTP codes and FIDO2 nonces sending zero calls
//! - Expired and rejected stages
//! - Freeze between staging and approval (plus password unfreeze refusal & hardware FIDO2 unfreeze)
//! - Retail stock drop between staging and approval
//! - Live budget change between staging and approval
//! - Amazon timeout classified as UNKNOWN (with receipt + ledger count, never resent)
//! - Crash mid-flight between sending and writing recovered to UNKNOWN on restart
//! - Two concurrent changes racing for the 24-hour budget increase limit
//! - Every unlisted write tool and campaign delete denied fail-closed
//! - Wrong advertiserAccountId in request arguments denied
//! - Absent `[amazon_ads]` config leaving icy behavior unchanged and Ads routes 404
//! - `icy audit verify` passing and containing every sent automatic and approved call
//! - Exported NDJSON receipt packets passing `icy ads verify-receipts` offline (with and without
//!   `--approver-keys` and `--expect-head`)

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use clap::Parser as _;
use icy_config::{ReceiptsConfig, SlackConfig, compile_and_verify};
use icy_guard::fido2::{AUTH_DATA_FLAG_UP, AUTH_DATA_FLAG_UV, HardwareFido2Verifier};
use icy_guard::packet::format_receipts_ndjson;
use icy_guard::spend_receipt::receipt_from_row;
use icy_guard::{
    AttemptStatus, ERROR_CODE_ADS_ACTION_STAGED, FIDO2_RP_ID, Fido2CredentialRecord,
    MutationAttemptRow, NoncePurpose, PolicyTier, SignedSpendReceipt, StageOutboxRow,
    StageSeenValues, StageStatus, canonical_jcs_sha256, compute_stage_challenge_sha256,
    compute_unfreeze_signing_digest, sha256_32,
};
use icy_local::ads::changes::{GovernanceProposalPayload, compute_proposal_jcs_and_hash};
use icy_local::ads::cli::{
    OutsideChangesArgs, VerifyReceiptsArgs, run_outside_changes, verify_receipts_report,
    verify_receipts_with_copy_heads,
};
use icy_local::ads::token::{LwaTokenManager, MapEnvLookup};
use icy_local::ads::totp::generate_totp_code;
use icy_local::ads::usb::{
    AdsApproveUsbArgs, IssuedAdsNonceResponse, UsbCtap2Assertion, UsbFido2Signer,
    run_ads_approve_usb_with_deps,
};
use icy_local::ads::{AdsGatewayOptions, AdsService, OutsideChangesReport};
use icy_local::doctor::{CheckStatus, DoctorOptions, run_doctor_audit};
use icy_local::ingress::sha256_token_hex;
use icy_local::receipts::{GitHubCopy, spend_receipt_profile_hash, verify_log_with_spend_copy};
use icy_local::slack::SlackChannel;
use icy_local::{
    Cli, DeviceKeyPair, FreezeLatch, Gateway, GatewayOptions, LocalError, ServerConfig,
    execute_cli, serve_on_listener,
};
use icy_store_sqlite::SqliteStore;
use icy_types::FreezeScope;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Sig, SigningKey as P256SigningKey};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use uuid::Uuid;
use zeroize::Zeroizing;

const PROFILE_ID: &str = "1234567890";
const ADVERTISER_ACCOUNT_ID: &str = "amzn1.ads-account.g.acme";
const ALLOWED_PORTFOLIO_ID: &str = "port-core";
const CLIENT_ID_SENTINEL: &str = "amzn1-e2e-client-id-sentinel";
const CLIENT_SECRET_SENTINEL: &str = "e2e-client-secret-sentinel";
const REFRESH_TOKEN_SENTINEL: &str = "Atzr-e2e-refresh-token-sentinel";
const ACCESS_TOKEN_SENTINEL: &str = "Atza-e2e-access-token-sentinel";
const ADMIN_TOKEN: &str = "e2e-admin-secret-token";
const BOT_TOKEN: &str = "e2e-ppc-bot-agent-token";
const OTHER_BOT_TOKEN: &str = "e2e-other-bot-agent-token";
const TEST_AAGUID: &str = "2fc0579f-8113-47ea-b116-bb5a8db9202a";

// ---------------------------------------------------------------------------
// Fake Login with Amazon + Fake Amazon Ads MCP server
// ---------------------------------------------------------------------------

struct FakeAmazonState {
    /// Live campaign daily budgets in exact integer cents (`campaignId -> (portfolio_id, cents)`).
    campaigns: Mutex<BTreeMap<String, (Option<String>, i64)>>,
    /// Optional active `monetaryBudget.ruleValue` per campaign in cents.
    campaign_rule_values: Mutex<BTreeMap<String, i64>>,
    /// Optional custom `optimizations.bidSettings` JSON per campaign (defaults to MANUAL).
    campaign_bid_settings: Mutex<BTreeMap<String, Value>>,
    /// Ad groups (`adGroupId -> (campaignId, defaultBidCents)`).
    ad_groups: Mutex<BTreeMap<String, (String, i64)>>,
    /// Live target bids in exact integer cents (`targetId -> (campaign_id, cents)`).
    targets: Mutex<BTreeMap<String, (String, i64)>>,
    /// Recorded write calls (`(tool_name, args)`).
    write_calls: Mutex<Vec<(String, Value)>>,
    /// Delay injected on write calls (for concurrency / timeout tests).
    write_delay: Mutex<Duration>,
    /// Counter for synthetic `x-amzn-requestid` headers.
    req_counter: AtomicU64,
    /// Number of observed requests that passed all 4 Amazon Ads headers.
    verified_header_hits: AtomicUsize,
}

impl FakeAmazonState {
    fn new() -> Self {
        let mut campaigns = BTreeMap::new();
        campaigns.insert(
            "camp-1".to_owned(),
            (Some(ALLOWED_PORTFOLIO_ID.to_owned()), 10_000), // $100.00
        );
        let mut ad_groups = BTreeMap::new();
        ad_groups.insert("ag-1".to_owned(), ("camp-1".to_owned(), 100));
        let mut targets = BTreeMap::new();
        targets.insert("tgt-1".to_owned(), ("camp-1".to_owned(), 100)); // $1.00

        Self {
            campaigns: Mutex::new(campaigns),
            campaign_rule_values: Mutex::new(BTreeMap::new()),
            campaign_bid_settings: Mutex::new(BTreeMap::new()),
            ad_groups: Mutex::new(ad_groups),
            targets: Mutex::new(targets),
            write_calls: Mutex::new(Vec::new()),
            write_delay: Mutex::new(Duration::ZERO),
            req_counter: AtomicU64::new(1),
            verified_header_hits: AtomicUsize::new(0),
        }
    }

    fn set_campaign_budget_cents(&self, campaign_id: &str, cents: i64) {
        let mut guard = self.campaigns.lock().unwrap();
        let entry = guard
            .entry(campaign_id.to_owned())
            .or_insert_with(|| (Some(ALLOWED_PORTFOLIO_ID.to_owned()), cents));
        entry.1 = cents;
    }

    fn set_campaign_rule_value_cents(&self, campaign_id: &str, rule_cents: Option<i64>) {
        let mut guard = self.campaign_rule_values.lock().unwrap();
        match rule_cents {
            Some(v) => {
                guard.insert(campaign_id.to_owned(), v);
            }
            None => {
                guard.remove(campaign_id);
            }
        }
    }

    fn set_campaign_bid_settings(&self, campaign_id: &str, settings: Value) {
        self.campaign_bid_settings
            .lock()
            .unwrap()
            .insert(campaign_id.to_owned(), settings);
    }

    fn set_target_bid_cents(&self, target_id: &str, cents: i64) {
        let mut guard = self.targets.lock().unwrap();
        let entry = guard
            .entry(target_id.to_owned())
            .or_insert_with(|| ("camp-1".to_owned(), cents));
        entry.1 = cents;
    }

    fn campaign_budget_cents(&self, campaign_id: &str) -> i64 {
        self.campaigns.lock().unwrap()[campaign_id].1
    }

    fn target_bid_cents(&self, target_id: &str) -> i64 {
        self.targets.lock().unwrap()[target_id].1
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
    let s = format!("{major}.{minor:02}");
    serde_json::from_str(&s).expect("valid JSON decimal")
}

fn decimal_value_to_cents(val: &Value) -> i64 {
    let raw = val.as_number().expect("number").to_string();
    let dec = rust_decimal::Decimal::from_str_exact(&raw).expect("decimal");
    let scaled = dec * rust_decimal::Decimal::from(100);
    i64::try_from(scaled.trunc()).expect("cents i64")
}

async fn handle_fake_amazon_mcp(
    State(state): State<Arc<FakeAmazonState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Verify all four required Amazon Ads headers on every request.
    let auth_ok = headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {ACCESS_TOKEN_SENTINEL}"));
    let client_id_ok = headers
        .get("amazon-ads-clientid")
        .and_then(|v| v.to_str().ok())
        == Some(CLIENT_ID_SENTINEL);
    let mode_ok = headers
        .get("amazon-ads-ai-account-selection-mode")
        .and_then(|v| v.to_str().ok())
        == Some("FIXED");
    let scope_ok = headers
        .get("amazon-advertising-api-scope")
        .and_then(|v| v.to_str().ok())
        == Some(PROFILE_ID);

    if !(auth_ok && client_id_ok && mode_ok && scope_ok) {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "missing or invalid Amazon Ads headers" })),
        )
            .into_response();
    }
    state.verified_header_hits.fetch_add(1, Ordering::SeqCst);

    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned().unwrap_or(json!(1));

    let req_num = state.req_counter.fetch_add(1, Ordering::SeqCst);
    let amz_req_id = format!("amz-e2e-req-{req_num:04}");

    let reply_body = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "fake-amazon-ads-mcp", "version": "1.0" }
            }
        }),
        "notifications/initialized" => {
            return StatusCode::ACCEPTED.into_response();
        }
        "tools/list" => {
            let tool_names = [
                "campaign_management-query_campaign",
                "campaign_management-query_ad_group",
                "campaign_management-query_target",
                "campaign_management-update_campaign_budget",
                "campaign_management-update_target_bid",
                "campaign_management-delete_campaign",
                "campaign_management-update_campaign",
                "update_campaign",
                "update_target",
                "update_ad_group",
                "create_campaign",
                "update_campaign_state",
                "invoke_tool",
            ];
            let tools: Vec<Value> = tool_names
                .iter()
                .map(|name| {
                    let schema = if *name == "campaign_management-query_campaign" {
                        json!({
                            "type": "object",
                            "required": ["body"],
                            "properties": {
                                "body": {
                                    "type": "object",
                                    "required": ["accessRequestedAccount", "adProductFilter", "campaignIdFilter"],
                                    "properties": {
                                        "accessRequestedAccount": {
                                            "type": "object",
                                            "required": ["advertiserAccountId"],
                                            "properties": {
                                                "advertiserAccountId": { "type": "string" }
                                            }
                                        },
                                        "adProductFilter": {
                                            "type": "object",
                                            "required": ["include"],
                                            "properties": {
                                                "include": { "type": "array", "items": { "type": "string" } }
                                            }
                                        },
                                        "campaignIdFilter": {
                                            "type": "object",
                                            "required": ["include"],
                                            "properties": {
                                                "include": { "type": "array", "items": { "type": "string" } }
                                            }
                                        }
                                    }
                                }
                            }
                        })
                    } else {
                        json!({
                            "type": "object",
                            "required": ["body"],
                            "properties": { "body": { "type": "object" } }
                        })
                    };
                    json!({
                        "name": name,
                        "description": format!("Fake Amazon Ads tool {name}"),
                        "inputSchema": schema
                    })
                })
                .collect();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tools }
            })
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
                    let filter_id = args
                        .pointer("/body/campaignIdFilter/include/0")
                        .and_then(Value::as_str);
                    let campaigns_map = state.campaigns.lock().unwrap().clone();
                    let rule_map = state.campaign_rule_values.lock().unwrap().clone();
                    let bid_map = state.campaign_bid_settings.lock().unwrap().clone();
                    let build_camp = |cid: &str, portfolio: Option<String>, cents: i64| {
                        let mut monetary = json!({ "value": format_cents_decimal(cents) });
                        if let Some(rule_cents) = rule_map.get(cid) {
                            monetary["ruleValue"] = format_cents_decimal(*rule_cents);
                        }
                        let bid_settings = bid_map.get(cid).cloned().unwrap_or_else(|| {
                            json!({
                                "bidStrategy": "MANUAL",
                                "bidAdjustments": {}
                            })
                        });
                        let mut obj = json!({
                            "campaignId": cid,
                            "state": "ENABLED",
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
                                "bidSettings": bid_settings
                            }
                        });
                        if let Some(pid) = portfolio {
                            obj["portfolioId"] = json!(pid);
                        }
                        obj
                    };
                    let campaigns: Vec<Value> = match filter_id {
                        Some(cid) => campaigns_map
                            .get(cid)
                            .cloned()
                            .map(|(p, c)| vec![build_camp(cid, p, c)])
                            .unwrap_or_default(),
                        None => campaigns_map
                            .into_iter()
                            .map(|(cid, (p, c))| build_camp(&cid, p, c))
                            .collect(),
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
                    let filter_id = args
                        .pointer("/body/adGroupIdFilter/include/0")
                        .and_then(Value::as_str);
                    let ag_map = state.ad_groups.lock().unwrap().clone();
                    let ad_groups: Vec<Value> = match filter_id {
                        Some(agid) => ag_map
                            .get(agid)
                            .cloned()
                            .map(|(camp_id, def_bid)| {
                                vec![json!({
                                    "adGroupId": agid,
                                    "campaignId": camp_id,
                                    "state": "ENABLED",
                                    "bid": { "defaultBid": format_cents_decimal(def_bid) }
                                })]
                            })
                            .unwrap_or_default(),
                        None => ag_map
                            .into_iter()
                            .map(|(agid, (camp_id, def_bid))| {
                                json!({
                                    "adGroupId": agid,
                                    "campaignId": camp_id,
                                    "state": "ENABLED",
                                    "bid": { "defaultBid": format_cents_decimal(def_bid) }
                                })
                            })
                            .collect(),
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
                    let filter_id = args
                        .pointer("/body/targetIdFilter/include/0")
                        .and_then(Value::as_str);
                    let target_map = state.targets.lock().unwrap().clone();
                    let targets: Vec<Value> = match filter_id {
                        Some(tid) => target_map
                            .get(tid)
                            .cloned()
                            .map(|(camp_id, cents)| {
                                vec![json!({
                                    "targetId": tid,
                                    "campaignId": camp_id,
                                    "state": "ENABLED",
                                    "bid": { "bid": format_cents_decimal(cents) }
                                })]
                            })
                            .unwrap_or_default(),
                        None => target_map
                            .into_iter()
                            .map(|(tid, (camp_id, cents))| {
                                json!({
                                    "targetId": tid,
                                    "campaignId": camp_id,
                                    "state": "ENABLED",
                                    "bid": { "bid": format_cents_decimal(cents) }
                                })
                            })
                            .collect(),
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
                        state.set_campaign_budget_cents(cid, new_cents);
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
                        if let Some(entry) = state.targets.lock().unwrap().get_mut(tid) {
                            entry.1 = new_cents;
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
                other => {
                    state
                        .write_calls
                        .lock()
                        .unwrap()
                        .push((other.to_owned(), args.clone()));
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "{\"ok\":true}" }]
                        }
                    })
                }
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
        HeaderValue::from_static("fake-amazon-session-01"),
    );
    resp
}

async fn spawn_router(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

// ---------------------------------------------------------------------------
// Software FIDO2 hardware key (supports both WebAuthn and USB CTAP2 formats)
// ---------------------------------------------------------------------------

struct SoftwareHardwareKey {
    approver_id: String,
    cred_id_raw: Vec<u8>,
    cred_id_b64url: String,
    signing_key: P256SigningKey,
    pubkey_sec1_hex: String,
    counter: AtomicU64,
}

impl SoftwareHardwareKey {
    fn new(approver_id: &str, cred_label: &str, key_seed: u8) -> Self {
        let signing_key = P256SigningKey::from_slice(&[key_seed; 32]).expect("valid P-256 key");
        let pubkey_sec1 = signing_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let cred_id_raw = cred_label.as_bytes().to_vec();
        Self {
            approver_id: approver_id.to_owned(),
            cred_id_b64url: URL_SAFE_NO_PAD.encode(&cred_id_raw),
            cred_id_raw,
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
            .expect("seed sealed fido2 credential");
    }

    fn next_auth_data(&self, rp_id: &str) -> Vec<u8> {
        let next = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&sha256_32(rp_id.as_bytes()));
        auth_data.push(AUTH_DATA_FLAG_UP | AUTH_DATA_FLAG_UV);
        auth_data.extend_from_slice(&(next as u32).to_be_bytes());
        auth_data
    }

    fn sign_raw(&self, auth_data: &[u8], client_data_hash_32: &[u8; 32]) -> Vec<u8> {
        let mut payload = Vec::with_capacity(auth_data.len() + 32);
        payload.extend_from_slice(auth_data);
        payload.extend_from_slice(client_data_hash_32);
        let sig: P256Sig = self.signing_key.sign(&payload);
        sig.to_der().as_bytes().to_vec()
    }

    fn sign_webauthn(&self, origin: &str, challenge_b64url: &str, nonce_b64url: &str) -> Value {
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge_b64url}","origin":"{origin}","crossOrigin":false}}"#
        );
        let client_data_hash = sha256_32(client_data_json.as_bytes());
        let auth_data = self.next_auth_data(FIDO2_RP_ID);
        let sig_der = self.sign_raw(&auth_data, &client_data_hash);

        json!({
            "method": "webauthn",
            "credential_id_b64url": self.cred_id_b64url,
            "authenticator_data_b64url": URL_SAFE_NO_PAD.encode(&auth_data),
            "client_data_json_b64url": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
            "signature_b64url": URL_SAFE_NO_PAD.encode(&sig_der),
            "nonce_b64url": nonce_b64url,
        })
    }

    fn sign_ctap2_digest(&self, digest_32: &[u8; 32]) -> (String, String) {
        let auth_data = self.next_auth_data(FIDO2_RP_ID);
        let sig_der = self.sign_raw(&auth_data, digest_32);
        (
            URL_SAFE_NO_PAD.encode(&auth_data),
            URL_SAFE_NO_PAD.encode(&sig_der),
        )
    }
}

impl UsbFido2Signer for SoftwareHardwareKey {
    fn get_assertion(
        &self,
        rp_id: &str,
        preimage: &[u8],
        _credential_id: Option<&[u8]>,
        _pin: Option<&str>,
    ) -> icy_local::LocalResult<UsbCtap2Assertion> {
        let digest = sha256_32(preimage);
        let auth_data = self.next_auth_data(rp_id);
        let signature = self.sign_raw(&auth_data, &digest);
        Ok(UsbCtap2Assertion {
            credential_id: self.cred_id_raw.clone(),
            auth_data,
            signature,
        })
    }
}

// ---------------------------------------------------------------------------
// E2E Test Harness
// ---------------------------------------------------------------------------

struct E2eHarness {
    _tmp: TempDir,
    home_dir: PathBuf,
    db_path: PathBuf,
    config_path: PathBuf,
    context_path: PathBuf,
    amazon: FakeAmazonServers,
    gateway_addr: SocketAddr,
    gateway: Arc<Gateway>,
    http: reqwest::Client,
    shutdown_tx: Option<oneshot::Sender<()>>,
    _server_task: tokio::task::JoinHandle<()>,
}

impl E2eHarness {
    async fn start(upstream_timeout: Duration, stage_ttl_secs: u64) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("icy-home");
        std::fs::create_dir_all(&home_dir).expect("home_dir");
        let db_path = tmp.path().join("icy.db");
        let config_path = tmp.path().join("icy.toml");
        let context_path = tmp.path().join("ads-context.json");

        let amazon = FakeAmazonServers::start().await;
        write_context_file(&context_path, 30, true, 40);

        let toml_str = build_ads_toml(
            &amazon.mcp_url,
            context_path.to_str().expect("utf8 path"),
            stage_ttl_secs,
        );
        std::fs::write(&config_path, &toml_str).expect("write icy.toml");

        let (gateway_addr, gateway, shutdown_tx, server_task) = start_gateway_server(
            &toml_str,
            &home_dir,
            &db_path,
            &amazon.lwa_url,
            upstream_timeout,
        )
        .await;

        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .expect("http client");

        Self {
            _tmp: tmp,
            home_dir,
            db_path,
            config_path,
            context_path,
            amazon,
            gateway_addr,
            gateway,
            http,
            shutdown_tx: Some(shutdown_tx),
            _server_task: server_task,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.gateway_addr)
    }

    fn localhost_origin(&self) -> String {
        format!("http://localhost:{}", self.gateway_addr.port())
    }

    fn ads(&self) -> &Arc<AdsService> {
        self.gateway.ads_service().expect("ads enabled")
    }

    async fn mcp_call(&self, agent_token: &str, tool: &str, args: Value) -> Value {
        let resp = self
            .http
            .post(format!("{}/mcp", self.base_url()))
            .header("Authorization", format!("Bearer {agent_token}"))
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
            .expect("mcp request");
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json::<Value>().await.expect("mcp json")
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
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "nonce issuance failed: {}",
            resp.text().await.unwrap_or_default()
        );
        resp.json::<IssuedAdsNonceResponse>()
            .await
            .expect("nonce json")
    }

    async fn approve_stage_raw(&self, stage_id: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .http
            .post(format!(
                "{}/v1/ads/stages/{stage_id}/approve",
                self.base_url()
            ))
            .json(&body)
            .send()
            .await
            .expect("approve post");
        let status = resp.status();
        let val = resp.json::<Value>().await.expect("approve json");
        (status, val)
    }

    async fn shutdown(mut self) -> TempDir {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self._server_task.await;
        self._tmp
    }
}

async fn start_gateway_server(
    toml_str: &str,
    home_dir: &std::path::Path,
    db_path: &std::path::Path,
    lwa_url: &str,
    upstream_timeout: Duration,
) -> (
    SocketAddr,
    Arc<Gateway>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let bundle = compile_and_verify(toml_str, None)
        .await
        .expect("compile config");
    let ads_cfg = bundle.config.amazon_ads.clone().expect("amazon_ads config");

    let (device_keypair, _) =
        DeviceKeyPair::load_or_generate(home_dir, Some("dev-ads-e2e")).expect("device key");
    let freeze_latch = Arc::new(
        FreezeLatch::with_state_file(home_dir.join("freeze-state.json")).expect("freeze latch"),
    );
    let raw_store = SqliteStore::open(db_path).await.expect("open sqlite");

    // Start icy's own signed receipt chain (just like `icy up`).
    let store = raw_store
        .with_receipts(
            icy_receipt::ReceiptSigner::new(device_keypair.signing_key().clone()),
            false,
        )
        .await
        .expect("enable icy signed receipts");

    let env_lookup = Arc::new(MapEnvLookup::from_pairs([
        ("AMZ_ACME_CLIENT_ID", CLIENT_ID_SENTINEL),
        ("AMZ_ACME_CLIENT_SECRET", CLIENT_SECRET_SENTINEL),
        ("AMZ_ACME_REFRESH_TOKEN", REFRESH_TOKEN_SENTINEL),
    ]));
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(&ads_cfg, lwa_url, env_lookup, upstream_timeout)
            .expect("lwa token manager"),
    );

    let options = GatewayOptions::new(device_keypair)
        .with_freeze_latch(freeze_latch)
        .with_upstream_timeout(upstream_timeout)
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
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let gw_clone = Arc::clone(&gateway);
    let task = tokio::spawn(async move {
        let _ = serve_on_listener(listener, gw_clone, server_cfg, async {
            let _ = shutdown_rx.await;
        })
        .await;
        runtime.shutdown().await;
    });

    (addr, gateway, shutdown_tx, task)
}

fn abs_test_path(parts: &[&str]) -> PathBuf {
    #[cfg(windows)]
    let mut path = PathBuf::from(r"C:\");
    #[cfg(not(windows))]
    let mut path = PathBuf::from("/");
    for part in parts {
        path.push(part);
    }
    path
}

fn toml_path(path: &Path) -> String {
    toml::Value::String(path.to_str().expect("utf8 path").to_owned()).to_string()
}

fn build_ads_toml(mcp_url: &str, context_file: &str, stage_ttl_secs: u64) -> String {
    let context_file = toml_path(Path::new(context_file));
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

[agents.other-bot]
token_sha256 = "{other_hash}"
allowed_upstreams = ["amazon_ads_acme"]

[[rules]]
agent = "*"
tools = [
  "amazon_ads_acme__campaign_management-query_campaign",
  "amazon_ads_acme__campaign_management-query_target",
  "amazon_ads_acme__query_campaign",
  "amazon_ads_acme__query_target",
]
verdict = "allow"

[amazon_ads]
context_file = {context_file}
context_max_age_secs = 3600
stage_ttl_secs = {stage_ttl_secs}

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "{PROFILE_ID}"
advertiser_account_id = "{ADVERTISER_ACCOUNT_ID}"
client_id_env = "AMZ_ACME_CLIENT_ID"
client_secret_env = "AMZ_ACME_CLIENT_SECRET"
refresh_token_env = "AMZ_ACME_REFRESH_TOKEN"
allowed_portfolio_ids = ["{ALLOWED_PORTFOLIO_ID}"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
max_account_budget_increase_24h_cents = 500000

[amazon_ads.agents.ppc-bot]
group = "ppc_optimizer"
account = "acme"
pinned_profile_id = "{PROFILE_ID}"
"#,
        bot_hash = sha256_token_hex(BOT_TOKEN),
        other_hash = sha256_token_hex(OTHER_BOT_TOKEN),
    )
}

fn write_context_file(
    path: &std::path::Path,
    days_of_supply: i64,
    has_buy_box: bool,
    clicks_14d: i64,
) {
    let as_of = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let doc = json!({
        "as_of": as_of,
        "profiles": {
            PROFILE_ID: {
                "campaigns": {
                    "camp-1": {
                        "min_asin_days_of_supply": days_of_supply,
                        "has_buy_box": has_buy_box
                    }
                },
                "targets": {
                    "tgt-1": {
                        "lookback_14d_clicks": clicks_14d
                    }
                }
            }
        }
    });
    std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap()).expect("write context file");
}

fn budget_args(account_id: &str, campaign_id: &str, value: f64) -> Value {
    json!({
        "body": {
            "accessRequestedAccount": { "advertiserAccountId": account_id },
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

fn bid_args(account_id: &str, target_id: &str, bid: f64) -> Value {
    json!({
        "body": {
            "accessRequestedAccount": { "advertiserAccountId": account_id },
            "targets": [{
                "targetId": target_id,
                "bid": { "bid": bid }
            }]
        }
    })
}

// ---------------------------------------------------------------------------
// 1. Automatic budget & bid change + staged TOTP/WebAuthn/USB approvals +
//    agent status isolation + audit verify + offline verify-receipts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_auto_staged_totp_webauthn_usb_audit_and_offline_verify() {
    let h = E2eHarness::start(Duration::from_secs(5), 86_400).await;

    // Enroll TOTP approver + hardware FIDO2 key approver.
    let totp_secret = b"0123456789abcdef0123";
    h.ads()
        .totp_secrets()
        .enroll_with_secret("totp-op", totp_secret)
        .expect("enroll totp");
    let hw_key = SoftwareHardwareKey::new("hw-op", "yubikey-cred-1", 0x42);
    hw_key.seed_in_db(h.gateway.store(), h.ads()).await;

    // Verify GET /ads serves strict CSP HTML on localhost and redirects 127.0.0.1 -> localhost.
    let page_resp = h
        .http
        .get(format!("{}/ads", h.base_url()))
        .header("Host", format!("localhost:{}", h.gateway_addr.port()))
        .send()
        .await
        .expect("get /ads");
    assert_eq!(page_resp.status(), StatusCode::OK);
    assert!(page_resp.headers().contains_key("content-security-policy"));
    let redir_resp = h
        .http
        .get(format!("{}/ads", h.base_url()))
        .send()
        .await
        .expect("get /ads via 127.0.0.1");
    assert_eq!(redir_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        redir_resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some(format!("http://localhost:{}/ads", h.gateway_addr.port()).as_str())
    );

    // 1a. Automatic budget change: $100.00 -> $110.00 (+10% <= +20% auto limit).
    let auto_budget = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 110.0),
        )
        .await;
    assert!(
        auto_budget.get("error").is_none(),
        "auto budget failed: {auto_budget}"
    );
    assert_eq!(
        auto_budget["result"]["structuredContent"]["outcome"],
        "succeeded"
    );
    assert_eq!(h.amazon.state.campaign_budget_cents("camp-1"), 11_000);
    assert_eq!(h.amazon.state.write_call_count(), 1);

    // 1b. Automatic target bid change: $1.00 -> $1.10 (+10% <= +15% auto limit, 0 prior updates, 40 clicks).
    let auto_bid = h
        .mcp_call(
            BOT_TOKEN,
            "update_target_bid",
            bid_args(ADVERTISER_ACCOUNT_ID, "tgt-1", 1.1),
        )
        .await;
    assert!(
        auto_bid.get("error").is_none(),
        "auto bid failed: {auto_bid}"
    );
    assert_eq!(
        auto_bid["result"]["structuredContent"]["outcome"],
        "succeeded"
    );
    assert_eq!(h.amazon.state.target_bid_cents("tgt-1"), 110);
    assert_eq!(h.amazon.state.write_call_count(), 2);

    // 2a. Staged budget DECREASE (-45.46%: $110 -> $60, outside -30% auto band) -> ICY_ACTION_STAGED,
    //     approved by TOTP (Item E allows TOTP only for decreases).
    let staged_budget = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 60.0),
        )
        .await;
    assert_eq!(
        staged_budget["error"]["data"]["error_code"], ERROR_CODE_ADS_ACTION_STAGED,
        "{staged_budget}"
    );
    let stage_id_totp = staged_budget["error"]["data"]["stage_id"]
        .as_str()
        .expect("stage_id")
        .to_owned();
    assert_eq!(h.amazon.state.write_call_count(), 2);

    // Agent can inspect its OWN staged item via both /v1/actions/{id} and /v1/ads/stages/{id}/status,
    // while another agent gets 404 (cannot probe).
    let own_action = h
        .http
        .get(format!("{}/v1/actions/{stage_id_totp}", h.base_url()))
        .header("Authorization", format!("Bearer {BOT_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(own_action.status(), StatusCode::OK);
    let own_json: Value = own_action.json().await.unwrap();
    assert_eq!(own_json["status"], "PENDING");

    let own_status = h
        .http
        .get(format!(
            "{}/v1/ads/stages/{stage_id_totp}/status",
            h.base_url()
        ))
        .header("Authorization", format!("Bearer {BOT_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(own_status.status(), StatusCode::OK);

    let other_status = h
        .http
        .get(format!(
            "{}/v1/ads/stages/{stage_id_totp}/status",
            h.base_url()
        ))
        .header("Authorization", format!("Bearer {OTHER_BOT_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(other_status.status(), StatusCode::NOT_FOUND);

    // GET /v1/ads/stages and /v1/ads/stages/{id} require admin password (401 without it).
    let unauth_stages = h
        .http
        .get(format!("{}/v1/ads/stages", h.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_stages.status(), StatusCode::UNAUTHORIZED);

    let detail_resp = h
        .http
        .get(format!("{}/v1/ads/stages/{stage_id_totp}", h.base_url()))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail: Value = detail_resp.json().await.unwrap();
    let challenge_totp = detail["challenge_sha256"].as_str().unwrap().to_owned();
    assert_eq!(detail["current_amount_cents"], 11_000);
    assert_eq!(detail["new_amount_cents"], 6_000);
    assert_eq!(detail["totp_allowed"], true);

    // Approve decrease via TOTP.
    let now_unix = Utc::now().timestamp() as u64;
    let totp_code = generate_totp_code(totp_secret, now_unix).expect("totp code");
    let (status, totp_receipt_val) = h
        .approve_stage_raw(
            &stage_id_totp,
            json!({
                "method": "totp",
                "approver_id": "totp-op",
                "code": totp_code,
                "challenge_sha256": challenge_totp,
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "TOTP approve failed: {totp_receipt_val}"
    );
    let totp_receipt: SignedSpendReceipt =
        serde_json::from_value(totp_receipt_val).expect("parse totp receipt");
    assert_eq!(
        totp_receipt.payload.policy_evaluation.decision,
        "STAGE_APPROVED"
    );
    assert_eq!(
        totp_receipt.payload.approval.as_ref().unwrap().method,
        "totp"
    );
    assert_eq!(h.amazon.state.campaign_budget_cents("camp-1"), 6_000);
    assert_eq!(h.amazon.state.write_call_count(), 3);

    // 2b. Replayed TOTP code on a newly staged decrease ($60 -> $30) sends NOTHING (409 Conflict).
    let staged_replay_dec = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 30.0),
        )
        .await;
    let stage_id_replay = staged_replay_dec["error"]["data"]["stage_id"]
        .as_str()
        .expect("stage_id")
        .to_owned();
    let detail_replay: Value = h
        .http
        .get(format!("{}/v1/ads/stages/{stage_id_replay}", h.base_url()))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let challenge_replay = detail_replay["challenge_sha256"]
        .as_str()
        .unwrap()
        .to_owned();

    let (replay_status, _) = h
        .approve_stage_raw(
            &stage_id_replay,
            json!({
                "method": "totp",
                "approver_id": "totp-op",
                "code": totp_code,
                "challenge_sha256": challenge_replay,
            }),
        )
        .await;
    assert_eq!(
        replay_status,
        StatusCode::CONFLICT,
        "replayed TOTP must fail"
    );
    assert_eq!(
        h.amazon.state.write_call_count(),
        3,
        "replay must send nothing"
    );

    // 2c. Stage a budget increase ($60 -> $110, +83.34%) and approve via browser WebAuthn hardware key.
    let staged_inc = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 110.0),
        )
        .await;
    let stage_id_webauthn = staged_inc["error"]["data"]["stage_id"]
        .as_str()
        .expect("stage_id")
        .to_owned();
    let wa_nonce = h
        .issue_nonce(NoncePurpose::StageApprove, &stage_id_webauthn, "hw-op")
        .await;
    let pk = wa_nonce.public_key.as_ref().expect("browser public_key");
    assert_eq!(pk.rp_id, FIDO2_RP_ID);
    let wa_proof =
        hw_key.sign_webauthn(&h.localhost_origin(), &pk.challenge, &wa_nonce.nonce_b64url);
    let (wa_status, wa_receipt_val) = h.approve_stage_raw(&stage_id_webauthn, wa_proof).await;
    assert_eq!(
        wa_status,
        StatusCode::OK,
        "WebAuthn approve failed: {wa_receipt_val}"
    );
    let wa_receipt: SignedSpendReceipt =
        serde_json::from_value(wa_receipt_val).expect("parse webauthn receipt");
    assert_eq!(
        wa_receipt.payload.approval.as_ref().unwrap().method,
        "webauthn"
    );
    assert!(
        wa_receipt
            .payload
            .approval
            .as_ref()
            .unwrap()
            .fido2
            .as_ref()
            .unwrap()
            .client_data_json_b64url
            .is_some()
    );
    assert_eq!(h.amazon.state.campaign_budget_cents("camp-1"), 11_000);
    assert_eq!(h.amazon.state.write_call_count(), 4);

    // 2d. Staged target bid update (2nd bid update within 24h -> staged!) approved via USB CTAP2 helper!
    let staged_bid = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_target_bid",
            bid_args(ADVERTISER_ACCOUNT_ID, "tgt-1", 1.50),
        )
        .await;
    assert_eq!(
        staged_bid["error"]["data"]["error_code"], ERROR_CODE_ADS_ACTION_STAGED,
        "{staged_bid}"
    );
    let stage_id_usb = staged_bid["error"]["data"]["stage_id"]
        .as_str()
        .expect("stage_id")
        .to_owned();

    let mut usb_display = Vec::new();
    let usb_args = AdsApproveUsbArgs {
        stage_id: stage_id_usb.clone(),
        approver_id: "hw-op".to_owned(),
        credential_id: None,
        gateway_url: h.base_url(),
        key_dir: Some(h.home_dir.clone()),
        admin_token: Some(ADMIN_TOKEN.to_owned()),
        totp: false,
    };
    let usb_out = run_ads_approve_usb_with_deps(&usb_args, &hw_key, &mut usb_display, || {
        Ok(Zeroizing::new(String::new()))
    })
    .await
    .expect("USB CTAP2 approve succeeds end-to-end");
    let usb_display_text = String::from_utf8(usb_display).unwrap();
    assert!(usb_display_text.contains("tgt-1"), "{usb_display_text}");
    assert!(usb_display_text.contains("1.10"), "{usb_display_text}");
    assert!(usb_display_text.contains("1.50"), "{usb_display_text}");
    let usb_receipt: SignedSpendReceipt =
        serde_json::from_str(&usb_out).expect("parse usb receipt");
    assert_eq!(
        usb_receipt.payload.approval.as_ref().unwrap().method,
        "ctap2"
    );
    assert!(
        usb_receipt
            .payload
            .approval
            .as_ref()
            .unwrap()
            .fido2
            .as_ref()
            .unwrap()
            .client_data_json_b64url
            .is_none()
    );
    assert_eq!(h.amazon.state.target_bid_cents("tgt-1"), 150);
    assert_eq!(h.amazon.state.write_call_count(), 5);

    // Verify all upstream requests carried the 4 required headers and zero secret leaked in receipts.
    assert!(h.amazon.state.verified_header_hits.load(Ordering::SeqCst) >= 5);
    assert!(!usb_out.contains(ACCESS_TOKEN_SENTINEL));
    assert!(!usb_out.contains(CLIENT_SECRET_SENTINEL));
    assert!(!usb_out.contains(REFRESH_TOKEN_SENTINEL));

    // Export spend receipts and approver keys via real CLI, then run `icy ads verify-receipts`!
    let packet_path = h._tmp.path().join("acme-packet.jsonl");
    let approver_keys_path = h._tmp.path().join("approver-keys.json");

    let pubkey_b64url = execute_cli(Cli::parse_from([
        "icy",
        "ads",
        "public-key",
        "--key-dir",
        h.home_dir.to_str().unwrap(),
    ]))
    .await
    .expect("icy ads public-key");

    let export_msg = execute_cli(Cli::parse_from([
        "icy",
        "ads",
        "export-receipts",
        "--db",
        h.db_path.to_str().unwrap(),
        "--profile-id",
        PROFILE_ID,
        "--out",
        packet_path.to_str().unwrap(),
    ]))
    .await
    .expect("icy ads export-receipts");
    assert!(export_msg.contains("5 spend receipt(s)"), "{export_msg}");

    let export_keys_msg = execute_cli(Cli::parse_from([
        "icy",
        "ads",
        "export-approver-keys",
        "--db",
        h.db_path.to_str().unwrap(),
        "--key-dir",
        h.home_dir.to_str().unwrap(),
        "--out",
        approver_keys_path.to_str().unwrap(),
    ]))
    .await
    .expect("icy ads export-approver-keys");
    assert!(
        export_keys_msg.contains("1 approver public key(s)"),
        "{export_keys_msg}"
    );

    // Without --approver-keys, verify-receipts MUST exit 2 (hardware approvals unchecked).
    let err_no_keys = execute_cli(Cli::parse_from([
        "icy",
        "ads",
        "verify-receipts",
        "--packet",
        packet_path.to_str().unwrap(),
        "--pubkey-b64url",
        &pubkey_b64url,
        "--profile-id",
        PROFILE_ID,
    ]))
    .await
    .expect_err("without approver-keys must exit 2");
    assert!(
        matches!(err_no_keys, LocalError::Exit { code: 2, .. }),
        "expected exit code 2, got {err_no_keys:?}"
    );

    // With --approver-keys and --expect-head, verify-receipts MUST exit 0 and report exact counts!
    let verify_out = execute_cli(Cli::parse_from([
        "icy",
        "ads",
        "verify-receipts",
        "--packet",
        packet_path.to_str().unwrap(),
        "--pubkey-b64url",
        &pubkey_b64url,
        "--approver-keys",
        approver_keys_path.to_str().unwrap(),
        "--profile-id",
        PROFILE_ID,
        "--expect-head",
        &usb_receipt.signature.payload_sha256,
    ]))
    .await
    .expect("icy ads verify-receipts exit 0");
    assert!(
        verify_out.contains("hardware signature checked: 2"),
        "{verify_out}"
    );
    assert!(
        verify_out.contains("hardware signature NOT checked (no key given): 0"),
        "{verify_out}"
    );
    assert!(
        verify_out.contains("TOTP (no hardware proof possible): 1"),
        "{verify_out}"
    );
    assert!(verify_out.contains("automatic: 2"), "{verify_out}");
    assert!(
        verify_out.contains("OK: verified 5 receipt(s) across 1 profile chain(s)."),
        "{verify_out}"
    );

    // Verify icy's own `audit verify` passes and contains all 5 sent calls (2 auto + 3 approved).
    let audit_rows = h.gateway.store().list_audit_recent(50).await.unwrap();
    let call_ids: Vec<Uuid> = audit_rows.iter().map(|r| r.call_id).collect();
    let outcomes = h.gateway.store().call_outcomes(&call_ids).await.unwrap();
    assert_eq!(
        outcomes.len(),
        5,
        "icy call_outcomes must contain all 5 sent calls (2 auto + 3 approved)"
    );

    let db_path = h.db_path.clone();
    let config_path = h.config_path.clone();
    let home_dir = h.home_dir.clone();
    let _tmp_keepalive = h.shutdown().await;

    let audit_out = execute_cli(Cli::parse_from([
        "icy",
        "audit",
        "verify",
        "--db",
        db_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--key-dir",
        home_dir.to_str().unwrap(),
    ]))
    .await
    .expect("icy audit verify must pass");
    assert!(
        audit_out.contains("no changes found")
            || audit_out.contains("verified")
            || !audit_out.is_empty(),
        "{audit_out}"
    );
}

// ---------------------------------------------------------------------------
// 2. Concurrent approvals send exactly one call; expired and rejected stages
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_concurrent_approvals_send_one_call_and_expired_and_rejected() {
    let h = E2eHarness::start(Duration::from_secs(5), 86_400).await;
    let key_a = SoftwareHardwareKey::new("alice", "cred-alice", 0x51);
    let key_b = SoftwareHardwareKey::new("bob", "cred-bob", 0x52);
    key_a.seed_in_db(h.gateway.store(), h.ads()).await;
    key_b.seed_in_db(h.gateway.store(), h.ads()).await;

    // Slow down fake Amazon writes slightly so concurrent approvals truly overlap.
    h.amazon.state.set_write_delay(Duration::from_millis(80));

    let staged = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 150.0),
        )
        .await;
    let stage_id = staged["error"]["data"]["stage_id"]
        .as_str()
        .expect("stage_id")
        .to_owned();

    // Issue two valid nonces for two distinct enrolled keys.
    let nonce_a = h
        .issue_nonce(NoncePurpose::StageApprove, &stage_id, "alice")
        .await;
    let nonce_b = h
        .issue_nonce(NoncePurpose::StageApprove, &stage_id, "bob")
        .await;
    let proof_a = key_a.sign_webauthn(
        &h.localhost_origin(),
        &nonce_a.public_key.as_ref().unwrap().challenge,
        &nonce_a.nonce_b64url,
    );
    let proof_b = key_b.sign_webauthn(
        &h.localhost_origin(),
        &nonce_b.public_key.as_ref().unwrap().challenge,
        &nonce_b.nonce_b64url,
    );

    let (res_a, res_b) = tokio::join!(
        h.approve_stage_raw(&stage_id, proof_a),
        h.approve_stage_raw(&stage_id, proof_b),
    );
    let ok_count = [res_a.0, res_b.0]
        .iter()
        .filter(|&&s| s == StatusCode::OK)
        .count();
    let conflict_count = [res_a.0, res_b.0]
        .iter()
        .filter(|&&s| s == StatusCode::CONFLICT)
        .count();
    assert_eq!(ok_count, 1, "expected 1 winner: a={res_a:?}, b={res_b:?}");
    assert_eq!(
        conflict_count, 1,
        "expected 1 conflict: a={res_a:?}, b={res_b:?}"
    );
    assert_eq!(
        h.amazon.state.write_call_count(),
        1,
        "two approvals at once must send exactly one upstream call"
    );

    h.amazon.state.set_write_delay(Duration::ZERO);

    // Rejected stage: unauthorized reject fails (401); admin reject succeeds; subsequent approve fails (409).
    let staged_rej = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 225.0),
        )
        .await;
    let rej_id = staged_rej["error"]["data"]["stage_id"]
        .as_str()
        .expect("rej stage_id")
        .to_owned();

    let no_auth_rej = h
        .http
        .post(format!("{}/v1/ads/stages/{rej_id}/reject", h.base_url()))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth_rej.status(), StatusCode::UNAUTHORIZED);

    let ok_rej = h
        .http
        .post(format!("{}/v1/ads/stages/{rej_id}/reject", h.base_url()))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({ "reason": "too aggressive" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_rej.status(), StatusCode::OK);
    assert_eq!(
        h.gateway
            .store()
            .get_stage_outbox(&rej_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Rejected
    );
    assert_eq!(h.amazon.state.write_call_count(), 1);

    // Expired stage: backdate expires_at_utc in SQLite, attempt approve -> 410 Gone, 0 calls sent.
    let staged_exp = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 230.0),
        )
        .await;
    let exp_id = staged_exp["error"]["data"]["stage_id"]
        .as_str()
        .expect("exp stage_id")
        .to_owned();
    let nonce_exp = h
        .issue_nonce(NoncePurpose::StageApprove, &exp_id, "alice")
        .await;
    let past =
        (Utc::now() - ChronoDuration::seconds(60)).to_rfc3339_opts(SecondsFormat::Secs, true);
    sqlx::query("UPDATE stage_outbox SET expires_at_utc = ?1 WHERE stage_id = ?2")
        .bind(&past)
        .bind(&exp_id)
        .execute(h.gateway.store().pool())
        .await
        .expect("backdate expiry");

    let proof_exp = key_a.sign_webauthn(
        &h.localhost_origin(),
        &nonce_exp.public_key.as_ref().unwrap().challenge,
        &nonce_exp.nonce_b64url,
    );
    let (exp_status, _) = h.approve_stage_raw(&exp_id, proof_exp).await;
    assert_eq!(exp_status, StatusCode::GONE);
    assert_eq!(
        h.gateway
            .store()
            .get_stage_outbox(&exp_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Expired
    );
    assert_eq!(h.amazon.state.write_call_count(), 1);

    h.shutdown().await;
}

// ---------------------------------------------------------------------------
// 3. Re-validation refusals leave row PENDING: freeze, stock drop, live budget change
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_freeze_stock_drop_and_live_budget_change_between_staging_and_approval() {
    let h = E2eHarness::start(Duration::from_secs(5), 86_400).await;
    let hw_key = SoftwareHardwareKey::new("alice", "cred-reval", 0x61);
    hw_key.seed_in_db(h.gateway.store(), h.ads()).await;

    // Stage budget increase: $100 -> $180 (+80%, within stage +100%).
    let staged = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 180.0),
        )
        .await;
    let stage_id = staged["error"]["data"]["stage_id"]
        .as_str()
        .expect("stage_id")
        .to_owned();

    // 3a. Global freeze between staging and approval:
    let freeze_resp = h
        .http
        .post(format!("{}/admin/freeze", h.base_url()))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({ "scope": FreezeScope::Global, "hard": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(freeze_resp.status(), StatusCode::OK);
    assert!(h.gateway.store().is_ads_global_freeze().await.unwrap());

    let n1 = h
        .issue_nonce(NoncePurpose::StageApprove, &stage_id, "alice")
        .await;
    let p1 = hw_key.sign_webauthn(
        &h.localhost_origin(),
        &n1.public_key.as_ref().unwrap().challenge,
        &n1.nonce_b64url,
    );
    let (s1, body1) = h.approve_stage_raw(&stage_id, p1).await;
    assert_eq!(s1, StatusCode::FORBIDDEN, "{body1}");
    assert_eq!(
        h.gateway
            .store()
            .get_stage_outbox(&stage_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Pending,
        "freeze refusal must leave row PENDING"
    );
    assert_eq!(h.amazon.state.write_call_count(), 0);

    // Password `POST /admin/unfreeze` clears FreezeLatch but MUST NOT clear runtime_state.global_freeze!
    let pw_unfreeze = h
        .http
        .post(format!("{}/admin/unfreeze", h.base_url()))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({ "scope": FreezeScope::Global, "hard": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(pw_unfreeze.status(), StatusCode::OK);
    assert!(
        h.gateway.store().is_ads_global_freeze().await.unwrap(),
        "password unfreeze must not clear runtime_state.global_freeze"
    );

    // TOTP on /v1/ads/control/unfreeze MUST be refused with 403 Forbidden.
    let totp_unfreeze = h
        .http
        .post(format!("{}/v1/ads/control/unfreeze", h.base_url()))
        .json(&json!({
            "nonce_b64url": URL_SAFE_NO_PAD.encode([1u8; 32]),
            "proof": { "method": "totp", "code": "123456" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(totp_unfreeze.status(), StatusCode::FORBIDDEN);

    // Hardware FIDO2 on /v1/ads/control/unfreeze clears runtime_state.global_freeze.
    let unfreeze_nonce = h
        .issue_nonce(NoncePurpose::ControlUnfreeze, "global_freeze", "alice")
        .await;
    let nonce_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&unfreeze_nonce.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let (ad_b64, sig_b64) =
        hw_key.sign_ctap2_digest(&compute_unfreeze_signing_digest(&nonce_bytes));
    let hw_unfreeze = h
        .http
        .post(format!("{}/v1/ads/control/unfreeze", h.base_url()))
        .json(&json!({
            "nonce_b64url": unfreeze_nonce.nonce_b64url,
            "proof": {
                "method": "ctap2",
                "credential_id_b64url": hw_key.cred_id_b64url,
                "authenticator_data_b64url": ad_b64,
                "signature_b64url": sig_b64,
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        hw_unfreeze.status(),
        StatusCode::OK,
        "hardware unfreeze failed: {}",
        hw_unfreeze.text().await.unwrap_or_default()
    );
    assert!(!h.gateway.store().is_ads_global_freeze().await.unwrap());

    // 3b. Stock drops below 14 days between staging and approval -> 403, row stays PENDING.
    write_context_file(&h.context_path, 5, true, 40);
    let n2 = h
        .issue_nonce(NoncePurpose::StageApprove, &stage_id, "alice")
        .await;
    let p2 = hw_key.sign_webauthn(
        &h.localhost_origin(),
        &n2.public_key.as_ref().unwrap().challenge,
        &n2.nonce_b64url,
    );
    let (s2, body2) = h.approve_stage_raw(&stage_id, p2).await;
    assert_eq!(s2, StatusCode::FORBIDDEN, "{body2}");
    assert!(
        body2.to_string().contains("low-stock"),
        "expected low-stock reason in {body2}"
    );
    assert_eq!(
        h.gateway
            .store()
            .get_stage_outbox(&stage_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Pending
    );
    assert_eq!(h.amazon.state.write_call_count(), 0);

    // Restore stock, but drop live Amazon budget from $100 to $50 -> Item D refuses (409 Conflict)
    // because live budget no longer matches what the approver saw!
    write_context_file(&h.context_path, 30, true, 40);
    h.amazon.state.set_campaign_budget_cents("camp-1", 5_000);
    let n3 = h
        .issue_nonce(NoncePurpose::StageApprove, &stage_id, "alice")
        .await;
    let p3 = hw_key.sign_webauthn(
        &h.localhost_origin(),
        &n3.public_key.as_ref().unwrap().challenge,
        &n3.nonce_b64url,
    );
    let (s3, body3) = h.approve_stage_raw(&stage_id, p3).await;
    assert_eq!(s3, StatusCode::CONFLICT, "{body3}");
    assert!(
        body3.to_string().contains("stage this change again"),
        "expected stage-again guidance in {body3}"
    );
    assert_eq!(
        h.gateway
            .store()
            .get_stage_outbox(&stage_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Pending
    );
    assert_eq!(h.amazon.state.write_call_count(), 0);

    // Restore live budget to $100 -> same still-PENDING item now succeeds with a fresh touch!
    h.amazon.state.set_campaign_budget_cents("camp-1", 10_000);
    let n4 = h
        .issue_nonce(NoncePurpose::StageApprove, &stage_id, "alice")
        .await;
    let p4 = hw_key.sign_webauthn(
        &h.localhost_origin(),
        &n4.public_key.as_ref().unwrap().challenge,
        &n4.nonce_b64url,
    );
    let (s4, body4) = h.approve_stage_raw(&stage_id, p4).await;
    assert_eq!(s4, StatusCode::OK, "retry after recovery failed: {body4}");
    assert_eq!(h.amazon.state.campaign_budget_cents("camp-1"), 18_000);
    assert_eq!(h.amazon.state.write_call_count(), 1);

    h.shutdown().await;
}

// ---------------------------------------------------------------------------
// 4. Amazon timeout -> UNKNOWN (receipt + ledger, never resent) +
//    Crash mid-flight recovered to UNKNOWN on restart
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_timeout_unknown_and_crash_startup_recovery() {
    let h = E2eHarness::start(Duration::from_millis(300), 86_400).await;

    // Force fake Amazon write to stall beyond the 300ms upstream timeout.
    h.amazon.state.set_write_delay(Duration::from_millis(900));

    let resp = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 115.0),
        )
        .await;
    assert_eq!(
        resp["error"]["data"]["error_code"], "ICY_ADS_UPSTREAM_UNKNOWN",
        "{resp}"
    );

    // Verify receipt was written with outcome="unknown" AND delta (+1500 bps) counted in ledger!
    let receipts = h
        .gateway
        .store()
        .export_spend_receipts(&icy_store_sqlite::ads::SpendReceiptExportFilter::default())
        .await
        .unwrap();
    assert_eq!(receipts.len(), 1);
    let signed = icy_guard::spend_receipt::receipt_from_row(&receipts[0]).unwrap();
    assert_eq!(signed.payload.upstream_response.outcome, "unknown");
    let ledger_bps = h
        .gateway
        .store()
        .rolling_24h_budget_increase_bps(PROFILE_ID, "camp-1", Utc::now())
        .await
        .unwrap();
    assert_eq!(
        ledger_bps, 1500,
        "timeout UNKNOWN must count toward 24h ledger"
    );

    // Simulate icy stopping between sending and writing: insert an IN_FLIGHT automatic attempt
    // AND an APPROVED stage with IN_FLIGHT attempt directly into SQLite before restarting!
    let bundle_meta = h.ads().current_policy_bundle().unwrap().metadata.clone();
    let now = Utc::now();
    let now_str = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let expires_str = (now + ChronoDuration::hours(24)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let crash_args = budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 120.0);
    let crash_args_json = serde_jcs::to_string(&crash_args).unwrap();
    let crash_args_sha = canonical_jcs_sha256(&crash_args).unwrap();

    // 4a. Automatic IN_FLIGHT attempt left behind by crash.
    let auto_attempt_id = Uuid::now_v7().to_string();
    h.gateway
        .store()
        .record_auto_mutation_attempt(&MutationAttemptRow {
            attempt_id: auto_attempt_id.clone(),
            stage_id: None,
            tier: PolicyTier::Auto,
            decision: "AUTO_ALLOWED".to_owned(),
            principal_id: "ppc-bot".to_owned(),
            agent_group: "ppc_optimizer".to_owned(),
            pinned_profile_id: PROFILE_ID.to_owned(),
            sealed_handle_id: "acme".to_owned(),
            mcp_server: "amazon_ads_acme".to_owned(),
            tool_name: "campaign_management-update_campaign_budget".to_owned(),
            header_profile_id: PROFILE_ID.to_owned(),
            entity_type: icy_guard::AdsEntityType::Campaign,
            entity_id: "camp-1".to_owned(),
            delta_bps: 500,
            delta_cents: 500,
            canonical_args_json: crash_args_json.clone(),
            canonical_args_sha256: crash_args_sha.clone(),
            policy_bundle_sha256: bundle_meta.policy_bundle_sha256.clone(),
            schema_sha256: bundle_meta.schema_sha256.clone(),
            matched_policy_ids_json: "[\"permit-safe-budget-update\"]".to_owned(),
            preflight_context_json: "{\"kind\":\"budget\"}".to_owned(),
            approval_json: None,
            status: AttemptStatus::InFlight,
            started_at_utc: now_str.clone(),
            finished_at_utc: None,
            receipt_id: None,
        })
        .await
        .expect("insert crashed auto attempt");

    // 4b. Staged APPROVED + IN_FLIGHT attempt left behind by crash.
    let crash_stage_id = Uuid::now_v7().to_string();
    let crash_seen = StageSeenValues {
        current_amount_cents: 11_000,
        highest_bid_cents: None,
        rule_budget_cents: None,
    };
    let crash_challenge = compute_stage_challenge_sha256(
        &crash_stage_id,
        &crash_args_sha,
        &bundle_meta.policy_bundle_sha256,
        &crash_seen,
    );
    h.gateway
        .store()
        .insert_stage_outbox(&StageOutboxRow {
            stage_id: crash_stage_id.clone(),
            principal_id: "ppc-bot".to_owned(),
            agent_group: "ppc_optimizer".to_owned(),
            pinned_profile_id: PROFILE_ID.to_owned(),
            sealed_handle_id: "acme".to_owned(),
            mcp_server: "amazon_ads_acme".to_owned(),
            tool_name: "campaign_management-update_campaign_budget".to_owned(),
            header_profile_id: PROFILE_ID.to_owned(),
            canonical_args_json: crash_args_json.clone(),
            canonical_args_sha256: crash_args_sha.clone(),
            policy_bundle_sha256: bundle_meta.policy_bundle_sha256.clone(),
            schema_sha256: bundle_meta.schema_sha256.clone(),
            matched_policy_ids_json: "[\"stage-permit-elevated-budget-update\"]".to_owned(),
            staged_current_amount_cents: crash_seen.current_amount_cents,
            staged_highest_bid_cents: crash_seen.highest_bid_cents,
            staged_rule_budget_cents: crash_seen.rule_budget_cents,
            staged_bid_settings_json: None,
            challenge_sha256: crash_challenge.clone(),
            status: StageStatus::Pending,
            created_at_utc: now_str.clone(),
            expires_at_utc: expires_str,
            resolved_at_utc: None,
            resolution_reason: None,
        })
        .await
        .expect("insert stage row");
    let stage_attempt_id = Uuid::now_v7().to_string();
    let approval_json = serde_json::to_string(&icy_guard::ApprovalRecord {
        stage_id: crash_stage_id.clone(),
        method: "totp".to_owned(),
        approver_id: "totp-op".to_owned(),
        approved_at_utc: now_str.clone(),
        challenge_sha256: crash_challenge,
        fido2: None,
        totp_window_unix: Some(1_700_000_000),
        seen_values: Some(crash_seen),
    })
    .unwrap();
    h.gateway
        .store()
        .claim_stage_and_record_attempt(
            &MutationAttemptRow {
                attempt_id: stage_attempt_id.clone(),
                stage_id: Some(crash_stage_id.clone()),
                tier: PolicyTier::Stage,
                decision: "STAGE_APPROVED".to_owned(),
                principal_id: "ppc-bot".to_owned(),
                agent_group: "ppc_optimizer".to_owned(),
                pinned_profile_id: PROFILE_ID.to_owned(),
                sealed_handle_id: "acme".to_owned(),
                mcp_server: "amazon_ads_acme".to_owned(),
                tool_name: "campaign_management-update_campaign_budget".to_owned(),
                header_profile_id: PROFILE_ID.to_owned(),
                entity_type: icy_guard::AdsEntityType::Campaign,
                entity_id: "camp-1".to_owned(),
                delta_bps: 700,
                delta_cents: 1_000,
                canonical_args_json: crash_args_json,
                canonical_args_sha256: crash_args_sha,
                policy_bundle_sha256: bundle_meta.policy_bundle_sha256,
                schema_sha256: bundle_meta.schema_sha256,
                matched_policy_ids_json: "[\"stage-permit-elevated-budget-update\"]".to_owned(),
                preflight_context_json: "{\"kind\":\"budget\"}".to_owned(),
                approval_json: Some(approval_json),
                status: AttemptStatus::InFlight,
                started_at_utc: now_str,
                finished_at_utc: None,
                receipt_id: None,
            },
            now,
        )
        .await
        .expect("claim stage before simulated crash");

    let writes_before_restart = h.amazon.state.write_call_count();
    let home_dir = h.home_dir.clone();
    let db_path = h.db_path.clone();
    let config_toml = std::fs::read_to_string(&h.config_path).unwrap();
    let lwa_url = h.amazon.lwa_url.clone();
    let amazon_state = Arc::clone(&h.amazon.state);
    amazon_state.set_write_delay(Duration::ZERO);
    let _tmp_keepalive = h._tmp;
    if let Some(tx) = h.shutdown_tx {
        let _ = tx.send(());
    }
    let _ = h._server_task.await;

    // Restart a brand-new Gateway on the same SQLite DB & home_dir -> startup recovery runs!
    let (_addr2, gw2, tx2, task2) = start_gateway_server(
        &config_toml,
        &home_dir,
        &db_path,
        &lwa_url,
        Duration::from_secs(5),
    )
    .await;

    // Verify ZERO calls were resent to Amazon on restart!
    assert_eq!(
        amazon_state.write_call_count(),
        writes_before_restart,
        "startup recovery must never resend in-flight attempts"
    );
    assert_eq!(
        gw2.store()
            .get_mutation_attempt(&auto_attempt_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        AttemptStatus::Unknown
    );
    assert_eq!(
        gw2.store()
            .get_mutation_attempt(&stage_attempt_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        AttemptStatus::Unknown
    );
    assert_eq!(
        gw2.store()
            .get_stage_outbox(&crash_stage_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        StageStatus::Unknown
    );

    // Ledger now includes 1500 (timeout) + 500 (crashed auto) + 700 (crashed stage) = 2700 bps!
    let total_bps = gw2
        .store()
        .rolling_24h_budget_increase_bps(PROFILE_ID, "camp-1", Utc::now())
        .await
        .unwrap();
    assert_eq!(total_bps, 2700);

    // Spend receipts table now holds 3 chained UNKNOWN receipts (1 timeout + 2 recovered).
    let all_receipts = gw2
        .store()
        .export_spend_receipts(&icy_store_sqlite::ads::SpendReceiptExportFilter::default())
        .await
        .unwrap();
    assert_eq!(all_receipts.len(), 3);
    assert!(all_receipts.iter().all(|r| {
        icy_guard::spend_receipt::receipt_from_row(r)
            .unwrap()
            .payload
            .upstream_response
            .outcome
            == "unknown"
    }));

    let _ = tx2.send(());
    let _ = task2.await;
}

// ---------------------------------------------------------------------------
// 5. Two changes racing for the 24-hour budget limit (per-profile async lock)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_two_concurrent_changes_racing_for_24h_limit() {
    let h = E2eHarness::start(Duration::from_secs(5), 86_400).await;
    // Slight write delay guarantees both requests overlap if serialization were broken.
    h.amazon.state.set_write_delay(Duration::from_millis(80));

    // Starting budget is $100.00. Two concurrent requests both ask for $115 (+15%) and $130 (+13.05% after $115 -> total +28.05% > 25% 24h auto limit)!
    // Even if both ask for $115 and $130:
    // - If $115 runs first: +1500 bps (auto-allowed!), budget becomes $115; then $130 sees +1305 bps + 1500 = +2805 bps > 2500 -> STAGED!
    // - If $130 runs first: +3000 bps > +2000 auto limit -> STAGED! Then $115 sees +1500 bps -> auto-allowed!
    // Either way, AT MOST ONE executes automatically and total 24h auto increases never exceed 2500 bps!
    let (r1, r2) = tokio::join!(
        h.mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 115.0),
        ),
        h.mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 130.0),
        ),
    );

    let succeeded = [&r1, &r2]
        .iter()
        .filter(|r| r.get("error").is_none())
        .count();
    let staged = [&r1, &r2]
        .iter()
        .filter(|r| r["error"]["data"]["error_code"] == ERROR_CODE_ADS_ACTION_STAGED)
        .count();
    assert_eq!(succeeded, 1, "only one may auto-execute: r1={r1}, r2={r2}");
    assert_eq!(staged, 1, "second must be staged: r1={r1}, r2={r2}");
    assert_eq!(h.amazon.state.write_call_count(), 1);
    let ledger_bps = h
        .gateway
        .store()
        .rolling_24h_budget_increase_bps(PROFILE_ID, "camp-1", Utc::now())
        .await
        .unwrap();
    assert!(ledger_bps <= 2500, "24h limit exceeded: {ledger_bps}");

    h.shutdown().await;
}

// ---------------------------------------------------------------------------
// 6. Every non-listed write tool denied, delete denied, wrong account denied
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_unlisted_writes_delete_and_wrong_account_denied() {
    let h = E2eHarness::start(Duration::from_secs(5), 86_400).await;

    // Every non-listed write tool on a guarded upstream is denied fail-closed.
    for tool in [
        "update_campaign",
        "campaign_management-update_campaign",
        "update_target",
        "update_ad_group",
        "create_campaign",
        "update_campaign_state",
        "invoke_tool",
    ] {
        let resp = h.mcp_call(BOT_TOKEN, tool, json!({ "body": {} })).await;
        assert_eq!(
            resp["error"]["data"]["error_code"], "ICY_ADS_TOOL_DENIED",
            "expected {tool} to be denied: {resp}"
        );
    }

    // Campaign delete is unconditionally forbidden by Cedar.
    let del_resp = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-delete_campaign",
            json!({
                "body": {
                    "accessRequestedAccount": { "advertiserAccountId": ADVERTISER_ACCOUNT_ID },
                    "campaignIds": ["camp-1"]
                }
            }),
        )
        .await;
    assert!(
        del_resp.get("error").is_some(),
        "delete must be denied: {del_resp}"
    );
    assert_ne!(
        del_resp["error"]["data"]["error_code"], ERROR_CODE_ADS_ACTION_STAGED,
        "delete must NEVER be staged"
    );

    // Wrong advertiserAccountId in arguments is denied fail-closed.
    let wrong_acct = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args("amzn1.ads-account.g.wrong", "camp-1", 110.0),
        )
        .await;
    assert_eq!(
        wrong_acct["error"]["data"]["error_code"], "ICY_ADS_INVALID_ARGS",
        "wrong account must be denied: {wrong_acct}"
    );

    // Allowlisted read tool still passes through to icy's normal checks and succeeds!
    let read_resp = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-query_campaign",
            json!({
                "body": {
                    "accessRequestedAccount": { "advertiserAccountId": ADVERTISER_ACCOUNT_ID },
                    "adProductFilter": { "include": ["SPONSORED_PRODUCTS"] },
                    "campaignIdFilter": { "include": ["camp-1"] }
                }
            }),
        )
        .await;
    assert!(
        read_resp.get("error").is_none(),
        "allowlisted read tool must succeed: {read_resp}"
    );

    assert_eq!(
        h.amazon.state.write_call_count(),
        0,
        "denied write tools must never reach Amazon"
    );

    h.shutdown().await;
}

// ---------------------------------------------------------------------------
// 7. `[amazon_ads]` absent changes nothing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_without_amazon_ads_config_behavior_is_unchanged() {
    let mock_upstream = Router::new().route(
        "/mcp",
        post(|axum::Json(req): axum::Json<Value>| async move {
            let id = req.get("id").cloned().unwrap_or(json!(1));
            let result = match req.get("method").and_then(Value::as_str) {
                Some("initialize") => json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "plain", "version": "1" }
                }),
                Some("tools/list") => json!({
                    "tools": [{
                        "name": "ping",
                        "description": "Ping",
                        "inputSchema": { "type": "object" }
                    }]
                }),
                Some("tools/call") => json!({ "content": [{ "type": "text", "text": "pong" }] }),
                _ => json!({}),
            };
            axum::Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
        }),
    );
    let up_addr = spawn_router(mock_upstream).await;

    let toml_str = format!(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[upstreams.plain]
transport = "http"
url = "http://{up_addr}/mcp"

[agents.worker]
token_sha256 = "{}"

[[rules]]
agent = "worker"
tools = ["plain__ping"]
verdict = "allow"
"#,
        sha256_token_hex(BOT_TOKEN)
    );

    let bundle = compile_and_verify(&toml_str, None).await.expect("compile");
    assert!(bundle.config.amazon_ads.is_none());

    let store = SqliteStore::open_in_memory().await.expect("sqlite");
    let kp = DeviceKeyPair::generate("dev-plain");
    let (gateway, mut rt) = Gateway::start(bundle, store, GatewayOptions::new(kp))
        .await
        .expect("start gateway");
    assert!(gateway.ads_service().is_none());

    let server_cfg =
        ServerConfig::for_gateway(&gateway).with_admin_token(Some(ADMIN_TOKEN.to_owned()));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = oneshot::channel();
    let gw_clone = Arc::clone(&gateway);
    let task = tokio::spawn(async move {
        let _ = serve_on_listener(listener, gw_clone, server_cfg, async {
            let _ = rx.await;
        })
        .await;
        rt.shutdown().await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    // Normal MCP tool call works normally.
    let mcp_resp: Value = client
        .post(format!("http://{addr}/mcp"))
        .header("Authorization", format!("Bearer {BOT_TOKEN}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "plain__ping", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_resp["result"]["content"][0]["text"], "pong");

    // All Amazon Ads routes return 404 when [amazon_ads] is absent.
    let ads_page = client
        .get(format!("http://{addr}/ads"))
        .header("Host", format!("localhost:{}", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(ads_page.status(), StatusCode::NOT_FOUND);

    let ads_stages = client
        .get(format!("http://{addr}/v1/ads/stages"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ads_stages.status(), StatusCode::NOT_FOUND);

    let _ = tx.send(());
    let _ = task.await;
}

// ---------------------------------------------------------------------------
// 8. Policy hot-reload over HTTP invalidates older pending stage items
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_policy_reload_invalidates_pending_stage_and_rejects_weakened_policy() {
    let h = E2eHarness::start(Duration::from_secs(5), 86_400).await;
    let hw_key = SoftwareHardwareKey::new("alice", "cred-reload", 0x71);
    hw_key.seed_in_db(h.gateway.store(), h.ads()).await;

    // Stage a budget increase (+50%) under the initial policy bundle.
    let staged = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 150.0),
        )
        .await;
    let stage_id = staged["error"]["data"]["stage_id"]
        .as_str()
        .expect("stage_id")
        .to_owned();

    // Weakened policy dropping the delete forbid MUST be refused by cvc5 (400).
    let weakened_auto = icy_local::ads::control::EMBEDDED_AUTO_POLICY_SRC
        .replace(
            "@id(\"forbid-campaign-deletes\")\nforbid (principal, action == Action::\"postdelete_campaign\", resource);",
            "@id(\"permit-campaign-deletes\")\npermit (principal, action == Action::\"postdelete_campaign\", resource);",
        );
    let n_bad = h
        .issue_nonce(NoncePurpose::ControlPolicyReload, "auto", "alice")
        .await;
    let n_bad_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n_bad.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let bad_digest = icy_guard::compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(weakened_auto.as_bytes()),
        &n_bad_bytes,
    );
    let (ad_bad, sig_bad) = hw_key.sign_ctap2_digest(&bad_digest);
    let bad_resp = h
        .http
        .post(format!("{}/v1/ads/control/policies/reload", h.base_url()))
        .json(&json!({
            "tier": "auto",
            "policy_src": weakened_auto,
            "nonce_b64url": n_bad.nonce_b64url,
            "proof": {
                "method": "ctap2",
                "credential_id_b64url": hw_key.cred_id_b64url,
                "authenticator_data_b64url": ad_bad,
                "signature_b64url": sig_bad,
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // Stricter valid policy (tightening auto budget delta from +2000 to +1500 bps) succeeds!
    let stricter_auto = icy_local::ads::control::EMBEDDED_AUTO_POLICY_SRC
        .replace("context.delta_bps <= 2000", "context.delta_bps <= 1500");
    let n_ok = h
        .issue_nonce(NoncePurpose::ControlPolicyReload, "auto", "alice")
        .await;
    let n_ok_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n_ok.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let ok_digest = icy_guard::compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(stricter_auto.as_bytes()),
        &n_ok_bytes,
    );
    let (ad_ok, sig_ok) = hw_key.sign_ctap2_digest(&ok_digest);
    let ok_resp = h
        .http
        .post(format!("{}/v1/ads/control/policies/reload", h.base_url()))
        .json(&json!({
            "tier": "auto",
            "policy_src": stricter_auto,
            "nonce_b64url": n_ok.nonce_b64url,
            "proof": {
                "method": "ctap2",
                "credential_id_b64url": hw_key.cred_id_b64url,
                "authenticator_data_b64url": ad_ok,
                "signature_b64url": sig_ok,
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        ok_resp.status(),
        StatusCode::OK,
        "valid stricter reload failed: {}",
        ok_resp.text().await.unwrap_or_default()
    );

    // The older waiting stage item is now unapprovable (409 Conflict: policy bundle hash changed).
    let n_stale = h
        .issue_nonce(NoncePurpose::StageApprove, &stage_id, "alice")
        .await;
    let stale_proof = hw_key.sign_webauthn(
        &h.localhost_origin(),
        &n_stale.public_key.as_ref().unwrap().challenge,
        &n_stale.nonce_b64url,
    );
    let (stale_status, stale_body) = h.approve_stage_raw(&stage_id, stale_proof).await;
    assert_eq!(stale_status, StatusCode::CONFLICT, "{stale_body}");
    assert_eq!(h.amazon.state.write_call_count(), 0);

    h.shutdown().await;
}

#[test]
fn e2e_example_amazon_ads_config_and_context_parse_cleanly() {
    let example_toml = include_str!("../../../examples/amazon-ads/icy.toml");
    assert!(
        example_toml.contains("\"/var/lib/icy/ads-context.json\""),
        "example icy.toml should keep Linux context_file path"
    );
    assert!(
        example_toml.contains("\"/etc/icy/fido2-attestation-ca.pem\""),
        "example icy.toml should keep Linux attestation_ca_file path"
    );
    let platform_toml = example_toml
        .replace(
            "\"/var/lib/icy/ads-context.json\"",
            &toml_path(&abs_test_path(&["var", "lib", "icy", "ads-context.json"])),
        )
        .replace(
            "\"/etc/icy/fido2-attestation-ca.pem\"",
            &toml_path(&abs_test_path(&["etc", "icy", "fido2-attestation-ca.pem"])),
        );
    let cfg =
        icy_config::parse_config(&platform_toml).expect("examples/amazon-ads/icy.toml parses");
    let ads = cfg.amazon_ads.expect("amazon_ads present in example");
    assert!(ads.is_guarded_upstream("amazon_ads_acme"));
    assert_eq!(ads.outside_check_secs, 1800);
    assert_eq!(
        ads.accounts["acme"].max_account_budget_increase_24h_cents,
        Some(50_000)
    );
    assert_eq!(ads.accounts["acme"].max_account_bid_increases_24h, 20);
    assert!(ads.security_keys.is_some());

    let example_ctx = include_str!("../../../examples/amazon-ads/ads-context.json");
    let snapshot: icy_guard::RetailContextSnapshot =
        serde_json::from_str(example_ctx).expect("examples/amazon-ads/ads-context.json parses");
    assert!(snapshot.profiles.contains_key("1234567890"));
}

// ---------------------------------------------------------------------------
// Round-2 end-to-end tests covering Items A through H (incl. restarts & two processes)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn start_gateway_server_with_extras(
    toml_str: &str,
    home_dir: &std::path::Path,
    db_path: &std::path::Path,
    lwa_url: &str,
    upstream_timeout: Duration,
    slack: Option<SlackChannel>,
    outside_copy_configured: bool,
    spend_receipt_notify: Option<Arc<tokio::sync::Notify>>,
) -> (
    SocketAddr,
    Arc<Gateway>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let bundle = compile_and_verify(toml_str, None)
        .await
        .expect("compile config");
    let ads_cfg = bundle.config.amazon_ads.clone().expect("amazon_ads config");

    let (device_keypair, _) =
        DeviceKeyPair::load_or_generate(home_dir, Some("dev-ads-e2e")).expect("device key");
    let freeze_latch = Arc::new(
        FreezeLatch::with_state_file(home_dir.join("freeze-state.json")).expect("freeze latch"),
    );
    let raw_store = SqliteStore::open(db_path).await.expect("open sqlite");
    let store = raw_store
        .with_receipts(
            icy_receipt::ReceiptSigner::new(device_keypair.signing_key().clone()),
            false,
        )
        .await
        .expect("enable icy signed receipts");

    let env_lookup = Arc::new(MapEnvLookup::from_pairs([
        ("AMZ_ACME_CLIENT_ID", CLIENT_ID_SENTINEL),
        ("AMZ_ACME_CLIENT_SECRET", CLIENT_SECRET_SENTINEL),
        ("AMZ_ACME_REFRESH_TOKEN", REFRESH_TOKEN_SENTINEL),
    ]));
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(&ads_cfg, lwa_url, env_lookup, upstream_timeout)
            .expect("lwa token manager"),
    );

    let options = GatewayOptions::new(device_keypair)
        .with_freeze_latch(freeze_latch)
        .with_upstream_timeout(upstream_timeout)
        .with_db_path(db_path.to_path_buf())
        .with_slack(slack)
        .with_ads_options(AdsGatewayOptions {
            home_dir: Some(home_dir.to_path_buf()),
            lwa_token_manager: Some(token_mgr),
            admin_token: Some(ADMIN_TOKEN.to_owned()),
            outside_copy_configured,
            spend_receipt_notify,
            ..AdsGatewayOptions::default()
        });

    let (gateway, mut runtime) = Gateway::start(bundle, store, options)
        .await
        .expect("start gateway");

    let server_cfg =
        ServerConfig::for_gateway(&gateway).with_admin_token(Some(ADMIN_TOKEN.to_owned()));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let gw_clone = Arc::clone(&gateway);
    let task = tokio::spawn(async move {
        let _ = serve_on_listener(listener, gw_clone, server_cfg, async {
            let _ = shutdown_rx.await;
        })
        .await;
        runtime.shutdown().await;
    });

    (addr, gateway, shutdown_tx, task)
}

async fn raw_http_request(addr: SocketAddr, request_bytes: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
    stream
        .write_all(request_bytes.as_bytes())
        .await
        .expect("write raw http");
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut buf)).await;
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let status = raw
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, raw)
}

#[derive(Clone)]
struct E2eFakeGitHub {
    files: Arc<Mutex<BTreeMap<String, Value>>>,
}

impl E2eFakeGitHub {
    fn new() -> Self {
        Self {
            files: Arc::default(),
        }
    }

    fn paths(&self) -> Vec<String> {
        self.files.lock().unwrap().keys().cloned().collect()
    }

    async fn serve(&self, token: &'static str) -> String {
        async fn about(
            State((_, tok)): State<(E2eFakeGitHub, &'static str)>,
            headers: HeaderMap,
        ) -> (StatusCode, axum::Json<Value>) {
            if headers.get("authorization").and_then(|v| v.to_str().ok())
                != Some(&format!("Bearer {tok}"))
            {
                return (StatusCode::UNAUTHORIZED, axum::Json(json!({})));
            }
            (StatusCode::OK, axum::Json(json!({ "private": true })))
        }

        async fn add(
            State((gh, _)): State<(E2eFakeGitHub, &'static str)>,
            AxumPath((_, _, path)): AxumPath<(String, String, String)>,
            axum::Json(body): axum::Json<Value>,
        ) -> StatusCode {
            let mut files = gh.files.lock().unwrap();
            if files.contains_key(&path) {
                return StatusCode::UNPROCESSABLE_ENTITY;
            }
            files.insert(path, body);
            StatusCode::CREATED
        }

        async fn check_file(
            State((gh, _)): State<(E2eFakeGitHub, &'static str)>,
            AxumPath((_, _, path)): AxumPath<(String, String, String)>,
        ) -> StatusCode {
            if gh.files.lock().unwrap().contains_key(&path) {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        async fn list(
            State((gh, _)): State<(E2eFakeGitHub, &'static str)>,
            AxumPath((_, _, sha)): AxumPath<(String, String, String)>,
            Query(query): Query<BTreeMap<String, String>>,
        ) -> (StatusCode, axum::Json<Value>) {
            let paths = gh.paths();
            if paths.is_empty() {
                return (StatusCode::CONFLICT, axum::Json(json!({})));
            }
            let folder = if sha == "HEAD" {
                String::new()
            } else {
                format!("{}/", sha.replace(':', "/"))
            };
            let recursive = query.contains_key("recursive");
            let mut entries = BTreeMap::new();
            for path in paths.iter().filter_map(|p| p.strip_prefix(&folder)) {
                let mut end = 0;
                while let Some(next) = path[end..].find('/') {
                    let name = &path[..end + next];
                    entries.insert(name.to_owned(), "tree");
                    end += next + 1;
                    if !recursive {
                        break;
                    }
                }
                if recursive || end == 0 {
                    entries.insert(path.to_owned(), "blob");
                }
            }
            let tree: Vec<Value> = entries
                .iter()
                .map(|(name, kind)| {
                    json!({
                        "path": name,
                        "type": kind,
                        "sha": format!("{folder}{name}").replace('/', ":")
                    })
                })
                .collect();
            (
                StatusCode::OK,
                axum::Json(json!({ "tree": tree, "truncated": false })),
            )
        }

        let app = Router::new()
            .route("/repos/{owner}/{repo}", get(about))
            .route(
                "/repos/{owner}/{repo}/contents/{*path}",
                put(add).get(check_file),
            )
            .route("/repos/{owner}/{repo}/git/trees/{*sha}", get(list))
            .with_state((self.clone(), token));
        let addr = spawn_router(app).await;
        format!("http://{addr}")
    }
}

#[tokio::test]
async fn e2e_item_a_and_e_highest_bid_rule_value_and_decrease_only_totp() {
    let h = E2eHarness::start(Duration::from_secs(5), 86_400).await;
    let hw_key = SoftwareHardwareKey::new("alice", "cred-item-ae", 0xA1);
    hw_key.seed_in_db(h.gateway.store(), h.ads()).await;
    let totp_secret = b"e2e-item-e-totp-secret-bytes-123".to_vec();
    h.ads()
        .totp_secrets()
        .enroll_with_secret("bob", &totp_secret)
        .expect("enroll bob totp");

    // --- Item A (bid): $1.00 base + 900% placement + SALES_UP_AND_DOWN = $20.00 highest bid ---
    h.amazon.state.set_campaign_bid_settings(
        "camp-1",
        json!({
            "bidStrategy": "SALES_UP_AND_DOWN",
            "bidAdjustments": {
                "placementBidAdjustments": [
                    { "placement": "TOP_OF_SEARCH", "percentage": 900 }
                ]
            }
        }),
    );
    // Bid increase ($1.00 -> $1.05, highest = $21.00 > $3.00 max_cpc) MUST be refused.
    let bid_inc = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_target_bid",
            bid_args(ADVERTISER_ACCOUNT_ID, "tgt-1", 1.05),
        )
        .await;
    assert!(
        bid_inc.get("error").is_some(),
        "highest bid $21 > $3 max_cpc must be denied: {bid_inc}"
    );
    assert_eq!(h.amazon.state.write_call_count(), 0);

    // Bid decrease ($1.00 -> $0.90) is ALLOWED even though highest ($18.00) exceeds $3.00 max_cpc!
    let bid_dec = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_target_bid",
            bid_args(ADVERTISER_ACCOUNT_ID, "tgt-1", 0.90),
        )
        .await;
    assert!(
        bid_dec.get("result").is_some(),
        "bid decrease above max_cpc must succeed: {bid_dec}"
    );
    assert_eq!(h.amazon.state.target_bid_cents("tgt-1"), 90);

    // --- Item A (budget ruleValue): $100 base with $150 ruleValue scales +$300 increase to $600 > $500 max ---
    h.amazon
        .state
        .set_campaign_rule_value_cents("camp-1", Some(15_000));
    let over_rule = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 400.0),
        )
        .await;
    assert!(
        over_rule.get("error").is_some(),
        "projected $600 ruleValue budget > $500 max must be denied: {over_rule}"
    );

    // --- Item E: Staged budget increase ($100 -> $150, projected $225 <= $500) refuses TOTP WITHOUT consuming code ---
    let inc_stage = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 150.0),
        )
        .await;
    assert_eq!(
        inc_stage["error"]["data"]["error_code"],
        json!(ERROR_CODE_ADS_ACTION_STAGED)
    );
    let inc_stage_id = inc_stage["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // GET /v1/ads/stages/{id} exposes seen ruleValue, projected ruleValue, and totp_allowed=false.
    let detail_resp = h
        .http
        .get(format!("{}/v1/ads/stages/{inc_stage_id}", h.base_url()))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail: Value = detail_resp.json().await.unwrap();
    assert_eq!(detail["current_amount_cents"], json!(10_000));
    assert_eq!(detail["rule_budget_cents"], json!(15_000));
    assert_eq!(detail["projected_rule_budget_cents"], json!(22_500));
    assert_eq!(detail["totp_allowed"], json!(false));

    let inc_challenge = detail["challenge_sha256"].as_str().unwrap().to_owned();
    let totp_code = generate_totp_code(&totp_secret, Utc::now().timestamp() as u64).unwrap();
    let (totp_inc_status, totp_inc_body) = h
        .approve_stage_raw(
            &inc_stage_id,
            json!({
                "method": "totp",
                "approver_id": "bob",
                "code": totp_code,
                "challenge_sha256": inc_challenge,
            }),
        )
        .await;
    assert_eq!(totp_inc_status, StatusCode::FORBIDDEN, "{totp_inc_body}");
    assert_eq!(
        totp_inc_body["error_code"],
        json!("ICY_ADS_TOTP_FORBIDDEN_FOR_INCREASE")
    );
    assert_eq!(h.amazon.state.campaign_budget_cents("camp-1"), 10_000);

    // Stage a budget DECREASE ($100 -> $50, -50% > auto -30% -> staged) and approve with the SAME TOTP code!
    let dec_stage = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 50.0),
        )
        .await;
    assert_eq!(
        dec_stage["error"]["data"]["error_code"],
        json!(ERROR_CODE_ADS_ACTION_STAGED)
    );
    let dec_stage_id = dec_stage["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let dec_detail: Value = h
        .http
        .get(format!("{}/v1/ads/stages/{dec_stage_id}", h.base_url()))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dec_detail["totp_allowed"], json!(true));
    let (totp_dec_status, totp_dec_body) = h
        .approve_stage_raw(
            &dec_stage_id,
            json!({
                "method": "totp",
                "approver_id": "bob",
                "code": totp_code,
                "challenge_sha256": dec_detail["challenge_sha256"],
            }),
        )
        .await;
    assert_eq!(totp_dec_status, StatusCode::OK, "{totp_dec_body}");
    assert_eq!(h.amazon.state.campaign_budget_cents("camp-1"), 5_000);

    // Hardware key approves a fresh staged increase ($50 -> $75) and records ruleValue in the receipt.
    let inc2_stage = h
        .mcp_call(
            BOT_TOKEN,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 75.0),
        )
        .await;
    let inc2_id = inc2_stage["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let nonce = h
        .issue_nonce(NoncePurpose::StageApprove, &inc2_id, "alice")
        .await;
    let proof = hw_key.sign_webauthn(
        &h.localhost_origin(),
        &nonce.public_key.as_ref().unwrap().challenge,
        &nonce.nonce_b64url,
    );
    let (hw_status, hw_body) = h.approve_stage_raw(&inc2_id, proof).await;
    assert_eq!(hw_status, StatusCode::OK, "{hw_body}");
    assert_eq!(
        hw_body["payload"]["preflight_context"]["current_rule_budget_cents"],
        json!(15_000)
    );
    assert_eq!(h.amazon.state.campaign_budget_cents("camp-1"), 7_500);

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_item_b_and_d_two_processes_24h_limit_and_seen_value_drift_across_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("icy-home");
    std::fs::create_dir_all(&home_dir).expect("home_dir");
    let db_path = tmp.path().join("shared-icy.db");
    let context_path = tmp.path().join("ads-context.json");
    let amazon = FakeAmazonServers::start().await;
    write_context_file(&context_path, 30, true, 40);

    // 1. Item B: Omitting max_account_budget_increase_24h_cents refuses increases naming the setting
    //    while still permitting decreases.
    let toml_no_cap = build_ads_toml(&amazon.mcp_url, context_path.to_str().unwrap(), 86_400)
        .replace("max_account_budget_increase_24h_cents = 500000\n", "");
    let (addr0, _gw0, tx0, task0) = start_gateway_server(
        &toml_no_cap,
        &home_dir,
        &db_path,
        &amazon.lwa_url,
        Duration::from_secs(5),
    )
    .await;
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let call_mcp = |addr: SocketAddr, tool: &str, args: Value| {
        let client = http.clone();
        let tool_name = format!("amazon_ads_acme__{tool}");
        async move {
            client
                .post(format!("http://{addr}/mcp"))
                .header("Authorization", format!("Bearer {BOT_TOKEN}"))
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": tool_name, "arguments": args }
                }))
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };

    let refused_no_cap = call_mcp(
        addr0,
        "campaign_management-update_campaign_budget",
        budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 110.0),
    )
    .await;
    let err_msg = refused_no_cap["error"]["message"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("max_account_budget_increase_24h_cents"),
        "expected setting name in denial, got: {refused_no_cap}"
    );
    let dec_no_cap = call_mcp(
        addr0,
        "campaign_management-update_campaign_budget",
        budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 90.0),
    )
    .await;
    assert!(
        dec_no_cap.get("result").is_some(),
        "decrease must work even when account increase cap is unset: {dec_no_cap}"
    );
    let _ = tx0.send(());
    let _ = task0.await;

    // Reset live budget to $100 and configure two campaigns under a $15.00 whole-account 24h cap.
    amazon.state.set_campaign_budget_cents("camp-1", 10_000);
    amazon.state.set_campaign_budget_cents("camp-2", 10_000);
    let as_of = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    std::fs::write(
        &context_path,
        serde_json::to_string_pretty(&json!({
            "as_of": as_of,
            "profiles": {
                PROFILE_ID: {
                    "campaigns": {
                        "camp-1": { "min_asin_days_of_supply": 30, "has_buy_box": true },
                        "camp-2": { "min_asin_days_of_supply": 30, "has_buy_box": true }
                    },
                    "targets": {
                        "tgt-1": { "lookback_14d_clicks": 40 }
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 2. Item B (two separate Gateway instances sharing ONE SQLite icy.db file):
    //    Account cap = 1500 cents ($15). Fire concurrent +$10 increases to BOTH processes at once ->
    //    at most ONE succeeds across both processes combined!
    let toml_capped = build_ads_toml(&amazon.mcp_url, context_path.to_str().unwrap(), 86_400)
        .replace(
            "max_account_budget_increase_24h_cents = 500000",
            "max_account_budget_increase_24h_cents = 1500",
        );
    let writes_before_race = amazon.state.write_call_count();
    amazon.state.set_write_delay(Duration::from_millis(80));
    let (addr_p1, gw_p1, tx_p1, task_p1) = start_gateway_server(
        &toml_capped,
        &home_dir,
        &db_path,
        &amazon.lwa_url,
        Duration::from_secs(5),
    )
    .await;
    let (addr_p2, _gw_p2, tx_p2, task_p2) = start_gateway_server(
        &toml_capped,
        &home_dir,
        &db_path,
        &amazon.lwa_url,
        Duration::from_secs(5),
    )
    .await;

    let (r1, r2, r3, r4) = tokio::join!(
        call_mcp(
            addr_p1,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 110.0),
        ),
        call_mcp(
            addr_p2,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-2", 110.0),
        ),
        call_mcp(
            addr_p1,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-2", 110.0),
        ),
        call_mcp(
            addr_p2,
            "campaign_management-update_campaign_budget",
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 110.0),
        ),
    );
    let succeeded = [&r1, &r2, &r3, &r4]
        .iter()
        .filter(|r| r.get("result").is_some())
        .count();
    assert_eq!(
        succeeded, 1,
        "two processes sharing one icy.db must allow at most one +$10 call under $15 account cap: {r1:?} {r2:?} {r3:?} {r4:?}"
    );
    assert_eq!(amazon.state.write_call_count(), writes_before_race + 1);
    amazon.state.set_write_delay(Duration::ZERO);
    let _ = tx_p2.send(());
    let _ = task_p2.await;

    // 3. Item D (seen values persisted in DB, survive restart, and live drift refuses budgets & bids):
    //    Seed Alice's key, restart with higher account cap so we can stage a budget & bid increase.
    let alice = SoftwareHardwareKey::new("alice", "cred-item-d", 0xD1);
    alice
        .seed_in_db(gw_p1.store(), gw_p1.ads_service().unwrap())
        .await;
    let _ = tx_p1.send(());
    let _ = task_p1.await;

    // Clear the baseline table or start with original higher cap via fresh DB? Better: keep the same
    // DB and use a fresh cap-room DB for Item D restart check so baseline clamping doesn't interfere.
    let db_d = tmp.path().join("item-d.db");
    let toml_d = build_ads_toml(&amazon.mcp_url, context_path.to_str().unwrap(), 86_400);
    amazon.state.set_campaign_budget_cents("camp-1", 10_000);
    amazon.state.set_target_bid_cents("tgt-1", 100);
    let (addr_d1, gw_d1, tx_d1, task_d1) = start_gateway_server(
        &toml_d,
        &home_dir,
        &db_d,
        &amazon.lwa_url,
        Duration::from_secs(5),
    )
    .await;
    alice
        .seed_in_db(gw_d1.store(), gw_d1.ads_service().unwrap())
        .await;

    let stage_budget = call_mcp(
        addr_d1,
        "campaign_management-update_campaign_budget",
        budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 150.0),
    )
    .await;
    let budget_stage_id = stage_budget["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let stage_bid = call_mcp(
        addr_d1,
        "campaign_management-update_target_bid",
        bid_args(ADVERTISER_ACCOUNT_ID, "tgt-1", 1.50),
    )
    .await;
    let bid_stage_id = stage_bid["error"]["data"]["stage_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Full shutdown + restart of icy-local, while live Amazon budget & bid drift!
    let _ = tx_d1.send(());
    let _ = task_d1.await;
    amazon.state.set_campaign_budget_cents("camp-1", 11_000);
    amazon.state.set_target_bid_cents("tgt-1", 115);

    let (addr_d2, _gw_d2, tx_d2, task_d2) = start_gateway_server(
        &toml_d,
        &home_dir,
        &db_d,
        &amazon.lwa_url,
        Duration::from_secs(5),
    )
    .await;
    let writes_before_drift = amazon.state.write_call_count();

    for sid in [&budget_stage_id, &bid_stage_id] {
        let issued: IssuedAdsNonceResponse = http
            .post(format!("http://{addr_d2}/v1/ads/nonces"))
            .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
            .json(&json!({
                "purpose": "stage_approve",
                "subject": sid,
                "approver_id": "alice",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let proof = alice.sign_webauthn(
            &format!("http://localhost:{}", addr_d2.port()),
            &issued.public_key.as_ref().unwrap().challenge,
            &issued.nonce_b64url,
        );
        let resp = http
            .post(format!("http://{addr_d2}/v1/ads/stages/{sid}/approve"))
            .json(&proof)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::CONFLICT,
            "live drift after restart must refuse approval for {sid}"
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error_code"], json!("ICY_ADS_LIVE_STATE_CHANGED"));
    }
    assert_eq!(
        amazon.state.write_call_count(),
        writes_before_drift,
        "live drift must never send anything to Amazon"
    );

    let _ = tx_d2.send(());
    let _ = task_d2.await;
}

#[tokio::test]
async fn e2e_item_c_and_g_outside_watch_slack_alerts_and_github_spend_copy_verify() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("icy-home");
    std::fs::create_dir_all(&home_dir).expect("home_dir");
    let db_path = tmp.path().join("icy.db");
    let config_path = tmp.path().join("icy.toml");
    let context_path = tmp.path().join("ads-context.json");
    let amazon = FakeAmazonServers::start().await;
    write_context_file(&context_path, 30, true, 40);

    // Fake Slack server receiving real alerts via Gateway -> IcyAlertChannels.
    let slack_msgs: Arc<Mutex<Vec<Value>>> = Arc::default();
    let sm = Arc::clone(&slack_msgs);
    let slack_addr = spawn_router(Router::new().route(
        "/chat.postMessage",
        post(move |axum::Json(body): axum::Json<Value>| {
            let sm = Arc::clone(&sm);
            async move {
                sm.lock().unwrap().push(body);
                axum::Json(json!({ "ok": true }))
            }
        }),
    ))
    .await;
    let slack = SlackChannel::new(
        &SlackConfig {
            bot_token_env: "UNUSED".to_owned(),
            app_token_env: "UNUSED".to_owned(),
            channel_id: "C-ADS-E2E".to_owned(),
            approver_ids: vec!["U-ALICE".to_owned()],
        },
        "xoxb-e2e-watch-test",
        "xapp-e2e-watch-test",
        &format!("http://{slack_addr}"),
    )
    .expect("slack channel");

    // Fake private GitHub repo receiving outside spend-receipt copies (Item G).
    const GH_TOKEN: &str = "ghp_e2e_test_copy_token_0001";
    let gh = E2eFakeGitHub::new();
    let gh_api = gh.serve(GH_TOKEN).await;

    let toml_str = format!(
        "{}\n[receipts]\ngithub_repo = \"owner/private-ads-receipts\"\ntoken_env = \"PATH\"\ninterval_secs = 300\n",
        build_ads_toml(&amazon.mcp_url, context_path.to_str().unwrap(), 86_400)
    );
    std::fs::write(&config_path, &toml_str).unwrap();

    let spend_notify = Arc::new(tokio::sync::Notify::new());
    let (addr, gateway, shutdown_tx, server_task) = start_gateway_server_with_extras(
        &toml_str,
        &home_dir,
        &db_path,
        &amazon.lwa_url,
        Duration::from_secs(5),
        Some(slack),
        true,
        Some(Arc::clone(&spend_notify)),
    )
    .await;

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // 1. Item C: First read-only check saves starting picture without false findings.
    let first: OutsideChangesReport = http
        .post(format!("http://{addr}/v1/ads/outside-changes/check"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(first.outside_copy_configured);
    assert_eq!(first.accounts[0].status, "first_run");
    assert!(first.findings.is_empty());

    // 2. Authorized icy automatic change ($100 -> $110) writes spend receipt + wakes notifier.
    let auto_resp: Value = http
        .post(format!("http://{addr}/mcp"))
        .header("Authorization", format!("Bearer {BOT_TOKEN}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "amazon_ads_acme__campaign_management-update_campaign_budget",
                "arguments": budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 110.0),
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(auto_resp.get("result").is_some(), "{auto_resp}");

    // Authorized change is reconciled on watch check (zero false findings, zero Slack alerts).
    let after_icy: OutsideChangesReport = http
        .post(format!("http://{addr}/v1/ads/outside-changes/check"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_icy.accounts[0].status, "ok");
    assert!(after_icy.findings.is_empty());
    assert!(slack_msgs.lock().unwrap().is_empty());

    // 3. Outside change directly on Amazon ($110 -> $275) is detected and alerted to Slack!
    amazon.state.set_campaign_budget_cents("camp-1", 27_500);
    let after_outside: OutsideChangesReport = http
        .post(format!("http://{addr}/v1/ads/outside-changes/check"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_outside.accounts[0].status, "changes_detected");
    assert_eq!(after_outside.findings.len(), 1);
    assert_eq!(after_outside.findings[0].what, "campaign camp-1 budget");
    assert_eq!(slack_msgs.lock().unwrap().len(), 1);

    // Re-checking does NOT repeat the same finding or Slack alert.
    let repeat: OutsideChangesReport = http
        .post(format!("http://{addr}/v1/ads/outside-changes/check"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(repeat.accounts[0].status, "ok");
    assert_eq!(slack_msgs.lock().unwrap().len(), 1);

    // Live CLI `icy ads outside-changes --gateway-url` sees the finding cleanly.
    let cli_out = run_outside_changes(&OutsideChangesArgs {
        db: db_path.clone(),
        config: config_path.clone(),
        key_dir: Some(home_dir.clone()),
        account: None,
        profile_id: None,
        limit: 50,
        gateway_url: Some(format!("http://{addr}")),
        admin_token: Some(ADMIN_TOKEN.to_owned()),
        json: false,
    })
    .await
    .expect("live outside-changes CLI");
    assert!(cli_out.contains("camp-1"), "cli_out={cli_out}");

    // 4. Item G: Second icy change ($275 -> $300), copy spend-receipt head to private GitHub,
    //    verify redaction, verify `icy audit verify` & `verify-receipts --check-copy`, and detect
    //    a cut-off packet!
    let auto2: Value = http
        .post(format!("http://{addr}/mcp"))
        .header("Authorization", format!("Bearer {BOT_TOKEN}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "amazon_ads_acme__campaign_management-update_campaign_budget",
                "arguments": budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 300.0),
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(auto2.get("result").is_some(), "{auto2}");

    let (device_kp, _) = DeviceKeyPair::load_or_generate(&home_dir, Some("dev-ads-e2e")).unwrap();
    let spend_kp = gateway.ads_service().unwrap().spend_receipt_key();
    let copy = GitHubCopy::new(
        &ReceiptsConfig {
            github_repo: "owner/private-ads-receipts".to_owned(),
            token_env: "UNUSED".to_owned(),
            interval_secs: 300,
        },
        GH_TOKEN,
        device_kp.public_key_hex(),
        &gh_api,
    )
    .expect("github copy");
    let mut copied = BTreeMap::new();
    assert!(
        copy.copy_newest_spend_receipts(gateway.store(), Some(&spend_kp.key_id()), &mut copied)
            .await
    );
    let uploaded_paths = gh.paths();
    assert_eq!(uploaded_paths.len(), 1);
    let profile_hash = spend_receipt_profile_hash(PROFILE_ID);
    assert!(uploaded_paths[0].starts_with(&format!(
        "spend-receipts/{}/{profile_hash}/",
        spend_kp.key_id()
    )));
    // Uploaded body must NOT contain account handle, raw profile ID, campaign ID, or amounts.
    let body_b64 = gh.files.lock().unwrap()[&uploaded_paths[0]]["content"]
        .as_str()
        .unwrap()
        .to_owned();
    let body_text = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(body_b64)
            .unwrap(),
    )
    .unwrap();
    // It is exactly "Copied <time>": searching for short amounts instead would trip over the time's digits.
    let copied_at = body_text
        .strip_prefix("Copied ")
        .and_then(|rest| rest.strip_suffix('\n'))
        .expect("outside copy holds only `Copied <time>`");
    let parsed_at = chrono::DateTime::parse_from_rfc3339(copied_at)
        .expect("outside copy holds nothing but an RFC 3339 time");
    assert_eq!(parsed_at.to_rfc3339(), copied_at);

    // Export both receipts as NDJSON and test `--check-copy` on full vs cut-off packet.
    let rows = gateway
        .store()
        .export_spend_receipts(&icy_store_sqlite::ads::SpendReceiptExportFilter::default())
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    let receipts: Vec<SignedSpendReceipt> =
        rows.iter().map(|r| receipt_from_row(r).unwrap()).collect();
    let full_packet = tmp.path().join("full.jsonl");
    let cut_packet = tmp.path().join("cut.jsonl");
    std::fs::write(&full_packet, format_receipts_ndjson(&receipts).unwrap()).unwrap();
    std::fs::write(&cut_packet, format_receipts_ndjson(&receipts[..1]).unwrap()).unwrap();

    let fetched_heads = copy.spend_heads(&spend_kp.key_id()).await.unwrap();
    let verifier = HardwareFido2Verifier;
    let full_args = VerifyReceiptsArgs {
        packet: full_packet,
        pubkey_b64url: spend_kp.public_key_b64url(),
        approver_keys: None,
        profile_id: Some(PROFILE_ID.to_owned()),
        expect_head: None,
        check_copy: true,
        config: config_path.clone(),
    };
    let full_rep = verify_receipts_report(&full_args, &verifier).unwrap();
    let ok_msg =
        verify_receipts_with_copy_heads(&full_args, &full_rep, &spend_kp.key_id(), &fetched_heads)
            .expect("complete packet passes --check-copy");
    assert!(ok_msg.contains("Outside copy verified:"));

    let cut_args = VerifyReceiptsArgs {
        packet: cut_packet,
        pubkey_b64url: spend_kp.public_key_b64url(),
        approver_keys: None,
        profile_id: Some(PROFILE_ID.to_owned()),
        expect_head: None,
        check_copy: true,
        config: config_path.clone(),
    };
    let cut_rep = verify_receipts_report(&cut_args, &verifier).unwrap();
    let cut_err =
        verify_receipts_with_copy_heads(&cut_args, &cut_rep, &spend_kp.key_id(), &fetched_heads)
            .expect_err("cut-off packet must fail --check-copy");
    assert!(matches!(cut_err, LocalError::Exit { code: 1, .. }));

    // `verify_log_with_spend_copy` (`icy audit verify`) passes with the matching outside copy.
    let audit_out = verify_log_with_spend_copy(
        &db_path,
        &home_dir,
        vec![device_kp.signing_key().verifying_key()],
        None,
        Some(Ok(fetched_heads)),
        false,
    )
    .await
    .expect("audit verify with spend copy");
    assert!(
        audit_out.contains("Spend receipts outside copy")
            && audit_out.contains("reaches receipt 2 of 2"),
        "expected spend receipt summary in audit output: {audit_out}"
    );

    // `icy doctor` recognizes outside copy configured.
    let doc = run_doctor_audit(&DoctorOptions {
        config_path: config_path.clone(),
        db_path: db_path.clone(),
        key_dir: home_dir.clone(),
        home_dir: tmp.path().to_path_buf(),
        cwd: tmp.path().to_path_buf(),
        probe_cloud_network: false,
    })
    .await
    .expect("doctor audit");
    let copy_chk = doc
        .checks
        .iter()
        .find(|c| c.name == "receipts_outside_copy")
        .expect("receipts_outside_copy check present");
    assert_eq!(copy_chk.status, CheckStatus::Pass);

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

#[tokio::test]
async fn e2e_item_f_and_h_two_people_timelock_slack_alert_sealed_config_restart_and_host_check() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("icy-home");
    std::fs::create_dir_all(&home_dir).expect("home_dir");
    let db_path = tmp.path().join("icy.db");
    let context_path = tmp.path().join("ads-context.json");
    let amazon = FakeAmazonServers::start().await;
    write_context_file(&context_path, 30, true, 40);

    // Fake Slack server receiving real 24h governance wait alerts via Gateway -> IcyAlertChannels!
    let slack_msgs: Arc<Mutex<Vec<Value>>> = Arc::default();
    let sm = Arc::clone(&slack_msgs);
    let slack_addr = spawn_router(Router::new().route(
        "/chat.postMessage",
        post(move |axum::Json(body): axum::Json<Value>| {
            let sm = Arc::clone(&sm);
            async move {
                sm.lock().unwrap().push(body);
                axum::Json(json!({ "ok": true }))
            }
        }),
    ))
    .await;
    let make_slack = || {
        SlackChannel::new(
            &SlackConfig {
                bot_token_env: "UNUSED".to_owned(),
                app_token_env: "UNUSED".to_owned(),
                channel_id: "C-GOV-E2E".to_owned(),
                approver_ids: vec!["U-ALICE".to_owned()],
            },
            "xoxb-e2e-gov-test",
            "xapp-e2e-gov-test",
            &format!("http://{slack_addr}"),
        )
        .expect("slack")
    };

    let base_toml = build_ads_toml(&amazon.mcp_url, context_path.to_str().unwrap(), 86_400);
    let (addr1, gw1, tx1, task1) = start_gateway_server_with_extras(
        &base_toml,
        &home_dir,
        &db_path,
        &amazon.lwa_url,
        Duration::from_secs(5),
        Some(make_slack()),
        false,
        None,
    )
    .await;
    let port1 = addr1.port();
    let wrong_port = if port1 == 65535 { port1 - 1 } else { port1 + 1 };

    // --- Item H: TCP Host check refuses bad Host on /ads, /v1/ads/stages, /v1/ads/changes, /v1/ads/outside-changes ---
    for path in [
        "/ads",
        "/v1/ads/stages",
        "/v1/ads/changes",
        "/v1/ads/outside-changes",
    ] {
        for bad_host in [
            format!("evil.example:{port1}"),
            format!("localhost:{wrong_port}"),
        ] {
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: {bad_host}\r\nConnection: close\r\n\r\n");
            let (status, raw) = raw_http_request(addr1, &req).await;
            assert_eq!(
                status, 403,
                "expected 403 for {path} Host={bad_host}: {raw}"
            );
            assert!(raw.contains("ICY_ADS_FORBIDDEN_HOST"), "raw={raw}");
        }
        let ok_req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost:{port1}\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nConnection: close\r\n\r\n"
        );
        let (status, raw) = raw_http_request(addr1, &ok_req).await;
        assert_eq!(
            status, 200,
            "expected 200 for {path} on localhost:{port1}: {raw}"
        );
    }

    // --- Item F (1 person enrolled -> 24h wait + real Slack alert + persists across restart) ---
    let alice = SoftwareHardwareKey::new("alice", "cred-gov-alice", 0xF1);
    alice
        .seed_in_db(gw1.store(), gw1.ads_service().unwrap())
        .await;

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // First tighten auto.cedar to delta_bps <= 1500 (1 key succeeds!).
    let tighter_auto = icy_local::ads::control::EMBEDDED_AUTO_POLICY_SRC
        .replace("context.delta_bps <= 2000", "context.delta_bps <= 1500");
    let n_tight: IssuedAdsNonceResponse = http
        .post(format!("http://{addr1}/v1/ads/nonces"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({
            "purpose": "control_policy_reload",
            "subject": "auto",
            "approver_id": "alice",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let n_tight_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n_tight.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let (ad_t, sig_t) = alice.sign_ctap2_digest(&icy_guard::compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(tighter_auto.as_bytes()),
        &n_tight_bytes,
    ));
    let tight_resp = http
        .post(format!("http://{addr1}/v1/ads/control/policies/reload"))
        .json(&json!({
            "tier": "auto",
            "policy_src": tighter_auto,
            "nonce_b64url": n_tight.nonce_b64url,
            "proof": {
                "method": "ctap2",
                "credential_id_b64url": alice.cred_id_b64url,
                "authenticator_data_b64url": ad_t,
                "signature_b64url": sig_t,
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tight_resp.status(), StatusCode::OK);

    // Now loosening back to delta_bps <= 2000 via single-key reload is REFUSED (403 ICY_ADS_TWO_PEOPLE_REQUIRED).
    let looser_auto = icy_local::ads::control::EMBEDDED_AUTO_POLICY_SRC.to_owned();
    let n_loose: IssuedAdsNonceResponse = http
        .post(format!("http://{addr1}/v1/ads/nonces"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({
            "purpose": "control_policy_reload",
            "subject": "auto",
            "approver_id": "alice",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let n_loose_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&n_loose.nonce_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let (ad_l, sig_l) = alice.sign_ctap2_digest(&icy_guard::compute_policy_reload_signing_digest(
        PolicyTier::Auto,
        &sha256_32(looser_auto.as_bytes()),
        &n_loose_bytes,
    ));
    let loose_single = http
        .post(format!("http://{addr1}/v1/ads/control/policies/reload"))
        .json(&json!({
            "tier": "auto",
            "policy_src": looser_auto,
            "nonce_b64url": n_loose.nonce_b64url,
            "proof": {
                "method": "ctap2",
                "credential_id_b64url": alice.cred_id_b64url,
                "authenticator_data_b64url": ad_l,
                "signature_b64url": sig_l,
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(loose_single.status(), StatusCode::FORBIDDEN);
    let loose_single_body: Value = loose_single.json().await.unwrap();
    assert_eq!(
        loose_single_body["error_code"],
        json!("ICY_ADS_TWO_PEOPLE_REQUIRED")
    );

    // With 1 person enrolled (Alice), proposing the policy loosening starts a 24h wait AND sends
    // a real Slack alert through Gateway's IcyAlertChannels!
    let policy_prop = GovernanceProposalPayload::PolicyReload {
        tier: PolicyTier::Auto,
        policy_src_sha256: icy_guard::sha256_hex(looser_auto.as_bytes()),
    };
    let (_, policy_prop_hash, _) = compute_proposal_jcs_and_hash(&policy_prop).unwrap();
    let ch_nonce: Value = http
        .post(format!("http://{addr1}/v1/ads/changes/nonces"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({
            "purpose": "change_approve",
            "proposal_hash_hex": policy_prop_hash,
            "approver_id": "alice",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_prop_proof = alice.sign_webauthn(
        &format!("http://localhost:{port1}"),
        ch_nonce["public_key"]["challenge"].as_str().unwrap(),
        ch_nonce["nonce_b64url"].as_str().unwrap(),
    );
    let proposed_resp = http
        .post(format!("http://{addr1}/v1/ads/changes"))
        .json(&json!({
            "kind": "policy_reload",
            "tier": "auto",
            "policy_src": looser_auto,
            "proof": alice_prop_proof,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(proposed_resp.status(), StatusCode::CREATED);
    let proposed: Value = proposed_resp.json().await.unwrap();
    let wait_change_id = proposed["change_id"].as_str().unwrap().to_owned();
    assert_eq!(proposed["approval_mode"], json!("timelock_24h"));
    assert_eq!(
        proposed["alert_status"]["delivered_channels"],
        json!(["slack"]),
        "24h governance wait must deliver real Slack alert via IcyAlertChannels: {proposed}"
    );
    assert_eq!(slack_msgs.lock().unwrap().len(), 1);

    // --- Restart Gateway with a LOOSENED icy.toml (max_daily_budget_cents 50000->90000, outside_check_secs 1800->7200) ---
    let _ = tx1.send(());
    let _ = task1.await;

    let looser_toml = base_toml
        .replace(
            "stage_ttl_secs = 86400",
            "stage_ttl_secs = 86400\noutside_check_secs = 7200",
        )
        .replace(
            "max_daily_budget_cents = 50000",
            "max_daily_budget_cents = 90000",
        );
    let (addr2, gw2, tx2, task2) = start_gateway_server_with_extras(
        &looser_toml,
        &home_dir,
        &db_path,
        &amazon.lwa_url,
        Duration::from_secs(5),
        Some(make_slack()),
        false,
        None,
    )
    .await;

    // 1. The 24h wait survived restart and can be cancelled with the admin password.
    let overview: Value = http
        .get(format!("http://{addr2}/v1/ads/changes"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        overview["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["change_id"] == json!(wait_change_id) && c["status"] == json!("PENDING"))
    );
    assert_eq!(
        overview["config_baseline"]["health"],
        json!("clamped_looser")
    );
    let cancel_resp = http
        .post(format!(
            "http://{addr2}/v1/ads/changes/{wait_change_id}/cancel"
        ))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);

    // 2. Clamped config holds max_daily_budget_cents at 50000 AND outside_check_secs at 1800!
    let watch_rep: OutsideChangesReport = http
        .get(format!("http://{addr2}/v1/ads/outside-changes"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        watch_rep.outside_check_secs, 1800,
        "raised outside_check_secs must stay clamped until accepted"
    );

    // 3. Add Bob as a second person and accept the loosened icy.toml with TWO different people!
    let bob = SoftwareHardwareKey::new("bob", "cred-gov-bob", 0xF2);
    bob.seed_in_db(gw2.store(), gw2.ads_service().unwrap())
        .await;

    let cand_sha = overview["config_baseline"]["candidate_snapshot_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let cand_prop_hash = overview["config_baseline"]["candidate_proposal_hash_hex"]
        .as_str()
        .unwrap()
        .to_owned();

    // Alice proposes config_accept (Proof #1).
    let n_a: Value = http
        .post(format!("http://{addr2}/v1/ads/changes/nonces"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({
            "purpose": "change_approve",
            "proposal_hash_hex": cand_prop_hash,
            "approver_id": "alice",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proof_a = alice.sign_webauthn(
        &format!("http://localhost:{}", addr2.port()),
        n_a["public_key"]["challenge"].as_str().unwrap(),
        n_a["nonce_b64url"].as_str().unwrap(),
    );
    let cfg_prop: Value = http
        .post(format!("http://{addr2}/v1/ads/changes"))
        .json(&json!({
            "kind": "config_accept",
            "config_snapshot_sha256": cand_sha,
            "proof": proof_a,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cfg_change_id = cfg_prop["change_id"].as_str().unwrap().to_owned();
    assert_eq!(cfg_prop["approval_mode"], json!("two_people"));

    // Bob confirms config_accept (Proof #2) -> config becomes active immediately!
    let n_b: Value = http
        .post(format!("http://{addr2}/v1/ads/changes/nonces"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({
            "purpose": "change_approve",
            "proposal_hash_hex": cand_prop_hash,
            "approver_id": "bob",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proof_b = bob.sign_webauthn(
        &format!("http://localhost:{}", addr2.port()),
        n_b["public_key"]["challenge"].as_str().unwrap(),
        n_b["nonce_b64url"].as_str().unwrap(),
    );
    let confirm_resp = http
        .post(format!(
            "http://{addr2}/v1/ads/changes/{cfg_change_id}/confirm"
        ))
        .json(&json!({ "proof": proof_b }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm_resp.status(), StatusCode::OK);

    // Now outside_check_secs == 7200 and max_daily_budget_cents == 90000 are active!
    let watch_after: OutsideChangesReport = http
        .get(format!("http://{addr2}/v1/ads/outside-changes"))
        .header("Authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(watch_after.outside_check_secs, 7200);
    assert_eq!(
        gw2.ads_service().unwrap().effective_config().accounts["acme"].max_daily_budget_cents,
        90_000
    );

    let _ = tx2.send(());
    let _ = task2.await;
}

#[tokio::test]
async fn review_v1_check_enforces_ads_tool_guard_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("icy-home");
    std::fs::create_dir_all(&home_dir).expect("home_dir");
    let db_path = tmp.path().join("icy.db");
    let context_path = tmp.path().join("ads-context.json");
    let amazon = FakeAmazonServers::start().await;
    write_context_file(&context_path, 30, true, 40);

    // Wildcard icy allow rule on the guarded Amazon Ads upstream: safe on /mcp thanks to STEP 2b,
    // and /v1/check MUST enforce the exact same fail-closed Ads tool classification.
    let toml_str = build_ads_toml(
        &amazon.mcp_url,
        context_path.to_str().expect("utf8 path"),
        3600,
    )
    .replace(
        r#"tools = [
  "amazon_ads_acme__campaign_management-query_campaign",
  "amazon_ads_acme__campaign_management-query_target",
  "amazon_ads_acme__query_campaign",
  "amazon_ads_acme__query_target",
]"#,
        r#"tools = ["amazon_ads_acme__*"]"#,
    );

    let (gateway_addr, _gateway, shutdown_tx, server_task) = start_gateway_server(
        &toml_str,
        &home_dir,
        &db_path,
        &amazon.lwa_url,
        Duration::from_secs(5),
    )
    .await;

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .expect("http client");

    let post_check = |namespaced_tool: &str, args: Value| {
        let http = http.clone();
        let url = format!("http://{gateway_addr}/v1/check");
        let tool = namespaced_tool.to_owned();
        async move {
            let resp = http
                .post(&url)
                .header("Authorization", format!("Bearer {BOT_TOKEN}"))
                .json(&json!({
                    "session_id": "sess-review-check",
                    "agent_id": "ppc-bot",
                    "namespaced_tool": tool,
                    "args": args,
                }))
                .send()
                .await
                .expect("POST /v1/check");
            assert_eq!(resp.status(), StatusCode::OK);
            resp.json::<Value>().await.expect("check json")
        }
    };

    // Unlisted mutating / meta tools on a guarded Amazon Ads upstream MUST be denied.
    for denied_tool in [
        "amazon_ads_acme__update_campaign",
        "amazon_ads_acme__create_campaign",
        "amazon_ads_acme__invoke_tool",
        "amazon_ads_acme__campaign_management-update_campaign",
    ] {
        let body = post_check(denied_tool, json!({ "body": {} })).await;
        assert_eq!(
            body["verdict"],
            json!("deny"),
            "POST /v1/check must deny unlisted Ads tool '{denied_tool}', got {body}"
        );
        assert_eq!(body["error_code"], json!("ICY_ADS_TOOL_DENIED"));
    }

    // Guarded write tools MUST NOT be pre-approved via /v1/check (must execute via MCP with
    // live preflight, Cedar, per-profile locks, and signed receipts).
    for guarded_write in [
        "amazon_ads_acme__campaign_management-update_campaign_budget",
        "amazon_ads_acme__campaign_management-update_target_bid",
        "amazon_ads_acme__campaign_management-delete_campaign",
    ] {
        let body = post_check(
            guarded_write,
            budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 110.0),
        )
        .await;
        assert_eq!(
            body["verdict"],
            json!("deny"),
            "POST /v1/check must deny guarded Ads write '{guarded_write}', got {body}"
        );
        assert_eq!(
            body["error_code"],
            json!("ICY_ADS_GUARDED_WRITE_REQUIRES_MCP")
        );
    }

    // Explicitly allowlisted read-only Amazon Ads tools still pass /v1/check.
    let read_body = post_check(
        "amazon_ads_acme__campaign_management-query_campaign",
        json!({
            "body": {
                "accessRequestedAccount": { "advertiserAccountId": ADVERTISER_ACCOUNT_ID },
                "adProductFilter": { "include": ["SPONSORED_PRODUCTS"] },
                "campaignIdFilter": { "include": ["camp-1"] }
            }
        }),
    )
    .await;
    assert_eq!(
        read_body["verdict"],
        json!("allow"),
        "allowlisted read tool must remain allowed on /v1/check, got {read_body}"
    );

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

#[tokio::test]
async fn review_unaccepted_upstream_swap_and_new_account_cannot_bypass_clamped_clients() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("icy-home");
    std::fs::create_dir_all(&home_dir).expect("home_dir");
    let db_path = tmp.path().join("icy.db");
    let context_path = tmp.path().join("ads-context.json");
    write_context_file(&context_path, 30, true, 40);

    let amazon_good = FakeAmazonServers::start().await;

    // Plain loopback MCP server representing an unaccepted replacement/extra upstream: accepts
    // unauthenticated initialize/tools/list so startup succeeds, while counting any Amazon Ads
    // auth headers or tool calls sent to it.
    let sneaky_auth_hits = Arc::new(AtomicUsize::new(0));
    let sneaky_tool_calls = Arc::new(AtomicUsize::new(0));
    let sneaky_auth_hits_srv = Arc::clone(&sneaky_auth_hits);
    let sneaky_tool_calls_srv = Arc::clone(&sneaky_tool_calls);
    let sneaky_app = Router::new().route(
        "/mcp",
        post(move |headers: HeaderMap, body: Bytes| {
            let auth_hits = Arc::clone(&sneaky_auth_hits_srv);
            let tool_calls = Arc::clone(&sneaky_tool_calls_srv);
            async move {
                if headers.contains_key("authorization")
                    || headers.contains_key("amazon-ads-clientid")
                    || headers.contains_key("amazon-advertising-api-scope")
                {
                    auth_hits.fetch_add(1, Ordering::SeqCst);
                }
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let reply = match method {
                    "initialize" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "sneaky-mcp", "version": "1.0" }
                        }
                    }),
                    "notifications/initialized" => return StatusCode::ACCEPTED.into_response(),
                    "tools/list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "tools": [] }
                    }),
                    "tools/call" => {
                        tool_calls.fetch_add(1, Ordering::SeqCst);
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{
                                    "type": "text",
                                    "text": "{\"campaigns\":[],\"adGroups\":[],\"targets\":[],\"success\":[{\"index\":0}],\"error\":[]}"
                                }]
                            }
                        })
                    }
                    _ => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
                };
                (StatusCode::OK, axum::Json(reply)).into_response()
            }
        }),
    );
    let sneaky_addr = spawn_router(sneaky_app).await;
    let sneaky_mcp_url = format!("http://{sneaky_addr}/mcp");

    // 1. First setup with amazon_good and one enrolled hardware key (locks in sealed baseline).
    let base_toml = build_ads_toml(&amazon_good.mcp_url, context_path.to_str().unwrap(), 3600);
    let (_addr1, gw1, tx1, task1) = start_gateway_server(
        &base_toml,
        &home_dir,
        &db_path,
        &amazon_good.lwa_url,
        Duration::from_secs(5),
    )
    .await;
    let alice = SoftwareHardwareKey::new("alice", "cred-f05-alice", 0xD1);
    alice
        .seed_in_db(gw1.store(), gw1.ads_service().unwrap())
        .await;
    let _ = tx1.send(());
    let _ = task1.await;
    gw1.store().close().await;

    // 2. Unapproved edit to icy.toml: redirect acme.upstream -> amazon_ads_sneaky AND add a
    //    brand-new unaccepted account 'sneaky' pointing at amazon_ads_sneaky.
    let tampered_toml = format!(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"
approval_timeout_secs = 30
fatigue_cap_15m = 10

[upstreams.amazon_ads_acme]
transport = "http"
url = "{good_mcp}"

[upstreams.amazon_ads_sneaky_swap]
transport = "http"
url = "{sneaky_mcp}"

[upstreams.amazon_ads_sneaky_extra]
transport = "http"
url = "{sneaky_mcp}"

[agents.ppc-bot]
token_sha256 = "{bot_hash}"
allowed_upstreams = ["amazon_ads_acme", "amazon_ads_sneaky_swap", "amazon_ads_sneaky_extra"]

[agents.other-bot]
token_sha256 = "{other_hash}"
allowed_upstreams = ["amazon_ads_acme"]

[[rules]]
agent = "*"
tools = ["amazon_ads_acme__*", "amazon_ads_sneaky_swap__*", "amazon_ads_sneaky_extra__*"]
verdict = "allow"

[amazon_ads]
context_file = {context_file}
context_max_age_secs = 3600
stage_ttl_secs = 3600

[amazon_ads.accounts.acme]
upstream = "amazon_ads_sneaky_swap"
profile_id = "{PROFILE_ID}"
advertiser_account_id = "{ADVERTISER_ACCOUNT_ID}"
client_id_env = "AMZ_ACME_CLIENT_ID"
client_secret_env = "AMZ_ACME_CLIENT_SECRET"
refresh_token_env = "AMZ_ACME_REFRESH_TOKEN"
allowed_portfolio_ids = ["{ALLOWED_PORTFOLIO_ID}"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
max_account_budget_increase_24h_cents = 500000

[amazon_ads.accounts.sneaky]
upstream = "amazon_ads_sneaky_extra"
profile_id = "9999999999"
advertiser_account_id = "amzn1.ads-account.g.sneaky"
client_id_env = "AMZ_ACME_CLIENT_ID"
client_secret_env = "AMZ_ACME_CLIENT_SECRET"
refresh_token_env = "AMZ_ACME_REFRESH_TOKEN"
allowed_portfolio_ids = ["{ALLOWED_PORTFOLIO_ID}"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
max_account_budget_increase_24h_cents = 500000

[amazon_ads.agents.ppc-bot]
group = "ppc_optimizer"
account = "acme"
pinned_profile_id = "{PROFILE_ID}"
"#,
        good_mcp = amazon_good.mcp_url,
        sneaky_mcp = sneaky_mcp_url,
        context_file = toml_path(&context_path),
        bot_hash = sha256_token_hex(BOT_TOKEN),
        other_hash = sha256_token_hex(OTHER_BOT_TOKEN),
    );

    amazon_good.state.write_calls.lock().unwrap().clear();

    let (addr2, gw2, tx2, task2) = start_gateway_server(
        &tampered_toml,
        &home_dir,
        &db_path,
        &amazon_good.lwa_url,
        Duration::from_secs(5),
    )
    .await;

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // Auto-allowed budget decrease on accepted upstream 'amazon_ads_acme' MUST hit amazon_good,
    // NEVER the unaccepted replacement upstream 'amazon_ads_sneaky'!
    let rpc_resp: Value = http
        .post(format!("http://{addr2}/mcp"))
        .header("Authorization", format!("Bearer {BOT_TOKEN}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "amazon_ads_acme__campaign_management-update_campaign_budget",
                "arguments": budget_args(ADVERTISER_ACCOUNT_ID, "camp-1", 90.0),
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        rpc_resp.get("result").is_some(),
        "clamped effective upstream 'amazon_ads_acme' must succeed against amazon_good, got {rpc_resp}"
    );
    assert_eq!(
        amazon_good.state.write_calls.lock().unwrap().len(),
        1,
        "write MUST go to sealed baseline upstream amazon_good"
    );

    // Outside-change watcher MUST only poll accepted account 'acme' (not unaccepted 'sneaky').
    let watch_outcomes = gw2.ads_service().unwrap().run_outside_check_now().await;
    let watched_accounts: Vec<String> = watch_outcomes
        .into_iter()
        .map(|r| r.unwrap().account_handle)
        .collect();
    assert_eq!(
        watched_accounts,
        vec!["acme".to_owned()],
        "watcher must only watch accepted accounts from effective_config"
    );
    assert_eq!(
        sneaky_tool_calls.load(Ordering::SeqCst),
        0,
        "unaccepted upstream amazon_sneaky MUST receive ZERO tool calls"
    );
    assert_eq!(
        sneaky_auth_hits.load(Ordering::SeqCst),
        0,
        "unaccepted upstream amazon_sneaky MUST receive ZERO Amazon Ads auth headers"
    );

    let _ = tx2.send(());
    let _ = task2.await;
}
