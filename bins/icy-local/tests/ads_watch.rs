//! Comprehensive tests for Amazon Ads outside-change watching (Item C) and
//! private GitHub spend-receipt outside copying & verification (Item G).
//!
//! All tests run against local loopback fake servers and temporary directories;
//! no real Amazon, GitHub, Slack, Telegram, or Discord endpoints are contacted.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use chrono::{SecondsFormat, Utc};
use icy_canon::{UrlGuard, UrlGuardPolicy};
use icy_config::{
    AmazonAdsAccountConfig, AmazonAdsConfig, DiscordConfig, ReceiptsConfig, SlackConfig,
    TelegramConfig, compile_and_verify, parse_config,
};
use icy_guard::fido2::HardwareFido2Verifier;
use icy_guard::packet::format_receipts_ndjson;
use icy_guard::spend_receipt::sign_receipt_with_jcs;
use icy_guard::{
    ActorRecord, AdsEntityType, AmazonAdsClient, AttemptStatus, CEDAR_VERSION, CampaignBidSettings,
    CampaignRetailState, GuardError, LiveCampaignBudget, LiveTargetBid, MutationAttemptRow,
    PolicyEvalRecord, PolicyTier, RequestRecord, RetailContextSource, SPEND_RECEIPT_SCHEMA_VERSION,
    SpendReceiptPayload, TargetRetailState, UpstreamResponseRecord, UpstreamWriteOutcome,
    UpstreamWriteResult, canonical_jcs_sha256, sha256_hex,
};
use icy_local::ads::cli::{
    OutsideChangesArgs, VerifyReceiptsArgs, run_outside_changes, run_verify_receipts_async,
};
use icy_local::ads::token::{LwaTokenManager, MapEnvLookup};
use icy_local::ads::{
    AccountWatchPicture, AdGroupSnapshot, AdsAlertSink, AdsGatewayOptions, AdsOutsideWatcher,
    AdsWatchClient, AlertDispatchReport, BidAdjustmentsSnapshot, CampaignBudgetSnapshot,
    CampaignSnapshot, HttpAdsWatchClient, IcyAlertChannels, OutsideChangesReport, TargetSnapshot,
    WatchReadError, WatchSealKey,
};
use icy_local::discord::DiscordChannel;
use icy_local::doctor::{CheckStatus, DoctorOptions, format_doctor_report, run_doctor_audit};
use icy_local::receipts::{
    GitHubCopy, SpendReceiptCopyHead, spend_receipt_profile_hash, verify_log_with_spend_copy,
};
use icy_local::slack::SlackChannel;
use icy_local::telegram::TelegramChannel;
use icy_local::{
    DeviceKeyPair, FreezeLatch, Gateway, GatewayOptions, LocalError, ServerConfig,
    SpendReceiptKeyPair, build_router,
};
use icy_receipt::ReceiptSigner;
use icy_store_sqlite::SqliteStore;
use icy_store_sqlite::ads_watch::{WatchEntityType, WatchRunStatus};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::sync::Notify;
use tower::ServiceExt as _;
use uuid::Uuid;

const ACCESS_TOKEN: &str = "Atza_test_watch_access_sentinel_001";
const CLIENT_ID: &str = "amzn1.application-oa2-client.watch-test";
const CLIENT_SECRET: &str = "watch_test_client_secret_value";
const REFRESH_TOKEN: &str = "Atzr_watch_test_refresh_secret_value";
const PROFILE_ID: &str = "prof-watch-123";
const ADVERTISER_ACCOUNT_ID: &str = "amzn1.ads-account.g.watch-acme";
const GITHUB_TOKEN: &str = "gh_watch_test_token_001";

async fn spawn_router(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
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

fn sample_ads_config(upstream: &str, context_file: &Path) -> AmazonAdsConfig {
    let mut accounts = BTreeMap::new();
    accounts.insert(
        "acme".to_owned(),
        AmazonAdsAccountConfig {
            upstream: upstream.to_owned(),
            profile_id: PROFILE_ID.to_owned(),
            advertiser_account_id: ADVERTISER_ACCOUNT_ID.to_owned(),
            client_id_env: "AMZ_WATCH_CLIENT_ID".to_owned(),
            client_secret_env: "AMZ_WATCH_CLIENT_SECRET".to_owned(),
            refresh_token_env: "AMZ_WATCH_REFRESH_TOKEN".to_owned(),
            allowed_portfolio_ids: vec!["port-1".to_owned()],
            min_daily_budget_cents: 100,
            max_daily_budget_cents: 50_000,
            max_cpc_cents: 300,
            max_account_budget_increase_24h_cents: Some(200_000),
            max_account_bid_increases_24h: 20,
        },
    );
    AmazonAdsConfig {
        context_file: context_file.to_path_buf(),
        context_max_age_secs: 3600,
        stage_ttl_secs: 86_400,
        outside_check_secs: 1800,
        accounts,
        agents: BTreeMap::new(),
        security_keys: None,
    }
}

fn build_campaign(
    id: &str,
    state: &str,
    budget_cents: i64,
    rule_cents: Option<i64>,
    strategy: Option<&str>,
    placement: BTreeMap<String, i64>,
) -> CampaignSnapshot {
    CampaignSnapshot {
        campaign_id: id.to_owned(),
        state: state.to_owned(),
        budgets: vec![CampaignBudgetSnapshot {
            budget_type: "MONETARY".to_owned(),
            recurrence_time_period: "DAILY".to_owned(),
            value_cents: Some(budget_cents),
            rule_value_cents: rule_cents,
            currency_code: Some("USD".to_owned()),
            marketplace_budgets: BTreeMap::new(),
        }],
        bid_strategy: strategy.map(str::to_owned),
        bid_adjustments: BidAdjustmentsSnapshot {
            placement,
            audience: BTreeMap::new(),
            creative: BTreeMap::new(),
        },
    }
}

fn build_ad_group(
    id: &str,
    campaign_id: &str,
    state: &str,
    default_bid_cents: i64,
) -> AdGroupSnapshot {
    AdGroupSnapshot {
        ad_group_id: id.to_owned(),
        campaign_id: Some(campaign_id.to_owned()),
        state: state.to_owned(),
        default_bid_cents: Some(default_bid_cents),
        currency_code: Some("USD".to_owned()),
    }
}

fn build_target(
    id: &str,
    campaign_id: &str,
    state: &str,
    bid_cents: Option<i64>,
) -> TargetSnapshot {
    TargetSnapshot {
        target_id: id.to_owned(),
        campaign_id: Some(campaign_id.to_owned()),
        ad_group_id: None,
        state: state.to_owned(),
        bid_cents,
        currency_code: Some("USD".to_owned()),
    }
}

fn budget_update_args(campaign_id: &str, dollars_str: &str) -> Value {
    let val: Value = serde_json::from_str(dollars_str).expect("valid decimal json");
    json!({
        "body": {
            "accessRequestedAccount": {
                "advertiserAccountId": ADVERTISER_ACCOUNT_ID
            },
            "campaigns": [{
                "campaignId": campaign_id,
                "budgets": [{
                    "budgetType": "MONETARY",
                    "recurrenceTimePeriod": "DAILY",
                    "budgetValue": {
                        "monetaryBudgetValue": {
                            "monetaryBudget": { "value": val }
                        }
                    }
                }]
            }]
        }
    })
}

fn bid_update_args(target_id: &str, dollars_str: &str) -> Value {
    let val: Value = serde_json::from_str(dollars_str).expect("valid decimal json");
    json!({
        "body": {
            "accessRequestedAccount": {
                "advertiserAccountId": ADVERTISER_ACCOUNT_ID
            },
            "targets": [{
                "targetId": target_id,
                "bid": { "bid": val }
            }]
        }
    })
}

async fn append_test_spend_receipt(
    store: &SqliteStore,
    spend_kp: &SpendReceiptKeyPair,
    profile_id: &str,
    tool_name: &str,
    args: Value,
    outcome: &str,
) -> (i64, String) {
    let args_sha = canonical_jcs_sha256(&args).expect("jcs");
    let sk = spend_kp.signing_key().clone();
    let kid = spend_kp.key_id();
    let profile_owned = profile_id.to_owned();
    let tool_owned = tool_name.to_owned();
    let outcome_owned = outcome.to_owned();

    let (row, _signed) = store
        .append_spend_receipt(
            profile_id,
            move |prev| -> Result<_, icy_local::LocalError> {
                let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
                let payload = SpendReceiptPayload {
                    schema_version: SPEND_RECEIPT_SCHEMA_VERSION.to_owned(),
                    receipt_id: Uuid::now_v7().to_string(),
                    prev_receipt_sha256: prev,
                    timestamp_utc: now.clone(),
                    actor: ActorRecord {
                        principal_id: "ppc-bot".to_owned(),
                        agent_group: "ppc_optimizer".to_owned(),
                        pinned_profile_id: profile_owned.clone(),
                        sealed_handle_id: "acme".to_owned(),
                    },
                    request: RequestRecord {
                        mcp_server: "amazon_ads_acme".to_owned(),
                        tool_name: tool_owned,
                        header_profile_id: profile_owned,
                        canonical_args_sha256: args_sha,
                        args,
                    },
                    policy_evaluation: PolicyEvalRecord {
                        cedar_version: CEDAR_VERSION.to_owned(),
                        policy_bundle_sha256: sha256_hex(b"bundle"),
                        schema_sha256: sha256_hex(b"schema"),
                        tier: "auto".to_owned(),
                        decision: "AUTO_ALLOWED".to_owned(),
                        matched_policy_ids: vec!["permit-safe-budget-update".to_owned()],
                    },
                    preflight_context: json!({ "source": "test" }),
                    approval: None,
                    upstream_response: UpstreamResponseRecord {
                        executed_at_utc: now,
                        http_status: Some(200),
                        amazon_request_id: Some("amz-req-test".to_owned()),
                        outcome: outcome_owned,
                        response_sha256: sha256_hex(b"{\"ok\":true}"),
                    },
                };
                let (signed, _, _) = sign_receipt_with_jcs(payload, &sk, &kid)
                    .map_err(|e| LocalError::Gateway(e.to_string()))?;
                Ok(signed)
            },
        )
        .await
        .expect("append spend receipt");
    (row.seq, row.payload_sha256)
}

#[derive(Default)]
struct RecordingAlertSink {
    messages: Mutex<Vec<String>>,
}

impl RecordingAlertSink {
    fn messages(&self) -> Vec<String> {
        self.messages.lock().unwrap().clone()
    }
}

#[async_trait]
impl AdsAlertSink for RecordingAlertSink {
    async fn send_alert(&self, message: &str) -> AlertDispatchReport {
        self.messages.lock().unwrap().push(message.to_owned());
        AlertDispatchReport {
            delivered: vec!["test-sink".to_owned()],
            failed: Vec::new(),
        }
    }

    fn has_channels(&self) -> bool {
        true
    }
}

struct MockWatchClient {
    next_result: Mutex<Result<AccountWatchPicture, WatchReadError>>,
}

impl MockWatchClient {
    fn new(pic: AccountWatchPicture) -> Self {
        Self {
            next_result: Mutex::new(Ok(pic)),
        }
    }

    fn set_picture(&self, pic: AccountWatchPicture) {
        *self.next_result.lock().unwrap() = Ok(pic);
    }

    fn set_error(&self, err: WatchReadError) {
        *self.next_result.lock().unwrap() = Err(err);
    }
}

#[async_trait]
impl AdsWatchClient for MockWatchClient {
    async fn read_account_picture(
        &self,
        _sealed_handle_id: &str,
        _header_profile_id: &str,
        _advertiser_account_id: &str,
    ) -> Result<AccountWatchPicture, WatchReadError> {
        self.next_result.lock().unwrap().clone()
    }
}

// ---------------------------------------------------------------------------
// Fake Amazon Ads MCP Query Server (supports pagination & error injection)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
enum QueryMode {
    #[default]
    NormalPaginated,
    FailPage1Http500,
    FailCampaignPage2Http500,
    FailAdGroupIsError,
    RepeatNextToken,
    InfiniteNextToken,
    ShortTotalResults,
}

struct FakeQueryServerState {
    mode: Mutex<QueryMode>,
    called_tools: Mutex<Vec<String>>,
    verified_headers: AtomicUsize,
}

impl FakeQueryServerState {
    fn new(mode: QueryMode) -> Arc<Self> {
        Arc::new(Self {
            mode: Mutex::new(mode),
            called_tools: Mutex::new(Vec::new()),
            verified_headers: AtomicUsize::new(0),
        })
    }
}

async fn handle_fake_query_mcp(
    State(state): State<Arc<FakeQueryServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth_ok = headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {ACCESS_TOKEN}"));
    let client_ok = headers
        .get("amazon-ads-clientid")
        .and_then(|v| v.to_str().ok())
        == Some(CLIENT_ID);
    let mode_ok = headers
        .get("amazon-ads-ai-account-selection-mode")
        .and_then(|v| v.to_str().ok())
        == Some("FIXED");
    let scope_ok = headers
        .get("amazon-advertising-api-scope")
        .and_then(|v| v.to_str().ok())
        == Some(PROFILE_ID);
    if !(auth_ok && client_ok && mode_ok && scope_ok) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "bad headers" })),
        )
            .into_response();
    }
    state.verified_headers.fetch_add(1, Ordering::SeqCst);

    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let id = req.get("id").cloned().unwrap_or(json!(1));
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    if method == "initialize" {
        return (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "fake-amz-watch", "version": "1.0" }
                }
            })),
        )
            .into_response();
    }
    if method == "notifications/initialized" {
        return StatusCode::ACCEPTED.into_response();
    }
    if method == "tools/list" {
        return (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        { "name": "campaign_management-query_campaign", "inputSchema": { "type": "object" } },
                        { "name": "campaign_management-query_ad_group", "inputSchema": { "type": "object" } },
                        { "name": "campaign_management-query_target", "inputSchema": { "type": "object" } },
                    ]
                }
            })),
        )
            .into_response();
    }

    let tool = req["params"]["name"].as_str().unwrap_or("").to_owned();
    state.called_tools.lock().unwrap().push(tool.clone());
    let arg_body = &req["params"]["arguments"]["body"];
    let ad_product = arg_body["adProductFilter"]["include"][0]
        .as_str()
        .unwrap_or("");
    let next_token = arg_body.get("nextToken").and_then(Value::as_str);

    let mode = state.mode.lock().unwrap().clone();
    if matches!(mode, QueryMode::FailPage1Http500) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("secret upstream failure {ACCESS_TOKEN}"),
        )
            .into_response();
    }

    let wrap_mcp = |payload: Value| {
        (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": payload.to_string() }]
                }
            })),
        )
            .into_response()
    };

    if ad_product != "SPONSORED_PRODUCTS" {
        let key = if tool.contains("ad_group") {
            "adGroups"
        } else if tool.contains("target") {
            "targets"
        } else {
            "campaigns"
        };
        return wrap_mcp(json!({ key: [] }));
    }

    match tool.as_str() {
        "campaign_management-query_campaign" => match mode {
            QueryMode::FailCampaignPage2Http500 => {
                if next_token.is_none() {
                    wrap_mcp(json!({
                        "campaigns": [{
                            "campaignId": "camp-1",
                            "state": "ENABLED",
                            "budgets": [{
                                "budgetType": "MONETARY",
                                "recurrenceTimePeriod": "DAILY",
                                "budgetValue": {
                                    "monetaryBudgetValue": {
                                        "monetaryBudget": { "currencyCode": "USD", "value": 100.00 }
                                    }
                                }
                            }]
                        }],
                        "nextToken": "tok-c2"
                    }))
                } else {
                    (StatusCode::INTERNAL_SERVER_ERROR, "page 2 exploded").into_response()
                }
            }
            QueryMode::RepeatNextToken => wrap_mcp(json!({
                "campaigns": [{
                    "campaignId": "camp-1",
                    "state": "ENABLED",
                    "budgets": [{
                        "budgetType": "MONETARY",
                        "recurrenceTimePeriod": "DAILY",
                        "budgetValue": {
                            "monetaryBudgetValue": {
                                "monetaryBudget": { "currencyCode": "USD", "value": 100.00 }
                            }
                        }
                    }]
                }],
                "nextToken": "same-loop-token"
            })),
            QueryMode::InfiniteNextToken => {
                let n = state.called_tools.lock().unwrap().len();
                wrap_mcp(json!({
                    "campaigns": [],
                    "nextToken": format!("tok-{n}")
                }))
            }
            QueryMode::ShortTotalResults => wrap_mcp(json!({
                "campaigns": [{
                    "campaignId": "camp-1",
                    "state": "ENABLED",
                    "budgets": [{
                        "budgetType": "MONETARY",
                        "recurrenceTimePeriod": "DAILY",
                        "budgetValue": {
                            "monetaryBudgetValue": {
                                "monetaryBudget": { "currencyCode": "USD", "value": 100.00 }
                            }
                        }
                    }]
                }],
                "totalResults": 5
            })),
            _ => {
                if next_token.is_none() {
                    wrap_mcp(json!({
                        "campaigns": [{
                            "campaignId": "camp-1",
                            "name": "Core Brand",
                            "state": "ENABLED",
                            "adProduct": "SPONSORED_PRODUCTS",
                            "budgets": [{
                                "budgetType": "MONETARY",
                                "recurrenceTimePeriod": "DAILY",
                                "budgetValue": {
                                    "monetaryBudgetValue": {
                                        "monetaryBudget": {
                                            "currencyCode": "USD",
                                            "value": 100.50,
                                            "ruleValue": 150.00
                                        }
                                    }
                                }
                            }],
                            "optimizations": {
                                "bidSettings": {
                                    "bidStrategy": "SALES_UP_AND_DOWN",
                                    "bidAdjustments": {
                                        "placementBidAdjustments": [
                                            { "placement": "TOP_OF_SEARCH", "percentage": 75 },
                                            { "placement": "SITE_AMAZON_BUSINESS", "percentage": 20 }
                                        ],
                                        "audienceBidAdjustments": [
                                            { "audienceId": "aud-1", "percentage": 35 },
                                            { "audienceId": "aud-removed", "percentage": null }
                                        ],
                                        "creativeBidAdjustments": [
                                            { "creativeType": "SPOTLIGHT", "percentage": 120 }
                                        ]
                                    }
                                }
                            }
                        }],
                        "nextToken": "camp-page-2"
                    }))
                } else {
                    assert_eq!(next_token, Some("camp-page-2"));
                    wrap_mcp(json!({
                        "campaigns": [{
                            "campaignId": "camp-2",
                            "state": "PAUSED",
                            "budgets": [{
                                "budgetType": "MONETARY",
                                "recurrenceTimePeriod": "DAILY",
                                "budgetValue": {
                                    "monetaryBudgetValue": {
                                        "monetaryBudget": { "currencyCode": "USD", "value": 25.00 }
                                    }
                                }
                            }],
                            "optimizations": {
                                "bidSettings": { "bidStrategy": "MANUAL" }
                            }
                        }]
                    }))
                }
            }
        },
        "campaign_management-query_ad_group" => {
            if matches!(mode, QueryMode::FailAdGroupIsError) {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": "denied" }]
                        }
                    })),
                )
                    .into_response();
            }
            if next_token.is_none() {
                wrap_mcp(json!({
                    "adGroups": [{
                        "adGroupId": "ag-1",
                        "campaignId": "camp-1",
                        "name": "Exact Keywords",
                        "state": "ENABLED",
                        "bid": { "currencyCode": "USD", "defaultBid": 0.85 }
                    }],
                    "nextToken": "ag-page-2"
                }))
            } else {
                assert_eq!(next_token, Some("ag-page-2"));
                wrap_mcp(json!({
                    "adGroups": [{
                        "adGroupId": "ag-2",
                        "campaignId": "camp-2",
                        "state": "PAUSED",
                        "bid": { "currencyCode": "USD", "defaultBid": 0.40 }
                    }]
                }))
            }
        }
        "campaign_management-query_target" => {
            if next_token.is_none() {
                wrap_mcp(json!({
                    "targets": [{
                        "targetId": "tgt-1",
                        "campaignId": "camp-1",
                        "state": "ENABLED",
                        "bid": { "currencyCode": "USD", "bid": 1.25 }
                    }],
                    "nextToken": "tgt-page-2"
                }))
            } else {
                assert_eq!(next_token, Some("tgt-page-2"));
                // Ad-group-level target with no explicit bid (valid per SPTarget schema).
                wrap_mcp(json!({
                    "targets": [{
                        "targetId": "tgt-2",
                        "adGroupId": "ag-1",
                        "state": "PAUSED",
                        "bid": { "currencyCode": "USD" }
                    }]
                }))
            }
        }
        other => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("unexpected tool {other}") })),
        )
            .into_response(),
    }
}

async fn make_http_watch_client(
    mode: QueryMode,
    max_pages: usize,
) -> (HttpAdsWatchClient, Arc<FakeQueryServerState>) {
    let lwa_app = Router::new().route(
        "/auth/o2/token",
        post(|| async {
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": ACCESS_TOKEN,
                    "token_type": "bearer",
                    "expires_in": 3600
                })),
            )
        }),
    );
    let lwa_addr = spawn_router(lwa_app).await;

    let query_state = FakeQueryServerState::new(mode);
    let mcp_app = Router::new()
        .route("/mcp", post(handle_fake_query_mcp))
        .with_state(Arc::clone(&query_state));
    let mcp_addr = spawn_router(mcp_app).await;

    let ctx = toml_path(&abs_test_path(&["tmp", "unused-watch-context.json"]));
    let toml = format!(
        r#"
version = 1

[upstreams.amazon_ads_acme]
transport = "http"
url = "http://{mcp_addr}/mcp"

[amazon_ads]
context_file = {ctx}
outside_check_secs = 600

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "{PROFILE_ID}"
advertiser_account_id = "{ADVERTISER_ACCOUNT_ID}"
client_id_env = "AMZ_WATCH_CLIENT_ID"
client_secret_env = "AMZ_WATCH_CLIENT_SECRET"
refresh_token_env = "AMZ_WATCH_REFRESH_TOKEN"
allowed_portfolio_ids = ["port-1"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
"#
    );
    let cfg = parse_config(&toml).expect("parse config");
    let ads_cfg = cfg.amazon_ads.as_ref().expect("ads cfg");
    let env = Arc::new(MapEnvLookup::from_pairs([
        ("AMZ_WATCH_CLIENT_ID", CLIENT_ID),
        ("AMZ_WATCH_CLIENT_SECRET", CLIENT_SECRET),
        ("AMZ_WATCH_REFRESH_TOKEN", REFRESH_TOKEN),
    ]));
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(
            ads_cfg,
            &format!("http://{lwa_addr}/auth/o2/token"),
            env,
            Duration::from_secs(5),
        )
        .expect("token manager"),
    );
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).expect("url guard"));
    let client =
        HttpAdsWatchClient::from_config(&cfg, token_mgr, url_guard, Duration::from_secs(5))
            .expect("watch client")
            .with_max_pages_per_product(max_pages)
            .expect("max pages");
    (client, query_state)
}

// ===========================================================================
// ITEM C TESTS
// ===========================================================================

#[tokio::test]
async fn watch_client_follows_next_token_and_parses_all_sp_schemas() {
    let (client, state) = make_http_watch_client(QueryMode::NormalPaginated, 10).await;

    let pic = client
        .read_account_picture("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID)
        .await
        .expect("full paginated read");

    // Verify ONLY query tools were ever called.
    let tools = state.called_tools.lock().unwrap().clone();
    assert!(!tools.is_empty());
    assert!(
        tools.iter().all(|t| t.contains("query_")),
        "tools={tools:?}"
    );
    assert!(state.verified_headers.load(Ordering::SeqCst) >= 6);

    // Campaigns across 2 pages.
    assert_eq!(pic.campaigns.len(), 2);
    let c1 = pic.campaigns.get("camp-1").expect("camp-1");
    assert_eq!(c1.state, "ENABLED");
    let b1 = c1.primary_daily_budget().expect("primary budget");
    assert_eq!(b1.value_cents, Some(10_050));
    assert_eq!(b1.rule_value_cents, Some(15_000));
    assert_eq!(c1.bid_strategy.as_deref(), Some("SALES_UP_AND_DOWN"));
    assert_eq!(c1.bid_adjustments.placement.get("TOP_OF_SEARCH"), Some(&75));
    assert_eq!(
        c1.bid_adjustments.placement.get("SITE_AMAZON_BUSINESS"),
        Some(&20)
    );
    assert_eq!(c1.bid_adjustments.audience.get("aud-1"), Some(&35));
    assert!(!c1.bid_adjustments.audience.contains_key("aud-removed"));
    assert_eq!(c1.bid_adjustments.creative.get("SPOTLIGHT"), Some(&120));

    let c2 = pic.campaigns.get("camp-2").expect("camp-2");
    assert_eq!(c2.state, "PAUSED");
    assert_eq!(c2.primary_daily_budget().unwrap().value_cents, Some(2_500));
    assert_eq!(c2.bid_strategy.as_deref(), Some("MANUAL"));

    // Ad groups across 2 pages.
    assert_eq!(pic.ad_groups.len(), 2);
    assert_eq!(pic.ad_groups["ag-1"].default_bid_cents, Some(85));
    assert_eq!(pic.ad_groups["ag-1"].state, "ENABLED");
    assert_eq!(pic.ad_groups["ag-2"].default_bid_cents, Some(40));
    assert_eq!(pic.ad_groups["ag-2"].state, "PAUSED");

    // Targets across 2 pages (including ad-group-level target with omitted bid).
    assert_eq!(pic.targets.len(), 2);
    assert_eq!(pic.targets["tgt-1"].bid_cents, Some(125));
    assert_eq!(pic.targets["tgt-1"].campaign_id.as_deref(), Some("camp-1"));
    assert_eq!(pic.targets["tgt-2"].bid_cents, None);
    assert_eq!(pic.targets["tgt-2"].ad_group_id.as_deref(), Some("ag-1"));
    assert_eq!(pic.targets["tgt-2"].state, "PAUSED");
}

#[tokio::test]
async fn watch_client_marks_incomplete_and_check_failed_never_echoing_tokens() {
    // 1. Page 1 HTTP 500 -> CheckFailed, and token sentinel is NOT echoed.
    let (client, _) = make_http_watch_client(QueryMode::FailPage1Http500, 10).await;
    let err = client
        .read_account_picture("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID)
        .await
        .expect_err("page 1 500 must fail");
    assert!(matches!(err, WatchReadError::CheckFailed(_)), "got {err:?}");
    assert!(!err.to_string().contains(ACCESS_TOKEN));

    // 2. Mid-pagination failure on page 2 -> Incomplete.
    let (client, _) = make_http_watch_client(QueryMode::FailCampaignPage2Http500, 10).await;
    let err = client
        .read_account_picture("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID)
        .await
        .expect_err("page 2 failure must be Incomplete");
    assert!(matches!(err, WatchReadError::Incomplete(_)), "got {err:?}");

    // 3. Campaigns succeeded, ad groups returned MCP isError -> Incomplete.
    let (client, _) = make_http_watch_client(QueryMode::FailAdGroupIsError, 10).await;
    let err = client
        .read_account_picture("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID)
        .await
        .expect_err("ad group isError must be Incomplete");
    assert!(matches!(err, WatchReadError::Incomplete(_)), "got {err:?}");

    // 4. Repeated nextToken -> Incomplete (no infinite loop).
    let (client, _) = make_http_watch_client(QueryMode::RepeatNextToken, 10).await;
    let err = client
        .read_account_picture("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID)
        .await
        .expect_err("repeated token must be Incomplete");
    assert!(matches!(err, WatchReadError::Incomplete(_)), "got {err:?}");

    // 5. Exceeding max_pages_per_product -> Incomplete.
    let (client, _) = make_http_watch_client(QueryMode::InfiniteNextToken, 3).await;
    let err = client
        .read_account_picture("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID)
        .await
        .expect_err("page cap must be Incomplete");
    assert!(matches!(err, WatchReadError::Incomplete(_)), "got {err:?}");

    // 6. totalResults > items returned without nextToken -> Incomplete.
    let (client, _) = make_http_watch_client(QueryMode::ShortTotalResults, 10).await;
    let err = client
        .read_account_picture("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID)
        .await
        .expect_err("short totalResults must be Incomplete");
    assert!(matches!(err, WatchReadError::Incomplete(_)), "got {err:?}");
}

#[tokio::test]
async fn watch_first_run_saves_starting_picture_and_detects_all_changes_without_repeats() {
    let tmp = tempdir().expect("tempdir");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let device = DeviceKeyPair::generate("dev-watch");
    let spend_kp = SpendReceiptKeyPair::generate();
    let seal_key = WatchSealKey::from_device_key(&device);
    let alerts = Arc::new(RecordingAlertSink::default());

    let mut pic1 = AccountWatchPicture::default();
    pic1.campaigns.insert(
        "camp-1".to_owned(),
        build_campaign(
            "camp-1",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::from([("TOP_OF_SEARCH".to_owned(), 50)]),
        ),
    );
    pic1.ad_groups.insert(
        "ag-1".to_owned(),
        build_ad_group("ag-1", "camp-1", "ENABLED", 50),
    );
    pic1.targets.insert(
        "tgt-1".to_owned(),
        build_target("tgt-1", "camp-1", "ENABLED", Some(75)),
    );
    pic1.targets.insert(
        "tgt-del".to_owned(),
        build_target("tgt-del", "camp-1", "ENABLED", Some(60)),
    );

    let mock_client = Arc::new(MockWatchClient::new(pic1.clone()));
    let watcher = AdsOutsideWatcher::new(
        sample_ads_config("amazon_ads_acme", &tmp.path().join("ctx.json")),
        store.clone(),
        mock_client.clone(),
        seal_key,
        spend_kp.verifying_key(),
        alerts.clone(),
        false,
    );

    // 1. First run saves starting picture and explicitly says earlier changes cannot be known.
    let r1 = watcher.check_account("acme").await.expect("first run");
    assert_eq!(r1.status, WatchRunStatus::FirstRun);
    assert!(r1.detail.contains("starting picture"));
    assert!(r1.detail.contains("earlier changes cannot be known"));
    assert!(r1.new_findings.is_empty());
    assert!(r1.last_full_check_at_utc.is_some());
    assert!(alerts.messages().is_empty());

    // 2. Apply outside changes across campaigns, ad groups, and targets.
    let mut pic2 = pic1.clone();
    let c1 = pic2.campaigns.get_mut("camp-1").unwrap();
    c1.state = "PAUSED".to_owned();
    c1.budgets[0].value_cents = Some(25_000);
    c1.budgets[0].rule_value_cents = Some(30_000);
    c1.bid_strategy = Some("SALES_UP_AND_DOWN".to_owned());
    c1.bid_adjustments
        .placement
        .insert("TOP_OF_SEARCH".to_owned(), 200);
    c1.bid_adjustments.audience.insert("aud-vip".to_owned(), 40);
    c1.bid_adjustments
        .creative
        .insert("SPOTLIGHT".to_owned(), 90);
    pic2.campaigns.insert(
        "camp-new".to_owned(),
        build_campaign(
            "camp-new",
            "ENABLED",
            50_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    pic2.ad_groups.get_mut("ag-1").unwrap().state = "PAUSED".to_owned();
    pic2.ad_groups.get_mut("ag-1").unwrap().default_bid_cents = Some(125);
    pic2.targets.get_mut("tgt-1").unwrap().state = "PAUSED".to_owned();
    pic2.targets.get_mut("tgt-1").unwrap().bid_cents = Some(190);
    pic2.targets.remove("tgt-del");

    mock_client.set_picture(pic2);
    let r2 = watcher.check_account("acme").await.expect("second run");
    assert_eq!(r2.status, WatchRunStatus::ChangesDetected);

    let fields: Vec<(WatchEntityType, &str, &str)> = r2
        .new_findings
        .iter()
        .map(|f| (f.entity_type, f.entity_id.as_str(), f.field.as_str()))
        .collect();
    for expected in [
        (WatchEntityType::Campaign, "camp-1", "budget"),
        (WatchEntityType::Campaign, "camp-1", "budget_rule_value"),
        (WatchEntityType::Campaign, "camp-1", "state"),
        (WatchEntityType::Campaign, "camp-1", "bid_strategy"),
        (
            WatchEntityType::Campaign,
            "camp-1",
            "bid_adjustments.placement.TOP_OF_SEARCH",
        ),
        (
            WatchEntityType::Campaign,
            "camp-1",
            "bid_adjustments.audience.aud-vip",
        ),
        (
            WatchEntityType::Campaign,
            "camp-1",
            "bid_adjustments.creative.SPOTLIGHT",
        ),
        (WatchEntityType::Campaign, "camp-new", "existence"),
        (WatchEntityType::AdGroup, "ag-1", "state"),
        (WatchEntityType::AdGroup, "ag-1", "default_bid"),
        (WatchEntityType::Target, "tgt-1", "state"),
        (WatchEntityType::Target, "tgt-1", "bid"),
        (WatchEntityType::Target, "tgt-del", "existence"),
    ] {
        assert!(
            fields.contains(&expected),
            "missing {expected:?} in {fields:?}"
        );
    }
    assert_eq!(alerts.messages().len(), 1);
    assert!(alerts.messages()[0].contains("$100.00 -> $250.00"));
    assert!(alerts.messages()[0].contains("Read-only report"));

    // 3. Re-running with no further changes reports Ok and sends ZERO repeat alerts.
    let r3 = watcher.check_account("acme").await.expect("third run");
    assert_eq!(r3.status, WatchRunStatus::Ok);
    assert!(r3.new_findings.is_empty());
    assert_eq!(
        alerts.messages().len(),
        1,
        "must not repeat alerts for same difference"
    );
}

#[tokio::test]
async fn watch_reconciles_executed_and_unknown_receipts_and_catches_refused_and_reverted() {
    let tmp = tempdir().expect("tempdir");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let device = DeviceKeyPair::generate("dev-reconcile");
    let spend_kp = SpendReceiptKeyPair::generate();
    let seal_key = WatchSealKey::from_device_key(&device);
    let alerts = Arc::new(RecordingAlertSink::default());

    let mut pic1 = AccountWatchPicture::default();
    pic1.campaigns.insert(
        "camp-ok".to_owned(),
        build_campaign(
            "camp-ok",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    pic1.campaigns.insert(
        "camp-refused".to_owned(),
        build_campaign(
            "camp-refused",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    pic1.campaigns.insert(
        "camp-reverted".to_owned(),
        build_campaign(
            "camp-reverted",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    pic1.targets.insert(
        "tgt-unknown".to_owned(),
        build_target("tgt-unknown", "camp-ok", "ENABLED", Some(100)),
    );

    let mock_client = Arc::new(MockWatchClient::new(pic1.clone()));
    let watcher = AdsOutsideWatcher::new(
        sample_ads_config("amazon_ads_acme", &tmp.path().join("ctx.json")),
        store.clone(),
        mock_client.clone(),
        seal_key,
        spend_kp.verifying_key(),
        alerts.clone(),
        false,
    );

    // Baseline.
    assert_eq!(
        watcher.check_account("acme").await.unwrap().status,
        WatchRunStatus::FirstRun
    );

    // 1. Executed icy budget change ($100 -> $115) -> explained!
    append_test_spend_receipt(
        &store,
        &spend_kp,
        PROFILE_ID,
        "campaign_management-update_campaign_budget",
        budget_update_args("camp-ok", "115.00"),
        "succeeded",
    )
    .await;
    // 2. Unknown icy target bid change ($1.00 -> $1.12) -> explained!
    append_test_spend_receipt(
        &store,
        &spend_kp,
        PROFILE_ID,
        "campaign_management-update_target_bid",
        bid_update_args("tgt-unknown", "1.12"),
        "unknown",
    )
    .await;
    // 3. Refused icy budget change ($100 -> $120, outcome="failed") -> does NOT explain a change!
    append_test_spend_receipt(
        &store,
        &spend_kp,
        PROFILE_ID,
        "campaign_management-update_campaign_budget",
        budget_update_args("camp-refused", "120.00"),
        "failed",
    )
    .await;
    // 4. Executed icy budget change ($100 -> $110), then reverted outside back to $100!
    append_test_spend_receipt(
        &store,
        &spend_kp,
        PROFILE_ID,
        "campaign_management-update_campaign_budget",
        budget_update_args("camp-reverted", "110.00"),
        "succeeded",
    )
    .await;

    let mut pic2 = pic1.clone();
    pic2.campaigns.get_mut("camp-ok").unwrap().budgets[0].value_cents = Some(11_500);
    pic2.targets.get_mut("tgt-unknown").unwrap().bid_cents = Some(112);
    pic2.campaigns.get_mut("camp-refused").unwrap().budgets[0].value_cents = Some(12_000);
    // camp-reverted stays 10_000 on Amazon even though icy succeeded changing it to 11_000!
    mock_client.set_picture(pic2);

    let r2 = watcher.check_account("acme").await.expect("second check");
    assert_eq!(r2.status, WatchRunStatus::ChangesDetected);
    assert_eq!(r2.new_findings.len(), 2, "findings={:?}", r2.new_findings);

    let by_id: HashMap<&str, _> = r2
        .new_findings
        .iter()
        .map(|f| (f.entity_id.as_str(), f))
        .collect();
    assert!(
        !by_id.contains_key("camp-ok"),
        "executed icy change must not be reported"
    );
    assert!(
        !by_id.contains_key("tgt-unknown"),
        "unknown icy change must not be reported"
    );
    assert_eq!(
        by_id["camp-refused"].new_value_json.as_deref(),
        Some("12000"),
        "refused icy attempt must not explain live change"
    );
    assert_eq!(
        by_id["camp-reverted"].old_value_json.as_deref(),
        Some("11000"),
        "outside revert of succeeded icy write must report expected 11000 -> 10000"
    );
    assert_eq!(
        by_id["camp-reverted"].new_value_json.as_deref(),
        Some("10000")
    );
}

#[tokio::test]
async fn watch_rejects_forged_spend_receipt_and_stale_inflight_hiding_outside_change() {
    let tmp = tempdir().expect("tempdir");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let device = DeviceKeyPair::generate("dev-forged");
    let real_spend_kp = SpendReceiptKeyPair::generate();
    let attacker_spend_kp = SpendReceiptKeyPair::generate();
    let alerts = Arc::new(RecordingAlertSink::default());

    let mut pic1 = AccountWatchPicture::default();
    pic1.campaigns.insert(
        "camp-1".to_owned(),
        build_campaign(
            "camp-1",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    pic1.campaigns.insert(
        "camp-2".to_owned(),
        build_campaign(
            "camp-2",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );

    let mock_client = Arc::new(MockWatchClient::new(pic1.clone()));
    let watcher = AdsOutsideWatcher::new(
        sample_ads_config("amazon_ads_acme", &tmp.path().join("ctx.json")),
        store.clone(),
        mock_client.clone(),
        WatchSealKey::from_device_key(&device),
        real_spend_kp.verifying_key(),
        alerts.clone(),
        false,
    );
    assert_eq!(
        watcher.check_account("acme").await.unwrap().status,
        WatchRunStatus::FirstRun
    );

    // Attacker inserts a spend receipt signed with a rogue key to hide a $100 -> $500 outside hike.
    append_test_spend_receipt(
        &store,
        &attacker_spend_kp,
        PROFILE_ID,
        "campaign_management-update_campaign_budget",
        budget_update_args("camp-1", "500.00"),
        "succeeded",
    )
    .await;

    // Attacker also inserts a stale IN_FLIGHT row dated 1 hour ago to hide a $100 -> $400 hike.
    let stale_args = budget_update_args("camp-2", "400.00");
    let stale_attempt = MutationAttemptRow {
        attempt_id: Uuid::now_v7().to_string(),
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
        entity_type: AdsEntityType::Campaign,
        entity_id: "camp-2".to_owned(),
        delta_bps: 30_000,
        delta_cents: 30_000,
        canonical_args_json: serde_json::to_string(&stale_args).unwrap(),
        canonical_args_sha256: canonical_jcs_sha256(&stale_args).unwrap(),
        policy_bundle_sha256: sha256_hex(b"b"),
        schema_sha256: sha256_hex(b"s"),
        matched_policy_ids_json: "[]".to_owned(),
        preflight_context_json: "{}".to_owned(),
        approval_json: None,
        status: AttemptStatus::InFlight,
        started_at_utc: (Utc::now() - chrono::Duration::hours(1))
            .to_rfc3339_opts(SecondsFormat::Secs, true),
        finished_at_utc: None,
        receipt_id: None,
    };
    store
        .record_auto_mutation_attempt(&stale_attempt)
        .await
        .expect("insert stale in-flight");

    let mut pic2 = pic1;
    pic2.campaigns.get_mut("camp-1").unwrap().budgets[0].value_cents = Some(50_000);
    pic2.campaigns.get_mut("camp-2").unwrap().budgets[0].value_cents = Some(40_000);
    mock_client.set_picture(pic2);

    let r2 = watcher.check_account("acme").await.unwrap();
    assert_eq!(r2.status, WatchRunStatus::ChangesDetected);
    assert_eq!(
        r2.new_findings.len(),
        2,
        "neither a forged spend receipt nor a stale IN_FLIGHT row may hide an outside change"
    );
}

#[tokio::test]
async fn watch_does_not_hold_profile_lock_and_concurrent_icy_change_is_not_false_report() {
    struct StaticRetail;
    #[async_trait]
    impl RetailContextSource for StaticRetail {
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
                lookback_14d_clicks: 50,
            })
        }
    }

    struct MockWriteAdsClient {
        live_budget: Arc<Mutex<i64>>,
    }
    #[async_trait]
    impl AmazonAdsClient for MockWriteAdsClient {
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
                portfolio_id: Some("port-1".to_owned()),
                current_budget_cents: *self.live_budget.lock().unwrap(),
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
                current_bid_cents: 100,
                bid_settings: Some(CampaignBidSettings::manual_no_adjustments()),
            })
        }
        async fn invoke_mcp_write(
            &self,
            _sealed_handle_id: &str,
            _header_profile_id: &str,
            _tool_name: &str,
            args: &Value,
        ) -> Result<UpstreamWriteResult, GuardError> {
            let new_dollars = args["body"]["campaigns"][0]["budgets"][0]["budgetValue"]
                ["monetaryBudgetValue"]["monetaryBudget"]["value"]
                .as_f64()
                .unwrap_or(110.0);
            *self.live_budget.lock().unwrap() = (new_dollars * 100.0).round() as i64;
            Ok(UpstreamWriteResult {
                executed_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                outcome: UpstreamWriteOutcome::Succeeded,
                http_status: Some(200),
                amazon_request_id: Some("req-concurrent".to_owned()),
                response_sha256: sha256_hex(b"{\"campaigns\":[{\"code\":\"SUCCESS\"}]}"),
                summary: "ok".to_owned(),
            })
        }
    }

    struct PausingWatchClient {
        live_budget: Arc<Mutex<i64>>,
        pause_before_read: AtomicBool,
        pause_after_read: AtomicBool,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }
    #[async_trait]
    impl AdsWatchClient for PausingWatchClient {
        async fn read_account_picture(
            &self,
            _sealed_handle_id: &str,
            _header_profile_id: &str,
            _advertiser_account_id: &str,
        ) -> Result<AccountWatchPicture, WatchReadError> {
            if self.pause_before_read.swap(false, Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            let budget = *self.live_budget.lock().unwrap();
            if self.pause_after_read.swap(false, Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            let mut pic = AccountWatchPicture::default();
            pic.campaigns.insert(
                "camp-1".to_owned(),
                build_campaign(
                    "camp-1",
                    "ENABLED",
                    budget,
                    None,
                    Some("MANUAL"),
                    BTreeMap::new(),
                ),
            );
            Ok(pic)
        }
    }

    let tmp = tempdir().expect("tempdir");
    let ctx_path = tmp.path().join("ctx.json");
    std::fs::write(&ctx_path, "{}").unwrap();
    let toml = format!(
        r#"
version = 1

[upstreams.amazon_ads_acme]
transport = "http"
url = "http://127.0.0.1:19999/mcp"

[amazon_ads]
context_file = {}
outside_check_secs = 600

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "{PROFILE_ID}"
advertiser_account_id = "{ADVERTISER_ACCOUNT_ID}"
client_id_env = "AMZ_WATCH_CLIENT_ID"
client_secret_env = "AMZ_WATCH_CLIENT_SECRET"
refresh_token_env = "AMZ_WATCH_REFRESH_TOKEN"
allowed_portfolio_ids = ["port-1"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
max_account_budget_increase_24h_cents = 200000

[amazon_ads.agents.ppc-bot]
group = "ppc_optimizer"
account = "acme"
pinned_profile_id = "{PROFILE_ID}"
"#,
        toml_path(&ctx_path)
    );
    let cfg = parse_config(&toml).expect("parse");
    let ads_cfg = cfg.amazon_ads.clone().expect("ads");

    let store = SqliteStore::open_in_memory().await.expect("store");
    let device = DeviceKeyPair::generate("dev-lock");
    let latch = Arc::new(FreezeLatch::new());
    let live_budget = Arc::new(Mutex::new(10_000_i64));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let pausing_client = Arc::new(PausingWatchClient {
        live_budget: Arc::clone(&live_budget),
        pause_before_read: AtomicBool::new(false),
        pause_after_read: AtomicBool::new(false),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });

    let (svc, _) = icy_local::AdsService::start(
        ads_cfg,
        store.clone(),
        Arc::new(icy_local::UpstreamManager::empty()),
        latch,
        &device,
        icy_local::generate_audit_hmac_key(),
        sha256_hex(b"policy"),
        BTreeMap::new(),
        AdsGatewayOptions {
            home_dir: Some(tmp.path().to_path_buf()),
            ads_client: Some(Arc::new(MockWriteAdsClient {
                live_budget: Arc::clone(&live_budget),
            })),
            retail_context: Some(Arc::new(StaticRetail)),
            watch_client: Some(pausing_client.clone()),
            ..AdsGatewayOptions::default()
        },
    )
    .await
    .expect("start AdsService");

    // 1. First run captures $100.00 baseline.
    let first = svc.outside_watcher().check_account("acme").await.unwrap();
    assert_eq!(first.status, WatchRunStatus::FirstRun);

    // 2. Start second watch check and pause it BEFORE reading Amazon.
    pausing_client
        .pause_before_read
        .store(true, Ordering::SeqCst);
    let svc_watch = Arc::clone(&svc);
    let watch_task =
        tokio::spawn(async move { svc_watch.outside_watcher().check_account("acme").await });
    entered.notified().await;

    // 3. WHILE watch is mid-read, execute an automatic icy budget update on the SAME profile!
    // If watch held the per-profile lock, this would time out / deadlock.
    let write_args_obj = budget_update_args("camp-1", "110.00")
        .as_object()
        .cloned()
        .expect("args map");
    let write_outcome = tokio::time::timeout(
        Duration::from_secs(5),
        svc.handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &write_args_obj,
        ),
    )
    .await
    .expect("icy write must NOT be blocked by watch read");
    assert!(
        matches!(
            write_outcome,
            icy_local::ads::GuardedWriteOutcome::AutoExecuted { .. }
        ),
        "unexpected write outcome: {write_outcome:?}"
    );

    // 4. Release watch read; it reads the new $110.00 budget and must NOT false-report it!
    release.notify_one();
    let second = watch_task.await.unwrap().expect("watch check finished");
    assert_eq!(second.status, WatchRunStatus::Ok);
    assert!(second.new_findings.is_empty());

    // 4b. Reverse concurrency order: watch reads OLD $110.00 BEFORE concurrent icy write commits
    // $115.00, then watch finishes saving while spend_receipt for $115.00 is already in SQLite.
    // Neither this check nor the following check (which sees $115.00) may false-report!
    pausing_client
        .pause_after_read
        .store(true, Ordering::SeqCst);
    let svc_watch_rev = Arc::clone(&svc);
    let watch_rev_task =
        tokio::spawn(async move { svc_watch_rev.outside_watcher().check_account("acme").await });
    entered.notified().await;

    let write_args_115 = budget_update_args("camp-1", "115.00")
        .as_object()
        .cloned()
        .expect("args map");
    let write_outcome_115 = tokio::time::timeout(
        Duration::from_secs(5),
        svc.handle_guarded_write(
            Uuid::now_v7(),
            "sess-1",
            "ppc-bot",
            "amazon_ads_acme",
            "campaign_management-update_campaign_budget",
            &write_args_115,
        ),
    )
    .await
    .expect("icy write must NOT be blocked by watch read");
    assert!(matches!(
        write_outcome_115,
        icy_local::ads::GuardedWriteOutcome::AutoExecuted { .. }
    ));

    release.notify_one();
    let rev_during = watch_rev_task
        .await
        .unwrap()
        .expect("reverse watch finished");
    assert_eq!(rev_during.status, WatchRunStatus::Ok);
    assert!(rev_during.new_findings.is_empty());

    let rev_after = svc.outside_watcher().check_account("acme").await.unwrap();
    assert_eq!(rev_after.status, WatchRunStatus::Ok);
    assert!(rev_after.new_findings.is_empty());

    // 5. Also verify an IN_FLIGHT attempt (not yet finalized into spend_receipts) suppresses a
    // false report while in flight, AND catches the change if the attempt later finalizes FAILED!
    let args_120 = budget_update_args("camp-1", "120.00");
    let args_120_json = serde_json::to_string(&args_120).unwrap();
    let args_120_sha = canonical_jcs_sha256(&args_120).unwrap();
    let attempt_id = Uuid::now_v7().to_string();
    let started_str = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let attempt = MutationAttemptRow {
        attempt_id: attempt_id.clone(),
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
        entity_type: AdsEntityType::Campaign,
        entity_id: "camp-1".to_owned(),
        delta_bps: 909,
        delta_cents: 1_000,
        canonical_args_json: args_120_json,
        canonical_args_sha256: args_120_sha,
        policy_bundle_sha256: sha256_hex(b"b"),
        schema_sha256: sha256_hex(b"s"),
        matched_policy_ids_json: "[]".to_owned(),
        preflight_context_json: "{}".to_owned(),
        approval_json: None,
        status: AttemptStatus::InFlight,
        started_at_utc: started_str,
        finished_at_utc: None,
        receipt_id: None,
    };
    store
        .record_auto_mutation_attempt(&attempt)
        .await
        .expect("in flight");
    *live_budget.lock().unwrap() = 12_000;

    let during_inflight = svc.outside_watcher().check_account("acme").await.unwrap();
    assert_eq!(during_inflight.status, WatchRunStatus::Ok);
    assert!(during_inflight.new_findings.is_empty());

    // Now the attempt ends NotSent (FAILED) while Amazon really did change to $120.00!
    store
        .finalize_attempt_not_sent(&attempt_id, Utc::now(), "not_sent")
        .await
        .expect("finalize not sent");
    let after_failed = svc.outside_watcher().check_account("acme").await.unwrap();
    assert_eq!(after_failed.status, WatchRunStatus::ChangesDetected);
    assert_eq!(after_failed.new_findings.len(), 1);
    assert_eq!(
        after_failed.new_findings[0].old_value_json.as_deref(),
        Some("11500")
    );
    assert_eq!(
        after_failed.new_findings[0].new_value_json.as_deref(),
        Some("12000")
    );
}

#[tokio::test]
async fn watch_incomplete_or_failed_read_never_replaces_picture_and_reports_last_full_check() {
    let tmp = tempdir().expect("tempdir");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let device = DeviceKeyPair::generate("dev-fail");
    let spend_kp = SpendReceiptKeyPair::generate();
    let seal_key = WatchSealKey::from_device_key(&device);
    let alerts = Arc::new(RecordingAlertSink::default());

    let mut pic1 = AccountWatchPicture::default();
    pic1.campaigns.insert(
        "camp-1".to_owned(),
        build_campaign(
            "camp-1",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    let mock_client = Arc::new(MockWatchClient::new(pic1.clone()));
    let watcher = AdsOutsideWatcher::new(
        sample_ads_config("amazon_ads_acme", &tmp.path().join("ctx.json")),
        store.clone(),
        mock_client.clone(),
        seal_key,
        spend_kp.verifying_key(),
        alerts.clone(),
        false,
    );

    let first = watcher.check_account("acme").await.unwrap();
    let full_ts = first.last_full_check_at_utc.clone().expect("full ts");
    let saved_id = store
        .get_watch_picture("acme")
        .await
        .unwrap()
        .expect("saved pic")
        .picture_id;

    // Incomplete read -> status=incomplete, NEVER "ok"/"no changes", saved picture untouched!
    mock_client.set_error(WatchReadError::Incomplete("page 2 dropped".to_owned()));
    let inc = watcher.check_account("acme").await.unwrap();
    assert_eq!(inc.status, WatchRunStatus::Incomplete);
    assert!(inc.detail.contains("incomplete"));
    assert!(!inc.detail.contains("no unexplained"));
    assert_eq!(
        inc.last_full_check_at_utc.as_deref(),
        Some(full_ts.as_str())
    );
    assert_eq!(
        store
            .get_watch_picture("acme")
            .await
            .unwrap()
            .unwrap()
            .picture_id,
        saved_id
    );

    // CheckFailed read -> status=check_failed, saved picture still untouched!
    mock_client.set_error(WatchReadError::CheckFailed("timeout".to_owned()));
    let failed = watcher.check_account("acme").await.unwrap();
    assert_eq!(failed.status, WatchRunStatus::CheckFailed);
    assert!(failed.detail.contains("check failed"));
    assert_eq!(
        failed.last_full_check_at_utc.as_deref(),
        Some(full_ts.as_str())
    );
    assert_eq!(
        store
            .get_watch_picture("acme")
            .await
            .unwrap()
            .unwrap()
            .picture_id,
        saved_id
    );

    let report = watcher.report(None, None).await.unwrap();
    assert_eq!(report.accounts[0].status, "check_failed");
    assert_eq!(
        report.accounts[0].last_full_check_at_utc.as_deref(),
        Some(full_ts.as_str())
    );

    // Next full check recovers and compares against the preserved original picture!
    let mut pic2 = pic1;
    pic2.campaigns.get_mut("camp-1").unwrap().budgets[0].value_cents = Some(17_500);
    mock_client.set_picture(pic2);
    let recovered = watcher.check_account("acme").await.unwrap();
    assert_eq!(recovered.status, WatchRunStatus::ChangesDetected);
    assert_eq!(recovered.new_findings.len(), 1);
}

#[tokio::test]
async fn watch_tampered_picture_or_finding_fails_seal_check_in_watcher_and_cli() {
    let tmp = tempdir().expect("tempdir");
    let db_path = tmp.path().join("icy.db");
    let key_dir = tmp.path().join("keys");
    let (device, _) = DeviceKeyPair::load_or_generate(&key_dir, Some("dev-tamper")).unwrap();
    let spend_kp = SpendReceiptKeyPair::generate();
    let store = SqliteStore::open(&db_path).await.expect("open db");
    let seal_key = WatchSealKey::from_device_key(&device);
    let alerts = Arc::new(RecordingAlertSink::default());

    let mut pic1 = AccountWatchPicture::default();
    pic1.campaigns.insert(
        "camp-1".to_owned(),
        build_campaign(
            "camp-1",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    let mock_client = Arc::new(MockWatchClient::new(pic1.clone()));
    let watcher = AdsOutsideWatcher::new(
        sample_ads_config("amazon_ads_acme", &tmp.path().join("ctx.json")),
        store.clone(),
        mock_client.clone(),
        seal_key,
        spend_kp.verifying_key(),
        alerts.clone(),
        false,
    );

    watcher.check_account("acme").await.unwrap();
    let mut pic2 = pic1;
    pic2.campaigns.get_mut("camp-1").unwrap().budgets[0].value_cents = Some(20_000);
    mock_client.set_picture(pic2);
    watcher.check_account("acme").await.unwrap();

    // Attacker with DB write access modifies the saved picture to hide future changes.
    sqlx::query(
        "UPDATE ads_watch_pictures SET picture_json = '{\"campaigns\":{},\"ad_groups\":{},\"targets\":{}}' \
         WHERE account_handle = 'acme'",
    )
    .execute(store.pool())
    .await
    .expect("tamper picture");

    // Watcher catches the invalid seal and refuses to treat it as normal.
    let res = watcher.check_account("acme").await.unwrap();
    assert_eq!(res.status, WatchRunStatus::Tampered);
    assert!(
        alerts
            .messages()
            .iter()
            .any(|m| m.contains("TAMPER DETECTED"))
    );

    // Offline CLI `icy ads outside-changes` verifies seals and exits 1!
    store.close().await;
    let cli_err = run_outside_changes(&OutsideChangesArgs {
        db: db_path,
        config: tmp.path().join("missing.toml"),
        key_dir: Some(key_dir),
        account: None,
        profile_id: None,
        limit: 100,
        gateway_url: None,
        admin_token: None,
        json: false,
    })
    .await
    .expect_err("tampered DB must fail CLI check");
    match cli_err {
        LocalError::Exit { code, stderr } => {
            assert_eq!(code, 1);
            assert!(stderr.contains("SEAL INVALID") || stderr.contains("tampering"));
        }
        other => panic!("expected Exit(1), got {other:?}"),
    }
}

#[tokio::test]
async fn watch_alerts_delivered_to_slack_telegram_and_discord_with_partial_failure_resilience() {
    let slack_msgs: Arc<Mutex<Vec<Value>>> = Arc::default();
    let tg_msgs: Arc<Mutex<Vec<Value>>> = Arc::default();
    let discord_msgs: Arc<Mutex<Vec<Value>>> = Arc::default();
    let fail_discord = Arc::new(AtomicBool::new(false));

    let sm = Arc::clone(&slack_msgs);
    let slack_app = Router::new().route(
        "/chat.postMessage",
        post(move |Json(body): Json<Value>| {
            let sm = Arc::clone(&sm);
            async move {
                sm.lock().unwrap().push(body);
                Json(json!({ "ok": true }))
            }
        }),
    );
    let slack_addr = spawn_router(slack_app).await;

    let tm = Arc::clone(&tg_msgs);
    let tg_app = Router::new().route(
        "/bot12345:AAtest_watch/sendMessage",
        post(move |Json(body): Json<Value>| {
            let tm = Arc::clone(&tm);
            async move {
                tm.lock().unwrap().push(body);
                Json(json!({ "ok": true, "result": { "message_id": 1 } }))
            }
        }),
    );
    let tg_addr = spawn_router(tg_app).await;

    let dm = Arc::clone(&discord_msgs);
    let fd = Arc::clone(&fail_discord);
    let discord_app = Router::new().route(
        "/channels/999/messages",
        post(move |Json(body): Json<Value>| {
            let dm = Arc::clone(&dm);
            let fd = Arc::clone(&fd);
            async move {
                if fd.load(Ordering::SeqCst) {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                dm.lock().unwrap().push(body);
                StatusCode::OK.into_response()
            }
        }),
    );
    let discord_addr = spawn_router(discord_app).await;

    let slack = Arc::new(
        SlackChannel::new(
            &SlackConfig {
                bot_token_env: "UNUSED".to_owned(),
                app_token_env: "UNUSED".to_owned(),
                channel_id: "C1".to_owned(),
                approver_ids: vec!["U1".to_owned()],
            },
            "xoxb-watch-test",
            "xapp-watch-test",
            &format!("http://{slack_addr}"),
        )
        .expect("slack"),
    );
    let telegram = Arc::new(
        TelegramChannel::new(
            &TelegramConfig {
                token_env: "UNUSED".to_owned(),
                chat_id: 42,
                approver_ids: vec![42],
            },
            "12345:AAtest_watch",
            &format!("http://{tg_addr}"),
        )
        .expect("telegram"),
    );
    let discord = Arc::new(
        DiscordChannel::new(
            &DiscordConfig {
                token_env: "UNUSED".to_owned(),
                channel_id: "999".to_owned(),
                approver_ids: vec!["111".to_owned()],
            },
            "discord-watch-token",
            &format!("http://{discord_addr}"),
            "ws://127.0.0.1:1",
        )
        .expect("discord"),
    );

    let sink = Arc::new(IcyAlertChannels {
        slack: Some(slack),
        telegram: Some(telegram),
        discord: Some(discord),
    });

    let tmp = tempdir().expect("tempdir");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let device = DeviceKeyPair::generate("dev-alerts");
    let spend_kp = SpendReceiptKeyPair::generate();
    let mut pic1 = AccountWatchPicture::default();
    pic1.campaigns.insert(
        "camp-1".to_owned(),
        build_campaign(
            "camp-1",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    let mock_client = Arc::new(MockWatchClient::new(pic1.clone()));
    let watcher = AdsOutsideWatcher::new(
        sample_ads_config("amazon_ads_acme", &tmp.path().join("ctx.json")),
        store,
        mock_client.clone(),
        WatchSealKey::from_device_key(&device),
        spend_kp.verifying_key(),
        sink,
        false,
    );

    watcher.check_account("acme").await.unwrap();

    // Change triggers alerts across Slack, Telegram, and Discord.
    let mut pic2 = pic1.clone();
    pic2.campaigns.get_mut("camp-1").unwrap().budgets[0].value_cents = Some(22_000);
    mock_client.set_picture(pic2.clone());
    watcher.check_account("acme").await.unwrap();

    assert_eq!(slack_msgs.lock().unwrap().len(), 1);
    assert_eq!(tg_msgs.lock().unwrap().len(), 1);
    assert_eq!(discord_msgs.lock().unwrap().len(), 1);
    assert_eq!(
        discord_msgs.lock().unwrap()[0]["allowed_mentions"]["parse"],
        json!([])
    );
    assert!(tg_msgs.lock().unwrap()[0].get("parse_mode").is_none());
    assert_eq!(
        slack_msgs.lock().unwrap()[0]["blocks"][0]["type"],
        json!("rich_text")
    );

    // Repeat run sends ZERO duplicate alerts.
    watcher.check_account("acme").await.unwrap();
    assert_eq!(slack_msgs.lock().unwrap().len(), 1);
    assert_eq!(tg_msgs.lock().unwrap().len(), 1);
    assert_eq!(discord_msgs.lock().unwrap().len(), 1);

    // Partial failure (Discord returns 500): Slack and Telegram still receive the new alert!
    fail_discord.store(true, Ordering::SeqCst);
    let mut pic3 = pic2;
    pic3.campaigns.get_mut("camp-1").unwrap().state = "PAUSED".to_owned();
    mock_client.set_picture(pic3);
    watcher.check_account("acme").await.unwrap();
    assert_eq!(slack_msgs.lock().unwrap().len(), 2);
    assert_eq!(tg_msgs.lock().unwrap().len(), 2);
    assert_eq!(discord_msgs.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn watch_admin_route_ads_page_periodic_loop_and_cli_work_end_to_end() {
    let tmp = tempdir().expect("tempdir");
    let db_path = tmp.path().join("icy.db");
    let key_dir = tmp.path().join("keys");
    let ctx_path = tmp.path().join("ctx.json");
    std::fs::write(&ctx_path, "{}").unwrap();
    let (device, _) = DeviceKeyPair::load_or_generate(&key_dir, Some("dev-e2e")).unwrap();

    // Start a fake Amazon query server so Gateway::start connects its real UpstreamManager.
    let lwa_app = Router::new().route(
        "/auth/o2/token",
        post(|| async {
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": ACCESS_TOKEN,
                    "token_type": "bearer",
                    "expires_in": 3600
                })),
            )
        }),
    );
    let lwa_addr = spawn_router(lwa_app).await;
    let query_state = FakeQueryServerState::new(QueryMode::NormalPaginated);
    let mcp_app = Router::new()
        .route("/mcp", post(handle_fake_query_mcp))
        .with_state(Arc::clone(&query_state));
    let mcp_addr = spawn_router(mcp_app).await;

    let toml = format!(
        r#"
version = 1

[upstreams.amazon_ads_acme]
transport = "http"
url = "http://{mcp_addr}/mcp"

[amazon_ads]
context_file = {}
outside_check_secs = 300

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "{PROFILE_ID}"
advertiser_account_id = "{ADVERTISER_ACCOUNT_ID}"
client_id_env = "AMZ_WATCH_CLIENT_ID"
client_secret_env = "AMZ_WATCH_CLIENT_SECRET"
refresh_token_env = "AMZ_WATCH_REFRESH_TOKEN"
allowed_portfolio_ids = ["port-1"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
"#,
        toml_path(&ctx_path)
    );
    let cfg_path = tmp.path().join("icy.toml");
    std::fs::write(&cfg_path, &toml).unwrap();
    let bundle = compile_and_verify(&toml, None).await.expect("compile");
    let ads_cfg = bundle.config.amazon_ads.as_ref().expect("ads cfg");
    let env = Arc::new(MapEnvLookup::from_pairs([
        ("AMZ_WATCH_CLIENT_ID", CLIENT_ID),
        ("AMZ_WATCH_CLIENT_SECRET", CLIENT_SECRET),
        ("AMZ_WATCH_REFRESH_TOKEN", REFRESH_TOKEN),
    ]));
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(
            ads_cfg,
            &format!("http://{lwa_addr}/auth/o2/token"),
            env,
            Duration::from_secs(5),
        )
        .expect("token mgr"),
    );

    let store = SqliteStore::open(&db_path).await.expect("open");
    let admin_token = "watch-admin-pass-123".to_owned();
    let (gateway, mut runtime) = Gateway::start(
        bundle,
        store.clone(),
        GatewayOptions::new(device.clone()).with_ads_options(AdsGatewayOptions {
            home_dir: Some(key_dir.clone()),
            lwa_token_manager: Some(token_mgr),
            admin_token: Some(admin_token.clone()),
            outside_copy_configured: false,
            outside_check_initial_delay: Some(Duration::from_millis(20)),
            outside_check_interval_override: Some(Duration::from_secs(60)),
            ..AdsGatewayOptions::default()
        }),
    )
    .await
    .expect("gateway start");

    // Wait briefly for the periodic background watch task to capture the first-run baseline!
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if store.get_latest_watch_run("acme").await.unwrap().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("background watch task should complete first run");

    let app = build_router(
        Arc::clone(&gateway),
        ServerConfig::for_gateway(&gateway).with_admin_token(Some(admin_token.clone())),
    );
    let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();

    // 1. Ads page clearly states there is NO outside copy when [receipts] is not set up.
    let mut page_req = Request::builder()
        .uri("/ads")
        .header("host", "localhost:8737")
        .body(axum::body::Body::empty())
        .unwrap();
    page_req.extensions_mut().insert(ConnectInfo(peer));
    let page_resp = app.clone().oneshot(page_req).await.unwrap();
    assert_eq!(page_resp.status(), StatusCode::OK);
    let page_html = String::from_utf8(
        axum::body::to_bytes(page_resp.into_body(), 512 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        page_html.contains("id=\"outside-copy-warning\" class=\"warn\""),
        "Ads page must visibly warn when no outside copy is set up"
    );
    assert!(page_html.contains("No outside copy of spend receipts is set up"));

    // 2. Host check (Item H) rejects missing/non-loopback Host with 403 on /v1/ads/outside-changes,
    //    and with a valid Host the admin route requires the admin password (401).
    let mut bad_host = Request::builder()
        .uri("/v1/ads/outside-changes")
        .header("host", "evil.example:8737")
        .body(axum::body::Body::empty())
        .unwrap();
    bad_host.extensions_mut().insert(ConnectInfo(peer));
    let bad_host_resp = app.clone().oneshot(bad_host).await.unwrap();
    assert_eq!(bad_host_resp.status(), StatusCode::FORBIDDEN);

    let mut unauth = Request::builder()
        .uri("/v1/ads/outside-changes")
        .header("host", "localhost:8737")
        .body(axum::body::Body::empty())
        .unwrap();
    unauth.extensions_mut().insert(ConnectInfo(peer));
    let unauth_resp = app.clone().oneshot(unauth).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Authenticated admin route returns OutsideChangesReport with first_run and last_full_check.
    let mut auth_req = Request::builder()
        .uri("/v1/ads/outside-changes")
        .header("host", "localhost:8737")
        .header("authorization", format!("Bearer {admin_token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    auth_req.extensions_mut().insert(ConnectInfo(peer));
    let auth_resp = app.clone().oneshot(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(auth_resp.into_body(), 256 * 1024)
        .await
        .unwrap();
    let report: OutsideChangesReport = serde_json::from_slice(&body).expect("json report");
    assert!(!report.outside_copy_configured);
    assert_eq!(report.accounts.len(), 1);
    assert_eq!(report.accounts[0].status, "first_run");
    assert!(report.accounts[0].last_full_check_at_utc.is_some());
    assert_eq!(report.tampered_rows, 0);

    // 4. Test POST /v1/ads/outside-changes/check triggers a read-only check cleanly.
    let mut trigger_req = Request::builder()
        .method("POST")
        .uri("/v1/ads/outside-changes/check")
        .header("host", "localhost:8737")
        .header("authorization", format!("Bearer {admin_token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    trigger_req.extensions_mut().insert(ConnectInfo(peer));
    let trigger_resp = app.clone().oneshot(trigger_req).await.unwrap();
    assert_eq!(trigger_resp.status(), StatusCode::OK);
    let trigger_body = axum::body::to_bytes(trigger_resp.into_body(), 256 * 1024)
        .await
        .unwrap();
    let trigger_report: OutsideChangesReport = serde_json::from_slice(&trigger_body).unwrap();
    assert_eq!(trigger_report.accounts[0].status, "ok");

    // 5. Test live CLI `icy ads outside-changes --gateway-url` AND offline `--db`.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_port_addr = listener.local_addr().unwrap();
    gateway
        .ads_service()
        .expect("ads")
        .rebind_webauthn(
            &format!("http://localhost:{}", live_port_addr.port()),
            Some(&admin_token),
        )
        .expect("rebind bound port for TCP Host check");
    let server_app = build_router(
        Arc::clone(&gateway),
        ServerConfig::for_gateway(&gateway).with_admin_token(Some(admin_token.clone())),
    );
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            server_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let live_out = run_outside_changes(&OutsideChangesArgs {
        db: db_path.clone(),
        config: cfg_path.clone(),
        key_dir: Some(key_dir.clone()),
        account: None,
        profile_id: None,
        limit: 50,
        gateway_url: Some(format!("http://{live_port_addr}")),
        admin_token: Some(admin_token),
        json: false,
    })
    .await
    .expect("live outside-changes CLI");
    assert!(live_out.contains("status=ok"));
    assert!(live_out.contains("No outside copy"));

    let offline_out = run_outside_changes(&OutsideChangesArgs {
        db: db_path,
        config: cfg_path,
        key_dir: Some(key_dir),
        account: Some("acme".to_owned()),
        profile_id: None,
        limit: 50,
        gateway_url: None,
        admin_token: None,
        json: true,
    })
    .await
    .expect("offline outside-changes CLI");
    let offline_report: OutsideChangesReport = serde_json::from_str(&offline_out).unwrap();
    assert_eq!(offline_report.accounts.len(), 1);
    assert_eq!(offline_report.accounts[0].account_handle, "acme");

    srv_handle.abort();
    runtime.shutdown().await;

    // 6. When [receipts] IS configured, GET /ads keeps the outside-copy warning hidden!
    let toml_with_copy = format!(
        "{toml}\n[receipts]\ngithub_repo = \"owner/private-receipts\"\ntoken_env = \"PATH\"\ninterval_secs = 300\n"
    );
    let bundle_copy = compile_and_verify(&toml_with_copy, None)
        .await
        .expect("compile with receipts");
    let env2 = Arc::new(MapEnvLookup::from_pairs([
        ("AMZ_WATCH_CLIENT_ID", CLIENT_ID),
        ("AMZ_WATCH_CLIENT_SECRET", CLIENT_SECRET),
        ("AMZ_WATCH_REFRESH_TOKEN", REFRESH_TOKEN),
    ]));
    let token_mgr2 = Arc::new(
        LwaTokenManager::with_options(
            bundle_copy.config.amazon_ads.as_ref().unwrap(),
            &format!("http://{lwa_addr}/auth/o2/token"),
            env2,
            Duration::from_secs(5),
        )
        .expect("token mgr 2"),
    );
    let (gw_copy, mut rt_copy) = Gateway::start(
        bundle_copy,
        store.clone(),
        GatewayOptions::new(device).with_ads_options(AdsGatewayOptions {
            home_dir: Some(tmp.path().join("keys")),
            lwa_token_manager: Some(token_mgr2),
            ..AdsGatewayOptions::default()
        }),
    )
    .await
    .expect("gateway with copy");
    let app_copy = build_router(Arc::clone(&gw_copy), ServerConfig::for_gateway(&gw_copy));
    let mut page_req_copy = Request::builder()
        .uri("/ads")
        .header("host", "localhost:8737")
        .body(axum::body::Body::empty())
        .unwrap();
    page_req_copy.extensions_mut().insert(ConnectInfo(peer));
    let page_resp_copy = app_copy.oneshot(page_req_copy).await.unwrap();
    assert_eq!(page_resp_copy.status(), StatusCode::OK);
    let page_html_copy = String::from_utf8(
        axum::body::to_bytes(page_resp_copy.into_body(), 512 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        page_html_copy.contains("id=\"outside-copy-warning\" class=\"warn hidden\""),
        "Ads page should keep warning hidden when outside copy is configured"
    );
    rt_copy.shutdown().await;
    store.close().await;
}

// ===========================================================================
// ITEM G TESTS (Private GitHub spend-receipt copy, audit verify, verify-receipts --check-copy, doctor)
// ===========================================================================

#[derive(Clone)]
struct FakeGitHub {
    private: bool,
    truncate: bool,
    fail_puts: Arc<AtomicBool>,
    files: Arc<Mutex<BTreeMap<String, Value>>>,
}

impl FakeGitHub {
    fn new(private: bool, truncate: bool) -> Self {
        Self {
            private,
            truncate,
            fail_puts: Arc::new(AtomicBool::new(false)),
            files: Arc::default(),
        }
    }

    fn paths(&self) -> Vec<String> {
        self.files.lock().unwrap().keys().cloned().collect()
    }

    async fn serve(&self) -> String {
        async fn about(
            State(gh): State<FakeGitHub>,
            headers: HeaderMap,
        ) -> (StatusCode, Json<Value>) {
            if headers.get("authorization").and_then(|v| v.to_str().ok())
                != Some(&format!("Bearer {GITHUB_TOKEN}"))
            {
                return (StatusCode::UNAUTHORIZED, Json(json!({})));
            }
            (StatusCode::OK, Json(json!({ "private": gh.private })))
        }

        async fn add(
            State(gh): State<FakeGitHub>,
            AxumPath((_, _, path)): AxumPath<(String, String, String)>,
            Json(body): Json<Value>,
        ) -> StatusCode {
            if gh.fail_puts.load(Ordering::SeqCst) {
                return StatusCode::SERVICE_UNAVAILABLE;
            }
            let mut files = gh.files.lock().unwrap();
            if files.contains_key(&path) {
                return StatusCode::UNPROCESSABLE_ENTITY;
            }
            files.insert(path, body);
            StatusCode::CREATED
        }

        async fn check_file(
            State(gh): State<FakeGitHub>,
            AxumPath((_, _, path)): AxumPath<(String, String, String)>,
        ) -> StatusCode {
            if gh.files.lock().unwrap().contains_key(&path) {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        async fn list(
            State(gh): State<FakeGitHub>,
            AxumPath((_, _, sha)): AxumPath<(String, String, String)>,
            Query(query): Query<BTreeMap<String, String>>,
        ) -> (StatusCode, Json<Value>) {
            let paths = gh.paths();
            if paths.is_empty() {
                return (StatusCode::CONFLICT, Json(json!({})));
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
            let truncated = recursive && gh.truncate;
            (
                StatusCode::OK,
                Json(json!({ "tree": tree, "truncated": truncated })),
            )
        }

        let app = Router::new()
            .route("/repos/{owner}/{repo}", get(about))
            .route(
                "/repos/{owner}/{repo}/contents/{*path}",
                put(add).get(check_file),
            )
            .route("/repos/{owner}/{repo}/git/trees/{*sha}", get(list))
            .with_state(self.clone());
        let addr = spawn_router(app).await;
        format!("http://{addr}")
    }
}

fn github_copy_for(api: &str, device: &DeviceKeyPair) -> GitHubCopy {
    let cfg = ReceiptsConfig {
        github_repo: "owner/private-receipts".to_owned(),
        token_env: "UNUSED".to_owned(),
        interval_secs: 60,
    };
    GitHubCopy::new(&cfg, GITHUB_TOKEN, device.public_key_hex(), api).expect("copy")
}

#[tokio::test]
async fn spend_receipt_github_copy_is_private_only_redacted_and_retries_after_failure() {
    let store = SqliteStore::open_in_memory().await.expect("store");
    let device = DeviceKeyPair::generate("dev-copy");
    let spend_kp = SpendReceiptKeyPair::generate();
    let secret_profile = "prof-secret-brand-999";
    let secret_profile_2 = "prof-secret-brand-888";
    let secret_campaign = "camp-super-secret-77";

    let (seq1, hash1) = append_test_spend_receipt(
        &store,
        &spend_kp,
        secret_profile,
        "campaign_management-update_campaign_budget",
        budget_update_args(secret_campaign, "125.50"),
        "succeeded",
    )
    .await;
    let (seq2, hash2) = append_test_spend_receipt(
        &store,
        &spend_kp,
        secret_profile_2,
        "campaign_management-update_target_bid",
        bid_update_args("tgt-secret-55", "743.89"),
        "succeeded",
    )
    .await;

    // 1. Public repository MUST be refused and receive zero files.
    let public_gh = FakeGitHub::new(false, false);
    let public_api = public_gh.serve().await;
    let public_copy = github_copy_for(&public_api, &device);
    let mut copied_pub = BTreeMap::new();
    let ok_pub = public_copy
        .copy_newest_spend_receipts(&store, Some(&spend_kp.key_id()), &mut copied_pub)
        .await;
    assert!(!ok_pub);
    assert!(public_gh.paths().is_empty());

    // 2. Private repository with transient failure retries cleanly without losing state.
    for truncate in [false, true] {
        let gh = FakeGitHub::new(true, truncate);
        gh.fail_puts.store(true, Ordering::SeqCst);
        let api = gh.serve().await;
        let copy = github_copy_for(&api, &device);
        let mut copied = BTreeMap::new();

        // First attempt fails (503) -> returns false, does not advance `copied`.
        let ok1 = copy
            .copy_newest_spend_receipts(&store, Some(&spend_kp.key_id()), &mut copied)
            .await;
        assert!(!ok1);
        assert!(copied.is_empty());
        assert!(gh.paths().is_empty());

        // GitHub recovers -> retry succeeds!
        gh.fail_puts.store(false, Ordering::SeqCst);
        let ok2 = copy
            .copy_newest_spend_receipts(&store, Some(&spend_kp.key_id()), &mut copied)
            .await;
        assert!(ok2);
        assert_eq!(gh.paths().len(), 2);

        // Verify strict path & content allowlist across BOTH profiles: ONLY key_id, profile_hash,
        // date, seq, hash, and copy timestamp — NEVER account, raw profile ID, campaign, or amount!
        let expected_profiles: HashMap<String, (i64, String)> = HashMap::from([
            (
                spend_receipt_profile_hash(secret_profile),
                (seq1, hash1.clone()),
            ),
            (
                spend_receipt_profile_hash(secret_profile_2),
                (seq2, hash2.clone()),
            ),
        ]);
        for path in gh.paths() {
            let parts: Vec<&str> = path.split('/').collect();
            assert_eq!(parts.len(), 5, "unexpected path layout: {path}");
            assert_eq!(parts[0], "spend-receipts");
            assert_eq!(parts[1], spend_kp.key_id());
            let (exp_seq, exp_hash) = expected_profiles
                .get(parts[2])
                .unwrap_or_else(|| panic!("unexpected profile hash folder: {path}"));
            assert_eq!(parts[4], format!("{exp_seq:012}-{exp_hash}.txt"));

            let uploaded = gh.files.lock().unwrap()[&path].clone();
            let message = uploaded["message"].as_str().unwrap();
            assert_eq!(message, format!("Spend receipt {exp_seq}"));
            let content_b64 = uploaded["content"].as_str().unwrap();
            let decoded = String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(content_b64)
                    .unwrap(),
            )
            .unwrap();
            let copied_ts = decoded
                .strip_prefix("Copied ")
                .and_then(|s| s.strip_suffix('\n'))
                .unwrap_or_else(|| panic!("unexpected spend copy content: {decoded:?}"));
            chrono::DateTime::parse_from_rfc3339(copied_ts).unwrap_or_else(|e| {
                panic!("invalid timestamp in spend copy content {copied_ts:?}: {e}")
            });

            let everything = format!("{path}\n{message}\n{decoded}");
            for forbidden in [
                "acme",
                secret_profile,
                secret_profile_2,
                secret_campaign,
                "tgt-secret-55",
                "125.50",
                "743.89",
                ADVERTISER_ACCOUNT_ID,
            ] {
                assert!(
                    !everything.contains(forbidden),
                    "GitHub spend copy must NEVER contain '{forbidden}': {everything}"
                );
            }
        }

        // Read back via spend_heads (including truncated tree mode!).
        let mut heads = copy
            .spend_heads(&spend_kp.key_id())
            .await
            .expect("spend_heads");
        heads.sort_by_key(|h| h.seq);
        assert_eq!(
            heads,
            vec![
                SpendReceiptCopyHead {
                    key_id: spend_kp.key_id(),
                    profile_hash: spend_receipt_profile_hash(secret_profile),
                    seq: u64::try_from(seq1).unwrap(),
                    hash: hash1.clone(),
                },
                SpendReceiptCopyHead {
                    key_id: spend_kp.key_id(),
                    profile_hash: spend_receipt_profile_hash(secret_profile_2),
                    seq: u64::try_from(seq2).unwrap(),
                    hash: hash2.clone(),
                },
            ]
        );
        // Main receipts `heads()` stays strictly separate (empty).
        assert!(copy.heads().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn audit_verify_compares_spend_receipts_with_outside_copy_and_catches_missing_end() {
    let tmp = tempdir().expect("tempdir");
    let db_path = tmp.path().join("icy.db");
    let key_dir = tmp.path().join("keys");
    let (device, _) = DeviceKeyPair::load_or_generate(&key_dir, Some("dev-audit")).unwrap();
    let (spend_kp, _) = SpendReceiptKeyPair::load_or_generate(&key_dir).unwrap();

    let store = SqliteStore::open(&db_path).await.expect("open");
    let store = store
        .with_receipts(ReceiptSigner::new(device.signing_key().clone()), false)
        .await
        .expect("with receipts");

    let mut heads = Vec::new();
    for dollars in ["100.00", "110.00", "120.00"] {
        let (seq, hash) = append_test_spend_receipt(
            &store,
            &spend_kp,
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            budget_update_args("camp-1", dollars),
            "succeeded",
        )
        .await;
        heads.push(SpendReceiptCopyHead {
            key_id: spend_kp.key_id(),
            profile_hash: spend_receipt_profile_hash(PROFILE_ID),
            seq: u64::try_from(seq).unwrap(),
            hash,
        });
    }
    let main_head = store.last_receipt().await.unwrap().expect("main head");
    store.close().await;

    // 1. Matching DB and outside copy -> exit 0!
    let ok = verify_log_with_spend_copy(
        &db_path,
        &key_dir,
        vec![device.verifying_key()],
        Some(Ok(vec![main_head.clone()])),
        Some(Ok(heads.clone())),
        false,
    )
    .await
    .expect("complete log should pass audit verify");
    assert!(ok.contains("Spend receipts outside copy"));

    // 2. Unreadable outside copy on intact DB -> exit 2!
    let unread_err = verify_log_with_spend_copy(
        &db_path,
        &key_dir,
        vec![device.verifying_key()],
        Some(Ok(vec![main_head.clone()])),
        Some(Err(LocalError::Gateway("offline".to_owned()))),
        false,
    )
    .await
    .expect_err("unreadable spend copy must exit 2");
    match unread_err {
        LocalError::Exit { code, .. } => assert_eq!(code, 2),
        other => panic!("expected Exit(2), got {other:?}"),
    }

    // 3. Rewritten/mismatched spend receipt hash in outside copy -> exit 1!
    let mut wrong_hash_heads = heads.clone();
    wrong_hash_heads[1].hash = "f".repeat(64);
    let diff_err = verify_log_with_spend_copy(
        &db_path,
        &key_dir,
        vec![device.verifying_key()],
        Some(Ok(vec![main_head.clone()])),
        Some(Ok(wrong_hash_heads)),
        false,
    )
    .await
    .expect_err("divergent spend receipt hash must exit 1");
    match diff_err {
        LocalError::Exit { code, stderr } => {
            assert_eq!(code, 1);
            assert!(
                stderr.contains("differs from the outside copy"),
                "stderr={stderr}"
            );
        }
        other => panic!("expected Exit(1), got {other:?}"),
    }

    // 4. Cut off receipt #3 from spend_receipts -> MUST FAIL (exit 1) reporting missing end!
    let tamper_store = SqliteStore::open(&db_path).await.unwrap();
    sqlx::query("DROP TRIGGER trg_spend_receipts_no_delete")
        .execute(tamper_store.pool())
        .await
        .unwrap();
    sqlx::query("DELETE FROM spend_receipts WHERE seq = ?1")
        .bind(heads[2].seq.cast_signed())
        .execute(tamper_store.pool())
        .await
        .unwrap();
    tamper_store.close().await;

    let err = verify_log_with_spend_copy(
        &db_path,
        &key_dir,
        vec![device.verifying_key()],
        Some(Ok(vec![main_head.clone()])),
        Some(Ok(heads.clone())),
        false,
    )
    .await
    .expect_err("cut-off spend receipt end must fail audit verify");
    match err {
        LocalError::Exit { code, stderr } => {
            assert_eq!(code, 1);
            assert!(stderr.contains("cut off the end"), "stderr={stderr}");
        }
        other => panic!("expected Exit(1), got {other:?}"),
    }

    // 5. Delete ALL spend receipts from spend_receipts -> MUST FAIL (exit 1) reporting missing chain!
    let wipe_store = SqliteStore::open(&db_path).await.unwrap();
    sqlx::query("DELETE FROM spend_receipts")
        .execute(wipe_store.pool())
        .await
        .unwrap();
    wipe_store.close().await;

    let wiped_err = verify_log_with_spend_copy(
        &db_path,
        &key_dir,
        vec![device.verifying_key()],
        Some(Ok(vec![main_head])),
        Some(Ok(heads)),
        false,
    )
    .await
    .expect_err("wiped spend_receipts must fail audit verify");
    match wiped_err {
        LocalError::Exit { code, stderr } => {
            assert_eq!(code, 1);
            assert!(
                stderr.contains("are missing from the log"),
                "stderr={stderr}"
            );
        }
        other => panic!("expected Exit(1), got {other:?}"),
    }
}

#[tokio::test]
async fn verify_receipts_check_copy_detects_missing_end_and_passes_complete_packet() {
    let tmp = tempdir().expect("tempdir");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let device = DeviceKeyPair::generate("dev-check-copy");
    let spend_kp = SpendReceiptKeyPair::generate();

    let mut receipt_objs = Vec::new();
    for dollars in ["100.00", "110.00", "120.00"] {
        let (seq, _) = append_test_spend_receipt(
            &store,
            &spend_kp,
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            budget_update_args("camp-1", dollars),
            "succeeded",
        )
        .await;
        assert!(seq > 0);
    }

    // Copy newest head (seq 3) to FakeGitHub.
    let gh = FakeGitHub::new(true, false);
    let api = gh.serve().await;
    let copy = github_copy_for(&api, &device);
    let mut copied = BTreeMap::new();
    assert!(
        copy.copy_newest_spend_receipts(&store, Some(&spend_kp.key_id()), &mut copied)
            .await
    );

    // Export all 3 receipts as NDJSON.
    let rows = store
        .export_spend_receipts(&icy_store_sqlite::ads::SpendReceiptExportFilter::default())
        .await
        .unwrap();
    for row in &rows {
        receipt_objs.push(icy_guard::spend_receipt::receipt_from_row(row).unwrap());
    }
    let full_packet = tmp.path().join("full.jsonl");
    std::fs::write(&full_packet, format_receipts_ndjson(&receipt_objs).unwrap()).unwrap();

    // Packet with receipt #3 cut off the end!
    let truncated_packet = tmp.path().join("truncated.jsonl");
    std::fs::write(
        &truncated_packet,
        format_receipts_ndjson(&receipt_objs[..2]).unwrap(),
    )
    .unwrap();

    // Fetch heads from FakeGitHub and test verify_receipts_with_copy_heads!
    let fetched_heads = copy
        .spend_heads(&spend_kp.key_id())
        .await
        .expect("fetch heads from fake github");
    let verifier = HardwareFido2Verifier;

    // 1. Complete packet passes --check-copy (exit 0)!
    let full_args = VerifyReceiptsArgs {
        packet: full_packet.clone(),
        pubkey_b64url: spend_kp.public_key_b64url(),
        approver_keys: None,
        profile_id: Some(PROFILE_ID.to_owned()),
        expect_head: None,
        check_copy: true,
        config: tmp.path().join("icy.toml"),
    };
    let full_report = icy_local::ads::cli::verify_receipts_report(&full_args, &verifier).unwrap();
    let ok_text = icy_local::ads::cli::verify_receipts_with_copy_heads(
        &full_args,
        &full_report,
        &spend_kp.key_id(),
        &fetched_heads,
    )
    .expect("complete packet must pass --check-copy");
    assert!(ok_text.contains("Outside copy verified:"), "out={ok_text}");
    assert!(ok_text.lines().last().unwrap().starts_with("OK:"));

    // 2. Cut-off packet (missing receipt 3) MUST FAIL with exit 1!
    let trunc_args = VerifyReceiptsArgs {
        packet: truncated_packet,
        pubkey_b64url: spend_kp.public_key_b64url(),
        approver_keys: None,
        profile_id: Some(PROFILE_ID.to_owned()),
        expect_head: None,
        check_copy: true,
        config: tmp.path().join("icy.toml"),
    };
    let trunc_report = icy_local::ads::cli::verify_receipts_report(&trunc_args, &verifier).unwrap();
    let err = icy_local::ads::cli::verify_receipts_with_copy_heads(
        &trunc_args,
        &trunc_report,
        &spend_kp.key_id(),
        &fetched_heads,
    )
    .expect_err("cut-off packet must fail --check-copy");
    match err {
        LocalError::Exit { code, stderr } => {
            assert_eq!(code, 1);
            assert!(stderr.contains("missing the end"), "stderr={stderr}");
        }
        other => panic!("expected Exit(1), got {other:?}"),
    }

    // 3. Running --check-copy with a config lacking [receipts] fails closed (exit 1).
    let no_receipts_cfg = tmp.path().join("no-receipts.toml");
    std::fs::write(&no_receipts_cfg, "version = 1\n").unwrap();
    let missing_cfg_err = run_verify_receipts_async(
        &VerifyReceiptsArgs {
            packet: full_packet,
            pubkey_b64url: spend_kp.public_key_b64url(),
            approver_keys: None,
            profile_id: Some(PROFILE_ID.to_owned()),
            expect_head: None,
            check_copy: true,
            config: no_receipts_cfg,
        },
        &verifier,
        Some(&api),
    )
    .await
    .expect_err("missing [receipts] must fail --check-copy");
    match missing_cfg_err {
        LocalError::Exit { code, stderr } => {
            assert_eq!(code, 1);
            assert!(
                stderr.contains("no [receipts] outside copy"),
                "stderr={stderr}"
            );
        }
        other => panic!("expected Exit(1), got {other:?}"),
    }
}

#[tokio::test]
async fn doctor_reports_missing_and_configured_outside_copy() {
    let tmp = tempdir().expect("tempdir");
    let key_dir = tmp.path().join("keys");
    let (_kp, _) = DeviceKeyPair::load_or_generate(&key_dir, Some("doc-watch")).unwrap();
    let db_path = tmp.path().join("icy.db");
    let store = SqliteStore::open(&db_path).await.unwrap();
    store.close().await;

    // 1. [amazon_ads] configured WITHOUT [receipts] -> doctor warns there is no outside copy.
    let cfg_no_copy = tmp.path().join("no-copy.toml");
    let ctx = toml_path(&abs_test_path(&["tmp", "ads-ctx.json"]));
    std::fs::write(
        &cfg_no_copy,
        format!(
            r#"
version = 1

[upstreams.amazon_ads_acme]
transport = "http"
url = "http://127.0.0.1:18080/mcp"

[amazon_ads]
context_file = {ctx}

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "123"
advertiser_account_id = "amzn1.ads-account.g.x"
client_id_env = "AMZ_DOC_ID"
client_secret_env = "AMZ_DOC_SECRET"
refresh_token_env = "AMZ_DOC_REFRESH"
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
"#
        ),
    )
    .unwrap();

    let report_no = run_doctor_audit(&DoctorOptions {
        config_path: cfg_no_copy,
        db_path: db_path.clone(),
        key_dir: key_dir.clone(),
        home_dir: tmp.path().to_path_buf(),
        cwd: tmp.path().to_path_buf(),
        probe_cloud_network: false,
    })
    .await
    .expect("doctor no-copy");

    let check_no = report_no
        .checks
        .iter()
        .find(|c| c.name == "receipts_outside_copy")
        .expect("receipts_outside_copy check present");
    assert_eq!(check_no.status, CheckStatus::Warn);
    assert!(
        check_no.detail.contains("no outside copy"),
        "{}",
        check_no.detail
    );
    assert!(format_doctor_report(&report_no).contains("no outside copy"));

    // 2. [receipts] configured with unset token env -> Fail.
    let cfg_unset = tmp.path().join("unset-copy.toml");
    std::fs::write(
        &cfg_unset,
        r#"
version = 1

[receipts]
github_repo = "owner/private-receipts"
token_env = "ICY_DEFINITELY_UNSET_RECEIPTS_TOKEN_999"
interval_secs = 300
"#,
    )
    .unwrap();
    let report_unset = run_doctor_audit(&DoctorOptions {
        config_path: cfg_unset,
        db_path: db_path.clone(),
        key_dir: key_dir.clone(),
        home_dir: tmp.path().to_path_buf(),
        cwd: tmp.path().to_path_buf(),
        probe_cloud_network: false,
    })
    .await
    .expect("doctor unset");
    let check_unset = report_unset
        .checks
        .iter()
        .find(|c| c.name == "receipts_outside_copy")
        .unwrap();
    assert_eq!(check_unset.status, CheckStatus::Fail);
    assert!(check_unset.detail.contains("not set"));

    // 3. [receipts] configured with an env var that IS set (e.g. PATH) -> Pass.
    let cfg_set = tmp.path().join("set-copy.toml");
    std::fs::write(
        &cfg_set,
        r#"
version = 1

[receipts]
github_repo = "owner/private-receipts"
token_env = "PATH"
interval_secs = 300
"#,
    )
    .unwrap();
    let report_set = run_doctor_audit(&DoctorOptions {
        config_path: cfg_set,
        db_path,
        key_dir,
        home_dir: tmp.path().to_path_buf(),
        cwd: tmp.path().to_path_buf(),
        probe_cloud_network: false,
    })
    .await
    .expect("doctor set");
    let check_set = report_set
        .checks
        .iter()
        .find(|c| c.name == "receipts_outside_copy")
        .unwrap();
    assert_eq!(check_set.status, CheckStatus::Pass);
    assert!(check_set.detail.contains("outside copy configured"));
}

#[tokio::test]
async fn review_watcher_reconciliation_rollback_alert_retry_and_profile_limit() {
    struct FlakyAlertSink {
        fail: AtomicBool,
        delivered: Mutex<Vec<String>>,
    }
    #[async_trait]
    impl AdsAlertSink for FlakyAlertSink {
        async fn send_alert(&self, message: &str) -> AlertDispatchReport {
            if self.fail.load(Ordering::SeqCst) {
                AlertDispatchReport {
                    delivered: Vec::new(),
                    failed: vec![("slack".to_owned(), "503 transient outage".to_owned())],
                }
            } else {
                self.delivered.lock().unwrap().push(message.to_owned());
                AlertDispatchReport {
                    delivered: vec!["slack".to_owned()],
                    failed: Vec::new(),
                }
            }
        }
        fn has_channels(&self) -> bool {
            true
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open_in_memory().await.expect("sqlite");
    let device = DeviceKeyPair::generate("dev-f09-watch");
    let (spend_kp, _) = SpendReceiptKeyPair::load_or_generate(tmp.path()).expect("spend key");
    let seal_key = WatchSealKey::from_device_key(&device);
    let cfg = sample_ads_config("amazon_ads_acme", &tmp.path().join("ctx.json"));

    let mut pic1 = AccountWatchPicture::default();
    pic1.campaigns.insert(
        "camp-1".to_owned(),
        build_campaign(
            "camp-1",
            "ENABLED",
            10_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    let mock_client = Arc::new(MockWatchClient::new(pic1.clone()));
    let flaky_alerts = Arc::new(FlakyAlertSink {
        fail: AtomicBool::new(true),
        delivered: Mutex::new(Vec::new()),
    });

    let watcher = AdsOutsideWatcher::new(
        cfg.clone(),
        store.clone(),
        mock_client.clone(),
        seal_key.clone(),
        spend_kp.verifying_key(),
        flaky_alerts.clone(),
        false,
    );

    // First run establishes baseline ($100.00).
    let r1 = watcher.check_account("acme").await.expect("first run");
    assert_eq!(r1.status, WatchRunStatus::FirstRun);

    // 1. Outside change ($100 -> $500) followed by legitimate icy decrease ($500 -> $450)
    //    recorded in a signed spend_receipt carrying preflight_context.current_budget_cents = 50000!
    //    Even though live budget is $450 (matching the receipt's new value!), the watcher MUST NOT
    //    let the later icy write mask the earlier $100 -> $500 outside change!
    {
        let args = budget_update_args("camp-1", "450.00");
        let args_sha = canonical_jcs_sha256(&args).unwrap();
        let sk = spend_kp.signing_key().clone();
        let kid = spend_kp.key_id();
        store
            .append_spend_receipt(PROFILE_ID, move |prev| -> Result<_, LocalError> {
                let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
                let payload = SpendReceiptPayload {
                    schema_version: SPEND_RECEIPT_SCHEMA_VERSION.to_owned(),
                    receipt_id: Uuid::now_v7().to_string(),
                    prev_receipt_sha256: prev,
                    timestamp_utc: now.clone(),
                    actor: ActorRecord {
                        principal_id: "ppc-bot".to_owned(),
                        agent_group: "ppc_optimizer".to_owned(),
                        pinned_profile_id: PROFILE_ID.to_owned(),
                        sealed_handle_id: "acme".to_owned(),
                    },
                    request: RequestRecord {
                        mcp_server: "amazon_ads_acme".to_owned(),
                        tool_name: "campaign_management-update_campaign_budget".to_owned(),
                        header_profile_id: PROFILE_ID.to_owned(),
                        canonical_args_sha256: args_sha,
                        args,
                    },
                    policy_evaluation: PolicyEvalRecord {
                        cedar_version: CEDAR_VERSION.to_owned(),
                        policy_bundle_sha256: sha256_hex(b"bundle"),
                        schema_sha256: sha256_hex(b"schema"),
                        tier: "auto".to_owned(),
                        decision: "AUTO_ALLOWED".to_owned(),
                        matched_policy_ids: vec!["permit-safe-budget-update".to_owned()],
                    },
                    preflight_context: json!({
                        "kind": "budget",
                        "current_budget_cents": 50_000,
                        "new_budget_cents": 45_000
                    }),
                    approval: None,
                    upstream_response: UpstreamResponseRecord {
                        executed_at_utc: now,
                        http_status: Some(200),
                        amazon_request_id: Some("amz-req-mask".to_owned()),
                        outcome: "succeeded".to_owned(),
                        response_sha256: sha256_hex(b"{\"ok\":true}"),
                    },
                };
                let (signed, _, _) = sign_receipt_with_jcs(payload, &sk, &kid)
                    .map_err(|e| LocalError::Gateway(e.to_string()))?;
                Ok(signed)
            })
            .await
            .expect("append masked receipt");
    }

    let mut pic2 = AccountWatchPicture::default();
    pic2.campaigns.insert(
        "camp-1".to_owned(),
        build_campaign(
            "camp-1",
            "ENABLED",
            45_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    mock_client.set_picture(pic2.clone());

    // Alerts currently fail (flaky_alerts.fail == true) -> finding recorded with alerted_at_utc = NULL.
    let r2 = watcher.check_account("acme").await.expect("second run");
    assert_eq!(
        r2.status,
        WatchRunStatus::ChangesDetected,
        "subsequent icy write must NOT mask earlier $100 -> $500 outside change"
    );
    assert!(
        r2.new_findings.iter().any(|f| {
            f.entity_id == "camp-1"
                && f.field == "budget"
                && f.old_value_json.as_deref() == Some("10000")
                && f.new_value_json.as_deref() == Some("50000")
        }),
        "expected $100 -> $500 outside finding, got {:?}",
        r2.new_findings
    );
    assert_eq!(
        flaky_alerts.delivered.lock().unwrap().len(),
        0,
        "alert failed during transient outage"
    );

    // 2. Alert channel recovers -> next clean check MUST retry and deliver the unalerted finding!
    flaky_alerts.fail.store(false, Ordering::SeqCst);
    let r3 = watcher.check_account("acme").await.expect("third run");
    assert_eq!(r3.status, WatchRunStatus::Ok);
    assert_eq!(
        flaky_alerts.delivered.lock().unwrap().len(),
        1,
        "unalerted sealed outside-change finding must be retried once alert channel recovers"
    );
    // And a fourth clean check must NOT re-deliver the already-alerted finding!
    let r4 = watcher.check_account("acme").await.expect("fourth run");
    assert_eq!(r4.status, WatchRunStatus::Ok);
    assert_eq!(
        flaky_alerts.delivered.lock().unwrap().len(),
        1,
        "already-alerted finding must not repeat"
    );

    // 3. Picture rollback after a CheckFailed / Incomplete run MUST be detected as Tampered!
    //    Save sealed pic at watermark=1, advance to a newer sealed pic at the SAME watermark=1
    //    (so SQLite's monotonic-watermark trigger does not block the rollback), then fail one check
    //    and roll ads_watch_pictures back to the older sealed picture!
    let saved_pic_old = store.get_watch_picture("acme").await.unwrap().unwrap();
    let mut pic3 = AccountWatchPicture::default();
    pic3.campaigns.insert(
        "camp-1".to_owned(),
        build_campaign(
            "camp-1",
            "PAUSED",
            45_000,
            None,
            Some("MANUAL"),
            BTreeMap::new(),
        ),
    );
    mock_client.set_picture(pic3.clone());
    let r_adv = watcher.check_account("acme").await.expect("advance pic");
    assert_eq!(r_adv.status, WatchRunStatus::ChangesDetected);

    mock_client.set_error(WatchReadError::CheckFailed("HTTP 503".to_owned()));
    let r_fail = watcher.check_account("acme").await.expect("failed run");
    assert_eq!(r_fail.status, WatchRunStatus::CheckFailed);

    // Attacker restores older sealed saved_pic_old (same watermark_receipt_seq!) into ads_watch_pictures!
    sqlx::query(
        "UPDATE ads_watch_pictures \
         SET picture_id = ?1, captured_at_utc = ?2, watermark_receipt_seq = ?3, \
             picture_sha256 = ?4, picture_json = ?5, seal = ?6 \
         WHERE account_handle = 'acme'",
    )
    .bind(&saved_pic_old.picture_id)
    .bind(&saved_pic_old.captured_at_utc)
    .bind(saved_pic_old.watermark_receipt_seq)
    .bind(&saved_pic_old.picture_sha256)
    .bind(&saved_pic_old.picture_json)
    .bind(&saved_pic_old.seal)
    .execute(store.pool())
    .await
    .unwrap();

    let rep_after_rollback = watcher.report(None, None).await.expect("report");
    assert!(
        rep_after_rollback.tampered_rows >= 1
            && rep_after_rollback
                .accounts
                .iter()
                .any(|a| a.account_handle == "acme" && !a.seal_valid && a.status == "tampered"),
        "picture rollback after CheckFailed must be flagged as tampered in report: {rep_after_rollback:?}"
    );
    mock_client.set_picture(pic2);
    let r_tamper = watcher.check_account("acme").await.expect("tamper check");
    assert_eq!(
        r_tamper.status,
        WatchRunStatus::Tampered,
        "picture rollback after CheckFailed must be caught as Tampered by check_account"
    );

    // 4. profile_id filter on GET /v1/ads/outside-changes MUST filter BEFORE applying SQL LIMIT!
    //    Insert a newer finding on another profile ("prof-beta-999") so LIMIT 1 without SQL
    //    profile_id filtering would hide acme's older finding!
    let mut beta_finding = icy_store_sqlite::ads_watch::OutsideChangeRow {
        seq: 0,
        finding_id: Uuid::now_v7().to_string(),
        account_handle: "beta".to_owned(),
        profile_id: "prof-beta-999".to_owned(),
        entity_type: icy_store_sqlite::ads_watch::WatchEntityType::Campaign,
        entity_id: "camp-beta".to_owned(),
        field: "state".to_owned(),
        old_value_json: Some("\"ENABLED\"".to_owned()),
        new_value_json: Some("\"PAUSED\"".to_owned()),
        seen_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        baseline_captured_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        baseline_picture_id: "pic-beta-1".to_owned(),
        dedupe_key: "beta-dedupe-key-1".to_owned(),
        seal: String::new(),
        alerted_at_utc: None,
    };
    beta_finding.seal = seal_key.seal_finding(&beta_finding);
    let mut beta_pic = icy_store_sqlite::ads_watch::WatchPictureRow {
        account_handle: "beta".to_owned(),
        profile_id: "prof-beta-999".to_owned(),
        picture_id: "pic-beta-2".to_owned(),
        captured_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        watermark_receipt_seq: 0,
        picture_sha256: sha256_hex(b"{}"),
        picture_json: "{}".to_owned(),
        seal: String::new(),
    };
    beta_pic.seal = seal_key.seal_picture(&beta_pic);
    let mut beta_run = icy_store_sqlite::ads_watch::WatchRunRow {
        seq: 0,
        run_id: Uuid::now_v7().to_string(),
        account_handle: "beta".to_owned(),
        profile_id: "prof-beta-999".to_owned(),
        status: WatchRunStatus::ChangesDetected,
        started_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        finished_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        detail: "beta change".to_owned(),
        last_full_check_at_utc: Some(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)),
        picture_id: Some(beta_pic.picture_id.clone()),
        picture_sha256: Some(beta_pic.picture_sha256.clone()),
        findings_count: 1,
        seal: String::new(),
    };
    beta_run.seal = seal_key.seal_run(&beta_run);
    store
        .record_watch_full_check(&beta_pic, &beta_run, &[beta_finding])
        .await
        .unwrap();

    // Query via AdsOutsideWatcher::report_filtered (used by GET /v1/ads/outside-changes?profile_id=...&limit=1)
    let filtered = watcher
        .report_filtered(None, Some(PROFILE_ID), Some(1))
        .await
        .unwrap();
    assert_eq!(filtered.findings.len(), 1);
    assert_eq!(filtered.findings[0].profile_id, PROFILE_ID);
}

#[tokio::test]
async fn review_check_copy_omitted_profile_fork_and_audit_verify_spend_integrity() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let key_dir = tmp.path().join("keys");
    let (device, _) = DeviceKeyPair::load_or_generate(&key_dir, Some("dev-f10")).unwrap();
    let (spend_kp, _) = SpendReceiptKeyPair::load_or_generate(&key_dir).unwrap();
    let db_path = tmp.path().join("icy.db");

    // 0. Public spend_receipt.json metadata should be created alongside spend_receipt.key.
    assert!(
        key_dir.join("spend_receipt.json").is_file(),
        "SpendReceiptKeyPair::load_or_generate must write public spend_receipt.json metadata"
    );

    let store = SqliteStore::open(&db_path)
        .await
        .unwrap()
        .with_receipts(
            icy_receipt::ReceiptSigner::new(device.signing_key().clone()),
            false,
        )
        .await
        .unwrap();

    // Append 3 spend receipts for PROFILE_ID and 1 for a second profile "prof-other-2".
    let mut p1_heads = Vec::new();
    for dollars in ["100.00", "110.00", "120.00"] {
        let (seq, hash) = append_test_spend_receipt(
            &store,
            &spend_kp,
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            budget_update_args("camp-1", dollars),
            "succeeded",
        )
        .await;
        p1_heads.push(SpendReceiptCopyHead {
            key_id: spend_kp.key_id(),
            profile_hash: spend_receipt_profile_hash(PROFILE_ID),
            seq: u64::try_from(seq).unwrap(),
            hash,
        });
    }
    let (seq_p2, hash_p2) = append_test_spend_receipt(
        &store,
        &spend_kp,
        "prof-other-2",
        "campaign_management-update_campaign_budget",
        budget_update_args("camp-2", "200.00"),
        "succeeded",
    )
    .await;
    let p2_head = SpendReceiptCopyHead {
        key_id: spend_kp.key_id(),
        profile_hash: spend_receipt_profile_hash("prof-other-2"),
        seq: u64::try_from(seq_p2).unwrap(),
        hash: hash_p2,
    };

    let p1_rows = store
        .export_spend_receipts(&icy_store_sqlite::ads::SpendReceiptExportFilter {
            pinned_profile_id: Some(PROFILE_ID.to_owned()),
            ..Default::default()
        })
        .await
        .unwrap();
    let p1_signed: Vec<_> = p1_rows
        .iter()
        .map(|r| icy_guard::spend_receipt::receipt_from_row(r).unwrap())
        .collect();
    let p1_packet = tmp.path().join("p1-only.jsonl");
    std::fs::write(&p1_packet, format_receipts_ndjson(&p1_signed).unwrap()).unwrap();
    let p1_mid_packet = tmp.path().join("p1-mid.jsonl");
    std::fs::write(
        &p1_mid_packet,
        format_receipts_ndjson(&p1_signed[1..]).unwrap(),
    )
    .unwrap();

    let verifier = HardwareFido2Verifier;

    // 1. Unfiltered verify-receipts --check-copy (profile_id = None) MUST fail when outside copy
    //    contains a profile ("prof-other-2") completely omitted from the packet!
    let mut all_heads = p1_heads.clone();
    all_heads.push(p2_head.clone());
    let omitted_args = VerifyReceiptsArgs {
        packet: p1_packet,
        pubkey_b64url: spend_kp.public_key_b64url(),
        approver_keys: None,
        profile_id: None,
        expect_head: None,
        check_copy: true,
        config: tmp.path().join("icy.toml"),
    };
    let omitted_rep =
        icy_local::ads::cli::verify_receipts_report(&omitted_args, &verifier).unwrap();
    let omitted_err = icy_local::ads::cli::verify_receipts_with_copy_heads(
        &omitted_args,
        &omitted_rep,
        &spend_kp.key_id(),
        &all_heads,
    )
    .expect_err("unfiltered --check-copy must fail when outside copy has an omitted profile");
    assert!(matches!(omitted_err, LocalError::Exit { code: 1, .. }));

    // 2. Duplicate seq with conflicting hashes in outside copy (chain fork) MUST fail even on mid-chain packet!
    let mut forked_heads = p1_heads.clone();
    forked_heads.push(SpendReceiptCopyHead {
        key_id: spend_kp.key_id(),
        profile_hash: spend_receipt_profile_hash(PROFILE_ID),
        seq: p1_heads[0].seq,
        hash: "e".repeat(64),
    });
    let mid_args = VerifyReceiptsArgs {
        packet: p1_mid_packet,
        pubkey_b64url: spend_kp.public_key_b64url(),
        approver_keys: None,
        profile_id: Some(PROFILE_ID.to_owned()),
        expect_head: None,
        check_copy: true,
        config: tmp.path().join("icy.toml"),
    };
    let mid_rep = icy_local::ads::cli::verify_receipts_report(&mid_args, &verifier).unwrap();
    let fork_err = icy_local::ads::cli::verify_receipts_with_copy_heads(
        &mid_args,
        &mid_rep,
        &spend_kp.key_id(),
        &forked_heads,
    )
    .expect_err("duplicate seq with conflicting hashes in outside copy must fail");
    assert!(matches!(fork_err, LocalError::Exit { code: 1, .. }));

    let main_head = store.last_receipt().await.unwrap().expect("main head");
    store.close().await;

    // 3. audit verify MUST verify spend_receipts.payload_jcs digest + Ed25519 signature (using public
    //    spend_receipt.json even if spend_receipt.key is removed!) and per-profile genesis chain!
    //    First test: delete seq=1..2 on PROFILE_ID leaving only seq=3 (whose hash matches outside head [p1_heads[2]]).
    let db_trunc_start = tmp.path().join("icy-trunc-start.db");
    std::fs::copy(&db_path, &db_trunc_start).unwrap();
    {
        let ts = SqliteStore::open(&db_trunc_start).await.unwrap();
        sqlx::query("DROP TRIGGER trg_spend_receipts_no_delete")
            .execute(ts.pool())
            .await
            .unwrap();
        sqlx::query("DELETE FROM spend_receipts WHERE seq IN (?1, ?2)")
            .bind(p1_heads[0].seq.cast_signed())
            .bind(p1_heads[1].seq.cast_signed())
            .execute(ts.pool())
            .await
            .unwrap();
        ts.close().await;
    }
    let trunc_start_err = verify_log_with_spend_copy(
        &db_trunc_start,
        &key_dir,
        vec![device.verifying_key()],
        Some(Ok(vec![main_head.clone()])),
        Some(Ok(vec![p1_heads[2].clone(), p2_head.clone()])),
        false,
    )
    .await
    .expect_err("deleting seq 1..2 from spend_receipts must fail audit verify even when seq 3 matches outside head");
    assert!(matches!(trunc_start_err, LocalError::Exit { code: 1, .. }));

    //    Second test: tamper payload_jcs in place while leaving payload_sha256 column untouched!
    let db_tamper_jcs = tmp.path().join("icy-tamper-jcs.db");
    std::fs::copy(&db_path, &db_tamper_jcs).unwrap();
    {
        let ts = SqliteStore::open(&db_tamper_jcs).await.unwrap();
        sqlx::query("DROP TRIGGER trg_spend_receipts_no_update")
            .execute(ts.pool())
            .await
            .unwrap();
        let orig_jcs: String =
            sqlx::query_scalar("SELECT payload_jcs FROM spend_receipts WHERE seq = ?1")
                .bind(p1_heads[0].seq.cast_signed())
                .fetch_one(ts.pool())
                .await
                .unwrap();
        let tampered_jcs = orig_jcs.replace("\"value\":100", "\"value\":99999");
        assert_ne!(orig_jcs, tampered_jcs);
        sqlx::query("UPDATE spend_receipts SET payload_jcs = ?1 WHERE seq = ?2")
            .bind(tampered_jcs)
            .bind(p1_heads[0].seq.cast_signed())
            .execute(ts.pool())
            .await
            .unwrap();
        ts.close().await;
    }
    // Verify using a public-only key directory (ONLY spend_receipt.json, NO private spend_receipt.key!).
    let pub_only_dir = tmp.path().join("pub-only-keys");
    std::fs::create_dir_all(&pub_only_dir).unwrap();
    std::fs::copy(
        key_dir.join("spend_receipt.json"),
        pub_only_dir.join("spend_receipt.json"),
    )
    .unwrap();
    let tamper_jcs_err = verify_log_with_spend_copy(
        &db_tamper_jcs,
        &pub_only_dir,
        vec![device.verifying_key()],
        Some(Ok(vec![main_head])),
        Some(Ok(all_heads)),
        false,
    )
    .await
    .expect_err("tampered spend_receipts.payload_jcs must fail audit verify");
    assert!(matches!(tamper_jcs_err, LocalError::Exit { code: 1, .. }));
}

#[tokio::test]
async fn review_concurrent_startup_recovery_tolerates_already_finalized_attempt() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ctx_path = tmp.path().join("ctx.json");
    std::fs::write(&ctx_path, "{}").unwrap();
    let cfg = sample_ads_config("amazon_ads_acme", &ctx_path);

    let store = SqliteStore::open_in_memory().await.expect("store");
    let device = DeviceKeyPair::generate("dev-f15-recovery");
    let latch = Arc::new(FreezeLatch::new());

    struct DummyAdsClient;
    #[async_trait]
    impl AmazonAdsClient for DummyAdsClient {
        async fn get_campaign_budget(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<LiveCampaignBudget, GuardError> {
            Err(GuardError::Upstream("unused".to_owned()))
        }
        async fn get_target_bid(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<LiveTargetBid, GuardError> {
            Err(GuardError::Upstream("unused".to_owned()))
        }
        async fn invoke_mcp_write(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &Value,
        ) -> Result<UpstreamWriteResult, GuardError> {
            Err(GuardError::Upstream("unused".to_owned()))
        }
    }

    let (svc, _) = icy_local::ads::AdsService::start(
        cfg,
        store.clone(),
        Arc::new(icy_local::upstream::UpstreamManager::empty()),
        latch,
        &device,
        icy_store_sqlite::AuditHmacKey::from_bytes([0x55; 32]),
        sha256_hex(b"policy"),
        BTreeMap::new(),
        AdsGatewayOptions {
            home_dir: Some(tmp.path().join("home")),
            ads_client: Some(Arc::new(DummyAdsClient)),
            watch_client: Some(Arc::new(MockWatchClient::new(
                AccountWatchPicture::default(),
            ))),
            ..AdsGatewayOptions::default()
        },
    )
    .await
    .expect("start service");

    // Seed several crashed IN_FLIGHT attempts.
    let now = Utc::now();
    let started_str = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    for i in 0..8 {
        let args = budget_update_args(&format!("camp-{i}"), "110.00");
        let args_json = serde_json::to_string(&args).unwrap();
        let args_sha = canonical_jcs_sha256(&args).unwrap();
        let attempt = MutationAttemptRow {
            attempt_id: Uuid::now_v7().to_string(),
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
            entity_type: AdsEntityType::Campaign,
            entity_id: format!("camp-{i}"),
            delta_bps: 1000,
            delta_cents: 1000,
            canonical_args_json: args_json,
            canonical_args_sha256: args_sha,
            policy_bundle_sha256: sha256_hex(b"b"),
            schema_sha256: sha256_hex(b"s"),
            matched_policy_ids_json: "[\"permit-safe-budget-update\"]".to_owned(),
            preflight_context_json: "{}".to_owned(),
            approval_json: None,
            status: AttemptStatus::InFlight,
            started_at_utc: started_str.clone(),
            finished_at_utc: None,
            receipt_id: None,
        };
        store.record_auto_mutation_attempt(&attempt).await.unwrap();
    }

    // Two concurrent startup recovery calls MUST both succeed without aborting startup!
    let (r1, r2) = tokio::join!(
        svc.recover_in_flight_on_startup(now),
        svc.recover_in_flight_on_startup(now),
    );
    let rep1 = r1.expect("concurrent recovery 1 must not abort startup");
    let rep2 = r2.expect("concurrent recovery 2 must not abort startup");
    assert_eq!(
        rep1.recovered_in_flight_attempts + rep2.recovered_in_flight_attempts,
        8,
        "every IN_FLIGHT attempt must be recovered exactly once across concurrent startups"
    );
    let receipts = store
        .export_spend_receipts(&icy_store_sqlite::ads::SpendReceiptExportFilter::default())
        .await
        .unwrap();
    assert_eq!(receipts.len(), 8);
}
