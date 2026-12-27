#![forbid(unsafe_code)]

//! Integration and adversarial tests for the Amazon Ads HTTP upstream header support,
//! Login with Amazon (LwA) token refresh, live budget/bid reads, write outcome classification,
//! file-backed retail context loader, and zero-secret-leak invariants.

use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use icy_canon::{Ring0Canonicalizer, UrlGuard, UrlGuardPolicy};
use icy_config::parse_config;
use icy_guard::bid_cap::{
    AudienceBidAdjustment, BidStrategy, CampaignBidSettings, CreativeBidAdjustment,
    PlacementBidAdjustment,
};
use icy_guard::{
    AmazonAdsClient, CampaignRetailState, GuardError, LiveCampaignBudget, LiveTargetBid,
    MAX_SAFE_MONEY_CENTS, RetailContextSource, TargetRetailState, UpstreamWriteOutcome, sha256_hex,
};
use icy_local::ads::client::HttpAmazonAdsClient;
use icy_local::ads::context::FileRetailContextSource;
use icy_local::ads::token::{
    EnvLookup, LwaTokenError, LwaTokenManager, MapEnvLookup, SecretString,
};
use icy_local::upstream::UpstreamManager;
use icy_store_sqlite::SqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::SubscriberExt;
use url::Url;

const CLIENT_ID_SENTINEL: &str = "amzn1-test-client-id-9f8e7d6c";
const CLIENT_SECRET_SENTINEL: &str = "test-client-secret-a1b2c3d4";
const REFRESH_TOKEN_SENTINEL: &str = "Atzr-test-refresh-token-5e6f7a8b";
const ACCESS_TOKEN_1: &str = "Atza-test-access-token-one-11223344";
const ACCESS_TOKEN_2: &str = "Atza-test-access-token-two-55667788";
const RAW_BODY_SECRET: &str = "raw-amazon-reply-secret-99887766";

const PROFILE_ID: &str = "1234567890";
const ADVERTISER_ACCOUNT_ID: &str = "amzn1.ads-account.g.testacct";

// ---------------------------------------------------------------------------
// Test servers: Fake LwA, Fake Amazon Ads MCP, Plain MCP, and Redirect Trap
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ScriptedHttpReply {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay: Duration,
}

impl ScriptedHttpReply {
    fn json(status: StatusCode, val: Value) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: serde_json::to_vec(&val).expect("serialize reply"),
            delay: Duration::ZERO,
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    fn into_response(self) -> Response {
        let mut resp = (self.status, self.body).into_response();
        for (k, v) in self.headers {
            if let (Ok(name), Ok(val)) = (
                axum::http::header::HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                resp.headers_mut().insert(name, val);
            }
        }
        resp
    }
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    headers: Vec<(String, String)>,
    body: String,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct FakeLwaState {
    requests: Mutex<Vec<RecordedRequest>>,
    scripted: Mutex<VecDeque<ScriptedHttpReply>>,
    issued_count: AtomicUsize,
    default_expires_in: u64,
}

struct FakeLwaServer {
    url: String,
    state: Arc<FakeLwaState>,
}

impl FakeLwaServer {
    async fn start(default_expires_in: u64) -> Self {
        let state = Arc::new(FakeLwaState {
            requests: Mutex::new(Vec::new()),
            scripted: Mutex::new(VecDeque::new()),
            issued_count: AtomicUsize::new(0),
            default_expires_in,
        });
        let app = Router::new()
            .route("/auth/o2/token", post(handle_lwa_token))
            .with_state(Arc::clone(&state));
        let addr = spawn_axum(app).await;
        Self {
            url: format!("http://{addr}/auth/o2/token"),
            state,
        }
    }

    fn push_reply(&self, reply: ScriptedHttpReply) {
        self.state.scripted.lock().unwrap().push_back(reply);
    }

    fn hit_count(&self) -> usize {
        self.state.requests.lock().unwrap().len()
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.state.requests.lock().unwrap().clone()
    }
}

async fn handle_lwa_token(
    State(state): State<Arc<FakeLwaState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let hdrs = headers_to_vec(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    state.requests.lock().unwrap().push(RecordedRequest {
        headers: hdrs,
        body: body_str,
    });

    let scripted = state.scripted.lock().unwrap().pop_front();
    if let Some(reply) = scripted {
        if !reply.delay.is_zero() {
            tokio::time::sleep(reply.delay).await;
        }
        return reply.into_response();
    }

    let n = state.issued_count.fetch_add(1, Ordering::SeqCst);
    let token = match n {
        0 => ACCESS_TOKEN_1.to_owned(),
        1 => ACCESS_TOKEN_2.to_owned(),
        other => format!("Atza-test-access-token-{other}"),
    };
    ScriptedHttpReply::json(
        StatusCode::OK,
        json!({
            "access_token": token,
            "refresh_token": REFRESH_TOKEN_SENTINEL,
            "token_type": "bearer",
            "expires_in": state.default_expires_in,
        }),
    )
    .into_response()
}

type ToolCallHandler = dyn Fn(i64, &str, &Value, &HeaderMap) -> ScriptedHttpReply + Send + Sync;

struct FakeMcpState {
    requests: Mutex<Vec<RecordedRequest>>,
    tool_calls: Mutex<Vec<(String, Value)>>,
    tools_list: Mutex<Vec<Value>>,
    expected_bearer: Mutex<Option<String>>,
    scripted_calls: Mutex<VecDeque<ScriptedHttpReply>>,
    tool_handler: Mutex<Option<Arc<ToolCallHandler>>>,
    session_id: Option<String>,
}

struct FakeMcpServer {
    url: String,
    port: u16,
    state: Arc<FakeMcpState>,
}

impl FakeMcpServer {
    async fn start(tools_list: Vec<Value>, expected_bearer: Option<String>) -> Self {
        let state = Arc::new(FakeMcpState {
            requests: Mutex::new(Vec::new()),
            tool_calls: Mutex::new(Vec::new()),
            tools_list: Mutex::new(tools_list),
            expected_bearer: Mutex::new(expected_bearer),
            scripted_calls: Mutex::new(VecDeque::new()),
            tool_handler: Mutex::new(None),
            session_id: Some("fake-mcp-session-01".to_owned()),
        });
        let app = Router::new()
            .route("/mcp", post(handle_fake_mcp))
            .with_state(Arc::clone(&state));
        let addr = spawn_axum(app).await;
        Self {
            url: format!("http://{addr}/mcp"),
            port: addr.port(),
            state,
        }
    }

    fn set_expected_bearer(&self, token: Option<String>) {
        *self.state.expected_bearer.lock().unwrap() = token;
    }

    fn push_call_reply(&self, reply: ScriptedHttpReply) {
        self.state.scripted_calls.lock().unwrap().push_back(reply);
    }

    fn set_tool_handler<F>(&self, handler: F)
    where
        F: Fn(i64, &str, &Value, &HeaderMap) -> ScriptedHttpReply + Send + Sync + 'static,
    {
        *self.state.tool_handler.lock().unwrap() = Some(Arc::new(handler));
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.state.requests.lock().unwrap().clone()
    }

    fn tool_calls(&self) -> Vec<(String, Value)> {
        self.state.tool_calls.lock().unwrap().clone()
    }

    fn clear_recordings(&self) {
        self.state.requests.lock().unwrap().clear();
        self.state.tool_calls.lock().unwrap().clear();
    }
}

async fn handle_fake_mcp(
    State(state): State<Arc<FakeMcpState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let hdrs = headers_to_vec(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    state.requests.lock().unwrap().push(RecordedRequest {
        headers: hdrs,
        body: body_str.clone(),
    });

    let expected_bearer = state.expected_bearer.lock().unwrap().clone();
    if let Some(expected) = expected_bearer {
        let got = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if got != format!("Bearer {expected}") {
            return ScriptedHttpReply::json(
                StatusCode::UNAUTHORIZED,
                json!({
                    "message": format!("Unauthorized token={RAW_BODY_SECRET}")
                }),
            )
            .with_header("x-amzn-requestid", "req-unauth-401")
            .into_response();
        }
    }

    let req_val: Value = serde_json::from_str(&body_str).unwrap_or(Value::Null);
    let method = req_val.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req_val.get("id").and_then(Value::as_i64).unwrap_or(0);

    let mut reply = match method {
        "initialize" => ScriptedHttpReply::json(
            StatusCode::OK,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "fake-ads-mcp", "version": "1.0" }
                }
            }),
        ),
        "notifications/initialized" => ScriptedHttpReply {
            status: StatusCode::ACCEPTED,
            headers: Vec::new(),
            body: Vec::new(),
            delay: Duration::ZERO,
        },
        "tools/list" => {
            let tools = state.tools_list.lock().unwrap().clone();
            ScriptedHttpReply::json(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": tools }
                }),
            )
        }
        "tools/call" => {
            let tool = req_val
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let args = req_val
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(Value::Null);
            state
                .tool_calls
                .lock()
                .unwrap()
                .push((tool.clone(), args.clone()));

            let scripted = state.scripted_calls.lock().unwrap().pop_front();
            if let Some(mut r) = scripted {
                // Allow templates using "__RPC_ID__" placeholder to match actual JSON-RPC id.
                if let Ok(s) = std::str::from_utf8(&r.body)
                    && s.contains("\"__RPC_ID__\"")
                {
                    r.body = s.replace("\"__RPC_ID__\"", &id.to_string()).into_bytes();
                }
                r
            } else if let Some(handler) = state.tool_handler.lock().unwrap().clone() {
                handler(id, &tool, &args, &headers)
            } else {
                ScriptedHttpReply::json(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "{\"ok\":true}" }]
                        }
                    }),
                )
            }
        }
        _ => ScriptedHttpReply::json(StatusCode::BAD_REQUEST, json!({"error": "unknown method"})),
    };

    if let Some(sid) = &state.session_id {
        reply = reply.with_header("mcp-session-id", sid.clone());
    }
    if !reply.delay.is_zero() {
        tokio::time::sleep(reply.delay).await;
    }
    reply.into_response()
}

struct TrapServer {
    url: String,
    hits: Arc<AtomicUsize>,
}

impl TrapServer {
    async fn start() -> Self {
        let hits = Arc::new(AtomicUsize::new(0));
        let state = Arc::clone(&hits);
        let app = Router::new().fallback(any(move || {
            let hits = Arc::clone(&state);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, "trap-hit")
            }
        }));
        let addr = spawn_axum(app).await;
        Self {
            url: format!("http://{addr}/trap"),
            hits,
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

async fn spawn_axum(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn headers_to_vec(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                v.to_str().unwrap_or("<non-utf8>").to_owned(),
            )
        })
        .collect()
}

fn default_env() -> Arc<MapEnvLookup> {
    Arc::new(MapEnvLookup::from_pairs([
        ("AMZ_ACME_CLIENT_ID", CLIENT_ID_SENTINEL),
        ("AMZ_ACME_CLIENT_SECRET", CLIENT_SECRET_SENTINEL),
        ("AMZ_ACME_REFRESH_TOKEN", REFRESH_TOKEN_SENTINEL),
    ]))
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

fn build_test_config(
    ads_url: &str,
    extra_upstream_url: Option<&str>,
    context_path: &str,
) -> icy_config::IcyConfig {
    let context_toml = toml_path(Path::new(context_path));
    let extra = match extra_upstream_url {
        Some(url) => format!(
            r#"
[upstreams.plain_mcp]
transport = "http"
url = "{url}"
"#
        ),
        None => String::new(),
    };
    let toml = format!(
        r#"
version = 1

[upstreams.amazon_ads_acme]
transport = "http"
url = "{ads_url}"
{extra}
[amazon_ads]
context_file = {context_toml}
context_max_age_secs = 3600
stage_ttl_secs = 86400

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "{PROFILE_ID}"
advertiser_account_id = "{ADVERTISER_ACCOUNT_ID}"
client_id_env = "AMZ_ACME_CLIENT_ID"
client_secret_env = "AMZ_ACME_CLIENT_SECRET"
refresh_token_env = "AMZ_ACME_REFRESH_TOKEN"
allowed_portfolio_ids = ["port-1"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300

[amazon_ads.agents.ppc-bot]
group = "ppc_optimizer"
account = "acme"
pinned_profile_id = "{PROFILE_ID}"
"#
    );
    parse_config(&toml).expect("valid test config")
}

fn budget_write_args(campaign_id: &str, value: f64) -> Value {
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
                            "monetaryBudget": { "value": value }
                        }
                    }
                }]
            }]
        }
    })
}

fn bid_write_args(target_id: &str, bid: f64) -> Value {
    json!({
        "body": {
            "accessRequestedAccount": {
                "advertiserAccountId": ADVERTISER_ACCOUNT_ID
            },
            "targets": [{
                "targetId": target_id,
                "bid": { "bid": bid }
            }]
        }
    })
}

fn mcp_text_reply(payload: Value) -> ScriptedHttpReply {
    let text = serde_json::to_string(&payload).expect("serialize inner");
    ScriptedHttpReply::json(
        StatusCode::OK,
        json!({
            "jsonrpc": "2.0",
            "id": "__RPC_ID__",
            "result": {
                "content": [{ "type": "text", "text": text }]
            }
        }),
    )
}

fn default_ads_tools() -> Vec<Value> {
    vec![
        json!({
            "name": "campaign_management-query_campaign",
            "description": "Query campaigns",
            "inputSchema": { "type": "object" }
        }),
        json!({
            "name": "campaign_management-query_target",
            "description": "Query targets",
            "inputSchema": { "type": "object" }
        }),
        json!({
            "name": "campaign_management-update_campaign_budget",
            "description": "Update campaign budget",
            "inputSchema": { "type": "object" }
        }),
    ]
}

// ---------------------------------------------------------------------------
// 1. Upstream header support: only via [amazon_ads], never to another host
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upstream_headers_attached_only_via_amazon_ads_config() {
    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_1.to_owned())).await;
    let plain_srv = FakeMcpServer::start(
        vec![json!({
            "name": "ping",
            "description": "Ping",
            "inputSchema": { "type": "object" }
        })],
        None,
    )
    .await;

    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(
        &ads_srv.url,
        Some(&plain_srv.url),
        ctx_path.to_str().unwrap(),
    );
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, default_env(), Duration::from_secs(5))
            .expect("token manager"),
    );

    let store = SqliteStore::open(&dir.path().join("icy.db"))
        .await
        .expect("sqlite");
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let canon = Ring0Canonicalizer::builder()
        .url_guard(Arc::clone(&url_guard))
        .build()
        .unwrap();

    let (upstreams, report) = UpstreamManager::connect_all_with_ads_tokens(
        &cfg,
        Arc::clone(&url_guard),
        &store,
        &canon,
        Duration::from_secs(5),
        Some(Arc::clone(&token_mgr)),
    )
    .await
    .expect("connect all upstreams");
    assert_eq!(report.newly_pinned, 4);

    // Invoke an allowed read on Amazon Ads AND a tool on plain_mcp.
    ads_srv.push_call_reply(mcp_text_reply(json!({ "campaigns": [] })));
    let _ = upstreams
        .call_tool(
            "amazon_ads_acme",
            "campaign_management-query_campaign",
            json!({}),
        )
        .await
        .expect("ads query_campaign via UpstreamManager");
    let _ = upstreams
        .call_tool("plain_mcp", "ping", json!({}))
        .await
        .expect("plain_mcp ping");

    // Every request to amazon_ads_acme must have all 4 Amazon Ads headers.
    let ads_reqs = ads_srv.requests();
    assert!(
        ads_reqs.len() >= 4,
        "expected initialize+initialized+list+call"
    );
    for req in &ads_reqs {
        assert_eq!(
            req.header("authorization"),
            Some(format!("Bearer {ACCESS_TOKEN_1}").as_str())
        );
        assert_eq!(req.header("amazon-ads-clientid"), Some(CLIENT_ID_SENTINEL));
        assert_eq!(
            req.header("amazon-ads-ai-account-selection-mode"),
            Some("FIXED")
        );
        assert_eq!(req.header("amazon-advertising-api-scope"), Some(PROFILE_ID));
    }
    // Session ID propagated on calls after initialize.
    assert_eq!(
        ads_reqs.last().unwrap().header("mcp-session-id"),
        Some("fake-mcp-session-01")
    );

    // plain_mcp must NEVER receive any Amazon Ads or Authorization header.
    let plain_reqs = plain_srv.requests();
    assert!(plain_reqs.len() >= 4);
    for req in &plain_reqs {
        assert!(req.header("authorization").is_none());
        assert!(req.header("amazon-ads-clientid").is_none());
        assert!(req.header("amazon-ads-ai-account-selection-mode").is_none());
        assert!(req.header("amazon-advertising-api-scope").is_none());
    }

    // Even when Some(token_mgr) is passed, a config WITHOUT [amazon_ads] attaches zero headers.
    plain_srv.clear_recordings();
    let no_ads_cfg = parse_config(&format!(
        "version = 1\n[upstreams.plain_mcp]\ntransport = \"http\"\nurl = \"{}\"\n",
        plain_srv.url
    ))
    .unwrap();
    let store2 = SqliteStore::open(&dir.path().join("icy2.db"))
        .await
        .unwrap();
    let canon2 = Ring0Canonicalizer::builder()
        .url_guard(Arc::clone(&url_guard))
        .build()
        .unwrap();
    let (_upstreams2, _) = UpstreamManager::connect_all_with_ads_tokens(
        &no_ads_cfg,
        url_guard,
        &store2,
        &canon2,
        Duration::from_secs(5),
        Some(token_mgr),
    )
    .await
    .expect("connect without amazon_ads");
    for req in plain_srv.requests() {
        assert!(req.header("authorization").is_none());
        assert!(req.header("amazon-ads-clientid").is_none());
    }
}

// ---------------------------------------------------------------------------
// 2. Host pinning & redirect refusal (headers never leave pinned host)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn headers_never_sent_to_another_host_or_on_redirect() {
    let dir = TempDir::new().expect("tempdir");
    let trap = TrapServer::start().await;
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_1.to_owned())).await;

    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(&ads_srv.url, None, ctx_path.to_str().unwrap());
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, default_env(), Duration::from_secs(5))
            .unwrap(),
    );

    // Direct host/port/scheme mismatch checks on AmazonAdsHeaderProvider.
    let provider = token_mgr
        .header_provider_for_account("acme", &ads_srv.url)
        .expect("header provider");
    for wrong_url in [
        "https://evil.example.com/mcp",
        &format!("http://127.0.0.1:{}/mcp", ads_srv.port.wrapping_add(1)),
        &format!("https://127.0.0.1:{}/mcp", ads_srv.port),
    ] {
        let parsed = Url::parse(wrong_url).unwrap();
        let err = provider
            .headers_for_request(&parsed)
            .await
            .expect_err("must refuse unpinned origin");
        assert!(err.to_string().contains("pinned origin"));
    }

    // LwaTokenManager must refuse non-official remote endpoints.
    for bad_lwa in [
        "https://evil.example.com/auth/o2/token",
        "http://api.amazon.com/auth/o2/token",
        "https://api.amazon.com:8443/auth/o2/token",
        "https://api.amazon.com/wrong/path",
        "https://user:pass@api.amazon.com/auth/o2/token",
    ] {
        assert!(
            LwaTokenManager::with_options(ads_cfg, bad_lwa, default_env(), Duration::from_secs(5))
                .is_err(),
            "expected LwA endpoint '{bad_lwa}' to be refused"
        );
    }

    // Redirect on Amazon Ads read and write must NOT follow to TrapServer.
    let client = HttpAmazonAdsClient::from_config(
        &cfg,
        Arc::clone(&token_mgr),
        Arc::clone(&url_guard),
        Duration::from_secs(5),
    )
    .expect("ads client");

    ads_srv.push_call_reply(ScriptedHttpReply {
        status: StatusCode::FOUND,
        headers: vec![("location".to_owned(), trap.url.clone())],
        body: b"redirecting".to_vec(),
        delay: Duration::ZERO,
    });
    let read_err = client
        .get_campaign_budget("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "camp-1")
        .await
        .expect_err("302 on read must fail closed");
    assert!(read_err.to_string().contains("HTTP 302"));
    assert_eq!(
        trap.hits(),
        0,
        "trap server must never be contacted on 302 read"
    );

    ads_srv.push_call_reply(ScriptedHttpReply {
        status: StatusCode::TEMPORARY_REDIRECT,
        headers: vec![("location".to_owned(), trap.url.clone())],
        body: b"redirecting".to_vec(),
        delay: Duration::ZERO,
    });
    let write_res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .expect("write returns classified result");
    assert_eq!(write_res.outcome, UpstreamWriteOutcome::Refused);
    assert_eq!(write_res.http_status, Some(307));
    assert_eq!(
        trap.hits(),
        0,
        "trap server must never be contacted on 307 write"
    );

    // Redirect on LwA token endpoint must NOT follow to TrapServer.
    let lwa_redirect = FakeLwaServer::start(3600).await;
    lwa_redirect.push_reply(ScriptedHttpReply {
        status: StatusCode::FOUND,
        headers: vec![("location".to_owned(), trap.url.clone())],
        body: Vec::new(),
        delay: Duration::ZERO,
    });
    let mgr_redirect = LwaTokenManager::with_options(
        ads_cfg,
        &lwa_redirect.url,
        default_env(),
        Duration::from_secs(5),
    )
    .unwrap();
    let lwa_err = mgr_redirect
        .get_access_token("acme")
        .await
        .expect_err("LwA 302 must fail closed");
    assert!(matches!(
        lwa_err,
        LwaTokenError::Transport {
            kind: "redirect",
            ..
        }
    ));
    assert_eq!(
        trap.hits(),
        0,
        "trap server must never be contacted by LwA redirect"
    );
}

// ---------------------------------------------------------------------------
// 3. Token refresh, caching, expiry, 401 retry, single-flight, unset env
// ---------------------------------------------------------------------------

#[tokio::test]
async fn token_refresh_401_retry_single_flight_and_env_errors() {
    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_1.to_owned())).await;
    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(&ads_srv.url, None, ctx_path.to_str().unwrap());
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());

    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, default_env(), Duration::from_secs(5))
            .unwrap(),
    );
    let client = Arc::new(
        HttpAmazonAdsClient::from_config(
            &cfg,
            Arc::clone(&token_mgr),
            Arc::clone(&url_guard),
            Duration::from_secs(5),
        )
        .unwrap(),
    );

    // 1. Two reads reuse cached token (1 LwA call total).
    for _ in 0..2 {
        ads_srv.push_call_reply(mcp_text_reply(json!({
            "campaigns": [{
                "campaignId": "camp-1",
                "budgets": [{
                    "budgetType": "MONETARY",
                    "recurrenceTimePeriod": "DAILY",
                    "budgetValue": {
                        "monetaryBudgetValue": {
                            "monetaryBudget": { "value": 25.5 }
                        }
                    }
                }]
            }]
        })));
        let b = client
            .get_campaign_budget("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "camp-1")
            .await
            .expect("live read");
        assert_eq!(b.current_budget_cents, 2550);
    }
    assert_eq!(lwa.hit_count(), 1);
    let lwa_body = &lwa.requests()[0].body;
    assert!(lwa_body.contains("grant_type=refresh_token"));
    assert!(lwa_body.contains(&format!("client_id={CLIENT_ID_SENTINEL}")));
    assert!(lwa_body.contains(&format!("client_secret={CLIENT_SECRET_SENTINEL}")));
    assert!(lwa_body.contains(&format!("refresh_token={REFRESH_TOKEN_SENTINEL}")));

    // 2. Server rotates expected token to ACCESS_TOKEN_2 -> concurrent 401s trigger ONE single-flight refresh!
    ads_srv.set_expected_bearer(Some(ACCESS_TOKEN_2.to_owned()));
    ads_srv.set_tool_handler(|id, _tool, _args, _headers| {
        ScriptedHttpReply::json(
            StatusCode::OK,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string(&json!({
                            "campaigns": [{
                                "campaignId": "camp-1",
                                "budgets": [{
                                    "budgetType": "MONETARY",
                                    "recurrenceTimePeriod": "DAILY",
                                    "budgetValue": {
                                        "monetaryBudgetValue": {
                                            "monetaryBudget": { "value": 40.0 }
                                        }
                                    }
                                }]
                            }]
                        })).unwrap()
                    }]
                }
            }),
        )
    });

    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&client);
        handles.push(tokio::spawn(async move {
            c.get_campaign_budget("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "camp-1")
                .await
        }));
    }
    for h in handles {
        let b = h.await.unwrap().expect("401 refresh succeeded");
        assert_eq!(b.current_budget_cents, 4000);
    }
    assert_eq!(
        lwa.hit_count(),
        2,
        "concurrent 401s must coalesce into exactly 1 refresh call"
    );

    // 3. 401 on write refreshes once and succeeds on retry.
    ads_srv.set_expected_bearer(Some("Atza-test-access-token-2".to_owned()));
    ads_srv.set_tool_handler(|id, _tool, _args, _headers| {
        ScriptedHttpReply::json(
            StatusCode::OK,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": "{\"success\":[{\"index\":0}],\"error\":[]}"
                    }]
                }
            }),
        )
        .with_header("x-amzn-requestid", "req-after-401")
    });
    let write_res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 45.0),
        )
        .await
        .expect("write after 401");
    assert_eq!(write_res.outcome, UpstreamWriteOutcome::Succeeded);
    assert_eq!(write_res.http_status, Some(200));
    assert_eq!(
        write_res.amazon_request_id.as_deref(),
        Some("req-after-401")
    );
    assert_eq!(lwa.hit_count(), 3);

    // 4. Persistent 401 retries at most ONCE (no infinite loop) and returns Refused(401).
    ads_srv.clear_recordings();
    ads_srv.set_expected_bearer(Some("never-matches".to_owned()));
    let persist_401 = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 45.0),
        )
        .await
        .expect("persistent 401 returns Refused");
    assert_eq!(persist_401.outcome, UpstreamWriteOutcome::Refused);
    assert_eq!(persist_401.http_status, Some(401));
    assert_eq!(
        ads_srv.requests().len(),
        2,
        "must attempt initial + at most 1 retry"
    );
    assert_eq!(lwa.hit_count(), 4);

    // 5. Short TTL expiry refreshes automatically.
    let short_lwa = FakeLwaServer::start(1).await;
    let short_mgr = LwaTokenManager::with_options(
        ads_cfg,
        &short_lwa.url,
        default_env(),
        Duration::from_secs(5),
    )
    .unwrap();
    let (tok1, g1) = short_mgr.get_access_token("acme").await.unwrap();
    assert_eq!(tok1.as_str(), ACCESS_TOKEN_1);
    assert_eq!(g1, 1);
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let (tok2, g2) = short_mgr.get_access_token("acme").await.unwrap();
    assert_eq!(tok2.as_str(), ACCESS_TOKEN_2);
    assert_eq!(g2, 2);
    assert_eq!(short_lwa.hit_count(), 2);

    // 6. Unset environment variable fails closed and reports only var name.
    let missing_env = Arc::new(MapEnvLookup::from_pairs([
        ("AMZ_ACME_CLIENT_ID", CLIENT_ID_SENTINEL),
        ("AMZ_ACME_CLIENT_SECRET", CLIENT_SECRET_SENTINEL),
    ]));
    let bad_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, missing_env, Duration::from_secs(5))
            .unwrap(),
    );
    let err = bad_mgr
        .get_access_token("acme")
        .await
        .expect_err("missing refresh token env must fail");
    assert!(err.to_string().contains("AMZ_ACME_REFRESH_TOKEN"));

    // 7. Malformed LwA responses fail closed.
    for bad_body in [
        json!({"access_token": "abc", "token_type": "mac", "expires_in": 3600}),
        json!({"access_token": "abc", "token_type": "bearer", "expires_in": 0}),
        json!({"access_token": "bad\r\ntok", "token_type": "bearer", "expires_in": 3600}),
        json!({"access_token": "abc", "token_type": "bearer", "expires_in": 3600, "extra": 1}),
    ] {
        let bad_lwa = FakeLwaServer::start(3600).await;
        bad_lwa.push_reply(ScriptedHttpReply::json(StatusCode::OK, bad_body));
        let m = LwaTokenManager::with_options(
            ads_cfg,
            &bad_lwa.url,
            default_env(),
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(m.get_access_token("acme").await.is_err());
    }
}

// ---------------------------------------------------------------------------
// 4. Live budget and bid reads: strict schema, exact money, SSE, fallback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn live_budget_and_bid_reads_strict_parsing() {
    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(
        vec![
            json!({"name": "query_campaign", "description": "q", "inputSchema": {"type": "object"}}),
            json!({"name": "query_target", "description": "q", "inputSchema": {"type": "object"}}),
        ],
        Some(ACCESS_TOKEN_1.to_owned()),
    )
    .await;
    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(&ads_srv.url, None, ctx_path.to_str().unwrap());
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, default_env(), Duration::from_secs(5))
            .unwrap(),
    );

    // Connect via UpstreamManager to verify auto-detection of unprefixed query_campaign/query_target.
    let store = SqliteStore::open(&dir.path().join("icy.db")).await.unwrap();
    let canon = Ring0Canonicalizer::builder()
        .url_guard(Arc::clone(&url_guard))
        .build()
        .unwrap();
    let (upstreams, _) = UpstreamManager::connect_all_with_ads_tokens(
        &cfg,
        url_guard,
        &store,
        &canon,
        Duration::from_secs(5),
        Some(token_mgr),
    )
    .await
    .unwrap();
    let client = HttpAmazonAdsClient::from_upstream_manager(ads_cfg, Arc::new(upstreams)).unwrap();

    // 1. First adProduct returns empty -> transparently falls back to SPONSORED_BRANDS!
    ads_srv.push_call_reply(mcp_text_reply(json!({ "campaigns": [] })));
    ads_srv.push_call_reply(ScriptedHttpReply::json(
        StatusCode::OK,
        json!({
            "jsonrpc": "2.0",
            "id": "__RPC_ID__",
            "result": {
                "structuredContent": {
                    "campaigns": [{
                        "campaignId": "camp-sb",
                        "portfolioId": "port-1",
                        "name": "Brand Campaign",
                        "state": "ENABLED",
                        "budgets": [{
                            "budgetType": "MONETARY",
                            "recurrenceTimePeriod": "DAILY",
                            "budgetValue": {
                                "monetaryBudgetValue": {
                                    "monetaryBudget": { "value": 123.45, "currencyCode": "USD" }
                                }
                            }
                        }]
                    }]
                }
            }
        }),
    ));
    let budget = client
        .get_campaign_budget("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "camp-sb")
        .await
        .expect("campaign budget via fallback + structuredContent");
    assert_eq!(
        budget,
        LiveCampaignBudget {
            campaign_id: "camp-sb".to_owned(),
            profile_id: PROFILE_ID.to_owned(),
            portfolio_id: Some("port-1".to_owned()),
            current_budget_cents: 12_345,
            current_rule_budget_cents: None,
        }
    );
    let calls = ads_srv.tool_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "query_campaign");
    assert_eq!(
        calls[0].1.pointer("/body/adProductFilter/include/0"),
        Some(&json!("SPONSORED_PRODUCTS"))
    );
    assert_eq!(
        calls[1].1.pointer("/body/adProductFilter/include/0"),
        Some(&json!("SPONSORED_BRANDS"))
    );

    // 2. Live target bid over SSE text/event-stream.
    let sse_payload = json!({
        "jsonrpc": "2.0",
        "id": "__RPC_ID__",
        "result": {
            "content": [{
                "type": "text",
                "text": serde_json::to_string(&json!({
                    "targets": [{
                        "targetId": "tgt-1",
                        "campaignId": "camp-sb",
                        "profileId": PROFILE_ID,
                        "bid": { "bid": 0.75 }
                    }]
                })).unwrap()
            }]
        }
    });
    let sse_body = format!(
        "event: message\ndata: {}\n\n",
        serde_json::to_string(&sse_payload).unwrap()
    );
    ads_srv.push_call_reply(ScriptedHttpReply {
        status: StatusCode::OK,
        headers: vec![("content-type".to_owned(), "text/event-stream".to_owned())],
        body: sse_body.into_bytes(),
        delay: Duration::ZERO,
    });
    // get_target_bid also reads the parent campaign's optimizations.bidSettings.
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "campaigns": [{
            "campaignId": "camp-sb",
            "optimizations": {
                "bidSettings": {
                    "bidStrategy": "MANUAL",
                    "bidAdjustments": {}
                }
            }
        }]
    })));
    let bid = client
        .get_target_bid("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "tgt-1")
        .await
        .expect("target bid over SSE");
    assert_eq!(
        bid,
        LiveTargetBid {
            target_id: "tgt-1".to_owned(),
            campaign_id: "camp-sb".to_owned(),
            ad_group_id: None,
            profile_id: PROFILE_ID.to_owned(),
            current_bid_cents: 75,
            bid_settings: Some(CampaignBidSettings::manual_no_adjustments()),
        }
    );

    // 3. Adversarial malformed / fail-closed budget reads.
    let bad_campaign_payloads: Vec<Value> = vec![
        // Zero budget (must deny, never .max(1))
        json!({"campaigns":[{"campaignId":"c1","budgets":[{"budgetType":"MONETARY","recurrenceTimePeriod":"DAILY","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":0}}}}]}]}),
        // Negative budget
        json!({"campaigns":[{"campaignId":"c1","budgets":[{"budgetType":"MONETARY","recurrenceTimePeriod":"DAILY","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":-10.0}}}}]}]}),
        // Three decimals
        json!({"campaigns":[{"campaignId":"c1","budgets":[{"budgetType":"MONETARY","recurrenceTimePeriod":"DAILY","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":25.555}}}}]}]}),
        // Above 2^53 - 1 cents
        json!({"campaigns":[{"campaignId":"c1","budgets":[{"budgetType":"MONETARY","recurrenceTimePeriod":"DAILY","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":90071992547409.92_f64}}}}]}]}),
        // String instead of number
        json!({"campaigns":[{"campaignId":"c1","budgets":[{"budgetType":"MONETARY","recurrenceTimePeriod":"DAILY","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":"25.5"}}}}]}]}),
        // marketplaceSettings present
        json!({"campaigns":[{"campaignId":"c1","budgets":[{"budgetType":"MONETARY","recurrenceTimePeriod":"DAILY","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":25.5},"marketplaceSettings":[]}}}]}]}),
        // LIFETIME budget instead of DAILY
        json!({"campaigns":[{"campaignId":"c1","budgets":[{"budgetType":"MONETARY","recurrenceTimePeriod":"LIFETIME","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":25.5}}}}]}]}),
        // Two budgets
        json!({"campaigns":[{"campaignId":"c1","budgets":[{"budgetType":"MONETARY","recurrenceTimePeriod":"DAILY","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":25.5}}}},{"budgetType":"MONETARY","recurrenceTimePeriod":"DAILY","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":30.0}}}}]}]}),
        // Mismatched campaignId
        json!({"campaigns":[{"campaignId":"wrong","budgets":[{"budgetType":"MONETARY","recurrenceTimePeriod":"DAILY","budgetValue":{"monetaryBudgetValue":{"monetaryBudget":{"value":25.5}}}}]}]}),
        // Multiple campaigns returned
        json!({"campaigns":[{"campaignId":"c1","budgets":[]},{"campaignId":"c2","budgets":[]}]}),
        // Non-empty nextToken
        json!({"campaigns":[],"nextToken":"more-pages"}),
        // Non-empty errors
        json!({"campaigns":[],"errors":[{"code":"ERR"}]}),
        // Unknown top-level key
        json!({"campaigns":[],"unexpectedKey":true}),
    ];
    for (idx, payload) in bad_campaign_payloads.into_iter().enumerate() {
        ads_srv.push_call_reply(mcp_text_reply(payload));
        assert!(
            client
                .get_campaign_budget("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "c1")
                .await
                .is_err(),
            "bad campaign payload #{idx} must fail closed"
        );
    }

    // 4. Adversarial target bid reads (zero, >2 decimals, marketplaceSettings, missing campaignId).
    let bad_target_payloads: Vec<Value> = vec![
        json!({"targets":[{"targetId":"t1","campaignId":"c1","bid":{"bid":0}}]}),
        json!({"targets":[{"targetId":"t1","campaignId":"c1","bid":{"bid":0.123}}]}),
        json!({"targets":[{"targetId":"t1","campaignId":"c1","bid":{"bid":0.75,"marketplaceSettings":[]}}]}),
        json!({"targets":[{"targetId":"t1","bid":{"bid":0.75}}]}),
        json!({"targets":[{"targetId":"other","campaignId":"c1","bid":{"bid":0.75}}]}),
    ];
    for (idx, payload) in bad_target_payloads.into_iter().enumerate() {
        ads_srv.push_call_reply(mcp_text_reply(payload));
        assert!(
            client
                .get_target_bid("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "t1")
                .await
                .is_err(),
            "bad target payload #{idx} must fail closed"
        );
    }

    // 5. Boundary: large exact integer dollar amount (<= MAX_SAFE_MONEY_CENTS) succeeds,
    //    exact integer > MAX_SAFE_MONEY_CENTS fails, and profile/account mismatch fails closed.
    let max_whole_dollars = MAX_SAFE_MONEY_CENTS / 100;
    let exact_max_text = format!(
        r#"{{"targets":[{{"targetId":"t-max","campaignId":"c1","bid":{{"bid":{max_whole_dollars}}}}}]}}"#
    );
    ads_srv.push_call_reply(ScriptedHttpReply::json(
        StatusCode::OK,
        json!({
            "jsonrpc": "2.0",
            "id": "__RPC_ID__",
            "result": { "content": [{ "type": "text", "text": exact_max_text }] }
        }),
    ));
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "campaigns": [{
            "campaignId": "c1",
            "optimizations": {
                "bidSettings": { "bidStrategy": "MANUAL" }
            }
        }]
    })));
    let max_bid = client
        .get_target_bid("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "t-max")
        .await
        .expect("max whole dollars within MAX_SAFE_MONEY_CENTS allowed");
    assert_eq!(max_bid.current_bid_cents, max_whole_dollars * 100);

    let over_max_dollars = max_whole_dollars + 1;
    let over_max_text = format!(
        r#"{{"targets":[{{"targetId":"t-over","campaignId":"c1","bid":{{"bid":{over_max_dollars}}}}}]}}"#
    );
    ads_srv.push_call_reply(ScriptedHttpReply::json(
        StatusCode::OK,
        json!({
            "jsonrpc": "2.0",
            "id": "__RPC_ID__",
            "result": { "content": [{ "type": "text", "text": over_max_text }] }
        }),
    ));
    assert!(
        client
            .get_target_bid("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "t-over")
            .await
            .is_err(),
        "amount exceeding MAX_SAFE_MONEY_CENTS must fail closed"
    );

    assert!(
        client
            .get_campaign_budget("acme", "wrong-profile", ADVERTISER_ACCOUNT_ID, "c1")
            .await
            .is_err()
    );
    assert!(
        client
            .get_campaign_budget("acme", PROFILE_ID, "wrong-acct", "c1")
            .await
            .is_err()
    );
    assert!(
        client
            .get_campaign_budget("unknown", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "c1")
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// 5. Write outcome classification: Succeeded, NotSent, Refused, Unknown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn write_outcome_classification_complete() {
    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_1.to_owned())).await;
    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(&ads_srv.url, None, ctx_path.to_str().unwrap());
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, default_env(), Duration::from_secs(5))
            .unwrap(),
    );
    let client = HttpAmazonAdsClient::from_config(
        &cfg,
        Arc::clone(&token_mgr),
        Arc::clone(&url_guard),
        Duration::from_millis(250),
    )
    .unwrap();

    // 1. Succeeded (with request id and exact body sha256)
    let ok_reply = mcp_text_reply(json!({
        "success": [{ "campaign": { "campaignId": "camp-1" }, "index": 0 }],
        "error": []
    }))
    .with_header("x-amzn-requestid", "req-ok-123");
    ads_srv.push_call_reply(ok_reply);
    let res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::Succeeded);
    assert_eq!(res.http_status, Some(200));
    assert_eq!(res.amazon_request_id.as_deref(), Some("req-ok-123"));
    assert_eq!(res.response_sha256.len(), 64);

    // 2. Succeeded with nested resource envelope & absent request id (stays None)
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "targets": { "success": [{ "targetId": "tgt-1" }], "error": [] }
    })));
    let res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "update_target_bid",
            &bid_write_args("tgt-1", 0.85),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::Succeeded);
    assert_eq!(res.http_status, Some(200));
    assert_eq!(res.amazon_request_id, None);

    // 3. Refused: HTTP 200 with MCP isError=true
    let is_error_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": "__RPC_ID__",
        "result": {
            "isError": true,
            "content": [{ "type": "text", "text": "budget rejected by Amazon" }]
        }
    }))
    .unwrap();
    ads_srv.push_call_reply(ScriptedHttpReply {
        status: StatusCode::OK,
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("x-amz-request-id".to_owned(), "req-iserr".to_owned()),
        ],
        body: is_error_body,
        delay: Duration::ZERO,
    });
    let res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::Refused);
    assert_eq!(res.http_status, Some(200));
    assert_eq!(res.amazon_request_id.as_deref(), Some("req-iserr"));

    // 4. Refused: HTTP 200 with per-item errors (unified & nested & flat)
    for per_item in [
        json!({ "success": [], "error": [{ "index": 0, "errors": [{ "code": "INVALID_BUDGET" }] }] }),
        json!({ "campaigns": { "success": [], "error": [{ "code": "MALFORMED" }] } }),
        json!({ "campaigns": [{ "campaignId": "camp-1", "status": "FAILED", "errorCode": "BAD" }] }),
    ] {
        ads_srv.push_call_reply(mcp_text_reply(per_item));
        let res = client
            .invoke_mcp_write(
                "acme",
                PROFILE_ID,
                "campaign_management-update_campaign_budget",
                &budget_write_args("camp-1", 30.0),
            )
            .await
            .unwrap();
        assert_eq!(res.outcome, UpstreamWriteOutcome::Refused);
        assert_eq!(res.http_status, Some(200));
    }

    // 5. Refused: HTTP 400 / 422 / 429 and JSON-RPC -32602
    for status in [
        StatusCode::BAD_REQUEST,
        StatusCode::UNPROCESSABLE_ENTITY,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        ads_srv.push_call_reply(ScriptedHttpReply::json(status, json!({"message": "nope"})));
        let res = client
            .invoke_mcp_write(
                "acme",
                PROFILE_ID,
                "campaign_management-update_campaign_budget",
                &budget_write_args("camp-1", 30.0),
            )
            .await
            .unwrap();
        assert_eq!(res.outcome, UpstreamWriteOutcome::Refused);
        assert_eq!(res.http_status, Some(status.as_u16()));
    }
    ads_srv.push_call_reply(ScriptedHttpReply::json(
        StatusCode::OK,
        json!({"jsonrpc": "2.0", "id": "__RPC_ID__", "error": {"code": -32602, "message": "bad"}}),
    ));
    let res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::Refused);

    // 6. Unknown: timeout (NEVER resent!)
    ads_srv.clear_recordings();
    ads_srv.push_call_reply(
        mcp_text_reply(json!({"success":[{"index":0}],"error":[]}))
            .with_delay(Duration::from_millis(600)),
    );
    let res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::Unknown);
    assert_eq!(res.http_status, None);
    assert_eq!(res.response_sha256, sha256_hex(b""));
    assert_eq!(
        ads_srv.tool_calls().len(),
        1,
        "timed-out write must NEVER be resent"
    );

    // 7. Unknown: broken JSON, mismatched JSON-RPC id, HTTP 500/502/504/408, unrecognized 200, mixed success+error
    let unknown_replies = vec![
        ScriptedHttpReply {
            status: StatusCode::OK,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: b"{not valid json".to_vec(),
            delay: Duration::ZERO,
        },
        ScriptedHttpReply::json(
            StatusCode::OK,
            json!({"jsonrpc": "2.0", "id": 999999, "result": {"content": [{"type":"text","text":"{\"success\":[{}],\"error\":[]}"}]}}),
        ),
        ScriptedHttpReply::json(StatusCode::INTERNAL_SERVER_ERROR, json!({"err": "boom"})),
        ScriptedHttpReply::json(StatusCode::BAD_GATEWAY, json!({"err": "gw"})),
        ScriptedHttpReply::json(StatusCode::GATEWAY_TIMEOUT, json!({"err": "timeout"})),
        ScriptedHttpReply::json(StatusCode::REQUEST_TIMEOUT, json!({"err": "408"})),
        mcp_text_reply(json!({ "ok": true })),
        mcp_text_reply(json!({})),
        mcp_text_reply(json!({ "success": [{"index": 0}], "error": [{"index": 0}] })),
        ScriptedHttpReply::json(
            StatusCode::OK,
            json!({"jsonrpc": "2.0", "id": "__RPC_ID__", "error": {"code": -32603, "message": "internal"}}),
        ),
    ];
    for (idx, reply) in unknown_replies.into_iter().enumerate() {
        ads_srv.clear_recordings();
        let expected_sha = if reply.body.starts_with(b"{")
            && !std::str::from_utf8(&reply.body)
                .unwrap_or("")
                .contains("__RPC_ID__")
        {
            Some(sha256_hex(&reply.body))
        } else {
            None
        };
        ads_srv.push_call_reply(reply);
        let res = client
            .invoke_mcp_write(
                "acme",
                PROFILE_ID,
                "campaign_management-update_campaign_budget",
                &budget_write_args("camp-1", 30.0),
            )
            .await
            .unwrap();
        assert_eq!(
            res.outcome,
            UpstreamWriteOutcome::Unknown,
            "unknown write case #{idx} must classify as Unknown"
        );
        if let Some(sha) = expected_sha {
            assert_eq!(res.response_sha256, sha);
        }
        assert_eq!(
            ads_srv.tool_calls().len(),
            1,
            "case #{idx} must never resend"
        );
    }

    // 8. Unknown: TCP connection truncated mid-body
    let trunc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trunc_addr = trunc_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = trunc_listener.accept().await {
            let mut req_buf = [0u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Amzn-RequestId: req-trunc\r\nContent-Length: 500\r\n\r\n{\"jsonrpc\":",
                )
                .await;
            let _ = sock.shutdown().await;
        }
    });
    let trunc_cfg = build_test_config(
        &format!("http://{trunc_addr}/mcp"),
        None,
        ctx_path.to_str().unwrap(),
    );
    let trunc_client = HttpAmazonAdsClient::from_config(
        &trunc_cfg,
        Arc::clone(&token_mgr),
        Arc::clone(&url_guard),
        Duration::from_secs(2),
    )
    .unwrap();
    let res = trunc_client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::Unknown);
    assert_eq!(res.http_status, Some(200));
    assert_eq!(res.amazon_request_id.as_deref(), Some("req-trunc"));

    // 9. NotSent: closed port (connect refused) & missing credentials
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let closed_cfg = build_test_config(
        &format!("http://{closed_addr}/mcp"),
        None,
        ctx_path.to_str().unwrap(),
    );
    // Windows loopback connect to a closed port takes ~2.1s to return WSAECONNREFUSED.
    let closed_client = HttpAmazonAdsClient::from_config(
        &closed_cfg,
        Arc::clone(&token_mgr),
        Arc::clone(&url_guard),
        Duration::from_secs(10),
    )
    .unwrap();
    let res = closed_client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::NotSent);
    assert_eq!(res.http_status, None);
    assert_eq!(res.amazon_request_id, None);
    assert_eq!(res.response_sha256, sha256_hex(b""));

    // Missing env var -> NotSent (never contacts upstream!)
    let empty_env_mgr = Arc::new(
        LwaTokenManager::with_options(
            ads_cfg,
            &lwa.url,
            Arc::new(MapEnvLookup::default()),
            Duration::from_secs(2),
        )
        .unwrap(),
    );
    let no_cred_client =
        HttpAmazonAdsClient::from_config(&cfg, empty_env_mgr, url_guard, Duration::from_secs(2))
            .unwrap();
    ads_srv.clear_recordings();
    let res = no_cred_client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::NotSent);
    assert_eq!(ads_srv.requests().len(), 0);

    // 10. Precondition denials: delete_campaign, non-guarded tools, mismatched advertiserAccountId
    ads_srv.clear_recordings();
    for forbidden_tool in [
        "campaign_management-delete_campaign",
        "delete_campaign",
        "update_campaign",
        "create_campaign",
        "invoke_tool",
        "query_campaign",
    ] {
        let err = client
            .invoke_mcp_write(
                "acme",
                PROFILE_ID,
                forbidden_tool,
                &budget_write_args("camp-1", 30.0),
            )
            .await
            .expect_err("forbidden write tool must fail closed");
        assert!(matches!(err, GuardError::ToolDenied(_)));
    }
    let wrong_acct_args = json!({
        "body": {
            "accessRequestedAccount": { "advertiserAccountId": "amzn1.ads-account.g.wrong" },
            "campaigns": []
        }
    });
    assert!(
        client
            .invoke_mcp_write(
                "acme",
                PROFILE_ID,
                "campaign_management-update_campaign_budget",
                &wrong_acct_args
            )
            .await
            .is_err()
    );
    assert_eq!(
        ads_srv.requests().len(),
        0,
        "precondition failures must send zero requests"
    );
}

// ---------------------------------------------------------------------------
// 6. Retail business context file loader
// ---------------------------------------------------------------------------

#[tokio::test]
async fn retail_context_file_validation_and_live_reload() {
    let dir = TempDir::new().expect("tempdir");
    let ctx_path = dir.path().join("ads-context.json");
    let fixed_now: DateTime<Utc> = DateTime::parse_from_rfc3339("2026-12-27T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    let source = FileRetailContextSource::with_clock(ctx_path.clone(), 3600, move || fixed_now)
        .expect("context source");

    // Missing file fails closed.
    assert!(
        source
            .get_campaign_retail_state(PROFILE_ID, "camp-1")
            .await
            .is_err()
    );

    // Valid snapshot at exact max_age boundary (3600s old) succeeds.
    let at_boundary =
        (fixed_now - ChronoDuration::seconds(3600)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let write_ctx = |json_str: &str| std::fs::write(&ctx_path, json_str).expect("write ctx");

    write_ctx(
        &serde_json::to_string(&json!({
            "as_of": at_boundary,
            "profiles": {
                PROFILE_ID: {
                    "campaigns": {
                        "camp-1": { "min_asin_days_of_supply": 30, "has_buy_box": true }
                    },
                    "targets": {
                        "tgt-1": { "lookback_14d_clicks": 40 }
                    }
                }
            }
        }))
        .unwrap(),
    );

    assert_eq!(
        source
            .get_campaign_retail_state(PROFILE_ID, "camp-1")
            .await
            .unwrap(),
        CampaignRetailState {
            min_asin_days_of_supply: 30,
            has_buy_box: true,
        }
    );
    assert_eq!(
        source
            .get_target_retail_state(PROFILE_ID, "tgt-1")
            .await
            .unwrap(),
        TargetRetailState {
            lookback_14d_clicks: 40,
        }
    );

    // Live update on disk is picked up immediately on next lookup.
    let fresh_ts = fixed_now.to_rfc3339_opts(SecondsFormat::Secs, true);
    write_ctx(
        &serde_json::to_string(&json!({
            "as_of": fresh_ts,
            "profiles": {
                PROFILE_ID: {
                    "campaigns": {
                        "camp-1": { "min_asin_days_of_supply": 5, "has_buy_box": false }
                    },
                    "targets": {}
                }
            }
        }))
        .unwrap(),
    );
    assert_eq!(
        source
            .get_campaign_retail_state(PROFILE_ID, "camp-1")
            .await
            .unwrap(),
        CampaignRetailState {
            min_asin_days_of_supply: 5,
            has_buy_box: false,
        }
    );
    // Missing target / missing campaign / missing profile fail closed.
    assert!(
        source
            .get_target_retail_state(PROFILE_ID, "tgt-1")
            .await
            .is_err()
    );
    assert!(
        source
            .get_campaign_retail_state(PROFILE_ID, "missing")
            .await
            .is_err()
    );
    assert!(
        source
            .get_campaign_retail_state("other-profile", "camp-1")
            .await
            .is_err()
    );

    // 1 second past max_age -> stale -> denied.
    let stale_ts =
        (fixed_now - ChronoDuration::seconds(3601)).to_rfc3339_opts(SecondsFormat::Secs, true);
    write_ctx(&serde_json::to_string(&json!({
        "as_of": stale_ts,
        "profiles": { PROFILE_ID: { "campaigns": { "camp-1": { "min_asin_days_of_supply": 30, "has_buy_box": true } } } }
    })).unwrap());
    assert!(
        source
            .get_campaign_retail_state(PROFILE_ID, "camp-1")
            .await
            .is_err()
    );

    // 1 second in the future -> denied.
    let future_ts =
        (fixed_now + ChronoDuration::seconds(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
    write_ctx(&serde_json::to_string(&json!({
        "as_of": future_ts,
        "profiles": { PROFILE_ID: { "campaigns": { "camp-1": { "min_asin_days_of_supply": 30, "has_buy_box": true } } } }
    })).unwrap());
    assert!(
        source
            .get_campaign_retail_state(PROFILE_ID, "camp-1")
            .await
            .is_err()
    );

    // Malformed, unknown fields, duplicate keys, bad RFC3339, negative counters -> all denied.
    for bad_json in [
        "{not json".to_owned(),
        format!(r#"{{"as_of":"{fresh_ts}","profiles":{{}},"extra":1}}"#),
        format!(
            r#"{{"as_of":"{fresh_ts}","profiles":{{"{PROFILE_ID}":{{"campaigns":{{"camp-1":{{"min_asin_days_of_supply":30,"has_buy_box":true}},"camp-1":{{"min_asin_days_of_supply":5,"has_buy_box":false}}}}}}}}}}"#
        ),
        r#"{"as_of":"not-a-timestamp","profiles":{}}"#.to_owned(),
        format!(
            r#"{{"as_of":"{fresh_ts}","profiles":{{"{PROFILE_ID}":{{"campaigns":{{"camp-1":{{"min_asin_days_of_supply":-1,"has_buy_box":true}}}}}}}}}}"#
        ),
        format!(
            r#"{{"as_of":"{fresh_ts}","profiles":{{"{PROFILE_ID}":{{"targets":{{"tgt-1":{{"lookback_14d_clicks":-5}}}}}}}}}}"#
        ),
    ] {
        write_ctx(&bad_json);
        assert!(
            source
                .get_campaign_retail_state(PROFILE_ID, "camp-1")
                .await
                .is_err()
                && source
                    .get_target_retail_state(PROFILE_ID, "tgt-1")
                    .await
                    .is_err(),
            "malformed context must fail closed: {bad_json}"
        );
    }

    // Constructor rejects relative path, traversal, and zero max_age.
    assert!(FileRetailContextSource::new(PathBuf::from("rel/ctx.json"), 60).is_err());
    assert!(
        FileRetailContextSource::new(abs_test_path(&["tmp", "..", "etc", "ctx.json"]), 60).is_err()
    );
    assert!(FileRetailContextSource::new(ctx_path, 0).is_err());
}

// ---------------------------------------------------------------------------
// 7. No-secret-leak check across ALL tracing logs, errors, and Debug output
// ---------------------------------------------------------------------------

struct LogCaptureLayer {
    lines: Arc<Mutex<Vec<String>>>,
}

struct FieldCollector(String);

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.push_str(&format!(" {}={:?}", field.name(), value));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push_str(&format!(" {}={}", field.name(), value));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCaptureLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut collector = FieldCollector(format!("{:?}", event.metadata().level()));
        event.record(&mut collector);
        self.lines.lock().unwrap().push(collector.0);
    }
}

fn assert_no_secrets(label: &str, text: &str) {
    for secret in [
        CLIENT_ID_SENTINEL,
        CLIENT_SECRET_SENTINEL,
        REFRESH_TOKEN_SENTINEL,
        ACCESS_TOKEN_1,
        ACCESS_TOKEN_2,
        RAW_BODY_SECRET,
    ] {
        assert!(
            !text.contains(secret),
            "SECRET LEAKED in {label}: found '{secret}' inside: {text}"
        );
    }
}

#[tokio::test]
async fn no_token_or_secret_leaks_in_logs_errors_or_debug() {
    let captured_logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(LogCaptureLayer {
        lines: Arc::clone(&captured_logs),
    });
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_1.to_owned())).await;
    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(&ads_srv.url, None, ctx_path.to_str().unwrap());
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let env: Arc<dyn EnvLookup> = default_env();

    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, Arc::clone(&env), Duration::from_secs(5))
            .unwrap(),
    );

    // Check Debug / Display formatting of secret-bearing structs.
    let secret = SecretString::new(ACCESS_TOKEN_1.to_owned());
    assert_no_secrets("SecretString::Debug", &format!("{secret:?}"));
    assert_no_secrets("SecretString::Display", &format!("{secret}"));
    assert_no_secrets("MapEnvLookup::Debug", &format!("{env:?}"));
    assert_no_secrets("LwaTokenManager::Debug", &format!("{token_mgr:?}"));

    let headers = token_mgr
        .build_request_headers("acme", Some(PROFILE_ID))
        .await
        .unwrap();
    assert_no_secrets("ProvidedHeaders::Debug", &format!("{headers:?}"));
    assert_no_secrets("HeaderMap::Debug", &format!("{:?}", headers.headers));

    let provider = token_mgr
        .header_provider_for_account("acme", &ads_srv.url)
        .unwrap();
    assert_no_secrets("AmazonAdsHeaderProvider::Debug", &format!("{provider:?}"));

    // Exercise UpstreamManager error on guarded upstream echoing secrets in HTTP 400 and JSON-RPC error!
    let store = SqliteStore::open(&dir.path().join("icy.db")).await.unwrap();
    let canon = Ring0Canonicalizer::builder()
        .url_guard(Arc::clone(&url_guard))
        .build()
        .unwrap();
    let (upstreams, _) = UpstreamManager::connect_all_with_ads_tokens(
        &cfg,
        Arc::clone(&url_guard),
        &store,
        &canon,
        Duration::from_secs(5),
        Some(Arc::clone(&token_mgr)),
    )
    .await
    .unwrap();
    let upstreams = Arc::new(upstreams);
    let client =
        HttpAmazonAdsClient::from_upstream_manager(ads_cfg, Arc::clone(&upstreams)).unwrap();
    assert_no_secrets("HttpAmazonAdsClient::Debug", &format!("{client:?}"));

    let secret_bomb = format!(
        "echo:{CLIENT_ID_SENTINEL}:{CLIENT_SECRET_SENTINEL}:{REFRESH_TOKEN_SENTINEL}:{ACCESS_TOKEN_1}:{RAW_BODY_SECRET}"
    );

    // 1. UpstreamManager::call_tool HTTP 400 echoing secrets
    ads_srv.push_call_reply(ScriptedHttpReply::json(
        StatusCode::BAD_REQUEST,
        json!({ "error": secret_bomb }),
    ));
    let err = upstreams
        .call_tool(
            "amazon_ads_acme",
            "campaign_management-query_campaign",
            json!({}),
        )
        .await
        .expect_err("400 error");
    assert_no_secrets("UpstreamManager 400 Display", &err.to_string());
    assert_no_secrets("UpstreamManager 400 Debug", &format!("{err:?}"));

    // 2. UpstreamManager::call_tool JSON-RPC error echoing secrets
    ads_srv.push_call_reply(ScriptedHttpReply::json(
        StatusCode::OK,
        json!({
            "jsonrpc": "2.0",
            "id": "__RPC_ID__",
            "error": { "code": -32602, "message": secret_bomb }
        }),
    ));
    let err = upstreams
        .call_tool(
            "amazon_ads_acme",
            "campaign_management-query_campaign",
            json!({}),
        )
        .await
        .expect_err("json-rpc error");
    assert_no_secrets("UpstreamManager jsonrpc Display", &err.to_string());
    assert_no_secrets("UpstreamManager jsonrpc Debug", &format!("{err:?}"));

    // 3. Read HTTP 500, 200 isError, broken JSON echoing secrets
    for reply in [
        ScriptedHttpReply::json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "detail": secret_bomb }),
        ),
        ScriptedHttpReply::json(
            StatusCode::OK,
            json!({
                "jsonrpc": "2.0",
                "id": "__RPC_ID__",
                "result": { "isError": true, "content": [{ "type": "text", "text": secret_bomb }] }
            }),
        ),
        ScriptedHttpReply {
            status: StatusCode::OK,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: format!("broken-body-{secret_bomb}").into_bytes(),
            delay: Duration::ZERO,
        },
    ] {
        ads_srv.push_call_reply(reply);
        let err = client
            .get_campaign_budget("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "camp-1")
            .await
            .expect_err("read failure");
        assert_no_secrets("Read error Display", &err.to_string());
        assert_no_secrets("Read error Debug", &format!("{err:?}"));
    }

    // 4. Write 400, 500, 200 isError, per-item error, and 401->refresh echoing secrets
    ads_srv.set_expected_bearer(Some(ACCESS_TOKEN_2.to_owned()));
    ads_srv.push_call_reply(ScriptedHttpReply::json(
        StatusCode::OK,
        json!({
            "jsonrpc": "2.0",
            "id": "__RPC_ID__",
            "result": {
                "content": [{ "type": "text", "text": serde_json::to_string(&json!({
                    "success": [],
                    "error": [{ "message": secret_bomb }]
                })).unwrap() }]
            }
        }),
    ));
    let write_res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(write_res.outcome, UpstreamWriteOutcome::Refused);
    assert_no_secrets("UpstreamWriteResult::Debug", &format!("{write_res:?}"));
    assert_no_secrets("UpstreamWriteResult::summary", &write_res.summary);

    // 5. LwA HTTP 400 and malformed JSON echoing all secrets
    let bad_lwa = FakeLwaServer::start(3600).await;
    bad_lwa.push_reply(ScriptedHttpReply::json(
        StatusCode::BAD_REQUEST,
        json!({ "error": "invalid_grant", "error_description": secret_bomb }),
    ));
    bad_lwa.push_reply(ScriptedHttpReply {
        status: StatusCode::OK,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: format!("not-json-{secret_bomb}").into_bytes(),
        delay: Duration::ZERO,
    });
    let bad_lwa_mgr =
        LwaTokenManager::with_options(ads_cfg, &bad_lwa.url, default_env(), Duration::from_secs(5))
            .unwrap();
    for _ in 0..2 {
        let err = bad_lwa_mgr
            .get_access_token("acme")
            .await
            .expect_err("LwA fail");
        assert_no_secrets("LwaTokenError Display", &err.to_string());
        assert_no_secrets("LwaTokenError Debug", &format!("{err:?}"));
    }

    // 6. Inspect EVERY captured tracing log line.
    let logs = captured_logs.lock().unwrap().clone();
    assert!(!logs.is_empty(), "expected tracing events to be captured");
    for line in &logs {
        assert_no_secrets("tracing log event", line);
    }
}

// ---------------------------------------------------------------------------
// 8. Multi-account header isolation (account A credentials never reach account B)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multi_account_credentials_stay_isolated_to_their_own_upstreams() {
    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let acme_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_1.to_owned())).await;
    let beta_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_2.to_owned())).await;

    let ctx_path = dir.path().join("ctx.json");
    let toml = format!(
        r#"
version = 1

[upstreams.amazon_ads_acme]
transport = "http"
url = "{acme_url}"

[upstreams.amazon_ads_beta]
transport = "http"
url = "{beta_url}"

[amazon_ads]
context_file = {ctx}

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "111"
advertiser_account_id = "amzn1.ads-account.g.acme"
client_id_env = "AMZ_ACME_CLIENT_ID"
client_secret_env = "AMZ_ACME_CLIENT_SECRET"
refresh_token_env = "AMZ_ACME_REFRESH_TOKEN"
allowed_portfolio_ids = []
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300

[amazon_ads.accounts.beta]
upstream = "amazon_ads_beta"
profile_id = "222"
advertiser_account_id = "amzn1.ads-account.g.beta"
client_id_env = "AMZ_BETA_CLIENT_ID"
client_secret_env = "AMZ_BETA_CLIENT_SECRET"
refresh_token_env = "AMZ_BETA_REFRESH_TOKEN"
allowed_portfolio_ids = []
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
"#,
        acme_url = acme_srv.url,
        beta_url = beta_srv.url,
        ctx = toml_path(&ctx_path),
    );
    let cfg = parse_config(&toml).expect("two-account config");
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let env = Arc::new(MapEnvLookup::from_pairs([
        ("AMZ_ACME_CLIENT_ID", "acme-client-id"),
        ("AMZ_ACME_CLIENT_SECRET", "acme-client-secret"),
        ("AMZ_ACME_REFRESH_TOKEN", "acme-refresh-token"),
        ("AMZ_BETA_CLIENT_ID", "beta-client-id"),
        ("AMZ_BETA_CLIENT_SECRET", "beta-client-secret"),
        ("AMZ_BETA_REFRESH_TOKEN", "beta-refresh-token"),
    ]));
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, env, Duration::from_secs(5)).unwrap(),
    );
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let client =
        HttpAmazonAdsClient::from_config(&cfg, token_mgr, url_guard, Duration::from_secs(5))
            .unwrap();

    // First call hits acme (receives ACCESS_TOKEN_1), second hits beta (receives ACCESS_TOKEN_2).
    acme_srv.push_call_reply(mcp_text_reply(json!({
        "campaigns": [{
            "campaignId": "c-acme",
            "budgets": [{
                "budgetType": "MONETARY",
                "recurrenceTimePeriod": "DAILY",
                "budgetValue": { "monetaryBudgetValue": { "monetaryBudget": { "value": 10.0 } } }
            }]
        }]
    })));
    beta_srv.push_call_reply(mcp_text_reply(json!({
        "campaigns": [{
            "campaignId": "c-beta",
            "budgets": [{
                "budgetType": "MONETARY",
                "recurrenceTimePeriod": "DAILY",
                "budgetValue": { "monetaryBudgetValue": { "monetaryBudget": { "value": 20.0 } } }
            }]
        }]
    })));

    let b_acme = client
        .get_campaign_budget("acme", "111", "amzn1.ads-account.g.acme", "c-acme")
        .await
        .unwrap();
    let b_beta = client
        .get_campaign_budget("beta", "222", "amzn1.ads-account.g.beta", "c-beta")
        .await
        .unwrap();
    assert_eq!(b_acme.current_budget_cents, 1000);
    assert_eq!(b_beta.current_budget_cents, 2000);

    let acme_req = &acme_srv.requests()[0];
    assert_eq!(
        acme_req.header("authorization"),
        Some(format!("Bearer {ACCESS_TOKEN_1}").as_str())
    );
    assert_eq!(
        acme_req.header("amazon-ads-clientid"),
        Some("acme-client-id")
    );
    assert_eq!(acme_req.header("amazon-advertising-api-scope"), Some("111"));

    let beta_req = &beta_srv.requests()[0];
    assert_eq!(
        beta_req.header("authorization"),
        Some(format!("Bearer {ACCESS_TOKEN_2}").as_str())
    );
    assert_eq!(
        beta_req.header("amazon-ads-clientid"),
        Some("beta-client-id")
    );
    assert_eq!(beta_req.header("amazon-advertising-api-scope"), Some("222"));

    // Cross-account write with extra field in accessRequestedAccount must fail before sending.
    let bad_shape = json!({
        "body": {
            "accessRequestedAccount": {
                "advertiserAccountId": "amzn1.ads-account.g.acme",
                "profileId": "222"
            },
            "campaigns": []
        }
    });
    assert!(
        client
            .invoke_mcp_write(
                "acme",
                "111",
                "campaign_management-update_campaign_budget",
                &bad_shape,
            )
            .await
            .is_err()
    );
    assert_eq!(acme_srv.requests().len(), 1);
    assert_eq!(beta_srv.requests().len(), 1);
}

// ---------------------------------------------------------------------------
// 9. Amazon published schema checks: ruleValue, AD_GROUP targets, bidSettings, HTTP 207
// ---------------------------------------------------------------------------

#[tokio::test]
async fn amazon_schema_budget_rule_value_and_malformed_rule_value() {
    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_1.to_owned())).await;
    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(&ads_srv.url, None, ctx_path.to_str().unwrap());
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, default_env(), Duration::from_secs(5))
            .unwrap(),
    );
    let client =
        HttpAmazonAdsClient::from_config(&cfg, token_mgr, url_guard, Duration::from_secs(5))
            .unwrap();

    // Valid monetaryBudget.ruleValue per SPCampaigns.json.
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "campaigns": [{
            "campaignId": "camp-rule",
            "portfolioId": "port-1",
            "budgets": [{
                "budgetType": "MONETARY",
                "recurrenceTimePeriod": "DAILY",
                "budgetValue": {
                    "monetaryBudgetValue": {
                        "monetaryBudget": {
                            "value": 100.0,
                            "ruleValue": 150.25,
                            "currencyCode": "USD"
                        }
                    }
                }
            }]
        }]
    })));
    let budget = client
        .get_campaign_budget("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "camp-rule")
        .await
        .expect("campaign with ruleValue parses");
    assert_eq!(budget.current_budget_cents, 10_000);
    assert_eq!(budget.current_rule_budget_cents, Some(15_025));

    // Malformed ruleValue (0, negative, 3 decimals, string) fails closed.
    for (idx, bad_rv) in [json!(0), json!(-50), json!(150.123), json!("150.00")]
        .into_iter()
        .enumerate()
    {
        ads_srv.push_call_reply(mcp_text_reply(json!({
            "campaigns": [{
                "campaignId": "camp-rule",
                "budgets": [{
                    "budgetType": "MONETARY",
                    "recurrenceTimePeriod": "DAILY",
                    "budgetValue": {
                        "monetaryBudgetValue": {
                            "monetaryBudget": { "value": 100.0, "ruleValue": bad_rv }
                        }
                    }
                }]
            }]
        })));
        assert!(
            client
                .get_campaign_budget("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "camp-rule")
                .await
                .is_err(),
            "malformed ruleValue #{idx} must fail closed"
        );
    }
}

#[tokio::test]
async fn amazon_schema_ad_group_target_resolves_campaign_and_validates_bid_settings() {
    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(
        vec![
            json!({"name": "campaign_management-query_campaign", "description": "q", "inputSchema": {"type": "object"}}),
            json!({"name": "campaign_management-query_ad_group", "description": "q", "inputSchema": {"type": "object"}}),
            json!({"name": "campaign_management-query_target", "description": "q", "inputSchema": {"type": "object"}}),
        ],
        Some(ACCESS_TOKEN_1.to_owned()),
    )
    .await;
    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(&ads_srv.url, None, ctx_path.to_str().unwrap());
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, default_env(), Duration::from_secs(5))
            .unwrap(),
    );
    let client =
        HttpAmazonAdsClient::from_config(&cfg, token_mgr, url_guard, Duration::from_secs(5))
            .unwrap();

    // 1. SPTargets.json AD_GROUP target (has adGroupId, NO campaignId) -> resolves via query_ad_group -> reads optimizations.bidSettings.
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "targets": [{
            "targetId": "tgt-ag",
            "targetLevel": "AD_GROUP",
            "adGroupId": "ag-42",
            "negative": false,
            "bid": { "bid": 1.00 }
        }]
    })));
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "adGroups": [{
            "adGroupId": "ag-42",
            "campaignId": "camp-42"
        }]
    })));
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "campaigns": [{
            "campaignId": "camp-42",
            "optimizations": {
                "bidSettings": {
                    "bidStrategy": "SALES_UP_AND_DOWN",
                    "bidAdjustments": {
                        "placementBidAdjustments": [
                            { "placement": "TOP_OF_SEARCH", "percentage": 900 },
                            { "placement": "SITE_AMAZON_BUSINESS", "percentage": 50 }
                        ],
                        "audienceBidAdjustments": [
                            { "audienceId": "aud-1", "percentage": 20 }
                        ],
                        "creativeBidAdjustments": [
                            { "creativeType": "SPOTLIGHT", "percentage": 10 }
                        ]
                    }
                }
            }
        }]
    })));

    let live_bid = client
        .get_target_bid("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "tgt-ag")
        .await
        .expect("AD_GROUP target resolves campaign and bidSettings");
    assert_eq!(live_bid.target_id, "tgt-ag");
    assert_eq!(live_bid.campaign_id, "camp-42");
    assert_eq!(live_bid.ad_group_id.as_deref(), Some("ag-42"));
    assert_eq!(live_bid.current_bid_cents, 100);
    assert_eq!(
        live_bid.bid_settings,
        Some(CampaignBidSettings {
            bid_strategy: BidStrategy::SalesUpAndDown,
            placement_bid_adjustments: vec![
                PlacementBidAdjustment {
                    placement: "TOP_OF_SEARCH".to_owned(),
                    percentage: 900,
                },
                PlacementBidAdjustment {
                    placement: "SITE_AMAZON_BUSINESS".to_owned(),
                    percentage: 50,
                },
            ],
            audience_bid_adjustments: vec![AudienceBidAdjustment {
                audience_id: "aud-1".to_owned(),
                percentage: 20,
            }],
            creative_bid_adjustments: vec![CreativeBidAdjustment {
                creative_type: Some("SPOTLIGHT".to_owned()),
                percentage: 10,
            }],
        })
    );

    let calls = ads_srv.tool_calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].0, "campaign_management-query_target");
    assert_eq!(calls[1].0, "campaign_management-query_ad_group");
    assert_eq!(
        calls[1].1.pointer("/body/adGroupIdFilter/include/0"),
        Some(&json!("ag-42"))
    );
    assert_eq!(calls[2].0, "campaign_management-query_campaign");
    assert_eq!(
        calls[2].1.pointer("/body/campaignIdFilter/include/0"),
        Some(&json!("camp-42"))
    );

    // 2. Negative target is refused fail-closed.
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "targets": [{
            "targetId": "tgt-neg",
            "targetLevel": "CAMPAIGN",
            "campaignId": "camp-42",
            "negative": true,
            "bid": { "bid": 1.00 }
        }]
    })));
    assert!(
        client
            .get_target_bid("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "tgt-neg")
            .await
            .is_err(),
        "negative target must be refused"
    );

    // 3. Invalid/unsafe bidSettings variants all fail closed.
    let bad_campaigns: Vec<Value> = vec![
        // Missing optimizations / bidSettings
        json!({ "campaigns": [{ "campaignId": "camp-42" }] }),
        // RULE_BASED strategy
        json!({ "campaigns": [{ "campaignId": "camp-42", "optimizations": { "bidSettings": { "bidStrategy": "RULE_BASED" } } }] }),
        // Unknown strategy
        json!({ "campaigns": [{ "campaignId": "camp-42", "optimizations": { "bidSettings": { "bidStrategy": "MYSTERY" } } }] }),
        // Missing strategy
        json!({ "campaigns": [{ "campaignId": "camp-42", "optimizations": { "bidSettings": {} } }] }),
        // Percentage > 900
        json!({ "campaigns": [{ "campaignId": "camp-42", "optimizations": { "bidSettings": { "bidStrategy": "MANUAL", "bidAdjustments": { "placementBidAdjustments": [{ "placement": "TOP_OF_SEARCH", "percentage": 901 }] } } } }] }),
        // Negative percentage
        json!({ "campaigns": [{ "campaignId": "camp-42", "optimizations": { "bidSettings": { "bidStrategy": "MANUAL", "bidAdjustments": { "placementBidAdjustments": [{ "placement": "TOP_OF_SEARCH", "percentage": -1 }] } } } }] }),
        // Missing percentage
        json!({ "campaigns": [{ "campaignId": "camp-42", "optimizations": { "bidSettings": { "bidStrategy": "MANUAL", "bidAdjustments": { "placementBidAdjustments": [{ "placement": "TOP_OF_SEARCH" }] } } } }] }),
        // Unknown placement
        json!({ "campaigns": [{ "campaignId": "camp-42", "optimizations": { "bidSettings": { "bidStrategy": "MANUAL", "bidAdjustments": { "placementBidAdjustments": [{ "placement": "NEW_MYSTERY_SLOT", "percentage": 50 }] } } } }] }),
        // Non-empty shopperSegmentBidAdjustments
        json!({ "campaigns": [{ "campaignId": "camp-42", "optimizations": { "bidSettings": { "bidStrategy": "MANUAL", "bidAdjustments": { "shopperSegmentBidAdjustments": [{ "shopperSegment": "NEW_TO_BRAND", "percentage": 50 }] } } } }] }),
    ];
    for (idx, bad_camp) in bad_campaigns.into_iter().enumerate() {
        ads_srv.push_call_reply(mcp_text_reply(json!({
            "targets": [{
                "targetId": "tgt-bad-bs",
                "campaignId": "camp-42",
                "bid": { "bid": 1.00 }
            }]
        })));
        ads_srv.push_call_reply(mcp_text_reply(bad_camp));
        assert!(
            client
                .get_target_bid("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "tgt-bad-bs")
                .await
                .is_err(),
            "bad bidSettings case #{idx} must fail closed"
        );
    }
}

#[tokio::test]
async fn amazon_schema_multistatus_207_write_parsing() {
    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_1.to_owned())).await;
    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(&ads_srv.url, None, ctx_path.to_str().unwrap());
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, default_env(), Duration::from_secs(5))
            .unwrap(),
    );
    let client =
        HttpAmazonAdsClient::from_config(&cfg, token_mgr, url_guard, Duration::from_secs(5))
            .unwrap();

    // 1. HTTP 207 Multi-Status success matching SPCampaignMultiStatusResponse.
    let body_207 = json!({
        "jsonrpc": "2.0",
        "id": "__RPC_ID__",
        "result": {
            "content": [{
                "type": "text",
                "text": serde_json::to_string(&json!({
                    "success": [{
                        "index": 0,
                        "campaign": { "campaignId": "camp-1" }
                    }],
                    "error": []
                })).unwrap()
            }]
        }
    });
    ads_srv.push_call_reply(ScriptedHttpReply::json(StatusCode::MULTI_STATUS, body_207));
    let res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::Succeeded);
    assert_eq!(res.http_status, Some(207));

    // 2. Wrong index (index != 0) classifies as Unknown rather than Succeeded.
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "success": [{ "index": 1, "campaign": { "campaignId": "camp-1" } }],
        "error": []
    })));
    let res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::Unknown);

    // 3. Nested errors inside campaign entry is classified as Refused (never Succeeded).
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "success": [{
            "index": 0,
            "campaign": { "campaignId": "camp-1", "errors": [{ "code": "INVALID_BUDGET" }] }
        }],
        "error": []
    })));
    let res = client
        .invoke_mcp_write(
            "acme",
            PROFILE_ID,
            "campaign_management-update_campaign_budget",
            &budget_write_args("camp-1", 30.0),
        )
        .await
        .unwrap();
    assert_eq!(res.outcome, UpstreamWriteOutcome::Refused);
}

#[tokio::test]
async fn review_write_classification_and_preflight_schema_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let lwa = FakeLwaServer::start(3600).await;
    let ads_srv = FakeMcpServer::start(default_ads_tools(), Some(ACCESS_TOKEN_1.to_owned())).await;
    let ctx_path = dir.path().join("ctx.json");
    let cfg = build_test_config(&ads_srv.url, None, ctx_path.to_str().unwrap());
    let ads_cfg = cfg.amazon_ads.as_ref().unwrap();
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default()).unwrap());
    let token_mgr = Arc::new(
        LwaTokenManager::with_options(ads_cfg, &lwa.url, default_env(), Duration::from_secs(5))
            .unwrap(),
    );
    let client =
        HttpAmazonAdsClient::from_config(&cfg, token_mgr, url_guard, Duration::from_secs(5))
            .unwrap();

    // 1. Multi-status INTERNAL_ERROR / SERVICE_UNAVAILABLE / GATEWAY_TIMEOUT MUST be Unknown, NOT Refused!
    for uncertain_payload in [
        json!({ "success": [], "error": [{ "index": 0, "errors": [{ "code": "INTERNAL_ERROR" }] }] }),
        json!({ "success": [], "error": [{ "index": 0, "errors": [{ "code": "SERVICE_UNAVAILABLE" }] }] }),
        json!({ "success": [], "error": [{ "index": 0, "errors": [{ "code": "GATEWAY_TIMEOUT" }] }] }),
        json!({ "campaigns": [{ "campaignId": "camp-1", "status": "FAILED", "errorCode": "INTERNAL_ERROR" }] }),
        // Mismatched ErrorsIndex.index != 0 MUST be Unknown, NOT Refused!
        json!({ "success": [], "error": [{ "index": 1, "errors": [{ "code": "INVALID_BUDGET" }] }] }),
        // Empty `{}` item in `success` or `campaigns` MUST be Unknown, NOT Succeeded!
        json!({ "success": [{}], "error": [] }),
        json!({ "campaigns": [{}] }),
    ] {
        ads_srv.push_call_reply(mcp_text_reply(uncertain_payload.clone()));
        let res = client
            .invoke_mcp_write(
                "acme",
                PROFILE_ID,
                "campaign_management-update_campaign_budget",
                &budget_write_args("camp-1", 30.0),
            )
            .await
            .unwrap();
        assert_eq!(
            res.outcome,
            UpstreamWriteOutcome::Unknown,
            "expected Unknown for payload {uncertain_payload}, got {:?}",
            res.outcome
        );
    }

    // 2. MCP isError=true with 5xx/timeout/internal-error or empty content MUST be Unknown!
    for uncertain_is_error in [
        json!({
            "isError": true,
            "content": [{ "type": "text", "text": "504 Gateway Timeout calling Amazon Ads API" }]
        }),
        json!({
            "isError": true,
            "content": [{ "type": "text", "text": "{\"code\":\"INTERNAL_ERROR\",\"message\":\"downstream failed\"}" }]
        }),
        json!({
            "isError": true,
            "content": []
        }),
    ] {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": "__RPC_ID__",
            "result": uncertain_is_error
        }))
        .unwrap();
        ads_srv.push_call_reply(ScriptedHttpReply {
            status: StatusCode::OK,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body,
            delay: Duration::ZERO,
        });
        let res = client
            .invoke_mcp_write(
                "acme",
                PROFILE_ID,
                "campaign_management-update_campaign_budget",
                &budget_write_args("camp-1", 30.0),
            )
            .await
            .unwrap();
        assert_eq!(
            res.outcome,
            UpstreamWriteOutcome::Unknown,
            "expected Unknown for uncertain MCP isError={uncertain_is_error}, got {:?}",
            res.outcome
        );
    }

    // 3. Preflight query_campaign MUST reject GLOBAL marketplaceScope or non-empty marketplaceConfigurations.
    for global_camp in [
        json!({
            "campaigns": [{
                "campaignId": "camp-1",
                "marketplaceScope": "GLOBAL",
                "budgets": [{
                    "budgetType": "MONETARY",
                    "recurrenceTimePeriod": "DAILY",
                    "budgetValue": { "monetaryBudgetValue": { "monetaryBudget": { "value": 100.0 } } }
                }]
            }]
        }),
        json!({
            "campaigns": [{
                "campaignId": "camp-1",
                "marketplaceScope": "SINGLE_MARKETPLACE",
                "marketplaceConfigurations": [{ "marketplace": "US", "overrides": {} }],
                "budgets": [{
                    "budgetType": "MONETARY",
                    "recurrenceTimePeriod": "DAILY",
                    "budgetValue": { "monetaryBudgetValue": { "monetaryBudget": { "value": 100.0 } } }
                }]
            }]
        }),
    ] {
        ads_srv.push_call_reply(mcp_text_reply(global_camp.clone()));
        assert!(
            client
                .get_campaign_budget("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "camp-1")
                .await
                .is_err(),
            "global/multi-marketplace campaign must fail closed: {global_camp}"
        );
    }

    // 4. Preflight query_campaign bid settings MUST reject GLOBAL marketplaceScope or marketplaceConfigurations.
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "targets": [{ "targetId": "tgt-glob", "campaignId": "camp-1", "bid": { "bid": 1.0 } }]
    })));
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "campaigns": [{
            "campaignId": "camp-1",
            "marketplaceScope": "GLOBAL",
            "optimizations": { "bidSettings": { "bidStrategy": "MANUAL" } }
        }]
    })));
    assert!(
        client
            .get_target_bid("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "tgt-glob")
            .await
            .is_err(),
        "bid settings read for GLOBAL campaign must fail closed"
    );

    // 5. Preflight query_ad_group MUST reject non-null ad-group optimization / optimizations.
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "targets": [{ "targetId": "tgt-ag-opt", "adGroupId": "ag-opt", "targetLevel": "AD_GROUP", "bid": { "bid": 1.0 } }]
    })));
    ads_srv.push_call_reply(mcp_text_reply(json!({
        "adGroups": [{
            "adGroupId": "ag-opt",
            "campaignId": "camp-1",
            "optimization": { "bidStrategy": "RULE_BASED" }
        }]
    })));
    assert!(
        client
            .get_target_bid("acme", PROFILE_ID, ADVERTISER_ACCOUNT_ID, "tgt-ag-opt")
            .await
            .is_err(),
        "ad group with non-null optimization must fail closed"
    );
}
