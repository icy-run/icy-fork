//! Loopback HTTP routes for the Amazon Ads guard:
//!
//! - `GET  /ads`                              — self-contained HTML approval & key-enrolment UI
//! - `GET  /v1/ads/stages`                    — list staged items (admin password)
//! - `GET  /v1/ads/stages/{stage_id}`         — inspect one staged item (admin password)
//! - `GET  /v1/ads/stages/{stage_id}/status`  — agent-scoped status lookup (agent auth, own items only)
//! - `POST /v1/ads/stages/{stage_id}/approve` — approve & execute via WebAuthn, CTAP2, or TOTP
//! - `POST /v1/ads/stages/{stage_id}/reject`  — reject via proof (WebAuthn/CTAP2/TOTP) or admin password
//! - `POST /v1/ads/nonces`                    — issue single-use 32-byte server nonce (admin password)
//! - `GET  /v1/ads/keys`                      — list enrolled hardware keys (admin password)
//! - `POST /v1/ads/keys/enroll/start`         — start attested WebAuthn enrolment (admin pw for 1st key, enrolled key after)
//! - `POST /v1/ads/keys/enroll/finish`        — complete attested WebAuthn enrolment
//! - `POST /v1/ads/keys/revoke`               — revoke an enrolled hardware key (enrolled key required)
//! - `POST /v1/ads/control/freeze`            — activate Amazon Ads freeze (passwordless, no key required)
//! - `POST /v1/ads/control/unfreeze`          — clear Amazon Ads freeze (hardware FIDO2 only; TOTP refused)
//! - `POST /v1/ads/control/policies/reload`   — hot-reload cvc5-proven tightening Cedar tier (1 key; loosening refused)
//! - `GET  /v1/ads/changes`                   — governance overview, config baseline status, and pending changes (admin password)
//! - `GET  /v1/ads/changes/{change_id}`       — inspect one governance change (admin password)
//! - `POST /v1/ads/changes/key-enroll/attest/start`  — start candidate hardware key attestation (admin password)
//! - `POST /v1/ads/changes/key-enroll/attest/finish` — finish candidate attestation (does NOT activate key)
//! - `POST /v1/ads/changes/nonces`            — issue single-use 32-byte nonce bound to a proposal hash (admin password)
//! - `POST /v1/ads/changes`                   — propose a key/policy/config governance change (Proof #1)
//! - `POST /v1/ads/changes/{change_id}/confirm` — co-sign or confirm after 24h wait (Proof #2)
//! - `POST /v1/ads/changes/{change_id}/cancel`  — cancel pending change (enrolled hardware key or admin password)
//! - `GET  /v1/ads/outside-changes`           — outside-change watch status, findings, and outside-copy notice (admin password)
//! - `POST /v1/ads/outside-changes/check`     — trigger an immediate read-only outside-change check (admin password)

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{Extensions, HeaderMap, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use icy_canon::parse_strict_unique_json;
use icy_guard::StageStatus;
use icy_store_sqlite::ads_changes::GovernanceChangeStatus;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::ads::changes::{
    AttestKeyCandidateFinishBody, AttestKeyCandidateStartBody, CancelChangeBody, ConfirmChangeBody,
    ConfirmedGovernanceOutcome, IssueChangeNonceBody, ProposeChangeBody,
    validate_ads_tcp_request_host,
};
use crate::ads::control::{ReloadPolicyControlRequest, UnfreezeControlRequest};
use crate::ads::passkey::{EnrolmentFinishRequest, RevokeKeyRequest, approval_page_response};
use crate::ads::service::{
    AdsApiError, AdsService, ApproveStageBody, EnrollKeyStartBody, IssueNonceBody, RejectStageBody,
    StageApprovalExecution,
};
use crate::gateway::Gateway;
use crate::ingress::AgentAuthenticator;
use crate::server::{
    enforce_admin_auth_parts, enforce_local_peer_ext, extract_unix_peer_ext, is_admin_bearer_valid,
};

#[derive(Clone)]
struct AdsRouteState {
    gateway: Arc<Gateway>,
    admin_bearer_token: Option<String>,
    agents: AgentAuthenticator,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListStagesQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListChangesQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutsideChangesQuery {
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

/// Enforces Item H on `/ads` and all `/v1/ads/*` routes: any TCP request (`ConnectInfo<SocketAddr>`)
/// must present a single `Host` header equal to `localhost:<port>`, `127.0.0.1:<port>`, or
/// `[::1]:<port>` matching the listener's bound port. Unix domain socket requests are unaffected.
async fn ads_tcp_host_guard_middleware(
    State(state): State<AdsRouteState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if req.extensions().get::<ConnectInfo<SocketAddr>>().is_some()
        && let Some(ads) = state.gateway.ads_service()
        && let Err(err) =
            validate_ads_tcp_request_host(req.headers(), req.uri(), ads.bound_tcp_port())
    {
        tracing::warn!(error = %err, "rejected Amazon Ads TCP request with forbidden Host header");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error_code": "ICY_ADS_FORBIDDEN_HOST",
                "error": err.to_string(),
            })),
        )
            .into_response();
    }
    next.run(req).await
}
/// Builds the Axum router slice for `/ads` and `/v1/ads/*`, merged into [`crate::server::build_router`].
///
/// Inherits the outer router's `origin_guard_middleware`, `RequestBodyLimitLayer`, `TimeoutLayer`,
/// and `TraceLayer`. Every route enforces strict TCP `Host` validation (bound port) and
/// loopback/UDS peer restriction, returning `404 Not Found` when `[amazon_ads]` is disabled.
pub(crate) fn ads_router(
    gateway: Arc<Gateway>,
    admin_bearer_token: Option<String>,
    agents: AgentAuthenticator,
) -> Router {
    let state = AdsRouteState {
        gateway,
        admin_bearer_token,
        agents,
    };

    Router::new()
        .route("/ads", get(handle_ads_page))
        .route("/v1/ads/stages", get(handle_list_stages))
        .route("/v1/ads/stages/{stage_id}", get(handle_get_stage))
        .route(
            "/v1/ads/stages/{stage_id}/status",
            get(handle_agent_stage_status),
        )
        .route(
            "/v1/ads/stages/{stage_id}/approve",
            post(handle_approve_stage),
        )
        .route(
            "/v1/ads/stages/{stage_id}/reject",
            post(handle_reject_stage),
        )
        .route("/v1/ads/nonces", post(handle_issue_nonce))
        .route("/v1/ads/keys", get(handle_list_keys))
        .route("/v1/ads/keys/enroll/start", post(handle_enroll_key_start))
        .route("/v1/ads/keys/enroll/finish", post(handle_enroll_key_finish))
        .route("/v1/ads/keys/revoke", post(handle_revoke_key))
        .route("/v1/ads/control/freeze", post(handle_control_freeze))
        .route("/v1/ads/control/unfreeze", post(handle_control_unfreeze))
        .route(
            "/v1/ads/control/policies/reload",
            post(handle_control_policy_reload),
        )
        .route(
            "/v1/ads/changes",
            get(handle_list_changes).post(handle_propose_change),
        )
        .route("/v1/ads/changes/{change_id}", get(handle_get_change))
        .route(
            "/v1/ads/changes/key-enroll/attest/start",
            post(handle_attest_key_candidate_start),
        )
        .route(
            "/v1/ads/changes/key-enroll/attest/finish",
            post(handle_attest_key_candidate_finish),
        )
        .route("/v1/ads/changes/nonces", post(handle_issue_change_nonce))
        .route(
            "/v1/ads/changes/{change_id}/confirm",
            post(handle_confirm_change),
        )
        .route(
            "/v1/ads/changes/{change_id}/cancel",
            post(handle_cancel_change),
        )
        .route("/v1/ads/outside-changes", get(handle_outside_changes))
        .route(
            "/v1/ads/outside-changes/check",
            post(handle_trigger_outside_check),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ads_tcp_host_guard_middleware,
        ))
        .with_state(state)
}

fn require_ads_service(state: &AdsRouteState) -> Result<&Arc<AdsService>, Response> {
    state.gateway.ads_service().ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "amazon_ads guard is not enabled" })),
        )
            .into_response()
    })
}

fn parse_strict_json_body<T: DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    let raw = std::str::from_utf8(body).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error_code": "ICY_ADS_INVALID_UTF8",
                "error": format!("invalid UTF-8 request body: {err}"),
            })),
        )
            .into_response()
    })?;
    let val = parse_strict_unique_json(raw).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error_code": "ICY_ADS_INVALID_JSON",
                "error": format!("invalid JSON request body: {err}"),
            })),
        )
            .into_response()
    })?;
    serde_json::from_value(val).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error_code": "ICY_ADS_INVALID_REQUEST",
                "error": format!("invalid request payload: {err}"),
            })),
        )
            .into_response()
    })
}

fn api_error_response(err: AdsApiError) -> Response {
    let mut body = json!({
        "error_code": err.error_code,
        "error": err.message,
    });
    if !err.reason_ids.is_empty() {
        body["reason_ids"] = json!(err.reason_ids);
    }
    (err.status, Json(body)).into_response()
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
}

async fn handle_ads_page(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(_) => {
            return (StatusCode::NOT_FOUND, "amazon_ads guard is not enabled").into_response();
        }
    };
    let host_header = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let resp = approval_page_response(host_header, "/ads");
    if resp.status() != StatusCode::OK || ads.outside_copy_configured() {
        return resp;
    }

    // Surface the missing outside-copy warning directly in the rendered HTML when [receipts] is off.
    let (mut parts, body) = resp.into_parts();
    match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(bytes) => {
            let html = String::from_utf8_lossy(&bytes).replace(
                "id=\"outside-copy-warning\" class=\"warn hidden\"",
                "id=\"outside-copy-warning\" class=\"warn\"",
            );
            parts.headers.remove(header::CONTENT_LENGTH);
            Response::from_parts(parts, axum::body::Body::from(html))
        }
        Err(_) => Response::from_parts(parts, axum::body::Body::empty()),
    }
}

async fn handle_list_stages(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<ListStagesQuery>,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };

    let status = match query.status.as_deref() {
        None => None,
        Some(raw) => match StageStatus::from_str_strict(&raw.to_ascii_uppercase()) {
            Some(s) => Some(s),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error_code": "ICY_ADS_INVALID_STATUS",
                        "error": format!("unknown stage status '{raw}'"),
                    })),
                )
                    .into_response();
            }
        },
    };

    match ads.list_stages(status, query.profile_id, query.limit).await {
        Ok(stages) => (StatusCode::OK, Json(json!({ "stages": stages }))).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_get_stage(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    AxumPath(stage_id): AxumPath<String>,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    match ads.get_stage_detail(&stage_id).await {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_agent_stage_status(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    AxumPath(stage_id): AxumPath<String>,
) -> Response {
    let agent = match state
        .agents
        .authenticate_async(
            &headers,
            extract_unix_peer_ext(&extensions),
            "default-agent",
        )
        .await
    {
        Ok(agent) => agent,
        Err(auth_err) => return auth_err.into_http_response(),
    };
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    match ads
        .get_stage_status_for_agent(&agent.agent_id, &stage_id)
        .await
    {
        Ok(Some(view)) => (StatusCode::OK, Json(view)).into_response(),
        // Identical 404 for unknown IDs and other agents' IDs so IDs cannot be probed.
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "no such staged action" })),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to query agent stage status");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "staged action status unavailable" })),
            )
                .into_response()
        }
    }
}

async fn handle_approve_stage(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    AxumPath(stage_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: ApproveStageBody = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };

    match ads.approve_stage(&stage_id, req).await {
        Ok(StageApprovalExecution::Succeeded(receipt)) => {
            (StatusCode::OK, Json(receipt)).into_response()
        }
        Ok(StageApprovalExecution::Refused { summary, receipt }) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "error_code": "ICY_ADS_UPSTREAM_REFUSED",
                "error": summary,
                "outcome": "failed",
                "receipt": receipt,
            })),
        )
            .into_response(),
        Ok(StageApprovalExecution::Unknown { summary, receipt }) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({
                "error_code": "ICY_ADS_UPSTREAM_UNKNOWN",
                "error": summary,
                "outcome": "unknown",
                "receipt": receipt,
            })),
        )
            .into_response(),
        Ok(StageApprovalExecution::NotSent { summary }) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "error_code": "ICY_ADS_UPSTREAM_NOT_SENT",
                "error": summary,
                "outcome": "not_sent",
            })),
        )
            .into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_reject_stage(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    AxumPath(stage_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };

    let req: RejectStageBody = if body.iter().all(u8::is_ascii_whitespace) {
        RejectStageBody::default()
    } else {
        match parse_strict_json_body(&body) {
            Ok(req) => req,
            Err(resp) => return resp,
        }
    };

    let admin_authenticated = is_admin_bearer_valid(state.admin_bearer_token.as_deref(), &headers);

    match ads.reject_stage(&stage_id, req, admin_authenticated).await {
        Ok(reason) => (
            StatusCode::OK,
            Json(json!({
                "stage_id": stage_id,
                "status": "REJECTED",
                "reason": reason,
            })),
        )
            .into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_issue_nonce(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: IssueNonceBody = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };

    match ads.issue_nonce(req).await {
        Ok(issued) => (StatusCode::OK, Json(issued)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_list_keys(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    match ads.list_enrolled_keys().await {
        Ok(keys) => (StatusCode::OK, Json(json!({ "keys": keys }))).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_enroll_key_start(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: EnrollKeyStartBody = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    let bearer = extract_bearer_token(&headers);
    match ads.start_key_enrolment(req, bearer).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_enroll_key_finish(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: EnrolmentFinishRequest = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match ads.finish_key_enrolment(req).await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_revoke_key(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: RevokeKeyRequest = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match ads.revoke_key(req).await {
        Ok((credential_id_b64url, revoked_by)) => (
            StatusCode::OK,
            Json(json!({
                "revoked": true,
                "credential_id_b64url": credential_id_b64url,
                "revoked_by": revoked_by,
            })),
        )
            .into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_control_freeze(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
) -> Response {
    // Freezing never needs a hardware key or password, only a loopback peer.
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    match ads
        .freeze_ads("local:control_api", chrono::Utc::now())
        .await
    {
        Ok(runtime_state) => (StatusCode::OK, Json(runtime_state)).into_response(),
        Err(err) => (
            err.status_code(),
            Json(json!({
                "error_code": "ICY_ADS_FREEZE_ERROR",
                "error": err.to_string(),
            })),
        )
            .into_response(),
    }
}

async fn handle_control_unfreeze(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: UnfreezeControlRequest = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match ads.unfreeze_ads(&req).await {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_control_policy_reload(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: ReloadPolicyControlRequest = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match ads.reload_policy(&req).await {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_list_changes(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<ListChangesQuery>,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let status = match query.status.as_deref() {
        None => None,
        Some(raw) => match GovernanceChangeStatus::from_str_strict(&raw.to_ascii_uppercase()) {
            Some(s) => Some(s),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error_code": "ICY_ADS_INVALID_STATUS",
                        "error": format!("unknown governance change status '{raw}'"),
                    })),
                )
                    .into_response();
            }
        },
    };
    match ads.governance_overview(status, query.limit).await {
        Ok(overview) => (StatusCode::OK, Json(overview)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_get_change(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    AxumPath(change_id): AxumPath<String>,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    match ads.get_governance_change(&change_id).await {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_attest_key_candidate_start(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: AttestKeyCandidateStartBody = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    let bearer = extract_bearer_token(&headers);
    match ads
        .attest_key_candidate_start(&req.approver_id, bearer)
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_attest_key_candidate_finish(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: AttestKeyCandidateFinishBody = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match ads.attest_key_candidate_finish(req).await {
        Ok(candidate) => (StatusCode::OK, Json(candidate)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_issue_change_nonce(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: IssueChangeNonceBody = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match ads.issue_change_nonce(&req).await {
        Ok(issued) => (StatusCode::OK, Json(issued)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_propose_change(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: ProposeChangeBody = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match ads.propose_governance_change(req).await {
        Ok(view) => (StatusCode::CREATED, Json(view)).into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_confirm_change(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    AxumPath(change_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: ConfirmChangeBody = match parse_strict_json_body(&body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match ads.confirm_governance_change(&change_id, req).await {
        Ok(ConfirmedGovernanceOutcome::KeyEnrolled {
            change,
            credential_id_b64url,
            approver_id,
        }) => (
            StatusCode::OK,
            Json(json!({
                "applied": true,
                "change": change,
                "enrolled_credential_id_b64url": credential_id_b64url,
                "enrolled_approver_id": approver_id,
            })),
        )
            .into_response(),
        Ok(ConfirmedGovernanceOutcome::KeyRevoked {
            change,
            credential_id_b64url,
        }) => (
            StatusCode::OK,
            Json(json!({
                "applied": true,
                "change": change,
                "revoked_credential_id_b64url": credential_id_b64url,
            })),
        )
            .into_response(),
        Ok(ConfirmedGovernanceOutcome::PolicyReloaded { change, bundle }) => (
            StatusCode::OK,
            Json(json!({
                "applied": true,
                "change": change,
                "bundle_metadata": bundle.metadata,
            })),
        )
            .into_response(),
        Ok(ConfirmedGovernanceOutcome::ConfigAccepted {
            change,
            accepted_at_utc,
            accepted_by,
        }) => (
            StatusCode::OK,
            Json(json!({
                "applied": true,
                "change": change,
                "accepted_at_utc": accepted_at_utc,
                "accepted_by": accepted_by,
            })),
        )
            .into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_cancel_change(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    AxumPath(change_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = enforce_local_peer_ext(&extensions) {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let req: CancelChangeBody = if body.iter().all(u8::is_ascii_whitespace) {
        CancelChangeBody::default()
    } else {
        match parse_strict_json_body(&body) {
            Ok(req) => req,
            Err(resp) => return resp,
        }
    };
    let admin_authenticated = is_admin_bearer_valid(state.admin_bearer_token.as_deref(), &headers);
    match ads
        .cancel_governance_change(&change_id, req, admin_authenticated)
        .await
    {
        Ok(cancelled_by) => (
            StatusCode::OK,
            Json(json!({
                "change_id": change_id,
                "status": "CANCELLED",
                "cancelled_by": cancelled_by,
            })),
        )
            .into_response(),
        Err(err) => api_error_response(err),
    }
}

async fn handle_outside_changes(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<OutsideChangesQuery>,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    match ads
        .outside_changes_report(query.account.as_deref(), query.limit)
        .await
    {
        Ok(mut report) => {
            if let Some(profile) = query.profile_id.as_deref() {
                report.accounts.retain(|a| a.profile_id == profile);
                report.findings.retain(|f| f.profile_id == profile);
            }
            (StatusCode::OK, Json(report)).into_response()
        }
        Err(err) => api_error_response(err),
    }
}

async fn handle_trigger_outside_check(
    State(state): State<AdsRouteState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) =
        enforce_admin_auth_parts(state.admin_bearer_token.as_deref(), &extensions, &headers)
    {
        return resp;
    }
    let ads = match require_ads_service(&state) {
        Ok(ads) => ads,
        Err(resp) => return resp,
    };
    let _ = ads.run_outside_check_now().await;
    match ads.outside_changes_report(None, None).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => api_error_response(err),
    }
}
