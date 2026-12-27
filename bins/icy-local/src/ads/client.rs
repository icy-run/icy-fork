//! Amazon Ads MCP HTTP client for live campaign/target reads and classified guarded writes.
//!
//! Security invariants:
//! - Every outbound request targets the exact HTTP upstream configured for the account under
//!   `[amazon_ads.accounts.<sealed_handle_id>]`, with host-pinned auth headers and redirects disabled.
//! - Live budget and bid reads parse monetary values strictly via `rust_decimal` into exact
//!   integer cents (never `f64` arithmetic), failing closed on zero, negative, >2 decimals,
//!   `> 2^53`, `marketplaceSettings`, batches, missing/mismatched IDs, or unexpected fields.
//! - All Amazon Ads MCP response parsing lives in one submodule (`response_parser`) so schema
//!   assumptions (untested against live Amazon endpoints) are isolated and fail closed.
//! - Guarded writes classify every transport/HTTP/JSON-RPC/MCP/per-item outcome into
//!   `Succeeded`, `NotSent`, `Refused`, or `Unknown`, capture exact raw body SHA-256 and
//!   optional `http_status` / `amazon_request_id`, never echo raw Amazon bodies or tokens into
//!   errors or logs, and never resend on timeout or broken reply (only a single retry after
//!   HTTP 401 token refresh).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{SecondsFormat, Utc};
use icy_canon::UrlGuard;
use icy_config::{AmazonAdsAccountConfig, AmazonAdsConfig, IcyConfig, UpstreamTransport};
use icy_guard::{
    ALLOWED_READ_TOOLS, AdsAction, AdsToolClass, AmazonAdsClient, GuardError, LiveCampaignBudget,
    LiveTargetBid, UpstreamWriteOutcome, UpstreamWriteResult, classify_ads_tool, sha256_hex,
};
use serde_json::{Value, json};

use crate::ads::token::LwaTokenManager;
use crate::upstream::{HttpUpstreamClient, RawHttpMcpError, RawHttpMcpResponse, UpstreamManager};

/// Default Amazon Ads MCP tool name used for live campaign budget reads.
pub const DEFAULT_QUERY_CAMPAIGN_TOOL: &str = "campaign_management-query_campaign";

/// Unprefixed fallback tool name accepted if discovered via `tools/list`.
pub const UNPREFIXED_QUERY_CAMPAIGN_TOOL: &str = "query_campaign";

/// Default Amazon Ads MCP tool name used for live target bid reads.
pub const DEFAULT_QUERY_TARGET_TOOL: &str = "campaign_management-query_target";

/// Unprefixed fallback tool name accepted if discovered via `tools/list`.
pub const UNPREFIXED_QUERY_TARGET_TOOL: &str = "query_target";

/// Default Amazon Ads MCP tool name used for live ad-group reads (resolving ad-group-level targets).
pub const DEFAULT_QUERY_AD_GROUP_TOOL: &str = "campaign_management-query_ad_group";

/// Unprefixed fallback tool name for ad-group reads accepted if discovered via `tools/list`.
pub const UNPREFIXED_QUERY_AD_GROUP_TOOL: &str = "query_ad_group";

/// Default `adProductFilter` sequence queried for live campaign/target reads (one product per call).
pub const DEFAULT_AD_PRODUCTS: &[&str] = &[
    "SPONSORED_PRODUCTS",
    "SPONSORED_BRANDS",
    "SPONSORED_DISPLAY",
];

enum AccountTransport {
    /// Shares the initialized `UpstreamManager` (with active `Mcp-Session-Id` and pinned tools).
    SharedManager(Arc<UpstreamManager>),
    /// Standalone per-account redirect-disabled `HttpUpstreamClient`s keyed by `sealed_handle_id`.
    Standalone(BTreeMap<String, HttpUpstreamClient>),
}

/// HTTP implementation of [`AmazonAdsClient`] for live pre-flight reads and classified writes.
pub struct HttpAmazonAdsClient {
    accounts: BTreeMap<String, AmazonAdsAccountConfig>,
    transport: AccountTransport,
    ad_products: Vec<String>,
    query_campaign_tool: Option<String>,
    query_target_tool: Option<String>,
    query_ad_group_tool: Option<String>,
}

impl fmt::Debug for HttpAmazonAdsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let handles: Vec<&str> = self.accounts.keys().map(String::as_str).collect();
        f.debug_struct("HttpAmazonAdsClient")
            .field("accounts", &handles)
            .field("ad_products", &self.ad_products)
            .finish()
    }
}

impl HttpAmazonAdsClient {
    /// Constructs an [`HttpAmazonAdsClient`] backed by an already-connected [`UpstreamManager`],
    /// reusing its host-pinned auth headers, `Mcp-Session-Id`, and discovered query tool names.
    pub fn from_upstream_manager(
        ads_config: &AmazonAdsConfig,
        upstreams: Arc<UpstreamManager>,
    ) -> Result<Self, GuardError> {
        if ads_config.accounts.is_empty() {
            return Err(GuardError::Config(
                "amazon_ads.accounts must define at least one account".to_owned(),
            ));
        }
        Ok(Self {
            accounts: ads_config.accounts.clone(),
            transport: AccountTransport::SharedManager(upstreams),
            ad_products: DEFAULT_AD_PRODUCTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            query_campaign_tool: None,
            query_target_tool: None,
            query_ad_group_tool: None,
        })
    }

    /// Constructs a standalone [`HttpAmazonAdsClient`] directly from `config` and a
    /// [`LwaTokenManager`] without requiring a SQLite store or startup `tools/list`.
    pub fn from_config(
        config: &IcyConfig,
        token_manager: Arc<LwaTokenManager>,
        url_guard: Arc<UrlGuard>,
        timeout: Duration,
    ) -> Result<Self, GuardError> {
        let Some(ads_config) = &config.amazon_ads else {
            return Err(GuardError::Config(
                "[amazon_ads] is not configured".to_owned(),
            ));
        };
        if timeout.is_zero() {
            return Err(GuardError::Config(
                "Amazon Ads HTTP timeout must be non-zero".to_owned(),
            ));
        }

        let mut clients = BTreeMap::new();
        for (handle_id, account_cfg) in &ads_config.accounts {
            let upstream_cfg = config.upstreams.get(&account_cfg.upstream).ok_or_else(|| {
                GuardError::Config(format!(
                    "amazon_ads account '{handle_id}' references unknown upstream '{}'",
                    account_cfg.upstream
                ))
            })?;
            if upstream_cfg.transport != UpstreamTransport::Http {
                return Err(GuardError::Config(format!(
                    "amazon_ads upstream '{}' must use http transport",
                    account_cfg.upstream
                )));
            }
            let url = upstream_cfg.url.as_deref().ok_or_else(|| {
                GuardError::Config(format!(
                    "amazon_ads upstream '{}' is missing url",
                    account_cfg.upstream
                ))
            })?;

            let provider = token_manager
                .header_provider_for_account(handle_id, url)
                .map_err(GuardError::from)?;
            let http_client = HttpUpstreamClient::new_uninitialized(
                &account_cfg.upstream,
                url,
                &url_guard,
                timeout,
                Some(provider),
            )
            .map_err(|err| GuardError::Config(err.to_string()))?;
            clients.insert(handle_id.clone(), http_client);
        }

        Ok(Self {
            accounts: ads_config.accounts.clone(),
            transport: AccountTransport::Standalone(clients),
            ad_products: DEFAULT_AD_PRODUCTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            query_campaign_tool: None,
            query_target_tool: None,
            query_ad_group_tool: None,
        })
    }

    /// Overrides the ordered list of `adProductFilter` values tried during `query_campaign` and
    /// `query_target` live reads (one product sent per request).
    pub fn with_ad_products(mut self, ad_products: Vec<String>) -> Result<Self, GuardError> {
        if ad_products.is_empty()
            || ad_products
                .iter()
                .any(|p| p.trim().is_empty() || p.chars().any(char::is_control))
        {
            return Err(GuardError::Config(
                "ad_products must be a non-empty list of valid product identifiers".to_owned(),
            ));
        }
        self.ad_products = ad_products;
        Ok(self)
    }

    /// Explicitly sets the MCP tool names used for `query_campaign` and `query_target` reads.
    /// Both names must appear in [`ALLOWED_READ_TOOLS`].
    pub fn with_query_tool_names(
        mut self,
        campaign_tool: impl Into<String>,
        target_tool: impl Into<String>,
    ) -> Result<Self, GuardError> {
        let campaign_tool = campaign_tool.into();
        let target_tool = target_tool.into();
        if !ALLOWED_READ_TOOLS.contains(&campaign_tool.as_str())
            || !ALLOWED_READ_TOOLS.contains(&target_tool.as_str())
        {
            return Err(GuardError::Config(
                "query tool names must be in ALLOWED_READ_TOOLS".to_owned(),
            ));
        }
        self.query_campaign_tool = Some(campaign_tool);
        self.query_target_tool = Some(target_tool);
        Ok(self)
    }

    /// Explicitly sets the MCP tool name used for `query_ad_group` reads.
    /// Must appear in [`ALLOWED_READ_TOOLS`].
    pub fn with_query_ad_group_tool_name(
        mut self,
        ad_group_tool: impl Into<String>,
    ) -> Result<Self, GuardError> {
        let ad_group_tool = ad_group_tool.into();
        if !ALLOWED_READ_TOOLS.contains(&ad_group_tool.as_str()) {
            return Err(GuardError::Config(
                "query_ad_group tool name must be in ALLOWED_READ_TOOLS".to_owned(),
            ));
        }
        self.query_ad_group_tool = Some(ad_group_tool);
        Ok(self)
    }

    fn ordered_ad_products<'a>(&'a self, preferred: Option<&'a str>) -> Vec<&'a str> {
        let mut out = Vec::with_capacity(self.ad_products.len());
        if let Some(pref) = preferred {
            out.push(pref);
        }
        for p in &self.ad_products {
            if Some(p.as_str()) != preferred {
                out.push(p.as_str());
            }
        }
        out
    }

    async fn resolve_ad_group_campaign_id(
        &self,
        sealed_handle_id: &str,
        upstream: &str,
        header_profile_id: &str,
        advertiser_account_id: &str,
        ad_group_id: &str,
        preferred_ad_product: Option<&str>,
    ) -> Result<(String, String), GuardError> {
        let tool_name = self.resolve_query_tool_name(
            upstream,
            self.query_ad_group_tool.as_deref(),
            DEFAULT_QUERY_AD_GROUP_TOOL,
            UNPREFIXED_QUERY_AD_GROUP_TOOL,
        );

        for ad_product in self.ordered_ad_products(preferred_ad_product) {
            let args = json!({
                "body": {
                    "accessRequestedAccount": {
                        "advertiserAccountId": advertiser_account_id,
                    },
                    "adProductFilter": {
                        "include": [ad_product],
                    },
                    "adGroupIdFilter": {
                        "include": [ad_group_id],
                    },
                    "maxResults": 2,
                }
            });

            let raw = self
                .call_raw(sealed_handle_id, upstream, &tool_name, args)
                .await
                .map_err(|err| map_read_transport_error(sealed_handle_id, "query_ad_group", err))?;

            let payload_obj =
                response_parser::extract_read_payload(sealed_handle_id, "query_ad_group", &raw)?;

            if let Some(ad_group) = response_parser::parse_query_ad_group_payload(
                &payload_obj,
                ad_group_id,
                header_profile_id,
            )? {
                return Ok((ad_group.campaign_id, ad_group.profile_id));
            }
        }

        Err(GuardError::Upstream(format!(
            "ad group '{ad_group_id}' not found for account '{sealed_handle_id}'"
        )))
    }

    async fn fetch_campaign_bid_settings(
        &self,
        sealed_handle_id: &str,
        upstream: &str,
        header_profile_id: &str,
        advertiser_account_id: &str,
        campaign_id: &str,
        preferred_ad_product: Option<&str>,
    ) -> Result<(icy_guard::CampaignBidSettings, String), GuardError> {
        let tool_name = self.resolve_query_tool_name(
            upstream,
            self.query_campaign_tool.as_deref(),
            DEFAULT_QUERY_CAMPAIGN_TOOL,
            UNPREFIXED_QUERY_CAMPAIGN_TOOL,
        );

        for ad_product in self.ordered_ad_products(preferred_ad_product) {
            let args = json!({
                "body": {
                    "accessRequestedAccount": {
                        "advertiserAccountId": advertiser_account_id,
                    },
                    "adProductFilter": {
                        "include": [ad_product],
                    },
                    "campaignIdFilter": {
                        "include": [campaign_id],
                    },
                    "maxResults": 2,
                }
            });

            let raw = self
                .call_raw(sealed_handle_id, upstream, &tool_name, args)
                .await
                .map_err(|err| map_read_transport_error(sealed_handle_id, "query_campaign", err))?;

            let payload_obj =
                response_parser::extract_read_payload(sealed_handle_id, "query_campaign", &raw)?;

            if let Some(found) = response_parser::parse_query_campaign_bid_settings_payload(
                &payload_obj,
                campaign_id,
                header_profile_id,
            )? {
                return Ok(found);
            }
        }

        Err(GuardError::Upstream(format!(
            "parent campaign '{campaign_id}' not found while reading bidSettings for account '{sealed_handle_id}'"
        )))
    }

    fn resolve_account(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
    ) -> Result<&AmazonAdsAccountConfig, GuardError> {
        let account = self.accounts.get(sealed_handle_id).ok_or_else(|| {
            GuardError::Config(format!(
                "unknown amazon_ads account handle '{sealed_handle_id}'"
            ))
        })?;
        if header_profile_id.trim().is_empty() || header_profile_id != account.profile_id {
            return Err(GuardError::Config(format!(
                "header_profile_id missing or does not match configured profile for account '{sealed_handle_id}'"
            )));
        }
        Ok(account)
    }

    fn resolve_query_tool_name(
        &self,
        upstream: &str,
        explicit: Option<&str>,
        prefixed_default: &'static str,
        unprefixed_fallback: &'static str,
    ) -> String {
        if let Some(name) = explicit {
            return name.to_owned();
        }
        if let AccountTransport::SharedManager(mgr) = &self.transport {
            let prefixed_key = format!("{upstream}__{prefixed_default}");
            if mgr.get_tool(&prefixed_key).is_some() {
                return prefixed_default.to_owned();
            }
            let unprefixed_key = format!("{upstream}__{unprefixed_fallback}");
            if mgr.get_tool(&unprefixed_key).is_some() {
                return unprefixed_fallback.to_owned();
            }
        }
        prefixed_default.to_owned()
    }

    async fn call_raw(
        &self,
        sealed_handle_id: &str,
        upstream_name: &str,
        tool_name: &str,
        args: Value,
    ) -> Result<RawHttpMcpResponse, RawHttpMcpError> {
        match &self.transport {
            AccountTransport::SharedManager(mgr) => {
                mgr.call_http_tool_raw(upstream_name, tool_name, args).await
            }
            AccountTransport::Standalone(clients) => {
                let Some(client) = clients.get(sealed_handle_id) else {
                    return Err(RawHttpMcpError::NotSent {
                        summary: format!("unknown amazon_ads account handle '{sealed_handle_id}'"),
                    });
                };
                let params = json!({
                    "name": tool_name,
                    "arguments": args,
                });
                client.send_jsonrpc_raw("tools/call", params).await
            }
        }
    }
}

#[async_trait]
impl AmazonAdsClient for HttpAmazonAdsClient {
    async fn get_campaign_budget(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
        advertiser_account_id: &str,
        campaign_id: &str,
    ) -> Result<LiveCampaignBudget, GuardError> {
        let account = self.resolve_account(sealed_handle_id, header_profile_id)?;
        validate_identifier("advertiser_account_id", advertiser_account_id)?;
        validate_identifier("campaign_id", campaign_id)?;
        if advertiser_account_id != account.advertiser_account_id {
            return Err(GuardError::Config(format!(
                "advertiser_account_id does not match account '{sealed_handle_id}'"
            )));
        }

        let tool_name = self.resolve_query_tool_name(
            &account.upstream,
            self.query_campaign_tool.as_deref(),
            DEFAULT_QUERY_CAMPAIGN_TOOL,
            UNPREFIXED_QUERY_CAMPAIGN_TOOL,
        );

        for ad_product in &self.ad_products {
            let args = json!({
                "body": {
                    "accessRequestedAccount": {
                        "advertiserAccountId": advertiser_account_id,
                    },
                    "adProductFilter": {
                        "include": [ad_product],
                    },
                    "campaignIdFilter": {
                        "include": [campaign_id],
                    },
                    "maxResults": 2,
                }
            });

            let raw = self
                .call_raw(sealed_handle_id, &account.upstream, &tool_name, args)
                .await
                .map_err(|err| map_read_transport_error(sealed_handle_id, "query_campaign", err))?;

            let payload_obj =
                response_parser::extract_read_payload(sealed_handle_id, "query_campaign", &raw)?;

            if let Some(budget) = response_parser::parse_query_campaign_payload(
                &payload_obj,
                campaign_id,
                header_profile_id,
            )? {
                return Ok(budget);
            }
        }

        Err(GuardError::Upstream(format!(
            "campaign '{campaign_id}' not found for account '{sealed_handle_id}'"
        )))
    }

    async fn get_target_bid(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
        advertiser_account_id: &str,
        target_id: &str,
    ) -> Result<LiveTargetBid, GuardError> {
        let account = self.resolve_account(sealed_handle_id, header_profile_id)?;
        validate_identifier("advertiser_account_id", advertiser_account_id)?;
        validate_identifier("target_id", target_id)?;
        if advertiser_account_id != account.advertiser_account_id {
            return Err(GuardError::Config(format!(
                "advertiser_account_id does not match account '{sealed_handle_id}'"
            )));
        }

        let tool_name = self.resolve_query_tool_name(
            &account.upstream,
            self.query_target_tool.as_deref(),
            DEFAULT_QUERY_TARGET_TOOL,
            UNPREFIXED_QUERY_TARGET_TOOL,
        );

        let mut found_target = None;
        let mut matched_product = None;
        for ad_product in &self.ad_products {
            let args = json!({
                "body": {
                    "accessRequestedAccount": {
                        "advertiserAccountId": advertiser_account_id,
                    },
                    "adProductFilter": {
                        "include": [ad_product],
                    },
                    "targetIdFilter": {
                        "include": [target_id],
                    },
                    "maxResults": 2,
                }
            });

            let raw = self
                .call_raw(sealed_handle_id, &account.upstream, &tool_name, args)
                .await
                .map_err(|err| map_read_transport_error(sealed_handle_id, "query_target", err))?;

            let payload_obj =
                response_parser::extract_read_payload(sealed_handle_id, "query_target", &raw)?;

            if let Some(parsed) = response_parser::parse_query_target_payload(
                &payload_obj,
                target_id,
                header_profile_id,
            )? {
                found_target = Some(parsed);
                matched_product = Some(ad_product.clone());
                break;
            }
        }

        let target = found_target.ok_or_else(|| {
            GuardError::Upstream(format!(
                "target '{target_id}' not found for account '{sealed_handle_id}'"
            ))
        })?;

        let resolved_campaign_id = match (&target.campaign_id, &target.ad_group_id) {
            (Some(cid), None) => cid.clone(),
            (None, Some(ag_id)) => {
                let (ag_campaign_id, ag_profile_id) = self
                    .resolve_ad_group_campaign_id(
                        sealed_handle_id,
                        &account.upstream,
                        header_profile_id,
                        advertiser_account_id,
                        ag_id,
                        matched_product.as_deref(),
                    )
                    .await?;
                if ag_profile_id != target.profile_id {
                    return Err(GuardError::Upstream(
                        "parent ad group profileId disagrees with target profileId".to_owned(),
                    ));
                }
                ag_campaign_id
            }
            (Some(cid), Some(ag_id)) => {
                let (ag_campaign_id, ag_profile_id) = self
                    .resolve_ad_group_campaign_id(
                        sealed_handle_id,
                        &account.upstream,
                        header_profile_id,
                        advertiser_account_id,
                        ag_id,
                        matched_product.as_deref(),
                    )
                    .await?;
                if ag_campaign_id != *cid {
                    return Err(GuardError::Upstream(
                        "target campaignId disagrees with parent ad group campaignId".to_owned(),
                    ));
                }
                if ag_profile_id != target.profile_id {
                    return Err(GuardError::Upstream(
                        "parent ad group profileId disagrees with target profileId".to_owned(),
                    ));
                }
                cid.clone()
            }
            (None, None) => {
                return Err(GuardError::Upstream(
                    "query_target entry missing both campaignId and adGroupId".to_owned(),
                ));
            }
        };

        let (bid_settings, campaign_profile_id) = self
            .fetch_campaign_bid_settings(
                sealed_handle_id,
                &account.upstream,
                header_profile_id,
                advertiser_account_id,
                &resolved_campaign_id,
                matched_product.as_deref(),
            )
            .await?;
        if campaign_profile_id != target.profile_id {
            return Err(GuardError::Upstream(
                "parent campaign profileId disagrees with target profileId".to_owned(),
            ));
        }

        // Validate live bid with campaign bid settings fail-closed before returning.
        let _ =
            icy_guard::compute_highest_possible_bid_cents(target.current_bid_cents, &bid_settings)?;

        Ok(LiveTargetBid {
            target_id: target.target_id,
            campaign_id: resolved_campaign_id,
            ad_group_id: target.ad_group_id,
            profile_id: target.profile_id,
            current_bid_cents: target.current_bid_cents,
            bid_settings: Some(bid_settings),
        })
    }

    async fn invoke_mcp_write(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
        tool_name: &str,
        args: &Value,
    ) -> Result<UpstreamWriteResult, GuardError> {
        let account = self.resolve_account(sealed_handle_id, header_profile_id)?;

        let action = match classify_ads_tool(tool_name) {
            AdsToolClass::GuardedWrite(AdsAction::UpdateCampaignBudget) => {
                AdsAction::UpdateCampaignBudget
            }
            AdsToolClass::GuardedWrite(AdsAction::UpdateTargetBid) => AdsAction::UpdateTargetBid,
            AdsToolClass::GuardedWrite(AdsAction::DeleteCampaign) => {
                return Err(GuardError::ToolDenied(
                    "campaign deletion is unconditionally forbidden".to_owned(),
                ));
            }
            AdsToolClass::AllowedRead | AdsToolClass::Denied => {
                return Err(GuardError::ToolDenied(format!(
                    "tool '{tool_name}' is not a permitted Amazon Ads write tool"
                )));
            }
        };

        // Defense-in-depth: confirm the outbound body still binds the configured advertiserAccountId
        // and uses only the supported accessRequestedAccount shape.
        let body_account = args
            .as_object()
            .and_then(|root| root.get("body"))
            .and_then(Value::as_object)
            .and_then(|body| body.get("accessRequestedAccount"))
            .and_then(Value::as_object);
        let valid_account = body_account.is_some_and(|acc| {
            acc.len() == 1
                && acc.get("advertiserAccountId").and_then(Value::as_str)
                    == Some(account.advertiser_account_id.as_str())
        });
        if !valid_account {
            return Err(GuardError::Config(format!(
                "write arguments missing or mismatched advertiserAccountId for account '{sealed_handle_id}'"
            )));
        }

        let raw_result = self
            .call_raw(sealed_handle_id, &account.upstream, tool_name, args.clone())
            .await;
        let executed_at_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        let result = match raw_result {
            Err(RawHttpMcpError::NotSent { summary }) => UpstreamWriteResult {
                executed_at_utc,
                outcome: UpstreamWriteOutcome::NotSent,
                http_status: None,
                amazon_request_id: None,
                response_sha256: sha256_hex(b""),
                summary: format!("amazon ads write not sent: {summary}"),
            },
            Err(RawHttpMcpError::RedirectBlocked { summary }) => UpstreamWriteResult {
                executed_at_utc,
                outcome: UpstreamWriteOutcome::Refused,
                http_status: None,
                amazon_request_id: None,
                response_sha256: sha256_hex(b""),
                summary: format!("amazon ads write refused: {summary}"),
            },
            Err(RawHttpMcpError::Uncertain {
                http_status,
                request_id,
                summary,
            }) => UpstreamWriteResult {
                executed_at_utc,
                outcome: UpstreamWriteOutcome::Unknown,
                http_status,
                amazon_request_id: request_id,
                response_sha256: sha256_hex(b""),
                summary: format!("amazon ads write outcome unknown: {summary}"),
            },
            Ok(raw) => {
                let response_sha256 = sha256_hex(&raw.raw_body);
                let (outcome, summary) = response_parser::classify_write_response(action, &raw);
                UpstreamWriteResult {
                    executed_at_utc,
                    outcome,
                    http_status: Some(raw.http_status),
                    amazon_request_id: raw.request_id,
                    response_sha256,
                    summary,
                }
            }
        };

        tracing::info!(
            sealed_handle_id,
            tool_name,
            outcome = ?result.outcome,
            http_status = ?result.http_status,
            amazon_request_id = ?result.amazon_request_id,
            response_sha256 = %result.response_sha256,
            "completed Amazon Ads MCP write"
        );

        Ok(result)
    }
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), GuardError> {
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(GuardError::Config(format!(
            "{field} must be non-empty without whitespace or control characters"
        )));
    }
    Ok(())
}

fn map_read_transport_error(
    sealed_handle_id: &str,
    op: &'static str,
    err: RawHttpMcpError,
) -> GuardError {
    let summary = match err {
        RawHttpMcpError::NotSent { summary }
        | RawHttpMcpError::RedirectBlocked { summary }
        | RawHttpMcpError::Uncertain { summary, .. } => summary,
    };
    GuardError::Upstream(format!(
        "Amazon Ads {op} failed for account '{sealed_handle_id}': {summary}"
    ))
}

/// Centralized, fail-closed parser for all Amazon Ads MCP read and write responses.
///
/// NOTE: Amazon Ads MCP response schemas were not fully published in the official docs;
/// this parser enforces strict structure and fails closed on any unexpected shape so future
/// adjustments remain isolated to this single module.
mod response_parser {
    use icy_canon::parse_strict_unique_json;
    use icy_guard::{
        AdsAction, AudienceBidAdjustment, BidStrategy, CampaignBidSettings, CreativeBidAdjustment,
        GuardError, LiveCampaignBudget, MAX_BID_ADJUSTMENT_PERCENT, MAX_SAFE_MONEY_CENTS,
        PlacementBidAdjustment, UpstreamWriteOutcome, sha256_hex,
    };
    use rust_decimal::Decimal;
    use rust_decimal::prelude::ToPrimitive;
    use serde::Deserialize;
    use serde_json::{Map, Value};
    use std::str::FromStr;

    use crate::upstream::{RawHttpMcpResponse, parse_sse_jsonrpc_response};

    pub(super) struct ParsedLiveTarget {
        pub(super) target_id: String,
        pub(super) campaign_id: Option<String>,
        pub(super) ad_group_id: Option<String>,
        pub(super) profile_id: String,
        pub(super) current_bid_cents: i64,
    }

    pub(super) struct ParsedLiveAdGroup {
        pub(super) campaign_id: String,
        pub(super) profile_id: String,
    }

    enum JsonRpcEnvelope {
        Result(Value),
        Error { code: Option<i64> },
    }

    enum McpToolPayload {
        IsError { uncertain: bool },
        Object(Map<String, Value>),
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryBudgetItem {
        budget_type: String,
        recurrence_time_period: String,
        budget_value: QueryBudgetValue,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryBudgetValue {
        monetary_budget_value: QueryMonetaryBudgetValue,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryMonetaryBudgetValue {
        monetary_budget: QueryMonetaryBudget,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryMonetaryBudget {
        value: Value,
        #[serde(default)]
        rule_value: Option<Value>,
        #[serde(default)]
        currency_code: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryTargetBid {
        bid: Value,
        #[serde(default)]
        currency_code: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryBidSettingsRaw {
        #[serde(default)]
        bid_strategy: Option<Value>,
        #[serde(default)]
        bid_adjustments: Option<Value>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryBidAdjustmentsRaw {
        #[serde(default)]
        placement_bid_adjustments: Option<Value>,
        #[serde(default)]
        audience_bid_adjustments: Option<Value>,
        #[serde(default)]
        creative_bid_adjustments: Option<Value>,
        #[serde(default)]
        shopper_segment_bid_adjustments: Option<Value>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryPlacementAdjRaw {
        #[serde(default)]
        placement: Option<Value>,
        #[serde(default)]
        percentage: Option<Value>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryAudienceAdjRaw {
        #[serde(default)]
        audience_id: Option<Value>,
        #[serde(default)]
        percentage: Option<Value>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct QueryCreativeAdjRaw {
        #[serde(default)]
        creative_type: Option<Value>,
        #[serde(default)]
        percentage: Option<Value>,
    }

    /// Parses and validates a live-read HTTP response, failing closed on any non-2xx status,
    /// JSON-RPC error, MCP `isError`, or malformed payload without echoing raw upstream bodies.
    pub(super) fn extract_read_payload(
        sealed_handle_id: &str,
        op: &'static str,
        raw: &RawHttpMcpResponse,
    ) -> Result<Map<String, Value>, GuardError> {
        let body_sha = sha256_hex(&raw.raw_body);
        if !(200..300).contains(&raw.http_status) {
            return Err(GuardError::Upstream(format!(
                "Amazon Ads {op} rejected for account '{sealed_handle_id}' with HTTP {} (response_sha256={body_sha})",
                raw.http_status
            )));
        }

        let envelope = parse_jsonrpc_envelope(raw).map_err(|reason| {
            GuardError::Upstream(format!(
                "Amazon Ads {op} malformed JSON-RPC reply for account '{sealed_handle_id}': {reason} (response_sha256={body_sha})"
            ))
        })?;

        let result_val = match envelope {
            JsonRpcEnvelope::Result(v) => v,
            JsonRpcEnvelope::Error { code } => {
                return Err(GuardError::Upstream(format!(
                    "Amazon Ads {op} returned JSON-RPC error (code={code:?}) for account '{sealed_handle_id}' (response_sha256={body_sha})"
                )));
            }
        };

        match extract_mcp_tool_payload(&result_val) {
            Ok(McpToolPayload::Object(obj)) => Ok(obj),
            Ok(McpToolPayload::IsError { .. }) => Err(GuardError::Upstream(format!(
                "Amazon Ads {op} returned MCP isError=true for account '{sealed_handle_id}' (response_sha256={body_sha})"
            ))),
            Err(reason) => Err(GuardError::Upstream(format!(
                "Amazon Ads {op} unexpected MCP result shape for account '{sealed_handle_id}': {reason} (response_sha256={body_sha})"
            ))),
        }
    }

    /// Strictly parses a `query_campaign` payload object into `Option<LiveCampaignBudget>`.
    /// Returns `Ok(None)` ONLY when `campaigns` is cleanly empty with no `errors` or `nextToken`.
    pub(super) fn parse_query_campaign_payload(
        payload: &Map<String, Value>,
        expected_campaign_id: &str,
        header_profile_id: &str,
    ) -> Result<Option<LiveCampaignBudget>, GuardError> {
        reject_unknown_keys(
            payload,
            &["campaigns", "nextToken", "errors", "error", "totalResults"],
            "query_campaign response",
        )?;
        reject_invalid_total_results(payload, "query_campaign response")?;
        reject_present_errors(payload, "query_campaign response")?;
        reject_non_empty_next_token(payload, "query_campaign response")?;

        let campaigns = payload
            .get("campaigns")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                GuardError::Upstream("query_campaign response missing 'campaigns' array".to_owned())
            })?;

        if campaigns.is_empty() {
            return Ok(None);
        }
        if campaigns.len() != 1 {
            return Err(GuardError::Upstream(format!(
                "query_campaign returned {} campaigns for single campaign_id",
                campaigns.len()
            )));
        }

        let item = campaigns[0].as_object().ok_or_else(|| {
            GuardError::Upstream("query_campaign campaign entry is not a JSON object".to_owned())
        })?;
        reject_present_errors(item, "query_campaign campaign entry")?;
        reject_global_marketplace_campaign(item, "query_campaign")?;

        let campaign_id = require_non_empty_str(item, "campaignId", "query_campaign")?;
        if campaign_id != expected_campaign_id {
            return Err(GuardError::Upstream(
                "query_campaign returned mismatched campaignId".to_owned(),
            ));
        }

        let profile_id = optional_non_empty_str(item, "profileId", "query_campaign")?
            .unwrap_or_else(|| header_profile_id.to_owned());
        let portfolio_id = optional_non_empty_str(item, "portfolioId", "query_campaign")?;

        let budgets = item
            .get("budgets")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                GuardError::Upstream("query_campaign entry missing 'budgets' array".to_owned())
            })?;
        if budgets.len() != 1 {
            return Err(GuardError::Upstream(format!(
                "query_campaign entry must have exactly 1 budget, found {}",
                budgets.len()
            )));
        }

        let budget: QueryBudgetItem = serde_json::from_value(budgets[0].clone()).map_err(|_| {
            GuardError::Upstream(
                "query_campaign budget entry failed strict schema check".to_owned(),
            )
        })?;
        if budget.budget_type != "MONETARY" {
            return Err(GuardError::Upstream(
                "query_campaign budget is not MONETARY".to_owned(),
            ));
        }
        if budget.recurrence_time_period != "DAILY" {
            return Err(GuardError::Upstream(
                "query_campaign budget is not DAILY".to_owned(),
            ));
        }
        if let Some(code) = &budget
            .budget_value
            .monetary_budget_value
            .monetary_budget
            .currency_code
        {
            validate_currency_code(code, "query_campaign")?;
        }
        let current_budget_cents = parse_positive_cents(
            &budget
                .budget_value
                .monetary_budget_value
                .monetary_budget
                .value,
        )?;
        let current_rule_budget_cents = match &budget
            .budget_value
            .monetary_budget_value
            .monetary_budget
            .rule_value
        {
            None | Some(Value::Null) => None,
            Some(rv) => Some(parse_positive_cents(rv)?),
        };

        Ok(Some(LiveCampaignBudget {
            campaign_id,
            profile_id,
            portfolio_id,
            current_budget_cents,
            current_rule_budget_cents,
        }))
    }

    /// Strictly parses a `query_campaign` payload object to extract the campaign's
    /// `optimizations.bidSettings` (`bidStrategy`, `placementBidAdjustments`,
    /// `audienceBidAdjustments`, `creativeBidAdjustments`).
    ///
    /// Fails closed if `optimizations` or `optimizations.bidSettings` is missing/null, if
    /// `bidStrategy` is `RULE_BASED`/missing/unknown, or if any adjustment percentage is
    /// negative, >900, non-integer, or missing. Only explicitly absent or empty lists mean 0%,
    /// and only when `bidSettings` itself was returned.
    pub(super) fn parse_query_campaign_bid_settings_payload(
        payload: &Map<String, Value>,
        expected_campaign_id: &str,
        header_profile_id: &str,
    ) -> Result<Option<(CampaignBidSettings, String)>, GuardError> {
        reject_unknown_keys(
            payload,
            &["campaigns", "nextToken", "errors", "error", "totalResults"],
            "query_campaign response",
        )?;
        reject_invalid_total_results(payload, "query_campaign response")?;
        reject_present_errors(payload, "query_campaign response")?;
        reject_non_empty_next_token(payload, "query_campaign response")?;

        let campaigns = payload
            .get("campaigns")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                GuardError::Upstream("query_campaign response missing 'campaigns' array".to_owned())
            })?;

        if campaigns.is_empty() {
            return Ok(None);
        }
        if campaigns.len() != 1 {
            return Err(GuardError::Upstream(format!(
                "query_campaign returned {} campaigns for single campaign_id",
                campaigns.len()
            )));
        }

        let item = campaigns[0].as_object().ok_or_else(|| {
            GuardError::Upstream("query_campaign campaign entry is not a JSON object".to_owned())
        })?;
        reject_present_errors(item, "query_campaign campaign entry")?;
        reject_global_marketplace_campaign(item, "query_campaign bidSettings")?;

        let campaign_id = require_non_empty_str(item, "campaignId", "query_campaign")?;
        if campaign_id != expected_campaign_id {
            return Err(GuardError::Upstream(
                "query_campaign returned mismatched campaignId".to_owned(),
            ));
        }

        let profile_id = optional_non_empty_str(item, "profileId", "query_campaign")?
            .unwrap_or_else(|| header_profile_id.to_owned());

        let optimizations = item
            .get("optimizations")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                GuardError::Upstream(
                    "query_campaign entry missing 'optimizations' object (fail-closed)".to_owned(),
                )
            })?;
        let bid_settings_val = optimizations.get("bidSettings").ok_or_else(|| {
            GuardError::Upstream(
                "query_campaign entry missing 'optimizations.bidSettings' (fail-closed)".to_owned(),
            )
        })?;
        if !bid_settings_val.is_object() {
            return Err(GuardError::Upstream(
                "query_campaign 'optimizations.bidSettings' must be a JSON object".to_owned(),
            ));
        }

        let bid_settings = parse_bid_settings_value(bid_settings_val)?;
        Ok(Some((bid_settings, profile_id)))
    }

    fn parse_bid_settings_value(val: &Value) -> Result<CampaignBidSettings, GuardError> {
        let raw: QueryBidSettingsRaw = serde_json::from_value(val.clone()).map_err(|_| {
            GuardError::Upstream(
                "query_campaign optimizations.bidSettings failed strict schema check".to_owned(),
            )
        })?;

        let strategy_str = raw
            .bid_strategy
            .as_ref()
            .and_then(Value::as_str)
            .ok_or_else(|| {
                GuardError::Upstream(
                    "query_campaign optimizations.bidSettings.bidStrategy is missing or not a string"
                        .to_owned(),
                )
            })?;
        let bid_strategy = BidStrategy::from_str_strict(strategy_str)?;

        let adjustments = match raw.bid_adjustments {
            None | Some(Value::Null) => ParsedBidAdjustments::default(),
            Some(adj_val) => parse_bid_adjustments_value(&adj_val)?,
        };

        Ok(CampaignBidSettings {
            bid_strategy,
            placement_bid_adjustments: adjustments.placements,
            audience_bid_adjustments: adjustments.audiences,
            creative_bid_adjustments: adjustments.creatives,
        })
    }

    #[derive(Default)]
    struct ParsedBidAdjustments {
        placements: Vec<PlacementBidAdjustment>,
        audiences: Vec<AudienceBidAdjustment>,
        creatives: Vec<CreativeBidAdjustment>,
    }

    fn parse_bid_adjustments_value(val: &Value) -> Result<ParsedBidAdjustments, GuardError> {
        if !val.is_object() {
            return Err(GuardError::Upstream(
                "optimizations.bidSettings.bidAdjustments must be a JSON object".to_owned(),
            ));
        }
        let raw: QueryBidAdjustmentsRaw = serde_json::from_value(val.clone()).map_err(|_| {
            GuardError::Upstream(
                "optimizations.bidSettings.bidAdjustments failed strict schema check".to_owned(),
            )
        })?;

        if let Some(sb_val) = raw.shopper_segment_bid_adjustments
            && !sb_val.is_null()
        {
            let arr = sb_val.as_array().ok_or_else(|| {
                GuardError::Upstream(
                    "shopperSegmentBidAdjustments must be an array or null".to_owned(),
                )
            })?;
            if !arr.is_empty() {
                return Err(GuardError::Upstream(
                    "non-empty legacy shopperSegmentBidAdjustments is unsupported (fail-closed)"
                        .to_owned(),
                ));
            }
        }

        let placements = match raw.placement_bid_adjustments {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let parsed: QueryPlacementAdjRaw =
                        serde_json::from_value(item).map_err(|_| {
                            GuardError::Upstream(
                                "placementBidAdjustments entry failed strict schema check"
                                    .to_owned(),
                            )
                        })?;
                    let placement = parsed
                        .placement
                        .as_ref()
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            GuardError::Upstream(
                                "placementBidAdjustments entry missing string 'placement'"
                                    .to_owned(),
                            )
                        })?;
                    let percentage = parse_adjustment_percentage_value(
                        parsed.percentage.as_ref(),
                        "placementBidAdjustments",
                    )?;
                    out.push(PlacementBidAdjustment {
                        placement: placement.to_owned(),
                        percentage,
                    });
                }
                out
            }
            Some(_) => {
                return Err(GuardError::Upstream(
                    "placementBidAdjustments must be an array or null".to_owned(),
                ));
            }
        };

        let audiences = match raw.audience_bid_adjustments {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let parsed: QueryAudienceAdjRaw =
                        serde_json::from_value(item).map_err(|_| {
                            GuardError::Upstream(
                                "audienceBidAdjustments entry failed strict schema check"
                                    .to_owned(),
                            )
                        })?;
                    let audience_id = parsed
                        .audience_id
                        .as_ref()
                        .and_then(Value::as_str)
                        .filter(|s| {
                            !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control())
                        })
                        .ok_or_else(|| {
                            GuardError::Upstream(
                                "audienceBidAdjustments entry missing valid 'audienceId'"
                                    .to_owned(),
                            )
                        })?;
                    let percentage = parse_adjustment_percentage_value(
                        parsed.percentage.as_ref(),
                        "audienceBidAdjustments",
                    )?;
                    out.push(AudienceBidAdjustment {
                        audience_id: audience_id.to_owned(),
                        percentage,
                    });
                }
                out
            }
            Some(_) => {
                return Err(GuardError::Upstream(
                    "audienceBidAdjustments must be an array or null".to_owned(),
                ));
            }
        };

        let creatives = match raw.creative_bid_adjustments {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let parsed: QueryCreativeAdjRaw =
                        serde_json::from_value(item).map_err(|_| {
                            GuardError::Upstream(
                                "creativeBidAdjustments entry failed strict schema check"
                                    .to_owned(),
                            )
                        })?;
                    let creative_type = match parsed.creative_type {
                        None | Some(Value::Null) => None,
                        Some(Value::String(s))
                            if !s.is_empty()
                                && !s.chars().any(|c| c.is_whitespace() || c.is_control()) =>
                        {
                            Some(s)
                        }
                        Some(_) => {
                            return Err(GuardError::Upstream(
                                "creativeBidAdjustments entry has invalid 'creativeType'"
                                    .to_owned(),
                            ));
                        }
                    };
                    let percentage = parse_adjustment_percentage_value(
                        parsed.percentage.as_ref(),
                        "creativeBidAdjustments",
                    )?;
                    out.push(CreativeBidAdjustment {
                        creative_type,
                        percentage,
                    });
                }
                out
            }
            Some(_) => {
                return Err(GuardError::Upstream(
                    "creativeBidAdjustments must be an array or null".to_owned(),
                ));
            }
        };

        Ok(ParsedBidAdjustments {
            placements,
            audiences,
            creatives,
        })
    }

    fn parse_adjustment_percentage_value(
        val: Option<&Value>,
        context: &'static str,
    ) -> Result<i64, GuardError> {
        let Some(v) = val else {
            return Err(GuardError::Upstream(format!(
                "{context} entry missing required 'percentage'"
            )));
        };
        let Some(n) = v.as_i64() else {
            return Err(GuardError::Upstream(format!(
                "{context} 'percentage' must be an integer in 0..={MAX_BID_ADJUSTMENT_PERCENT}"
            )));
        };
        if !(0..=MAX_BID_ADJUSTMENT_PERCENT).contains(&n) {
            return Err(GuardError::Upstream(format!(
                "{context} 'percentage' ({n}) out of valid range 0..={MAX_BID_ADJUSTMENT_PERCENT}"
            )));
        }
        Ok(n)
    }

    /// Strictly parses a `query_ad_group` payload object (`SPAdGroupSuccessResponse`) into
    /// `Option<ParsedLiveAdGroup>`.
    pub(super) fn parse_query_ad_group_payload(
        payload: &Map<String, Value>,
        expected_ad_group_id: &str,
        header_profile_id: &str,
    ) -> Result<Option<ParsedLiveAdGroup>, GuardError> {
        reject_unknown_keys(
            payload,
            &["adGroups", "nextToken", "errors", "error", "totalResults"],
            "query_ad_group response",
        )?;
        reject_invalid_total_results(payload, "query_ad_group response")?;
        reject_present_errors(payload, "query_ad_group response")?;
        reject_non_empty_next_token(payload, "query_ad_group response")?;

        let ad_groups = payload
            .get("adGroups")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                GuardError::Upstream("query_ad_group response missing 'adGroups' array".to_owned())
            })?;

        if ad_groups.is_empty() {
            return Ok(None);
        }
        if ad_groups.len() != 1 {
            return Err(GuardError::Upstream(format!(
                "query_ad_group returned {} ad groups for single ad_group_id",
                ad_groups.len()
            )));
        }

        let item = ad_groups[0].as_object().ok_or_else(|| {
            GuardError::Upstream("query_ad_group entry is not a JSON object".to_owned())
        })?;
        reject_present_errors(item, "query_ad_group entry")?;
        for opt_key in ["optimization", "optimizations"] {
            if let Some(opt_val) = item.get(opt_key)
                && !opt_val.is_null()
            {
                return Err(GuardError::Upstream(format!(
                    "query_ad_group entry has unsupported non-null '{opt_key}' (fail-closed)"
                )));
            }
        }

        let ad_group_id = require_non_empty_str(item, "adGroupId", "query_ad_group")?;
        if ad_group_id != expected_ad_group_id {
            return Err(GuardError::Upstream(
                "query_ad_group returned mismatched adGroupId".to_owned(),
            ));
        }
        let campaign_id = require_non_empty_str(item, "campaignId", "query_ad_group")?;
        let profile_id = optional_non_empty_str(item, "profileId", "query_ad_group")?
            .unwrap_or_else(|| header_profile_id.to_owned());

        Ok(Some(ParsedLiveAdGroup {
            campaign_id,
            profile_id,
        }))
    }

    /// Strictly parses a `query_target` payload object (`SPTargetSuccessResponse`) into
    /// `Option<ParsedLiveTarget>`. Supports both campaign-level (`campaignId`) and ad-group-level
    /// (`adGroupId`) SP targets.
    /// Returns `Ok(None)` ONLY when `targets` is cleanly empty with no `errors` or `nextToken`.
    pub(super) fn parse_query_target_payload(
        payload: &Map<String, Value>,
        expected_target_id: &str,
        header_profile_id: &str,
    ) -> Result<Option<ParsedLiveTarget>, GuardError> {
        reject_unknown_keys(
            payload,
            &["targets", "nextToken", "errors", "error", "totalResults"],
            "query_target response",
        )?;
        reject_invalid_total_results(payload, "query_target response")?;
        reject_present_errors(payload, "query_target response")?;
        reject_non_empty_next_token(payload, "query_target response")?;

        let targets = payload
            .get("targets")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                GuardError::Upstream("query_target response missing 'targets' array".to_owned())
            })?;

        if targets.is_empty() {
            return Ok(None);
        }
        if targets.len() != 1 {
            return Err(GuardError::Upstream(format!(
                "query_target returned {} targets for single target_id",
                targets.len()
            )));
        }

        let item = targets[0].as_object().ok_or_else(|| {
            GuardError::Upstream("query_target target entry is not a JSON object".to_owned())
        })?;
        reject_present_errors(item, "query_target target entry")?;

        let target_id = require_non_empty_str(item, "targetId", "query_target")?;
        if target_id != expected_target_id {
            return Err(GuardError::Upstream(
                "query_target returned mismatched targetId".to_owned(),
            ));
        }
        if let Some(neg) = item.get("negative") {
            match neg.as_bool() {
                Some(false) => {}
                Some(true) => {
                    return Err(GuardError::Upstream(
                        "query_target returned a negative target (cannot bid on negative targets)"
                            .to_owned(),
                    ));
                }
                None => {
                    return Err(GuardError::Upstream(
                        "query_target field 'negative' must be a boolean".to_owned(),
                    ));
                }
            }
        }

        let campaign_id = optional_non_empty_str(item, "campaignId", "query_target")?;
        let ad_group_id = optional_non_empty_str(item, "adGroupId", "query_target")?;
        if let Some(level) = optional_non_empty_str(item, "targetLevel", "query_target")? {
            match level.as_str() {
                "CAMPAIGN" => {
                    if campaign_id.is_none() {
                        return Err(GuardError::Upstream(
                            "query_target targetLevel=CAMPAIGN missing 'campaignId'".to_owned(),
                        ));
                    }
                }
                "AD_GROUP" => {
                    if ad_group_id.is_none() {
                        return Err(GuardError::Upstream(
                            "query_target targetLevel=AD_GROUP missing 'adGroupId'".to_owned(),
                        ));
                    }
                }
                other => {
                    return Err(GuardError::Upstream(format!(
                        "query_target unsupported targetLevel '{other}'"
                    )));
                }
            }
        }
        if campaign_id.is_none() && ad_group_id.is_none() {
            return Err(GuardError::Upstream(
                "query_target entry missing both 'campaignId' and 'adGroupId'".to_owned(),
            ));
        }

        let profile_id = optional_non_empty_str(item, "profileId", "query_target")?
            .unwrap_or_else(|| header_profile_id.to_owned());

        let bid_val = item.get("bid").ok_or_else(|| {
            GuardError::Upstream("query_target entry missing 'bid' object".to_owned())
        })?;
        let bid: QueryTargetBid = serde_json::from_value(bid_val.clone()).map_err(|_| {
            GuardError::Upstream("query_target bid entry failed strict schema check".to_owned())
        })?;
        if let Some(code) = &bid.currency_code {
            validate_currency_code(code, "query_target")?;
        }
        let current_bid_cents = parse_positive_cents(&bid.bid)?;

        Ok(Some(ParsedLiveTarget {
            target_id,
            campaign_id,
            ad_group_id,
            profile_id,
            current_bid_cents,
        }))
    }

    /// Classifies an HTTP response to a guarded Amazon Ads MCP write into
    /// `(UpstreamWriteOutcome, secret_free_summary)`.
    pub(super) fn classify_write_response(
        action: AdsAction,
        raw: &RawHttpMcpResponse,
    ) -> (UpstreamWriteOutcome, String) {
        let status = raw.http_status;
        if status == 408 || (500..=599).contains(&status) {
            return (
                UpstreamWriteOutcome::Unknown,
                format!("amazon ads write outcome unknown: http {status}"),
            );
        }
        if !(200..300).contains(&status) {
            return (
                UpstreamWriteOutcome::Refused,
                format!("amazon ads write refused: http {status}"),
            );
        }

        let envelope = match parse_jsonrpc_envelope(raw) {
            Ok(env) => env,
            Err(reason) => {
                return (
                    UpstreamWriteOutcome::Unknown,
                    format!("amazon ads write outcome unknown: {reason}"),
                );
            }
        };

        let result_val = match envelope {
            JsonRpcEnvelope::Result(v) => v,
            JsonRpcEnvelope::Error { code } => {
                return match code {
                    Some(-32700 | -32602..=-32600) => (
                        UpstreamWriteOutcome::Refused,
                        format!(
                            "amazon ads write refused: json-rpc error {}",
                            code.unwrap_or(0)
                        ),
                    ),
                    _ => (
                        UpstreamWriteOutcome::Unknown,
                        format!("amazon ads write outcome unknown: json-rpc error {code:?}"),
                    ),
                };
            }
        };

        let payload_obj = match extract_mcp_tool_payload(&result_val) {
            Ok(McpToolPayload::IsError { uncertain: true }) => {
                return (
                    UpstreamWriteOutcome::Unknown,
                    "amazon ads write outcome unknown: mcp isError=true (uncertain/server error)"
                        .to_owned(),
                );
            }
            Ok(McpToolPayload::IsError { uncertain: false }) => {
                return (
                    UpstreamWriteOutcome::Refused,
                    "amazon ads write refused: mcp isError=true".to_owned(),
                );
            }
            Ok(McpToolPayload::Object(obj)) => obj,
            Err(reason) => {
                return (
                    UpstreamWriteOutcome::Unknown,
                    format!("amazon ads write outcome unknown: {reason}"),
                );
            }
        };

        classify_inner_write_payload(action, &payload_obj)
    }

    fn classify_inner_write_payload(
        action: AdsAction,
        obj: &Map<String, Value>,
    ) -> (UpstreamWriteOutcome, String) {
        if obj.is_empty() {
            return (
                UpstreamWriteOutcome::Unknown,
                "amazon ads write outcome unknown: empty write response object".to_owned(),
            );
        }

        let resource_key = match action {
            AdsAction::UpdateCampaignBudget => "campaigns",
            AdsAction::UpdateTargetBid => "targets",
            AdsAction::DeleteCampaign => "campaigns",
        };

        // Shape A: Amazon Ads Unified API v1 multi-status envelope `{"success": [...], "error": [...]}`
        // (also tolerating `"errors"` in place of `"error"`, but never both).
        let is_multistatus_keys = obj
            .keys()
            .all(|k| matches!(k.as_str(), "success" | "error" | "errors"));
        if is_multistatus_keys {
            return classify_multistatus_object(obj);
        }

        // Shape B: Resource-keyed envelope `{"campaigns": ...}` / `{"targets": ...}` with optional
        // top-level `"error"` / `"errors"`.
        let is_resource_keys = obj
            .keys()
            .all(|k| k == resource_key || k == "error" || k == "errors");
        if is_resource_keys && let Some(res_val) = obj.get(resource_key) {
            let top_errors = match count_error_field_pair(obj) {
                Ok(n) => n,
                Err(reason) => {
                    return (
                        UpstreamWriteOutcome::Unknown,
                        format!("amazon ads write outcome unknown: {reason}"),
                    );
                }
            };

            if let Some(nested_obj) = res_val.as_object() {
                if !nested_obj
                    .keys()
                    .all(|k| matches!(k.as_str(), "success" | "error" | "errors"))
                {
                    return (
                        UpstreamWriteOutcome::Unknown,
                        "amazon ads write outcome unknown: unexpected nested write keys".to_owned(),
                    );
                }
                let (nested_outcome, nested_summary) = classify_multistatus_object(nested_obj);
                return if top_errors > 0 {
                    match nested_outcome {
                        UpstreamWriteOutcome::Refused => (nested_outcome, nested_summary),
                        _ => (
                            UpstreamWriteOutcome::Unknown,
                            "amazon ads write outcome unknown: mixed top-level error and nested result"
                                .to_owned(),
                        ),
                    }
                } else {
                    (nested_outcome, nested_summary)
                };
            }

            if let Some(items) = res_val.as_array() {
                if top_errors > 0 && items.is_empty() {
                    return (
                        UpstreamWriteOutcome::Refused,
                        format!("amazon ads write refused: per-item error ({top_errors})"),
                    );
                }
                if top_errors > 0 {
                    return (
                        UpstreamWriteOutcome::Unknown,
                        "amazon ads write outcome unknown: mixed items and errors".to_owned(),
                    );
                }
                if items.len() != 1 {
                    return (
                        UpstreamWriteOutcome::Unknown,
                        format!(
                            "amazon ads write outcome unknown: expected 1 item, got {}",
                            items.len()
                        ),
                    );
                }
                return match inspect_single_item_status(&items[0]) {
                    ItemOutcome::Ok => (
                        UpstreamWriteOutcome::Succeeded,
                        "amazon ads write succeeded".to_owned(),
                    ),
                    ItemOutcome::Error => (
                        UpstreamWriteOutcome::Refused,
                        "amazon ads write refused: per-item error (1)".to_owned(),
                    ),
                    ItemOutcome::Unknown => (
                        UpstreamWriteOutcome::Unknown,
                        "amazon ads write outcome unknown: malformed item entry".to_owned(),
                    ),
                };
            }
        }

        (
            UpstreamWriteOutcome::Unknown,
            "amazon ads write outcome unknown: unrecognized write response shape".to_owned(),
        )
    }

    enum ItemOutcome {
        Ok,
        Error,
        Unknown,
    }

    fn classify_multistatus_object(obj: &Map<String, Value>) -> (UpstreamWriteOutcome, String) {
        let error_count = match count_error_field_pair(obj) {
            Ok(n) => n,
            Err(reason) => {
                return (
                    UpstreamWriteOutcome::Unknown,
                    format!("amazon ads write outcome unknown: {reason}"),
                );
            }
        };

        let (success_count, embedded_item_error) = match obj.get("success") {
            None | Some(Value::Null) => (0usize, false),
            Some(Value::Array(arr)) => {
                let mut err_seen = false;
                for item in arr {
                    match inspect_single_item_status(item) {
                        ItemOutcome::Ok => {}
                        ItemOutcome::Error => err_seen = true,
                        ItemOutcome::Unknown => {
                            return (
                                UpstreamWriteOutcome::Unknown,
                                "amazon ads write outcome unknown: malformed success item"
                                    .to_owned(),
                            );
                        }
                    }
                }
                (arr.len(), err_seen)
            }
            Some(_) => {
                return (
                    UpstreamWriteOutcome::Unknown,
                    "amazon ads write outcome unknown: 'success' field is not an array".to_owned(),
                );
            }
        };

        if embedded_item_error {
            return if success_count == 1 && error_count == 0 {
                (
                    UpstreamWriteOutcome::Refused,
                    "amazon ads write refused: per-item error (1)".to_owned(),
                )
            } else {
                (
                    UpstreamWriteOutcome::Unknown,
                    "amazon ads write outcome unknown: ambiguous error inside success array"
                        .to_owned(),
                )
            };
        }

        if error_count > 0 && success_count == 0 {
            return (
                UpstreamWriteOutcome::Refused,
                format!("amazon ads write refused: per-item error ({error_count})"),
            );
        }
        if error_count > 0 && success_count > 0 {
            return (
                UpstreamWriteOutcome::Unknown,
                "amazon ads write outcome unknown: mixed success and error items".to_owned(),
            );
        }
        if success_count == 1 {
            return (
                UpstreamWriteOutcome::Succeeded,
                "amazon ads write succeeded".to_owned(),
            );
        }

        (
            UpstreamWriteOutcome::Unknown,
            format!(
                "amazon ads write outcome unknown: expected 1 succeeded item, got {success_count}"
            ),
        )
    }

    fn count_error_field_pair(obj: &Map<String, Value>) -> Result<usize, &'static str> {
        let has_error = obj.contains_key("error");
        let has_errors = obj.contains_key("errors");
        if has_error && has_errors {
            return Err("response contains both 'error' and 'errors' keys");
        }
        let val = obj.get("error").or_else(|| obj.get("errors"));
        match val {
            None | Some(Value::Null) => Ok(0),
            Some(Value::Array(arr)) => {
                for entry in arr {
                    let Some(m) = entry.as_object() else {
                        return Err("error array entry is not an object");
                    };
                    if m.is_empty() {
                        return Err("empty error entry object");
                    }
                    if let Some(idx) = m.get("index")
                        && idx.as_i64() != Some(0)
                    {
                        return Err("ErrorsIndex 'index' must be 0");
                    }
                    // API v1 ErrorsIndex requires `errors` to have minItems: 1 when present.
                    if let Some(inner_errs) = m.get("errors") {
                        match inner_errs.as_array() {
                            Some(inner) if !inner.is_empty() => {}
                            _ => {
                                return Err("ErrorsIndex 'errors' field must be a non-empty array");
                            }
                        }
                    }
                    if value_has_uncertain_error_code(entry) {
                        return Err("upstream reported uncertain internal/server error");
                    }
                }
                Ok(arr.len())
            }
            Some(Value::Object(m)) if m.is_empty() => Err("empty error object"),
            Some(v @ Value::Object(_)) => {
                if value_has_uncertain_error_code(v) {
                    return Err("upstream reported uncertain internal/server error");
                }
                Ok(1)
            }
            Some(Value::String(s)) if !s.trim().is_empty() => {
                if is_uncertain_error_text(s) {
                    return Err("upstream reported uncertain internal/server error");
                }
                Ok(1)
            }
            Some(_) => Err("unexpected error field type"),
        }
    }

    fn inspect_single_item_status(item: &Value) -> ItemOutcome {
        let Some(obj) = item.as_object() else {
            return ItemOutcome::Unknown;
        };
        if obj.is_empty() {
            return ItemOutcome::Unknown;
        }
        if let Some(idx) = obj.get("index")
            && idx.as_i64() != Some(0)
        {
            return ItemOutcome::Unknown;
        }
        if value_has_uncertain_error_code(item) {
            return ItemOutcome::Unknown;
        }
        if has_non_empty_error(obj.get("error"))
            || has_non_empty_error(obj.get("errors"))
            || has_non_empty_error(obj.get("errorCode"))
            || has_non_empty_error(obj.get("errorType"))
        {
            return ItemOutcome::Error;
        }
        if let Some(status) = obj.get("status").and_then(Value::as_str)
            && matches!(
                status.to_ascii_uppercase().as_str(),
                "ERROR" | "FAILED" | "REJECTED" | "FAILURE"
            )
        {
            return ItemOutcome::Error;
        }
        if let Some(code) = obj.get("code").and_then(Value::as_str)
            && !code.eq_ignore_ascii_case("SUCCESS")
            && !code.eq_ignore_ascii_case("OK")
        {
            return ItemOutcome::Error;
        }
        // Inspect nested API v1 MultiStatusSuccess resource (`campaign` / `target` / `adGroup`).
        for nested_key in ["campaign", "target", "adGroup"] {
            if let Some(nested) = obj.get(nested_key) {
                match inspect_single_item_status(nested) {
                    ItemOutcome::Ok => {}
                    other => return other,
                }
            }
        }
        ItemOutcome::Ok
    }

    fn has_non_empty_error(val: Option<&Value>) -> bool {
        match val {
            None | Some(Value::Null) => false,
            Some(Value::Array(arr)) => !arr.is_empty(),
            Some(Value::String(s)) => !s.trim().is_empty(),
            Some(Value::Object(m)) => !m.is_empty(),
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(_)) => true,
        }
    }

    fn parse_jsonrpc_envelope(raw: &RawHttpMcpResponse) -> Result<JsonRpcEnvelope, &'static str> {
        let body_text =
            std::str::from_utf8(&raw.raw_body).map_err(|_| "response body is not valid UTF-8")?;
        if body_text.trim().is_empty() {
            return Err("empty HTTP response body");
        }

        let parsed = if raw.content_type.contains("text/event-stream") {
            parse_sse_jsonrpc_response("amazon_ads", body_text, raw.jsonrpc_id)
                .map_err(|_| "malformed SSE JSON-RPC response")?
        } else {
            parse_strict_unique_json(body_text).map_err(|_| "malformed JSON-RPC response")?
        };

        let obj = parsed
            .as_object()
            .ok_or("JSON-RPC response is not a JSON object")?;
        if let Some(ver) = obj.get("jsonrpc")
            && ver.as_str() != Some("2.0")
        {
            return Err("unexpected jsonrpc version");
        }
        if obj.get("id").and_then(Value::as_i64) != Some(raw.jsonrpc_id) {
            return Err("mismatched JSON-RPC response id");
        }

        let has_result = obj.contains_key("result");
        let has_error = obj.contains_key("error");
        match (has_result, has_error) {
            (true, false) => Ok(JsonRpcEnvelope::Result(obj["result"].clone())),
            (false, true) => {
                let code = obj["error"]
                    .as_object()
                    .and_then(|e| e.get("code"))
                    .and_then(Value::as_i64);
                Ok(JsonRpcEnvelope::Error { code })
            }
            _ => Err("JSON-RPC response must contain exactly one of 'result' or 'error'"),
        }
    }

    fn extract_mcp_tool_payload(result: &Value) -> Result<McpToolPayload, &'static str> {
        let obj = result
            .as_object()
            .ok_or("MCP tools/call result is not a JSON object")?;

        if let Some(is_err) = obj.get("isError") {
            match is_err.as_bool() {
                Some(true) => {
                    return Ok(McpToolPayload::IsError {
                        uncertain: is_mcp_error_result_uncertain(obj),
                    });
                }
                Some(false) => {}
                None => return Err("MCP isError field is not a boolean"),
            }
        }

        if let Some(structured) = obj.get("structuredContent")
            && !structured.is_null()
        {
            let structured_obj = structured
                .as_object()
                .ok_or("MCP structuredContent is not a JSON object")?;
            if let Some(content) = obj.get("content")
                && !content.is_array()
            {
                return Err("MCP content field is not an array");
            }
            return Ok(McpToolPayload::Object(structured_obj.clone()));
        }

        let content = obj
            .get("content")
            .and_then(Value::as_array)
            .ok_or("MCP result missing content array and structuredContent")?;
        if content.len() != 1 {
            return Err("MCP result content array must contain exactly one text block");
        }
        let block = content[0]
            .as_object()
            .ok_or("MCP content block is not an object")?;
        if block.get("type").and_then(Value::as_str) != Some("text") {
            return Err("MCP content block type must be 'text'");
        }
        let text = block
            .get("text")
            .and_then(Value::as_str)
            .ok_or("MCP content block missing text string")?;

        let inner =
            parse_strict_unique_json(text).map_err(|_| "MCP text block is not valid JSON")?;
        let inner_obj = inner
            .as_object()
            .ok_or("MCP text JSON payload is not an object")?;
        Ok(McpToolPayload::Object(inner_obj.clone()))
    }

    /// Converts a JSON decimal number to exact positive integer cents using `rust_decimal`
    /// without any `f64` arithmetic. Rejects <= 0, > 2 decimals, scientific notation,
    /// non-numbers, and values above `MAX_SAFE_MONEY_CENTS` (`2^53 - 1`).
    pub(super) fn parse_positive_cents(value: &Value) -> Result<i64, GuardError> {
        let Some(num) = value.as_number() else {
            return Err(GuardError::Upstream(
                "monetary amount must be a JSON number".to_owned(),
            ));
        };
        let raw_str = num.to_string();
        if raw_str.contains(['e', 'E']) {
            return Err(GuardError::Upstream(
                "monetary amount in scientific notation is denied".to_owned(),
            ));
        }

        let dec = Decimal::from_str(&raw_str).map_err(|_| {
            GuardError::Upstream("monetary amount is not a valid decimal".to_owned())
        })?;
        if dec <= Decimal::ZERO {
            return Err(GuardError::Upstream(
                "monetary amount must be strictly positive".to_owned(),
            ));
        }

        let normalized = dec.normalize();
        if normalized.scale() > 2 {
            return Err(GuardError::Upstream(
                "monetary amount has more than two decimal places".to_owned(),
            ));
        }

        let cents_dec = normalized
            .checked_mul(Decimal::from(100))
            .ok_or_else(|| GuardError::Upstream("monetary amount overflow".to_owned()))?;
        if !cents_dec.fract().is_zero() {
            return Err(GuardError::Upstream(
                "monetary amount is not an exact number of cents".to_owned(),
            ));
        }

        let cents = cents_dec
            .to_i64()
            .ok_or_else(|| GuardError::Upstream("monetary amount exceeds i64".to_owned()))?;
        if cents <= 0 || cents > MAX_SAFE_MONEY_CENTS {
            return Err(GuardError::Upstream(format!(
                "monetary amount out of safe range (1..={MAX_SAFE_MONEY_CENTS})"
            )));
        }

        Ok(cents)
    }

    fn reject_unknown_keys(
        obj: &Map<String, Value>,
        allowed: &[&str],
        context: &'static str,
    ) -> Result<(), GuardError> {
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(GuardError::Upstream(format!(
                    "unexpected key '{key}' in {context}"
                )));
            }
        }
        Ok(())
    }

    fn reject_present_errors(
        obj: &Map<String, Value>,
        context: &'static str,
    ) -> Result<(), GuardError> {
        if has_non_empty_error(obj.get("errors")) || has_non_empty_error(obj.get("error")) {
            return Err(GuardError::Upstream(format!(
                "{context} reported upstream error(s)"
            )));
        }
        Ok(())
    }

    fn reject_global_marketplace_campaign(
        item: &Map<String, Value>,
        context: &'static str,
    ) -> Result<(), GuardError> {
        if let Some(scope_val) = item.get("marketplaceScope")
            && !scope_val.is_null()
        {
            let Some(scope) = scope_val.as_str() else {
                return Err(GuardError::Upstream(format!(
                    "{context} field 'marketplaceScope' must be a string"
                )));
            };
            if scope != "SINGLE_MARKETPLACE" {
                return Err(GuardError::Upstream(format!(
                    "{context} unsupported marketplaceScope '{scope}' (multi-marketplace/global campaigns are denied fail-closed)"
                )));
            }
        }
        if let Some(configs_val) = item.get("marketplaceConfigurations")
            && !configs_val.is_null()
        {
            let Some(arr) = configs_val.as_array() else {
                return Err(GuardError::Upstream(format!(
                    "{context} field 'marketplaceConfigurations' must be an array or null"
                )));
            };
            if !arr.is_empty() {
                return Err(GuardError::Upstream(format!(
                    "{context} non-empty 'marketplaceConfigurations' is unsupported (fail-closed)"
                )));
            }
        }
        Ok(())
    }

    fn is_uncertain_error_code_str(code: &str) -> bool {
        let upper = code.trim().to_ascii_uppercase();
        matches!(
            upper.as_str(),
            "INTERNAL_ERROR"
                | "INTERNAL_SERVER_ERROR"
                | "SERVICE_UNAVAILABLE"
                | "GATEWAY_TIMEOUT"
                | "BAD_GATEWAY"
                | "REQUEST_TIMEOUT"
                | "TIMEOUT"
                | "UNKNOWN_ERROR"
                | "SERVER_ERROR"
                | "DEPENDENCY_FAILURE"
                | "UNAVAILABLE"
                | "408"
        ) || (upper.len() == 3
            && upper.starts_with('5')
            && upper.bytes().all(|b| b.is_ascii_digit()))
    }

    fn is_uncertain_error_text(text: &str) -> bool {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return true;
        }
        if let Ok(parsed) = parse_strict_unique_json(trimmed)
            && value_has_uncertain_error_code(&parsed)
        {
            return true;
        }
        let lower = trimmed.to_ascii_lowercase();
        [
            "internal_error",
            "internal server error",
            "service_unavailable",
            "service unavailable",
            "gateway_timeout",
            "gateway timeout",
            "bad gateway",
            "bad_gateway",
            "request timeout",
            "request_timeout",
            "timed out",
            "timeout",
            "unknown_error",
            "unknown error",
            "500 ",
            " 500",
            "502 ",
            " 502",
            "503 ",
            " 503",
            "504 ",
            " 504",
            "408 ",
            " 408",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
            || is_uncertain_error_code_str(trimmed)
    }

    fn value_has_uncertain_error_code(val: &Value) -> bool {
        match val {
            Value::Object(map) => {
                for key in ["code", "errorCode", "errorType", "status"] {
                    if let Some(v) = map.get(key) {
                        if let Some(s) = v.as_str()
                            && is_uncertain_error_code_str(s)
                        {
                            return true;
                        }
                        if let Some(n) = v.as_i64()
                            && (n == 408 || (500..=599).contains(&n))
                        {
                            return true;
                        }
                    }
                }
                for key in ["errors", "error", "campaign", "target", "adGroup"] {
                    if let Some(nested) = map.get(key)
                        && value_has_uncertain_error_code(nested)
                    {
                        return true;
                    }
                }
                false
            }
            Value::Array(arr) => arr.iter().any(value_has_uncertain_error_code),
            Value::String(s) => is_uncertain_error_code_str(s),
            _ => false,
        }
    }

    fn is_mcp_error_result_uncertain(obj: &Map<String, Value>) -> bool {
        if let Some(structured) = obj.get("structuredContent")
            && !structured.is_null()
            && value_has_uncertain_error_code(structured)
        {
            return true;
        }
        let Some(content) = obj.get("content").and_then(Value::as_array) else {
            return true;
        };
        if content.is_empty() {
            return true;
        }
        let mut saw_non_empty_text = false;
        for block in content {
            let Some(text) = block
                .as_object()
                .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                .and_then(|b| b.get("text"))
                .and_then(Value::as_str)
            else {
                return true;
            };
            if text.trim().is_empty() {
                return true;
            }
            saw_non_empty_text = true;
            if is_uncertain_error_text(text) {
                return true;
            }
        }
        !saw_non_empty_text
    }

    fn reject_non_empty_next_token(
        obj: &Map<String, Value>,
        context: &'static str,
    ) -> Result<(), GuardError> {
        match obj.get("nextToken") {
            None | Some(Value::Null) => Ok(()),
            Some(Value::String(s)) if s.is_empty() => Ok(()),
            Some(_) => Err(GuardError::Upstream(format!(
                "{context} returned unexpected pagination nextToken"
            ))),
        }
    }

    fn reject_invalid_total_results(
        obj: &Map<String, Value>,
        context: &'static str,
    ) -> Result<(), GuardError> {
        match obj.get("totalResults") {
            None | Some(Value::Null) => Ok(()),
            Some(v) if v.as_u64().is_some() => Ok(()),
            Some(_) => Err(GuardError::Upstream(format!(
                "{context} field 'totalResults' must be a non-negative integer"
            ))),
        }
    }

    fn validate_currency_code(code: &str, context: &'static str) -> Result<(), GuardError> {
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(GuardError::Upstream(format!(
                "{context} has invalid currencyCode"
            )));
        }
        Ok(())
    }

    fn require_non_empty_str(
        obj: &Map<String, Value>,
        key: &'static str,
        context: &'static str,
    ) -> Result<String, GuardError> {
        let val = obj
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| GuardError::Upstream(format!("{context} missing string '{key}'")))?;
        if val.is_empty() || val.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(GuardError::Upstream(format!(
                "{context} has invalid '{key}' value"
            )));
        }
        Ok(val.to_owned())
    }

    fn optional_non_empty_str(
        obj: &Map<String, Value>,
        key: &'static str,
        context: &'static str,
    ) -> Result<Option<String>, GuardError> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => {
                if s.is_empty() || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err(GuardError::Upstream(format!(
                        "{context} has invalid '{key}' value"
                    )));
                }
                Ok(Some(s.clone()))
            }
            Some(_) => Err(GuardError::Upstream(format!(
                "{context} field '{key}' must be a string or null"
            ))),
        }
    }
}
