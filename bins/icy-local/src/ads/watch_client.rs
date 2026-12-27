//! Read-only Amazon Ads MCP query client for outside-change watching.
//!
//! Security and operational invariants:
//! - Strictly read-only: only invokes the three allowlisted query tools
//!   (`query_campaign`, `query_ad_group`, `query_target`, with or without the
//!   `campaign_management-` prefix), enforced fail-closed before every outbound call.
//! - Reuses the pinned [`UpstreamManager`] HTTP client (or standalone host-pinned
//!   [`HttpUpstreamClient`]s with redirects disabled in tests) so auth headers and
//!   `Mcp-Session-Id` stay pinned to the configured account upstream.
//! - Follows `nextToken` pagination across every configured `adProductFilter` value with
//!   explicit loop detection (repeated token) and page-cap protection, reporting
//!   [`WatchReadError::Incomplete`] instead of silently truncating or claiming "no changes".
//! - Parses responses strictly against Amazon's published API v1 shapes
//!   (`SPCampaignSuccessResponse`, `SPAdGroupSuccessResponse`, `SPTargetSuccessResponse`),
//!   using `rust_decimal` for exact integer cents (no `f64` arithmetic), and never echoing
//!   raw Amazon response bodies or tokens into errors or logs. Untested against live Amazon
//!   endpoints.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use icy_canon::{UrlGuard, parse_strict_unique_json};
use icy_config::{AmazonAdsAccountConfig, AmazonAdsConfig, IcyConfig, UpstreamTransport};
use icy_guard::{MAX_SAFE_MONEY_CENTS, sha256_hex};
use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::ads::client::{
    DEFAULT_AD_PRODUCTS, DEFAULT_QUERY_CAMPAIGN_TOOL, DEFAULT_QUERY_TARGET_TOOL,
    UNPREFIXED_QUERY_CAMPAIGN_TOOL, UNPREFIXED_QUERY_TARGET_TOOL,
};
use crate::ads::token::LwaTokenManager;
use crate::upstream::{
    HttpUpstreamClient, RawHttpMcpError, RawHttpMcpResponse, UpstreamManager,
    parse_sse_jsonrpc_response,
};

/// Default Amazon Ads MCP tool name used for ad-group queries.
pub const DEFAULT_QUERY_AD_GROUP_TOOL: &str = "campaign_management-query_ad_group";

/// Unprefixed fallback tool name accepted if discovered via `tools/list`.
pub const UNPREFIXED_QUERY_AD_GROUP_TOOL: &str = "query_ad_group";

/// Exact allowlist of read-only query tools that this client may ever invoke.
pub const WATCH_ALLOWED_QUERY_TOOLS: &[&str] = &[
    DEFAULT_QUERY_CAMPAIGN_TOOL,
    UNPREFIXED_QUERY_CAMPAIGN_TOOL,
    DEFAULT_QUERY_AD_GROUP_TOOL,
    UNPREFIXED_QUERY_AD_GROUP_TOOL,
    DEFAULT_QUERY_TARGET_TOOL,
    UNPREFIXED_QUERY_TARGET_TOOL,
];

/// Default page size requested on each Amazon Ads query page (API v1 max is 1000).
pub const DEFAULT_WATCH_PAGE_SIZE: u32 = 1_000;

/// Default maximum pages followed per `(entity_type, ad_product)` before stopping as incomplete.
pub const DEFAULT_MAX_PAGES_PER_PRODUCT: usize = 200;

/// Complete normalized read-only picture of one Amazon Ads account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountWatchPicture {
    /// Campaigns keyed by `campaignId`.
    pub campaigns: BTreeMap<String, CampaignSnapshot>,
    /// Ad groups keyed by `adGroupId`.
    pub ad_groups: BTreeMap<String, AdGroupSnapshot>,
    /// Targets keyed by `targetId`.
    pub targets: BTreeMap<String, TargetSnapshot>,
}

/// Watched attributes of one Amazon Ads campaign.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignSnapshot {
    /// Unique campaign identifier.
    pub campaign_id: String,
    /// Campaign state (`ENABLED`, `PAUSED`, `ARCHIVED`, etc.).
    pub state: String,
    /// Budgets sorted canonically by `(budget_type, recurrence_time_period)`.
    pub budgets: Vec<CampaignBudgetSnapshot>,
    /// Bidding strategy from `optimizations.bidSettings.bidStrategy`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bid_strategy: Option<String>,
    /// Bid adjustments from `optimizations.bidSettings.bidAdjustments` (or flat `bidSettings`).
    #[serde(default)]
    pub bid_adjustments: BidAdjustmentsSnapshot,
}

impl CampaignSnapshot {
    /// Returns the single daily monetary budget entry, if this campaign has exactly one
    /// `MONETARY` / `DAILY` budget.
    #[must_use]
    pub fn primary_daily_budget(&self) -> Option<&CampaignBudgetSnapshot> {
        let mut iter = self
            .budgets
            .iter()
            .filter(|b| b.budget_type == "MONETARY" && b.recurrence_time_period == "DAILY");
        let first = iter.next()?;
        if iter.next().is_some() {
            return None;
        }
        Some(first)
    }
}

/// Watched attributes of one campaign budget entry (`SPBudget`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignBudgetSnapshot {
    /// Budget type (e.g. `"MONETARY"`).
    pub budget_type: String,
    /// Recurrence period (`"DAILY"`, `"LIFETIME"`, `"MONTHLY"`, etc.).
    pub recurrence_time_period: String,
    /// Configured monetary budget cap in exact integer cents (`monetaryBudget.value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_cents: Option<i64>,
    /// Rule-adjusted monetary budget in exact integer cents (`monetaryBudget.ruleValue`), if active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_value_cents: Option<i64>,
    /// Optional 3-letter ISO currency code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency_code: Option<String>,
    /// Optional per-marketplace budget overrides (`marketplaceSettings`) keyed by marketplace code.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub marketplace_budgets: BTreeMap<String, MarketplaceBudgetSnapshot>,
}

/// Watched attributes of one marketplace-level monetary budget entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketplaceBudgetSnapshot {
    /// Marketplace monetary budget value in exact integer cents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_cents: Option<i64>,
    /// Marketplace rule-adjusted budget value in exact integer cents, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_value_cents: Option<i64>,
    /// Optional 3-letter ISO currency code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency_code: Option<String>,
}

/// Watched campaign bid adjustments (`SPBidAdjustments`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BidAdjustmentsSnapshot {
    /// Placement bid adjustments keyed by placement name (percentage integer).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub placement: BTreeMap<String, i64>,
    /// Audience bid adjustments keyed by `audienceId` (percentage integer).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub audience: BTreeMap<String, i64>,
    /// Creative bid adjustments keyed by `creativeType` (or `"DEFAULT"` if omitted).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub creative: BTreeMap<String, i64>,
}

/// Watched attributes of one Amazon Ads ad group (`SPAdGroup`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdGroupSnapshot {
    /// Unique ad group identifier.
    pub ad_group_id: String,
    /// Parent campaign identifier, if returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign_id: Option<String>,
    /// Ad group state (`ENABLED`, `PAUSED`, `ARCHIVED`, etc.).
    pub state: String,
    /// Default bid in exact integer cents (`bid.defaultBid`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_bid_cents: Option<i64>,
    /// Optional 3-letter ISO currency code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency_code: Option<String>,
}

/// Watched attributes of one Amazon Ads target (`SPTarget`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSnapshot {
    /// Unique target identifier.
    pub target_id: String,
    /// Parent campaign identifier (campaign-level targets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign_id: Option<String>,
    /// Parent ad group identifier (ad-group-level targets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ad_group_id: Option<String>,
    /// Target state (`ENABLED`, `PAUSED`, `ARCHIVED`, etc.).
    pub state: String,
    /// Explicit target bid in exact integer cents (`bid.bid`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bid_cents: Option<i64>,
    /// Optional 3-letter ISO currency code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency_code: Option<String>,
}

/// Failure modes for a read-only outside-change watch query pass.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum WatchReadError {
    /// Read failed before completing any partial set (transport, HTTP, auth, or strict parse error).
    #[error("check failed: {0}")]
    CheckFailed(String),
    /// Read stopped partway through (mid-pagination failure, repeated token, page cap, or partial
    /// entity coverage); saved picture must NOT be replaced.
    #[error("incomplete read: {0}")]
    Incomplete(String),
}

/// Read-only query client abstraction for capturing an account's full Amazon Ads picture.
#[async_trait]
pub trait AdsWatchClient: Send + Sync {
    /// Queries all campaigns, ad groups, and targets for one configured account without mutating
    /// any Amazon resource.
    async fn read_account_picture(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
        advertiser_account_id: &str,
    ) -> Result<AccountWatchPicture, WatchReadError>;
}

enum WatchTransport {
    SharedManager(Arc<UpstreamManager>),
    Standalone(BTreeMap<String, HttpUpstreamClient>),
}

/// HTTP implementation of [`AdsWatchClient`] reusing icy's pinned upstream client.
pub struct HttpAdsWatchClient {
    accounts: BTreeMap<String, AmazonAdsAccountConfig>,
    transport: WatchTransport,
    ad_products: Vec<String>,
    page_size: u32,
    max_pages_per_product: usize,
}

impl fmt::Debug for HttpAdsWatchClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let handles: Vec<&str> = self.accounts.keys().map(String::as_str).collect();
        f.debug_struct("HttpAdsWatchClient")
            .field("accounts", &handles)
            .field("ad_products", &self.ad_products)
            .field("page_size", &self.page_size)
            .field("max_pages_per_product", &self.max_pages_per_product)
            .finish()
    }
}

impl HttpAdsWatchClient {
    /// Constructs a query-only watch client backed by the connected [`UpstreamManager`].
    pub fn from_upstream_manager(
        ads_config: &AmazonAdsConfig,
        upstreams: Arc<UpstreamManager>,
    ) -> Result<Self, WatchReadError> {
        if ads_config.accounts.is_empty() {
            return Err(WatchReadError::CheckFailed(
                "amazon_ads.accounts must define at least one account".to_owned(),
            ));
        }
        Ok(Self {
            accounts: ads_config.accounts.clone(),
            transport: WatchTransport::SharedManager(upstreams),
            ad_products: DEFAULT_AD_PRODUCTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            page_size: DEFAULT_WATCH_PAGE_SIZE,
            max_pages_per_product: DEFAULT_MAX_PAGES_PER_PRODUCT,
        })
    }

    /// Constructs a standalone redirect-disabled query-only watch client directly from `IcyConfig`
    /// and a [`LwaTokenManager`] (primarily for isolated tests).
    pub fn from_config(
        config: &IcyConfig,
        token_manager: Arc<LwaTokenManager>,
        url_guard: Arc<UrlGuard>,
        timeout: Duration,
    ) -> Result<Self, WatchReadError> {
        let Some(ads_config) = &config.amazon_ads else {
            return Err(WatchReadError::CheckFailed(
                "[amazon_ads] is not configured".to_owned(),
            ));
        };
        if timeout.is_zero() {
            return Err(WatchReadError::CheckFailed(
                "Amazon Ads watch HTTP timeout must be non-zero".to_owned(),
            ));
        }

        let mut clients = BTreeMap::new();
        for (handle_id, account_cfg) in &ads_config.accounts {
            let upstream_cfg = config.upstreams.get(&account_cfg.upstream).ok_or_else(|| {
                WatchReadError::CheckFailed(format!(
                    "amazon_ads account '{handle_id}' references unknown upstream '{}'",
                    account_cfg.upstream
                ))
            })?;
            if upstream_cfg.transport != UpstreamTransport::Http {
                return Err(WatchReadError::CheckFailed(format!(
                    "amazon_ads upstream '{}' must use http transport",
                    account_cfg.upstream
                )));
            }
            let url = upstream_cfg.url.as_deref().ok_or_else(|| {
                WatchReadError::CheckFailed(format!(
                    "amazon_ads upstream '{}' is missing url",
                    account_cfg.upstream
                ))
            })?;

            let provider = token_manager
                .header_provider_for_account(handle_id, url)
                .map_err(|err| WatchReadError::CheckFailed(err.to_string()))?;
            let http_client = HttpUpstreamClient::new_uninitialized(
                &account_cfg.upstream,
                url,
                &url_guard,
                timeout,
                Some(provider),
            )
            .map_err(|err| WatchReadError::CheckFailed(err.to_string()))?;
            clients.insert(handle_id.clone(), http_client);
        }

        Ok(Self {
            accounts: ads_config.accounts.clone(),
            transport: WatchTransport::Standalone(clients),
            ad_products: DEFAULT_AD_PRODUCTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            page_size: DEFAULT_WATCH_PAGE_SIZE,
            max_pages_per_product: DEFAULT_MAX_PAGES_PER_PRODUCT,
        })
    }

    /// Overrides the ordered list of `adProductFilter` values queried per entity type.
    pub fn with_ad_products(mut self, ad_products: Vec<String>) -> Result<Self, WatchReadError> {
        if ad_products.is_empty()
            || ad_products
                .iter()
                .any(|p| p.trim().is_empty() || p.chars().any(char::is_control))
        {
            return Err(WatchReadError::CheckFailed(
                "ad_products must be a non-empty list of valid product identifiers".to_owned(),
            ));
        }
        self.ad_products = ad_products;
        Ok(self)
    }

    /// Overrides the per-page `maxResults` requested from Amazon (1..=1000).
    pub fn with_page_size(mut self, page_size: u32) -> Result<Self, WatchReadError> {
        if !(1..=1_000).contains(&page_size) {
            return Err(WatchReadError::CheckFailed(
                "watch page_size must be within 1..=1000".to_owned(),
            ));
        }
        self.page_size = page_size;
        Ok(self)
    }

    /// Overrides the maximum pages followed per `(entity_type, ad_product)` before stopping as
    /// incomplete.
    pub fn with_max_pages_per_product(mut self, max_pages: usize) -> Result<Self, WatchReadError> {
        if max_pages == 0 {
            return Err(WatchReadError::CheckFailed(
                "max_pages_per_product must be at least 1".to_owned(),
            ));
        }
        self.max_pages_per_product = max_pages;
        Ok(self)
    }

    fn resolve_account(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
        advertiser_account_id: &str,
    ) -> Result<&AmazonAdsAccountConfig, WatchReadError> {
        let account = self.accounts.get(sealed_handle_id).ok_or_else(|| {
            WatchReadError::CheckFailed(format!(
                "unknown amazon_ads account handle '{sealed_handle_id}'"
            ))
        })?;
        if header_profile_id.trim().is_empty() || header_profile_id != account.profile_id {
            return Err(WatchReadError::CheckFailed(format!(
                "header_profile_id does not match configured profile for account '{sealed_handle_id}'"
            )));
        }
        if advertiser_account_id.trim().is_empty()
            || advertiser_account_id != account.advertiser_account_id
        {
            return Err(WatchReadError::CheckFailed(format!(
                "advertiser_account_id does not match configured account '{sealed_handle_id}'"
            )));
        }
        Ok(account)
    }

    fn resolve_query_tool_name(
        &self,
        upstream: &str,
        prefixed_default: &'static str,
        unprefixed_fallback: &'static str,
    ) -> String {
        if let WatchTransport::SharedManager(mgr) = &self.transport {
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

    async fn call_query_raw(
        &self,
        sealed_handle_id: &str,
        upstream_name: &str,
        tool_name: &str,
        args: Value,
    ) -> Result<RawHttpMcpResponse, RawHttpMcpError> {
        // Hard fail-closed guard: this client may NEVER invoke any non-query tool.
        if !WATCH_ALLOWED_QUERY_TOOLS.contains(&tool_name) {
            return Err(RawHttpMcpError::NotSent {
                summary: format!("tool '{tool_name}' is not an allowlisted read-only query tool"),
            });
        }

        match &self.transport {
            WatchTransport::SharedManager(mgr) => {
                mgr.call_http_tool_raw(upstream_name, tool_name, args).await
            }
            WatchTransport::Standalone(clients) => {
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

    #[allow(clippy::too_many_arguments)]
    async fn query_all_pages<T, F>(
        &self,
        sealed_handle_id: &str,
        account: &AmazonAdsAccountConfig,
        tool_name: &str,
        op_label: &'static str,
        array_key: &'static str,
        saw_any_page: &mut bool,
        mut parse_item: F,
    ) -> Result<Vec<T>, WatchReadError>
    where
        F: FnMut(&Value) -> Result<T, String>,
    {
        let mut all_items = Vec::new();

        for ad_product in &self.ad_products {
            let mut next_token: Option<String> = None;
            let mut seen_tokens: BTreeSet<String> = BTreeSet::new();
            let mut page_count: usize = 0;
            let mut product_items_count: usize = 0;

            loop {
                page_count += 1;
                if page_count > self.max_pages_per_product {
                    return Err(WatchReadError::Incomplete(format!(
                        "{op_label} ({ad_product}) for account '{sealed_handle_id}' exceeded maximum {} pages while nextToken remained",
                        self.max_pages_per_product
                    )));
                }

                let mut body = Map::new();
                body.insert(
                    "accessRequestedAccount".to_owned(),
                    json!({ "advertiserAccountId": account.advertiser_account_id }),
                );
                body.insert(
                    "adProductFilter".to_owned(),
                    json!({ "include": [ad_product] }),
                );
                body.insert("maxResults".to_owned(), json!(self.page_size));
                if let Some(tok) = &next_token {
                    body.insert("nextToken".to_owned(), json!(tok));
                }
                let args = json!({ "body": Value::Object(body) });

                let raw = self
                    .call_query_raw(sealed_handle_id, &account.upstream, tool_name, args)
                    .await
                    .map_err(|err| {
                        let summary = match err {
                            RawHttpMcpError::NotSent { summary }
                            | RawHttpMcpError::RedirectBlocked { summary }
                            | RawHttpMcpError::Uncertain { summary, .. } => summary,
                        };
                        let msg = format!(
                            "Amazon Ads {op_label} ({ad_product}, page {page_count}) failed for account '{sealed_handle_id}': {summary}"
                        );
                        if *saw_any_page || page_count > 1 {
                            WatchReadError::Incomplete(msg)
                        } else {
                            WatchReadError::CheckFailed(msg)
                        }
                    })?;

                let payload_obj = parser::extract_query_payload(sealed_handle_id, op_label, &raw)
                    .map_err(|msg| {
                    if *saw_any_page || page_count > 1 {
                        WatchReadError::Incomplete(msg)
                    } else {
                        WatchReadError::CheckFailed(msg)
                    }
                })?;

                let page = parser::parse_page_envelope(&payload_obj, array_key, op_label).map_err(
                    |msg| {
                        if *saw_any_page || page_count > 1 {
                            WatchReadError::Incomplete(msg)
                        } else {
                            WatchReadError::CheckFailed(msg)
                        }
                    },
                )?;

                for item_val in page.items {
                    let parsed = parse_item(item_val).map_err(|reason| {
                        let msg = format!(
                            "Amazon Ads {op_label} ({ad_product}, page {page_count}) item parse error for account '{sealed_handle_id}': {reason}"
                        );
                        if *saw_any_page || page_count > 1 {
                            WatchReadError::Incomplete(msg)
                        } else {
                            WatchReadError::CheckFailed(msg)
                        }
                    })?;
                    all_items.push(parsed);
                    product_items_count += 1;
                }

                *saw_any_page = true;

                match page.next_token {
                    Some(tok) => {
                        if !seen_tokens.insert(tok.clone()) {
                            return Err(WatchReadError::Incomplete(format!(
                                "Amazon Ads {op_label} ({ad_product}) repeated pagination nextToken for account '{sealed_handle_id}'"
                            )));
                        }
                        next_token = Some(tok);
                    }
                    None => {
                        if let Some(total) = page.total_results
                            && (product_items_count as u64) < total
                        {
                            return Err(WatchReadError::Incomplete(format!(
                                "Amazon Ads {op_label} ({ad_product}) returned {product_items_count} of {total} totalResults without nextToken for account '{sealed_handle_id}'"
                            )));
                        }
                        break;
                    }
                }
            }
        }

        Ok(all_items)
    }
}

#[async_trait]
impl AdsWatchClient for HttpAdsWatchClient {
    async fn read_account_picture(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
        advertiser_account_id: &str,
    ) -> Result<AccountWatchPicture, WatchReadError> {
        let account =
            self.resolve_account(sealed_handle_id, header_profile_id, advertiser_account_id)?;

        let campaign_tool = self.resolve_query_tool_name(
            &account.upstream,
            DEFAULT_QUERY_CAMPAIGN_TOOL,
            UNPREFIXED_QUERY_CAMPAIGN_TOOL,
        );
        let ad_group_tool = self.resolve_query_tool_name(
            &account.upstream,
            DEFAULT_QUERY_AD_GROUP_TOOL,
            UNPREFIXED_QUERY_AD_GROUP_TOOL,
        );
        let target_tool = self.resolve_query_tool_name(
            &account.upstream,
            DEFAULT_QUERY_TARGET_TOOL,
            UNPREFIXED_QUERY_TARGET_TOOL,
        );

        let mut saw_any_page = false;

        let campaign_list = self
            .query_all_pages(
                sealed_handle_id,
                account,
                &campaign_tool,
                "query_campaign",
                "campaigns",
                &mut saw_any_page,
                parser::parse_campaign_snapshot,
            )
            .await?;

        let ad_group_list = self
            .query_all_pages(
                sealed_handle_id,
                account,
                &ad_group_tool,
                "query_ad_group",
                "adGroups",
                &mut saw_any_page,
                parser::parse_ad_group_snapshot,
            )
            .await?;

        let target_list = self
            .query_all_pages(
                sealed_handle_id,
                account,
                &target_tool,
                "query_target",
                "targets",
                &mut saw_any_page,
                parser::parse_target_snapshot,
            )
            .await?;

        let mut picture = AccountWatchPicture::default();
        for c in campaign_list {
            if let Some(prev) = picture.campaigns.insert(c.campaign_id.clone(), c.clone())
                && prev != c
            {
                return Err(WatchReadError::Incomplete(format!(
                    "conflicting duplicate campaignId '{}' in query_campaign pages for account '{sealed_handle_id}'",
                    c.campaign_id
                )));
            }
        }
        for ag in ad_group_list {
            if let Some(prev) = picture.ad_groups.insert(ag.ad_group_id.clone(), ag.clone())
                && prev != ag
            {
                return Err(WatchReadError::Incomplete(format!(
                    "conflicting duplicate adGroupId '{}' in query_ad_group pages for account '{sealed_handle_id}'",
                    ag.ad_group_id
                )));
            }
        }
        for t in target_list {
            if let Some(prev) = picture.targets.insert(t.target_id.clone(), t.clone())
                && prev != t
            {
                return Err(WatchReadError::Incomplete(format!(
                    "conflicting duplicate targetId '{}' in query_target pages for account '{sealed_handle_id}'",
                    t.target_id
                )));
            }
        }

        Ok(picture)
    }
}

/// Centralized, fail-closed parser for Amazon Ads MCP query responses used by the watcher.
///
/// Built against Amazon's published API v1 schemas (`SPCampaignSuccessResponse`,
/// `SPAdGroupSuccessResponse`, `SPTargetSuccessResponse`) and MCP tool input schemas; untested
/// against live Amazon endpoints.
pub(crate) mod parser {
    use super::*;

    pub(super) struct QueryPage<'a> {
        pub items: &'a [Value],
        pub next_token: Option<String>,
        pub total_results: Option<u64>,
    }

    enum JsonRpcEnvelope {
        Result(Value),
        Error { code: Option<i64> },
    }

    enum McpToolPayload {
        IsError,
        Object(Map<String, Value>),
    }

    pub(super) fn extract_query_payload(
        sealed_handle_id: &str,
        op: &'static str,
        raw: &RawHttpMcpResponse,
    ) -> Result<Map<String, Value>, String> {
        let body_sha = sha256_hex(&raw.raw_body);
        if !(200..300).contains(&raw.http_status) {
            return Err(format!(
                "Amazon Ads {op} rejected for account '{sealed_handle_id}' with HTTP {} (response_sha256={body_sha})",
                raw.http_status
            ));
        }

        let envelope = parse_jsonrpc_envelope(raw).map_err(|reason| {
            format!(
                "Amazon Ads {op} malformed JSON-RPC reply for account '{sealed_handle_id}': {reason} (response_sha256={body_sha})"
            )
        })?;

        let result_val = match envelope {
            JsonRpcEnvelope::Result(v) => v,
            JsonRpcEnvelope::Error { code } => {
                return Err(format!(
                    "Amazon Ads {op} returned JSON-RPC error (code={code:?}) for account '{sealed_handle_id}' (response_sha256={body_sha})"
                ));
            }
        };

        match extract_mcp_tool_payload(&result_val) {
            Ok(McpToolPayload::Object(obj)) => Ok(obj),
            Ok(McpToolPayload::IsError) => Err(format!(
                "Amazon Ads {op} returned MCP isError=true for account '{sealed_handle_id}' (response_sha256={body_sha})"
            )),
            Err(reason) => Err(format!(
                "Amazon Ads {op} unexpected MCP result shape for account '{sealed_handle_id}': {reason} (response_sha256={body_sha})"
            )),
        }
    }

    pub(super) fn parse_page_envelope<'a>(
        payload: &'a Map<String, Value>,
        array_key: &'static str,
        op: &'static str,
    ) -> Result<QueryPage<'a>, String> {
        let allowed = [array_key, "nextToken", "errors", "error", "totalResults"];
        for key in payload.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(format!("unexpected key '{key}' in {op} response"));
            }
        }
        if has_non_empty_error(payload.get("errors")) || has_non_empty_error(payload.get("error")) {
            return Err(format!("{op} response reported upstream error(s)"));
        }

        let total_results = match payload.get("totalResults") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64() {
                Some(n) => Some(n),
                None => {
                    return Err(format!(
                        "{op} field 'totalResults' must be a non-negative integer"
                    ));
                }
            },
        };

        let next_token = match payload.get("nextToken") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(Value::String(s)) => {
                if s.chars().any(char::is_control) {
                    return Err(format!(
                        "{op} field 'nextToken' contains control characters"
                    ));
                }
                Some(s.clone())
            }
            Some(_) => return Err(format!("{op} field 'nextToken' must be a string or null")),
        };

        let items = payload
            .get(array_key)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{op} response missing '{array_key}' array"))?;

        Ok(QueryPage {
            items: items.as_slice(),
            next_token,
            total_results,
        })
    }

    pub(crate) fn parse_campaign_snapshot(val: &Value) -> Result<CampaignSnapshot, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "campaign entry is not a JSON object".to_owned())?;
        if has_non_empty_error(obj.get("errors")) || has_non_empty_error(obj.get("error")) {
            return Err("campaign entry contains upstream error".to_owned());
        }

        let campaign_id = require_non_empty_str(obj, "campaignId", "campaign")?;
        let state = require_non_empty_str(obj, "state", "campaign")?;

        let mut budgets = Vec::new();
        if let Some(budgets_val) = obj.get("budgets") {
            let arr = budgets_val
                .as_array()
                .ok_or_else(|| "campaign 'budgets' must be an array".to_owned())?;
            for b in arr {
                budgets.push(parse_campaign_budget(b)?);
            }
        }
        budgets.sort_by(|a, b| {
            (&a.budget_type, &a.recurrence_time_period)
                .cmp(&(&b.budget_type, &b.recurrence_time_period))
        });

        let (bid_strategy, bid_adjustments) = match obj.get("optimizations") {
            None | Some(Value::Null) => (None, BidAdjustmentsSnapshot::default()),
            Some(Value::Object(opt)) => parse_campaign_optimizations(opt)?,
            Some(_) => return Err("campaign 'optimizations' must be an object".to_owned()),
        };

        Ok(CampaignSnapshot {
            campaign_id,
            state,
            budgets,
            bid_strategy,
            bid_adjustments,
        })
    }

    fn parse_campaign_budget(val: &Value) -> Result<CampaignBudgetSnapshot, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "campaign budget entry is not an object".to_owned())?;
        let budget_type = require_non_empty_str(obj, "budgetType", "campaign budget")?;
        let recurrence_time_period =
            require_non_empty_str(obj, "recurrenceTimePeriod", "campaign budget")?;
        let budget_value = obj
            .get("budgetValue")
            .and_then(Value::as_object)
            .ok_or_else(|| "campaign budget missing 'budgetValue' object".to_owned())?;

        let mut value_cents = None;
        let mut rule_value_cents = None;
        let mut currency_code = None;
        let mut marketplace_budgets = BTreeMap::new();

        if let Some(mbv_val) = budget_value.get("monetaryBudgetValue") {
            let mbv = mbv_val
                .as_object()
                .ok_or_else(|| "budgetValue.monetaryBudgetValue must be an object".to_owned())?;
            if let Some(mb_val) = mbv.get("monetaryBudget") {
                let mb = mb_val.as_object().ok_or_else(|| {
                    "monetaryBudgetValue.monetaryBudget must be an object".to_owned()
                })?;
                if let Some(v) = mb.get("value").filter(|v| !v.is_null()) {
                    value_cents = Some(parse_non_negative_cents(v, "monetaryBudget.value")?);
                }
                if let Some(rv) = mb.get("ruleValue").filter(|v| !v.is_null()) {
                    rule_value_cents =
                        Some(parse_non_negative_cents(rv, "monetaryBudget.ruleValue")?);
                }
                if let Some(cc) = optional_non_empty_str(mb, "currencyCode", "monetaryBudget")? {
                    validate_currency_code(&cc, "monetaryBudget")?;
                    currency_code = Some(cc);
                }
            }
            if let Some(ms_val) = mbv.get("marketplaceSettings").filter(|v| !v.is_null()) {
                let arr = ms_val.as_array().ok_or_else(|| {
                    "monetaryBudgetValue.marketplaceSettings must be an array".to_owned()
                })?;
                for entry in arr {
                    let eobj = entry
                        .as_object()
                        .ok_or_else(|| "marketplaceSettings entry must be an object".to_owned())?;
                    let marketplace =
                        require_non_empty_str(eobj, "marketplace", "marketplaceSettings")?;
                    let mb_obj = eobj
                        .get("monetaryBudget")
                        .and_then(Value::as_object)
                        .unwrap_or(eobj);
                    let m_val = match mb_obj.get("value").filter(|v| !v.is_null()) {
                        Some(v) => Some(parse_non_negative_cents(v, "marketplaceSettings.value")?),
                        None => None,
                    };
                    let m_rule = match mb_obj.get("ruleValue").filter(|v| !v.is_null()) {
                        Some(v) => Some(parse_non_negative_cents(
                            v,
                            "marketplaceSettings.ruleValue",
                        )?),
                        None => None,
                    };
                    let m_cc =
                        optional_non_empty_str(mb_obj, "currencyCode", "marketplaceSettings")?;
                    if let Some(cc) = &m_cc {
                        validate_currency_code(cc, "marketplaceSettings")?;
                    }
                    let snap = MarketplaceBudgetSnapshot {
                        value_cents: m_val,
                        rule_value_cents: m_rule,
                        currency_code: m_cc,
                    };
                    if marketplace_budgets.insert(marketplace, snap).is_some() {
                        return Err("duplicate marketplace in marketplaceSettings".to_owned());
                    }
                }
            }
        } else if budget_type == "MONETARY" {
            return Err("MONETARY budget missing 'monetaryBudgetValue'".to_owned());
        }

        Ok(CampaignBudgetSnapshot {
            budget_type,
            recurrence_time_period,
            value_cents,
            rule_value_cents,
            currency_code,
            marketplace_budgets,
        })
    }

    fn parse_campaign_optimizations(
        opt: &Map<String, Value>,
    ) -> Result<(Option<String>, BidAdjustmentsSnapshot), String> {
        let Some(bs_val) = opt.get("bidSettings").filter(|v| !v.is_null()) else {
            return Ok((None, BidAdjustmentsSnapshot::default()));
        };
        let bs = bs_val
            .as_object()
            .ok_or_else(|| "optimizations.bidSettings must be an object".to_owned())?;
        let bid_strategy = optional_non_empty_str(bs, "bidStrategy", "bidSettings")?;

        let has_nested = bs.get("bidAdjustments").is_some_and(|v| !v.is_null());
        let has_flat = bs.contains_key("placementBidAdjustments")
            || bs.contains_key("audienceBidAdjustments")
            || bs.contains_key("creativeBidAdjustments");
        if has_nested && has_flat {
            return Err(
                "bidSettings contains both nested 'bidAdjustments' and flat adjustment arrays"
                    .to_owned(),
            );
        }

        let adj_obj = if has_nested {
            bs.get("bidAdjustments")
                .and_then(Value::as_object)
                .ok_or_else(|| "bidSettings.bidAdjustments must be an object".to_owned())?
        } else {
            bs
        };

        let mut adjustments = BidAdjustmentsSnapshot::default();

        if let Some(arr_val) = adj_obj
            .get("placementBidAdjustments")
            .filter(|v| !v.is_null())
        {
            let arr = arr_val
                .as_array()
                .ok_or_else(|| "placementBidAdjustments must be an array".to_owned())?;
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| "placementBidAdjustments entry must be an object".to_owned())?;
                let placement = require_non_empty_str(obj, "placement", "placementBidAdjustments")?;
                let pct = obj
                    .get("percentage")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| {
                        "placementBidAdjustments entry missing integer 'percentage'".to_owned()
                    })?;
                if adjustments.placement.insert(placement, pct).is_some() {
                    return Err("duplicate placement in placementBidAdjustments".to_owned());
                }
            }
        }

        if let Some(arr_val) = adj_obj
            .get("audienceBidAdjustments")
            .filter(|v| !v.is_null())
        {
            let arr = arr_val
                .as_array()
                .ok_or_else(|| "audienceBidAdjustments must be an array".to_owned())?;
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| "audienceBidAdjustments entry must be an object".to_owned())?;
                let audience_id =
                    require_non_empty_str(obj, "audienceId", "audienceBidAdjustments")?;
                match obj.get("percentage") {
                    // Per SPAudienceBidAdjustment schema: null removes audience adjustment.
                    None | Some(Value::Null) => {}
                    Some(v) => {
                        let pct = v.as_i64().ok_or_else(|| {
                            "audienceBidAdjustments 'percentage' must be an integer or null"
                                .to_owned()
                        })?;
                        if adjustments.audience.insert(audience_id, pct).is_some() {
                            return Err("duplicate audienceId in audienceBidAdjustments".to_owned());
                        }
                    }
                }
            }
        }

        if let Some(arr_val) = adj_obj
            .get("creativeBidAdjustments")
            .filter(|v| !v.is_null())
        {
            let arr = arr_val
                .as_array()
                .ok_or_else(|| "creativeBidAdjustments must be an array".to_owned())?;
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| "creativeBidAdjustments entry must be an object".to_owned())?;
                let creative_type =
                    optional_non_empty_str(obj, "creativeType", "creativeBidAdjustments")?
                        .unwrap_or_else(|| "DEFAULT".to_owned());
                let pct = obj
                    .get("percentage")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| {
                        "creativeBidAdjustments entry missing integer 'percentage'".to_owned()
                    })?;
                if adjustments.creative.insert(creative_type, pct).is_some() {
                    return Err("duplicate creativeType in creativeBidAdjustments".to_owned());
                }
            }
        }

        Ok((bid_strategy, adjustments))
    }

    pub(crate) fn parse_ad_group_snapshot(val: &Value) -> Result<AdGroupSnapshot, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "ad group entry is not a JSON object".to_owned())?;
        if has_non_empty_error(obj.get("errors")) || has_non_empty_error(obj.get("error")) {
            return Err("ad group entry contains upstream error".to_owned());
        }

        let ad_group_id = require_non_empty_str(obj, "adGroupId", "adGroup")?;
        let campaign_id = optional_non_empty_str(obj, "campaignId", "adGroup")?;
        let state = require_non_empty_str(obj, "state", "adGroup")?;

        let (default_bid_cents, currency_code) = match obj.get("bid") {
            None | Some(Value::Null) => (None, None),
            Some(Value::Object(bid_obj)) => {
                let default_bid = match bid_obj.get("defaultBid").filter(|v| !v.is_null()) {
                    Some(v) => Some(parse_non_negative_cents(v, "adGroup.bid.defaultBid")?),
                    None => None,
                };
                let cc = optional_non_empty_str(bid_obj, "currencyCode", "adGroup.bid")?;
                if let Some(code) = &cc {
                    validate_currency_code(code, "adGroup.bid")?;
                }
                (default_bid, cc)
            }
            Some(_) => return Err("ad group 'bid' must be an object or null".to_owned()),
        };

        Ok(AdGroupSnapshot {
            ad_group_id,
            campaign_id,
            state,
            default_bid_cents,
            currency_code,
        })
    }

    pub(crate) fn parse_target_snapshot(val: &Value) -> Result<TargetSnapshot, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "target entry is not a JSON object".to_owned())?;
        if has_non_empty_error(obj.get("errors")) || has_non_empty_error(obj.get("error")) {
            return Err("target entry contains upstream error".to_owned());
        }

        let target_id = require_non_empty_str(obj, "targetId", "target")?;
        let campaign_id = optional_non_empty_str(obj, "campaignId", "target")?;
        let ad_group_id = optional_non_empty_str(obj, "adGroupId", "target")?;
        let state = require_non_empty_str(obj, "state", "target")?;

        let (bid_cents, currency_code) = match obj.get("bid") {
            None | Some(Value::Null) => (None, None),
            Some(Value::Object(bid_obj)) => {
                let bid = match bid_obj.get("bid").filter(|v| !v.is_null()) {
                    Some(v) => Some(parse_non_negative_cents(v, "target.bid.bid")?),
                    None => None,
                };
                let cc = optional_non_empty_str(bid_obj, "currencyCode", "target.bid")?;
                if let Some(code) = &cc {
                    validate_currency_code(code, "target.bid")?;
                }
                (bid, cc)
            }
            Some(_) => return Err("target 'bid' must be an object or null".to_owned()),
        };

        Ok(TargetSnapshot {
            target_id,
            campaign_id,
            ad_group_id,
            state,
            bid_cents,
            currency_code,
        })
    }

    /// Converts a JSON decimal number to exact non-negative integer cents via `rust_decimal`
    /// without `f64` arithmetic. Rejects negative numbers, scientific notation, > 2 decimal
    /// places, non-numbers, and values above `MAX_SAFE_MONEY_CENTS` (`2^53 - 1`).
    pub(crate) fn parse_non_negative_cents(
        value: &Value,
        field: &'static str,
    ) -> Result<i64, String> {
        let Some(num) = value.as_number() else {
            return Err(format!("{field} must be a JSON number"));
        };
        let raw_str = num.to_string();
        if raw_str.contains(['e', 'E']) {
            return Err(format!("{field} in scientific notation is denied"));
        }
        let dec =
            Decimal::from_str(&raw_str).map_err(|_| format!("{field} is not a valid decimal"))?;
        if dec < Decimal::ZERO {
            return Err(format!("{field} must be non-negative"));
        }
        let normalized = dec.normalize();
        if normalized.scale() > 2 {
            return Err(format!("{field} has more than two decimal places"));
        }
        let cents_dec = normalized
            .checked_mul(Decimal::from(100))
            .ok_or_else(|| format!("{field} overflow"))?;
        if !cents_dec.fract().is_zero() {
            return Err(format!("{field} is not an exact number of cents"));
        }
        let cents = cents_dec
            .to_i64()
            .ok_or_else(|| format!("{field} exceeds i64"))?;
        if !(0..=MAX_SAFE_MONEY_CENTS).contains(&cents) {
            return Err(format!(
                "{field} out of safe range (0..={MAX_SAFE_MONEY_CENTS})"
            ));
        }
        Ok(cents)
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
                Some(true) => return Ok(McpToolPayload::IsError),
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

    fn validate_currency_code(code: &str, context: &'static str) -> Result<(), String> {
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(format!("{context} has invalid currencyCode"));
        }
        Ok(())
    }

    fn require_non_empty_str(
        obj: &Map<String, Value>,
        key: &'static str,
        context: &'static str,
    ) -> Result<String, String> {
        let val = obj
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{context} missing string '{key}'"))?;
        if val.is_empty() || val.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("{context} has invalid '{key}' value"));
        }
        Ok(val.to_owned())
    }

    fn optional_non_empty_str(
        obj: &Map<String, Value>,
        key: &'static str,
        context: &'static str,
    ) -> Result<Option<String>, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => {
                if s.is_empty() || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err(format!("{context} has invalid '{key}' value"));
                }
                Ok(Some(s.clone()))
            }
            Some(_) => Err(format!("{context} field '{key}' must be a string or null")),
        }
    }
}
