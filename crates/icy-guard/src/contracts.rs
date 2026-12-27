//! Shared contracts for the Amazon Ads MCP guard.
//!
//! Defines the single source-of-truth action/tool mapping, strict parsed request types,
//! preflight records, [`GuardOutcome`], canonical spend-receipt records, FIDO2 assertion
//! verification contracts, persistence record types, service traits, and error types.

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::bid_cap::CampaignBidSettings;

/// Cedar engine version recorded in spend receipts.
pub const CEDAR_VERSION: &str = "4.16.0";

/// Schema version recorded in [`SpendReceiptPayload::schema_version`].
pub const SPEND_RECEIPT_SCHEMA_VERSION: &str = "icy.spend_receipt.v1";

/// Signature algorithm recorded in [`ReceiptSignature::algorithm`].
pub const SPEND_RECEIPT_ALGORITHM: &str = "Ed25519";

/// Canonicalization scheme recorded in [`ReceiptSignature::canonicalization`].
pub const SPEND_RECEIPT_CANONICALIZATION: &str = "RFC8785-JCS";

/// Relying party ID shared by browser WebAuthn and direct USB CTAP2 assertions.
pub const FIDO2_RP_ID: &str = "localhost";

/// Default lifetime for issued single-use server nonces (5 minutes).
pub const DEFAULT_NONCE_TTL_SECS: i64 = 300;

/// Number of failed TOTP codes within [`TOTP_LOCKOUT_WINDOW_SECS`] that locks an approver.
pub const TOTP_LOCKOUT_THRESHOLD: u32 = 5;

/// Rolling window in seconds for TOTP failure lockout (15 minutes).
pub const TOTP_LOCKOUT_WINDOW_SECS: i64 = 900;

/// Largest exact integer representable in IEEE-754 doubles (RFC 8785 JCS safe integer ceiling).
pub const MAX_SAFE_JCS_INT: i64 = (1_i64 << 53) - 1;

/// Largest monetary amount in integer cents accepted by the guard (safe in both `i64` and JCS).
pub const MAX_SAFE_MONEY_CENTS: i64 = MAX_SAFE_JCS_INT;

/// Minimum allowed target bid in integer cents (`$0.10`), matching the Cedar policy floor.
pub const MIN_BID_CENTS: i64 = 10;

/// Default maximum number of target bid increases allowed per account in any 24-hour window.
pub const DEFAULT_MAX_ACCOUNT_BID_INCREASES_24H: i64 = 20;

const fn default_max_account_bid_increases_24h() -> i64 {
    DEFAULT_MAX_ACCOUNT_BID_INCREASES_24H
}

/// Stable error code returned to an agent when a guarded Amazon Ads call is staged.
pub const ERROR_CODE_ADS_ACTION_STAGED: &str = "ICY_ACTION_STAGED";

/// Official Amazon Ads MCP endpoints (NA, EU, FE).
pub const AMAZON_ADS_MCP_HOSTS: &[&str] = &[
    "advertising-ai.amazon.com",
    "advertising-ai-eu.amazon.com",
    "advertising-ai-fe.amazon.com",
];

/// Login with Amazon (LwA) OAuth2 token endpoint.
pub const AMAZON_LWA_TOKEN_URL: &str = "https://api.amazon.com/auth/o2/token";

/// HTTP header carrying the Login with Amazon client ID.
pub const HEADER_AMAZON_ADS_CLIENT_ID: &str = "Amazon-Ads-ClientId";

/// HTTP header fixing Amazon Ads MCP account selection mode.
pub const HEADER_AMAZON_ADS_ACCOUNT_SELECTION_MODE: &str = "Amazon-Ads-AI-Account-Selection-Mode";

/// Value for [`HEADER_AMAZON_ADS_ACCOUNT_SELECTION_MODE`] when pinned to one profile.
pub const ACCOUNT_SELECTION_MODE_FIXED: &str = "FIXED";

/// HTTP header carrying the Amazon Ads profile scope.
pub const HEADER_AMAZON_ADS_SCOPE: &str = "Amazon-Advertising-API-Scope";

/// Domain prefix for hardware FIDO2 stage-approval signatures.
pub const DOMAIN_ADS_APPROVAL: &[u8] = b"icy.v1.ads_approval\0";

/// Domain prefix for hardware FIDO2 stage-rejection signatures.
pub const DOMAIN_ADS_STAGE_REJECT: &[u8] = b"icy.v1.ads_stage_reject\0";

/// Domain prefix for hardware FIDO2 unfreeze signatures.
pub const DOMAIN_ADS_CONTROL_UNFREEZE: &[u8] = b"icy.v1.ads_control_unfreeze\0";

/// Domain prefix for hardware FIDO2 policy-reload signatures.
pub const DOMAIN_ADS_CONTROL_POLICY_RELOAD: &[u8] = b"icy.v1.ads_control_policy_reload\0";

/// Domain prefix for hardware FIDO2 key-enrolment authorization signatures.
pub const DOMAIN_ADS_KEY_ENROLL: &[u8] = b"icy.v1.ads_key_enroll\0";

/// Domain prefix for hardware FIDO2 key-revocation authorization signatures.
pub const DOMAIN_ADS_KEY_REVOKE: &[u8] = b"icy.v1.ads_key_revoke\0";

/// Domain prefix for canonical length-prefixed policy bundle digests.
pub const DOMAIN_ADS_POLICY_BUNDLE: &[u8] = b"icy.v1.ads_policy_bundle\0";

/// Domain prefix for sealing `fido2_credentials` rows with an external device key.
pub const DOMAIN_ADS_CREDENTIAL_SEAL: &[u8] = b"icy.v1.ads_fido2_credential_seal\0";

// ---------------------------------------------------------------------------
// Action / tool mapping
// ---------------------------------------------------------------------------

/// Entity kind referenced in the 24-hour mutation ledger and attempts log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdsEntityType {
    /// Campaign entity (`"campaign"`).
    Campaign,
    /// Target entity (`"target"`).
    Target,
}

impl AdsEntityType {
    /// Returns the canonical database/ledger string for this entity type.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Campaign => "campaign",
            Self::Target => "target",
        }
    }

    /// Parses a strict canonical entity type string.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "campaign" => Some(Self::Campaign),
            "target" => Some(Self::Target),
            _ => None,
        }
    }
}

impl fmt::Display for AdsEntityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Guarded Amazon Ads MCP write actions mapped to Cedar actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdsAction {
    /// Update a campaign daily monetary budget (`Action::"postupdate_campaign_budget"`).
    UpdateCampaignBudget,
    /// Update a target bid (`Action::"postupdate_target_bid"`).
    UpdateTargetBid,
    /// Delete a campaign (`Action::"postdelete_campaign"`, unconditionally forbidden).
    DeleteCampaign,
}

impl AdsAction {
    /// Returns the Cedar action ID in `amazon_ads.cedarschema`.
    #[must_use]
    pub const fn cedar_action_name(self) -> &'static str {
        match self {
            Self::UpdateCampaignBudget => "postupdate_campaign_budget",
            Self::UpdateTargetBid => "postupdate_target_bid",
            Self::DeleteCampaign => "postdelete_campaign",
        }
    }

    /// Returns the canonical Amazon Ads MCP tool name with the `campaign_management-` prefix.
    #[must_use]
    pub const fn canonical_tool_name(self) -> &'static str {
        match self {
            Self::UpdateCampaignBudget => "campaign_management-update_campaign_budget",
            Self::UpdateTargetBid => "campaign_management-update_target_bid",
            Self::DeleteCampaign => "campaign_management-delete_campaign",
        }
    }

    /// Returns the entity type targeted by this action.
    #[must_use]
    pub const fn entity_type(self) -> AdsEntityType {
        match self {
            Self::UpdateCampaignBudget | Self::DeleteCampaign => AdsEntityType::Campaign,
            Self::UpdateTargetBid => AdsEntityType::Target,
        }
    }

    /// Resolves a real Amazon Ads MCP tool name (with or without `campaign_management-` prefix)
    /// via [`GUARDED_WRITE_TOOLS`].
    #[must_use]
    pub fn from_tool_name(tool_name: &str) -> Option<Self> {
        GUARDED_WRITE_TOOLS
            .iter()
            .find_map(|(name, action)| (*name == tool_name).then_some(*action))
    }

    /// Resolves a Cedar action name (`"postupdate_campaign_budget"`, etc.).
    #[must_use]
    pub fn from_cedar_action_name(action_name: &str) -> Option<Self> {
        match action_name {
            "postupdate_campaign_budget" => Some(Self::UpdateCampaignBudget),
            "postupdate_target_bid" => Some(Self::UpdateTargetBid),
            "postdelete_campaign" => Some(Self::DeleteCampaign),
            _ => None,
        }
    }
}

impl fmt::Display for AdsAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.cedar_action_name())
    }
}

/// Single authoritative table mapping real Amazon Ads MCP write tools to Cedar actions.
///
/// Accepts both the prefixed (`campaign_management-*`) and unprefixed tool names.
pub const GUARDED_WRITE_TOOLS: &[(&str, AdsAction)] = &[
    (
        "campaign_management-update_campaign_budget",
        AdsAction::UpdateCampaignBudget,
    ),
    ("update_campaign_budget", AdsAction::UpdateCampaignBudget),
    (
        "campaign_management-update_target_bid",
        AdsAction::UpdateTargetBid,
    ),
    ("update_target_bid", AdsAction::UpdateTargetBid),
    (
        "campaign_management-delete_campaign",
        AdsAction::DeleteCampaign,
    ),
    ("delete_campaign", AdsAction::DeleteCampaign),
];

/// Fixed exact-name allowlist of read-only Amazon Ads MCP tools that pass through to icy's
/// normal policy checks on a guarded upstream. Every unlisted tool is denied fail-closed.
pub const ALLOWED_READ_TOOLS: &[&str] = &[
    // Campaign management queries
    "campaign_management-query_campaign",
    "query_campaign",
    "campaign_management-query_ad_group",
    "query_ad_group",
    "campaign_management-query_ad",
    "query_ad",
    "campaign_management-query_target",
    "query_target",
    "campaign_management-query_portfolio",
    "query_portfolio",
    "campaign_management-query_ad_association",
    "query_ad_association",
    "campaign_management-query_branded_keywords_pricings",
    "query_branded_keywords_pricings",
    // Account & profile read queries
    "account_management-query_advertiser_account",
    "query_advertiser_account",
    "account_management-list_advertiser_accounts",
    "list_advertiser_accounts",
    "account_management-list_profiles",
    "list_profiles",
    // Reporting & billing read queries
    "reporting-retrieve_report",
    "retrieve_report",
    "reporting-get_report_status",
    "get_report_status",
    "reporting-query_report",
    "query_report",
    "billing-query_billing_status",
    "query_billing_status",
];

/// Classification of a tool name invoked against a guarded Amazon Ads upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdsToolClass {
    /// One of the three guarded write actions; must pass through `icy-guard`.
    GuardedWrite(AdsAction),
    /// An explicitly allowlisted read-only tool; passes to icy's normal gateway checks.
    AllowedRead,
    /// Any other tool (including `update_campaign`, `create_campaign`, `invoke_tool`, etc.);
    /// denied fail-closed.
    Denied,
}

/// Classifies an un-namespaced Amazon Ads MCP tool name fail-closed.
#[must_use]
pub fn classify_ads_tool(tool_name: &str) -> AdsToolClass {
    if let Some(action) = AdsAction::from_tool_name(tool_name) {
        return AdsToolClass::GuardedWrite(action);
    }
    if ALLOWED_READ_TOOLS.contains(&tool_name) {
        return AdsToolClass::AllowedRead;
    }
    AdsToolClass::Denied
}

/// Returns `true` if `host` matches one of the official Amazon Ads MCP hosts
/// (`advertising-ai.amazon.com`, `advertising-ai-eu.amazon.com`, `advertising-ai-fe.amazon.com`).
#[must_use]
pub fn is_amazon_ads_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    AMAZON_ADS_MCP_HOSTS.contains(&normalized.as_str())
}

/// Returns `true` if `host` looks like an Amazon Ads endpoint (official MCP hosts or any
/// `*.amazon.*` advertising/ads subdomain such as `sub.advertising-ai.amazon.com`,
/// `advertising-ai.eu.amazon.com`, `advertising-api*.amazon.*`, `advertising.amazon.*`, or
/// `ads.amazon.*`). Used at config load to ensure no unguarded upstream points at Amazon Ads
/// alongside `[amazon_ads]`.
#[must_use]
pub fn is_amazon_ads_like_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if AMAZON_ADS_MCP_HOSTS.contains(&normalized.as_str()) {
        return true;
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 3 {
        return false;
    }
    let Some(amazon_idx) = labels
        .iter()
        .enumerate()
        .rev()
        .find(|(idx, lbl)| **lbl == "amazon" && *idx > 0 && *idx + 1 < labels.len())
        .map(|(idx, _)| idx)
    else {
        return false;
    };
    labels[..amazon_idx].iter().any(|lbl| {
        *lbl == "advertising-ai"
            || lbl.starts_with("advertising-ai-")
            || *lbl == "advertising-api"
            || lbl.starts_with("advertising-api-")
            || *lbl == "advertising"
            || *lbl == "ads"
    })
}

// ---------------------------------------------------------------------------
// Strict parsed request types
// ---------------------------------------------------------------------------

/// Strictly parsed single-campaign daily monetary budget update request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedBudgetUpdate {
    /// `body.accessRequestedAccount.advertiserAccountId` (must match account config).
    pub advertiser_account_id: String,
    /// Target campaign identifier.
    pub campaign_id: String,
    /// Requested daily monetary budget in exact integer hundredths (cents).
    pub new_budget_cents: i64,
}

/// Strictly parsed single-target bid update request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedBidUpdate {
    /// `body.accessRequestedAccount.advertiserAccountId` (must match account config).
    pub advertiser_account_id: String,
    /// Target identifier.
    pub target_id: String,
    /// Requested bid in exact integer hundredths (cents).
    pub new_bid_cents: i64,
}

/// Strictly parsed single-campaign delete request (always denied by policy).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedCampaignDelete {
    /// `body.accessRequestedAccount.advertiserAccountId` (must match account config).
    pub advertiser_account_id: String,
    /// Campaign identifier requested for deletion.
    pub campaign_id: String,
}

/// Parsed guarded Amazon Ads MCP write request (strictly one entity change per call).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ParsedAdsRequest {
    /// Campaign daily monetary budget update.
    UpdateCampaignBudget(ParsedBudgetUpdate),
    /// Target bid update.
    UpdateTargetBid(ParsedBidUpdate),
    /// Campaign deletion.
    DeleteCampaign(ParsedCampaignDelete),
}

impl ParsedAdsRequest {
    /// Returns the Cedar/guard action corresponding to this parsed request.
    #[must_use]
    pub const fn action(&self) -> AdsAction {
        match self {
            Self::UpdateCampaignBudget(_) => AdsAction::UpdateCampaignBudget,
            Self::UpdateTargetBid(_) => AdsAction::UpdateTargetBid,
            Self::DeleteCampaign(_) => AdsAction::DeleteCampaign,
        }
    }

    /// Returns the entity type targeted by this request.
    #[must_use]
    pub const fn entity_type(&self) -> AdsEntityType {
        self.action().entity_type()
    }

    /// Returns the campaign ID or target ID being mutated.
    #[must_use]
    pub fn entity_id(&self) -> &str {
        match self {
            Self::UpdateCampaignBudget(req) => &req.campaign_id,
            Self::UpdateTargetBid(req) => &req.target_id,
            Self::DeleteCampaign(req) => &req.campaign_id,
        }
    }

    /// Returns the `advertiserAccountId` parsed from the request body.
    #[must_use]
    pub fn advertiser_account_id(&self) -> &str {
        match self {
            Self::UpdateCampaignBudget(req) => &req.advertiser_account_id,
            Self::UpdateTargetBid(req) => &req.advertiser_account_id,
            Self::DeleteCampaign(req) => &req.advertiser_account_id,
        }
    }

    /// Returns the requested new monetary amount in cents (`None` for deletes).
    #[must_use]
    pub const fn new_amount_cents(&self) -> Option<i64> {
        match self {
            Self::UpdateCampaignBudget(req) => Some(req.new_budget_cents),
            Self::UpdateTargetBid(req) => Some(req.new_bid_cents),
            Self::DeleteCampaign(_) => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Principal, account limits, preflight records, and guard outcome
// ---------------------------------------------------------------------------

/// Configured account limits and identifiers passed into preflight and Cedar entity construction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdsAccountLimits {
    /// Sealed handle identifier (account key under `[amazon_ads.accounts.<id>]`).
    pub sealed_handle_id: String,
    /// Amazon Ads profile ID sent in `Amazon-Advertising-API-Scope`.
    pub profile_id: String,
    /// Expected `body.accessRequestedAccount.advertiserAccountId`.
    pub advertiser_account_id: String,
    /// Allowlisted portfolio IDs permitted for budget changes.
    pub allowed_portfolio_ids: Vec<String>,
    /// Minimum permitted daily budget in integer cents.
    pub min_daily_budget_cents: i64,
    /// Maximum permitted daily budget in integer cents.
    pub max_daily_budget_cents: i64,
    /// Maximum permitted target CPC bid in integer cents.
    pub max_cpc_cents: i64,
    /// Maximum cumulative budget increase across the whole account in any 24 hours (cents).
    /// `None` means unset: every budget or bid increase is refused while decreases still work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_account_budget_increase_24h_cents: Option<i64>,
    /// Maximum number of target bid increases across the whole account in any 24 hours (default 20).
    #[serde(default = "default_max_account_bid_increases_24h")]
    pub max_account_bid_increases_24h: i64,
}

/// Agent identity and pinning metadata used to build Cedar `Agent` and `AgentGroup` entities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdsAgentPrincipal {
    /// Concrete icy agent identifier.
    pub principal_id: String,
    /// Cedar `AgentGroup` ID (e.g. `"ppc_optimizer"`).
    pub agent_group: String,
    /// Pinned Amazon Ads profile ID for this agent.
    pub pinned_profile_id: String,
    /// Account sealed handle identifier (never a raw token).
    pub sealed_handle_id: String,
}

/// Hydrated pre-flight context for `postupdate_campaign_budget`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetPreflight {
    /// UTC RFC 3339 timestamp when live state was hydrated.
    pub hydrated_at_utc: String,
    /// `FreezeLatch` frozen OR `runtime_state.global_freeze` frozen.
    pub global_freeze: bool,
    /// Profile ID sent in the `Amazon-Advertising-API-Scope` header.
    pub header_profile_id: String,
    /// Campaign identifier.
    pub campaign_id: String,
    /// Profile ID owning the campaign (from live Amazon read).
    pub campaign_profile_id: String,
    /// Portfolio ID reported by Amazon, if the campaign belongs to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portfolio_id: Option<String>,
    /// Whether `portfolio_id` is in the account's `allowed_portfolio_ids`.
    pub portfolio_allowed: bool,
    /// Account minimum daily budget in cents.
    pub min_daily_budget_cents: i64,
    /// Account maximum daily budget in cents.
    pub max_daily_budget_cents: i64,
    /// Live current daily budget in cents (strictly positive; zero/missing fails closed).
    pub current_budget_cents: i64,
    /// Live `monetaryBudget.ruleValue` in cents when a budget rule is active on Amazon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_rule_budget_cents: Option<i64>,
    /// Requested new daily budget in cents.
    pub new_budget_cents: i64,
    /// Projected budget with an active budget rule scaled by `ruleValue / value` (rounded up).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_rule_budget_cents: Option<i64>,
    /// Effective new daily budget used for maximum-budget checks on increases
    /// (`max(new_budget_cents, projected_rule_budget_cents)`).
    pub effective_new_budget_cents: i64,
    /// Effective positive daily budget increase in cents (`0` for decreases/no-ops).
    pub effective_increase_cents: i64,
    /// Signed budget change in cents (positive effective increase for increases, negative for decreases).
    pub delta_cents: i64,
    /// Percentage delta in basis points, rounded away from zero (`1500` = +15.00%).
    pub delta_bps: i64,
    /// Projected rolling 24-hour cumulative positive budget increase in basis points.
    pub rolling_24h_increase_bps: i64,
    /// Projected rolling 24-hour whole-account budget increase in cents.
    pub account_budget_increase_24h_cents: i64,
    /// Configured whole-account 24-hour budget increase cap in cents (`None` refuses all increases).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_account_budget_increase_24h_cents: Option<i64>,
    /// Minimum ASIN days of supply from retail context.
    pub min_asin_days_of_supply: i64,
    /// Whether the advertised ASIN holds the buy box from retail context.
    pub has_buy_box: bool,
}

/// Hydrated pre-flight context for `postupdate_target_bid`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BidPreflight {
    /// UTC RFC 3339 timestamp when live state was hydrated.
    pub hydrated_at_utc: String,
    /// `FreezeLatch` frozen OR `runtime_state.global_freeze` frozen.
    pub global_freeze: bool,
    /// Profile ID sent in the `Amazon-Advertising-API-Scope` header.
    pub header_profile_id: String,
    /// Target identifier.
    pub target_id: String,
    /// Profile ID owning the target (from live Amazon read).
    pub target_profile_id: String,
    /// Parent campaign identifier (from target or resolved via parent ad group).
    pub campaign_id: String,
    /// Parent ad group identifier when the target is an ad-group-level target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ad_group_id: Option<String>,
    /// Account maximum CPC bid in cents.
    pub max_cpc_cents: i64,
    /// Live current bid in cents (strictly positive; zero/missing fails closed).
    pub current_bid_cents: i64,
    /// Requested new base bid in cents.
    pub new_bid_cents: i64,
    /// Worst-case effective bid in cents under live campaign strategy and adjustments (rounded up).
    pub highest_possible_bid_cents: i64,
    /// Live campaign `optimizations.bidSettings` used to compute `highest_possible_bid_cents`.
    pub bid_settings: CampaignBidSettings,
    /// Signed base bid change in cents (`new_bid_cents - current_bid_cents`).
    pub delta_cents: i64,
    /// Signed percentage delta in basis points, rounded away from zero.
    pub delta_bps: i64,
    /// Magnitude of `delta_bps` (`delta_bps.abs()`), passed to Cedar.
    pub abs_delta_bps: i64,
    /// Number of bid updates recorded for this target in the trailing 24 hours.
    pub target_updates_24h: i64,
    /// Number of bid increases already recorded across the whole account in the trailing 24 hours.
    pub account_bid_increases_24h: i64,
    /// Configured whole-account 24-hour bid increase count cap.
    pub max_account_bid_increases_24h: i64,
    /// Configured whole-account 24-hour budget increase cap (`None` refuses bid increases too).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_account_budget_increase_24h_cents: Option<i64>,
    /// 14-day click count from retail context.
    pub lookback_14d_clicks: i64,
}

/// Hydrated pre-flight context for `postdelete_campaign`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteCampaignPreflight {
    /// UTC RFC 3339 timestamp when live state was hydrated.
    pub hydrated_at_utc: String,
    /// `FreezeLatch` frozen OR `runtime_state.global_freeze` frozen.
    pub global_freeze: bool,
    /// Profile ID sent in the `Amazon-Advertising-API-Scope` header.
    pub header_profile_id: String,
    /// Campaign identifier requested for deletion.
    pub campaign_id: String,
    /// Campaign profile ID (from account/live state).
    pub campaign_profile_id: String,
    /// Whether the campaign's portfolio is allowlisted (always `false` if not hydrated).
    pub portfolio_allowed: bool,
    /// Account minimum daily budget in cents.
    pub min_daily_budget_cents: i64,
    /// Account maximum daily budget in cents.
    pub max_daily_budget_cents: i64,
}

/// Unified pre-flight payload across all three guarded write actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AdsPreflight {
    /// Campaign budget preflight.
    Budget(BudgetPreflight),
    /// Target bid preflight.
    Bid(BidPreflight),
    /// Campaign delete preflight.
    DeleteCampaign(DeleteCampaignPreflight),
}

impl AdsPreflight {
    /// Returns the UTC hydration timestamp.
    #[must_use]
    pub fn hydrated_at_utc(&self) -> &str {
        match self {
            Self::Budget(p) => &p.hydrated_at_utc,
            Self::Bid(p) => &p.hydrated_at_utc,
            Self::DeleteCampaign(p) => &p.hydrated_at_utc,
        }
    }

    /// Returns whether the guard observed a freeze during preflight.
    #[must_use]
    pub const fn global_freeze(&self) -> bool {
        match self {
            Self::Budget(p) => p.global_freeze,
            Self::Bid(p) => p.global_freeze,
            Self::DeleteCampaign(p) => p.global_freeze,
        }
    }

    /// Returns the `header_profile_id` observed during preflight.
    #[must_use]
    pub fn header_profile_id(&self) -> &str {
        match self {
            Self::Budget(p) => &p.header_profile_id,
            Self::Bid(p) => &p.header_profile_id,
            Self::DeleteCampaign(p) => &p.header_profile_id,
        }
    }

    /// Returns the signed basis-point delta to record in `mutation_ledger_24h` (`0` for deletes).
    #[must_use]
    pub const fn delta_bps(&self) -> i64 {
        match self {
            Self::Budget(p) => p.delta_bps,
            Self::Bid(p) => p.delta_bps,
            Self::DeleteCampaign(_) => 0,
        }
    }

    /// Returns the signed monetary change in cents (`0` for deletes and no-ops).
    #[must_use]
    pub const fn delta_cents(&self) -> i64 {
        match self {
            Self::Budget(p) => p.delta_cents,
            Self::Bid(p) => p.delta_cents,
            Self::DeleteCampaign(_) => 0,
        }
    }

    /// Returns `true` if this mutation strictly increases the live budget or bid.
    #[must_use]
    pub const fn is_increase(&self) -> bool {
        match self {
            Self::Budget(p) => p.new_budget_cents > p.current_budget_cents,
            Self::Bid(p) => p.new_bid_cents > p.current_bid_cents,
            Self::DeleteCampaign(_) => false,
        }
    }

    /// Returns `true` if this mutation strictly decreases the live budget or bid.
    #[must_use]
    pub const fn is_decrease(&self) -> bool {
        match self {
            Self::Budget(p) => p.new_budget_cents < p.current_budget_cents,
            Self::Bid(p) => p.new_bid_cents < p.current_bid_cents,
            Self::DeleteCampaign(_) => false,
        }
    }

    /// Returns the staged live values shown to an approver and bound into the signed challenge.
    #[must_use]
    pub const fn seen_values(&self) -> Option<StageSeenValues> {
        match self {
            Self::Budget(p) => Some(StageSeenValues {
                current_amount_cents: p.current_budget_cents,
                highest_bid_cents: None,
                rule_budget_cents: p.current_rule_budget_cents,
            }),
            Self::Bid(p) => Some(StageSeenValues {
                current_amount_cents: p.current_bid_cents,
                highest_bid_cents: Some(p.highest_possible_bid_cents),
                rule_budget_cents: None,
            }),
            Self::DeleteCampaign(_) => None,
        }
    }

    /// Returns the campaign bid settings for a bid preflight (`None` for budgets/deletes).
    #[must_use]
    pub const fn bid_settings(&self) -> Option<&CampaignBidSettings> {
        match self {
            Self::Bid(p) => Some(&p.bid_settings),
            Self::Budget(_) | Self::DeleteCampaign(_) => None,
        }
    }
}

/// Deterministic decision returned by the two-tier Cedar policy evaluator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum GuardOutcome {
    /// Permitted automatically by `auto.cedar`.
    AutoAllow {
        /// `@id` annotations of the determining permit policies.
        matched_ids: Vec<String>,
    },
    /// Not auto-permitted and no hard forbid matched; permitted by `stage.cedar` with human approval.
    StageRequired {
        /// `@id` annotations of the determining stage permit policies.
        matched_ids: Vec<String>,
    },
    /// Denied by an explicit `forbid`, default deny, or any Cedar evaluation error (fail closed).
    HardDeny {
        /// `@id` annotations (or error markers) explaining the refusal.
        reason_ids: Vec<String>,
    },
}

/// Policy tier selector for evaluation, receipts, and hot-reload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTier {
    /// Automatic execution policy tier (`auto.cedar`).
    Auto,
    /// Staged human-approval policy tier (`stage.cedar`).
    Stage,
}

impl PolicyTier {
    /// Returns `"auto"` or `"stage"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Stage => "stage",
        }
    }

    /// Parses `"auto"` or `"stage"` strictly.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "stage" => Some(Self::Stage),
            _ => None,
        }
    }
}

impl fmt::Display for PolicyTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Cryptographic hashes identifying the active Cedar policy bundle and schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleMetadata {
    /// Cedar engine version (`"4.16.0"`).
    pub cedar_version: String,
    /// SHA-256 hex digest over length-prefixed `auto.cedar` and `stage.cedar`.
    pub policy_bundle_sha256: String,
    /// SHA-256 hex digest of `amazon_ads.cedarschema`.
    pub schema_sha256: String,
}

// ---------------------------------------------------------------------------
// Amazon client, retail context, and guard state traits
// ---------------------------------------------------------------------------

/// Live campaign budget read from Amazon Ads MCP (`query_campaign`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveCampaignBudget {
    /// Campaign identifier returned by Amazon.
    pub campaign_id: String,
    /// Profile identifier owning the campaign.
    pub profile_id: String,
    /// Portfolio identifier if the campaign belongs to a portfolio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portfolio_id: Option<String>,
    /// Current daily monetary budget in exact integer cents.
    pub current_budget_cents: i64,
    /// Current `monetaryBudget.ruleValue` in exact integer cents when a budget rule is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_rule_budget_cents: Option<i64>,
}

/// Live target bid read from Amazon Ads MCP (`query_target`, optional `query_ad_group`, and
/// parent campaign's `optimizations.bidSettings`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveTargetBid {
    /// Target identifier returned by Amazon.
    pub target_id: String,
    /// Parent campaign identifier (directly on target or resolved via `query_ad_group`).
    pub campaign_id: String,
    /// Parent ad group identifier when the target is an ad-group-level target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ad_group_id: Option<String>,
    /// Profile identifier owning the target.
    pub profile_id: String,
    /// Current bid in exact integer cents.
    pub current_bid_cents: i64,
    /// Live parent campaign `optimizations.bidSettings` (`None` fails closed during preflight).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bid_settings: Option<CampaignBidSettings>,
}

/// Classified delivery/execution outcome of an upstream Amazon Ads MCP write call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamWriteOutcome {
    /// Amazon confirmed the write succeeded (HTTP 2xx, no MCP `isError`, no per-item error).
    Succeeded,
    /// The call definitely never left icy (e.g. connect failure or pre-send token failure).
    /// Recorded as `FAILED` with no ledger entry.
    NotSent,
    /// Amazon explicitly rejected the call (HTTP 4xx/5xx, MCP `isError`, or per-item error).
    /// Recorded as `FAILED` with a receipt and no ledger entry.
    Refused,
    /// Timeout, broken reply, or crash mid-flight: Amazon may have applied the change.
    /// Recorded as `UNKNOWN` with a receipt AND counted in the 24-hour ledger. Never resent.
    Unknown,
}

impl UpstreamWriteOutcome {
    /// Returns the receipt `upstream_response.outcome` string.
    #[must_use]
    pub const fn as_receipt_outcome(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::NotSent | Self::Refused => "failed",
            Self::Unknown => "unknown",
        }
    }

    /// Returns whether this outcome must count toward the 24-hour mutation ledger.
    #[must_use]
    pub const fn counts_in_ledger(self) -> bool {
        matches!(self, Self::Succeeded | Self::Unknown)
    }
}

/// Secret-free result of invoking a guarded write tool against Amazon Ads MCP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamWriteResult {
    /// UTC RFC 3339 timestamp when the upstream call completed or timed out.
    pub executed_at_utc: String,
    /// Classified outcome (`succeeded`, `not_sent`, `refused`, `unknown`).
    pub outcome: UpstreamWriteOutcome,
    /// HTTP status code if an HTTP response was received; `None` if no response arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Amazon request ID header if present; `None` if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amazon_request_id: Option<String>,
    /// Lowercase hex SHA-256 of the raw response body bytes (or SHA-256 of empty bytes if none).
    pub response_sha256: String,
    /// Secret-free diagnostic summary (never contains tokens, PINs, or raw Amazon replies).
    pub summary: String,
}

/// Upstream Amazon Ads MCP client interface used by preflight and guarded write execution.
///
/// Implemented in `icy-local`; abstracted here so `icy-guard` contains no network code.
#[async_trait]
pub trait AmazonAdsClient: Send + Sync {
    /// Reads the live daily monetary budget of `campaign_id`.
    async fn get_campaign_budget(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
        advertiser_account_id: &str,
        campaign_id: &str,
    ) -> Result<LiveCampaignBudget, GuardError>;

    /// Reads the live bid of `target_id`.
    async fn get_target_bid(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
        advertiser_account_id: &str,
        target_id: &str,
    ) -> Result<LiveTargetBid, GuardError>;

    /// Executes a guarded write MCP tool call and classifies its outcome fail-closed.
    async fn invoke_mcp_write(
        &self,
        sealed_handle_id: &str,
        header_profile_id: &str,
        tool_name: &str,
        args: &serde_json::Value,
    ) -> Result<UpstreamWriteResult, GuardError>;
}

/// Per-campaign business facts supplied by the owner's retail context file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignRetailState {
    /// Lowest days-of-supply across advertised ASINs in the campaign.
    pub min_asin_days_of_supply: i64,
    /// Whether the advertised ASIN holds the Buy Box.
    pub has_buy_box: bool,
}

/// Per-target business facts supplied by the owner's retail context file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetRetailState {
    /// Click count over the trailing 14-day lookback window.
    pub lookback_14d_clicks: i64,
}

/// Business facts grouped under one Amazon Ads profile in `context_file`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRetailContext {
    /// Per-campaign supply and Buy Box facts keyed by campaign ID.
    #[serde(default)]
    pub campaigns: BTreeMap<String, CampaignRetailState>,
    /// Per-target click lookback facts keyed by target ID.
    #[serde(default)]
    pub targets: BTreeMap<String, TargetRetailState>,
}

/// Top-level JSON document schema for `[amazon_ads].context_file`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetailContextSnapshot {
    /// RFC 3339 UTC timestamp when the snapshot was produced (stale or future timestamps deny).
    pub as_of: String,
    /// Retail state keyed by Amazon Ads `profile_id`.
    pub profiles: BTreeMap<String, ProfileRetailContext>,
}

/// Source of retail business facts (days of supply, Buy Box, 14-day clicks).
///
/// Missing, stale, future-dated, or malformed context must fail closed with `Err`.
#[async_trait]
pub trait RetailContextSource: Send + Sync {
    /// Returns campaign supply and Buy Box state for `(profile_id, campaign_id)`.
    async fn get_campaign_retail_state(
        &self,
        profile_id: &str,
        campaign_id: &str,
    ) -> Result<CampaignRetailState, GuardError>;

    /// Returns target 14-day click lookback state for `(profile_id, target_id)`.
    async fn get_target_retail_state(
        &self,
        profile_id: &str,
        target_id: &str,
    ) -> Result<TargetRetailState, GuardError>;
}

/// Read-only view of freeze state and the 24-hour mutation ledger required during preflight.
///
/// Implemented by `icy-local` combining `FreezeLatch` and `SqliteStore`, keeping `icy-guard`
/// free of database code.
#[async_trait]
pub trait GuardStateSource: Send + Sync {
    /// Returns `true` if `FreezeLatch` (device, agent, or session) OR `runtime_state.global_freeze`
    /// is frozen. A missing `runtime_state` row must fail closed (`Err`).
    async fn is_global_freeze(
        &self,
        agent_id: &str,
        session_id: Option<&str>,
    ) -> Result<bool, GuardError>;

    /// Returns the sum of positive `delta_bps` recorded for `(profile_id, campaign_id)` over the
    /// trailing 24 hours.
    async fn rolling_24h_budget_increase_bps(
        &self,
        profile_id: &str,
        campaign_id: &str,
    ) -> Result<i64, GuardError>;

    /// Returns the count of bid updates recorded for `(profile_id, target_id)` over the
    /// trailing 24 hours.
    async fn target_updates_24h(
        &self,
        profile_id: &str,
        target_id: &str,
    ) -> Result<i64, GuardError>;

    /// Returns the cumulative positive budget increase in cents across the whole account over
    /// the trailing 24 hours (counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` attempts).
    async fn account_budget_increase_24h_cents(
        &self,
        profile_id: &str,
        sealed_handle_id: &str,
    ) -> Result<i64, GuardError>;

    /// Returns the count of target bid increases across the whole account over the trailing
    /// 24 hours (counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` attempts).
    async fn account_bid_increases_24h(
        &self,
        profile_id: &str,
        sealed_handle_id: &str,
    ) -> Result<i64, GuardError>;
}

// ---------------------------------------------------------------------------
// Canonical spend receipts & offline packet verification
// ---------------------------------------------------------------------------

/// Signed canonical spend receipt persisted in `spend_receipts` and exported in NDJSON packets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSpendReceipt {
    /// Canonical receipt body serialized via RFC 8785 JCS and signed with Ed25519.
    pub payload: SpendReceiptPayload,
    /// Detached Ed25519 signature envelope over the RFC 8785 JCS bytes of `payload`.
    pub signature: ReceiptSignature,
}

/// Body of a canonical spend receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendReceiptPayload {
    /// Must equal [`SPEND_RECEIPT_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Unique receipt identifier (UUIDv7).
    pub receipt_id: String,
    /// `payload_sha256` of the preceding receipt for the same `pinned_profile_id`, or `None` for genesis.
    pub prev_receipt_sha256: Option<String>,
    /// UTC RFC 3339 timestamp when the receipt was constructed.
    pub timestamp_utc: String,
    /// Agent and pinned profile metadata (references only `sealed_handle_id`, never raw tokens).
    pub actor: ActorRecord,
    /// Guarded MCP request metadata and canonical arguments.
    pub request: RequestRecord,
    /// Policy bundle hashes and Cedar decision record.
    pub policy_evaluation: PolicyEvalRecord,
    /// Hydrated pre-flight context captured at execution time.
    pub preflight_context: serde_json::Value,
    /// Human approval proof record (`None` for `AUTO_ALLOWED` calls).
    pub approval: Option<ApprovalRecord>,
    /// Classified upstream execution result (no raw Amazon response body).
    pub upstream_response: UpstreamResponseRecord,
}

/// Actor metadata embedded in [`SpendReceiptPayload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorRecord {
    /// Concrete icy agent identifier.
    pub principal_id: String,
    /// Cedar `AgentGroup` identifier.
    pub agent_group: String,
    /// Pinned Amazon Ads profile ID.
    pub pinned_profile_id: String,
    /// Sealed credential handle ID (never raw credentials).
    pub sealed_handle_id: String,
}

/// Request metadata embedded in [`SpendReceiptPayload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRecord {
    /// Configured upstream MCP server name.
    pub mcp_server: String,
    /// Real Amazon Ads MCP tool name invoked.
    pub tool_name: String,
    /// `Amazon-Advertising-API-Scope` profile ID header sent upstream.
    pub header_profile_id: String,
    /// Lowercase hex SHA-256 of `RFC8785-JCS(args)`.
    pub canonical_args_sha256: String,
    /// Tool arguments JSON (contains no tokens or secrets).
    pub args: serde_json::Value,
}

/// Cedar policy evaluation record embedded in [`SpendReceiptPayload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEvalRecord {
    /// Cedar version (`"4.16.0"`).
    pub cedar_version: String,
    /// Length-prefixed SHA-256 digest covering both `auto.cedar` and `stage.cedar`.
    pub policy_bundle_sha256: String,
    /// SHA-256 digest of `amazon_ads.cedarschema`.
    pub schema_sha256: String,
    /// `"auto"` or `"stage"`.
    pub tier: String,
    /// `"AUTO_ALLOWED"` or `"STAGE_APPROVED"`.
    pub decision: String,
    /// Matched `@id` policy annotations.
    pub matched_policy_ids: Vec<String>,
}

/// Human approval proof mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMethod {
    /// Browser WebAuthn hardware security key (`"webauthn"`).
    #[serde(rename = "webauthn")]
    WebAuthn,
    /// Direct USB HID CTAP2 hardware security key (`"ctap2"`).
    #[serde(rename = "ctap2")]
    Ctap2,
    /// TOTP fallback (`"totp"`, staged items only, never control actions).
    #[serde(rename = "totp")]
    Totp,
}

impl ApprovalMethod {
    /// Returns `"webauthn"`, `"ctap2"`, or `"totp"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WebAuthn => "webauthn",
            Self::Ctap2 => "ctap2",
            Self::Totp => "totp",
        }
    }

    /// Parses a strict approval method string.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "webauthn" => Some(Self::WebAuthn),
            "ctap2" => Some(Self::Ctap2),
            "totp" => Some(Self::Totp),
            _ => None,
        }
    }

    /// Returns `true` for hardware-backed FIDO2 methods (`webauthn` and `ctap2`).
    #[must_use]
    pub const fn is_hardware(self) -> bool {
        matches!(self, Self::WebAuthn | Self::Ctap2)
    }
}

impl fmt::Display for ApprovalMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Live numbers displayed to the approver at staging time and bound into the signed challenge
/// (Item D: what the approver saw).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageSeenValues {
    /// Live current budget or base bid in integer cents observed when staged.
    pub current_amount_cents: i64,
    /// Highest possible effective bid in integer cents for bid changes (`None` for budgets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest_bid_cents: Option<i64>,
    /// Live `monetaryBudget.ruleValue` in integer cents for budget changes when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_budget_cents: Option<i64>,
}

/// Human approval metadata embedded in [`SpendReceiptPayload`] for staged executions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    /// Staged outbox item identifier.
    pub stage_id: String,
    /// `"webauthn"`, `"ctap2"`, or `"totp"`.
    pub method: String,
    /// Enrolled approver identifier (always sourced from the server's enrolled record).
    pub approver_id: String,
    /// UTC RFC 3339 timestamp when approval was verified.
    pub approved_at_utc: String,
    /// Hex SHA-256 binding `(stage_id, canonical_args_sha256, policy_bundle_sha256, seen_values)`.
    pub challenge_sha256: String,
    /// Live values shown to the approver and committed in `challenge_sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_values: Option<StageSeenValues>,
    /// Hardware FIDO2 assertion proof (`Some` for `"webauthn"` and `"ctap2"`, `None` for `"totp"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fido2: Option<Fido2AssertionRecord>,
    /// Matched 30-second TOTP Unix window start (`Some` for `"totp"`, `None` for FIDO2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_window_unix: Option<i64>,
}

/// Hardware FIDO2 assertion data stored in [`ApprovalRecord`] for offline verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fido2AssertionRecord {
    /// Base64url-encoded (no pad) credential ID.
    pub credential_id_b64url: String,
    /// Base64url-encoded (no pad) raw `authenticatorData`.
    pub authenticator_data_b64url: String,
    /// Base64url-encoded (no pad) 32-byte server-issued single-use nonce bound to this approval.
    pub nonce_b64url: String,
    /// Full base64url-encoded (no pad) raw `clientDataJSON` for browser WebAuthn approvals;
    /// `None` for direct USB CTAP2 approvals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_data_json_b64url: Option<String>,
    /// Base64url-encoded (no pad) DER ECDSA P-256 assertion signature.
    pub signature_b64url: String,
}

/// Upstream execution metadata embedded in [`SpendReceiptPayload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamResponseRecord {
    /// UTC RFC 3339 timestamp when execution completed or was marked unknown.
    pub executed_at_utc: String,
    /// HTTP status code if received; omitted when missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Amazon request ID if received; omitted when missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amazon_request_id: Option<String>,
    /// `"succeeded"`, `"failed"`, or `"unknown"`.
    pub outcome: String,
    /// Lowercase hex SHA-256 of the raw upstream response body bytes.
    pub response_sha256: String,
}

/// Detached Ed25519 signature envelope on a [`SignedSpendReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptSignature {
    /// Must equal [`SPEND_RECEIPT_ALGORITHM`] (`"Ed25519"`).
    pub algorithm: String,
    /// Must equal [`SPEND_RECEIPT_CANONICALIZATION`] (`"RFC8785-JCS"`).
    pub canonicalization: String,
    /// Signing key identifier (base64url or hex fingerprint of the spend-receipt verifying key).
    pub key_id: String,
    /// Lowercase hex SHA-256 of `RFC8785-JCS(payload)`.
    pub payload_sha256: String,
    /// Base64url-encoded (no pad) 64-byte Ed25519 signature over `RFC8785-JCS(payload)`.
    pub signature_b64url: String,
}

/// Per-kind approval tallies reported by offline spend-receipt packet verification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalCounts {
    /// Hardware FIDO2 (`webauthn` / `ctap2`) approvals whose P-256 signature was verified offline.
    pub hardware_verified: usize,
    /// Hardware FIDO2 approvals NOT checked because no approver public key was supplied.
    pub hardware_unchecked: usize,
    /// TOTP approvals (no hardware proof possible; reported explicitly).
    pub totp: usize,
    /// Subset of TOTP approvals whose receipt lacked amount numbers to verify decrease-only rule.
    #[serde(default)]
    pub totp_amount_unknown: usize,
    /// Automatic (`AUTO_ALLOWED`, no approval) receipts.
    pub automatic: usize,
}

/// Exit classification for `icy ads verify-receipts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketVerifyExit {
    /// All gateway signatures, hash chains, and every hardware FIDO2 signature verified (`exit 0`).
    Verified,
    /// Verification failed (bad signature, broken chain, empty packet, head mismatch, TOTP increase; `exit 1`).
    Failed,
    /// Gateway signatures and chains passed, but at least one hardware approval lacked a key (`exit 2`).
    HardwareUnchecked,
    /// Gateway signatures and chains passed, but at least one TOTP approval lacked amount numbers
    /// to confirm it was a decrease (`exit 2`).
    Unknown,
}

impl PacketVerifyExit {
    /// Returns the process exit code (`0`, `1`, or `2`).
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Verified => 0,
            Self::Failed => 1,
            Self::HardwareUnchecked | Self::Unknown => 2,
        }
    }
}

/// Summary produced by offline NDJSON spend-receipt packet verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketVerificationReport {
    /// Total number of receipts verified in the packet.
    pub verified_count: usize,
    /// Distinct `pinned_profile_id` chains present in the packet.
    pub profile_count: usize,
    /// `true` if any profile chain in the packet began with a non-null `prev_receipt_sha256`.
    pub started_mid_chain: bool,
    /// Final `payload_sha256` head hash observed per `pinned_profile_id`.
    pub head_hashes: BTreeMap<String, String>,
    /// Counts of receipts broken down by approval kind.
    pub approvals: ApprovalCounts,
    /// Final verification status and exit code.
    pub exit: PacketVerifyExit,
}

// ---------------------------------------------------------------------------
// FIDO2 assertion, nonce, and control-plane verification contracts
// ---------------------------------------------------------------------------

/// Purpose to which an issued single-use server nonce is bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoncePurpose {
    /// Approving a staged Amazon Ads mutation.
    StageApprove,
    /// Rejecting a staged Amazon Ads mutation.
    StageReject,
    /// Clearing `runtime_state.global_freeze` (hardware key only).
    ControlUnfreeze,
    /// Reloading a Cedar policy tier (hardware key only).
    ControlPolicyReload,
    /// Enrolling an additional hardware key (after the first key).
    KeyEnroll,
    /// Revoking an enrolled hardware key.
    KeyRevoke,
}

impl NoncePurpose {
    /// Returns the canonical database string for this nonce purpose.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StageApprove => "stage_approve",
            Self::StageReject => "stage_reject",
            Self::ControlUnfreeze => "control_unfreeze",
            Self::ControlPolicyReload => "control_policy_reload",
            Self::KeyEnroll => "key_enroll",
            Self::KeyRevoke => "key_revoke",
        }
    }

    /// Parses a strict nonce purpose string.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "stage_approve" => Some(Self::StageApprove),
            "stage_reject" => Some(Self::StageReject),
            "control_unfreeze" => Some(Self::ControlUnfreeze),
            "control_policy_reload" => Some(Self::ControlPolicyReload),
            "key_enroll" => Some(Self::KeyEnroll),
            "key_revoke" => Some(Self::KeyRevoke),
            _ => None,
        }
    }
}

impl fmt::Display for NoncePurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Transport-specific fields passed to the unified FIDO2 assertion verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fido2Transport<'a> {
    /// Browser WebAuthn assertion carrying the raw `clientDataJSON` bytes.
    WebAuthn {
        /// Exact raw UTF-8 `clientDataJSON` bytes returned by the browser.
        client_data_json: &'a [u8],
        /// Exact expected origin (e.g. `"http://localhost:8737"`). When `None` (offline verifier),
        /// the origin must still be a valid `localhost` origin.
        expected_origin: Option<&'a str>,
    },
    /// Direct USB HID CTAP2 assertion.
    ///
    /// Note on `ctap-hid-fido2` 3.6+: `GetAssertionArgsBuilder::new(rp_id, preimage)` computes
    /// `clientDataHash = SHA-256(preimage)` before sending the CTAP2 request to the authenticator.
    /// The USB client therefore passes the domain-prefixed signing preimage (e.g. from
    /// [`approval_signing_preimage`]) to `GetAssertionArgsBuilder::new`, so the authenticator signs
    /// `authenticatorData || expected_challenge` where `expected_challenge = SHA-256(preimage)`.
    Ctap2,
}

/// Complete input to the single unified FIDO2 assertion verification function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fido2AssertionInput<'a> {
    /// Expected Relying Party ID (always [`FIDO2_RP_ID`] = `"localhost"`).
    pub rp_id: &'a str,
    /// Credential ID expected from the enrolled record (base64url without padding).
    pub expected_credential_id: &'a str,
    /// Credential ID presented in the assertion (base64url without padding).
    pub credential_id: &'a str,
    /// Expected 32-byte signing digest (`SHA-256(domain || subject || nonce)`).
    pub expected_challenge: &'a [u8; 32],
    /// Enrolled uncompressed SEC1 P-256 public key bytes (`65` bytes starting with `0x04`).
    pub p256_pubkey_sec1: &'a [u8],
    /// Raw `authenticatorData` bytes (`>= 37` bytes, no trailing garbage).
    pub authenticator_data: &'a [u8],
    /// Raw ASN.1 DER ECDSA P-256 signature bytes (strict DER, no trailing garbage).
    pub signature_der: &'a [u8],
    /// Browser WebAuthn or direct USB CTAP2 transport data.
    pub transport: Fido2Transport<'a>,
}

/// Validated hardware FIDO2 assertion output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedFido2Assertion {
    /// Signature counter extracted from `authenticator_data[33..37]`.
    pub sign_count: u32,
}

/// Unified hardware FIDO2 assertion verification interface.
///
/// Implemented in `icy_guard::fido2`. Taking this trait lets the control-plane and offline
/// verifier modules compile and test cleanly against the contract while `fido2` implements the
/// cryptographic verifier in parallel.
pub trait Fido2AssertionVerifier: Send + Sync {
    /// Verifies credential ID, `rpIdHash`, UP=1, UV=1, BE=0, BS=0, trailing-data absence,
    /// WebAuthn `clientDataJSON` (`type`, `challenge`, `origin`, `crossOrigin`) when applicable,
    /// and the ECDSA P-256 signature.
    fn verify_assertion(
        &self,
        input: &Fido2AssertionInput<'_>,
    ) -> Result<VerifiedFido2Assertion, Fido2Error>;
}

/// Interface for validating and formally proving a candidate Cedar policy tier with `cvc5`
/// before accepting a hot-reload or loading a persisted policy file at startup.
#[async_trait]
pub trait PolicyTierVerifier: Send + Sync {
    /// Parses `candidate_src`, enforces unique `@id` annotations, validates strictly against the
    /// embedded Amazon Ads Cedar schema, and runs every required `cvc5` safety invariant proof.
    ///
    /// Fails closed if `cvc5` is unavailable or any proof fails. Returns the SHA-256 hex digest
    /// of the accepted policy source.
    async fn verify_candidate_policy(
        &self,
        tier: PolicyTier,
        candidate_src: &str,
    ) -> Result<String, PolicyError>;
}

// ---------------------------------------------------------------------------
// Store persistence records (1-to-1 with migration 0015_amazon_ads_guard.sql)
// ---------------------------------------------------------------------------

/// Row of `runtime_state` (`id = 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeFreezeState {
    /// Whether the Ads guard freeze is active.
    pub global_freeze: bool,
    /// UTC RFC 3339 timestamp of the last update.
    pub updated_at_utc: String,
    /// Actor that last updated the freeze state.
    pub updated_by: String,
}

/// Lifecycle status of a row in `stage_outbox`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StageStatus {
    /// Waiting for human approval or expiry.
    Pending,
    /// Claimed for execution (attempt recorded, upstream write about to be sent).
    Approved,
    /// Explicitly rejected by an approver or admin.
    Rejected,
    /// Expired before approval.
    Expired,
    /// Upstream write confirmed succeeded and receipt/ledger written.
    Executed,
    /// Definitely not sent or clearly refused by Amazon.
    Failed,
    /// Timed out, unreadable reply, or process crash mid-flight (counted in ledger; never resent).
    Unknown,
}

impl StageStatus {
    /// Returns the exact SQLite `CHECK` string for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Approved => "APPROVED",
            Self::Rejected => "REJECTED",
            Self::Expired => "EXPIRED",
            Self::Executed => "EXECUTED",
            Self::Failed => "FAILED",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// Parses a strict SQLite status string.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "PENDING" => Some(Self::Pending),
            "APPROVED" => Some(Self::Approved),
            "REJECTED" => Some(Self::Rejected),
            "EXPIRED" => Some(Self::Expired),
            "EXECUTED" => Some(Self::Executed),
            "FAILED" => Some(Self::Failed),
            "UNKNOWN" => Some(Self::Unknown),
            _ => None,
        }
    }
}

impl fmt::Display for StageStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Row of `stage_outbox`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageOutboxRow {
    /// Unique stage identifier (UUIDv7).
    pub stage_id: String,
    /// Agent principal ID.
    pub principal_id: String,
    /// Cedar agent group.
    pub agent_group: String,
    /// Pinned Amazon Ads profile ID.
    pub pinned_profile_id: String,
    /// Sealed credential handle ID.
    pub sealed_handle_id: String,
    /// Upstream MCP server name.
    pub mcp_server: String,
    /// Real Amazon Ads MCP tool name.
    pub tool_name: String,
    /// `Amazon-Advertising-API-Scope` profile ID header.
    pub header_profile_id: String,
    /// RFC 8785 JCS canonical JSON of the request arguments.
    pub canonical_args_json: String,
    /// Hex SHA-256 of `canonical_args_json`.
    pub canonical_args_sha256: String,
    /// Length-prefixed policy bundle SHA-256 at staging time.
    pub policy_bundle_sha256: String,
    /// Schema SHA-256 at staging time.
    pub schema_sha256: String,
    /// JSON array of matched policy `@id` strings.
    pub matched_policy_ids_json: String,
    /// Hex SHA-256 binding `(stage_id, canonical_args_sha256, policy_bundle_sha256, seen_values)`.
    pub challenge_sha256: String,
    /// Live current budget or bid in integer cents captured at staging time (Item D).
    pub staged_current_amount_cents: i64,
    /// Highest possible effective bid in integer cents captured at staging time (`None` for budgets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_highest_bid_cents: Option<i64>,
    /// Live `monetaryBudget.ruleValue` in integer cents captured at staging time, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_rule_budget_cents: Option<i64>,
    /// Serialized [`CampaignBidSettings`] captured at staging time for bid changes, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_bid_settings_json: Option<String>,
    /// Current lifecycle status.
    pub status: StageStatus,
    /// Creation timestamp (UTC RFC 3339).
    pub created_at_utc: String,
    /// Expiration timestamp (UTC RFC 3339).
    pub expires_at_utc: String,
    /// Resolution timestamp (UTC RFC 3339), if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_utc: Option<String>,
    /// Secret-free reason recorded on rejection, failure, or unknown outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_reason: Option<String>,
}

impl StageOutboxRow {
    /// Returns the [`StageSeenValues`] persisted with this staged item and committed in
    /// `challenge_sha256`.
    #[must_use]
    pub const fn seen_values(&self) -> StageSeenValues {
        StageSeenValues {
            current_amount_cents: self.staged_current_amount_cents,
            highest_bid_cents: self.staged_highest_bid_cents,
            rule_budget_cents: self.staged_rule_budget_cents,
        }
    }
}

/// Lifecycle status of a row in `mutation_attempts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AttemptStatus {
    /// Committed right before sending to Amazon; recovered to `UNKNOWN` on restart if still present.
    InFlight,
    /// Amazon confirmed success and receipt/ledger committed.
    Executed,
    /// Definitely not sent or clearly refused by Amazon.
    Failed,
    /// Outcome unknown (timeout, bad reply, or crash recovery); counted in ledger and never resent.
    Unknown,
}

impl AttemptStatus {
    /// Returns the exact SQLite `CHECK` string for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InFlight => "IN_FLIGHT",
            Self::Executed => "EXECUTED",
            Self::Failed => "FAILED",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// Parses a strict SQLite attempt status string.
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "IN_FLIGHT" => Some(Self::InFlight),
            "EXECUTED" => Some(Self::Executed),
            "FAILED" => Some(Self::Failed),
            "UNKNOWN" => Some(Self::Unknown),
            _ => None,
        }
    }
}

impl fmt::Display for AttemptStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Row of `mutation_attempts`, written atomically before sending any automatic or approved call
/// so crash recovery can always emit an `UNKNOWN` receipt and ledger entry without resending.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationAttemptRow {
    /// Unique attempt identifier (UUIDv7).
    pub attempt_id: String,
    /// Associated `stage_id` for staged executions, or `None` for automatic executions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
    /// Policy tier (`"auto"` or `"stage"`).
    pub tier: PolicyTier,
    /// Policy decision (`"AUTO_ALLOWED"` or `"STAGE_APPROVED"`).
    pub decision: String,
    /// Agent principal ID.
    pub principal_id: String,
    /// Cedar agent group.
    pub agent_group: String,
    /// Pinned Amazon Ads profile ID.
    pub pinned_profile_id: String,
    /// Sealed handle ID.
    pub sealed_handle_id: String,
    /// Upstream MCP server name.
    pub mcp_server: String,
    /// Real Amazon Ads MCP tool name.
    pub tool_name: String,
    /// `Amazon-Advertising-API-Scope` header value.
    pub header_profile_id: String,
    /// Entity kind (`campaign` or `target`).
    pub entity_type: AdsEntityType,
    /// Campaign ID or target ID.
    pub entity_id: String,
    /// Signed basis-point delta recorded at attempt start.
    pub delta_bps: i64,
    /// Signed monetary change in cents (`> 0` for increases, `< 0` for decreases, `0` for no-op).
    #[serde(default)]
    pub delta_cents: i64,
    /// Canonical JCS arguments JSON.
    pub canonical_args_json: String,
    /// Hex SHA-256 of `canonical_args_json`.
    pub canonical_args_sha256: String,
    /// Length-prefixed policy bundle SHA-256.
    pub policy_bundle_sha256: String,
    /// Schema SHA-256.
    pub schema_sha256: String,
    /// JSON array of matched policy `@id` strings.
    pub matched_policy_ids_json: String,
    /// JSON-serialized preflight context snapshot.
    pub preflight_context_json: String,
    /// JSON-serialized [`ApprovalRecord`] (`None` for automatic executions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_json: Option<String>,
    /// Current attempt status.
    pub status: AttemptStatus,
    /// UTC RFC 3339 timestamp when the attempt was committed before sending.
    pub started_at_utc: String,
    /// UTC RFC 3339 timestamp when the attempt finalized, if finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_utc: Option<String>,
    /// Associated `spend_receipts.receipt_id`, if a receipt was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
}

/// Row of `fido2_credentials` sealed with a key outside `icy.db`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fido2CredentialRecord {
    /// Base64url-encoded (no pad) credential ID.
    pub credential_id_b64url: String,
    /// Enrolled approver identifier.
    pub approver_id: String,
    /// Authenticator AAGUID (standard hyphenated UUID string).
    pub aaguid: String,
    /// Serialized `webauthn-rs` `AttestedPasskey` JSON.
    pub attested_passkey_json: String,
    /// Uncompressed SEC1 P-256 public key in lowercase hex (130 hex chars / 65 bytes).
    pub p256_pubkey_sec1_hex: String,
    /// Last accepted hardware signature counter.
    pub sign_count: u32,
    /// Hex HMAC-SHA256 seal computed with the external device key over immutable credential fields.
    pub seal: String,
    /// UTC RFC 3339 revocation timestamp, if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_utc: Option<String>,
    /// UTC RFC 3339 enrolment timestamp.
    pub created_at_utc: String,
}

/// Row of `ads_issued_nonces`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedNonceRecord {
    /// Base64url-encoded (no pad) 32-byte random server nonce.
    pub nonce_b64url: String,
    /// Bound action purpose.
    pub purpose: NoncePurpose,
    /// Bound subject (`stage_id`, `"global_freeze"`, tier name, approver ID, or credential ID).
    pub subject: String,
    /// Bound approver identifier.
    pub approver_id: String,
    /// UTC RFC 3339 issuance timestamp.
    pub created_at_utc: String,
    /// UTC RFC 3339 expiration timestamp.
    pub expires_at_utc: String,
    /// UTC RFC 3339 single-use consumption timestamp, if consumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at_utc: Option<String>,
}

/// Row of `spend_receipts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendReceiptRow {
    /// Monotonic SQLite row sequence number.
    pub seq: i64,
    /// Receipt identifier (UUIDv7).
    pub receipt_id: String,
    /// Pinned Amazon Ads profile ID.
    pub pinned_profile_id: String,
    /// Previous receipt `payload_sha256` for this profile, or `None` for genesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_receipt_sha256: Option<String>,
    /// Hex SHA-256 of `payload_jcs`.
    pub payload_sha256: String,
    /// Exact RFC 8785 JCS JSON string of [`SpendReceiptPayload`].
    pub payload_jcs: String,
    /// JSON string of [`ReceiptSignature`].
    pub signature_json: String,
    /// UTC RFC 3339 creation timestamp.
    pub created_at_utc: String,
}

// ---------------------------------------------------------------------------
// Canonical digest and challenge helpers (shared across all crates)
// ---------------------------------------------------------------------------

/// Computes raw 32-byte SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_32(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Computes lowercase hex-encoded SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Serializes `value` into canonical RFC 8785 JCS JSON bytes.
pub fn canonical_jcs_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    serde_jcs::to_vec(value)
}

/// Computes the lowercase hex SHA-256 digest of `RFC8785-JCS(value)`.
pub fn canonical_jcs_sha256<T: Serialize + ?Sized>(value: &T) -> Result<String, serde_json::Error> {
    Ok(sha256_hex(&canonical_jcs_bytes(value)?))
}

/// Computes the canonical SHA-256 hex digest covering both `auto.cedar` and `stage.cedar`
/// with explicit 64-bit big-endian byte-length prefixes.
#[must_use]
pub fn compute_policy_bundle_sha256(auto_src: &str, stage_src: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_ADS_POLICY_BUNDLE);
    hasher.update((auto_src.len() as u64).to_be_bytes());
    hasher.update(auto_src.as_bytes());
    hasher.update((stage_src.len() as u64).to_be_bytes());
    hasher.update(stage_src.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes the legacy stage-item challenge hash binding `stage_id`, canonical args, and policy
/// bundle (retained for legacy receipts without `seen_values` and unit helpers).
#[must_use]
pub fn compute_approval_challenge_sha256(
    stage_id: &str,
    canonical_args_sha256: &str,
    policy_bundle_sha256: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(stage_id.as_bytes());
    hasher.update(b"|");
    hasher.update(canonical_args_sha256.as_bytes());
    hasher.update(b"|");
    hasher.update(policy_bundle_sha256.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes the canonical stage-item challenge hash binding `stage_id`, canonical args, policy
/// bundle, and every live value shown to the approver (`current_amount_cents`,
/// `highest_bid_cents`, and `rule_budget_cents`).
#[must_use]
pub fn compute_stage_challenge_sha256(
    stage_id: &str,
    canonical_args_sha256: &str,
    policy_bundle_sha256: &str,
    seen: &StageSeenValues,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(stage_id.as_bytes());
    hasher.update(b"|");
    hasher.update(canonical_args_sha256.as_bytes());
    hasher.update(b"|");
    hasher.update(policy_bundle_sha256.as_bytes());
    hasher.update(b"|cur=");
    hasher.update(seen.current_amount_cents.to_string().as_bytes());
    hasher.update(b"|max_bid=");
    if let Some(hb) = seen.highest_bid_cents {
        hasher.update(hb.to_string().as_bytes());
    }
    hasher.update(b"|rule=");
    if let Some(rb) = seen.rule_budget_cents {
        hasher.update(rb.to_string().as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Builds the domain-separated signing preimage for hardware FIDO2 stage approval:
/// `"icy.v1.ads_approval\0" || challenge_sha256_bytes || nonce_bytes`.
///
/// Pass this preimage to `ctap-hid-fido2` (`GetAssertionArgsBuilder::new`), which hashes it
/// with SHA-256 to produce [`compute_approval_signing_digest`].
#[must_use]
pub fn approval_signing_preimage(
    challenge_sha256_bytes: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ADS_APPROVAL.len() + 64);
    buf.extend_from_slice(DOMAIN_ADS_APPROVAL);
    buf.extend_from_slice(challenge_sha256_bytes);
    buf.extend_from_slice(nonce_bytes);
    buf
}

/// Computes the 32-byte digest signed by hardware FIDO2 keys for stage approval:
/// `SHA-256("icy.v1.ads_approval\0" || challenge_sha256_bytes || nonce_bytes)`.
#[must_use]
pub fn compute_approval_signing_digest(
    challenge_sha256_bytes: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> [u8; 32] {
    sha256_32(&approval_signing_preimage(
        challenge_sha256_bytes,
        nonce_bytes,
    ))
}

/// Builds the signing preimage for hardware FIDO2 stage rejection.
#[must_use]
pub fn stage_reject_signing_preimage(
    challenge_sha256_bytes: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ADS_STAGE_REJECT.len() + 64);
    buf.extend_from_slice(DOMAIN_ADS_STAGE_REJECT);
    buf.extend_from_slice(challenge_sha256_bytes);
    buf.extend_from_slice(nonce_bytes);
    buf
}

/// Computes the 32-byte digest signed by hardware FIDO2 keys for stage rejection.
#[must_use]
pub fn compute_stage_reject_signing_digest(
    challenge_sha256_bytes: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> [u8; 32] {
    sha256_32(&stage_reject_signing_preimage(
        challenge_sha256_bytes,
        nonce_bytes,
    ))
}

/// Builds the signing preimage for hardware FIDO2 `POST /v1/ads/control/unfreeze`.
#[must_use]
pub fn unfreeze_signing_preimage(nonce_bytes: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ADS_CONTROL_UNFREEZE.len() + 32);
    buf.extend_from_slice(DOMAIN_ADS_CONTROL_UNFREEZE);
    buf.extend_from_slice(nonce_bytes);
    buf
}

/// Computes the 32-byte digest signed by hardware FIDO2 keys for unfreezing the Ads guard.
#[must_use]
pub fn compute_unfreeze_signing_digest(nonce_bytes: &[u8; 32]) -> [u8; 32] {
    sha256_32(&unfreeze_signing_preimage(nonce_bytes))
}

/// Builds the signing preimage for hardware FIDO2 `POST /v1/ads/control/policies/reload`.
///
/// Covers tier, SHA-256 of the candidate policy source, and the server-issued nonce.
#[must_use]
pub fn policy_reload_signing_preimage(
    tier: PolicyTier,
    policy_src_sha256: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> Vec<u8> {
    let tier_bytes = tier.as_str().as_bytes();
    let mut buf =
        Vec::with_capacity(DOMAIN_ADS_CONTROL_POLICY_RELOAD.len() + tier_bytes.len() + 1 + 64);
    buf.extend_from_slice(DOMAIN_ADS_CONTROL_POLICY_RELOAD);
    buf.extend_from_slice(tier_bytes);
    buf.push(0);
    buf.extend_from_slice(policy_src_sha256);
    buf.extend_from_slice(nonce_bytes);
    buf
}

/// Computes the 32-byte digest signed by hardware FIDO2 keys for policy reload.
#[must_use]
pub fn compute_policy_reload_signing_digest(
    tier: PolicyTier,
    policy_src_sha256: &[u8; 32],
    nonce_bytes: &[u8; 32],
) -> [u8; 32] {
    sha256_32(&policy_reload_signing_preimage(
        tier,
        policy_src_sha256,
        nonce_bytes,
    ))
}

/// Builds the signing preimage for authorizing enrolment of a new approver key with an existing key.
#[must_use]
pub fn key_enroll_signing_preimage(target_approver_id: &str, nonce_bytes: &[u8; 32]) -> Vec<u8> {
    let id_bytes = target_approver_id.as_bytes();
    let mut buf = Vec::with_capacity(DOMAIN_ADS_KEY_ENROLL.len() + id_bytes.len() + 1 + 32);
    buf.extend_from_slice(DOMAIN_ADS_KEY_ENROLL);
    buf.extend_from_slice(id_bytes);
    buf.push(0);
    buf.extend_from_slice(nonce_bytes);
    buf
}

/// Computes the 32-byte digest signed by an enrolled hardware key to authorize enrolling another key.
#[must_use]
pub fn compute_key_enroll_signing_digest(
    target_approver_id: &str,
    nonce_bytes: &[u8; 32],
) -> [u8; 32] {
    sha256_32(&key_enroll_signing_preimage(
        target_approver_id,
        nonce_bytes,
    ))
}

/// Builds the signing preimage for revoking a credential using an enrolled hardware key.
#[must_use]
pub fn key_revoke_signing_preimage(credential_id_b64url: &str, nonce_bytes: &[u8; 32]) -> Vec<u8> {
    let id_bytes = credential_id_b64url.as_bytes();
    let mut buf = Vec::with_capacity(DOMAIN_ADS_KEY_REVOKE.len() + id_bytes.len() + 1 + 32);
    buf.extend_from_slice(DOMAIN_ADS_KEY_REVOKE);
    buf.extend_from_slice(id_bytes);
    buf.push(0);
    buf.extend_from_slice(nonce_bytes);
    buf
}

/// Computes the 32-byte digest signed by an enrolled hardware key to revoke a credential.
#[must_use]
pub fn compute_key_revoke_signing_digest(
    credential_id_b64url: &str,
    nonce_bytes: &[u8; 32],
) -> [u8; 32] {
    sha256_32(&key_revoke_signing_preimage(
        credential_id_b64url,
        nonce_bytes,
    ))
}

/// Computes the canonical 32-byte digest over the sealed fields of a `fido2_credentials` row,
/// including its removal state (`revoked_at_utc`) and excluding `sign_count`.
///
/// `icy-local` seals this digest using a key stored outside `icy.db` so an attacker with write
/// access to SQLite cannot forge a hardware key row or restore a removed key by dropping triggers
/// and clearing `revoked_at_utc`.
#[must_use]
pub fn compute_credential_seal_digest(
    credential_id_b64url: &str,
    approver_id: &str,
    aaguid: &str,
    p256_pubkey_sec1_hex: &str,
    created_at_utc: &str,
    revoked_at_utc: Option<&str>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_ADS_CREDENTIAL_SEAL);
    for field in [
        credential_id_b64url,
        approver_id,
        aaguid,
        p256_pubkey_sec1_hex,
        created_at_utc,
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    match revoked_at_utc {
        None => hasher.update([0u8]),
        Some(ts) => {
            hasher.update([1u8]);
            hasher.update((ts.len() as u64).to_be_bytes());
            hasher.update(ts.as_bytes());
        }
    }
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

/// Errors produced by strict Amazon Ads argument parsing and exact monetary math.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArgsError {
    /// Tool is not a guarded write tool.
    #[error("unsupported or denied Amazon Ads tool: {0}")]
    UnsupportedTool(String),
    /// Malformed or unexpected JSON structure, missing field, or unknown field.
    #[error("invalid Amazon Ads arguments: {0}")]
    InvalidStructure(String),
    /// Disallowed field such as `skill`, `marketplaceSettings`, or unsupported account shape.
    #[error("disallowed Amazon Ads argument field: {0}")]
    DisallowedField(String),
    /// Batch mutation attempted (must be exactly one campaign/budget or one target).
    #[error("batch mutations are denied; expected exactly one {kind}, got {count}")]
    BatchDenied {
        /// Entity or budget array name.
        kind: &'static str,
        /// Number of elements supplied.
        count: usize,
    },
    /// `accessRequestedAccount.advertiserAccountId` does not match the configured account.
    #[error("advertiserAccountId mismatch")]
    AdvertiserAccountMismatch,
    /// Invalid monetary amount (negative, zero, >2 decimal places, non-finite, or >2^53).
    #[error("invalid monetary amount: {0}")]
    InvalidMoney(String),
    /// Basis-point calculation failed (zero or non-positive current value, or overflow).
    #[error("invalid basis-point calculation: {0}")]
    InvalidDelta(String),
}

/// Errors produced by Cedar schema/policy loading, validation, evaluation, or `cvc5` proofs.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Failed to parse the Amazon Ads Cedar schema.
    #[error("cedar schema parse error: {0}")]
    SchemaParse(String),
    /// Failed to parse a Cedar policy set.
    #[error("cedar policy parse error: {0}")]
    PolicyParse(String),
    /// Missing or duplicate `@id` annotation in a policy set.
    #[error("cedar policy @id error: {0}")]
    PolicyId(String),
    /// Cedar strict schema validation failed.
    #[error("cedar policy validation failed: {0}")]
    Validation(String),
    /// Failed to construct Cedar entities, context, or request.
    #[error("cedar request construction failed: {0}")]
    RequestBuild(String),
    /// `cedar-policy-symcc` / `cvc5` proof failed or solver unavailable.
    #[error("cedar symbolic proof failed: {0}")]
    ProofFailed(String),
}

/// Errors produced by hardware FIDO2 assertion verification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Fido2Error {
    /// Presented credential ID does not match the enrolled credential ID or is empty.
    #[error("credential ID mismatch")]
    CredentialIdMismatch,
    /// `authenticatorData` is shorter than the required 37-byte header.
    #[error("authenticator_data too short (< 37 bytes)")]
    AuthDataTooShort,
    /// `authenticatorData` contains unexpected trailing bytes or malformed extensions.
    #[error("authenticator_data has unexpected trailing or malformed data")]
    AuthDataTrailingBytes,
    /// `authenticator_data[0..32]` does not match `SHA-256(rp_id)`.
    #[error("FIDO2 rpIdHash mismatch")]
    RpIdHashMismatch,
    /// User Presence (`UP`, bit 0) flag is not set.
    #[error("FIDO2 user presence (UP) flag required")]
    UserPresenceRequired,
    /// User Verification (`UV`, bit 2) flag is not set.
    #[error("FIDO2 user verification (UV) required")]
    UserVerificationRequired,
    /// Synced passkey flag (`BE` bit 3 or `BS` bit 4) is set.
    #[error("synced passkey rejected; device-bound hardware key required (BE/BS set)")]
    SyncedPasskeyRejected,
    /// Signature counter failed to strictly increase when non-zero.
    #[error("hardware sign_count regression detected (stored={stored}, received={received})")]
    SignCountCloneDetected {
        /// Counter previously stored for this credential.
        stored: u32,
        /// Counter presented in the new assertion.
        received: u32,
    },
    /// `clientDataJSON` could not be parsed as valid JSON or had unexpected structure.
    #[error("invalid WebAuthn clientDataJSON: {0}")]
    InvalidClientDataJson(String),
    /// `clientDataJSON.type` was not `"webauthn.get"`.
    #[error("WebAuthn clientDataJSON type must be 'webauthn.get'")]
    ClientDataTypeMismatch,
    /// `clientDataJSON.challenge` did not match the expected challenge digest.
    #[error("WebAuthn clientDataJSON challenge mismatch")]
    ClientDataChallengeMismatch,
    /// `clientDataJSON.origin` did not match the allowed localhost origin.
    #[error("WebAuthn clientDataJSON origin mismatch")]
    ClientDataOriginMismatch,
    /// `clientDataJSON.crossOrigin` was `true`.
    #[error("WebAuthn cross-origin assertion rejected")]
    ClientDataCrossOriginRejected,
    /// Enrolled SEC1 P-256 public key bytes are invalid.
    #[error("invalid SEC1 P-256 public key")]
    InvalidPublicKey,
    /// Signature bytes are not strict ASN.1 DER P-256 or have trailing bytes.
    #[error("invalid DER P-256 signature")]
    InvalidSignature,
    /// Cryptographic ECDSA P-256 verification failed.
    #[error("FIDO2 P-256 assertion signature verification failed")]
    AssertionVerifyFailed,
    /// Base64url decoding failed.
    #[error("invalid base64url encoding: {0}")]
    InvalidBase64(String),
    /// Hex decoding failed.
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
}

/// Errors produced by canonical spend receipt signing, verification, and packet checks.
#[derive(Debug, Error)]
pub enum ReceiptError {
    /// RFC 8785 JCS canonicalization or JSON serialization failed.
    #[error("JCS canonicalization failed: {0}")]
    Canonicalization(#[from] serde_json::Error),
    /// Unexpected `signature.algorithm`.
    #[error("unsupported receipt signature algorithm: {0}")]
    UnsupportedAlgorithm(String),
    /// Unexpected `signature.canonicalization`.
    #[error("unsupported receipt canonicalization: {0}")]
    UnsupportedCanonicalization(String),
    /// Unexpected `payload.schema_version`.
    #[error("unsupported receipt schema version: {0}")]
    UnsupportedSchemaVersion(String),
    /// Base64url decoding failed.
    #[error("invalid base64url encoding in receipt: {0}")]
    InvalidBase64(String),
    /// Ed25519 signature was not 64 bytes.
    #[error("invalid ed25519 signature bytes")]
    InvalidSignatureBytes,
    /// `signature.payload_sha256` did not match `SHA-256(JCS(payload))`.
    #[error("payload sha256 mismatch")]
    PayloadHashMismatch,
    /// `payload.request.canonical_args_sha256` did not match `SHA-256(JCS(payload.request.args))`.
    #[error("canonical args sha256 mismatch")]
    CanonicalArgsHashMismatch,
    /// Strict Ed25519 signature verification failed.
    #[error("ed25519 verification failed")]
    VerificationFailed,
    /// `approval.challenge_sha256` did not match `(stage_id, canonical_args_sha256, policy_bundle_sha256)`.
    #[error("approval challenge binding mismatch")]
    ApprovalChallengeMismatch,
    /// Receipt approval record was internally inconsistent (e.g. missing FIDO2 block or wrong method).
    #[error("malformed approval record: {0}")]
    MalformedApproval(String),
    /// A 6-digit TOTP code was used to approve a budget or bid increase (hardware key required).
    #[error("TOTP approval forbidden for increase: {detail}")]
    TotpIncreaseForbidden {
        /// Secret-free explanation of the disallowed TOTP increase.
        detail: String,
    },
    /// Offline FIDO2 hardware assertion check failed.
    #[error("hardware FIDO2 verification failed: {0}")]
    Fido2(#[from] Fido2Error),
    /// Packet contained zero receipts.
    #[error("receipt packet is empty")]
    EmptyPacket,
    /// Receipt belonged to a profile other than the expected `--profile-id`.
    #[error("unexpected profile_id '{found}' (expected '{expected}')")]
    UnexpectedProfile {
        /// Profile ID found in the receipt.
        found: String,
        /// Profile ID required by caller.
        expected: String,
    },
    /// Per-profile hash chain linkage was broken, reordered, duplicated, or inserted.
    #[error("broken hash chain for profile '{profile_id}' at line {line_no}: {detail}")]
    BrokenChain {
        /// Profile chain identifier.
        profile_id: String,
        /// 1-based NDJSON line number.
        line_no: usize,
        /// Explanation of the chain break.
        detail: String,
    },
    /// Packet head hash did not match `--expect-head`.
    #[error("expected head hash '{expected}' not matched (found '{found}')")]
    HeadHashMismatch {
        /// Expected chain head hash.
        expected: String,
        /// Observed chain head hash.
        found: String,
    },
}

/// Top-level error type returned by `icy-guard` traits and orchestration helpers.
#[derive(Debug, Error)]
pub enum GuardError {
    /// Tool is denied on a guarded Amazon Ads upstream.
    #[error("Amazon Ads tool denied: {0}")]
    ToolDenied(String),
    /// Argument parsing or money arithmetic error.
    #[error(transparent)]
    Args(#[from] ArgsError),
    /// Policy loading, evaluation, or proof error.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// Hardware FIDO2 assertion error.
    #[error(transparent)]
    Fido2(#[from] Fido2Error),
    /// Spend receipt signing or verification error.
    #[error(transparent)]
    Receipt(#[from] ReceiptError),
    /// Missing, stale, future-dated, or malformed retail context.
    #[error("retail context unavailable: {0}")]
    RetailContext(String),
    /// Live preflight read or upstream Amazon Ads MCP failure (secret-free).
    #[error("Amazon Ads upstream error: {0}")]
    Upstream(String),
    /// Gateway runtime state or ledger lookup error.
    #[error("guard state error: {0}")]
    State(String),
    /// Configuration or principal lookup failure (fail closed).
    #[error("guard configuration error: {0}")]
    Config(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_classification_accepts_prefixed_and_unprefixed_and_denies_other_writes() {
        assert_eq!(
            classify_ads_tool("campaign_management-update_campaign_budget"),
            AdsToolClass::GuardedWrite(AdsAction::UpdateCampaignBudget)
        );
        assert_eq!(
            classify_ads_tool("update_campaign_budget"),
            AdsToolClass::GuardedWrite(AdsAction::UpdateCampaignBudget)
        );
        assert_eq!(
            classify_ads_tool("campaign_management-update_target_bid"),
            AdsToolClass::GuardedWrite(AdsAction::UpdateTargetBid)
        );
        assert_eq!(
            classify_ads_tool("update_target_bid"),
            AdsToolClass::GuardedWrite(AdsAction::UpdateTargetBid)
        );
        assert_eq!(
            classify_ads_tool("campaign_management-delete_campaign"),
            AdsToolClass::GuardedWrite(AdsAction::DeleteCampaign)
        );
        assert_eq!(
            classify_ads_tool("delete_campaign"),
            AdsToolClass::GuardedWrite(AdsAction::DeleteCampaign)
        );

        assert_eq!(
            classify_ads_tool("query_campaign"),
            AdsToolClass::AllowedRead
        );
        assert_eq!(
            classify_ads_tool("campaign_management-query_target"),
            AdsToolClass::AllowedRead
        );
        assert_eq!(
            classify_ads_tool("account_management-list_profiles"),
            AdsToolClass::AllowedRead
        );

        for denied in [
            "update_campaign",
            "campaign_management-update_campaign",
            "update_target",
            "update_ad_group",
            "create_campaign",
            "update_campaign_state",
            "invoke_tool",
            "postupdate_campaign_budget",
            "query_anything_unlisted",
        ] {
            assert_eq!(
                classify_ads_tool(denied),
                AdsToolClass::Denied,
                "expected '{denied}' to be denied"
            );
        }
    }

    #[test]
    fn cedar_action_names_roundtrip() {
        for action in [
            AdsAction::UpdateCampaignBudget,
            AdsAction::UpdateTargetBid,
            AdsAction::DeleteCampaign,
        ] {
            assert_eq!(
                AdsAction::from_cedar_action_name(action.cedar_action_name()),
                Some(action)
            );
            assert_eq!(
                AdsAction::from_tool_name(action.canonical_tool_name()),
                Some(action)
            );
        }
    }

    #[test]
    fn policy_bundle_hash_is_length_prefixed() {
        let a = compute_policy_bundle_sha256("ab", "c");
        let b = compute_policy_bundle_sha256("a", "bc");
        assert_ne!(a, b);
    }

    #[test]
    fn signing_digests_are_domain_separated_and_match_preimages() {
        let challenge = [0x11u8; 32];
        let nonce = [0x22u8; 32];
        let src_hash = [0x33u8; 32];

        let approve = compute_approval_signing_digest(&challenge, &nonce);
        let reject = compute_stage_reject_signing_digest(&challenge, &nonce);
        let unfreeze = compute_unfreeze_signing_digest(&nonce);
        let reload_auto = compute_policy_reload_signing_digest(PolicyTier::Auto, &src_hash, &nonce);
        let reload_stage =
            compute_policy_reload_signing_digest(PolicyTier::Stage, &src_hash, &nonce);
        let enroll = compute_key_enroll_signing_digest("alice", &nonce);
        let revoke = compute_key_revoke_signing_digest("cred-1", &nonce);

        assert_eq!(
            approve,
            sha256_32(&approval_signing_preimage(&challenge, &nonce))
        );
        assert_eq!(
            reject,
            sha256_32(&stage_reject_signing_preimage(&challenge, &nonce))
        );
        assert_eq!(unfreeze, sha256_32(&unfreeze_signing_preimage(&nonce)));
        assert_eq!(
            reload_auto,
            sha256_32(&policy_reload_signing_preimage(
                PolicyTier::Auto,
                &src_hash,
                &nonce
            ))
        );

        assert_ne!(approve, reject);
        assert_ne!(reload_auto, reload_stage);
        assert_ne!(unfreeze, enroll);
        assert_ne!(enroll, revoke);
    }

    #[test]
    fn amazon_ads_host_detection_works() {
        for host in AMAZON_ADS_MCP_HOSTS {
            assert!(is_amazon_ads_host(host));
            assert!(is_amazon_ads_like_host(host));
        }
        assert!(is_amazon_ads_host("ADVERTISING-AI.AMAZON.COM."));
        assert!(is_amazon_ads_like_host("advertising-api.amazon.com"));
        assert!(is_amazon_ads_like_host("advertising-api-eu.amazon.com"));
        assert!(!is_amazon_ads_host("example.com"));
        assert!(!is_amazon_ads_like_host("advertising-ai.example.com"));
        assert!(!is_amazon_ads_like_host("127.0.0.1"));
    }

    #[test]
    fn credential_seal_digest_is_length_prefixed() {
        let d1 = compute_credential_seal_digest("ab", "c", "g", "04", "2026-01-01T00:00:00Z", None);
        let d2 = compute_credential_seal_digest("a", "bc", "g", "04", "2026-01-01T00:00:00Z", None);
        let d_empty_rev =
            compute_credential_seal_digest("ab", "c", "g", "04", "2026-01-01T00:00:00Z", Some(""));
        let d_rev = compute_credential_seal_digest(
            "ab",
            "c",
            "g",
            "04",
            "2026-01-01T00:00:00Z",
            Some("2026-01-02T00:00:00Z"),
        );
        assert_ne!(d1, d2);
        assert_ne!(d1, d_empty_rev);
        assert_ne!(d1, d_rev);
        assert_ne!(d_empty_rev, d_rev);
    }

    #[test]
    fn embedded_cedar_schema_and_policies_parse_and_validate_strictly() {
        use std::str::FromStr;

        use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};

        let schema = Schema::from_str(include_str!("../policies/amazon_ads.cedarschema"))
            .expect("amazon_ads.cedarschema parses");
        let validator = Validator::new(schema);

        for (name, src) in [
            ("auto.cedar", include_str!("../policies/auto.cedar")),
            ("stage.cedar", include_str!("../policies/stage.cedar")),
        ] {
            let pset = PolicySet::from_str(src).unwrap_or_else(|e| panic!("{name} parses: {e}"));
            let result = validator.validate(&pset, ValidationMode::Strict);
            assert!(
                result.validation_passed(),
                "{name} failed strict validation: {:?}",
                result.validation_errors().collect::<Vec<_>>()
            );
            let mut ids = std::collections::BTreeSet::new();
            for policy in pset.policies() {
                let id = policy
                    .annotation("id")
                    .unwrap_or_else(|| panic!("{name} policy missing @id"));
                assert!(ids.insert(id), "{name} has duplicate @id '{id}'");
            }
        }
    }
}
