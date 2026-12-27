//! Pre-flight hydration for Amazon Ads budget, bid, and delete requests.

use chrono::{SecondsFormat, Utc};

use crate::args::{compute_abs_delta_bps, compute_delta_bps, project_rolling_24h_increase_bps};
use crate::contracts::{
    AdsAccountLimits, AdsAgentPrincipal, AdsPreflight, AmazonAdsClient, ArgsError, BidPreflight,
    BudgetPreflight, DeleteCampaignPreflight, GuardError, GuardStateSource, MAX_SAFE_MONEY_CENTS,
    ParsedAdsRequest, ParsedBidUpdate, ParsedBudgetUpdate, ParsedCampaignDelete,
    RetailContextSource,
};

/// Hydrates live Amazon Ads, retail context, freeze, and 24-hour ledger state for a
/// campaign budget update fail-closed.
///
/// Never uses `.max(1)` on zero current budgets: zero, negative, or missing live values
/// return `Err` and deny the mutation.
#[allow(clippy::too_many_arguments)]
pub async fn hydrate_budget_preflight(
    request: &ParsedBudgetUpdate,
    principal: &AdsAgentPrincipal,
    limits: &AdsAccountLimits,
    header_profile_id: &str,
    session_id: Option<&str>,
    state_source: &dyn GuardStateSource,
    ads_client: &dyn AmazonAdsClient,
    retail_source: &dyn RetailContextSource,
) -> Result<BudgetPreflight, GuardError> {
    validate_common_inputs(
        principal,
        limits,
        header_profile_id,
        &request.advertiser_account_id,
    )?;

    let global_freeze = state_source
        .is_global_freeze(&principal.principal_id, session_id)
        .await?;
    let rolling_24h_bps = state_source
        .rolling_24h_budget_increase_bps(header_profile_id, &request.campaign_id)
        .await?;
    if rolling_24h_bps < 0 {
        return Err(GuardError::State(
            "rolling 24h budget increase from ledger cannot be negative".to_owned(),
        ));
    }

    let live = ads_client
        .get_campaign_budget(
            &limits.sealed_handle_id,
            header_profile_id,
            &limits.advertiser_account_id,
            &request.campaign_id,
        )
        .await?;
    if live.campaign_id != request.campaign_id {
        return Err(GuardError::Upstream(format!(
            "Amazon returned campaign_id '{}' for requested campaign '{}'",
            live.campaign_id, request.campaign_id
        )));
    }
    if live.profile_id.trim().is_empty() {
        return Err(GuardError::Upstream(
            "Amazon returned empty campaign profile_id".to_owned(),
        ));
    }

    let retail = retail_source
        .get_campaign_retail_state(header_profile_id, &request.campaign_id)
        .await?;
    if retail.min_asin_days_of_supply < 0 {
        return Err(GuardError::RetailContext(
            "min_asin_days_of_supply cannot be negative".to_owned(),
        ));
    }

    let delta_bps = compute_delta_bps(live.current_budget_cents, request.new_budget_cents)?;
    let rolling_24h_increase_bps = project_rolling_24h_increase_bps(rolling_24h_bps, delta_bps)?;
    let portfolio_allowed = live.portfolio_id.as_deref().is_some_and(|pid| {
        limits
            .allowed_portfolio_ids
            .iter()
            .any(|allowed| allowed == pid)
    });

    Ok(BudgetPreflight {
        hydrated_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        global_freeze,
        header_profile_id: header_profile_id.to_owned(),
        campaign_id: request.campaign_id.clone(),
        campaign_profile_id: live.profile_id,
        portfolio_id: live.portfolio_id,
        portfolio_allowed,
        min_daily_budget_cents: limits.min_daily_budget_cents,
        max_daily_budget_cents: limits.max_daily_budget_cents,
        current_budget_cents: live.current_budget_cents,
        new_budget_cents: request.new_budget_cents,
        delta_bps,
        rolling_24h_increase_bps,
        min_asin_days_of_supply: retail.min_asin_days_of_supply,
        has_buy_box: retail.has_buy_box,
    })
}

/// Hydrates live Amazon Ads, retail context, freeze, and 24-hour ledger state for a
/// target bid update fail-closed.
#[allow(clippy::too_many_arguments)]
pub async fn hydrate_bid_preflight(
    request: &ParsedBidUpdate,
    principal: &AdsAgentPrincipal,
    limits: &AdsAccountLimits,
    header_profile_id: &str,
    session_id: Option<&str>,
    state_source: &dyn GuardStateSource,
    ads_client: &dyn AmazonAdsClient,
    retail_source: &dyn RetailContextSource,
) -> Result<BidPreflight, GuardError> {
    validate_common_inputs(
        principal,
        limits,
        header_profile_id,
        &request.advertiser_account_id,
    )?;

    let global_freeze = state_source
        .is_global_freeze(&principal.principal_id, session_id)
        .await?;
    let target_updates_24h = state_source
        .target_updates_24h(header_profile_id, &request.target_id)
        .await?;
    if target_updates_24h < 0 {
        return Err(GuardError::State(
            "target_updates_24h from ledger cannot be negative".to_owned(),
        ));
    }

    let live = ads_client
        .get_target_bid(
            &limits.sealed_handle_id,
            header_profile_id,
            &limits.advertiser_account_id,
            &request.target_id,
        )
        .await?;
    if live.target_id != request.target_id {
        return Err(GuardError::Upstream(format!(
            "Amazon returned target_id '{}' for requested target '{}'",
            live.target_id, request.target_id
        )));
    }
    if live.campaign_id.trim().is_empty() {
        return Err(GuardError::Upstream(
            "Amazon returned empty parent campaign_id for target".to_owned(),
        ));
    }
    if live.profile_id.trim().is_empty() {
        return Err(GuardError::Upstream(
            "Amazon returned empty target profile_id".to_owned(),
        ));
    }

    let retail = retail_source
        .get_target_retail_state(header_profile_id, &request.target_id)
        .await?;
    if retail.lookback_14d_clicks < 0 {
        return Err(GuardError::RetailContext(
            "lookback_14d_clicks cannot be negative".to_owned(),
        ));
    }

    let (delta_bps, abs_delta_bps) =
        compute_abs_delta_bps(live.current_bid_cents, request.new_bid_cents)?;

    Ok(BidPreflight {
        hydrated_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        global_freeze,
        header_profile_id: header_profile_id.to_owned(),
        target_id: request.target_id.clone(),
        target_profile_id: live.profile_id,
        campaign_id: live.campaign_id,
        max_cpc_cents: limits.max_cpc_cents,
        current_bid_cents: live.current_bid_cents,
        new_bid_cents: request.new_bid_cents,
        delta_bps,
        abs_delta_bps,
        target_updates_24h,
        lookback_14d_clicks: retail.lookback_14d_clicks,
    })
}

/// Hydrates freeze state and account context for a campaign delete request (which Cedar
/// unconditionally forbids).
pub async fn hydrate_delete_preflight(
    request: &ParsedCampaignDelete,
    principal: &AdsAgentPrincipal,
    limits: &AdsAccountLimits,
    header_profile_id: &str,
    session_id: Option<&str>,
    state_source: &dyn GuardStateSource,
) -> Result<DeleteCampaignPreflight, GuardError> {
    validate_common_inputs(
        principal,
        limits,
        header_profile_id,
        &request.advertiser_account_id,
    )?;

    let global_freeze = state_source
        .is_global_freeze(&principal.principal_id, session_id)
        .await?;

    Ok(DeleteCampaignPreflight {
        hydrated_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        global_freeze,
        header_profile_id: header_profile_id.to_owned(),
        campaign_id: request.campaign_id.clone(),
        campaign_profile_id: limits.profile_id.clone(),
        portfolio_allowed: false,
        min_daily_budget_cents: limits.min_daily_budget_cents,
        max_daily_budget_cents: limits.max_daily_budget_cents,
    })
}

/// Hydrates pre-flight context for any guarded Amazon Ads MCP write request fail-closed.
#[allow(clippy::too_many_arguments)]
pub async fn hydrate_preflight(
    request: &ParsedAdsRequest,
    principal: &AdsAgentPrincipal,
    limits: &AdsAccountLimits,
    header_profile_id: &str,
    session_id: Option<&str>,
    state_source: &dyn GuardStateSource,
    ads_client: &dyn AmazonAdsClient,
    retail_source: &dyn RetailContextSource,
) -> Result<AdsPreflight, GuardError> {
    match request {
        ParsedAdsRequest::UpdateCampaignBudget(req) => hydrate_budget_preflight(
            req,
            principal,
            limits,
            header_profile_id,
            session_id,
            state_source,
            ads_client,
            retail_source,
        )
        .await
        .map(AdsPreflight::Budget),
        ParsedAdsRequest::UpdateTargetBid(req) => hydrate_bid_preflight(
            req,
            principal,
            limits,
            header_profile_id,
            session_id,
            state_source,
            ads_client,
            retail_source,
        )
        .await
        .map(AdsPreflight::Bid),
        ParsedAdsRequest::DeleteCampaign(req) => hydrate_delete_preflight(
            req,
            principal,
            limits,
            header_profile_id,
            session_id,
            state_source,
        )
        .await
        .map(AdsPreflight::DeleteCampaign),
    }
}

fn validate_common_inputs(
    principal: &AdsAgentPrincipal,
    limits: &AdsAccountLimits,
    header_profile_id: &str,
    request_advertiser_account_id: &str,
) -> Result<(), GuardError> {
    if header_profile_id.is_empty()
        || header_profile_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(GuardError::Config(
            "missing or malformed Amazon-Advertising-API-Scope profile header".to_owned(),
        ));
    }
    if principal.principal_id.trim().is_empty()
        || principal.agent_group.trim().is_empty()
        || principal.pinned_profile_id.trim().is_empty()
        || principal.sealed_handle_id.trim().is_empty()
    {
        return Err(GuardError::Config(
            "incomplete agent principal metadata".to_owned(),
        ));
    }
    if limits.sealed_handle_id.trim().is_empty()
        || limits.profile_id.trim().is_empty()
        || limits.advertiser_account_id.trim().is_empty()
    {
        return Err(GuardError::Config(
            "incomplete account limits metadata".to_owned(),
        ));
    }
    if principal.sealed_handle_id != limits.sealed_handle_id {
        return Err(GuardError::Config(
            "principal sealed_handle_id does not match account limits".to_owned(),
        ));
    }
    if request_advertiser_account_id != limits.advertiser_account_id {
        return Err(GuardError::Args(ArgsError::AdvertiserAccountMismatch));
    }
    if limits.min_daily_budget_cents <= 0
        || limits.min_daily_budget_cents > MAX_SAFE_MONEY_CENTS
        || limits.max_daily_budget_cents < limits.min_daily_budget_cents
        || limits.max_daily_budget_cents > MAX_SAFE_MONEY_CENTS
        || limits.max_cpc_cents <= 0
        || limits.max_cpc_cents > MAX_SAFE_MONEY_CENTS
    {
        return Err(GuardError::Config(
            "invalid account spend or CPC limits".to_owned(),
        ));
    }
    Ok(())
}
