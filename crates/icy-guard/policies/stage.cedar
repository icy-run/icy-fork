@id("stage-global-freeze")
forbid (principal, action in Action::"AdsWrite", resource)
when { context.global_freeze == true };

@id("stage-enforce-pinned-profile")
forbid (principal, action, resource)
unless {
    context.header_profile_id == principal.pinned_profile_id &&
    resource.profile_id == principal.pinned_profile_id
};

@id("stage-forbid-campaign-deletes")
forbid (principal, action == Action::"postdelete_campaign", resource);

@id("stage-forbid-budget-increase-low-stock")
forbid (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    context.new_budget_cents > context.current_budget_cents &&
    (context.min_asin_days_of_supply < 14 || context.has_buy_box == false)
};

@id("stage-forbid-budget-increase-over-max")
forbid (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    context.new_budget_cents > context.current_budget_cents &&
    (context.effective_new_budget_cents > resource.max_daily_budget_cents ||
     context.new_budget_cents > resource.max_daily_budget_cents)
};

@id("stage-forbid-bid-increase-over-max-cpc")
forbid (principal, action == Action::"postupdate_target_bid", resource)
when {
    context.new_bid_cents > context.current_bid_cents &&
    (context.highest_possible_bid_cents > resource.max_cpc_cents ||
     context.new_bid_cents > resource.max_cpc_cents)
};

@id("stage-permit-elevated-budget-update")
permit (
    principal in AgentGroup::"ppc_optimizer",
    action == Action::"postupdate_campaign_budget",
    resource
) when {
    resource.portfolio_allowed == true &&
    context.new_budget_cents >= resource.min_daily_budget_cents &&
    (context.new_budget_cents < context.current_budget_cents ||
     (context.new_budget_cents <= resource.max_daily_budget_cents &&
      context.effective_new_budget_cents <= resource.max_daily_budget_cents)) &&
    context.delta_bps <= 10000
};

@id("stage-permit-elevated-bid-update")
permit (
    principal in AgentGroup::"ppc_optimizer",
    action == Action::"postupdate_target_bid",
    resource
) when {
    context.new_bid_cents >= 10 &&
    (context.new_bid_cents < context.current_bid_cents ||
     (context.new_bid_cents <= resource.max_cpc_cents &&
      context.highest_possible_bid_cents <= resource.max_cpc_cents))
};
