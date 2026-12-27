//! Helper logic for Items A, B, D, and E inside `icy-local`:
//! - Whole-account 24-hour budget and bid increase caps (Item B)
//! - Staged vs. live value equality enforcement across restarts (Item D)
//! - Decrease-only 6-digit TOTP enforcement from live numbers (Item E)
//! - Transactional Cedar re-evaluation inside SQLite `BEGIN IMMEDIATE` (Item B)

use cedar_policy::Authorizer;
use icy_guard::args::project_rolling_24h_increase_bps;
use icy_guard::policy::evaluate_single_tier;
use icy_guard::preflight::check_account_increase_limits;
use icy_guard::{
    AdsAccountLimits, AdsAgentPrincipal, AdsPreflight, GuardError, PolicyTier, StageOutboxRow,
};
use icy_store_sqlite::ads::{
    AttemptLimitRejection, AttemptRateLimits, TransactionalLedgerSnapshot,
};

use crate::ads::control::ActiveAdsPolicyBundle;
use crate::ads::service::AdsApiError;

/// Stable error code when `max_account_budget_increase_24h_cents` is unset for an increase.
pub const ERROR_CODE_ADS_ACCOUNT_LIMIT_UNSET: &str = "ICY_ADS_ACCOUNT_LIMIT_UNSET";

/// Stable error code when a whole-account 24-hour budget or bid increase cap is exceeded.
pub const ERROR_CODE_ADS_ACCOUNT_LIMIT_EXCEEDED: &str = "ICY_ADS_ACCOUNT_LIMIT_EXCEEDED";

/// Stable error code when a live campaign/target value differs from what the approver saw (Item D).
pub const ERROR_CODE_ADS_LIVE_STATE_CHANGED: &str = "ICY_ADS_LIVE_STATE_CHANGED";

/// Stable error code when a 6-digit TOTP code is submitted for a budget or bid increase (Item E).
pub const ERROR_CODE_ADS_TOTP_FORBIDDEN_FOR_INCREASE: &str = "ICY_ADS_TOTP_FORBIDDEN_FOR_INCREASE";

/// Checks Item B's whole-account 24-hour increase limits against hydrated preflight state.
pub(crate) fn check_account_increase_limits_api(
    preflight: &AdsPreflight,
    limits: &AdsAccountLimits,
) -> Result<(), AdsApiError> {
    match check_account_increase_limits(preflight, limits) {
        Ok(()) => Ok(()),
        Err(GuardError::Config(msg)) => Err(AdsApiError::with_code_and_reasons(
            http::StatusCode::FORBIDDEN,
            ERROR_CODE_ADS_ACCOUNT_LIMIT_UNSET,
            msg,
            vec!["max_account_budget_increase_24h_cents_unset".to_owned()],
        )),
        Err(err) => Err(AdsApiError::with_code_and_reasons(
            http::StatusCode::FORBIDDEN,
            ERROR_CODE_ADS_ACCOUNT_LIMIT_EXCEEDED,
            err.to_string(),
            vec!["whole_account_24h_limit_exceeded".to_owned()],
        )),
    }
}

/// Checks Item E: 6-digit TOTP codes are only permitted for strict decreases, decided from the
/// server's own live numbers BEFORE checking or consuming the TOTP code.
pub(crate) fn check_totp_allowed_for_live_preflight(
    live: &AdsPreflight,
) -> Result<(), AdsApiError> {
    if live.is_decrease() {
        return Ok(());
    }
    Err(AdsApiError::with_code_and_reasons(
        http::StatusCode::FORBIDDEN,
        ERROR_CODE_ADS_TOTP_FORBIDDEN_FOR_INCREASE,
        "6-digit TOTP codes are only permitted for budget or bid decreases; approve increases with a hardware security key",
        vec!["totp-forbidden-for-increase".to_owned()],
    ))
}

/// Checks Item D: every live value shown to the approver (`current_amount_cents`,
/// `highest_bid_cents`, `rule_budget_cents`) must still match live Amazon state at approval time.
///
/// On any difference, refuses with `409 Conflict`, sends nothing, and instructs the operator to
/// stage the change again.
pub(crate) fn verify_live_matches_staged(
    stage: &StageOutboxRow,
    live: &AdsPreflight,
) -> Result<(), AdsApiError> {
    match live {
        AdsPreflight::Budget(b) => {
            if stage.staged_highest_bid_cents.is_some() {
                return Err(AdsApiError::with_code_and_reasons(
                    http::StatusCode::CONFLICT,
                    ERROR_CODE_ADS_LIVE_STATE_CHANGED,
                    "staged budget record has unexpected highest_bid_cents; nothing sent — stage this change again",
                    vec!["staged-live-mismatch".to_owned()],
                ));
            }
            if b.current_budget_cents != stage.staged_current_amount_cents {
                return Err(AdsApiError::with_code_and_reasons(
                    http::StatusCode::CONFLICT,
                    ERROR_CODE_ADS_LIVE_STATE_CHANGED,
                    format!(
                        "live campaign budget changed since staging (saw {} cents, live is {} cents); nothing sent — stage this change again",
                        stage.staged_current_amount_cents, b.current_budget_cents
                    ),
                    vec!["staged-current-budget-changed".to_owned()],
                ));
            }
            if b.current_rule_budget_cents != stage.staged_rule_budget_cents {
                return Err(AdsApiError::with_code_and_reasons(
                    http::StatusCode::CONFLICT,
                    ERROR_CODE_ADS_LIVE_STATE_CHANGED,
                    format!(
                        "live campaign budget ruleValue changed since staging (saw {:?}, live is {:?}); nothing sent — stage this change again",
                        stage.staged_rule_budget_cents, b.current_rule_budget_cents
                    ),
                    vec!["staged-rule-budget-changed".to_owned()],
                ));
            }
            Ok(())
        }
        AdsPreflight::Bid(b) => {
            if stage.staged_rule_budget_cents.is_some() {
                return Err(AdsApiError::with_code_and_reasons(
                    http::StatusCode::CONFLICT,
                    ERROR_CODE_ADS_LIVE_STATE_CHANGED,
                    "staged bid record has unexpected rule_budget_cents; nothing sent — stage this change again",
                    vec!["staged-live-mismatch".to_owned()],
                ));
            }
            if b.current_bid_cents != stage.staged_current_amount_cents {
                return Err(AdsApiError::with_code_and_reasons(
                    http::StatusCode::CONFLICT,
                    ERROR_CODE_ADS_LIVE_STATE_CHANGED,
                    format!(
                        "live target bid changed since staging (saw {} cents, live is {} cents); nothing sent — stage this change again",
                        stage.staged_current_amount_cents, b.current_bid_cents
                    ),
                    vec!["staged-current-bid-changed".to_owned()],
                ));
            }
            if Some(b.highest_possible_bid_cents) != stage.staged_highest_bid_cents {
                return Err(AdsApiError::with_code_and_reasons(
                    http::StatusCode::CONFLICT,
                    ERROR_CODE_ADS_LIVE_STATE_CHANGED,
                    format!(
                        "live highest possible bid changed since staging (saw {:?} cents, live is {} cents); nothing sent — stage this change again",
                        stage.staged_highest_bid_cents, b.highest_possible_bid_cents
                    ),
                    vec!["staged-highest-bid-changed".to_owned()],
                ));
            }
            Ok(())
        }
        AdsPreflight::DeleteCampaign(_) => Err(AdsApiError::with_code_and_reasons(
            http::StatusCode::FORBIDDEN,
            "ICY_ADS_POLICY_DENIED",
            "campaign deletion is unconditionally forbidden",
            vec!["forbid-campaign-deletes".to_owned()],
        )),
    }
}

/// Builds the [`AttemptRateLimits`] enforced atomically inside SQLite `BEGIN IMMEDIATE` for both
/// automatic and approved executions.
#[must_use]
pub(crate) fn build_attempt_rate_limits(limits: &AdsAccountLimits) -> AttemptRateLimits {
    AttemptRateLimits {
        max_account_budget_increase_24h_cents: limits.max_account_budget_increase_24h_cents,
        max_account_bid_increases_24h: limits.max_account_bid_increases_24h,
        // Per-campaign and per-target 24-hour limits are also enforced dynamically by
        // `recheck_cedar_with_transactional_snapshot` inside the same `BEGIN IMMEDIATE` tx so
        // any custom reloaded Cedar tier thresholds apply atomically as well.
        max_campaign_24h_increase_bps: None,
        max_target_prior_updates_24h: None,
    }
}

/// Re-evaluates the active Cedar policy bundle inside SQLite's `BEGIN IMMEDIATE` transaction
/// against the fresh transactional 24-hour ledger snapshot (`EXECUTED` + `UNKNOWN` + `IN_FLIGHT`).
///
/// Guarantees two separate `icy` processes sharing one `icy.db` file can never slip past
/// per-campaign or per-target 24-hour limits (in addition to whole-account limits).
pub(crate) fn recheck_cedar_with_transactional_snapshot(
    bundle: &ActiveAdsPolicyBundle,
    principal: &AdsAgentPrincipal,
    preflight: &AdsPreflight,
    tier: PolicyTier,
    snapshot: &TransactionalLedgerSnapshot,
    latch_frozen: bool,
) -> Result<(), AttemptLimitRejection> {
    let effective_freeze = snapshot.global_freeze || latch_frozen;
    if effective_freeze {
        return Err(AttemptLimitRejection::GlobalFreezeActive);
    }

    let updated = match preflight {
        AdsPreflight::Budget(b) => {
            let mut cloned = b.clone();
            cloned.global_freeze = effective_freeze;
            let projected_bps =
                project_rolling_24h_increase_bps(snapshot.campaign_24h_increase_bps, b.delta_bps)
                    .map_err(|_| AttemptLimitRejection::PolicyDenied {
                    reason_ids: vec!["rolling-24h-bps-overflow".to_owned()],
                })?;
            cloned.rolling_24h_increase_bps = projected_bps;
            cloned.account_budget_increase_24h_cents = snapshot
                .account_budget_increase_24h_cents
                .checked_add(b.effective_increase_cents)
                .ok_or_else(|| AttemptLimitRejection::PolicyDenied {
                    reason_ids: vec!["account-24h-budget-overflow".to_owned()],
                })?;
            AdsPreflight::Budget(cloned)
        }
        AdsPreflight::Bid(b) => {
            let mut cloned = b.clone();
            cloned.global_freeze = effective_freeze;
            cloned.target_updates_24h = snapshot.target_24h_updates;
            cloned.account_bid_increases_24h = snapshot.account_bid_increases_24h;
            AdsPreflight::Bid(cloned)
        }
        AdsPreflight::DeleteCampaign(_) => {
            return Err(AttemptLimitRejection::PolicyDenied {
                reason_ids: vec!["forbid-campaign-deletes".to_owned()],
            });
        }
    };

    let (cedar_req, cedar_entities) = bundle
        .guard_bundle
        .build_request_and_entities(principal, &updated)
        .map_err(|_| AttemptLimitRejection::PolicyDenied {
            reason_ids: vec!["cedar-request-build-error".to_owned()],
        })?;
    let authorizer = Authorizer::new();

    match tier {
        PolicyTier::Auto => {
            if let Err(reasons) = evaluate_single_tier(
                &authorizer,
                bundle.guard_bundle.auto(),
                &cedar_req,
                &cedar_entities,
            ) {
                return Err(AttemptLimitRejection::PolicyDenied {
                    reason_ids: reasons,
                });
            }
        }
        PolicyTier::Stage => {
            if let Err(auto_reasons) = evaluate_single_tier(
                &authorizer,
                bundle.guard_bundle.auto(),
                &cedar_req,
                &cedar_entities,
            ) && !auto_reasons.is_empty()
            {
                return Err(AttemptLimitRejection::PolicyDenied {
                    reason_ids: auto_reasons,
                });
            }
            if let Err(stage_reasons) = evaluate_single_tier(
                &authorizer,
                bundle.guard_bundle.stage(),
                &cedar_req,
                &cedar_entities,
            ) {
                return Err(AttemptLimitRejection::PolicyDenied {
                    reason_ids: stage_reasons,
                });
            }
        }
    }

    Ok(())
}

/// Converts a transactional [`AttemptLimitRejection`] into a structured [`AdsApiError`].
#[must_use]
pub(crate) fn map_limit_rejection_to_api_error(rej: AttemptLimitRejection) -> AdsApiError {
    match &rej {
        AttemptLimitRejection::GlobalFreezeActive => AdsApiError::with_code_and_reasons(
            http::StatusCode::FORBIDDEN,
            "ICY_FROZEN",
            rej.to_string(),
            vec!["global-freeze-all-writes".to_owned()],
        ),
        AttemptLimitRejection::AccountBudgetIncreaseCapUnset => AdsApiError::with_code_and_reasons(
            http::StatusCode::FORBIDDEN,
            ERROR_CODE_ADS_ACCOUNT_LIMIT_UNSET,
            rej.to_string(),
            vec!["max_account_budget_increase_24h_cents_unset".to_owned()],
        ),
        AttemptLimitRejection::AccountBudgetIncrease24hExceeded { .. }
        | AttemptLimitRejection::AccountBidIncreases24hExceeded { .. } => {
            AdsApiError::with_code_and_reasons(
                http::StatusCode::FORBIDDEN,
                ERROR_CODE_ADS_ACCOUNT_LIMIT_EXCEEDED,
                rej.to_string(),
                vec!["whole_account_24h_limit_exceeded".to_owned()],
            )
        }
        AttemptLimitRejection::CampaignBudgetIncrease24hExceeded { .. }
        | AttemptLimitRejection::TargetUpdates24hExceeded { .. } => {
            AdsApiError::with_code_and_reasons(
                http::StatusCode::FORBIDDEN,
                "ICY_ADS_RATE_LIMIT_EXCEEDED",
                rej.to_string(),
                vec!["entity_24h_limit_exceeded".to_owned()],
            )
        }
        AttemptLimitRejection::PolicyDenied { reason_ids } => AdsApiError::with_code_and_reasons(
            http::StatusCode::FORBIDDEN,
            "ICY_ADS_POLICY_DENIED",
            rej.to_string(),
            reason_ids.clone(),
        ),
    }
}
