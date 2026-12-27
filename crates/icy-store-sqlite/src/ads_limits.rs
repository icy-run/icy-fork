//! Transactional 24-hour whole-account, per-campaign, and per-target limit enforcement
//! inside SQLite `BEGIN IMMEDIATE` write transactions (Item B).
//!
//! Counts every `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` row in `mutation_attempts` (using
//! `COALESCE(mutation_ledger_24h.executed_at_utc, mutation_attempts.started_at_utc)`), plus
//! any standalone `mutation_ledger_24h` rows whose `attempt_id IS NULL`. `FAILED` attempts are
//! excluded; decreases never earn back room.

use std::fmt;

use chrono::{DateTime, Duration, Utc};
use icy_guard::{AdsEntityType, MutationAttemptRow};
use sqlx::SqliteConnection;

use crate::StoreError;
use crate::codec::{format_rfc3339_nanos, parse_rfc3339_utc, require_non_empty};

/// Loose margin subtracted from exact RFC 3339 cutoffs in SQLite `julianday()` pre-filters so
/// floating-point rounding never drops a boundary row before exact Rust timestamp filtering.
const SQL_CUTOFF_PREFILTER_MARGIN_MINS: i64 = 5;

/// Whole-account and per-entity 24-hour rate limits enforced atomically inside `BEGIN IMMEDIATE`
/// right before recording an `IN_FLIGHT` attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptRateLimits {
    /// Whole-account 24h cumulative budget increase cap in cents.
    /// `None` refuses EVERY budget or bid increase (decreases still work).
    pub max_account_budget_increase_24h_cents: Option<i64>,
    /// Whole-account 24h maximum count of target bid increases.
    pub max_account_bid_increases_24h: i64,
    /// Optional per-campaign 24h cumulative positive `delta_bps` cap (e.g. `Some(2500)` for `auto`).
    pub max_campaign_24h_increase_bps: Option<i64>,
    /// Optional per-target 24h prior update count cap (e.g. `Some(0)` for `auto`).
    pub max_target_prior_updates_24h: Option<i64>,
}

/// Exact trailing-24-hour usage snapshot computed inside a `BEGIN IMMEDIATE` transaction
/// (counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` attempts plus standalone ledger entries),
/// together with the live `runtime_state.global_freeze` flag read inside that same transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransactionalLedgerSnapshot {
    /// Live `runtime_state.global_freeze` observed inside the `BEGIN IMMEDIATE` transaction.
    pub global_freeze: bool,
    /// Trailing-24h cumulative positive budget increase cents across the whole account.
    pub account_budget_increase_24h_cents: i64,
    /// Trailing-24h count of target bid increases across the whole account.
    pub account_bid_increases_24h: i64,
    /// Trailing-24h cumulative positive `delta_bps` for the target campaign.
    pub campaign_24h_increase_bps: i64,
    /// Trailing-24h count of all bid updates for the target.
    pub target_24h_updates: i64,
}

/// Reason a mutation attempt was refused inside the `BEGIN IMMEDIATE` enforcement transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttemptLimitRejection {
    /// `runtime_state.global_freeze` (or live `FreezeLatch`) is active inside `BEGIN IMMEDIATE`.
    GlobalFreezeActive,
    /// `max_account_budget_increase_24h_cents` is unset; all budget and bid increases are refused.
    AccountBudgetIncreaseCapUnset,
    /// Whole-account 24h budget increase cap would be exceeded.
    AccountBudgetIncrease24hExceeded {
        /// Already used (EXECUTED + UNKNOWN + IN_FLIGHT) positive budget increase cents in 24h.
        used_cents: i64,
        /// Additional positive budget increase cents requested by this call.
        requested_cents: i64,
        /// Configured `max_account_budget_increase_24h_cents`.
        limit_cents: i64,
    },
    /// Whole-account 24h bid increase count cap would be exceeded.
    AccountBidIncreases24hExceeded {
        /// Already used (EXECUTED + UNKNOWN + IN_FLIGHT) bid increase count in 24h.
        used_count: i64,
        /// Configured `max_account_bid_increases_24h`.
        limit_count: i64,
    },
    /// Per-campaign 24h cumulative positive basis-point cap would be exceeded.
    CampaignBudgetIncrease24hExceeded {
        /// Already used positive `delta_bps` for this campaign in 24h.
        used_bps: i64,
        /// Additional positive `delta_bps` requested by this call.
        requested_bps: i64,
        /// Per-campaign 24h basis-point ceiling.
        limit_bps: i64,
    },
    /// Per-target 24h update count cap would be exceeded.
    TargetUpdates24hExceeded {
        /// Prior updates recorded for this target in 24h.
        used_updates: i64,
        /// Maximum prior updates allowed.
        max_prior_updates: i64,
    },
    /// Active Cedar policy refused the call when re-checked under transactional 24h counts.
    PolicyDenied {
        /// Cedar `@id` or reason identifiers.
        reason_ids: Vec<String>,
    },
}

impl fmt::Display for AttemptLimitRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GlobalFreezeActive => f.write_str("Amazon Ads global freeze is active"),
            Self::AccountBudgetIncreaseCapUnset => f.write_str(
                "budget and bid increases are refused until max_account_budget_increase_24h_cents is configured for this account",
            ),
            Self::AccountBudgetIncrease24hExceeded {
                used_cents,
                requested_cents,
                limit_cents,
            } => write!(
                f,
                "whole-account 24h budget increase limit exceeded: used={used_cents} + requested={requested_cents} > max_account_budget_increase_24h_cents ({limit_cents} cents)"
            ),
            Self::AccountBidIncreases24hExceeded {
                used_count,
                limit_count,
            } => write!(
                f,
                "whole-account 24h bid increase limit exceeded: used={used_count} + 1 > max_account_bid_increases_24h ({limit_count})"
            ),
            Self::CampaignBudgetIncrease24hExceeded {
                used_bps,
                requested_bps,
                limit_bps,
            } => write!(
                f,
                "per-campaign 24h budget increase limit exceeded: used={used_bps} + requested={requested_bps} > {limit_bps} bps"
            ),
            Self::TargetUpdates24hExceeded {
                used_updates,
                max_prior_updates,
            } => write!(
                f,
                "per-target 24h bid update limit exceeded: prior_updates={used_updates} > allowed={max_prior_updates}"
            ),
            Self::PolicyDenied { reason_ids } => {
                if reason_ids.is_empty() {
                    f.write_str("denied by Cedar policy under live transactional 24h limits")
                } else {
                    write!(
                        f,
                        "denied by Cedar policy under live transactional 24h limits: {}",
                        reason_ids.join(", ")
                    )
                }
            }
        }
    }
}

/// Outcome of recording an automatic `IN_FLIGHT` attempt with transactional 24-hour enforcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoAttemptRecordOutcome {
    /// All limits passed inside `BEGIN IMMEDIATE` and the `IN_FLIGHT` attempt was committed.
    Recorded(TransactionalLedgerSnapshot),
    /// A whole-account, per-entity, or policy 24-hour limit was exceeded; no attempt was recorded.
    LimitExceeded(AttemptLimitRejection),
}

/// Computes trailing-24h positive `delta_bps` for `(profile_id, campaign_id)`, counting
/// `IN_FLIGHT`, `EXECUTED`, and `UNKNOWN` attempts plus orphan `mutation_ledger_24h` rows.
pub(crate) async fn query_campaign_24h_increase_bps_in_tx(
    conn: &mut SqliteConnection,
    profile_id: &str,
    campaign_id: &str,
    now: DateTime<Utc>,
) -> Result<i64, StoreError> {
    require_non_empty("profile_id", profile_id)?;
    require_non_empty("campaign_id", campaign_id)?;

    let cutoff = now - Duration::hours(24);
    let loose_cutoff =
        format_rfc3339_nanos(cutoff - Duration::minutes(SQL_CUTOFF_PREFILTER_MARGIN_MINS));

    let attempt_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT a.delta_bps, COALESCE(l.executed_at_utc, a.started_at_utc) AS ts \
         FROM mutation_attempts a \
         LEFT JOIN mutation_ledger_24h l ON l.attempt_id = a.attempt_id \
         WHERE a.pinned_profile_id = ?1 \
           AND a.entity_type = 'campaign' \
           AND a.entity_id = ?2 \
           AND a.status IN ('IN_FLIGHT', 'EXECUTED', 'UNKNOWN') \
           AND (julianday(COALESCE(l.executed_at_utc, a.started_at_utc)) IS NULL \
                OR julianday(COALESCE(l.executed_at_utc, a.started_at_utc)) >= julianday(?3))",
    )
    .bind(profile_id)
    .bind(campaign_id)
    .bind(&loose_cutoff)
    .fetch_all(&mut *conn)
    .await?;

    let orphan_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT delta_bps, executed_at_utc \
         FROM mutation_ledger_24h \
         WHERE attempt_id IS NULL \
           AND profile_id = ?1 \
           AND entity_type = 'campaign' \
           AND entity_id = ?2 \
           AND (julianday(executed_at_utc) IS NULL \
                OR julianday(executed_at_utc) >= julianday(?3))",
    )
    .bind(profile_id)
    .bind(campaign_id)
    .bind(&loose_cutoff)
    .fetch_all(&mut *conn)
    .await?;

    let mut total = 0_i64;
    for (delta_bps, ts_raw) in attempt_rows.into_iter().chain(orphan_rows) {
        let ts = parse_rfc3339_utc(&ts_raw)?;
        if ts >= cutoff && delta_bps > 0 {
            total = total.checked_add(delta_bps).ok_or_else(|| {
                StoreError::ArithmeticOverflow(format!(
                    "rolling 24h budget increase bps overflowed for campaign `{campaign_id}`"
                ))
            })?;
        }
    }
    Ok(total)
}

/// Counts trailing-24h bid updates (all directions) for `(profile_id, target_id)`, counting
/// `IN_FLIGHT`, `EXECUTED`, and `UNKNOWN` attempts plus orphan `mutation_ledger_24h` rows.
pub(crate) async fn query_target_24h_updates_in_tx(
    conn: &mut SqliteConnection,
    profile_id: &str,
    target_id: &str,
    now: DateTime<Utc>,
) -> Result<i64, StoreError> {
    require_non_empty("profile_id", profile_id)?;
    require_non_empty("target_id", target_id)?;

    let cutoff = now - Duration::hours(24);
    let loose_cutoff =
        format_rfc3339_nanos(cutoff - Duration::minutes(SQL_CUTOFF_PREFILTER_MARGIN_MINS));

    let attempt_rows: Vec<String> = sqlx::query_scalar(
        "SELECT COALESCE(l.executed_at_utc, a.started_at_utc) AS ts \
         FROM mutation_attempts a \
         LEFT JOIN mutation_ledger_24h l ON l.attempt_id = a.attempt_id \
         WHERE a.pinned_profile_id = ?1 \
           AND a.entity_type = 'target' \
           AND a.entity_id = ?2 \
           AND a.status IN ('IN_FLIGHT', 'EXECUTED', 'UNKNOWN') \
           AND (julianday(COALESCE(l.executed_at_utc, a.started_at_utc)) IS NULL \
                OR julianday(COALESCE(l.executed_at_utc, a.started_at_utc)) >= julianday(?3))",
    )
    .bind(profile_id)
    .bind(target_id)
    .bind(&loose_cutoff)
    .fetch_all(&mut *conn)
    .await?;

    let orphan_rows: Vec<String> = sqlx::query_scalar(
        "SELECT executed_at_utc \
         FROM mutation_ledger_24h \
         WHERE attempt_id IS NULL \
           AND profile_id = ?1 \
           AND entity_type = 'target' \
           AND entity_id = ?2 \
           AND (julianday(executed_at_utc) IS NULL \
                OR julianday(executed_at_utc) >= julianday(?3))",
    )
    .bind(profile_id)
    .bind(target_id)
    .bind(&loose_cutoff)
    .fetch_all(&mut *conn)
    .await?;

    let mut count = 0_i64;
    for ts_raw in attempt_rows.into_iter().chain(orphan_rows) {
        let ts = parse_rfc3339_utc(&ts_raw)?;
        if ts >= cutoff {
            count = count.checked_add(1).ok_or_else(|| {
                StoreError::ArithmeticOverflow(format!(
                    "24h target update count overflowed for target `{target_id}`"
                ))
            })?;
        }
    }
    Ok(count)
}

/// Sums trailing-24h positive budget increase cents across the whole account
/// (`pinned_profile_id == profile_id OR sealed_handle_id == sealed_handle_id`), counting
/// `IN_FLIGHT`, `EXECUTED`, and `UNKNOWN` attempts plus orphan `mutation_ledger_24h` rows.
/// Decreases (`delta_cents <= 0`) never earn back room.
pub(crate) async fn query_account_24h_budget_increase_cents_in_tx(
    conn: &mut SqliteConnection,
    profile_id: &str,
    sealed_handle_id: &str,
    now: DateTime<Utc>,
) -> Result<i64, StoreError> {
    require_non_empty("profile_id", profile_id)?;
    require_non_empty("sealed_handle_id", sealed_handle_id)?;

    let cutoff = now - Duration::hours(24);
    let loose_cutoff =
        format_rfc3339_nanos(cutoff - Duration::minutes(SQL_CUTOFF_PREFILTER_MARGIN_MINS));

    let attempt_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT a.delta_cents, COALESCE(l.executed_at_utc, a.started_at_utc) AS ts \
         FROM mutation_attempts a \
         LEFT JOIN mutation_ledger_24h l ON l.attempt_id = a.attempt_id \
         WHERE (a.pinned_profile_id = ?1 OR a.sealed_handle_id = ?2) \
           AND a.entity_type = 'campaign' \
           AND a.status IN ('IN_FLIGHT', 'EXECUTED', 'UNKNOWN') \
           AND (julianday(COALESCE(l.executed_at_utc, a.started_at_utc)) IS NULL \
                OR julianday(COALESCE(l.executed_at_utc, a.started_at_utc)) >= julianday(?3))",
    )
    .bind(profile_id)
    .bind(sealed_handle_id)
    .bind(&loose_cutoff)
    .fetch_all(&mut *conn)
    .await?;

    let orphan_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT delta_cents, executed_at_utc \
         FROM mutation_ledger_24h \
         WHERE attempt_id IS NULL \
           AND profile_id = ?1 \
           AND entity_type = 'campaign' \
           AND (julianday(executed_at_utc) IS NULL \
                OR julianday(executed_at_utc) >= julianday(?2))",
    )
    .bind(profile_id)
    .bind(&loose_cutoff)
    .fetch_all(&mut *conn)
    .await?;

    let mut total = 0_i64;
    for (delta_cents, ts_raw) in attempt_rows.into_iter().chain(orphan_rows) {
        let ts = parse_rfc3339_utc(&ts_raw)?;
        if ts >= cutoff && delta_cents > 0 {
            total = total.checked_add(delta_cents).ok_or_else(|| {
                StoreError::ArithmeticOverflow(format!(
                    "rolling 24h account budget increase cents overflowed for profile `{profile_id}`"
                ))
            })?;
        }
    }
    Ok(total)
}

/// Counts trailing-24h target bid increases (`delta_cents > 0 || delta_bps > 0`) across the whole
/// account, counting `IN_FLIGHT`, `EXECUTED`, and `UNKNOWN` attempts plus orphan
/// `mutation_ledger_24h` rows. Bid decreases never earn back room.
pub(crate) async fn query_account_24h_bid_increases_in_tx(
    conn: &mut SqliteConnection,
    profile_id: &str,
    sealed_handle_id: &str,
    now: DateTime<Utc>,
) -> Result<i64, StoreError> {
    require_non_empty("profile_id", profile_id)?;
    require_non_empty("sealed_handle_id", sealed_handle_id)?;

    let cutoff = now - Duration::hours(24);
    let loose_cutoff =
        format_rfc3339_nanos(cutoff - Duration::minutes(SQL_CUTOFF_PREFILTER_MARGIN_MINS));

    let attempt_rows: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT a.delta_cents, a.delta_bps, COALESCE(l.executed_at_utc, a.started_at_utc) AS ts \
         FROM mutation_attempts a \
         LEFT JOIN mutation_ledger_24h l ON l.attempt_id = a.attempt_id \
         WHERE (a.pinned_profile_id = ?1 OR a.sealed_handle_id = ?2) \
           AND a.entity_type = 'target' \
           AND a.status IN ('IN_FLIGHT', 'EXECUTED', 'UNKNOWN') \
           AND (julianday(COALESCE(l.executed_at_utc, a.started_at_utc)) IS NULL \
                OR julianday(COALESCE(l.executed_at_utc, a.started_at_utc)) >= julianday(?3))",
    )
    .bind(profile_id)
    .bind(sealed_handle_id)
    .bind(&loose_cutoff)
    .fetch_all(&mut *conn)
    .await?;

    let orphan_rows: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT delta_cents, delta_bps, executed_at_utc \
         FROM mutation_ledger_24h \
         WHERE attempt_id IS NULL \
           AND profile_id = ?1 \
           AND entity_type = 'target' \
           AND (julianday(executed_at_utc) IS NULL \
                OR julianday(executed_at_utc) >= julianday(?2))",
    )
    .bind(profile_id)
    .bind(&loose_cutoff)
    .fetch_all(&mut *conn)
    .await?;

    let mut count = 0_i64;
    for (delta_cents, delta_bps, ts_raw) in attempt_rows.into_iter().chain(orphan_rows) {
        let ts = parse_rfc3339_utc(&ts_raw)?;
        if ts >= cutoff && (delta_cents > 0 || delta_bps > 0) {
            count = count.checked_add(1).ok_or_else(|| {
                StoreError::ArithmeticOverflow(format!(
                    "rolling 24h account bid increase count overflowed for profile `{profile_id}`"
                ))
            })?;
        }
    }
    Ok(count)
}

/// Reads the complete transactional 24-hour snapshot and live `runtime_state.global_freeze`
/// flag for `attempt` inside an open `BEGIN IMMEDIATE` transaction.
pub(crate) async fn query_snapshot_for_attempt_in_tx(
    conn: &mut SqliteConnection,
    attempt: &MutationAttemptRow,
    now: DateTime<Utc>,
) -> Result<TransactionalLedgerSnapshot, StoreError> {
    let freeze_raw: Option<i64> =
        sqlx::query_scalar("SELECT global_freeze FROM runtime_state WHERE id = 1")
            .fetch_optional(&mut *conn)
            .await?;
    let global_freeze = match freeze_raw {
        Some(0) => false,
        Some(1) => true,
        Some(other) => {
            return Err(StoreError::CorruptData(format!(
                "invalid runtime_state.global_freeze value: {other}"
            )));
        }
        None => {
            return Err(StoreError::CorruptData(
                "runtime_state singleton row (id = 1) is missing".to_owned(),
            ));
        }
    };

    let account_budget_increase_24h_cents = query_account_24h_budget_increase_cents_in_tx(
        conn,
        &attempt.pinned_profile_id,
        &attempt.sealed_handle_id,
        now,
    )
    .await?;
    let account_bid_increases_24h = query_account_24h_bid_increases_in_tx(
        conn,
        &attempt.pinned_profile_id,
        &attempt.sealed_handle_id,
        now,
    )
    .await?;
    let (campaign_24h_increase_bps, target_24h_updates) = match attempt.entity_type {
        AdsEntityType::Campaign => (
            query_campaign_24h_increase_bps_in_tx(
                conn,
                &attempt.pinned_profile_id,
                &attempt.entity_id,
                now,
            )
            .await?,
            0,
        ),
        AdsEntityType::Target => (
            0,
            query_target_24h_updates_in_tx(
                conn,
                &attempt.pinned_profile_id,
                &attempt.entity_id,
                now,
            )
            .await?,
        ),
    };

    Ok(TransactionalLedgerSnapshot {
        global_freeze,
        account_budget_increase_24h_cents,
        account_bid_increases_24h,
        campaign_24h_increase_bps,
        target_24h_updates,
    })
}

/// Checks freeze, whole-account, and per-entity 24-hour limits against `snapshot` inside
/// `BEGIN IMMEDIATE`.
pub(crate) fn enforce_attempt_limits_in_tx(
    attempt: &MutationAttemptRow,
    snapshot: &TransactionalLedgerSnapshot,
    limits: &AttemptRateLimits,
) -> Result<(), AttemptLimitRejection> {
    if snapshot.global_freeze {
        return Err(AttemptLimitRejection::GlobalFreezeActive);
    }

    let is_increase = attempt.delta_cents > 0 || attempt.delta_bps > 0;

    if is_increase {
        let Some(budget_cap_cents) = limits.max_account_budget_increase_24h_cents else {
            return Err(AttemptLimitRejection::AccountBudgetIncreaseCapUnset);
        };

        match attempt.entity_type {
            AdsEntityType::Campaign => {
                let projected = snapshot
                    .account_budget_increase_24h_cents
                    .checked_add(attempt.delta_cents);
                if projected.is_none_or(|p| p > budget_cap_cents) {
                    return Err(AttemptLimitRejection::AccountBudgetIncrease24hExceeded {
                        used_cents: snapshot.account_budget_increase_24h_cents,
                        requested_cents: attempt.delta_cents,
                        limit_cents: budget_cap_cents,
                    });
                }
            }
            AdsEntityType::Target => {
                let projected = snapshot.account_bid_increases_24h.checked_add(1);
                if projected.is_none_or(|p| p > limits.max_account_bid_increases_24h) {
                    return Err(AttemptLimitRejection::AccountBidIncreases24hExceeded {
                        used_count: snapshot.account_bid_increases_24h,
                        limit_count: limits.max_account_bid_increases_24h,
                    });
                }
            }
        }
    }

    match attempt.entity_type {
        AdsEntityType::Campaign => {
            if attempt.delta_bps > 0
                && let Some(limit_bps) = limits.max_campaign_24h_increase_bps
            {
                let projected = snapshot
                    .campaign_24h_increase_bps
                    .checked_add(attempt.delta_bps);
                if projected.is_none_or(|p| p > limit_bps) {
                    return Err(AttemptLimitRejection::CampaignBudgetIncrease24hExceeded {
                        used_bps: snapshot.campaign_24h_increase_bps,
                        requested_bps: attempt.delta_bps,
                        limit_bps,
                    });
                }
            }
        }
        AdsEntityType::Target => {
            if let Some(max_prior) = limits.max_target_prior_updates_24h
                && snapshot.target_24h_updates > max_prior
            {
                return Err(AttemptLimitRejection::TargetUpdates24hExceeded {
                    used_updates: snapshot.target_24h_updates,
                    max_prior_updates: max_prior,
                });
            }
        }
    }

    Ok(())
}
