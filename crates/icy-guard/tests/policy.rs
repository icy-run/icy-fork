//! Boundary, property, strict-parsing, preflight, and erroring-forbid tests for `icy-guard`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use cedar_policy::{Authorizer, Decision};
use icy_guard::args::{
    compute_abs_delta_bps, compute_delta_bps, decimal_to_cents, json_number_to_cents,
    parse_decimal_to_cents, parse_guarded_args, parse_guarded_args_str,
    project_rolling_24h_increase_bps,
};
use icy_guard::bid_cap::{
    BidStrategy, CampaignBidSettings, PlacementBidAdjustment, compute_effective_budget,
    compute_highest_possible_bid_cents,
};
use icy_guard::policy::{
    AdsPolicyBundle, EMBEDDED_AUTO_POLICY_SRC, EMBEDDED_SCHEMA_SRC, EMBEDDED_STAGE_POLICY_SRC,
    ValidatedPolicySet, evaluate_single_tier,
};
use icy_guard::preflight::{check_account_increase_limits, hydrate_preflight};
use icy_guard::{
    AdsAccountLimits, AdsAgentPrincipal, AdsPreflight, AmazonAdsClient, ArgsError, BidPreflight,
    BudgetPreflight, CampaignRetailState, DEFAULT_MAX_ACCOUNT_BID_INCREASES_24H,
    DeleteCampaignPreflight, GuardError, GuardOutcome, GuardStateSource, LiveCampaignBudget,
    LiveTargetBid, MAX_SAFE_MONEY_CENTS, ParsedAdsRequest, ParsedBidUpdate, ParsedBudgetUpdate,
    ParsedCampaignDelete, PolicyError, PolicyTier, RetailContextSource, TargetRetailState,
    UpstreamWriteResult, compute_policy_bundle_sha256, sha256_hex,
};
use proptest::prelude::*;
use rust_decimal::Decimal;
use serde_json::{Value, json};

const ACCOUNT_ID: &str = "amzn1.ads-account.g.acme";
const PROFILE_ID: &str = "123456789";

fn sample_principal() -> AdsAgentPrincipal {
    AdsAgentPrincipal {
        principal_id: "ppc-bot".to_owned(),
        agent_group: "ppc_optimizer".to_owned(),
        pinned_profile_id: PROFILE_ID.to_owned(),
        sealed_handle_id: "acme".to_owned(),
    }
}

fn sample_limits() -> AdsAccountLimits {
    AdsAccountLimits {
        sealed_handle_id: "acme".to_owned(),
        profile_id: PROFILE_ID.to_owned(),
        advertiser_account_id: ACCOUNT_ID.to_owned(),
        allowed_portfolio_ids: vec!["port-1".to_owned(), "port-2".to_owned()],
        min_daily_budget_cents: 100,
        max_daily_budget_cents: 50_000,
        max_cpc_cents: 300,
        max_account_budget_increase_24h_cents: Some(500_000),
        max_account_bid_increases_24h: DEFAULT_MAX_ACCOUNT_BID_INCREASES_24H,
    }
}

fn base_budget_preflight() -> BudgetPreflight {
    BudgetPreflight {
        hydrated_at_utc: "2026-12-27T00:00:00Z".to_owned(),
        global_freeze: false,
        header_profile_id: PROFILE_ID.to_owned(),
        campaign_id: "camp-1".to_owned(),
        campaign_profile_id: PROFILE_ID.to_owned(),
        portfolio_id: Some("port-1".to_owned()),
        portfolio_allowed: true,
        min_daily_budget_cents: 100,
        max_daily_budget_cents: 50_000,
        current_budget_cents: 10_000,
        current_rule_budget_cents: None,
        new_budget_cents: 11_000,
        projected_rule_budget_cents: None,
        effective_new_budget_cents: 11_000,
        effective_increase_cents: 1_000,
        delta_cents: 1_000,
        delta_bps: 1_000,
        rolling_24h_increase_bps: 1_000,
        min_asin_days_of_supply: 30,
        has_buy_box: true,
        account_budget_increase_24h_cents: 1_000,
        max_account_budget_increase_24h_cents: Some(500_000),
    }
}

fn base_bid_preflight() -> BidPreflight {
    BidPreflight {
        hydrated_at_utc: "2026-12-27T00:00:00Z".to_owned(),
        global_freeze: false,
        header_profile_id: PROFILE_ID.to_owned(),
        target_id: "tgt-1".to_owned(),
        target_profile_id: PROFILE_ID.to_owned(),
        campaign_id: "camp-1".to_owned(),
        ad_group_id: None,
        max_cpc_cents: 300,
        current_bid_cents: 100,
        new_bid_cents: 110,
        highest_possible_bid_cents: 110,
        bid_settings: CampaignBidSettings::manual_no_adjustments(),
        delta_cents: 10,
        delta_bps: 1_000,
        abs_delta_bps: 1_000,
        target_updates_24h: 0,
        lookback_14d_clicks: 30,
        account_bid_increases_24h: 0,
        max_account_bid_increases_24h: DEFAULT_MAX_ACCOUNT_BID_INCREASES_24H,
        max_account_budget_increase_24h_cents: Some(500_000),
    }
}

fn base_delete_preflight() -> DeleteCampaignPreflight {
    DeleteCampaignPreflight {
        hydrated_at_utc: "2026-12-27T00:00:00Z".to_owned(),
        global_freeze: false,
        header_profile_id: PROFILE_ID.to_owned(),
        campaign_id: "camp-1".to_owned(),
        campaign_profile_id: PROFILE_ID.to_owned(),
        portfolio_allowed: false,
        min_daily_budget_cents: 100,
        max_daily_budget_cents: 50_000,
    }
}

fn valid_budget_args(value: Value) -> Value {
    json!({
        "body": {
            "accessRequestedAccount": {
                "advertiserAccountId": ACCOUNT_ID
            },
            "campaigns": [
                {
                    "campaignId": "camp-1",
                    "budgets": [
                        {
                            "budgetType": "MONETARY",
                            "recurrenceTimePeriod": "DAILY",
                            "budgetValue": {
                                "monetaryBudgetValue": {
                                    "monetaryBudget": {
                                        "value": value
                                    }
                                }
                            }
                        }
                    ]
                }
            ]
        }
    })
}

fn valid_bid_args(bid: Value) -> Value {
    json!({
        "body": {
            "accessRequestedAccount": {
                "advertiserAccountId": ACCOUNT_ID
            },
            "targets": [
                {
                    "targetId": "tgt-1",
                    "bid": {
                        "bid": bid
                    }
                }
            ]
        }
    })
}

fn valid_delete_args() -> Value {
    json!({
        "body": {
            "accessRequestedAccount": {
                "advertiserAccountId": ACCOUNT_ID
            },
            "campaignIds": ["camp-1"]
        }
    })
}

fn assert_no_raw_cedar_policy_ids(ids: &[String]) {
    for id in ids {
        assert!(
            !(id.starts_with("policy")
                && id.len() > 6
                && id[6..].bytes().all(|b| b.is_ascii_digit())),
            "raw Cedar PolicyId '{id}' leaked instead of @id annotation"
        );
    }
}

// ---------------------------------------------------------------------------
// 1. Strict argument parsing
// ---------------------------------------------------------------------------

#[test]
fn parses_prefixed_and_unprefixed_guarded_tools() {
    for tool in [
        "campaign_management-update_campaign_budget",
        "update_campaign_budget",
    ] {
        let parsed = parse_guarded_args(tool, &valid_budget_args(json!(25.5)), ACCOUNT_ID)
            .expect("valid budget update");
        assert_eq!(
            parsed,
            ParsedAdsRequest::UpdateCampaignBudget(ParsedBudgetUpdate {
                advertiser_account_id: ACCOUNT_ID.to_owned(),
                campaign_id: "camp-1".to_owned(),
                new_budget_cents: 2550,
            })
        );
    }

    for tool in ["campaign_management-update_target_bid", "update_target_bid"] {
        let parsed =
            parse_guarded_args(tool, &valid_bid_args(json!(0.75)), ACCOUNT_ID).expect("valid bid");
        assert_eq!(
            parsed,
            ParsedAdsRequest::UpdateTargetBid(ParsedBidUpdate {
                advertiser_account_id: ACCOUNT_ID.to_owned(),
                target_id: "tgt-1".to_owned(),
                new_bid_cents: 75,
            })
        );
    }

    for tool in ["campaign_management-delete_campaign", "delete_campaign"] {
        let parsed =
            parse_guarded_args(tool, &valid_delete_args(), ACCOUNT_ID).expect("valid delete");
        assert_eq!(
            parsed,
            ParsedAdsRequest::DeleteCampaign(ParsedCampaignDelete {
                advertiser_account_id: ACCOUNT_ID.to_owned(),
                campaign_id: "camp-1".to_owned(),
            })
        );
    }

    let raw_str = serde_json::to_string(&valid_budget_args(json!(100))).unwrap();
    assert!(parse_guarded_args_str("update_campaign_budget", &raw_str, ACCOUNT_ID).is_ok());
    assert!(matches!(
        parse_guarded_args_str("update_campaign_budget", "{not json", ACCOUNT_ID),
        Err(ArgsError::InvalidStructure(_))
    ));
    // Duplicate JSON keys must be rejected to prevent conflicting-field smuggling.
    let dup_key_json = format!(
        r#"{{"body":{{"accessRequestedAccount":{{"advertiserAccountId":"evil","advertiserAccountId":"{ACCOUNT_ID}"}},"campaignIds":["camp-1"]}}}}"#
    );
    assert!(matches!(
        parse_guarded_args_str("delete_campaign", &dup_key_json, ACCOUNT_ID),
        Err(ArgsError::InvalidStructure(msg)) if msg.contains("duplicate JSON key")
    ));
    // Trailing JSON garbage must be rejected.
    let trailing = format!("{raw_str} {{}}");
    assert!(matches!(
        parse_guarded_args_str("update_campaign_budget", &trailing, ACCOUNT_ID),
        Err(ArgsError::InvalidStructure(_))
    ));
}

#[test]
fn rejects_unsupported_tools_skill_marketplace_settings_and_account_mismatch() {
    for tool in [
        "postupdate_campaign_budget",
        "update_campaign",
        "create_campaign",
        "update_campaign_state",
        "invoke_tool",
        "query_campaign",
    ] {
        assert!(matches!(
            parse_guarded_args(tool, &valid_budget_args(json!(25.5)), ACCOUNT_ID),
            Err(ArgsError::UnsupportedTool(_))
        ));
    }

    // Any `skill` field (including null or empty) is denied across all guarded tools.
    for (tool, mut args) in [
        ("update_campaign_budget", valid_budget_args(json!(25.5))),
        ("update_target_bid", valid_bid_args(json!(0.75))),
        ("delete_campaign", valid_delete_args()),
    ] {
        args.as_object_mut()
            .unwrap()
            .insert("skill".to_owned(), Value::Null);
        assert_eq!(
            parse_guarded_args(tool, &args, ACCOUNT_ID),
            Err(ArgsError::DisallowedField("skill".to_owned()))
        );
    }

    // `marketplaceSettings` on budget or bid is denied (even if empty or null).
    for mp_val in [json!([]), json!([{"marketplace": "US"}]), Value::Null] {
        let mut b_args = valid_budget_args(json!(25.5));
        b_args["body"]["campaigns"][0]["budgets"][0]["budgetValue"]["monetaryBudgetValue"]
            .as_object_mut()
            .unwrap()
            .insert("marketplaceSettings".to_owned(), mp_val.clone());
        assert_eq!(
            parse_guarded_args("update_campaign_budget", &b_args, ACCOUNT_ID),
            Err(ArgsError::DisallowedField("marketplaceSettings".to_owned()))
        );

        let mut t_args = valid_bid_args(json!(0.75));
        t_args["body"]["targets"][0]["bid"]
            .as_object_mut()
            .unwrap()
            .insert("marketplaceSettings".to_owned(), mp_val);
        assert_eq!(
            parse_guarded_args("update_target_bid", &t_args, ACCOUNT_ID),
            Err(ArgsError::DisallowedField("marketplaceSettings".to_owned()))
        );
    }

    // Wrong advertiserAccountId or alternate accessRequestedAccount shape.
    assert_eq!(
        parse_guarded_args(
            "update_campaign_budget",
            &valid_budget_args(json!(25.5)),
            "amzn1.ads-account.g.other"
        ),
        Err(ArgsError::AdvertiserAccountMismatch)
    );
    assert_eq!(
        parse_guarded_args(
            "update_campaign_budget",
            &valid_budget_args(json!(25.5)),
            ""
        ),
        Err(ArgsError::AdvertiserAccountMismatch)
    );

    let mut alt_shape = valid_budget_args(json!(25.5));
    alt_shape["body"]["accessRequestedAccount"] = json!({"profileId": PROFILE_ID});
    assert!(matches!(
        parse_guarded_args("update_campaign_budget", &alt_shape, ACCOUNT_ID),
        Err(ArgsError::DisallowedField(_))
    ));

    let mut extra_acct_field = valid_budget_args(json!(25.5));
    extra_acct_field["body"]["accessRequestedAccount"]["profileId"] = json!(PROFILE_ID);
    assert!(matches!(
        parse_guarded_args("update_campaign_budget", &extra_acct_field, ACCOUNT_ID),
        Err(ArgsError::DisallowedField(_))
    ));
}

#[test]
fn rejects_batches_non_daily_recurrence_non_monetary_and_unknown_fields_at_every_level() {
    // Empty and multi-element batches denied.
    let mut empty_campaigns = valid_budget_args(json!(25.5));
    empty_campaigns["body"]["campaigns"] = json!([]);
    assert_eq!(
        parse_guarded_args("update_campaign_budget", &empty_campaigns, ACCOUNT_ID),
        Err(ArgsError::BatchDenied {
            kind: "campaigns",
            count: 0,
        })
    );

    let mut two_campaigns = valid_budget_args(json!(25.5));
    let first = two_campaigns["body"]["campaigns"][0].clone();
    two_campaigns["body"]["campaigns"]
        .as_array_mut()
        .unwrap()
        .push(first);
    assert_eq!(
        parse_guarded_args("update_campaign_budget", &two_campaigns, ACCOUNT_ID),
        Err(ArgsError::BatchDenied {
            kind: "campaigns",
            count: 2,
        })
    );

    let mut two_budgets = valid_budget_args(json!(25.5));
    let first_b = two_budgets["body"]["campaigns"][0]["budgets"][0].clone();
    two_budgets["body"]["campaigns"][0]["budgets"]
        .as_array_mut()
        .unwrap()
        .push(first_b);
    assert_eq!(
        parse_guarded_args("update_campaign_budget", &two_budgets, ACCOUNT_ID),
        Err(ArgsError::BatchDenied {
            kind: "budgets",
            count: 2,
        })
    );

    let mut two_targets = valid_bid_args(json!(0.75));
    let first_t = two_targets["body"]["targets"][0].clone();
    two_targets["body"]["targets"]
        .as_array_mut()
        .unwrap()
        .push(first_t);
    assert_eq!(
        parse_guarded_args("update_target_bid", &two_targets, ACCOUNT_ID),
        Err(ArgsError::BatchDenied {
            kind: "targets",
            count: 2,
        })
    );

    let mut two_deletes = valid_delete_args();
    two_deletes["body"]["campaignIds"] = json!(["camp-1", "camp-2"]);
    assert_eq!(
        parse_guarded_args("delete_campaign", &two_deletes, ACCOUNT_ID),
        Err(ArgsError::BatchDenied {
            kind: "campaignIds",
            count: 2,
        })
    );

    // Non-DAILY recurrence and non-MONETARY budgetType denied.
    for period in ["LIFETIME", "MONTHLY", "daily", ""] {
        let mut args = valid_budget_args(json!(25.5));
        args["body"]["campaigns"][0]["budgets"][0]["recurrenceTimePeriod"] = json!(period);
        assert!(matches!(
            parse_guarded_args("update_campaign_budget", &args, ACCOUNT_ID),
            Err(ArgsError::DisallowedField(_))
        ));
    }

    for btype in ["PERCENTAGE", "monetary", ""] {
        let mut args = valid_budget_args(json!(25.5));
        args["body"]["campaigns"][0]["budgets"][0]["budgetType"] = json!(btype);
        assert!(matches!(
            parse_guarded_args("update_campaign_budget", &args, ACCOUNT_ID),
            Err(ArgsError::DisallowedField(_))
        ));
    }

    // Unknown field at every nesting level of budget update.
    let budget_paths: &[&[&str]] = &[
        &[],
        &["body"],
        &["body", "campaigns", "0"],
        &["body", "campaigns", "0", "budgets", "0"],
        &["body", "campaigns", "0", "budgets", "0", "budgetValue"],
        &[
            "body",
            "campaigns",
            "0",
            "budgets",
            "0",
            "budgetValue",
            "monetaryBudgetValue",
        ],
        &[
            "body",
            "campaigns",
            "0",
            "budgets",
            "0",
            "budgetValue",
            "monetaryBudgetValue",
            "monetaryBudget",
        ],
    ];
    for path in budget_paths {
        let mut args = valid_budget_args(json!(25.5));
        let mut cursor = &mut args;
        for seg in *path {
            if let Ok(idx) = seg.parse::<usize>() {
                cursor = &mut cursor[idx];
            } else {
                cursor = &mut cursor[*seg];
            }
        }
        cursor
            .as_object_mut()
            .unwrap()
            .insert("unexpectedField".to_owned(), json!(1));
        assert!(
            matches!(
                parse_guarded_args("update_campaign_budget", &args, ACCOUNT_ID),
                Err(ArgsError::InvalidStructure(_))
            ),
            "unknown field at {path:?} must be denied"
        );
    }

    // Unknown field at every nesting level of bid update.
    let bid_paths: &[&[&str]] = &[
        &[],
        &["body"],
        &["body", "targets", "0"],
        &["body", "targets", "0", "bid"],
    ];
    for path in bid_paths {
        let mut args = valid_bid_args(json!(0.75));
        let mut cursor = &mut args;
        for seg in *path {
            if let Ok(idx) = seg.parse::<usize>() {
                cursor = &mut cursor[idx];
            } else {
                cursor = &mut cursor[*seg];
            }
        }
        cursor
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), json!(true));
        assert!(
            matches!(
                parse_guarded_args("update_target_bid", &args, ACCOUNT_ID),
                Err(ArgsError::InvalidStructure(_))
            ),
            "unknown field at {path:?} must be denied"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Exact money & basis-point arithmetic boundaries + proptest
// ---------------------------------------------------------------------------

#[test]
fn money_conversion_enforces_exact_boundaries() {
    assert_eq!(parse_decimal_to_cents("0.01"), Ok(1));
    assert_eq!(parse_decimal_to_cents("25"), Ok(2500));
    assert_eq!(parse_decimal_to_cents("25.5"), Ok(2550));
    assert_eq!(parse_decimal_to_cents("25.50"), Ok(2550));
    assert_eq!(parse_decimal_to_cents("19.99"), Ok(1999));
    assert_eq!(parse_decimal_to_cents("2.5e1"), Ok(2500));
    assert_eq!(parse_decimal_to_cents("2.5e+1"), Ok(2500));
    assert_eq!(parse_decimal_to_cents("250e-1"), Ok(2500));
    assert_eq!(parse_decimal_to_cents("1e-2"), Ok(1));

    // Boundary around 2^53 - 1 cents ($90,071,992,547,409.91).
    assert_eq!(
        decimal_to_cents(Decimal::new(MAX_SAFE_MONEY_CENTS - 1, 2)),
        Ok(MAX_SAFE_MONEY_CENTS - 1)
    );
    assert_eq!(
        decimal_to_cents(Decimal::new(MAX_SAFE_MONEY_CENTS, 2)),
        Ok(MAX_SAFE_MONEY_CENTS)
    );
    assert!(matches!(
        decimal_to_cents(Decimal::new(MAX_SAFE_MONEY_CENTS + 1, 2)),
        Err(ArgsError::InvalidMoney(_))
    ));
    assert_eq!(
        parse_decimal_to_cents("90071992547409.91"),
        Ok(MAX_SAFE_MONEY_CENTS)
    );
    assert!(matches!(
        parse_decimal_to_cents("90071992547409.92"),
        Err(ArgsError::InvalidMoney(_))
    ));

    // Reject zero, negatives, >2 decimals, huge values, and malformed syntax.
    for bad in [
        "0",
        "0.0",
        "0.00",
        "-0.01",
        "-25",
        "0.001",
        "25.555",
        "19.999",
        "1e-3",
        "1e-100",
        "1e30",
        "1e2147483647",
        "9007199254740992",
        "+25.5",
        " 25.5",
        "25.5 ",
        "1_000",
        "NaN",
        "Infinity",
        "",
        ".5",
        "5.",
    ] {
        assert!(
            matches!(parse_decimal_to_cents(bad), Err(ArgsError::InvalidMoney(_))),
            "expected '{bad}' to be rejected"
        );
    }

    // JSON type safety: strings, bools, nulls, zero, negative, >2 decimals, >2^53 denied.
    for bad_json in [
        json!("25.5"),
        json!(true),
        json!(null),
        json!(0),
        json!(0.0),
        json!(-1),
        json!(-0.01),
        json!(0.001),
        json!(25.555),
        json!(9_007_199_254_740_992_u64),
        json!(90_071_992_547_410_u64),
    ] {
        assert!(
            matches!(
                json_number_to_cents(&bad_json),
                Err(ArgsError::InvalidMoney(_))
            ),
            "expected JSON value {bad_json} to be rejected"
        );
    }
    assert_eq!(json_number_to_cents(&json!(0.75)), Ok(75));
    assert_eq!(json_number_to_cents(&json!(25.5)), Ok(2550));
    assert_eq!(json_number_to_cents(&json!(100)), Ok(10_000));
}

#[test]
fn basis_points_round_away_from_zero_and_reject_zero_or_overflow() {
    // Positive increases: 20.009% must NOT round down to 2000 ("20%").
    assert_eq!(compute_delta_bps(100_000, 100_000), Ok(0));
    assert_eq!(compute_delta_bps(100_000, 120_000), Ok(2_000));
    assert_eq!(compute_delta_bps(100_000, 120_001), Ok(2_001));
    assert_eq!(compute_delta_bps(100_000, 120_009), Ok(2_001));
    assert_eq!(compute_delta_bps(100_000, 119_999), Ok(2_000));
    assert_eq!(compute_delta_bps(3, 4), Ok(3_334));

    // Negative decreases: -30.001% must NOT round toward zero to -3000 ("-30%").
    assert_eq!(compute_delta_bps(100_000, 70_000), Ok(-3_000));
    assert_eq!(compute_delta_bps(100_000, 69_999), Ok(-3_001));
    assert_eq!(compute_delta_bps(100_000, 70_001), Ok(-3_000));
    assert_eq!(compute_abs_delta_bps(100_000, 85_000), Ok((-1_500, 1_500)));
    assert_eq!(compute_abs_delta_bps(100_000, 84_999), Ok((-1_501, 1_501)));
    assert_eq!(compute_abs_delta_bps(100_000, 115_000), Ok((1_500, 1_500)));
    assert_eq!(compute_abs_delta_bps(100_000, 115_001), Ok((1_501, 1_501)));

    // Zero or negative current/new is strictly denied (never .max(1)).
    for (cur, new) in [
        (0, 100),
        (-100, 100),
        (100, 0),
        (100, -100),
        (MAX_SAFE_MONEY_CENTS + 1, 100),
        (100, MAX_SAFE_MONEY_CENTS + 1),
        // Extreme jump overflowing i64 basis points (9e19 > i64::MAX).
        (1, MAX_SAFE_MONEY_CENTS),
    ] {
        assert!(
            matches!(compute_delta_bps(cur, new), Err(ArgsError::InvalidDelta(_))),
            "expected ({cur}, {new}) to fail"
        );
    }

    assert_eq!(project_rolling_24h_increase_bps(500, 1_000), Ok(1_500));
    assert_eq!(project_rolling_24h_increase_bps(500, 0), Ok(500));
    assert_eq!(project_rolling_24h_increase_bps(500, -1_000), Ok(500));
    assert!(matches!(
        project_rolling_24h_increase_bps(-1, 100),
        Err(ArgsError::InvalidDelta(_))
    ));
    assert!(matches!(
        project_rolling_24h_increase_bps(i64::MAX, 1),
        Err(ArgsError::InvalidDelta(_))
    ));
}

proptest! {
    #[test]
    fn prop_decimal_to_cents_exact_roundtrip(cents in 1_i64..=MAX_SAFE_MONEY_CENTS) {
        let dec = Decimal::new(cents, 2);
        prop_assert_eq!(decimal_to_cents(dec), Ok(cents));

        let formatted = format!("{}.{:02}", cents / 100, cents % 100);
        prop_assert_eq!(parse_decimal_to_cents(&formatted), Ok(cents));
    }

    #[test]
    fn prop_sub_cent_precision_always_denied(
        dollars in 0_u64..1_000_000_000_u64,
        cents in 0_u8..100_u8,
        sub in 1_u8..10_u8,
    ) {
        let raw = format!("{dollars}.{cents:02}{sub}");
        prop_assert!(matches!(
            parse_decimal_to_cents(&raw),
            Err(ArgsError::InvalidMoney(_))
        ));
    }

    #[test]
    fn prop_non_positive_and_above_jcs_ceiling_denied(
        non_pos in i64::MIN..=0_i64,
        excess in 1_i64..=1_000_000_000_i64,
    ) {
        prop_assert!(decimal_to_cents(Decimal::new(non_pos, 2)).is_err());
        prop_assert!(decimal_to_cents(Decimal::new(MAX_SAFE_MONEY_CENTS + excess, 2)).is_err());
    }

    #[test]
    fn prop_delta_bps_rounds_away_from_zero_monotone_and_scale_invariant(
        current in 1_i64..=10_000_000_000_i64,
        new_a in 1_i64..=10_000_000_000_i64,
        new_b in 1_i64..=10_000_000_000_i64,
        scale in 1_i64..=1_000_i64,
    ) {
        let bps = compute_delta_bps(current, new_a).expect("valid range fits i64");
        let c = i128::from(current);
        let n = i128::from(new_a);

        if n == c {
            prop_assert_eq!(bps, 0);
        } else if n > c {
            prop_assert!(bps > 0);
            let b = i128::from(bps);
            // Exact definition of ceil((n - c) * 10_000 / c).
            prop_assert!((b - 1) * c < (n - c) * 10_000);
            prop_assert!((n - c) * 10_000 <= b * c);
        } else {
            prop_assert!(bps < 0);
            let a = i128::from(-bps);
            // Exact definition of -ceil((c - n) * 10_000 / c).
            prop_assert!((a - 1) * c < (c - n) * 10_000);
            prop_assert!((c - n) * 10_000 <= a * c);
        }

        // Monotonicity in new amount.
        let (lo, hi) = if new_a <= new_b { (new_a, new_b) } else { (new_b, new_a) };
        let bps_lo = compute_delta_bps(current, lo).unwrap();
        let bps_hi = compute_delta_bps(current, hi).unwrap();
        prop_assert!(bps_lo <= bps_hi);

        // Scale invariance: bps(k * c, k * n) == bps(c, n).
        let scaled = compute_delta_bps(current * scale, new_a * scale).unwrap();
        prop_assert_eq!(scaled, bps);
    }
}

// ---------------------------------------------------------------------------
// 3. Policy loader, @id enforcement, strict validation, and bundle hashing
// ---------------------------------------------------------------------------

#[test]
fn embedded_bundle_hashes_and_validation_rules() {
    let bundle = AdsPolicyBundle::load_embedded().expect("embedded bundle loads");
    assert_eq!(
        bundle.policy_bundle_sha256(),
        compute_policy_bundle_sha256(EMBEDDED_AUTO_POLICY_SRC, EMBEDDED_STAGE_POLICY_SRC)
    );
    assert_eq!(
        bundle.schema_sha256(),
        sha256_hex(EMBEDDED_SCHEMA_SRC.as_bytes())
    );
    assert_eq!(bundle.auto().annotation_ids().len(), 8);
    assert_eq!(bundle.stage().annotation_ids().len(), 8);

    // Missing @id annotation rejected.
    let no_id = r#"forbid (principal, action == Action::"postdelete_campaign", resource);"#;
    assert!(matches!(
        ValidatedPolicySet::parse_and_validate(no_id, bundle.schema()),
        Err(PolicyError::PolicyId(_))
    ));

    // Empty / whitespace @id rejected.
    let blank_id =
        r#"@id("  ") forbid (principal, action == Action::"postdelete_campaign", resource);"#;
    assert!(matches!(
        ValidatedPolicySet::parse_and_validate(blank_id, bundle.schema()),
        Err(PolicyError::PolicyId(_))
    ));

    // Duplicate @id rejected.
    let dup_id = r#"
        @id("same-id")
        forbid (principal, action == Action::"postdelete_campaign", resource);
        @id("same-id")
        forbid (principal, action in Action::"AdsWrite", resource) when { context.global_freeze == true };
    "#;
    assert!(matches!(
        ValidatedPolicySet::parse_and_validate(dup_id, bundle.schema()),
        Err(PolicyError::PolicyId(_))
    ));

    // Policy templates rejected.
    let template = r#"
        @id("tmpl")
        permit (principal == ?principal, action == Action::"postdelete_campaign", resource);
    "#;
    assert!(matches!(
        ValidatedPolicySet::parse_and_validate(template, bundle.schema()),
        Err(PolicyError::PolicyParse(_))
    ));

    // Schema-invalid attribute rejected by strict validation.
    let bad_attr = r#"
        @id("bad-attr")
        forbid (principal, action == Action::"postupdate_campaign_budget", resource)
        when { context.does_not_exist == true };
    "#;
    assert!(matches!(
        ValidatedPolicySet::parse_and_validate(bad_attr, bundle.schema()),
        Err(PolicyError::Validation(_))
    ));

    // Immutable tier replacement updates bundle hash without mutating original.
    let orig_hash = bundle.policy_bundle_sha256().to_owned();
    let stricter_auto = EMBEDDED_AUTO_POLICY_SRC.replace("<= 2000", "<= 1500");
    let validated =
        ValidatedPolicySet::parse_and_validate(&stricter_auto, bundle.schema()).unwrap();
    let updated = bundle.with_replaced_tier(PolicyTier::Auto, validated);
    assert_eq!(bundle.policy_bundle_sha256(), orig_hash);
    assert_ne!(updated.policy_bundle_sha256(), orig_hash);
    assert_eq!(
        updated.policy_bundle_sha256(),
        compute_policy_bundle_sha256(&stricter_auto, EMBEDDED_STAGE_POLICY_SRC)
    );
}

// ---------------------------------------------------------------------------
// 4. Exhaustive boundary tests on every policy limit (just under, at, just over)
// ---------------------------------------------------------------------------

#[test]
fn budget_policy_boundaries_under_at_over() {
    let bundle = AdsPolicyBundle::load_embedded().unwrap();
    let principal = sample_principal();
    let authorizer = Authorizer::new();

    // Baseline auto allow returns mapped @id (never policy4).
    let base = base_budget_preflight();
    let out = bundle
        .evaluate(&principal, &AdsPreflight::Budget(base.clone()))
        .unwrap();
    assert_eq!(
        out,
        GuardOutcome::AutoAllow {
            matched_ids: vec!["permit-safe-budget-update".to_owned()],
        }
    );

    // 1. min_daily_budget_cents (100): 99 -> HardDeny, 100 -> AutoAllow, 101 -> AutoAllow.
    for (new_val, expected_auto) in [(99, false), (100, true), (101, true)] {
        let mut p = base.clone();
        p.current_budget_cents = 100;
        p.new_budget_cents = new_val;
        p.effective_new_budget_cents = new_val;
        p.delta_bps = compute_delta_bps(100, new_val).unwrap();
        p.rolling_24h_increase_bps = p.delta_bps.max(0);
        let outcome = bundle
            .evaluate(&principal, &AdsPreflight::Budget(p))
            .unwrap();
        if expected_auto {
            assert_eq!(
                outcome,
                GuardOutcome::AutoAllow {
                    matched_ids: vec!["permit-safe-budget-update".to_owned()],
                },
                "new_budget_cents={new_val}"
            );
        } else {
            assert!(
                matches!(outcome, GuardOutcome::HardDeny { .. }),
                "new_budget_cents={new_val} must deny, got {outcome:?}"
            );
        }
    }

    // 2. max_daily_budget_cents (50_000): 49_999 -> AutoAllow, 50_000 -> AutoAllow, 50_001 -> HardDeny.
    for (new_val, expected_auto) in [(49_999, true), (50_000, true), (50_001, false)] {
        let mut p = base.clone();
        p.current_budget_cents = 49_000;
        p.new_budget_cents = new_val;
        p.effective_new_budget_cents = new_val;
        p.delta_bps = compute_delta_bps(49_000, new_val).unwrap();
        p.rolling_24h_increase_bps = p.delta_bps.max(0);
        let outcome = bundle
            .evaluate(&principal, &AdsPreflight::Budget(p))
            .unwrap();
        if expected_auto {
            assert!(matches!(outcome, GuardOutcome::AutoAllow { .. }));
        } else {
            assert!(matches!(outcome, GuardOutcome::HardDeny { .. }));
        }
    }

    // 3. Auto upper delta_bps (2000): 1999 -> AutoAllow, 2000 -> AutoAllow, 2001 -> StageRequired.
    for (delta, expect_stage) in [(1_999, false), (2_000, false), (2_001, true)] {
        let mut p = base.clone();
        p.delta_bps = delta;
        p.rolling_24h_increase_bps = delta.min(2_500);
        let outcome = bundle
            .evaluate(&principal, &AdsPreflight::Budget(p))
            .unwrap();
        if expect_stage {
            assert_eq!(
                outcome,
                GuardOutcome::StageRequired {
                    matched_ids: vec!["stage-permit-elevated-budget-update".to_owned()],
                }
            );
        } else {
            assert_eq!(
                outcome,
                GuardOutcome::AutoAllow {
                    matched_ids: vec!["permit-safe-budget-update".to_owned()],
                }
            );
        }
    }

    // Real +20.009% increase (100_000 -> 120_009) rounds to 2001 bps and MUST stage, not auto-allow.
    {
        let mut p = base.clone();
        p.max_daily_budget_cents = 500_000;
        p.current_budget_cents = 100_000;
        p.new_budget_cents = 120_009;
        p.effective_new_budget_cents = 120_009;
        p.delta_bps = compute_delta_bps(100_000, 120_009).unwrap();
        assert_eq!(p.delta_bps, 2_001);
        p.rolling_24h_increase_bps = p.delta_bps;
        assert!(matches!(
            bundle
                .evaluate(&principal, &AdsPreflight::Budget(p))
                .unwrap(),
            GuardOutcome::StageRequired { .. }
        ));
    }

    // 4. Auto lower delta_bps (-3000): -3001 -> StageRequired, -3000 -> AutoAllow, -2999 -> AutoAllow.
    for (delta, expect_stage) in [(-3_001, true), (-3_000, false), (-2_999, false)] {
        let mut p = base.clone();
        p.new_budget_cents = 7_000;
        p.effective_new_budget_cents = 7_000;
        p.delta_bps = delta;
        p.rolling_24h_increase_bps = 0;
        let outcome = bundle
            .evaluate(&principal, &AdsPreflight::Budget(p))
            .unwrap();
        if expect_stage {
            assert!(matches!(outcome, GuardOutcome::StageRequired { .. }));
        } else {
            assert!(matches!(outcome, GuardOutcome::AutoAllow { .. }));
        }
    }

    // 5. Stage upper delta_bps (10_000): 9999 -> StageRequired, 10_000 -> StageRequired, 10_001 -> HardDeny.
    for (delta, expect_deny) in [(9_999, false), (10_000, false), (10_001, true)] {
        let mut p = base.clone();
        p.delta_bps = delta;
        p.rolling_24h_increase_bps = delta;
        let outcome = bundle
            .evaluate(&principal, &AdsPreflight::Budget(p))
            .unwrap();
        if expect_deny {
            assert!(matches!(outcome, GuardOutcome::HardDeny { .. }));
        } else {
            assert_eq!(
                outcome,
                GuardOutcome::StageRequired {
                    matched_ids: vec!["stage-permit-elevated-budget-update".to_owned()],
                }
            );
        }
    }

    // 6. Auto rolling_24h_increase_bps (2500): 2499 -> AutoAllow, 2500 -> AutoAllow, 2501 -> StageRequired.
    for (rolling, expect_stage) in [(2_499, false), (2_500, false), (2_501, true)] {
        let mut p = base.clone();
        p.delta_bps = 1_000;
        p.rolling_24h_increase_bps = rolling;
        let outcome = bundle
            .evaluate(&principal, &AdsPreflight::Budget(p))
            .unwrap();
        if expect_stage {
            assert!(matches!(outcome, GuardOutcome::StageRequired { .. }));
        } else {
            assert!(matches!(outcome, GuardOutcome::AutoAllow { .. }));
        }
    }

    // 7. Low-stock forbid (min_asin_days_of_supply < 14 on budget increase):
    //    13 -> HardDeny (both auto and stage!), 14 -> Allow, 15 -> Allow.
    for (days, expect_deny) in [(0, true), (13, true), (14, false), (15, false)] {
        let mut p = base.clone();
        p.min_asin_days_of_supply = days;
        let preflight = AdsPreflight::Budget(p.clone());
        let outcome = bundle.evaluate(&principal, &preflight).unwrap();
        if expect_deny {
            assert_eq!(
                outcome,
                GuardOutcome::HardDeny {
                    reason_ids: vec!["forbid-budget-increase-low-stock".to_owned()],
                }
            );
        } else {
            assert!(matches!(outcome, GuardOutcome::AutoAllow { .. }));
        }

        // Verify stage.cedar directly ALSO mirrors the low-stock hard forbid!
        let mut elevated = p;
        elevated.delta_bps = 5_000;
        elevated.rolling_24h_increase_bps = 5_000;
        let (req, entities) = bundle
            .build_request_and_entities(&principal, &AdsPreflight::Budget(elevated))
            .unwrap();
        let stage_res = evaluate_single_tier(&authorizer, bundle.stage(), &req, &entities);
        if expect_deny {
            assert_eq!(
                stage_res,
                Err(vec!["stage-forbid-budget-increase-low-stock".to_owned()])
            );
        } else {
            assert_eq!(
                stage_res,
                Ok(vec!["stage-permit-elevated-budget-update".to_owned()])
            );
        }
    }

    // Low stock & lost buy box do NOT block budget decreases or unchanged budgets.
    for (new_val, delta) in [(10_000, 0), (9_000, -1_000)] {
        let mut p = base.clone();
        p.new_budget_cents = new_val;
        p.effective_new_budget_cents = new_val;
        p.delta_bps = delta;
        p.rolling_24h_increase_bps = 0;
        p.min_asin_days_of_supply = 0;
        p.has_buy_box = false;
        assert!(matches!(
            bundle
                .evaluate(&principal, &AdsPreflight::Budget(p))
                .unwrap(),
            GuardOutcome::AutoAllow { .. }
        ));
    }

    // 8. Lost buy box on budget increase: HardDeny in BOTH auto and stage tiers!
    {
        let mut p = base.clone();
        p.has_buy_box = false;
        assert_eq!(
            bundle
                .evaluate(&principal, &AdsPreflight::Budget(p.clone()))
                .unwrap(),
            GuardOutcome::HardDeny {
                reason_ids: vec!["forbid-budget-increase-low-stock".to_owned()],
            }
        );

        let (req, entities) = bundle
            .build_request_and_entities(&principal, &AdsPreflight::Budget(p))
            .unwrap();
        assert_eq!(
            evaluate_single_tier(&authorizer, bundle.stage(), &req, &entities),
            Err(vec!["stage-forbid-budget-increase-low-stock".to_owned()])
        );
    }

    // 9. Unlisted portfolio denied by both tiers.
    {
        let mut p = base.clone();
        p.portfolio_allowed = false;
        assert!(matches!(
            bundle
                .evaluate(&principal, &AdsPreflight::Budget(p))
                .unwrap(),
            GuardOutcome::HardDeny { .. }
        ));
    }
}

#[test]
fn bid_policy_boundaries_under_at_over() {
    let bundle = AdsPolicyBundle::load_embedded().unwrap();
    let principal = sample_principal();
    let base = base_bid_preflight();

    assert_eq!(
        bundle
            .evaluate(&principal, &AdsPreflight::Bid(base.clone()))
            .unwrap(),
        GuardOutcome::AutoAllow {
            matched_ids: vec!["permit-safe-bid-update".to_owned()],
        }
    );

    // 1. new_bid_cents floor (10): 9 -> HardDeny, 10 -> AutoAllow, 11 -> AutoAllow.
    for (new_bid, expect_deny) in [(9, true), (10, false), (11, false)] {
        let mut p = base.clone();
        p.current_bid_cents = 10;
        p.new_bid_cents = new_bid;
        p.highest_possible_bid_cents = new_bid;
        let (d, ad) = compute_abs_delta_bps(10, new_bid).unwrap();
        p.delta_bps = d;
        p.abs_delta_bps = ad;
        let outcome = bundle.evaluate(&principal, &AdsPreflight::Bid(p)).unwrap();
        if expect_deny {
            assert!(matches!(outcome, GuardOutcome::HardDeny { .. }));
        } else {
            assert!(matches!(outcome, GuardOutcome::AutoAllow { .. }));
        }
    }

    // 2. max_cpc_cents ceiling (300): 299 -> AutoAllow, 300 -> AutoAllow, 301 -> HardDeny.
    for (new_bid, expect_deny) in [(299, false), (300, false), (301, true)] {
        let mut p = base.clone();
        p.current_bid_cents = 290;
        p.new_bid_cents = new_bid;
        p.highest_possible_bid_cents = new_bid;
        let (d, ad) = compute_abs_delta_bps(290, new_bid).unwrap();
        p.delta_bps = d;
        p.abs_delta_bps = ad;
        let outcome = bundle.evaluate(&principal, &AdsPreflight::Bid(p)).unwrap();
        if expect_deny {
            assert!(matches!(outcome, GuardOutcome::HardDeny { .. }));
        } else {
            assert!(matches!(outcome, GuardOutcome::AutoAllow { .. }));
        }
    }

    // 3. abs_delta_bps (1500): 1499 -> AutoAllow, 1500 -> AutoAllow, 1501 -> StageRequired.
    for (abs_delta, expect_stage) in [(1_499, false), (1_500, false), (1_501, true)] {
        let mut p = base.clone();
        p.abs_delta_bps = abs_delta;
        let outcome = bundle.evaluate(&principal, &AdsPreflight::Bid(p)).unwrap();
        if expect_stage {
            assert_eq!(
                outcome,
                GuardOutcome::StageRequired {
                    matched_ids: vec!["stage-permit-elevated-bid-update".to_owned()],
                }
            );
        } else {
            assert_eq!(
                outcome,
                GuardOutcome::AutoAllow {
                    matched_ids: vec!["permit-safe-bid-update".to_owned()],
                }
            );
        }
    }

    // 4. target_updates_24h (== 0): 0 -> AutoAllow, 1 -> StageRequired, 2 -> StageRequired.
    for (updates, expect_stage) in [(0, false), (1, true), (2, true)] {
        let mut p = base.clone();
        p.target_updates_24h = updates;
        let outcome = bundle.evaluate(&principal, &AdsPreflight::Bid(p)).unwrap();
        if expect_stage {
            assert!(matches!(outcome, GuardOutcome::StageRequired { .. }));
        } else {
            assert!(matches!(outcome, GuardOutcome::AutoAllow { .. }));
        }
    }

    // 5. lookback_14d_clicks (>= 15): 14 -> StageRequired, 15 -> AutoAllow, 16 -> AutoAllow.
    for (clicks, expect_stage) in [(14, true), (15, false), (16, false)] {
        let mut p = base.clone();
        p.lookback_14d_clicks = clicks;
        let outcome = bundle.evaluate(&principal, &AdsPreflight::Bid(p)).unwrap();
        if expect_stage {
            assert!(matches!(outcome, GuardOutcome::StageRequired { .. }));
        } else {
            assert!(matches!(outcome, GuardOutcome::AutoAllow { .. }));
        }
    }
}

#[test]
fn cross_cutting_hard_forbids_apply_to_all_actions_and_both_tiers() {
    let bundle = AdsPolicyBundle::load_embedded().unwrap();
    let principal = sample_principal();
    let authorizer = Authorizer::new();

    // 1. global_freeze == true hard-denies budget, bid, and delete via Action::"AdsWrite".
    for preflight in [
        {
            let mut p = base_budget_preflight();
            p.global_freeze = true;
            AdsPreflight::Budget(p)
        },
        {
            let mut p = base_bid_preflight();
            p.global_freeze = true;
            AdsPreflight::Bid(p)
        },
        {
            let mut p = base_delete_preflight();
            p.global_freeze = true;
            AdsPreflight::DeleteCampaign(p)
        },
    ] {
        let outcome = bundle.evaluate(&principal, &preflight).unwrap();
        match &outcome {
            GuardOutcome::HardDeny { reason_ids } => {
                assert_no_raw_cedar_policy_ids(reason_ids);
                assert!(
                    reason_ids.iter().any(|id| id == "global-freeze-all-writes"),
                    "expected global-freeze-all-writes, got {reason_ids:?}"
                );
            }
            other => panic!("expected HardDeny when frozen, got {other:?}"),
        }

        let (req, entities) = bundle
            .build_request_and_entities(&principal, &preflight)
            .unwrap();
        let stage_err = evaluate_single_tier(&authorizer, bundle.stage(), &req, &entities)
            .expect_err("stage tier must also forbid when frozen");
        assert!(stage_err.iter().any(|id| id == "stage-global-freeze"));
    }

    // 2. Wrong header_profile_id hard-denies all three actions in both tiers.
    for preflight in [
        {
            let mut p = base_budget_preflight();
            p.header_profile_id = "other-profile".to_owned();
            AdsPreflight::Budget(p)
        },
        {
            let mut p = base_bid_preflight();
            p.header_profile_id = "other-profile".to_owned();
            AdsPreflight::Bid(p)
        },
        {
            let mut p = base_delete_preflight();
            p.header_profile_id = "other-profile".to_owned();
            AdsPreflight::DeleteCampaign(p)
        },
    ] {
        match bundle.evaluate(&principal, &preflight).unwrap() {
            GuardOutcome::HardDeny { reason_ids } => {
                assert_no_raw_cedar_policy_ids(&reason_ids);
                assert!(
                    reason_ids
                        .iter()
                        .any(|id| id == "enforce-pinned-client-profile")
                );
            }
            other => panic!("expected HardDeny on header profile mismatch, got {other:?}"),
        }
    }

    // 3. Wrong resource.profile_id hard-denies all three actions in both tiers.
    for preflight in [
        {
            let mut p = base_budget_preflight();
            p.campaign_profile_id = "other-profile".to_owned();
            AdsPreflight::Budget(p)
        },
        {
            let mut p = base_bid_preflight();
            p.target_profile_id = "other-profile".to_owned();
            AdsPreflight::Bid(p)
        },
        {
            let mut p = base_delete_preflight();
            p.campaign_profile_id = "other-profile".to_owned();
            AdsPreflight::DeleteCampaign(p)
        },
    ] {
        match bundle.evaluate(&principal, &preflight).unwrap() {
            GuardOutcome::HardDeny { reason_ids } => {
                assert_no_raw_cedar_policy_ids(&reason_ids);
                assert!(
                    reason_ids
                        .iter()
                        .any(|id| id == "enforce-pinned-client-profile")
                );
            }
            other => panic!("expected HardDeny on resource profile mismatch, got {other:?}"),
        }
    }

    // 4. Campaign deletes are unconditionally forbidden in both auto and stage tiers.
    let del = AdsPreflight::DeleteCampaign(base_delete_preflight());
    assert_eq!(
        bundle.evaluate(&principal, &del).unwrap(),
        GuardOutcome::HardDeny {
            reason_ids: vec!["forbid-campaign-deletes".to_owned()],
        }
    );
    let (req, entities) = bundle.build_request_and_entities(&principal, &del).unwrap();
    assert_eq!(
        evaluate_single_tier(&authorizer, bundle.stage(), &req, &entities),
        Err(vec!["stage-forbid-campaign-deletes".to_owned()])
    );

    // 5. Wrong AgentGroup is denied by default in both tiers.
    let mut outsider = sample_principal();
    outsider.agent_group = "reporting_viewer".to_owned();
    assert_eq!(
        bundle
            .evaluate(&outsider, &AdsPreflight::Budget(base_budget_preflight()))
            .unwrap(),
        GuardOutcome::HardDeny { reason_ids: vec![] }
    );
    assert_eq!(
        bundle
            .evaluate(&outsider, &AdsPreflight::Bid(base_bid_preflight()))
            .unwrap(),
        GuardOutcome::HardDeny { reason_ids: vec![] }
    );
}

// ---------------------------------------------------------------------------
// 5. Erroring `forbid` policy in EITHER tier MUST result in HardDeny
// ---------------------------------------------------------------------------

#[test]
fn erroring_forbid_in_auto_tier_is_hard_denied_even_though_cedar_skips_it() {
    let auto_with_overflowing_forbid = r#"
        @id("overflowing-auto-forbid")
        forbid (principal, action == Action::"postupdate_campaign_budget", resource)
        when { context.new_budget_cents + 1 > 0 };

        @id("always-permit-budget")
        permit (
            principal in AgentGroup::"ppc_optimizer",
            action == Action::"postupdate_campaign_budget",
            resource
        );
    "#;
    let bundle =
        AdsPolicyBundle::from_sources(auto_with_overflowing_forbid, EMBEDDED_STAGE_POLICY_SRC)
            .expect("policy parses and strict-validates");

    let principal = sample_principal();
    let mut p = base_budget_preflight();
    p.new_budget_cents = i64::MAX; // triggers Long overflow in `context.new_budget_cents + 1`!
    let preflight = AdsPreflight::Budget(p);
    let (req, entities) = bundle
        .build_request_and_entities(&principal, &preflight)
        .unwrap();

    // First prove that raw Cedar Authorizer skips the erroring forbid and returns Allow!
    let raw_resp = Authorizer::new().is_authorized(&req, bundle.auto().policy_set(), &entities);
    assert_eq!(raw_resp.decision(), Decision::Allow);
    assert!(
        raw_resp.diagnostics().errors().next().is_some(),
        "expected raw Cedar evaluation error from integer overflow"
    );

    // Our two-tier evaluator MUST turn any diagnostics().errors() into HardDeny!
    let outcome = bundle.evaluate(&principal, &preflight).unwrap();
    assert_eq!(
        outcome,
        GuardOutcome::HardDeny {
            reason_ids: vec!["cedar-eval-error:overflowing-auto-forbid".to_owned()],
        }
    );
}

#[test]
fn erroring_forbid_in_stage_tier_is_hard_denied_even_though_cedar_skips_it() {
    // Auto tier denies by default (no permit, no forbid) so evaluation reaches stage tier.
    let auto_default_deny = r#"
        @id("auto-forbid-deletes-only")
        forbid (principal, action == Action::"postdelete_campaign", resource);
    "#;
    let stage_with_overflowing_forbid = r#"
        @id("overflowing-stage-forbid")
        forbid (principal, action == Action::"postupdate_campaign_budget", resource)
        when { context.new_budget_cents + 1 > 0 };

        @id("always-stage-budget")
        permit (
            principal in AgentGroup::"ppc_optimizer",
            action == Action::"postupdate_campaign_budget",
            resource
        );
    "#;
    let bundle = AdsPolicyBundle::from_sources(auto_default_deny, stage_with_overflowing_forbid)
        .expect("policy parses and strict-validates");

    let principal = sample_principal();
    let mut p = base_budget_preflight();
    p.new_budget_cents = i64::MAX;
    let preflight = AdsPreflight::Budget(p);
    let (req, entities) = bundle
        .build_request_and_entities(&principal, &preflight)
        .unwrap();

    // Confirm raw Cedar skips the stage forbid and returns Allow!
    let raw_resp = Authorizer::new().is_authorized(&req, bundle.stage().policy_set(), &entities);
    assert_eq!(raw_resp.decision(), Decision::Allow);
    assert!(raw_resp.diagnostics().errors().next().is_some());

    // Our evaluator MUST hard-deny and NEVER return StageRequired!
    let outcome = bundle.evaluate(&principal, &preflight).unwrap();
    assert_eq!(
        outcome,
        GuardOutcome::HardDeny {
            reason_ids: vec!["cedar-eval-error:overflowing-stage-forbid".to_owned()],
        }
    );
}

// ---------------------------------------------------------------------------
// 6. Preflight hydration + end-to-end parse -> hydrate -> evaluate
// ---------------------------------------------------------------------------

struct FakeState {
    freeze: Result<bool, String>,
    rolling_24h_bps: Result<i64, String>,
    target_updates_24h: Result<i64, String>,
    account_budget_increase_24h_cents: Result<i64, String>,
    account_bid_increases_24h: Result<i64, String>,
}

impl Default for FakeState {
    fn default() -> Self {
        Self {
            freeze: Ok(false),
            rolling_24h_bps: Ok(0),
            target_updates_24h: Ok(0),
            account_budget_increase_24h_cents: Ok(0),
            account_bid_increases_24h: Ok(0),
        }
    }
}

#[async_trait]
impl GuardStateSource for FakeState {
    async fn is_global_freeze(
        &self,
        _agent_id: &str,
        _session_id: Option<&str>,
    ) -> Result<bool, GuardError> {
        self.freeze.clone().map_err(GuardError::State)
    }

    async fn rolling_24h_budget_increase_bps(
        &self,
        _profile_id: &str,
        _campaign_id: &str,
    ) -> Result<i64, GuardError> {
        self.rolling_24h_bps.clone().map_err(GuardError::State)
    }

    async fn target_updates_24h(
        &self,
        _profile_id: &str,
        _target_id: &str,
    ) -> Result<i64, GuardError> {
        self.target_updates_24h.clone().map_err(GuardError::State)
    }

    async fn account_budget_increase_24h_cents(
        &self,
        _profile_id: &str,
        _sealed_handle_id: &str,
    ) -> Result<i64, GuardError> {
        self.account_budget_increase_24h_cents
            .clone()
            .map_err(GuardError::State)
    }

    async fn account_bid_increases_24h(
        &self,
        _profile_id: &str,
        _sealed_handle_id: &str,
    ) -> Result<i64, GuardError> {
        self.account_bid_increases_24h
            .clone()
            .map_err(GuardError::State)
    }
}

struct FakeAdsClient {
    budgets: Mutex<BTreeMap<String, LiveCampaignBudget>>,
    bids: Mutex<BTreeMap<String, LiveTargetBid>>,
}

impl FakeAdsClient {
    fn new() -> Self {
        let mut budgets = BTreeMap::new();
        budgets.insert(
            "camp-1".to_owned(),
            LiveCampaignBudget {
                campaign_id: "camp-1".to_owned(),
                profile_id: PROFILE_ID.to_owned(),
                portfolio_id: Some("port-1".to_owned()),
                current_budget_cents: 10_000,
                current_rule_budget_cents: None,
            },
        );
        let mut bids = BTreeMap::new();
        bids.insert(
            "tgt-1".to_owned(),
            LiveTargetBid {
                target_id: "tgt-1".to_owned(),
                campaign_id: "camp-1".to_owned(),
                ad_group_id: None,
                profile_id: PROFILE_ID.to_owned(),
                current_bid_cents: 100,
                bid_settings: Some(CampaignBidSettings::manual_no_adjustments()),
            },
        );
        Self {
            budgets: Mutex::new(budgets),
            bids: Mutex::new(bids),
        }
    }
}

#[async_trait]
impl AmazonAdsClient for FakeAdsClient {
    async fn get_campaign_budget(
        &self,
        _sealed_handle_id: &str,
        _header_profile_id: &str,
        _advertiser_account_id: &str,
        campaign_id: &str,
    ) -> Result<LiveCampaignBudget, GuardError> {
        self.budgets
            .lock()
            .unwrap()
            .get(campaign_id)
            .cloned()
            .ok_or_else(|| GuardError::Upstream(format!("campaign '{campaign_id}' not found")))
    }

    async fn get_target_bid(
        &self,
        _sealed_handle_id: &str,
        _header_profile_id: &str,
        _advertiser_account_id: &str,
        target_id: &str,
    ) -> Result<LiveTargetBid, GuardError> {
        self.bids
            .lock()
            .unwrap()
            .get(target_id)
            .cloned()
            .ok_or_else(|| GuardError::Upstream(format!("target '{target_id}' not found")))
    }

    async fn invoke_mcp_write(
        &self,
        _sealed_handle_id: &str,
        _header_profile_id: &str,
        _tool_name: &str,
        _args: &Value,
    ) -> Result<UpstreamWriteResult, GuardError> {
        Err(GuardError::Upstream(
            "writes are not invoked during preflight tests".to_owned(),
        ))
    }
}

struct FakeRetail {
    campaign: Result<CampaignRetailState, String>,
    target: Result<TargetRetailState, String>,
}

impl Default for FakeRetail {
    fn default() -> Self {
        Self {
            campaign: Ok(CampaignRetailState {
                min_asin_days_of_supply: 30,
                has_buy_box: true,
            }),
            target: Ok(TargetRetailState {
                lookback_14d_clicks: 40,
            }),
        }
    }
}

#[async_trait]
impl RetailContextSource for FakeRetail {
    async fn get_campaign_retail_state(
        &self,
        _profile_id: &str,
        _campaign_id: &str,
    ) -> Result<CampaignRetailState, GuardError> {
        self.campaign.clone().map_err(GuardError::RetailContext)
    }

    async fn get_target_retail_state(
        &self,
        _profile_id: &str,
        _target_id: &str,
    ) -> Result<TargetRetailState, GuardError> {
        self.target.clone().map_err(GuardError::RetailContext)
    }
}

#[tokio::test]
async fn preflight_and_evaluate_end_to_end_and_fail_closed_cases() {
    let bundle = AdsPolicyBundle::load_embedded().unwrap();
    let principal = sample_principal();
    let limits = sample_limits();
    let state = FakeState::default();
    let client = FakeAdsClient::new();
    let retail = FakeRetail::default();

    // 1. Safe budget increase (+15%): AutoAllow.
    let parsed = parse_guarded_args(
        "campaign_management-update_campaign_budget",
        &valid_budget_args(json!(115.0)),
        ACCOUNT_ID,
    )
    .unwrap();
    let preflight = hydrate_preflight(
        &parsed,
        &principal,
        &limits,
        PROFILE_ID,
        Some("sess-1"),
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    assert_eq!(
        bundle.evaluate(&principal, &preflight).unwrap(),
        GuardOutcome::AutoAllow {
            matched_ids: vec!["permit-safe-budget-update".to_owned()],
        }
    );

    // 2. Elevated budget increase (+50%): StageRequired.
    let parsed_elev = parse_guarded_args(
        "update_campaign_budget",
        &valid_budget_args(json!(150.0)),
        ACCOUNT_ID,
    )
    .unwrap();
    let preflight_elev = hydrate_preflight(
        &parsed_elev,
        &principal,
        &limits,
        PROFILE_ID,
        None,
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    assert_eq!(
        bundle.evaluate(&principal, &preflight_elev).unwrap(),
        GuardOutcome::StageRequired {
            matched_ids: vec!["stage-permit-elevated-budget-update".to_owned()],
        }
    );

    // 3. Safe bid update (+10%): AutoAllow.
    let parsed_bid = parse_guarded_args(
        "campaign_management-update_target_bid",
        &valid_bid_args(json!(1.10)),
        ACCOUNT_ID,
    )
    .unwrap();
    let preflight_bid = hydrate_preflight(
        &parsed_bid,
        &principal,
        &limits,
        PROFILE_ID,
        None,
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    assert_eq!(
        bundle.evaluate(&principal, &preflight_bid).unwrap(),
        GuardOutcome::AutoAllow {
            matched_ids: vec!["permit-safe-bid-update".to_owned()],
        }
    );

    // 4. Delete campaign: always HardDeny.
    let parsed_del = parse_guarded_args(
        "campaign_management-delete_campaign",
        &valid_delete_args(),
        ACCOUNT_ID,
    )
    .unwrap();
    let preflight_del = hydrate_preflight(
        &parsed_del,
        &principal,
        &limits,
        PROFILE_ID,
        None,
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    assert_eq!(
        bundle.evaluate(&principal, &preflight_del).unwrap(),
        GuardOutcome::HardDeny {
            reason_ids: vec!["forbid-campaign-deletes".to_owned()],
        }
    );

    // 5. Fail closed on zero current live budget (never .max(1)!).
    client
        .budgets
        .lock()
        .unwrap()
        .get_mut("camp-1")
        .unwrap()
        .current_budget_cents = 0;
    assert!(matches!(
        hydrate_preflight(
            &parsed, &principal, &limits, PROFILE_ID, None, &state, &client, &retail
        )
        .await,
        Err(GuardError::Args(ArgsError::InvalidDelta(_)))
    ));
    client
        .budgets
        .lock()
        .unwrap()
        .get_mut("camp-1")
        .unwrap()
        .current_budget_cents = 10_000;

    // 6. Fail closed on zero current live bid.
    client
        .bids
        .lock()
        .unwrap()
        .get_mut("tgt-1")
        .unwrap()
        .current_bid_cents = 0;
    assert!(matches!(
        hydrate_preflight(
            &parsed_bid,
            &principal,
            &limits,
            PROFILE_ID,
            None,
            &state,
            &client,
            &retail
        )
        .await,
        Err(GuardError::Args(ArgsError::InvalidDelta(_)))
    ));
    client
        .bids
        .lock()
        .unwrap()
        .get_mut("tgt-1")
        .unwrap()
        .current_bid_cents = 100;

    // 7. Fail closed on missing profile header, missing context, or missing runtime_state row.
    assert!(matches!(
        hydrate_preflight(
            &parsed, &principal, &limits, "", None, &state, &client, &retail
        )
        .await,
        Err(GuardError::Config(_))
    ));

    let missing_retail = FakeRetail {
        campaign: Err("stale retail context".to_owned()),
        target: Err("stale retail context".to_owned()),
    };
    assert!(matches!(
        hydrate_preflight(
            &parsed,
            &principal,
            &limits,
            PROFILE_ID,
            None,
            &state,
            &client,
            &missing_retail
        )
        .await,
        Err(GuardError::RetailContext(_))
    ));

    let broken_state = FakeState {
        freeze: Err("runtime_state row missing".to_owned()),
        ..Default::default()
    };
    assert!(matches!(
        hydrate_preflight(
            &parsed,
            &principal,
            &limits,
            PROFILE_ID,
            None,
            &broken_state,
            &client,
            &retail
        )
        .await,
        Err(GuardError::State(_))
    ));

    // 8. Mismatched campaign_id returned by Amazon fails closed.
    client
        .budgets
        .lock()
        .unwrap()
        .get_mut("camp-1")
        .unwrap()
        .campaign_id = "camp-wrong".to_owned();
    assert!(matches!(
        hydrate_preflight(
            &parsed, &principal, &limits, PROFILE_ID, None, &state, &client, &retail
        )
        .await,
        Err(GuardError::Upstream(_))
    ));
}

// ---------------------------------------------------------------------------
// 7. Item A: Highest possible bid & budget ruleValue cap enforcement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn highest_possible_bid_item_a_20_dollar_case_and_decreases_above_max_cpc() {
    let bundle = AdsPolicyBundle::load_embedded().unwrap();
    let authorizer = Authorizer::new();
    let principal = sample_principal();
    let state = FakeState::default();
    let retail = FakeRetail::default();

    let up_and_down_900 = CampaignBidSettings {
        bid_strategy: BidStrategy::SalesUpAndDown,
        placement_bid_adjustments: vec![PlacementBidAdjustment {
            placement: "TOP_OF_SEARCH".to_owned(),
            percentage: 900,
        }],
        audience_bid_adjustments: Vec::new(),
        creative_bid_adjustments: Vec::new(),
    };
    assert_eq!(
        compute_highest_possible_bid_cents(100, &up_and_down_900).unwrap(),
        2_000,
        "$1.00 with +900% and SALES_UP_AND_DOWN must be $20.00"
    );

    let client = FakeAdsClient::new();
    {
        let mut bids = client.bids.lock().unwrap();
        let tgt = bids.get_mut("tgt-1").unwrap();
        tgt.current_bid_cents = 95;
        tgt.bid_settings = Some(up_and_down_900.clone());
    }

    // Increase $0.95 -> $1.00 (highest = $20.00): denied in BOTH tiers when max_cpc_cents = $19.99.
    let parsed_inc = parse_guarded_args(
        "update_target_bid",
        &valid_bid_args(json!(1.00)),
        ACCOUNT_ID,
    )
    .unwrap();
    let mut limits = sample_limits();
    limits.max_cpc_cents = 1_999;

    let preflight_inc = hydrate_preflight(
        &parsed_inc,
        &principal,
        &limits,
        PROFILE_ID,
        None,
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    match &preflight_inc {
        AdsPreflight::Bid(b) => {
            assert_eq!(b.new_bid_cents, 100);
            assert_eq!(b.highest_possible_bid_cents, 2_000);
        }
        other => panic!("expected Bid preflight, got {other:?}"),
    }
    assert_eq!(
        bundle.evaluate(&principal, &preflight_inc).unwrap(),
        GuardOutcome::HardDeny {
            reason_ids: vec!["forbid-bid-increase-over-max-cpc".to_owned()],
        }
    );
    let (req, entities) = bundle
        .build_request_and_entities(&principal, &preflight_inc)
        .unwrap();
    assert_eq!(
        evaluate_single_tier(&authorizer, bundle.stage(), &req, &entities),
        Err(vec!["stage-forbid-bid-increase-over-max-cpc".to_owned()])
    );

    // At max_cpc_cents = $20.00 (2000 cents), increase is permitted.
    limits.max_cpc_cents = 2_000;
    let preflight_at_cap = hydrate_preflight(
        &parsed_inc,
        &principal,
        &limits,
        PROFILE_ID,
        None,
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    assert!(matches!(
        bundle.evaluate(&principal, &preflight_at_cap).unwrap(),
        GuardOutcome::AutoAllow { .. }
    ));

    // Decrease $1.10 -> $1.00 (highest = $20.00 > max_cpc_cents = $5.00): ALLOWED!
    client
        .bids
        .lock()
        .unwrap()
        .get_mut("tgt-1")
        .unwrap()
        .current_bid_cents = 110;
    limits.max_cpc_cents = 500;
    let preflight_dec = hydrate_preflight(
        &parsed_inc,
        &principal,
        &limits,
        PROFILE_ID,
        None,
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    assert!(matches!(
        bundle.evaluate(&principal, &preflight_dec).unwrap(),
        GuardOutcome::AutoAllow { .. }
    ));

    // Larger decrease ($2.00 -> $1.00, -50%) above max_cpc_cents stages rather than hard-denying.
    client
        .bids
        .lock()
        .unwrap()
        .get_mut("tgt-1")
        .unwrap()
        .current_bid_cents = 200;
    let preflight_big_dec = hydrate_preflight(
        &parsed_inc,
        &principal,
        &limits,
        PROFILE_ID,
        None,
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    assert!(matches!(
        bundle.evaluate(&principal, &preflight_big_dec).unwrap(),
        GuardOutcome::StageRequired { .. }
    ));

    // Missing bid_settings fails closed.
    client
        .bids
        .lock()
        .unwrap()
        .get_mut("tgt-1")
        .unwrap()
        .bid_settings = None;
    assert!(matches!(
        hydrate_preflight(
            &parsed_inc,
            &principal,
            &limits,
            PROFILE_ID,
            None,
            &state,
            &client,
            &retail,
        )
        .await,
        Err(GuardError::Upstream(msg)) if msg.contains("bidSettings")
    ));
}

#[tokio::test]
async fn budget_rule_value_scales_max_budget_check_for_increases_and_allows_decreases() {
    let bundle = AdsPolicyBundle::load_embedded().unwrap();
    let authorizer = Authorizer::new();
    let principal = sample_principal();
    let state = FakeState::default();
    let retail = FakeRetail::default();
    let client = FakeAdsClient::new();

    // Rounding up on non-integer ratio: 301 * 400 / 300 = 401.333... -> 402.
    let eff = compute_effective_budget(300, Some(400), 301).unwrap();
    assert_eq!(eff.effective_new_budget_cents, 402);

    // Live budget $300.00, ruleValue $450.00 (1.5x). Increasing to $350.00 -> effective $525.00.
    // max_daily_budget_cents = $500.00 -> HardDeny in BOTH tiers!
    {
        let mut budgets = client.budgets.lock().unwrap();
        let camp = budgets.get_mut("camp-1").unwrap();
        camp.current_budget_cents = 30_000;
        camp.current_rule_budget_cents = Some(45_000);
    }
    let limits = sample_limits(); // max_daily_budget_cents = 50_000
    let parsed_inc = parse_guarded_args(
        "update_campaign_budget",
        &valid_budget_args(json!(350.00)),
        ACCOUNT_ID,
    )
    .unwrap();
    let preflight_inc = hydrate_preflight(
        &parsed_inc,
        &principal,
        &limits,
        PROFILE_ID,
        None,
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    match &preflight_inc {
        AdsPreflight::Budget(b) => {
            assert_eq!(b.new_budget_cents, 35_000);
            assert_eq!(b.current_rule_budget_cents, Some(45_000));
            assert_eq!(b.effective_new_budget_cents, 52_500);
        }
        other => panic!("expected Budget preflight, got {other:?}"),
    }
    assert_eq!(
        bundle.evaluate(&principal, &preflight_inc).unwrap(),
        GuardOutcome::HardDeny {
            reason_ids: vec!["forbid-budget-increase-over-max".to_owned()],
        }
    );
    let (req, entities) = bundle
        .build_request_and_entities(&principal, &preflight_inc)
        .unwrap();
    assert_eq!(
        evaluate_single_tier(&authorizer, bundle.stage(), &req, &entities),
        Err(vec!["stage-forbid-budget-increase-over-max".to_owned()])
    );

    // Decreasing $400.00 -> $350.00 with ruleValue $600.00 (effective $525.00 > $500.00): ALLOWED!
    {
        let mut budgets = client.budgets.lock().unwrap();
        let camp = budgets.get_mut("camp-1").unwrap();
        camp.current_budget_cents = 40_000;
        camp.current_rule_budget_cents = Some(60_000);
    }
    let preflight_dec = hydrate_preflight(
        &parsed_inc,
        &principal,
        &limits,
        PROFILE_ID,
        None,
        &state,
        &client,
        &retail,
    )
    .await
    .unwrap();
    assert!(matches!(
        bundle.evaluate(&principal, &preflight_dec).unwrap(),
        GuardOutcome::AutoAllow { .. }
    ));
}

#[test]
fn whole_account_limits_item_b_require_budget_cap_before_any_increase_and_allow_decreases() {
    let mut unset_limits = sample_limits();
    unset_limits.max_account_budget_increase_24h_cents = None;

    // Unset budget cap refuses BOTH budget increases AND bid increases, naming the setting.
    let budget_inc = AdsPreflight::Budget(base_budget_preflight());
    let err = check_account_increase_limits(&budget_inc, &unset_limits)
        .expect_err("budget increase must be refused when account cap is unset");
    assert!(
        matches!(&err, GuardError::Config(msg) if msg.contains("max_account_budget_increase_24h_cents")),
        "expected Config error naming max_account_budget_increase_24h_cents, got {err:?}"
    );

    let bid_inc = AdsPreflight::Bid(base_bid_preflight());
    let err = check_account_increase_limits(&bid_inc, &unset_limits)
        .expect_err("bid increase must be refused when account cap is unset");
    assert!(
        matches!(&err, GuardError::Config(msg) if msg.contains("max_account_budget_increase_24h_cents")),
        "expected Config error naming max_account_budget_increase_24h_cents, got {err:?}"
    );

    // Decreases are still allowed even when the cap is unset.
    let mut budget_dec = base_budget_preflight();
    budget_dec.new_budget_cents = 9_000;
    budget_dec.effective_new_budget_cents = 9_000;
    budget_dec.effective_increase_cents = 0;
    budget_dec.delta_cents = -1_000;
    budget_dec.delta_bps = -1_000;
    assert!(
        check_account_increase_limits(&AdsPreflight::Budget(budget_dec), &unset_limits).is_ok()
    );

    let mut bid_dec = base_bid_preflight();
    bid_dec.new_bid_cents = 90;
    bid_dec.highest_possible_bid_cents = 90;
    bid_dec.delta_cents = -10;
    bid_dec.delta_bps = -1_000;
    assert!(check_account_increase_limits(&AdsPreflight::Bid(bid_dec), &unset_limits).is_ok());

    // Once set, enforces 24h account budget dollar cap (projected total already includes delta)
    // and 24h account bid increase count.
    let mut set_limits = sample_limits();
    set_limits.max_account_budget_increase_24h_cents = Some(2_000);
    set_limits.max_account_bid_increases_24h = 2;

    let mut b_at = base_budget_preflight();
    b_at.account_budget_increase_24h_cents = 2_000;
    assert!(
        check_account_increase_limits(&AdsPreflight::Budget(b_at.clone()), &set_limits).is_ok()
    );

    b_at.account_budget_increase_24h_cents = 2_001;
    let err = check_account_increase_limits(&AdsPreflight::Budget(b_at), &set_limits)
        .expect_err("projected 2001 > 2000 must fail");
    assert!(
        matches!(&err, GuardError::State(msg) if msg.contains("max_account_budget_increase_24h_cents")),
        "expected State error naming max_account_budget_increase_24h_cents, got {err:?}"
    );

    let mut bid_at = base_bid_preflight();
    bid_at.account_bid_increases_24h = 1;
    assert!(check_account_increase_limits(&AdsPreflight::Bid(bid_at.clone()), &set_limits).is_ok());

    bid_at.account_bid_increases_24h = 2;
    let err = check_account_increase_limits(&AdsPreflight::Bid(bid_at), &set_limits)
        .expect_err("projected 3 > 2 must fail");
    assert!(
        matches!(&err, GuardError::State(msg) if msg.contains("max_account_bid_increases_24h")),
        "expected State error naming max_account_bid_increases_24h, got {err:?}"
    );
}
