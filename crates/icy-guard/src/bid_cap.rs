//! Highest-possible-bid calculation (Item A) and budget-rule scaling arithmetic.
//!
//! All monetary calculations use exact `i128` integer arithmetic rounded **up** to the nearest
//! cent, checked for overflow and bounded by [`MAX_SAFE_MONEY_CENTS`]. No `f64` arithmetic is
//! used anywhere.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::contracts::{ArgsError, MAX_SAFE_MONEY_CENTS};

/// Maximum valid Amazon Ads bid adjustment percentage (`+900%`).
pub const MAX_BID_ADJUSTMENT_PERCENT: i64 = 900;

/// Amazon Ads placement enum value for Amazon Business site placements, which is treated as
/// stacking multiplicatively with page placements.
pub const SITE_AMAZON_BUSINESS_PLACEMENT: &str = "SITE_AMAZON_BUSINESS";

/// Known non-site page placement enum values from Amazon Ads `SPCampaigns.json` and `mcp.json`.
/// Any unrecognized placement string fails closed so an unknown stacking placement cannot slip
/// past the highest-bid cap.
pub const KNOWN_PAGE_PLACEMENTS: &[&str] = &[
    "TOP_OF_SEARCH",
    "PRODUCT_PAGE",
    "REST_OF_SEARCH",
    "TOP_OF_BROWSE",
    "REST_OF_BROWSE",
    "HOME_PAGE",
];

const BID_MULTIPLIER_DENOM: i128 = 100_000_000; // 100^4

/// Supported Amazon Ads campaign bidding strategies permitted for bid changes.
///
/// `RULE_BASED`, missing, and unknown strategies are explicitly refused fail-closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BidStrategy {
    /// Fixed/manual bidding (dynamic factor = 1x).
    Manual,
    /// Dynamic bids - down only (dynamic factor = 1x).
    SalesDownOnly,
    /// Dynamic bids - up and down (up to +100% dynamic factor = 2x).
    SalesUpAndDown,
}

impl BidStrategy {
    /// Parses a strict Amazon Ads `bidStrategy` string, failing closed on `RULE_BASED`, empty,
    /// or any unrecognized strategy.
    pub fn from_str_strict(raw: &str) -> Result<Self, ArgsError> {
        match raw {
            "MANUAL" => Ok(Self::Manual),
            "SALES_DOWN_ONLY" => Ok(Self::SalesDownOnly),
            "SALES_UP_AND_DOWN" => Ok(Self::SalesUpAndDown),
            "RULE_BASED" => Err(ArgsError::InvalidStructure(
                "bidStrategy 'RULE_BASED' is refused (highest possible bid cannot be bounded)"
                    .to_owned(),
            )),
            other => Err(ArgsError::InvalidStructure(format!(
                "unsupported or unknown bidStrategy '{other}'"
            ))),
        }
    }

    /// Returns the canonical Amazon Ads strategy name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "MANUAL",
            Self::SalesDownOnly => "SALES_DOWN_ONLY",
            Self::SalesUpAndDown => "SALES_UP_AND_DOWN",
        }
    }

    /// Returns the worst-case dynamic bidding multiplier (`2` for `SALES_UP_AND_DOWN`, `1` otherwise).
    #[must_use]
    pub const fn dynamic_multiplier(self) -> i64 {
        match self {
            Self::Manual | Self::SalesDownOnly => 1,
            Self::SalesUpAndDown => 2,
        }
    }
}

impl fmt::Display for BidStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One entry of `optimizations.bidSettings.bidAdjustments.placementBidAdjustments`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementBidAdjustment {
    /// Placement enum value (e.g. `"TOP_OF_SEARCH"`, `"PRODUCT_PAGE"`, `"SITE_AMAZON_BUSINESS"`).
    pub placement: String,
    /// Non-negative integer percentage in `0..=900`.
    pub percentage: i64,
}

/// One entry of `optimizations.bidSettings.bidAdjustments.audienceBidAdjustments`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudienceBidAdjustment {
    /// Audience identifier.
    pub audience_id: String,
    /// Non-negative integer percentage in `0..=900`.
    pub percentage: i64,
}

/// One entry of `optimizations.bidSettings.bidAdjustments.creativeBidAdjustments`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreativeBidAdjustment {
    /// Creative type (e.g. `"SPOTLIGHT"`), when supplied by Amazon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creative_type: Option<String>,
    /// Non-negative integer percentage in `0..=900`.
    pub percentage: i64,
}

/// Live campaign `optimizations.bidSettings` read from Amazon Ads and recorded in preflight
/// context and spend receipts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignBidSettings {
    /// Validated campaign bidding strategy (`MANUAL`, `SALES_DOWN_ONLY`, or `SALES_UP_AND_DOWN`).
    pub bid_strategy: BidStrategy,
    /// Placement bid adjustments (empty when explicitly absent or empty under `bidSettings`).
    #[serde(default)]
    pub placement_bid_adjustments: Vec<PlacementBidAdjustment>,
    /// Audience bid adjustments (empty when explicitly absent or empty under `bidSettings`).
    #[serde(default)]
    pub audience_bid_adjustments: Vec<AudienceBidAdjustment>,
    /// Creative bid adjustments (empty when explicitly absent or empty under `bidSettings`).
    #[serde(default)]
    pub creative_bid_adjustments: Vec<CreativeBidAdjustment>,
}

impl CampaignBidSettings {
    /// Constructs a `MANUAL` bid settings record with zero adjustments.
    #[must_use]
    pub const fn manual_no_adjustments() -> Self {
        Self {
            bid_strategy: BidStrategy::Manual,
            placement_bid_adjustments: Vec::new(),
            audience_bid_adjustments: Vec::new(),
            creative_bid_adjustments: Vec::new(),
        }
    }

    /// Formats a compact, secret-free human summary of strategy and active adjustments.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = vec![format!("strategy={}", self.bid_strategy)];
        if !self.placement_bid_adjustments.is_empty() {
            let items: Vec<String> = self
                .placement_bid_adjustments
                .iter()
                .map(|p| format!("{}:+{}%", p.placement, p.percentage))
                .collect();
            parts.push(format!("placements=[{}]", items.join(", ")));
        }
        if !self.audience_bid_adjustments.is_empty() {
            let max_aud = self
                .audience_bid_adjustments
                .iter()
                .map(|a| a.percentage)
                .max()
                .unwrap_or(0);
            parts.push(format!(
                "audiences={} (max +{}%)",
                self.audience_bid_adjustments.len(),
                max_aud
            ));
        }
        if !self.creative_bid_adjustments.is_empty() {
            let max_cre = self
                .creative_bid_adjustments
                .iter()
                .map(|c| c.percentage)
                .max()
                .unwrap_or(0);
            parts.push(format!(
                "creatives={} (max +{}%)",
                self.creative_bid_adjustments.len(),
                max_cre
            ));
        }
        parts.join(", ")
    }
}

/// Validates a single bid adjustment percentage (`0..=900`).
pub fn validate_adjustment_percentage(kind: &str, percentage: i64) -> Result<i64, ArgsError> {
    if !(0..=MAX_BID_ADJUSTMENT_PERCENT).contains(&percentage) {
        return Err(ArgsError::InvalidStructure(format!(
            "{kind} bid adjustment percentage {percentage} is out of valid range 0..={MAX_BID_ADJUSTMENT_PERCENT}"
        )));
    }
    Ok(percentage)
}

/// Validates every field of `settings` and computes the highest possible effective bid in cents
/// using exact `i128` integer math rounded **up** to the nearest cent:
///
/// `highest = ceil(bid * (1 + highest_page_placement) * (1 + SITE_AMAZON_BUSINESS) * (1 + highest_audience) * (1 + highest_creative) * dynamic_multiplier)`
///
/// Fails closed if `bid_cents` is non-positive or exceeds [`MAX_SAFE_MONEY_CENTS`], if any
/// placement is unrecognized, if any percentage is outside `0..=900`, or on any arithmetic
/// overflow.
pub fn compute_highest_possible_bid_cents(
    bid_cents: i64,
    settings: &CampaignBidSettings,
) -> Result<i64, ArgsError> {
    if bid_cents <= 0 || bid_cents > MAX_SAFE_MONEY_CENTS {
        return Err(ArgsError::InvalidMoney(format!(
            "bid amount in cents must be within 1..={MAX_SAFE_MONEY_CENTS}"
        )));
    }

    let mut highest_page_pct: i64 = 0;
    let mut site_amazon_business_pct: i64 = 0;
    for adj in &settings.placement_bid_adjustments {
        let pct = validate_adjustment_percentage("placement", adj.percentage)?;
        if adj.placement == SITE_AMAZON_BUSINESS_PLACEMENT {
            site_amazon_business_pct = site_amazon_business_pct.max(pct);
        } else if KNOWN_PAGE_PLACEMENTS.contains(&adj.placement.as_str()) {
            highest_page_pct = highest_page_pct.max(pct);
        } else {
            return Err(ArgsError::InvalidStructure(format!(
                "unknown or unsupported placement bid adjustment '{}'",
                adj.placement
            )));
        }
    }

    let mut highest_audience_pct: i64 = 0;
    for adj in &settings.audience_bid_adjustments {
        if adj.audience_id.is_empty()
            || adj
                .audience_id
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ArgsError::InvalidStructure(
                "audience bid adjustment has empty or malformed audienceId".to_owned(),
            ));
        }
        let pct = validate_adjustment_percentage("audience", adj.percentage)?;
        highest_audience_pct = highest_audience_pct.max(pct);
    }

    let mut highest_creative_pct: i64 = 0;
    for adj in &settings.creative_bid_adjustments {
        if let Some(ct) = &adj.creative_type
            && (ct.is_empty() || ct.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(ArgsError::InvalidStructure(
                "creative bid adjustment has empty or malformed creativeType".to_owned(),
            ));
        }
        let pct = validate_adjustment_percentage("creative", adj.percentage)?;
        highest_creative_pct = highest_creative_pct.max(pct);
    }

    let mut numer = i128::from(bid_cents);
    for factor in [
        100_i128 + i128::from(highest_page_pct),
        100_i128 + i128::from(site_amazon_business_pct),
        100_i128 + i128::from(highest_audience_pct),
        100_i128 + i128::from(highest_creative_pct),
        i128::from(settings.bid_strategy.dynamic_multiplier()),
    ] {
        numer = numer.checked_mul(factor).ok_or_else(|| {
            ArgsError::InvalidMoney("highest possible bid calculation overflowed".to_owned())
        })?;
    }

    let rounded_up = numer.checked_add(BID_MULTIPLIER_DENOM - 1).ok_or_else(|| {
        ArgsError::InvalidMoney("highest possible bid rounding overflowed".to_owned())
    })? / BID_MULTIPLIER_DENOM;

    let highest = i64::try_from(rounded_up).map_err(|_| {
        ArgsError::InvalidMoney("highest possible bid exceeds i64 range".to_owned())
    })?;
    if highest <= 0 || highest > MAX_SAFE_MONEY_CENTS {
        return Err(ArgsError::InvalidMoney(format!(
            "highest possible bid ({highest} cents) exceeds safe ceiling ({MAX_SAFE_MONEY_CENTS})"
        )));
    }

    Ok(highest)
}

/// Output of [`compute_effective_budget`] accounting for Amazon's `monetaryBudget.ruleValue`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveBudgetCalc {
    /// Higher of `current_budget_cents` and `current_rule_budget_cents` (when present).
    pub current_effective_budget_cents: i64,
    /// Projected budget with the active budget rule scaled by `ruleValue / value`, rounded up
    /// (`Some` iff `current_rule_budget_cents` is present and strictly greater than `current_budget_cents`).
    pub projected_rule_budget_cents: Option<i64>,
    /// Effective new daily budget used for the maximum-budget check of an increase
    /// (`max(new_budget_cents, projected_rule_budget_cents)`).
    pub effective_new_budget_cents: i64,
    /// Positive effective daily budget increase in cents (`0` for decreases and no-ops).
    pub effective_increase_cents: i64,
    /// Signed budget change in cents (`> 0` for increases using effective increase, `< 0` for decreases, `0` for no-op).
    pub delta_cents: i64,
}

/// Computes the effective new daily budget and increase in cents when `monetaryBudget.ruleValue`
/// may be active on a campaign.
///
/// When `current_rule_budget_cents` is `Some(rule)` and `rule > current_budget_cents`, the new
/// budget is scaled by the same ratio `rule / current_budget_cents` in exact `i128` arithmetic
/// rounded **up** to the nearest cent.
pub fn compute_effective_budget(
    current_budget_cents: i64,
    current_rule_budget_cents: Option<i64>,
    new_budget_cents: i64,
) -> Result<EffectiveBudgetCalc, ArgsError> {
    if current_budget_cents <= 0 || current_budget_cents > MAX_SAFE_MONEY_CENTS {
        return Err(ArgsError::InvalidMoney(format!(
            "current budget must be within 1..={MAX_SAFE_MONEY_CENTS}"
        )));
    }
    if new_budget_cents <= 0 || new_budget_cents > MAX_SAFE_MONEY_CENTS {
        return Err(ArgsError::InvalidMoney(format!(
            "new budget must be within 1..={MAX_SAFE_MONEY_CENTS}"
        )));
    }

    let (current_effective_budget_cents, projected_rule_budget_cents, effective_new_budget_cents) =
        match current_rule_budget_cents {
            Some(rule_cents) => {
                if rule_cents <= 0 || rule_cents > MAX_SAFE_MONEY_CENTS {
                    return Err(ArgsError::InvalidMoney(format!(
                        "monetaryBudget.ruleValue must be within 1..={MAX_SAFE_MONEY_CENTS}"
                    )));
                }
                if rule_cents > current_budget_cents {
                    let numer = i128::from(new_budget_cents)
                        .checked_mul(i128::from(rule_cents))
                        .ok_or_else(|| {
                            ArgsError::InvalidMoney("rule budget scaling overflowed".to_owned())
                        })?;
                    let denom = i128::from(current_budget_cents);
                    let scaled = numer.checked_add(denom - 1).ok_or_else(|| {
                        ArgsError::InvalidMoney(
                            "rule budget scaling rounding overflowed".to_owned(),
                        )
                    })? / denom;
                    let scaled_i64 = i64::try_from(scaled).map_err(|_| {
                        ArgsError::InvalidMoney("scaled rule budget exceeds i64 range".to_owned())
                    })?;
                    if scaled_i64 <= 0 || scaled_i64 > MAX_SAFE_MONEY_CENTS {
                        return Err(ArgsError::InvalidMoney(format!(
                            "scaled rule budget ({scaled_i64} cents) exceeds safe ceiling ({MAX_SAFE_MONEY_CENTS})"
                        )));
                    }
                    (
                        rule_cents,
                        Some(scaled_i64),
                        new_budget_cents.max(scaled_i64),
                    )
                } else {
                    (current_budget_cents, None, new_budget_cents)
                }
            }
            None => (current_budget_cents, None, new_budget_cents),
        };

    let (effective_increase_cents, delta_cents) = if new_budget_cents > current_budget_cents {
        let inc = effective_new_budget_cents
            .checked_sub(current_effective_budget_cents)
            .ok_or_else(|| {
                ArgsError::InvalidDelta("effective budget increase overflow".to_owned())
            })?;
        if inc <= 0 {
            return Err(ArgsError::InvalidDelta(
                "effective budget increase must be strictly positive".to_owned(),
            ));
        }
        (inc, inc)
    } else if new_budget_cents < current_budget_cents {
        let dec = new_budget_cents
            .checked_sub(current_budget_cents)
            .ok_or_else(|| ArgsError::InvalidDelta("budget decrease overflow".to_owned()))?;
        (0, dec)
    } else {
        (0, 0)
    };

    Ok(EffectiveBudgetCalc {
        current_effective_budget_cents,
        projected_rule_budget_cents,
        effective_new_budget_cents,
        effective_increase_cents,
        delta_cents,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dollar_with_900_percent_and_up_and_down_equals_twenty_dollars() {
        let settings = CampaignBidSettings {
            bid_strategy: BidStrategy::SalesUpAndDown,
            placement_bid_adjustments: vec![PlacementBidAdjustment {
                placement: "TOP_OF_SEARCH".to_owned(),
                percentage: 900,
            }],
            audience_bid_adjustments: Vec::new(),
            creative_bid_adjustments: Vec::new(),
        };
        assert_eq!(
            compute_highest_possible_bid_cents(100, &settings).unwrap(),
            2_000
        );
    }

    #[test]
    fn stacks_page_site_business_audience_creative_and_strategy_and_rounds_up() {
        // $1.00 * (1 + 0.50) * (1 + 0.20) * (1 + 0.25) * (1 + 1.00) * 2 = $9.00
        let settings = CampaignBidSettings {
            bid_strategy: BidStrategy::SalesUpAndDown,
            placement_bid_adjustments: vec![
                PlacementBidAdjustment {
                    placement: "TOP_OF_SEARCH".to_owned(),
                    percentage: 50,
                },
                PlacementBidAdjustment {
                    placement: "PRODUCT_PAGE".to_owned(),
                    percentage: 30,
                },
                PlacementBidAdjustment {
                    placement: SITE_AMAZON_BUSINESS_PLACEMENT.to_owned(),
                    percentage: 20,
                },
            ],
            audience_bid_adjustments: vec![
                AudienceBidAdjustment {
                    audience_id: "aud-1".to_owned(),
                    percentage: 10,
                },
                AudienceBidAdjustment {
                    audience_id: "aud-2".to_owned(),
                    percentage: 25,
                },
            ],
            creative_bid_adjustments: vec![CreativeBidAdjustment {
                creative_type: Some("SPOTLIGHT".to_owned()),
                percentage: 100,
            }],
        };
        assert_eq!(
            compute_highest_possible_bid_cents(100, &settings).unwrap(),
            900
        );

        // Rounding up: $0.33 * 1.10 = 36.3 cents -> 37 cents.
        let round_up = CampaignBidSettings {
            bid_strategy: BidStrategy::Manual,
            placement_bid_adjustments: vec![PlacementBidAdjustment {
                placement: "PRODUCT_PAGE".to_owned(),
                percentage: 10,
            }],
            audience_bid_adjustments: Vec::new(),
            creative_bid_adjustments: Vec::new(),
        };
        assert_eq!(
            compute_highest_possible_bid_cents(33, &round_up).unwrap(),
            37
        );
    }

    #[test]
    fn refuses_rule_based_unknown_strategy_negative_over_900_unknown_placement_and_overflow() {
        assert!(BidStrategy::from_str_strict("RULE_BASED").is_err());
        assert!(BidStrategy::from_str_strict("UNKNOWN").is_err());
        assert!(BidStrategy::from_str_strict("").is_err());

        let neg = CampaignBidSettings {
            bid_strategy: BidStrategy::Manual,
            placement_bid_adjustments: vec![PlacementBidAdjustment {
                placement: "TOP_OF_SEARCH".to_owned(),
                percentage: -1,
            }],
            audience_bid_adjustments: Vec::new(),
            creative_bid_adjustments: Vec::new(),
        };
        assert!(compute_highest_possible_bid_cents(100, &neg).is_err());

        let over_900 = CampaignBidSettings {
            bid_strategy: BidStrategy::Manual,
            placement_bid_adjustments: Vec::new(),
            audience_bid_adjustments: Vec::new(),
            creative_bid_adjustments: vec![CreativeBidAdjustment {
                creative_type: Some("SPOTLIGHT".to_owned()),
                percentage: 901,
            }],
        };
        assert!(compute_highest_possible_bid_cents(100, &over_900).is_err());

        let unknown_placement = CampaignBidSettings {
            bid_strategy: BidStrategy::Manual,
            placement_bid_adjustments: vec![PlacementBidAdjustment {
                placement: "MYSTERY_SITE".to_owned(),
                percentage: 10,
            }],
            audience_bid_adjustments: Vec::new(),
            creative_bid_adjustments: Vec::new(),
        };
        assert!(compute_highest_possible_bid_cents(100, &unknown_placement).is_err());

        let max_stack = CampaignBidSettings {
            bid_strategy: BidStrategy::SalesUpAndDown,
            placement_bid_adjustments: vec![PlacementBidAdjustment {
                placement: "TOP_OF_SEARCH".to_owned(),
                percentage: 900,
            }],
            audience_bid_adjustments: Vec::new(),
            creative_bid_adjustments: Vec::new(),
        };
        assert!(compute_highest_possible_bid_cents(MAX_SAFE_MONEY_CENTS, &max_stack).is_err());
    }

    #[test]
    fn scales_active_rule_budget_by_ratio_rounded_up() {
        // $100 base, $150 ruleValue (+50%), new $120 -> projected $180, increase $30.
        let calc = compute_effective_budget(10_000, Some(15_000), 12_000).unwrap();
        assert_eq!(calc.current_effective_budget_cents, 15_000);
        assert_eq!(calc.projected_rule_budget_cents, Some(18_000));
        assert_eq!(calc.effective_new_budget_cents, 18_000);
        assert_eq!(calc.effective_increase_cents, 3_000);
        assert_eq!(calc.delta_cents, 3_000);

        // Rounding up: $3.00 base, $4.00 rule, new $4.00 -> ceil(400*400/300) = 534 cents.
        let rounded = compute_effective_budget(300, Some(400), 400).unwrap();
        assert_eq!(rounded.projected_rule_budget_cents, Some(534));
        assert_eq!(rounded.effective_new_budget_cents, 534);
        assert_eq!(rounded.effective_increase_cents, 134);

        // ruleValue <= value does not scale up.
        let lower_rule = compute_effective_budget(10_000, Some(9_000), 12_000).unwrap();
        assert_eq!(lower_rule.projected_rule_budget_cents, None);
        assert_eq!(lower_rule.effective_new_budget_cents, 12_000);
        assert_eq!(lower_rule.effective_increase_cents, 2_000);

        // Decrease yields 0 effective_increase_cents and negative delta_cents.
        let dec = compute_effective_budget(10_000, Some(15_000), 8_000).unwrap();
        assert_eq!(dec.projected_rule_budget_cents, Some(12_000));
        assert_eq!(dec.effective_increase_cents, 0);
        assert_eq!(dec.delta_cents, -2_000);
    }
}
