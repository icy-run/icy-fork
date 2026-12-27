//! Strict Amazon Ads MCP argument parser, exact decimal-to-cents conversion,
//! and basis-point delta arithmetic.

use std::fmt;

use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive;
use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::contracts::{
    AdsAction, ArgsError, MAX_SAFE_MONEY_CENTS, ParsedAdsRequest, ParsedBidUpdate,
    ParsedBudgetUpdate, ParsedCampaignDelete,
};

const BASIS_POINTS_PER_UNIT: i128 = 10_000;

/// Converts a strictly positive [`Decimal`] dollar amount with at most two significant
/// decimal places into exact integer cents within `1..=MAX_SAFE_MONEY_CENTS`.
///
/// Rejects zero, negative values, sub-cent precision (>2 decimals), and values whose
/// integer-cent representation exceeds `2^53 - 1` (the RFC 8785 JCS safe integer ceiling).
pub fn decimal_to_cents(value: Decimal) -> Result<i64, ArgsError> {
    if value.is_sign_negative() || value.is_zero() {
        return Err(ArgsError::InvalidMoney(
            "monetary amount must be strictly positive".to_owned(),
        ));
    }

    let normalized = value.normalize();
    if normalized.scale() > 2 {
        return Err(ArgsError::InvalidMoney(
            "monetary amount cannot have more than two decimal places".to_owned(),
        ));
    }

    let scaled = normalized
        .checked_mul(Decimal::ONE_HUNDRED)
        .ok_or_else(|| {
            ArgsError::InvalidMoney("monetary amount overflows decimal range".to_owned())
        })?;

    if !scaled.fract().is_zero() {
        return Err(ArgsError::InvalidMoney(
            "monetary amount is not an exact number of cents".to_owned(),
        ));
    }

    let cents = scaled.to_i64().ok_or_else(|| {
        ArgsError::InvalidMoney("monetary amount exceeds safe integer range".to_owned())
    })?;

    if cents <= 0 || cents > MAX_SAFE_MONEY_CENTS {
        return Err(ArgsError::InvalidMoney(format!(
            "monetary amount in cents must be within 1..={MAX_SAFE_MONEY_CENTS}"
        )));
    }

    Ok(cents)
}

/// Parses an exact decimal string (without `f64` arithmetic or silent rounding) into
/// integer cents within `1..=MAX_SAFE_MONEY_CENTS`.
///
/// Follows strict JSON number grammar (no whitespace, underscores, leading `+`, `NaN`, or
/// `Infinity`), supporting optional scientific notation (`e`/`E`).
pub fn parse_decimal_to_cents(raw: &str) -> Result<i64, ArgsError> {
    let decimal = parse_strict_decimal(raw)?;
    decimal_to_cents(decimal)
}

/// Converts a JSON number [`Value`] representing a dollar amount into exact integer cents.
///
/// Rejects strings, booleans, nulls, arrays, objects, non-positive values, values with more
/// than two decimal places, and values exceeding [`MAX_SAFE_MONEY_CENTS`]. Uses no `f64`
/// arithmetic.
pub fn json_number_to_cents(value: &Value) -> Result<i64, ArgsError> {
    let num = value.as_number().ok_or_else(|| {
        ArgsError::InvalidMoney("monetary amount must be a JSON number".to_owned())
    })?;

    if let Some(u) = num.as_u64() {
        return decimal_to_cents(Decimal::from(u));
    }
    if let Some(i) = num.as_i64() {
        return decimal_to_cents(Decimal::from(i));
    }

    // Fractional JSON number: convert its canonical decimal representation without float math.
    let repr = num.to_string();
    parse_decimal_to_cents(&repr)
}

/// Computes the signed percentage change from `current_cents` to `new_cents` in basis points
/// (`10_000` = +100%), using exact `i128` arithmetic **rounded away from zero**.
///
/// Fails closed if `current_cents` or `new_cents` is zero, negative, above
/// [`MAX_SAFE_MONEY_CENTS`], or if the resulting basis points overflow `i64`.
///
/// Examples:
/// - `100_000 -> 120_000` (+20.000%) = `2000`
/// - `100_000 -> 120_009` (+20.009%) = `2001` (not "20%")
/// - `100_000 -> 70_000` (-30.000%) = `-3000`
/// - `100_000 -> 69_999` (-30.001%) = `-3001` (not "-30%")
pub fn compute_delta_bps(current_cents: i64, new_cents: i64) -> Result<i64, ArgsError> {
    if current_cents <= 0 || current_cents > MAX_SAFE_MONEY_CENTS {
        return Err(ArgsError::InvalidDelta(format!(
            "current amount must be within 1..={MAX_SAFE_MONEY_CENTS}"
        )));
    }
    if new_cents <= 0 || new_cents > MAX_SAFE_MONEY_CENTS {
        return Err(ArgsError::InvalidDelta(format!(
            "new amount must be within 1..={MAX_SAFE_MONEY_CENTS}"
        )));
    }

    let current = i128::from(current_cents);
    let diff = i128::from(new_cents) - current;
    if diff == 0 {
        return Ok(0);
    }

    let abs_diff = diff.unsigned_abs();
    let denom = current as u128;
    // Exact ceiling division: ceil((abs_diff * 10_000) / current).
    let numer = abs_diff
        .checked_mul(BASIS_POINTS_PER_UNIT as u128)
        .ok_or_else(|| ArgsError::InvalidDelta("basis-point numerator overflow".to_owned()))?;
    let rounded_up = numer
        .checked_add(denom - 1)
        .ok_or_else(|| ArgsError::InvalidDelta("basis-point rounding overflow".to_owned()))?
        / denom;

    let abs_bps = i128::try_from(rounded_up)
        .map_err(|_| ArgsError::InvalidDelta("basis-point magnitude overflow".to_owned()))?;
    let signed = if diff > 0 { abs_bps } else { -abs_bps };

    i64::try_from(signed)
        .map_err(|_| ArgsError::InvalidDelta("basis-point delta exceeds i64 range".to_owned()))
}

/// Computes `(delta_bps, abs_delta_bps)` using [`compute_delta_bps`] and checked magnitude.
pub fn compute_abs_delta_bps(current_cents: i64, new_cents: i64) -> Result<(i64, i64), ArgsError> {
    let delta = compute_delta_bps(current_cents, new_cents)?;
    let abs = delta
        .checked_abs()
        .ok_or_else(|| ArgsError::InvalidDelta("abs_delta_bps overflow".to_owned()))?;
    Ok((delta, abs))
}

/// Projects the rolling 24-hour cumulative positive budget increase in basis points.
///
/// Positive `delta_bps` is added with overflow checking; non-positive `delta_bps` leaves
/// the rolling sum unchanged. Negative `prior_24h_bps` is rejected fail-closed.
pub fn project_rolling_24h_increase_bps(
    prior_24h_bps: i64,
    delta_bps: i64,
) -> Result<i64, ArgsError> {
    if prior_24h_bps < 0 {
        return Err(ArgsError::InvalidDelta(
            "rolling 24h budget increase cannot be negative".to_owned(),
        ));
    }
    if delta_bps > 0 {
        prior_24h_bps
            .checked_add(delta_bps)
            .ok_or_else(|| ArgsError::InvalidDelta("rolling 24h increase overflow".to_owned()))
    } else {
        Ok(prior_24h_bps)
    }
}

/// Strictly parses a guarded Amazon Ads MCP write tool invocation from a JSON [`Value`].
///
/// Enforces:
/// - `tool_name` maps to one of the three guarded write actions via [`AdsAction::from_tool_name`].
/// - Single entity change per call (no batches).
/// - No `skill`, no `marketplaceSettings`, no unknown fields at any level.
/// - `accessRequestedAccount` uses the `advertiserAccountId` shape only and equals
///   `expected_advertiser_account_id`.
/// - Budget updates require `budgetType == "MONETARY"` and `recurrenceTimePeriod == "DAILY"`.
/// - Exact money conversion through `rust_decimal` with no `f64` arithmetic.
pub fn parse_guarded_args(
    tool_name: &str,
    raw_args: &Value,
    expected_advertiser_account_id: &str,
) -> Result<ParsedAdsRequest, ArgsError> {
    let action = AdsAction::from_tool_name(tool_name)
        .ok_or_else(|| ArgsError::UnsupportedTool(tool_name.to_owned()))?;

    let root = expect_object(raw_args, "arguments")?;
    check_keys(root, &["body"], &["skill"], "arguments")?;
    let body = expect_object(require_field(root, "body", "arguments")?, "body")?;

    match action {
        AdsAction::UpdateCampaignBudget => {
            parse_budget_update_body(body, expected_advertiser_account_id)
                .map(ParsedAdsRequest::UpdateCampaignBudget)
        }
        AdsAction::UpdateTargetBid => parse_bid_update_body(body, expected_advertiser_account_id)
            .map(ParsedAdsRequest::UpdateTargetBid),
        AdsAction::DeleteCampaign => {
            parse_delete_campaign_body(body, expected_advertiser_account_id)
                .map(ParsedAdsRequest::DeleteCampaign)
        }
    }
}

/// Parses a JSON string (rejecting duplicate object keys at every level) and validates it
/// through [`parse_guarded_args`].
pub fn parse_guarded_args_str(
    tool_name: &str,
    raw_args_json: &str,
    expected_advertiser_account_id: &str,
) -> Result<ParsedAdsRequest, ArgsError> {
    let mut de = serde_json::Deserializer::from_str(raw_args_json);
    let value = UniqueKeyValue::deserialize(&mut de)
        .map_err(|err| ArgsError::InvalidStructure(format!("invalid JSON arguments: {err}")))?
        .0;
    de.end()
        .map_err(|err| ArgsError::InvalidStructure(format!("trailing JSON data: {err}")))?;
    let parsed = parse_guarded_args(tool_name, &value, expected_advertiser_account_id)?;
    // Verify raw JSON number tokens directly through `rust_decimal` so `serde_json`'s `f64`
    // representation cannot silently round sub-cent precision (e.g. `25.0000000000000001` -> `25.0`).
    validate_raw_json_monetary_tokens(raw_args_json)?;
    Ok(parsed)
}

/// Scans every JSON number token outside string literals in `raw_json` and validates it through
/// exact [`parse_decimal_to_cents`] so no `f64` rounding can hide >2 decimal places.
fn validate_raw_json_monetary_tokens(raw_json: &str) -> Result<(), ArgsError> {
    let bytes = raw_json.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && matches!(bytes[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    i += 1;
                }
                let token = &raw_json[start..i];
                let _ = parse_decimal_to_cents(token)?;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// Wrapper around [`serde_json::Value`] whose deserializer rejects duplicate object keys
/// recursively so conflicting fields cannot smuggle past strict validation.
struct UniqueKeyValue(Value);

impl<'de> Deserialize<'de> for UniqueKeyValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeyVisitor).map(Self)
    }
}

struct UniqueKeySeed;

impl<'de> DeserializeSeed<'de> for UniqueKeySeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(UniqueKeyVisitor)
    }
}

struct UniqueKeyVisitor;

impl<'de> Visitor<'de> for UniqueKeyVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(UniqueKeySeed)? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key '{key}'"
                )));
            }
            let val = map.next_value_seed(UniqueKeySeed)?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

fn parse_budget_update_body(
    body: &Map<String, Value>,
    expected_advertiser_account_id: &str,
) -> Result<ParsedBudgetUpdate, ArgsError> {
    check_keys(body, &["accessRequestedAccount", "campaigns"], &[], "body")?;
    let advertiser_account_id = parse_access_requested_account(
        require_field(body, "accessRequestedAccount", "body")?,
        expected_advertiser_account_id,
    )?;

    let campaigns = expect_single_element(require_field(body, "campaigns", "body")?, "campaigns")?;
    let campaign_obj = expect_object(campaigns, "campaigns[0]")?;
    check_keys(
        campaign_obj,
        &["campaignId", "budgets"],
        &[],
        "campaigns[0]",
    )?;

    let campaign_id = expect_id_string(
        require_field(campaign_obj, "campaignId", "campaigns[0]")?,
        "campaigns[0].campaignId",
    )?;

    let budget = expect_single_element(
        require_field(campaign_obj, "budgets", "campaigns[0]")?,
        "budgets",
    )?;
    let budget_obj = expect_object(budget, "budgets[0]")?;
    check_keys(
        budget_obj,
        &["budgetType", "recurrenceTimePeriod", "budgetValue"],
        &[],
        "budgets[0]",
    )?;

    let budget_type = require_field(budget_obj, "budgetType", "budgets[0]")?
        .as_str()
        .ok_or_else(|| {
            ArgsError::InvalidStructure("budgets[0].budgetType must be a string".to_owned())
        })?;
    if budget_type != "MONETARY" {
        return Err(ArgsError::DisallowedField(format!(
            "budgetType={budget_type} (only MONETARY is permitted)"
        )));
    }

    let recurrence = require_field(budget_obj, "recurrenceTimePeriod", "budgets[0]")?
        .as_str()
        .ok_or_else(|| {
            ArgsError::InvalidStructure(
                "budgets[0].recurrenceTimePeriod must be a string".to_owned(),
            )
        })?;
    if recurrence != "DAILY" {
        return Err(ArgsError::DisallowedField(format!(
            "recurrenceTimePeriod={recurrence} (only DAILY is permitted)"
        )));
    }

    let budget_value = expect_object(
        require_field(budget_obj, "budgetValue", "budgets[0]")?,
        "budgets[0].budgetValue",
    )?;
    check_keys(
        budget_value,
        &["monetaryBudgetValue"],
        &[],
        "budgets[0].budgetValue",
    )?;

    let monetary_budget_value = expect_object(
        require_field(
            budget_value,
            "monetaryBudgetValue",
            "budgets[0].budgetValue",
        )?,
        "budgets[0].budgetValue.monetaryBudgetValue",
    )?;
    check_keys(
        monetary_budget_value,
        &["monetaryBudget"],
        &["marketplaceSettings"],
        "budgets[0].budgetValue.monetaryBudgetValue",
    )?;

    let monetary_budget = expect_object(
        require_field(
            monetary_budget_value,
            "monetaryBudget",
            "budgets[0].budgetValue.monetaryBudgetValue",
        )?,
        "budgets[0].budgetValue.monetaryBudgetValue.monetaryBudget",
    )?;
    check_keys(
        monetary_budget,
        &["value"],
        &[],
        "budgets[0].budgetValue.monetaryBudgetValue.monetaryBudget",
    )?;

    let value_field = require_field(
        monetary_budget,
        "value",
        "budgets[0].budgetValue.monetaryBudgetValue.monetaryBudget",
    )?;
    let new_budget_cents = json_number_to_cents(value_field)?;

    Ok(ParsedBudgetUpdate {
        advertiser_account_id,
        campaign_id,
        new_budget_cents,
    })
}

fn parse_bid_update_body(
    body: &Map<String, Value>,
    expected_advertiser_account_id: &str,
) -> Result<ParsedBidUpdate, ArgsError> {
    check_keys(body, &["accessRequestedAccount", "targets"], &[], "body")?;
    let advertiser_account_id = parse_access_requested_account(
        require_field(body, "accessRequestedAccount", "body")?,
        expected_advertiser_account_id,
    )?;

    let target = expect_single_element(require_field(body, "targets", "body")?, "targets")?;
    let target_obj = expect_object(target, "targets[0]")?;
    check_keys(target_obj, &["targetId", "bid"], &[], "targets[0]")?;

    let target_id = expect_id_string(
        require_field(target_obj, "targetId", "targets[0]")?,
        "targets[0].targetId",
    )?;

    let bid_obj = expect_object(
        require_field(target_obj, "bid", "targets[0]")?,
        "targets[0].bid",
    )?;
    check_keys(
        bid_obj,
        &["bid"],
        &["marketplaceSettings"],
        "targets[0].bid",
    )?;

    let bid_value = require_field(bid_obj, "bid", "targets[0].bid")?;
    let new_bid_cents = json_number_to_cents(bid_value)?;

    Ok(ParsedBidUpdate {
        advertiser_account_id,
        target_id,
        new_bid_cents,
    })
}

fn parse_delete_campaign_body(
    body: &Map<String, Value>,
    expected_advertiser_account_id: &str,
) -> Result<ParsedCampaignDelete, ArgsError> {
    check_keys(
        body,
        &["accessRequestedAccount", "campaignIds"],
        &[],
        "body",
    )?;
    let advertiser_account_id = parse_access_requested_account(
        require_field(body, "accessRequestedAccount", "body")?,
        expected_advertiser_account_id,
    )?;

    let campaign_id_val =
        expect_single_element(require_field(body, "campaignIds", "body")?, "campaignIds")?;
    let campaign_id = expect_id_string(campaign_id_val, "campaignIds[0]")?;

    Ok(ParsedCampaignDelete {
        advertiser_account_id,
        campaign_id,
    })
}

fn parse_access_requested_account(
    value: &Value,
    expected_advertiser_account_id: &str,
) -> Result<String, ArgsError> {
    let obj = expect_object(value, "body.accessRequestedAccount")?;
    for key in obj.keys() {
        if key != "advertiserAccountId" {
            return Err(ArgsError::DisallowedField(format!(
                "accessRequestedAccount.{key} (only advertiserAccountId shape is supported)"
            )));
        }
    }
    let account_id = expect_id_string(
        require_field(obj, "advertiserAccountId", "body.accessRequestedAccount")?,
        "body.accessRequestedAccount.advertiserAccountId",
    )?;
    if expected_advertiser_account_id.is_empty() || account_id != expected_advertiser_account_id {
        return Err(ArgsError::AdvertiserAccountMismatch);
    }
    Ok(account_id)
}

fn expect_object<'a>(value: &'a Value, ctx: &str) -> Result<&'a Map<String, Value>, ArgsError> {
    value
        .as_object()
        .ok_or_else(|| ArgsError::InvalidStructure(format!("{ctx} must be a JSON object")))
}

fn require_field<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
    ctx: &str,
) -> Result<&'a Value, ArgsError> {
    obj.get(field).ok_or_else(|| {
        ArgsError::InvalidStructure(format!("missing required field '{field}' in {ctx}"))
    })
}

fn check_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    disallowed: &[&str],
    ctx: &str,
) -> Result<(), ArgsError> {
    for key in obj.keys() {
        if disallowed.contains(&key.as_str()) {
            return Err(ArgsError::DisallowedField(key.clone()));
        }
    }
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ArgsError::InvalidStructure(format!(
                "unknown field '{key}' in {ctx}"
            )));
        }
    }
    Ok(())
}

fn expect_single_element<'a>(value: &'a Value, kind: &'static str) -> Result<&'a Value, ArgsError> {
    let arr = value
        .as_array()
        .ok_or_else(|| ArgsError::InvalidStructure(format!("{kind} must be a JSON array")))?;
    if arr.len() != 1 {
        return Err(ArgsError::BatchDenied {
            kind,
            count: arr.len(),
        });
    }
    Ok(&arr[0])
}

fn expect_id_string(value: &Value, ctx: &str) -> Result<String, ArgsError> {
    let s = value
        .as_str()
        .ok_or_else(|| ArgsError::InvalidStructure(format!("{ctx} must be a string")))?;
    if s.is_empty() || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ArgsError::InvalidStructure(format!(
            "{ctx} must be non-empty without whitespace or control characters"
        )));
    }
    Ok(s.to_owned())
}

/// Parses a strict JSON-format decimal string into a [`Decimal`] with zero silent rounding.
fn parse_strict_decimal(raw: &str) -> Result<Decimal, ArgsError> {
    if raw.is_empty() {
        return Err(ArgsError::InvalidMoney("empty monetary amount".to_owned()));
    }

    let (mantissa_str, exp_opt) = match raw.find(['e', 'E']) {
        Some(idx) => (&raw[..idx], Some(&raw[idx + 1..])),
        None => (raw, None),
    };

    validate_mantissa_grammar(mantissa_str)?;

    let mut decimal = Decimal::from_str_exact(mantissa_str)
        .map_err(|err| ArgsError::InvalidMoney(format!("invalid decimal '{raw}': {err}")))?;

    if let Some(exp_str) = exp_opt {
        let exp = parse_exponent(exp_str)?;
        decimal = apply_decimal_exponent(decimal, exp)?;
    }

    Ok(decimal)
}

fn validate_mantissa_grammar(mantissa: &str) -> Result<(), ArgsError> {
    let unsigned = mantissa.strip_prefix('-').unwrap_or(mantissa);
    if unsigned.is_empty() {
        return Err(ArgsError::InvalidMoney(
            "monetary mantissa cannot be empty".to_owned(),
        ));
    }

    let mut parts = unsigned.split('.');
    let int_part = parts.next().unwrap_or("");
    let frac_part = parts.next();
    if parts.next().is_some() {
        return Err(ArgsError::InvalidMoney(
            "monetary amount contains multiple decimal points".to_owned(),
        ));
    }

    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ArgsError::InvalidMoney(
            "monetary integer part must contain ASCII digits only".to_owned(),
        ));
    }
    if let Some(frac) = frac_part
        && (frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(ArgsError::InvalidMoney(
            "monetary fractional part must contain ASCII digits only".to_owned(),
        ));
    }
    Ok(())
}

fn parse_exponent(exp_str: &str) -> Result<i32, ArgsError> {
    if exp_str.is_empty() {
        return Err(ArgsError::InvalidMoney(
            "missing exponent digits".to_owned(),
        ));
    }
    let (neg, digits) = if let Some(rest) = exp_str.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = exp_str.strip_prefix('+') {
        (false, rest)
    } else {
        (false, exp_str)
    };

    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ArgsError::InvalidMoney(
            "exponent must contain ASCII digits only".to_owned(),
        ));
    }

    let magnitude: i32 = digits
        .parse()
        .map_err(|_| ArgsError::InvalidMoney("exponent out of range".to_owned()))?;
    if neg {
        magnitude
            .checked_neg()
            .ok_or_else(|| ArgsError::InvalidMoney("exponent out of range".to_owned()))
    } else {
        Ok(magnitude)
    }
}

fn apply_decimal_exponent(mut decimal: Decimal, exp: i32) -> Result<Decimal, ArgsError> {
    if decimal.is_zero() || exp == 0 {
        return Ok(decimal);
    }

    decimal = decimal.normalize();
    let current_scale = i32::try_from(decimal.scale()).unwrap_or(i32::MAX);
    let target_scale = current_scale
        .checked_sub(exp)
        .ok_or_else(|| ArgsError::InvalidMoney("decimal exponent overflow".to_owned()))?;

    if target_scale > 2 {
        return Err(ArgsError::InvalidMoney(
            "monetary amount cannot have more than two decimal places".to_owned(),
        ));
    }

    if target_scale >= 0 {
        let new_scale = u32::try_from(target_scale)
            .map_err(|_| ArgsError::InvalidMoney("invalid decimal scale".to_owned()))?;
        let mantissa = decimal.mantissa();
        Decimal::try_from_i128_with_scale(mantissa, new_scale)
            .map_err(|err| ArgsError::InvalidMoney(format!("decimal scale error: {err}")))
    } else {
        // Negative target_scale means we need to multiply the integer value by 10^(-target_scale).
        let shift = target_scale
            .checked_neg()
            .ok_or_else(|| ArgsError::InvalidMoney("decimal exponent overflow".to_owned()))?;
        if shift > 29 {
            return Err(ArgsError::InvalidMoney(
                "monetary amount overflows range".to_owned(),
            ));
        }
        let mut out = Decimal::try_from_i128_with_scale(decimal.mantissa(), 0)
            .map_err(|err| ArgsError::InvalidMoney(format!("decimal mantissa error: {err}")))?;
        for _ in 0..shift {
            out = out.checked_mul(Decimal::TEN).ok_or_else(|| {
                ArgsError::InvalidMoney("monetary amount overflows range".to_owned())
            })?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn review_parse_guarded_args_str_rejects_f64_subcent_rounding() {
        let budget_json = r#"{
            "body": {
                "accessRequestedAccount": { "advertiserAccountId": "amzn1.ads-account.g.x" },
                "campaigns": [{
                    "campaignId": "camp-1",
                    "budgets": [{
                        "budgetType": "MONETARY",
                        "recurrenceTimePeriod": "DAILY",
                        "budgetValue": {
                            "monetaryBudgetValue": {
                                "monetaryBudget": { "value": 25.0000000000000001 }
                            }
                        }
                    }]
                }]
            }
        }"#;
        let err = parse_guarded_args_str(
            "campaign_management-update_campaign_budget",
            budget_json,
            "amzn1.ads-account.g.x",
        )
        .expect_err("sub-cent JSON number 25.0000000000000001 must NOT silently round via f64");
        assert!(
            matches!(err, ArgsError::InvalidMoney(_)),
            "expected InvalidMoney, got {err:?}"
        );

        let bid_json = r#"{
            "body": {
                "accessRequestedAccount": { "advertiserAccountId": "amzn1.ads-account.g.x" },
                "targets": [{
                    "targetId": "tgt-1",
                    "bid": { "bid": 1.25000000000000001 }
                }]
            }
        }"#;
        let err = parse_guarded_args_str(
            "campaign_management-update_target_bid",
            bid_json,
            "amzn1.ads-account.g.x",
        )
        .expect_err("sub-cent JSON number 1.25000000000000001 must NOT silently round via f64");
        assert!(
            matches!(err, ArgsError::InvalidMoney(_)),
            "expected InvalidMoney, got {err:?}"
        );
    }
}
