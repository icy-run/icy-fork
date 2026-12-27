//! Fail-closed "is it looser?" comparison and stricter clamping for `[amazon_ads]` in `icy.toml`.
//!
//! Security invariants:
//! - Compares a candidate `[amazon_ads]` configuration against the last externally sealed
//!   accepted baseline (`ads_config_baseline`).
//! - Covers limits (`context_max_age_secs`, `stage_ttl_secs`, `min_daily_budget_cents`,
//!   `max_daily_budget_cents`, `max_cpc_cents`, `max_account_budget_increase_24h_cents`,
//!   `max_account_bid_increases_24h`, `outside_check_secs`), `allowed_portfolio_ids`,
//!   `accounts`, `agents`, and `security_keys` (including `allowed_aaguids`,
//!   `attestation_ca_file` path, and optional CA file content SHA-256).
//! - Any unknown or newly introduced setting not explicitly listed here counts as **looser**
//!   unless identical to the baseline.
//! - Tightening applies immediately; loosening is held back to the stricter value or list
//!   intersection until explicitly accepted through two-person (or 24-hour solo) governance.

use std::collections::BTreeSet;

use icy_config::AmazonAdsConfig;
use icy_guard::canonical_jcs_bytes;
use icy_guard::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// One detected loosening difference between the sealed baseline and the current `icy.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigLooseningDiff {
    /// Dotted setting path (e.g. `"accounts.acme.max_daily_budget_cents"`).
    pub path: String,
    /// Secret-free human-readable description of the loosening change.
    pub detail: String,
}

/// Result of comparing raw JSON representations of `[amazon_ads]` baseline vs candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigReconcileValueResult {
    /// Clamped JSON configuration holding back every loosening while applying tightenings at once.
    pub effective_value: Value,
    /// All detected loosening changes (empty iff candidate is equal or strictly tighter).
    pub loosening_diffs: Vec<ConfigLooseningDiff>,
    /// Dotted paths where candidate strictly tightened the baseline.
    pub tightened_paths: Vec<String>,
    /// Whether new hardware key enrolments must be blocked until accepted (e.g. CA changed or
    /// AAGUID intersection became empty or `security_keys` newly enabled).
    pub disable_new_enrolments: bool,
    /// Whether an unknown/new setting could not be safely held back without refusing increases.
    pub has_unclampable_unknown: bool,
}

impl ConfigReconcileValueResult {
    /// Returns `true` if the candidate configuration loosens the baseline anywhere.
    #[must_use]
    pub fn is_looser(&self) -> bool {
        !self.loosening_diffs.is_empty()
    }

    /// Returns `true` if the candidate configuration ONLY tightens the baseline (no loosenings).
    #[must_use]
    pub fn is_pure_tightening(&self) -> bool {
        self.loosening_diffs.is_empty() && !self.tightened_paths.is_empty()
    }
}

/// Typed reconciliation outcome ready for [`crate::ads::service::AdsService`] at startup.
#[derive(Clone, Debug)]
pub struct ConfigReconcileOutcome {
    /// Effective [`AmazonAdsConfig`] using the stricter value of each limit / list.
    pub effective_config: AmazonAdsConfig,
    /// All detected loosening changes waiting for two-person / 24-hour acceptance.
    pub loosening_diffs: Vec<ConfigLooseningDiff>,
    /// Dotted paths where candidate strictly tightened the baseline.
    pub tightened_paths: Vec<String>,
    /// Whether new hardware key enrolments must be disabled until the config change is accepted.
    pub disable_new_enrolments: bool,
    /// Whether all budget/bid increases must be refused until accepted (fail-closed fallback when
    /// an unknown required setting cannot be clamped back).
    pub must_refuse_increases: bool,
}

impl ConfigReconcileOutcome {
    /// Returns `true` if the candidate configuration is looser anywhere.
    #[must_use]
    pub fn is_looser(&self) -> bool {
        !self.loosening_diffs.is_empty()
    }

    /// Returns `true` if the candidate configuration strictly tightened the baseline with zero
    /// loosenings.
    #[must_use]
    pub fn is_pure_tightening(&self) -> bool {
        self.loosening_diffs.is_empty() && !self.tightened_paths.is_empty()
    }
}

/// Serializes `config` into canonical RFC 8785 JCS JSON and returns `(jcs_string, sha256_hex)`.
pub fn canonical_config_snapshot(config: &AmazonAdsConfig) -> Result<(String, String), String> {
    let bytes = canonical_jcs_bytes(config)
        .map_err(|e| format!("failed to canonicalize [amazon_ads] config: {e}"))?;
    let sha = sha256_hex(&bytes);
    let jcs = String::from_utf8(bytes)
        .map_err(|e| format!("canonical [amazon_ads] config was not valid UTF-8: {e}"))?;
    Ok((jcs, sha))
}

/// Compares a typed candidate [`AmazonAdsConfig`] against a sealed baseline JCS JSON string,
/// clamping every loosening back to the stricter value while applying tightenings immediately.
pub fn reconcile_amazon_ads_config(
    baseline_jcs: &str,
    candidate: &AmazonAdsConfig,
    baseline_ca_sha256: Option<&str>,
    candidate_ca_sha256: Option<&str>,
) -> Result<ConfigReconcileOutcome, String> {
    let baseline_val: Value = serde_json::from_str(baseline_jcs)
        .map_err(|e| format!("sealed config baseline JSON is corrupt: {e}"))?;
    if !baseline_val.is_object() {
        return Err("sealed config baseline JSON is not an object".to_owned());
    }
    let candidate_val = serde_json::to_value(candidate)
        .map_err(|e| format!("failed to serialize candidate [amazon_ads] config: {e}"))?;

    let value_res = reconcile_config_values(
        &baseline_val,
        &candidate_val,
        baseline_ca_sha256,
        candidate_ca_sha256,
    )?;

    let (effective_config, must_refuse_increases, force_disable_enrolments) =
        match serde_json::from_value::<AmazonAdsConfig>(value_res.effective_value) {
            Ok(cfg) => (cfg, value_res.has_unclampable_unknown, false),
            Err(err) => {
                // Fail closed if a newly introduced required field in `AmazonAdsConfig` was absent
                // in an older baseline and prevented clamped deserialization: refuse increases and
                // block new key enrolments until the new config is explicitly accepted.
                tracing::warn!(
                    error = %err,
                    "clamped [amazon_ads] baseline could not deserialize into current struct; refusing increases and enrolments until accepted"
                );
                (candidate.clone(), true, true)
            }
        };

    Ok(ConfigReconcileOutcome {
        effective_config,
        loosening_diffs: value_res.loosening_diffs,
        tightened_paths: value_res.tightened_paths,
        disable_new_enrolments: value_res.disable_new_enrolments || force_disable_enrolments,
        must_refuse_increases,
    })
}

/// Pure JSON-level comparison of a sealed `[amazon_ads]` baseline against a candidate config.
///
/// Works directly on JSON objects so both current fields, upcoming fields from parallel jobs
/// (`max_account_budget_increase_24h_cents`, `max_account_bid_increases_24h`,
/// `outside_check_secs`), and any unknown/future limit fields are checked fail-closed.
pub fn reconcile_config_values(
    baseline: &Value,
    candidate: &Value,
    baseline_ca_sha256: Option<&str>,
    candidate_ca_sha256: Option<&str>,
) -> Result<ConfigReconcileValueResult, String> {
    let base_obj = baseline
        .as_object()
        .ok_or_else(|| "baseline config must be a JSON object".to_owned())?;
    let cand_obj = candidate
        .as_object()
        .ok_or_else(|| "candidate config must be a JSON object".to_owned())?;

    let mut effective = Map::new();
    let mut diffs = Vec::new();
    let mut tightened = Vec::new();
    let mut disable_new_enrolments = false;
    let mut has_unclampable_unknown = false;

    let all_keys: BTreeSet<&str> = base_obj
        .keys()
        .chain(cand_obj.keys())
        .map(String::as_str)
        .collect();

    for key in all_keys {
        let base_v = base_obj.get(key);
        let cand_v = cand_obj.get(key);

        match key {
            "context_file" => {
                reconcile_exact_field(
                    "context_file",
                    base_v,
                    cand_v,
                    &mut effective,
                    &mut diffs,
                    &mut has_unclampable_unknown,
                );
            }
            "context_max_age_secs" | "stage_ttl_secs" | "outside_check_secs" => {
                reconcile_lower_is_stricter_required(
                    key,
                    key,
                    base_v,
                    cand_v,
                    &mut effective,
                    &mut diffs,
                    &mut tightened,
                    &mut has_unclampable_unknown,
                );
            }
            "accounts" => {
                let eff_accounts = reconcile_accounts_map(
                    base_v,
                    cand_v,
                    &mut diffs,
                    &mut tightened,
                    &mut has_unclampable_unknown,
                )?;
                effective.insert("accounts".to_owned(), Value::Object(eff_accounts));
            }
            "agents" => {
                let eff_agents = reconcile_agents_map(
                    base_v,
                    cand_v,
                    &mut diffs,
                    &mut tightened,
                    &mut has_unclampable_unknown,
                )?;
                effective.insert("agents".to_owned(), Value::Object(eff_agents));
            }
            "security_keys" => {
                let eff_sk = reconcile_security_keys(
                    base_v,
                    cand_v,
                    baseline_ca_sha256,
                    candidate_ca_sha256,
                    &mut diffs,
                    &mut tightened,
                    &mut disable_new_enrolments,
                );
                if let Some(v) = eff_sk {
                    effective.insert("security_keys".to_owned(), v);
                }
            }
            unknown => {
                reconcile_unknown_field(
                    unknown,
                    unknown,
                    base_v,
                    cand_v,
                    &mut effective,
                    &mut diffs,
                    &mut has_unclampable_unknown,
                );
            }
        }
    }

    Ok(ConfigReconcileValueResult {
        effective_value: Value::Object(effective),
        loosening_diffs: diffs,
        tightened_paths: tightened,
        disable_new_enrolments,
        has_unclampable_unknown,
    })
}

fn reconcile_accounts_map(
    base_v: Option<&Value>,
    cand_v: Option<&Value>,
    diffs: &mut Vec<ConfigLooseningDiff>,
    tightened: &mut Vec<String>,
    has_unclampable_unknown: &mut bool,
) -> Result<Map<String, Value>, String> {
    let base_map = base_v
        .and_then(Value::as_object)
        .ok_or_else(|| "baseline.accounts must be a JSON object".to_owned())?;
    let cand_map = cand_v
        .and_then(Value::as_object)
        .ok_or_else(|| "candidate.accounts must be a JSON object".to_owned())?;

    let mut effective_accounts = Map::new();
    let all_ids: BTreeSet<&str> = base_map
        .keys()
        .chain(cand_map.keys())
        .map(String::as_str)
        .collect();

    for acct_id in all_ids {
        let path_prefix = format!("accounts.{acct_id}");
        match (base_map.get(acct_id), cand_map.get(acct_id)) {
            (None, Some(_)) => {
                diffs.push(ConfigLooseningDiff {
                    path: path_prefix,
                    detail: format!("new account '{acct_id}' added; blocked until accepted"),
                });
            }
            (Some(_), None) => {
                tightened.push(path_prefix);
            }
            (Some(b_val), Some(c_val)) => {
                let b_obj = b_val
                    .as_object()
                    .ok_or_else(|| format!("baseline {path_prefix} must be an object"))?;
                let c_obj = c_val
                    .as_object()
                    .ok_or_else(|| format!("candidate {path_prefix} must be an object"))?;
                let eff_acct = reconcile_single_account(
                    &path_prefix,
                    b_obj,
                    c_obj,
                    diffs,
                    tightened,
                    has_unclampable_unknown,
                );
                effective_accounts.insert(acct_id.to_owned(), Value::Object(eff_acct));
            }
            (None, None) => {}
        }
    }

    Ok(effective_accounts)
}

fn reconcile_single_account(
    prefix: &str,
    base_obj: &Map<String, Value>,
    cand_obj: &Map<String, Value>,
    diffs: &mut Vec<ConfigLooseningDiff>,
    tightened: &mut Vec<String>,
    has_unclampable_unknown: &mut bool,
) -> Map<String, Value> {
    let mut effective = Map::new();
    let all_keys: BTreeSet<&str> = base_obj
        .keys()
        .chain(cand_obj.keys())
        .map(String::as_str)
        .collect();

    for key in all_keys {
        let path = format!("{prefix}.{key}");
        let base_v = base_obj.get(key);
        let cand_v = cand_obj.get(key);

        match key {
            // Account identity & credential env bindings: any change is loosening.
            "upstream"
            | "profile_id"
            | "advertiser_account_id"
            | "client_id_env"
            | "client_secret_env"
            | "refresh_token_env" => {
                reconcile_exact_field(
                    key,
                    base_v,
                    cand_v,
                    &mut effective,
                    diffs,
                    has_unclampable_unknown,
                );
                // Replace the short path pushed by reconcile_exact_field with the full dotted path.
                if let Some(last) = diffs.last_mut()
                    && last.path == key
                {
                    last.path = path;
                }
            }
            "allowed_portfolio_ids" => {
                let eff_list = reconcile_string_allowlist(
                    &path,
                    base_v,
                    cand_v,
                    false,
                    diffs,
                    tightened,
                    has_unclampable_unknown,
                );
                effective.insert(key.to_owned(), Value::Array(eff_list));
            }
            "min_daily_budget_cents" => {
                reconcile_higher_is_stricter_required(
                    key,
                    &path,
                    base_v,
                    cand_v,
                    &mut effective,
                    diffs,
                    tightened,
                    has_unclampable_unknown,
                );
            }
            "max_daily_budget_cents" | "max_cpc_cents" | "max_account_bid_increases_24h" => {
                reconcile_lower_is_stricter_required(
                    key,
                    &path,
                    base_v,
                    cand_v,
                    &mut effective,
                    diffs,
                    tightened,
                    has_unclampable_unknown,
                );
            }
            "max_account_budget_increase_24h_cents" => {
                reconcile_optional_lower_is_stricter(
                    key,
                    &path,
                    base_v,
                    cand_v,
                    &mut effective,
                    diffs,
                    tightened,
                    has_unclampable_unknown,
                );
            }
            unknown => {
                reconcile_unknown_field(
                    unknown,
                    &path,
                    base_v,
                    cand_v,
                    &mut effective,
                    diffs,
                    has_unclampable_unknown,
                );
            }
        }
    }

    // Keep effective [min_daily_budget_cents, max_daily_budget_cents] valid and strictly inside
    // the sealed [base_min, base_max] interval: NEVER lower eff_min below base_min or raise
    // eff_max above base_max.
    if let (Some(eff_min), Some(eff_max)) = (
        effective
            .get("min_daily_budget_cents")
            .and_then(Value::as_i64),
        effective
            .get("max_daily_budget_cents")
            .and_then(Value::as_i64),
    ) && eff_min > eff_max
        && let Some(base_min) = base_obj
            .get("min_daily_budget_cents")
            .and_then(Value::as_i64)
    {
        if eff_max < base_min {
            let clamped_min = eff_min.max(base_min);
            let clamped_max = base_obj
                .get("max_daily_budget_cents")
                .and_then(Value::as_i64)
                .map_or(clamped_min, |base_max| clamped_min.min(base_max));
            effective.insert(
                "min_daily_budget_cents".to_owned(),
                Value::from(clamped_max),
            );
            effective.insert(
                "max_daily_budget_cents".to_owned(),
                Value::from(clamped_max),
            );
        } else {
            effective.insert(
                "min_daily_budget_cents".to_owned(),
                Value::from(eff_max.max(base_min)),
            );
        }
    }

    effective
}

fn reconcile_agents_map(
    base_v: Option<&Value>,
    cand_v: Option<&Value>,
    diffs: &mut Vec<ConfigLooseningDiff>,
    tightened: &mut Vec<String>,
    _has_unclampable_unknown: &mut bool,
) -> Result<Map<String, Value>, String> {
    let base_map = base_v
        .and_then(Value::as_object)
        .ok_or_else(|| "baseline.agents must be a JSON object".to_owned())?;
    let cand_map = cand_v
        .and_then(Value::as_object)
        .ok_or_else(|| "candidate.agents must be a JSON object".to_owned())?;

    let mut effective_agents = Map::new();
    let all_ids: BTreeSet<&str> = base_map
        .keys()
        .chain(cand_map.keys())
        .map(String::as_str)
        .collect();

    for agent_id in all_ids {
        let path = format!("agents.{agent_id}");
        match (base_map.get(agent_id), cand_map.get(agent_id)) {
            (None, Some(_)) => {
                diffs.push(ConfigLooseningDiff {
                    path,
                    detail: format!("new agent '{agent_id}' added; blocked until accepted"),
                });
            }
            (Some(_), None) => {
                tightened.push(path);
            }
            (Some(b_val), Some(c_val)) => {
                if b_val == c_val {
                    effective_agents.insert(agent_id.to_owned(), b_val.clone());
                } else {
                    diffs.push(ConfigLooseningDiff {
                        path,
                        detail: format!(
                            "agent '{agent_id}' binding changed; keeping accepted binding until approved"
                        ),
                    });
                    effective_agents.insert(agent_id.to_owned(), b_val.clone());
                }
            }
            (None, None) => {}
        }
    }

    Ok(effective_agents)
}

fn reconcile_security_keys(
    base_v: Option<&Value>,
    cand_v: Option<&Value>,
    baseline_ca_sha256: Option<&str>,
    candidate_ca_sha256: Option<&str>,
    diffs: &mut Vec<ConfigLooseningDiff>,
    tightened: &mut Vec<String>,
    disable_new_enrolments: &mut bool,
) -> Option<Value> {
    let base_opt = base_v.filter(|v| !v.is_null());
    let cand_opt = cand_v.filter(|v| !v.is_null());

    match (base_opt, cand_opt) {
        (None, None) => None,
        (Some(_), None) => {
            tightened.push("security_keys".to_owned());
            *disable_new_enrolments = true;
            None
        }
        (None, Some(_)) => {
            diffs.push(ConfigLooseningDiff {
                path: "security_keys".to_owned(),
                detail: "security_keys newly added; blocked until accepted".to_owned(),
            });
            *disable_new_enrolments = true;
            None
        }
        (Some(b_val), Some(c_val)) => {
            let (Some(b_obj), Some(c_obj)) = (b_val.as_object(), c_val.as_object()) else {
                diffs.push(ConfigLooseningDiff {
                    path: "security_keys".to_owned(),
                    detail: "security_keys malformed; blocking new enrolments until accepted"
                        .to_owned(),
                });
                *disable_new_enrolments = true;
                return None;
            };

            let mut eff = Map::new();
            let mut dummy_unknown = false;
            let all_keys: BTreeSet<&str> = b_obj
                .keys()
                .chain(c_obj.keys())
                .map(String::as_str)
                .collect();

            for key in all_keys {
                let path = format!("security_keys.{key}");
                let bv = b_obj.get(key);
                let cv = c_obj.get(key);
                match key {
                    "allowed_aaguids" => {
                        let list = reconcile_string_allowlist(
                            &path,
                            bv,
                            cv,
                            true,
                            diffs,
                            tightened,
                            &mut dummy_unknown,
                        );
                        if list.is_empty() {
                            *disable_new_enrolments = true;
                        }
                        eff.insert(key.to_owned(), Value::Array(list));
                    }
                    "attestation_ca_file" => {
                        if bv != cv {
                            diffs.push(ConfigLooseningDiff {
                                path: path.clone(),
                                detail: "attestation_ca_file changed; keeping previous path and blocking new enrolments until accepted"
                                    .to_owned(),
                            });
                            *disable_new_enrolments = true;
                        }
                        if let Some(b_ca) = bv {
                            eff.insert(key.to_owned(), b_ca.clone());
                        }
                    }
                    unknown => {
                        if bv != cv {
                            diffs.push(ConfigLooseningDiff {
                                path,
                                detail: format!(
                                    "unknown security_keys setting '{unknown}' changed; treated as looser"
                                ),
                            });
                            *disable_new_enrolments = true;
                        }
                        if let Some(b_unk) = bv {
                            eff.insert(unknown.to_owned(), b_unk.clone());
                        }
                    }
                }
            }

            // Detect in-place edits or presence changes to the attestation CA PEM file even when
            // its path stayed identical.
            if baseline_ca_sha256 != candidate_ca_sha256 {
                diffs.push(ConfigLooseningDiff {
                    path: "security_keys.attestation_ca_file".to_owned(),
                    detail: "attestation_ca_file contents changed since last acceptance; blocking new enrolments until accepted"
                        .to_owned(),
                });
                *disable_new_enrolments = true;
            }

            Some(Value::Object(eff))
        }
    }
}

fn reconcile_string_allowlist(
    path: &str,
    base_v: Option<&Value>,
    cand_v: Option<&Value>,
    case_insensitive: bool,
    diffs: &mut Vec<ConfigLooseningDiff>,
    tightened: &mut Vec<String>,
    has_unclampable_unknown: &mut bool,
) -> Vec<Value> {
    let normalize = |s: &str| {
        if case_insensitive {
            s.to_ascii_lowercase()
        } else {
            s.to_owned()
        }
    };

    let (Some(b_arr), Some(c_arr)) = (
        base_v.and_then(Value::as_array),
        cand_v.and_then(Value::as_array),
    ) else {
        diffs.push(ConfigLooseningDiff {
            path: path.to_owned(),
            detail: "allowlist missing or malformed; keeping accepted list until approved"
                .to_owned(),
        });
        *has_unclampable_unknown = true;
        return base_v
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
    };

    let b_strs: Vec<String> = b_arr
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let c_strs: Vec<String> = c_arr
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    if b_strs.len() != b_arr.len() || c_strs.len() != c_arr.len() {
        diffs.push(ConfigLooseningDiff {
            path: path.to_owned(),
            detail: "allowlist contains non-string entries; keeping accepted list".to_owned(),
        });
        *has_unclampable_unknown = true;
        return b_arr.clone();
    }

    let b_norm: BTreeSet<String> = b_strs.iter().map(|s| normalize(s)).collect();
    let c_norm: BTreeSet<String> = c_strs.iter().map(|s| normalize(s)).collect();

    let added: Vec<String> = c_strs
        .iter()
        .filter(|s| !b_norm.contains(&normalize(s)))
        .cloned()
        .collect();
    let removed: Vec<String> = b_strs
        .iter()
        .filter(|s| !c_norm.contains(&normalize(s)))
        .cloned()
        .collect();

    if !added.is_empty() {
        diffs.push(ConfigLooseningDiff {
            path: path.to_owned(),
            detail: format!(
                "added {} allowlist entr{} ({}); holding back until accepted",
                added.len(),
                if added.len() == 1 { "y" } else { "ies" },
                added.join(", ")
            ),
        });
    }
    if !removed.is_empty() {
        tightened.push(path.to_owned());
    }

    // Intersection: applies removals (tightening) immediately while holding back additions (loosening).
    b_strs
        .into_iter()
        .filter(|s| c_norm.contains(&normalize(s)))
        .map(Value::String)
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn reconcile_lower_is_stricter_required(
    key: &str,
    path: &str,
    base_v: Option<&Value>,
    cand_v: Option<&Value>,
    effective: &mut Map<String, Value>,
    diffs: &mut Vec<ConfigLooseningDiff>,
    tightened: &mut Vec<String>,
    has_unclampable_unknown: &mut bool,
) {
    match (
        base_v.and_then(value_as_i128),
        cand_v.and_then(value_as_i128),
    ) {
        (Some(b), Some(c)) => {
            if c > b {
                diffs.push(ConfigLooseningDiff {
                    path: path.to_owned(),
                    detail: format!("raised from {b} to {c}; clamping to stricter {b}"),
                });
                effective.insert(key.to_owned(), base_v.expect("base").clone());
            } else if c < b {
                tightened.push(path.to_owned());
                effective.insert(key.to_owned(), cand_v.expect("cand").clone());
            } else {
                effective.insert(key.to_owned(), base_v.expect("base").clone());
            }
        }
        (None, Some(_)) => {
            diffs.push(ConfigLooseningDiff {
                path: path.to_owned(),
                detail:
                    "new limit setting added (not present in sealed baseline); treated as looser"
                        .to_owned(),
            });
            *has_unclampable_unknown = true;
        }
        (Some(_), None) => {
            diffs.push(ConfigLooseningDiff {
                path: path.to_owned(),
                detail: "limit setting removed from config; keeping baseline value until accepted"
                    .to_owned(),
            });
            if let Some(b) = base_v {
                effective.insert(key.to_owned(), b.clone());
            }
        }
        (None, None) => {
            diffs.push(ConfigLooseningDiff {
                path: path.to_owned(),
                detail: "non-integer limit value; treated as looser".to_owned(),
            });
            *has_unclampable_unknown = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile_higher_is_stricter_required(
    key: &str,
    path: &str,
    base_v: Option<&Value>,
    cand_v: Option<&Value>,
    effective: &mut Map<String, Value>,
    diffs: &mut Vec<ConfigLooseningDiff>,
    tightened: &mut Vec<String>,
    has_unclampable_unknown: &mut bool,
) {
    match (
        base_v.and_then(value_as_i128),
        cand_v.and_then(value_as_i128),
    ) {
        (Some(b), Some(c)) => {
            if c < b {
                diffs.push(ConfigLooseningDiff {
                    path: path.to_owned(),
                    detail: format!("lowered from {b} to {c}; clamping to stricter {b}"),
                });
                effective.insert(key.to_owned(), base_v.expect("base").clone());
            } else if c > b {
                tightened.push(path.to_owned());
                effective.insert(key.to_owned(), cand_v.expect("cand").clone());
            } else {
                effective.insert(key.to_owned(), base_v.expect("base").clone());
            }
        }
        (Some(_), None) => {
            diffs.push(ConfigLooseningDiff {
                path: path.to_owned(),
                detail: "lower-bound limit removed; keeping baseline value until accepted"
                    .to_owned(),
            });
            if let Some(b) = base_v {
                effective.insert(key.to_owned(), b.clone());
            }
        }
        (None, Some(_)) | (None, None) => {
            diffs.push(ConfigLooseningDiff {
                path: path.to_owned(),
                detail: "new or non-integer lower-bound limit; treated as looser".to_owned(),
            });
            *has_unclampable_unknown = true;
        }
    }
}

/// Handles optional upper-bound caps where `None` / omitted is the STRICTEST state (refuses all
/// increases, e.g. `max_account_budget_increase_24h_cents`).
#[allow(clippy::too_many_arguments)]
fn reconcile_optional_lower_is_stricter(
    key: &str,
    path: &str,
    base_v: Option<&Value>,
    cand_v: Option<&Value>,
    effective: &mut Map<String, Value>,
    diffs: &mut Vec<ConfigLooseningDiff>,
    tightened: &mut Vec<String>,
    has_unclampable_unknown: &mut bool,
) {
    let b_opt = base_v.filter(|v| !v.is_null());
    let c_opt = cand_v.filter(|v| !v.is_null());

    match (b_opt, c_opt) {
        (None, None) => {}
        (Some(_), None) => {
            tightened.push(path.to_owned());
        }
        (None, Some(c_val)) => {
            let desc = value_as_i128(c_val)
                .map(|n| n.to_string())
                .unwrap_or_else(|| "value".to_owned());
            diffs.push(ConfigLooseningDiff {
                path: path.to_owned(),
                detail: format!(
                    "set to {desc} where sealed baseline left it unset (strictest); holding back until accepted"
                ),
            });
        }
        (Some(b_val), Some(c_val)) => match (value_as_i128(b_val), value_as_i128(c_val)) {
            (Some(b), Some(c)) => {
                if c > b {
                    diffs.push(ConfigLooseningDiff {
                        path: path.to_owned(),
                        detail: format!("raised from {b} to {c}; clamping to stricter {b}"),
                    });
                    effective.insert(key.to_owned(), b_val.clone());
                } else if c < b {
                    tightened.push(path.to_owned());
                    effective.insert(key.to_owned(), c_val.clone());
                } else {
                    effective.insert(key.to_owned(), b_val.clone());
                }
            }
            _ => {
                diffs.push(ConfigLooseningDiff {
                    path: path.to_owned(),
                    detail: "non-integer optional limit; treated as looser".to_owned(),
                });
                effective.insert(key.to_owned(), b_val.clone());
                *has_unclampable_unknown = true;
            }
        },
    }
}

fn reconcile_exact_field(
    key: &str,
    base_v: Option<&Value>,
    cand_v: Option<&Value>,
    effective: &mut Map<String, Value>,
    diffs: &mut Vec<ConfigLooseningDiff>,
    has_unclampable_unknown: &mut bool,
) {
    if base_v == cand_v {
        if let Some(v) = base_v {
            effective.insert(key.to_owned(), v.clone());
        }
    } else {
        diffs.push(ConfigLooseningDiff {
            path: key.to_owned(),
            detail: format!("setting '{key}' changed; keeping accepted value until approved"),
        });
        if let Some(v) = base_v {
            effective.insert(key.to_owned(), v.clone());
        } else {
            *has_unclampable_unknown = true;
        }
    }
}

fn reconcile_unknown_field(
    key: &str,
    path: &str,
    base_v: Option<&Value>,
    cand_v: Option<&Value>,
    effective: &mut Map<String, Value>,
    diffs: &mut Vec<ConfigLooseningDiff>,
    has_unclampable_unknown: &mut bool,
) {
    if base_v == cand_v {
        if let Some(v) = base_v {
            effective.insert(key.to_owned(), v.clone());
        }
        return;
    }

    match (base_v, cand_v) {
        (None, Some(_)) => {
            diffs.push(ConfigLooseningDiff {
                path: path.to_owned(),
                detail: format!(
                    "new unlisted setting '{key}' added; treated as looser until accepted"
                ),
            });
            *has_unclampable_unknown = true;
        }
        (Some(b), Some(_)) => {
            diffs.push(ConfigLooseningDiff {
                path: path.to_owned(),
                detail: format!(
                    "unlisted setting '{key}' changed; treated as looser and held at accepted value"
                ),
            });
            effective.insert(key.to_owned(), b.clone());
        }
        (Some(b), None) => {
            diffs.push(ConfigLooseningDiff {
                path: path.to_owned(),
                detail: format!(
                    "unlisted setting '{key}' removed; treated as looser and held at accepted value"
                ),
            });
            effective.insert(key.to_owned(), b.clone());
        }
        (None, None) => {}
    }
}

fn value_as_i128(v: &Value) -> Option<i128> {
    v.as_i64()
        .map(i128::from)
        .or_else(|| v.as_u64().map(i128::from))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use icy_config::{
        AmazonAdsAccountConfig, AmazonAdsAgentConfig, AmazonAdsConfig, AmazonAdsSecurityKeysConfig,
    };
    use serde_json::json;

    use super::*;

    fn sample_config() -> AmazonAdsConfig {
        let mut accounts = BTreeMap::new();
        accounts.insert(
            "acme".to_owned(),
            AmazonAdsAccountConfig {
                upstream: "amazon_ads_acme".to_owned(),
                profile_id: "123".to_owned(),
                advertiser_account_id: "amzn1.ads-account.g.x".to_owned(),
                client_id_env: "AMZ_ID".to_owned(),
                client_secret_env: "AMZ_SECRET".to_owned(),
                refresh_token_env: "AMZ_REFRESH".to_owned(),
                allowed_portfolio_ids: vec!["p1".to_owned(), "p2".to_owned()],
                min_daily_budget_cents: 100,
                max_daily_budget_cents: 50_000,
                max_cpc_cents: 300,
                max_account_budget_increase_24h_cents: Some(20_000),
                max_account_bid_increases_24h: 20,
            },
        );
        let mut agents = BTreeMap::new();
        agents.insert(
            "ppc-bot".to_owned(),
            AmazonAdsAgentConfig {
                group: "ppc_optimizer".to_owned(),
                account: "acme".to_owned(),
                pinned_profile_id: "123".to_owned(),
            },
        );
        AmazonAdsConfig {
            context_file: PathBuf::from("/var/lib/icy/ads-context.json"),
            context_max_age_secs: 3600,
            stage_ttl_secs: 86_400,
            outside_check_secs: 1800,
            accounts,
            agents,
            security_keys: Some(AmazonAdsSecurityKeysConfig {
                allowed_aaguids: vec!["2fc0579f-8113-47ea-b116-bb5a8db9202a".to_owned()],
                attestation_ca_file: PathBuf::from("/etc/icy/ca.pem"),
            }),
        }
    }

    #[test]
    fn equal_config_has_no_diffs_and_no_tightening() {
        let cfg = sample_config();
        let (jcs, _) = canonical_config_snapshot(&cfg).expect("snapshot");
        let out = reconcile_amazon_ads_config(&jcs, &cfg, Some("aa"), Some("aa")).expect("ok");
        assert!(!out.is_looser());
        assert!(!out.is_pure_tightening());
        assert!(!out.disable_new_enrolments);
        assert!(!out.must_refuse_increases);
        assert_eq!(out.effective_config, cfg);
    }

    #[test]
    fn pure_tightening_applies_immediately() {
        let base = sample_config();
        let (base_jcs, _) = canonical_config_snapshot(&base).expect("snapshot");

        let mut tighter = base.clone();
        tighter.context_max_age_secs = 1800;
        tighter.stage_ttl_secs = 3600;
        let acct = tighter.accounts.get_mut("acme").unwrap();
        acct.min_daily_budget_cents = 500;
        acct.max_daily_budget_cents = 25_000;
        acct.max_cpc_cents = 200;
        acct.allowed_portfolio_ids = vec!["p1".to_owned()];

        let out = reconcile_amazon_ads_config(&base_jcs, &tighter, None, None).expect("ok");
        assert!(!out.is_looser(), "diffs: {:?}", out.loosening_diffs);
        assert!(out.is_pure_tightening());
        assert_eq!(out.effective_config, tighter);
    }

    #[test]
    fn loosening_limits_portfolios_agents_accounts_and_security_keys_are_clamped() {
        let base = sample_config();
        let (base_jcs, _) = canonical_config_snapshot(&base).expect("snapshot");

        let mut looser = base.clone();
        looser.context_max_age_secs = 7200; // looser -> clamped to 3600
        looser.stage_ttl_secs = 100_000; // looser -> clamped to 86400
        looser.context_file = PathBuf::from("/tmp/fake-context.json"); // looser -> clamped
        {
            let acct = looser.accounts.get_mut("acme").unwrap();
            acct.min_daily_budget_cents = 50; // looser -> clamped to 100
            acct.max_daily_budget_cents = 90_000; // looser -> clamped to 50_000
            acct.max_cpc_cents = 200; // tighter -> applied immediately (200)!
            acct.allowed_portfolio_ids = vec!["p1".to_owned(), "p3".to_owned()]; // p2 removed, p3 added -> ["p1"]
        }
        // New account added -> blocked.
        looser
            .accounts
            .insert("sneaky".to_owned(), base.accounts["acme"].clone());
        // New agent added -> blocked.
        looser
            .agents
            .insert("rogue".to_owned(), base.agents["ppc-bot"].clone());
        // New AAGUID added -> blocked.
        looser
            .security_keys
            .as_mut()
            .unwrap()
            .allowed_aaguids
            .push("f8a011f3-8c0a-4d15-8006-17111f9edc7d".to_owned());

        let out = reconcile_amazon_ads_config(&base_jcs, &looser, Some("h1"), Some("h2"))
            .expect("reconcile");
        assert!(out.is_looser());
        assert!(out.disable_new_enrolments);

        let eff = &out.effective_config;
        assert_eq!(eff.context_max_age_secs, 3600);
        assert_eq!(eff.stage_ttl_secs, 86_400);
        assert_eq!(eff.context_file, base.context_file);
        assert!(!eff.accounts.contains_key("sneaky"));
        assert!(!eff.agents.contains_key("rogue"));
        let eff_acme = &eff.accounts["acme"];
        assert_eq!(eff_acme.min_daily_budget_cents, 100);
        assert_eq!(eff_acme.max_daily_budget_cents, 50_000);
        assert_eq!(eff_acme.max_cpc_cents, 200);
        assert_eq!(eff_acme.allowed_portfolio_ids, vec!["p1".to_owned()]);
        assert_eq!(
            eff.security_keys.as_ref().unwrap().allowed_aaguids,
            vec!["2fc0579f-8113-47ea-b116-bb5a8db9202a".to_owned()]
        );
    }

    #[test]
    fn handles_limits_branch_settings_and_treats_unknown_or_new_limits_as_looser() {
        let base = json!({
            "context_file": "/var/lib/icy/ctx.json",
            "context_max_age_secs": 3600,
            "stage_ttl_secs": 86400,
            "accounts": {
                "acme": {
                    "upstream": "amazon_ads_acme",
                    "profile_id": "123",
                    "advertiser_account_id": "acct-1",
                    "client_id_env": "CID",
                    "client_secret_env": "CS",
                    "refresh_token_env": "RT",
                    "allowed_portfolio_ids": ["p1"],
                    "min_daily_budget_cents": 100,
                    "max_daily_budget_cents": 50000,
                    "max_cpc_cents": 300,
                    "max_account_budget_increase_24h_cents": null,
                    "max_account_bid_increases_24h": 20,
                    "custom_existing_limit": 10
                }
            },
            "agents": {}
        });

        // 1. Setting max_account_budget_increase_24h_cents from null -> 10000 is LOOSER;
        //    raising max_account_bid_increases_24h 20 -> 30 is LOOSER;
        //    lowering unknown custom_existing_limit 10 -> 5 is STILL treated as LOOSER;
        //    adding brand-new unknown_future_cap is treated as LOOSER!
        let cand_looser = json!({
            "context_file": "/var/lib/icy/ctx.json",
            "context_max_age_secs": 3600,
            "stage_ttl_secs": 86400,
            "accounts": {
                "acme": {
                    "upstream": "amazon_ads_acme",
                    "profile_id": "123",
                    "advertiser_account_id": "acct-1",
                    "client_id_env": "CID",
                    "client_secret_env": "CS",
                    "refresh_token_env": "RT",
                    "allowed_portfolio_ids": ["p1"],
                    "min_daily_budget_cents": 100,
                    "max_daily_budget_cents": 50000,
                    "max_cpc_cents": 300,
                    "max_account_budget_increase_24h_cents": 10000,
                    "max_account_bid_increases_24h": 30,
                    "custom_existing_limit": 5,
                    "unknown_future_cap": 1
                }
            },
            "agents": {}
        });

        let res = reconcile_config_values(&base, &cand_looser, None, None).expect("reconcile");
        assert!(res.is_looser());
        assert!(res.has_unclampable_unknown);
        let paths: Vec<&str> = res
            .loosening_diffs
            .iter()
            .map(|d| d.path.as_str())
            .collect();
        assert!(paths.contains(&"accounts.acme.max_account_budget_increase_24h_cents"));
        assert!(paths.contains(&"accounts.acme.max_account_bid_increases_24h"));
        assert!(paths.contains(&"accounts.acme.custom_existing_limit"));
        assert!(paths.contains(&"accounts.acme.unknown_future_cap"));

        let eff_acme = &res.effective_value["accounts"]["acme"];
        assert!(
            eff_acme
                .get("max_account_budget_increase_24h_cents")
                .is_none()
        );
        assert_eq!(eff_acme["max_account_bid_increases_24h"], 20);
        assert_eq!(eff_acme["custom_existing_limit"], 10);
        assert!(eff_acme.get("unknown_future_cap").is_none());

        // 2. Tightening max_account_budget_increase_24h_cents (10000 -> 5000) and
        //    max_account_bid_increases_24h (20 -> 10) with unchanged unknown field is pure tightening!
        let mut base_with_cap = base.clone();
        base_with_cap["accounts"]["acme"]["max_account_budget_increase_24h_cents"] = json!(10000);
        let mut cand_tighter = base_with_cap.clone();
        cand_tighter["accounts"]["acme"]["max_account_budget_increase_24h_cents"] = json!(5000);
        cand_tighter["accounts"]["acme"]["max_account_bid_increases_24h"] = json!(10);

        let res_tight =
            reconcile_config_values(&base_with_cap, &cand_tighter, None, None).expect("reconcile");
        assert!(
            !res_tight.is_looser(),
            "diffs: {:?}",
            res_tight.loosening_diffs
        );
        assert!(res_tight.is_pure_tightening());
        assert_eq!(
            res_tight.effective_value["accounts"]["acme"]["max_account_budget_increase_24h_cents"],
            5000
        );
        assert_eq!(
            res_tight.effective_value["accounts"]["acme"]["max_account_bid_increases_24h"],
            10
        );
    }

    #[test]
    fn review_lowering_max_below_baseline_min_cannot_lower_effective_min_and_none_to_some_ca_hash_blocks_enrolment()
     {
        let mut base = sample_config();
        base.accounts
            .get_mut("acme")
            .unwrap()
            .min_daily_budget_cents = 2_000;
        base.accounts
            .get_mut("acme")
            .unwrap()
            .max_daily_budget_cents = 5_000;
        let (base_jcs, _) = canonical_config_snapshot(&base).unwrap();

        // Attacker edits icy.toml to set BOTH min and max to 100 cents ($1.00 < sealed $20.00 min).
        let mut cand = base.clone();
        cand.accounts
            .get_mut("acme")
            .unwrap()
            .min_daily_budget_cents = 100;
        cand.accounts
            .get_mut("acme")
            .unwrap()
            .max_daily_budget_cents = 100;

        let out = reconcile_amazon_ads_config(&base_jcs, &cand, Some("ca-1"), Some("ca-1"))
            .expect("reconcile");
        assert!(out.is_looser());
        let eff = &out.effective_config.accounts["acme"];
        assert!(
            eff.min_daily_budget_cents >= 2_000,
            "effective min_daily_budget_cents must NEVER drop below sealed baseline 2000, got {}",
            eff.min_daily_budget_cents
        );
        assert!(
            eff.min_daily_budget_cents <= eff.max_daily_budget_cents
                && eff.max_daily_budget_cents <= 5_000,
            "effective [min, max] must stay within sealed [2000, 5000], got [{}, {}]",
            eff.min_daily_budget_cents,
            eff.max_daily_budget_cents
        );

        // Also check the inverse case: cand sets min=6000, max=7000 (both above sealed max 5000).
        let mut cand_high = base.clone();
        cand_high
            .accounts
            .get_mut("acme")
            .unwrap()
            .min_daily_budget_cents = 6_000;
        cand_high
            .accounts
            .get_mut("acme")
            .unwrap()
            .max_daily_budget_cents = 7_000;
        let out_high =
            reconcile_amazon_ads_config(&base_jcs, &cand_high, Some("ca-1"), Some("ca-1"))
                .expect("reconcile high");
        assert!(out_high.is_looser());
        let eff_h = &out_high.effective_config.accounts["acme"];
        assert!(
            eff_h.min_daily_budget_cents >= 2_000
                && eff_h.min_daily_budget_cents <= eff_h.max_daily_budget_cents
                && eff_h.max_daily_budget_cents <= 5_000,
            "effective [min, max] must stay within sealed [2000, 5000], got [{}, {}]",
            eff_h.min_daily_budget_cents,
            eff_h.max_daily_budget_cents
        );

        // CA hash transitioning None -> Some must also be flagged and disable new enrolments.
        let out_ca = reconcile_amazon_ads_config(&base_jcs, &base, None, Some("ca-new"))
            .expect("reconcile ca none->some");
        assert!(
            out_ca.is_looser() && out_ca.disable_new_enrolments,
            "None -> Some attestation_ca_sha256 must disable new enrolments"
        );
    }
}
