//! `[amazon_ads]` configuration schema and fail-closed validation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use icy_guard::{
    AdsAccountLimits, DEFAULT_MAX_ACCOUNT_BID_INCREASES_24H as GUARD_DEFAULT_BID_INCREASES_24H,
    MAX_SAFE_JCS_INT, MAX_SAFE_MONEY_CENTS, is_amazon_ads_host, is_amazon_ads_like_host,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::config::{
    ENV_VAR_NAME_RE, UpstreamConfig, UpstreamTransport, validate_agent_pattern,
    validate_upstream_name,
};
use crate::error::ConfigError;

/// Default maximum age for `[amazon_ads].context_file` (1 hour).
pub const DEFAULT_ADS_CONTEXT_MAX_AGE_SECS: u64 = 3_600;

/// Default TTL for staged Amazon Ads mutations (24 hours).
pub const DEFAULT_ADS_STAGE_TTL_SECS: u64 = 86_400;

/// Default interval between read-only outside-change checks (30 minutes).
pub const DEFAULT_ADS_OUTSIDE_CHECK_SECS: u64 = 1_800;

/// Minimum allowed interval between read-only outside-change checks (5 minutes).
pub const MIN_ADS_OUTSIDE_CHECK_SECS: u64 = 300;

/// Maximum allowed interval between read-only outside-change checks (24 hours).
pub const MAX_ADS_OUTSIDE_CHECK_SECS: u64 = 86_400;

/// Upper bound on `context_max_age_secs` (7 days).
pub const MAX_ADS_CONTEXT_MAX_AGE_SECS: u64 = 7 * 86_400;

/// Upper bound on `stage_ttl_secs` (7 days).
pub const MAX_ADS_STAGE_TTL_SECS: u64 = 7 * 86_400;

/// Default maximum number of target bid increases across one account in any 24-hour window.
pub const DEFAULT_MAX_ACCOUNT_BID_INCREASES_24H: i64 = GUARD_DEFAULT_BID_INCREASES_24H;

const fn default_max_account_bid_increases_24h() -> i64 {
    DEFAULT_MAX_ACCOUNT_BID_INCREASES_24H
}

static ADS_GROUP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$").expect("valid ads group regex"));

const fn default_context_max_age_secs() -> u64 {
    DEFAULT_ADS_CONTEXT_MAX_AGE_SECS
}

const fn default_stage_ttl_secs() -> u64 {
    DEFAULT_ADS_STAGE_TTL_SECS
}

const fn default_outside_check_secs() -> u64 {
    DEFAULT_ADS_OUTSIDE_CHECK_SECS
}

/// Top-level `[amazon_ads]` configuration section. Off by default when omitted from `icy.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmazonAdsConfig {
    /// Absolute path to the JSON retail context snapshot (`min_asin_days_of_supply`,
    /// `has_buy_box`, `lookback_14d_clicks`).
    pub context_file: PathBuf,
    /// Maximum age of `context_file.as_of` in seconds before failing closed (default `3600`).
    #[serde(default = "default_context_max_age_secs")]
    pub context_max_age_secs: u64,
    /// Staged outbox item TTL in seconds (default `86400`).
    #[serde(default = "default_stage_ttl_secs")]
    pub stage_ttl_secs: u64,
    /// Interval in seconds between read-only outside-change checks (default `1800`, range `300..=86400`).
    #[serde(default = "default_outside_check_secs")]
    pub outside_check_secs: u64,
    /// Configured Amazon Ads accounts keyed by `sealed_handle_id`.
    #[serde(default)]
    pub accounts: BTreeMap<String, AmazonAdsAccountConfig>,
    /// Configured icy agents mapped to an account, Cedar group, and pinned profile ID.
    #[serde(default)]
    pub agents: BTreeMap<String, AmazonAdsAgentConfig>,
    /// Optional hardware FIDO2 security-key enrolment trust anchors and AAGUID allowlist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_keys: Option<AmazonAdsSecurityKeysConfig>,
}

/// `[amazon_ads.accounts.<sealed_handle_id>]` account binding and spend guardrails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmazonAdsAccountConfig {
    /// Dedicated HTTP upstream name under `[upstreams.<name>]` for this account.
    pub upstream: String,
    /// Amazon Ads profile ID sent in `Amazon-Advertising-API-Scope`.
    pub profile_id: String,
    /// Expected `body.accessRequestedAccount.advertiserAccountId` for all guarded calls.
    pub advertiser_account_id: String,
    /// Environment variable name holding the Login with Amazon client ID (never the value).
    pub client_id_env: String,
    /// Environment variable name holding the Login with Amazon client secret (never the value).
    pub client_secret_env: String,
    /// Environment variable name holding the Login with Amazon refresh token (never the value).
    pub refresh_token_env: String,
    /// Allowlisted portfolio IDs permitted for campaign budget updates.
    #[serde(default)]
    pub allowed_portfolio_ids: Vec<String>,
    /// Minimum daily campaign budget in integer cents (strictly positive).
    pub min_daily_budget_cents: i64,
    /// Maximum daily campaign budget in integer cents (`>= min_daily_budget_cents`).
    pub max_daily_budget_cents: i64,
    /// Maximum target CPC bid in integer cents (strictly positive).
    pub max_cpc_cents: i64,
    /// Whole-account 24-hour cumulative budget increase cap in cents.
    /// No default: until set, every budget or bid increase is refused while decreases still work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_account_budget_increase_24h_cents: Option<i64>,
    /// Whole-account 24-hour maximum count of target bid increases (default 20).
    #[serde(default = "default_max_account_bid_increases_24h")]
    pub max_account_bid_increases_24h: i64,
}

impl AmazonAdsAccountConfig {
    /// Builds the `icy-guard` [`AdsAccountLimits`] view for this account.
    #[must_use]
    pub fn policy_limits(&self, sealed_handle_id: &str) -> AdsAccountLimits {
        AdsAccountLimits {
            sealed_handle_id: sealed_handle_id.to_owned(),
            profile_id: self.profile_id.clone(),
            advertiser_account_id: self.advertiser_account_id.clone(),
            allowed_portfolio_ids: self.allowed_portfolio_ids.clone(),
            min_daily_budget_cents: self.min_daily_budget_cents,
            max_daily_budget_cents: self.max_daily_budget_cents,
            max_cpc_cents: self.max_cpc_cents,
            max_account_budget_increase_24h_cents: self.max_account_budget_increase_24h_cents,
            max_account_bid_increases_24h: self.max_account_bid_increases_24h,
        }
    }
}

/// `[amazon_ads.agents.<agent_id>]` agent group and profile pinning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmazonAdsAgentConfig {
    /// Cedar `AgentGroup` ID (e.g. `"ppc_optimizer"`).
    pub group: String,
    /// Account `sealed_handle_id` under `[amazon_ads.accounts.<id>]`.
    pub account: String,
    /// Pinned Amazon Ads profile ID compared against `header_profile_id` and resource `profile_id`.
    pub pinned_profile_id: String,
}

/// `[amazon_ads.security_keys]` hardware attestation trust settings for browser FIDO2 enrolment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmazonAdsSecurityKeysConfig {
    /// Non-empty allowlist of trusted authenticator AAGUIDs (hyphenated UUIDs; nil UUID refused).
    pub allowed_aaguids: Vec<String>,
    /// Absolute path to PEM file containing trusted FIDO2 attestation root CA certificate(s).
    pub attestation_ca_file: PathBuf,
}

impl AmazonAdsConfig {
    /// Returns `(sealed_handle_id, account)` for a guarded upstream name, if configured.
    #[must_use]
    pub fn account_for_upstream(&self, upstream: &str) -> Option<(&str, &AmazonAdsAccountConfig)> {
        self.accounts
            .iter()
            .find(|(_, acct)| acct.upstream == upstream)
            .map(|(id, acct)| (id.as_str(), acct))
    }

    /// Returns `true` if `upstream` is guarded by an `[amazon_ads.accounts.*]` entry.
    #[must_use]
    pub fn is_guarded_upstream(&self, upstream: &str) -> bool {
        self.account_for_upstream(upstream).is_some()
    }

    /// Returns the `[amazon_ads.agents.<agent_id>]` binding if configured.
    #[must_use]
    pub fn agent(&self, agent_id: &str) -> Option<&AmazonAdsAgentConfig> {
        self.agents.get(agent_id)
    }

    /// Returns the `[amazon_ads.accounts.<sealed_handle_id>]` config if configured.
    #[must_use]
    pub fn account(&self, sealed_handle_id: &str) -> Option<&AmazonAdsAccountConfig> {
        self.accounts.get(sealed_handle_id)
    }

    /// Returns every environment variable name referenced by `[amazon_ads.accounts.*]`.
    pub(crate) fn secret_env_vars(&self) -> impl Iterator<Item = &str> {
        self.accounts.values().flat_map(|acct| {
            [
                acct.client_id_env.as_str(),
                acct.client_secret_env.as_str(),
                acct.refresh_token_env.as_str(),
            ]
        })
    }

    /// Validates all fail-closed invariants of `[amazon_ads]` against `upstreams`.
    pub(crate) fn validate(
        &self,
        upstreams: &BTreeMap<String, UpstreamConfig>,
    ) -> Result<(), ConfigError> {
        validate_abs_file_path("amazon_ads.context_file", &self.context_file)?;

        if self.context_max_age_secs == 0
            || self.context_max_age_secs > MAX_ADS_CONTEXT_MAX_AGE_SECS
        {
            return Err(ConfigError::Validation(format!(
                "amazon_ads.context_max_age_secs must be within 1..={MAX_ADS_CONTEXT_MAX_AGE_SECS}"
            )));
        }
        if self.stage_ttl_secs == 0 || self.stage_ttl_secs > MAX_ADS_STAGE_TTL_SECS {
            return Err(ConfigError::Validation(format!(
                "amazon_ads.stage_ttl_secs must be within 1..={MAX_ADS_STAGE_TTL_SECS}"
            )));
        }
        if !(MIN_ADS_OUTSIDE_CHECK_SECS..=MAX_ADS_OUTSIDE_CHECK_SECS)
            .contains(&self.outside_check_secs)
        {
            return Err(ConfigError::Validation(format!(
                "amazon_ads.outside_check_secs must be within {MIN_ADS_OUTSIDE_CHECK_SECS}..={MAX_ADS_OUTSIDE_CHECK_SECS}"
            )));
        }

        if self.accounts.is_empty() {
            return Err(ConfigError::Validation(
                "amazon_ads.accounts must define at least one account".to_owned(),
            ));
        }

        let mut guarded_upstreams: BTreeSet<&str> = BTreeSet::new();

        for (handle_id, account) in &self.accounts {
            validate_upstream_name(handle_id).map_err(|_| {
                ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}: account key must match ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ and not contain '__'"
                ))
            })?;

            if !guarded_upstreams.insert(account.upstream.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}.upstream '{}' is already assigned to another account; each account must have its own upstream",
                    account.upstream
                )));
            }

            let Some(upstream_cfg) = upstreams.get(&account.upstream) else {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}.upstream '{}' is not defined under [upstreams]",
                    account.upstream
                )));
            };
            if upstream_cfg.transport != UpstreamTransport::Http {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}.upstream '{}' must use transport = 'http'",
                    account.upstream
                )));
            }
            let raw_url = upstream_cfg.url.as_deref().ok_or_else(|| {
                ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}.upstream '{}' is missing 'url'",
                    account.upstream
                ))
            })?;
            validate_guarded_upstream_url(handle_id, &account.upstream, raw_url)?;

            validate_non_empty_token(
                &format!("amazon_ads.accounts.{handle_id}.profile_id"),
                &account.profile_id,
            )?;
            validate_non_empty_token(
                &format!("amazon_ads.accounts.{handle_id}.advertiser_account_id"),
                &account.advertiser_account_id,
            )?;

            for (field, env_name) in [
                ("client_id_env", &account.client_id_env),
                ("client_secret_env", &account.client_secret_env),
                ("refresh_token_env", &account.refresh_token_env),
            ] {
                if !ENV_VAR_NAME_RE.is_match(env_name) || looks_like_amazon_secret(env_name) {
                    // Never echo the value: it may be a secret pasted by mistake.
                    return Err(ConfigError::Validation(format!(
                        "amazon_ads.accounts.{handle_id}.{field} must be an environment variable name, never a secret value"
                    )));
                }
            }
            if account
                .client_id_env
                .eq_ignore_ascii_case(&account.client_secret_env)
                || account
                    .client_id_env
                    .eq_ignore_ascii_case(&account.refresh_token_env)
                || account
                    .client_secret_env
                    .eq_ignore_ascii_case(&account.refresh_token_env)
            {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}: client_id_env, client_secret_env, and refresh_token_env must be distinct variable names"
                )));
            }

            let mut seen_portfolios = BTreeSet::new();
            for portfolio_id in &account.allowed_portfolio_ids {
                validate_non_empty_token(
                    &format!("amazon_ads.accounts.{handle_id}.allowed_portfolio_ids"),
                    portfolio_id,
                )?;
                if portfolio_id.contains('*') {
                    return Err(ConfigError::Validation(format!(
                        "amazon_ads.accounts.{handle_id}.allowed_portfolio_ids must not contain wildcards"
                    )));
                }
                if !seen_portfolios.insert(portfolio_id.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "amazon_ads.accounts.{handle_id}.allowed_portfolio_ids contains duplicate '{portfolio_id}'"
                    )));
                }
            }

            if account.min_daily_budget_cents <= 0
                || account.min_daily_budget_cents > MAX_SAFE_MONEY_CENTS
            {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}.min_daily_budget_cents must be within 1..={MAX_SAFE_MONEY_CENTS}"
                )));
            }
            if account.max_daily_budget_cents < account.min_daily_budget_cents
                || account.max_daily_budget_cents > MAX_SAFE_MONEY_CENTS
            {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}.max_daily_budget_cents must be within {}..={MAX_SAFE_MONEY_CENTS}",
                    account.min_daily_budget_cents
                )));
            }
            if account.max_cpc_cents <= 0 || account.max_cpc_cents > MAX_SAFE_MONEY_CENTS {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}.max_cpc_cents must be within 1..={MAX_SAFE_MONEY_CENTS}"
                )));
            }
            if let Some(cap) = account.max_account_budget_increase_24h_cents
                && (cap <= 0 || cap > MAX_SAFE_MONEY_CENTS)
            {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}.max_account_budget_increase_24h_cents must be within 1..={MAX_SAFE_MONEY_CENTS}"
                )));
            }
            if account.max_account_bid_increases_24h <= 0
                || account.max_account_bid_increases_24h > MAX_SAFE_JCS_INT
            {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.accounts.{handle_id}.max_account_bid_increases_24h must be within 1..={MAX_SAFE_JCS_INT}"
                )));
            }
        }

        // Refuse any unguarded upstream pointing at an Amazon Ads host alongside [amazon_ads].
        for (upstream_name, upstream_cfg) in upstreams {
            if guarded_upstreams.contains(upstream_name.as_str()) {
                continue;
            }
            if upstream_cfg.transport != UpstreamTransport::Http {
                continue;
            }
            let Some(raw_url) = upstream_cfg.url.as_deref() else {
                continue;
            };
            if let Ok(parsed) = Url::parse(raw_url)
                && let Some(host) = parsed.host_str()
                && is_amazon_ads_like_host(host)
            {
                return Err(ConfigError::Validation(format!(
                    "upstreams.{upstream_name} targets Amazon Ads host '{host}' without a matching [amazon_ads.accounts.*] guard"
                )));
            }
        }

        for (agent_id, agent_cfg) in &self.agents {
            if agent_id == "*" {
                return Err(ConfigError::Validation(
                    "amazon_ads.agents cannot use wildcard '*'".to_owned(),
                ));
            }
            validate_agent_pattern(agent_id).map_err(|msg| {
                ConfigError::Validation(format!("amazon_ads.agents.{agent_id}: {msg}"))
            })?;
            if !ADS_GROUP_RE.is_match(&agent_cfg.group) {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.agents.{agent_id}.group '{}' must match ^[a-zA-Z0-9][a-zA-Z0-9_-]*$",
                    agent_cfg.group
                )));
            }
            if !self.accounts.contains_key(&agent_cfg.account) {
                return Err(ConfigError::Validation(format!(
                    "amazon_ads.agents.{agent_id}.account '{}' is not defined under [amazon_ads.accounts]",
                    agent_cfg.account
                )));
            }
            validate_non_empty_token(
                &format!("amazon_ads.agents.{agent_id}.pinned_profile_id"),
                &agent_cfg.pinned_profile_id,
            )?;
        }

        if let Some(sk) = &self.security_keys {
            validate_security_keys(sk)?;
        }

        Ok(())
    }
}

fn validate_security_keys(sk: &AmazonAdsSecurityKeysConfig) -> Result<(), ConfigError> {
    if sk.allowed_aaguids.is_empty() {
        return Err(ConfigError::Validation(
            "amazon_ads.security_keys.allowed_aaguids must list at least one trusted AAGUID"
                .to_owned(),
        ));
    }
    let mut seen = BTreeSet::new();
    for raw in &sk.allowed_aaguids {
        let parsed = Uuid::parse_str(raw).map_err(|_| {
            ConfigError::Validation(format!(
                "amazon_ads.security_keys.allowed_aaguids entry '{raw}' is not a valid UUID"
            ))
        })?;
        if parsed.is_nil() {
            return Err(ConfigError::Validation(
                "amazon_ads.security_keys.allowed_aaguids must not allow the nil AAGUID (00000000-0000-0000-0000-000000000000)".to_owned(),
            ));
        }
        if !seen.insert(parsed) {
            return Err(ConfigError::Validation(format!(
                "amazon_ads.security_keys.allowed_aaguids contains duplicate AAGUID '{raw}'"
            )));
        }
    }
    validate_abs_file_path(
        "amazon_ads.security_keys.attestation_ca_file",
        &sk.attestation_ca_file,
    )?;
    Ok(())
}

fn validate_abs_file_path(field: &str, path: &Path) -> Result<(), ConfigError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(ConfigError::Validation(format!(
            "{field} must be a non-empty absolute path without NUL bytes"
        )));
    }
    if !path.is_absolute() {
        return Err(ConfigError::Validation(format!(
            "{field} '{}' must be an absolute path",
            path.display()
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ConfigError::Validation(format!(
            "{field} '{}' must not contain '..' parent traversal",
            path.display()
        )));
    }
    Ok(())
}

fn validate_non_empty_token(field: &str, value: &str) -> Result<(), ConfigError> {
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::Validation(format!(
            "{field} must be non-empty without whitespace or control characters"
        )));
    }
    Ok(())
}

fn looks_like_amazon_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    ["atzr", "atza", "atzc", "amzn1"]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let b = (hi << 4) | lo;
            if b.is_ascii() {
                out.push(b as char);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_url_path_segments(path: &str) -> String {
    let decoded = percent_decode_ascii(path);
    let mut segments: Vec<String> = Vec::new();
    for raw_seg in decoded.split('/') {
        let seg = raw_seg.to_ascii_lowercase();
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop();
        } else {
            segments.push(seg);
        }
    }
    if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn is_lite_mcp_path(path: &str) -> bool {
    let normalized = normalize_url_path_segments(path);
    normalized == "/mcp/lite"
        || normalized.starts_with("/mcp/lite/")
        || normalized.ends_with("/mcp/lite")
        || normalized.contains("/mcp/lite/")
}

fn validate_guarded_upstream_url(
    handle_id: &str,
    upstream_name: &str,
    raw_url: &str,
) -> Result<(), ConfigError> {
    let parsed = Url::parse(raw_url).map_err(|err| {
        ConfigError::Validation(format!(
            "amazon_ads.accounts.{handle_id} upstream '{upstream_name}' has invalid url '{raw_url}': {err}"
        ))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::Validation(format!(
            "amazon_ads.accounts.{handle_id} upstream '{upstream_name}' url must not embed credentials"
        )));
    }

    if is_lite_mcp_path(parsed.path()) {
        return Err(ConfigError::Validation(format!(
            "amazon_ads.accounts.{handle_id} upstream '{upstream_name}' must not use /mcp/lite (it hides real tool names behind invoke_tool)"
        )));
    }

    if is_loopback_host(&parsed) {
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(ConfigError::Validation(format!(
                "amazon_ads.accounts.{handle_id} upstream '{upstream_name}' must use http:// or https://"
            )));
        }
        return Ok(());
    }

    if parsed.scheme() != "https" {
        return Err(ConfigError::Validation(format!(
            "amazon_ads.accounts.{handle_id} upstream '{upstream_name}' must use https:// for remote Amazon Ads endpoints"
        )));
    }

    let host = parsed.host_str().unwrap_or_default();
    if host.ends_with('.') || !is_amazon_ads_host(host) {
        return Err(ConfigError::Validation(format!(
            "amazon_ads.accounts.{handle_id} upstream '{upstream_name}' host '{host}' is not an official Amazon Ads MCP endpoint (advertising-ai[-eu|-fe].amazon.com) or loopback"
        )));
    }

    if parsed.port_or_known_default() != Some(443) {
        return Err(ConfigError::Validation(format!(
            "amazon_ads.accounts.{handle_id} upstream '{upstream_name}' must use standard HTTPS port 443"
        )));
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::Validation(format!(
            "amazon_ads.accounts.{handle_id} upstream '{upstream_name}' must not contain query parameters or URL fragments"
        )));
    }

    let normalized_path = parsed.path().trim_end_matches('/');
    if normalized_path != "/mcp" {
        return Err(ConfigError::Validation(format!(
            "amazon_ads.accounts.{handle_id} upstream '{upstream_name}' path '{}' must be '/mcp'",
            parsed.path()
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use crate::parse_config;

    fn abs_test_path(parts: &[&str]) -> PathBuf {
        #[cfg(windows)]
        let mut path = PathBuf::from(r"C:\");
        #[cfg(not(windows))]
        let mut path = PathBuf::from("/");
        for part in parts {
            path.push(part);
        }
        path
    }

    fn toml_path(path: &Path) -> String {
        toml::Value::String(path.to_str().expect("utf8 path").to_owned()).to_string()
    }

    fn valid_ads_toml() -> String {
        let context_file = toml_path(&abs_test_path(&["var", "lib", "icy", "ads-context.json"]));
        format!(
            r#"
version = 1

[upstreams.amazon_ads_acme]
transport = "http"
url = "https://advertising-ai.amazon.com/mcp"

[amazon_ads]
context_file = {context_file}
context_max_age_secs = 3600
stage_ttl_secs = 86400

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "123"
advertiser_account_id = "amzn1.ads-account.g.x"
client_id_env = "AMZ_ACME_CLIENT_ID"
client_secret_env = "AMZ_ACME_CLIENT_SECRET"
refresh_token_env = "AMZ_ACME_REFRESH_TOKEN"
allowed_portfolio_ids = ["port-1"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300

[amazon_ads.agents.ppc-bot]
group = "ppc_optimizer"
account = "acme"
pinned_profile_id = "123"
"#
        )
    }

    #[test]
    fn parses_valid_amazon_ads_config_and_defaults_off_when_omitted() {
        let minimal = parse_config("version = 1\n").expect("minimal config");
        assert!(minimal.amazon_ads.is_none());

        let cfg = parse_config(&valid_ads_toml()).expect("valid amazon_ads config");
        let ads = cfg.amazon_ads.as_ref().expect("amazon_ads present");
        assert_eq!(ads.context_max_age_secs, 3600);
        assert_eq!(ads.stage_ttl_secs, 86400);
        assert_eq!(ads.outside_check_secs, 1800);
        assert!(ads.is_guarded_upstream("amazon_ads_acme"));
        assert!(!ads.is_guarded_upstream("other"));
        let (handle, acct) = ads
            .account_for_upstream("amazon_ads_acme")
            .expect("account lookup");
        assert_eq!(handle, "acme");
        assert_eq!(acct.profile_id, "123");
        assert_eq!(acct.max_account_budget_increase_24h_cents, None);
        assert_eq!(acct.max_account_bid_increases_24h, 20);
        assert_eq!(
            ads.agent("ppc-bot").map(|a| a.group.as_str()),
            Some("ppc_optimizer")
        );
    }

    #[test]
    fn validates_whole_account_24h_limits() {
        let valid_toml = valid_ads_toml();
        let with_limits = valid_toml.replace(
            "max_cpc_cents = 300",
            "max_cpc_cents = 300\nmax_account_budget_increase_24h_cents = 100000\nmax_account_bid_increases_24h = 5",
        );
        let cfg = parse_config(&with_limits).expect("valid whole-account limits");
        let acct = cfg
            .amazon_ads
            .as_ref()
            .unwrap()
            .account("acme")
            .expect("acme");
        assert_eq!(acct.max_account_budget_increase_24h_cents, Some(100_000));
        assert_eq!(acct.max_account_bid_increases_24h, 5);

        for bad_snippet in [
            "max_cpc_cents = 300\nmax_account_budget_increase_24h_cents = 0",
            "max_cpc_cents = 300\nmax_account_budget_increase_24h_cents = -100",
            "max_cpc_cents = 300\nmax_account_budget_increase_24h_cents = 9007199254740992",
            "max_cpc_cents = 300\nmax_account_bid_increases_24h = 0",
            "max_cpc_cents = 300\nmax_account_bid_increases_24h = -5",
        ] {
            let toml = valid_toml.replace("max_cpc_cents = 300", bad_snippet);
            assert!(
                parse_config(&toml).is_err(),
                "expected '{bad_snippet}' to be rejected"
            );
        }
    }

    #[test]
    fn allows_eu_fe_and_loopback_endpoints_and_refuses_lite_and_non_amazon_hosts() {
        let valid_toml = valid_ads_toml();
        for url in [
            "https://advertising-ai-eu.amazon.com/mcp",
            "https://advertising-ai-fe.amazon.com/mcp",
            "http://127.0.0.1:18080/mcp",
            "http://[::1]:18080/mcp",
        ] {
            let toml = valid_toml.replace("https://advertising-ai.amazon.com/mcp", url);
            parse_config(&toml).unwrap_or_else(|e| panic!("expected '{url}' to succeed: {e}"));
        }

        for bad_url in [
            "https://advertising-ai.amazon.com/mcp/lite",
            "https://advertising-ai-eu.amazon.com/mcp/lite/",
            "http://127.0.0.1:18080/mcp/lite",
            "http://advertising-ai.amazon.com/mcp",
            "https://evil.example.com/mcp",
            "https://advertising-ai.amazon.com/other",
            "https://user:pass@advertising-ai.amazon.com/mcp",
        ] {
            let toml = valid_toml.replace("https://advertising-ai.amazon.com/mcp", bad_url);
            assert!(
                parse_config(&toml).is_err(),
                "expected '{bad_url}' to be rejected"
            );
        }
    }

    #[test]
    fn refuses_unguarded_second_amazon_ads_upstream() {
        let valid_toml = valid_ads_toml();
        let toml = format!(
            "{valid_toml}\n[upstreams.sneaky]\ntransport = \"http\"\nurl = \"https://advertising-ai-eu.amazon.com/mcp\"\n"
        );
        let err = parse_config(&toml).expect_err("must reject unguarded Amazon Ads upstream");
        assert!(err.to_string().contains("sneaky"));
    }

    #[test]
    fn refuses_two_accounts_sharing_one_upstream() {
        let valid_toml = valid_ads_toml();
        let toml = format!(
            r#"{valid_toml}
[amazon_ads.accounts.beta]
upstream = "amazon_ads_acme"
profile_id = "456"
advertiser_account_id = "amzn1.ads-account.g.y"
client_id_env = "AMZ_BETA_CLIENT_ID"
client_secret_env = "AMZ_BETA_CLIENT_SECRET"
refresh_token_env = "AMZ_BETA_REFRESH_TOKEN"
allowed_portfolio_ids = []
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
"#
        );
        assert!(parse_config(&toml).is_err());
    }

    #[test]
    fn refuses_pasted_secrets_without_echoing_them_and_blocks_stdio_env_allow() {
        let valid_toml = valid_ads_toml();
        let pasted = valid_toml.replace("AMZ_ACME_REFRESH_TOKEN", "Atzr|IwEB_super_secret");
        let err = parse_config(&pasted).expect_err("pasted refresh token must fail");
        assert!(!err.to_string().contains("super_secret"));

        let amzn_id = valid_toml.replace("AMZ_ACME_CLIENT_ID", "amzn1_secret_client");
        let err = parse_config(&amzn_id).expect_err("pasted amzn1 client id must fail");
        assert!(!err.to_string().contains("secret_client"));

        let stdio_leak = format!(
            "{valid_toml}\n[upstreams.helper]\ntransport = \"stdio\"\ncommand = \"/bin/echo\"\nenv_allow = [\"AMZ_ACME_REFRESH_TOKEN\"]\n"
        );
        let err = parse_config(&stdio_leak)
            .expect_err("stdio upstream must not inherit amazon_ads secret env vars");
        assert!(err.to_string().contains("AMZ_ACME_REFRESH_TOKEN"));
    }

    #[test]
    fn validates_security_keys_and_refuses_nil_aaguid_or_relative_paths() {
        let valid_toml = valid_ads_toml();
        let ca_path = toml_path(&abs_test_path(&["etc", "icy", "yubico-ca.pem"]));
        let with_keys = format!(
            r#"{valid_toml}
[amazon_ads.security_keys]
allowed_aaguids = ["2fc0579f-8113-47ea-b116-bb5a8db9202a"]
attestation_ca_file = {ca_path}
"#
        );
        parse_config(&with_keys).expect("valid security_keys");

        let nil_aaguid = with_keys.replace(
            "2fc0579f-8113-47ea-b116-bb5a8db9202a",
            "00000000-0000-0000-0000-000000000000",
        );
        assert!(parse_config(&nil_aaguid).is_err());

        let rel_ca = with_keys.replace(&ca_path, "\"yubico-ca.pem\"");
        assert!(parse_config(&rel_ca).is_err());

        let ctx_path = toml_path(&abs_test_path(&["var", "lib", "icy", "ads-context.json"]));
        let traversal_path = toml_path(&abs_test_path(&["var", "lib", "..", "ads.json"]));
        let traversal = valid_toml.replace(&ctx_path, &traversal_path);
        assert!(parse_config(&traversal).is_err());
    }

    #[test]
    fn validates_budget_bid_limits_agent_refs_and_unknown_fields() {
        let valid_toml = valid_ads_toml();
        let inverted = valid_toml.replace(
            "min_daily_budget_cents = 100",
            "min_daily_budget_cents = 60000",
        );
        assert!(parse_config(&inverted).is_err());

        let zero_cpc = valid_toml.replace("max_cpc_cents = 300", "max_cpc_cents = 0");
        assert!(parse_config(&zero_cpc).is_err());

        let missing_acct = valid_toml.replace("account = \"acme\"", "account = \"ghost\"");
        assert!(parse_config(&missing_acct).is_err());

        let unknown_field = format!("{valid_toml}\nbypass_guard = true\n");
        assert!(parse_config(&unknown_field).is_err());

        // Intentionally allow mismatched pinned_profile_id at config load so Cedar compares two real values.
        let diff_profile =
            valid_toml.replace("pinned_profile_id = \"123\"", "pinned_profile_id = \"999\"");
        parse_config(&diff_profile).expect("Cedar compares pinned_profile_id vs header_profile_id");
    }

    #[test]
    fn rejects_invalid_ttls_empty_accounts_wildcards_stdio_upstreams_and_duplicate_envs() {
        let valid_toml = valid_ads_toml();
        let context_file = toml_path(&abs_test_path(&["var", "lib", "icy", "ads-context.json"]));
        let ca_path = toml_path(&abs_test_path(&["etc", "icy", "ca.pem"]));

        let zero_age =
            valid_toml.replace("context_max_age_secs = 3600", "context_max_age_secs = 0");
        assert!(parse_config(&zero_age).is_err());

        let zero_ttl = valid_toml.replace("stage_ttl_secs = 86400", "stage_ttl_secs = 0");
        assert!(parse_config(&zero_ttl).is_err());

        let dup_portfolio = valid_toml.replace("[\"port-1\"]", "[\"port-1\", \"port-1\"]");
        assert!(parse_config(&dup_portfolio).is_err());

        let wildcard_portfolio = valid_toml.replace("[\"port-1\"]", "[\"*\"]");
        assert!(parse_config(&wildcard_portfolio).is_err());

        let dup_env = valid_toml.replace("AMZ_ACME_CLIENT_SECRET", "AMZ_ACME_CLIENT_ID");
        assert!(parse_config(&dup_env).is_err());

        let wildcard_agent =
            valid_toml.replace("[amazon_ads.agents.ppc-bot]", "[amazon_ads.agents.\"*\"]");
        assert!(parse_config(&wildcard_agent).is_err());

        let stdio_upstream = format!(
            r#"
version = 1
[upstreams.amazon_ads_acme]
transport = "stdio"
command = "/bin/echo"

[amazon_ads]
context_file = {context_file}

[amazon_ads.accounts.acme]
upstream = "amazon_ads_acme"
profile_id = "123"
advertiser_account_id = "amzn1.ads-account.g.x"
client_id_env = "AMZ_ACME_CLIENT_ID"
client_secret_env = "AMZ_ACME_CLIENT_SECRET"
refresh_token_env = "AMZ_ACME_REFRESH_TOKEN"
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
"#
        );
        assert!(parse_config(&stdio_upstream).is_err());

        let empty_accounts = format!(
            r#"
version = 1
[amazon_ads]
context_file = {context_file}
"#
        );
        assert!(parse_config(&empty_accounts).is_err());

        let empty_aaguids = format!(
            "{valid_toml}\n[amazon_ads.security_keys]\nallowed_aaguids = []\nattestation_ca_file = {ca_path}\n"
        );
        assert!(parse_config(&empty_aaguids).is_err());

        let dup_aaguids = format!(
            "{valid_toml}\n[amazon_ads.security_keys]\nallowed_aaguids = [\"2fc0579f-8113-47ea-b116-bb5a8db9202a\", \"2FC0579F-8113-47EA-B116-BB5A8DB9202A\"]\nattestation_ca_file = {ca_path}\n"
        );
        assert!(parse_config(&dup_aaguids).is_err());
    }

    #[test]
    fn validates_outside_check_secs_bounds_and_default() {
        let valid_toml = valid_ads_toml();
        for valid in [300, 1800, 86400] {
            let toml = valid_toml.replace(
                "stage_ttl_secs = 86400",
                &format!("stage_ttl_secs = 86400\noutside_check_secs = {valid}"),
            );
            let cfg = parse_config(&toml)
                .unwrap_or_else(|e| panic!("expected outside_check_secs={valid} to pass: {e}"));
            assert_eq!(
                cfg.amazon_ads.as_ref().expect("ads").outside_check_secs,
                valid
            );
        }
        for invalid in [0, 299, 86401] {
            let toml = valid_toml.replace(
                "stage_ttl_secs = 86400",
                &format!("stage_ttl_secs = 86400\noutside_check_secs = {invalid}"),
            );
            assert!(
                parse_config(&toml).is_err(),
                "expected outside_check_secs={invalid} to fail"
            );
        }
    }

    #[test]
    fn review_url_port_query_fragment_dot_percent_lite_and_subdomain_host_checks() {
        let valid_toml = valid_ads_toml();
        // Remote URLs with non-443 port, query, fragment, trailing dot, or obfuscated /mcp/lite must fail!
        for bad_url in [
            "https://advertising-ai.amazon.com:8443/mcp",
            "https://advertising-ai.amazon.com/mcp?foo=bar",
            "https://advertising-ai.amazon.com/mcp#frag",
            "https://advertising-ai.amazon.com./mcp",
            "http://127.0.0.1:18080/mcp/%6cite",
            "http://127.0.0.1:18080/mcp//lite",
            "http://127.0.0.1:18080/mcp/./lite",
        ] {
            let toml = valid_toml.replace("https://advertising-ai.amazon.com/mcp", bad_url);
            assert!(
                parse_config(&toml).is_err(),
                "expected guarded URL '{bad_url}' to be rejected"
            );
        }

        // Unguarded upstreams targeting deeper/regional Amazon Ads hosts must fail!
        for unguarded_url in [
            "https://sub.advertising-ai.amazon.com/mcp",
            "https://advertising-ai.eu.amazon.com/mcp",
            "https://advertising-api.eu.amazon.com/v2/campaigns",
            "https://advertising.amazon.com/mcp",
            "https://ads.amazon.com/mcp",
        ] {
            let toml = format!(
                "{valid_toml}\n[upstreams.bypass]\ntransport = \"http\"\nurl = \"{unguarded_url}\"\n"
            );
            assert!(
                parse_config(&toml).is_err(),
                "expected unguarded Amazon Ads host '{unguarded_url}' to be rejected"
            );
        }
    }
}
