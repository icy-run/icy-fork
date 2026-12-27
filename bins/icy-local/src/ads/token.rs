//! Login with Amazon (LwA) OAuth2 refresh-token exchange and secret-free token cache.
//!
//! Security invariants:
//! - Credentials (`client_id`, `client_secret`, `refresh_token`) are read only from the
//!   environment variable names declared in `[amazon_ads.accounts.*]` and wrapped in
//!   [`zeroize::Zeroizing`] memory so they are wiped on drop.
//! - Neither raw tokens, client secrets, client IDs, nor raw LwA HTTP response bodies ever
//!   appear in `Debug`, `Display`, error strings, or `tracing` logs.
//! - The LwA token endpoint refuses redirects and accepts only the official
//!   `https://api.amazon.com/auth/o2/token` endpoint (pinned through Ring-0 [`UrlGuard`]) or
//!   an explicit canonical loopback literal (`127.0.0.1` / `[::1]`) for local tests.
//! - [`AmazonAdsHeaderProvider`] pins all auth headers to a single exact `(scheme, host, port)`
//!   origin and refuses to emit headers for any other target.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};
use icy_canon::{UrlGuard, UrlGuardPolicy, build_safe_http_client, parse_strict_unique_json};
use icy_config::{AmazonAdsAccountConfig, AmazonAdsConfig};
use icy_guard::{
    ACCOUNT_SELECTION_MODE_FIXED, AMAZON_LWA_TOKEN_URL, GuardError,
    HEADER_AMAZON_ADS_ACCOUNT_SELECTION_MODE, HEADER_AMAZON_ADS_CLIENT_ID, HEADER_AMAZON_ADS_SCOPE,
};
use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use crate::error::{LocalError, LocalResult};
use crate::upstream::{
    PinnedOrigin, ProvidedHeaders, UpstreamHeaderProvider, is_explicit_loopback_upstream_url,
};

/// Default timeout for Login with Amazon OAuth2 token refresh requests.
pub const DEFAULT_LWA_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum size accepted for an LwA OAuth2 token JSON response (64 KiB).
const MAX_LWA_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum accepted `expires_in` TTL in seconds (24 hours).
const MAX_TOKEN_TTL_SECS: u64 = 86_400;

/// Proactive refresh safety window subtracted from long-lived tokens (60 seconds).
const REFRESH_SAFETY_MARGIN_SECS: u64 = 60;

/// Secret-safe string wrapper backed by [`Zeroizing`] whose `Debug` and `Display` always redact.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps a secret string in zeroizing memory.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Borrows the underlying secret slice for immediate wire/header use.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Environment variable lookup abstraction allowing deterministic tests without mutating
/// global process state under `#![forbid(unsafe_code)]`.
pub trait EnvLookup: Send + Sync + fmt::Debug {
    /// Returns the value of environment variable `name`, if set.
    fn get(&self, name: &str) -> Option<String>;
}

/// Production [`EnvLookup`] backed by `std::env::var`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessEnvLookup;

impl EnvLookup for ProcessEnvLookup {
    fn get(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

/// In-memory [`EnvLookup`] for tests. Values are zeroized on drop and redacted from `Debug`.
#[derive(Clone, Default)]
pub struct MapEnvLookup {
    vars: BTreeMap<String, SecretString>,
}

impl MapEnvLookup {
    /// Creates a map-backed environment lookup from `(name, value)` pairs.
    #[must_use]
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let vars = pairs
            .into_iter()
            .map(|(k, v)| (k.into(), SecretString::new(v.into())))
            .collect();
        Self { vars }
    }
}

impl fmt::Debug for MapEnvLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.vars.keys().map(String::as_str).collect();
        f.debug_struct("MapEnvLookup")
            .field("var_names", &keys)
            .finish()
    }
}

impl EnvLookup for MapEnvLookup {
    fn get(&self, name: &str) -> Option<String> {
        self.vars.get(name).map(|v| v.as_str().to_owned())
    }
}

/// Secret-free errors produced by Login with Amazon OAuth2 token acquisition and header building.
#[derive(Debug, thiserror::Error)]
pub enum LwaTokenError {
    /// Account handle is not present under `[amazon_ads.accounts]`.
    #[error("unknown amazon_ads account handle '{sealed_handle_id}'")]
    UnknownAccount {
        /// Configured sealed handle ID.
        sealed_handle_id: String,
    },
    /// Required environment variable is unset or empty (only variable name is reported).
    #[error(
        "amazon_ads account '{sealed_handle_id}' missing or empty environment variable '{env_var}'"
    )]
    MissingEnvVar {
        /// Configured sealed handle ID.
        sealed_handle_id: String,
        /// Environment variable name (never its value).
        env_var: String,
    },
    /// Credential or token contained illegal characters (e.g. CR/LF/control bytes).
    #[error("amazon_ads account '{sealed_handle_id}' has invalid {field} format")]
    InvalidCredentialFormat {
        /// Configured sealed handle ID.
        sealed_handle_id: String,
        /// Credential field name.
        field: &'static str,
    },
    /// Profile header was empty or did not match the configured account's `profile_id`.
    #[error("amazon_ads account '{sealed_handle_id}' profile_id mismatch or missing")]
    ProfileMismatch {
        /// Configured sealed handle ID.
        sealed_handle_id: String,
    },
    /// Configured token endpoint URL is disallowed or malformed.
    #[error("invalid LwA token endpoint: {0}")]
    InvalidTokenEndpoint(String),
    /// Outbound request target did not match the pinned origin.
    #[error("amazon_ads header target origin mismatch (expected {expected_origin})")]
    HostMismatch {
        /// Expected pinned origin.
        expected_origin: String,
    },
    /// Low-level HTTP transport failure talking to the LwA token endpoint.
    #[error("LwA token request failed for account '{sealed_handle_id}': {kind}")]
    Transport {
        /// Configured sealed handle ID.
        sealed_handle_id: String,
        /// Secret-free failure category (`connect`, `timeout`, `redirect`, `body`, `request`).
        kind: &'static str,
    },
    /// LwA token endpoint returned a non-2xx HTTP status (response body is never logged).
    #[error("LwA token endpoint rejected account '{sealed_handle_id}' with HTTP {status}")]
    HttpStatus {
        /// Configured sealed handle ID.
        sealed_handle_id: String,
        /// HTTP status code returned by LwA.
        status: u16,
    },
    /// LwA token response JSON was malformed, failed strict schema checks, or had invalid TTL.
    #[error("invalid LwA token response for account '{sealed_handle_id}': {reason}")]
    InvalidResponse {
        /// Configured sealed handle ID.
        sealed_handle_id: String,
        /// Secret-free validation failure description.
        reason: &'static str,
    },
}

impl From<LwaTokenError> for LocalError {
    fn from(err: LwaTokenError) -> Self {
        let upstream = match &err {
            LwaTokenError::UnknownAccount { sealed_handle_id }
            | LwaTokenError::MissingEnvVar {
                sealed_handle_id, ..
            }
            | LwaTokenError::InvalidCredentialFormat {
                sealed_handle_id, ..
            }
            | LwaTokenError::ProfileMismatch { sealed_handle_id }
            | LwaTokenError::Transport {
                sealed_handle_id, ..
            }
            | LwaTokenError::HttpStatus {
                sealed_handle_id, ..
            }
            | LwaTokenError::InvalidResponse {
                sealed_handle_id, ..
            } => sealed_handle_id.clone(),
            LwaTokenError::InvalidTokenEndpoint(_) | LwaTokenError::HostMismatch { .. } => {
                "amazon_ads_lwa".to_owned()
            }
        };
        Self::UpstreamRejected {
            upstream,
            message: err.to_string(),
        }
    }
}

impl From<LwaTokenError> for GuardError {
    fn from(err: LwaTokenError) -> Self {
        match err {
            LwaTokenError::UnknownAccount { .. }
            | LwaTokenError::MissingEnvVar { .. }
            | LwaTokenError::InvalidCredentialFormat { .. }
            | LwaTokenError::ProfileMismatch { .. }
            | LwaTokenError::InvalidTokenEndpoint(_)
            | LwaTokenError::HostMismatch { .. } => Self::Config(err.to_string()),
            LwaTokenError::Transport { .. }
            | LwaTokenError::HttpStatus { .. }
            | LwaTokenError::InvalidResponse { .. } => Self::Upstream(err.to_string()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LwaTokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

struct CachedAccessToken {
    access_token: SecretString,
    expires_at: Instant,
    generation: u64,
}

#[derive(Default)]
struct AccountTokenState {
    cached: Option<CachedAccessToken>,
    generation: u64,
}

struct AccountTokenSlot {
    sealed_handle_id: String,
    account: AmazonAdsAccountConfig,
    state: Mutex<AccountTokenState>,
}

/// Manages Login with Amazon OAuth2 access tokens and pinned Amazon Ads headers across all
/// configured `[amazon_ads.accounts.*]` entries.
pub struct LwaTokenManager {
    token_url: Url,
    token_origin: PinnedOrigin,
    http_client: reqwest::Client,
    timeout: Duration,
    env: Arc<dyn EnvLookup>,
    accounts: BTreeMap<String, Arc<AccountTokenSlot>>,
}

impl fmt::Debug for LwaTokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let handles: Vec<&str> = self.accounts.keys().map(String::as_str).collect();
        f.debug_struct("LwaTokenManager")
            .field("token_origin", &self.token_origin)
            .field("timeout", &self.timeout)
            .field("accounts", &handles)
            .finish()
    }
}

impl LwaTokenManager {
    /// Creates a production [`LwaTokenManager`] talking only to `https://api.amazon.com/auth/o2/token`
    /// via Ring-0 [`UrlGuard`] and reading credential environment variables from the process.
    pub fn new(config: &AmazonAdsConfig, timeout: Duration) -> Result<Self, LwaTokenError> {
        Self::with_options(
            config,
            AMAZON_LWA_TOKEN_URL,
            Arc::new(ProcessEnvLookup),
            timeout,
        )
    }

    /// Creates an [`LwaTokenManager`] with an explicit token endpoint URL and [`EnvLookup`].
    ///
    /// Only the official [`AMAZON_LWA_TOKEN_URL`] or an explicit canonical loopback URL
    /// (`127.0.0.1` / `[::1]`) is accepted; every other endpoint fails closed.
    pub fn with_options(
        config: &AmazonAdsConfig,
        token_url_raw: &str,
        env: Arc<dyn EnvLookup>,
        timeout: Duration,
    ) -> Result<Self, LwaTokenError> {
        if timeout.is_zero() {
            return Err(LwaTokenError::InvalidTokenEndpoint(
                "timeout must be non-zero".to_owned(),
            ));
        }

        let is_loopback = is_explicit_loopback_upstream_url(token_url_raw)
            .map_err(|e| LwaTokenError::InvalidTokenEndpoint(e.to_string()))?;

        let (token_url, token_origin) = PinnedOrigin::parse_url(token_url_raw)
            .map_err(|e| LwaTokenError::InvalidTokenEndpoint(e.to_string()))?;

        let http_client = if is_loopback {
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .build()
                .map_err(|_| {
                    LwaTokenError::InvalidTokenEndpoint(
                        "failed to build loopback LwA HTTP client".to_owned(),
                    )
                })?
        } else {
            validate_official_lwa_url(&token_url)?;
            let policy = UrlGuardPolicy {
                allowed_domains: vec!["api.amazon.com".to_owned()],
                require_https: true,
                allow_ip_literals: false,
                allowed_ports: BTreeSet::from([443]),
                ..UrlGuardPolicy::default()
            };
            let lwa_guard = Arc::new(
                UrlGuard::new(policy)
                    .map_err(|e| LwaTokenError::InvalidTokenEndpoint(e.to_string()))?,
            );
            lwa_guard
                .validate_url_syntax_and_policy(token_url.as_str())
                .map_err(|e| LwaTokenError::InvalidTokenEndpoint(e.to_string()))?;
            build_safe_http_client(lwa_guard, 0)
                .map_err(|e| LwaTokenError::InvalidTokenEndpoint(e.to_string()))?
        };

        let mut accounts = BTreeMap::new();
        for (handle_id, account_cfg) in &config.accounts {
            accounts.insert(
                handle_id.clone(),
                Arc::new(AccountTokenSlot {
                    sealed_handle_id: handle_id.clone(),
                    account: account_cfg.clone(),
                    state: Mutex::new(AccountTokenState::default()),
                }),
            );
        }

        Ok(Self {
            token_url,
            token_origin,
            http_client,
            timeout,
            env,
            accounts,
        })
    }

    /// Returns a new [`LwaTokenManager`] reusing this manager's validated token endpoint,
    /// HTTP client, timeout, and environment lookup, but strictly bound to the accounts in
    /// `effective_config` (preventing unaccepted `icy.toml` edits from injecting accounts or
    /// swapping credential env vars / upstreams).
    #[must_use]
    pub fn with_effective_config(&self, effective_config: &AmazonAdsConfig) -> Self {
        let mut accounts = BTreeMap::new();
        for (handle_id, account_cfg) in &effective_config.accounts {
            accounts.insert(
                handle_id.clone(),
                Arc::new(AccountTokenSlot {
                    sealed_handle_id: handle_id.clone(),
                    account: account_cfg.clone(),
                    state: Mutex::new(AccountTokenState::default()),
                }),
            );
        }
        Self {
            token_url: self.token_url.clone(),
            token_origin: self.token_origin.clone(),
            http_client: self.http_client.clone(),
            timeout: self.timeout,
            env: Arc::clone(&self.env),
            accounts,
        }
    }

    /// Returns a cached valid access token or refreshes via LwA (`grant_type=refresh_token`),
    /// along with its monotonic generation counter.
    pub async fn get_access_token(
        &self,
        sealed_handle_id: &str,
    ) -> Result<(SecretString, u64), LwaTokenError> {
        let slot = self.slot(sealed_handle_id)?;
        let mut guard = slot.state.lock().await;
        if let Some(cached) = &guard.cached
            && Instant::now() < cached.expires_at
        {
            return Ok((cached.access_token.clone(), cached.generation));
        }
        self.refresh_locked(slot, &mut guard).await
    }

    /// Refreshes the account's access token after an HTTP 401 response.
    ///
    /// Coordinates concurrent callers via `failed_generation`: if another task already refreshed
    /// past `failed_generation` and that token is still valid, returns it without making a
    /// duplicate LwA call.
    pub async fn refresh_after_unauthorized(
        &self,
        sealed_handle_id: &str,
        failed_generation: u64,
    ) -> Result<(SecretString, u64), LwaTokenError> {
        let slot = self.slot(sealed_handle_id)?;
        let mut guard = slot.state.lock().await;
        if let Some(cached) = &guard.cached
            && cached.generation != failed_generation
            && Instant::now() < cached.expires_at
        {
            return Ok((cached.access_token.clone(), cached.generation));
        }
        guard.cached = None;
        self.refresh_locked(slot, &mut guard).await
    }

    /// Builds the four required Amazon Ads HTTP headers for `sealed_handle_id`, marking
    /// `Authorization` and `Amazon-Ads-ClientId` as sensitive header values.
    pub async fn build_request_headers(
        &self,
        sealed_handle_id: &str,
        expected_profile_id: Option<&str>,
    ) -> Result<ProvidedHeaders, LwaTokenError> {
        let slot = self.slot(sealed_handle_id)?;
        if let Some(expected) = expected_profile_id
            && (expected.is_empty() || expected != slot.account.profile_id)
        {
            return Err(LwaTokenError::ProfileMismatch {
                sealed_handle_id: sealed_handle_id.to_owned(),
            });
        }
        if slot.account.profile_id.trim().is_empty() {
            return Err(LwaTokenError::ProfileMismatch {
                sealed_handle_id: sealed_handle_id.to_owned(),
            });
        }

        let client_id = self.read_env_secret(
            &slot.sealed_handle_id,
            &slot.account.client_id_env,
            "client_id",
        )?;
        let (access_token, generation) = self.get_access_token(sealed_handle_id).await?;

        let bearer_str = Zeroizing::new(format!("Bearer {}", access_token.as_str()));
        let mut auth_val = HeaderValue::from_str(bearer_str.as_str()).map_err(|_| {
            LwaTokenError::InvalidCredentialFormat {
                sealed_handle_id: sealed_handle_id.to_owned(),
                field: "access_token",
            }
        })?;
        auth_val.set_sensitive(true);

        let mut client_id_val = HeaderValue::from_str(client_id.as_str()).map_err(|_| {
            LwaTokenError::InvalidCredentialFormat {
                sealed_handle_id: sealed_handle_id.to_owned(),
                field: "client_id",
            }
        })?;
        client_id_val.set_sensitive(true);

        let scope_val = HeaderValue::from_str(&slot.account.profile_id).map_err(|_| {
            LwaTokenError::InvalidCredentialFormat {
                sealed_handle_id: sealed_handle_id.to_owned(),
                field: "profile_id",
            }
        })?;

        let mut headers = HeaderMap::with_capacity(4);
        headers.insert(AUTHORIZATION, auth_val);
        headers.insert(
            HeaderName::from_static("amazon-ads-clientid"),
            client_id_val,
        );
        headers.insert(
            HeaderName::from_static("amazon-ads-ai-account-selection-mode"),
            HeaderValue::from_static(ACCOUNT_SELECTION_MODE_FIXED),
        );
        headers.insert(
            HeaderName::from_static("amazon-advertising-api-scope"),
            scope_val,
        );

        // Compile-time / runtime sanity check that static names match icy-guard constants.
        debug_assert!(HEADER_AMAZON_ADS_CLIENT_ID.eq_ignore_ascii_case("amazon-ads-clientid"));
        debug_assert!(
            HEADER_AMAZON_ADS_ACCOUNT_SELECTION_MODE
                .eq_ignore_ascii_case("amazon-ads-ai-account-selection-mode")
        );
        debug_assert!(HEADER_AMAZON_ADS_SCOPE.eq_ignore_ascii_case("amazon-advertising-api-scope"));

        Ok(ProvidedHeaders {
            headers,
            generation: Some(generation),
        })
    }

    /// Creates a host-pinned [`UpstreamHeaderProvider`] bound strictly to `pinned_upstream_url`
    /// for `sealed_handle_id`.
    pub fn header_provider_for_account(
        self: &Arc<Self>,
        sealed_handle_id: &str,
        pinned_upstream_url: &str,
    ) -> Result<Arc<dyn UpstreamHeaderProvider>, LwaTokenError> {
        let slot = self.slot(sealed_handle_id)?;
        let (_, pinned_origin) = PinnedOrigin::parse_url(pinned_upstream_url)
            .map_err(|e| LwaTokenError::InvalidTokenEndpoint(e.to_string()))?;
        Ok(Arc::new(AmazonAdsHeaderProvider {
            token_manager: Arc::clone(self),
            sealed_handle_id: slot.sealed_handle_id.clone(),
            profile_id: slot.account.profile_id.clone(),
            pinned_origin,
        }))
    }

    fn slot(&self, sealed_handle_id: &str) -> Result<&Arc<AccountTokenSlot>, LwaTokenError> {
        self.accounts
            .get(sealed_handle_id)
            .ok_or_else(|| LwaTokenError::UnknownAccount {
                sealed_handle_id: sealed_handle_id.to_owned(),
            })
    }

    fn read_env_secret(
        &self,
        sealed_handle_id: &str,
        env_var: &str,
        field: &'static str,
    ) -> Result<SecretString, LwaTokenError> {
        let raw = self
            .env
            .get(env_var)
            .ok_or_else(|| LwaTokenError::MissingEnvVar {
                sealed_handle_id: sealed_handle_id.to_owned(),
                env_var: env_var.to_owned(),
            })?;
        let trimmed = raw.trim().to_owned();
        drop(raw);
        let secret = SecretString::new(trimmed);
        if secret.as_str().is_empty() {
            return Err(LwaTokenError::MissingEnvVar {
                sealed_handle_id: sealed_handle_id.to_owned(),
                env_var: env_var.to_owned(),
            });
        }
        if secret
            .as_str()
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(LwaTokenError::InvalidCredentialFormat {
                sealed_handle_id: sealed_handle_id.to_owned(),
                field,
            });
        }
        Ok(secret)
    }

    async fn refresh_locked(
        &self,
        slot: &AccountTokenSlot,
        state: &mut AccountTokenState,
    ) -> Result<(SecretString, u64), LwaTokenError> {
        let handle = &slot.sealed_handle_id;
        if !self.token_origin.matches_url(&self.token_url) {
            return Err(LwaTokenError::HostMismatch {
                expected_origin: self.token_origin.to_string(),
            });
        }

        let client_id = self.read_env_secret(handle, &slot.account.client_id_env, "client_id")?;
        let client_secret =
            self.read_env_secret(handle, &slot.account.client_secret_env, "client_secret")?;
        let refresh_token =
            self.read_env_secret(handle, &slot.account.refresh_token_env, "refresh_token")?;

        let form_body = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "refresh_token")
                .append_pair("refresh_token", refresh_token.as_str())
                .append_pair("client_id", client_id.as_str())
                .append_pair("client_secret", client_secret.as_str())
                .finish(),
        );
        // Drop intermediate secret copies before waiting on network I/O.
        drop(client_id);
        drop(client_secret);
        drop(refresh_token);

        let mut resp = self
            .http_client
            .post(self.token_url.clone())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .timeout(self.timeout)
            .body(form_body.as_bytes().to_vec())
            .send()
            .await
            .map_err(|err| {
                let kind = if err.is_redirect() {
                    "redirect"
                } else if err.is_timeout() {
                    "timeout"
                } else if err.is_connect() {
                    "connect"
                } else {
                    "request"
                };
                tracing::warn!(
                    sealed_handle_id = %handle,
                    error_kind = kind,
                    "LwA token refresh transport failure"
                );
                LwaTokenError::Transport {
                    sealed_handle_id: handle.clone(),
                    kind,
                }
            })?;
        drop(form_body);

        let status = resp.status();
        if status.is_redirection() {
            tracing::warn!(
                sealed_handle_id = %handle,
                status = status.as_u16(),
                "LwA token endpoint attempted redirect; failing closed"
            );
            return Err(LwaTokenError::Transport {
                sealed_handle_id: handle.clone(),
                kind: "redirect",
            });
        }
        if status != StatusCode::OK {
            // Drain nothing sensitive into logs; only report the numeric HTTP status.
            tracing::warn!(
                sealed_handle_id = %handle,
                status = status.as_u16(),
                "LwA token endpoint rejected refresh"
            );
            return Err(LwaTokenError::HttpStatus {
                sealed_handle_id: handle.clone(),
                status: status.as_u16(),
            });
        }

        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = resp.chunk().await.map_err(|_| LwaTokenError::Transport {
            sealed_handle_id: handle.clone(),
            kind: "body",
        })? {
            if body.len() + chunk.len() > MAX_LWA_RESPONSE_BYTES {
                return Err(LwaTokenError::InvalidResponse {
                    sealed_handle_id: handle.clone(),
                    reason: "response exceeds size limit",
                });
            }
            body.extend_from_slice(&chunk);
        }

        let body_text = Zeroizing::new(String::from_utf8(body.to_vec()).map_err(|_| {
            LwaTokenError::InvalidResponse {
                sealed_handle_id: handle.clone(),
                reason: "response body is not valid UTF-8",
            }
        })?);
        drop(body);

        let strict_val = parse_strict_unique_json(body_text.as_str()).map_err(|_| {
            LwaTokenError::InvalidResponse {
                sealed_handle_id: handle.clone(),
                reason: "response is not valid unique-key JSON",
            }
        })?;
        drop(body_text);

        let parsed: LwaTokenResponse =
            serde_json::from_value(strict_val).map_err(|_| LwaTokenError::InvalidResponse {
                sealed_handle_id: handle.clone(),
                reason: "response failed strict OAuth2 schema check",
            })?;
        // Ensure optional returned refresh_token is explicitly zeroized if present.
        let _discard_rotated_refresh = parsed.refresh_token.map(SecretString::new);
        let _discard_scope = parsed.scope;

        if !parsed.token_type.eq_ignore_ascii_case("bearer") {
            return Err(LwaTokenError::InvalidResponse {
                sealed_handle_id: handle.clone(),
                reason: "token_type must be bearer",
            });
        }
        if parsed.expires_in == 0 || parsed.expires_in > MAX_TOKEN_TTL_SECS {
            return Err(LwaTokenError::InvalidResponse {
                sealed_handle_id: handle.clone(),
                reason: "expires_in out of permitted bounds",
            });
        }

        let access_token = SecretString::new(parsed.access_token);
        if access_token.as_str().is_empty()
            || access_token
                .as_str()
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(LwaTokenError::InvalidResponse {
                sealed_handle_id: handle.clone(),
                reason: "access_token is empty or contains illegal characters",
            });
        }

        let margin = REFRESH_SAFETY_MARGIN_SECS.min(parsed.expires_in / 2);
        let usable_secs = parsed.expires_in.saturating_sub(margin).max(1);
        let expires_at = Instant::now() + Duration::from_secs(usable_secs);

        state.generation = state.generation.saturating_add(1);
        let generation = state.generation;
        state.cached = Some(CachedAccessToken {
            access_token: access_token.clone(),
            expires_at,
            generation,
        });

        tracing::debug!(
            sealed_handle_id = %handle,
            expires_in_secs = parsed.expires_in,
            usable_secs,
            generation,
            "refreshed Amazon Ads access token"
        );

        Ok((access_token, generation))
    }
}

fn validate_official_lwa_url(url: &Url) -> Result<(), LwaTokenError> {
    if url.scheme() != "https" {
        return Err(LwaTokenError::InvalidTokenEndpoint(
            "remote LwA token endpoint must use https://".to_owned(),
        ));
    }
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if host != "api.amazon.com" {
        return Err(LwaTokenError::InvalidTokenEndpoint(format!(
            "remote LwA host '{host}' is not api.amazon.com"
        )));
    }
    if url.port().is_some_and(|p| p != 443) {
        return Err(LwaTokenError::InvalidTokenEndpoint(
            "remote LwA endpoint must use port 443".to_owned(),
        ));
    }
    if url.path() != "/auth/o2/token" || url.query().is_some() || url.fragment().is_some() {
        return Err(LwaTokenError::InvalidTokenEndpoint(
            "remote LwA endpoint must be exactly https://api.amazon.com/auth/o2/token".to_owned(),
        ));
    }
    Ok(())
}

/// Host-pinned [`UpstreamHeaderProvider`] for a single `[amazon_ads.accounts.*]` account.
///
/// Refuses to emit headers for any URL whose `(scheme, host, port)` differs from `pinned_origin`.
pub struct AmazonAdsHeaderProvider {
    token_manager: Arc<LwaTokenManager>,
    sealed_handle_id: String,
    profile_id: String,
    pinned_origin: PinnedOrigin,
}

impl fmt::Debug for AmazonAdsHeaderProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AmazonAdsHeaderProvider")
            .field("sealed_handle_id", &self.sealed_handle_id)
            .field("profile_id", &self.profile_id)
            .field("pinned_origin", &self.pinned_origin)
            .finish()
    }
}

#[async_trait]
impl UpstreamHeaderProvider for AmazonAdsHeaderProvider {
    async fn headers_for_request(&self, target_url: &Url) -> LocalResult<ProvidedHeaders> {
        if !self.pinned_origin.matches_url(target_url) {
            tracing::warn!(
                sealed_handle_id = %self.sealed_handle_id,
                expected_origin = %self.pinned_origin,
                "refused to emit Amazon Ads auth headers for unpinned origin"
            );
            return Err(LocalError::UpstreamRejected {
                upstream: self.sealed_handle_id.clone(),
                message: format!(
                    "refused to attach Amazon Ads headers outside pinned origin {}",
                    self.pinned_origin
                ),
            });
        }
        self.token_manager
            .build_request_headers(&self.sealed_handle_id, Some(&self.profile_id))
            .await
            .map_err(LocalError::from)
    }

    async fn on_unauthorized(&self, failed_generation: Option<u64>) -> LocalResult<bool> {
        let Some(gen_id) = failed_generation else {
            return Ok(false);
        };
        let _ = self
            .token_manager
            .refresh_after_unauthorized(&self.sealed_handle_id, gen_id)
            .await?;
        Ok(true)
    }
}
