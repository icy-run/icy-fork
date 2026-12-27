//! File-backed retail business context loader (`days_of_supply`, `has_buy_box`, `lookback_14d_clicks`).
//!
//! Reads `[amazon_ads].context_file` fresh on each lookup so owner-scheduled updates (for
//! example a stock drop between staging and approval) take effect immediately. Fails closed on
//! missing files, oversized files, duplicate JSON keys, unknown fields, malformed timestamps,
//! future timestamps, stale snapshots, negative counters, or missing profile/entity records.

use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use icy_canon::parse_strict_unique_json;
use icy_config::{AmazonAdsConfig, MAX_ADS_CONTEXT_MAX_AGE_SECS};
use icy_guard::{
    CampaignRetailState, GuardError, MAX_SAFE_JCS_INT, RetailContextSnapshot, RetailContextSource,
    TargetRetailState,
};
use tokio::io::AsyncReadExt;

/// Upper bound on `[amazon_ads].context_file` size read into memory (16 MiB).
pub const MAX_CONTEXT_FILE_BYTES: u64 = 16 * 1024 * 1024;

type ClockFn = dyn Fn() -> DateTime<Utc> + Send + Sync;

/// [`RetailContextSource`] backed by the owner-written JSON snapshot at `[amazon_ads].context_file`.
pub struct FileRetailContextSource {
    path: PathBuf,
    max_age_secs: u64,
    clock: Arc<ClockFn>,
}

impl fmt::Debug for FileRetailContextSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileRetailContextSource")
            .field("path", &self.path)
            .field("max_age_secs", &self.max_age_secs)
            .finish()
    }
}

impl FileRetailContextSource {
    /// Constructs a context loader using the system UTC clock.
    pub fn new(path: PathBuf, max_age_secs: u64) -> Result<Self, GuardError> {
        Self::with_clock(path, max_age_secs, Utc::now)
    }

    /// Constructs a context loader from `[amazon_ads]` configuration.
    pub fn from_config(config: &AmazonAdsConfig) -> Result<Self, GuardError> {
        Self::new(config.context_file.clone(), config.context_max_age_secs)
    }

    /// Constructs a context loader with an injectable UTC clock (useful for deterministic
    /// staleness and future-timestamp boundary tests).
    pub fn with_clock<F>(path: PathBuf, max_age_secs: u64, clock: F) -> Result<Self, GuardError>
    where
        F: Fn() -> DateTime<Utc> + Send + Sync + 'static,
    {
        validate_context_path(&path)?;
        if max_age_secs == 0 || max_age_secs > MAX_ADS_CONTEXT_MAX_AGE_SECS {
            return Err(GuardError::Config(format!(
                "context_max_age_secs must be within 1..={MAX_ADS_CONTEXT_MAX_AGE_SECS}"
            )));
        }
        Ok(Self {
            path,
            max_age_secs,
            clock: Arc::new(clock),
        })
    }

    /// Reads, parses, and freshness-checks the retail context snapshot from disk.
    pub async fn load_snapshot(&self) -> Result<RetailContextSnapshot, GuardError> {
        let meta = tokio::fs::metadata(&self.path).await.map_err(|err| {
            GuardError::RetailContext(format!(
                "failed to stat retail context file '{}': {}",
                self.path.display(),
                err.kind()
            ))
        })?;
        if !meta.is_file() {
            return Err(GuardError::RetailContext(format!(
                "retail context path '{}' is not a regular file",
                self.path.display()
            )));
        }
        if meta.len() > MAX_CONTEXT_FILE_BYTES {
            return Err(GuardError::RetailContext(format!(
                "retail context file exceeds maximum allowed size ({MAX_CONTEXT_FILE_BYTES} bytes)"
            )));
        }

        let file = tokio::fs::File::open(&self.path).await.map_err(|err| {
            GuardError::RetailContext(format!(
                "failed to open retail context file '{}': {}",
                self.path.display(),
                err.kind()
            ))
        })?;

        let mut buf = Vec::new();
        let mut reader = file.take(MAX_CONTEXT_FILE_BYTES + 1);
        reader.read_to_end(&mut buf).await.map_err(|err| {
            GuardError::RetailContext(format!(
                "failed to read retail context file '{}': {}",
                self.path.display(),
                err.kind()
            ))
        })?;

        if buf.len() as u64 > MAX_CONTEXT_FILE_BYTES {
            return Err(GuardError::RetailContext(format!(
                "retail context file exceeds maximum allowed size ({MAX_CONTEXT_FILE_BYTES} bytes)"
            )));
        }

        let raw = String::from_utf8(buf).map_err(|_| {
            GuardError::RetailContext("retail context file is not valid UTF-8".to_owned())
        })?;

        let strict_json = parse_strict_unique_json(&raw).map_err(|err| {
            GuardError::RetailContext(format!("malformed retail context JSON: {err}"))
        })?;

        let snapshot: RetailContextSnapshot =
            serde_json::from_value(strict_json).map_err(|err| {
                GuardError::RetailContext(format!("invalid retail context schema: {err}"))
            })?;

        let as_of = DateTime::parse_from_rfc3339(&snapshot.as_of)
            .map_err(|_| {
                GuardError::RetailContext(
                    "retail context 'as_of' is not a valid RFC 3339 timestamp".to_owned(),
                )
            })?
            .with_timezone(&Utc);

        let now = (self.clock)();
        if as_of > now {
            return Err(GuardError::RetailContext(
                "retail context 'as_of' timestamp is in the future".to_owned(),
            ));
        }

        let max_age = Duration::seconds(self.max_age_secs as i64);
        if now.signed_duration_since(as_of) > max_age {
            return Err(GuardError::RetailContext(format!(
                "retail context snapshot is stale (older than {}s)",
                self.max_age_secs
            )));
        }

        Ok(snapshot)
    }
}

#[async_trait]
impl RetailContextSource for FileRetailContextSource {
    async fn get_campaign_retail_state(
        &self,
        profile_id: &str,
        campaign_id: &str,
    ) -> Result<CampaignRetailState, GuardError> {
        if profile_id.trim().is_empty() || campaign_id.trim().is_empty() {
            return Err(GuardError::RetailContext(
                "profile_id and campaign_id must be non-empty".to_owned(),
            ));
        }

        let snapshot = self.load_snapshot().await?;
        let profile = snapshot.profiles.get(profile_id).ok_or_else(|| {
            GuardError::RetailContext(format!(
                "profile '{profile_id}' not found in retail context"
            ))
        })?;
        let state = profile.campaigns.get(campaign_id).ok_or_else(|| {
            GuardError::RetailContext(format!(
                "campaign '{campaign_id}' not found under profile '{profile_id}' in retail context"
            ))
        })?;

        if state.min_asin_days_of_supply < 0 || state.min_asin_days_of_supply > MAX_SAFE_JCS_INT {
            return Err(GuardError::RetailContext(format!(
                "campaign '{campaign_id}' has out-of-range min_asin_days_of_supply"
            )));
        }

        Ok(state.clone())
    }

    async fn get_target_retail_state(
        &self,
        profile_id: &str,
        target_id: &str,
    ) -> Result<TargetRetailState, GuardError> {
        if profile_id.trim().is_empty() || target_id.trim().is_empty() {
            return Err(GuardError::RetailContext(
                "profile_id and target_id must be non-empty".to_owned(),
            ));
        }

        let snapshot = self.load_snapshot().await?;
        let profile = snapshot.profiles.get(profile_id).ok_or_else(|| {
            GuardError::RetailContext(format!(
                "profile '{profile_id}' not found in retail context"
            ))
        })?;
        let state = profile.targets.get(target_id).ok_or_else(|| {
            GuardError::RetailContext(format!(
                "target '{target_id}' not found under profile '{profile_id}' in retail context"
            ))
        })?;

        if state.lookback_14d_clicks < 0 || state.lookback_14d_clicks > MAX_SAFE_JCS_INT {
            return Err(GuardError::RetailContext(format!(
                "target '{target_id}' has out-of-range lookback_14d_clicks"
            )));
        }

        Ok(state.clone())
    }
}

fn validate_context_path(path: &Path) -> Result<(), GuardError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(GuardError::Config(
            "retail context_file must be a non-empty absolute path without NUL bytes".to_owned(),
        ));
    }
    if !path.is_absolute() {
        return Err(GuardError::Config(format!(
            "retail context_file '{}' must be an absolute path",
            path.display()
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(GuardError::Config(format!(
            "retail context_file '{}' must not contain '..' parent traversal",
            path.display()
        )));
    }
    Ok(())
}
