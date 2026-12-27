//! TOTP verification with single-step window tracking, replay prevention, and persistent lockout.
//!
//! Security invariants:
//! - TOTP secrets are persisted strictly outside `icy.db` in a `0600` private file under `~/.icy`
//!   (`totp_secrets.json`), never logged, and wrapped in `Zeroizing` buffers in memory.
//! - Verification tries steps `-1`, `0`, and `+1` one at a time with `skew = 0` and records the
//!   exact matched 30-second window start in `totp_used_windows` in its own immediate commit.
//!   Reusing a code in the same window or the adjacent window hits the primary key and is refused.
//! - Five wrong codes within 15 minutes (`TOTP_LOCKOUT_THRESHOLD` / `TOTP_LOCKOUT_WINDOW_SECS`)
//!   lock the approver in SQLite (`totp_failures`), surviving gateway restarts.
//! - The `approver_id` recorded in receipts always comes from the enrolled record, never from
//!   untrusted request input.
//! - TOTP is valid only for staged Amazon Ads mutations, never for control-plane actions.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use icy_guard::{ApprovalMethod, ApprovalRecord, TOTP_LOCKOUT_THRESHOLD, TOTP_LOCKOUT_WINDOW_SECS};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::Zeroizing;

use crate::error::{LocalError, LocalResult};
use crate::keys::{create_private_dir, write_secret_file_0600};

/// Filename for the `0600` private TOTP secrets file inside the icy home/key directory.
pub const TOTP_SECRETS_FILENAME: &str = "totp_secrets.json";

/// RFC 6238 step duration in seconds.
pub const TOTP_STEP_SECS: u64 = 30;

/// RFC 6238 digit count.
pub const TOTP_DIGITS: u8 = 6;

/// Issuer label encoded in `otpauth://` enrolment URIs.
pub const TOTP_ISSUER: &str = "icy-local";

const TOTP_SECRETS_VERSION: u32 = 1;
const MIN_SECRET_BYTES: usize = 16;
const MAX_APPROVER_ID_LEN: usize = 128;

/// Errors produced during TOTP enrolment, storage, or verification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TotpError {
    /// Approver identifier is malformed.
    #[error("invalid approver identifier: {0}")]
    InvalidApproverId(String),
    /// Approver is not enrolled for TOTP.
    #[error("approver is not enrolled for TOTP")]
    NotEnrolled,
    /// Approver is already enrolled (call revoke or rotate explicitly).
    #[error("approver '{0}' is already enrolled for TOTP")]
    AlreadyEnrolled(String),
    /// Provided challenge hash does not match the staged item's challenge hash.
    #[error("TOTP challenge_sha256 mismatch")]
    ChallengeMismatch,
    /// Approver is locked out after too many failed TOTP attempts.
    #[error(
        "approver locked out after {failures} failed TOTP attempts within the last {window_secs}s"
    )]
    LockedOut {
        /// Number of failures recorded in the rolling window.
        failures: u32,
        /// Rolling lockout window in seconds.
        window_secs: i64,
    },
    /// Submitted TOTP code did not match step -1, 0, or +1.
    #[error("invalid TOTP code")]
    InvalidCode,
    /// Matched TOTP step window was already used by this approver.
    #[error("TOTP code already used for window {window_unix}")]
    WindowAlreadyUsed {
        /// Matched 30-second Unix window start timestamp.
        window_unix: i64,
    },
    /// Clock timestamp is invalid (before Unix epoch or overflowing).
    #[error("invalid verification timestamp")]
    InvalidTimestamp,
    /// Underlying secret file or database persistence error (secret-free).
    #[error("TOTP persistence error: {0}")]
    Persistence(String),
}

impl TotpError {
    /// Maps this error to an HTTP status code for loopback approval routes.
    #[must_use]
    pub const fn status_code(&self) -> http::StatusCode {
        match self {
            Self::InvalidApproverId(_) | Self::InvalidTimestamp => http::StatusCode::BAD_REQUEST,
            Self::NotEnrolled | Self::InvalidCode => http::StatusCode::UNAUTHORIZED,
            Self::AlreadyEnrolled(_) | Self::ChallengeMismatch | Self::WindowAlreadyUsed { .. } => {
                http::StatusCode::CONFLICT
            }
            Self::LockedOut { .. } => http::StatusCode::TOO_MANY_REQUESTS,
            Self::Persistence(_) => http::StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Outcome of atomically checking persistent lockout and consuming a 30-second TOTP window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpWindowConsumeResult {
    /// Window newly consumed; approver was not locked out.
    Consumed,
    /// `(approver_id, totp_window_unix)` was already used.
    WindowAlreadyUsed,
    /// Approver reached the 15-minute failure lockout threshold inside the atomic transaction.
    LockedOut {
        /// Recent failure count observed inside the transaction.
        failures: u32,
    },
}

/// Persistent SQLite operations needed for single-use TOTP windows and restart-safe lockout.
///
/// Backed by `totp_used_windows` and `totp_failures` from migration `0015_amazon_ads_guard.sql`.
#[async_trait]
pub trait TotpReplayStore: Send + Sync {
    /// Counts failed TOTP attempts for `approver_id` with `failed_at_unix >= since_unix`.
    async fn count_totp_failures_since(
        &self,
        approver_id: &str,
        since_unix: i64,
    ) -> LocalResult<u32>;

    /// Persists one failed TOTP attempt in its own committed transaction so restarts preserve lockout.
    async fn record_totp_failure(
        &self,
        approver_id: &str,
        failed_at_utc: &str,
        failed_at_unix: i64,
    ) -> LocalResult<()>;

    /// Atomically inserts `(approver_id, totp_window_unix, stage_id)` into `totp_used_windows`
    /// in its own committed transaction.
    ///
    /// Returns `Ok(true)` when newly inserted, or `Ok(false)` when that `(approver_id, window)`
    /// pair already exists.
    async fn consume_totp_window(
        &self,
        approver_id: &str,
        totp_window_unix: i64,
        stage_id: &str,
    ) -> LocalResult<bool>;

    /// Atomically checks lockout (`failed_at_unix >= since_unix`) and consumes
    /// `(approver_id, totp_window_unix, stage_id)` in a single `BEGIN IMMEDIATE` transaction.
    async fn consume_totp_window_checked(
        &self,
        approver_id: &str,
        totp_window_unix: i64,
        stage_id: &str,
        since_unix: i64,
    ) -> LocalResult<TotpWindowConsumeResult> {
        let failures = self
            .count_totp_failures_since(approver_id, since_unix)
            .await?;
        if failures >= TOTP_LOCKOUT_THRESHOLD {
            return Ok(TotpWindowConsumeResult::LockedOut { failures });
        }
        if self
            .consume_totp_window(approver_id, totp_window_unix, stage_id)
            .await?
        {
            Ok(TotpWindowConsumeResult::Consumed)
        } else {
            Ok(TotpWindowConsumeResult::WindowAlreadyUsed)
        }
    }
}

/// One-time enrolment material returned when provisioning a TOTP secret for an approver.
///
/// `Debug` redacts both the raw base32 secret and the `otpauth://` URI so they are never logged.
#[derive(Clone)]
pub struct TotpEnrollment {
    /// Canonical enrolled approver identifier.
    pub approver_id: String,
    /// Unpadded RFC 4648 base32 secret for authenticator app setup.
    pub secret_base32: Zeroizing<String>,
    /// `otpauth://totp/...` provisioning URI.
    pub otpauth_url: Zeroizing<String>,
}

impl fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollment")
            .field("approver_id", &self.approver_id)
            .field("secret_base32", &"<REDACTED>")
            .field("otpauth_url", &"<REDACTED>")
            .finish()
    }
}

/// Output of a verified, single-use TOTP stage approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTotpApproval {
    /// Canonical approver ID loaded from the enrolled secret store (never raw request input).
    pub approver_id: String,
    /// Matched 30-second Unix window start (`matched_step * 30`) recorded in `totp_used_windows`.
    pub matched_window_unix: i64,
    /// UTC RFC 3339 timestamp when approval succeeded.
    pub approved_at_utc: String,
}

impl VerifiedTotpApproval {
    /// Builds the canonical [`ApprovalRecord`] embedded in a spend receipt.
    #[must_use]
    pub fn into_approval_record(
        self,
        stage_id: impl Into<String>,
        challenge_sha256: impl Into<String>,
    ) -> ApprovalRecord {
        ApprovalRecord {
            stage_id: stage_id.into(),
            method: ApprovalMethod::Totp.as_str().to_owned(),
            approver_id: self.approver_id,
            approved_at_utc: self.approved_at_utc,
            challenge_sha256: challenge_sha256.into(),
            seen_values: None,
            fido2: None,
            totp_window_unix: Some(self.matched_window_unix),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedTotpSecrets {
    version: u32,
    approvers: BTreeMap<String, String>,
}

/// File-backed `0600` TOTP secret store kept under `~/.icy` (never inside `icy.db`).
///
/// `Debug` redacts all secret material.
pub struct TotpSecretStore {
    path: PathBuf,
    secrets: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>>,
}

impl fmt::Debug for TotpSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.secrets.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("TotpSecretStore")
            .field("path", &self.path)
            .field("enrolled_count", &count)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Enrolled canonical approver identifier paired with its zeroized raw secret bytes.
pub type EnrolledTotpSecret = (String, Zeroizing<Vec<u8>>);

impl TotpSecretStore {
    /// Opens (or initializes an empty in-memory view for) `home_dir/totp_secrets.json`.
    ///
    /// Fails closed if the file exists and is a symlink, has permissive POSIX permissions
    /// (`mode & 0o077 != 0`), or contains malformed JSON/base32/short secrets.
    pub fn open_in_dir(home_dir: &Path) -> LocalResult<Self> {
        Self::open_file(home_dir.join(TOTP_SECRETS_FILENAME))
    }

    /// Opens an explicit `totp_secrets.json` path with strict `0600` and symlink validation.
    pub fn open_file(path: impl Into<PathBuf>) -> LocalResult<Self> {
        let path = path.into();
        let secrets = load_secrets_file(&path)?;
        Ok(Self {
            path,
            secrets: Mutex::new(secrets),
        })
    }

    /// Returns the path of the `0600` secrets file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Generates a fresh 160-bit CSPRNG TOTP secret for `approver_id` and persists it atomically.
    pub fn enroll(&self, approver_id: &str) -> Result<TotpEnrollment, TotpError> {
        validate_approver_id(approver_id)?;
        let secret = Secret::generate();
        self.enroll_with_secret(approver_id, secret.as_bytes())
    }

    /// Enrolls `approver_id` with an explicit raw secret (`>= 16` bytes) and persists it atomically.
    pub fn enroll_with_secret(
        &self,
        approver_id: &str,
        raw_secret: &[u8],
    ) -> Result<TotpEnrollment, TotpError> {
        validate_approver_id(approver_id)?;
        if raw_secret.len() < MIN_SECRET_BYTES {
            return Err(TotpError::Persistence(format!(
                "TOTP secret must be at least {MIN_SECRET_BYTES} bytes"
            )));
        }

        let totp = build_totp_for_uri(approver_id, raw_secret)?;
        let otpauth_url =
            Zeroizing::new(totp.to_url().map_err(|e| {
                TotpError::Persistence(format!("failed to build otpauth URI: {e}"))
            })?);
        let secret_base32 = Zeroizing::new(totp.secret().to_base32());

        let mut guard = self
            .secrets
            .lock()
            .map_err(|_| TotpError::Persistence("TOTP secret store lock poisoned".to_owned()))?;
        if guard.contains_key(approver_id) {
            return Err(TotpError::AlreadyEnrolled(approver_id.to_owned()));
        }
        guard.insert(approver_id.to_owned(), Zeroizing::new(raw_secret.to_vec()));
        if let Err(err) = save_secrets_file(&self.path, &guard) {
            guard.remove(approver_id);
            return Err(TotpError::Persistence(err.to_string()));
        }

        Ok(TotpEnrollment {
            approver_id: approver_id.to_owned(),
            secret_base32,
            otpauth_url,
        })
    }

    /// Removes `approver_id` from the private secrets file and persists atomically.
    pub fn revoke(&self, approver_id: &str) -> Result<bool, TotpError> {
        validate_approver_id(approver_id)?;
        let mut guard = self
            .secrets
            .lock()
            .map_err(|_| TotpError::Persistence("TOTP secret store lock poisoned".to_owned()))?;
        let removed = guard.remove(approver_id);
        if removed.is_none() {
            return Ok(false);
        }
        if let Err(err) = save_secrets_file(&self.path, &guard) {
            if let Some(prev) = removed {
                guard.insert(approver_id.to_owned(), prev);
            }
            return Err(TotpError::Persistence(err.to_string()));
        }
        Ok(true)
    }

    /// Returns the enrolled canonical `(approver_id, secret_bytes)` pair if enrolled.
    pub fn lookup_enrolled(
        &self,
        approver_id: &str,
    ) -> Result<Option<EnrolledTotpSecret>, TotpError> {
        validate_approver_id(approver_id)?;
        let guard = self
            .secrets
            .lock()
            .map_err(|_| TotpError::Persistence("TOTP secret store lock poisoned".to_owned()))?;
        Ok(guard
            .get_key_value(approver_id)
            .map(|(k, v)| (k.clone(), v.clone())))
    }

    /// Lists all enrolled approver identifiers (never secrets).
    pub fn list_approvers(&self) -> Result<Vec<String>, TotpError> {
        let guard = self
            .secrets
            .lock()
            .map_err(|_| TotpError::Persistence("TOTP secret store lock poisoned".to_owned()))?;
        Ok(guard.keys().cloned().collect())
    }
}

/// Verifies TOTP stage approvals with exact single-step matching, single-use window recording,
/// and persistent SQLite lockout.
pub struct TotpVerifier<'a, S: TotpReplayStore + ?Sized> {
    secrets: &'a TotpSecretStore,
    store: &'a S,
}

impl<'a, S: TotpReplayStore + ?Sized> TotpVerifier<'a, S> {
    /// Creates a new [`TotpVerifier`] combining the private `~/.icy` secrets store and SQLite
    /// replay/lockout store.
    #[must_use]
    pub const fn new(secrets: &'a TotpSecretStore, store: &'a S) -> Self {
        Self { secrets, store }
    }

    /// Returns whether `approver_id` is currently locked out at `now`.
    pub async fn is_locked_out(
        &self,
        approver_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, TotpError> {
        validate_approver_id(approver_id)?;
        let since_unix = now.timestamp().saturating_sub(TOTP_LOCKOUT_WINDOW_SECS);
        let failures = self
            .store
            .count_totp_failures_since(approver_id, since_unix)
            .await
            .map_err(|e| TotpError::Persistence(e.to_string()))?;
        Ok(failures >= TOTP_LOCKOUT_THRESHOLD)
    }

    /// Verifies a TOTP approval for a staged item and immediately consumes the matched 30-second
    /// window in its own committed SQLite write.
    ///
    /// Order of checks (fail-closed):
    /// 1. Resolve `approver_id` strictly from the enrolled secret store.
    /// 2. Check persistent 15-minute lockout (`>= 5` failures -> reject even valid codes).
    /// 3. Verify `submitted_challenge_sha256 == expected_challenge_sha256` in constant time.
    /// 4. Try steps `-1`, `0`, `+1` one at a time with `skew = 0`.
    ///    - If none matches: persist failure to `totp_failures` and refuse.
    /// 5. Insert `(enrolled_approver_id, matched_step * 30, stage_id)` into `totp_used_windows`
    ///    in its own commit. Duplicate primary key -> refuse.
    pub async fn verify_stage_approval(
        &self,
        approver_id: &str,
        stage_id: &str,
        expected_challenge_sha256: &str,
        submitted_challenge_sha256: &str,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<VerifiedTotpApproval, TotpError> {
        let now_unix = now.timestamp();
        if now_unix < 0 {
            return Err(TotpError::InvalidTimestamp);
        }

        let (enrolled_approver_id, secret_bytes) = self
            .secrets
            .lookup_enrolled(approver_id)?
            .ok_or(TotpError::NotEnrolled)?;

        let lockout_since = now_unix.saturating_sub(TOTP_LOCKOUT_WINDOW_SECS);
        let recent_failures = self
            .store
            .count_totp_failures_since(&enrolled_approver_id, lockout_since)
            .await
            .map_err(|e| TotpError::Persistence(e.to_string()))?;
        if recent_failures >= TOTP_LOCKOUT_THRESHOLD {
            tracing::warn!(
                approver_id = %enrolled_approver_id,
                failures = recent_failures,
                "TOTP approval refused: approver is locked out"
            );
            return Err(TotpError::LockedOut {
                failures: recent_failures,
                window_secs: TOTP_LOCKOUT_WINDOW_SECS,
            });
        }

        if !ct_eq_str(expected_challenge_sha256, submitted_challenge_sha256) {
            return Err(TotpError::ChallengeMismatch);
        }

        let now_rfc3339 = now.to_rfc3339_opts(SecondsFormat::Secs, true);
        let Some(matched_window_unix) =
            match_totp_window_exact(&secret_bytes, code, now_unix as u64)?
        else {
            self.store
                .record_totp_failure(&enrolled_approver_id, &now_rfc3339, now_unix)
                .await
                .map_err(|e| TotpError::Persistence(e.to_string()))?;
            tracing::warn!(
                approver_id = %enrolled_approver_id,
                "TOTP approval refused: invalid code"
            );
            return Err(TotpError::InvalidCode);
        };

        match self
            .store
            .consume_totp_window_checked(
                &enrolled_approver_id,
                matched_window_unix,
                stage_id,
                lockout_since,
            )
            .await
            .map_err(|e| TotpError::Persistence(e.to_string()))?
        {
            TotpWindowConsumeResult::Consumed => {}
            TotpWindowConsumeResult::LockedOut { failures } => {
                tracing::warn!(
                    approver_id = %enrolled_approver_id,
                    failures,
                    "TOTP approval refused inside commit: approver is locked out"
                );
                return Err(TotpError::LockedOut {
                    failures,
                    window_secs: TOTP_LOCKOUT_WINDOW_SECS,
                });
            }
            TotpWindowConsumeResult::WindowAlreadyUsed => {
                tracing::warn!(
                    approver_id = %enrolled_approver_id,
                    window_unix = matched_window_unix,
                    "TOTP approval refused: window already used"
                );
                return Err(TotpError::WindowAlreadyUsed {
                    window_unix: matched_window_unix,
                });
            }
        }

        Ok(VerifiedTotpApproval {
            approver_id: enrolled_approver_id,
            matched_window_unix,
            approved_at_utc: now_rfc3339,
        })
    }
}

/// Tries TOTP steps `-1`, `0`, and `+1` one at a time with `skew = 0` and returns the matched
/// window's Unix start timestamp (`matched_step * 30`), or `None` if no step matches.
pub fn match_totp_window_exact(
    secret_bytes: &[u8],
    code: &str,
    now_unix: u64,
) -> Result<Option<i64>, TotpError> {
    if code.len() != usize::from(TOTP_DIGITS) || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }

    let totp = build_totp_zero_skew(secret_bytes)?;
    let current_step = now_unix / TOTP_STEP_SECS;
    let candidates = [
        current_step.checked_sub(1),
        Some(current_step),
        current_step.checked_add(1),
    ];

    for step in candidates.into_iter().flatten() {
        let Some(window_start_u64) = step.checked_mul(TOTP_STEP_SECS) else {
            continue;
        };
        if totp.check(code, window_start_u64) == Some(step) {
            let window_start =
                i64::try_from(window_start_u64).map_err(|_| TotpError::InvalidTimestamp)?;
            return Ok(Some(window_start));
        }
    }

    Ok(None)
}

/// Generates a 6-digit RFC 6238 SHA-1 TOTP code for `secret_bytes` at `unix_time` (primarily for
/// tests and provisioning verification).
pub fn generate_totp_code(secret_bytes: &[u8], unix_time: u64) -> Result<String, TotpError> {
    let totp = build_totp_zero_skew(secret_bytes)?;
    Ok(totp.generate(unix_time).to_string())
}

fn build_totp_zero_skew(secret_bytes: &[u8]) -> Result<Totp, TotpError> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(TOTP_DIGITS)
        .with_skew(0)
        .with_step_duration(TOTP_STEP_SECS)
        .with_secret(secret_bytes)
        .build()
        .map_err(|e| TotpError::Persistence(format!("invalid TOTP configuration: {e}")))
}

fn build_totp_for_uri(approver_id: &str, secret_bytes: &[u8]) -> Result<Totp, TotpError> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(TOTP_DIGITS)
        .with_skew(0)
        .with_step_duration(TOTP_STEP_SECS)
        .with_secret(secret_bytes)
        .with_issuer(Some(TOTP_ISSUER))
        .with_account_name(approver_id)
        .build()
        .map_err(|e| TotpError::Persistence(format!("invalid TOTP enrolment config: {e}")))
}

pub(crate) fn validate_approver_id(approver_id: &str) -> Result<(), TotpError> {
    if approver_id.is_empty()
        || approver_id.len() > MAX_APPROVER_ID_LEN
        || approver_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ':')
    {
        return Err(TotpError::InvalidApproverId(
            "must be 1..=128 non-whitespace characters without ':' or control chars".to_owned(),
        ));
    }
    Ok(())
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn load_secrets_file(path: &Path) -> LocalResult<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(err.into()),
        Ok(_) => {}
    }

    let raw = read_private_file_0600(path)?;
    let persisted: PersistedTotpSecrets = serde_json::from_str(&raw).map_err(|e| {
        LocalError::Key(format!(
            "failed to parse TOTP secrets file {}: {e}",
            path.display()
        ))
    })?;
    if persisted.version != TOTP_SECRETS_VERSION {
        return Err(LocalError::Key(format!(
            "unsupported TOTP secrets file version {}",
            persisted.version
        )));
    }

    let mut out = BTreeMap::new();
    for (approver_id, b32) in persisted.approvers {
        validate_approver_id(&approver_id)
            .map_err(|e| LocalError::Key(format!("invalid approver in TOTP secrets file: {e}")))?;
        let secret = Secret::try_from_base32(&b32).map_err(|_| {
            LocalError::Key(format!(
                "invalid base32 TOTP secret for approver '{approver_id}' in {}",
                path.display()
            ))
        })?;
        if secret.as_bytes().len() < MIN_SECRET_BYTES {
            return Err(LocalError::Key(format!(
                "TOTP secret for approver '{approver_id}' is shorter than {MIN_SECRET_BYTES} bytes"
            )));
        }
        out.insert(approver_id, Zeroizing::new(secret.as_bytes().to_vec()));
    }
    Ok(out)
}

fn save_secrets_file(
    path: &Path,
    secrets: &BTreeMap<String, Zeroizing<Vec<u8>>>,
) -> LocalResult<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_private_dir(parent)?;
    }
    let mut encoded = BTreeMap::new();
    for (approver_id, raw) in secrets {
        let sec = Secret::from(raw.as_slice());
        encoded.insert(approver_id.clone(), sec.to_base32());
    }
    let payload = PersistedTotpSecrets {
        version: TOTP_SECRETS_VERSION,
        approvers: encoded,
    };
    let json = Zeroizing::new(serde_json::to_string_pretty(&payload)?);
    write_secret_file_0600(path, json.as_bytes())
}

/// Reads a private `0600` regular non-symlink file with TOCTOU inode verification.
pub(crate) fn read_private_file_0600(path: &Path) -> LocalResult<Zeroizing<String>> {
    let lstat = fs::symlink_metadata(path)?;
    if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
        return Err(LocalError::Key(format!(
            "refusing to read private file {}: must be a regular non-symlink file",
            path.display()
        )));
    }

    let mut file = File::open(path)?;
    let fstat = file.metadata()?;
    if !fstat.file_type().is_file() {
        return Err(LocalError::Key(format!(
            "refusing to read private file {}: opened handle is not a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
            return Err(LocalError::Key(format!(
                "refusing to read private file {}: concurrent TOCTOU swap detected",
                path.display()
            )));
        }
        let mode = fstat.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(LocalError::Key(format!(
                "refusing to read private file {} with permissive mode {:04o}; expected 0600",
                path.display(),
                mode
            )));
        }
    }

    #[cfg(windows)]
    if !icy_sandbox::win_handle::is_restricted_to_owner(&file)? {
        return Err(LocalError::Key(format!(
            "refusing to read private file {}: other users can open it",
            path.display()
        )));
    }

    let mut contents = Zeroizing::new(String::new());
    file.read_to_string(&mut contents)?;
    Ok(contents)
}
