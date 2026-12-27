//! CLI subcommands under `icy ads` for offline spend-receipt verification, packet export,
//! spend-receipt public key inspection, and approver public key export:
//!
//! - `icy ads verify-receipts --packet F --pubkey-b64url K [--approver-keys F] [--profile-id P] [--expect-head HASH]`
//! - `icy ads export-receipts [--db icy.db] [--profile-id P] [--out F]`
//! - `icy ads public-key [--key-dir DIR] [--create] [--json]`
//! - `icy ads export-approver-keys [--db icy.db] [--out F] [--active-only]`

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use clap::{Args, Subcommand};
use icy_config::parse_config;
use icy_guard::contracts::{
    Fido2AssertionVerifier, Fido2CredentialRecord, PacketVerificationReport, PacketVerifyExit,
    SignedSpendReceipt, SpendReceiptRow,
};
use icy_guard::packet::{
    PacketVerifyOptions, approver_keys_map_from_records, format_approver_keys_json,
    format_receipts_ndjson, format_verification_report, parse_approver_keys_json,
    verify_packet_file,
};
use icy_guard::spend_receipt::{
    decode_verifying_key_b64url, receipt_from_row, spend_receipt_key_id,
};
use icy_store_sqlite::SqliteStore;
use serde_json::json;
use uuid::Uuid;

use crate::ads::watch::{
    DEFAULT_OUTSIDE_CHANGES_LIMIT, OutsideChangesReport, WatchSealKey,
    build_outside_changes_report, format_outside_changes_report,
};
use crate::error::{LocalError, LocalResult};
use crate::keys::{
    DeviceKeyPair, SPEND_RECEIPT_KEY_FILENAME, SpendReceiptKeyPair, create_private_file,
    default_icy_home_dir, load_admin_token,
};
use crate::receipts::{
    SpendReceiptCopyHead, fetch_spend_copy_heads_from_config, spend_receipt_profile_hash,
};
use crate::upstream::is_explicit_loopback_upstream_url;

/// Receipt- and key-related subcommands under `icy ads`.
#[derive(Debug, Clone, Subcommand)]
pub enum AdsReceiptCommand {
    /// Verify an exported NDJSON spend-receipt packet offline against the agency Ed25519 key
    /// and (when provided) enrolled operator FIDO2 P-256 public keys.
    ///
    /// Exit codes:
    /// - 0: all gateway signatures, hash chains, and every hardware approval signature verified.
    /// - 1: verification failed (bad signature, broken chain, empty packet, head mismatch, etc.).
    /// - 2: gateway signatures and chains passed, but at least one hardware approval was NOT
    ///   checked because no approver key was supplied.
    VerifyReceipts(VerifyReceiptsArgs),
    /// Export spend receipts from the local SQLite store as an NDJSON audit packet.
    ExportReceipts(ExportReceiptsArgs),
    /// Print this gateway's Amazon Ads spend-receipt Ed25519 public key (`--pubkey-b64url` format).
    PublicKey(PublicKeyArgs),
    /// Export enrolled FIDO2 approver public keys (`credential_id_b64url -> SEC1 P-256 hex`)
    /// for offline verification with `icy ads verify-receipts --approver-keys`.
    ExportApproverKeys(ExportApproverKeysArgs),
}

/// Arguments for `icy ads verify-receipts`.
#[derive(Debug, Clone, Args)]
pub struct VerifyReceiptsArgs {
    /// Path to exported NDJSON spend-receipt packet.
    #[arg(long)]
    pub packet: PathBuf,
    /// Agency Ed25519 spend-receipt public key (32 bytes, base64url without padding).
    #[arg(long)]
    pub pubkey_b64url: String,
    /// Optional JSON file mapping `credential_id_b64url` to uncompressed SEC1 P-256 hex.
    #[arg(long)]
    pub approver_keys: Option<PathBuf>,
    /// Optional filter requiring every receipt in the packet to belong to this `pinned_profile_id`.
    #[arg(long)]
    pub profile_id: Option<String>,
    /// Optional expected final `payload_sha256` head hash (detects receipts cut off the end).
    #[arg(long)]
    pub expect_head: Option<String>,
    /// Compare each profile chain in the packet against the private GitHub outside copy configured
    /// under `[receipts]` in `--config` to detect receipts cut off the end.
    #[arg(long)]
    pub check_copy: bool,
    /// Path to `icy.toml` holding `[receipts]` when `--check-copy` is passed.
    #[arg(long, default_value = "icy.toml")]
    pub config: PathBuf,
}

/// Arguments for `icy ads outside-changes`.
#[derive(Debug, Clone, Args)]
pub struct OutsideChangesArgs {
    /// Path to local SQLite database (opened strictly read-only when `--gateway-url` is omitted).
    #[arg(long, default_value = "icy.db")]
    pub db: PathBuf,
    /// Path to `icy.toml` (used to show configured accounts and outside-copy status offline).
    #[arg(long, default_value = "icy.toml")]
    pub config: PathBuf,
    /// Directory holding `device.key.pem` (for verifying external seals) and `admin.token`.
    #[arg(long)]
    pub key_dir: Option<PathBuf>,
    /// Optional filter to one account `sealed_handle_id`.
    #[arg(long)]
    pub account: Option<String>,
    /// Optional filter to one Amazon Ads `profile_id`.
    #[arg(long)]
    pub profile_id: Option<String>,
    /// Maximum number of outside-change findings to display.
    #[arg(long, default_value_t = DEFAULT_OUTSIDE_CHANGES_LIMIT)]
    pub limit: u32,
    /// Optional running loopback gateway URL to query `GET /v1/ads/outside-changes` live.
    #[arg(long)]
    pub gateway_url: Option<String>,
    /// Admin password when calling `--gateway-url`. If unset, `~/.icy/admin.token` is used.
    #[arg(long, env = "ICY_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `icy ads export-receipts`.
#[derive(Debug, Clone, Args)]
pub struct ExportReceiptsArgs {
    /// Path to local SQLite database.
    #[arg(long, default_value = "icy.db")]
    pub db: PathBuf,
    /// Optional filter: export only receipts belonging to this `pinned_profile_id`.
    #[arg(long)]
    pub profile_id: Option<String>,
    /// Optional destination file for the NDJSON packet (prints to stdout when omitted).
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
}

/// Arguments for `icy ads public-key`.
#[derive(Debug, Clone, Args)]
pub struct PublicKeyArgs {
    /// Directory holding `spend_receipt.key` (defaults to `~/.icy`).
    #[arg(long)]
    pub key_dir: Option<PathBuf>,
    /// Generate and persist a new `0600` `spend_receipt.key` if one does not exist yet.
    #[arg(long)]
    pub create: bool,
    /// Print structured JSON containing `pubkey_b64url`, `public_key_hex`, and `key_id`.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `icy ads export-approver-keys`.
#[derive(Debug, Clone, Args)]
pub struct ExportApproverKeysArgs {
    /// Path to local SQLite database.
    #[arg(long, default_value = "icy.db")]
    pub db: PathBuf,
    /// Optional destination file for the approver public keys JSON (prints to stdout when omitted).
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
    /// Export only currently active (non-revoked) keys. By default revoked keys are included so
    /// historical receipts signed prior to revocation can still be verified offline.
    #[arg(long)]
    pub active_only: bool,
    /// Directory holding `device.key.pem` used to verify external credential seals before exporting.
    #[arg(long)]
    pub key_dir: Option<PathBuf>,
}

/// Read-only persistence interface used by `export-receipts` and `export-approver-keys`.
#[async_trait]
pub trait AdsExportSource: Send + Sync {
    /// Returns persisted spend-receipt rows ordered by `seq ASC`, optionally filtered to one
    /// `pinned_profile_id`.
    async fn fetch_spend_receipts(
        &self,
        profile_id: Option<&str>,
    ) -> LocalResult<Vec<SpendReceiptRow>>;

    /// Returns enrolled FIDO2 credential records. When `include_revoked` is `true`, revoked keys
    /// are included so historical spend receipts remain offline-verifiable.
    async fn fetch_fido2_credentials(
        &self,
        include_revoked: bool,
    ) -> LocalResult<Vec<Fido2CredentialRecord>>;
}

/// Executes an [`AdsReceiptCommand`].
pub async fn execute_ads_receipt_command(
    command: AdsReceiptCommand,
    fido2_verifier: &dyn Fido2AssertionVerifier,
    export_source: Option<&dyn AdsExportSource>,
) -> LocalResult<String> {
    match command {
        AdsReceiptCommand::VerifyReceipts(args) => {
            run_verify_receipts_async(&args, fido2_verifier, None).await
        }
        AdsReceiptCommand::PublicKey(args) => run_public_key(&args),
        AdsReceiptCommand::ExportReceipts(args) => {
            let source = export_source.ok_or_else(|| {
                LocalError::Cli("export-receipts requires an open SQLite export source".to_owned())
            })?;
            run_export_receipts(&args, source).await
        }
        AdsReceiptCommand::ExportApproverKeys(args) => {
            let source = export_source.ok_or_else(|| {
                LocalError::Cli(
                    "export-approver-keys requires an open SQLite export source".to_owned(),
                )
            })?;
            run_export_approver_keys(&args, source).await
        }
    }
}

/// Verifies an exported NDJSON spend-receipt packet offline and returns the structured
/// [`PacketVerificationReport`] on success (including `HardwareUnchecked`), or a [`LocalError::Exit`]
/// with exit code `1` on any verification or input failure.
pub fn verify_receipts_report(
    args: &VerifyReceiptsArgs,
    fido2_verifier: &dyn Fido2AssertionVerifier,
) -> LocalResult<PacketVerificationReport> {
    let verifying_key =
        decode_verifying_key_b64url(args.pubkey_b64url.trim()).map_err(|err| LocalError::Exit {
            code: PacketVerifyExit::Failed.exit_code(),
            stderr: format!("FAILED: invalid --pubkey-b64url: {err}"),
        })?;

    let approver_keys: BTreeMap<String, String> = match &args.approver_keys {
        Some(path) => {
            let raw = fs::read_to_string(path).map_err(|err| LocalError::Exit {
                code: PacketVerifyExit::Failed.exit_code(),
                stderr: format!(
                    "FAILED: could not read --approver-keys {}: {err}",
                    path.display()
                ),
            })?;
            parse_approver_keys_json(&raw).map_err(|err| LocalError::Exit {
                code: PacketVerifyExit::Failed.exit_code(),
                stderr: format!("FAILED: invalid --approver-keys {}: {err}", path.display()),
            })?
        }
        None => BTreeMap::new(),
    };

    let options = PacketVerifyOptions {
        approver_keys,
        profile_id: args.profile_id.clone(),
        expect_head: args.expect_head.clone(),
    };

    verify_packet_file(&args.packet, &verifying_key, fido2_verifier, &options).map_err(|err| {
        LocalError::Exit {
            code: PacketVerifyExit::Failed.exit_code(),
            stderr: format!("FAILED: {err}"),
        }
    })
}

/// Runs `icy ads verify-receipts`, returning `Ok(report)` for exit `0`,
/// `Err(LocalError::Exit { code: 2, .. })` when any hardware approval was unchecked, or
/// `Err(LocalError::Exit { code: 1, .. })` when verification failed.
pub fn run_verify_receipts(
    args: &VerifyReceiptsArgs,
    fido2_verifier: &dyn Fido2AssertionVerifier,
) -> LocalResult<String> {
    if args.check_copy {
        return Err(LocalError::Exit {
            code: PacketVerifyExit::Failed.exit_code(),
            stderr: "FAILED: --check-copy requires async execution".to_owned(),
        });
    }
    let report = verify_receipts_report(args, fido2_verifier)?;
    let text = format_verification_report(&report, args.expect_head.is_some());

    match report.exit {
        PacketVerifyExit::Verified => Ok(text),
        PacketVerifyExit::HardwareUnchecked
        | PacketVerifyExit::Unknown
        | PacketVerifyExit::Failed => Err(LocalError::Exit {
            code: report.exit.exit_code(),
            stderr: text,
        }),
    }
}

/// Runs `icy ads verify-receipts`, including optional `--check-copy` verification against the
/// private GitHub outside copy configured in `[receipts]`.
pub async fn run_verify_receipts_async(
    args: &VerifyReceiptsArgs,
    fido2_verifier: &dyn Fido2AssertionVerifier,
    github_api_override: Option<&str>,
) -> LocalResult<String> {
    if !args.check_copy {
        return run_verify_receipts(args, fido2_verifier);
    }

    let report = verify_receipts_report(args, fido2_verifier)?;
    let verifying_key =
        decode_verifying_key_b64url(args.pubkey_b64url.trim()).map_err(|err| LocalError::Exit {
            code: PacketVerifyExit::Failed.exit_code(),
            stderr: format!("FAILED: invalid --pubkey-b64url: {err}"),
        })?;
    let key_id = spend_receipt_key_id(&verifying_key);

    let outside_heads =
        fetch_spend_copy_heads_from_config(&args.config, &key_id, github_api_override)
            .await
            .map_err(|err| LocalError::Exit {
                code: PacketVerifyExit::Failed.exit_code(),
                stderr: format!("FAILED: could not read outside copy: {err}"),
            })?;

    verify_receipts_with_copy_heads(args, &report, &key_id, &outside_heads)
}

/// Compares an already-verified packet report against fetched outside-copy spend-receipt heads
/// (`--check-copy`), failing with exit `1` if any profile chain is missing its copied end or
/// diverges from the outside copy.
pub fn verify_receipts_with_copy_heads(
    args: &VerifyReceiptsArgs,
    report: &PacketVerificationReport,
    key_id: &str,
    outside_heads: &[SpendReceiptCopyHead],
) -> LocalResult<String> {
    let packet_chains =
        read_packet_profile_hashes(&args.packet).map_err(|err| LocalError::Exit {
            code: PacketVerifyExit::Failed.exit_code(),
            stderr: format!("FAILED: could not read receipt packet for outside-copy check: {err}"),
        })?;

    let mut outside_by_profile: BTreeMap<&str, Vec<&SpendReceiptCopyHead>> = BTreeMap::new();
    for head in outside_heads {
        if head.key_id == key_id {
            outside_by_profile
                .entry(&head.profile_hash)
                .or_default()
                .push(head);
        }
    }

    // Fail closed if the outside copy itself records conflicting hashes for the same (profile, seq)
    // (chain fork), regardless of whether the packet starts mid-chain.
    for (phash, heads) in &outside_by_profile {
        let mut seen_seq_hash: BTreeMap<u64, &str> = BTreeMap::new();
        for head in heads {
            if let Some(&prev_hash) = seen_seq_hash.get(&head.seq)
                && prev_hash != head.hash
            {
                return Err(LocalError::Exit {
                    code: PacketVerifyExit::Failed.exit_code(),
                    stderr: format!(
                        "FAILED: outside copy for profile hash {phash} contains conflicting hashes \
                         for receipt {} ({prev_hash} vs {}) — chain fork detected.",
                        head.seq, head.hash
                    ),
                });
            }
            seen_seq_hash.insert(head.seq, head.hash.as_str());
        }
    }

    // Ensure profiles present in the outside copy were not silently omitted from the packet.
    let packet_profile_hashes: std::collections::BTreeSet<String> = packet_chains
        .keys()
        .map(|pid| spend_receipt_profile_hash(pid))
        .collect();
    match args.profile_id.as_deref() {
        None => {
            for (phash, heads) in &outside_by_profile {
                if !packet_profile_hashes.contains(*phash)
                    && let Some(newest) = heads.iter().max_by_key(|h| h.seq)
                {
                    return Err(LocalError::Exit {
                        code: PacketVerifyExit::Failed.exit_code(),
                        stderr: format!(
                            "FAILED: outside copy has spend receipts for profile hash {phash} \
                             (up to receipt {} / {}) which is completely missing from the packet.",
                            newest.seq, newest.hash
                        ),
                    });
                }
            }
        }
        Some(pid) => {
            let expected_hash = spend_receipt_profile_hash(pid);
            if !packet_profile_hashes.contains(&expected_hash)
                && let Some(heads) = outside_by_profile.get(expected_hash.as_str())
                && let Some(newest) = heads.iter().max_by_key(|h| h.seq)
            {
                return Err(LocalError::Exit {
                    code: PacketVerifyExit::Failed.exit_code(),
                    stderr: format!(
                        "FAILED: outside copy has spend receipts for profile {pid} (hash {expected_hash}, \
                         up to receipt {} / {}) which is missing from the packet.",
                        newest.seq, newest.hash
                    ),
                });
            }
        }
    }

    let mut copy_notes = Vec::new();
    let mut all_profiles_covered = !packet_chains.is_empty();

    for (profile_id, chain) in &packet_chains {
        let profile_hash = spend_receipt_profile_hash(profile_id);
        let mut heads = outside_by_profile
            .get(profile_hash.as_str())
            .cloned()
            .unwrap_or_default();
        heads.sort_by_key(|h| h.seq);

        if heads.is_empty() {
            all_profiles_covered = false;
            copy_notes.push(format!(
                "Outside copy: no spend receipts copied yet for profile {profile_id} (hash {}); \
                 receipts cut off the end cannot be detected.",
                &profile_hash[..16]
            ));
            continue;
        }

        let newest = heads.last().expect("non-empty outside heads");
        let packet_head = chain.hashes.last().map(String::as_str).unwrap_or("");
        if !chain.hashes.iter().any(|h| h == &newest.hash) {
            return Err(LocalError::Exit {
                code: PacketVerifyExit::Failed.exit_code(),
                stderr: format!(
                    "FAILED: profile {profile_id} (hash {profile_hash}) is missing the end: \
                     outside copy has receipt {} ({}) which is absent from the packet (packet ends at {packet_head}).",
                    newest.seq, newest.hash
                ),
            });
        }

        let mut last_matched_pos: Option<usize> = None;
        for head in &heads {
            let pos = chain.hashes.iter().position(|h| h == &head.hash);
            match pos {
                Some(idx) => {
                    if let Some(prev_idx) = last_matched_pos
                        && idx < prev_idx
                    {
                        return Err(LocalError::Exit {
                            code: PacketVerifyExit::Failed.exit_code(),
                            stderr: format!(
                                "FAILED: profile {profile_id} (hash {profile_hash}) receipt {} ({}) \
                                 appears out of order relative to the outside copy.",
                                head.seq, head.hash
                            ),
                        });
                    }
                    last_matched_pos = Some(idx);
                }
                None => {
                    // For a full packet starting at genesis (or any head after an already-matched
                    // mid-chain receipt), every copied hash must appear in the packet.
                    if !chain.started_mid_chain || last_matched_pos.is_some() {
                        return Err(LocalError::Exit {
                            code: PacketVerifyExit::Failed.exit_code(),
                            stderr: format!(
                                "FAILED: profile {profile_id} (hash {profile_hash}) diverges from \
                                 outside copy: receipt {} ({}) is missing from the packet.",
                                head.seq, head.hash
                            ),
                        });
                    }
                }
            }
        }

        copy_notes.push(format!(
            "Outside copy verified: profile {profile_id} (hash {}) reaches receipt {} ({}).",
            &profile_hash[..16],
            newest.seq,
            newest.hash
        ));
    }

    let base_text =
        format_verification_report(report, args.expect_head.is_some() || all_profiles_covered);
    let mut out_lines: Vec<String> = Vec::new();
    let base_lines: Vec<&str> = base_text.lines().collect();
    if let Some((last, init)) = base_lines.split_last() {
        out_lines.extend(init.iter().map(|s| (*s).to_owned()));
        out_lines.extend(copy_notes);
        out_lines.push((*last).to_owned());
    } else {
        out_lines.extend(copy_notes);
    }
    let text = out_lines.join("\n");

    match report.exit {
        PacketVerifyExit::Verified => Ok(text),
        PacketVerifyExit::HardwareUnchecked
        | PacketVerifyExit::Unknown
        | PacketVerifyExit::Failed => Err(LocalError::Exit {
            code: report.exit.exit_code(),
            stderr: text,
        }),
    }
}

struct PacketProfileChain {
    started_mid_chain: bool,
    hashes: Vec<String>,
}

fn read_packet_profile_hashes(path: &Path) -> LocalResult<BTreeMap<String, PacketProfileChain>> {
    let reader = BufReader::new(File::open(path)?);
    let mut chains: BTreeMap<String, PacketProfileChain> = BTreeMap::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let receipt: SignedSpendReceipt = serde_json::from_str(&line)?;
        let profile = receipt.payload.actor.pinned_profile_id;
        let entry = chains.entry(profile).or_insert_with(|| PacketProfileChain {
            started_mid_chain: receipt.payload.prev_receipt_sha256.is_some(),
            hashes: Vec::new(),
        });
        entry.hashes.push(receipt.signature.payload_sha256);
    }
    Ok(chains)
}

/// Runs `icy ads outside-changes` either offline against a read-only SQLite DB (verifying external
/// HMAC seals via `--key-dir`) or live against a loopback gateway's `GET /v1/ads/outside-changes`.
pub async fn run_outside_changes(args: &OutsideChangesArgs) -> LocalResult<String> {
    let report = if let Some(gateway_url) = &args.gateway_url {
        if !is_explicit_loopback_upstream_url(gateway_url)? {
            return Err(LocalError::Cli(format!(
                "refusing to send admin request to non-loopback gateway_url '{gateway_url}'"
            )));
        }
        let mut endpoint = url::Url::parse(gateway_url)?;
        endpoint.set_path("/v1/ads/outside-changes");
        {
            let mut pairs = endpoint.query_pairs_mut();
            pairs.clear();
            if let Some(acct) = &args.account {
                pairs.append_pair("account", acct);
            }
            if let Some(profile) = &args.profile_id {
                pairs.append_pair("profile_id", profile);
            }
            pairs.append_pair("limit", &args.limit.to_string());
        }
        endpoint.set_fragment(None);

        let token = match args.admin_token.as_deref().filter(|t| !t.trim().is_empty()) {
            Some(tok) => Some(tok.to_owned()),
            None => load_admin_token(&args.key_dir.clone().unwrap_or_else(default_icy_home_dir))?,
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?;
        let mut req = client.get(endpoint.as_str());
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(LocalError::Cli(format!(
                "gateway returned HTTP {status}: {body}"
            )));
        }
        serde_json::from_str::<OutsideChangesReport>(&body)?
    } else {
        if !args.db.is_file() {
            return Err(LocalError::Cli(format!(
                "there is no database at {}",
                args.db.display()
            )));
        }
        let key_dir = args.key_dir.clone().unwrap_or_else(default_icy_home_dir);
        let device = DeviceKeyPair::load_from_dir(&key_dir)?;
        let seal_key = WatchSealKey::from_device_key(&device);

        let (configured_accounts, outside_check_secs, outside_copy_configured) =
            match fs::read_to_string(&args.config) {
                Ok(raw) => match parse_config(&raw) {
                    Ok(cfg) => {
                        let accts = cfg
                            .amazon_ads
                            .as_ref()
                            .map(|ads| {
                                ads.accounts
                                    .iter()
                                    .map(|(h, a)| (h.clone(), a.profile_id.clone()))
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        let interval = cfg
                            .amazon_ads
                            .as_ref()
                            .map_or(0, |ads| ads.outside_check_secs);
                        (accts, interval, cfg.receipts.is_some())
                    }
                    Err(_) => (Vec::new(), 0, false),
                },
                Err(_) => (Vec::new(), 0, false),
            };

        let store = SqliteStore::open_readonly(&args.db).await?;
        let res = build_outside_changes_report(
            &store,
            &seal_key,
            &configured_accounts,
            outside_check_secs,
            outside_copy_configured,
            args.account.as_deref(),
            args.profile_id.as_deref(),
            Some(args.limit),
        )
        .await;
        store.close().await;
        res?
    };

    let output = if args.json {
        serde_json::to_string_pretty(&report)?
    } else {
        format_outside_changes_report(&report)
    };

    if report.tampered_rows > 0 {
        if args.json {
            println!("{output}");
            return Err(LocalError::Exit {
                code: 1,
                stderr: String::new(),
            });
        }
        return Err(LocalError::Exit {
            code: 1,
            stderr: output,
        });
    }

    Ok(output)
}

/// Runs `icy ads public-key`. Never exposes private key material.
pub fn run_public_key(args: &PublicKeyArgs) -> LocalResult<String> {
    let key_dir = args.key_dir.clone().unwrap_or_else(default_icy_home_dir);
    let keypair = if args.create {
        let (kp, _) = SpendReceiptKeyPair::load_or_generate(&key_dir)?;
        kp
    } else {
        SpendReceiptKeyPair::load_optional_from_dir(&key_dir)?.ok_or_else(|| {
            LocalError::Cli(format!(
                "no spend-receipt key at {}; start icy with [amazon_ads] or pass --create",
                key_dir.join(SPEND_RECEIPT_KEY_FILENAME).display()
            ))
        })?
    };

    if args.json {
        let body = json!({
            "pubkey_b64url": keypair.public_key_b64url(),
            "public_key_hex": keypair.public_key_hex(),
            "key_id": keypair.key_id(),
        });
        Ok(serde_json::to_string_pretty(&body)?)
    } else {
        Ok(keypair.public_key_b64url())
    }
}

/// Runs `icy ads export-receipts`, validating every database row against its canonical RFC 8785
/// JCS payload before writing NDJSON to `--out` (atomically) or returning it for stdout.
pub async fn run_export_receipts(
    args: &ExportReceiptsArgs,
    source: &dyn AdsExportSource,
) -> LocalResult<String> {
    let rows = source
        .fetch_spend_receipts(args.profile_id.as_deref())
        .await?;
    if rows.is_empty() {
        return Err(LocalError::Cli(match &args.profile_id {
            Some(profile) => {
                format!("no spend receipts found for profile '{profile}'")
            }
            None => "no spend receipts found to export".to_owned(),
        }));
    }

    let mut receipts = Vec::with_capacity(rows.len());
    for row in &rows {
        let receipt = receipt_from_row(row).map_err(|err| {
            LocalError::Cli(format!(
                "spend receipt row seq={} ({}) is corrupt: {err}",
                row.seq, row.receipt_id
            ))
        })?;
        if let Some(expected_profile) = &args.profile_id
            && &receipt.payload.actor.pinned_profile_id != expected_profile
        {
            return Err(LocalError::Cli(format!(
                "spend receipt row seq={} belongs to profile '{}', expected '{}'",
                row.seq, receipt.payload.actor.pinned_profile_id, expected_profile
            )));
        }
        receipts.push(receipt);
    }

    let ndjson = format_receipts_ndjson(&receipts)
        .map_err(|err| LocalError::Cli(format!("failed to serialize spend receipts: {err}")))?;

    match &args.out {
        Some(path) => {
            write_export_file_atomic(path, ndjson.as_bytes())?;
            Ok(format!(
                "Exported {} spend receipt(s) to {}",
                receipts.len(),
                path.display()
            ))
        }
        None => Ok(ndjson.trim_end_matches('\n').to_owned()),
    }
}

/// Runs `icy ads export-approver-keys`, emitting only public `credential_id_b64url -> SEC1 P-256 hex`
/// mappings (never private material, seals, or attestation blobs).
pub async fn run_export_approver_keys(
    args: &ExportApproverKeysArgs,
    source: &dyn AdsExportSource,
) -> LocalResult<String> {
    let records = source.fetch_fido2_credentials(!args.active_only).await?;
    let map = approver_keys_map_from_records(&records, !args.active_only).map_err(|err| {
        LocalError::Cli(format!(
            "enrolled FIDO2 credential record is corrupt: {err}"
        ))
    })?;
    let json_text = format_approver_keys_json(&map)
        .map_err(|err| LocalError::Cli(format!("failed to serialize approver keys: {err}")))?;

    match &args.out {
        Some(path) => {
            let mut contents = json_text;
            contents.push('\n');
            write_export_file_atomic(path, contents.as_bytes())?;
            Ok(format!(
                "Exported {} approver public key(s) to {}",
                map.len(),
                path.display()
            ))
        }
        None => Ok(json_text),
    }
}

/// Writes an exported artifact atomically to `path` with owner-only permissions (`0600` on Unix)
/// and refuses to follow or overwrite an existing symlink.
fn write_export_file_atomic(path: &Path, contents: &[u8]) -> LocalResult<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(LocalError::Cli(format!(
            "refusing to write export file over symlink {}",
            path.display()
        )));
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let tmp_path = parent.join(format!(".icy_ads_export.{}.tmp", Uuid::now_v7()));
    let mut file = create_private_file(&tmp_path)?;
    if let Err(err) = (|| -> std::io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()
    })() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(LocalError::Io(err));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(LocalError::Io(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use icy_guard::contracts::{
        ActorRecord, ApprovalRecord, CEDAR_VERSION, FIDO2_RP_ID, Fido2AssertionInput,
        Fido2AssertionRecord, Fido2Error, Fido2Transport, PolicyEvalRecord, RequestRecord,
        SPEND_RECEIPT_SCHEMA_VERSION, SpendReceiptPayload, UpstreamResponseRecord,
        VerifiedFido2Assertion, canonical_jcs_sha256, compute_approval_challenge_sha256,
        compute_approval_signing_digest, sha256_32, sha256_hex,
    };
    use icy_guard::spend_receipt::sign_receipt_with_jcs;
    use icy_store_sqlite::SqliteStore;
    use p256::ecdsa::signature::{Signer as _, Verifier as _};
    use p256::ecdsa::{
        DerSignature, Signature as P256Signature, SigningKey as P256SigningKey,
        VerifyingKey as P256VerifyingKey,
    };
    use rand::Rng as _;
    use serde_json::json;
    use sqlx::Row as _;
    use tempfile::tempdir;

    /// Real P-256 test verifier implementing `Fido2AssertionVerifier` for CLI unit tests.
    struct TestFido2Verifier;

    impl Fido2AssertionVerifier for TestFido2Verifier {
        fn verify_assertion(
            &self,
            input: &Fido2AssertionInput<'_>,
        ) -> Result<VerifiedFido2Assertion, Fido2Error> {
            if input.credential_id.is_empty() || input.credential_id != input.expected_credential_id
            {
                return Err(Fido2Error::CredentialIdMismatch);
            }
            if input.authenticator_data.len() < 37 {
                return Err(Fido2Error::AuthDataTooShort);
            }
            if input.authenticator_data[..32] != sha256_32(input.rp_id.as_bytes()) {
                return Err(Fido2Error::RpIdHashMismatch);
            }
            let flags = input.authenticator_data[32];
            if (flags & 0x01) == 0 {
                return Err(Fido2Error::UserPresenceRequired);
            }
            if (flags & 0x04) == 0 {
                return Err(Fido2Error::UserVerificationRequired);
            }
            if (flags & 0x08) != 0 || (flags & 0x10) != 0 {
                return Err(Fido2Error::SyncedPasskeyRejected);
            }
            let sign_count = u32::from_be_bytes([
                input.authenticator_data[33],
                input.authenticator_data[34],
                input.authenticator_data[35],
                input.authenticator_data[36],
            ]);

            let client_data_hash = match input.transport {
                Fido2Transport::Ctap2 => *input.expected_challenge,
                Fido2Transport::WebAuthn {
                    client_data_json, ..
                } => {
                    let parsed: serde_json::Value = serde_json::from_slice(client_data_json)
                        .map_err(|e| Fido2Error::InvalidClientDataJson(e.to_string()))?;
                    if parsed.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
                        return Err(Fido2Error::ClientDataTypeMismatch);
                    }
                    let expected_b64 = URL_SAFE_NO_PAD.encode(input.expected_challenge);
                    if parsed.get("challenge").and_then(|v| v.as_str())
                        != Some(expected_b64.as_str())
                    {
                        return Err(Fido2Error::ClientDataChallengeMismatch);
                    }
                    sha256_32(client_data_json)
                }
            };

            let vk = P256VerifyingKey::from_sec1_bytes(input.p256_pubkey_sec1)
                .map_err(|_| Fido2Error::InvalidPublicKey)?;
            let der = DerSignature::from_bytes(input.signature_der)
                .map_err(|_| Fido2Error::InvalidSignature)?;
            let mut msg = Vec::with_capacity(input.authenticator_data.len() + 32);
            msg.extend_from_slice(input.authenticator_data);
            msg.extend_from_slice(&client_data_hash);
            vk.verify(&msg, &der)
                .map_err(|_| Fido2Error::AssertionVerifyFailed)?;
            Ok(VerifiedFido2Assertion { sign_count })
        }
    }

    /// Test `AdsExportSource` backed by a real freshly migrated SQLite database (`0015`).
    struct SqliteTestExportSource {
        store: SqliteStore,
    }

    #[async_trait]
    impl AdsExportSource for SqliteTestExportSource {
        async fn fetch_spend_receipts(
            &self,
            profile_id: Option<&str>,
        ) -> LocalResult<Vec<SpendReceiptRow>> {
            let rows = match profile_id {
                Some(profile) => sqlx::query(
                    "SELECT seq, receipt_id, pinned_profile_id, prev_receipt_sha256, \
                         payload_sha256, payload_jcs, signature_json, created_at_utc \
                         FROM spend_receipts WHERE pinned_profile_id = ?1 ORDER BY seq ASC",
                )
                .bind(profile)
                .fetch_all(self.store.pool())
                .await
                .map_err(icy_store_sqlite::StoreError::from)?,
                None => sqlx::query(
                    "SELECT seq, receipt_id, pinned_profile_id, prev_receipt_sha256, \
                     payload_sha256, payload_jcs, signature_json, created_at_utc \
                     FROM spend_receipts ORDER BY seq ASC",
                )
                .fetch_all(self.store.pool())
                .await
                .map_err(icy_store_sqlite::StoreError::from)?,
            };

            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                out.push(SpendReceiptRow {
                    seq: row
                        .try_get("seq")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    receipt_id: row
                        .try_get("receipt_id")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    pinned_profile_id: row
                        .try_get("pinned_profile_id")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    prev_receipt_sha256: row
                        .try_get("prev_receipt_sha256")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    payload_sha256: row
                        .try_get("payload_sha256")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    payload_jcs: row
                        .try_get("payload_jcs")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    signature_json: row
                        .try_get("signature_json")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    created_at_utc: row
                        .try_get("created_at_utc")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                });
            }
            Ok(out)
        }

        async fn fetch_fido2_credentials(
            &self,
            include_revoked: bool,
        ) -> LocalResult<Vec<Fido2CredentialRecord>> {
            let sql = if include_revoked {
                "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                 p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
                 FROM fido2_credentials ORDER BY credential_id_b64url ASC"
            } else {
                "SELECT credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                 p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc \
                 FROM fido2_credentials WHERE revoked_at_utc IS NULL \
                 ORDER BY credential_id_b64url ASC"
            };
            let rows = sqlx::query(sql)
                .fetch_all(self.store.pool())
                .await
                .map_err(icy_store_sqlite::StoreError::from)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let sign_count_i64: i64 = row
                    .try_get("sign_count")
                    .map_err(icy_store_sqlite::StoreError::from)?;
                out.push(Fido2CredentialRecord {
                    credential_id_b64url: row
                        .try_get("credential_id_b64url")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    approver_id: row
                        .try_get("approver_id")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    aaguid: row
                        .try_get("aaguid")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    attested_passkey_json: row
                        .try_get("attested_passkey_json")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    p256_pubkey_sec1_hex: row
                        .try_get("p256_pubkey_sec1_hex")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    sign_count: u32::try_from(sign_count_i64).unwrap_or(0),
                    seal: row
                        .try_get("seal")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    revoked_at_utc: row
                        .try_get("revoked_at_utc")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                    created_at_utc: row
                        .try_get("created_at_utc")
                        .map_err(icy_store_sqlite::StoreError::from)?,
                });
            }
            Ok(out)
        }
    }

    fn random_nonce_32() -> [u8; 32] {
        let mut nonce = [0u8; 32];
        rand::rng().fill_bytes(&mut nonce);
        nonce
    }

    fn random_p256_signing_key() -> P256SigningKey {
        loop {
            let mut key_bytes = [0u8; 32];
            rand::rng().fill_bytes(&mut key_bytes);
            if let Ok(sk) = P256SigningKey::from_bytes(&key_bytes.into()) {
                return sk;
            }
        }
    }

    fn make_auth_data(sign_count: u32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(37);
        buf.extend_from_slice(&sha256_32(FIDO2_RP_ID.as_bytes()));
        buf.push(0x01 | 0x04); // UP + UV, BE=0, BS=0
        buf.extend_from_slice(&sign_count.to_be_bytes());
        buf
    }

    fn sign_ctap2_approval(
        stage_id: &str,
        canonical_args_sha256: &str,
        policy_bundle_sha256: &str,
        cred_id: &str,
        p256_sk: &P256SigningKey,
        nonce: [u8; 32],
        sign_count: u32,
    ) -> ApprovalRecord {
        let challenge_hex = compute_approval_challenge_sha256(
            stage_id,
            canonical_args_sha256,
            policy_bundle_sha256,
        );
        let challenge_32: [u8; 32] = hex::decode(&challenge_hex).unwrap().try_into().unwrap();
        let digest = compute_approval_signing_digest(&challenge_32, &nonce);
        let auth_data = make_auth_data(sign_count);
        let mut msg = auth_data.clone();
        msg.extend_from_slice(&digest);
        let sig: P256Signature = p256_sk.sign(&msg);
        let sig_der = sig.to_der();

        ApprovalRecord {
            stage_id: stage_id.to_owned(),
            method: "ctap2".to_owned(),
            approver_id: "alice".to_owned(),
            approved_at_utc: "2026-12-27T01:00:00Z".to_owned(),
            challenge_sha256: challenge_hex,
            fido2: Some(Fido2AssertionRecord {
                credential_id_b64url: cred_id.to_owned(),
                authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
                nonce_b64url: URL_SAFE_NO_PAD.encode(nonce),
                client_data_json_b64url: None,
                signature_b64url: URL_SAFE_NO_PAD.encode(sig_der.as_bytes()),
            }),
            totp_window_unix: None,
            seen_values: None,
        }
    }

    fn build_payload(
        receipt_id: &str,
        profile_id: &str,
        prev: Option<String>,
        budget_cents: i64,
        approval: Option<ApprovalRecord>,
        policy_bundle_sha256: &str,
    ) -> SpendReceiptPayload {
        let args = json!({
            "campaign_id": "camp-1",
            "new_budget_cents": budget_cents
        });
        let args_sha = canonical_jcs_sha256(&args).unwrap();
        let (tier, decision) = if approval.is_some() {
            ("stage", "STAGE_APPROVED")
        } else {
            ("auto", "AUTO_ALLOWED")
        };

        SpendReceiptPayload {
            schema_version: SPEND_RECEIPT_SCHEMA_VERSION.to_owned(),
            receipt_id: receipt_id.to_owned(),
            prev_receipt_sha256: prev,
            timestamp_utc: "2026-12-27T01:00:05Z".to_owned(),
            actor: ActorRecord {
                principal_id: "ppc-bot".to_owned(),
                agent_group: "ppc_optimizer".to_owned(),
                pinned_profile_id: profile_id.to_owned(),
                sealed_handle_id: "acme".to_owned(),
            },
            request: RequestRecord {
                mcp_server: "amazon_ads_acme".to_owned(),
                tool_name: "campaign_management-update_campaign_budget".to_owned(),
                header_profile_id: profile_id.to_owned(),
                canonical_args_sha256: args_sha,
                args,
            },
            policy_evaluation: PolicyEvalRecord {
                cedar_version: CEDAR_VERSION.to_owned(),
                policy_bundle_sha256: policy_bundle_sha256.to_owned(),
                schema_sha256: sha256_hex(b"schema"),
                tier: tier.to_owned(),
                decision: decision.to_owned(),
                matched_policy_ids: vec!["permit-safe-budget-update".to_owned()],
            },
            preflight_context: json!({
                "current_budget_cents": 10000,
                "new_budget_cents": budget_cents,
                "delta_bps": 1000
            }),
            approval,
            upstream_response: UpstreamResponseRecord {
                executed_at_utc: "2026-12-27T01:00:04Z".to_owned(),
                http_status: Some(200),
                amazon_request_id: Some("req-abc".to_owned()),
                outcome: "succeeded".to_owned(),
                response_sha256: sha256_hex(b"{\"ok\":true}"),
            },
        }
    }

    #[test]
    fn public_key_command_fails_when_missing_and_creates_when_requested() {
        let dir = tempdir().expect("tempdir");
        let missing_err = run_public_key(&PublicKeyArgs {
            key_dir: Some(dir.path().to_path_buf()),
            create: false,
            json: false,
        })
        .expect_err("missing key should fail without --create");
        assert!(missing_err.to_string().contains("spend_receipt.key"));

        let created = run_public_key(&PublicKeyArgs {
            key_dir: Some(dir.path().to_path_buf()),
            create: true,
            json: false,
        })
        .expect("create public key");
        assert!(!created.contains("PRIVATE"));
        decode_verifying_key_b64url(&created).expect("valid base64url Ed25519 key");

        let repeated = run_public_key(&PublicKeyArgs {
            key_dir: Some(dir.path().to_path_buf()),
            create: false,
            json: false,
        })
        .expect("read existing key");
        assert_eq!(repeated, created);

        let as_json = run_public_key(&PublicKeyArgs {
            key_dir: Some(dir.path().to_path_buf()),
            create: false,
            json: true,
        })
        .expect("json output");
        let parsed: serde_json::Value = serde_json::from_str(&as_json).expect("valid json");
        assert_eq!(parsed["pubkey_b64url"].as_str(), Some(created.as_str()));
        assert_eq!(parsed["public_key_hex"].as_str().map(str::len), Some(64));
        assert_eq!(parsed["key_id"].as_str().map(str::len), Some(64));
    }

    #[tokio::test]
    async fn sqlite_export_and_offline_verify_roundtrip_including_revoked_historical_key() {
        let dir = tempdir().expect("tempdir");
        let (spend_kp, _) = SpendReceiptKeyPair::load_or_generate(dir.path()).expect("spend key");
        let store = SqliteStore::open_in_memory().await.expect("in-memory db");

        // Enroll two P-256 keys in fido2_credentials: one later revoked, one active.
        let sk_revoked = random_p256_signing_key();
        let pk_revoked_hex =
            hex::encode(sk_revoked.verifying_key().to_sec1_point(false).as_bytes());
        let cred_revoked = URL_SAFE_NO_PAD.encode(b"cred-revoked-1");

        let sk_active = random_p256_signing_key();
        let pk_active_hex = hex::encode(sk_active.verifying_key().to_sec1_point(false).as_bytes());
        let cred_active = URL_SAFE_NO_PAD.encode(b"cred-active-2");

        for (cred_id, pk_hex, revoked_at) in [
            (&cred_revoked, &pk_revoked_hex, Some("2026-12-27T02:00:00Z")),
            (&cred_active, &pk_active_hex, None),
        ] {
            sqlx::query(
                "INSERT INTO fido2_credentials \
                 (credential_id_b64url, approver_id, aaguid, attested_passkey_json, \
                  p256_pubkey_sec1_hex, sign_count, seal, revoked_at_utc, created_at_utc) \
                 VALUES (?1, 'alice', '00000000-0000-0000-0000-000000000001', '{}', ?2, 1, \
                         'seal-hex', ?3, '2026-12-27T00:00:00Z')",
            )
            .bind(cred_id)
            .bind(pk_hex)
            .bind(revoked_at)
            .execute(store.pool())
            .await
            .expect("insert fido2 credential");
        }

        let policy_bundle = sha256_hex(b"policy-bundle");

        // Receipt 1: automatic.
        let p1 = build_payload("rec-1", "prof-1", None, 11000, None, &policy_bundle);
        let (r1, jcs1, sig1) =
            sign_receipt_with_jcs(p1, spend_kp.signing_key(), &spend_kp.key_id()).unwrap();

        // Receipt 2: CTAP2 hardware approval signed by key that was later revoked.
        let args2 = json!({"campaign_id": "camp-1", "new_budget_cents": 15000});
        let args2_sha = canonical_jcs_sha256(&args2).unwrap();
        let approval2 = sign_ctap2_approval(
            "stage-2",
            &args2_sha,
            &policy_bundle,
            &cred_revoked,
            &sk_revoked,
            random_nonce_32(),
            1,
        );
        let p2 = build_payload(
            "rec-2",
            "prof-1",
            Some(r1.signature.payload_sha256.clone()),
            15000,
            Some(approval2),
            &policy_bundle,
        );
        let (r2, jcs2, sig2) =
            sign_receipt_with_jcs(p2, spend_kp.signing_key(), &spend_kp.key_id()).unwrap();

        // Receipt 3: TOTP approval (decrease — Item E forbids TOTP for increases) on same profile.
        let args3 = json!({"campaign_id": "camp-1", "new_budget_cents": 6000});
        let args3_sha = canonical_jcs_sha256(&args3).unwrap();
        let approval3 = ApprovalRecord {
            stage_id: "stage-3".to_owned(),
            method: "totp".to_owned(),
            approver_id: "bob".to_owned(),
            approved_at_utc: "2026-12-27T01:05:00Z".to_owned(),
            challenge_sha256: compute_approval_challenge_sha256(
                "stage-3",
                &args3_sha,
                &policy_bundle,
            ),
            fido2: None,
            totp_window_unix: Some(1_798_333_500),
            seen_values: None,
        };
        let mut p3 = build_payload(
            "rec-3",
            "prof-1",
            Some(r2.signature.payload_sha256.clone()),
            6000,
            Some(approval3),
            &policy_bundle,
        );
        p3.preflight_context = json!({
            "current_budget_cents": 10000,
            "new_budget_cents": 6000,
            "delta_bps": -4000
        });
        let (r3, jcs3, sig3) =
            sign_receipt_with_jcs(p3, spend_kp.signing_key(), &spend_kp.key_id()).unwrap();

        for (signed, jcs, sig_json) in [
            (&r1, &jcs1, &sig1),
            (&r2, &jcs2, &sig2),
            (&r3, &jcs3, &sig3),
        ] {
            sqlx::query(
                "INSERT INTO spend_receipts \
                 (receipt_id, pinned_profile_id, prev_receipt_sha256, payload_sha256, \
                  payload_jcs, signature_json, created_at_utc) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .bind(&signed.payload.receipt_id)
            .bind(&signed.payload.actor.pinned_profile_id)
            .bind(&signed.payload.prev_receipt_sha256)
            .bind(&signed.signature.payload_sha256)
            .bind(jcs)
            .bind(sig_json)
            .bind(&signed.payload.timestamp_utc)
            .execute(store.pool())
            .await
            .expect("insert spend receipt");
        }

        let source = SqliteTestExportSource { store };
        let packet_path = dir.path().join("packet.jsonl");
        let keys_all_path = dir.path().join("approver-keys-all.json");
        let keys_active_path = dir.path().join("approver-keys-active.json");

        let export_msg = run_export_receipts(
            &ExportReceiptsArgs {
                db: PathBuf::from("unused"),
                profile_id: Some("prof-1".to_owned()),
                out: Some(packet_path.clone()),
            },
            &source,
        )
        .await
        .expect("export receipts");
        assert!(export_msg.contains("3 spend receipt(s)"));

        // Default export-approver-keys includes revoked key so historical receipt verifies.
        run_export_approver_keys(
            &ExportApproverKeysArgs {
                db: PathBuf::from("unused"),
                out: Some(keys_all_path.clone()),
                active_only: false,
                key_dir: None,
            },
            &source,
        )
        .await
        .expect("export all approver keys");

        // Active-only export omits the revoked key.
        run_export_approver_keys(
            &ExportApproverKeysArgs {
                db: PathBuf::from("unused"),
                out: Some(keys_active_path.clone()),
                active_only: true,
                key_dir: None,
            },
            &source,
        )
        .await
        .expect("export active approver keys");

        let verifier = TestFido2Verifier;
        let ok_out = run_verify_receipts(
            &VerifyReceiptsArgs {
                packet: packet_path.clone(),
                pubkey_b64url: spend_kp.public_key_b64url(),
                approver_keys: Some(keys_all_path),
                profile_id: Some("prof-1".to_owned()),
                expect_head: Some(r3.signature.payload_sha256.clone()),
                check_copy: false,
                config: PathBuf::from("icy.toml"),
            },
            &verifier,
        )
        .expect("full verify should exit 0");
        assert!(ok_out.contains("hardware signature checked: 1"));
        assert!(ok_out.contains("hardware signature NOT checked (no key given): 0"));
        assert!(ok_out.contains("TOTP (no hardware proof possible): 1"));
        assert!(ok_out.contains("automatic: 1"));
        assert!(ok_out.lines().last().unwrap().starts_with("OK:"));

        // Without the revoked key (active_only), hardware approval cannot be checked -> exit 2.
        let unchecked_err = run_verify_receipts(
            &VerifyReceiptsArgs {
                packet: packet_path.clone(),
                pubkey_b64url: spend_kp.public_key_b64url(),
                approver_keys: Some(keys_active_path),
                profile_id: Some("prof-1".to_owned()),
                expect_head: None,
                check_copy: false,
                config: PathBuf::from("icy.toml"),
            },
            &verifier,
        )
        .expect_err("unchecked hardware approval must exit 2");
        match unchecked_err {
            LocalError::Exit { code, stderr } => {
                assert_eq!(code, 2);
                assert!(stderr.contains("hardware signature NOT checked (no key given): 1"));
                assert!(stderr.contains("INCOMPLETE:"));
            }
            other => panic!("expected Exit(2), got {other:?}"),
        }

        // Flip 1 byte in args.new_budget_cents -> exit 1.
        let raw_packet = fs::read_to_string(&packet_path).expect("read packet");
        let tampered = raw_packet.replacen("11000", "11001", 1);
        assert_ne!(tampered, raw_packet);
        let tampered_path = dir.path().join("tampered.jsonl");
        fs::write(&tampered_path, tampered).expect("write tampered");

        let tampered_err = run_verify_receipts(
            &VerifyReceiptsArgs {
                packet: tampered_path,
                pubkey_b64url: spend_kp.public_key_b64url(),
                approver_keys: None,
                profile_id: None,
                expect_head: None,
                check_copy: false,
                config: PathBuf::from("icy.toml"),
            },
            &verifier,
        )
        .expect_err("tampered receipt must exit 1");
        match tampered_err {
            LocalError::Exit { code, stderr } => {
                assert_eq!(code, 1);
                assert!(
                    stderr.contains("payload sha256 mismatch"),
                    "unexpected stderr: {stderr}"
                );
            }
            other => panic!("expected Exit(1), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn export_receipts_fails_on_empty_db_and_refuses_symlink_out() {
        let store = SqliteStore::open_in_memory().await.expect("in-memory db");
        let source = SqliteTestExportSource { store };

        let err = run_export_receipts(
            &ExportReceiptsArgs {
                db: PathBuf::from("unused"),
                profile_id: None,
                out: None,
            },
            &source,
        )
        .await
        .expect_err("empty export must fail");
        assert!(err.to_string().contains("no spend receipts"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let dir = tempdir().expect("tempdir");
            let target = dir.path().join("real.json");
            fs::write(&target, "keep").unwrap();
            let link = dir.path().join("link.json");
            symlink(&target, &link).unwrap();

            let sym_err = run_export_approver_keys(
                &ExportApproverKeysArgs {
                    db: PathBuf::from("unused"),
                    out: Some(link),
                    active_only: false,
                    key_dir: None,
                },
                &source,
            )
            .await
            .expect_err("symlink export destination must fail");
            assert!(sym_err.to_string().contains("symlink"));
            assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        }
    }

    #[test]
    fn spec_checklist_item_3_run_verify_receipts_chained_and_single_byte_flip() {
        let dir = tempdir().expect("tempdir");
        let kp = SpendReceiptKeyPair::generate();
        let verifier = TestFido2Verifier;
        let bundle_sha = sha256_hex(b"policy-bundle");

        let p1 = build_payload("rec-c1", "prof-9", None, 10000, None, &bundle_sha);
        let (r1, _, _) = sign_receipt_with_jcs(p1, kp.signing_key(), &kp.key_id()).unwrap();
        let p2 = build_payload(
            "rec-c2",
            "prof-9",
            Some(r1.signature.payload_sha256.clone()),
            12500,
            None,
            &bundle_sha,
        );
        let (r2, _, _) = sign_receipt_with_jcs(p2, kp.signing_key(), &kp.key_id()).unwrap();

        let packet_path = dir.path().join("chained.jsonl");
        let ndjson = format_receipts_ndjson(&[r1.clone(), r2.clone()]).unwrap();
        fs::write(&packet_path, &ndjson).unwrap();

        let ok = run_verify_receipts(
            &VerifyReceiptsArgs {
                packet: packet_path.clone(),
                pubkey_b64url: kp.public_key_b64url(),
                approver_keys: None,
                profile_id: Some("prof-9".to_owned()),
                expect_head: Some(r2.signature.payload_sha256.clone()),
                check_copy: false,
                config: PathBuf::from("icy.toml"),
            },
            &verifier,
        )
        .expect("run_verify_receipts must succeed on two chained receipts");
        assert!(ok.contains("OK: verified 2 receipt(s)"));

        // Flip 1 byte in args.new_budget_cents (12500 -> 12501) -> PayloadHashMismatch.
        let mut flipped_r2 = r2;
        flipped_r2.payload.request.args["new_budget_cents"] = json!(12501);
        let flipped_path = dir.path().join("flipped.jsonl");
        fs::write(
            &flipped_path,
            format_receipts_ndjson(&[r1.clone(), flipped_r2.clone()]).unwrap(),
        )
        .unwrap();
        let err = run_verify_receipts(
            &VerifyReceiptsArgs {
                packet: flipped_path,
                pubkey_b64url: kp.public_key_b64url(),
                approver_keys: None,
                profile_id: None,
                expect_head: None,
                check_copy: false,
                config: PathBuf::from("icy.toml"),
            },
            &verifier,
        )
        .expect_err("1-byte flip must fail");
        match err {
            LocalError::Exit { code, stderr } => {
                assert_eq!(code, 1);
                assert!(
                    stderr.contains("payload sha256 mismatch"),
                    "stderr={stderr}"
                );
            }
            other => panic!("expected Exit(1), got {other:?}"),
        }

        // Update signature.payload_sha256 without re-signing -> VerificationFailed.
        flipped_r2.signature.payload_sha256 =
            icy_guard::contracts::canonical_jcs_sha256(&flipped_r2.payload).unwrap();
        let forged_path = dir.path().join("forged.jsonl");
        fs::write(
            &forged_path,
            format_receipts_ndjson(&[r1, flipped_r2]).unwrap(),
        )
        .unwrap();
        let err = run_verify_receipts(
            &VerifyReceiptsArgs {
                packet: forged_path,
                pubkey_b64url: kp.public_key_b64url(),
                approver_keys: None,
                profile_id: None,
                expect_head: None,
                check_copy: false,
                config: PathBuf::from("icy.toml"),
            },
            &verifier,
        )
        .expect_err("forged hash without valid Ed25519 signature must fail");
        match err {
            LocalError::Exit { code, stderr } => {
                assert_eq!(code, 1);
                assert!(
                    stderr.contains("ed25519 verification failed"),
                    "stderr={stderr}"
                );
            }
            other => panic!("expected Exit(1), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn export_stdout_and_corrupt_row_rejection() {
        let kp = SpendReceiptKeyPair::generate();
        let store = SqliteStore::open_in_memory().await.expect("in-memory db");
        let bundle_sha = sha256_hex(b"policy-bundle");

        let p1 = build_payload("rec-stdout-1", "prof-s", None, 10000, None, &bundle_sha);
        let (r1, jcs1, sig1) = sign_receipt_with_jcs(p1, kp.signing_key(), &kp.key_id()).unwrap();
        sqlx::query(
            "INSERT INTO spend_receipts \
             (receipt_id, pinned_profile_id, prev_receipt_sha256, payload_sha256, \
              payload_jcs, signature_json, created_at_utc) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&r1.payload.receipt_id)
        .bind(&r1.payload.actor.pinned_profile_id)
        .bind(&r1.payload.prev_receipt_sha256)
        .bind(&r1.signature.payload_sha256)
        .bind(&jcs1)
        .bind(&sig1)
        .bind(&r1.payload.timestamp_utc)
        .execute(store.pool())
        .await
        .expect("insert");

        let source = SqliteTestExportSource {
            store: store.clone(),
        };
        let stdout_ndjson = execute_ads_receipt_command(
            AdsReceiptCommand::ExportReceipts(ExportReceiptsArgs {
                db: PathBuf::from("unused"),
                profile_id: None,
                out: None,
            }),
            &TestFido2Verifier,
            Some(&source),
        )
        .await
        .expect("export to stdout");
        assert!(!stdout_ndjson.ends_with('\n'));
        assert_eq!(stdout_ndjson.lines().count(), 1);

        let keys_stdout = execute_ads_receipt_command(
            AdsReceiptCommand::ExportApproverKeys(ExportApproverKeysArgs {
                db: PathBuf::from("unused"),
                out: None,
                active_only: false,
                key_dir: None,
            }),
            &TestFido2Verifier,
            Some(&source),
        )
        .await
        .expect("export empty approver keys to stdout");
        assert_eq!(parse_approver_keys_json(&keys_stdout).unwrap().len(), 0);

        // Corrupt a spend_receipts row by dropping the append-only trigger in a test DB and altering payload_jcs.
        sqlx::query("DROP TRIGGER trg_spend_receipts_no_update")
            .execute(store.pool())
            .await
            .expect("drop trigger for corruption test");
        sqlx::query("UPDATE spend_receipts SET payload_jcs = ?1 WHERE receipt_id = ?2")
            .bind(format!(" {jcs1} "))
            .bind(&r1.payload.receipt_id)
            .execute(store.pool())
            .await
            .expect("corrupt row");

        let err = run_export_receipts(
            &ExportReceiptsArgs {
                db: PathBuf::from("unused"),
                profile_id: None,
                out: None,
            },
            &source,
        )
        .await
        .expect_err("corrupt payload_jcs row must fail export");
        assert!(err.to_string().contains("corrupt"));
    }

    #[test]
    fn run_verify_receipts_enforces_totp_decrease_only_exit_1_and_missing_amounts_exit_2() {
        let dir = tempdir().expect("tempdir");
        let kp = SpendReceiptKeyPair::generate();
        let verifier = TestFido2Verifier;
        let bundle_sha = sha256_hex(b"policy-bundle");

        // 1. TOTP-approved increase must fail with exit 1.
        let args_inc = json!({"campaign_id": "camp-1", "new_budget_cents": 15000});
        let app_inc = ApprovalRecord {
            stage_id: "stage-totp-inc".to_owned(),
            method: "totp".to_owned(),
            approver_id: "bob".to_owned(),
            approved_at_utc: "2026-12-27T01:05:00Z".to_owned(),
            challenge_sha256: compute_approval_challenge_sha256(
                "stage-totp-inc",
                &canonical_jcs_sha256(&args_inc).unwrap(),
                &bundle_sha,
            ),
            fido2: None,
            totp_window_unix: Some(1_798_333_500),
            seen_values: None,
        };
        let p_inc = build_payload(
            "rec-totp-inc",
            "prof-1",
            None,
            15000,
            Some(app_inc),
            &bundle_sha,
        );
        let (r_inc, _, _) = sign_receipt_with_jcs(p_inc, kp.signing_key(), &kp.key_id()).unwrap();
        let inc_path = dir.path().join("totp-inc.jsonl");
        fs::write(&inc_path, format_receipts_ndjson(&[r_inc]).unwrap()).unwrap();

        let err = run_verify_receipts(
            &VerifyReceiptsArgs {
                packet: inc_path,
                pubkey_b64url: kp.public_key_b64url(),
                approver_keys: None,
                profile_id: None,
                expect_head: None,
                check_copy: false,
                config: PathBuf::from("icy.toml"),
            },
            &verifier,
        )
        .expect_err("TOTP increase must fail verify-receipts");
        match err {
            LocalError::Exit { code, stderr } => {
                assert_eq!(code, 1);
                assert!(stderr.to_lowercase().contains("totp"), "stderr={stderr}");
            }
            other => panic!("expected Exit(1), got {other:?}"),
        }

        // 2. TOTP-approved receipt missing preflight amounts must exit 2 (Unknown).
        let args_unk = json!({"campaign_id": "camp-1", "new_budget_cents": 6000});
        let app_unk = ApprovalRecord {
            stage_id: "stage-totp-unk".to_owned(),
            method: "totp".to_owned(),
            approver_id: "bob".to_owned(),
            approved_at_utc: "2026-12-27T01:06:00Z".to_owned(),
            challenge_sha256: compute_approval_challenge_sha256(
                "stage-totp-unk",
                &canonical_jcs_sha256(&args_unk).unwrap(),
                &bundle_sha,
            ),
            fido2: None,
            totp_window_unix: Some(1_798_333_530),
            seen_values: None,
        };
        let mut p_unk = build_payload(
            "rec-totp-unk",
            "prof-1",
            None,
            6000,
            Some(app_unk),
            &bundle_sha,
        );
        p_unk.preflight_context = json!({});
        let (r_unk, _, _) = sign_receipt_with_jcs(p_unk, kp.signing_key(), &kp.key_id()).unwrap();
        let unk_path = dir.path().join("totp-unk.jsonl");
        fs::write(&unk_path, format_receipts_ndjson(&[r_unk]).unwrap()).unwrap();

        let err = run_verify_receipts(
            &VerifyReceiptsArgs {
                packet: unk_path,
                pubkey_b64url: kp.public_key_b64url(),
                approver_keys: None,
                profile_id: None,
                expect_head: None,
                check_copy: false,
                config: PathBuf::from("icy.toml"),
            },
            &verifier,
        )
        .expect_err("TOTP without amounts must exit 2");
        match err {
            LocalError::Exit { code, stderr } => {
                assert_eq!(code, 2);
                assert!(stderr.contains("UNKNOWN:"), "stderr={stderr}");
            }
            other => panic!("expected Exit(2), got {other:?}"),
        }
    }
}
