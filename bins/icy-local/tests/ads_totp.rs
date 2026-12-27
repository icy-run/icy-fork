//! Integration tests for Amazon Ads TOTP verification, single-step window replay protection,
//! private `0600` secret storage, and persistent SQLite lockout across restarts.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use icy_local::ads::totp::{
    TOTP_SECRETS_FILENAME, TOTP_STEP_SECS, TotpError, TotpReplayStore, TotpSecretStore,
    TotpVerifier, generate_totp_code,
};
use icy_local::error::LocalResult;
use icy_store_sqlite::SqliteStore;
use sqlx::Row;
use tempfile::tempdir;

/// Direct SQLite adapter implementing [`TotpReplayStore`] against migration `0015_amazon_ads_guard.sql`.
#[derive(Clone)]
struct SqliteTotpStore {
    store: SqliteStore,
}

impl SqliteTotpStore {
    fn new(store: SqliteStore) -> Self {
        Self { store }
    }
}

#[async_trait]
impl TotpReplayStore for SqliteTotpStore {
    async fn count_totp_failures_since(
        &self,
        approver_id: &str,
        since_unix: i64,
    ) -> LocalResult<u32> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM totp_failures WHERE approver_id = ?1 AND failed_at_unix >= ?2",
        )
        .bind(approver_id)
        .bind(since_unix)
        .fetch_one(self.store.pool())
        .await
        .map_err(icy_store_sqlite::StoreError::from)?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn record_totp_failure(
        &self,
        approver_id: &str,
        failed_at_utc: &str,
        failed_at_unix: i64,
    ) -> LocalResult<()> {
        sqlx::query(
            "INSERT INTO totp_failures (approver_id, failed_at_utc, failed_at_unix) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(approver_id)
        .bind(failed_at_utc)
        .bind(failed_at_unix)
        .execute(self.store.pool())
        .await
        .map_err(icy_store_sqlite::StoreError::from)?;
        Ok(())
    }

    async fn consume_totp_window(
        &self,
        approver_id: &str,
        totp_window_unix: i64,
        stage_id: &str,
    ) -> LocalResult<bool> {
        let res = sqlx::query(
            "INSERT OR IGNORE INTO totp_used_windows (approver_id, totp_window_unix, stage_id) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(approver_id)
        .bind(totp_window_unix)
        .bind(stage_id)
        .execute(self.store.pool())
        .await
        .map_err(icy_store_sqlite::StoreError::from)?;
        Ok(res.rows_affected() == 1)
    }
}

fn utc(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).single().expect("valid unix ts")
}

#[tokio::test]
async fn totp_code_reused_in_same_and_next_window_is_refused() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let home_dir = dir.path().join("icy_home");

    let sqlite = SqliteStore::open(&db_path).await.expect("open db");
    let replay_store = SqliteTotpStore::new(sqlite.clone());
    let secrets = TotpSecretStore::open_in_dir(&home_dir).expect("open secrets");

    let raw_secret = b"0123456789abcdef0123";
    secrets
        .enroll_with_secret("alice", raw_secret)
        .expect("enroll alice");
    let verifier = TotpVerifier::new(&secrets, &replay_store);

    // Step 56_666_667 starts at 1_700_000_010; test inside that window at +5s.
    let window_start = 1_700_000_010_i64;
    let t0 = window_start + 5;
    let code_w0 = generate_totp_code(raw_secret, t0 as u64).expect("gen w0");
    let challenge_1 = "11".repeat(32);
    let challenge_2 = "22".repeat(32);

    // 1. First use in window W succeeds and records matched window W.
    let approved = verifier
        .verify_stage_approval(
            "alice",
            "stage-1",
            &challenge_1,
            &challenge_1,
            &code_w0,
            utc(t0),
        )
        .await
        .expect("first TOTP approval succeeds");
    assert_eq!(approved.approver_id, "alice");
    assert_eq!(approved.matched_window_unix, window_start);

    let record = approved.into_approval_record("stage-1", &challenge_1);
    assert_eq!(record.method, "totp");
    assert_eq!(record.approver_id, "alice");
    assert_eq!(record.totp_window_unix, Some(window_start));
    assert!(record.fido2.is_none());

    // 2. Reusing the same code in the SAME window (t0 + 4s) is refused.
    let same_win_err = verifier
        .verify_stage_approval(
            "alice",
            "stage-2",
            &challenge_2,
            &challenge_2,
            &code_w0,
            utc(t0 + 4),
        )
        .await
        .expect_err("replay in same window must fail");
    assert_eq!(
        same_win_err,
        TotpError::WindowAlreadyUsed {
            window_unix: window_start
        }
    );

    // 3. Advancing to the NEXT 30s window (where code_w0 is now step -1) STILL refuses reuse!
    let next_window_start = window_start + TOTP_STEP_SECS as i64;
    let t1 = next_window_start + 5;
    let next_win_err = verifier
        .verify_stage_approval(
            "alice",
            "stage-2",
            &challenge_2,
            &challenge_2,
            &code_w0,
            utc(t1),
        )
        .await
        .expect_err("replay in next window via -1 skew must fail");
    assert_eq!(
        next_win_err,
        TotpError::WindowAlreadyUsed {
            window_unix: window_start
        }
    );

    // 4. A fresh code for the next window succeeds and records next_window_start.
    let code_w1 = generate_totp_code(raw_secret, t1 as u64).expect("gen w1");
    let approved_w1 = verifier
        .verify_stage_approval(
            "alice",
            "stage-2",
            &challenge_2,
            &challenge_2,
            &code_w1,
            utc(t1),
        )
        .await
        .expect("fresh code for next window succeeds");
    assert_eq!(approved_w1.matched_window_unix, next_window_start);

    // 5. Using step +1's code early records W+2, and reusing it once W+2 becomes current fails.
    let w2_start = next_window_start + TOTP_STEP_SECS as i64;
    let code_w2 = generate_totp_code(raw_secret, w2_start as u64).expect("gen w2");
    let challenge_3 = "33".repeat(32);
    let approved_plus_one = verifier
        .verify_stage_approval(
            "alice",
            "stage-3",
            &challenge_3,
            &challenge_3,
            &code_w2,
            utc(t1),
        )
        .await
        .expect("step +1 code succeeds");
    assert_eq!(approved_plus_one.matched_window_unix, w2_start);

    let replay_w2_err = verifier
        .verify_stage_approval(
            "alice",
            "stage-4",
            &challenge_3,
            &challenge_3,
            &code_w2,
            utc(w2_start + 3),
        )
        .await
        .expect_err("code already used via +1 skew must be refused when it becomes step 0");
    assert_eq!(
        replay_w2_err,
        TotpError::WindowAlreadyUsed {
            window_unix: w2_start
        }
    );

    sqlite.close().await;
}

#[tokio::test]
async fn totp_code_from_step_before_is_accepted_and_stores_matched_step() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let home_dir = dir.path().join("icy_home");

    let sqlite = SqliteStore::open(&db_path).await.expect("open db");
    let replay_store = SqliteTotpStore::new(sqlite.clone());
    let secrets = TotpSecretStore::open_in_dir(&home_dir).expect("open secrets");

    let raw_secret = b"fedcba9876543210fedc";
    secrets
        .enroll_with_secret("bob", raw_secret)
        .expect("enroll bob");
    let verifier = TotpVerifier::new(&secrets, &replay_store);

    let prev_window = 1_700_000_010_i64;
    let curr_window = prev_window + TOTP_STEP_SECS as i64;
    let now = curr_window + 2;

    let code_prev = generate_totp_code(raw_secret, prev_window as u64).expect("gen prev");
    let code_curr = generate_totp_code(raw_secret, curr_window as u64).expect("gen curr");
    let ch1 = "aa".repeat(32);
    let ch2 = "bb".repeat(32);

    // Code from step -1 is accepted and records prev_window (NOT curr_window!).
    let approved_prev = verifier
        .verify_stage_approval("bob", "stage-prev", &ch1, &ch1, &code_prev, utc(now))
        .await
        .expect("step -1 code should be accepted");
    assert_eq!(approved_prev.matched_window_unix, prev_window);

    // Confirm SQLite stored prev_window, not curr_window.
    let stored_window: i64 = sqlx::query(
        "SELECT totp_window_unix FROM totp_used_windows WHERE approver_id = 'bob' AND stage_id = 'stage-prev'",
    )
    .fetch_one(sqlite.pool())
    .await
    .expect("row present")
    .try_get("totp_window_unix")
    .expect("column");
    assert_eq!(stored_window, prev_window);

    // Reusing step -1 code is refused.
    let dup = verifier
        .verify_stage_approval(
            "bob",
            "stage-prev-dup",
            &ch2,
            &ch2,
            &code_prev,
            utc(now + 1),
        )
        .await
        .expect_err("reused step -1 code must fail");
    assert_eq!(
        dup,
        TotpError::WindowAlreadyUsed {
            window_unix: prev_window
        }
    );

    // Current step's code is a distinct step and still succeeds.
    let approved_curr = verifier
        .verify_stage_approval("bob", "stage-curr", &ch2, &ch2, &code_curr, utc(now + 1))
        .await
        .expect("step 0 code succeeds because only step -1 was consumed");
    assert_eq!(approved_curr.matched_window_unix, curr_window);

    sqlite.close().await;
}

#[tokio::test]
async fn totp_lockout_persists_across_restart_and_unlocks_after_15_minutes() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let home_dir = dir.path().join("icy_home");

    let raw_secret_alice = b"alice_secret_1234567";
    let raw_secret_bob = b"bob_secret_987654321";
    let base_time = 1_700_000_100_i64;
    let challenge = "cc".repeat(32);

    // Process 1: enroll both approvers and submit 5 wrong codes for alice.
    {
        let sqlite = SqliteStore::open(&db_path).await.expect("open db");
        let replay_store = SqliteTotpStore::new(sqlite.clone());
        let secrets = TotpSecretStore::open_in_dir(&home_dir).expect("open secrets");
        secrets
            .enroll_with_secret("alice", raw_secret_alice)
            .expect("enroll alice");
        secrets
            .enroll_with_secret("bob", raw_secret_bob)
            .expect("enroll bob");

        let verifier = TotpVerifier::new(&secrets, &replay_store);
        for attempt in 0..5_i64 {
            let err = verifier
                .verify_stage_approval(
                    "alice",
                    "stage-lock",
                    &challenge,
                    &challenge,
                    "000000",
                    utc(base_time + attempt),
                )
                .await
                .expect_err("wrong code must fail");
            assert_eq!(err, TotpError::InvalidCode);
        }
        assert!(
            verifier
                .is_locked_out("alice", utc(base_time + 10))
                .await
                .expect("check lockout")
        );
        sqlite.close().await;
    }

    // Process 2 (simulated restart): reopen SQLite and TotpSecretStore from disk.
    {
        let sqlite = SqliteStore::open(&db_path).await.expect("reopen db");
        let replay_store = SqliteTotpStore::new(sqlite.clone());
        let secrets = TotpSecretStore::open_in_dir(&home_dir).expect("reopen secrets");
        let verifier = TotpVerifier::new(&secrets, &replay_store);

        // Even a VALID code for alice is refused while locked out across restart.
        let t_locked = base_time + 60;
        let valid_alice = generate_totp_code(raw_secret_alice, t_locked as u64).expect("gen");
        let err = verifier
            .verify_stage_approval(
                "alice",
                "stage-after-restart",
                &challenge,
                &challenge,
                &valid_alice,
                utc(t_locked),
            )
            .await
            .expect_err("valid code must be refused while locked out after restart");
        assert_eq!(
            err,
            TotpError::LockedOut {
                failures: 5,
                window_secs: 900
            }
        );

        // Another approver (bob) is unaffected by alice's lockout.
        let valid_bob = generate_totp_code(raw_secret_bob, t_locked as u64).expect("gen bob");
        verifier
            .verify_stage_approval(
                "bob",
                "stage-bob",
                &challenge,
                &challenge,
                &valid_bob,
                utc(t_locked),
            )
            .await
            .expect("bob is not locked out");

        // At exactly 900 seconds after the 1st failure (base_time + 900), all 5 failures are still
        // in the rolling 15-minute window, so alice remains locked out.
        let t_boundary = base_time + 900;
        assert!(
            verifier
                .is_locked_out("alice", utc(t_boundary))
                .await
                .expect("check boundary lockout")
        );

        // One second later (base_time + 901), the 1st failure ages out (leaving 4 < 5), unlocking alice.
        let t_unlocked = base_time + 901;
        assert!(
            !verifier
                .is_locked_out("alice", utc(t_unlocked))
                .await
                .expect("check unlocked")
        );
        let valid_after = generate_totp_code(raw_secret_alice, t_unlocked as u64).expect("gen");
        verifier
            .verify_stage_approval(
                "alice",
                "stage-unlocked",
                &challenge,
                &challenge,
                &valid_after,
                utc(t_unlocked),
            )
            .await
            .expect("alice succeeds after 15-minute lockout expires");

        sqlite.close().await;
    }
}

#[tokio::test]
async fn totp_secrets_are_0600_redacted_never_in_db_and_concurrent_window_allows_one_winner() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let home_dir = dir.path().join("icy_home");

    let sqlite = SqliteStore::open(&db_path).await.expect("open db");
    let replay_store = Arc::new(SqliteTotpStore::new(sqlite.clone()));
    let secrets = Arc::new(TotpSecretStore::open_in_dir(&home_dir).expect("open secrets"));

    let enrollment = secrets.enroll("carol").expect("enroll carol");

    // Secrets file exists under home_dir with 0600 permissions on Unix.
    let secret_path = home_dir.join(TOTP_SECRETS_FILENAME);
    assert!(secret_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&secret_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Debug output NEVER leaks secret material or otpauth URI.
    let enrollment_dbg = format!("{enrollment:?}");
    assert!(enrollment_dbg.contains("<REDACTED>"));
    assert!(!enrollment_dbg.contains(enrollment.secret_base32.as_str()));
    assert!(!enrollment_dbg.contains(enrollment.otpauth_url.as_str()));
    let store_dbg = format!("{secrets:?}");
    assert!(store_dbg.contains("<REDACTED>"));
    assert!(!store_dbg.contains(enrollment.secret_base32.as_str()));

    // Raw DB file bytes do not contain the base32 secret.
    let db_bytes = std::fs::read(&db_path).expect("read db");
    assert!(
        !db_bytes
            .windows(enrollment.secret_base32.len())
            .any(|w| w == enrollment.secret_base32.as_bytes()),
        "TOTP secret must never be stored in icy.db"
    );

    // Challenge mismatch fails closed without consuming the TOTP window.
    let (_, raw_secret) = secrets
        .lookup_enrolled("carol")
        .expect("lookup")
        .expect("enrolled");
    let ts = 1_700_000_500_i64;
    let code = generate_totp_code(&raw_secret, ts as u64).expect("gen");
    let verifier = TotpVerifier::new(&secrets, replay_store.as_ref());
    let mismatch = verifier
        .verify_stage_approval(
            "carol",
            "st-1",
            &"aa".repeat(32),
            &"bb".repeat(32),
            &code,
            utc(ts),
        )
        .await
        .expect_err("challenge mismatch must fail");
    assert_eq!(mismatch, TotpError::ChallengeMismatch);

    // Concurrent race on the same TOTP window: exactly ONE winner.
    let challenge = "dd".repeat(32);
    let mut handles = Vec::new();
    for idx in 0..16 {
        let secrets = Arc::clone(&secrets);
        let replay = Arc::clone(&replay_store);
        let code = code.clone();
        let ch = challenge.clone();
        handles.push(tokio::spawn(async move {
            let v = TotpVerifier::new(&secrets, replay.as_ref());
            v.verify_stage_approval("carol", &format!("race-{idx}"), &ch, &ch, &code, utc(ts))
                .await
        }));
    }
    let mut ok_count = 0usize;
    let mut dup_count = 0usize;
    for h in handles {
        match h.await.expect("join") {
            Ok(_) => ok_count += 1,
            Err(TotpError::WindowAlreadyUsed { .. }) => dup_count += 1,
            Err(other) => panic!("unexpected error in race: {other}"),
        }
    }
    assert_eq!(ok_count, 1, "exactly one caller may win a TOTP window");
    assert_eq!(dup_count, 15);

    // Permissive file mode and symlinks on totp_secrets.json fail closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        let err = TotpSecretStore::open_in_dir(&home_dir)
            .expect_err("0644 totp_secrets.json must be rejected fail-closed");
        assert!(err.to_string().contains("0600"));

        let sym_dir = dir.path().join("sym_home");
        std::fs::create_dir_all(&sym_dir).expect("mkdir");
        let target = dir.path().join("other.json");
        std::fs::write(&target, "{}").expect("write");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        symlink(&target, sym_dir.join(TOTP_SECRETS_FILENAME)).expect("symlink");
        let sym_err = TotpSecretStore::open_in_dir(&sym_dir)
            .expect_err("symlink totp_secrets.json must be rejected fail-closed");
        assert!(sym_err.to_string().contains("symlink"));
    }

    sqlite.close().await;
}

#[tokio::test]
async fn review_totp_lockout_checked_atomically_inside_consume_window_transaction() {
    /// Wraps production `icy_local::ads::service::SqliteTotpStore` and injects 5 concurrent
    /// failures into SQLite right after the unlocked pre-check returns, simulating a concurrent
    /// brute-force / cross-process lockout race before `consume_totp_window` commits.
    struct RaceInjectingTotpStore {
        inner: icy_local::ads::service::SqliteTotpStore,
        now: DateTime<Utc>,
    }

    #[async_trait]
    impl TotpReplayStore for RaceInjectingTotpStore {
        async fn count_totp_failures_since(
            &self,
            approver_id: &str,
            since_unix: i64,
        ) -> LocalResult<u32> {
            let before = self
                .inner
                .count_totp_failures_since(approver_id, since_unix)
                .await?;
            // Simulate 5 concurrent bad-code failures committing before window consumption runs.
            for i in 0..5 {
                let ts = self.now - chrono::Duration::seconds(i);
                let _ = self
                    .inner
                    .0
                    .record_totp_failure(approver_id, ts)
                    .await
                    .expect("inject concurrent failure");
            }
            Ok(before)
        }

        async fn record_totp_failure(
            &self,
            approver_id: &str,
            failed_at_utc: &str,
            failed_at_unix: i64,
        ) -> LocalResult<()> {
            self.inner
                .record_totp_failure(approver_id, failed_at_utc, failed_at_unix)
                .await
        }

        async fn consume_totp_window(
            &self,
            approver_id: &str,
            totp_window_unix: i64,
            stage_id: &str,
        ) -> LocalResult<bool> {
            self.inner
                .consume_totp_window(approver_id, totp_window_unix, stage_id)
                .await
        }

        async fn consume_totp_window_checked(
            &self,
            approver_id: &str,
            totp_window_unix: i64,
            stage_id: &str,
            since_unix: i64,
        ) -> LocalResult<icy_local::ads::totp::TotpWindowConsumeResult> {
            self.inner
                .consume_totp_window_checked(approver_id, totp_window_unix, stage_id, since_unix)
                .await
        }
    }

    let dir = tempdir().expect("tempdir");
    let sqlite = SqliteStore::open(dir.path().join("totp_race.db"))
        .await
        .expect("open db");
    let secrets = TotpSecretStore::open_in_dir(dir.path()).expect("open secrets");
    secrets.enroll("dave").expect("enroll dave");
    let (_, raw_secret) = secrets
        .lookup_enrolled("dave")
        .expect("lookup")
        .expect("enrolled");

    let ts = 1_700_000_900_i64;
    let now = utc(ts);
    let code = generate_totp_code(&raw_secret, ts as u64).expect("gen code");
    let challenge = "ee".repeat(32);

    let racing_store = RaceInjectingTotpStore {
        inner: icy_local::ads::service::SqliteTotpStore(sqlite.clone()),
        now,
    };
    let verifier = TotpVerifier::new(&secrets, &racing_store);
    let res = verifier
        .verify_stage_approval("dave", "stage-race-1", &challenge, &challenge, &code, now)
        .await;
    assert!(
        matches!(res, Err(TotpError::LockedOut { failures, .. }) if failures >= 5),
        "valid code arriving after 5 concurrent failures must be rejected as LockedOut inside BEGIN IMMEDIATE, got {res:?}"
    );
    assert!(
        !sqlite
            .is_totp_window_used("dave", (ts / 30) * 30)
            .await
            .expect("check window"),
        "locked-out attempt must not consume the TOTP window"
    );

    sqlite.close().await;
}
