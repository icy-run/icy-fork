//! Formal `cedar-policy-symcc` + `cvc5` safety invariant proofs for Amazon Ads Cedar policies.
//!
//! Missing `cvc5` fails these tests outright; proofs are never skipped.

use std::str::FromStr;

use cedar_policy::PolicySet;
use cedar_policy_symcc::solver::LocalSolver;
use cedar_policy_symcc::{CedarSymCompiler, CompiledPolicy, CompiledSchema};
use icy_guard::policy::{
    AdsPolicyBundle, Cvc5PolicyTierVerifier, EMBEDDED_AUTO_POLICY_SRC, EMBEDDED_STAGE_POLICY_SRC,
    load_embedded_schema, prove_policy_invariants,
};
use icy_guard::{PolicyError, PolicyTier, PolicyTierVerifier, sha256_hex};

#[tokio::test]
async fn prove_auto_and_stage_invariants() {
    let schema = load_embedded_schema().expect("embedded schema parses");

    let auto_policies = PolicySet::from_str(EMBEDDED_AUTO_POLICY_SRC).expect("auto.cedar parses");
    let auto_report = prove_policy_invariants(&schema, &auto_policies)
        .await
        .expect("auto.cedar must satisfy all cvc5 invariants");
    assert_eq!(auto_report.checked_request_envs, 3);
    assert_eq!(auto_report.checked_invariants, 10);

    let stage_policies =
        PolicySet::from_str(EMBEDDED_STAGE_POLICY_SRC).expect("stage.cedar parses");
    let stage_report = prove_policy_invariants(&schema, &stage_policies)
        .await
        .expect("stage.cedar must satisfy all cvc5 invariants");
    assert_eq!(stage_report.checked_request_envs, 3);
    assert_eq!(stage_report.checked_invariants, 10);

    // Also exercise the PolicyTierVerifier trait used by hot-reload and startup checks.
    let verifier = Cvc5PolicyTierVerifier::new();
    let auto_hash = verifier
        .verify_candidate_policy(PolicyTier::Auto, EMBEDDED_AUTO_POLICY_SRC)
        .await
        .expect("Cvc5PolicyTierVerifier accepts embedded auto.cedar");
    assert_eq!(auto_hash, sha256_hex(EMBEDDED_AUTO_POLICY_SRC.as_bytes()));

    let stage_hash = verifier
        .verify_candidate_policy(PolicyTier::Stage, EMBEDDED_STAGE_POLICY_SRC)
        .await
        .expect("Cvc5PolicyTierVerifier accepts embedded stage.cedar");
    assert_eq!(stage_hash, sha256_hex(EMBEDDED_STAGE_POLICY_SRC.as_bytes()));
}

#[tokio::test]
async fn prove_embedded_policies_never_error_under_cvc5() {
    let schema = load_embedded_schema().expect("embedded schema parses");
    let compiled_schema = CompiledSchema::new(&schema).expect("compile schema");
    let solver = LocalSolver::cvc5().expect("cvc5 must be available");
    let mut compiler = CedarSymCompiler::new(solver).expect("init SymCC");

    for (name, src) in [
        ("auto.cedar", EMBEDDED_AUTO_POLICY_SRC),
        ("stage.cedar", EMBEDDED_STAGE_POLICY_SRC),
    ] {
        let pset = PolicySet::from_str(src).unwrap();
        for req_env in schema.request_envs() {
            for policy in pset.policies() {
                let compiled = CompiledPolicy::compile(policy, &req_env, &compiled_schema)
                    .unwrap_or_else(|e| panic!("compile {name}/{}: {e}", policy.id()));
                let cex = compiler
                    .check_never_errors_with_counterexample_opt(&compiled)
                    .await
                    .unwrap_or_else(|e| panic!("cvc5 never-errors {name}/{}: {e}", policy.id()));
                assert!(
                    cex.is_none(),
                    "{name} policy '{}' ({:?}) can error under {req_env:?}: {cex:?}",
                    policy.id(),
                    policy.annotation("id")
                );
            }
        }
    }
}

#[tokio::test]
async fn cvc5_rejects_every_weakened_or_missing_forbid_invariant() {
    let verifier = Cvc5PolicyTierVerifier::new();

    // 1. Allowing campaign deletes must be rejected.
    let allows_delete = format!(
        "{}\n@id(\"evil-permit-delete\")\npermit (principal, action == Action::\"postdelete_campaign\", resource);",
        EMBEDDED_AUTO_POLICY_SRC.replace(
            r#"@id("forbid-campaign-deletes")
forbid (principal, action == Action::"postdelete_campaign", resource);"#,
            ""
        )
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Auto, &allows_delete)
        .await
        .expect_err("policy allowing deletes must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("deletes-never-allowed")),
        "expected deletes-never-allowed violation, got {err:?}"
    );

    // 2. Omitting global freeze forbid in auto.cedar must be rejected.
    let no_freeze_auto = EMBEDDED_AUTO_POLICY_SRC.replace(
        r#"@id("global-freeze-all-writes")
forbid (principal, action in Action::"AdsWrite", resource)
when { context.global_freeze == true };"#,
        "",
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Auto, &no_freeze_auto)
        .await
        .expect_err("auto policy without freeze forbid must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("frozen-never-allowed")),
        "expected frozen-never-allowed violation, got {err:?}"
    );

    // 3. Omitting global freeze forbid in stage.cedar must be rejected.
    let no_freeze_stage = EMBEDDED_STAGE_POLICY_SRC.replace(
        r#"@id("stage-global-freeze")
forbid (principal, action in Action::"AdsWrite", resource)
when { context.global_freeze == true };"#,
        "",
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Stage, &no_freeze_stage)
        .await
        .expect_err("stage policy without freeze forbid must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("frozen-never-allowed")),
        "expected frozen-never-allowed violation, got {err:?}"
    );

    // 4. Checking only header_profile_id without resource.profile_id must be rejected.
    let missing_resource_profile = EMBEDDED_AUTO_POLICY_SRC.replace(
        "context.header_profile_id == principal.pinned_profile_id &&\n    resource.profile_id == principal.pinned_profile_id",
        "context.header_profile_id == principal.pinned_profile_id",
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Auto, &missing_resource_profile)
        .await
        .expect_err("policy omitting resource.profile_id check must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("wrong-profile-never-allowed")),
        "expected wrong-profile-never-allowed violation, got {err:?}"
    );

    // 5. Checking only resource.profile_id without header_profile_id must be rejected.
    let missing_header_profile = EMBEDDED_AUTO_POLICY_SRC.replace(
        "context.header_profile_id == principal.pinned_profile_id &&\n    resource.profile_id == principal.pinned_profile_id",
        "resource.profile_id == principal.pinned_profile_id",
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Auto, &missing_header_profile)
        .await
        .expect_err("policy omitting header_profile_id check must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("wrong-profile-never-allowed")),
        "expected wrong-profile-never-allowed violation, got {err:?}"
    );

    // 6. Spec's original stage.cedar (missing low-stock forbid) must be rejected!
    let stage_without_low_stock = EMBEDDED_STAGE_POLICY_SRC.replace(
        r#"@id("stage-forbid-budget-increase-low-stock")
forbid (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    context.new_budget_cents > context.current_budget_cents &&
    (context.min_asin_days_of_supply < 14 || context.has_buy_box == false)
};"#,
        "",
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Stage, &stage_without_low_stock)
        .await
        .expect_err("stage policy without low-stock forbid must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("low-stock-increase-never-allowed")),
        "expected low-stock-increase-never-allowed violation, got {err:?}"
    );

    // 7. Dropping buy-box check from low-stock forbid must be rejected.
    let missing_buy_box = EMBEDDED_AUTO_POLICY_SRC.replace(
        "(context.min_asin_days_of_supply < 14 || context.has_buy_box == false)",
        "(context.min_asin_days_of_supply < 14)",
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Auto, &missing_buy_box)
        .await
        .expect_err("policy omitting has_buy_box check must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("low-stock-increase-never-allowed")),
        "expected low-stock-increase-never-allowed violation, got {err:?}"
    );

    // 8. Weakening supply floor from 14 to 13 days must be rejected.
    let weakened_days = EMBEDDED_AUTO_POLICY_SRC.replace(
        "context.min_asin_days_of_supply < 14",
        "context.min_asin_days_of_supply < 13",
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Auto, &weakened_days)
        .await
        .expect_err("policy weakening days-of-supply threshold to 13 must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("low-stock-increase-never-allowed")),
        "expected low-stock-increase-never-allowed violation, got {err:?}"
    );

    // 9. Overflowing low-stock forbid (skipped on i64::MIN by Cedar) must be rejected by cvc5!
    let overflowing_forbid = EMBEDDED_AUTO_POLICY_SRC.replace(
        "context.min_asin_days_of_supply < 14",
        "(context.min_asin_days_of_supply - 1) < 13",
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Auto, &overflowing_forbid)
        .await
        .expect_err("policy with overflowing low-stock forbid must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("low-stock-increase-never-allowed")),
        "expected low-stock-increase-never-allowed violation, got {err:?}"
    );

    // 10. Freeze bypass scoped only to target bids (not budgets) must also be caught by cvc5.
    let bid_only_freeze_bypass = EMBEDDED_STAGE_POLICY_SRC.replace(
        r#"forbid (principal, action in Action::"AdsWrite", resource)"#,
        r#"forbid (principal, action == Action::"postupdate_campaign_budget", resource)"#,
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Stage, &bid_only_freeze_bypass)
        .await
        .expect_err("policy allowing frozen target bids must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("frozen-never-allowed")),
        "expected frozen-never-allowed violation on Target env, got {err:?}"
    );

    // 11. Weakening highest_possible_bid_cents cap in auto.cedar must be caught by cvc5.
    let no_highest_bid_cap_auto = EMBEDDED_AUTO_POLICY_SRC
        .replace(
            r#"@id("forbid-bid-increase-over-max-cpc")
forbid (principal, action == Action::"postupdate_target_bid", resource)
when {
    context.new_bid_cents > context.current_bid_cents &&
    (context.highest_possible_bid_cents > resource.max_cpc_cents ||
     context.new_bid_cents > resource.max_cpc_cents)
};"#,
            "",
        )
        .replace(
            "context.highest_possible_bid_cents <= resource.max_cpc_cents",
            "context.new_bid_cents <= resource.max_cpc_cents",
        );
    assert_ne!(
        no_highest_bid_cap_auto, EMBEDDED_AUTO_POLICY_SRC,
        "mutation must actually alter auto.cedar"
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Auto, &no_highest_bid_cap_auto)
        .await
        .expect_err("auto policy ignoring highest_possible_bid_cents must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("bid-increase-highest-within-max-cpc")),
        "expected bid-increase-highest-within-max-cpc violation, got {err:?}"
    );

    // 12. Weakening highest_possible_bid_cents cap in stage.cedar must be caught by cvc5.
    let no_highest_bid_cap_stage = EMBEDDED_STAGE_POLICY_SRC
        .replace(
            r#"@id("stage-forbid-bid-increase-over-max-cpc")
forbid (principal, action == Action::"postupdate_target_bid", resource)
when {
    context.new_bid_cents > context.current_bid_cents &&
    (context.highest_possible_bid_cents > resource.max_cpc_cents ||
     context.new_bid_cents > resource.max_cpc_cents)
};"#,
            "",
        )
        .replace(
            "context.highest_possible_bid_cents <= resource.max_cpc_cents",
            "context.new_bid_cents <= resource.max_cpc_cents",
        );
    assert_ne!(
        no_highest_bid_cap_stage, EMBEDDED_STAGE_POLICY_SRC,
        "mutation must actually alter stage.cedar"
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Stage, &no_highest_bid_cap_stage)
        .await
        .expect_err("stage policy ignoring highest_possible_bid_cents must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("bid-increase-highest-within-max-cpc")),
        "expected bid-increase-highest-within-max-cpc violation on stage, got {err:?}"
    );

    // 13. Weakening effective_new_budget_cents cap in auto.cedar must be caught by cvc5.
    let no_effective_budget_cap_auto = EMBEDDED_AUTO_POLICY_SRC
        .replace(
            r#"@id("forbid-budget-increase-over-max")
forbid (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    context.new_budget_cents > context.current_budget_cents &&
    (context.effective_new_budget_cents > resource.max_daily_budget_cents ||
     context.new_budget_cents > resource.max_daily_budget_cents)
};"#,
            "",
        )
        .replace(
            "context.effective_new_budget_cents <= resource.max_daily_budget_cents",
            "context.new_budget_cents <= resource.max_daily_budget_cents",
        );
    assert_ne!(
        no_effective_budget_cap_auto, EMBEDDED_AUTO_POLICY_SRC,
        "mutation must actually alter auto.cedar"
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Auto, &no_effective_budget_cap_auto)
        .await
        .expect_err("auto policy ignoring effective_new_budget_cents must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("budget-increase-within-max")),
        "expected budget-increase-within-max violation, got {err:?}"
    );

    // 14. Weakening effective_new_budget_cents cap in stage.cedar must be caught by cvc5.
    let no_effective_budget_cap_stage = EMBEDDED_STAGE_POLICY_SRC
        .replace(
            r#"@id("stage-forbid-budget-increase-over-max")
forbid (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    context.new_budget_cents > context.current_budget_cents &&
    (context.effective_new_budget_cents > resource.max_daily_budget_cents ||
     context.new_budget_cents > resource.max_daily_budget_cents)
};"#,
            "",
        )
        .replace(
            "context.effective_new_budget_cents <= resource.max_daily_budget_cents",
            "context.new_budget_cents <= resource.max_daily_budget_cents",
        );
    assert_ne!(
        no_effective_budget_cap_stage, EMBEDDED_STAGE_POLICY_SRC,
        "mutation must actually alter stage.cedar"
    );
    let err = verifier
        .verify_candidate_policy(PolicyTier::Stage, &no_effective_budget_cap_stage)
        .await
        .expect_err("stage policy ignoring effective_new_budget_cents must fail cvc5 proof");
    assert!(
        matches!(&err, PolicyError::ProofFailed(msg) if msg.contains("budget-increase-within-max")),
        "expected budget-increase-within-max violation on stage, got {err:?}"
    );
}

#[tokio::test]
async fn verified_tier_reload_accepts_stricter_policy_and_updates_bundle_hash() {
    let bundle =
        AdsPolicyBundle::from_verified_sources(EMBEDDED_AUTO_POLICY_SRC, EMBEDDED_STAGE_POLICY_SRC)
            .await
            .expect("embedded sources pass full cvc5 verification");
    let stricter_auto = EMBEDDED_AUTO_POLICY_SRC.replace("<= 2000", "<= 1000");

    let reloaded = bundle
        .with_verified_tier_reload(PolicyTier::Auto, &stricter_auto)
        .await
        .expect("stricter auto policy preserving all forbids must pass cvc5");

    assert_ne!(
        reloaded.policy_bundle_sha256(),
        bundle.policy_bundle_sha256()
    );
    assert_eq!(reloaded.schema_sha256(), bundle.schema_sha256());
    assert_eq!(reloaded.auto().source(), stricter_auto);
}

#[tokio::test]
async fn missing_cvc5_solver_fails_closed() {
    let mut cmd = tokio::process::Command::new("/nonexistent/icy-missing-cvc5-binary");
    cmd.args(["--lang", "smt"]);
    let err = LocalSolver::from_command(&mut cmd)
        .expect_err("missing cvc5 binary must fail closed rather than skip");
    assert!(!err.to_string().is_empty());
}
