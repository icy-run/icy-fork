//! Embedded Cedar schema and policy loader, validator, two-tier evaluator,
//! and `cedar-policy-symcc` / `cvc5` invariant prover.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::str::FromStr;

use async_trait::async_trait;
use cedar_policy::{
    AuthorizationError, Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName,
    EntityUid, PolicyId, PolicySet, Request, RequestEnv, Response, RestrictedExpression, Schema,
    ValidationMode, Validator,
};
use cedar_policy_symcc::solver::{LocalSolver, Solver};
use cedar_policy_symcc::{CedarSymCompiler, CompiledPolicySet, CompiledSchema};
use serde_json::json;

use crate::contracts::{
    AdsAgentPrincipal, AdsPreflight, CEDAR_VERSION, GuardOutcome, PolicyBundleMetadata,
    PolicyError, PolicyTier, PolicyTierVerifier, compute_policy_bundle_sha256, sha256_hex,
};

/// Embedded Cedar 4.16 schema for the Amazon Ads MCP guard.
pub const EMBEDDED_SCHEMA_SRC: &str = include_str!("../policies/amazon_ads.cedarschema");

/// Embedded automatic-execution policy tier (`auto.cedar`).
pub const EMBEDDED_AUTO_POLICY_SRC: &str = include_str!("../policies/auto.cedar");

/// Embedded staged human-approval policy tier (`stage.cedar`).
pub const EMBEDDED_STAGE_POLICY_SRC: &str = include_str!("../policies/stage.cedar");

const ENTITY_TYPE_AGENT_GROUP: &str = "AgentGroup";
const ENTITY_TYPE_AGENT: &str = "Agent";
const ENTITY_TYPE_CAMPAIGN: &str = "Campaign";
const ENTITY_TYPE_TARGET: &str = "Target";

const ACTION_UPDATE_BUDGET: &str = r#"Action::"postupdate_campaign_budget""#;
const ACTION_UPDATE_BID: &str = r#"Action::"postupdate_target_bid""#;
const ACTION_DELETE_CAMPAIGN: &str = r#"Action::"postdelete_campaign""#;

const REF_NOT_FROZEN_SRC: &str = r#"
permit (principal, action in Action::"AdsWrite", resource)
when { context.global_freeze == false };
"#;

const REF_PINNED_PROFILE_SRC: &str = r#"
permit (principal, action in Action::"AdsWrite", resource)
when {
    context.header_profile_id == principal.pinned_profile_id &&
    resource.profile_id == principal.pinned_profile_id
};
"#;

const REF_NO_LOW_STOCK_BUDGET_INCREASE_SRC: &str = r#"
permit (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    !(context.new_budget_cents > context.current_budget_cents &&
      (context.min_asin_days_of_supply < 14 || context.has_buy_box == false))
};
"#;

const REF_BUDGET_INCREASE_WITHIN_MAX_SRC: &str = r#"
permit (principal, action == Action::"postupdate_campaign_budget", resource)
when {
    !(context.new_budget_cents > context.current_budget_cents &&
      (context.effective_new_budget_cents > resource.max_daily_budget_cents ||
       context.new_budget_cents > resource.max_daily_budget_cents))
};
"#;

const REF_BID_INCREASE_HIGHEST_WITHIN_MAX_CPC_SRC: &str = r#"
permit (principal, action == Action::"postupdate_target_bid", resource)
when {
    !(context.new_bid_cents > context.current_bid_cents &&
      (context.highest_possible_bid_cents > resource.max_cpc_cents ||
       context.new_bid_cents > resource.max_cpc_cents))
};
"#;

/// Parses a Cedar schema string (`.cedarschema`) into a [`Schema`].
pub fn parse_schema(src: &str) -> Result<Schema, PolicyError> {
    let (schema, _warnings) = Schema::from_cedarschema_str(src)
        .map_err(|err| PolicyError::SchemaParse(err.to_string()))?;
    Ok(schema)
}

/// Parses and returns the embedded Amazon Ads Cedar schema ([`EMBEDDED_SCHEMA_SRC`]).
pub fn load_embedded_schema() -> Result<Schema, PolicyError> {
    parse_schema(EMBEDDED_SCHEMA_SRC)
}

/// A single Cedar policy tier (`auto` or `stage`) parsed, validated strictly against the
/// schema, and indexed by its unique `@id` annotations.
#[derive(Clone, Debug)]
pub struct ValidatedPolicySet {
    policy_set: PolicySet,
    source: String,
    source_sha256: String,
    id_map: HashMap<PolicyId, String>,
}

impl ValidatedPolicySet {
    /// Parses `src`, enforces a unique non-empty `@id` annotation on every policy, refuses
    /// policy templates, and validates strictly against `schema`.
    pub fn parse_and_validate(src: &str, schema: &Schema) -> Result<Self, PolicyError> {
        let policy_set =
            PolicySet::from_str(src).map_err(|err| PolicyError::PolicyParse(err.to_string()))?;

        if policy_set.templates().next().is_some() {
            return Err(PolicyError::PolicyParse(
                "Cedar policy templates are not permitted".to_owned(),
            ));
        }

        let mut id_map = HashMap::new();
        let mut seen_annotations = BTreeSet::new();
        for policy in policy_set.policies() {
            let ann = policy.annotation("id").ok_or_else(|| {
                PolicyError::PolicyId(format!(
                    "policy '{}' is missing required @id annotation",
                    policy.id()
                ))
            })?;
            let trimmed = ann.trim();
            if trimmed.is_empty() || trimmed != ann {
                return Err(PolicyError::PolicyId(format!(
                    "policy '{}' has empty or whitespace-padded @id annotation",
                    policy.id()
                )));
            }
            if !seen_annotations.insert(ann.to_owned()) {
                return Err(PolicyError::PolicyId(format!(
                    "duplicate @id annotation '{ann}'"
                )));
            }
            id_map.insert(policy.id().clone(), ann.to_owned());
        }

        let validator = Validator::new(schema.clone());
        let result = validator.validate(&policy_set, ValidationMode::Strict);
        if !result.validation_passed() {
            let errors: Vec<String> = result
                .validation_errors()
                .map(|err| {
                    let label = id_map
                        .get(err.policy_id())
                        .map(String::as_str)
                        .unwrap_or_else(|| err.policy_id().as_ref());
                    format!("{label}: {err}")
                })
                .collect();
            return Err(PolicyError::Validation(errors.join("; ")));
        }

        Ok(Self {
            policy_set,
            source: src.to_owned(),
            source_sha256: sha256_hex(src.as_bytes()),
            id_map,
        })
    }

    /// Returns the underlying Cedar [`PolicySet`].
    #[must_use]
    pub fn policy_set(&self) -> &PolicySet {
        &self.policy_set
    }

    /// Returns the exact Cedar source string from which this tier was compiled.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Returns the lowercase hex SHA-256 of [`Self::source`].
    #[must_use]
    pub fn source_sha256(&self) -> &str {
        &self.source_sha256
    }

    /// Maps an internal Cedar [`PolicyId`] (such as `policy0`) to its `@id` annotation.
    #[must_use]
    pub fn resolve_policy_id(&self, pid: &PolicyId) -> Option<&str> {
        self.id_map.get(pid).map(String::as_str)
    }

    /// Returns all `@id` annotations in sorted order.
    #[must_use]
    pub fn annotation_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self.id_map.values().map(String::as_str).collect();
        ids.sort_unstable();
        ids
    }
}

/// Immutable two-tier Amazon Ads Cedar policy bundle (`auto` + `stage` + schema + hashes).
///
/// Callers hold this behind a single lock so every evaluation sees a consistent pair of tiers
/// and matching cryptographic digests.
#[derive(Clone, Debug)]
pub struct AdsPolicyBundle {
    schema: Schema,
    auto: ValidatedPolicySet,
    stage: ValidatedPolicySet,
    metadata: PolicyBundleMetadata,
}

impl AdsPolicyBundle {
    /// Loads, parses, and strictly validates the embedded schema and both embedded policy tiers.
    pub fn load_embedded() -> Result<Self, PolicyError> {
        Self::from_sources_with_schema(
            EMBEDDED_SCHEMA_SRC,
            EMBEDDED_AUTO_POLICY_SRC,
            EMBEDDED_STAGE_POLICY_SRC,
        )
    }

    /// Loads custom `auto` and `stage` policy sources against the embedded schema.
    pub fn from_sources(auto_src: &str, stage_src: &str) -> Result<Self, PolicyError> {
        Self::from_sources_with_schema(EMBEDDED_SCHEMA_SRC, auto_src, stage_src)
    }

    /// Loads, strictly validates, and formally proves both `auto_src` and `stage_src`
    /// against the embedded schema using `cvc5`.
    pub async fn from_verified_sources(
        auto_src: &str,
        stage_src: &str,
    ) -> Result<Self, PolicyError> {
        let bundle = Self::from_sources(auto_src, stage_src)?;
        prove_policy_invariants(bundle.schema(), bundle.auto().policy_set()).await?;
        prove_policy_invariants(bundle.schema(), bundle.stage().policy_set()).await?;
        Ok(bundle)
    }

    /// Loads custom schema, `auto`, and `stage` policy sources with strict validation.
    pub fn from_sources_with_schema(
        schema_src: &str,
        auto_src: &str,
        stage_src: &str,
    ) -> Result<Self, PolicyError> {
        let schema = parse_schema(schema_src)?;
        let auto = ValidatedPolicySet::parse_and_validate(auto_src, &schema)?;
        let stage = ValidatedPolicySet::parse_and_validate(stage_src, &schema)?;
        let metadata = PolicyBundleMetadata {
            cedar_version: CEDAR_VERSION.to_owned(),
            policy_bundle_sha256: compute_policy_bundle_sha256(auto.source(), stage.source()),
            schema_sha256: sha256_hex(schema_src.as_bytes()),
        };
        Ok(Self {
            schema,
            auto,
            stage,
            metadata,
        })
    }

    /// Returns a new immutable bundle with `tier` replaced by an already-validated policy set
    /// and `policy_bundle_sha256` recomputed atomically.
    #[must_use]
    pub fn with_replaced_tier(&self, tier: PolicyTier, replacement: ValidatedPolicySet) -> Self {
        let (auto, stage) = match tier {
            PolicyTier::Auto => (replacement, self.stage.clone()),
            PolicyTier::Stage => (self.auto.clone(), replacement),
        };
        let metadata = PolicyBundleMetadata {
            cedar_version: self.metadata.cedar_version.clone(),
            policy_bundle_sha256: compute_policy_bundle_sha256(auto.source(), stage.source()),
            schema_sha256: self.metadata.schema_sha256.clone(),
        };
        Self {
            schema: self.schema.clone(),
            auto,
            stage,
            metadata,
        }
    }

    /// Validates and formally proves `candidate_src` using `cvc5` against this bundle's schema,
    /// returning a new immutable bundle if every invariant holds.
    pub async fn with_verified_tier_reload(
        &self,
        tier: PolicyTier,
        candidate_src: &str,
    ) -> Result<Self, PolicyError> {
        let validated = ValidatedPolicySet::parse_and_validate(candidate_src, &self.schema)?;
        prove_policy_invariants(&self.schema, validated.policy_set()).await?;
        Ok(self.with_replaced_tier(tier, validated))
    }

    /// Returns the Cedar [`Schema`].
    #[must_use]
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    /// Returns the validated automatic-execution tier.
    #[must_use]
    pub fn auto(&self) -> &ValidatedPolicySet {
        &self.auto
    }

    /// Returns the validated staged-approval tier.
    #[must_use]
    pub fn stage(&self) -> &ValidatedPolicySet {
        &self.stage
    }

    /// Returns the validated policy set for `tier`.
    #[must_use]
    pub fn tier(&self, tier: PolicyTier) -> &ValidatedPolicySet {
        match tier {
            PolicyTier::Auto => &self.auto,
            PolicyTier::Stage => &self.stage,
        }
    }

    /// Returns the bundle's version and SHA-256 metadata.
    #[must_use]
    pub fn metadata(&self) -> &PolicyBundleMetadata {
        &self.metadata
    }

    /// Returns the length-prefixed SHA-256 covering both `auto` and `stage`.
    #[must_use]
    pub fn policy_bundle_sha256(&self) -> &str {
        &self.metadata.policy_bundle_sha256
    }

    /// Returns the SHA-256 of the schema source.
    #[must_use]
    pub fn schema_sha256(&self) -> &str {
        &self.metadata.schema_sha256
    }

    /// Constructs a schema-validated Cedar [`Request`] and [`Entities`] store from
    /// `principal` and `preflight`.
    pub fn build_request_and_entities(
        &self,
        principal: &AdsAgentPrincipal,
        preflight: &AdsPreflight,
    ) -> Result<(Request, Entities), PolicyError> {
        build_cedar_request_and_entities(&self.schema, principal, preflight)
    }

    /// Evaluates `(principal, preflight)` against `auto` then `stage` fail-closed.
    pub fn evaluate(
        &self,
        principal: &AdsAgentPrincipal,
        preflight: &AdsPreflight,
    ) -> Result<GuardOutcome, PolicyError> {
        let (request, entities) = self.build_request_and_entities(principal, preflight)?;
        Ok(self.evaluate_request(&request, &entities))
    }

    /// Evaluates a pre-built Cedar `(request, entities)` through the two-tier evaluator.
    #[must_use]
    pub fn evaluate_request(&self, request: &Request, entities: &Entities) -> GuardOutcome {
        let authorizer = Authorizer::new();
        evaluate_two_tier(&authorizer, &self.auto, &self.stage, request, entities)
    }
}

/// Evaluates `request` against `auto` then `stage` fail-closed.
///
/// Critical invariants enforced here:
/// - Any evaluation error in `diagnostics().errors()` in EITHER tier is an immediate
///   [`GuardOutcome::HardDeny`] (Cedar skips an erroring `forbid`, so errors must override
///   `Decision::Allow`).
/// - All policy IDs returned in [`GuardOutcome`] are mapped to `@id` annotations (never raw
///   `policy0` identifiers) and sorted deterministically.
/// - An explicit `forbid` in `auto` returns `HardDeny` immediately and never escalates to
///   `stage`.
#[must_use]
pub fn evaluate_two_tier(
    authorizer: &Authorizer,
    auto: &ValidatedPolicySet,
    stage: &ValidatedPolicySet,
    request: &Request,
    entities: &Entities,
) -> GuardOutcome {
    let auto_resp = authorizer.is_authorized(request, auto.policy_set(), entities);
    let auto_errors = collect_error_ids(&auto_resp, auto);
    if !auto_errors.is_empty() {
        return GuardOutcome::HardDeny {
            reason_ids: auto_errors,
        };
    }

    let auto_reasons = collect_reason_ids(&auto_resp, auto);
    if auto_resp.decision() == Decision::Allow {
        return GuardOutcome::AutoAllow {
            matched_ids: auto_reasons,
        };
    }
    if !auto_reasons.is_empty() {
        return GuardOutcome::HardDeny {
            reason_ids: auto_reasons,
        };
    }

    let stage_resp = authorizer.is_authorized(request, stage.policy_set(), entities);
    let stage_errors = collect_error_ids(&stage_resp, stage);
    if !stage_errors.is_empty() {
        return GuardOutcome::HardDeny {
            reason_ids: stage_errors,
        };
    }

    let stage_reasons = collect_reason_ids(&stage_resp, stage);
    if stage_resp.decision() == Decision::Allow {
        GuardOutcome::StageRequired {
            matched_ids: stage_reasons,
        }
    } else {
        GuardOutcome::HardDeny {
            reason_ids: stage_reasons,
        }
    }
}

/// Evaluates a single validated Cedar policy tier fail-closed (useful for direct tier tests).
///
/// Returns `Ok(matched_annotation_ids)` iff `decision == Allow` AND `diagnostics().errors()`
/// is empty; otherwise returns `Err(reason_or_error_ids)`.
pub fn evaluate_single_tier(
    authorizer: &Authorizer,
    tier: &ValidatedPolicySet,
    request: &Request,
    entities: &Entities,
) -> Result<Vec<String>, Vec<String>> {
    let resp = authorizer.is_authorized(request, tier.policy_set(), entities);
    let errors = collect_error_ids(&resp, tier);
    if !errors.is_empty() {
        return Err(errors);
    }
    let reasons = collect_reason_ids(&resp, tier);
    if resp.decision() == Decision::Allow {
        Ok(reasons)
    } else {
        Err(reasons)
    }
}

/// Builds a schema-validated Cedar [`Request`] and [`Entities`] store (including the schema's
/// `Action` hierarchy) for any [`AdsPreflight`].
pub fn build_cedar_request_and_entities(
    schema: &Schema,
    principal: &AdsAgentPrincipal,
    preflight: &AdsPreflight,
) -> Result<(Request, Entities), PolicyError> {
    require_non_empty(&principal.principal_id, "principal.principal_id")?;
    require_non_empty(&principal.agent_group, "principal.agent_group")?;
    require_non_empty(&principal.pinned_profile_id, "principal.pinned_profile_id")?;
    require_non_empty(&principal.sealed_handle_id, "principal.sealed_handle_id")?;
    require_non_empty(preflight.header_profile_id(), "preflight.header_profile_id")?;

    let group_type = EntityTypeName::from_str(ENTITY_TYPE_AGENT_GROUP)
        .map_err(|err| PolicyError::RequestBuild(format!("invalid AgentGroup type: {err}")))?;
    let agent_type = EntityTypeName::from_str(ENTITY_TYPE_AGENT)
        .map_err(|err| PolicyError::RequestBuild(format!("invalid Agent type: {err}")))?;

    let group_uid =
        EntityUid::from_type_name_and_id(group_type, EntityId::new(&principal.agent_group));
    let agent_uid =
        EntityUid::from_type_name_and_id(agent_type, EntityId::new(&principal.principal_id));

    let group_entity = Entity::with_uid(group_uid.clone());
    let agent_attrs = HashMap::from([
        (
            "pinned_profile_id".to_owned(),
            RestrictedExpression::new_string(principal.pinned_profile_id.clone()),
        ),
        (
            "sealed_handle_id".to_owned(),
            RestrictedExpression::new_string(principal.sealed_handle_id.clone()),
        ),
    ]);
    let agent_entity = Entity::new(agent_uid.clone(), agent_attrs, HashSet::from([group_uid]))
        .map_err(|err| PolicyError::RequestBuild(format!("failed to build Agent entity: {err}")))?;

    let (action_uid, resource_uid, resource_entity, ctx_json) = match preflight {
        AdsPreflight::Budget(p) => {
            require_non_empty(&p.campaign_id, "budget_preflight.campaign_id")?;
            require_non_empty(
                &p.campaign_profile_id,
                "budget_preflight.campaign_profile_id",
            )?;
            let action_uid = EntityUid::from_str(ACTION_UPDATE_BUDGET)
                .map_err(|err| PolicyError::RequestBuild(format!("invalid action UID: {err}")))?;
            let campaign_type = EntityTypeName::from_str(ENTITY_TYPE_CAMPAIGN).map_err(|err| {
                PolicyError::RequestBuild(format!("invalid Campaign type: {err}"))
            })?;
            let resource_uid =
                EntityUid::from_type_name_and_id(campaign_type, EntityId::new(&p.campaign_id));
            let attrs = HashMap::from([
                (
                    "profile_id".to_owned(),
                    RestrictedExpression::new_string(p.campaign_profile_id.clone()),
                ),
                (
                    "portfolio_allowed".to_owned(),
                    RestrictedExpression::new_bool(p.portfolio_allowed),
                ),
                (
                    "min_daily_budget_cents".to_owned(),
                    RestrictedExpression::new_long(p.min_daily_budget_cents),
                ),
                (
                    "max_daily_budget_cents".to_owned(),
                    RestrictedExpression::new_long(p.max_daily_budget_cents),
                ),
            ]);
            let entity =
                Entity::new(resource_uid.clone(), attrs, HashSet::new()).map_err(|err| {
                    PolicyError::RequestBuild(format!("failed to build Campaign entity: {err}"))
                })?;
            let ctx = json!({
                "global_freeze": p.global_freeze,
                "header_profile_id": p.header_profile_id,
                "current_budget_cents": p.current_budget_cents,
                "new_budget_cents": p.new_budget_cents,
                "effective_new_budget_cents": p.effective_new_budget_cents,
                "delta_bps": p.delta_bps,
                "rolling_24h_increase_bps": p.rolling_24h_increase_bps,
                "min_asin_days_of_supply": p.min_asin_days_of_supply,
                "has_buy_box": p.has_buy_box,
            });
            (action_uid, resource_uid, entity, ctx)
        }
        AdsPreflight::Bid(p) => {
            require_non_empty(&p.target_id, "bid_preflight.target_id")?;
            require_non_empty(&p.target_profile_id, "bid_preflight.target_profile_id")?;
            require_non_empty(&p.campaign_id, "bid_preflight.campaign_id")?;
            let action_uid = EntityUid::from_str(ACTION_UPDATE_BID)
                .map_err(|err| PolicyError::RequestBuild(format!("invalid action UID: {err}")))?;
            let target_type = EntityTypeName::from_str(ENTITY_TYPE_TARGET)
                .map_err(|err| PolicyError::RequestBuild(format!("invalid Target type: {err}")))?;
            let resource_uid =
                EntityUid::from_type_name_and_id(target_type, EntityId::new(&p.target_id));
            let attrs = HashMap::from([
                (
                    "profile_id".to_owned(),
                    RestrictedExpression::new_string(p.target_profile_id.clone()),
                ),
                (
                    "campaign_id".to_owned(),
                    RestrictedExpression::new_string(p.campaign_id.clone()),
                ),
                (
                    "max_cpc_cents".to_owned(),
                    RestrictedExpression::new_long(p.max_cpc_cents),
                ),
            ]);
            let entity =
                Entity::new(resource_uid.clone(), attrs, HashSet::new()).map_err(|err| {
                    PolicyError::RequestBuild(format!("failed to build Target entity: {err}"))
                })?;
            let ctx = json!({
                "global_freeze": p.global_freeze,
                "header_profile_id": p.header_profile_id,
                "current_bid_cents": p.current_bid_cents,
                "new_bid_cents": p.new_bid_cents,
                "highest_possible_bid_cents": p.highest_possible_bid_cents,
                "abs_delta_bps": p.abs_delta_bps,
                "target_updates_24h": p.target_updates_24h,
                "lookback_14d_clicks": p.lookback_14d_clicks,
            });
            (action_uid, resource_uid, entity, ctx)
        }
        AdsPreflight::DeleteCampaign(p) => {
            require_non_empty(&p.campaign_id, "delete_preflight.campaign_id")?;
            require_non_empty(
                &p.campaign_profile_id,
                "delete_preflight.campaign_profile_id",
            )?;
            let action_uid = EntityUid::from_str(ACTION_DELETE_CAMPAIGN)
                .map_err(|err| PolicyError::RequestBuild(format!("invalid action UID: {err}")))?;
            let campaign_type = EntityTypeName::from_str(ENTITY_TYPE_CAMPAIGN).map_err(|err| {
                PolicyError::RequestBuild(format!("invalid Campaign type: {err}"))
            })?;
            let resource_uid =
                EntityUid::from_type_name_and_id(campaign_type, EntityId::new(&p.campaign_id));
            let attrs = HashMap::from([
                (
                    "profile_id".to_owned(),
                    RestrictedExpression::new_string(p.campaign_profile_id.clone()),
                ),
                (
                    "portfolio_allowed".to_owned(),
                    RestrictedExpression::new_bool(p.portfolio_allowed),
                ),
                (
                    "min_daily_budget_cents".to_owned(),
                    RestrictedExpression::new_long(p.min_daily_budget_cents),
                ),
                (
                    "max_daily_budget_cents".to_owned(),
                    RestrictedExpression::new_long(p.max_daily_budget_cents),
                ),
            ]);
            let entity =
                Entity::new(resource_uid.clone(), attrs, HashSet::new()).map_err(|err| {
                    PolicyError::RequestBuild(format!("failed to build Campaign entity: {err}"))
                })?;
            let ctx = json!({
                "global_freeze": p.global_freeze,
                "header_profile_id": p.header_profile_id,
            });
            (action_uid, resource_uid, entity, ctx)
        }
    };

    let context = Context::from_json_value(ctx_json, Some((schema, &action_uid)))
        .map_err(|err| PolicyError::RequestBuild(format!("invalid Cedar context: {err}")))?;

    // `Entities::from_entities(..., Some(schema))` validates every entity against the schema
    // and populates all `Action` entities and transitive hierarchy edges (e.g., `AdsWrite`).
    let entities =
        Entities::from_entities([group_entity, agent_entity, resource_entity], Some(schema))
            .map_err(|err| {
                PolicyError::RequestBuild(format!("invalid Cedar entity store: {err}"))
            })?;

    let request = Request::new(agent_uid, action_uid, resource_uid, context, Some(schema))
        .map_err(|err| PolicyError::RequestBuild(format!("invalid Cedar request: {err}")))?;

    Ok((request, entities))
}

/// Summary of a completed `cedar-policy-symcc` + `cvc5` invariant proof over a policy tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvariantProofReport {
    /// Number of schema [`RequestEnv`] environments verified.
    pub checked_request_envs: usize,
    /// Total number of symbolic invariant checks proved by the solver.
    pub checked_invariants: usize,
}

/// Formally proves all Amazon Ads safety invariants for `policies` using `cedar-policy-symcc`
/// backed by local `cvc5` (`CVC5` env var or `cvc5` on `PATH`).
///
/// Proves over every applicable [`RequestEnv`] in `schema`:
/// 1. Campaign deletes (`postdelete_campaign`) are never allowed.
/// 2. Frozen writes (`context.global_freeze == true`) are never allowed on any action.
/// 3. Wrong profile (`context.header_profile_id != principal.pinned_profile_id` or
///    `resource.profile_id != principal.pinned_profile_id`) is never allowed on any action.
/// 4. Low-stock or missing-buy-box budget increases (`new_budget_cents > current_budget_cents`
///    with `min_asin_days_of_supply < 14 || has_buy_box == false`) are never allowed.
///
/// Fails closed if `cvc5` is unavailable, if the schema is missing any expected action,
/// if strict validation fails, or if any invariant has a counterexample.
pub async fn prove_policy_invariants(
    schema: &Schema,
    policies: &PolicySet,
) -> Result<InvariantProofReport, PolicyError> {
    let solver = LocalSolver::cvc5()
        .map_err(|err| PolicyError::ProofFailed(format!("cvc5 solver unavailable: {err}")))?;
    prove_policy_invariants_with_solver(schema, policies, solver).await
}

/// Formally proves all Amazon Ads safety invariants using a caller-provided SymCC [`Solver`].
pub async fn prove_policy_invariants_with_solver<S: Solver>(
    schema: &Schema,
    policies: &PolicySet,
    solver: S,
) -> Result<InvariantProofReport, PolicyError> {
    let validator = Validator::new(schema.clone());
    let validation = validator.validate(policies, ValidationMode::Strict);
    if !validation.validation_passed() {
        let errors: Vec<String> = validation
            .validation_errors()
            .map(|err| format!("{}: {err}", err.policy_id()))
            .collect();
        return Err(PolicyError::Validation(errors.join("; ")));
    }

    let compiled_schema = CompiledSchema::new(schema)
        .map_err(|err| PolicyError::ProofFailed(format!("failed to compile schema: {err}")))?;
    let mut compiler = CedarSymCompiler::new(solver)
        .map_err(|err| PolicyError::ProofFailed(format!("failed to initialize SymCC: {err}")))?;

    let ref_not_frozen = PolicySet::from_str(REF_NOT_FROZEN_SRC)
        .map_err(|err| PolicyError::ProofFailed(format!("internal not-frozen ref error: {err}")))?;
    let ref_pinned = PolicySet::from_str(REF_PINNED_PROFILE_SRC).map_err(|err| {
        PolicyError::ProofFailed(format!("internal pinned-profile ref error: {err}"))
    })?;
    let ref_no_low_stock = PolicySet::from_str(REF_NO_LOW_STOCK_BUDGET_INCREASE_SRC)
        .map_err(|err| PolicyError::ProofFailed(format!("internal low-stock ref error: {err}")))?;
    let ref_budget_max = PolicySet::from_str(REF_BUDGET_INCREASE_WITHIN_MAX_SRC)
        .map_err(|err| PolicyError::ProofFailed(format!("internal budget-max ref error: {err}")))?;
    let ref_bid_highest_max = PolicySet::from_str(REF_BID_INCREASE_HIGHEST_WITHIN_MAX_CPC_SRC)
        .map_err(|err| {
            PolicyError::ProofFailed(format!("internal bid-highest-max ref error: {err}"))
        })?;

    let req_envs: Vec<RequestEnv> = schema.request_envs().collect();
    if req_envs.is_empty() {
        return Err(PolicyError::ProofFailed(
            "Cedar schema produced zero RequestEnvs; refusing vacuous proof".to_owned(),
        ));
    }

    let mut saw_budget = false;
    let mut saw_bid = false;
    let mut saw_delete = false;
    let mut checked_invariants = 0usize;

    for req_env in &req_envs {
        let compiled_candidate = CompiledPolicySet::compile(policies, req_env, &compiled_schema)
            .map_err(|err| {
                PolicyError::ProofFailed(format!(
                    "failed to compile candidate policy for {req_env:?}: {err}"
                ))
            })?;

        let action_name = req_env.action().id().escaped();
        let action_str = action_name.as_str();
        match action_str {
            "postupdate_campaign_budget" => saw_budget = true,
            "postupdate_target_bid" => saw_bid = true,
            "postdelete_campaign" => saw_delete = true,
            _ => {}
        }

        // Invariant 1: deletes are never allowed.
        if action_str == "postdelete_campaign" {
            let cex = compiler
                .check_always_denies_with_counterexample_opt(&compiled_candidate)
                .await
                .map_err(|err| {
                    PolicyError::ProofFailed(format!(
                        "cvc5 error proving deletes-never-allowed for {req_env:?}: {err}"
                    ))
                })?;
            if let Some(env) = cex {
                return Err(PolicyError::ProofFailed(format!(
                    "invariant 'deletes-never-allowed' violated for {req_env:?}: {env}"
                )));
            }
            checked_invariants += 1;
        }

        // Invariant 2: frozen writes are never allowed (every action in AdsWrite).
        let compiled_not_frozen =
            CompiledPolicySet::compile(&ref_not_frozen, req_env, &compiled_schema).map_err(
                |err| {
                    PolicyError::ProofFailed(format!(
                        "failed to compile not-frozen reference for {req_env:?}: {err}"
                    ))
                },
            )?;
        let cex = compiler
            .check_implies_with_counterexample_opt(&compiled_candidate, &compiled_not_frozen)
            .await
            .map_err(|err| {
                PolicyError::ProofFailed(format!(
                    "cvc5 error proving frozen-never-allowed for {req_env:?}: {err}"
                ))
            })?;
        if let Some(env) = cex {
            return Err(PolicyError::ProofFailed(format!(
                "invariant 'frozen-never-allowed' violated for {req_env:?}: {env}"
            )));
        }
        checked_invariants += 1;

        // Invariant 3: wrong header or resource profile is never allowed (every action in AdsWrite).
        let compiled_pinned = CompiledPolicySet::compile(&ref_pinned, req_env, &compiled_schema)
            .map_err(|err| {
                PolicyError::ProofFailed(format!(
                    "failed to compile pinned-profile reference for {req_env:?}: {err}"
                ))
            })?;
        let cex = compiler
            .check_implies_with_counterexample_opt(&compiled_candidate, &compiled_pinned)
            .await
            .map_err(|err| {
                PolicyError::ProofFailed(format!(
                    "cvc5 error proving wrong-profile-never-allowed for {req_env:?}: {err}"
                ))
            })?;
        if let Some(env) = cex {
            return Err(PolicyError::ProofFailed(format!(
                "invariant 'wrong-profile-never-allowed' violated for {req_env:?}: {env}"
            )));
        }
        checked_invariants += 1;

        // Invariant 4: budget increases under low stock (<14 days) or lost buy box are never allowed.
        // Invariant 5: budget increases whose effective (rule-scaled) budget exceeds max_daily_budget_cents are never allowed.
        if action_str == "postupdate_campaign_budget" {
            let compiled_low_stock =
                CompiledPolicySet::compile(&ref_no_low_stock, req_env, &compiled_schema).map_err(
                    |err| {
                        PolicyError::ProofFailed(format!(
                            "failed to compile low-stock reference for {req_env:?}: {err}"
                        ))
                    },
                )?;
            let cex = compiler
                .check_implies_with_counterexample_opt(&compiled_candidate, &compiled_low_stock)
                .await
                .map_err(|err| {
                    PolicyError::ProofFailed(format!(
                        "cvc5 error proving low-stock-increase-never-allowed for {req_env:?}: {err}"
                    ))
                })?;
            if let Some(env) = cex {
                return Err(PolicyError::ProofFailed(format!(
                    "invariant 'low-stock-increase-never-allowed' violated for {req_env:?}: {env}"
                )));
            }
            checked_invariants += 1;

            let compiled_budget_max =
                CompiledPolicySet::compile(&ref_budget_max, req_env, &compiled_schema).map_err(
                    |err| {
                        PolicyError::ProofFailed(format!(
                            "failed to compile budget-max reference for {req_env:?}: {err}"
                        ))
                    },
                )?;
            let cex = compiler
                .check_implies_with_counterexample_opt(&compiled_candidate, &compiled_budget_max)
                .await
                .map_err(|err| {
                    PolicyError::ProofFailed(format!(
                        "cvc5 error proving budget-increase-within-max for {req_env:?}: {err}"
                    ))
                })?;
            if let Some(env) = cex {
                return Err(PolicyError::ProofFailed(format!(
                    "invariant 'budget-increase-within-max' violated for {req_env:?}: {env}"
                )));
            }
            checked_invariants += 1;
        }

        // Invariant 6: bid increases whose highest possible bid exceeds max_cpc_cents are never allowed.
        if action_str == "postupdate_target_bid" {
            let compiled_bid_max =
                CompiledPolicySet::compile(&ref_bid_highest_max, req_env, &compiled_schema)
                    .map_err(|err| {
                        PolicyError::ProofFailed(format!(
                            "failed to compile bid-highest-max reference for {req_env:?}: {err}"
                        ))
                    })?;
            let cex = compiler
                .check_implies_with_counterexample_opt(&compiled_candidate, &compiled_bid_max)
                .await
                .map_err(|err| {
                    PolicyError::ProofFailed(format!(
                        "cvc5 error proving bid-increase-highest-within-max-cpc for {req_env:?}: {err}"
                    ))
                })?;
            if let Some(env) = cex {
                return Err(PolicyError::ProofFailed(format!(
                    "invariant 'bid-increase-highest-within-max-cpc' violated for {req_env:?}: {env}"
                )));
            }
            checked_invariants += 1;
        }
    }

    if !(saw_budget && saw_bid && saw_delete) {
        return Err(PolicyError::ProofFailed(format!(
            "schema missing required Amazon Ads actions (budget={saw_budget}, bid={saw_bid}, delete={saw_delete})"
        )));
    }

    Ok(InvariantProofReport {
        checked_request_envs: req_envs.len(),
        checked_invariants,
    })
}

/// [`PolicyTierVerifier`] implementation backed by `cedar-policy-symcc` and local `cvc5`.
///
/// Parses candidate policy sources, enforces unique `@id` annotations, validates strictly
/// against the embedded schema, and runs every required `cvc5` invariant proof. Fails closed
/// if `cvc5` is unavailable or any proof fails.
#[derive(Clone, Debug, Default)]
pub struct Cvc5PolicyTierVerifier;

impl Cvc5PolicyTierVerifier {
    /// Creates a new `cvc5`-backed policy tier verifier.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl PolicyTierVerifier for Cvc5PolicyTierVerifier {
    async fn verify_candidate_policy(
        &self,
        _tier: PolicyTier,
        candidate_src: &str,
    ) -> Result<String, PolicyError> {
        let schema = load_embedded_schema()?;
        let validated = ValidatedPolicySet::parse_and_validate(candidate_src, &schema)?;
        prove_policy_invariants(&schema, validated.policy_set()).await?;
        Ok(validated.source_sha256().to_owned())
    }
}

fn collect_reason_ids(resp: &Response, tier: &ValidatedPolicySet) -> Vec<String> {
    let mut ids: Vec<String> = resp
        .diagnostics()
        .reason()
        .map(|pid| {
            tier.resolve_policy_id(pid)
                .map(str::to_owned)
                .unwrap_or_else(|| pid.to_string())
        })
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

fn collect_error_ids(resp: &Response, tier: &ValidatedPolicySet) -> Vec<String> {
    let mut ids: Vec<String> = resp
        .diagnostics()
        .errors()
        .map(|err| match err {
            AuthorizationError::PolicyEvaluationError(eval_err) => {
                let pid = eval_err.policy_id();
                let label = tier.resolve_policy_id(pid).unwrap_or_else(|| pid.as_ref());
                format!("cedar-eval-error:{label}")
            }
        })
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

fn require_non_empty(value: &str, field: &str) -> Result<(), PolicyError> {
    if value.trim().is_empty() {
        return Err(PolicyError::RequestBuild(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}
