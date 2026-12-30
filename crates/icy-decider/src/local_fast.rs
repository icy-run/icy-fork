//! Local fast-tier decision model served on loopback, paired with a second-tier [`ModelProvider`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use icy_types::{
    FastScore, FastScoreRequest, JudgeRequest, JudgeVerdict, ModelProvider, ProviderError,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::{Host, Url};

use crate::DeciderError;
use crate::provider::{RedactedApiKey, map_reqwest_error, read_capped_body};
use crate::struq::validate_family_probs;

/// The one question asked about every piece of text. Training data must use this exact file.
pub const FAST_RISK_QUESTION_JSON: &str = include_str!("fast_risk_question.json");

/// Time allowed for all pieces of one call together. Long calls take seconds without a GPU.
pub const DEFAULT_LOCAL_FAST_TIMEOUT: Duration = Duration::from_secs(10);

/// Risk family holding `1 - P(none)`, so risk split between two types is not missed.
pub const ANY_RISK_FAMILY: &str = "any_risk";

const QUESTION_ID: &str = "risk";
const HARMLESS: &str = "none";
const BATCH_PATH: &str = "/v1/systemone/batch";
/// Maximum number of states accepted in one batch scoring request.
const MAX_STATES_PER_REQUEST: usize = 64;
/// Tokens read per piece; ceiling for the local fast-tier server.
const MAX_TOKENS: u32 = 8_192;
/// Local fast-tier server rounds each probability to four decimals.
const SUM_TOLERANCE: f64 = 0.01;

static QUESTIONS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(FAST_RISK_QUESTION_JSON).expect("valid fast_risk_question.json")
});

/// Where the local fast-tier scoring server runs and which checkpoint answers.
#[derive(Clone, Debug)]
pub struct LocalFastConfig {
    /// Address of the local fast-tier server: plain `http` on `127.0.0.1` or `[::1]` only.
    pub base_url: Url,
    /// Checkpoint or model name expected by the local fast-tier server.
    pub model: String,
    /// Optional bearer API key for the local fast-tier server (`ICY_FAST_API_KEY`).
    pub api_key: Option<RedactedApiKey>,
    /// Time allowed for all pieces of one call together.
    pub timeout: Duration,
}

impl LocalFastConfig {
    fn validate(&self) -> Result<(), DeciderError> {
        let loopback = match self.base_url.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if self.base_url.scheme() != "http" || !loopback {
            return Err(DeciderError::InvalidConfig(
                "Local fast provider must run on this machine: use http://127.0.0.1:<port>"
                    .to_owned(),
            ));
        }
        if self.model.trim().is_empty() {
            return Err(DeciderError::InvalidConfig(
                "Local fast model must not be empty".to_owned(),
            ));
        }
        if self.timeout.is_zero() {
            return Err(DeciderError::InvalidConfig(
                "Local fast timeout must be > 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Fast scores from a local loopback scoring server, second opinions from `judge`.
pub struct LocalFastProvider {
    config: LocalFastConfig,
    url: Url,
    client: Client,
    judge: Arc<dyn ModelProvider>,
}

impl fmt::Debug for LocalFastProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalFastProvider")
            .field("config", &self.config)
            .field("judge", &self.judge.provider_name())
            .finish()
    }
}

#[derive(Serialize)]
struct BatchRequest<'a> {
    model: &'a str,
    max_len: u32,
    states: Vec<&'a str>,
    questions: &'a Value,
}

// Local fast-tier batch scoring reply. Any field not listed here fails closed, as at every other boundary.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct BatchReply {
    results: Vec<LocalFastResult>,
    #[serde(default)]
    total_usage: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct LocalFastResult {
    #[serde(default)]
    model: Option<String>,
    answers: BTreeMap<String, ChoiceAnswer>,
    usage: Usage,
    routing: Routing,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct ChoiceAnswer {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    choice: Option<String>,
    probabilities: BTreeMap<String, f64>,
    #[serde(default)]
    confidence: Option<f64>,
    #[serde(default)]
    answer_confidence: Option<f64>,
    #[serde(default)]
    action: Option<Value>,
    #[serde(default)]
    x_fast_confidence: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Usage {
    truncated: bool,
    #[serde(default)]
    truncated_questions: Vec<Value>,
    #[serde(default)]
    input_tokens: Option<u64>,
    #[serde(default)]
    output_tokens: Option<u64>,
    #[serde(default)]
    state_tokens: Option<u64>,
    #[serde(default)]
    state_tokens_dropped: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Routing {
    model: String,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    detection: Option<Value>,
    #[serde(default)]
    workflow: Option<Value>,
}

impl LocalFastProvider {
    /// Connects to the local fast-tier server described by `config`, with `judge` as the second tier.
    pub fn new(
        config: LocalFastConfig,
        judge: Arc<dyn ModelProvider>,
    ) -> Result<Self, DeciderError> {
        config.validate()?;
        let url = config.base_url.join(BATCH_PATH)?;
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            config,
            url,
            client,
            judge,
        })
    }

    async fn post(
        &self,
        inputs: &[FastScoreRequest],
    ) -> Result<Vec<LocalFastResult>, ProviderError> {
        let body = BatchRequest {
            model: &self.config.model,
            max_len: MAX_TOKENS,
            states: inputs.iter().map(|r| r.structured_input.as_str()).collect(),
            questions: &QUESTIONS,
        };
        let mut request = self.client.post(self.url.clone()).json(&body);
        if let Some(key) = &self.config.api_key {
            request = request.bearer_auth(key.expose_for_header());
        }
        let timeout = self.config.timeout;
        let response = request
            .send()
            .await
            .map_err(|err| map_reqwest_error(&err, timeout))?;
        let status = response.status();
        let text = read_capped_body(response, timeout).await?;
        if !status.is_success() {
            return Err(ProviderError::HttpStatus {
                status: status.as_u16(),
                message: text.chars().take(200).collect(),
            });
        }
        let reply: BatchReply = serde_json::from_str(&text).map_err(|err| {
            ProviderError::InvalidSchemaResponse(format!("unexpected local-fast reply: {err}"))
        })?;
        if reply.results.len() != inputs.len() {
            return Err(ProviderError::InvalidSchemaResponse(format!(
                "local-fast returned {} results for {} inputs",
                reply.results.len(),
                inputs.len()
            )));
        }
        Ok(reply.results)
    }

    fn family_probs(
        &self,
        result: LocalFastResult,
    ) -> Result<BTreeMap<String, f64>, ProviderError> {
        let invalid = |msg: String| Err(ProviderError::InvalidSchemaResponse(msg));
        // An unknown name could cause the local server to pick a different checkpoint itself.
        if result.routing.model != self.config.model {
            return invalid(format!(
                "local-fast answered with checkpoint '{}' instead of '{}'",
                result.routing.model, self.config.model
            ));
        }
        if result.usage.truncated || !result.usage.truncated_questions.is_empty() {
            return invalid("local-fast cut the text it was asked to score".to_owned());
        }
        let Some(answer) = result.answers.get(QUESTION_ID) else {
            return invalid("local-fast left the risk question unanswered".to_owned());
        };
        let mut probs = answer.probabilities.clone();
        validate_family_probs(&probs)?;
        let options = QUESTIONS[QUESTION_ID]["criteria"]
            .as_object()
            .expect("the question has options");
        if probs.len() != options.len() || !options.keys().all(|k| probs.contains_key(k)) {
            return invalid("local-fast answer doesn't match the question's options".to_owned());
        }
        let sum: f64 = probs.values().sum();
        if (sum - 1.0).abs() > SUM_TOLERANCE {
            return invalid(format!("local-fast probabilities add up to {sum}"));
        }
        let harmless = probs.remove(HARMLESS).unwrap_or(0.0);
        probs.insert(ANY_RISK_FAMILY.to_owned(), 1.0 - harmless);
        Ok(probs)
    }
}

#[async_trait]
impl ModelProvider for LocalFastProvider {
    fn provider_name(&self) -> &'static str {
        "local-fast"
    }

    async fn score_fast(&self, req: &FastScoreRequest) -> Result<FastScore, ProviderError> {
        self.score_fast_batch(std::slice::from_ref(req))
            .await?
            .pop()
            .ok_or_else(|| ProviderError::InvalidSchemaResponse("no local-fast score".to_owned()))
    }

    async fn score_fast_batch(
        &self,
        reqs: &[FastScoreRequest],
    ) -> Result<Vec<FastScore>, ProviderError> {
        let started = Instant::now();
        let timeout = self.config.timeout;
        let all = async {
            let mut scores = Vec::with_capacity(reqs.len());
            for part in reqs.chunks(MAX_STATES_PER_REQUEST) {
                for result in self.post(part).await? {
                    scores.push(FastScore {
                        family_probs: self.family_probs(result)?,
                        model_id: format!("local-fast/{}", self.config.model),
                        latency_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
            Ok(scores)
        };
        tokio::time::timeout(timeout, all)
            .await
            .map_err(|_| ProviderError::Timeout {
                timeout_ms: timeout.as_millis() as u64,
            })?
    }

    async fn judge_second(&self, req: &JudgeRequest) -> Result<JudgeVerdict, ProviderError> {
        self.judge.judge_second(req).await
    }
}
