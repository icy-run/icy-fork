# Configuration Reference (`icy.toml`)

`icy-local` loads a single TOML policy and gateway file (`icy.toml`, schema `version = 1`), compiles `[[rules]]` and `[[temporal_rules]]` into Cedar v4.16.0 policies and read-only parameterized SQLite queries, and verifies safety-floor containment at startup using `cedar-policy-symcc` (`cvc5`). Any unknown field is rejected fail-closed (`#[serde(deny_unknown_fields)]`).

Generate a starter configuration with `icy init --agent claude-code`, or inspect [`examples/icy.toml`](../examples/icy.toml) and the five starter packs under [`packs/`](../packs/).

---

## 1. Top-Level Structure

```toml
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"          # "ask" or "deny" (never "allow")
approval_timeout_secs = 120      # unanswered asks fail closed to deny
fatigue_cap_15m = 10             # auto-pause session if asks flood in 15 min
rule_of_two_mode = "stage"       # "stage", "live", or "deny"
on_ask_timeout = "deny"          # "deny" or "stage"
on_no_approver = "deny"          # "deny", "stage", or "wait"
# extra_cedar_dir = "./policies" # optional additional Cedar policies
```

- `default_verdict` must be fail-closed (`"ask"` or `"deny"`).
- `extra_cedar_dir` (optional) loads additional `.cedar` policies from disk; they are checked alongside compiled rules by `cedar-policy-symcc` at startup so no custom `permit` can weaken the configured safety floor (`π_0`).

---

## 2. Agents (`[agents.<id>]`)

Each agent authenticates with its own bearer token (stored only as a lowercase SHA-256 hex digest).

```toml
[agents.claude-code]
token_sha256 = "<sha256-hex-from-icy-init>"
user_id = "owner"
# team = "inbox"                 # agents in the same team share taint labels
# parent = "release-lead"        # child can never exceed parent's rules
# trusted_harness = false        # true ONLY for a verified outer runner rotating X-Icy-Task
# watch_only = false             # when true, only read_tools execute; others are held
# read_tools = ["mail__list_new"]
```

---

## 3. Upstreams (`[upstreams.<name>]`)

Tools are namespaced as `<upstream>__<tool>`. Upstreams may use `transport = "stdio"` (confined by `icy-sandbox`) or `transport = "http"`.

```toml
[upstreams.files]
transport = "stdio"
command = "mcp-server-filesystem"
args = ["/home/you/project"]
allowed_roots = ["/home/you/project"]
mutating_tools = ["write_file", "delete_file"]
# env_allow = ["EXAMPLE_API_KEY"]

[upstreams.mail]
transport = "http"
url = "http://127.0.0.1:9103/mcp"
# answers = "untrusted"          # default; set "trusted" only for first-party data
private_tools = ["read_email", "search_emails"]
egress_tools = ["send"]
ask_after_outside_text = ["send"]

[upstreams.mail.declared_text_fields]
"send.body" = ["message"]
```

---

## 4. Rules (`[[rules]]`) and Temporal Rules (`[[temporal_rules]]`)

Rules compile to Cedar v4.16.0 policies (`forbid` always overrides `permit`; `ask` escalates `allow`).

```toml
[[rules]]
agent = "*"
tools = ["files__read_file", "files__list_directory"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["mail__send"]
verdict = "ask"
# dry_run = false                # set true to log would_ask/would_deny without blocking

[[rules]]
agent = "*"
tools = ["git__push_force", "files__delete_file"]
verdict = "deny"
```

### Temporal Rules (`[[temporal_rules]]`)

Sliding-window frequency limits lower at load time to strictly read-only parameterized SQLite queries over `events`:

```toml
[[temporal_rules]]
name = "outbound_mail_burst"
agent = "*"
tools = ["mail__send"]
window_secs = 300
threshold = 10
verdict = "ask"
# watch_verdicts = ["allow", "ask"]  # denied calls are excluded unless "deny" is listed
```

---

## 5. Spend Caps & Loop Brake

```toml
[spend_caps]
currency = "USD"
per_session_max = "50.00"
per_agent_daily_max = "150.00"
per_user_daily_max = "250.00"
new_payee_requires_ask = true

[loop_brake]
max_calls_per_tool = 30
max_calls_per_agent = 120
window_secs = 60
max_refused_per_agent = 20
freeze_after_refused = 100
refused_window_secs = 600
max_response_bytes = 8388608
```

---

## 6. Sealed Handles, Redaction & Signed Receipts

```toml
[sealed_handles]
enabled = true
redact_fields = ["mail__send.body", "files__write_file.content"]

[receipts]
# Optional outside copy of signed receipt heads; see docs/receipts.md
enabled = false
```

---

## 7. Approval Channels

Configure one or more outbound channels to answer `Ask` verdicts (without an active approver, `Ask` fails closed according to `[gateway].on_no_approver`):

- **Telegram** (`[telegram]`): `token_env`, `chat_id`, `approver_ids` (see [`README.md`](../README.md)).
- **Discord** (`[discord]`): see [`docs/discord-approvals.md`](./discord-approvals.md).
- **Slack** (`[slack]`): see [`docs/slack-approvals.md`](./slack-approvals.md).
- **Cloud Relay** (`[cloud]`): `enabled = true`, `relay_url = "wss://app.icy.run/v1/relay"`, optional `max_offline_secs` and `held_actions` (see [`docs/held-actions.md`](./held-actions.md)).

---

## 8. Optional Semantic Decider (`[decider]`)

Off by default (`mode = "off"`). A local loopback fast-tier classifier scores every call, and uncertain calls can escalate to a second-tier HTTP judge. Requires `[sealed_handles] enabled = true` so detected secrets are replaced before leaving the host.

```toml
[decider]
mode = "shadow"                  # "off", "shadow", or "enforce"
fast_url = "http://127.0.0.1:8000"
fast_model = "icy/fast-risk-v1"
# fast_key_file = "/absolute/path/to/fast-key"
base_url = "https://api.example.com"
api_key_file = "/absolute/path/to/judge-key"
```

---

## 9. Optional Amazon Ads Guard (`[amazon_ads]`)

Off by default. See [`docs/amazon-ads.md`](./amazon-ads.md) for the complete Amazon Ads budget/bid guard, two-tier Cedar policy files, FIDO2/TOTP approvals, and outside-change watch configuration.
