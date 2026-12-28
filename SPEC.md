# icy — I check, you run.

A small, local-first gateway between your always-on agents and their tools, written in Rust.
The agent connects to one MCP endpoint on your own machine. You decide what it may do, how
much it may use, and you can freeze it from your phone.

**I**ntercept, **C**onfirm, **Y**ield: icy stops a tool call, asks you, and lets it through only
if you say yes.

Single static binary. No server to host, nothing exposed to the internet. MIT OR Apache-2.0.

---

## 1. Goals and non-goals

**Goals**
- One local endpoint for an agent, many upstream MCP servers behind it, **local (stdio) and remote (HTTP)**.
- Per-agent keys, per-tool rules (`allow` / `ask` / `deny`), action budgets (`[loop_brake]`) and spend caps (`[spend_caps]`).
- A kill switch that takes effect on the very next call and can stop upstream processes outright.
- Approvals delivered to the chat app you already use, through small outbound-only adapters.
- An audit log you can read from the terminal and, in short form, from chat.
- Small and readable: target under ~2,000 lines through v0.3, few dependencies.
- Windows, macOS and Linux from v0.1.
- **Usable by non-developers.** Anyone who lets an AI agent do real work should be able to set icy up: a one-click installer, a guided first run, and rules chosen in plain words instead of a TOML file.

**Non-goals (say these plainly in the README)**
- **icy is not a sandbox.** It governs MCP tool calls that go *through it*. An agent's built-in
  tools (for example Claude Code's own shell tool) are separate; icy 0.2.1 ships a hook (`icy hook`)
  for those, but icy cannot stop an agent that never calls it.
- Real dollar tracking of model spend. MCP calls don't report cost. Action budgets (`[loop_brake]`)
  count calls and refused loops; `[spend_caps]` limits money amounts that tools report, not
  model-API tokens. Model-API spend would be a separate proxy project.
- Making an agent immune to prompt injection in tool results. icy logs and can flag, not guarantee.
- Multi-user or hosted use. One owner, one machine.

---

## 2. Architecture

```
agent ──Bearer agent-key──▶ http://127.0.0.1:PORT/mcp ──▶ [ icy up ]
                                                            │ 1. check Host header + agent key
                                                            │ 2. frozen? ──yes──▶ error
                                                            │ 3. canonicalise + confine (paths, URLs, shell, pins)
                                                            │ 4. policy: rules + budgets + spend caps (+ decider)
                                                            │ 5. ask ─▶ adapter / relay ─▶ await decision
                                                            │ 6. call upstream (child process or HTTP)
                                                            │ 7. write audit row
                                                            ▼
                                                    SQLite file (default ./icy.db, or --db PATH)

phone ◀── chat message (buttons) ◀── adapter (outbound connection only) ──▶ decisions back to gateway
you   ──▶ `icy freeze`, `icy unfreeze`, `icy log local`   (CLI talks to the gateway on loopback + admin token)
```

**One daemon.** Adapters, the freeze flag, approvals and counters live in one process, so exactly one
thing connects to Discord or polls Telegram, and a freeze is checked in one place. Agents never talk to adapters.

**Outbound only.** The daemon listens on `127.0.0.1` for agents and the CLI, and only *opens*
connections to the outside (Discord gateway, Telegram, Slack Socket Mode). No inbound port
is ever exposed to the internet.

**Agent connection.** Streamable-HTTP MCP on loopback. Built-in tools of Claude Code, Cursor and
Hermes can be checked through `icy hook` (`/v1/check`). A stdio bridge, `icy bridge`, is roadmap
and is **not in 0.2.1**.

---

## 3. Commands

| Command | Purpose |
|---|---|
| `icy init --agent <name>` | Write a starter `icy.toml` in the current folder (`--path`, default `icy.toml`) and print the agent's key **once**. The file stores only `token_sha256`. It does not create `~/.icy/`; `icy up` creates the admin password in the key directory (`~/.icy/admin.token`) on first start. |
| `icy up` | Check the rules and start the gateway on `127.0.0.1:8737` (foreground; `--config icy.toml`, `--db icy.db`). |
| `icy freeze [--scope global\|device\|agent\|session] [--target <id>] [--hard]` / `icy unfreeze ...` | Kill switch. The default scope is `global` (every agent); `--scope agent --target <name>` targets one agent; `--hard` also ends local tool servers. `unfreeze` has no `--hard`. There is no positional form, `--all` or `thaw`. |
| `icy log local [--limit <n>] [--json]` | Recent calls and decisions from the local database (default 20). There is no `-n` or `--agent` flag. |
| `icy hook` | Stdin hook shim for Claude Code, Cursor or Hermes calling `/v1/check` (`--gateway-url`, `--token` or `ICY_AGENT_TOKEN`, `--agent-id`, `--session-id`). Exits 0 on allow/approved and 2 on deny, timeout, or if icy is not running. |
| `icy doctor [--config icy.toml]` | Check setup without changing files. It prints `[PASS]`, `[WARN]`, `[FAIL]` and `[SKIP]` lines, but currently **exits 0 even when a check reports `[FAIL]`** — read its output rather than relying on the exit code. |

`icy --help` lists the rest, including `icy audit verify`, `icy pin refresh`, `icy service install`, `icy selftest`, `icy replay`, `icy staged clear`, `icy incident export` and `icy ads`.

Tool names are namespaced `upstream__tool` so two upstreams can't collide.

---

## 4. Config (`icy.toml`)

`icy init --agent claude-code` writes a starter `icy.toml` in the current folder and prints the
agent's bearer key once. The key is stored only as a `token_sha256` hash in `[agents.claude-code]`, so
save the printed key now. `icy up` reads `icy.toml` in the current folder by default (`--config PATH`
chooses another file). `~/.icy/` holds the admin password and receipts created by `icy up`, not the
config. Put `cvc5` on `PATH` before running `icy up` or `icy doctor` so the rule proof can run.

This is the starter template `icy init` writes (`icy init` also appends an active
`[agents.<name>]` section with the new key's `token_sha256`):

```toml
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 120
fatigue_cap_15m = 10
# on_no_approver = "deny" # "deny" (fail-closed default), "stage" (hold in outbox), or "wait" (queue while relay reconnects)

[cloud]
relay_url = "wss://app.icy.run/v1/relay"
enabled = false

# Approve from Telegram with your own bot (made with @BotFather):
# [telegram]
# token_env = "ICY_TELEGRAM_TOKEN"   # the variable's name, never the token
# chat_id = 123456789                # your user ID, or a group's (negative) ID
# approver_ids = [123456789]         # only these users can answer

# Approve from Discord with your own bot, in a private channel:
# [discord]
# token_env = "ICY_DISCORD_TOKEN"         # the variable's name, never the token
# channel_id = "123456789012345678"
# approver_ids = ["123456789012345678"]   # only these users can answer

# Approve from Slack with your own app (Socket Mode on, bot scope chat:write):
# [slack]
# bot_token_env = "ICY_SLACK_BOT_TOKEN"   # the variables' names, never the tokens
# app_token_env = "ICY_SLACK_APP_TOKEN"
# channel_id = "C0123456789"              # invite the app to this channel
# approver_ids = ["U0123456789"]          # only these users can answer

[spend_caps]
currency = "USD"
per_session_max = "100.00"
per_agent_daily_max = "250.00"
new_payee_requires_ask = true

# Example MCP upstreams (uncomment and configure before enabling):
# [upstreams.files]
# transport = "stdio"
# command = "npx"
# args = ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
# allowed_roots = ["/workspace"]
#
# [upstreams.gmail]
# transport = "http"
# url = "http://127.0.0.1:9101/mcp"
#
# icy treats what a tool server returns as untrusted. If only your own systems write it, add:
# answers = "trusted"
# List the tools that return private content:
# private_tools = ["read_email"]
# List the tools that ask once the agent has read outside text, even if a rule allows them:
# ask_after_outside_text = ["send"]
# [upstreams.gmail.declared_text_fields]   # optional free text not listed here asks first
# "send.body" = ["message"]

# Action Budgets & Loop Brakes, on by default. Going over one asks first.
# [loop_brake]
# max_calls_per_tool = 30        # one tool, one session, per window_secs
# max_calls_per_agent = 120      # all tools and sessions of one agent, per window_secs
# window_secs = 60
# max_refused_per_agent = 20     # refused calls per refused_window_secs before every call asks
# freeze_after_refused = 100     # refused calls per refused_window_secs that freeze the agent
# refused_window_secs = 600
# max_response_bytes = 8388608   # one result; larger ones are withheld
# max_export_bytes = 33554432    # results per agent, per export_window_secs
# max_export_rows = 50000
# export_window_secs = 600

# Off by default. "shadow" scores calls and logs the result; "enforce" can also raise a verdict.
# Laya scores every call on this computer. Unclear calls also go to a second judge at base_url:
# their arguments, tool descriptions and recent third-party tool output, with detected secrets
# replaced first (needs [sealed_handles] enabled = true).
# [decider]
# mode = "shadow"
# laya_url = "http://127.0.0.1:8000"
# laya_model = "<name laya-serve knows it by>"
# base_url = "https://<second judge's provider>"
# api_key_file = "/absolute/path/to/key"

# Agents that pass work to each other: give them the same team, so what one of them reads counts
# for all of them.
# [agents.reader]
# token_sha256 = "<from icy init>"
# team = "inbox"
# [agents.sender]
# token_sha256 = "<from icy init>"
# team = "inbox"

[[rules]]
agent = "*"
tools = ["files__read_file", "files__list_directory"]
verdict = "allow"

[[rules]]
agent = "inbox-agent"
tools = ["gmail__send"]
verdict = "ask"

[[rules]]
agent = "*"
tools = ["shell__exec", "files__delete_file"]
verdict = "deny"
```

- `version = 1` is required. The loader refuses older formats, including a pre-0.1
  `~/.icy/icy.toml` with top-level `listen`/`timezone`, `[costs]`, `[approvals]`,
  `[adapters.discord]`, per-agent `allowance` or `[agents.<name>.tools]`, or an upstream
  `token_env`. If the loader says "this icy.toml is for an icy from before 0.1.0", run
  `icy init --agent <name>` in another folder and write your rules there.
- Rules are `[[rules]]` entries with `agent` (`*` for every agent), `tools` (namespaced
  `upstream__tool`) and `verdict` (`allow`, `ask` or `deny`). Anything no rule settles uses
  `[gateway] default_verdict`, which starts as `ask`.
- Approval adapters are top-level `[telegram]`, `[discord]` or `[slack]` (uncomment in the
  starter); the wait is `[gateway] approval_timeout_secs`. Upstreams require
  `transport = "stdio"` with `command`/`args`, or `transport = "http"` with `url`; upstreams do
  not take `token_env`.
- Spend caps live under `[spend_caps]`; action budgets live under `[loop_brake]`.
- Secrets come from environment variables named by `*_env` fields (OS keychain support later).
  The config file holds no secrets.
- Agent keys are 256 random bits, stored as SHA-256 hashes, shown once.

---

## 5. Decisions, checks and budgets

**Status in icy 0.2.1.** This section was first written for an older root-`src/` crate. The JSON
cases in [`conformance/`](./conformance/README.md) still describe that crate and aren't run against
the current code. icy 0.2.1 is built from `bins/icy-local` and the workspace `crates/` (not the
legacy root `src/`). The pipeline below matches the shipped 0.2.1 binary; items marked **not in
0.2.1** are design notes/roadmap with no config or command in this binary.

For each `tools/call`, in this order:
1. **Auth (implemented):** whether `Host` is allowed (DNS-rebinding defense), and agent bearer
   key against `[agents.<name>].token_sha256`; unknown keys are rejected. A request body in which
   any JSON object repeats a key is refused with HTTP 400, so icy and the tool can never read
   different values from one request (`crates/icy-canon/src/mcp.rs`).
2. **Frozen (implemented):** global, device, agent or session freeze → call denied.
3. **Canonicalise and confine (implemented in `crates/icy-canon`):**
   - Tool names are normalised, and JSON-RPC framing plus tool arguments are validated against
     the pinned tool schema (`schema_argument_violation`).
   - Path values (under path-like keys, or absolute paths in arguments) are resolved (`.`/`..`/
     symlinks) and confined to the upstream's `allowed_roots`. With no `allowed_roots`, a call
     carrying a filesystem path is denied (`ring0:no_allowed_roots`); a path outside the roots is
     denied (`path_confinement_rejected`).
   - URLs are checked by the built-in URL guard (`crates/icy-canon/src/url_guard.rs`): loopback,
     unspecified, link-local, private, CGNAT, broadcast, cloud-metadata and icy's own port targets
     are refused; hostnames are resolved (SSRF/DNS-rebinding defense) and redirects re-checked.
     In 0.2.1 this policy is compiled in. The original `[checks] url_guard`, `pin_resolved_ip` and
     `[checks]` budget keys are **not in 0.2.1** (there is no `[checks]` config section).
   - Shell tools (`shell__exec` and similar) are parsed and risky or malformed commands are
     refused or asked (`shell_ast` findings).
   - Strict decimal money amounts are parsed and checked against `[spend_caps]` (see step 4).
   - **Not in 0.2.1:** per-argument conditional rules `[[agents.<name>.when]]` (`equals`, `glob`,
     `regex`, `in`, `not_in`, `domain_of`, `path_under`, `if_missing`, `kind`), the old
     credential-scan rule codes (`args.secret.*`), per-tool `outbound_tools` / per-server
     `outbound` fields, and `icy upstream review` / `icy upstream set`. Current upstream entries
     use `egress_tools`, `mutating_tools`, `private_tools`, `ask_after_outside_text`,
     `declared_text_fields`, `trusted_output_tools` and `answers` (see README).
4. **Policy (implemented in `crates/icy-pdp`):** `[[rules]]` entries (`agent`, `tools`,
   `verdict`, optional `name`/`dry_run`) compile to Cedar v4.16 policies; `[[temporal_rules]]`
   compile to sliding-window SQLite queries; taint tracking/Rule-of-Two, `[spend_caps]` and
   `[loop_brake]` also contribute. Every source gives `allow`, `ask` or `deny`, and the call gets
   the strictest (`allow < ask < deny`). Adding a source can only keep or tighten a decision,
   never loosen it. The audit row lists the reason codes of the sources that asked for `ask` or
   `deny`. A rule that says `deny` always wins.
   - **Tool-definition pinning (implemented, different from the original draft):** icy hashes each
     upstream tool's definition from `tools/list` (name, title, description, schemas, annotations;
     sorted-key JSON, SHA-256) and pins the first hash. When a later list shows a different
     definition, icy records the rug pull and **denies** calls to that tool
     (`ring0:mcp_tool_rug_pull`) until an operator runs `icy pin refresh` (or the live
     `/admin/pins/refresh` route), which re-queries upstreams and rotates the stored pins.
     **Not in 0.2.1:** `icy pins accept`, `icy pins list`, `--hash`, `--all`, the `ask` verdict
     for drift, and `tool.definition_changed`/`tool.unlisted`/`tool.definition_unknown`.
     `icy pin diff` only compares schemas offline and changes no pins.
   - **Budgets (implemented as `[loop_brake]`, on by default):** defaults
     `max_calls_per_tool = 30` per session and `max_calls_per_agent = 120` per
     `window_secs = 60`; `verdict = "ask"` (may be `"deny"`). Non-refused calls count; refused
     calls and unapproved/timed-out asks are refunded. Refusals are counted separately:
     `max_refused_per_agent = 20` per `refused_window_secs = 600` makes every call ask, and
     `freeze_after_refused = 100` freezes the agent. `max_response_bytes`, `max_export_bytes`,
     `max_export_rows` and `export_window_secs` cap results. Loop-brake counters live in memory;
     a gateway restart clears them (an agent freeze is persisted separately by the freeze latch).
     **Not in 0.2.1:** `[checks] rate_per_minute`, `loop_guard`,
     `loop_repeats`, `loop_window_seconds`, `repeat_after_deny`, `repeat_after_deny_seconds`
     and `budget.*` reason codes.
   - **Spend caps (implemented as `[spend_caps]`):** exact base-10 decimal strings in one
     ISO-4217 `currency`: `per_session_max`, `per_agent_daily_max`, optional
     `per_user_daily_max`, `new_payee_requires_ask` (default `true`). A call reporting a monetary
     amount over a cap is denied; an unseen payee asks when `new_payee_requires_ask = true`; a
     monetary call with no `[spend_caps]` asks (`no_spend_policy`).
   - **Not in 0.2.1:** per-agent `allowance = { calls_per_day, cost_per_day }`, `[costs]`
     per-tool prices, local-midnight rollover, the "allowance used up" error and auto-freeze on
     an allowance. The current equivalents are `[loop_brake]` (call counts, refusal freeze) and
     `[spend_caps]` (money caps); neither is a per-day call quota.
5. **Optional decider (implemented; see below):** with `[decider]` on, the call is scored after
   policy. The score can only keep `ask` or raise a verdict; it never turns one into `allow`.
6. **Approval (implemented; see §6):** when the verdict is `ask`, icy asks the configured channel.
   With no approver linked, the default `on_no_approver = "deny"` fails closed immediately
   (`ICY_NO_APPROVER_LINKED` / audit reason `missing_cloud_verifying_key`), without waiting for
   the timeout.
7. **Call upstream (implemented):** the result is returned to the agent unchanged, within the
   `[loop_brake]` result-size limits.
8. **Audit (implemented):** one append-only row per call with agent, tool, argument hash,
   `ring0_verdict`, `pdp_verdict`, optional `jev_probs` and `second_judge_verdict`,
   `final_verdict`, `decision_status`, taint state, latency, approver and timestamps. Read it
   with `icy log local [--limit N] [--json]`.
   **Receipts (implemented):** each entry gets a receipt in the same transaction, signed with the
   device key and holding the previous receipt's hash. A freeze and a signed answer get one just
   after they take effect. `icy audit verify` checks signatures, links and entries; `icy audit
   copy` copies the log, and the newest receipt is also noted in `~/.icy/receipts`. With
   `[receipts]`, the newest receipt's number and hash are copied to a private GitHub repository.
   See `docs/receipts.md`. **Limit:** this detects, it does not prevent.
   **Not in 0.2.1:** the original `rules_hash`, `evaluator` (`rules`/`rules+checks`/`+owner`),
   `kind = failure`/`kind = drift` rows and separate failure/drift records are not the current
   audit shape; use the fields above.

**Argument handling:** by default the log stores hashes and redacted, truncated previews, not
full payloads (they may contain secrets). `[sealed_handles]` can seal detected secrets into
`{{ICY_REF:...}}` handles and `[canary_tokens]` adds egress tripwires. The result itself is
returned to the agent unchanged; holding or rewriting results is not implemented.

**Fail closed:** if the gateway is down, agents can't reach their tools. If a decision channel is
down, an unanswered `ask` times out as **deny**; with no approver linked and default settings it
is denied immediately.

---

### Decision models (the decider, optional)

**Status in icy 0.2.1:** implemented in `crates/icy-decider` and wired in `bins/icy-local/src/decider.rs`,
off by default. The original SPEC interface and config keys from earlier drafts did not ship; the
current shape is what `icy init` comments and `crates/icy-config` accept.

Rules are exact: a glob matches or it does not. For actions the globs cannot judge ("send this
email" can be harmless or not), icy can ask a **decision model** how risky the call is. The model
never runs the tool; it only scores, after the deterministic policy and before approval.

**Config (current shape)** — add these sections to a `version = 1` config (a snippet alone is not a
full file):

```toml
[sealed_handles]
enabled = true                 # required whenever [decider] mode != "off"

[decider]
mode = "shadow"                # "off" (default), "shadow" (score and log only), or "enforce"
laya_url = "http://127.0.0.1:8000"   # http://127.0.0.1:<port> or http://[::1]:<port> only
laya_model = "your-laya-model"       # checkpoint name as laya-serve knows it
# laya_key_file = "/absolute/path/to/laya-key"  # optional; required if laya-serve uses LAYA_API_KEY
base_url = "https://api.example.com/v1"         # second judge's provider (https://, or http:// on loopback only)
api_key_file = "/absolute/path/to/key"          # absolute path to the file holding the second judge's key
```

Use your real model/URL/key path; the values above are valid placeholders. `icy up` also requires
the key file at `api_key_file` to exist and be readable (a missing file stops startup), so create
it before starting with `mode = "shadow"` or `"enforce"`.

- **Required fields:** `laya_url`, `laya_model`, `base_url`, an absolute `api_key_file` and
  `[sealed_handles] enabled = true` are mandatory unless `mode = "off"`; a missing or unreadable key
  file stops startup. The config keys `provider`, `url`, `api_key_env`, `questions`, `ask_above`,
  `deny_above`, `always_ask`, `deny_if` and `on_error` are **rejected** as unknown fields in 0.2.1.
- **Providers:** **Laya** (`laya-serve`, open source, runs on this machine) is the fast tier for
  every call. Unclear calls go to a **second judge** at `base_url` (OpenAI-compatible chat endpoint,
  built-in model), whose credentials are read from `api_key_file`. There is no config switch to a
  hosted Jev fast tier and no `TYPESAFE_API_KEY` config key in 0.2.1.
- **Wire shape (0.2.1):** icy sends `POST /v1/systemone/batch` to `laya_url` with `model`,
  `max_len`, `states` and one fixed built-in `questions` object (`id = "risk"` with risk-family
  probabilities); it reads `results[].answers.risk.probabilities`. A user-supplied `questions.json`
  is never read. The original SPEC shape (`POST /v1/systemone`, typed `questions`
  `noul`/`score`/`choice`, `answers[id]`, `route = "review"`) is **not** what the binary speaks.
- **Thresholds (fixed/internal in 0.2.1):** the built-in `DeciderConfig` defaults are internal:
  `tau_low = 0.35`, `tau_high = 0.85`; a fast score above `tau_high` raises an allowed call to
  `ask` (`high_risk_verdict = "ask"`, `tau_deny` unset), and a score in `[tau_low, tau_high]` asks
  the second judge. There are no config keys for `ask_above`/`deny_above`, `always_ask`/`deny_if`,
  or the Careful/Balanced/Relaxed presets.
- **Modes:** `shadow` scores and logs the result (`jev_probs`, `second_judge_verdict`, shadow
  verdict in the gateway log) but never changes a verdict. `enforce` composes the decider verdict
  monotonically with Ring-0 and PDP.
- **Stricter only:** a decider can never lower a verdict. No model output turns `ask` or `deny`
  into `allow`; a rule that says `deny` still wins.
- **Fail closed:** in `enforce` mode a model error, timeout, malformed response or open circuit
  breaker raises the decider contribution to `ask` (never `allow`), which with no approver linked
  ends in fail-closed deny; `shadow` mode still only logs. The original "keep the rules' decision on
  error" wording is not what 0.2.1 does.
- **Privacy:** Laya runs locally. The second judge receives arguments, tool descriptions and recent
  untrusted tool output after detected secrets are replaced, which is why
  `[sealed_handles] enabled = true` is mandatory. Action descriptions leave the machine whenever
  the second judge is called.
- **Audit (0.2.1):** `icy log local --json` includes `jev_probs` per risk family and
  `second_judge_verdict`. The text table (`icy log local` without `--json`) shows only the final
  verdict and reason codes (`cedar_policy:...`, `missing_cloud_verifying_key`) for an
  enforce-raised call, with no model name or score; the audit row has no model-name or threshold
  fields. The original claim that every scored call logs "the model, the risk value and the
  answers" is only partly met (JSON probabilities and second-judge verdict only).
- **Not in 0.2.1 (roadmap / original design):** `icy setup` guided survey, rule builder,
  `icy decider try`, `try_decider.py`, `questions.json` generation, icy.run preview and named
  threshold presets. None of these commands or files exist in the 0.2.1 binary.

## 6. Approvals and adapters

A call that needs approval waits (over streamable HTTP, icy sends MCP `notifications/progress`
keep-alives when the client supplied a progress token) until a decision arrives or
`[gateway] approval_timeout_secs` (default 120) passes. With `on_ask_timeout = "deny"` (the
default) a timeout is **deny**; `on_ask_timeout = "stage"` instead holds the call in the Morning
Outbox (`ICY_ACTION_STAGED`, details in `docs/held-actions.md`).

**No approver linked (important 0.2.1 behavior).** With no direct channel (`[telegram]`,
`[discord]`, `[slack]`) and no linked cloud relay verifying key, an `ask` fails closed
**immediately** (in milliseconds, not after the timeout) with `ICY_NO_APPROVER_LINKED` and audit
reason `missing_cloud_verifying_key`. `[gateway] on_no_approver` selects another behavior:
- `"deny"` (default): refuse immediately.
- `"stage"`: hold the call in the local outbox, up to `fatigue_cap_15m` open staged actions per
  session and 256 globally (`ICY_STAGED_QUEUE_FULL` when full). It never runs until released;
  see `docs/held-actions.md`.
- `"wait"`: requires `[cloud] enabled = true`; queue the pending approval up to
  `approval_timeout_secs` and send it when the relay reconnects. It still fails closed on expiry,
  freeze, disconnect after delivery, or a missing verifying key.

**Approval shape in 0.2.1.** `crates/icy-approve` builds an `ApprovalEvent` containing an
ASPI-safe canonical diff of the exact call, its `body_sha256` digest, agent/tool metadata and an
expiry. A direct adapter turns a button tap on that pending call into an answer bound to its
`call_id` and `body_sha256`; cloud-relay answers are Ed25519-signed frames checked against the
pinned cloud verifying key. The original `ApprovalRequest`/`Adapter` trait and the HMAC token
format `HMAC(key, "icy2|<id>|<digest>|approve")` belong to the old root `src/` design and are
**not in 0.2.1**; there is no `approval.digest_mismatch` code either.

| Adapter | Config in 0.2.1 | Status | How it works outbound-only |
|---|---|---|---|
| `discord` | top-level `[discord]`: `token_env`, `channel_id`, `approver_ids` | implemented | Gateway websocket (outbound); your own bot posts the request with Approve / Deny buttons |
| `telegram` | top-level `[telegram]`: `token_env`, `chat_id`, `approver_ids` | implemented | `sendMessage` with inline keyboard; `getUpdates` long-poll for taps |
| `slack` | top-level `[slack]`: `bot_token_env`, `app_token_env`, `channel_id`, `approver_ids` | implemented | Socket Mode (outbound websocket) for button interactions |
| cloud relay / inbox | `[cloud]`: `enabled`, `relay_url`, optional `held_actions`, `max_offline_secs`; `icy login` pairs with app.icy.run or your own Cloudflare inbox | implemented | icy opens an outbound WSS connection; no inbound port |
| `sms` (Bird) | — | **not in 0.2.1** | original design only; not in the config schema |
| `teams` | — | **not in 0.2.1** | roadmap |

```toml
[gateway]
approval_timeout_secs = 120
# on_ask_timeout = "deny"    # or "stage"
# on_no_approver = "deny"    # or "stage", or "wait" (needs [cloud] enabled = true)

[discord]                     # or [telegram] / [slack]
token_env = "ICY_DISCORD_TOKEN"
channel_id = "123456789012345678"
approver_ids = ["123456789012345678"]   # only these users can answer
```

**Approval security rules (0.2.1)**
- Only configured `approver_ids` may decide (Telegram user ID, Slack member ID, Discord user ID,
  or the paired cloud device key). A stranger or unlisted group member gets a refusal.
- Each request is single-use and expires. A second tap on a decided request, or a decision for an
  unknown/already-resolved call, does nothing.
- The answer is bound to the exact pending call (`call_id` + `body_sha256`); a button for another
  call cannot approve it. A freeze cancels pending approvals.
- The message shows the action (canonical diff, known credentials masked and
  `[sealed_handles].redact_fields` hidden), never just "approve?".
- No decision is ever made by opening a link. Every adapter is outbound-only and needs no public URL.

**Chat commands (`/status`, `/freeze`, `/freeze <agent>`, `/thaw`) are planned for v0.3 and are
not implemented in 0.2.1.** Use `icy freeze` / `icy unfreeze` locally, or the cloud relay.

---

## 7. Kill switch

- `icy freeze [--scope global|device|agent|session --target <id>]` sets a flag in SQLite and in
  memory (default scope `global`, i.e. every agent). It is checked at step 2 of every call, so it
  takes effect on the next call. Pending approvals for a frozen scope are cancelled/denied.
- `icy unfreeze` with the same `--scope`/`--target` lifts it. There is no `thaw`, no `--all` and no
  positional agent form in 0.2.1 (`--all` is replaced by the default `global`; use
  `--scope agent --target <name>` for one agent).
- **Hard freeze (`--hard`):** freezes every agent and also ends the local tool servers and
  everything they started; `icy unfreeze` lets them start again. Remote HTTP servers run elsewhere,
  so icy can only stop sending them calls.
- There is no `icy agent revoke` in 0.2.1: remove the agent's `[agents.<name>]` entry from
  `icy.toml` and restart `icy up`. `/freeze` in chat is not implemented in 0.2.1 (roadmap).
- With `[cloud] enabled = true`, `max_offline_secs = 300` refuses every call once icy has not heard
  from the service for that long (and for a few seconds after start). This is implemented.

---

## 8. Security checklist

- **Prerequisites beside Rust:** icy needs `cvc5` on `PATH` (`sudo apt-get install -y cvc5` on
  Ubuntu 24.04, or a cvc5 release binary; on Windows `cvc5.exe`). `icy up` and `icy doctor` compile
  the Cedar rules and prove the SymCC `π_0` floor at startup; without cvc5 they fail with
  `symcc verification error: IO error during a solver operation`. `icy init` itself does not need
  cvc5.
- Bind to `127.0.0.1` only. Reject requests whose `Host` is not allowed (DNS-rebinding defense).
  No CORS headers.
- Agent keys: 256-bit random, stored only as `token_sha256`, constant-time compare, shown once.
- Admin token/password file restricted to the current user. CLI-to-gateway admin calls require it.
- Spawned upstreams get an **allowlisted environment**, not the gateway's whole environment.
- Upstream secrets from environment only; never logged, never returned to agents.
- Request, argument and log-preview size limits; timeouts on every outbound call.
- `cargo deny` / `cargo audit` in CI. `#![forbid(unsafe_code)]` outside the OS-process modules.
- Tests for: freeze path (including a pending approval), `[loop_brake]`/`[spend_caps]`
  atomicity under parallel calls, `deny` precedence, approval timeout = deny, Ed25519/`body_sha256`
  decision rejection, redaction, duplicate-JSON-key and Host-header rejection.
- `SECURITY.md`: threat model, what icy does not protect against, how to report a bug.

---

## 9. Dependencies

The shipped binary in `bins/icy-local` and the workspace `crates/` use (among others) `tokio`,
`axum` (loopback server), `rmcp` (Rust MCP SDK: server types and clients for stdio and HTTP
upstreams), `rusqlite` (bundled SQLite), `serde` + `toml`, `reqwest` (rustls), `clap`, `tracing`,
`sha2`/`hmac`/`rand`/`ed25519-dalek`, `cedar-policy` with `cedar-policy-symcc` (the SymCC floor
proof), and `icy-*` workspace crates (`icy-config`, `icy-canon`, `icy-pdp`, `icy-decider`,
`icy-approve`, `icy-store-sqlite`, `icy-types`, …).

External solver binary: **`cvc5`** must be installed and on `PATH` for `icy up`, `icy doctor` and
`icy pin refresh` (SymCC verification). See §8.

---

## 10. Versions

The table distinguishes what **ships in icy 0.2.1** from the original roadmap. Anything marked "not
in 0.2.1" has no command, config key, or behavior in this binary.

| Version / area | Contents |
|---|---|
| **Shipped in 0.2.1** | `icy init --agent <name>`, `icy up`, loopback MCP proxy to stdio + HTTP upstreams, hashed agent keys, `icy freeze` / `icy unfreeze` (incl. `--hard`), audit log + signed receipts (`icy audit verify/copy/accept-restore`), `icy hook` for Claude Code/Cursor/Hermes built-in tools, `[[rules]]` allow/ask/deny, `[[temporal_rules]]`, `[loop_brake]` action budgets, `[spend_caps]`, tool-schema pinning with rug-pull deny + `icy pin refresh` / `icy pin diff`, decider (`[decider]` shadow/enforce, §Decision models), Telegram/Discord/Slack adapters and cloud relay, sealed handles, canary tokens, `icy replay`, `icy incident export`, `icy tools size`, `icy doctor`, `icy selftest`, `icy service install`, `icy staged clear`, `icy clear-labels`, Amazon Ads guard. |
| **Easy setup** | **Not in 0.2.1:** signed installers, `icy setup` guided first run (pick tools, QR phone pairing, plain-word rules / rule-builder survey), background start at login via installer. `icy service install` only installs the user service unit/plist. |
| **v0.3** | **Not in 0.2.1:** answered-elsewhere updates (first decision wins; editing other channels' messages), chat commands (`/status`, `/freeze`, `/thaw`). |
| **Decider (original roadmap)** | **Not in 0.2.1:** hosted Jev/Typesafe fast tier, `questions.json`, configurable `ask_above`/`deny_above`, `always_ask`/`deny_if`, Careful/Balanced/Relaxed presets, `icy decider try`, `try_decider.py`, rule-builder survey. The shipped 0.2.1 decider covers `[decider]` `mode`/`laya_url`/`laya_model`/`laya_key_file`/`base_url`/`api_key_file` with fixed internal thresholds; see §Decision models. |
| **v0.4** | Telegram and Slack adapters **already ship in 0.2.1**. **Not in 0.2.1:** `icy bridge` for stdio-only agents. |
| **later** | **Not in 0.2.1:** Teams adapter, SMS/Bird adapter, web rule builder. Already shipped: `icy service install`, `icy replay`, `icy pin diff`, `icy incident export`, optional cloud relay and own Cloudflare inbox. |

---

## 11. Repo layout (0.2.1)

```
icy/
  Cargo.toml
  README.md  SECURITY.md  SPEC.md  CHANGELOG.md
  bins/icy-local/src/   # the shipped binary: cli.rs, gateway.rs, server.rs, doctor.rs,
                        # hook.rs, decider.rs, upstream/, ads/, ...
  crates/               # icy-config, icy-canon, icy-pdp, icy-decider, icy-approve,
                        # icy-store-sqlite, icy-types, icy-receipt, icy-vault, ...
  docs/                 # discord-approvals.md, slack-approvals.md, held-actions.md,
                        # receipts.md, incident-export.md, pin-diff-replay.md, ...
  examples/{icy.toml, claude-code-hook.md}
  packs/                # starter configs
  schemas/              # JSON schemas for approval/audit/held-action shapes
  deploy/cloudflare/    # own-inbox approvals worker
  conformance/          # JSON cases for the old root src/ crate (not run against 0.2.1)
  src/                  # legacy root crate from the original design, not the shipped binary
```

Installation for 0.2.1: download the Linux/Windows binary from GitHub Releases (put `cvc5` on
PATH), or `cargo install --locked --git https://github.com/icydotrun/icy icy-local` with Rust 1.89+.
`cargo install icy` from crates.io is not the documented 0.2.1 command.

---

## 12. README opening (draft)

> **icy: I check, you run.**
> Your agent gets one local URL. You get the final say.
>
> - **Intercept** every tool call.
> - **Confirm** the risky ones on your phone.
> - **Yield** only when you say so, and freeze everything with one tap.
>
> One binary. No server. Nothing exposed to the internet. MIT or Apache-2.0.

---

## 13. Open items

1. New GitHub account/org for the public repo (owner is creating new accounts).
2. **Prerequisites documented for users:** Rust 1.89+ (build) and **cvc5 on PATH** (runtime, for
   the SymCC rule proof) — see README Quickstart and §8. A build machine without cvc5 can compile
   icy, but `icy up`/`icy doctor` fail on the solver step until cvc5 is present.
3. `icy.run` becomes the docs/landing site; it can move to the owner's new Cloudflare account
   whenever it is created (no hosted runtime depends on it).
4. **Decider (updated for 0.2.1):** the shipped decider calls Laya at `POST /v1/systemone/batch`
   with a fixed built-in `risk` question and sends unclear calls to a second judge at `base_url`
   (OpenAI-compatible `/v1/chat/completions`, fixed model); the older `/v1/systemone` typed
   `questions`/`answers[id]`/`route = "review"` design was unverified and is not what this binary
   speaks. Still open: run it against a real `laya-serve` and a real second-judge provider (only
   loopback fakes have been tested). Decide whether `laya.Learner` (noncommercial licence) stays
   out of icy.
