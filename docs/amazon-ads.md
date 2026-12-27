# Amazon Ads MCP guard

The Amazon Ads guard puts deterministic Cedar spend limits, live pre-flight checks, hardware FIDO2 approvals, two-person security governance, read-only outside-change monitoring, and offline-verifiable signed spend receipts in front of Amazon Ads MCP write tools.

It is **off by default**. If `icy.toml` has no `[amazon_ads]` section, icy behaves identically to before and none of the `/ads` or `/v1/ads/*` routes are active.

> **Important (live Amazon response schemas):** Amazon's public MCP schema (`mcp.json`) specifies tool inputs, not reply shapes. The response parsers in `bins/icy-local/src/ads/client.rs` and `bins/icy-local/src/ads/watch_client.rs` were checked against Amazon's published API v1 OpenAPI schemas (`SPCampaigns.json`, `SPAdGroups.json`, `SPTargets.json`) and are **untested against live Amazon endpoints**. Unexpected or ambiguous shapes fail closed (`DENY` on reads; `UNKNOWN` counted in the 24-hour ledger on writes; `check_failed` or `incomplete` on outside-change checks).

## Configuration

See [examples/amazon-ads/icy.toml](../examples/amazon-ads/icy.toml) and [examples/amazon-ads/ads-context.json](../examples/amazon-ads/ads-context.json) for a full working template.

```toml
[upstreams.amazon_ads_acme]
transport = "http"
url = "https://advertising-ai.amazon.com/mcp"

[amazon_ads]
context_file = "/var/lib/icy/ads-context.json"
context_max_age_secs = 3600
stage_ttl_secs = 86400
outside_check_secs = 1800             # 300..=86400 (default 1800)

[amazon_ads.accounts.acme]            # "acme" is the sealed_handle_id
upstream = "amazon_ads_acme"          # dedicated http upstream per account
profile_id = "123"                    # sent in Amazon-Advertising-API-Scope
advertiser_account_id = "amzn1.ads-account.g.example"
client_id_env = "AMZ_ACME_CLIENT_ID"          # env var names only, never values
client_secret_env = "AMZ_ACME_CLIENT_SECRET"
refresh_token_env = "AMZ_ACME_REFRESH_TOKEN"
allowed_portfolio_ids = ["port-core"]
min_daily_budget_cents = 100
max_daily_budget_cents = 50000
max_cpc_cents = 300
max_account_budget_increase_24h_cents = 50000 # required before any budget/bid increase
max_account_bid_increases_24h = 20            # default 20

[amazon_ads.agents.ppc-bot]           # icy agent id
group = "ppc_optimizer"
account = "acme"
pinned_profile_id = "123"

[amazon_ads.security_keys]
allowed_aaguids = ["2fc0579f-8113-47ea-b116-bb5a8db9202a"]
attestation_ca_file = "/etc/icy/fido2-attestation-ca.pem"
```

Config rules enforced at load time:

- Only official Amazon Ads MCP endpoints (`advertising-ai.amazon.com/mcp`, `advertising-ai-eu.amazon.com/mcp`, `advertising-ai-fe.amazon.com/mcp`) or loopback addresses (for tests) are accepted.
- `/mcp/lite` is refused because it hides real tool names behind `invoke_tool`.
- Every upstream pointing at an Amazon Ads host must be guarded by its own `[amazon_ads.accounts.*]` entry. Having a second unguarded Amazon Ads upstream is refused at config load.
- Credentials are referenced by environment variable name only, never written to `icy.toml`, logs, Cedar context, or receipts. Stdio upstreams are prevented from inheriting those variables via `env_allow`.
- Host-pinned auth headers (`Authorization: Bearer <access token>`, `Amazon-Ads-ClientId`, `Amazon-Ads-AI-Account-Selection-Mode: FIXED`, `Amazon-Advertising-API-Scope: <profile_id>`) are attached only to the configured account upstream, with HTTP redirects disabled, and access tokens are refreshed via Login with Amazon (`https://api.amazon.com/auth/o2/token`).
- `max_account_budget_increase_24h_cents` has **no default**. Until it is set on an account, every budget or bid **increase** for that account is refused with a reason naming `max_account_budget_increase_24h_cents`. Decreases still work.

## Guarded tools and strict argument rules

On a guarded Amazon Ads upstream:

- **Three guarded write tools** go through `icy-guard` (accepted with or without the `campaign_management-` prefix):
  - `campaign_management-update_campaign_budget` → Cedar action `postupdate_campaign_budget`
  - `campaign_management-update_target_bid` → Cedar action `postupdate_target_bid`
  - `campaign_management-delete_campaign` → Cedar action `postdelete_campaign` (always forbidden)
- **Allowlisted read tools** (`query_campaign`, `query_target`, `query_ad_group`, `query_ad`, `query_portfolio`, `query_ad_association`, `query_branded_keywords_pricings`, `query_advertiser_account`, `list_advertiser_accounts`, `list_profiles`, `retrieve_report`, `get_report_status`, `query_report`, `query_billing_status`, with or without their prefixes) pass through to icy's normal gateway checks.
- **Everything else is denied fail-closed**, including `update_campaign`, `update_target`, `update_ad_group`, `create_campaign`, `update_campaign_state`, and `invoke_tool`.

Write arguments must be single-change calls only:

- Exactly one campaign with one `MONETARY` / `DAILY` budget, or one target with a plain `bid`.
- Batches, `marketplaceSettings`, `skill`, duplicate JSON keys, unknown fields, non-`advertiserAccountId` account shapes, and mismatched `advertiserAccountId` are all denied.
- Money amounts are converted strictly via `rust_decimal` to integer cents (no `f64` arithmetic). Zero, negative values, more than two decimal places, and amounts above `2^53 - 1` cents are denied.
- Basis-point deltas are computed in `i128` rounded away from zero (so +20.009% is +2001 bps, not +2000 bps). Zero or missing live current budgets/bids fail closed.

## Highest possible bid and active budget rules

- **Target bid multiplier calculation:** For every bid change, icy reads live the target, its campaign (either directly from `campaignId` or via `query_ad_group` when an SP target only reports `adGroupId`), and the campaign's `optimizations.bidSettings` (`bidStrategy`, `placementBidAdjustments`, `audienceBidAdjustments`, `creativeBidAdjustments`). It computes the worst-case CPC in exact `i128` arithmetic rounded **up** to a cent, checked for overflow:
  ```text
  highest = bid
    * (1 + highest page placement)
    * (1 + SITE_AMAZON_BUSINESS)
    * (1 + highest audience)
    * (1 + highest creative)
    * (2 if SALES_UP_AND_DOWN, 1 if MANUAL or SALES_DOWN_ONLY)
  ```
  For example, a `$1.00` base bid with `+900%` placement adjustment and `SALES_UP_AND_DOWN` has a highest possible bid of `$20.00`.
- **Fail-closed bid settings:** icy refuses the bid change if `bidStrategy` is `RULE_BASED`, missing, or unknown; if any adjustment percentage is negative, above `900`, or missing; if an unknown placement or unsupported `shopperSegmentBidAdjustments` appears; or if `bidSettings` itself cannot be read. Only an explicitly absent or empty adjustment list under a returned `bidSettings` object counts as `0%`.
- **Cap enforcement:** A bid **increase** must satisfy `highest_possible_bid_cents <= max_cpc_cents` in both Cedar tiers (and proved by `cvc5`). A bid **decrease** is permitted even when the current/new highest bid is above `max_cpc_cents` so operators and agents can always bring bids down. Both the base bid, highest possible bid, and active bid settings are shown to the approver, bound into the signed challenge, and recorded in the spend receipt.
- **Budget rules (`monetaryBudget.ruleValue`):** When Amazon returns a live `monetaryBudget.ruleValue` higher than `value`, icy treats the active rule as scaling the new budget by the same `ruleValue / value` ratio (rounded **up** to a cent) and enforces `effective_new_budget_cents <= max_daily_budget_cents` on increases while allowing decreases. Both live `ruleValue` and projected effective budget are shown to the approver and recorded in the receipt. Note that **a budget rule added later directly in Amazon is only caught by the read-only outside-change watch** described below.

## Whole-account 24-hour limits and multi-process safety

Per account under `[amazon_ads.accounts.<handle>]`:

- `max_account_budget_increase_24h_cents`: total positive daily budget increases allowed across all campaigns in that account over any rolling 24 hours. Has **no default** — until set, every budget or bid increase for that account is refused. Decreases still work and never earn back room.
- `max_account_bid_increases_24h`: maximum count of positive target bid increases across the account over any rolling 24 hours (default `20`). Decreases do not earn back room.

Both limits apply identically to automatic (`auto.cedar`) and human-approved (`stage.cedar`) mutations: an approval cannot exceed them.

icy enforces whole-account limits, per-campaign rolling 24-hour budget increase limits, and per-target 24-hour update limits **inside the `BEGIN IMMEDIATE` SQLite transaction that records the `IN_FLIGHT` attempt** (counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT` attempts, never `FAILED` / `NotSent`), while also keeping an in-process per-profile async lock. Even if two separate `icy` processes share the same `icy.db` file at once, they cannot both slip past the 24-hour caps.

## Retail business context (`context_file`)

Amazon's Ads MCP tools do not report days of inventory, Buy Box status, or 14-day clicks. A separate job writes `context_file` as JSON:

```json
{
  "as_of": "2026-12-27T02:00:00Z",
  "profiles": {
    "123": {
      "campaigns": {
        "camp-1": { "min_asin_days_of_supply": 30, "has_buy_box": true }
      },
      "targets": {
        "tgt-1": { "lookback_14d_clicks": 40 }
      }
    }
  }
}
```

If the file is missing, unreadable, malformed, older than `context_max_age_secs`, dated in the future, or missing the campaign/target entry, pre-flight fails closed and denies the write.

## Two-tier Cedar policy and formal `cvc5` proofs

Writes are evaluated against two embedded Cedar 4.16 policy sets validated strictly against `amazon_ads.cedarschema`:

1. **`auto.cedar`** (automatic execution): enforces hard forbids (global freeze, pinned profile match on both header and resource, no campaign deletes, no budget increase with `< 14` days of supply or missing Buy Box, no budget increase exceeding `max_daily_budget_cents` including active `ruleValue`, no bid increase whose highest possible bid exceeds `max_cpc_cents`) and permits narrow safe updates (allowlisted portfolio, budget within configured min/max, delta within `-30%` to `+20%`, rolling 24h positive increase `<= 25%`; or bid `>= $0.10`, `|delta| <= 15%`, `0` prior updates in 24h, `>= 15` 14-day clicks).
2. **`stage.cedar`** (human approval required): mirrors every hard forbid (including low stock / lost Buy Box, effective max daily budget, and highest possible bid cap) and permits elevated changes up to `+100%` daily budget delta (within configured min/max and portfolio allowlist) and elevated target bid updates (within `$0.10` floor and highest-bid cap on increases; decreases allowed above max).

Any Cedar evaluation error in either tier is an immediate hard deny (Cedar skips erroring `forbid` rules, so icy treats any error diagnostic as a refusal). Every policy carries a unique `@id`.

Both embedded tiers and every hot-reloaded tier must pass formal `cedar-policy-symcc` + `cvc5` proofs establishing across all applicable request environments that:

- `postdelete_campaign` is never allowed,
- writes under `global_freeze == true` are never allowed,
- writes where `header_profile_id` or `resource.profile_id` differs from `principal.pinned_profile_id` are never allowed,
- budget increases with `min_asin_days_of_supply < 14` or `has_buy_box == false` are never allowed,
- budget increases where `new_budget_cents > resource.max_daily_budget_cents` or `effective_new_budget_cents > resource.max_daily_budget_cents` are never allowed, and
- bid increases where `new_bid_cents > resource.max_cpc_cents` or `highest_possible_bid_cents > resource.max_cpc_cents` are never allowed.

## Execution safety, staging, seen values, and crash recovery

- **Per-profile serialization + transactional limits:** icy holds one async lock per `pinned_profile_id` continuously from live pre-flight read through writing the spend receipt and 24-hour ledger, and re-enforces all 24-hour caps inside `BEGIN IMMEDIATE` SQLite transactions.
- **Staged calls and what the approver saw:** When a call needs human approval, icy persists a `PENDING` row in `stage_outbox` together with the exact live `current_amount_cents`, `highest_bid_cents`, `rule_budget_cents`, and `bid_settings` that the operator will be shown, binds them into the signed `challenge_sha256`, and returns `ICY_ACTION_STAGED` with `stage_id`. The agent can check the status of its own staged item at `GET /v1/actions/{stage_id}` or `GET /v1/ads/stages/{stage_id}/status` without seeing any other agent's items.
- **Approval sequence (`POST /v1/ads/stages/{stage_id}/approve`):**
  1. Load the row; verify `PENDING`, unexpired, intact `challenge_sha256` (including the persisted seen values), and matching active policy/schema hashes.
  2. For hardware security keys, verify the proof (`webauthn` or `ctap2`) and immediately commit single-use replay protection (server nonce + monotonic hardware counter). For TOTP codes, defer verification until step 3 so live numbers are checked before any code is validated or consumed.
  3. Take the per-profile lock; re-read live Amazon values, retail context, freeze state, and 24-hour ledger; verify the agent is still allowed. For TOTP, refuse any budget or bid increase before checking or consuming the code (`403 ICY_ADS_TOTP_FORBIDDEN_FOR_INCREASE`). Refuse (`409 ICY_ADS_LIVE_STATE_CHANGED`, sending nothing) if the live current amount, highest possible bid, or budget rule value differs from what was staged and shown, instructing the operator to stage the change again. Check sealed config baseline, freeze, whole-account limits, and both Cedar tiers. A policy or freeze refusal leaves the item `PENDING` and explains why.
  4. In one `BEGIN IMMEDIATE` transaction, re-check all 24-hour limits (counting `EXECUTED`, `UNKNOWN`, and `IN_FLIGHT`), claim `PENDING -> APPROVED` (`WHERE status = 'PENDING' AND expires_at > now`), and write an `IN_FLIGHT` row to `mutation_attempts` (plus icy's own signed `sent` receipt). Zero rows changed stops immediately.
  5. Send the single write to Amazon.
  6. Atomically write the canonical spend receipt, 24-hour ledger entry, and final status (plus icy's own signed `result` and `decision` receipts).
- **Unknown outcomes and startup recovery:**
  - Definitely not sent (`NotSent`): marked `FAILED`, no spend receipt, no ledger entry.
  - Explicitly refused by Amazon (`Refused`, including HTTP 4xx, HTTP 207 per-item errors, or MCP `isError`): marked `FAILED`, signed `failed` spend receipt written, no ledger entry.
  - Ambiguous outcome (`Unknown`: timeout, HTTP 408/5xx, truncated/unreadable reply, or process crash mid-flight): marked `UNKNOWN`, signed `unknown` spend receipt written, and **counted** in `mutation_ledger_24h`. Never resent. On startup, icy automatically recovers any `IN_FLIGHT` attempts and orphaned `APPROVED` stages to `UNKNOWN` the same way.
- **Automatic calls** (`AUTO_ALLOWED`) follow the same `BEGIN IMMEDIATE` cap check, `IN_FLIGHT` attempt, spend receipt (`tier = "auto"`, `decision = "AUTO_ALLOWED"`, `approval = null`), 24-hour ledger, and icy audit receipt path.

## Approvers and hardware security keys

Three approval methods are supported for staged items:

1. **Browser hardware security key (WebAuthn):** Open `http://localhost:<port>/ads` (requests to `127.0.0.1` or `[::1]` redirect to `localhost` so browser WebAuthn and USB CTAP2 share one Relying Party ID, `"localhost"`).
   - **Attested enrolment:** Requires `[amazon_ads.security_keys]` (`attestation_ca_file` + non-empty `allowed_aaguids`). Unattested, self-attested, non-ES256, or synced passkeys (`BE=1` / `BS=1`) are refused.
   - **External row sealing:** Every `fido2_credentials` row is HMAC-SHA256 sealed using a key derived from `~/.icy/device.key.pem` outside `icy.db`, so write access to SQLite cannot inject or alter a key.
   - **Replay protection:** Every assertion uses a fresh 32-byte single-use server nonce (5-minute TTL, bound to purpose, subject, and approver, burned before signature/counter checks) and enforces `rpIdHash == SHA-256("localhost")`, `UP=1`, `UV=1`, `BE=0`, `BS=0`, and a single conditional monotonic `sign_count` update.
2. **Direct USB security key (CTAP2):**
   ```bash
   icy ads approve <stage_id> --approver <approver_id>
   ```
   Fetches the staged item from `http://127.0.0.1:8737` (non-loopback URLs are refused), displays the account, entity, old/new amounts, highest possible bid, and active budget rule value, independently recomputes `canonical_args_sha256` and `challenge_sha256` (including seen values), requests a fresh nonce, prompts for the PIN without terminal echo (there is no `--pin` flag), and submits the hardware assertion. Passing `--totp` is refused for budget or bid increases.
   - Direct USB HID support (`ctap-hid-fido2`) is behind the off-by-default Cargo feature `usb-fido2` because `hidapi` requires `libudev` and breaks static musl builds. Without that feature—or on Windows, where raw USB FIDO2 requires Administrator—`icy ads approve` prints the `http://localhost:<port>/ads` browser URL instead.
3. **6-digit TOTP codes (decreases only):**
   - Budget and bid **increases** cannot be approved with a 6-digit code — only a hardware security key can approve an increase. Small increases permitted by `auto.cedar` stay automatic.
   - The server checks live numbers before validating or consuming a TOTP code, so attempting a code on an increase neither succeeds nor burns the code window. `/ads` and `icy ads approve` hide/refuse code entry for increases.
   - Secrets live in `~/.icy/totp_secrets.json` (`0600`, never in `icy.db`, never logged). Verification checks steps `-1`, `0`, `+1` individually with `skew = 0` and immediately commits the exact matched 30-second window start in `totp_used_windows`. Five wrong codes within 15 minutes lock out the approver in SQLite (`totp_failures`), surviving restarts.
   - TOTP is **always refused** (`403 Forbidden`) for control actions and governance changes.

## Two-person governance, 24-hour wait, and sealed `icy.toml`

> **Threat model note:** Someone with full control of the computer can still replace icy, its keys, or its clock. Two-person governance and the 24-hour wait stop one person at the page or with one security key, not the machine's owner.

- **Who counts as a person:** A **person** is a distinct active `approver_id`. Enrolling a second hardware key for the same `approver_id` does not create a second person.
- **First key vs. subsequent changes:** Enrolling the very first hardware key at initial setup still uses the admin password alone (and seals the initial `[amazon_ads]` baseline). Once at least one key is enrolled, direct single-key enrolment and revocation routes fail closed (`403`) and all security changes go through `/v1/ads/changes`:
  - **Adding a key** (after candidate WebAuthn attestation via `/v1/ads/changes/key-enroll/attest/{start,finish}`),
  - **Removing (revoking) a key**,
  - **Loosening a Cedar policy tier**, and
  - **Accepting looser (or recovering missing/damaged) `[amazon_ads]` `icy.toml` settings**.
- **Two people vs. 24-hour solo / lost-key wait:**
  - When **two or more people** are enrolled, two distinct `approver_id`s must sign the exact canonical proposal hash (`SHA-256("icy.v1.ads_change_proposal\0" || JCS(proposal))`), each with its own fresh single-use nonce. Only **revoking a lost key** (`use_timelock: true`) may use the 24-hour alert+wait path when two or more people are enrolled (adding a key and loosening rules may not).
  - When **only one person** is enrolled, their hardware key starts the proposal, an alert is dispatched immediately via icy's configured Slack/Telegram/Discord channels, and after **24 hours** they confirm with their hardware key again. The wait is persisted in SQLite (`ads_governance_changes`, externally HMAC-sealed), survives restarts, lapses **7 days** after it becomes confirmable, and can be cancelled at any time by any enrolled hardware key or the admin password. The active-people count and seals are re-checked inside `BEGIN IMMEDIATE` when applied.
  - If **no alert channel** is configured, the 24-hour wait still runs, and `/ads`, `/v1/ads/changes`, and server logs state plainly that no alert could be sent.
- **Cedar policy tightening vs. loosening:**
  - Every replacement policy tier must pass all six fixed `cvc5` safety proofs (failing closed if `cvc5` is unavailable).
  - Single-key `POST /v1/ads/control/policies/reload` additionally runs `cvc5` tier-by-tier to prove that the candidate allows nothing the current tier refused (`A(candidate) ⊆ A(current)`). If proven, one hardware key suffices. If not proven, or if `cvc5` returns unknown/error, it is refused (`403 ICY_ADS_TWO_PEOPLE_REQUIRED`) and must go through two-person / 24-hour governance.
  - Accepted policies are persisted atomically (`0600` + seal) under `~/.icy/ads-policies/` and re-verified on startup; tampering or a failed startup proof enters a fail-closed deny state for all Ads writes instead of falling back to defaults. Reloading changes `policy_bundle_sha256`, making older waiting stage items unapprovable.
- **Sealed `icy.toml` baseline:**
  - icy keeps an externally sealed copy (`ads_config_baseline`) of the last accepted `[amazon_ads]` limits (`context_max_age_secs`, `stage_ttl_secs`, `outside_check_secs`, `min_daily_budget_cents`, `max_daily_budget_cents`, `max_cpc_cents`, `max_account_budget_increase_24h_cents`, `max_account_bid_increases_24h`), `allowed_portfolio_ids`, `accounts`, `agents`, and `security_keys` (including `attestation_ca_file` SHA-256). Unknown or newly introduced fields count as looser unless identical.
  - At startup, pure tightenings apply immediately and advance the baseline. Any loosening is clamped back to the stricter value, list intersection, or old allowlist (and shown on `/ads`) until accepted via `/v1/ads/changes`. If the sealed baseline is missing or damaged while keys are enrolled, icy refuses all budget and bid increases (decreases stay allowed) until the config is accepted again.
- **Freeze and unfreeze:**
  - **Freeze:** `POST /v1/ads/control/freeze` (loopback peer only; no key or password needed) sets `runtime_state.global_freeze = 1`. A global `icy freeze` sets `runtime_state.global_freeze = 1` as well when `[amazon_ads]` is enabled.
  - **Unfreeze:** `icy unfreeze` (admin password) clears icy's general `FreezeLatch`, but does **not** clear `runtime_state.global_freeze`. Unfreezing stays **one hardware security key** via `POST /v1/ads/control/unfreeze` (TOTP refused).

## Changes made outside icy (read-only watch)

Every `outside_check_secs` (default `1800`, range `300..=86400`), icy performs a strictly **read-only** query pass (`query_campaign`, `query_ad_group`, `query_target`, following `nextToken`) across each configured account's campaigns (budget, `ruleValue`, state, bid strategy, placement/audience/creative adjustments), ad groups (state, `defaultBid`), and targets (state, `bid`).

- **Never mutates and never blocks writes:** The watcher never reverses or modifies anything on Amazon and never holds `AdsService`'s per-profile execution lock while reading. Changes icy executes (or has `IN_FLIGHT`) during a read are reconciled against Ed25519-verified `spend_receipts` (`succeeded` and `unknown`) and fresh `IN_FLIGHT` attempts so they do not produce false alerts.
- **Honest baseline & failure states:** The first full run saves a starting picture and states plainly that earlier changes cannot be known. An incomplete or failed read is recorded as `incomplete` or `check_failed` (never "no changes"), never replaces the saved picture, and continues reporting when the last full check completed.
- **Sealing, deduplication, and alerting:** Saved pictures, watch runs, and findings (`ads_watch_pictures`, `ads_watch_runs`, `ads_outside_changes`) are externally HMAC-SHA256 sealed using `~/.icy/device.key.pem`. Each unexplained difference (what, old, new, when seen) is deduplicated so it alerts only once via icy's configured alert channels (Slack, Telegram, Discord), `/ads`, `GET /v1/ads/outside-changes`, and `icy ads outside-changes`:
  ```bash
  # Read-only offline inspection (verifies external seals via --key-dir)
  icy ads outside-changes --db icy.db --config icy.toml

  # Or query a running loopback gateway live
  icy ads outside-changes --gateway-url http://127.0.0.1:8737
  ```
- **Account user access:** Amazon's published API index has no endpoint to read who has access to an Amazon Ads account. Account user access must be checked by hand in the Amazon Ads console.

## Spend receipts, private GitHub outside copy, and offline verification

Every automatic and approved execution that leaves icy (except `NotSent`) appends an RFC 8785 JCS canonical receipt to `spend_receipts`, hash-chained per `pinned_profile_id` and signed with a dedicated Ed25519 key at `~/.icy/spend_receipt.key` (`0600`, raw JCS bytes without domain prefix). Every sent call also receives icy's own signed audit receipts (`icy audit verify`).

### Outside copy of spend receipts (`[receipts]`)

When icy's existing private GitHub receipt copy (`[receipts]` in `icy.toml`) is configured, icy also copies each profile's newest spend-receipt sequence number and `payload_sha256` head to that **private** repository under:

```text
spend-receipts/<key_id>/<profile_hash>/<YYYY-MM-DD>/<seq:012>-<payload_sha256>.txt
```

- Refuses public repositories.
- Copies **only** the public key ID, a hash of the profile ID (`profile_hash`), sequence number, `payload_sha256`, and timestamp — never account handles, raw profile IDs, campaign/target IDs, or dollar amounts.
- Retries in the background on failure and never blocks a tool call.
- When `[receipts]` is not configured, both `icy doctor` (`receipts_outside_copy`) and the `/ads` page state plainly that there is no outside copy of spend receipts.

### Offline verification CLI

```bash
# Print the agency's Ed25519 spend-receipt public key (base64url)
icy ads public-key

# Export receipts for one client profile as NDJSON
icy ads export-receipts --db icy.db --profile-id 123 --out acme-receipts.jsonl

# Export enrolled operator P-256 public keys (verifies external seals; includes revoked keys for history)
icy ads export-approver-keys --db icy.db --out approver-keys.json

# Brand client verifies offline (zero network access, zero Amazon credentials)
icy ads verify-receipts \
  --packet acme-receipts.jsonl \
  --pubkey-b64url <pubkey> \
  --approver-keys approver-keys.json \
  --profile-id 123 \
  --expect-head <expected_tail_payload_sha256>

# Or compare against the private GitHub outside copy to catch receipts cut off the end
icy ads verify-receipts \
  --packet acme-receipts.jsonl \
  --pubkey-b64url <pubkey> \
  --approver-keys approver-keys.json \
  --check-copy --config icy.toml
```

`icy ads verify-receipts` checks `schema_version`, `algorithm`, `canonicalization`, recomputed `payload_sha256` and `canonical_args_sha256`, strict Ed25519 signatures (`verify_strict`), linear per-profile hash-chain linkage, `approval.challenge_sha256` binding (including seen values), TOTP decrease-only compliance, and (for every hardware approval with a matching key in `--approver-keys`) the operator's ECDSA P-256 hardware signature, `rpIdHash`, `UP=1`, `UV=1`, `BE=0`, `BS=0`, and browser `clientDataJSON`. `icy audit verify` also compares local `spend_receipts` against the outside GitHub copy when `[receipts]` is set up.

Exit codes:

- `0`: every gateway signature, hash chain, decrease-only TOTP check, and every hardware approval signature verified (and outside copy matched when `--check-copy` is used).
- `1`: verification failed (bad signature, tampered args, broken/reordered/duplicated chain, empty packet, unexpected profile, a 6-digit TOTP code used on a budget/bid increase, `--expect-head` mismatch, or receipts missing relative to `--check-copy`).
- `2`: gateway signatures and chains passed, but at least one hardware approval was **not** checked (no matching key in `--approver-keys`) or a TOTP-approved receipt lacked the pre-flight amounts needed to verify decrease-only compliance (`UNKNOWN`).

TOTP decrease approvals do not fail verification (no hardware proof is possible) and are tallied separately in the final report.

**What offline verification does and does not detect:**

- A packet that starts mid-chain (`prev_receipt_sha256 != null` on the first receipt) is reported explicitly on the final line.
- **Receipts cut off the end of a packet only show when `--expect-head` or `--check-copy` is supplied.** Brand clients should pin the latest expected `payload_sha256` head hash out of band or verify against the outside copy.

## HTTP routes and TCP `Host` check

All `/ads` and `/v1/ads/*` routes are restricted to loopback/UDS peers and subject to icy's `Origin` guard, body-size limit, and strict TCP **`Host` header validation**: any TCP request whose `Host` header is missing, duplicated, or not exactly `localhost:<bound_port>`, `127.0.0.1:<bound_port>`, or `[::1]:<bound_port>` is refused with `403 ICY_ADS_FORBIDDEN_HOST`. Unix domain socket requests are unaffected.

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /ads` | Loopback | Plain HTML approval, FIDO2 enrolment, governance, and outside-change UI (`localhost`) |
| `GET /v1/ads/stages` | Admin password | List staged items (`?status=&profile_id=&limit=`) |
| `GET /v1/ads/stages/{id}` | Admin password | Inspect one staged item (`StageDetailView`, incl. seen amounts, highest bid, rule value) |
| `GET /v1/ads/stages/{id}/status` | Agent auth | Agent-scoped status of its own staged item only |
| `POST /v1/ads/stages/{id}/approve` | WebAuthn / CTAP2 / TOTP (decreases only) | Approve and execute a staged item |
| `POST /v1/ads/stages/{id}/reject` | Proof or admin password | Reject a waiting staged item |
| `POST /v1/ads/nonces` | Admin password | Issue a 32-byte single-use server nonce |
| `GET /v1/ads/keys` | Admin password | List enrolled hardware keys |
| `POST /v1/ads/keys/enroll/start` | Admin password (1st key only) | Start attested WebAuthn bootstrap enrolment |
| `POST /v1/ads/keys/enroll/finish` | Ceremony ID | Complete first-key attested WebAuthn enrolment |
| `POST /v1/ads/keys/revoke` | Refused once keys exist | Direct single-key revocation disabled under two-person governance (`403`) |
| `POST /v1/ads/control/freeze` | Loopback only | Activate Amazon Ads freeze (no key needed) |
| `POST /v1/ads/control/unfreeze` | Hardware FIDO2 (1 key) | Clear Amazon Ads freeze (TOTP refused) |
| `POST /v1/ads/control/policies/reload` | Hardware FIDO2 (1 key) | Reload a `cvc5`-proven tightening Cedar tier (loosening refused with `403`) |
| `GET /v1/ads/changes` | Admin password | Governance overview, distinct people, alert status, sealed config status, and changes |
| `GET /v1/ads/changes/{id}` | Admin password | Inspect one governance change |
| `POST /v1/ads/changes/key-enroll/attest/start` | Admin password | Start candidate hardware key attestation (does not activate key) |
| `POST /v1/ads/changes/key-enroll/attest/finish` | Ceremony ID | Finish candidate attestation and compute proposal hash |
| `POST /v1/ads/changes/nonces` | Admin password | Issue single-use 32-byte nonce bound to a governance proposal hash |
| `POST /v1/ads/changes` | Hardware FIDO2 (Proof #1) | Propose adding/revoking a key, loosening Cedar policy, or accepting `icy.toml` |
| `POST /v1/ads/changes/{id}/confirm` | Hardware FIDO2 (Proof #2) | Co-sign (2nd person) or confirm after 24h solo / lost-key wait |
| `POST /v1/ads/changes/{id}/cancel` | Hardware FIDO2 or admin password | Cancel a pending governance change |
| `GET /v1/ads/outside-changes` | Admin password | Outside-change watch status, last full check times, findings, and outside-copy notice |
| `POST /v1/ads/outside-changes/check` | Admin password | Run an immediate read-only outside-change check |
