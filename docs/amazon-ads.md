# Amazon Ads MCP guard

The Amazon Ads guard puts deterministic Cedar spend limits, live pre-flight checks, hardware FIDO2 approvals, and offline-verifiable signed spend receipts in front of Amazon Ads MCP write tools.

It is **off by default**. If `icy.toml` has no `[amazon_ads]` section, icy behaves identically to before and none of the `/ads` or `/v1/ads/*` routes are active.

> **Important (live Amazon response schemas):** Amazon's public MCP docs specify the request formats for campaign management, not the response shapes. All response parsing is isolated in `bins/icy-local/src/ads/client.rs` (`response_parser`) and is **untested against live Amazon endpoints**. Unexpected or ambiguous shapes fail closed (`DENY` on reads; `UNKNOWN` counted in the 24-hour ledger on writes).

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

1. **`auto.cedar`** (automatic execution): enforces hard forbids (global freeze, pinned profile match on both header and resource, no campaign deletes, no budget increase with `< 14` days of supply or missing Buy Box) and permits narrow safe updates (allowlisted portfolio, budget within configured min/max, delta within `-30%` to `+20%`, rolling 24h positive increase `<= 25%`; or bid `>= $0.10` and `<= max_cpc_cents`, `|delta| <= 15%`, `0` prior updates in 24h, `>= 15` 14-day clicks).
2. **`stage.cedar`** (human approval required): mirrors every hard forbid (including low stock / lost Buy Box) and permits elevated changes up to `+100%` daily budget delta (within configured min/max and portfolio allowlist) and elevated target bid updates (within `$0.10..=max_cpc_cents`).

Any Cedar evaluation error in either tier is an immediate hard deny (Cedar skips erroring `forbid` rules, so icy treats any error diagnostic as a refusal). Every policy carries a unique `@id`.

Both embedded tiers and every hot-reloaded tier must pass formal `cedar-policy-symcc` + `cvc5` proofs establishing across all applicable request environments that:

- `postdelete_campaign` is never allowed,
- writes under `global_freeze == true` are never allowed,
- writes where `header_profile_id` or `resource.profile_id` differs from `principal.pinned_profile_id` are never allowed, and
- budget increases with `min_asin_days_of_supply < 14` or `has_buy_box == false` are never allowed.

## Execution safety, staging, and crash recovery

- **Per-profile serialization:** icy holds one async lock per `pinned_profile_id` continuously from live pre-flight read through writing the spend receipt and 24-hour ledger, for both automatic and approved calls. Two concurrent changes cannot both slip past the 24-hour limit.
- **Staged calls:** When a call needs human approval, icy persists a `PENDING` row in `stage_outbox` and returns error code `ICY_ACTION_STAGED` with `stage_id`. The agent can check the status of its own staged item at `GET /v1/actions/{stage_id}` or `GET /v1/ads/stages/{stage_id}/status` without seeing any other agent's items.
- **Approval sequence (`POST /v1/ads/stages/{stage_id}/approve`):**
  1. Load the row; verify `PENDING`, unexpired, intact `challenge_sha256`, and matching active policy/schema hashes.
  2. Verify the proof (`webauthn`, `ctap2`, or `totp`), immediately committing single-use replay protection (server nonce + monotonic hardware counter, or matched TOTP 30-second window) in its own transaction.
  3. Take the per-profile lock; re-read live Amazon values, retail context, freeze state, and 24-hour ledger; verify the agent is still allowed and both Cedar tiers pass. A policy or freeze refusal here leaves the item `PENDING` and explains why.
  4. Atomically claim `PENDING -> APPROVED` (`WHERE status = 'PENDING' AND expires_at > now`) and write an `IN_FLIGHT` row to `mutation_attempts` (plus icy's own signed `sent` receipt). Zero rows changed stops immediately.
  5. Send the single write to Amazon.
  6. Atomically write the canonical spend receipt, 24-hour ledger entry, and final status (plus icy's own signed `result` and `decision` receipts).
- **Unknown outcomes and startup recovery:**
  - Definitely not sent (`NotSent`): marked `FAILED`, no spend receipt, no ledger entry.
  - Explicitly refused by Amazon (`Refused`, including HTTP 4xx, MCP `isError`, or per-item errors): marked `FAILED`, signed `failed` spend receipt written, no ledger entry.
  - Ambiguous outcome (`Unknown`: timeout, HTTP 408/5xx, truncated/unreadable reply, or process crash mid-flight): marked `UNKNOWN`, signed `unknown` spend receipt written, and **counted** in `mutation_ledger_24h`. Never resent. On startup, icy automatically recovers any `IN_FLIGHT` attempts and orphaned `APPROVED` stages to `UNKNOWN` the same way.
- **Automatic calls** (`AUTO_ALLOWED`) follow the same `IN_FLIGHT` attempt, spend receipt (`tier = "auto"`, `decision = "AUTO_ALLOWED"`, `approval = null`), 24-hour ledger, and icy audit receipt path.

## Approvers and hardware security keys

Three approval methods are supported for staged items:

1. **Browser hardware security key (WebAuthn):** Open `http://localhost:<port>/ads` (requests to `127.0.0.1` or `[::1]` redirect to `localhost` so browser WebAuthn and USB CTAP2 share one Relying Party ID, `"localhost"`).
   - **Attested enrolment:** Requires `[amazon_ads.security_keys]` (`attestation_ca_file` + non-empty `allowed_aaguids`). Unattested, self-attested, non-ES256, or synced passkeys (`BE=1` / `BS=1`) are refused.
   - **Bootstrap & rotation:** Enrolling the very first key requires the admin password (`~/.icy/admin.token` or `ICY_ADMIN_TOKEN`). Enrolling any additional key or revoking a key requires touching an already-enrolled hardware key.
   - **External row sealing:** Every `fido2_credentials` row is HMAC-SHA256 sealed using a key derived from `~/.icy/device.key.pem` outside `icy.db`, so write access to SQLite cannot inject or alter a key.
   - **Replay protection:** Every assertion uses a fresh 32-byte single-use server nonce (5-minute TTL, bound to purpose, subject, and approver, burned before signature/counter checks) and enforces `rpIdHash == SHA-256("localhost")`, `UP=1`, `UV=1`, `BE=0`, `BS=0`, and a single conditional monotonic `sign_count` update.
2. **Direct USB security key (CTAP2):**
   ```bash
   icy ads approve <stage_id> --approver <approver_id>
   ```
   Fetches the staged item from `http://127.0.0.1:8737` (non-loopback URLs are refused), displays the account, entity, old and new amounts, independently recomputes `canonical_args_sha256` and `challenge_sha256`, requests a fresh nonce, prompts for the PIN without terminal echo (there is no `--pin` flag), and submits the hardware assertion.
   - Direct USB HID support (`ctap-hid-fido2`) is behind the off-by-default Cargo feature `usb-fido2` because `hidapi` requires `libudev` and breaks static musl builds. Without that feature—or on Windows, where raw USB FIDO2 requires Administrator—`icy ads approve` prints the `http://localhost:<port>/ads` browser URL instead.
3. **TOTP fallback (staged items only):**
   - Secrets live in `~/.icy/totp_secrets.json` (`0600`, never in `icy.db`, never logged).
   - Verification checks steps `-1`, `0`, `+1` individually with `skew = 0` and immediately commits the exact matched 30-second window start in `totp_used_windows` (reusing a code in the same or next window is refused).
   - Five wrong codes within 15 minutes lock out the approver in SQLite (`totp_failures`), surviving restarts.
   - TOTP is **always refused** (`403 Forbidden`) for control actions.

## Control actions (hardware key only)

- **Freeze:** `POST /v1/ads/control/freeze` (loopback peer only; no key or password needed) sets `runtime_state.global_freeze = 1`. A global `icy freeze` sets `runtime_state.global_freeze = 1` as well when `[amazon_ads]` is enabled.
- **Unfreeze:** `icy unfreeze` (admin password) clears icy's general `FreezeLatch`, but does **not** clear `runtime_state.global_freeze`. Only `POST /v1/ads/control/unfreeze` with a hardware FIDO2 assertion over a fresh server nonce clears the Amazon Ads freeze.
- **Policy hot-reload:** `POST /v1/ads/control/policies/reload` accepts a replacement `auto` or `stage` Cedar source signed by a hardware key over `(tier, SHA-256(policy_src), nonce)`. icy validates the policy strictly against the schema, verifies unique `@id`s, runs every `cvc5` safety proof (failing closed if `cvc5` is unavailable), persists it atomically with its proof and device seal under `~/.icy/ads-policies/`, and swaps the single immutable bundle in memory. Any older waiting stage items become unapprovable because `policy_bundle_sha256` changed. On restart, persisted policies are re-verified; tampering or a failed proof enters a fail-closed deny state for all Ads writes instead of falling back to defaults.

## Spend receipts and offline verification

Every automatic and approved execution that leaves icy (except `NotSent`) appends an RFC 8785 JCS canonical receipt to `spend_receipts`, hash-chained per `pinned_profile_id` and signed with a dedicated Ed25519 key at `~/.icy/spend_receipt.key` (`0600`, raw JCS bytes without domain prefix). Every sent call also receives icy's own signed audit receipts (`icy audit verify`).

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
```

`icy ads verify-receipts` checks `schema_version`, `algorithm`, `canonicalization`, recomputed `payload_sha256` and `canonical_args_sha256`, strict Ed25519 signatures (`verify_strict`), linear per-profile hash-chain linkage, `approval.challenge_sha256` binding, and (for every hardware approval with a matching key in `--approver-keys`) the operator's ECDSA P-256 hardware signature, `rpIdHash`, `UP=1`, `UV=1`, `BE=0`, `BS=0`, and browser `clientDataJSON`.

Exit codes:

- `0`: every gateway signature, hash chain, and every hardware approval signature verified.
- `1`: verification failed (bad signature, tampered args, broken/reordered/duplicated chain, empty packet, unexpected profile, or `--expect-head` mismatch).
- `2`: gateway signatures and chains passed, but at least one hardware approval was **not** checked because no matching key was supplied in `--approver-keys`.

TOTP approvals do not fail verification (no hardware proof is possible) and are tallied separately in the final report.

**What offline verification does and does not detect:**

- A packet that starts mid-chain (`prev_receipt_sha256 != null` on the first receipt) is reported explicitly on the final line.
- **Receipts cut off the end of a packet only show when `--expect-head` is supplied.** Brand clients should pin the latest expected `payload_sha256` head hash out of band.

## HTTP routes

All routes are restricted to loopback/UDS peers and subject to icy's `Origin` guard and body-size limit:

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /ads` | Loopback | Plain HTML approval and FIDO2 enrolment UI (`localhost`) |
| `GET /v1/ads/stages` | Admin password | List staged items (`?status=&profile_id=&limit=`) |
| `GET /v1/ads/stages/{id}` | Admin password | Inspect one staged item (`StageDetailView`) |
| `GET /v1/ads/stages/{id}/status` | Agent auth | Agent-scoped status of its own staged item only |
| `POST /v1/ads/stages/{id}/approve` | WebAuthn / CTAP2 / TOTP proof | Approve and execute a staged item |
| `POST /v1/ads/stages/{id}/reject` | Proof or admin password | Reject a waiting staged item |
| `POST /v1/ads/nonces` | Admin password | Issue a 32-byte single-use server nonce |
| `GET /v1/ads/keys` | Admin password | List enrolled hardware keys |
| `POST /v1/ads/keys/enroll/start` | Admin password (1st key) / enrolled key (after) | Start attested WebAuthn enrolment |
| `POST /v1/ads/keys/enroll/finish` | Ceremony ID | Complete attested WebAuthn enrolment |
| `POST /v1/ads/keys/revoke` | Enrolled key | Revoke an enrolled hardware key |
| `POST /v1/ads/control/freeze` | Loopback only | Activate Amazon Ads freeze (no key needed) |
| `POST /v1/ads/control/unfreeze` | Hardware FIDO2 only | Clear Amazon Ads freeze (TOTP refused) |
| `POST /v1/ads/control/policies/reload` | Hardware FIDO2 only | Verify (`cvc5`), persist, and reload a Cedar tier |
