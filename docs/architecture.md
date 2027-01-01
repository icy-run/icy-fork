# Architecture

`icy` is a local-first, fail-closed Reference Monitor and Runtime Authorization gateway for autonomous AI agents. Agents connect to `icy-local` over loopback HTTP (`127.0.0.1:8737/mcp`), a local Unix domain socket, or the built-in tool hook (`icy hook`), and `icy` mediates every tool call before forwarding to configured `stdio` or HTTP MCP upstreams.

For the archived v0.1 design notes, see [`docs/archive/SPEC-v0.1.md`](./archive/SPEC-v0.1.md). For configuration syntax, see [`docs/config.md`](./config.md).

---

## 1. Workspace Layout

The Cargo workspace (`Cargo.toml`) is organized into focused library crates under `crates/` and the loopback gateway binary under `bins/icy-local`:

| Crate / Binary | Path | Responsibility |
| --- | --- | --- |
| `icy-types` | `crates/icy-types` | Core wire types (`CanonicalCall`, `Verdict`, `TaintState`, `AuditRow`, `ApprovalEvent`, `HeldAction`, `IntentIR`), strict `#[serde(deny_unknown_fields)]` contracts, and JSON Schema exporter (`schemas/*.schema.json`). |
| `icy-canon` | `crates/icy-canon` | Ring-0 canonicalization: path resolution (`openat2` / root containment), URL/PSL/SSRF classification, shell parsing, exact `Decimal` monetary extraction, owner scope checks, and MCP tool schema pinning. |
| `icy-config` | `crates/icy-config` | `icy.toml` parser/validator, `[[rules]]` and `[[temporal_rules]]` compilation to Cedar v4.16.0 policies and parameterized read-only SQLite queries, and load-time `cedar-policy-symcc` floor containment proofs (`cvc5`). |
| `icy-pdp` | `crates/icy-pdp` | Deterministic Policy Decision Point: Cedar v4.16.0 authorization, compiled SQLite temporal rules, 2-axis taint lattice resolution, Rule-of-Two escalation, sliding-window spend caps, and per-agent/per-tool action budgets (`LoopBrake`). |
| `icy-store-sqlite` | `crates/icy-store-sqlite` | Local SQLite WAL persistence (`crates/icy-store-sqlite/migrations/0001_initial.sql` through `0017_amazon_ads_watch.sql`): append-only `audit_log` & `call_outcomes`, taint ledgers, spend ledger, tool schema pins, held/staged actions, receipts, and recipient erasure (`docs/recipient-erasure.md`). |
| `icy-approve` | `crates/icy-approve` | Ed25519 signature verification for approvals and freezes, scoped approval leases, approval coalescing, fatigue caps, and BiDi/ANSI-safe display escaping. |
| `icy-vault` | `crates/icy-vault` | In-memory (`zeroize`-backed) Sealed Handles (`{{ICY_REF:...}}`), sink-checked secret isolation, redaction, and decoy canary tripwires. |
| `icy-receipt` | `crates/icy-receipt` | Hash-chained, RFC 8785 JCS canonicalized, Ed25519-signed receipts for decisions, calls, outcomes, approvals, freezes, and erasures (`docs/receipts.md`). |
| `icy-sandbox` | `crates/icy-sandbox` | OS confinement for local `stdio` MCP upstreams (Linux Landlock/seccomp, macOS Seatbelt, Windows Job/sandbox restrictions). |
| `icy-decider` | `crates/icy-decider` | Optional monotone semantic risk decider (`ModelProvider` trait, StruQ sentinel escaping & overlapping chunking, local fast-tier and HTTP router two-tier cascade, CUSUM drift tracking, circuit breaker, budget guard). |
| `icy-intent` | `crates/icy-intent` | Structured session intent compilation (`IntentIR`), back-translation summaries, and offline SymCC floor-containment verification. |
| `icy-guard` | `crates/icy-guard` | Domain-specific spend and governance guardrails (including the Amazon Ads MCP guard, FIDO2/TOTP verification, and outside-change reconciliation; see `docs/amazon-ads.md`). |
| `icy-ml-types` | `crates/icy-ml-types` | Shared offline/local telemetry feature schemas and `schemas/local_ml.sql`. |
| `icy-ml-fixtures` | `crates/icy-ml-fixtures` | Deterministic synthetic fixtures for local telemetry and schema tests. |
| `icy-local` | `bins/icy-local` | The `icy` CLI and loopback MCP gateway (`127.0.0.1:8737/mcp`), `stdio`/HTTP upstream manager, `icy hook`, approval adapters (Telegram, Discord, Slack, outbound WSS relay), incident export, pin diff, and offline replay. |

---

## 2. Monotone Verdict Lattice & 7-Step Hot Path

Every tool call evaluated by `bins/icy-local/src/gateway.rs` traverses a fail-closed, strictly monotone pipeline where `Allow < Ask < Deny`. Downstream layers may only preserve or escalate a verdict (`final = max(ring0, pdp, decider)`); no downstream check, error, or timeout can ever downgrade `Ask` or `Deny` to `Allow`.

1. **Freeze Latch (`FreezeLatch`)**: Checks active `Global`, `Device`, `Agent`, and `Session` freezes in memory and on disk (`~/.icy/freeze_state.json`). A matching freeze immediately returns `Verdict::Deny`.
2. **Ingress Auth & JSON-RPC Gate**: Authenticates callers via constant-time SHA-256 bearer token lookup (`[agents.<id>]` or SQLite `agent_tokens`) or Unix socket peer credentials, enforces loopback `Origin`/`Host` guards, and checks pinned upstream tool schemas (`ToolPinRegistry`).
3. **Ring-0 Canonicalization (`icy-canon`)**: Resolves real filesystem targets beneath `allowed_roots`, normalizes URLs and blocks SSRF/special-use IP ranges, parses shell commands, extracts exact `Decimal` monetary amounts, and checks for undeclared free-text fields or tool schema drift ("rug-pull" detection).
4. **Deterministic PDP (`icy-pdp`)**:
   - Joins session taint, persistent artifact taint, and incoming taint across two orthogonal axes: `TrustLevel` (`Trusted` / `Untrusted`) and `SensitivityLevel` (`Public` / `Sensitive`).
   - Runs compiled, strictly read-only parameterized SQLite temporal queries (`[[temporal_rules]]`) and enforces `[loop_brake]` action/refusal budgets.
   - Evaluates exact `Decimal` sliding-window spend caps and new-payee gates.
   - Executes Cedar v4.16.0 authorization (`forbid` overrides `permit`, fail-closed default) plus explicit Rust defense-in-depth floors (including the Rule-of-Two gate when an agent or team holds both `Untrusted` and `Sensitive` taint).
5. **Optional Semantic Decider (`icy-decider`)**: Off by default (`[decider] mode = "off"`). In `"shadow"` mode it records risk scores without escalating; in `"enforce"` mode it can escalate `Allow` to `Ask`/`Deny` or `Ask` to `Deny`, failing closed on errors or timeouts.
6. **Human-in-the-Loop Approval (`icy-approve`)**: When the effective verdict is `Ask`, routes a redacted approval request to the configured channel (Telegram, Discord, Slack, or paired cloud relay), enforces 15-minute fatigue caps and `on_no_approver` behavior (`"deny"`, `"stage"`, or `"wait"`), and verifies Ed25519 signatures bound to the canonical call digest.
7. **Upstream Dispatch, Taint Propagation & Signed Audit**: Forwards allowed calls to the upstream MCP server (applying `[sealed_handles]` unsealing only to allowed sinks and scanning responses for canaries), monotonically updates session/artifact taint, commits the append-only SQLite `audit_log` + `call_outcomes` rows, and writes a signed hash-chained receipt (`icy-receipt`).

---

## 3. SQLite Ledger, Signed Receipts & Privacy

- **Append-only audit integrity**: SQLite triggers in `crates/icy-store-sqlite/migrations/0001_initial.sql` and `0006_call_outcomes.sql` enforce append-only `audit_log` and `call_outcomes` tables with monotone verdict invariants.
- **Tamper-evident receipts**: Every decision, call start, outcome, owner approval, freeze, and erasure is chained and signed with the local Ed25519 key (`docs/receipts.md`) and verified offline via `icy audit verify`.
- **Redacted forensics & erasure**: `icy incident export` (`docs/incident-export.md`) and `icy replay` (`docs/pin-diff-replay.md`) open `icy.db` read-only and replace names with keyed HMAC-SHA256 labels by default. `icy erase-recipient` (`docs/recipient-erasure.md`) scrubs a specific recipient email from mutable tables while appending a verifiable erasure entry to `erasure_log`.

---

## 4. Schemas & Conformance

- **JSON Schemas**: All wire and audit structs in `crates/icy-types` export canonical JSON Schemas under `schemas/` (`cargo run -p icy-types --bin export-schemas`), verified in CI by `crates/icy-types/tests/schema_parity.rs`.
- **Conformance Fixtures**: `conformance/` preserves language-neutral JSON contract vectors from v0.1 (see `conformance/README.md` for their exact historical scope). Current behavioral verification lives in each crate's integration test suite under `crates/*/tests/` and `bins/icy-local/tests/`.
