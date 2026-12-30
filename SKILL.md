---
name: deep-asset-hunt
description: >
  Persistent 1-asset authorized security assessment workflow backed by the deterministic
  `bugbounty-ops/deep-hunt/cli.mjs` v1.1.4 authority (`node:sqlite`, `slot_b_first` blind review
  using GLM 5.3 on Colab G4 + GPT-6.2-Astra on Magpie `:14326`, default floor `P2`).
  Reuses existing engagement state/test accounts (Account A & Account B), resolves test-account
  setup via browser + Gmail MCP, maintains a persistent `/goal` loop rotating across orthogonal
  hypotheses, and stops only when a `P1` or `P2` finding achieves blind dual-consensus `ADVANCE`
  and `REPORT-READY.md` is ready for human review. Triggers: "/deep-asset-hunt", "deep-hunt",
  "deep asset hunt", "1 ativo", "revisao cega", "blind triage".
---

# DEEP ASSET HUNT (v1.1.4) — Persistent P1/P2 Assessment Loop

Work from the DSH workspace root that contains the engagement.

## Stop Condition & Mission
- **Target bar:** `P1` (Critical) or `P2` (High) confirmed by blind dual-model consensus (`ADVANCE` with `--min-floor P2`) and packaged as report-ready (`REPORT-READY.md`) for human review.
- **Persistence:** Enable and maintain native `/goal` continuation (`get_goal` / `update_goal`). Do **not** stop after partial mapping, unauthenticated `401/404` checks, or standalone `P3/P4/P5` observations.
- **Only valid stop conditions:**
  1. `cli.mjs run` returns **`ADVANCE`** (`P1/P1`, `P1/P2`, or `P2/P2` consensus) and `REPORT-READY.md` + clean operator summary are written.
  2. Explicit instruction from the operator to stop or switch targets.
  3. Unrecoverable external program closure or explicit scope disallowance.

## Hard Separation of Powers (Zone 1 vs Zone 2)
1. **CLI is sole authority:** `node bugbounty-ops/deep-hunt/cli.mjs` owns `state.sqlite`, `packet/`, `reviews/`, `decisions`, `REPORT-READY.md`, and `board-snapshot.json`.
   - `routes.json` (`v1.1.4`, `stage_order: "slot_b_first"`, `default_min_floor: "P2"`, `max_clean_rounds: 0`):
     - **Slot B** (`glm-5.3-flash-uncensored-3.05bpw`, Colab G4 `:18102`) evaluates every sealed packet first, blindly.
     - **Slot A** (`gpt-6.2-astra`, direct `:14326`, `reasoning_effort: "low"`) is dispatched blindly on the identical `common_payload_sha256` **only** when Slot B validates `sustentado` at `P1` or `P2` (preserving Slot A quota while keeping 100% blind dual-consensus for `ADVANCE`). Pass `--full` only when explicitly requesting both slots.
2. **Collector boundary:** Write evidence ONLY inside `bugbounty-ops/deep-hunt/data/inbox/<case-id>/` and Zone 1 tracking inside `bugbounty-ops/esteira/engagements/<slug>/state/`.
3. **NEVER:**
   - Write directly to `state.sqlite`, `cases/*/v*/packet/`, or `cases/*/v*/reviews/`.
   - Call reviewer endpoints outside `cli.mjs run` (no side-channel scripts to `:14326`, `:14327`, or `:18102`).
   - Place self-authored rubrics, severity tags, or persuasive conclusions in `claim.*` or `context/`.
   - Place LLM synthesis files in `raw/` (blocked by `LLM_OUTPUT_IN_RAW`).
   - Recycle stale JSONs or synthesize reconstructed `.http` files without real response headers or with parenthetical summaries (blocked by `SYNTHETIC_HTTP_CAPTURE`).
   - Repeat a `root_cause_id` already `ARCHIVE`d on the same asset (blocked by `DUPLICATE_ARCHIVED_ROOT_CAUSE`).
   - Print secrets/tokens/keys in chat, or click final Submit on any platform.

## Phase 0 — Mandatory Engagement Boot & Dual-Account Readiness
Before probing the target, load existing workspace state for the program:
1. Locate `bugbounty-ops/esteira/engagements/<slug>/` (via `bugbounty-ops/lib/engagement-paths.mjs`).
2. Inspect existing state files (without echoing secret values in chat):
   - `state/credentials.local.json`, `state/secrets/*`, `state/ab-matrix.json`, `artifacts/*.har`
   - `state/hypothesis-graph.json`, `state/dead-ends.jsonl`, and `submission-desk/` (to avoid duplicating prior reviewed or archived cases).
3. **Autonomous Account A & Account B readiness:**
   - Verify active authenticated sessions / API keys for **both Account A and Account B** (separate tenants/roles where supported).
   - If a session is missing, expired, or lacks a second test account/API key, resolve it autonomously using `dsh-hyper-browser` (`hb_*`: `dedicated` port `9229`, `isolated` profiles `acct-a`/`acct-b`, or `personal` port `9222` + `sync_cookies`) together with **Gmail MCP** (`mcp__gmailOfficial__*`) to complete email verification links, OTP codes, account confirmation, or password reset flows. Store test-account credentials strictly in `<engagementDir>/state/` (never in chat or git).
   - Fall back to unauthenticated-only testing strictly if a hard external gate (KYC, paid billing card requirement, or CAPTCHA) blocks both accounts after a documented attempt.

## Phase 1 — Initialize Asset & Complete Authenticated Surface Map
1. Confirm scope (`scope-first.mjs` + `afrog-scope.mjs` if using `afrog` MCP) and verify data-destination policy (`magpie_remote,colab_remote`).
```powershell
node bugbounty-ops/deep-hunt/cli.mjs init --program <slug> --asset <1-single-asset> --scope <path-to-scope.json> --allow-dest magpie_remote,colab_remote --min-floor P2 --max-rounds 0
```
2. Complete a real authenticated map of `<1-single-asset>` **before** spending the first Zone 2 call:
   - Authenticated UI/API walk (`hb_*` + HAR), recording owned resource IDs for Account A and Account B in `state/ab-matrix.json`.
   - Frontend JS bundle / OpenAPI / GraphQL contract review for endpoints, roles, and state transitions.
   - Official documentation, role-permission matrices, and scope rules fetched as clean Markdown via `firecrawlLocal` (avoid saving raw HTML shells in `context/`).
   - Scoped `afrog` MCP inventory where permitted by scope policy.
   - Seed `state/hypothesis-graph.json` with concrete `P1/P2` hypotheses across distinct domains (feeds the live `Z1` funnel in `dsh-hunt-live`).

## Phase 2 — Persistent Strategy & Hypothesis Rotation Loop
Maintain `/goal` active and rotate across orthogonal assessment lenses. Never stall on a single endpoint or repeat an archived `root_cause_id`:

1. **Cross-Tenant / Multi-Account A x B Isolation:** verify object lifecycle boundaries (read, batch/list, export/download, update/cross-link, delete/archive, clone/nested objects) across Account A and Account B resources.
2. **Role Hierarchy & Revocation Lifecycle:** verify privilege separation between low-privilege roles (`readonly`/`viewer`/`analyst`) and administrative actions, plus post-revocation token/session/API-key invalidation.
3. **Billing, Entitlement & State-Machine Integrity:** verify plan limits, pricing/tax/quota invariants, idempotency/concurrency consistency, and order/checkout state transitions with real cross-principal or financial impact.
4. **Auth, OAuth/SSO & Session Binding:** verify tenant binding, scope enforcement, callback validation, account-linking, and recovery/session-lifecycle invariants.
5. **Integrations, Webhooks, Connectors & Parsers:** verify outbound destination restrictions, webhook authenticity/replay handling, connector isolation, and structured input parsers.
6. **API Contract Drift & Legacy Surfaces:** compare client bundles/SDKs against documented endpoints, versioned routes, method handling, and GraphQL mutations.
7. **High-Impact Client-Side Trust Boundaries:** verify stored/DOM injection or cross-origin messaging flaws that directly impact authenticated admin/account integrity.
8. **Chain Synthesis (`chain_fuel` -> P1/P2):** log every `P3/P4/P5` or partial behavioral anomaly as `status: "chain_fuel"` in `state/hypothesis-graph.json` and actively evaluate 2-step or 3-step combinations that reach concrete `P1/P2` impact.

## Phase 3 — Pre-Zone-2 Entry Bar & Authentic Evidence Packaging
Do **not** call `cli.mjs run` for:
- Standalone unauthenticated `401/404/OPTIONS`, generic error messages, or missing hardening headers.
- Own-account-only (`self-action` / `self-checkout`) edits where the same principal created and modified the resource with no cross-principal boundary violation.
- Documented sandbox mock behavior (`psp_mock`, test fixtures).
- Stale captures recycled from prior engagements or hand-reconstructed `.http` summaries.

When a fresh **P1 or P2** candidate (or compound chain) is reproduced live, deposit into `bugbounty-ops/deep-hunt/data/inbox/<case-id>/`:
- `raw/*.http` / `raw/*.json` — fresh verbatim wire captures (complete HTTP status line + real server response headers + exact response body), including at least one `supporting` capture and one `negative_control` or `contradictory` capture.
- `context/scope.json`, `context/SCOPE.md`, and clean Markdown vendor/role documentation.
- `draft.json` with a new, unique `root_cause_id`, neutral factual `claim`, exact verbatim `excerpt`s, and `context_sources`.

## Phase 4 — Zone 2 Dispatch, Follow-Up & Report-Ready Handoff
```powershell
node bugbounty-ops/deep-hunt/cli.mjs run --case <case-id>
```
Act deterministically on the CLI result:
- **`ADVANCE` (`P1/P2` Dual Consensus):** The CLI automatically writes `REPORT-READY.md` in the sealed version directory. Prepare the complete sanitized report package referencing verified `OBS-*`/`CTX-*` IDs and `decision.json`, **stop the loop**, and hand off to the operator (never click final Submit).
- **`HOLD` (`SLOT_B_INSUFFICIENT_EVIDENCE` / `SLOT_B_BELOW_TARGET_FLOOR` / `VERDICT_DIVERGENCE`):** Read `decision.json` `followups[]`. Collect the exact missing fact or escalate/chain `P3` to `P1/P2` (cap revisions on one hypothesis at 2-3 versions; if the impact ceiling remains `< P2`, record as `chain_fuel` in `hypothesis-graph.json` and immediately rotate to the next orthogonal lens in Phase 2).
- **`HOLD` (`INCOMPLETE_REVIEWS`, e.g., temporary Slot A rate limit):** Keep the candidate logged and **continue the Phase 2 loop** on fresh orthogonal hypotheses via Slot B (`GLM 5.3` G4); re-run `cli.mjs run --case <case-id>` once Slot A reopens (Slot B cache is automatically reused on identical `packet_sha256`).
- **`ARCHIVE`:** Record the dead end in `state/dead-ends.jsonl` / `hypothesis-graph.json` and immediately rotate to a fresh orthogonal strategy lens in Phase 2.
- **`MODEL_DECLINED`:** Terminal fail-closed state; never retry to bypass. Report directly to the operator.

Check live status at any point:
```powershell
node bugbounty-ops/deep-hunt/cli.mjs status --asset-id <program>::<asset>
```
