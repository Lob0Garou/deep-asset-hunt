# deep-asset-hunt

[![tests](https://github.com/Lob0Garou/deep-asset-hunt/actions/workflows/tests.yml/badge.svg)](https://github.com/Lob0Garou/deep-asset-hunt/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A one-asset, persistent security-assessment loop that refuses to let a model call its own work a
finding. The collector writes evidence into an inbox; a CLI seals that evidence into an immutable
packet; two reviewers see the identical bytes **without** the claim's severity, verdict, or
history; and a decision engine only returns `ADVANCE` when both independently say the same
reportable thing at or above the target floor.

Measured 2026-12-10 on `node v24` against real program assets: 3 cases, 11 reviewer calls, 6
decisions, 0 advances. That last number is the honest one and is discussed under **Known state**.

## Why the shape is unusual

Most "AI finds bugs" pipelines fail at the same place: the model that formed the hypothesis is
also the one that grades it. This one separates four powers that are normally fused.

```
collector        writes ONLY to data/inbox/<case-id>/
   |
   v
cli.mjs seal     confines, sanitizes, strips forbidden fields, seals -> packet + SHA-256
   |
   v
slot B           blind review #1 (cheap, uncensored, local)         <- runs FIRST
   |
   v  pass gate    only sustentado at/above floor reaches slot A
slot A           blind review #2 (independent model, identical bytes) <- quota preserved
   |
   v
decideVersion    ADVANCE | HOLD | ARCHIVE | MODEL_DECLINED
```

Four things enforce that separation in code rather than in prose:

**Blindness by stripping, not by asking.** `stripForbiddenBlindFields` recursively deletes
verdict, severity, tier and historical keys from the packet before it is rendered. The prompt
never contains the conclusion, so the reviewer cannot be anchored by it.

**Payload parity across adapters.** Each slot's outbound body is hashed to
`common_payload_sha256` and the two hashes must match. Without this, "dual consensus" is two
models reading two different texts — which is indistinguishable from agreement.

**No silent fallback, checked on the response.** The engine parses the model name out of the
reply and, on mismatch with the requested model, fails closed to `MODEL_DECLINED` with **zero**
retries. A router that quietly swaps in a different model cannot survive this.

**Structural evidence gates.** `ingestAndSealCase` refuses a case for any of: path traversal,
symlink escape, an LLM-written file in `raw/`, a parenthetical or reconstructed `.http` capture,
a broken excerpt that is not verbatim in its source, a fabricated `OBS-*`/`CTX-*` reference, a
fabricated policy citation, a missing negative control, a reused archived root cause, or an
unredacted secret surviving sanitization. Each of those is a `lint_errors` code, not an opinion.

## Layout

| path | what it is |
|---|---|
| `SKILL.md` | The operating skill: phases, the two-zone rule, the rotation lenses, and the stop condition. |
| `engine/cli.mjs` | `init` / `run` / `status`. Sole owner of `state.sqlite`, `packet/`, `reviews/`, `REPORT-READY.md`. |
| `engine/packet-builder.mjs` | Inbox ingestion, confinement, sanitization, sealing, evidence lint. |
| `engine/blind-review.mjs` | Slot dispatch, privacy destination gate, parity, resume, retry, decline detection. |
| `engine/decision-engine.mjs` | Rubric prompt, verdict parsing, `decideSlotBGate`, `decideVersion`. |
| `engine/state-store.mjs` | SQLite schema, migrations, atomic writes. |
| `engine/sanitizer.mjs` | Secret/PII redaction with a residual re-check. |
| `engine/telemetry.mjs` | Event log, board snapshot, live status. |
| `engine/calibrate.mjs` | Replay of historical cases as a sealed, blind corpus. |
| `engine/routes.json` | Slots, policy, endpoints, versions. |
| `engine/deep-hunt.test.mjs` | 9 tests over the invariants above. |
| `tools/check-staged.mjs` | Local publication check over the staged Git index. |
| `tools/check-staged.test.mjs` | 4 tests over the publication guard. |

Node 20+ (needs `node:sqlite`, so realistically 22+). Built-ins only: no `package.json`, no
install step, no network in the test suite.

## Running it

```powershell
$env:NODE_OPTIONS='--test-isolation=none'
node --test engine/deep-hunt.test.mjs tools/check-staged.test.mjs
```

```
ℹ tests 13   ℹ pass 13   ℹ fail 0
```

Note: the calibration test early-returns when no historical corpus is present. This repository
ships without one, so that test passes by vacuous truth rather than by exercising 10 cases. It
takes ~0.4 ms here versus ~340 ms against a populated corpus. Point it at your own data to make
it real. The publication-guard tests build temporary Git repositories and need no captured data.

Initialize an asset and run a case:

```powershell
node engine/cli.mjs init --program <slug> --asset <one-asset> --scope <scope.json> `
  --allow-dest magpie_remote,colab_remote --min-floor P2 --max-rounds 0

# deposit evidence into data/inbox/<case-id>/, then:
node engine/cli.mjs run --case <case-id>
node engine/cli.mjs status --asset-id <program>::<asset>
```

`engine/routes.json` ships with the author's local endpoints (`127.0.0.1:14326`, `:18102`) and
two machine-local paths (`credentials_path`, `cordis_patch_path`). Point them at your own
gateways and files before running.

## Known state

Recorded from the runs on disk, not from intent.

**Slot B is required and can be absent.** Under `stage_order: "slot_b_first"` the cheap reviewer
gates the expensive one. If Slot B's endpoint is down, every case resolves to
`HOLD / INCOMPLETE_REVIEWS` and can never reach `ADVANCE`. An error on *either* slot produces
`INCOMPLETE_REVIEWS` — a `HTTP 429` on Slot A did exactly this to case 3 at 2.2 s.

**The quota-saving gate has not yet been demonstrated on data.** `decideSlotBGate` correctly
returns `passToSlotA: false` unless Slot B says `sustentado` at or above the floor. In the four
recorded versions of case 1, Slot A ran all four times, including three where Slot B said
`insuficiente` or `abaixo_do_piso`. Either those runs predate the gate or the gate was not
engaged; `slotAQuotaSaved` has never been `true` on disk.

**The floor that ran was not the floor documented.** Both recorded assets carry
`{"min_floor":"P3"}` while `routes.json` declares `default_min_floor: "P2"`. A `sustentado/P3`
therefore reached Slot A instead of being held as chain fuel. Two sources of truth for one
number is a bug waiting to happen.

**One reviewer can veto indefinitely.** Across four versions Slot B moved
`insuficiente → abaixo_do_piso → insuficiente → sustentado P3`, while Slot A stayed `insuficiente`
at confidence 0.93–0.96 every time. Dual consensus needs both, so a consistently conservative
reviewer is a permanent veto no amount of additional evidence overturns. Whether that is
correctness or deadlock depends on which reviewer you trust — but it is structural, not
incidental.

## Not in this repository

`data/` is excluded on purpose. It holds live wire captures against real third-party program
assets, a pre-disclosure proof-of-concept, program scope dumps, and the SQLite state of an
engagement. Publishing it would disclose a third party's unpatched behaviour and is the exact
category of material the collector/engine separation exists to keep contained. Git ignores
these paths by default. The [local publication check](docs/publication.md) also rejects
forced additions of ignored files when installed.

Bring your own `data/`. The engine creates it.

## Status

The recorded engine suite is 9/9 and includes one calibration test that does no work without a
corpus. Without a corpus, at most eight engine tests exercise assertions; the publication guard
adds 4/4. Combined: 13/13. The project has not been reviewed by anyone but its author, has never
produced an `ADVANCE`, and depends on two local gateways that are not part of this repo. Treat the
invariants as the deliverable and the finding pipeline as unproven.

---

## License

MIT © 2026 Yuri Queiroz. See [LICENSE](LICENSE).
