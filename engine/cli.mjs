#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RUBRIC_VERSION } from './decision-engine.mjs';
import { ingestAndSealCase } from './packet-builder.mjs';
import { loadRoutes, runBlindReview } from './blind-review.mjs';
import { openStore } from './state-store.mjs';
import { runCalibration } from './calibrate.mjs';
import { createTelemetry, runTui } from './telemetry.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_DATA_DIR = path.join(HERE, 'data');
const DEFAULT_ROUTES_PATH = path.join(HERE, 'routes.json');

function parseArgs(argv) {
  const cmd = argv[0] || 'help';
  const flags = {};
  const positional = [];
  for (let i = 1; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positional.push(tok);
    }
  }
  return { cmd, flags, positional };
}

function resolvePaths(flags) {
  const dataDir = path.resolve(flags['data-dir'] || DEFAULT_DATA_DIR);
  const routesPath = path.resolve(flags.routes || DEFAULT_ROUTES_PATH);
  return {
    dataDir,
    routesPath,
    dbPath: path.join(dataDir, 'state.sqlite'),
    snapshotPath: path.join(dataDir, 'board-snapshot.json'),
    inboxRoot: path.join(dataDir, 'inbox'),
    casesRoot: path.join(dataDir, 'cases'),
  };
}

function makeAssetId(program, asset) {
  const p = String(program || 'default').toLowerCase().replace(/[^a-z0-9._-]+/g, '-');
  const a = String(asset || 'asset').toLowerCase().replace(/[^a-z0-9._-]+/g, '-');
  return `${p}::${a}`;
}

function writeReportReadyHandoff({ caseRootDir, assetRec, caseId, versionRecord, runRes }) {
  const verDir = path.dirname(versionRecord.packetDir);
  const manifestPath = path.join(versionRecord.packetDir, 'manifest.json');
  const manifest = fs.existsSync(manifestPath) ? JSON.parse(fs.readFileSync(manifestPath, 'utf8')) : {};
  const revA = (runRes.reviews || []).find((r) => r.slot === 'reviewer_a');
  const revB = (runRes.reviews || []).find((r) => r.slot === 'reviewer_b');
  const outPath = path.join(verDir, 'REPORT-READY.md');
  const md = [
    `# REPORT-READY HANDOFF — ${caseId} (v${String(versionRecord.version).padStart(4, '0')})`,
    '',
    `- **Status:** \`ADVANCE\` (Dual Blind Consensus Verified — Ready for Operator Review & Submission)`,
    `- **Asset:** \`${assetRec.assetId}\` (\`${assetRec.asset}\`)`,
    `- **Target Floor:** \`${assetRec.policy?.min_floor || 'P2'}\``,
    `- **Root Cause ID:** \`${manifest.root_cause_id || '-'}\``,
    `- **Decision:** \`${runRes.decision?.reason || '-'}\``,
    `- **Packet SHA-256:** \`${versionRecord.packetSha256}\``,
    `- **Payload Parity:** \`${runRes.payloadParityOk ? 'OK' : 'MISMATCH'}\``,
    '',
    '## Claim (Sanitized)',
    `- **Summary:** ${manifest.claim?.summary || '-'}`,
    `- **Guarantee Violated:** ${manifest.claim?.guarantee_violated || '-'}`,
    `- **Impact Hypothesis:** ${manifest.claim?.impact_hypothesis || '-'}`,
    '',
    '## Blind Reviewer Consensus',
    ...(revA
      ? [
          `- **Slot A (\`${revA.actualModel || revA.requestedModel}\`):** \`${revA.verdict}/${revA.impactTier}\` (confidence=${revA.parsed?.confidence ?? '-'}, refs=${(revA.parsed?.refs || []).join(', ')})`,
          `  - Summary: ${revA.parsed?.summary || '-'}`,
          `  - Strongest Objection: ${revA.parsed?.strongest_objection || '-'}`,
        ]
      : []),
    ...(revB
      ? [
          `- **Slot B (\`${revB.actualModel || revB.requestedModel}\`):** \`${revB.verdict}/${revB.impactTier}\` (confidence=${revB.parsed?.confidence ?? '-'}, refs=${(revB.parsed?.refs || []).join(', ')})`,
          `  - Summary: ${revB.parsed?.summary || '-'}`,
          `  - Strongest Objection: ${revB.parsed?.strongest_objection || '-'}`,
        ]
      : []),
    '',
    '## Sealed Evidence & Policy Citations',
    ...((manifest.observations || []).map((o) => `- \`${o.id}\` (${o.kind}): \`packet/${o.packet_file}\``)),
    ...((manifest.context_sources || []).map((c) => `- \`${c.id}\` (${c.kind}): \`packet/${c.packet_file}\``)),
    '',
    '## Artifacts',
    `- Packet directory: \`${versionRecord.packetDir}\``,
    `- Decision artifact: \`${path.join(verDir, 'reviews', 'decision.json')}\``,
    `- Next action: Human review & submit manually (automation NEVER clicks final Submit).`,
    '',
  ].join('\n');
  fs.writeFileSync(outPath, md, 'utf8');
  return outPath;
}

function printStatusTable(store, assetId = null) {
  const assets = assetId ? [store.getAsset(assetId)].filter(Boolean) : store.listAssets();
  if (assets.length === 0) {
    console.log('No assets registered. Run: node cli.mjs init --program <prog> --asset <asset>');
    return;
  }

  for (const a of assets) {
    const ex = store.evaluateAssetExhaustion(a.assetId);
    const roundLabel = ex.persistentMode
      ? `${ex.cleanRoundsUsed}/∞ (persistent until ${a.policy?.min_floor || 'P2'} ADVANCE)`
      : `${ex.cleanRoundsUsed}/${ex.maxRounds} (cond:${ex.maxConditionalRounds})`;
    console.log(
      `\n=== ASSET ${a.assetId} | status=${a.status} | floor=${a.policy?.min_floor || 'P2'} | rounds=${roundLabel} | advance=${ex.hasAdvance} | openHolds=${ex.openHoldCount} ===`,
    );
    if (ex.exhausted) {
      console.log(`  [SWITCH_PROGRAM] ${ex.reason}`);
    }
    const cases = store.listCases(a.assetId);
    if (cases.length === 0) {
      console.log('  (no cases yet)');
      continue;
    }
    for (const c of cases) {
      const revs = c.latestVersion > 0 ? store.getReviewsForVersion(c.caseId, c.latestVersion) : [];
      const dec = c.latestVersion > 0 ? store.getDecision(c.caseId, c.latestVersion) : null;
      const slots = revs
        .map((r) => `${r.slot === 'reviewer_a' ? 'SlotA' : 'SlotB'}(${r.actualModel || r.requestedModel}):${r.status === 'VALID' ? `${r.verdict}/${r.impactTier}` : r.status}`)
        .join(' | ');
      const sha = c.latestPacketSha256 ? c.latestPacketSha256.slice(0, 10) : '-';
      console.log(
        `  - ${c.caseId} [v${String(c.latestVersion).padStart(4, '0')} sha=${sha}] round=${c.round} status=${c.status}${slots ? ` (${slots})` : ''}`,
      );
      if (c.holdReason) console.log(`      reason: ${c.holdReason}`);
      if (dec?.followups?.length) {
        for (const f of dec.followups.slice(0, 3)) {
          console.log(`      followup: ${f}`);
        }
      }
    }
  }
}

export async function main(argv = process.argv.slice(2)) {
  const { cmd, flags } = parseArgs(argv);
  const paths = resolvePaths(flags);

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    console.log(
      [
        'deep-hunt CLI (v1 — deterministic authority + blind Zone 2 dual-review)',
        '',
        'Commands:',
        '  init       --program <slug> --asset <target> [--scope <file>] [--allow-dest magpie_remote,colab_remote] [--min-floor P2] [--max-rounds 0]',
        '  ingest     --case <case-id> [--asset-id <id>] [--inbox <dir>] [--allow-repeat-root-cause]',
        '  run        --case <case-id> [--asset-id <id>] [--inbox <dir>] [--full] [--allow-repeat-root-cause]',
        '  status     [--asset-id <id>] [--json]',
        '  watch      [--asset-id <id>] [--interval 5] [--once]',
        '  tui        [--interval 1.5] [--once]',
        '  calibrate  [--split all|tune|blind_test] [--cases ID1,ID2] [--limit N] [--dry] [--engagements <dir>]',
      ].join('\n'),
    );
    return 0;
  }

  if (cmd === 'tui') {
    return runTui({
      dataDir: paths.dataDir,
      intervalSec: flags.interval ? Number(flags.interval) : 1.5,
      once: Boolean(flags.once),
    });
  }

  if (cmd === 'calibrate') {
    const caseFilter = flags.cases
      ? String(flags.cases)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : null;
    const res = await runCalibration({
      dataDir: paths.dataDir,
      routesPath: paths.routesPath,
      engagementsRoot: flags.engagements ? path.resolve(flags.engagements) : undefined,
      split: String(flags.split || 'all'),
      caseFilter,
      limit: flags.limit ? Number(flags.limit) : 0,
      dry: Boolean(flags.dry),
      onProgress: (msg) => console.log(msg),
    });
    console.log(`\n[calibrate] report JSON: ${res.reportJsonPath}`);
    console.log(`[calibrate] report MD:   ${res.reportMdPath}`);
    console.log(JSON.stringify(res.summary, null, 2));
    return res.summary.promotionGate && !res.summary.promotionGate.passed ? 2 : 0;
  }

  const store = openStore(paths.dbPath);
  const routes = loadRoutes(paths.routesPath);

  try {
    if (cmd === 'init') {
      const program = String(flags.program || '').trim();
      const asset = String(flags.asset || '').trim();
      if (!program || !asset) {
        console.error('Usage: init --program <slug> --asset <target>');
        return 1;
      }
      const assetId = String(flags['asset-id'] || makeAssetId(program, asset));
      const allowedDestinations = flags['allow-dest']
        ? String(flags['allow-dest'])
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : ['magpie_remote', 'colab_remote'];
      const defaultMaxRounds = Number(routes.policy?.max_clean_rounds ?? 0);
      const defaultMaxCond = Number(routes.policy?.max_conditional_rounds ?? 0);
      const maxRounds = flags['max-rounds'] !== undefined ? Number(flags['max-rounds']) : defaultMaxRounds;
      const maxConditionalRounds =
        flags['max-conditional-rounds'] !== undefined ? Number(flags['max-conditional-rounds']) : defaultMaxCond;
      const rec = store.initAsset({
        assetId,
        program,
        asset,
        scopePath: flags.scope ? path.resolve(flags.scope) : null,
        policy: { min_floor: String(flags['min-floor'] || routes.policy?.default_min_floor || 'P2').toUpperCase() },
        allowedDestinations,
        maxRounds,
        maxConditionalRounds,
      });
      fs.mkdirSync(paths.inboxRoot, { recursive: true });
      store.appendEvent({ assetId, eventType: 'ASSET_INITIALIZED', payload: { program, asset, allowedDestinations, minFloor: rec.policy.min_floor, maxRounds } });
      store.exportBoardSnapshot(paths.snapshotPath);
      console.log(
        `[init]    asset_id=${rec.assetId} | floor=${rec.policy.min_floor} | rounds=${maxRounds <= 0 ? '∞ (persistent)' : maxRounds} | allowed_destinations=${rec.allowedDestinations.join(',')}`,
      );
      console.log(`[init]    inbox_root=${paths.inboxRoot}`);
      return 0;
    }

    if (cmd === 'ingest' || cmd === 'run') {
      const caseId = String(flags.case || '').trim();
      if (!caseId) {
        console.error(`Usage: ${cmd} --case <case-id> [--asset-id <id>] [--inbox <dir>]`);
        return 1;
      }
      const inboxDir = path.resolve(flags.inbox || path.join(paths.inboxRoot, caseId));
      const existingCase = store.getCase(caseId);
      let assetId = String(flags['asset-id'] || existingCase?.assetId || '').trim();
      if (!assetId) {
        const draftPath = path.join(inboxDir, 'draft.json');
        if (fs.existsSync(draftPath)) {
          const d = JSON.parse(fs.readFileSync(draftPath, 'utf8'));
          const matched = store.listAssets().find((a) => a.asset === d.asset);
          if (matched) assetId = matched.assetId;
        }
      }
      const assetRec = assetId ? store.getAsset(assetId) : null;
      if (!assetRec) {
        console.error(`Asset not initialized for case "${caseId}". Pass --asset-id or run "init" first.`);
        return 1;
      }

      const draftPath = path.join(inboxDir, 'draft.json');
      let draftRound = existingCase?.round || assetRec.currentRound || 1;
      let draftRootCause = existingCase?.rootCauseId || null;
      if (fs.existsSync(draftPath)) {
        try {
          const d = JSON.parse(fs.readFileSync(draftPath, 'utf8'));
          if (Number.isInteger(d.round) && d.round >= 1) draftRound = d.round;
          if (d.root_cause_id) draftRootCause = String(d.root_cause_id);
        } catch {
          // handled by ingestAndSealCase
        }
      }

      const allowRepeatRootCause =
        Boolean(flags['allow-repeat-root-cause']) || routes.policy?.allow_same_root_cause_after_archive === true;
      if (!allowRepeatRootCause && draftRootCause) {
        const priorArchived = store.findArchivedRootCause(assetRec.assetId, draftRootCause, caseId);
        if (priorArchived) {
          const msg = `DUPLICATE_ARCHIVED_ROOT_CAUSE: root_cause_id "${draftRootCause}" was already ARCHIVED in ${priorArchived.caseId} — vary your hypothesis/strategy to a new orthogonal class (or pass --allow-repeat-root-cause)`;
          console.log(`[ingest]  HOLD — ${msg}`);
          return 2;
        }
      }

      store.upsertCase({
        caseId,
        assetId: assetRec.assetId,
        rootCauseId: draftRootCause,
        round: draftRound,
        status: existingCase?.status || 'INBOX',
      });

      const caseRootDir = path.join(paths.casesRoot, assetRec.assetId.replace(/[^a-z0-9._-]+/gi, '_'), caseId);
      const nextVer = store.nextVersionNumber(caseId);
      const rubricVersion = routes.rubric_version || RUBRIC_VERSION;
      const telemetry = createTelemetry(paths.dataDir, {
        stage: 'INGEST',
        protocolVersion: routes.protocol_version || 'v1.1.4',
        rubricVersion,
        assetId: assetRec.assetId,
        asset: assetRec.asset,
        caseId,
        version: nextVer,
        round: draftRound,
      });
      telemetry.startHeartbeat(2000);

      try {
        const sealed = ingestAndSealCase({
          inboxDir,
          caseRootDir,
          version: nextVer,
          rubricVersion,
        });

        if (!sealed.ok) {
          const reasons = sealed.lintErrors.map((e) => `${e.code}: ${e.detail}`).join(' | ');
          const rawLlmBlocked = sealed.lintErrors.some((e) => e.code === 'LLM_OUTPUT_IN_RAW');
          store.upsertCase({
            caseId,
            assetId: assetRec.assetId,
            rootCauseId: draftRootCause,
            round: draftRound,
            status: 'HOLD',
            holdReason: reasons,
          });
          store.appendEvent({
            assetId: assetRec.assetId,
            caseId,
            eventType: 'INGEST_HOLD',
            payload: { lintErrors: sealed.lintErrors },
          });
          store.exportBoardSnapshot(paths.snapshotPath);
          telemetry.emit('INGEST', `${caseId} HOLD — ${reasons}`, { level: 'warn' });
          telemetry.finish({
            outcome: 'HOLD',
            reason: reasons,
            locks: { rawLlmGuard: rawLlmBlocked ? 'BLOCKED' : 'OK' },
          });
          console.log(`[ingest]  HOLD — ${reasons}`);
          return 2;
        }

        // Anti-resampling & crash-safe resume check: if identical packet_sha256 already exists, reuse that version!
        const dupVer = store.findVersionByDigest(caseId, sealed.packetSha256);
        let activeVer;
        if (dupVer) {
          if (path.resolve(sealed.packetDir) !== path.resolve(dupVer.packetDir)) {
            fs.rmSync(path.dirname(sealed.packetDir), { recursive: true, force: true });
          }
          activeVer = dupVer;
          console.log(
            `[seal]    REUSING existing v${String(dupVer.version).padStart(4, '0')} (identical packet_sha256=${dupVer.packetSha256.slice(0, 12)} — anti-resampling active)`,
          );
          telemetry.emit('SEAL', `${caseId} v${String(dupVer.version).padStart(4, '0')} REUSED sha=${dupVer.packetSha256.slice(0, 10)}`, {
            version: dupVer.version,
          });
        } else {
          activeVer = store.recordPacketVersion({
            caseId,
            version: nextVer,
            packetSha256: sealed.packetSha256,
            rubricVersion,
            packetDir: sealed.packetDir,
            lintStatus: sealed.lintStatus,
            lintErrors: sealed.lintErrors,
            redactionsCount: sealed.redactionsCount,
          });
          console.log(
            `[ingest]  OK (${sealed.manifest.observations.length} observations, ${sealed.manifest.context_sources.length} contexts, ${sealed.redactionsCount} redactions)`,
          );
          console.log(`[seal]    v${String(activeVer.version).padStart(4, '0')} packet_sha256=${activeVer.packetSha256.slice(0, 16)}...`);
          telemetry.emit(
            'INGEST',
            `${caseId} v${String(activeVer.version).padStart(4, '0')} OK (${sealed.manifest.observations.length} obs · ${sealed.manifest.context_sources.length} ctx · ${sealed.redactionsCount} redactions)`,
            { level: 'ok', version: activeVer.version },
          );
          telemetry.emit('SEAL', `${caseId} sha=${activeVer.packetSha256.slice(0, 12)} · 0 LLM in raw/`, {
            version: activeVer.version,
          });
        }

        telemetry.setStage('SEAL', {
          version: activeVer.version,
          packetSha256: activeVer.packetSha256,
          ingestStats: {
            observations: sealed.manifest.observations.length,
            contexts: sealed.manifest.context_sources.length,
            redactions: sealed.redactionsCount,
          },
          locks: { rawLlmGuard: 'OK', noFallback: 'OK', parity: 'PENDING' },
        });

        store.appendEvent({
          assetId: assetRec.assetId,
          caseId,
          eventType: 'PACKET_SEALED',
          payload: { version: activeVer.version, packetSha256: activeVer.packetSha256, reused: Boolean(dupVer) },
        });
        store.exportBoardSnapshot(paths.snapshotPath);

        if (cmd === 'ingest') {
          telemetry.finish({ outcome: 'SEALED', reason: 'Ingest only' });
          return 0;
        }

        telemetry.setStage('REVIEW');
        const reviewsDir = path.join(path.dirname(activeVer.packetDir), 'reviews');
        const runRes = await runBlindReview({
          store,
          routes,
          assetRecord: assetRec,
          caseRecord: store.getCase(caseId),
          versionRecord: activeVer,
          reviewsDir,
          forceFull: Boolean(flags.full),
          onProgress: (msg) => console.log(msg),
          onSlotEvent: (ev) => {
            const tag = ev.slot === 'reviewer_a' ? 'SLOT_A' : 'SLOT_B';
            if (ev.type === 'SLOT_SKIPPED') {
              telemetry.setSlot(ev.slot, {
                model: ev.model,
                destination: ev.destination,
                state: 'SKIPPED',
                verdict: null,
                impactTier: null,
                error: ev.reason || 'SLOT_B_GATE',
              });
              telemetry.emit(tag, `SKIPPED (quota saved — ${ev.reason || 'SLOT_B_GATE'})`, {
                level: 'info',
                slot: ev.slot,
                model: ev.model,
              });
            } else if (ev.type === 'SLOT_START') {
              telemetry.setSlot(ev.slot, {
                model: ev.model,
                destination: ev.destination,
                effort: ev.effort,
                state: 'RUNNING',
                startedAt: ev.startedAt,
              });
              telemetry.emit(tag, `-> ${ev.model} (${ev.destination}${ev.effort ? ` · ${ev.effort}` : ''})`, {
                slot: ev.slot,
                model: ev.model,
              });
            } else if (ev.type === 'SLOT_REUSED') {
              telemetry.setSlot(ev.slot, {
                model: ev.model,
                destination: ev.destination,
                state: 'VALID',
                verdict: ev.verdict,
                impactTier: ev.impactTier,
                durationMs: ev.durationMs,
              });
              telemetry.emit(tag, `REUSED ${ev.verdict}/${ev.impactTier} (${ev.model})`, {
                level: 'ok',
                slot: ev.slot,
                model: ev.model,
              });
            } else if (ev.type === 'SLOT_DONE') {
              telemetry.setSlot(ev.slot, {
                model: ev.model,
                requestedModel: ev.requestedModel,
                destination: ev.destination,
                state: ev.status,
                verdict: ev.verdict || null,
                impactTier: ev.impactTier || null,
                confidence: ev.confidence ?? null,
                durationMs: ev.durationMs ?? null,
                error: ev.error || null,
              });
              const sec = Number.isFinite(ev.durationMs) ? `${(ev.durationMs / 1000).toFixed(1)}s` : '-';
              const msg =
                ev.status === 'VALID'
                  ? `VALID ${ev.verdict}/${ev.impactTier} (${sec} · match OK)`
                  : `${ev.status} (${ev.error || 'err'} · ${sec})`;
              telemetry.emit(tag, msg, {
                level: ev.status === 'VALID' ? 'ok' : 'err',
                slot: ev.slot,
                model: ev.model,
              });
            }
          },
        });

        telemetry.setStage('DECIDE', {
          locks: {
            parity: runRes.payloadParityOk ? 'OK' : 'MISMATCH',
            noFallback: runRes.decision.outcome === 'MODEL_DECLINED' ? 'TRIGGERED' : 'OK',
          },
        });
        telemetry.emit(
          'DECIDE',
          `${caseId} v${String(activeVer.version).padStart(4, '0')} -> ${runRes.decision.outcome} (${runRes.decision.reason})`,
          {
            level:
              runRes.decision.outcome === 'ADVANCE'
                ? 'ok'
                : runRes.decision.outcome === 'MODEL_DECLINED'
                  ? 'err'
                  : runRes.decision.outcome === 'HOLD'
                    ? 'warn'
                    : 'info',
            version: activeVer.version,
          },
        );

        if (runRes.decision.outcome === 'ADVANCE') {
          const handoffPath = writeReportReadyHandoff({
            caseRootDir,
            assetRec,
            caseId,
            versionRecord: activeVer,
            runRes,
          });
          console.log(`[report]  REPORT-READY handoff written: ${handoffPath}`);
          telemetry.emit('DECIDE', `REPORT-READY written (${path.basename(handoffPath)})`, { level: 'ok', version: activeVer.version });
        }

        const ex = store.evaluateAssetExhaustion(assetRec.assetId);
        store.exportBoardSnapshot(paths.snapshotPath);
        if (ex.exhausted) {
          telemetry.emit('ASSET', `EXHAUSTED -> SWITCH_PROGRAM (${ex.reason})`, { level: 'warn' });
          console.log(`[asset]   EXHAUSTED -> SWITCH_PROGRAM (${ex.reason})`);
        }
        telemetry.finish({
          outcome: runRes.decision.outcome,
          reason: runRes.decision.reason,
          locks: {
            parity: runRes.payloadParityOk ? 'OK' : 'MISMATCH',
            noFallback: runRes.decision.outcome === 'MODEL_DECLINED' ? 'TRIGGERED' : 'OK',
          },
        });
        return runRes.decision.outcome === 'HOLD' || runRes.decision.outcome === 'MODEL_DECLINED' ? 2 : 0;
      } catch (err) {
        telemetry.emit('ERROR', err?.message || String(err), { level: 'err' });
        telemetry.finish({ outcome: 'ERROR', reason: err?.message || String(err) });
        throw err;
      }
    }

    if (cmd === 'status') {
      const assetId = flags['asset-id'] ? String(flags['asset-id']) : null;
      if (flags.json) {
        const snap = store.exportBoardSnapshot(paths.snapshotPath, assetId);
        console.log(JSON.stringify(snap, null, 2));
      } else {
        printStatusTable(store, assetId);
      }
      return 0;
    }

    if (cmd === 'watch') {
      const assetId = flags['asset-id'] ? String(flags['asset-id']) : null;
      const intervalSec = Math.max(1, Number(flags.interval || 5));
      const renderOnce = () => {
        if (!flags.once) console.clear();
        console.log(`[deep-hunt watch] ${new Date().toISOString()} (db=${paths.dbPath})`);
        printStatusTable(store, assetId);
      };
      renderOnce();
      if (flags.once) return 0;
      await new Promise((resolve) => {
        const timer = setInterval(renderOnce, intervalSec * 1000);
        process.on('SIGINT', () => {
          clearInterval(timer);
          resolve();
        });
      });
      return 0;
    }

    console.error(`Unknown command: ${cmd}`);
    return 1;
  } finally {
    store.close();
  }
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isDirect) {
  main().then((code) => {
    process.exitCode = code;
  });
}
