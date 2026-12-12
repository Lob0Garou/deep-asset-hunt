import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { IMPACT_RANK, PROTOCOL_VERSION, RUBRIC_VERSION, decideVersion } from './decision-engine.mjs';
import { ingestAndSealCase } from './packet-builder.mjs';
import { loadRoutes, runBlindReview } from './blind-review.mjs';
import { openStore } from './state-store.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ENGAGEMENTS_ROOT = path.resolve(HERE, '..', 'esteira', 'engagements');

const NEGATIVE_CONTROL_RE = /(?:control|403|404|refus|negat|baseline|closed|invalid|reject)/i;

function listRevisionDirs(caseDir) {
  const revRoot = path.join(caseDir, 'revisions');
  if (!fs.existsSync(revRoot)) return [];
  return fs
    .readdirSync(revRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function stableRootCauseBucket(rootCauseId) {
  const h = crypto.createHash('sha256').update(String(rootCauseId)).digest();
  return h[0] % 2 === 0 ? 'tune' : 'blind_test';
}

/**
 * Discovers historical submission-desk cases and splits them deterministically by rootCauseId
 * into `tune` and `blind_test` with zero root-cause leakage across splits.
 */
export function discoverHistoricalCases(engagementsRoot = DEFAULT_ENGAGEMENTS_ROOT) {
  if (!fs.existsSync(engagementsRoot)) return [];
  const entries = [];
  const slugs = fs
    .readdirSync(engagementsRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory() && !d.name.startsWith('hunt-'))
    .map((d) => d.name)
    .sort();

  for (const slug of slugs) {
    const sdRoot = path.join(engagementsRoot, slug, 'submission-desk');
    if (!fs.existsSync(sdRoot)) continue;
    const caseIds = fs
      .readdirSync(sdRoot, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort();

    for (const cid of caseIds) {
      const caseDir = path.join(sdRoot, cid);
      const revDirs = listRevisionDirs(caseDir);
      if (revDirs.length === 0) continue;
      const latestRev = revDirs[revDirs.length - 1];
      const revPath = path.join(caseDir, 'revisions', latestRev, 'revision.json');
      if (!fs.existsSync(revPath)) continue;

      let rev;
      try {
        rev = JSON.parse(fs.readFileSync(revPath, 'utf8'));
      } catch {
        continue;
      }

      const fields = rev.input?.fields || {};
      const caseJsonPath = path.join(caseDir, 'case.json');
      const caseJson = fs.existsSync(caseJsonPath) ? JSON.parse(fs.readFileSync(caseJsonPath, 'utf8')) : {};
      const reviewPath = path.join(caseDir, 'revisions', latestRev, 'review.json');
      const reviewJson = fs.existsSync(reviewPath) ? JSON.parse(fs.readFileSync(reviewPath, 'utf8')) : null;
      const neonReadinessPath = path.join(caseDir, 'revisions', latestRev, 'neon-readiness.json');
      const neonReadiness = fs.existsSync(neonReadinessPath)
        ? JSON.parse(fs.readFileSync(neonReadinessPath, 'utf8'))
        : null;

      const rootCauseId = String(
        caseJson.rootCauseId || rev.input?.rootCauseId || fields.rootCauseId?.value || `${slug}:${cid}`,
      )
        .toLowerCase()
        .trim();

      const declaredSeverity = String(fields.severity?.value || '').toUpperCase().trim() || 'UNKNOWN';
      const declaredFloor = String(fields.defensibleFloor?.value || declaredSeverity).toUpperCase().trim();
      const floorRank = IMPACT_RANK[declaredFloor] ?? 6;
      const baselineApproved =
        reviewJson?.decision === 'APPROVED' || neonReadiness?.verdict === 'READY';

      let historicalClass = 'technical_positive_reportable';
      if (floorRank >= 4) {
        historicalClass = 'below_floor_non_reportable';
      } else if (!baselineApproved && reviewJson?.decision === 'CHANGES_REQUESTED') {
        historicalClass = 'needs_evidence_or_inflated';
      }

      entries.push({
        slug,
        caseId: cid,
        latestRev,
        caseDir,
        revPath,
        rootCauseId,
        split: stableRootCauseBucket(rootCauseId),
        asset: String(fields.asset?.value || slug).trim(),
        title: String(fields.title?.value || cid).trim(),
        weakness: String(fields.weakness?.value || '').trim(),
        historicalMeta: {
          declaredSeverity,
          declaredFloor,
          baselineDecision: reviewJson?.decision || neonReadiness?.verdict || 'NONE',
          baselineApproved,
          historicalClass,
        },
        sources: Array.isArray(rev.input?.sources) ? rev.input.sources : [],
      });
    }
  }

  return entries;
}

/**
 * Materializes a strictly blind inbox/<caseId>/ from a historical submission-desk revision.
 * Strips ALL prior verdicts, severities, floors, VRTs, readiness summaries, and review files,
 * and audits selected vs available source files so omissions are never silent.
 */
export function buildBlindInboxFromHistorical(entry, targetInboxDir, { maxEvidenceFiles = 30, maxContextFiles = 6 } = {}) {
  fs.rmSync(targetInboxDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(targetInboxDir, 'raw'), { recursive: true });
  fs.mkdirSync(path.join(targetInboxDir, 'context'), { recursive: true });

  const observations = [];
  const contextSources = [];
  let obsIdx = 1;
  let ctxIdx = 1;
  let hasNegativeControl = false;

  const evidenceSrcs = entry.sources.filter((s) => s.kind === 'evidence' && s.path && fs.existsSync(s.path));
  const controlSrcs = evidenceSrcs.filter((s) => NEGATIVE_CONTROL_RE.test(`${s.id || ''} ${path.basename(s.path)}`));
  const supportSrcs = evidenceSrcs.filter((s) => !NEGATIVE_CONTROL_RE.test(`${s.id || ''} ${path.basename(s.path)}`));

  const selectedControls = controlSrcs.slice(0, Math.min(maxEvidenceFiles, controlSrcs.length));
  const selectedSupports = supportSrcs.slice(0, Math.max(0, maxEvidenceFiles - selectedControls.length));
  const selectedEvidence = [...selectedSupports, ...selectedControls];
  const selectedEvPaths = new Set(selectedEvidence.map((s) => s.path));
  const omittedEvidenceFiles = evidenceSrcs
    .filter((s) => !selectedEvPaths.has(s.path))
    .map((s) => path.basename(s.path));

  for (const src of selectedEvidence) {
    const isCtrl = NEGATIVE_CONTROL_RE.test(`${src.id || ''} ${path.basename(src.path)}`);
    if (isCtrl) hasNegativeControl = true;
    const safeName = `${String(obsIdx).padStart(2, '0')}-${path.basename(src.path).replace(/[^\w.-]+/g, '_')}`;
    const destRel = `raw/${safeName}`;
    fs.copyFileSync(src.path, path.join(targetInboxDir, 'raw', safeName));
    observations.push({
      id: `OBS-${obsIdx++}`,
      kind: isCtrl ? 'negative_control' : 'supporting',
      file: destRel,
    });
  }

  const allPolicySrcs = entry.sources.filter((s) => (s.kind === 'scope' || s.kind === 'policy') && s.path && fs.existsSync(s.path));
  const policySrcs = allPolicySrcs.slice(0, maxContextFiles);
  const selectedPolPaths = new Set(policySrcs.map((s) => s.path));
  const omittedContextFiles = allPolicySrcs
    .filter((s) => !selectedPolPaths.has(s.path))
    .map((s) => path.basename(s.path));

  for (const src of policySrcs) {
    const safeName = `${String(ctxIdx).padStart(2, '0')}-${path.basename(src.path).replace(/[^\w.-]+/g, '_')}`;
    const destRel = `context/${safeName}`;
    fs.copyFileSync(src.path, path.join(targetInboxDir, 'context', safeName));
    contextSources.push({
      id: `CTX-${ctxIdx++}`,
      kind: src.kind === 'scope' ? 'program_policy' : 'product_doc',
      file: destRel,
      version_ref: `historical-${entry.latestRev}`,
    });
  }

  const draft = {
    case_id: entry.caseId,
    asset: entry.asset,
    round: 1,
    root_cause_id: entry.rootCauseId,
    claim: {
      summary: entry.title,
      guarantee_violated: entry.weakness
        ? `Security boundary under review (${entry.weakness})`
        : `Authorized security boundary on ${entry.asset}`,
      impact_hypothesis: 'Evaluate concrete systemic impact strictly from raw observations and program scope.',
    },
    observations,
    context_sources: contextSources,
  };

  fs.writeFileSync(path.join(targetInboxDir, 'draft.json'), JSON.stringify(draft, null, 2) + '\n', 'utf8');
  return {
    inboxDir: targetInboxDir,
    hasNegativeControl,
    observationCount: observations.length,
    contextCount: contextSources.length,
    completenessAudit: {
      availableEvidence: evidenceSrcs.length,
      includedEvidence: selectedEvidence.length,
      omittedEvidenceFiles,
      availableContext: allPolicySrcs.length,
      includedContext: policySrcs.length,
      omittedContextFiles,
      complete: omittedEvidenceFiles.length === 0 && omittedContextFiles.length === 0,
    },
  };
}

function computeDecisionMetrics(rows, modeKey, { onlyValid = false } = {}) {
  const evaluated = rows.filter((r) => {
    const m = r[modeKey];
    if (!m) return false;
    if (!onlyValid) return true;
    return m.pairValid !== false;
  });

  const positives = evaluated.filter((r) => r.historicalClass === 'technical_positive_reportable');
  const negatives = evaluated.filter((r) => r.historicalClass !== 'technical_positive_reportable');

  const advanced = evaluated.filter((r) => r[modeKey].outcome === 'ADVANCE');
  const tp = advanced.filter((r) => r.historicalClass === 'technical_positive_reportable').length;
  const fp = advanced.filter((r) => r.historicalClass !== 'technical_positive_reportable').length;
  const holds = evaluated.filter((r) => r[modeKey].outcome === 'HOLD').length;
  const archived = evaluated.filter((r) => r[modeKey].outcome === 'ARCHIVE').length;
  const declined = evaluated.filter((r) => r[modeKey].outcome === 'MODEL_DECLINED').length;

  const precision = advanced.length > 0 ? tp / advanced.length : null;
  const recall = positives.length > 0 ? tp / positives.length : null;
  const holdRate = evaluated.length > 0 ? holds / evaluated.length : 0;

  return {
    total: evaluated.length,
    historicalPositives: positives.length,
    historicalNonPositives: negatives.length,
    advanceCount: advanced.length,
    archiveCount: archived,
    holdCount: holds,
    declinedCount: declined,
    truePositives: tp,
    falsePositives: fp,
    precision,
    recall,
    holdRate,
  };
}

/**
 * Runs blind historical calibration (dry seal verification or live dual-reviewer benchmark).
 * Reports valid pairs, technical/decline failures, and decisions over valid pairs separately.
 */
export async function runCalibration({
  dataDir,
  routesPath,
  engagementsRoot = DEFAULT_ENGAGEMENTS_ROOT,
  split = 'all',
  caseFilter = null,
  limit = 0,
  dry = false,
  reviewers = null,
  minRecallFloor = 0.7,
  maxHoldRate = 0.5,
  onProgress = null,
}) {
  const routes = loadRoutes(routesPath);
  const rubricVersion = routes.rubric_version || RUBRIC_VERSION;
  const protocolVersion = routes.protocol_version || PROTOCOL_VERSION;
  const runId = `cal-${new Date().toISOString().replace(/[:.]/g, '-')}`;
  const calRoot = path.join(dataDir, 'calibration', runId);
  fs.mkdirSync(calRoot, { recursive: true });

  const store = openStore(path.join(calRoot, 'calibration.sqlite'));
  const allEntries = discoverHistoricalCases(engagementsRoot);
  const wantedSet =
    Array.isArray(caseFilter) && caseFilter.length > 0 ? new Set(caseFilter.map((s) => String(s).trim())) : null;
  const filtered = allEntries
    .filter((e) => (split === 'all' || e.split === split) && (!wantedSet || wantedSet.has(e.caseId)))
    .slice(0, limit > 0 ? limit : allEntries.length);

  const slotDestinations = ['reviewer_a', 'reviewer_b']
    .map((s) => routes.slots?.[s]?.destination_tier)
    .filter(Boolean);

  onProgress?.(
    `[calibrate] discovered ${allEntries.length} historical cases; selected ${filtered.length} (split=${split}, dry=${dry}, protocol=${protocolVersion}, rubric=${rubricVersion})`,
  );

  const results = [];
  for (const entry of filtered) {
    const assetId = `cal:${entry.slug}`;
    const assetRec = store.initAsset({
      assetId,
      program: entry.slug,
      asset: entry.asset,
      allowedDestinations: [...new Set(slotDestinations)],
      policy: { min_floor: 'P3' },
    });

    const inboxDir = path.join(calRoot, 'inbox', entry.caseId);
    const built = buildBlindInboxFromHistorical(entry, inboxDir);

    if (!built.completenessAudit.complete) {
      onProgress?.(
        `[calibrate] WARNING ${entry.caseId}: omitted evidence=${built.completenessAudit.omittedEvidenceFiles.join(',')} context=${built.completenessAudit.omittedContextFiles.join(',')}`,
      );
    }

    store.upsertCase({
      caseId: entry.caseId,
      assetId,
      rootCauseId: entry.rootCauseId,
      round: 1,
    });

    const sealed = ingestAndSealCase({
      inboxDir,
      caseRootDir: path.join(calRoot, 'cases', entry.caseId),
      version: 1,
      rubricVersion,
      allowMissingNegativeControl: true,
      allowSyntheticHttp: true,
    });

    if (!sealed.ok) {
      onProgress?.(`[calibrate] ${entry.caseId}: SEAL_FAIL (${sealed.lintErrors.map((e) => e.code).join(', ')})`);
      results.push({
        caseId: entry.caseId,
        slug: entry.slug,
        rootCauseId: entry.rootCauseId,
        split: entry.split,
        historicalClass: entry.historicalMeta.historicalClass,
        hasSeparatedNegativeControl: built.hasNegativeControl,
        completenessAudit: built.completenessAudit,
        sealOk: false,
        lintErrors: sealed.lintErrors,
      });
      continue;
    }

    const verRec = store.recordPacketVersion({
      caseId: entry.caseId,
      version: 1,
      packetSha256: sealed.packetSha256,
      rubricVersion,
      packetDir: sealed.packetDir,
      lintStatus: sealed.lintStatus,
      lintErrors: sealed.lintErrors,
      redactionsCount: sealed.redactionsCount,
    });

    const row = {
      caseId: entry.caseId,
      slug: entry.slug,
      rootCauseId: entry.rootCauseId,
      split: entry.split,
      historicalClass: entry.historicalMeta.historicalClass,
      hasSeparatedNegativeControl: built.hasNegativeControl,
      completenessAudit: built.completenessAudit,
      sealOk: true,
      packetSha256: sealed.packetSha256,
      redactionsCount: sealed.redactionsCount,
      baseline: {
        outcome: entry.historicalMeta.baselineApproved ? 'ADVANCE' : 'HOLD',
        rawDecision: entry.historicalMeta.baselineDecision,
        pairValid: true,
      },
      astraOnly: null,
      slotBOnly: null,
      dual: null,
      pairValid: false,
      payloadParityOk: null,
      technicalFailure: false,
      modelDeclined: false,
      slotTimingsMs: {},
    };

    if (!dry) {
      onProgress?.(
        `[calibrate] running blind dual-review for ${entry.caseId} [${entry.split}] (sha=${sealed.packetSha256.slice(0, 12)}, obs=${built.observationCount}, ctx=${built.contextCount})...`,
      );
      const reviewsDir = path.join(calRoot, 'cases', entry.caseId, 'v0001', 'reviews');
      const caseRec = store.getCase(entry.caseId);
      const runRes = await runBlindReview({
        store,
        routes,
        assetRecord: assetRec,
        caseRecord: caseRec,
        versionRecord: verRec,
        reviewsDir,
        reviewers,
        forceFull: true,
        onProgress,
      });

      const revA = runRes.reviews.find((r) => r.slot === 'reviewer_a');
      const revB = runRes.reviews.find((r) => r.slot === 'reviewer_b');
      const aValid = revA?.status === 'VALID';
      const bValid = revB?.status === 'VALID';
      const pairValid = Boolean(aValid && bValid && runRes.payloadParityOk);
      const modelDeclined = revA?.status === 'MODEL_DECLINED' || revB?.status === 'MODEL_DECLINED';
      const technicalFailure =
        !modelDeclined &&
        (!aValid || !bValid || !runRes.payloadParityOk);

      const astraDecision = decideVersion(revA, revA, { minFloor: 'P3' });
      const slotBDecision = decideVersion(revB, revB, { minFloor: 'P3' });

      row.pairValid = pairValid;
      row.payloadParityOk = runRes.payloadParityOk;
      row.modelDeclined = modelDeclined;
      row.technicalFailure = technicalFailure;
      row.astraOnly = {
        outcome: astraDecision.outcome,
        reason: astraDecision.reason,
        verdict: revA?.verdict || null,
        impactTier: revA?.impactTier || null,
        status: revA?.status || null,
        actualModel: revA?.actualModel || null,
        pairValid: aValid,
      };
      row.slotBOnly = {
        outcome: slotBDecision.outcome,
        reason: slotBDecision.reason,
        verdict: revB?.verdict || null,
        impactTier: revB?.impactTier || null,
        status: revB?.status || null,
        actualModel: revB?.actualModel || null,
        pairValid: bValid,
      };
      row.dual = {
        outcome: runRes.decision.outcome,
        reason: runRes.decision.reason,
        verdictA: revA?.verdict || null,
        impactA: revA?.impactTier || null,
        verdictB: revB?.verdict || null,
        impactB: revB?.impactTier || null,
        pairValid,
      };
      row.slotTimingsMs = {
        reviewer_a: revA?.durationMs ?? null,
        reviewer_b: revB?.durationMs ?? null,
      };
    }

    results.push(row);
  }

  const sealedRows = results.filter((r) => r.sealOk);
  const pairAudit = {
    expectedPairs: sealedRows.length,
    validPairs: dry ? 0 : sealedRows.filter((r) => r.pairValid).length,
    payloadParityPairs: dry ? 0 : sealedRows.filter((r) => r.payloadParityOk === true).length,
    technicalFailures: dry ? 0 : sealedRows.filter((r) => r.technicalFailure).length,
    modelDeclinedPairs: dry ? 0 : sealedRows.filter((r) => r.modelDeclined).length,
    incompleteSelectionCases: results.filter((r) => r.completenessAudit && !r.completenessAudit.complete).length,
  };

  const summary = {
    runId,
    dry,
    split,
    protocolVersion,
    rubricVersion,
    slotModels: {
      reviewer_a: routes.slots?.reviewer_a?.model || null,
      reviewer_b: routes.slots?.reviewer_b?.model || null,
    },
    totalCases: results.length,
    sealedCount: sealedRows.length,
    pairAudit,
    baseline: computeDecisionMetrics(results, 'baseline'),
    astraOnlyValid: dry ? null : computeDecisionMetrics(results, 'astraOnly', { onlyValid: true }),
    slotBOnlyValid: dry ? null : computeDecisionMetrics(results, 'slotBOnly', { onlyValid: true }),
    dualValidPairs: dry ? null : computeDecisionMetrics(results, 'dual', { onlyValid: true }),
    dualAllCases: dry ? null : computeDecisionMetrics(results, 'dual', { onlyValid: false }),
    promotionGate: null,
  };

  if (!dry && summary.dualValidPairs) {
    const allPairsValid = pairAudit.validPairs === pairAudit.expectedPairs && pairAudit.expectedPairs > 0;
    const allParityOk = pairAudit.payloadParityPairs === pairAudit.expectedPairs;
    const recallOk = summary.dualValidPairs.recall === null || summary.dualValidPairs.recall >= minRecallFloor;
    const holdOk = summary.dualValidPairs.holdRate <= maxHoldRate;
    const fpImprovedOrEqual = summary.dualValidPairs.falsePositives <= summary.baseline.falsePositives;
    summary.promotionGate = {
      passed: allPairsValid && allParityOk && recallOk && holdOk && fpImprovedOrEqual && pairAudit.modelDeclinedPairs === 0,
      minRecallFloor,
      maxHoldRate,
      checks: {
        allPairsValid,
        allParityOk,
        recallOk,
        holdOk,
        fpImprovedOrEqual,
        zeroDeclined: pairAudit.modelDeclinedPairs === 0,
        zeroIncompleteSelection: pairAudit.incompleteSelectionCases === 0,
      },
    };
  }

  store.saveCalibrationRun({
    runId,
    datasetName: `historical-${split}`,
    rubricVersion,
    summary,
    details: results,
  });

  const reportJsonPath = path.join(calRoot, 'calibration-report.json');
  const reportMdPath = path.join(calRoot, 'calibration-report.md');
  fs.writeFileSync(reportJsonPath, JSON.stringify({ summary, results }, null, 2) + '\n', 'utf8');
  fs.writeFileSync(reportMdPath, renderCalibrationMarkdown(summary, results), 'utf8');
  store.close();

  return { runId, calRoot, reportJsonPath, reportMdPath, summary, results };
}

function fmtPct(v) {
  return v === null || v === undefined ? 'N/A' : `${(v * 100).toFixed(1)}%`;
}

function renderCalibrationMarkdown(summary, results) {
  const pa = summary.pairAudit;
  const lines = [
    `# Blind Historical Calibration — ${summary.runId}`,
    '',
    `- Split: \`${summary.split}\` | Dry-run: \`${summary.dry}\` | Protocol: \`${summary.protocolVersion}\` | Rubric: \`${summary.rubricVersion}\``,
    `- Slots: \`A=${summary.slotModels.reviewer_a}\` | \`B=${summary.slotModels.reviewer_b}\``,
    `- Sealed packets: \`${summary.sealedCount}/${summary.totalCases}\` | Incomplete selections: \`${pa.incompleteSelectionCases}\``,
    ...(summary.dry
      ? []
      : [
          `- **Pair Audit:** valid=\`${pa.validPairs}/${pa.expectedPairs}\` | payload_parity=\`${pa.payloadParityPairs}/${pa.expectedPairs}\` | technical_failures=\`${pa.technicalFailures}\` | model_declined=\`${pa.modelDeclinedPairs}\``,
        ]),
    '',
    '## Decision Comparison (Over Valid Pairs)',
    '',
    '| Mode | Valid Cases | ADVANCE | TP | FP | Precision | Recall (Positives) | HOLD Rate | ARCHIVE |',
    '|---|---:|---:|---:|---:|---:|---:|---:|---:|',
  ];

  for (const [label, m] of [
    ['Baseline (submission-desk)', summary.baseline],
    [`Slot A Only (${summary.slotModels.reviewer_a})`, summary.astraOnlyValid],
    [`Slot B Only (${summary.slotModels.reviewer_b})`, summary.slotBOnlyValid],
    ['Dual Valid Pairs (A + B)', summary.dualValidPairs],
  ]) {
    if (!m) continue;
    lines.push(
      `| ${label} | ${m.total} | ${m.advanceCount} | ${m.truePositives} | ${m.falsePositives} | ${fmtPct(m.precision)} | ${fmtPct(m.recall)} | ${fmtPct(m.holdRate)} | ${m.archiveCount} |`,
    );
  }

  if (summary.promotionGate) {
    lines.push(
      '',
      `## Promotion Gate: **${summary.promotionGate.passed ? 'PASS' : 'FAIL'}**`,
      `- Checks: \`${JSON.stringify(summary.promotionGate.checks)}\``,
    );
  }

  lines.push(
    '',
    '## Per-Case Details',
    '',
    '| Case | Split | Historical Class | Complete | Parity | Slot A | Slot B | Dual Outcome | Timings (ms) |',
    '|---|---|---|---|---|---|---|---|---|',
  );

  for (const r of results) {
    const comp = r.completenessAudit?.complete ? 'OK' : `OMIT(${r.completenessAudit?.omittedEvidenceFiles?.length || 0})`;
    const par = r.payloadParityOk === null ? '-' : r.payloadParityOk ? 'OK' : 'MISMATCH';
    const aCol = r.astraOnly ? `${r.astraOnly.status === 'VALID' ? `${r.astraOnly.verdict}/${r.astraOnly.impactTier}` : r.astraOnly.status}` : '-';
    const bCol = r.slotBOnly ? `${r.slotBOnly.status === 'VALID' ? `${r.slotBOnly.verdict}/${r.slotBOnly.impactTier}` : r.slotBOnly.status}` : '-';
    const dCol = r.dual ? `${r.dual.outcome} (${r.dual.reason})` : '-';
    const tm = r.slotTimingsMs?.reviewer_a || r.slotTimingsMs?.reviewer_b
      ? `A:${r.slotTimingsMs.reviewer_a ?? '-'} / B:${r.slotTimingsMs.reviewer_b ?? '-'}`
      : '-';
    lines.push(`| \`${r.caseId}\` | ${r.split} | ${r.historicalClass} | ${comp} | ${par} | ${aCol} | ${bCol} | ${dCol} | ${tm} |`);
  }

  return lines.join('\n') + '\n';
}
