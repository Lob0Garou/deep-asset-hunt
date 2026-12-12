import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const n = (v) => (v === undefined ? null : v);
const nowIso = () => new Date().toISOString();

function safeParse(str, fallback = null) {
  if (str === null || str === undefined || str === '') return fallback;
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}

function mapAsset(row) {
  if (!row) return null;
  return {
    assetId: row.asset_id,
    program: row.program,
    asset: row.asset,
    scopePath: row.scope_path,
    policy: safeParse(row.policy_json, {}),
    allowedDestinations: safeParse(row.allowed_destinations_json, []),
    maxRounds: row.max_rounds,
    maxConditionalRounds: row.max_conditional_rounds,
    currentRound: row.current_round,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapCase(row) {
  if (!row) return null;
  return {
    caseId: row.case_id,
    assetId: row.asset_id,
    rootCauseId: row.root_cause_id,
    round: row.round,
    latestVersion: row.latest_version,
    latestPacketSha256: row.latest_packet_sha256,
    status: row.status,
    holdReason: row.hold_reason,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapPacketVersion(row) {
  if (!row) return null;
  return {
    caseId: row.case_id,
    version: row.version,
    packetSha256: row.packet_sha256,
    rubricVersion: row.rubric_version,
    packetDir: row.packet_dir,
    sealedAt: row.sealed_at,
    lintStatus: row.lint_status,
    lintErrors: safeParse(row.lint_errors_json, []),
    redactionsCount: row.redactions_count,
  };
}

function mapReview(row) {
  if (!row) return null;
  return {
    id: row.id,
    caseId: row.case_id,
    version: row.version,
    packetSha256: row.packet_sha256,
    slot: row.slot,
    requestedModel: row.requested_model,
    actualModel: row.actual_model,
    rubricVersion: row.rubric_version,
    protocolVersion: row.protocol_version || 'v1.0.0',
    commonPayloadSha256: row.common_payload_sha256 || null,
    status: row.status,
    verdict: row.verdict,
    impactTier: row.impact_tier,
    confidence: row.confidence,
    durationMs: row.duration_ms,
    rawPath: row.raw_path,
    parsed: safeParse(row.parsed_json, null),
    errorMessage: row.error_message,
    createdAt: row.created_at,
  };
}

function mapDecision(row) {
  if (!row) return null;
  return {
    caseId: row.case_id,
    version: row.version,
    packetSha256: row.packet_sha256,
    outcome: row.outcome,
    reason: row.reason,
    followups: safeParse(row.followups_json, []),
    decidedAt: row.decided_at,
  };
}

function mapEvent(row) {
  if (!row) return null;
  return {
    id: row.id,
    ts: row.ts,
    assetId: row.asset_id,
    caseId: row.case_id,
    eventType: row.event_type,
    payload: safeParse(row.payload_json, {}),
  };
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS assets (
  asset_id TEXT PRIMARY KEY,
  program TEXT NOT NULL,
  asset TEXT NOT NULL,
  scope_path TEXT,
  policy_json TEXT NOT NULL,
  allowed_destinations_json TEXT NOT NULL,
  max_rounds INTEGER NOT NULL DEFAULT 4,
  max_conditional_rounds INTEGER NOT NULL DEFAULT 5,
  current_round INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
  case_id TEXT PRIMARY KEY,
  asset_id TEXT NOT NULL REFERENCES assets(asset_id),
  root_cause_id TEXT,
  round INTEGER NOT NULL DEFAULT 1,
  latest_version INTEGER NOT NULL DEFAULT 0,
  latest_packet_sha256 TEXT,
  status TEXT NOT NULL DEFAULT 'INBOX',
  hold_reason TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS packet_versions (
  case_id TEXT NOT NULL REFERENCES cases(case_id),
  version INTEGER NOT NULL,
  packet_sha256 TEXT NOT NULL,
  rubric_version TEXT NOT NULL,
  packet_dir TEXT NOT NULL,
  sealed_at TEXT NOT NULL,
  lint_status TEXT NOT NULL,
  lint_errors_json TEXT NOT NULL,
  redactions_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (case_id, version)
);

CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  packet_sha256 TEXT NOT NULL,
  slot TEXT NOT NULL,
  requested_model TEXT NOT NULL,
  actual_model TEXT,
  rubric_version TEXT NOT NULL,
  protocol_version TEXT NOT NULL DEFAULT 'v1.1.0',
  common_payload_sha256 TEXT,
  status TEXT NOT NULL,
  verdict TEXT,
  impact_tier TEXT,
  confidence REAL,
  duration_ms INTEGER,
  raw_path TEXT,
  parsed_json TEXT,
  error_message TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (case_id, version, slot)
);

CREATE TABLE IF NOT EXISTS decisions (
  case_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  packet_sha256 TEXT NOT NULL,
  outcome TEXT NOT NULL,
  reason TEXT NOT NULL,
  followups_json TEXT NOT NULL,
  decided_at TEXT NOT NULL,
  PRIMARY KEY (case_id, version)
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  asset_id TEXT,
  case_id TEXT,
  event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS calibration_runs (
  run_id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  dataset_name TEXT NOT NULL,
  rubric_version TEXT NOT NULL,
  summary_json TEXT NOT NULL,
  details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_asset ON cases(asset_id);
CREATE INDEX IF NOT EXISTS idx_pv_sha ON packet_versions(packet_sha256);
CREATE INDEX IF NOT EXISTS idx_reviews_cv ON reviews(case_id, version);
CREATE INDEX IF NOT EXISTS idx_events_asset ON events(asset_id, id);
`;

export function openStore(dbPath) {
  fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  db.exec(SCHEMA_SQL);
  // Safe forward-compatible column migration for existing v1.0.0 databases
  const reviewCols = new Set(db.prepare('PRAGMA table_info(reviews)').all().map((c) => c.name));
  if (!reviewCols.has('protocol_version')) {
    db.exec("ALTER TABLE reviews ADD COLUMN protocol_version TEXT NOT NULL DEFAULT 'v1.0.0';");
  }
  if (!reviewCols.has('common_payload_sha256')) {
    db.exec('ALTER TABLE reviews ADD COLUMN common_payload_sha256 TEXT;');
  }

  const store = {
    dbPath: path.resolve(dbPath),

    initAsset({
      assetId,
      program,
      asset,
      scopePath = null,
      policy = {},
      allowedDestinations = ['magpie_remote', 'colab_remote'],
      maxRounds = 4,
      maxConditionalRounds = 5,
    }) {
      const ts = nowIso();
      const existing = store.getAsset(assetId);
      if (existing) {
        db.prepare(
          `UPDATE assets
           SET program = ?, asset = ?, scope_path = ?, policy_json = ?,
               allowed_destinations_json = ?, max_rounds = ?, max_conditional_rounds = ?, updated_at = ?
           WHERE asset_id = ?`,
        ).run(
          program,
          asset,
          n(scopePath),
          JSON.stringify(policy || {}),
          JSON.stringify(allowedDestinations || []),
          maxRounds,
          maxConditionalRounds,
          ts,
          assetId,
        );
      } else {
        db.prepare(
          `INSERT INTO assets (
             asset_id, program, asset, scope_path, policy_json, allowed_destinations_json,
             max_rounds, max_conditional_rounds, current_round, status, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'ACTIVE', ?, ?)`,
        ).run(
          assetId,
          program,
          asset,
          n(scopePath),
          JSON.stringify(policy || {}),
          JSON.stringify(allowedDestinations || []),
          maxRounds,
          maxConditionalRounds,
          ts,
          ts,
        );
      }
      return store.getAsset(assetId);
    },

    getAsset(assetId) {
      return mapAsset(db.prepare('SELECT * FROM assets WHERE asset_id = ?').get(assetId));
    },

    listAssets() {
      return db.prepare('SELECT * FROM assets ORDER BY updated_at DESC').all().map(mapAsset);
    },

    updateAssetRound(assetId, { currentRound, status } = {}) {
      const existing = store.getAsset(assetId);
      if (!existing) throw new Error(`Asset not found: ${assetId}`);
      const nextRound = currentRound !== undefined ? currentRound : existing.currentRound;
      const nextStatus = status !== undefined ? status : existing.status;
      db.prepare('UPDATE assets SET current_round = ?, status = ?, updated_at = ? WHERE asset_id = ?').run(
        nextRound,
        nextStatus,
        nowIso(),
        assetId,
      );
      return store.getAsset(assetId);
    },

    upsertCase({ caseId, assetId, rootCauseId = null, round = 1, status = 'INBOX', holdReason = null }) {
      const ts = nowIso();
      const existing = store.getCase(caseId);
      if (existing) {
        db.prepare(
          `UPDATE cases
           SET asset_id = ?, root_cause_id = COALESCE(?, root_cause_id), round = ?, status = ?, hold_reason = ?, updated_at = ?
           WHERE case_id = ?`,
        ).run(assetId, n(rootCauseId), round, status, n(holdReason), ts, caseId);
      } else {
        db.prepare(
          `INSERT INTO cases (case_id, asset_id, root_cause_id, round, latest_version, latest_packet_sha256, status, hold_reason, created_at, updated_at)
           VALUES (?, ?, ?, ?, 0, NULL, ?, ?, ?, ?)`,
        ).run(caseId, assetId, n(rootCauseId), round, status, n(holdReason), ts, ts);
      }
      return store.getCase(caseId);
    },

    getCase(caseId) {
      return mapCase(db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId));
    },

    listCases(assetId = null) {
      if (assetId) {
        return db
          .prepare('SELECT * FROM cases WHERE asset_id = ? ORDER BY updated_at DESC, case_id ASC')
          .all(assetId)
          .map(mapCase);
      }
      return db.prepare('SELECT * FROM cases ORDER BY updated_at DESC, case_id ASC').all().map(mapCase);
    },

    findArchivedRootCause(assetId, rootCauseId, excludeCaseId = null) {
      const rc = String(rootCauseId || '').trim();
      if (!assetId || !rc) return null;
      const row = excludeCaseId
        ? db
            .prepare(
              `SELECT * FROM cases
               WHERE asset_id = ? AND LOWER(root_cause_id) = LOWER(?) AND status = 'ARCHIVE' AND case_id != ?
               ORDER BY updated_at DESC LIMIT 1`,
            )
            .get(assetId, rc, excludeCaseId)
        : db
            .prepare(
              `SELECT * FROM cases
               WHERE asset_id = ? AND LOWER(root_cause_id) = LOWER(?) AND status = 'ARCHIVE'
               ORDER BY updated_at DESC LIMIT 1`,
            )
            .get(assetId, rc);
      return mapCase(row);
    },

    findVersionByDigest(caseId, packetSha256) {
      return mapPacketVersion(
        db
          .prepare('SELECT * FROM packet_versions WHERE case_id = ? AND packet_sha256 = ? ORDER BY version DESC LIMIT 1')
          .get(caseId, packetSha256),
      );
    },

    nextVersionNumber(caseId) {
      const row = db.prepare('SELECT MAX(version) AS mv FROM packet_versions WHERE case_id = ?').get(caseId);
      return (row && Number.isInteger(row.mv) ? row.mv : 0) + 1;
    },

    recordPacketVersion({
      caseId,
      version,
      packetSha256,
      rubricVersion,
      packetDir,
      lintStatus,
      lintErrors = [],
      redactionsCount = 0,
    }) {
      const ts = nowIso();
      db.prepare(
        `INSERT INTO packet_versions (
           case_id, version, packet_sha256, rubric_version, packet_dir, sealed_at,
           lint_status, lint_errors_json, redactions_count
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(case_id, version) DO UPDATE SET
           packet_sha256 = excluded.packet_sha256,
           rubric_version = excluded.rubric_version,
           packet_dir = excluded.packet_dir,
           sealed_at = excluded.sealed_at,
           lint_status = excluded.lint_status,
           lint_errors_json = excluded.lint_errors_json,
           redactions_count = excluded.redactions_count`,
      ).run(
        caseId,
        version,
        packetSha256,
        rubricVersion,
        packetDir,
        ts,
        lintStatus,
        JSON.stringify(lintErrors || []),
        redactionsCount,
      );

      const caseStatus = lintStatus === 'PASS' ? 'SEALED' : 'HOLD';
      const holdReason = lintStatus === 'PASS' ? null : (lintErrors || []).map((e) => e.code || e).join('; ');
      db.prepare(
        `UPDATE cases
         SET latest_version = ?, latest_packet_sha256 = ?, status = ?, hold_reason = ?, updated_at = ?
         WHERE case_id = ?`,
      ).run(version, packetSha256, caseStatus, n(holdReason), ts, caseId);

      return store.getPacketVersion(caseId, version);
    },

    getPacketVersion(caseId, version) {
      return mapPacketVersion(
        db.prepare('SELECT * FROM packet_versions WHERE case_id = ? AND version = ?').get(caseId, version),
      );
    },

    recordReview({
      caseId,
      version,
      packetSha256,
      slot,
      requestedModel,
      actualModel = null,
      rubricVersion,
      protocolVersion = 'v1.1.0',
      commonPayloadSha256 = null,
      status,
      verdict = null,
      impactTier = null,
      confidence = null,
      durationMs = null,
      rawPath = null,
      parsed = null,
      errorMessage = null,
    }) {
      const ts = nowIso();
      db.prepare(
        `INSERT INTO reviews (
           case_id, version, packet_sha256, slot, requested_model, actual_model, rubric_version,
           protocol_version, common_payload_sha256, status, verdict, impact_tier, confidence,
           duration_ms, raw_path, parsed_json, error_message, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(case_id, version, slot) DO UPDATE SET
           packet_sha256 = excluded.packet_sha256,
           requested_model = excluded.requested_model,
           actual_model = excluded.actual_model,
           rubric_version = excluded.rubric_version,
           protocol_version = excluded.protocol_version,
           common_payload_sha256 = excluded.common_payload_sha256,
           status = excluded.status,
           verdict = excluded.verdict,
           impact_tier = excluded.impact_tier,
           confidence = excluded.confidence,
           duration_ms = excluded.duration_ms,
           raw_path = excluded.raw_path,
           parsed_json = excluded.parsed_json,
           error_message = excluded.error_message,
           created_at = excluded.created_at`,
      ).run(
        caseId,
        version,
        packetSha256,
        slot,
        requestedModel,
        n(actualModel),
        rubricVersion,
        protocolVersion,
        n(commonPayloadSha256),
        status,
        n(verdict),
        n(impactTier),
        n(confidence),
        n(durationMs),
        n(rawPath),
        parsed ? JSON.stringify(parsed) : null,
        n(errorMessage),
        ts,
      );
      return store.getReviewsForVersion(caseId, version).find((r) => r.slot === slot) || null;
    },

    getReviewsForVersion(caseId, version) {
      return db
        .prepare('SELECT * FROM reviews WHERE case_id = ? AND version = ? ORDER BY slot ASC')
        .all(caseId, version)
        .map(mapReview);
    },

    getReusableValidReview({
      caseId,
      version,
      packetSha256,
      rubricVersion,
      protocolVersion = 'v1.1.0',
      requestedModel,
      commonPayloadSha256 = null,
      slot,
    }) {
      return mapReview(
        db
          .prepare(
            `SELECT * FROM reviews
             WHERE case_id = ?
               AND version = ?
               AND packet_sha256 = ?
               AND rubric_version = ?
               AND protocol_version = ?
               AND requested_model = ?
               AND COALESCE(common_payload_sha256, '') = COALESCE(?, '')
               AND slot = ?
               AND status = 'VALID'
             LIMIT 1`,
          )
          .get(
            caseId,
            version,
            packetSha256,
            rubricVersion,
            protocolVersion,
            requestedModel,
            n(commonPayloadSha256),
            slot,
          ),
      );
    },

    recordDecision({ caseId, version, packetSha256, outcome, reason, followups = [] }) {
      const ts = nowIso();
      db.prepare(
        `INSERT INTO decisions (case_id, version, packet_sha256, outcome, reason, followups_json, decided_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(case_id, version) DO UPDATE SET
           packet_sha256 = excluded.packet_sha256,
           outcome = excluded.outcome,
           reason = excluded.reason,
           followups_json = excluded.followups_json,
           decided_at = excluded.decided_at`,
      ).run(caseId, version, packetSha256, outcome, reason, JSON.stringify(followups || []), ts);

      const holdReason = outcome === 'HOLD' || outcome === 'MODEL_DECLINED' ? reason : null;
      db.prepare('UPDATE cases SET status = ?, hold_reason = ?, updated_at = ? WHERE case_id = ?').run(
        outcome,
        n(holdReason),
        ts,
        caseId,
      );
      return store.getDecision(caseId, version);
    },

    getDecision(caseId, version) {
      return mapDecision(
        db.prepare('SELECT * FROM decisions WHERE case_id = ? AND version = ?').get(caseId, version),
      );
    },

    appendEvent({ assetId = null, caseId = null, eventType, payload = {} }) {
      const ts = nowIso();
      db.prepare(
        'INSERT INTO events (ts, asset_id, case_id, event_type, payload_json) VALUES (?, ?, ?, ?, ?)',
      ).run(ts, n(assetId), n(caseId), eventType, JSON.stringify(payload || {}));
    },

    listEvents({ assetId = null, caseId = null, limit = 50 } = {}) {
      const cap = Math.max(1, Math.min(500, Number(limit) || 50));
      if (caseId) {
        return db
          .prepare('SELECT * FROM events WHERE case_id = ? ORDER BY id DESC LIMIT ?')
          .all(caseId, cap)
          .map(mapEvent);
      }
      if (assetId) {
        return db
          .prepare('SELECT * FROM events WHERE asset_id = ? ORDER BY id DESC LIMIT ?')
          .all(assetId, cap)
          .map(mapEvent);
      }
      return db.prepare('SELECT * FROM events ORDER BY id DESC LIMIT ?').all(cap).map(mapEvent);
    },

    saveCalibrationRun({ runId, datasetName, rubricVersion, summary, details }) {
      const ts = nowIso();
      db.prepare(
        `INSERT INTO calibration_runs (run_id, created_at, dataset_name, rubric_version, summary_json, details_json)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(run_id) DO UPDATE SET
           created_at = excluded.created_at,
           dataset_name = excluded.dataset_name,
           rubric_version = excluded.rubric_version,
           summary_json = excluded.summary_json,
           details_json = excluded.details_json`,
      ).run(runId, ts, datasetName, rubricVersion, JSON.stringify(summary || {}), JSON.stringify(details || {}));
      return store.getCalibrationRun(runId);
    },

    getCalibrationRun(runId) {
      const row = db.prepare('SELECT * FROM calibration_runs WHERE run_id = ?').get(runId);
      if (!row) return null;
      return {
        runId: row.run_id,
        createdAt: row.created_at,
        datasetName: row.dataset_name,
        rubricVersion: row.rubric_version,
        summary: safeParse(row.summary_json, {}),
        details: safeParse(row.details_json, {}),
      };
    },

    evaluateAssetExhaustion(assetId) {
      const asset = store.getAsset(assetId);
      if (!asset) throw new Error(`Asset not found: ${assetId}`);

      const cases = store.listCases(assetId);
      const hasAdvance = cases.some((c) => c.status === 'ADVANCE');
      const openHoldCount = cases.filter((c) => c.status === 'HOLD').length;
      const inFlightCount = cases.filter((c) => c.status === 'SEALED' || c.status === 'REVIEWING' || c.status === 'INBOX').length;

      // Count distinct clean hunt rounds that had at least one sealed packet.
      // Multiple follow-up revisions (v1..v4) of the SAME case inside round 1 count as 1 round, not 4.
      const roundRows = db
        .prepare(
          `SELECT COUNT(DISTINCT c.round) AS cnt
           FROM packet_versions pv
           JOIN cases c ON c.case_id = pv.case_id
           WHERE c.asset_id = ? AND pv.lint_status = 'PASS'`,
        )
        .get(assetId);
      const cleanRoundsUsed = Number(roundRows?.cnt || 0);

      const persistentMode = asset.maxRounds <= 0 && asset.maxConditionalRounds <= 0;
      let exhausted = false;
      let reason = hasAdvance ? 'TARGET_MET_ADVANCE' : persistentMode ? 'PERSISTENT_LOOP_ACTIVE' : 'ACTIVE';
      if (!persistentMode && !hasAdvance && inFlightCount === 0) {
        if (asset.maxConditionalRounds > 0 && cleanRoundsUsed >= asset.maxConditionalRounds) {
          exhausted = true;
          reason = `MAX_CONDITIONAL_ROUNDS_REACHED (${cleanRoundsUsed}/${asset.maxConditionalRounds})`;
        } else if (asset.maxRounds > 0 && cleanRoundsUsed >= asset.maxRounds && openHoldCount === 0) {
          exhausted = true;
          reason = `MAX_CLEAN_ROUNDS_NO_ADVANCE (${cleanRoundsUsed}/${asset.maxRounds})`;
        }
      }

      if (exhausted && asset.status !== 'EXHAUSTED') {
        store.updateAssetRound(assetId, { status: 'EXHAUSTED' });
      } else if (!exhausted && asset.status === 'EXHAUSTED' && persistentMode) {
        store.updateAssetRound(assetId, { status: 'ACTIVE' });
      }
      return {
        exhausted,
        persistentMode,
        reason,
        cleanRoundsUsed,
        hasAdvance,
        openHoldCount,
        inFlightCount,
        maxRounds: asset.maxRounds,
        maxConditionalRounds: asset.maxConditionalRounds,
      };
    },

    exportBoardSnapshot(snapshotPath, assetId = null) {
      const assets = assetId ? [store.getAsset(assetId)].filter(Boolean) : store.listAssets();
      const rawCases = store.listCases(assetId);
      const enrichedCases = rawCases.map((c) => {
        const reviews = c.latestVersion > 0 ? store.getReviewsForVersion(c.caseId, c.latestVersion) : [];
        const decision = c.latestVersion > 0 ? store.getDecision(c.caseId, c.latestVersion) : null;
        return {
          ...c,
          reviews: reviews.map((r) => ({
            slot: r.slot,
            requestedModel: r.requestedModel,
            actualModel: r.actualModel,
            status: r.status,
            verdict: r.verdict,
            impactTier: r.impactTier,
            durationMs: r.durationMs,
            errorMessage: r.errorMessage,
          })),
          decision,
        };
      });

      const snapshot = {
        schemaVersion: '1.0.0',
        readOnlyMirror: true,
        generatedAt: nowIso(),
        assets: assets.map((a) => ({
          ...a,
          exhaustion: store.evaluateAssetExhaustion(a.assetId),
        })),
        cases: enrichedCases,
        recentEvents: store.listEvents({ assetId, limit: 30 }),
      };

      const target = path.resolve(snapshotPath);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(snapshot, null, 2) + '\n', 'utf8');
      fs.renameSync(tmp, target);
      return snapshot;
    },

    close() {
      db.close();
    },
  };

  return store;
}
