import fs from 'node:fs';
import path from 'node:path';

const MAX_TELEMETRY_LINES = 1500;

function nowIso() {
  return new Date().toISOString();
}

function writeJsonAtomic(targetPath, obj) {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const tmp = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, targetPath);
}

function trimJsonlIfNeeded(filePath) {
  try {
    if (!fs.existsSync(filePath)) return;
    const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/).filter(Boolean);
    if (lines.length <= MAX_TELEMETRY_LINES) return;
    const kept = lines.slice(-Math.floor(MAX_TELEMETRY_LINES * 0.75)).join('\n') + '\n';
    const tmp = `${filePath}.${process.pid}.trim.tmp`;
    fs.writeFileSync(tmp, kept, 'utf8');
    fs.renameSync(tmp, filePath);
  } catch {
    // non-fatal best-effort trim
  }
}

/**
 * Creates a live telemetry emitter writing atomic `live-status.json` (with PID + heartbeat)
 * and append-only `telemetry-events.jsonl` inside deep-hunt's data directory.
 */
export function createTelemetry(dataDir, initial = {}) {
  const root = path.resolve(dataDir);
  fs.mkdirSync(root, { recursive: true });
  const statusPath = path.join(root, 'live-status.json');
  const eventsPath = path.join(root, 'telemetry-events.jsonl');

  const state = {
    schemaVersion: '1.0.0',
    readOnlyMirror: true,
    pid: process.pid,
    active: true,
    startedAt: nowIso(),
    heartbeatAt: nowIso(),
    stage: initial.stage || 'INIT',
    protocolVersion: initial.protocolVersion || 'v1.1.3',
    rubricVersion: initial.rubricVersion || 'v1.1.0',
    assetId: initial.assetId || null,
    asset: initial.asset || null,
    caseId: initial.caseId || null,
    version: initial.version || 0,
    round: initial.round || 1,
    packetSha256: initial.packetSha256 || null,
    ingestStats: initial.ingestStats || null,
    locks: {
      parity: 'PENDING',
      noFallback: 'OK',
      rawLlmGuard: 'OK',
      ...(initial.locks || {}),
    },
    slots: initial.slots || {},
    lastOutcome: null,
    lastReason: null,
  };

  let hbTimer = null;
  let flushCount = 0;

  function flush() {
    state.heartbeatAt = nowIso();
    try {
      writeJsonAtomic(statusPath, state);
    } catch {
      // ignore transient rename race on Windows
    }
  }

  function startHeartbeat(intervalMs = 2000) {
    flush();
    if (hbTimer) clearInterval(hbTimer);
    hbTimer = setInterval(flush, intervalMs);
    if (typeof hbTimer.unref === 'function') hbTimer.unref();
  }

  function emit(stage, message, extra = {}) {
    const entry = {
      ts: nowIso(),
      pid: process.pid,
      stage: String(stage || 'INFO').toUpperCase(),
      level: extra.level || 'info',
      assetId: extra.assetId ?? state.assetId,
      caseId: extra.caseId ?? state.caseId,
      version: extra.version ?? state.version,
      slot: extra.slot || null,
      model: extra.model || null,
      message: String(message || ''),
      meta: extra.meta || null,
    };
    try {
      fs.appendFileSync(eventsPath, JSON.stringify(entry) + '\n', 'utf8');
      flushCount++;
      if (flushCount % 100 === 0) trimJsonlIfNeeded(eventsPath);
    } catch {
      // non-fatal
    }
    return entry;
  }

  function setStage(stage, patch = {}) {
    state.stage = stage;
    Object.assign(state, patch);
    if (patch.locks) {
      state.locks = { ...state.locks, ...patch.locks };
    }
    flush();
  }

  function setSlot(slot, patch = {}) {
    state.slots[slot] = {
      ...(state.slots[slot] || {}),
      ...patch,
      updatedAt: nowIso(),
    };
    flush();
  }

  function finish({ outcome = null, reason = null, locks = null } = {}) {
    if (hbTimer) {
      clearInterval(hbTimer);
      hbTimer = null;
    }
    state.active = false;
    state.stage = 'IDLE';
    state.finishedAt = nowIso();
    if (outcome !== null) state.lastOutcome = outcome;
    if (reason !== null) state.lastReason = reason;
    if (locks) state.locks = { ...state.locks, ...locks };
    flush();
  }

  return {
    statusPath,
    eventsPath,
    state,
    startHeartbeat,
    emit,
    setStage,
    setSlot,
    finish,
  };
}

// --- ANSI Terminal TUI renderer (powers `node cli.mjs tui`) ---

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
  magenta: '\x1b[35m',
  gray: '\x1b[90m',
  white: '\x1b[97m',
};

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

export function computeLiveness(liveStatus, staleAfterMs = 12000) {
  if (!liveStatus || !liveStatus.active) return 'IDLE';
  const hbMs = Date.parse(liveStatus.heartbeatAt || liveStatus.startedAt || '');
  const ageMs = Number.isFinite(hbMs) ? Date.now() - hbMs : Infinity;
  const alive = isPidAlive(liveStatus.pid);
  if (!alive || ageMs > staleAfterMs) return 'STALE';
  return 'LIVE';
}

function fmtElapsed(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '--:--';
  const sec = Math.floor(ms / 1000);
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function roundBar(used, max) {
  const total = Math.max(1, Number(max) || 4);
  const filled = Math.max(0, Math.min(total, Number(used) || 0));
  return `[${'█'.repeat(filled)}${'░'.repeat(total - filled)}] ${used}/${total}`;
}

export function readLiveSnapshotForTui(dataDir) {
  const root = path.resolve(dataDir);
  const readJson = (p) => {
    try {
      return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, 'utf8')) : null;
    } catch {
      return null;
    }
  };
  const live = readJson(path.join(root, 'live-status.json'));
  const board = readJson(path.join(root, 'board-snapshot.json'));
  const eventsPath = path.join(root, 'telemetry-events.jsonl');
  let events = [];
  if (fs.existsSync(eventsPath)) {
    events = fs
      .readFileSync(eventsPath, 'utf8')
      .split(/\r?\n/)
      .filter(Boolean)
      .slice(-18)
      .map((l) => {
        try { return JSON.parse(l); } catch { return null; }
      })
      .filter(Boolean);
  } else if (Array.isArray(board?.recentEvents)) {
    events = [...board.recentEvents].reverse().slice(-12).map((e) => ({
      ts: e.ts,
      stage: e.eventType,
      caseId: e.caseId,
      message: JSON.stringify(e.payload || {}).slice(0, 88),
    }));
  }

  let inboxCount = 0;
  const inboxRoot = path.join(root, 'inbox');
  if (fs.existsSync(inboxRoot)) {
    inboxCount = fs.readdirSync(inboxRoot, { withFileTypes: true }).filter((d) => d.isDirectory()).length;
  }

  return { live, board, events, inboxCount, liveness: computeLiveness(live) };
}

export function renderAnsiFrame(snap) {
  const { live, board, events, inboxCount, liveness } = snap;
  const assets = Array.isArray(board?.assets) ? board.assets : [];
  const cases = Array.isArray(board?.cases) ? board.cases : [];
  const focusAsset = assets.find((a) => a.assetId === live?.assetId) || assets[0] || null;
  const focusCase = cases.find((c) => c.caseId === live?.caseId) || cases[0] || null;

  const badge =
    liveness === 'LIVE'
      ? `${C.green}${C.bold}● LIVE PID:${live.pid}${C.reset}`
      : liveness === 'STALE'
        ? `${C.red}${C.bold}✕ STALE PID:${live?.pid || '?'}${C.reset}`
        : `${C.gray}◌ IDLE${C.reset}`;

  const stage = liveness === 'LIVE' ? live?.stage || 'IDLE' : 'IDLE';
  const markStage = (name, label) => {
    if (stage === name) return `${C.cyan}${C.bold}${label} ●${C.reset}`;
    return `${C.dim}${label}${C.reset}`;
  };

  const counts = { SEALED: 0, REVIEWING: 0, ADVANCE: 0, HOLD: 0, ARCHIVE: 0, MODEL_DECLINED: 0 };
  for (const c of cases) {
    const st = String(c.status || '').toUpperCase();
    if (st in counts) counts[st]++;
  }
  const sealedTotal = cases.filter((c) => (c.latestVersion || 0) > 0).length;

  const ex = focusAsset?.exhaustion || {};
  const floorLabel = focusAsset?.policy?.min_floor || 'P2';
  const roundLabel = ex.persistentMode
    ? `R${ex.cleanRoundsUsed || 0}/∞ (${floorLabel}+)`
    : roundBar(ex.cleanRoundsUsed || 0, ex.maxRounds || 4);
  const assetLabel = focusAsset ? `${focusAsset.asset}  ${roundLabel} · ${focusAsset.status}` : '(nenhum ativo inicializado)';

  const lines = [];
  lines.push(`${C.cyan}${C.bold}┌─ DEEP-HUNT LIVE · ${live?.protocolVersion || 'v1.1.4'} ───────────────────────────── ${badge}${C.reset}`);
  lines.push(`│ ${C.bold}ALVO${C.reset}  ${assetLabel}`);
  lines.push(`${C.gray}├─ FLUXO ATIVO ─────────────────────────────────────────────────────────────────${C.reset}`);
  lines.push(
    `│ ${markStage('COLLECT', '① Z1 COLETA')}  ─▶  ${markStage('INGEST', '② INGEST/SEAL')}  ─▶  ${markStage('REVIEW', '③ Z2 BLIND')}  ─▶  ${markStage('DECIDE', '④ DECIDE')}`,
  );
  lines.push(`${C.gray}├─ FUNIL (Z1 COLETA ┃ Z2 AUTORIDADE CEGA) ──────────────────────────────────────${C.reset}`);
  lines.push(
    `│ ${C.dim}INBOX:${C.reset} ${String(inboxCount).padEnd(3)} ${C.gray}┃${C.reset}  SEL:${String(sealedTotal).padEnd(3)} REV:${String(counts.REVIEWING).padEnd(3)} ${C.green}${C.bold}PROV:${counts.ADVANCE}${C.reset}  ${C.yellow}HOLD:${counts.HOLD}${C.reset}  ${C.gray}ARCH:${counts.ARCHIVE}${C.reset}  ${counts.MODEL_DECLINED > 0 ? C.red : C.dim}DEC:${counts.MODEL_DECLINED}${C.reset}`,
  );

  if (focusCase) {
    const sha = focusCase.latestPacketSha256 ? focusCase.latestPacketSha256.slice(0, 10) : '-';
    const stColor =
      focusCase.status === 'ADVANCE'
        ? C.green
        : focusCase.status === 'HOLD'
          ? C.yellow
          : focusCase.status === 'MODEL_DECLINED'
            ? C.red
            : C.cyan;
    lines.push(`${C.gray}├─ CASO EM FOCO · ${focusCase.caseId} · v${String(focusCase.latestVersion || 0).padStart(4, '0')} · sha:${sha} ─────────────────────────${C.reset}`);
    lines.push(`│ STATUS  ${stColor}${C.bold}${focusCase.status}${C.reset}  (round ${focusCase.round})`);

    const slotRows = [
      { key: 'reviewer_a', tag: 'A' },
      { key: 'reviewer_b', tag: 'B' },
    ];
    for (const s of slotRows) {
      const liveSlot = liveness === 'LIVE' ? live?.slots?.[s.key] : null;
      const savedSlot = (focusCase.reviews || []).find((r) => r.slot === s.key);
      if (liveSlot && liveSlot.state === 'RUNNING') {
        const elapsed = fmtElapsed(Date.now() - Date.parse(liveSlot.startedAt || ''));
        lines.push(`│ ${C.cyan}${s.tag}${C.reset}  ${String(liveSlot.model || '?').padEnd(34)} │ ${C.cyan}${C.bold}● RUN ${elapsed}${C.reset} · ${liveSlot.destination || ''}`);
      } else if (savedSlot) {
        const val = savedSlot.status === 'VALID' ? `${savedSlot.verdict}/${savedSlot.impactTier}` : savedSlot.status;
        const dur = fmtElapsed(savedSlot.durationMs);
        const col = savedSlot.verdict === 'sustentado' ? C.green : savedSlot.status === 'MODEL_DECLINED' ? C.red : C.yellow;
        lines.push(`│ ${C.bold}${s.tag}${C.reset}  ${String(savedSlot.actualModel || savedSlot.requestedModel).padEnd(34)} │ ${col}${val.padEnd(18)}${C.reset} ${dur}`);
      } else {
        lines.push(`│ ${C.dim}${s.tag}  (aguardando)${C.reset}`);
      }
    }

    if (focusCase.holdReason) {
      lines.push(`│ ${C.yellow}HOLD${C.reset}  ${focusCase.holdReason.slice(0, 74)}`);
    }
    const fu = focusCase.decision?.followups?.[0];
    if (fu) {
      lines.push(`│ ${C.dim}NEXT${C.reset}  ${String(fu).slice(0, 74)}`);
    }
  }

  lines.push(`${C.gray}├─ LIVE TERMINAL (telemetry-events.jsonl) ──────────────────────────────────────${C.reset}`);
  if (events.length === 0) {
    lines.push(`│ ${C.dim}(sem eventos ainda — rode cli.mjs run --case <ID>)${C.reset}`);
  } else {
    for (const ev of events.slice(-10)) {
      const hhmmss = String(ev.ts || '').slice(11, 19) || '--:--:--';
      const stg = String(ev.stage || 'INFO').padEnd(8).slice(0, 8);
      const col =
        ev.level === 'ok' || /ADVANCE/.test(ev.message || '')
          ? C.green
          : ev.level === 'err' || /DECLINED|TIMEOUT|FAIL/.test(ev.message || '')
            ? C.red
            : ev.level === 'warn' || /HOLD/.test(ev.message || '')
              ? C.yellow
              : C.cyan;
      lines.push(`│ ${C.dim}${hhmmss}${C.reset} ${col}${stg}${C.reset} ${String(ev.message || '').slice(0, 68)}`);
    }
  }
  lines.push(`${C.cyan}${C.bold}└───────────────────────────────────────────────────────────────────────────────${C.reset}`);
  return lines.join('\n');
}

export async function runTui({ dataDir, intervalSec = 1.5, once = false }) {
  const draw = () => {
    const snap = readLiveSnapshotForTui(dataDir);
    if (!once) process.stdout.write('\x1b[2J\x1b[H');
    process.stdout.write(renderAnsiFrame(snap) + '\n');
  };
  draw();
  if (once) return 0;
  await new Promise((resolve) => {
    const t = setInterval(draw, Math.max(500, Number(intervalSec || 1.5) * 1000));
    process.on('SIGINT', () => {
      clearInterval(t);
      resolve();
    });
  });
  return 0;
}
