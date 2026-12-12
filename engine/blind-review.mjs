import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  PROTOCOL_VERSION,
  RUBRIC_VERSION,
  buildBlindReviewRubricFooter,
  buildBlindReviewSystemPrompt,
  decideSlotBGate,
  decideVersion,
  parseReviewerResponse,
} from './decision-engine.mjs';
import { renderBlindPacketPrompt } from './packet-builder.mjs';

const execFileAsync = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const HARNESS_ROOT = path.resolve(HERE, '..', '..');

export function loadRoutes(routesPath = path.join(HERE, 'routes.json')) {
  return JSON.parse(fs.readFileSync(routesPath, 'utf8'));
}

export function computeCommonPayloadSha256(systemPrompt, userPrompt) {
  return crypto
    .createHash('sha256')
    .update(String(systemPrompt ?? ''), 'utf8')
    .update('\0', 'utf8')
    .update(String(userPrompt ?? ''), 'utf8')
    .digest('hex');
}

function readSlotAuthHeader(slotCfg, { cordisPatchPath, credentialsPath }) {
  if (slotCfg.api_key_env) {
    const envVal = process.env[slotCfg.api_key_env];
    if (envVal && envVal.trim()) return `Bearer ${envVal.trim()}`;
    if (credentialsPath && fs.existsSync(credentialsPath)) {
      const credText = fs.readFileSync(credentialsPath, 'utf8');
      const escaped = slotCfg.api_key_env.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const m = credText.match(new RegExp(`${escaped}["'\\s:=]+([^\\r\\n"'\\s]+)`));
      if (m && m[1]) return `Bearer ${m[1].trim()}`;
    }
    throw new Error(`API key "${slotCfg.api_key_env}" not found in env or ${credentialsPath || 'credentials_path'}`);
  }

  if (process.env.DEEP_HUNT_MAGPIE_AUTH && slotCfg.provider === 'magpie-codex-aeon') {
    return process.env.DEEP_HUNT_MAGPIE_AUTH.trim();
  }
  const yamlText = fs.readFileSync(cordisPatchPath, 'utf8');
  const escaped = String(slotCfg.provider || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const m = yamlText.match(new RegExp(`${escaped}:[\\s\\S]*?Authorization:\\s*(Bearer\\s+\\S+)`));
  if (!m) throw new Error(`Authorization header not found for provider "${slotCfg.provider}" in ${cordisPatchPath}`);
  return m[1].trim();
}

/**
 * Direct OpenAI-compatible HTTP chat adapter (powers both Magpie Astra and OpenDesign DeepSeek V4.1 Flash).
 * Never mutates the sanitized blind prompt; hashes exact sent content for post-adapter parity verification.
 */
export function buildOpenAIChatAdapter(slotCfg, { cordisPatchPath, credentialsPath } = {}) {
  return async ({ systemPrompt, userPrompt }) => {
    const started = Date.now();
    const auth = readSlotAuthHeader(slotCfg, { cordisPatchPath, credentialsPath });
    const sentSystem = String(systemPrompt ?? '');
    const sentUser = String(userPrompt ?? '');
    const sentPayloadSha256 = computeCommonPayloadSha256(sentSystem, sentUser);

    const useStream = Boolean(slotCfg.stream);
    const body = {
      model: slotCfg.model,
      stream: useStream,
      messages: [
        { role: 'system', content: sentSystem },
        { role: 'user', content: sentUser },
      ],
    };
    if (slotCfg.reasoning_effort) body.reasoning_effort = slotCfg.reasoning_effort;
    if (Number.isFinite(slotCfg.max_tokens) && slotCfg.max_tokens > 0) body.max_tokens = slotCfg.max_tokens;

    const res = await fetch(slotCfg.endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: auth,
      },
      signal: AbortSignal.timeout(slotCfg.timeout_ms || 240000),
      body: JSON.stringify(body),
    });

    if (!res.ok) {
      const rawErr = await res.text();
      const err = new Error(`HTTP ${res.status}: ${rawErr.slice(0, 300)}`);
      err.code = 'HTTP_ERROR';
      err.durationMs = Date.now() - started;
      throw err;
    }

    if (useStream) {
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      let rawText = '';
      let actualModel = '';
      let finishReason = '';
      let usage = null;
      let sawDone = false;
      while (!sawDone) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let idx;
        while ((idx = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line.startsWith('data:')) continue;
          const payload = line.slice(5).trim();
          if (!payload) continue;
          if (payload === '[DONE]') {
            sawDone = true;
            break;
          }
          try {
            const j = JSON.parse(payload);
            if (j.error) {
              const se = new Error(`SSE_ERROR: ${JSON.stringify(j.error).slice(0, 300)}`);
              se.code = 'HTTP_ERROR';
              se.durationMs = Date.now() - started;
              throw se;
            }
            if (j.model) actualModel = j.model;
            if (j.usage) usage = j.usage;
            const c = j.choices?.[0];
            if (c?.finish_reason) finishReason = c.finish_reason;
            if (c?.delta?.content) rawText += c.delta.content;
          } catch (e) {
            if (e?.code === 'HTTP_ERROR') throw e;
          }
        }
      }
      try { await reader.cancel(); } catch { /* ignore */ }
      return {
        rawText,
        actualModel: String(actualModel || '').trim() || slotCfg.model,
        durationMs: Date.now() - started,
        sentPayloadSha256,
        declined: false,
        finishReason,
        usage,
      };
    }

    const rawBody = await res.text();
    const durationMs = Date.now() - started;
    const json = JSON.parse(rawBody);
    const actualModel = String(json.model || '').trim() || slotCfg.model;
    const rawText = String(json.choices?.[0]?.message?.content || '');
    const finishReason = String(json.choices?.[0]?.finish_reason || '');
    return {
      rawText,
      actualModel,
      durationMs,
      sentPayloadSha256,
      declined: false,
      finishReason,
      usage: json.usage || null,
    };
  };
}

// Backward-compatible export alias
export function buildAstraAdapter(slotCfg, cordisPatchPath) {
  return buildOpenAIChatAdapter(slotCfg, { cordisPatchPath });
}

/**
 * Legacy Antigravity neon-force adapter (kept optional). Computes sentPayloadSha256 on the post-ask
 * brief so any host re-anonymization asymmetry is caught by the parity verifier.
 */
export function buildNeonAdapter(slotCfg, baseDir = HERE) {
  const neonScript = path.resolve(baseDir, slotCfg.neon_force_script || '../motor/neon-force.mjs');
  return async ({ systemPrompt, userPrompt, reviewsDir, caseId, version }) => {
    const started = Date.now();
    const nonce = crypto.randomBytes(4).toString('hex');
    const baseName = `dh-${String(caseId).replace(/[^\w.-]+/g, '_')}-v${String(version).padStart(4, '0')}-${nonce}`;
    const tmpDir = path.join(reviewsDir, '.neon-tmp');
    fs.mkdirSync(tmpDir, { recursive: true });
    const promptFile = path.join(tmpDir, `${baseName}.md`);
    const briefRespPath = path.join(HARNESS_ROOT, 'brief', `${baseName}-neon-resposta.md`);
    const briefAskPath = path.join(HARNESS_ROOT, 'brief', `${baseName}-neon-ask.md`);
    const briefMapPath = path.join(HARNESS_ROOT, 'brief', `${baseName}-neon-map.json`);

    fs.writeFileSync(promptFile, `${systemPrompt}\n\n${userPrompt}\n`, 'utf8');
    for (const stale of [briefRespPath, briefAskPath, briefMapPath]) {
      try { fs.rmSync(stale, { force: true }); } catch { /* ignore */ }
    }

    let exitCode = 0;
    let stderr = '';
    try {
      await execFileAsync(
        process.execPath,
        [
          neonScript,
          'ask',
          promptFile,
          '--raw',
          '--no-route',
          '--model',
          slotCfg.model,
          '--question',
          'Evaluate this sanitized blind bug bounty evidence packet strictly against the rubric and respond with ONLY the requested JSON object.',
        ],
        {
          cwd: HARNESS_ROOT,
          timeout: slotCfg.timeout_ms || 300000,
          maxBuffer: 16 * 1024 * 1024,
        },
      );
    } catch (err) {
      exitCode = typeof err.code === 'number' ? err.code : 1;
      stderr = String(err.stderr || err.message || '');
      if (err.killed || /timed out|ETIMEDOUT/i.test(stderr)) {
        const te = new Error(`Neon adapter timeout: ${stderr.slice(0, 240)}`);
        te.code = 'TIMEOUT';
        te.durationMs = Date.now() - started;
        throw te;
      }
    } finally {
      try { fs.rmSync(promptFile, { force: true }); } catch { /* ignore */ }
    }

    const durationMs = Date.now() - started;
    // Hash actual post-sanitizer ask file if present (detects any silent HOST-N rewriting!)
    let sentPayloadSha256 = computeCommonPayloadSha256(systemPrompt, userPrompt);
    if (fs.existsSync(briefAskPath)) {
      const askText = fs.readFileSync(briefAskPath, 'utf8');
      if (askText !== `${systemPrompt}\n\n${userPrompt}\n`) {
        sentPayloadSha256 = crypto.createHash('sha256').update(askText, 'utf8').digest('hex');
      }
    }

    if (!fs.existsSync(briefRespPath)) {
      const e = new Error(`Neon response file missing (exit=${exitCode}): ${stderr.slice(0, 300)}`);
      e.code = 'UPSTREAM_ERROR';
      e.durationMs = durationMs;
      throw e;
    }

    const fullFile = fs.readFileSync(briefRespPath, 'utf8');
    for (const p of [briefRespPath, briefAskPath, briefMapPath]) {
      try { fs.rmSync(p, { force: true }); } catch { /* ignore */ }
    }

    const actualModel = ((fullFile.match(/^-\s*modelo:\s*(\S+)/m) || [])[1] || '').trim();
    const headerVerdict = ((fullFile.match(/^-\s*veredito:\s*(\S+)/m) || [])[1] || '').trim().toUpperCase();
    const sepIdx = fullFile.indexOf('\n---\n');
    const bodyText = sepIdx >= 0 ? fullFile.slice(sepIdx + 5).trim() : fullFile;

    return {
      rawText: bodyText,
      actualModel: actualModel || slotCfg.model,
      durationMs,
      sentPayloadSha256,
      declined: headerVerdict === 'BLOCKED' || (exitCode === 3 && !bodyText.trim()),
      headerVerdict,
    };
  };
}

function classifyError(err) {
  const msg = String(err?.message || err || 'unknown error');
  if (err?.name === 'TimeoutError' || err?.name === 'AbortError' || err?.code === 'TIMEOUT' || /timeout|aborted/i.test(msg)) {
    return { status: 'TIMEOUT', errorMessage: msg };
  }
  return { status: 'ERROR', errorMessage: msg };
}

async function executeSingleSlot({
  slot,
  slotCfg,
  adapter,
  store,
  caseId,
  version,
  packetSha256,
  rubricVersion,
  protocolVersion,
  expectedCommonPayloadSha256,
  systemPrompt,
  userPrompt,
  validIds,
  reviewsDir,
  noSilentFallback,
  maxTechnicalRetries,
  onProgress,
  onSlotEvent,
}) {
  // Crash-safe resume isolated by protocol_version + requested_model + common_payload_sha256.
  const existing = store.getReusableValidReview({
    caseId,
    version,
    packetSha256,
    rubricVersion,
    protocolVersion,
    requestedModel: slotCfg.model,
    commonPayloadSha256: expectedCommonPayloadSha256,
    slot,
  });
  if (existing) {
    onProgress?.(`[review]  ${slot}: REUSED valid cached review (${existing.verdict}/${existing.impactTier}, model=${existing.actualModel})`);
    onSlotEvent?.({
      type: 'SLOT_REUSED',
      slot,
      model: existing.actualModel || slotCfg.model,
      destination: slotCfg.destination_tier,
      effort: slotCfg.reasoning_effort || null,
      status: existing.status,
      verdict: existing.verdict,
      impactTier: existing.impactTier,
      durationMs: existing.durationMs,
    });
    return { ...existing, reused: true, sentPayloadSha256: existing.commonPayloadSha256 };
  }

  onProgress?.(`[review]  ${slot}: running (${slotCfg.model}${slotCfg.reasoning_effort ? ` effort=${slotCfg.reasoning_effort}` : ''})...`);
  onSlotEvent?.({
    type: 'SLOT_START',
    slot,
    model: slotCfg.model,
    destination: slotCfg.destination_tier,
    effort: slotCfg.reasoning_effort || null,
    startedAt: new Date().toISOString(),
  });
  const maxAttempts = 1 + Math.max(0, Number(maxTechnicalRetries ?? 1));
  let lastRecord = null;
  let lastSentSha = expectedCommonPayloadSha256;
  let promptForAttempt = userPrompt;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const t0 = Date.now();
    try {
      const resp = await adapter({
        slot,
        slotCfg,
        systemPrompt,
        userPrompt: promptForAttempt,
        reviewsDir,
        caseId,
        version,
        attempt,
      });

      const durationMs = resp.durationMs ?? Date.now() - t0;
      const actualModel = String(resp.actualModel || slotCfg.model).trim();
      // For retry attempt 1, sentPayloadSha256 tracks exact common content hash; on technical schema retry, preserve attempt 1 parity if unchanged.
      const sentSha = attempt === 1
        ? (resp.sentPayloadSha256 || expectedCommonPayloadSha256)
        : expectedCommonPayloadSha256;
      lastSentSha = sentSha;

      const rawPath = path.join(reviewsDir, `${slot}.raw.txt`);
      fs.writeFileSync(rawPath, String(resp.rawText ?? ''), 'utf8');

      // Enforce NO_SILENT_FALLBACK: unexpected actual model is fail-closed MODEL_DECLINED (0 retries).
      if (noSilentFallback && actualModel !== slotCfg.model) {
        const errMsg = `SLOT_MODEL_MISMATCH: requested=${slotCfg.model} actual=${actualModel}`;
        lastRecord = store.recordReview({
          caseId,
          version,
          packetSha256,
          slot,
          requestedModel: slotCfg.model,
          actualModel,
          rubricVersion,
          protocolVersion,
          commonPayloadSha256: sentSha,
          status: 'MODEL_DECLINED',
          durationMs,
          rawPath,
          errorMessage: errMsg,
        });
        fs.writeFileSync(path.join(reviewsDir, `${slot}.json`), JSON.stringify(lastRecord, null, 2) + '\n', 'utf8');
        onProgress?.(`[review]  ${slot}: MODEL_DECLINED (${errMsg}) (${(durationMs / 1000).toFixed(1)}s)`);
        onSlotEvent?.({ type: 'SLOT_DONE', slot, model: actualModel, requestedModel: slotCfg.model, destination: slotCfg.destination_tier, status: 'MODEL_DECLINED', error: errMsg, durationMs });
        return { ...lastRecord, reused: false, sentPayloadSha256: sentSha };
      }

      if (resp.declined) {
        const errMsg = `MODEL_DECLINED (${resp.headerVerdict || 'BLOCKED'})`;
        lastRecord = store.recordReview({
          caseId,
          version,
          packetSha256,
          slot,
          requestedModel: slotCfg.model,
          actualModel,
          rubricVersion,
          protocolVersion,
          commonPayloadSha256: sentSha,
          status: 'MODEL_DECLINED',
          durationMs,
          rawPath,
          errorMessage: errMsg,
        });
        fs.writeFileSync(path.join(reviewsDir, `${slot}.json`), JSON.stringify(lastRecord, null, 2) + '\n', 'utf8');
        onProgress?.(`[review]  ${slot}: MODEL_DECLINED (${(durationMs / 1000).toFixed(1)}s)`);
        return { ...lastRecord, reused: false, sentPayloadSha256: sentSha };
      }

      const parsedRes = parseReviewerResponse(resp.rawText, validIds);
      if (parsedRes.status === 'MODEL_DECLINED') {
        lastRecord = store.recordReview({
          caseId,
          version,
          packetSha256,
          slot,
          requestedModel: slotCfg.model,
          actualModel,
          rubricVersion,
          protocolVersion,
          commonPayloadSha256: sentSha,
          status: 'MODEL_DECLINED',
          durationMs,
          rawPath,
          errorMessage: parsedRes.error,
        });
        fs.writeFileSync(path.join(reviewsDir, `${slot}.json`), JSON.stringify(lastRecord, null, 2) + '\n', 'utf8');
        onProgress?.(`[review]  ${slot}: MODEL_DECLINED (${parsedRes.error}) (${(durationMs / 1000).toFixed(1)}s)`);
        return { ...lastRecord, reused: false, sentPayloadSha256: sentSha };
      }

      if (parsedRes.ok) {
        lastRecord = store.recordReview({
          caseId,
          version,
          packetSha256,
          slot,
          requestedModel: slotCfg.model,
          actualModel,
          rubricVersion,
          protocolVersion,
          commonPayloadSha256: sentSha,
          status: 'VALID',
          verdict: parsedRes.parsed.verdict,
          impactTier: parsedRes.parsed.impact_tier,
          confidence: parsedRes.parsed.confidence,
          durationMs,
          rawPath,
          parsed: parsedRes.parsed,
          errorMessage: null,
        });
        fs.writeFileSync(path.join(reviewsDir, `${slot}.json`), JSON.stringify(lastRecord, null, 2) + '\n', 'utf8');
        onProgress?.(
          `[review]  ${slot}: ${parsedRes.parsed.verdict} (${parsedRes.parsed.impact_tier}, ${(durationMs / 1000).toFixed(1)}s)`,
        );
        onSlotEvent?.({
          type: 'SLOT_DONE',
          slot,
          model: actualModel,
          requestedModel: slotCfg.model,
          destination: slotCfg.destination_tier,
          status: 'VALID',
          verdict: parsedRes.parsed.verdict,
          impactTier: parsedRes.parsed.impact_tier,
          confidence: parsedRes.parsed.confidence,
          durationMs,
        });
        return { ...lastRecord, reused: false, sentPayloadSha256: sentSha };
      }

      // INVALID schema or missing verifiable rationale -> max 1 technical schema reminder retry.
      lastRecord = store.recordReview({
        caseId,
        version,
        packetSha256,
        slot,
        requestedModel: slotCfg.model,
        actualModel,
        rubricVersion,
        protocolVersion,
        commonPayloadSha256: sentSha,
        status: 'INVALID',
        durationMs,
        rawPath,
        errorMessage: parsedRes.error,
      });
      if (attempt < maxAttempts) {
        onProgress?.(`[review]  ${slot}: INVALID (${parsedRes.error}) — technical schema retry ${attempt}/${maxAttempts - 1}`);
        promptForAttempt = `${userPrompt}\n\n[TECHNICAL FORMAT REMINDER: Previous response failed schema validation (${parsedRes.error}). Return ONLY one valid JSON object citing ONLY IDs from [${validIds.join(', ')}]. If verdict is "abaixo_do_piso" or "refutado", include non-empty policy_basis.rule_ref and policy_basis.rule_summary. If verdict is "insuficiente", include at least one missing_evidence object with both non-empty "fact" and "decision_change".]`;
      } else {
        fs.writeFileSync(path.join(reviewsDir, `${slot}.json`), JSON.stringify(lastRecord, null, 2) + '\n', 'utf8');
        onProgress?.(`[review]  ${slot}: INVALID (${parsedRes.error}) after retry`);
      }
    } catch (err) {
      const durationMs = err?.durationMs ?? Date.now() - t0;
      const { status, errorMessage } = classifyError(err);
      lastRecord = store.recordReview({
        caseId,
        version,
        packetSha256,
        slot,
        requestedModel: slotCfg.model,
        actualModel: null,
        rubricVersion,
        protocolVersion,
        commonPayloadSha256: expectedCommonPayloadSha256,
        status,
        durationMs,
        errorMessage,
      });
      if (attempt < maxAttempts) {
        onProgress?.(`[review]  ${slot}: ${status} (${errorMessage.slice(0, 120)}) — retry ${attempt}/${maxAttempts - 1}`);
      } else {
        fs.writeFileSync(path.join(reviewsDir, `${slot}.json`), JSON.stringify(lastRecord, null, 2) + '\n', 'utf8');
        onProgress?.(`[review]  ${slot}: ${status} (${errorMessage.slice(0, 120)})`);
      }
    }
  }

  return { ...lastRecord, reused: false, sentPayloadSha256: lastSentSha };
}

/**
 * Runs Zone 2 parallel blind review over a sealed packet version with privacy gate,
 * NO_SILENT_FALLBACK, post-adapter common_payload_sha256 parity check, and crash-safe resume.
 */
export async function runBlindReview({
  store,
  routes,
  assetRecord,
  caseRecord,
  versionRecord,
  reviewsDir,
  reviewers = null,
  slotsToRun = ['reviewer_a', 'reviewer_b'],
  forceFull = false,
  onProgress = null,
  onSlotEvent = null,
}) {
  const rubricVersion = versionRecord.rubricVersion || routes.rubric_version || RUBRIC_VERSION;
  const protocolVersion = routes.protocol_version || PROTOCOL_VERSION;
  const minFloor = assetRecord?.policy?.min_floor || routes.policy?.default_min_floor || 'P2';
  const noSilentFallback = routes.policy?.no_silent_fallback !== false;
  const requireParity = routes.policy?.require_adapter_payload_parity !== false;
  const maxTechnicalRetries = routes.policy?.max_technical_retries ?? 1;
  const stageOrder = String(routes.policy?.stage_order || 'parallel').toLowerCase();
  const useSlotBFirst =
    !forceFull &&
    stageOrder === 'slot_b_first' &&
    slotsToRun.includes('reviewer_a') &&
    slotsToRun.includes('reviewer_b');

  fs.mkdirSync(reviewsDir, { recursive: true });

  // Privacy / data-destination gate BEFORE any outbound call.
  const allowedDestinations = new Set(assetRecord?.allowedDestinations || []);
  const disallowed = [];
  for (const slot of slotsToRun) {
    const cfg = routes.slots?.[slot];
    if (!cfg || !cfg.enabled) {
      disallowed.push(`${slot}:slot_disabled`);
      continue;
    }
    if (!allowedDestinations.has(cfg.destination_tier)) {
      disallowed.push(`${slot}:${cfg.destination_tier}`);
    }
  }

  if (disallowed.length > 0) {
    const reason = `DATA_DESTINATION_DISALLOWED (${disallowed.join(', ')})`;
    const decision = store.recordDecision({
      caseId: caseRecord.caseId,
      version: versionRecord.version,
      packetSha256: versionRecord.packetSha256,
      outcome: 'HOLD',
      reason,
      followups: [`Authorize destination tier(s) in asset policy or review locally: ${disallowed.join(', ')}`],
    });
    fs.writeFileSync(path.join(reviewsDir, 'decision.json'), JSON.stringify(decision, null, 2) + '\n', 'utf8');
    store.appendEvent({
      assetId: assetRecord.assetId,
      caseId: caseRecord.caseId,
      eventType: 'PRIVACY_GATE_HOLD',
      payload: { version: versionRecord.version, disallowed },
    });
    onProgress?.(`[privacy] HOLD — ${reason} (0 outbound calls made)`);
    return { reviews: [], decision, payloadParityOk: true, commonPayloadSha256: null };
  }

  const rendered = renderBlindPacketPrompt({
    packetDir: versionRecord.packetDir,
    rubricVersion,
  });
  const systemPrompt = buildBlindReviewSystemPrompt();
  const userPrompt = `${rendered.promptText}\n\n${buildBlindReviewRubricFooter(rendered.validIds)}`;
  const expectedCommonPayloadSha256 = computeCommonPayloadSha256(systemPrompt, userPrompt);

  store.upsertCase({
    caseId: caseRecord.caseId,
    assetId: assetRecord.assetId,
    rootCauseId: caseRecord.rootCauseId,
    round: caseRecord.round,
    status: 'REVIEWING',
  });
  store.appendEvent({
    assetId: assetRecord.assetId,
    caseId: caseRecord.caseId,
    eventType: 'REVIEW_STARTED',
    payload: {
      version: versionRecord.version,
      packetSha256: versionRecord.packetSha256,
      protocolVersion,
      rubricVersion,
      commonPayloadSha256: expectedCommonPayloadSha256,
      slots: slotsToRun,
    },
  });

  const resolvedAdapters = {};
  for (const slot of slotsToRun) {
    if (reviewers && typeof reviewers[slot] === 'function') {
      resolvedAdapters[slot] = reviewers[slot];
    } else {
      const cfg = routes.slots[slot];
      if (cfg.kind === 'openai-chat' || cfg.kind === 'openai-sse') {
        resolvedAdapters[slot] = buildOpenAIChatAdapter(cfg, {
          cordisPatchPath: routes.cordis_patch_path,
          credentialsPath: routes.credentials_path,
        });
      } else if (cfg.kind === 'neon-force-ask') {
        resolvedAdapters[slot] = buildNeonAdapter(cfg, HERE);
      } else {
        throw new Error(`Unsupported reviewer slot kind: ${cfg.kind}`);
      }
    }
  }

  const runSlot = (slot) =>
    executeSingleSlot({
      slot,
      slotCfg: routes.slots[slot],
      adapter: resolvedAdapters[slot],
      store,
      caseId: caseRecord.caseId,
      version: versionRecord.version,
      packetSha256: versionRecord.packetSha256,
      rubricVersion,
      protocolVersion,
      expectedCommonPayloadSha256,
      systemPrompt,
      userPrompt,
      validIds: rendered.validIds,
      reviewsDir,
      noSilentFallback,
      maxTechnicalRetries,
      onProgress,
      onSlotEvent,
    });

  let slotResults;
  let slotBGateShortCircuit = false;
  let decided;
  let payloadParityOk;

  if (useSlotBFirst) {
    const resB = await runSlot('reviewer_b');
    const parityB = !requireParity || (resB.sentPayloadSha256 || resB.commonPayloadSha256 || null) === expectedCommonPayloadSha256;
    const gate = decideSlotBGate(resB, { minFloor, payloadParityOk: parityB });

    if (!gate.passToSlotA) {
      slotBGateShortCircuit = true;
      slotResults = [resB];
      payloadParityOk = parityB;
      decided = { outcome: gate.outcome, reason: gate.reason, followups: gate.followups || [] };
      onProgress?.(`[gate]    Slot B gate stopped before Slot A (${gate.outcome} — ${gate.reason})`);
      onSlotEvent?.({
        type: 'SLOT_SKIPPED',
        slot: 'reviewer_a',
        model: routes.slots.reviewer_a?.model || 'reviewer_a',
        destination: routes.slots.reviewer_a?.destination_tier || '',
        reason: gate.reason,
      });
    } else {
      onProgress?.(
        `[gate]    Slot B verified ${resB.parsed?.verdict}/${resB.parsed?.impact_tier} >= ${minFloor} — dispatching blind Slot A (${routes.slots.reviewer_a?.model})...`,
      );
      const resA = await runSlot('reviewer_a');
      slotResults = [resA, resB];
      const sentHashes = slotResults.map((r) => r.sentPayloadSha256 || r.commonPayloadSha256 || null);
      payloadParityOk = !requireParity || sentHashes.every((h) => h === expectedCommonPayloadSha256);
      if (!payloadParityOk) {
        onProgress?.(`[parity]  MISMATCH expected=${expectedCommonPayloadSha256.slice(0, 12)} got=${sentHashes.map((h) => (h || 'null').slice(0, 12)).join(' vs ')}`);
      }
      decided = decideVersion(resA, resB, { minFloor, payloadParityOk });
    }
  } else {
    slotResults = await Promise.all(slotsToRun.map((slot) => runSlot(slot)));

    // Verify post-adapter common payload hash parity across all slots.
    const sentHashes = slotResults.map((r) => r.sentPayloadSha256 || r.commonPayloadSha256 || null);
    payloadParityOk = !requireParity || sentHashes.every((h) => h === expectedCommonPayloadSha256);
    if (!payloadParityOk) {
      onProgress?.(`[parity]  MISMATCH expected=${expectedCommonPayloadSha256.slice(0, 12)} got=${sentHashes.map((h) => (h || 'null').slice(0, 12)).join(' vs ')}`);
    }

    const bySlot = Object.fromEntries(slotResults.map((r) => [r.slot, r]));
    decided =
      slotsToRun.length === 1
        ? decideVersion(slotResults[0], slotResults[0], { minFloor, payloadParityOk })
        : decideVersion(bySlot.reviewer_a, bySlot.reviewer_b, { minFloor, payloadParityOk });
  }

  const decision = store.recordDecision({
    caseId: caseRecord.caseId,
    version: versionRecord.version,
    packetSha256: versionRecord.packetSha256,
    outcome: decided.outcome,
    reason: decided.reason,
    followups: decided.followups,
  });

  const decisionArtifact = {
    ...decision,
    protocolVersion,
    rubricVersion,
    minFloor,
    stageOrder: useSlotBFirst ? 'slot_b_first' : 'parallel',
    slotBGateShortCircuit,
    slotAQuotaSaved: slotBGateShortCircuit,
    commonPayloadSha256: expectedCommonPayloadSha256,
    payloadParityOk,
    truncatedArtifacts: rendered.truncatedArtifacts,
  };
  fs.writeFileSync(path.join(reviewsDir, 'decision.json'), JSON.stringify(decisionArtifact, null, 2) + '\n', 'utf8');
  store.appendEvent({
    assetId: assetRecord.assetId,
    caseId: caseRecord.caseId,
    eventType: 'DECISION_RECORDED',
    payload: {
      version: versionRecord.version,
      packetSha256: versionRecord.packetSha256,
      protocolVersion,
      payloadParityOk,
      slotBGateShortCircuit,
      slotAQuotaSaved: slotBGateShortCircuit,
      outcome: decision.outcome,
      reason: decision.reason,
    },
  });

  onProgress?.(`[decide]  ${decision.outcome} — ${decision.reason} (parity=${payloadParityOk ? 'OK' : 'MISMATCH'})`);
  return {
    reviews: slotResults,
    decision,
    payloadParityOk,
    slotBGateShortCircuit,
    commonPayloadSha256: expectedCommonPayloadSha256,
  };
}
