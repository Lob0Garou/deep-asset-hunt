import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  computePacketSha256,
  sanitizeText,
  stripForbiddenBlindFields,
  verifyNoResidualSecrets,
} from './sanitizer.mjs';

const VALID_OBS_KINDS = new Set(['supporting', 'contradictory', 'negative_control']);

function normalizeWs(s) {
  return String(s ?? '').replace(/\s+/g, ' ').trim();
}

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function normalizePathForCompare(p) {
  const resolved = path.resolve(p);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function confinePath(realRoot, relPath) {
  if (typeof relPath !== 'string' || !relPath.trim()) {
    return { ok: false, code: 'EMPTY_FILE_PATH', detail: 'Empty file path' };
  }
  if (path.isAbsolute(relPath)) {
    return { ok: false, code: 'PATH_TRAVERSAL', detail: `Absolute path forbidden: ${relPath}` };
  }
  const candidate = path.resolve(realRoot, relPath);
  const relRaw = path.relative(normalizePathForCompare(realRoot), normalizePathForCompare(candidate));
  if (!relRaw || relRaw.startsWith('..') || path.isAbsolute(relRaw)) {
    return { ok: false, code: 'PATH_TRAVERSAL', detail: `Path escapes inbox: ${relPath}` };
  }
  if (!fs.existsSync(candidate)) {
    return { ok: false, code: 'MISSING_ARTIFACT_FILE', detail: `File not found in inbox: ${relPath}` };
  }
  const realTarget = fs.realpathSync(candidate);
  const relReal = path.relative(normalizePathForCompare(realRoot), normalizePathForCompare(realTarget));
  if (!relReal || relReal.startsWith('..') || path.isAbsolute(relReal)) {
    return { ok: false, code: 'SYMLINK_ESCAPE', detail: `Symlink escapes inbox: ${relPath}` };
  }
  const stat = fs.statSync(realTarget);
  if (!stat.isFile()) {
    return { ok: false, code: 'NOT_A_FILE', detail: `Not a regular file: ${relPath}` };
  }
  const posixRel = path.relative(realRoot, realTarget).split(path.sep).join('/');
  return { ok: true, realTarget, posixRel, size: stat.size };
}

const KNOWN_LLM_MODEL_RE = /^(?:gpt-[0-9]|claude-|gemini-|deepseek-|qwen|glm-[0-9]|kimi-|grok-|o[134]-|llama-)/i;

function detectLlmOutputInRaw(rawText) {
  const s = String(rawText ?? '').trim();
  if (!s) return null;
  if (/^#\s*Resposta\s+Neon\b/im.test(s) && /^-\s*modelo:\s*\S+/im.test(s)) {
    return 'Neon markdown response envelope inside raw observation';
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    try {
      const parsed = JSON.parse(s);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (Array.isArray(parsed.choices) && parsed.choices[0]?.message) {
          return 'OpenAI chat-completion envelope inside raw observation';
        }
        const modelStr = String(parsed.model || '').trim();
        if (modelStr && KNOWN_LLM_MODEL_RE.test(modelStr)) {
          const synthKeys = ['verdict', 'analysis', 'response', 'prompt', 'assistant', 'content', 'summary', 'choices', 'reasoning'];
          if (synthKeys.some((k) => k in parsed)) {
            return `LLM synthesis artifact ("model": "${modelStr}") cannot be placed in raw/`;
          }
        }
      }
    } catch {
      // not JSON; ignore
    }
  }
  return null;
}

function detectSyntheticHttpCapture(rawText, relPath = '') {
  const s = String(rawText ?? '');
  const isHttpFile = /\.(?:http|raw)$/i.test(String(relPath || ''));
  if (!isHttpFile && !/^HTTP\/(?:1\.[01]|2(?:\.0)?|3)\s+\d{3}/m.test(s)) {
    return null;
  }

  // 1) Multiplied status line (e.g., "HTTP/1.1 201 Created x2") never exists verbatim on the wire.
  if (/^HTTP\/[0-9.]+\s+\d{3}[^\r\n]*\s+x\d+\s*$/im.test(s)) {
    return 'Synthetic multiplied HTTP status line (e.g. "x2") — capture verbatim wire output instead';
  }

  // 2) Parenthetical agent narration masquerading as an HTTP response body.
  if (/^\((?:readback(?:\s+after\b)?|final(?:\s+state)?\s*:|both\s+persisted\s*:|and\s+an\s+identical\b)/im.test(s)) {
    return 'Agent narrative summary inside .http capture ("(readback...)" / "(final state:...)") — raw wire response required';
  }

  // 3) Response status line must be followed by at least one real HTTP response header before the blank line.
  const lines = s.split(/\r?\n/);
  const statusIdx = lines.findIndex((ln) => /^HTTP\/(?:1\.[01]|2(?:\.0)?|3)\s+\d{3}(?:\s+[^\r\n]*)?$/.test(ln.trim()));
  if (statusIdx >= 0) {
    let headerCount = 0;
    for (let i = statusIdx + 1; i < lines.length; i++) {
      const ln = lines[i];
      if (ln.trim() === '') break;
      if (/^[A-Za-z0-9-]+:\s*.*$/.test(ln)) {
        headerCount++;
      } else {
        break;
      }
    }
    if (headerCount === 0) {
      return 'HTTP response status line has zero verbatim response headers (capture real curl -i / fetch headers + body)';
    }
  } else if (isHttpFile) {
    return '.http file missing verbatim HTTP response status line (e.g. HTTP/1.1 200 OK)';
  }

  return null;
}

function smartTruncateArtifact(text, maxChars) {
  const s = String(text ?? '');
  if (s.length <= maxChars) return { text: s, truncated: false };

  // Preserve HTTP status line + Content-Type header + body slice when dealing with curl/HTTP captures.
  const crlf = s.indexOf('\r\n\r\n');
  const lf = s.indexOf('\n\n');
  const sep = crlf >= 0 ? crlf + 4 : lf >= 0 ? lf + 2 : -1;
  if (sep > 0 && /^HTTP\/\d/i.test(s.trimStart())) {
    const headLines = s
      .slice(0, sep)
      .split(/\r?\n/)
      .filter((line, idx) => idx === 0 || /^(?:content-type|location|set-cookie|www-authenticate|x-request-id):/i.test(line));
    const head = headLines.join('\n');
    const body = s.slice(sep);
    const budget = Math.max(200, maxChars - head.length - 64);
    const slicedBody = body.length <= budget ? body : `${body.slice(0, budget)}\n...[truncated ${body.length - budget} chars]`;
    return { text: `${head}\n\n${slicedBody}`, truncated: true };
  }

  const headLen = Math.max(120, Math.floor(maxChars * 0.78));
  const tailLen = Math.max(60, maxChars - headLen - 48);
  return {
    text: `${s.slice(0, headLen)}\n...[truncated ${s.length - headLen - tailLen} chars]...\n${s.slice(-tailLen)}`,
    truncated: true,
  };
}

/**
 * Deterministic ingest + seal engine (zero LLM calls).
 * Enforces confinement, citation verification, supporting + negative_control/contradictory neutrality,
 * pre-egress local sanitization, zero-residual-secret verification, blindness stripping, and SHA-256 sealing.
 */
export function ingestAndSealCase({
  inboxDir,
  caseRootDir,
  version,
  rubricVersion = 'v1.0.0',
  allowMissingNegativeControl = false,
  allowSyntheticHttp = false,
  maxFileBytes = 256 * 1024,
}) {
  const lintErrors = [];
  const pushErr = (code, detail) => lintErrors.push({ code, detail });

  if (!inboxDir || !fs.existsSync(inboxDir)) {
    pushErr('INBOX_MISSING', `Inbox directory not found: ${inboxDir}`);
    return { ok: false, lintStatus: 'FAIL', lintErrors, packetDir: null, packetSha256: null, redactionsCount: 0, manifest: null };
  }

  const realInbox = fs.realpathSync(inboxDir);
  const draftPath = path.join(realInbox, 'draft.json');
  if (!fs.existsSync(draftPath)) {
    pushErr('DRAFT_MISSING', 'inbox/draft.json is required');
    return { ok: false, lintStatus: 'FAIL', lintErrors, packetDir: null, packetSha256: null, redactionsCount: 0, manifest: null };
  }

  let draft;
  try {
    draft = JSON.parse(fs.readFileSync(draftPath, 'utf8'));
  } catch (err) {
    pushErr('DRAFT_INVALID_JSON', `Failed to parse draft.json: ${err.message}`);
    return { ok: false, lintStatus: 'FAIL', lintErrors, packetDir: null, packetSha256: null, redactionsCount: 0, manifest: null };
  }

  const caseId = String(draft?.case_id || '').trim();
  const asset = String(draft?.asset || '').trim();
  const round = Number(draft?.round);
  const claimSummary = String(draft?.claim?.summary || '').trim();
  const guaranteeViolated = String(draft?.claim?.guarantee_violated || '').trim();
  const impactHypothesis = String(draft?.claim?.impact_hypothesis || '').trim();

  if (!caseId) pushErr('MISSING_CASE_ID', 'draft.case_id is required');
  if (!asset) pushErr('MISSING_ASSET', 'draft.asset is required');
  if (!Number.isInteger(round) || round < 1) pushErr('INVALID_ROUND', 'draft.round must be a positive integer');
  if (!claimSummary) pushErr('MISSING_CLAIM_SUMMARY', 'draft.claim.summary is required');
  if (!guaranteeViolated) pushErr('MISSING_GUARANTEE_VIOLATED', 'draft.claim.guarantee_violated is required');
  if (!Array.isArray(draft?.observations) || draft.observations.length === 0) {
    pushErr('MISSING_OBSERVATIONS', 'draft.observations must be a non-empty array');
  }
  if (draft?.context_sources !== undefined && !Array.isArray(draft.context_sources)) {
    pushErr('INVALID_CONTEXT_SOURCES', 'draft.context_sources must be an array');
  }

  let totalRedactions = 0;
  const stagedFiles = [];
  const manifestObservations = [];
  const manifestContexts = [];
  const seenIds = new Set();

  let supportingCount = 0;
  let contrastCount = 0;

  for (const obs of Array.isArray(draft?.observations) ? draft.observations : []) {
    const id = String(obs?.id || '').trim();
    const kind = String(obs?.kind || '').trim().toLowerCase();
    if (!id) {
      pushErr('MISSING_OBSERVATION_ID', 'Every observation requires a non-empty id');
      continue;
    }
    if (seenIds.has(id)) {
      pushErr('DUPLICATE_ARTIFACT_ID', `Duplicate id: ${id}`);
      continue;
    }
    seenIds.add(id);

    if (obs?.is_model_summary === true || String(obs?.source_type || '').toLowerCase() === 'model_summary') {
      pushErr('MODEL_SUMMARY_NOT_ORIGINAL', `${id}: model summaries cannot be promoted as original observations`);
      continue;
    }
    if (!VALID_OBS_KINDS.has(kind)) {
      pushErr('INVALID_OBSERVATION_KIND', `${id}: kind must be supporting, contradictory, or negative_control (got "${kind}")`);
      continue;
    }
    if (kind === 'supporting') supportingCount++;
    if (kind === 'contradictory' || kind === 'negative_control') contrastCount++;

    const conf = confinePath(realInbox, obs?.file);
    if (!conf.ok) {
      pushErr(conf.code, `${id}: ${conf.detail}`);
      continue;
    }
    if (conf.size > maxFileBytes) {
      pushErr('ARTIFACT_TOO_LARGE', `${id}: ${conf.posixRel} is ${conf.size} bytes (max ${maxFileBytes})`);
      continue;
    }

    const rawText = fs.readFileSync(conf.realTarget, 'utf8');
    const llmContam = detectLlmOutputInRaw(rawText);
    if (llmContam) {
      pushErr('LLM_OUTPUT_IN_RAW', `${id}: ${llmContam} (${conf.posixRel})`);
      continue;
    }
    if (!allowSyntheticHttp) {
      const syntheticHttp = detectSyntheticHttpCapture(rawText, conf.posixRel);
      if (syntheticHttp) {
        pushErr('SYNTHETIC_HTTP_CAPTURE', `${id}: ${syntheticHttp} (${conf.posixRel})`);
        continue;
      }
    }
    if (obs?.excerpt !== undefined && String(obs.excerpt).trim() !== '') {
      const needle = normalizeWs(obs.excerpt);
      const haystack = normalizeWs(rawText);
      if (!haystack.includes(needle)) {
        pushErr('BROKEN_OBSERVATION_EXCERPT', `${id}: excerpt not found verbatim in ${conf.posixRel}`);
        continue;
      }
    }

    const san = sanitizeText(rawText);
    totalRedactions += san.redactionsCount;
    const residual = verifyNoResidualSecrets(san.text);
    if (!residual.ok) {
      pushErr('UNREDACTED_SECRET_RESIDUAL', `${id}: residual secret(s) detected (${residual.findings.map((f) => f.type).join(', ')})`);
      continue;
    }

    const sanExcerpt = obs?.excerpt ? sanitizeText(String(obs.excerpt)) : { text: '', redactionsCount: 0 };
    totalRedactions += sanExcerpt.redactionsCount;

    const packetRel = `raw/${conf.posixRel.replace(/^raw\//i, '')}`;
    const buf = Buffer.from(san.text, 'utf8');
    stagedFiles.push({ packetRel, buf });
    manifestObservations.push({
      id,
      kind,
      packet_file: packetRel,
      file_sha256: sha256Buffer(buf),
      bytes: buf.length,
      excerpt: sanExcerpt.text,
    });
  }

  for (const ctx of Array.isArray(draft?.context_sources) ? draft.context_sources : []) {
    const id = String(ctx?.id || '').trim();
    if (!id) {
      pushErr('MISSING_CONTEXT_ID', 'Every context_source requires a non-empty id');
      continue;
    }
    if (seenIds.has(id)) {
      pushErr('DUPLICATE_ARTIFACT_ID', `Duplicate id: ${id}`);
      continue;
    }
    seenIds.add(id);

    const conf = confinePath(realInbox, ctx?.file);
    if (!conf.ok) {
      pushErr(conf.code, `${id}: ${conf.detail}`);
      continue;
    }
    if (conf.size > maxFileBytes) {
      pushErr('ARTIFACT_TOO_LARGE', `${id}: ${conf.posixRel} is ${conf.size} bytes (max ${maxFileBytes})`);
      continue;
    }

    const rawText = fs.readFileSync(conf.realTarget, 'utf8');
    const san = sanitizeText(rawText);
    totalRedactions += san.redactionsCount;
    const residual = verifyNoResidualSecrets(san.text);
    if (!residual.ok) {
      pushErr('UNREDACTED_SECRET_RESIDUAL', `${id}: residual secret(s) detected (${residual.findings.map((f) => f.type).join(', ')})`);
      continue;
    }

    const packetRel = `context/${conf.posixRel.replace(/^context\//i, '')}`;
    const buf = Buffer.from(san.text, 'utf8');
    stagedFiles.push({ packetRel, buf });
    manifestContexts.push({
      id,
      kind: String(ctx?.kind || 'context').trim(),
      packet_file: packetRel,
      file_sha256: sha256Buffer(buf),
      bytes: buf.length,
      captured_at: ctx?.captured_at ? String(ctx.captured_at) : null,
      version_ref: ctx?.version_ref ? String(ctx.version_ref) : null,
    });
  }

  if (supportingCount < 1) {
    pushErr('MISSING_SUPPORTING_OBSERVATION', 'At least one supporting observation is required');
  }
  if (!allowMissingNegativeControl && contrastCount < 1) {
    pushErr(
      'MISSING_NEGATIVE_CONTROL_OR_CONTRADICTORY',
      'At least one negative_control or contradictory observation is required before sealing',
    );
  }

  // Optional policy file
  let policyObj = {};
  if (draft?.policy_file) {
    const conf = confinePath(realInbox, draft.policy_file);
    if (!conf.ok) {
      pushErr(conf.code, `policy_file: ${conf.detail}`);
    } else if (conf.size > maxFileBytes) {
      pushErr('ARTIFACT_TOO_LARGE', `policy_file exceeds ${maxFileBytes} bytes`);
    } else {
      const rawPol = fs.readFileSync(conf.realTarget, 'utf8');
      const sanPol = sanitizeText(rawPol);
      totalRedactions += sanPol.redactionsCount;
      const resPol = verifyNoResidualSecrets(sanPol.text);
      if (!resPol.ok) {
        pushErr('UNREDACTED_SECRET_RESIDUAL', 'policy_file contains residual secret(s)');
      } else {
        try {
          policyObj = stripForbiddenBlindFields(JSON.parse(sanPol.text));
        } catch {
          policyObj = { raw_policy_text: sanPol.text };
        }
      }
    }
  } else if (draft?.policy && typeof draft.policy === 'object') {
    const sanStr = sanitizeText(JSON.stringify(draft.policy));
    totalRedactions += sanStr.redactionsCount;
    policyObj = stripForbiddenBlindFields(JSON.parse(sanStr.text));
  }

  // Sanitize claim fields and verify zero residual secrets
  const sanSummary = sanitizeText(claimSummary);
  const sanGuarantee = sanitizeText(guaranteeViolated);
  const sanImpact = sanitizeText(impactHypothesis);
  totalRedactions += sanSummary.redactionsCount + sanGuarantee.redactionsCount + sanImpact.redactionsCount;
  const claimResidual = verifyNoResidualSecrets(`${sanSummary.text}\n${sanGuarantee.text}\n${sanImpact.text}`);
  if (!claimResidual.ok) {
    pushErr('UNREDACTED_SECRET_RESIDUAL', 'Claim text contains residual secret(s)');
  }

  if (lintErrors.length > 0) {
    return {
      ok: false,
      lintStatus: 'FAIL',
      lintErrors,
      packetDir: null,
      packetSha256: null,
      redactionsCount: totalRedactions,
      manifest: null,
    };
  }

  const verSlug = `v${String(version).padStart(4, '0')}`;
  const packetDir = path.resolve(caseRootDir, verSlug, 'packet');
  fs.mkdirSync(packetDir, { recursive: true });

  // Deduplicate staged file writes by packetRel
  const written = new Set();
  for (const item of stagedFiles) {
    if (written.has(item.packetRel)) continue;
    written.add(item.packetRel);
    const outPath = path.join(packetDir, ...item.packetRel.split('/'));
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, item.buf);
  }

  const policyClean = stripForbiddenBlindFields(policyObj);
  fs.writeFileSync(path.join(packetDir, 'policy.json'), JSON.stringify(policyClean, null, 2) + '\n', 'utf8');

  const manifest = stripForbiddenBlindFields({
    case_id: caseId,
    asset,
    round,
    rubric_version: rubricVersion,
    claim: {
      summary: sanSummary.text,
      guarantee_violated: sanGuarantee.text,
      impact_hypothesis: sanImpact.text,
      status: 'unverified',
    },
    observations: manifestObservations,
    context_sources: manifestContexts,
  });

  fs.writeFileSync(path.join(packetDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  const packetSha256 = computePacketSha256(packetDir);
  return {
    ok: true,
    lintStatus: 'PASS',
    lintErrors: [],
    packetDir,
    packetSha256,
    redactionsCount: totalRedactions,
    manifest,
  };
}

const PRIORITY_SCOPE_KEYS = [
  'name',
  'program',
  'handle',
  'platform',
  'url',
  'asset',
  'assets',
  'targets',
  'in_scope',
  'inScope',
  'eligible',
  'out_of_scope',
  'outOfScope',
  'exclusions',
  'rewards',
  'bounties',
  'bounty',
  'severity',
  'payouts',
  'vrt',
  'rules',
  'policy',
];

function prioritizeContextContent(rawContent, maxChars) {
  const s = String(rawContent ?? '');
  if (s.length <= maxChars) return s;
  const trimmed = s.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const ordered = {};
        const keys = Object.keys(parsed);
        const rank = (k) => {
          const low = k.toLowerCase();
          const idx = PRIORITY_SCOPE_KEYS.findIndex((pk) => pk.toLowerCase() === low || low.includes(pk.toLowerCase()));
          return idx >= 0 ? idx : 999;
        };
        keys.sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : a > b ? 1 : 0));
        for (const k of keys) ordered[k] = parsed[k];
        return JSON.stringify(ordered, null, 2);
      }
    } catch {
      // non-JSON or malformed; use raw text
    }
  }
  return s;
}

/**
 * Renders a deterministic, neutral blind-review Markdown dossier straight from a sealed packet/.
 * Reserves a protected budget for CTX-* (Scope / Policy / Docs) FIRST so large multi-wire
 * observation sets (20+ OBS-* files) never starve program scope or payout rules.
 */
export function renderBlindPacketPrompt({
  packetDir,
  rubricVersion = 'v1.0.0',
  maxCharsPerArtifact = 3200,
  maxTotalChars = 24000,
  maxContextTotalChars = 7500,
  maxCharsPerContext = 3600,
}) {
  const manifestPath = path.join(packetDir, 'manifest.json');
  const policyPath = path.join(packetDir, 'policy.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const policy = fs.existsSync(policyPath) ? JSON.parse(fs.readFileSync(policyPath, 'utf8')) : {};
  const packetSha256 = computePacketSha256(packetDir);

  const truncatedArtifacts = [];
  const sections = [];

  sections.push(
    '# Blind Evidence Packet',
    '',
    `- case_id: \`${manifest.case_id}\``,
    `- asset: \`${manifest.asset}\``,
    `- round: \`${manifest.round}\``,
    `- rubric_version: \`${rubricVersion}\``,
    `- packet_sha256: \`${packetSha256}\``,
    '',
    '## Unverified Claim',
    `- summary: ${manifest.claim.summary}`,
    `- guarantee_violated: ${manifest.claim.guarantee_violated}`,
    ...(manifest.claim.impact_hypothesis ? [`- impact_hypothesis: ${manifest.claim.impact_hypothesis}`] : []),
    '- status: `unverified` (treat strictly as a hypothesis to test against raw evidence)',
    '',
  );

  const policyStr = JSON.stringify(policy, null, 2);
  if (policyStr && policyStr !== '{}') {
    const polSlice = smartTruncateArtifact(policyStr, Math.min(3600, maxCharsPerContext));
    if (polSlice.truncated) truncatedArtifacts.push('policy.json');
    sections.push('## Policy Snapshot', '```json', polSlice.text, '```', '');
  }

  let usedChars = sections.join('\n').length;

  // 1. Render CTX-* (Scope / Policy / Docs) FIRST with a dedicated protected budget.
  const ctxList = manifest.context_sources || [];
  if (ctxList.length > 0) {
    const protectedCtxBudget = Math.min(maxContextTotalChars, Math.max(2400, Math.floor((maxTotalChars - usedChars) * 0.4)));
    const perCtxShare = Math.min(maxCharsPerContext, Math.max(1200, Math.floor(protectedCtxBudget / ctxList.length)));
    sections.push('## Context Sources (Scope / Docs / Policy — Protected Budget)', '');
    let ctxUsed = 0;
    for (let i = 0; i < ctxList.length; i++) {
      const ctx = ctxList[i];
      const artPath = path.join(packetDir, ...ctx.packet_file.split('/'));
      const rawContent = fs.existsSync(artPath) ? fs.readFileSync(artPath, 'utf8') : '[missing context]';
      const remainingCtx = Math.max(1200, protectedCtxBudget - ctxUsed);
      const budget = Math.min(maxCharsPerContext, Math.max(perCtxShare, Math.floor(remainingCtx / Math.max(1, ctxList.length - i))));
      const prioritized = prioritizeContextContent(rawContent, budget);
      const sliced = smartTruncateArtifact(prioritized, budget);
      if (sliced.truncated) truncatedArtifacts.push(ctx.id);

      const block = [
        `### ${ctx.id} [${ctx.kind}] — \`${ctx.packet_file}\`${ctx.version_ref ? ` (ref: ${ctx.version_ref})` : ''}`,
        '```text',
        sliced.text,
        '```',
        '',
      ].join('\n');
      sections.push(block);
      ctxUsed += sliced.text.length;
      usedChars += block.length;
    }
  }

  // 2. Render OBS-* fairly across the remaining budget without starving earlier/later files.
  const obsList = manifest.observations || [];
  sections.push('## Observations (Sanitized Originals)', '');
  const obsBudgetTotal = Math.max(4000, maxTotalChars - usedChars);
  let obsUsed = 0;
  for (let i = 0; i < obsList.length; i++) {
    const obs = obsList[i];
    const artPath = path.join(packetDir, ...obs.packet_file.split('/'));
    const rawContent = fs.existsSync(artPath) ? fs.readFileSync(artPath, 'utf8') : '[missing artifact]';
    const remainingObs = Math.max(500, obsBudgetTotal - obsUsed);
    const fairShare = Math.max(500, Math.floor(remainingObs / Math.max(1, obsList.length - i)));
    const budget = Math.min(maxCharsPerArtifact, fairShare);
    const sliced = smartTruncateArtifact(rawContent, budget);
    if (sliced.truncated) truncatedArtifacts.push(obs.id);

    const block = [
      `### ${obs.id} [${obs.kind}] — \`${obs.packet_file}\` (${obs.bytes} B)`,
      ...(obs.excerpt ? [`- cited_excerpt: \`${obs.excerpt.slice(0, 240)}\``] : []),
      '```text',
      sliced.text,
      '```',
      '',
    ].join('\n');
    sections.push(block);
    obsUsed += sliced.text.length;
    usedChars += block.length;
  }

  const validIds = [
    ...(manifest.observations || []).map((o) => o.id),
    ...(manifest.context_sources || []).map((c) => c.id),
  ];

  return {
    promptText: sections.join('\n'),
    manifest,
    packetSha256,
    validIds,
    truncatedArtifacts,
  };
}
