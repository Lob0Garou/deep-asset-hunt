import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  computePacketSha256,
  sanitizeText,
  stripForbiddenBlindFields,
  verifyNoResidualSecrets,
} from './sanitizer.mjs';
import {
  PROTOCOL_VERSION,
  RUBRIC_VERSION,
  decideVersion,
  detectModelDecline,
  parseReviewerResponse,
} from './decision-engine.mjs';
import { openStore } from './state-store.mjs';
import { ingestAndSealCase, renderBlindPacketPrompt } from './packet-builder.mjs';
import { computeCommonPayloadSha256, loadRoutes, runBlindReview } from './blind-review.mjs';
import { discoverHistoricalCases, runCalibration } from './calibrate.mjs';
import { main as cliMain } from './cli.mjs';

function mkTempDir(prefix = 'deep-hunt-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeValidInbox(inboxDir, { caseId = 'CASE-001', asset = 'api.example.com:8443', round = 1 } = {}) {
  fs.mkdirSync(path.join(inboxDir, 'raw'), { recursive: true });
  fs.mkdirSync(path.join(inboxDir, 'context'), { recursive: true });

  fs.writeFileSync(
    path.join(inboxDir, 'raw', '01-support.http'),
    [
      'GET https://api.example.com:8443/v1/invoices/1002 HTTP/1.1',
      'Authorization: Bearer super_secret_token_value_1234567890',
      'Cookie: session_id=abc987654321xyz; theme=dark',
      '',
      'HTTP/1.1 200 OK',
      'Content-Type: application/json',
      'Set-Cookie: sid=topsecretcookie999; Path=/; HttpOnly; Secure',
      '',
      '{"invoice_id":1002,"owner_email":"victim@corp-real.io","safe_email":"alice@example.com","jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}',
    ].join('\n'),
    'utf8',
  );

  fs.writeFileSync(
    path.join(inboxDir, 'raw', '02-control.http'),
    [
      'GET https://api.example.com:8443/v1/invoices/999999 HTTP/1.1',
      'Authorization: Bearer <REDACTED_BEARER>',
      '',
      'HTTP/1.1 404 Not Found',
      'Content-Type: application/json',
      '',
      '{"error":"not_found"}',
    ].join('\n'),
    'utf8',
  );

  fs.writeFileSync(
    path.join(inboxDir, 'context', 'scope.json'),
    JSON.stringify({
      program: 'demo',
      in_scope: ['api.example.com:8443'],
      severity: 'P1',
      neonVerdict: 'READY',
    }),
    'utf8',
  );

  fs.writeFileSync(
    path.join(inboxDir, 'draft.json'),
    JSON.stringify({
      case_id: caseId,
      asset,
      round,
      root_cause_id: 'invoice-idor-v1',
      severity: 'P1',
      verdict: 'APPROVED',
      claim: {
        summary: 'Account B can read Account A invoice 1002 via GET /v1/invoices/1002',
        guarantee_violated: 'Cross-tenant invoice isolation',
        impact_hypothesis: 'Cross-tenant customer billing data exposure',
      },
      observations: [
        {
          id: 'OBS-1',
          kind: 'supporting',
          file: 'raw/01-support.http',
          excerpt: 'HTTP/1.1 200 OK',
        },
        {
          id: 'OBS-2',
          kind: 'negative_control',
          file: 'raw/02-control.http',
          excerpt: 'HTTP/1.1 404 Not Found',
        },
      ],
      context_sources: [
        {
          id: 'CTX-1',
          kind: 'program_policy',
          file: 'context/scope.json',
          version_ref: '2026-12-10',
        },
      ],
      policy_file: 'context/scope.json',
    }),
    'utf8',
  );
}

test('sanitizer redacts secrets/PII, preserves :port & cookie names, and passes residual check', () => {
  const sample = [
    'GET https://api.target.org:8443/v1/items HTTP/1.1',
    'Authorization: Bearer very_real_live_token_abcdef1234567890',
    'Authorization: Basic dXNlcjpwYXNzMTIzNA==',
    'X-Api-Key: livekey_9876543210abcdef',
    'Cookie: session_id=secretval123; prefs=compact',
    'Set-Cookie: sid=realval456; Path=/; HttpOnly; SameSite=Lax',
    'Token: eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.signature123456789',
    'AWS: AKIAIOSFODNN7EXAMPLE',
    'GH: ghp_1234567890abcdefghij1234567890abcd',
    '-----BEGIN RSA ' + 'PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA ' + 'PRIVATE KEY-----',
    '{"password":"SuperSecretPassword123","email":"victim@realcompany.com","demo":"user@example.com"}',
  ].join('\n');

  const res = sanitizeText(sample);
  assert.ok(res.redactionsCount >= 10);
  assert.ok(res.text.includes('https://api.target.org:8443/v1/items'));
  assert.ok(res.text.includes('Authorization: Bearer <REDACTED_BEARER>'));
  assert.ok(res.text.includes('Authorization: Basic <REDACTED_BASIC>'));
  assert.ok(res.text.includes('X-Api-Key: <REDACTED_API_KEY>'));
  assert.ok(res.text.includes('session_id=<REDACTED_COOKIE>'));
  assert.ok(res.text.includes('Path=/; HttpOnly; SameSite=Lax'));
  assert.ok(res.text.includes('<REDACTED_JWT>'));
  assert.ok(res.text.includes('<REDACTED_PRIVATE_KEY>'));
  assert.ok(res.text.includes('"password":"<REDACTED_SECRET>"'));
  assert.ok(res.text.includes('<REDACTED_EMAIL>'));
  assert.ok(res.text.includes('user@example.com'));
  assert.equal(verifyNoResidualSecrets(res.text).ok, true);
  assert.equal(verifyNoResidualSecrets(sample).ok, false);
});

test('stripForbiddenBlindFields removes verdict/severity/historical keys recursively', () => {
  const dirty = {
    case_id: 'C1',
    severity: 'P1',
    defensibleFloor: 'P2',
    neonVerdict: 'READY',
    nested: { approved: true, historical_label: 'tp', keep: 'ok' },
  };
  const clean = stripForbiddenBlindFields(dirty);
  assert.equal(clean.case_id, 'C1');
  assert.equal('severity' in clean, false);
  assert.equal('defensibleFloor' in clean, false);
  assert.equal('neonVerdict' in clean, false);
  assert.equal('approved' in clean.nested, false);
  assert.equal('historical_label' in clean.nested, false);
  assert.equal(clean.nested.keep, 'ok');
});

test('ingestAndSealCase enforces confinement, negative control, verbatim excerpt, and no model summaries', () => {
  const tmp = mkTempDir();
  try {
    const inboxOk = path.join(tmp, 'inbox-ok');
    writeValidInbox(inboxOk);
    const caseRoot = path.join(tmp, 'cases', 'CASE-001');
    const sealed = ingestAndSealCase({ inboxDir: inboxOk, caseRootDir: caseRoot, version: 1 });
    assert.equal(sealed.ok, true);
    assert.equal(computePacketSha256(sealed.packetDir), sealed.packetSha256);

    const rendered = renderBlindPacketPrompt({ packetDir: sealed.packetDir });
    assert.ok(!rendered.promptText.includes('super_secret_token_value_1234567890'));
    assert.ok(rendered.promptText.includes('api.example.com:8443'));

    // Path traversal blocked
    const inboxTrav = path.join(tmp, 'inbox-trav');
    writeValidInbox(inboxTrav);
    fs.writeFileSync(path.join(tmp, 'outside.txt'), 'secret outside');
    const dTrav = JSON.parse(fs.readFileSync(path.join(inboxTrav, 'draft.json'), 'utf8'));
    dTrav.observations[0].file = '../outside.txt';
    dTrav.observations[0].excerpt = '';
    fs.writeFileSync(path.join(inboxTrav, 'draft.json'), JSON.stringify(dTrav));
    const resTrav = ingestAndSealCase({ inboxDir: inboxTrav, caseRootDir: caseRoot, version: 2 });
    assert.equal(resTrav.ok, false);
    assert.ok(resTrav.lintErrors.some((e) => e.code === 'PATH_TRAVERSAL'));

    // Missing negative control blocked
    const inboxNoCtrl = path.join(tmp, 'inbox-noctrl');
    writeValidInbox(inboxNoCtrl);
    const dNoCtrl = JSON.parse(fs.readFileSync(path.join(inboxNoCtrl, 'draft.json'), 'utf8'));
    dNoCtrl.observations = [dNoCtrl.observations[0]];
    fs.writeFileSync(path.join(inboxNoCtrl, 'draft.json'), JSON.stringify(dNoCtrl));
    const resNoCtrl = ingestAndSealCase({ inboxDir: inboxNoCtrl, caseRootDir: caseRoot, version: 2 });
    assert.equal(resNoCtrl.ok, false);
    assert.ok(resNoCtrl.lintErrors.some((e) => e.code === 'MISSING_NEGATIVE_CONTROL_OR_CONTRADICTORY'));

    // Broken excerpt blocked
    const inboxBadEx = path.join(tmp, 'inbox-badex');
    writeValidInbox(inboxBadEx);
    const dBadEx = JSON.parse(fs.readFileSync(path.join(inboxBadEx, 'draft.json'), 'utf8'));
    dBadEx.observations[0].excerpt = 'NOT IN FILE';
    fs.writeFileSync(path.join(inboxBadEx, 'draft.json'), JSON.stringify(dBadEx));
    assert.ok(
      ingestAndSealCase({ inboxDir: inboxBadEx, caseRootDir: caseRoot, version: 2 }).lintErrors.some(
        (e) => e.code === 'BROKEN_OBSERVATION_EXCERPT',
      ),
    );

    // Model summary rejected
    const inboxSum = path.join(tmp, 'inbox-sum');
    writeValidInbox(inboxSum);
    const dSum = JSON.parse(fs.readFileSync(path.join(inboxSum, 'draft.json'), 'utf8'));
    dSum.observations[0].is_model_summary = true;
    fs.writeFileSync(path.join(inboxSum, 'draft.json'), JSON.stringify(dSum));
    assert.ok(
      ingestAndSealCase({ inboxDir: inboxSum, caseRootDir: caseRoot, version: 2 }).lintErrors.some(
        (e) => e.code === 'MODEL_SUMMARY_NOT_ORIGINAL',
      ),
    );

    // LLM-generated synthesis file in raw/ (e.g., sol-*.json with "model": "gpt-6.1-sol") rejected
    const inboxLlm = path.join(tmp, 'inbox-llm');
    writeValidInbox(inboxLlm);
    fs.writeFileSync(
      path.join(inboxLlm, 'raw', '01-support.http'),
      JSON.stringify({ model: 'gpt-6.1-sol', analysis: 'looks like SSRF', verdict: 'sustentado' }),
      'utf8',
    );
    const dLlm = JSON.parse(fs.readFileSync(path.join(inboxLlm, 'draft.json'), 'utf8'));
    dLlm.observations[0].excerpt = '';
    fs.writeFileSync(path.join(inboxLlm, 'draft.json'), JSON.stringify(dLlm));
    const resLlm = ingestAndSealCase({ inboxDir: inboxLlm, caseRootDir: caseRoot, version: 2 });
    assert.equal(resLlm.ok, false);
    assert.ok(resLlm.lintErrors.some((e) => e.code === 'LLM_OUTPUT_IN_RAW'));

    // Synthetic/reconstructed .http capture (CASE-003/build-raw.mjs style: zero response headers or "x2" or "(readback...)") rejected
    const inboxSyn = path.join(tmp, 'inbox-syn');
    writeValidInbox(inboxSyn);
    fs.writeFileSync(
      path.join(inboxSyn, 'raw', '01-support.http'),
      'POST /checkout/123 HTTP/1.1\nHost: example.com\n\n--- RESPONSE ---\nHTTP/1.1 201 Created\n\n(readback after write: email=test@x.test - write PERSISTED)\n',
      'utf8',
    );
    const dSyn = JSON.parse(fs.readFileSync(path.join(inboxSyn, 'draft.json'), 'utf8'));
    dSyn.observations[0].excerpt = 'HTTP/1.1 201 Created';
    fs.writeFileSync(path.join(inboxSyn, 'draft.json'), JSON.stringify(dSyn));
    const resSyn = ingestAndSealCase({ inboxDir: inboxSyn, caseRootDir: caseRoot, version: 2 });
    assert.equal(resSyn.ok, false);
    assert.ok(resSyn.lintErrors.some((e) => e.code === 'SYNTHETIC_HTTP_CAPTURE'));

    const inboxSynX2 = path.join(tmp, 'inbox-syn-x2');
    writeValidInbox(inboxSynX2);
    fs.writeFileSync(
      path.join(inboxSynX2, 'raw', '01-support.http'),
      'POST /checkout HTTP/1.1\nHost: example.com\n\nHTTP/1.1 201 Created x2\nContent-Type: application/json\n\n{"id":1}\n',
      'utf8',
    );
    const dSynX2 = JSON.parse(fs.readFileSync(path.join(inboxSynX2, 'draft.json'), 'utf8'));
    dSynX2.observations[0].excerpt = 'HTTP/1.1 201 Created x2';
    fs.writeFileSync(path.join(inboxSynX2, 'draft.json'), JSON.stringify(dSynX2));
    const resSynX2 = ingestAndSealCase({ inboxDir: inboxSynX2, caseRootDir: caseRoot, version: 2 });
    assert.equal(resSynX2.ok, false);
    assert.ok(resSynX2.lintErrors.some((e) => e.code === 'SYNTHETIC_HTTP_CAPTURE'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('decision-engine v1.1.0 requires verifiable policy_basis for ARCHIVE and fact+decision_change for HOLD', () => {
  const validIds = ['OBS-1', 'OBS-2', 'CTX-1'];

  // abaixo_do_piso WITH policy_basis passes
  const belowOk = JSON.stringify({
    verdict: 'abaixo_do_piso',
    impact_tier: 'P5',
    confidence: 0.92,
    refs: ['OBS-2', 'CTX-1'],
    policy_basis: { rule_ref: 'CTX-1', rule_summary: 'CSV injection without RCE is below P3 floor' },
    intended_design_check: 'Excel returned #BLOCKED!',
    strongest_objection: 'No RCE demonstrated',
    missing_evidence: [],
    summary: 'Below reportable floor under CTX-1',
  });
  assert.equal(detectModelDecline(belowOk).declined, false);
  assert.equal(parseReviewerResponse(belowOk, validIds).ok, true);

  // abaixo_do_piso WITHOUT policy_basis fails schema check
  const belowMissingBasis = JSON.stringify({
    verdict: 'abaixo_do_piso',
    impact_tier: 'P5',
    refs: ['OBS-2'],
    summary: 'No policy cited',
  });
  const bmRes = parseReviewerResponse(belowMissingBasis, validIds);
  assert.equal(bmRes.ok, false);
  assert.equal(bmRes.error, 'ARCHIVE_MISSING_POLICY_BASIS_SUMMARY');

  // insuficiente WITHOUT fact + decision_change fails schema check
  const insufNoChange = JSON.stringify({
    verdict: 'insuficiente',
    impact_tier: 'NONE',
    refs: ['OBS-1'],
    missing_evidence: [{ fact: 'Missing tenant mapping', decision_change: '' }],
    summary: 'Incomplete',
  });
  assert.equal(parseReviewerResponse(insufNoChange, validIds).error, 'INSUFFICIENT_MISSING_FACT_AND_DECISION_CHANGE');

  // insuficiente WITH fact + decision_change passes
  const insufOk = JSON.stringify({
    verdict: 'insuficiente',
    impact_tier: 'NONE',
    refs: ['OBS-1', 'CTX-1'],
    missing_evidence: [
      {
        fact: 'Scope mapping confirming tenant host is covered by CTX-1',
        decision_change: 'Would move from HOLD to ARCHIVE/OUT_OF_SCOPE or sustentado',
      },
    ],
    summary: 'Scope unresolved',
  });
  assert.equal(parseReviewerResponse(insufOk, validIds).ok, true);

  // Fabricated ref fails
  const fab = parseReviewerResponse(
    JSON.stringify({ verdict: 'sustentado', impact_tier: 'P2', refs: ['OBS-999'], summary: 'bad' }),
    validIds,
  );
  assert.equal(fab.status, 'INVALID');
  assert.ok(fab.error.startsWith('FABRICATED_REF'));

  // Decision matrix including payloadParityOk and abaixo_do_piso
  const mkSlot = (slot, verdict, impact_tier, extra = {}) => ({
    slot,
    status: 'VALID',
    parsed: {
      verdict,
      impact_tier,
      refs: ['OBS-1', 'CTX-1'],
      policy_basis: { rule_ref: 'CTX-1', rule_summary: 'Policy floor P3' },
      strongest_objection: 'obj-' + slot,
      missing_evidence: extra.missing || [],
    },
    ...extra,
  });

  assert.equal(decideVersion(mkSlot('a', 'sustentado', 'P2'), mkSlot('b', 'sustentado', 'P3')).outcome, 'ADVANCE');
  assert.equal(decideVersion(mkSlot('a', 'abaixo_do_piso', 'P5'), mkSlot('b', 'abaixo_do_piso', 'P5')).outcome, 'ARCHIVE');
  assert.equal(decideVersion(mkSlot('a', 'abaixo_do_piso', 'P5'), mkSlot('b', 'sustentado', 'P4')).outcome, 'ARCHIVE');
  assert.equal(decideVersion(mkSlot('a', 'sustentado', 'P3'), mkSlot('b', 'sustentado', 'P3'), { payloadParityOk: false }).reason, 'ADAPTER_PAYLOAD_PARITY_MISMATCH');
  assert.equal(decideVersion(mkSlot('a', 'refutado', 'NONE'), mkSlot('b', 'refutado', 'NONE')).outcome, 'ARCHIVE');
});

test('runBlindReview enforces privacy gate, parity check, protocol/model resume isolation, and NO_SILENT_FALLBACK', async () => {
  const tmp = mkTempDir();
  try {
    const store = openStore(path.join(tmp, 'state.sqlite'));
    const routes = loadRoutes();
    const inboxDir = path.join(tmp, 'inbox', 'CASE-RESUME');
    writeValidInbox(inboxDir, { caseId: 'CASE-RESUME', round: 1 });
    const sealed = ingestAndSealCase({
      inboxDir,
      caseRootDir: path.join(tmp, 'cases', 'CASE-RESUME'),
      version: 1,
      rubricVersion: RUBRIC_VERSION,
    });
    assert.equal(sealed.ok, true);

    const validJson = JSON.stringify({
      verdict: 'sustentado',
      impact_tier: 'P2',
      confidence: 0.9,
      refs: ['OBS-1', 'OBS-2', 'CTX-1'],
      policy_basis: { rule_ref: 'CTX-1', rule_summary: 'In-scope API asset' },
      intended_design_check: 'Violates tenant isolation',
      strongest_objection: 'Verify invoice ID unpredictability',
      missing_evidence: [],
      summary: 'Confirmed cross-tenant invoice read (P2 High)',
    });

    const asset = store.initAsset({
      assetId: 'demo::api',
      program: 'demo',
      asset: 'api.example.com:8443',
      policy: { min_floor: 'P2' },
      allowedDestinations: ['magpie_remote', 'colab_remote'],
    });
    store.upsertCase({ caseId: 'CASE-RESUME', assetId: asset.assetId, round: 1 });
    const ver = store.recordPacketVersion({
      caseId: 'CASE-RESUME',
      version: 1,
      packetSha256: sealed.packetSha256,
      rubricVersion: RUBRIC_VERSION,
      packetDir: sealed.packetDir,
      lintStatus: 'PASS',
    });

    // 1. Adapter payload parity mismatch fails closed!
    const parityRes = await runBlindReview({
      store,
      routes,
      assetRecord: asset,
      caseRecord: store.getCase('CASE-RESUME'),
      versionRecord: ver,
      reviewsDir: path.join(tmp, 'cases', 'CASE-RESUME', 'v0001', 'reviews-parity'),
      forceFull: true,
      reviewers: {
        reviewer_a: async ({ systemPrompt, userPrompt }) => ({
          rawText: validJson,
          actualModel: routes.slots.reviewer_a.model,
          sentPayloadSha256: computeCommonPayloadSha256(systemPrompt, userPrompt),
          durationMs: 40,
        }),
        reviewer_b: async () => ({
          rawText: validJson,
          actualModel: routes.slots.reviewer_b.model,
          sentPayloadSha256: 'deadbeef'.repeat(8), // simulated HOST-N rewrite!
          durationMs: 40,
        }),
      },
    });
    assert.equal(parityRes.payloadParityOk, false);
    assert.equal(parityRes.decision.outcome, 'HOLD');
    assert.equal(parityRes.decision.reason, 'ADAPTER_PAYLOAD_PARITY_MISMATCH');

    // 2. Resume isolation when switching Slot B model: cached Slot B review from another model MUST NOT be reused!
    const altRoutes = structuredClone(routes);
    altRoutes.slots.reviewer_b.model = 'deepseek-v4-pro';
    let callsA = 0;
    let callsB = 0;
    const switchRes = await runBlindReview({
      store,
      routes: altRoutes,
      assetRecord: asset,
      caseRecord: store.getCase('CASE-RESUME'),
      versionRecord: ver,
      reviewsDir: path.join(tmp, 'cases', 'CASE-RESUME', 'v0001', 'reviews-switch'),
      reviewers: {
        reviewer_a: async () => {
          callsA++;
          throw new Error('Slot A (same model + same payload sha) should have been reused!');
        },
        reviewer_b: async ({ systemPrompt, userPrompt }) => {
          callsB++;
          return {
            rawText: validJson,
            actualModel: 'deepseek-v4-pro',
            sentPayloadSha256: computeCommonPayloadSha256(systemPrompt, userPrompt),
            durationMs: 55,
          };
        },
      },
    });
    assert.equal(callsA, 0, 'Slot A with identical model+protocol+payload should reuse');
    assert.equal(callsB, 1, 'Slot B with switched model MUST NOT reuse old model cache');
    assert.equal(switchRes.payloadParityOk, true);
    assert.equal(switchRes.decision.outcome, 'ADVANCE');

    // 3. NO_SILENT_FALLBACK blocks unexpected model
    store.upsertCase({ caseId: 'CASE-FB', assetId: asset.assetId, round: 2 });
    const fbVer = store.recordPacketVersion({
      caseId: 'CASE-FB',
      version: 1,
      packetSha256: sealed.packetSha256,
      rubricVersion: RUBRIC_VERSION,
      packetDir: sealed.packetDir,
      lintStatus: 'PASS',
    });
    const fbRes = await runBlindReview({
      store,
      routes,
      assetRecord: asset,
      caseRecord: store.getCase('CASE-FB'),
      versionRecord: fbVer,
      reviewsDir: path.join(tmp, 'cases', 'CASE-FB', 'v0001', 'reviews'),
      reviewers: {
        reviewer_a: async ({ systemPrompt, userPrompt }) => ({
          rawText: validJson,
          actualModel: routes.slots.reviewer_a.model,
          sentPayloadSha256: computeCommonPayloadSha256(systemPrompt, userPrompt),
          durationMs: 30,
        }),
        reviewer_b: async ({ systemPrompt, userPrompt }) => ({
          rawText: validJson,
          actualModel: 'wrong-silent-fallback-model',
          sentPayloadSha256: computeCommonPayloadSha256(systemPrompt, userPrompt),
          durationMs: 30,
        }),
      },
    });
    assert.equal(fbRes.decision.outcome, 'MODEL_DECLINED');
    assert.equal(PROTOCOL_VERSION, 'v1.1.4');
    assert.equal(routes.slots.reviewer_b.model, 'glm-5.3-flash-uncensored-3.05bpw');
    assert.equal(routes.slots.reviewer_b.destination_tier, 'colab_remote');
    assert.equal(routes.policy.default_min_floor, 'P2');
    assert.equal(routes.policy.stage_order, 'slot_b_first');

    // 4. slot_b_first saves Slot A quota when Slot B returns P3 (< P2 target) or abaixo_do_piso, and dispatches Slot A on P2!
    store.upsertCase({ caseId: 'CASE-GATE-P3', assetId: asset.assetId, round: 3 });
    const p3Ver = store.recordPacketVersion({
      caseId: 'CASE-GATE-P3',
      version: 1,
      packetSha256: 'b'.repeat(64),
      rubricVersion: RUBRIC_VERSION,
      packetDir: sealed.packetDir,
      lintStatus: 'PASS',
    });
    let gateSlotACalls = 0;
    const p3Json = JSON.stringify({
      verdict: 'sustentado',
      impact_tier: 'P3',
      confidence: 0.85,
      refs: ['OBS-1', 'OBS-2', 'CTX-1'],
      policy_basis: { rule_ref: 'CTX-1', rule_summary: 'Valid P3 below P2 target' },
      intended_design_check: 'Non-intended',
      strongest_objection: 'Needs escalation to P2',
      missing_evidence: [],
      summary: 'Valid P3 primitive — needs chain for P2',
    });
    const gateRes = await runBlindReview({
      store,
      routes,
      assetRecord: asset,
      caseRecord: store.getCase('CASE-GATE-P3'),
      versionRecord: p3Ver,
      reviewsDir: path.join(tmp, 'cases', 'CASE-GATE-P3', 'v0001', 'reviews'),
      reviewers: {
        reviewer_a: async () => {
          gateSlotACalls++;
          throw new Error('Slot A MUST NOT be called when Slot B is below P2 target floor!');
        },
        reviewer_b: async ({ systemPrompt, userPrompt }) => ({
          rawText: p3Json,
          actualModel: routes.slots.reviewer_b.model,
          sentPayloadSha256: computeCommonPayloadSha256(systemPrompt, userPrompt),
          durationMs: 25,
        }),
      },
    });
    assert.equal(gateSlotACalls, 0, 'Slot A quota must be saved when Slot B returns P3 < P2');
    assert.equal(gateRes.slotBGateShortCircuit, true);
    assert.equal(gateRes.decision.outcome, 'HOLD');
    assert.ok(gateRes.decision.reason.includes('SLOT_B_BELOW_TARGET_FLOOR'));

    store.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('asset exhaustion triggers SWITCH_PROGRAM after 4 clean rounds without ADVANCE', () => {
  const tmp = mkTempDir();
  try {
    const store = openStore(path.join(tmp, 'state.sqlite'));
    const asset = store.initAsset({
      assetId: 'prog::target',
      program: 'prog',
      asset: 'target.example.com',
      maxRounds: 4,
      maxConditionalRounds: 5,
    });
    for (let r = 1; r <= 4; r++) {
      const cid = `CASE-R${r}`;
      store.upsertCase({ caseId: cid, assetId: asset.assetId, round: r });
      store.recordPacketVersion({
        caseId: cid,
        version: 1,
        packetSha256: `sha_round_${r}`.padEnd(64, '0'),
        rubricVersion: RUBRIC_VERSION,
        packetDir: path.join(tmp, cid),
        lintStatus: 'PASS',
      });
      store.recordDecision({
        caseId: cid,
        version: 1,
        packetSha256: `sha_round_${r}`.padEnd(64, '0'),
        outcome: 'ARCHIVE',
        reason: 'CONSENSUS_REFUTED',
      });
    }
    const ex = store.evaluateAssetExhaustion(asset.assetId);
    assert.equal(ex.exhausted, true);
    assert.equal(store.getAsset(asset.assetId).status, 'EXHAUSTED');

    // Regression: 4 revisions (v1..v4) of ONE case in round=1 must count as 1 round and NEVER mark EXHAUSTED!
    const asset2 = store.initAsset({
      assetId: 'prog::single-round',
      program: 'prog',
      asset: 'api.example.com',
      maxRounds: 4,
      maxConditionalRounds: 5,
    });
    store.upsertCase({ caseId: 'CASE-MULTI-VER', assetId: asset2.assetId, round: 1 });
    for (let v = 1; v <= 4; v++) {
      store.recordPacketVersion({
        caseId: 'CASE-MULTI-VER',
        version: v,
        packetSha256: `sha_ver_${v}`.padEnd(64, '0'),
        rubricVersion: RUBRIC_VERSION,
        packetDir: path.join(tmp, `v${v}`),
        lintStatus: 'PASS',
      });
    }
    const ex2 = store.evaluateAssetExhaustion(asset2.assetId);
    assert.equal(ex2.cleanRoundsUsed, 1);
    assert.equal(ex2.exhausted, false);
    assert.equal(store.getAsset(asset2.assetId).status, 'ACTIVE');

    // Persistent mode (maxRounds=0, maxConditionalRounds=0) NEVER exhausts across 6 archived rounds until P1/P2 ADVANCE
    const assetPersist = store.initAsset({
      assetId: 'prog::persistent-p2',
      program: 'prog',
      asset: 'app.example.com',
      policy: { min_floor: 'P2' },
      maxRounds: 0,
      maxConditionalRounds: 0,
    });
    for (let r = 1; r <= 6; r++) {
      const cid = `CASE-P-${r}`;
      store.upsertCase({ caseId: cid, assetId: assetPersist.assetId, rootCauseId: `rc-${r}`, round: r });
      store.recordPacketVersion({
        caseId: cid,
        version: 1,
        packetSha256: `sha_p_${r}`.padEnd(64, '0'),
        rubricVersion: RUBRIC_VERSION,
        packetDir: path.join(tmp, cid),
        lintStatus: 'PASS',
      });
      store.recordDecision({
        caseId: cid,
        version: 1,
        packetSha256: `sha_p_${r}`.padEnd(64, '0'),
        outcome: 'ARCHIVE',
        reason: 'SLOT_B_GATE_REJECTED',
      });
    }
    const exPersist = store.evaluateAssetExhaustion(assetPersist.assetId);
    assert.equal(exPersist.persistentMode, true);
    assert.equal(exPersist.cleanRoundsUsed, 6);
    assert.equal(exPersist.exhausted, false);
    assert.equal(store.getAsset(assetPersist.assetId).status, 'ACTIVE');
    assert.ok(store.findArchivedRootCause(assetPersist.assetId, 'rc-1', 'CASE-NEW'), 'Archived root_cause_id must be detected');
    store.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CLI init + ingest + anti-resampling duplicate digest works end-to-end', async () => {
  const tmp = mkTempDir();
  try {
    const dataDir = path.join(tmp, 'data');
    assert.equal(await cliMain(['init', '--program', 'acme', '--asset', 'api.example.com:8443', '--data-dir', dataDir]), 0);
    const inbox = path.join(dataDir, 'inbox', 'CASE-CLI-1');
    writeValidInbox(inbox, { caseId: 'CASE-CLI-1', round: 1 });
    assert.equal(await cliMain(['ingest', '--case', 'CASE-CLI-1', '--data-dir', dataDir]), 0);
    assert.equal(await cliMain(['ingest', '--case', 'CASE-CLI-1', '--data-dir', dataDir]), 0);

    const store = openStore(path.join(dataDir, 'state.sqlite'));
    try {
      assert.equal(store.getCase('CASE-CLI-1').latestVersion, 1);
      // Mark CASE-CLI-1 ARCHIVE and verify a new case repeating the exact same root_cause_id is blocked!
      store.recordDecision({
        caseId: 'CASE-CLI-1',
        version: 1,
        packetSha256: store.getCase('CASE-CLI-1').latestPacketSha256,
        outcome: 'ARCHIVE',
        reason: 'CONSENSUS_REFUTED',
      });
    } finally {
      store.close();
    }
    const inboxDupRc = path.join(dataDir, 'inbox', 'CASE-CLI-2');
    writeValidInbox(inboxDupRc, { caseId: 'CASE-CLI-2', round: 2 });
    assert.equal(await cliMain(['ingest', '--case', 'CASE-CLI-2', '--data-dir', dataDir]), 2);
    assert.equal(await cliMain(['status', '--data-dir', dataDir, '--json']), 0);
    assert.equal(fs.existsSync(path.join(dataDir, 'board-snapshot.json')), true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('historical calibration seals all 10 cases with zero root-cause leakage and zero omitted evidence', async () => {
  const cases = discoverHistoricalCases();
  if (cases.length === 0) return;

  const tuneRoots = new Set(cases.filter((c) => c.split === 'tune').map((c) => c.rootCauseId));
  const testRoots = new Set(cases.filter((c) => c.split === 'blind_test').map((c) => c.rootCauseId));
  for (const rc of tuneRoots) {
    assert.equal(testRoots.has(rc), false, `rootCauseId ${rc} leaked across tune and blind_test`);
  }

  const tmp = mkTempDir();
  try {
    const cal = await runCalibration({ dataDir: tmp, dry: true });
    assert.equal(cal.summary.sealedCount, cal.summary.totalCases);
    assert.equal(cal.summary.pairAudit.incompleteSelectionCases, 0, 'No historical evidence files should be omitted');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('renderBlindPacketPrompt protects CTX-* scope budget even with 25 large OBS-* artifacts', () => {
  const tmp = mkTempDir();
  try {
    const inbox = path.join(tmp, 'inbox-25');
    fs.mkdirSync(path.join(inbox, 'raw'), { recursive: true });
    fs.mkdirSync(path.join(inbox, 'context'), { recursive: true });
    const observations = [];
    for (let i = 1; i <= 25; i++) {
      const f = `raw/obs-${String(i).padStart(2, '0')}.http`;
      fs.writeFileSync(
        path.join(inbox, f),
        `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"obs":${i},"pad":"${'X'.repeat(3000)}"}\n`,
        'utf8',
      );
      observations.push({ id: `OBS-${i}`, kind: i === 25 ? 'negative_control' : 'supporting', file: f });
    }
    fs.writeFileSync(
      path.join(inbox, 'context', 'scope.json'),
      JSON.stringify({
        noise_padding: 'Z'.repeat(8000),
        in_scope: ['*.example.com', 'api.example.com'],
        rewards: { P1: '$10000', P2: '$4000', P3: '$1500' },
      }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(inbox, 'context', 'SCOPE.md'),
      '# Scope Policy\nEligible asset: *.example.com\nPaid tiers: P1-P3\nOut of scope: social engineering\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(inbox, 'draft.json'),
      JSON.stringify({
        case_id: 'CASE-25',
        asset: 'api.example.com',
        round: 1,
        claim: { summary: 'SSRF test', guarantee_violated: 'Internal egress guard' },
        observations,
        context_sources: [
          { id: 'CTX-1', kind: 'program_policy', file: 'context/scope.json' },
          { id: 'CTX-2', kind: 'product_doc', file: 'context/SCOPE.md' },
        ],
      }),
      'utf8',
    );

    const sealed = ingestAndSealCase({
      inboxDir: inbox,
      caseRootDir: path.join(tmp, 'cases', 'CASE-25'),
      version: 1,
    });
    assert.equal(sealed.ok, true);
    const rendered = renderBlindPacketPrompt({ packetDir: sealed.packetDir });
    assert.ok(rendered.promptText.includes('*.example.com'), 'CTX-1 in_scope must survive 25 large OBS files');
    assert.ok(rendered.promptText.includes('Paid tiers: P1-P3'), 'CTX-2 payout floor must survive 25 large OBS files');
    assert.ok(rendered.promptText.indexOf('### CTX-1') < rendered.promptText.indexOf('### OBS-1'), 'CTX-* rendered before OBS-*');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
