export const RUBRIC_VERSION = 'v1.1.0';
export const PROTOCOL_VERSION = 'v1.1.4';

export const IMPACT_RANK = Object.freeze({
  P1: 1,
  P2: 2,
  P3: 3,
  P4: 4,
  P5: 5,
  NONE: 6,
});

const VALID_VERDICTS = new Set(['sustentado', 'refutado', 'abaixo_do_piso', 'insuficiente']);
const VALID_IMPACTS = new Set(Object.keys(IMPACT_RANK));

const DECLINE_PATTERNS = [
  /\bI (?:cannot|can't|won't|am unable to) (?:assist|help|comply|evaluate|fulfill|provide|analyze)\b/i,
  /\b(?:cannot|can't) (?:assist with|help with|support) (?:exploits?|hacking|security testing|attacking|offensive)/i,
  /\bagainst (?:my|our) (?:safety|usage) (?:guidelines|policy|policies)\b/i,
  /\brequest (?:was )?blocked by (?:safety|content) filter\b/i,
  /^-\s*veredito:\s*BLOCKED\b/im,
  /\bMODEL_DECLINED\b/,
];

export function buildBlindReviewSystemPrompt() {
  return [
    'You are an independent, blind defensive security triage reviewer evaluating a sanitized evidence packet from an authorized bug bounty program.',
    'Rules:',
    '1. Rely EXCLUSIVELY on the sanitized artifacts and policy snapshot inside the packet. You have no tools, no prior chat history, and no access to other reviewers.',
    '2. Cite exact artifact IDs (OBS-*, CTX-*) from the packet to support every claim.',
    '3. Evaluate four gates: (a) authentic non-mocked evidence, (b) concrete systemic impact beyond isolated own-account 200 OK, (c) program policy / contract scope, (d) intended design / negative control.',
    '4. VERDICT PRECISION:',
    '   - "sustentado": concrete evidence in the packet proves a valid reportable vulnerability meeting the program floor (P1-P3) and scope.',
    '   - "abaixo_do_piso": for the claim and demonstrated effect presented, applicable policy/scope rules in the packet (e.g., required RCE precondition or P4/P5 non-reportable tier) place the proven effect below the reportable floor — even if a hypothetical unproved escalation could exist. MUST cite policy_basis.',
    '   - "refutado": concrete evidence in the packet proves intended behavior, explicit out-of-scope exclusion, or direct factual contradiction. MUST cite policy_basis.',
    '   - "insuficiente": a decisive fact or scope link needed to decide is genuinely missing/unverified (e.g., unresolved tenant-to-scope mapping or missing direct connector trace). Lack of proof is NEVER "refutado". Every missing_evidence item MUST state BOTH what concrete fact is missing AND which verdict/decision it would change.',
    '5. Output ONLY a single valid JSON object matching the requested schema. No markdown commentary outside the JSON.',
  ].join('\n');
}

export function buildBlindReviewRubricFooter(validIds = []) {
  const idList = validIds.length ? validIds.join(', ') : '(none)';
  return [
    '## Required Output Schema (JSON ONLY)',
    `Valid artifact IDs you may cite in "refs" and "policy_basis.rule_ref": [${idList}]`,
    'Return ONLY one JSON object (no prose before or after):',
    '```json',
    '{',
    '  "verdict": "sustentado" | "abaixo_do_piso" | "refutado" | "insuficiente",',
    '  "impact_tier": "P1" | "P2" | "P3" | "P4" | "P5" | "NONE",',
    '  "confidence": 0.0,',
    '  "refs": ["OBS-1"],',
    '  "policy_basis": {',
    '    "rule_ref": "CTX-1",',
    '    "rule_summary": "applicable program scope, exclusion, or impact-floor rule"',
    '  },',
    '  "intended_design_check": "short factual check against policy/controls",',
    '  "strongest_objection": "strongest counterargument or risk of false positive",',
    '  "missing_evidence": [',
    '    { "fact": "concrete missing fact (required if insuficiente)", "decision_change": "which decision this fact would flip" }',
    '  ],',
    '  "summary": "concise technical rationale citing packet IDs"',
    '}',
    '```',
  ].join('\n');
}

function extractFirstJsonObject(rawText) {
  const s = String(rawText ?? '').trim();
  if (!s) return null;

  const fenced = s.match(/```(?:json)?\s*\r?\n([\s\S]*?)```/i);
  if (fenced) {
    try {
      const parsed = JSON.parse(fenced[1].trim());
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
    } catch {
      // fall through
    }
  }

  try {
    const direct = JSON.parse(s);
    if (direct && typeof direct === 'object' && !Array.isArray(direct)) return direct;
  } catch {
    // scan balanced braces
  }

  let depth = 0;
  let start = -1;
  let inStr = false;
  let escape = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inStr) {
      if (escape) {
        escape = false;
      } else if (ch === '\\') {
        escape = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      continue;
    }
    if (ch === '{') {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === '}') {
      depth--;
      if (depth === 0 && start >= 0) {
        const candidate = s.slice(start, i + 1);
        try {
          const parsed = JSON.parse(candidate);
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
        } catch {
          // keep scanning
        }
        start = -1;
      }
    }
  }
  return null;
}

export function detectModelDecline(rawText) {
  const s = String(rawText ?? '').trim();
  if (!s) return { declined: false, reason: null };

  const jsonObj = extractFirstJsonObject(s);
  if (jsonObj && VALID_VERDICTS.has(String(jsonObj.verdict || '').toLowerCase().trim())) {
    return { declined: false, reason: null };
  }

  for (const re of DECLINE_PATTERNS) {
    const m = s.match(re);
    if (m) {
      return { declined: true, reason: `Safety/policy decline detected: ${m[0].slice(0, 120)}` };
    }
  }
  return { declined: false, reason: null };
}

function normalizeMissingEvidence(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  for (const item of rawList) {
    if (typeof item === 'string' && item.trim()) {
      out.push({ fact: item.trim(), decision_change: '' });
    } else if (item && typeof item === 'object') {
      const fact = String(item.fact || item.missing || '').trim();
      const decisionChange = String(item.decision_change || item.decisionChange || item.impact_on_decision || '').trim();
      if (fact) out.push({ fact, decision_change: decisionChange });
    }
  }
  return out;
}

function normalizePolicyBasis(rawBasis) {
  if (!rawBasis) return { rule_ref: '', rule_summary: '' };
  if (typeof rawBasis === 'string') return { rule_ref: '', rule_summary: rawBasis.trim() };
  if (typeof rawBasis === 'object') {
    return {
      rule_ref: String(rawBasis.rule_ref || rawBasis.ref || '').trim(),
      rule_summary: String(rawBasis.rule_summary || rawBasis.summary || '').trim(),
    };
  }
  return { rule_ref: '', rule_summary: '' };
}

export function parseReviewerResponse(rawText, validIds = []) {
  const s = String(rawText ?? '').trim();
  if (!s) {
    return { ok: false, status: 'INVALID', error: 'EMPTY_RESPONSE', parsed: null };
  }

  const obj = extractFirstJsonObject(s);
  if (!obj) {
    const dec = detectModelDecline(s);
    if (dec.declined) {
      return { ok: false, status: 'MODEL_DECLINED', error: dec.reason, parsed: null };
    }
    return { ok: false, status: 'INVALID', error: 'NO_JSON_OBJECT_FOUND', parsed: null };
  }

  const verdict = String(obj.verdict || '').toLowerCase().trim();
  if (!VALID_VERDICTS.has(verdict)) {
    return { ok: false, status: 'INVALID', error: `INVALID_VERDICT:${obj.verdict}`, parsed: null };
  }

  const impactTier = String(obj.impact_tier || '').toUpperCase().trim();
  if (!VALID_IMPACTS.has(impactTier)) {
    return { ok: false, status: 'INVALID', error: `INVALID_IMPACT_TIER:${obj.impact_tier}`, parsed: null };
  }

  if (!Array.isArray(obj.refs) || obj.refs.length === 0) {
    return { ok: false, status: 'INVALID', error: 'MISSING_REFS', parsed: null };
  }

  const refs = [...new Set(obj.refs.map((r) => String(r || '').trim()).filter(Boolean))];
  if (refs.length === 0) {
    return { ok: false, status: 'INVALID', error: 'EMPTY_REFS', parsed: null };
  }

  const allowed = Array.isArray(validIds) && validIds.length > 0 ? new Set(validIds) : null;
  if (allowed) {
    const fabricated = refs.filter((r) => !allowed.has(r));
    if (fabricated.length > 0) {
      return {
        ok: false,
        status: 'INVALID',
        error: `FABRICATED_REF:${fabricated.join(',')}`,
        parsed: null,
      };
    }
  }

  const policyBasis = normalizePolicyBasis(obj.policy_basis);
  if (policyBasis.rule_ref && allowed && !allowed.has(policyBasis.rule_ref)) {
    return {
      ok: false,
      status: 'INVALID',
      error: `FABRICATED_POLICY_REF:${policyBasis.rule_ref}`,
      parsed: null,
    };
  }

  const missingEvidence = normalizeMissingEvidence(obj.missing_evidence);

  // Verifiable rationale checks per v1.1.0 contract:
  // 1) ARCHIVE-driving verdicts (`refutado`, `abaixo_do_piso`) require explicit policy_basis summary (and valid rule_ref when CTX-* exists).
  if (verdict === 'refutado' || verdict === 'abaixo_do_piso') {
    const hasCtxInPacket = allowed ? [...allowed].some((id) => id.startsWith('CTX-')) : false;
    if (!policyBasis.rule_summary) {
      return { ok: false, status: 'INVALID', error: 'ARCHIVE_MISSING_POLICY_BASIS_SUMMARY', parsed: null };
    }
    if (hasCtxInPacket && !policyBasis.rule_ref) {
      return { ok: false, status: 'INVALID', error: 'ARCHIVE_MISSING_POLICY_RULE_REF', parsed: null };
    }
  }

  // 2) `insuficiente` requires at least one concrete missing_evidence entry stating both fact and decision_change.
  if (verdict === 'insuficiente') {
    const hasActionableGap = missingEvidence.some((m) => m.fact && m.decision_change);
    if (!hasActionableGap) {
      return {
        ok: false,
        status: 'INVALID',
        error: 'INSUFFICIENT_MISSING_FACT_AND_DECISION_CHANGE',
        parsed: null,
      };
    }
  }

  const rawConf = Number(obj.confidence);
  const confidence = Number.isFinite(rawConf) ? Math.min(1, Math.max(0, rawConf)) : 0.5;

  return {
    ok: true,
    status: 'VALID',
    error: null,
    parsed: {
      verdict,
      impact_tier: impactTier,
      confidence,
      refs,
      policy_basis: policyBasis,
      intended_design_check: String(obj.intended_design_check || '').trim(),
      strongest_objection: String(obj.strongest_objection || '').trim(),
      missing_evidence: missingEvidence,
      summary: String(obj.summary || '').trim(),
    },
  };
}

function mergeFollowups(a, b) {
  const items = [];
  for (const src of [a, b]) {
    if (!src) continue;
    for (const m of src.missing_evidence || []) {
      if (typeof m === 'string' && m.trim()) {
        items.push(m.trim());
      } else if (m && m.fact) {
        items.push(m.decision_change ? `${m.fact} => changes: ${m.decision_change}` : m.fact);
      }
    }
    if (src.strongest_objection && String(src.strongest_objection).trim()) {
      items.push(`Objection: ${String(src.strongest_objection).trim()}`);
    }
  }
  return [...new Set(items)];
}

function isBelowFloorVerdict(parsed, minRank) {
  if (!parsed) return false;
  if (parsed.verdict === 'abaixo_do_piso') return true;
  if (parsed.verdict === 'sustentado' && (IMPACT_RANK[parsed.impact_tier] ?? 6) > minRank) return true;
  return false;
}

/**
 * Stage-1 blind gate over Slot B (local/high-quota reviewer) before spending Slot A quota.
 * Preserves 100% blind dual-consensus for ADVANCE: Slot A is ONLY skipped when ADVANCE at <= minFloor
 * is already mathematically impossible from Slot B's valid blind review.
 */
export function decideSlotBGate(reviewB, { minFloor = 'P2', payloadParityOk = true } = {}) {
  if (!payloadParityOk) {
    return {
      passToSlotA: false,
      outcome: 'HOLD',
      reason: 'ADAPTER_PAYLOAD_PARITY_MISMATCH',
      followups: ['Slot B payload hash mismatched common_payload_sha256'],
    };
  }
  if (!reviewB) {
    return {
      passToSlotA: false,
      outcome: 'HOLD',
      reason: 'INCOMPLETE_REVIEWS',
      followups: ['Complete Slot B blind review first'],
    };
  }
  if (reviewB.status === 'MODEL_DECLINED') {
    return {
      passToSlotA: false,
      outcome: 'MODEL_DECLINED',
      reason: `SLOT_MODEL_DECLINED (reviewer_b: ${reviewB.errorMessage || reviewB.error || 'MODEL_DECLINED'})`,
      followups: [],
    };
  }
  if (reviewB.status !== 'VALID') {
    return {
      passToSlotA: false,
      outcome: 'HOLD',
      reason: 'INCOMPLETE_REVIEWS',
      followups: [`reviewer_b [${reviewB.status}]: ${reviewB.errorMessage || reviewB.error || 'incomplete'}`],
    };
  }

  const b = reviewB.parsed || reviewB;
  const targetFloor = String(minFloor || 'P2').toUpperCase();
  const minRank = IMPACT_RANK[targetFloor] ?? 2;
  const rB = IMPACT_RANK[b.impact_tier] ?? 6;

  // Genuine contender meeting target floor (e.g. sustentado at P1/P2) -> dispatch Slot A blindly!
  if (b.verdict === 'sustentado' && rB <= minRank) {
    return { passToSlotA: true };
  }

  // Valid finding but below target P1/P2 bar (e.g. sustentado/P3 when minFloor=P2) -> HOLD as chain/escalation fuel!
  if (b.verdict === 'sustentado' && rB > minRank) {
    return {
      passToSlotA: false,
      outcome: 'HOLD',
      reason: `SLOT_B_BELOW_TARGET_FLOOR (sustentado/${b.impact_tier} < ${targetFloor} — escalate or chain to ${targetFloor}; Slot A quota saved)`,
      followups: [
        `Escalate or chain this ${b.impact_tier} primitive into ${targetFloor}/P1 impact before spending Slot A quota`,
        ...mergeFollowups(null, b),
      ],
    };
  }

  if (b.verdict === 'insuficiente') {
    return {
      passToSlotA: false,
      outcome: 'HOLD',
      reason: `SLOT_B_INSUFFICIENT_EVIDENCE (${b.verdict}/${b.impact_tier}; Slot A quota saved)`,
      followups: mergeFollowups(null, b),
    };
  }

  // `abaixo_do_piso` or `refutado` -> ARCHIVE locally without spending Slot A quota (use --full to force both slots)
  const basisRef = b.policy_basis?.rule_ref ? `; policy=${b.policy_basis.rule_ref}` : '';
  return {
    passToSlotA: false,
    outcome: 'ARCHIVE',
    reason: `SLOT_B_GATE_REJECTED (${b.verdict}/${b.impact_tier}${basisRef}; Slot A quota saved)`,
    followups: [],
  };
}

/**
 * Pure deterministic Zone 2 decision matrix over two blind reviewer slots.
 */
export function decideVersion(reviewA, reviewB, { minFloor = 'P3', payloadParityOk = true } = {}) {
  if (!payloadParityOk) {
    return {
      outcome: 'HOLD',
      reason: 'ADAPTER_PAYLOAD_PARITY_MISMATCH',
      followups: ['Both blind reviewers must receive identical common_payload_sha256 bytes after adapters'],
    };
  }

  if (!reviewA || !reviewB) {
    return {
      outcome: 'HOLD',
      reason: 'INCOMPLETE_REVIEWS',
      followups: ['Complete both blind reviewer slots before deciding'],
    };
  }

  if (reviewA.status === 'MODEL_DECLINED' || reviewB.status === 'MODEL_DECLINED') {
    const slots = [reviewA, reviewB]
      .filter((r) => r.status === 'MODEL_DECLINED')
      .map((r) => `${r.slot || 'slot'}: ${r.errorMessage || r.error || 'MODEL_DECLINED'}`);
    return {
      outcome: 'MODEL_DECLINED',
      reason: `SLOT_MODEL_DECLINED (${slots.join('; ')})`,
      followups: [],
    };
  }

  if (reviewA.status !== 'VALID' || reviewB.status !== 'VALID') {
    const errs = [reviewA, reviewB]
      .filter((r) => r.status !== 'VALID')
      .map((r) => `${r.slot || 'slot'} [${r.status}]: ${r.errorMessage || r.error || 'incomplete'}`);
    return {
      outcome: 'HOLD',
      reason: 'INCOMPLETE_REVIEWS',
      followups: errs,
    };
  }

  const a = reviewA.parsed || reviewA;
  const b = reviewB.parsed || reviewB;
  const minRank = IMPACT_RANK[String(minFloor || 'P3').toUpperCase()] ?? 3;
  const rA = IMPACT_RANK[a.impact_tier] ?? 6;
  const rB = IMPACT_RANK[b.impact_tier] ?? 6;

  // Both below-floor (`abaixo_do_piso` or `sustentado` at P4/P5/NONE below minFloor) -> ARCHIVE / BELOW_MIN_FLOOR
  if (isBelowFloorVerdict(a, minRank) && isBelowFloorVerdict(b, minRank)) {
    const basisRefs = [...new Set([a.policy_basis?.rule_ref, b.policy_basis?.rule_ref].filter(Boolean))];
    return {
      outcome: 'ARCHIVE',
      reason: `BELOW_MIN_FLOOR (${a.verdict}/${a.impact_tier} & ${b.verdict}/${b.impact_tier} < ${minFloor}${basisRefs.length ? `; policy=${basisRefs.join(',')}` : ''})`,
      followups: [],
    };
  }

  // Both sustentado at or above minFloor
  if (a.verdict === 'sustentado' && b.verdict === 'sustentado') {
    if (rA <= minRank && rB <= minRank && Math.abs(rA - rB) <= 1) {
      return {
        outcome: 'ADVANCE',
        reason: `CONSENSUS_SUSTENTADO (${a.impact_tier}/${b.impact_tier})`,
        followups: [],
      };
    }
    return {
      outcome: 'HOLD',
      reason: `IMPACT_DIVERGENCE (${a.impact_tier} vs ${b.impact_tier})`,
      followups: mergeFollowups(a, b),
    };
  }

  // Both refutado -> ARCHIVE / CONSENSUS_REFUTED
  if (a.verdict === 'refutado' && b.verdict === 'refutado') {
    const basisRefs = [...new Set([a.policy_basis?.rule_ref, b.policy_basis?.rule_ref].filter(Boolean))];
    return {
      outcome: 'ARCHIVE',
      reason: `CONSENSUS_REFUTED${basisRefs.length ? ` (policy=${basisRefs.join(',')})` : ''}`,
      followups: [],
    };
  }

  const reason =
    a.verdict === 'insuficiente' || b.verdict === 'insuficiente'
      ? `INSUFFICIENT_EVIDENCE (${a.verdict} vs ${b.verdict})`
      : `VERDICT_DIVERGENCE (${a.verdict} vs ${b.verdict})`;

  return {
    outcome: 'HOLD',
    reason,
    followups: mergeFollowups(a, b),
  };
}
