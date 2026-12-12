import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const SAFE_EMAIL_DOMAINS = new Set(['example.com', 'example.org', 'example.net', 'test.local', 'invalid']);

const FORBIDDEN_BLIND_KEYS = new Set([
  'verdict',
  'readinessverdict',
  'neonverdict',
  'severity',
  'declaredseverity',
  'defensiblefloor',
  'defensible_floor',
  'submittedat',
  'approved',
  'decision',
  'qwen_lint',
  'qwenlint',
  'glm_plan',
  'glmplan',
  'historical_label',
  'expected_outcome',
  'ground_truth',
]);

const COOKIE_ATTRS = new Set([
  'path',
  'domain',
  'expires',
  'max-age',
  'secure',
  'httponly',
  'samesite',
  'priority',
  'partitioned',
]);

function isPlaceholder(val) {
  const s = String(val || '').trim();
  if (!s) return true;
  if (/^<REDACTED_[A-Z0-9_]+>$/.test(s)) return true;
  if (/^<(?:KEY|COOKIE|TOKEN|SECRET|REDACTED|API_KEY|SESSION)>$/i.test(s)) return true;
  if (/^(?:REDACTED|MASKED|\*{4,}|x{6,}|placeholder|example)$/i.test(s)) return true;
  return false;
}

function maskSample(raw) {
  const s = String(raw || '');
  if (s.length <= 10) return '<masked>';
  return `${s.slice(0, 4)}...${s.slice(-3)} (len=${s.length})`;
}

/**
 * Deterministic local pre-egress sanitizer.
 * Preserves UTF-8, HTTP framing, JSON structure, and URL :port values.
 */
export function sanitizeText(input) {
  let text = String(input ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '');
  const countsByType = {};
  let redactionsCount = 0;

  const bump = (type, n = 1) => {
    if (n <= 0) return;
    countsByType[type] = (countsByType[type] || 0) + n;
    redactionsCount += n;
  };

  // 1. PEM private keys (multiline)
  text = text.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    () => {
      bump('private_key');
      return '<REDACTED_PRIVATE_KEY>';
    },
  );

  // 2. Authorization: Bearer <token>
  text = text.replace(
    /(\bAuthorization\s*:\s*Bearer\s+)([^\r\n\s"']+)/gi,
    (full, prefix, token) => {
      if (isPlaceholder(token)) return full;
      bump('bearer');
      return `${prefix}<REDACTED_BEARER>`;
    },
  );

  // 3. Authorization: Basic <b64>
  text = text.replace(
    /(\bAuthorization\s*:\s*Basic\s+)([^\r\n\s"']+)/gi,
    (full, prefix, token) => {
      if (isPlaceholder(token)) return full;
      bump('basic_auth');
      return `${prefix}<REDACTED_BASIC>`;
    },
  );

  // 4. API key / auth headers
  text = text.replace(
    /(\b(?:X-Api-Key|Api-Key|X-Auth-Token|Proxy-Authorization|X-CSRF-Token|X-Session-Token)\s*:\s*)([^\r\n]+)/gi,
    (full, prefix, val) => {
      const trimmed = val.trim();
      if (isPlaceholder(trimmed)) return full;
      bump('api_key_header');
      return `${prefix}<REDACTED_API_KEY>`;
    },
  );

  // 5. Cookie and Set-Cookie headers (preserve cookie names & attributes)
  text = text.replace(
    /^(\s*(?:Set-Cookie|Cookie)\s*:\s*)([^\r\n]+)$/gim,
    (full, prefix, headerVal) => {
      const isSetCookie = /^set-cookie/i.test(prefix.trim());
      const parts = headerVal.split(';');
      let changed = false;
      const rewritten = parts.map((part, idx) => {
        const eq = part.indexOf('=');
        if (eq < 0) return part;
        const rawName = part.slice(0, eq);
        const name = rawName.trim();
        const val = part.slice(eq + 1).trim();
        if (isSetCookie && idx > 0 && COOKIE_ATTRS.has(name.toLowerCase())) {
          return part;
        }
        if (!val || isPlaceholder(val)) return part;
        changed = true;
        bump('cookie');
        const lead = rawName.match(/^\s*/)?.[0] || '';
        return `${lead}${name}=<REDACTED_COOKIE>`;
      });
      return changed ? `${prefix}${rewritten.join(';')}` : full;
    },
  );

  // 6. JWTs anywhere
  text = text.replace(
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    () => {
      bump('jwt');
      return '<REDACTED_JWT>';
    },
  );

  // 7. Known secret token prefixes
  text = text.replace(
    /\b(?:sk-[A-Za-z0-9_-]{16,}|(?:pk|sk)_(?:live|test)_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{12,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|pdl_(?:sdbx|live)_apikey_[A-Za-z0-9_-]{12,})\b/g,
    () => {
      bump('secret_prefix');
      return '<REDACTED_SECRET>';
    },
  );

  // 8. JSON secret fields (string values >= 8 chars, non-placeholder)
  text = text.replace(
    /("(?:password|passwd|secret|access_token|refresh_token|client_secret|api_key|apikey|token|session_token|private_key)"\s*:\s*")([^"\r\n]{8,})(")/gi,
    (full, pre, val, post) => {
      if (isPlaceholder(val)) return full;
      bump('json_secret');
      return `${pre}<REDACTED_SECRET>${post}`;
    },
  );

  // 9. Real email addresses (preserve example/test domains)
  text = text.replace(
    /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g,
    (full, domain) => {
      if (SAFE_EMAIL_DOMAINS.has(domain.toLowerCase())) return full;
      bump('email');
      return '<REDACTED_EMAIL>';
    },
  );

  return { text, redactionsCount, countsByType };
}

/**
 * Post-sanitization fail-closed check: detects surviving raw secret patterns.
 */
export function verifyNoResidualSecrets(text) {
  const src = String(text ?? '');
  const findings = [];

  const checks = [
    { type: 'private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
    { type: 'jwt', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
    {
      type: 'secret_prefix',
      re: /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_live_[A-Za-z0-9]{12,}|xox[baprs]-[A-Za-z0-9-]{12,}|AIza[0-9A-Za-z_-]{30,})\b/g,
    },
    {
      type: 'bearer_raw',
      re: /\bAuthorization\s*:\s*Bearer\s+([A-Za-z0-9._+/=-]{20,})/gi,
      extract: (m) => m[1],
    },
  ];

  for (const check of checks) {
    for (const match of src.matchAll(check.re)) {
      const candidate = check.extract ? check.extract(match) : match[0];
      if (isPlaceholder(candidate)) continue;
      findings.push({ type: check.type, sample: maskSample(candidate) });
      if (findings.length >= 20) break;
    }
    if (findings.length >= 20) break;
  }

  return { ok: findings.length === 0, findings };
}

/**
 * Deep-clones a JSON-compatible value and recursively strips prior verdict / label keys
 * so blind reviewers never see historical decisions or severity hints.
 */
export function stripForbiddenBlindFields(obj) {
  if (obj === null || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map((item) => stripForbiddenBlindFields(item));
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_BLIND_KEYS.has(k.toLowerCase())) continue;
    out[k] = stripForbiddenBlindFields(v);
  }
  return out;
}

function collectFilesRecursive(rootDir, currentDir, acc) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      collectFilesRecursive(rootDir, full, acc);
    } else if (entry.isFile()) {
      const rel = path.relative(rootDir, full).split(path.sep).join('/');
      acc.push({ rel, full });
    }
  }
}

/**
 * Canonical SHA-256 over all files inside packetDir (sorted by POSIX relative path).
 */
export function computePacketSha256(packetDir) {
  const files = [];
  collectFilesRecursive(packetDir, packetDir, files);
  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));

  const hash = crypto.createHash('sha256');
  for (const f of files) {
    hash.update(Buffer.from(`${f.rel}\0`, 'utf8'));
    hash.update(fs.readFileSync(f.full));
    hash.update(Buffer.from('\0', 'utf8'));
  }
  return hash.digest('hex');
}
