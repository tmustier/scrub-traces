import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { sha256 } from './config.mjs';
import { walkStrings, walkImages, getAtPointer } from './schema.mjs';

const BUILTIN_PATTERNS = [
  {
    rule: 'secret.private_key',
    category: 'PRIVATE_KEY',
    action: 'drop_block',
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{20,}?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    rule: 'secret.github_token',
    category: 'GITHUB_TOKEN',
    action: 'redact_span',
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    rule: 'secret.hf_token',
    category: 'HF_TOKEN',
    action: 'redact_span',
    re: /\bhf_[A-Za-z0-9]{20,}\b/g,
  },
  {
    rule: 'secret.openai_or_anthropic_key',
    category: 'API_KEY',
    action: 'redact_span',
    re: /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-or-v1-[A-Za-z0-9]{32,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,})\b/g,
  },
  {
    rule: 'secret.slack_token',
    category: 'SLACK_TOKEN',
    action: 'redact_span',
    re: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  },
  {
    rule: 'secret.aws_access_key',
    category: 'AWS_KEY',
    action: 'redact_span',
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    rule: 'secret.google_api_key',
    category: 'GOOGLE_API_KEY',
    action: 'redact_span',
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    rule: 'secret.jwt',
    category: 'JWT',
    action: 'redact_span',
    re: /\beyJ[A-Za-z0-9_-]{16,}\.eyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    rule: 'secret.auth_header',
    category: 'AUTH_HEADER',
    action: 'redact_span',
    re: /((?:Authorization|Proxy-Authorization|X-API-Key)\s*:\s*(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{16,})/gi,
    captureGroup: 2,
  },
  {
    rule: 'secret.cookie_header',
    category: 'COOKIE',
    action: 'redact_span',
    re: /((?:Set-Cookie|Cookie)\s*:\s*)([^\r\n;]{20,})/gi,
    captureGroup: 2,
  },
  {
    rule: 'secret.ephemeral_login_token',
    category: 'LOGIN_TOKEN',
    action: 'redact_span',
    re: /((?:test_copy_login|login[_-]?token|session[_-]?token|sign[_-]?in[_-]?token|magic[_-]?link)[^0-9a-fA-F]{0,48})([0-9a-fA-F]{40,64})\b/gi,
    captureGroup: 2,
  },
  {
    rule: 'pii.email',
    category: 'EMAIL',
    action: 'redact_span',
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    filter: (val) => {
      const lower = val.toLowerCase();
      // Keep obvious public/synthetic noreply & example addresses
      if (
        lower.endsWith('@users.noreply.github.com') ||
        lower.endsWith('@noreply.github.com') ||
        lower.endsWith('@example.com') ||
        lower.endsWith('@example.org') ||
        lower.endsWith('@example.net') ||
        lower.endsWith('@localhost') ||
        lower.endsWith('@test.local') ||
        lower.startsWith('noreply@')
      ) {
        return false;
      }
      return true;
    },
  },
];

function isSyntheticOrAllowed(val, allowSet) {
  if (!val) return true;
  if (allowSet.has(val)) return true;
  if (/^\[?REDACTED_[A-Za-z0-9_]+\]?$/.test(val)) return true;
  if (val.includes('[REDACTED_') && val.replace(/\[REDACTED_[A-Za-z0-9_]+\]/g, '').replace(/[\s=;,"'\\/-]+/g, '').length < 8) return true;
  if (/^(?:xxx+|dummy|placeholder|example|fake|test_token|your[-_])/i.test(val)) return true;
  return false;
}

export function makeFinding({ traceId, pointer, rule, category, action, reason, exact, start, end, source }) {
  const evidenceHash = sha256(`${rule}|${exact ?? pointer}`).slice(0, 20);
  const id = sha256(`${traceId}|${pointer}|${rule}|${start ?? ''}|${end ?? ''}|${evidenceHash}`).slice(0, 20);
  return {
    id,
    traceId,
    pointer,
    rule,
    category: category || rule.split('.').pop().toUpperCase(),
    action,
    reason,
    exact: exact ?? null,
    start: start ?? null,
    end: end ?? null,
    evidenceHash,
    source: source || 'scanner',
    status: 'open',
  };
}

/**
 * Built-in 100%-byte deterministic scanner (regex, JWT, headers, emails, base64, residual literals).
 */
export function scanEventsDeterministic(traceId, events, { profile } = {}) {
  const findings = [];
  const allowSet = new Set(profile?.allowValues ?? ['set-by-cloud-agents']);
  const literals = profile?.literals ?? [];

  for (const { pointer, text } of walkStrings(events)) {
    // 1. Residual configured literals (should already be stripped in Layer 0)
    for (const lit of literals) {
      let idx = text.indexOf(lit.value);
      while (idx !== -1) {
        findings.push(
          makeFinding({
            traceId,
            pointer,
            rule: `residual.${lit.category || 'literal'}`,
            category: lit.category || 'LITERAL',
            action: 'redact_span',
            reason: 'Configured personal identifier still present.',
            exact: lit.value,
            start: idx,
            end: idx + lit.value.length,
            source: 'deterministic',
          }),
        );
        idx = text.indexOf(lit.value, idx + lit.value.length);
      }
    }

    // 2. Built-in secret & PII patterns
    for (const pat of BUILTIN_PATTERNS) {
      pat.re.lastIndex = 0;
      for (const m of text.matchAll(pat.re)) {
        const raw = pat.captureGroup ? m[pat.captureGroup] : m[0];
        if (!raw || isSyntheticOrAllowed(raw, allowSet)) continue;
        if (pat.filter && !pat.filter(raw)) continue;
        const offset = pat.captureGroup ? m.index + m[0].indexOf(raw) : m.index;
        findings.push(
          makeFinding({
            traceId,
            pointer,
            rule: pat.rule,
            category: pat.category,
            action: pat.action,
            reason: `Matched deterministic rule ${pat.rule}.`,
            exact: raw,
            start: offset,
            end: offset + raw.length,
            source: 'deterministic',
          }),
        );
      }
    }

    // 3. Long base64 blobs (>= 200 chars): decode to inspect for literals/secrets, else flag opaque
    for (const m of text.matchAll(/(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=])/g)) {
      const blob = m[0];
      if (blob.length % 4 === 1) continue;
      let decoded = '';
      try {
        decoded = Buffer.from(blob, 'base64').toString('utf8');
      } catch {
        continue;
      }
      const hasLiteral = literals.some((l) => decoded.includes(l.value));
      const hasSecret = /-----BEGIN .*PRIVATE KEY-----|\b(?:gh[pousr]_|hf_|sk-ant-|sk-proj-|AKIA)[A-Za-z0-9_-]{16,}/.test(decoded);
      if (hasLiteral || hasSecret) {
        findings.push(
          makeFinding({
            traceId,
            pointer,
            rule: 'encoded.secret_or_literal',
            category: 'ENCODED_SECRET',
            action: 'redact_span',
            reason: 'Base64 payload decodes to a configured identifier or secret pattern.',
            exact: blob,
            start: m.index,
            end: m.index + blob.length,
            source: 'deterministic',
          }),
        );
      } else {
        findings.push(
          makeFinding({
            traceId,
            pointer,
            rule: 'encoded.opaque_base64',
            category: 'OPAQUE_BASE64',
            action: 'redact_span',
            reason: 'Long opaque base64 payload (>=200 chars) requires inspection or replacement.',
            exact: blob,
            start: m.index,
            end: m.index + blob.length,
            source: 'deterministic',
          }),
        );
      }
    }
  }

  // 4. Register every image / image_ref block for deduplicated vision triage
  const imageRefs = [];
  for (const { pointer, block } of walkImages(events)) {
    const imageHash = block.type === 'image' && block.data
      ? sha256(block.data).slice(0, 24)
      : block.fileId
        ? `fileId:${block.fileId}`
        : sha256(block).slice(0, 24);
    imageRefs.push({
      traceId,
      pointer,
      imageHash,
      kind: block.type,
      mimeType: block.mimeType ?? null,
      fileId: block.fileId ?? null,
      toolName: block.toolName ?? null,
    });
  }

  return { findings, imageRefs };
}

export function isTrufflehogAvailable() {
  const res = spawnSync('trufflehog', ['--version'], { encoding: 'utf8' });
  return !res.error && res.status === 0;
}

/**
 * Run TruffleHog filesystem scan (--no-verification --json) over prepared JSONL files
 * and map every hit back to exact traceId + JSONPointer + span offsets.
 */
export function runTrufflehogScan(preparedFilesByTraceId, eventsByTraceIdOrLoader, { allowValues = [], knownSessionIds = [] } = {}) {
  const entries = Object.entries(preparedFilesByTraceId);
  if (entries.length === 0) return { available: true, findings: [], rawHitCount: 0, skippedSessionIdHits: 0 };
  if (!isTrufflehogAvailable()) {
    return { available: false, findings: [], rawHitCount: 0, skippedSessionIdHits: 0 };
  }

  const allowSet = new Set(allowValues);
  const sessionIdSet = new Set(knownSessionIds);
  const pathToTraceId = new Map(entries.map(([id, file]) => [path.resolve(file), id]));
  const files = entries.map(([, file]) => path.resolve(file));
  const loadEvents = typeof eventsByTraceIdOrLoader === 'function'
    ? eventsByTraceIdOrLoader
    : (id) => eventsByTraceIdOrLoader?.[id];

  // Batch files so argv stays well under OS ARG_MAX
  const findings = [];
  let rawHitCount = 0;
  let skippedSessionIdHits = 0;
  const BATCH_SIZE = 100;
  for (let i = 0; i < files.length; i += BATCH_SIZE) {
    const batch = files.slice(i, i + BATCH_SIZE);
    const res = spawnSync(
      'trufflehog',
      ['filesystem', ...batch, '--json', '--no-verification', '--no-update'],
      { encoding: 'utf8', maxBuffer: 128 * 1024 * 1024, timeout: 600_000 },
    );
    if (res.error) {
      throw new Error(`TruffleHog failed: ${res.error.message}`);
    }
    const lines = (res.stdout || '').split(/\r?\n/).filter((l) => l.trim().startsWith('{'));
    for (const line of lines) {
      let hit;
      try {
        hit = JSON.parse(line);
      } catch {
        continue;
      }
      const file = hit?.SourceMetadata?.Data?.Filesystem?.file;
      const raw = hit?.Raw;
      if (!file || typeof raw !== 'string' || raw.length === 0) continue;
      if (sessionIdSet.has(raw)) {
        skippedSessionIdHits++;
        continue;
      }
      if (isSyntheticOrAllowed(raw, allowSet)) continue;
      rawHitCount++;

      const traceId = pathToTraceId.get(path.resolve(file));
      if (!traceId) continue;
      const events = loadEvents(traceId);
      if (!events) continue;

      const detector = hit.DetectorName || 'Unknown';
      const matches = walkStrings(events).filter((s) => s.text.includes(raw));
      if (matches.length === 0) {
        // Might span JSON escaping (e.g. \n); fall back to line index if present
        const lineNum = hit?.SourceMetadata?.Data?.Filesystem?.line;
        const pointer = lineNum && lineNum >= 1 ? `/${lineNum - 1}` : '/0';
        findings.push(
          makeFinding({
            traceId,
            pointer,
            rule: `trufflehog.${detector}`,
            category: detector.toUpperCase(),
            action: 'drop_block',
            reason: `TruffleHog (${detector}) matched near line ${lineNum ?? '?'} (escaped/multiline).`,
            exact: raw,
            source: 'trufflehog',
          }),
        );
        continue;
      }

      for (const m of matches) {
        let idx = m.text.indexOf(raw);
        while (idx !== -1) {
          // Skip matches that fall inside our own [REDACTED_...] placeholder tag
          const winStart = Math.max(0, idx - 40);
          const win = m.text.slice(winStart, Math.min(m.text.length, idx + raw.length + 40));
          const relStart = idx - winStart;
          const relEnd = relStart + raw.length;
          let insideRedactedTag = false;
          for (const tag of win.matchAll(/\[REDACTED_[A-Za-z0-9_]+\]/g)) {
            if (relStart >= tag.index && relEnd <= tag.index + tag[0].length) {
              insideRedactedTag = true;
              break;
            }
          }
          if (!insideRedactedTag) {
            findings.push(
              makeFinding({
                traceId,
                pointer: m.pointer,
                rule: `trufflehog.${detector}`,
                category: detector.toUpperCase(),
                action: 'redact_span',
                reason: `TruffleHog (${detector}) detected potential credential.`,
                exact: raw,
                start: idx,
                end: idx + raw.length,
                source: 'trufflehog',
              }),
            );
          }
          idx = m.text.indexOf(raw, idx + raw.length);
        }
      }
    }
  }

  return { available: true, findings, rawHitCount, skippedSessionIdHits };
}

/**
 * Deduplicate findings by (traceId, pointer, rule, start, end) and attach existing decisions by evidenceHash.
 */
export function mergeFindings(existing, incoming, decisions = {}) {
  const byId = new Map();
  for (const f of [...(existing ?? []), ...(incoming ?? [])]) {
    const decision = decisions[f.evidenceHash];
    const merged = decision
      ? { ...f, status: decision.decision, decisionReason: decision.reason ?? null }
      : { ...f };
    byId.set(merged.id, merged);
  }
  return [...byId.values()];
}

/**
 * Verify that an existing finding's exact span still exists in the events.
 */
export function verifyFindingSpan(events, f) {
  if (!f.pointer) return false;
  const val = getAtPointer(events, f.pointer);
  if (typeof val !== 'string') return f.action === 'drop_block' || f.action === 'drop_session';
  return !f.exact || val.includes(f.exact);
}
