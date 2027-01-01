import fs from 'node:fs';
import { sha256 } from './config.mjs';
import { getAtPointer, setAtPointer, walkImages, walkStrings, parseJsonl } from './schema.mjs';
import { scanEventsDeterministic, runTrufflehogScan } from './scanner.mjs';

function makeTypedPlaceholder(category, value) {
  const clean = String(category || 'SECRET').replace(/[^A-Za-z0-9]/g, '_').toUpperCase();
  const suffix = sha256(`${clean}:${value ?? ''}`).slice(0, 6);
  return `[REDACTED_${clean}_${suffix}]`;
}

/**
 * Resolve a finding's effective action from either its status or workspace decisions map.
 * Returns: "allow" | "redact_span" | "drop_block" | "drop_session" | "open"
 */
export function effectiveDecision(finding, decisions = {}) {
  const d = decisions[finding.evidenceHash]?.decision ?? finding.status;
  if (d === 'allow' || d === 'allowed') return 'allow';
  if (d === 'redact' || d === 'redact_span') return 'redact_span';
  if (d === 'drop_block') return 'drop_block';
  if (d === 'drop_session') return 'drop_session';
  return 'open';
}

/**
 * Apply approved redactions and image decisions to a prepared trace.
 * Never drops a whole session unless explicitly resolved as "drop_session".
 */
export function applyRedactionsToTrace(preparedEvents, { findings = [], decisions = {}, imageDecisions = {}, omitExternalImages = false } = {}) {
  const events = structuredClone(preparedEvents);
  const applied = [];

  // Check for explicit session drop first
  for (const f of findings) {
    if (effectiveDecision(f, decisions) === 'drop_session') {
      return {
        dropped: true,
        dropReason: decisions[f.evidenceHash]?.reason ?? f.reason ?? f.rule,
        events: null,
        applied: [{ action: 'drop_session', rule: f.rule, findingId: f.id }],
      };
    }
  }

  // Group span redactions and block drops
  const dropBlockPointers = new Set();
  const spanReplacements = [];

  for (const f of findings) {
    const eff = effectiveDecision(f, decisions);
    if (eff === 'allow' || eff === 'open') continue;
    if (eff === 'drop_block') {
      dropBlockPointers.add(f.pointer);
      applied.push({ action: 'drop_block', rule: f.rule, pointer: f.pointer, findingId: f.id });
    } else if (eff === 'redact_span') {
      if (f.exact) {
        spanReplacements.push({
          pointer: f.pointer,
          exact: f.exact,
          replacement: makeTypedPlaceholder(f.category, f.exact),
          rule: f.rule,
          findingId: f.id,
        });
      } else {
        dropBlockPointers.add(f.pointer);
        applied.push({ action: 'drop_block_fallback', rule: f.rule, pointer: f.pointer, findingId: f.id });
      }
    }
  }

  // Apply span replacements (longest exact first). For surgical exact spans (>= 6 chars),
  // also replace identical copies across all string leaves in the same trace so repeated quotes don't leak.
  spanReplacements.sort((a, b) => b.exact.length - a.exact.length);
  const allStrings = walkStrings(events);
  for (const rep of spanReplacements) {
    const cur = getAtPointer(events, rep.pointer);
    if (typeof cur === 'string' && cur.includes(rep.exact)) {
      setAtPointer(events, rep.pointer, cur.split(rep.exact).join(rep.replacement));
      applied.push({ action: 'redact_span', rule: rep.rule, pointer: rep.pointer, findingId: rep.findingId });
    }
    if (rep.exact.length >= 6) {
      for (const { pointer } of allStrings) {
        if (pointer === rep.pointer) continue;
        const val = getAtPointer(events, pointer);
        if (typeof val === 'string' && val.includes(rep.exact)) {
          setAtPointer(events, pointer, val.split(rep.exact).join(rep.replacement));
          applied.push({ action: 'redact_span_propagated', rule: rep.rule, pointer, findingId: rep.findingId });
        }
      }
    }
  }

  // Apply block drops cleanly (preserving Pi v3 message envelope id/parentId if targeting a top-level event)
  for (const pointer of dropBlockPointers) {
    const cur = getAtPointer(events, pointer);
    if (typeof cur === 'string') {
      setAtPointer(events, pointer, '[BLOCK_REDACTED]');
    } else if (cur && typeof cur === 'object') {
      if (cur.type === 'message' && cur.message && typeof cur.message === 'object') {
        setAtPointer(events, pointer, {
          ...cur,
          message: { ...cur.message, content: [{ type: 'text', text: '[BLOCK_REDACTED]' }] },
        });
      } else {
        setAtPointer(events, pointer, { type: 'text', text: '[BLOCK_REDACTED]' });
      }
    }
  }

  // Apply per-image decisions (keep vs drop_block — never drops whole chat!)
  for (const { pointer, block } of walkImages(events)) {
    const imageHash = block.type === 'image' && block.data
      ? sha256(block.data).slice(0, 24)
      : block.fileId
        ? `fileId:${block.fileId}`
        : sha256(block).slice(0, 24);
    const imgDec = imageDecisions[imageHash];
    if (imgDec?.decision === 'drop_block' || (omitExternalImages && block.type === 'image_ref' && imgDec?.decision !== 'keep')) {
      const why = imgDec?.reason ? `: ${imgDec.reason}` : ': external attachment not included in export';
      setAtPointer(events, pointer, { type: 'text', text: `[IMAGE_REMOVED${why}]` });
      applied.push({ action: 'drop_image_block', pointer, imageHash });
    }
  }

  return { dropped: false, events, applied };
}

/**
 * Layer 4 Post-Redaction Verification Gate.
 * Re-scans the EXACT staged bytes for:
 * 1) Any unresolved open findings
 * 2) Any residual deterministic secret/PII/literal match not explicitly allowed
 * 3) Any TruffleHog match on staged files (if TruffleHog is installed)
 * 4) Any remaining encrypted reasoning fields
 * 5) Any unreviewed images (unless allowUnreviewedImages is explicitly passed)
 */
export function verifyStagedTraces({
  stagedEventsById = null,
  stagedFilesById = {},
  state,
  profile,
  policy,
  allowUnreviewedImages = false,
  runTrufflehog = true,
}) {
  const errors = [];
  const warnings = [];
  const decisions = state.decisions ?? {};
  const imageDecisions = state.images ?? {};

  const traceIds = stagedEventsById
    ? Object.keys(stagedEventsById)
    : Object.keys(stagedFilesById);

  const loadEvents = (traceId) => {
    if (stagedEventsById && stagedEventsById[traceId]) return stagedEventsById[traceId];
    const file = stagedFilesById[traceId];
    return file && fs.existsSync(file) ? parseJsonl(fs.readFileSync(file, 'utf8')) : null;
  };

  for (const traceId of traceIds) {
    const events = loadEvents(traceId);
    if (!events) continue;
    const rec = state.traces?.[traceId];
    const openFindings = (rec?.findings ?? []).filter((f) => effectiveDecision(f, decisions) === 'open');
    if (openFindings.length > 0) {
      errors.push({
        traceId,
        kind: 'open_findings',
        count: openFindings.length,
        detail: `${openFindings.length} unresolved finding(s) remain.`,
      });
    }

    // Check encrypted reasoning didn't sneak in
    const serialized = JSON.stringify(events);
    if (/"(?:thinkingSignature|encrypted_content|encryptedReasoning|redacted_thinking)"/.test(serialized)) {
      errors.push({
        traceId,
        kind: 'encrypted_reasoning',
        detail: 'Encrypted reasoning field detected in staged trace.',
      });
    }

    // Check unreviewed images
    for (const { pointer, block } of walkImages(events)) {
      const imageHash = block.type === 'image' && block.data
        ? sha256(block.data).slice(0, 24)
        : block.fileId
          ? `fileId:${block.fileId}`
          : sha256(block).slice(0, 24);
      const dec = imageDecisions[imageHash]?.decision;
      if (dec !== 'keep') {
        const issue = {
          traceId,
          kind: 'unreviewed_image',
          pointer,
          imageHash,
          detail: `Image ${imageHash} has decision "${dec ?? 'unreviewed'}" instead of "keep".`,
        };
        if (allowUnreviewedImages) warnings.push(issue);
        else errors.push(issue);
      }
    }

    // Re-run 100%-byte deterministic scan on final staged events
    const { findings: residual } = scanEventsDeterministic(traceId, events, { profile });
    for (const f of residual) {
      if (effectiveDecision(f, decisions) !== 'allow') {
        errors.push({
          traceId,
          kind: 'residual_deterministic_match',
          rule: f.rule,
          pointer: f.pointer,
          evidenceHash: f.evidenceHash,
          detail: `Residual ${f.rule} still present in staged output.`,
        });
      }
    }
  }

  // Re-run TruffleHog on final staged files (lazy-loads events only if TruffleHog hits a file)
  let trufflehogChecked = false;
  if (runTrufflehog && Object.keys(stagedFilesById).length > 0) {
    const knownSessionIds = new Set();
    for (const [traceId, rec] of Object.entries(state.traces ?? {})) {
      knownSessionIds.add(traceId);
      if (rec.metadata?.parentId) knownSessionIds.add(rec.metadata.parentId);
      if (rec.metadata?.rootId) knownSessionIds.add(rec.metadata.rootId);
    }
    const th = runTrufflehogScan(stagedFilesById, loadEvents, {
      allowValues: profile?.allowValues ?? [],
      knownSessionIds: [...knownSessionIds],
    });
    trufflehogChecked = th.available;
    if (!th.available) {
      warnings.push({ kind: 'trufflehog_missing', detail: 'TruffleHog binary not installed; skipped final TruffleHog check.' });
    }
    for (const f of th.findings) {
      if (effectiveDecision(f, decisions) !== 'allow') {
        errors.push({
          traceId: f.traceId,
          kind: 'residual_trufflehog_match',
          rule: f.rule,
          pointer: f.pointer,
          evidenceHash: f.evidenceHash,
          detail: `TruffleHog still matched ${f.rule} in staged file.`,
        });
      }
    }
  }

  return {
    ok: errors.length === 0,
    checkedTraces: traceIds.length,
    trufflehogChecked,
    errors,
    warnings,
  };
}
