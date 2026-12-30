import { sha256 } from '../config.mjs';
import { triageWithRaven1 } from './raven1.mjs';
import { screenChunksWithJev, triageScannerFindingsWithJev } from './jev.mjs';
import { triageWithOpenAICompat } from './openai-compat.mjs';
import { triageImageWithVision } from './vision.mjs';

export { triageWithRaven1, screenChunksWithJev, triageScannerFindingsWithJev, triageWithOpenAICompat, triageImageWithVision };

/**
 * Deterministic reproducible audit sample selector so a configurable percentage (default 3%)
 * of auto-cleared traces is routed to deep verification to measure real-world false negatives.
 */
export function selectAuditSample(clearedTraceIds, rate = 0.03, seed = 'scrub-traces-audit-v1') {
  if (!clearedTraceIds.length || rate <= 0) return [];
  const sorted = [...clearedTraceIds].sort();
  const count = Math.max(1, Math.round(sorted.length * rate));
  return sorted
    .map((id) => ({ id, key: sha256(`${seed}:${id}`) }))
    .sort((a, b) => a.key.localeCompare(b.key))
    .slice(0, Math.min(count, sorted.length))
    .map((x) => x.id);
}

/**
 * Run the configured triage backend(s) on a single trace.
 * backend: "raven-1" | "jev" | "raven-1+jev" | "openai-compat"
 */
export async function runTriageForTrace(traceId, events, policy, { backend = 'raven-1', options = {} } = {}) {
  const results = [];
  const findings = [];
  let smokeScore = 0;

  if (backend === 'raven-1' || backend === 'raven-1+jev') {
    const r = await triageWithRaven1(traceId, events, policy, options.raven1 ?? options);
    results.push(r);
    findings.push(...r.findings);
    smokeScore = Math.max(smokeScore, r.smokeScore ?? 0);
  }

  if (backend === 'jev' || backend === 'raven-1+jev') {
    const j = await screenChunksWithJev(traceId, events, policy, options.jev ?? options);
    results.push(j);
    findings.push(...j.findings);
  }

  if (backend === 'openai-compat') {
    const o = await triageWithOpenAICompat(traceId, events, policy, options.openaiCompat ?? options);
    results.push(o);
    findings.push(...o.findings);
    smokeScore = Math.max(smokeScore, o.smokeScore ?? 0);
  }

  if (results.length === 0) {
    throw new Error(`Unknown triage backend "${backend}". Expected: raven-1, jev, raven-1+jev, openai-compat.`);
  }

  return {
    backend,
    smokeScore,
    flagged: findings.length > 0,
    findings,
    runs: results.map(({ findings: _f, ...rest }) => rest),
  };
}
