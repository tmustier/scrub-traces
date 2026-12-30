import { makeFinding } from '../scanner.mjs';
import { escapePointerSegment } from '../schema.mjs';

export const DEFAULT_RAVEN1_ENDPOINT = 'https://openrouter.ai/api/v1/decisions';
export const DEFAULT_RAVEN1_MODEL = 'langchain/raven-1';

/**
 * Convert canonical Pi v3 events into OpenAI/LangSmith-compatible trajectory array
 * while recording the mapping back to canonical event indexes.
 */
export function eventsToTrajectory(events) {
  const trajectory = [];
  const indexMap = []; // trajectory[i] -> canonical events[eventIdx]

  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (ev?.type !== 'message' || !ev.message) continue;
    const msg = ev.message;
    const textParts = [];
    const toolCalls = [];

    for (const part of msg.content ?? []) {
      if (part?.type === 'text' && part.text) {
        textParts.push(part.text);
      } else if (part?.type === 'thinking' && part.thinking) {
        textParts.push(`[thinking] ${part.thinking}`);
      } else if (part?.type === 'toolCall' || part?.type === 'tool_use') {
        toolCalls.push({
          type: 'tool_call',
          id: part.id ?? undefined,
          name: part.name,
          args: part.arguments ?? part.input ?? {},
        });
      } else if (part?.type === 'image' || part?.type === 'image_ref') {
        textParts.push(`[image: ${part.fileId ?? part.mimeType ?? 'inline'}]`);
      }
    }

    if (msg.role === 'user') {
      trajectory.push({ role: 'human', content: textParts.join('\n') || '(empty)' });
      indexMap.push(i);
    } else if (msg.role === 'assistant') {
      const content = toolCalls.length > 0
        ? [
            ...(textParts.length > 0 ? [{ type: 'text', text: textParts.join('\n') }] : []),
            ...toolCalls,
          ]
        : textParts.join('\n') || '(empty)';
      trajectory.push({ role: 'ai', content });
      indexMap.push(i);
    } else if (msg.role === 'toolResult') {
      trajectory.push({
        role: 'tool',
        name: msg.toolName ?? 'tool',
        tool_call_id: msg.toolCallId ?? undefined,
        content: textParts.join('\n') || '(empty)',
      });
      indexMap.push(i);
    }
  }

  return { trajectory, indexMap };
}

function renderTemplate(str, vars) {
  if (typeof str !== 'string') return str;
  return str.replace(/\{\{PUBLIC_REPOS\}\}/g, vars.publicReposLabel);
}

function buildQuestionsPayload(triageQuestions, vars = {}) {
  const publicReposLabel = vars.publicReposLabel || 'the intended-public project repository';
  const out = {};
  for (const [key, q] of Object.entries(triageQuestions ?? {})) {
    const type = q.type ?? 'noul';
    const rawInstr = typeof q.criteria === 'string' && q.criteria.trim().length > 0
      ? `${q.instructions} ${q.criteria}`
      : q.instructions;
    const instructions = renderTemplate(rawInstr, { publicReposLabel });
    const item = { type, instructions };
    if (q.criteria && typeof q.criteria === 'object') item.criteria = q.criteria;
    if (q.options) item.options = q.options;
    if (q.levels) item.levels = q.levels;
    out[key] = item;
  }
  return out;
}

function parseDecisionScore(entry) {
  if (entry == null) return 0;
  if (typeof entry === 'number') return entry;
  if (typeof entry.noul === 'number') return entry.noul;
  if (typeof entry.probability === 'number') return entry.probability;
  if (typeof entry.score === 'number') return entry.score;
  if (typeof entry.value === 'number') return entry.value;
  return 0;
}

function extractEvidenceSpans(entry, indexMap) {
  const spans = [];
  const list = Array.isArray(entry?.evidence) ? entry.evidence : [];
  for (const ev of list) {
    const sources = Array.isArray(ev?.sources) && ev.sources.length > 0
      ? ev.sources
      : Array.isArray(ev?.native_sources)
        ? ev.native_sources
        : [];
    if (sources.length === 0) {
      spans.push({ eventIndex: null, text: ev?.text ?? null, start: null, end: null, evidenceScore: ev?.score ?? null });
      continue;
    }
    for (const src of sources) {
      const trajIdx = typeof src.message === 'number'
        ? src.message
        : Array.isArray(src.path) && typeof src.path[0] === 'number'
          ? src.path[0]
          : null;
      const eventIndex = trajIdx != null && trajIdx >= 0 && trajIdx < indexMap.length ? indexMap[trajIdx] : null;
      spans.push({
        eventIndex,
        text: ev?.text ?? null,
        start: typeof src.start === 'number' ? src.start : null,
        end: typeof src.end === 'number' ? src.end : null,
        evidenceScore: typeof ev?.score === 'number' ? ev.score : null,
      });
    }
  }
  return spans;
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function fetchWithRetry(fetchFn, url, init, { retries = 4 } = {}) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetchFn(url, init);
      if (res.ok) return res;
      const errText = await res.text().catch(() => '');
      const retryable = res.status === 429 || res.status >= 500;
      if (!retryable || attempt === retries) {
        if (res.status === 401) {
          throw new Error(`raven-1 HTTP 401 (check OPENROUTER_API_KEY): ${errText.slice(0, 300)}`);
        }
        throw new Error(`raven-1 HTTP ${res.status}: ${errText.slice(0, 400)}`);
      }
      lastErr = new Error(`raven-1 HTTP ${res.status}: ${errText.slice(0, 200)}`);
    } catch (err) {
      if (attempt === retries || String(err?.message).includes('HTTP 4')) throw err;
      lastErr = err;
    }
    const backoff = Math.min(15_000, 750 * 2 ** attempt + Math.floor(Math.random() * 400));
    await sleep(backoff);
  }
  throw lastErr;
}

/**
 * Evaluate a single trace with LangChain raven-1 via OpenRouter Decisions API (or custom endpoint).
 * Enforces Zero Data Retention (ZDR) on OpenRouter by default.
 * Supports both direct OPENROUTER_API_KEY and transparent proxy injection (no key in env).
 */
export async function triageWithRaven1(traceId, events, policy, options = {}) {
  const apiKey = options.apiKey ?? process.env.OPENROUTER_API_KEY;
  const endpoint = options.endpoint ?? process.env.RAVEN1_ENDPOINT ?? DEFAULT_RAVEN1_ENDPOINT;
  const model = options.model ?? process.env.RAVEN1_MODEL ?? DEFAULT_RAVEN1_MODEL;
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  const { trajectory, indexMap } = eventsToTrajectory(events);
  if (trajectory.length === 0) {
    return {
      backend: 'raven-1',
      model,
      scores: {},
      flaggedQuestions: [],
      findings: [],
      smokeScore: 1,
      usage: { input_tokens: 0, cost: 0 },
    };
  }

  const publicRepos = options.publicRepos ?? policy?.taintRouting?.publicProjects ?? [];
  const publicReposLabel = publicRepos.length > 0 ? publicRepos.join(', ') : 'the intended-public project repository';
  const questions = buildQuestionsPayload(policy.triageQuestions, { publicReposLabel });
  const body = {
    model,
    state: trajectory,
    questions,
    ...(endpoint.includes('openrouter.ai') ? { provider: { data_collection: 'deny' } } : {}),
  };

  const res = await fetchWithRetry(
    fetchFn,
    endpoint,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
      },
      body: JSON.stringify(body),
    },
    { retries: options.retries ?? 4 },
  );

  const data = await res.json();
  const answers = data.answers ?? data.results ?? data.decisions ?? data;
  const usage = {
    input_tokens: data?.usage?.input_tokens ?? 0,
    output_tokens: data?.usage?.output_tokens ?? 0,
    cost: data?.usage?.cost ?? 0,
  };

  const scores = {};
  const flaggedQuestions = [];
  const findings = [];

  for (const [qKey, qDef] of Object.entries(policy.triageQuestions ?? {})) {
    const entry = answers?.[qKey];
    const prob = parseDecisionScore(entry);
    scores[qKey] = Number(prob.toFixed(4));
    const threshold = qDef.threshold ?? 0.4;
    if (qKey === 'trivial_smoke_test') continue;

    if (prob >= threshold) {
      flaggedQuestions.push({ question: qKey, score: prob, threshold });
      const spans = extractEvidenceSpans(entry, indexMap);
      if (spans.length === 0) {
        findings.push(
          makeFinding({
            traceId,
            pointer: '/0',
            rule: `triage.raven1.${qKey}`,
            category: qKey.toUpperCase(),
            action: 'review',
            reason: `raven-1 flagged ${qKey} (p=${prob.toFixed(2)} >= ${threshold}).`,
            source: 'raven-1',
          }),
        );
      } else {
        for (const sp of spans) {
          const pointer = sp.eventIndex != null
            ? `/${escapePointerSegment(sp.eventIndex)}/message/content/0/text`
            : '/0';
          findings.push(
            makeFinding({
              traceId,
              pointer,
              rule: `triage.raven1.${qKey}`,
              category: qKey.toUpperCase(),
              action: 'review',
              reason: `raven-1 flagged ${qKey} (p=${prob.toFixed(2)}) with evidence span.`,
              exact: sp.text ? sp.text.slice(0, 240) : null,
              start: sp.start,
              end: sp.end,
              source: 'raven-1',
            }),
          );
        }
      }
    }
  }

  return {
    backend: 'raven-1',
    model: data.model ?? model,
    scores,
    smokeScore: scores.trivial_smoke_test ?? 0,
    flaggedQuestions,
    findings,
    usage,
  };
}
