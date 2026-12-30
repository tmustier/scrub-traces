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

function buildQuestionsPayload(triageQuestions) {
  const out = {};
  for (const [key, q] of Object.entries(triageQuestions ?? {})) {
    const item = {
      type: q.type ?? 'noul',
      instructions: q.instructions,
    };
    if (q.criteria) item.criteria = q.criteria;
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
    const sources = Array.isArray(ev?.sources) ? ev.sources : [];
    if (sources.length === 0) {
      spans.push({ eventIndex: null, text: ev?.text ?? null, start: null, end: null });
      continue;
    }
    for (const src of sources) {
      const trajIdx = Array.isArray(src.path) && typeof src.path[0] === 'number' ? src.path[0] : null;
      const eventIndex = trajIdx != null && trajIdx < indexMap.length ? indexMap[trajIdx] : null;
      spans.push({
        eventIndex,
        text: ev?.text ?? null,
        start: typeof src.start === 'number' ? src.start : null,
        end: typeof src.end === 'number' ? src.end : null,
      });
    }
  }
  return spans;
}

/**
 * Evaluate a single trace with LangChain raven-1 via OpenRouter Decisions API (or custom endpoint).
 * Enforces Zero Data Retention (ZDR) on OpenRouter by default.
 */
export async function triageWithRaven1(traceId, events, policy, options = {}) {
  const apiKey = options.apiKey ?? process.env.OPENROUTER_API_KEY;
  if (!apiKey && !options.fetchImpl) {
    throw new Error('OPENROUTER_API_KEY is required for raven-1 triage.');
  }

  const endpoint = options.endpoint ?? process.env.RAVEN1_ENDPOINT ?? DEFAULT_RAVEN1_ENDPOINT;
  const model = options.model ?? process.env.RAVEN1_MODEL ?? DEFAULT_RAVEN1_MODEL;
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  const { trajectory, indexMap } = eventsToTrajectory(events);
  if (trajectory.length === 0) {
    return { backend: 'raven-1', scores: {}, flaggedQuestions: [], findings: [], smokeScore: 1 };
  }

  const questions = buildQuestionsPayload(policy.triageQuestions);
  const body = {
    model,
    state: trajectory,
    questions,
    ...(endpoint.includes('openrouter.ai') ? { provider: { data_collection: 'deny' } } : {}),
  };

  const res = await fetchFn(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
    },
    body: JSON.stringify(body),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`raven-1 HTTP ${res.status}: ${errText.slice(0, 400)}`);
  }

  const data = await res.json();
  const answers = data.answers ?? data.results ?? data.decisions ?? data;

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
    model,
    scores,
    smokeScore: scores.trivial_smoke_test ?? 0,
    flaggedQuestions,
    findings,
  };
}
