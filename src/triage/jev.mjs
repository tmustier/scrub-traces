import { makeFinding } from '../scanner.mjs';
import { walkStrings } from '../schema.mjs';

export const DEFAULT_JEV_ENDPOINT = 'https://api.typesafe.ai/v1/systemone';
export const DEFAULT_JEV_MODEL = 'jev-latest';

/**
 * Call TypeSafe Jev (or any compatible open-source System One drop-in like Kev / SemIf / djev
 * via endpoint/JEV_BASE_URL) with a state string and parallel typed questions.
 */
export async function callJev(state, questions, options = {}) {
  const endpoint = options.endpoint ?? process.env.JEV_ENDPOINT ?? DEFAULT_JEV_ENDPOINT;
  const model = options.model ?? process.env.JEV_MODEL ?? DEFAULT_JEV_MODEL;
  const apiKey = options.apiKey ?? process.env.TYPESAFE_API_KEY ?? process.env.JEV_API_KEY;
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  if (!apiKey && endpoint === DEFAULT_JEV_ENDPOINT && !options.fetchImpl) {
    throw new Error('TYPESAFE_API_KEY (or JEV_ENDPOINT for local Kev/SemIf) is required for Jev triage.');
  }

  const res = await fetchFn(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
    },
    body: JSON.stringify({ model, state, questions }),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`Jev HTTP ${res.status}: ${errText.slice(0, 400)}`);
  }

  const data = await res.json();
  return data.answers ?? data.results ?? data.decisions ?? data;
}

function readProb(entry) {
  if (entry == null) return 0;
  if (typeof entry === 'number') return entry;
  return entry.noul ?? entry.probability ?? entry.score ?? entry.value ?? 0;
}

/**
 * Screen large raw text/tool_result blocks in chunks (<= chunkChars, well under Jev's 64k window)
 * so nothing can slip past raven-1's projection selector.
 */
export async function screenChunksWithJev(traceId, events, policy, options = {}) {
  const minChars = options.minBlockChars ?? 4000;
  const chunkChars = options.chunkChars ?? 24000;
  const questions = {};
  for (const [k, q] of Object.entries(policy.triageQuestions ?? {})) {
    if (k === 'trivial_smoke_test') continue;
    const instructions = typeof q.criteria === 'string' && q.criteria.trim().length > 0
      ? `${q.instructions} ${q.criteria}`
      : q.instructions;
    questions[k] = {
      type: 'noul',
      instructions,
      ...(q.criteria && typeof q.criteria === 'object' ? { criteria: q.criteria } : {}),
    };
  }

  const targets = walkStrings(events).filter((s) => s.text.length >= minChars);
  const findings = [];
  let chunksScreened = 0;

  for (const { pointer, text } of targets) {
    for (let offset = 0; offset < text.length; offset += chunkChars) {
      const slice = text.slice(offset, offset + chunkChars);
      chunksScreened++;
      const answers = await callJev(slice, questions, options);
      for (const [qKey, qDef] of Object.entries(policy.triageQuestions ?? {})) {
        if (qKey === 'trivial_smoke_test') continue;
        const prob = readProb(answers?.[qKey]);
        const threshold = qDef.threshold ?? 0.4;
        if (prob >= threshold) {
          findings.push(
            makeFinding({
              traceId,
              pointer,
              rule: `triage.jev.${qKey}`,
              category: qKey.toUpperCase(),
              action: 'review',
              reason: `Jev chunk screen flagged ${qKey} (p=${prob.toFixed(2)}) at chars ${offset}-${offset + slice.length}.`,
              start: offset,
              end: offset + slice.length,
              source: 'jev',
            }),
          );
        }
      }
    }
  }

  return { backend: 'jev', chunksScreened, findings };
}

/**
 * Use Jev to classify TruffleHog / regex findings into real secret vs synthetic test fixture / false positive.
 * Groups by evidenceHash so each unique candidate is evaluated once.
 */
export async function triageScannerFindingsWithJev(findings, eventsByTraceId, options = {}) {
  const unique = new Map();
  for (const f of findings) {
    if (f.status !== 'open' || !f.exact) continue;
    if (!unique.has(f.evidenceHash)) unique.set(f.evidenceHash, f);
  }

  const suggestions = {};
  const questions = {
    real_secret: {
      type: 'noul',
      instructions: 'Does this matched string look like a real live credential, private key, session token, or real personal email? Answer yes for real credentials or personal emails. Answer no for git commit SHAs, test fixtures, example/dummy placeholders, or public open-source code hashes.',
    },
  };

  for (const [evidenceHash, f] of unique) {
    const snippet = `Rule: ${f.rule}\nMatched length: ${f.exact.length}\nPrefix: ${f.exact.slice(0, 12)}...${f.exact.slice(-4)}\nReason: ${f.reason}`;
    const answers = await callJev(snippet, questions, options);
    const prob = readProb(answers?.real_secret);
    suggestions[evidenceHash] = {
      realSecretProbability: Number(prob.toFixed(4)),
      suggestedAction: prob >= 0.3 ? 'redact' : 'review_likely_fp',
    };
  }

  return suggestions;
}
