import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPolicy } from '../src/config.mjs';
import { runTriageForTrace, selectAuditSample, triageImageWithVision, triageScannerFindingsWithJev } from '../src/triage/index.mjs';

test('raven-1 backend enforces OpenRouter ZDR and maps evidence spans back to canonical pointers', async () => {
  const { policy } = loadPolicy();
  let capturedBody = null;
  const mockFetch = async (_url, init) => {
    capturedBody = JSON.parse(init.body);
    return {
      ok: true,
      json: async () => ({
        model: 'langchain/raven-1-20261208',
        answers: {
          private_comms: {
            noul: 0.91,
            evidence: [{ text: 'Dear Alice, attached is my invoice', sources: [{ message: 1, path: ['content'], start: 0, end: 34 }] }],
          },
          personal_pii_or_financial: { noul: 0.05 },
          secrets_or_auth: { noul: 0.02 },
          nonpublic_third_party: { noul: 0.04 },
          living_person_privacy: { noul: 0.1 },
          trivial_smoke_test: { noul: 0.01 },
        },
        usage: { input_tokens: 120, output_tokens: 0, cost: 0 },
      }),
    };
  };

  const events = [
    { type: 'session', id: 'tr-1' },
    { type: 'message', message: { role: 'user', content: [{ type: 'text', text: 'Check email' }] } },
    { type: 'message', message: { role: 'toolResult', toolName: 'gmail__get_message', content: [{ type: 'text', text: 'Dear Alice, attached is my invoice' }] } },
  ];

  const res = await runTriageForTrace('tr-1', events, policy, {
    backend: 'raven-1',
    options: { apiKey: 'test-key', fetchImpl: mockFetch },
  });

  assert.equal(capturedBody.model, 'langchain/raven-1');
  assert.equal(capturedBody.provider.data_collection, 'deny');
  assert.equal(res.flagged, true);
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].pointer, '/2/message/content/0/text');
  assert.equal(res.findings[0].rule, 'triage.raven1.private_comms');
});

test('Jev backend screens large tool dumps without projection drops and triages TruffleHog hits', async () => {
  const { policy } = loadPolicy();
  let calls = 0;
  const mockFetch = async () => {
    calls++;
    return {
      ok: true,
      json: async () => ({
        answers: {
          private_comms: { noul: 0.02 },
          personal_pii_or_financial: { noul: 0.88 },
          secrets_or_auth: { noul: 0.03 },
          nonpublic_third_party: { noul: 0.01 },
          living_person_privacy: { noul: 0.01 },
          real_secret: { noul: 0.12 },
        },
      }),
    };
  };

  const bigBlock = `prefix ${'x'.repeat(5000)} Home Address: 42 Secret Lane`;
  const events = [
    { type: 'session', id: 'tr-2' },
    { type: 'message', message: { role: 'toolResult', toolName: 'sessions_sql', content: [{ type: 'text', text: bigBlock }] } },
  ];

  const res = await runTriageForTrace('tr-2', events, policy, {
    backend: 'jev',
    options: { apiKey: 'test-jev', minBlockChars: 4000, fetchImpl: mockFetch },
  });
  assert.equal(calls, 1);
  assert.equal(res.flagged, true);
  assert.equal(res.findings[0].rule, 'triage.jev.personal_pii_or_financial');

  const hitSugg = await triageScannerFindingsWithJev(
    [{ status: 'open', evidenceHash: 'ev1', rule: 'trufflehog.Generic', exact: 'deadbeefdeadbeefdeadbeef', reason: 'test' }],
    {},
    { apiKey: 'test-jev', fetchImpl: mockFetch },
  );
  assert.equal(hitSugg.ev1.suggestedAction, 'review_likely_fp');
});

test('OpenAI-compat OSS backend and deduplicated Vision backend keep off-topic non-sensitive content intact', async () => {
  const { policy } = loadPolicy();
  const mockTextFetch = async () => ({
    ok: true,
    json: async () => ({
      choices: [{ message: { content: JSON.stringify({ scores: { private_comms: 0.01, personal_pii_or_financial: 0.02, secrets_or_auth: 0.0, nonpublic_third_party: 0.01, living_person_privacy: 0.0, trivial_smoke_test: 0.0 }, evidence: [] }) } }],
    }),
  });

  const events = [
    { type: 'session', id: 'aus-1' },
    { type: 'message', message: { role: 'user', content: [{ type: 'text', text: 'Best restaurants near Bondi Beach?' }] } },
  ];
  const res = await runTriageForTrace('aus-1', events, policy, {
    backend: 'openai-compat',
    options: { baseUrl: 'http://localhost:11434/v1', model: 'qwen3', fetchImpl: mockTextFetch },
  });
  assert.equal(res.flagged, false);

  const mockVisionFetch = async () => ({
    ok: true,
    json: async () => ({
      choices: [{ message: { content: JSON.stringify({ decision: 'keep', reason: 'Map of Bondi Beach restaurants with no personal PII' }) } }],
    }),
  });
  const v = await triageImageWithVision(
    { imageHash: 'img1', mimeType: 'image/png', base64: 'iVBORw0KGgo=' },
    policy,
    { fetchImpl: mockVisionFetch },
  );
  assert.equal(v.decision, 'keep');

  const sample = selectAuditSample(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'], 0.2);
  assert.equal(sample.length, 2);
  assert.deepEqual(sample, selectAuditSample(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'], 0.2));
});
