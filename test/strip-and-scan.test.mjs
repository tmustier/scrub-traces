import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPolicy } from '../src/config.mjs';
import { stripTrace, routeTrace } from '../src/strip.mjs';
import { scanEventsDeterministic } from '../src/scanner.mjs';

test('Layer 0 strips encrypted reasoning, platform tags, and personal literals while keeping readable thinking', () => {
  const { policy } = loadPolicy();
  const profile = {
    literals: [
      { value: 'secret.person@private.org', category: 'EMAIL' },
      { value: 'b787616401c3b6e7a15fc13f56fdb8ee', category: 'CF_ACCOUNT_ID' },
    ],
    regexRedactions: [{ name: 'slack_user', pattern: '\\bU0[A-Z0-9]{8,10}\\b', category: 'SLACK_USER' }],
    stripTagBlocks: ['owner-instructions', 'secrets'],
    allowValues: ['set-by-cloud-agents'],
  };

  const raw = [
    { type: 'session', version: 3, harness: 'cloud-agents', id: 't1', name: 'Fix auth' },
    {
      type: 'message',
      id: 'm1',
      message: {
        role: 'user',
        content: [
          {
            type: 'text',
            text: '<owner-instructions>private rule</owner-instructions> <secrets>VISA 7606</secrets> Email secret.person@private.org account b787616401c3b6e7a15fc13f56fdb8ee slack U01ABCDEF99',
          },
        ],
      },
    },
    {
      type: 'message',
      id: 'm2',
      message: {
        role: 'assistant',
        content: [
          { type: 'thinking', thinking: 'Readable reasoning stays.', signature: 'opaque-sig-xyz', thinkingSignature: 'enc-123' },
          { type: 'redacted_thinking', data: 'blob' },
          { type: 'text', text: 'Done.' },
        ],
      },
    },
  ];

  const { events, changes } = stripTrace(raw, { profile, policy });
  assert.ok(changes.length >= 5);

  const userText = events[1].message.content[0].text;
  assert.ok(!userText.includes('private rule'));
  assert.ok(!userText.includes('VISA 7606'));
  assert.ok(!userText.includes('secret.person@private.org'));
  assert.ok(!userText.includes('b787616401c3b6e7a15fc13f56fdb8ee'));
  assert.ok(!userText.includes('U01ABCDEF99'));
  assert.ok(userText.includes('[REDACTED_EMAIL_'));
  assert.ok(userText.includes('[REDACTED_CF_ACCOUNT_ID_'));

  const thinkingPart = events[2].message.content[0];
  assert.equal(thinkingPart.thinking, 'Readable reasoning stays.');
  assert.equal(thinkingPart.signature, undefined);
  assert.equal(thinkingPart.thinkingSignature, undefined);
  assert.equal(events[2].message.content.length, 2); // redacted_thinking removed
});

test('Layer 0 taint routing distinguishes Tier A, Tier B (cross-trace read), and Tier C (connectors/Mac)', () => {
  const { policy } = loadPolicy();

  const clean = [
    { type: 'session', id: 'a', name: 'Fix button' },
    { type: 'message', message: { role: 'assistant', content: [{ type: 'toolCall', name: 'read', arguments: { path: 'a.ts' } }] } },
  ];
  assert.equal(routeTrace(clean, { project: 'cloud-agents', target: 'sandbox' }, policy).tier, 'A');

  const crossRead = [
    { type: 'session', id: 'b', name: 'Check stats' },
    { type: 'message', message: { role: 'assistant', content: [{ type: 'toolCall', name: 'sessions_sql', arguments: { query: 'SELECT 1' } }] } },
  ];
  assert.equal(routeTrace(crossRead, { project: 'cloud-agents', target: 'sandbox' }, policy).tier, 'B');

  const gmail = [
    { type: 'session', id: 'c', name: 'Check mail' },
    { type: 'message', message: { role: 'assistant', content: [{ type: 'toolCall', name: 'gmail__search_threads', arguments: {} }] } },
  ];
  assert.equal(routeTrace(gmail, { project: 'cloud-agents', target: 'sandbox' }, policy).tier, 'C');

  const macRunner = [
    { type: 'session', id: 'd', name: 'Local test' },
    { type: 'message', message: { role: 'assistant', content: [{ type: 'toolCall', name: 'bash', arguments: { cmd: 'ls' } }] } },
  ];
  assert.equal(routeTrace(macRunner, { project: 'cloud-agents', target: 'runner:mac' }, policy).tier, 'C');
});

test('Layer 1 deterministic scanner catches secrets, emails, base64 payloads, and registers unique images', () => {
  const secretB64 = Buffer.from('token ghp_1234567890abcdefghijklmnopqrstuvwx plus padding '.repeat(5)).toString('base64');
  const events = [
    { type: 'session', id: 's1' },
    {
      type: 'message',
      message: {
        role: 'toolResult',
        content: [
          {
            type: 'text',
            text: `ghp_1234567890abcdefghijklmnopqrstuvwx and real@company.io and 6326440+tmustier@users.noreply.github.com and ${secretB64}`,
          },
          { type: 'image', mimeType: 'image/png', data: 'iVBORw0KGgoAAAANSUhEUg==' },
        ],
      },
    },
  ];

  const { findings, imageRefs } = scanEventsDeterministic('s1', events, { profile: { literals: [], allowValues: [] } });
  const rules = new Set(findings.map((f) => f.rule));
  assert.ok(rules.has('secret.github_token'));
  assert.ok(rules.has('pii.email'));
  assert.ok(rules.has('encoded.secret_or_literal'));
  // Public GitHub noreply email should NOT be flagged
  assert.ok(!findings.some((f) => f.exact === '6326440+tmustier@users.noreply.github.com'));
  assert.equal(imageRefs.length, 1);
});
