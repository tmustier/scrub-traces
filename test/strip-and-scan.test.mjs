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

test('Layer 0 systemic red-team hardening strips fleet lists, cross-project bleed blocks, 48-hex tokens, and booking PNRs', () => {
  const { policy } = loadPolicy();
  const profile = {
    literals: [],
    regexRedactions: [{ name: 'slack_user', pattern: '\\b(?:slack:)?U0[A-Z0-9]{6,10}\\b', category: 'SLACK_USER' }],
    redactToolResults: ['agents_list'],
    dropBlockPatterns: [{ name: 'private_family', pattern: '\\bSecretFamilyTree\\b', tools: ['sessions_sql'] }],
    stripTagBlocks: [],
    allowValues: [],
  };

  const raw = [
    { type: 'session', version: 3, harness: 'cloud-agents', id: 'rt-1', name: 'Coding task' },
    {
      type: 'message',
      id: 'm1',
      message: { role: 'toolResult', toolName: 'agents_list', content: [{ type: 'text', text: 'Private personal task in other project' }] },
    },
    {
      type: 'message',
      id: 'm2',
      message: { role: 'toolResult', toolName: 'sessions_sql', content: [{ type: 'text', text: 'Row mentioning SecretFamilyTree research' }] },
    },
    {
      type: 'message',
      id: 'm3',
      message: {
        role: 'toolResult',
        toolName: 'bash',
        content: [
          {
            type: 'text',
            text: 'BRIDGE_TOKEN=c0d396fa248f8fc38498b13f9820c42dd83029750668ef1e and token d529d4f39eede774a53ab2f463cc72bdeb654ade8a1cb2ff booking reference **AB12CD** slack:U08ER0VD',
          },
        ],
      },
    },
  ];

  const { events } = stripTrace(raw, { profile, policy });
  assert.equal(events[1].message.content[0].text, '[STRIPPED_TOOL_RESULT:agents_list]');
  assert.equal(events[2].message.content[0].text, '[BLOCK_REDACTED]');
  const bashText = events[3].message.content[0].text;
  assert.ok(!bashText.includes('c0d396fa248f8fc38498b13f9820c42dd83029750668ef1e'));
  assert.ok(!bashText.includes('d529d4f39eede774a53ab2f463cc72bdeb654ade8a1cb2ff'));
  assert.ok(!bashText.includes('AB12CD'));
  assert.ok(!bashText.includes('U08ER0VD'));
  assert.ok(bashText.includes('[REDACTED_EPHEMERAL_TOKEN]'));
  assert.ok(bashText.includes('[REDACTED_BOOKING_REF]'));
});

test('Layer 0 scrubs structured toolCall arguments.token, claude.ai/artifact URLs, org IDs, Booking PINs, and escapes U+2028', () => {
  const { policy } = loadPolicy();
  const profile = { literals: [], regexRedactions: [], redactToolResults: [], dropBlockPatterns: [], stripTagBlocks: [], allowValues: [] };
  const raw = [
    { type: 'session', version: 3, harness: 'cloud-agents', id: 'rt-2', name: 'Test' },
    {
      type: 'message',
      id: 'm1',
      message: {
        role: 'assistant',
        content: [
          { type: 'toolCall', id: 'tc1', name: 'test_copy_login', arguments: { worker: 'test-w', token: '0123456789abcdef0123456789abcdef0123456789abcdef' } },
          { type: 'text', text: 'Artifact https://claude.ai/artifact/FakeArtifactId1234567890 bare claude.ai/artifact/BareArtifactId123456 org_FakeOrgId1234567890 PIN: 123456 Booking.com (#9876543210) CLOUD_AGENTS_TOKEN=abcdef0123456789abcdef0123456789abcdef0123456789 T=fedcba9876543210fedcba9876543210fedcba9876543210 rnr_0123456789abcdef0123456789abcdef0123456789abcdef' },
        ],
      },
    },
  ];
  const { events } = stripTrace(raw, { profile, policy });
  assert.equal(events[1].message.content[0].arguments.token, '[REDACTED_EPHEMERAL_TOKEN]');
  const txt = events[1].message.content[1].text;
  assert.ok(!txt.includes('FakeArtifactId1234567890'));
  assert.ok(!txt.includes('BareArtifactId123456'));
  assert.ok(!txt.includes('org_FakeOrgId1234567890'));
  assert.ok(!txt.includes('123456'));
  assert.ok(!txt.includes('9876543210'));
  assert.ok(!txt.includes('abcdef0123456789abcdef0123456789abcdef0123456789'));
  assert.ok(!txt.includes('fedcba9876543210fedcba9876543210fedcba9876543210'));
  assert.ok(!txt.includes('rnr_0123456789abcdef'));
  assert.ok(txt.includes('[REDACTED_ARTIFACT_URL]'));
  assert.ok(txt.includes('[REDACTED_ORG_ID]'));
  assert.ok(txt.includes('[REDACTED_PIN]'));
  assert.ok(txt.includes('[REDACTED_BOOKING_REF]'));
});
