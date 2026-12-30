import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPolicy } from '../src/config.mjs';
import { scanEventsDeterministic } from '../src/scanner.mjs';
import { applyRedactionsToTrace, verifyStagedTraces } from '../src/redactor.mjs';

test('Surgical redactor anonymises secrets in place and removes only flagged image blocks without dropping the chat', () => {
  const { policy } = loadPolicy();
  const events = [
    { type: 'session', version: 3, harness: 'cloud-agents', id: 'trace-1' },
    {
      type: 'message',
      id: 'm1',
      message: {
        role: 'user',
        content: [
          { type: 'text', text: 'Here is my token ghp_1234567890abcdefghijklmnopqrstuvwx and screenshot:' },
          { type: 'image', mimeType: 'image/png', data: 'SENSITIVE_GMAIL_SCREENSHOT_BYTES' },
          { type: 'image', mimeType: 'image/png', data: 'SAFE_CODE_DIFF_SCREENSHOT_BYTES' },
        ],
      },
    },
  ];

  const { findings, imageRefs } = scanEventsDeterministic('trace-1', events, { profile: { literals: [], allowValues: [] } });
  const tokenFinding = findings.find((f) => f.rule === 'secret.github_token');
  assert.ok(tokenFinding);

  const decisions = {
    [tokenFinding.evidenceHash]: { decision: 'redact_span', reason: 'Anonymise GitHub token' },
  };
  const imageDecisions = {
    [imageRefs[0].imageHash]: { decision: 'drop_block', reason: 'Gmail sidebar visible' },
    [imageRefs[1].imageHash]: { decision: 'keep', reason: 'Code diff only' },
  };

  const out = applyRedactionsToTrace(events, { findings, decisions, imageDecisions });
  assert.equal(out.dropped, false);
  const text = out.events[1].message.content[0].text;
  assert.ok(!text.includes('ghp_1234567890abcdefghijklmnopqrstuvwx'));
  assert.ok(text.includes('[REDACTED_GITHUB_TOKEN_'));
  assert.deepEqual(out.events[1].message.content[1], {
    type: 'text',
    text: '[IMAGE_REMOVED: Gmail sidebar visible]',
  });
  assert.equal(out.events[1].message.content[2].type, 'image');

  const verification = verifyStagedTraces({
    stagedEventsById: { 'trace-1': out.events },
    stagedFilesById: {},
    state: { traces: { 'trace-1': { findings } }, decisions, images: imageDecisions },
    profile: { literals: [], allowValues: [] },
    policy,
    runTrufflehog: false,
  });
  assert.equal(verification.ok, true);
});
