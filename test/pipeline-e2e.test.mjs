import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runCli } from '../src/cli.mjs';

test('End-to-end CLI pipeline: ingest -> scan -> auto-redact -> review-ui -> stage -> verify -> publish dry-run', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-e2e-'));
  const inputFile = path.join(dir, 'sample.jsonl');
  const workspaceDir = path.join(dir, 'work');
  const profileFile = path.join(dir, 'profile.json');

  fs.writeFileSync(
    profileFile,
    JSON.stringify({
      literals: [{ value: 'owner@private-domain.tld', category: 'EMAIL' }],
      stripTagBlocks: ['owner-instructions', 'secrets'],
      allowValues: ['set-by-cloud-agents'],
    }),
  );

  const rawEvents = [
    { type: 'session', version: 3, harness: 'pi', id: 'sess-e2e-1', name: 'Fix parser bug' },
    {
      type: 'message',
      id: 'm1',
      message: {
        role: 'user',
        content: [
          {
            type: 'text',
            text: '<owner-instructions>secret prompt</owner-instructions> Contact owner@private-domain.tld and key hf_abcdefghijklmnopqrstuvwxyz123456',
          },
        ],
      },
    },
    {
      type: 'message',
      id: 'm2',
      message: {
        role: 'assistant',
        content: [{ type: 'text', text: 'Fixed the parser and added unit tests.' }],
      },
    },
  ];
  fs.writeFileSync(inputFile, `${rawEvents.map((e) => JSON.stringify(e)).join('\n')}\n`);

  assert.equal(await runCli(['ingest', '--input', inputFile, '--workspace', workspaceDir, '--profile', profileFile, '--json']), 0);
  assert.equal(await runCli(['scan', '--workspace', workspaceDir, '--profile', profileFile, '--json']), 0);
  assert.equal(await runCli(['resolve', '--workspace', workspaceDir, '--auto-redact-secrets', '--json']), 0);
  assert.equal(await runCli(['review-ui', '--workspace', workspaceDir, '--json']), 0);
  assert.equal(await runCli(['stage', '--workspace', workspaceDir, '--repo', 'tester/demo-traces', '--sft', '--json']), 0);
  assert.equal(await runCli(['verify', '--workspace', workspaceDir, '--profile', profileFile, '--json']), 0);
  assert.equal(await runCli(['publish', '--workspace', workspaceDir, '--repo', 'tester/demo-traces', '--json']), 0);

  const staged = fs.readFileSync(path.join(workspaceDir, 'staged', 'sessions', 'sess-e2e-1.jsonl'), 'utf8');
  assert.ok(!staged.includes('secret prompt'));
  assert.ok(!staged.includes('owner@private-domain.tld'));
  assert.ok(!staged.includes('hf_abcdefghijklmnopqrstuvwxyz123456'));
  assert.ok(staged.includes('[REDACTED_HF_TOKEN_'));
  assert.ok(fs.existsSync(path.join(workspaceDir, 'staged', 'README.md')));
  assert.ok(fs.existsSync(path.join(workspaceDir, 'staged', 'sft.jsonl')));
  assert.ok(fs.existsSync(path.join(workspaceDir, 'reports', 'review.html')));
});
