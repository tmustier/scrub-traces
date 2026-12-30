import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ingestTraces } from '../src/adapters/index.mjs';

test('cloud-agents SQLite adapter filters by project and preserves parent/child lineage and image refs', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-adapt-'));
  const dbPath = path.join(dir, 'sessions.sqlite');
  const db = new DatabaseSync(dbPath);
  db.exec(`
    CREATE TABLE agents (
      agent_id TEXT PRIMARY KEY, name TEXT, task TEXT, model TEXT, status TEXT,
      parent_id TEXT, project TEXT, repo TEXT, created_at INTEGER, updated_at INTEGER,
      archived_at INTEGER, cost REAL, target TEXT, sandbox INTEGER
    );
    CREATE TABLE messages (
      agent_id TEXT, entry INTEGER, seq INTEGER, kind TEXT, at INTEGER, role TEXT,
      source TEXT, author TEXT, model TEXT, text TEXT, input_tokens INTEGER,
      output_tokens INTEGER, cache_read_tokens INTEGER, cache_write_tokens INTEGER,
      cost REAL, stop_reason TEXT, error TEXT, tool_call_id TEXT, tool_name TEXT,
      is_error INTEGER, duration_ms INTEGER
    );
    CREATE TABLE tool_calls (
      agent_id TEXT NOT NULL, entry INTEGER NOT NULL, call_id TEXT NOT NULL, name TEXT NOT NULL, arguments TEXT NOT NULL, at INTEGER,
      PRIMARY KEY (agent_id, entry, call_id)
    ) WITHOUT ROWID;
  `);

  db.prepare(`INSERT INTO agents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    'root-1', 'Root Coding', 'Fix bug', 'anthropic/claude-opus-5-6', 'idle',
    null, 'cloud-agents', 'tmustier/cloud-agents', 1700000000000, 1700000005000, null, 1.2, 'sandbox', 1,
  );
  db.prepare(`INSERT INTO agents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    'child-1', 'Child Coding', 'Run test', 'anthropic/claude-opus-5-6', 'idle',
    'root-1', 'cloud-agents', 'tmustier/cloud-agents', 1700000001000, 1700000004000, null, 0.3, 'sandbox', 1,
  );
  db.prepare(`INSERT INTO agents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    'other-1', 'Trip Plan', 'Find hotel', 'anthropic/claude-opus-5-6', 'idle',
    null, 'australia-2026', 'tmustier/australia-2026', 1700000002000, 1700000003000, null, 0.5, 'sandbox', 1,
  );

  db.prepare(`INSERT INTO messages VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    'root-1', 1, 0, 'message', 1700000000000, 'user', 'user', 'tmustier', null,
    'Please inspect the failing button screenshot.', null, null, null, null, null, null, null, null, null, null, null,
  );
  db.prepare(`INSERT INTO messages VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    'root-1', 2, 0, 'message', 1700000001000, 'assistant', null, null, 'anthropic/claude-opus-5-6',
    'Uploading screenshot.', 100, 20, 0, 0, 0.01, 'toolUse', null, null, null, null, 500,
  );
  db.prepare(`INSERT INTO tool_calls VALUES (?,?,?,?,?,?)`).run(
    'root-1', 2, 'tc-1', 'send_file', JSON.stringify({ path: '/workspace/shot.png' }), 1700000001000,
  );
  db.prepare(`INSERT INTO messages VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    'root-1', 3, 0, 'message', 1700000002000, 'tool_result', null, null, null,
    'Uploaded file "shot.png" (1000 bytes, image/png). fileId=abcdef1234567890',
    null, null, null, null, null, null, null, 'tc-1', 'send_file', 0, 120,
  );
  db.close();

  const res = ingestTraces({ adapter: 'auto', inputPath: dbPath, filters: { project: 'cloud-agents' } });
  assert.equal(res.adapter, 'cloud-agents');
  assert.equal(res.traces.length, 2);

  const child = res.traces.find((t) => t.id === 'child-1');
  assert.equal(child.metadata.parentId, 'root-1');
  assert.equal(child.metadata.rootId, 'root-1');

  const root = res.traces.find((t) => t.id === 'root-1');
  const toolRes = root.events.find((e) => e.message?.role === 'toolResult');
  assert.ok(toolRes.message.content.some((p) => p.type === 'image_ref' && p.fileId === 'abcdef1234567890'));
});

test('Pi, Claude Code, and Codex adapters normalize into canonical Pi v3 session JSONL', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-multi-'));

  const ccFile = path.join(dir, 'cc.jsonl');
  fs.writeFileSync(
    ccFile,
    `${JSON.stringify({ sessionId: 'cc-1', uuid: 'u1', type: 'user', message: { role: 'user', content: 'hi' } })}\n` +
    `${JSON.stringify({ sessionId: 'cc-1', uuid: 'u2', parentUuid: 'u1', type: 'assistant', message: { role: 'assistant', content: [{ type: 'text', text: 'hello' }] } })}\n`,
  );
  const cc = ingestTraces({ adapter: 'claude-code', inputPath: ccFile });
  assert.equal(cc.traces[0].id, 'cc-1');
  assert.equal(cc.traces[0].events[0].harness, 'claude-code');
  assert.equal(cc.traces[0].events.length, 3);

  const cxFile = path.join(dir, 'cx.jsonl');
  fs.writeFileSync(
    cxFile,
    `${JSON.stringify({ type: 'session_meta', payload: { id: 'cx-1', cwd: '/repo' } })}\n` +
    `${JSON.stringify({ type: 'response_item', payload: { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'fix' }] } })}\n`,
  );
  const cx = ingestTraces({ adapter: 'codex', inputPath: cxFile });
  assert.equal(cx.traces[0].id, 'cx-1');
  assert.equal(cx.traces[0].events[0].harness, 'codex');
});
