import fs from 'node:fs';
import path from 'node:path';
import { parseJsonl } from '../schema.mjs';
import { sha256 } from '../config.mjs';

function collectJsonlFiles(target) {
  const stat = fs.statSync(target);
  if (stat.isFile()) return [target];
  const files = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile() && /\.jsonl$/i.test(entry.name)) files.push(full);
    }
  }
  walk(target);
  return files.sort();
}

export function ingestClaudeCode(inputPath, filters = {}) {
  const files = collectJsonlFiles(inputPath);
  const limited = filters.limit ? files.slice(0, Number(filters.limit)) : files;
  return limited.map((file) => {
    const raw = parseJsonl(fs.readFileSync(file, 'utf8'));
    const first = raw.find((r) => r.sessionId) ?? raw[0] ?? {};
    const id = first.sessionId ?? sha256(file).slice(0, 16);
    const events = [
      {
        type: 'session',
        version: 3,
        harness: 'claude-code',
        id,
        timestamp: first.timestamp ?? new Date().toISOString(),
        metadata: {
          project: filters.project ?? null,
          repo: filters.repo ?? null,
          target: 'local',
          cwd: first.cwd ?? null,
        },
      },
    ];
    let prevId = null;
    for (let i = 0; i < raw.length; i++) {
      const r = raw[i];
      if (!r.message || !r.message.role) continue;
      const evId = r.uuid ?? `cc-${i}`;
      const content = Array.isArray(r.message.content)
        ? r.message.content
        : typeof r.message.content === 'string'
          ? [{ type: 'text', text: r.message.content }]
          : [];
      events.push({
        type: 'message',
        id: evId,
        parentId: r.parentUuid ?? prevId,
        timestamp: r.timestamp ?? events[0].timestamp,
        message: {
          role: r.message.role,
          content,
          model: r.message.model ?? null,
        },
      });
      prevId = evId;
    }
    return {
      id,
      harness: 'claude-code',
      sourcePath: file,
      metadata: events[0].metadata,
      events,
    };
  });
}
