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

export function ingestCodex(inputPath, filters = {}) {
  const files = collectJsonlFiles(inputPath);
  const limited = filters.limit ? files.slice(0, Number(filters.limit)) : files;
  return limited.map((file) => {
    const raw = parseJsonl(fs.readFileSync(file, 'utf8'));
    const meta = raw.find((r) => r.type === 'session_meta')?.payload ?? {};
    const id = meta.id ?? sha256(file).slice(0, 16);
    const events = [
      {
        type: 'session',
        version: 3,
        harness: 'codex',
        id,
        timestamp: meta.timestamp ?? new Date().toISOString(),
        metadata: {
          project: filters.project ?? null,
          repo: filters.repo ?? null,
          target: 'local',
          cwd: meta.cwd ?? null,
        },
      },
    ];
    let prevId = null;
    for (let i = 0; i < raw.length; i++) {
      const r = raw[i];
      if (r.type !== 'response_item' || !r.payload) continue;
      const p = r.payload;
      if (p.type === 'message') {
        const content = (p.content ?? []).map((c) => ({
          type: 'text',
          text: c.text ?? c.output_text ?? c.input_text ?? '',
        }));
        const evId = `cx-${i}`;
        events.push({
          type: 'message',
          id: evId,
          parentId: prevId,
          timestamp: r.timestamp ?? events[0].timestamp,
          message: { role: p.role ?? 'assistant', content },
        });
        prevId = evId;
      } else if (p.type === 'function_call') {
        const evId = `cx-${i}`;
        let args = p.arguments;
        try {
          args = JSON.parse(p.arguments);
        } catch {
          // leave raw
        }
        events.push({
          type: 'message',
          id: evId,
          parentId: prevId,
          timestamp: r.timestamp ?? events[0].timestamp,
          message: {
            role: 'assistant',
            content: [{ type: 'toolCall', id: p.call_id, name: p.name, arguments: args }],
          },
        });
        prevId = evId;
      } else if (p.type === 'function_call_output') {
        const evId = `cx-${i}`;
        events.push({
          type: 'message',
          id: evId,
          parentId: prevId,
          timestamp: r.timestamp ?? events[0].timestamp,
          message: {
            role: 'toolResult',
            toolCallId: p.call_id,
            content: [{ type: 'text', text: String(p.output ?? '') }],
          },
        });
        prevId = evId;
      }
    }
    return {
      id,
      harness: 'codex',
      sourcePath: file,
      metadata: events[0].metadata,
      events,
    };
  });
}
