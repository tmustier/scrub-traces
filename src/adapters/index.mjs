import fs from 'node:fs';
import path from 'node:path';
import { ingestCloudAgents } from './cloud-agents.mjs';
import { ingestPi } from './pi.mjs';
import { ingestClaudeCode } from './claude-code.mjs';
import { ingestCodex } from './codex.mjs';

export const ADAPTERS = {
  'cloud-agents': ingestCloudAgents,
  pi: ingestPi,
  'claude-code': ingestClaudeCode,
  codex: ingestCodex,
};

export function detectAdapter(inputPath) {
  const stat = fs.statSync(inputPath);
  if (stat.isFile()) {
    if (/\.(sqlite|sqlite3|db)$/i.test(inputPath)) return 'cloud-agents';
    const firstLine = fs.readFileSync(inputPath, 'utf8').split(/\r?\n/).find((l) => l.trim());
    if (firstLine) {
      const obj = JSON.parse(firstLine);
      if (obj.type === 'session' && obj.harness === 'cloud-agents') return 'cloud-agents';
      if (obj.type === 'session') return 'pi';
      if (obj.type === 'session_meta' || obj.payload?.cwd) return 'codex';
      if (obj.sessionId && (obj.type === 'user' || obj.type === 'assistant')) return 'claude-code';
    }
    return 'pi';
  }
  const files = fs.readdirSync(inputPath);
  if (files.some((f) => /\.(sqlite|sqlite3|db)$/i.test(f))) return 'cloud-agents';
  return 'pi';
}

export function ingestTraces({ adapter, inputPath, filters = {} }) {
  const name = adapter && adapter !== 'auto' ? adapter : detectAdapter(inputPath);
  const fn = ADAPTERS[name];
  if (!fn) {
    throw new Error(`Unknown adapter "${name}". Available: ${Object.keys(ADAPTERS).join(', ')}`);
  }
  return { adapter: name, traces: fn(inputPath, filters) };
}
