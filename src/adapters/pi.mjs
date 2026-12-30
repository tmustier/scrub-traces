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
      else if (entry.isFile() && /\.(jsonl|ndjson)$/i.test(entry.name)) files.push(full);
    }
  }
  walk(target);
  return files.sort();
}

export function ingestPi(inputPath, filters = {}) {
  const files = collectJsonlFiles(inputPath);
  const limited = filters.limit ? files.slice(0, Number(filters.limit)) : files;
  return limited.map((file) => {
    const events = parseJsonl(fs.readFileSync(file, 'utf8'));
    const header = events[0]?.type === 'session' ? events[0] : null;
    const id = header?.id ?? sha256(file).slice(0, 16);
    if (!header) {
      events.unshift({
        type: 'session',
        version: 3,
        harness: 'pi',
        id,
        timestamp: new Date().toISOString(),
        metadata: { sourceFile: path.basename(file) },
      });
    } else if (!header.harness) {
      header.harness = 'pi';
    }
    return {
      id,
      harness: header?.harness ?? 'pi',
      sourcePath: file,
      metadata: {
        project: filters.project ?? header?.metadata?.project ?? null,
        repo: filters.repo ?? header?.metadata?.repo ?? null,
        target: header?.metadata?.target ?? 'local',
        cwd: header?.cwd ?? null,
      },
      events,
    };
  });
}
