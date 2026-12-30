import fs from 'node:fs';
import path from 'node:path';
import { sha256, writeJson } from './config.mjs';
import { serializeJsonl, parseJsonl } from './schema.mjs';
import { applyRedactionsToTrace } from './redactor.mjs';

function toSftRecord(traceId, events) {
  const messages = [];
  for (const ev of events) {
    if (ev?.type !== 'message' || !ev.message) continue;
    const m = ev.message;
    const text = (m.content ?? [])
      .filter((p) => p?.type === 'text' && p.text)
      .map((p) => p.text)
      .join('\n');
    const toolCalls = (m.content ?? [])
      .filter((p) => p?.type === 'toolCall' || p?.type === 'tool_use')
      .map((p) => ({
        id: p.id ?? undefined,
        type: 'function',
        function: {
          name: p.name,
          arguments: typeof p.arguments === 'string' ? p.arguments : JSON.stringify(p.arguments ?? {}),
        },
      }));

    if (m.role === 'toolResult') {
      messages.push({
        role: 'tool',
        tool_call_id: m.toolCallId ?? undefined,
        name: m.toolName ?? undefined,
        content: text,
      });
    } else if (m.role === 'assistant') {
      const row = { role: 'assistant', content: text };
      if (toolCalls.length > 0) row.tool_calls = toolCalls;
      messages.push(row);
    } else {
      messages.push({ role: m.role, content: text });
    }
  }
  return {
    id: traceId,
    harness: events[0]?.harness ?? 'unknown',
    metadata: events[0]?.metadata ?? {},
    messages,
  };
}

function buildDatasetCard({ repoId, manifest, policy }) {
  const harnesses = [...new Set(manifest.sessions.map((s) => s.harness))];
  const projects = [...new Set(manifest.sessions.map((s) => s.project).filter(Boolean))];
  return `---
license: mit
task_categories:
  - text-generation
tags:
  - agent-traces
  - coding-agents
${harnesses.map((h) => `  - ${h}`).join('\n')}
pretty_name: ${repoId || 'Agent Traces'}
---

# ${repoId || 'Agent Traces'}

Agent execution traces prepared and verified with [scrub-traces](https://github.com/tmustier/scrub-traces) (MIT).

## Dataset Summary

- **Included traces:** ${manifest.sessions.length}
- **Dropped traces:** ${manifest.dropped.length}
- **Harnesses:** ${harnesses.join(', ') || 'n/a'}
- **Projects:** ${projects.join(', ') || 'n/a'}
- **Policy:** \`${policy?.name ?? 'default'}\` (\`${manifest.policyHash}\`)
- **Format:** Pi Session v3 / Hugging Face native Agent Traces JSONL (\`sessions/*.jsonl\`), preserving parent/child agent lineage (\`parentId\`, \`rootId\`).

## Privacy & Redaction

- Encrypted provider reasoning and platform-injected boilerplate were stripped deterministically.
- Personal identifiers and detected credentials were replaced in-place with stable typed placeholders (\`[REDACTED_<CATEGORY>_<HASH>]\`) so traces remain structurally intact.
- All final staged bytes were re-verified with deterministic secret/PII scanning and TruffleHog before publication.
`;
}

/**
 * Apply all resolved decisions and stage final Hugging Face Agent Traces files into <workspace>/staged/.
 */
export function stageDataset(workspaceDir, state, { policy, repoId = '', includeSft = false, dropSmoke = false, omitExternalImages = false } = {}) {
  const stagedRoot = path.join(workspaceDir, 'staged');
  const sessionsDir = path.join(stagedRoot, 'sessions');
  fs.rmSync(stagedRoot, { recursive: true, force: true });
  fs.mkdirSync(sessionsDir, { recursive: true, mode: 0o700 });

  const stagedEventsById = {};
  const stagedFilesById = {};
  const manifestSessions = [];
  const dropped = [];
  const sftLines = [];

  const effectiveImageDecisions = { ...(state.images ?? {}) };
  if (omitExternalImages) {
    for (const [hash, img] of Object.entries(effectiveImageDecisions)) {
      if (img.kind === 'image_ref' && img.decision === 'unreviewed') {
        effectiveImageDecisions[hash] = {
          ...img,
          decision: 'drop_block',
          reason: 'external attachment not included in export',
        };
      }
    }
  }

  for (const [traceId, rec] of Object.entries(state.traces ?? {})) {
    if (dropSmoke && (rec.routing?.smokeCandidate || (rec.triage?.smokeScore ?? 0) >= (policy?.triageQuestions?.trivial_smoke_test?.threshold ?? 0.7))) {
      dropped.push({ id: traceId, reason: 'smoke_candidate' });
      continue;
    }

    const preparedPath = path.join(workspaceDir, 'prepared', `${traceId}.jsonl`);
    if (!fs.existsSync(preparedPath)) continue;
    const preparedEvents = parseJsonl(fs.readFileSync(preparedPath, 'utf8'));

    const res = applyRedactionsToTrace(preparedEvents, {
      findings: rec.findings ?? [],
      decisions: state.decisions ?? {},
      imageDecisions: effectiveImageDecisions,
      omitExternalImages,
    });

    if (res.dropped) {
      dropped.push({ id: traceId, reason: res.dropReason });
      continue;
    }

    const jsonl = serializeJsonl(res.events);
    const outPath = path.join(sessionsDir, `${traceId}.jsonl`);
    fs.writeFileSync(outPath, jsonl, { encoding: 'utf8', mode: 0o600 });

    stagedEventsById[traceId] = res.events;
    stagedFilesById[traceId] = outPath;
    manifestSessions.push({
      id: traceId,
      file: `sessions/${traceId}.jsonl`,
      sha256: sha256(jsonl),
      bytes: Buffer.byteLength(jsonl, 'utf8'),
      harness: rec.harness,
      project: rec.metadata?.project ?? null,
      repo: rec.metadata?.repo ?? null,
      parentId: rec.metadata?.parentId ?? null,
      rootId: rec.metadata?.rootId ?? traceId,
      tier: rec.routing?.tier ?? 'B',
      redactionsApplied: res.applied.length,
    });

    if (includeSft) {
      sftLines.push(JSON.stringify(toSftRecord(traceId, res.events)));
    }
  }

  manifestSessions.sort((a, b) => a.id.localeCompare(b.id));
  const manifest = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    repoId: repoId || null,
    policyHash: state.policyHash,
    profileHash: state.profileHash,
    sessions: manifestSessions,
    dropped,
  };

  writeJson(path.join(stagedRoot, 'manifest.json'), manifest);
  fs.writeFileSync(
    path.join(stagedRoot, 'README.md'),
    buildDatasetCard({ repoId, manifest, policy }),
    { encoding: 'utf8', mode: 0o600 },
  );

  if (includeSft) {
    fs.writeFileSync(path.join(stagedRoot, 'sft.jsonl'), `${sftLines.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });
  }

  return { stagedRoot, manifest, stagedEventsById, stagedFilesById };
}
