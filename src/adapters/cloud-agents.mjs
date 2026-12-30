import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { parseJsonl } from '../schema.mjs';

/**
 * Ingest traces from a cloud-agents SQLite export (produced by sessions_sql export)
 * or from pre-exported cloud-agents JSONL files.
 *
 * Filters:
 *   project?: string (exact project match, or "(none)" for NULL)
 *   repo?: string
 *   agentIds?: string[]
 *   limit?: number
 */
export function ingestCloudAgents(inputPath, filters = {}) {
  const stat = fs.statSync(inputPath);
  if (stat.isFile() && /\.(jsonl|ndjson)$/i.test(inputPath)) {
    const events = parseJsonl(fs.readFileSync(inputPath, 'utf8'));
    const header = events[0] ?? {};
    return [{
      id: header.id ?? 'cloud-agent-jsonl',
      harness: 'cloud-agents',
      sourcePath: inputPath,
      metadata: header.metadata ?? {},
      events,
    }];
  }

  const db = new DatabaseSync(inputPath, { readOnly: true });
  try {
    const allAgents = db
      .prepare(
        `SELECT agent_id, name, task, model, status, parent_id, project, repo,
                created_at, updated_at, archived_at, cost, target, sandbox
         FROM agents
         ORDER BY created_at ASC`,
      )
      .all();

    // Build parent -> root map across the whole DB so parent/child lineage stays intact
    const byId = new Map(allAgents.map((a) => [a.agent_id, a]));
    function resolveRoot(agentId) {
      let cur = agentId;
      const seen = new Set();
      while (cur && !seen.has(cur)) {
        seen.add(cur);
        const row = byId.get(cur);
        if (!row?.parent_id || !byId.has(row.parent_id)) return cur;
        cur = row.parent_id;
      }
      return agentId;
    }

    let selected = allAgents;
    if (filters.project) {
      if (filters.project === '(none)') {
        selected = selected.filter((a) => !a.project);
      } else {
        selected = selected.filter((a) => a.project === filters.project);
      }
    }
    if (filters.repo) {
      selected = selected.filter((a) => a.repo === filters.repo);
    }
    if (Array.isArray(filters.agentIds) && filters.agentIds.length > 0) {
      const want = new Set(filters.agentIds);
      selected = selected.filter((a) => want.has(a.agent_id));
    }
    if (filters.limit && Number(filters.limit) > 0) {
      selected = selected.slice(0, Number(filters.limit));
    }

    const msgStmt = db.prepare(
      `SELECT entry, seq, kind, at, role, source, author, model, text,
              input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
              cost, stop_reason, error, tool_call_id, tool_name, is_error, duration_ms
       FROM messages
       WHERE agent_id = ?
       ORDER BY entry ASC, seq ASC`,
    );
    const tcStmt = db.prepare(
      `SELECT entry, call_id, name, arguments, at
       FROM tool_calls
       WHERE agent_id = ?
       ORDER BY entry ASC, at ASC, call_id ASC`,
    );

    const traces = [];
    for (const agent of selected) {
      const msgs = msgStmt.all(agent.agent_id);
      const tcs = tcStmt.all(agent.agent_id);
      const tcsByEntry = new Map();
      for (const tc of tcs) {
        if (!tcsByEntry.has(tc.entry)) tcsByEntry.set(tc.entry, []);
        tcsByEntry.get(tc.entry).push(tc);
      }

      const rootId = resolveRoot(agent.agent_id);
      const createdIso = agent.created_at ? new Date(agent.created_at).toISOString() : new Date().toISOString();
      const metadata = {
        agentId: agent.agent_id,
        parentId: agent.parent_id ?? null,
        rootId,
        project: agent.project ?? null,
        repo: agent.repo ?? null,
        target: agent.target ?? 'sandbox',
        model: agent.model ?? null,
        status: agent.status ?? null,
        costUsd: agent.cost ?? 0,
        archivedAt: agent.archived_at ? new Date(agent.archived_at).toISOString() : null,
      };

      const events = [
        {
          type: 'session',
          version: 3,
          harness: 'cloud-agents',
          id: agent.agent_id,
          name: agent.name ?? null,
          timestamp: createdIso,
          metadata,
        },
      ];

      let prevId = null;
      const attachedEntries = new Set();
      for (const m of msgs) {
        const msgId = `e${m.entry}-s${m.seq}`;
        const ts = m.at ? new Date(m.at).toISOString() : createdIso;
        const content = [];
        if (m.text && m.text.length > 0) {
          content.push({ type: 'text', text: m.text });
        }

        if (m.role === 'assistant' && !attachedEntries.has(m.entry)) {
          attachedEntries.add(m.entry);
          for (const tc of tcsByEntry.get(m.entry) ?? []) {
            let parsedArgs = tc.arguments;
            try {
              parsedArgs = JSON.parse(tc.arguments);
            } catch {
              // keep raw string if truncated or non-JSON
            }
            content.push({
              type: 'toolCall',
              id: tc.call_id,
              name: tc.name,
              arguments: parsedArgs,
            });
          }
        }

        // Detect fileId / image references emitted by send_file / read_file_ref / view_image
        if (m.role === 'tool_result' && m.text) {
          for (const match of m.text.matchAll(/fileId=([a-zA-Z0-9_-]{12,64})/g)) {
            const isImage = /\.(png|jpe?g|webp|gif)\b/i.test(m.text) || m.tool_name === 'view_image';
            if (isImage) {
              content.push({
                type: 'image_ref',
                fileId: match[1],
                toolName: m.tool_name,
              });
            }
          }
        }

        const role = m.role === 'tool_result' ? 'toolResult' : m.role;
        const message = {
          role,
          content,
          timestamp: m.at ?? null,
        };
        if (role === 'user') {
          if (m.source) message.source = m.source;
          if (m.author) message.author = m.author;
        } else if (role === 'assistant') {
          if (m.model) message.model = m.model;
          if (m.stop_reason) message.stopReason = m.stop_reason;
          if (m.error) message.errorMessage = m.error;
          if (m.input_tokens != null || m.output_tokens != null) {
            message.usage = {
              input: m.input_tokens ?? 0,
              output: m.output_tokens ?? 0,
              cacheRead: m.cache_read_tokens ?? 0,
              cacheWrite: m.cache_write_tokens ?? 0,
              cost: { total: m.cost ?? 0 },
            };
          }
        } else if (role === 'toolResult') {
          message.toolCallId = m.tool_call_id ?? null;
          message.toolName = m.tool_name ?? null;
          message.isError = Boolean(m.is_error);
          if (m.duration_ms != null) message.durationMs = m.duration_ms;
        }

        events.push({
          type: 'message',
          id: msgId,
          parentId: prevId,
          timestamp: ts,
          message,
        });
        prevId = msgId;
      }

      traces.push({
        id: agent.agent_id,
        harness: 'cloud-agents',
        sourcePath: `${inputPath}#${agent.agent_id}`,
        metadata,
        events,
      });
    }

    return traces;
  } finally {
    db.close();
  }
}
