import fs from 'node:fs';
import path from 'node:path';
import { effectiveDecision } from './redactor.mjs';

function esc(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function maskPreview(exact) {
  if (!exact) return '(no literal span)';
  if (exact.length <= 16) return `${exact.slice(0, 4)}…${exact.slice(-2)} (${exact.length} chars)`;
  return `${exact.slice(0, 8)}…${exact.slice(-6)} (${exact.length} chars)`;
}

/**
 * Group findings across the entire workspace by evidenceHash so one review decision
 * resolves every identical recurring occurrence.
 */
export function groupFindings(state) {
  const groups = new Map();
  const decisions = state.decisions ?? {};
  for (const [traceId, rec] of Object.entries(state.traces ?? {})) {
    for (const f of rec.findings ?? []) {
      const status = effectiveDecision(f, decisions);
      if (!groups.has(f.evidenceHash)) {
        groups.set(f.evidenceHash, {
          evidenceHash: f.evidenceHash,
          rule: f.rule,
          category: f.category,
          suggestedAction: f.action,
          status,
          reason: f.reason,
          preview: maskPreview(f.exact),
          count: 0,
          traces: new Set(),
          sources: new Set(),
        });
      }
      const g = groups.get(f.evidenceHash);
      g.count++;
      g.traces.add(traceId);
      g.sources.add(f.source);
    }
  }
  return [...groups.values()]
    .map((g) => ({
      ...g,
      traceCount: g.traces.size,
      traces: [...g.traces].slice(0, 5),
      sources: [...g.sources],
    }))
    .sort((a, b) => {
      if (a.status === 'open' && b.status !== 'open') return -1;
      if (a.status !== 'open' && b.status === 'open') return 1;
      return b.count - a.count;
    });
}

/**
 * Render a self-contained HTML batch-review dashboard for open findings and deduplicated images.
 * Safe for local review: masks raw secret values to short prefix/suffix previews.
 */
export function writeReviewHtml(workspaceDir, state) {
  const traces = Object.values(state.traces ?? {});
  const tierCounts = { A: 0, B: 0, C: 0 };
  let smokeCount = 0;
  for (const t of traces) {
    tierCounts[t.routing?.tier ?? 'B'] = (tierCounts[t.routing?.tier ?? 'B'] ?? 0) + 1;
    if (t.routing?.smokeCandidate) smokeCount++;
  }

  const groups = groupFindings(state);
  const openGroups = groups.filter((g) => g.status === 'open');
  const images = Object.entries(state.images ?? {});

  const rowsHtml = openGroups
    .slice(0, 150)
    .map(
      (g) => `
      <tr>
        <td><code>${esc(g.rule)}</code><div class="sub">${esc(g.sources.join(', '))}</div></td>
        <td><code>${esc(g.preview)}</code><div class="sub">${esc(g.reason)}</div></td>
        <td class="num">${g.count} <span class="sub">(${g.traceCount} traces)</span></td>
        <td><code>trace-triage resolve --workspace "${esc(workspaceDir)}" --hash ${esc(g.evidenceHash)} --decision redact --reason "anonymise"</code></td>
      </tr>`,
    )
    .join('\n');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>trace-triage · Batch Review</title>
<style>
  :root { --bg:#fff; --surf:#f6f8fa; --line:#d8dee4; --txt:#1f2328; --mut:#59636e; --acc:#0969da; --pos:#1a7f37; --warn:#9a6700; --neg:#cf222e; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0d1117; --surf:#161b22; --line:#30363d; --txt:#e6edf3; --mut:#8b949e; --acc:#58a6ff; --pos:#3fb950; --warn:#d29922; --neg:#f85149; }
  }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:var(--bg); color:var(--txt); margin:0; padding:16px; font-size:13px; }
  h1 { font-size:18px; margin:0 0 4px; }
  .sub { color:var(--mut); font-size:11.5px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(150px,1fr)); gap:10px; margin:14px 0; }
  .card { background:var(--surf); border:1px solid var(--line); border-radius:8px; padding:10px 12px; }
  .big { font-size:20px; font-weight:700; }
  table { width:100%; border-collapse:collapse; margin-top:10px; font-size:12px; }
  th, td { text-align:left; border-bottom:1px solid var(--line); padding:8px 6px; vertical-align:top; }
  th { background:var(--surf); font-weight:600; }
  code { font-family:ui-monospace, SFMono-Regular, Menlo, monospace; font-size:11px; background:var(--surf); padding:2px 4px; border-radius:4px; word-break:break-all; }
  .num { white-space:nowrap; font-weight:600; }
</style>
</head>
<body>
  <h1>trace-triage · Batch Review</h1>
  <div class="sub">Workspace: ${esc(workspaceDir)} · Generated ${esc(new Date().toISOString())} · Raw secrets are masked to short previews.</div>

  <div class="grid">
    <div class="card"><div class="sub">Total Traces</div><div class="big">${traces.length}</div><div class="sub">Smoke candidates: ${smokeCount}</div></div>
    <div class="card"><div class="sub">Tier A / B / C</div><div class="big">${tierCounts.A} / ${tierCounts.B} / ${tierCounts.C}</div><div class="sub">Clean / Tainted / High-risk</div></div>
    <div class="card"><div class="sub">Open Finding Groups</div><div class="big">${openGroups.length}</div><div class="sub">${groups.length} total groups</div></div>
    <div class="card"><div class="sub">Unique Images</div><div class="big">${images.length}</div><div class="sub">Deduplicated by SHA-256/fileId</div></div>
  </div>

  <h2>Open Finding Groups (top ${Math.min(openGroups.length, 150)} of ${openGroups.length})</h2>
  ${openGroups.length === 0 ? '<p class="sub">Zero open findings! Ready to stage and verify.</p>' : `
  <table>
    <thead><tr><th>Rule</th><th>Masked Evidence</th><th>Occurrences</th><th>Resolve Command</th></tr></thead>
    <tbody>${rowsHtml}</tbody>
  </table>`}
</body>
</html>`;

  const outPath = path.join(workspaceDir, 'reports', 'review.html');
  fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(outPath, html, { encoding: 'utf8', mode: 0o600 });
  return outPath;
}
