import { sha256, matchGlob } from './config.mjs';
import { walkStrings, setAtPointer, extractToolNames, walkImages } from './schema.mjs';

const ENCRYPTED_FIELDS = new Set([
  'thinkingSignature',
  'encrypted_content',
  'encryptedReasoning',
  'reasoning_signature',
  'redacted_thinking',
]);

function stripEncryptedReasoning(events) {
  let stripped = 0;
  function clean(node) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        const item = node[i];
        if (item && typeof item === 'object' && (item.type === 'redacted_thinking' || item.type === 'encrypted_reasoning')) {
          node.splice(i, 1);
          stripped++;
        } else {
          clean(item);
        }
      }
      return;
    }
    for (const key of Object.keys(node)) {
      if (ENCRYPTED_FIELDS.has(key) || (key === 'signature' && node.type === 'thinking')) {
        delete node[key];
        stripped++;
      } else {
        clean(node[key]);
      }
    }
  }
  clean(events);
  return stripped;
}

function stableTag(category, value) {
  const cleanCat = String(category || 'SECRET').replace(/[^A-Za-z0-9]/g, '_').toUpperCase();
  const suffix = sha256(`${cleanCat}:${value}`).slice(0, 6);
  return `[REDACTED_${cleanCat}_${suffix}]`;
}

function normalizeLine(line) {
  return line.replace(/^\s*(?:[+\- ]|\d+\s*\t)*/, '').trim().replace(/^"+|"+$/g, '');
}

function matchesPrivateText(text, privateTexts) {
  if (!privateTexts || privateTexts.length === 0) return false;
  const expanded = text.replace(/\\+n/g, '\n').replace(/\\+"/g, '"');
  const lines = new Set(expanded.split(/\r?\n/).map(normalizeLine).filter(Boolean));
  return privateTexts.some((priv) => {
    if (expanded.includes(priv)) return true;
    const distinctive = priv.split(/\r?\n/).map(normalizeLine).filter((l) => l.length >= 28);
    if (distinctive.length === 0) return false;
    const hits = distinctive.filter((l) => lines.has(l)).length;
    return hits >= Math.min(3, distinctive.length);
  });
}

/**
 * Layer 0: Deterministic strip of boilerplate, encrypted reasoning, and configured
 * personal literals -> stable typed pseudonyms. Returns prepared events + audit log.
 */
export function stripTrace(rawEvents, { profile, policy }) {
  const events = structuredClone(rawEvents);
  const changes = [];

  if (policy?.posture?.stripEncryptedReasoning !== false) {
    const removed = stripEncryptedReasoning(events);
    if (removed > 0) {
      changes.push({ rule: 'strip.encrypted_reasoning', count: removed });
    }
  }

  const tagBlocks = profile?.stripTagBlocks ?? [
    'owner-instructions',
    'secrets',
    'added-connectors',
    'available_skills',
    'google_workspaces',
  ];
  const literals = [...(profile?.literals ?? [])].sort((a, b) => b.value.length - a.value.length);
  const regexRules = (profile?.regexRedactions ?? []).map((r) => ({
    ...r,
    re: new RegExp(r.pattern, 'g'),
  }));
  const privateTexts = profile?.privateTexts ?? [];

  for (const { pointer, text: original } of walkStrings(events)) {
    let text = original;

    for (const tag of tagBlocks) {
      const re = new RegExp(`<${tag}\\b[^>]*>[\\s\\S]*?<\\/${tag}>`, 'g');
      const next = text.replace(re, `[STRIPPED_${tag.toUpperCase().replace(/[^A-Z0-9]/g, '_')}]`);
      if (next !== text) {
        changes.push({ rule: `strip.tag.${tag}`, pointer });
        text = next;
      }
    }

    if (privateTexts.length > 0 && matchesPrivateText(text, privateTexts)) {
      changes.push({ rule: 'strip.private_instruction_copy', pointer });
      text = '[STRIPPED_PRIVATE_INSTRUCTIONS]';
    }

    for (const lit of literals) {
      if (text.includes(lit.value)) {
        const replacement = stableTag(lit.category || 'LITERAL', lit.value);
        text = text.split(lit.value).join(replacement);
        changes.push({ rule: `strip.literal.${lit.category || 'LITERAL'}`, pointer });
      }
    }

    for (const rr of regexRules) {
      rr.re.lastIndex = 0;
      const next = text.replace(rr.re, (match) => stableTag(rr.category || rr.name, match));
      if (next !== text) {
        changes.push({ rule: `strip.regex.${rr.name}`, pointer });
        text = next;
      }
    }

    // OAuth / magic-link auth tokens in query strings
    const nextOauth = text.replace(
      /([?&](?:code|access_token|refresh_token|key|token|magic_token|auth_token)=)[A-Za-z0-9._~%+-]{12,}/gi,
      '$1[REDACTED_AUTH_PARAM]',
    );
    if (nextOauth !== text) {
      changes.push({ rule: 'strip.auth_query_param', pointer });
      text = nextOauth;
    }

    // Private Tailscale tailnet hostnames (*.ts.net)
    const nextTailnet = text.replace(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.ts\.net\b/gi, '[REDACTED_TAILNET_HOST]');
    if (nextTailnet !== text) {
      changes.push({ rule: 'strip.tailnet_host', pointer });
      text = nextTailnet;
    }

    if (text !== original) {
      setAtPointer(events, pointer, text);
    }
  }

  return { events, changes };
}

/**
 * Deterministic risk routing (Tier A / B / C) + smoke-test heuristic.
 * Uses only observable metadata, tools called, bash commands, and media counts.
 */
export function routeTrace(events, metadata, policy) {
  const routing = policy?.taintRouting ?? {};
  const highTools = routing.highRiskTools ?? [];
  const medTools = routing.mediumRiskTools ?? [];
  const mediaTools = routing.mediaTools ?? [];
  const highTargets = routing.highRiskTargets ?? ['runner:*'];
  const publicProjects = new Set(routing.publicProjects ?? []);

  const tools = extractToolNames(events);
  const images = walkImages(events);
  const reasons = [];

  const matchedHighTools = tools.filter((t) => highTools.some((pat) => matchGlob(pat, t)));
  const matchedMedTools = tools.filter((t) => medTools.some((pat) => matchGlob(pat, t)));
  const matchedMediaTools = tools.filter((t) => mediaTools.some((pat) => matchGlob(pat, t)));
  const highTarget = highTargets.some((pat) => matchGlob(pat, metadata?.target ?? ''));

  // Inspect bash commands for browser/kb/wrangler usage
  let usedBrowserOrKbInBash = false;
  for (const ev of events) {
    if (ev?.type !== 'message' || ev.message?.role !== 'assistant') continue;
    for (const part of ev.message.content ?? []) {
      if (part?.type === 'toolCall' && part.name === 'bash') {
        const cmd = typeof part.arguments === 'string'
          ? part.arguments
          : JSON.stringify(part.arguments ?? '');
        if (/\b(agent-browser|cua-driver|\bkb\s+(?:find|show|export|media)|wrangler\s+secret)\b/.test(cmd)) {
          usedBrowserOrKbInBash = true;
        }
      }
    }
  }

  if (matchedHighTools.length > 0) reasons.push(`high_risk_tools:${matchedHighTools.join(',')}`);
  if (highTarget) reasons.push(`high_risk_target:${metadata.target}`);
  if (matchedMedTools.length > 0) reasons.push(`medium_risk_tools:${matchedMedTools.join(',')}`);
  if (usedBrowserOrKbInBash) reasons.push('bash:browser_or_kb');
  if (metadata?.project && !publicProjects.has(metadata.project)) {
    reasons.push(`non_public_project:${metadata.project}`);
  } else if (!metadata?.project) {
    reasons.push('unassigned_project');
  }

  let tier = 'A';
  if (matchedHighTools.length > 0 || highTarget) {
    tier = 'C';
  } else if (
    matchedMedTools.length > 0 ||
    usedBrowserOrKbInBash ||
    !metadata?.project ||
    !publicProjects.has(metadata.project)
  ) {
    tier = 'B';
  }

  // Transparent smoke-test suggestion (never silently excluded)
  const name = String(events[0]?.name ?? '').toLowerCase();
  const messageCount = events.filter((e) => e.type === 'message').length;
  const smokeNamed = /\b(smoke|probe|live[- ]?check|gate[- ]?test|image[- ]?check|release[- ]?check|health[- ]?check)\b/.test(name);
  const smokeCandidate = smokeNamed && messageCount <= 14;

  return {
    tier,
    reasons,
    tools,
    mediaCount: images.length,
    hasMediaTools: matchedMediaTools.length > 0 || images.length > 0,
    smokeCandidate,
    messageCount,
    byteLength: Buffer.byteLength(JSON.stringify(events), 'utf8'),
  };
}
