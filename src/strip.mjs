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
  const redactToolResults = new Set(profile?.redactToolResults ?? ['agents_list']);
  const dropBlockPatterns = (profile?.dropBlockPatterns ?? []).map((p) => ({
    name: p.name || 'pattern',
    re: new RegExp(p.pattern, p.flags ?? 'i'),
    tools: p.tools ? new Set(p.tools) : new Set(['sessions_sql', 'agent_transcript', 'agents_list', 'bash']),
    roles: p.roles ? new Set(p.roles) : null,
  }));

  // 0a. Strip noisy cross-project fleet tool results (e.g. agents_list) and pattern-matched leaked blocks
  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (ev?.type !== 'message' || !ev.message || !Array.isArray(ev.message.content)) continue;
    const role = ev.message.role;
    const toolName = ev.message.toolName ?? null;

    if (role === 'toolResult' && toolName && redactToolResults.has(toolName)) {
      const hadText = ev.message.content.some((p) => p?.type === 'text' && p.text !== `[STRIPPED_TOOL_RESULT:${toolName}]`);
      if (hadText) {
        ev.message.content = [{ type: 'text', text: `[STRIPPED_TOOL_RESULT:${toolName}]` }];
        changes.push({ rule: `strip.tool_result.${toolName}`, pointer: `/${i}` });
      }
      continue;
    }

    if (dropBlockPatterns.length > 0) {
      const joined = ev.message.content
        .filter((p) => p?.type === 'text' && typeof p.text === 'string')
        .map((p) => p.text)
        .join('\n');
      if (joined && joined !== '[BLOCK_REDACTED]') {
        for (const rule of dropBlockPatterns) {
          const toolAllowed = rule.tools.has('*') || (toolName && rule.tools.has(toolName));
          const roleAllowed = !rule.roles || rule.roles.has(role);
          if ((toolAllowed || (rule.roles && roleAllowed)) && rule.re.test(joined)) {
            ev.message.content = [{ type: 'text', text: '[BLOCK_REDACTED]' }];
            changes.push({ rule: `strip.drop_block.${rule.name}`, pointer: `/${i}` });
            break;
          }
        }
      }
    }
  }

  const literals = [...(profile?.literals ?? [])].sort((a, b) => b.value.length - a.value.length);
  const regexRules = (profile?.regexRedactions ?? []).map((r) => ({
    ...r,
    re: new RegExp(r.pattern, r.flags ?? 'g'),
  }));
  const privateTexts = profile?.privateTexts ?? [];

  for (const { pointer, text: original } of walkStrings(events)) {
    let text = original;

    // Key-aware scrubbing for structured toolCall JSON fields (e.g. arguments/token, zone_id, cert_id)
    if (/\/(?:token|authToken|accessToken|sessionToken|apiToken|bridgeToken)$/i.test(pointer) && /^[0-9a-f]{32,64}$/i.test(text.trim())) {
      setAtPointer(events, pointer, '[REDACTED_EPHEMERAL_TOKEN]');
      changes.push({ rule: 'strip.structured_hex_token', pointer });
      continue;
    }
    if (/\/(?:zone_id|cert_id)$/i.test(pointer) && /^[0-9a-f-]{24,64}$/i.test(text.trim())) {
      setAtPointer(events, pointer, '[REDACTED_CF_ID]');
      changes.push({ rule: 'strip.structured_cf_id', pointer });
      continue;
    }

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

    // Ephemeral container bridge tokens & 40-64 char hex auth/login tokens (raw, JSON, escaped JSON, Bearer, env vars)
    const nextBridge = text.replace(
      /(\b(?:BRIDGE_TOKEN|API_TOKEN|CLOUD_AGENTS_TOKEN|T)\s*[:=]\s*\\?["']?)[0-9a-f]{32,64}\b/gi,
      '$1[REDACTED_EPHEMERAL_TOKEN]',
    );
    if (nextBridge !== text) {
      changes.push({ rule: 'strip.bridge_or_api_token', pointer });
      text = nextBridge;
    }

    const nextHexTok = text.replace(
      /((?:\\?"(?:token|authToken|accessToken|sessionToken)\\?"\s*:\s*\\?"|\b(?:and\s+token|token)\s*[:=\s]\s*["'`]?|\bBearer\s+|\btool\s+result:\s*))[0-9a-f]{40,64}\b/gi,
      '$1[REDACTED_EPHEMERAL_TOKEN]',
    );
    if (nextHexTok !== text) {
      changes.push({ rule: 'strip.ephemeral_hex_token', pointer });
      text = nextHexTok;
    }

    // Prefixed runner / cloud-agents tokens (rnr_<hex>, ca_<hex>)
    const nextPrefixedTok = text.replace(/\b(?:rnr|ca)_[0-9a-f]{32,64}\b/gi, '[REDACTED_EPHEMERAL_TOKEN]');
    if (nextPrefixedTok !== text) {
      changes.push({ rule: 'strip.prefixed_hex_token', pointer });
      text = nextPrefixedTok;
    }

    // Standalone or tab/space-delimited 48-char hex token lines (e.g. stdout of `sed -n 's/^API_TOKEN=//p'`)
    const nextStandaloneHex = text.replace(/(^|\n|\t)[0-9a-f]{48}(?=\n|\\n|$)/g, '$1[REDACTED_EPHEMERAL_TOKEN]');
    if (nextStandaloneHex !== text) {
      changes.push({ rule: 'strip.standalone_hex48', pointer });
      text = nextStandaloneHex;
    }

    // Shared Claude artifact URLs (with or without https://, full or truncated IDs, skipping code template literals)
    const nextArtifact = text.replace(
      /(?:https?:\/\/)?claude\.ai\/artifact\/[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-]*(?:\$\{|<))/g,
      '[REDACTED_ARTIFACT_URL]',
    );
    if (nextArtifact !== text) {
      changes.push({ rule: 'strip.claude_artifact_url', pointer });
      text = nextArtifact;
    }

    // Hosted provider org IDs (e.g. org_example1234...) and CF zone_id / cert_id (hex or UUID)
    const nextOrg = text.replace(/\borg_[A-Za-z0-9]{12,}\b/g, '[REDACTED_ORG_ID]');
    if (nextOrg !== text) {
      changes.push({ rule: 'strip.org_id', pointer });
      text = nextOrg;
    }

    const nextCfMeta = text.replace(
      /(\\?"(?:zone_id|cert_id)\\?"\s*:\s*\\?")[0-9a-f-]{24,64}\b/gi,
      '$1[REDACTED_CF_ID]',
    );
    if (nextCfMeta !== text) {
      changes.push({ rule: 'strip.cf_zone_or_cert_id', pointer });
      text = nextCfMeta;
    }

    // Booking confirmation numbers, PINs, check-in numbers, and PNR codes
    const nextPnr = text
      .replace(
        /(\b(?:booking\s+reference|confirmation\s+(?:code|number)|check-?in\s+number|pnr)\s*[:#]?\s*\*{0,2})([A-Z0-9]{5,18})\b/gi,
        (full, prefix, code) => (/^[A-Z]{5,8}$/.test(code) || /\d{4,}/.test(code) || (/[A-Z]/.test(code) && /\d/.test(code)))
          ? `${prefix}[REDACTED_BOOKING_REF]`
          : full,
      )
      .replace(/(\bPIN(?:\s+code)?\s*[:#]?\s*)(\d{4,8})\b/gi, '$1[REDACTED_PIN]')
      .replace(/(Booking\.com\s*\(#?)(\d{6,16})\b/gi, '$1[REDACTED_BOOKING_REF]');
    if (nextPnr !== text) {
      changes.push({ rule: 'strip.booking_ref', pointer });
      text = nextPnr;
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
