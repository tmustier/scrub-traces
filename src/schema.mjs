/**
 * Canonical trace representation compatible with Pi Session v3 and
 * Hugging Face native Agent Traces / STS-Format JSONL.
 *
 * Line 1: { type: "session", version: 3, id, timestamp, harness, name, metadata: {...} }
 * Line 2+: { type: "message", id, parentId, timestamp, message: { role, content, ... } }
 */

export function escapePointerSegment(seg) {
  return String(seg).replaceAll('~', '~0').replaceAll('/', '~1');
}

export function unescapePointerSegment(seg) {
  return String(seg).replaceAll('~1', '/').replaceAll('~0', '~');
}

export function getAtPointer(root, pointer) {
  if (!pointer || pointer === '') return root;
  const parts = pointer.split('/').slice(1).map(unescapePointerSegment);
  let cur = root;
  for (const part of parts) {
    if (cur == null || typeof cur !== 'object') return undefined;
    cur = cur[part];
  }
  return cur;
}

export function setAtPointer(root, pointer, value) {
  const parts = pointer.split('/').slice(1).map(unescapePointerSegment);
  if (parts.length === 0) throw new Error('Cannot overwrite root via empty pointer');
  let cur = root;
  for (let i = 0; i < parts.length - 1; i++) {
    cur = cur[parts[i]];
    if (cur == null || typeof cur !== 'object') {
      throw new Error(`Invalid pointer path: ${pointer}`);
    }
  }
  cur[parts[parts.length - 1]] = value;
}

/**
 * Walk every string leaf inside a canonical events array, yielding { pointer, text }.
 * Skips inline base64 image data fields (/data under an image block) by default.
 */
export function walkStrings(events, { includeImageData = false } = {}) {
  const out = [];
  function visit(node, ptr, parentObj) {
    if (typeof node === 'string') {
      if (!includeImageData && parentObj && parentObj.type === 'image' && ptr.endsWith('/data')) {
        return;
      }
      out.push({ pointer: ptr, text: node });
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        visit(node[i], `${ptr}/${i}`, node);
      }
      return;
    }
    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        visit(v, `${ptr}/${escapePointerSegment(k)}`, node);
      }
    }
  }
  visit(events, '', null);
  return out;
}

/**
 * Walk all image blocks (inline base64 or external fileId/path references) in canonical events.
 */
export function walkImages(events) {
  const out = [];
  function visit(node, ptr) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) visit(node[i], `${ptr}/${i}`);
      return;
    }
    if (node.type === 'image' || node.type === 'image_ref') {
      out.push({ pointer: ptr, block: node });
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      visit(v, `${ptr}/${escapePointerSegment(k)}`);
    }
  }
  visit(events, '');
  return out;
}

/**
 * Extract all tool names called or returned in a canonical trace.
 */
export function extractToolNames(events) {
  const tools = new Set();
  for (const ev of events) {
    if (ev?.type !== 'message' || !ev.message) continue;
    const msg = ev.message;
    if (msg.toolName) tools.add(msg.toolName);
    if (Array.isArray(msg.content)) {
      for (const part of msg.content) {
        if ((part?.type === 'toolCall' || part?.type === 'tool_use') && part.name) {
          tools.add(part.name);
        }
      }
    }
    if (Array.isArray(msg.tool_calls)) {
      for (const tc of msg.tool_calls) {
        const name = tc?.function?.name ?? tc?.name;
        if (name) tools.add(name);
      }
    }
  }
  return [...tools].sort();
}

export function serializeJsonl(events) {
  return `${events
    .map((e) =>
      JSON.stringify(e)
        .replaceAll('\u2028', '\\u2028')
        .replaceAll('\u2029', '\\u2029')
        .replaceAll('\u0085', '\\u0085'),
    )
    .join('\n')}\n`;
}

export function parseJsonl(text) {
  return text
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));
}
