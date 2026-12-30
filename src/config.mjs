import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_POLICY_PATH = path.resolve(__dirname, '../policies/default-policy.json');

export function sha256(value) {
  const data = typeof value === 'string' || Buffer.isBuffer(value) ? value : JSON.stringify(value);
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

export function writeJson(filePath, data, { mode = 0o600 } = {}) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, { encoding: 'utf8', mode });
}

export function ensureWorkspace(dir) {
  const subdirs = ['raw', 'prepared', 'staged', 'reports', 'images', 'evidence'];
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const sub of subdirs) {
    fs.mkdirSync(path.join(dir, sub), { recursive: true, mode: 0o700 });
  }
  const statePath = path.join(dir, 'state.json');
  if (!fs.existsSync(statePath)) {
    writeJson(statePath, {
      schemaVersion: 1,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      policyHash: null,
      profileHash: null,
      traces: {},
      decisions: {},
      images: {},
      auditSample: [],
    });
  }
  return statePath;
}

export function loadState(dir) {
  const statePath = ensureWorkspace(dir);
  return readJson(statePath);
}

export function saveState(dir, state) {
  state.updatedAt = new Date().toISOString();
  writeJson(path.join(dir, 'state.json'), state);
}

export function loadPolicy(policyPath) {
  const target = policyPath ? path.resolve(policyPath) : DEFAULT_POLICY_PATH;
  const policy = readJson(target);
  return { policy, policyPath: target, policyHash: sha256(policy).slice(0, 16) };
}

export function loadProfile(profilePath) {
  if (!profilePath) {
    const empty = {
      owner: {},
      literals: [],
      regexRedactions: [],
      stripTagBlocks: ['owner-instructions', 'secrets', 'added-connectors', 'available_skills', 'google_workspaces'],
      redactToolResults: ['agents_list'],
      dropBlockPatterns: [],
      privateInstructionFiles: [],
      allowValues: ['set-by-cloud-agents'],
    };
    return { profile: empty, profilePath: null, profileHash: sha256(empty).slice(0, 16) };
  }
  const resolved = path.resolve(profilePath);
  const raw = readJson(resolved);
  const privateTexts = [];
  for (const fileRef of raw.privateInstructionFiles ?? []) {
    const p = path.isAbsolute(fileRef) ? fileRef : path.resolve(path.dirname(resolved), fileRef);
    if (fs.existsSync(p)) {
      const content = fs.readFileSync(p, 'utf8').trim();
      if (content.length > 0) privateTexts.push(content);
    }
  }
  const profile = {
    owner: raw.owner ?? {},
    literals: (raw.literals ?? []).filter((l) => l && typeof l.value === 'string' && l.value.length > 0),
    regexRedactions: raw.regexRedactions ?? [],
    stripTagBlocks: raw.stripTagBlocks ?? ['owner-instructions', 'secrets', 'added-connectors', 'available_skills', 'google_workspaces'],
    redactToolResults: raw.redactToolResults ?? ['agents_list'],
    dropBlockPatterns: raw.dropBlockPatterns ?? [],
    privateTexts,
    allowValues: raw.allowValues ?? ['set-by-cloud-agents'],
  };
  return { profile, profilePath: resolved, profileHash: sha256(profile).slice(0, 16) };
}

export function matchGlob(pattern, value) {
  if (!value || !pattern) return false;
  if (pattern === value) return true;
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`).test(value);
}
