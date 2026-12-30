import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { readJson, writeJson, sha256 } from './config.mjs';

export function detectHfCli() {
  for (const bin of ['hf', 'huggingface-cli']) {
    const res = spawnSync(bin, ['--help'], { encoding: 'utf8' });
    if (!res.error && res.status === 0) return bin;
  }
  return null;
}

/**
 * Dry-run by default. Pass go=true to upload the verified staged/ folder to a Hugging Face dataset.
 * Requires prior passing verification receipt in <workspace>/staged/verify-receipt.json.
 */
export function publishToHuggingFace(workspaceDir, { repoId, go = false, commitMessage } = {}) {
  if (!repoId) throw new Error('--repo <owner/dataset-name> is required for publish.');
  const stagedRoot = path.join(workspaceDir, 'staged');
  const manifestPath = path.join(stagedRoot, 'manifest.json');
  const receiptPath = path.join(stagedRoot, 'verify-receipt.json');

  if (!fs.existsSync(manifestPath)) {
    throw new Error('No staged manifest found. Run `trace-triage stage` first.');
  }
  if (!fs.existsSync(receiptPath)) {
    throw new Error('No verify receipt found. Run `trace-triage verify` before publishing.');
  }

  const manifest = readJson(manifestPath);
  const receipt = readJson(receiptPath);
  const currentManifestHash = sha256(fs.readFileSync(manifestPath, 'utf8'));

  if (!receipt.ok) {
    throw new Error(`Refusing to publish: verification failed with ${receipt.errors?.length ?? 0} error(s).`);
  }
  if (receipt.manifestHash !== currentManifestHash) {
    throw new Error('Refusing to publish: staged manifest changed since last `verify`. Re-run `trace-triage verify`.');
  }

  const totalBytes = manifest.sessions.reduce((sum, s) => sum + s.bytes, 0);
  const plan = {
    mode: go ? 'publish' : 'dry-run',
    repoId,
    sessionCount: manifest.sessions.length,
    droppedCount: manifest.dropped.length,
    totalBytes,
    manifestHash: currentManifestHash,
    trufflehogChecked: receipt.trufflehogChecked,
  };

  if (!go) {
    return plan;
  }

  const hfBin = detectHfCli();
  if (!hfBin) {
    throw new Error('Neither `hf` nor `huggingface-cli` is installed. Install huggingface_hub CLI (`pip install huggingface_hub`) to publish.');
  }

  const msg = commitMessage || `Upload ${manifest.sessions.length} verified agent traces (manifest ${currentManifestHash.slice(0, 10)})`;
  const args = hfBin === 'hf'
    ? ['upload', repoId, stagedRoot, '.', '--repo-type', 'dataset', '--commit-message', msg]
    : ['upload', repoId, stagedRoot, '.', '--repo-type', 'dataset', '--commit-message', msg];

  const res = spawnSync(hfBin, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (res.error || res.status !== 0) {
    throw new Error(`Hugging Face upload failed: ${res.stderr || res.error?.message || `exit ${res.status}`}`);
  }

  const publishReceipt = {
    ...plan,
    publishedAt: new Date().toISOString(),
    stdout: res.stdout.trim(),
  };
  writeJson(path.join(workspaceDir, 'reports', `publish-receipt-${Date.now()}.json`), publishReceipt);
  return publishReceipt;
}
