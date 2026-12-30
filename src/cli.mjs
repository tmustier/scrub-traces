import fs from 'node:fs';
import path from 'node:path';
import { loadPolicy, loadProfile, loadState, saveState, sha256, writeJson } from './config.mjs';
import { serializeJsonl, parseJsonl } from './schema.mjs';
import { ingestTraces } from './adapters/index.mjs';
import { stripTrace, routeTrace } from './strip.mjs';
import { scanEventsDeterministic, runTrufflehogScan, isTrufflehogAvailable, mergeFindings } from './scanner.mjs';
import { runTriageForTrace, selectAuditSample, triageImageWithVision, triageScannerFindingsWithJev } from './triage/index.mjs';
import { surgicalReviewTrace } from './surgical.mjs';
import { verifyStagedTraces, effectiveDecision } from './redactor.mjs';
import { groupFindings, writeReviewHtml } from './review-ui.mjs';
import { stageDataset } from './exporter.mjs';
import { publishToHuggingFace, detectHfCli } from './hf.mjs';

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positionals.push(a);
    }
  }
  return { command: positionals[0] || 'help', rest: positionals.slice(1), flags };
}

function out(data, flags) {
  if (flags.json) {
    process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
  } else if (typeof data === 'string') {
    process.stdout.write(`${data}\n`);
  } else {
    process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
  }
}

function printHelp() {
  return `scrub-traces — Layered privacy triage, surgical redaction, and Hugging Face sharing for AI agent traces (MIT)

Commands:
  doctor                                   Check Node, SQLite, TruffleHog, HF CLI, and API keys
  ingest   --input <path> --workspace <d>  Ingest & run Layer 0 deterministic strip + taint routing
           [--adapter auto|cloud-agents|pi|claude-code|codex] [--project <name>] [--repo <r>] [--limit <n>]
           [--profile <profile.json>] [--policy <policy.json>]
  scan     --workspace <d>                 Run Layer 1 100%-byte deterministic + TruffleHog scan
           [--profile <profile.json>] [--no-trufflehog]
  triage   --workspace <d>                 Run Layer 2 semantic triage (raven-1, jev, raven-1+jev, openai-compat)
           [--backend raven-1|jev|raven-1+jev|openai-compat] [--tiers A,B,C] [--public-repo <owner/repo>]
           [--concurrency <n>] [--limit <n>] [--force] [--vision] [--triage-hits-with-jev]
  surgical-review --workspace <d>          Run surgical ZDR LLM review ONLY on flagged / Tier C traces
           [--model <id>] [--public-repo <owner/repo>] [--concurrency <n>] [--limit <n>] [--force]
  findings --workspace <d> [--open-only]   List findings grouped by evidenceHash
  resolve  --workspace <d>                 Record a decision across every occurrence of an evidenceHash or rule
           (--hash <h> | --rule <prefix> | --auto-redact-secrets) --decision redact|drop_block|drop_session|allow [--reason "..."]
  review-ui --workspace <d>                Write self-contained HTML batch-review dashboard
  stage    --workspace <d>                 Apply redactions and build staged/ HF Agent Traces dataset
           [--repo <owner/dataset>] [--drop-smoke] [--omit-external-images] [--sft]
  verify   --workspace <d>                 Run Layer 4 post-redaction verification gate on staged/
           [--profile <profile.json>] [--allow-unreviewed-images] [--no-trufflehog]
  publish  --workspace <d> --repo <id>     Dry-run HF upload plan (add --go to actually upload)

Global flags:
  --json                                   Machine-readable JSON output`;
}

export async function runCli(argv) {
  const { command, flags } = parseArgs(argv);

  if (command === 'help' || command === '--help' || command === '-h') {
    out(printHelp(), flags);
    return 0;
  }

  if (command === 'doctor') {
    const info = {
      nodeVersion: process.version,
      sqliteBuiltin: true,
      trufflehog: isTrufflehogAvailable(),
      hfCli: detectHfCli(),
      env: {
        OPENROUTER_API_KEY: Boolean(process.env.OPENROUTER_API_KEY),
        TYPESAFE_API_KEY: Boolean(process.env.TYPESAFE_API_KEY || process.env.JEV_API_KEY),
        JEV_ENDPOINT: process.env.JEV_ENDPOINT ?? null,
        OPENAI_COMPAT_BASE_URL: process.env.OPENAI_COMPAT_BASE_URL ?? null,
        HF_TOKEN: Boolean(process.env.HF_TOKEN),
      },
    };
    out(info, flags);
    return 0;
  }

  const workspaceDir = flags.workspace ? path.resolve(flags.workspace) : null;
  if (!workspaceDir) {
    throw new Error(`--workspace <dir> is required for "${command}".`);
  }

  const { policy, policyHash } = loadPolicy(flags.policy);
  const { profile, profileHash } = loadProfile(flags.profile);
  const state = loadState(workspaceDir);

  if (command === 'ingest') {
    if (!flags.input) throw new Error('--input <path> is required for ingest.');
    const { adapter, traces } = ingestTraces({
      adapter: flags.adapter || 'auto',
      inputPath: path.resolve(flags.input),
      filters: {
        project: flags.project,
        repo: flags.repo,
        limit: flags.limit ? Number(flags.limit) : undefined,
      },
    });

    state.policyHash = policyHash;
    state.profileHash = profileHash;

    const summary = {
      adapter,
      ingested: 0,
      tiers: { A: 0, B: 0, C: 0 },
      smokeCandidates: 0,
      withMedia: 0,
      totalStripChanges: 0,
    };

    for (const t of traces) {
      const rawJsonl = serializeJsonl(t.events);
      const rawHash = sha256(rawJsonl);
      fs.writeFileSync(path.join(workspaceDir, 'raw', `${t.id}.jsonl`), rawJsonl, { mode: 0o600 });

      const { events: prepared, changes } = stripTrace(t.events, { profile, policy });
      const preparedJsonl = serializeJsonl(prepared);
      const preparedHash = sha256(preparedJsonl);
      fs.writeFileSync(path.join(workspaceDir, 'prepared', `${t.id}.jsonl`), preparedJsonl, { mode: 0o600 });

      const routing = routeTrace(prepared, t.metadata, policy);
      summary.ingested++;
      summary.tiers[routing.tier] = (summary.tiers[routing.tier] ?? 0) + 1;
      if (routing.smokeCandidate) summary.smokeCandidates++;
      if (routing.hasMediaTools) summary.withMedia++;
      summary.totalStripChanges += changes.length;

      const prev = state.traces[t.id];
      state.traces[t.id] = {
        id: t.id,
        harness: t.harness,
        sourcePath: t.sourcePath,
        metadata: t.metadata,
        rawHash,
        preparedHash,
        stripChangesCount: changes.length,
        routing,
        findings: prev?.preparedHash === preparedHash ? prev.findings : [],
        triage: prev?.preparedHash === preparedHash ? prev.triage : null,
      };
    }

    saveState(workspaceDir, state);
    out(summary, flags);
    return 0;
  }

  if (command === 'scan') {
    const preparedFilesById = {};
    let detFindingsCount = 0;
    let uniqueImagesAdded = 0;

    for (const [traceId, rec] of Object.entries(state.traces)) {
      const file = path.join(workspaceDir, 'prepared', `${traceId}.jsonl`);
      if (!fs.existsSync(file)) continue;
      const events = parseJsonl(fs.readFileSync(file, 'utf8'));
      preparedFilesById[traceId] = file;

      const { findings, imageRefs } = scanEventsDeterministic(traceId, events, { profile });
      detFindingsCount += findings.length;
      rec.findings = mergeFindings(rec.findings, findings, state.decisions);

      for (const ref of imageRefs) {
        if (!state.images[ref.imageHash]) {
          state.images[ref.imageHash] = {
            imageHash: ref.imageHash,
            kind: ref.kind,
            mimeType: ref.mimeType,
            fileId: ref.fileId,
            decision: 'unreviewed',
            reason: null,
            traces: [],
          };
          uniqueImagesAdded++;
        }
        if (!state.images[ref.imageHash].traces.includes(traceId)) {
          state.images[ref.imageHash].traces.push(traceId);
        }
      }
    }

    let trufflehogResult = { available: false, findings: [], rawHitCount: 0, skippedSessionIdHits: 0 };
    if (!flags['no-trufflehog']) {
      const knownSessionIds = new Set();
      for (const [traceId, rec] of Object.entries(state.traces)) {
        knownSessionIds.add(traceId);
        if (rec.metadata?.parentId) knownSessionIds.add(rec.metadata.parentId);
        if (rec.metadata?.rootId) knownSessionIds.add(rec.metadata.rootId);
      }
      const loadPrepared = (id) => {
        const f = preparedFilesById[id];
        return f && fs.existsSync(f) ? parseJsonl(fs.readFileSync(f, 'utf8')) : null;
      };
      trufflehogResult = runTrufflehogScan(preparedFilesById, loadPrepared, {
        allowValues: profile.allowValues,
        knownSessionIds: [...knownSessionIds],
      });
      const byTrace = new Map();
      for (const f of trufflehogResult.findings) {
        if (!byTrace.has(f.traceId)) byTrace.set(f.traceId, []);
        byTrace.get(f.traceId).push(f);
      }
      for (const [traceId, list] of byTrace) {
        state.traces[traceId].findings = mergeFindings(state.traces[traceId].findings, list, state.decisions);
      }
    }

    saveState(workspaceDir, state);
    const groups = groupFindings(state);
    out(
      {
        tracesScanned: Object.keys(preparedFilesById).length,
        deterministicFindings: detFindingsCount,
        trufflehogAvailable: trufflehogResult.available,
        trufflehogRawHits: trufflehogResult.rawHitCount,
        trufflehogSkippedSessionIds: trufflehogResult.skippedSessionIdHits ?? 0,
        trufflehogMappedFindings: trufflehogResult.findings.length,
        uniqueFindingGroups: groups.length,
        openFindingGroups: groups.filter((g) => g.status === 'open').length,
        uniqueImagesTotal: Object.keys(state.images).length,
        uniqueImagesAdded,
      },
      flags,
    );
    return 0;
  }

  if (command === 'triage') {
    const backend = flags.backend || 'raven-1';
    const wantedTiers = new Set(String(flags.tiers || 'A,B,C').split(',').map((s) => s.trim().toUpperCase()));
    const concurrency = Math.max(1, Number(flags.concurrency || 8));
    const force = Boolean(flags.force);
    const limit = flags.limit ? Number(flags.limit) : Infinity;

    const queue = [];
    let skippedCached = 0;
    for (const [traceId, rec] of Object.entries(state.traces)) {
      if (!wantedTiers.has(rec.routing?.tier ?? 'B')) continue;
      const file = path.join(workspaceDir, 'prepared', `${traceId}.jsonl`);
      if (!fs.existsSync(file)) continue;
      if (!force && rec.triage && rec.triage.backend === backend && rec.triage.preparedHash === rec.preparedHash) {
        skippedCached++;
        continue;
      }
      queue.push([traceId, rec, file]);
      if (queue.length >= limit) break;
    }

    let processed = 0;
    let errors = 0;
    let totalInputTokens = 0;
    let totalCostUsd = 0;
    let nextIdx = 0;

    const publicRepos = flags['public-repo']
      ? String(flags['public-repo']).split(',').map((s) => s.trim()).filter(Boolean)
      : policy?.taintRouting?.publicProjects ?? [];

    async function worker() {
      while (nextIdx < queue.length) {
        const myIdx = nextIdx++;
        const [traceId, rec, file] = queue[myIdx];
        const events = parseJsonl(fs.readFileSync(file, 'utf8'));
        try {
          const res = await runTriageForTrace(traceId, events, policy, {
            backend,
            options: { publicRepos },
          });
          // Replace prior findings from the same triage backend on force re-run
          const retained = (rec.findings ?? []).filter((f) => f.source !== backend);
          rec.triage = {
            backend: res.backend,
            preparedHash: rec.preparedHash,
            smokeScore: res.smokeScore,
            flagged: res.flagged,
            runs: res.runs,
            at: new Date().toISOString(),
          };
          rec.findings = mergeFindings(retained, res.findings, state.decisions);
          for (const run of res.runs ?? []) {
            totalInputTokens += run.usage?.input_tokens ?? 0;
            totalCostUsd += run.usage?.cost ?? 0;
          }
          processed++;
        } catch (err) {
          errors++;
          rec.triageError = { backend, message: String(err?.message ?? err), at: new Date().toISOString() };
          process.stderr.write(`[triage error] ${traceId}: ${err?.message ?? err}\n`);
        }
        if ((processed + errors) % 25 === 0) {
          saveState(workspaceDir, state);
          process.stderr.write(`[triage] ${processed + errors}/${queue.length} done (${errors} errors, ${(totalInputTokens / 1e6).toFixed(2)}M tokens)\n`);
        }
      }
    }

    await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, queue.length)) }, () => worker()));

    const clearedIds = [];
    let flaggedTraces = 0;
    for (const [traceId, rec] of Object.entries(state.traces)) {
      if (!rec.triage) continue;
      const hasOpen = (rec.findings ?? []).some((f) => effectiveDecision(f, state.decisions) === 'open');
      if (rec.triage.flagged || hasOpen) flaggedTraces++;
      else clearedIds.push(traceId);
    }

    state.auditSample = selectAuditSample(clearedIds, policy.posture?.auditSampleRate ?? 0.03);

    let jevHitSuggestions = null;
    if (flags['triage-hits-with-jev']) {
      const allOpen = Object.values(state.traces).flatMap((t) => t.findings ?? []);
      jevHitSuggestions = await triageScannerFindingsWithJev(allOpen, {});
      writeJson(path.join(workspaceDir, 'reports', 'jev-finding-suggestions.json'), jevHitSuggestions);
    }

    let imagesTriaged = 0;
    if (flags.vision) {
      for (const img of Object.values(state.images)) {
        if (img.decision !== 'unreviewed') continue;
        const v = await triageImageWithVision(img, policy);
        img.decision = v.decision;
        img.reason = v.reason;
        img.model = v.model;
        imagesTriaged++;
      }
    }

    saveState(workspaceDir, state);
    out(
      {
        backend,
        processed,
        skippedCached,
        errors,
        totalInputTokens,
        totalCostUsd: Number(totalCostUsd.toFixed(4)),
        flaggedTraces,
        autoCleared: clearedIds.length,
        auditSampleSize: state.auditSample.length,
        imagesTriaged,
        jevHitSuggestionsCount: jevHitSuggestions ? Object.keys(jevHitSuggestions).length : 0,
      },
      flags,
    );
    return errors > 0 ? 1 : 0;
  }

  if (command === 'surgical-review') {
    const model = flags.model || process.env.SURGICAL_MODEL || 'anthropic/claude-haiku-5.5';
    const concurrency = Math.max(1, Number(flags.concurrency || 6));
    const force = Boolean(flags.force);
    const limit = flags.limit ? Number(flags.limit) : Infinity;
    const publicRepos = flags['public-repo']
      ? String(flags['public-repo']).split(',').map((s) => s.trim()).filter(Boolean)
      : policy?.taintRouting?.publicProjects ?? [];

    const queue = [];
    let skippedCached = 0;
    for (const [traceId, rec] of Object.entries(state.traces)) {
      const needsReview = Boolean(rec.triage?.flagged) || rec.routing?.tier === 'C';
      if (!needsReview) continue;
      const file = path.join(workspaceDir, 'prepared', `${traceId}.jsonl`);
      if (!fs.existsSync(file)) continue;
      if (!force && rec.surgicalReview && rec.surgicalReview.preparedHash === rec.preparedHash) {
        skippedCached++;
        continue;
      }
      queue.push([traceId, rec, file]);
      if (queue.length >= limit) break;
    }

    let processed = 0;
    let errors = 0;
    let cleanCount = 0;
    let patchedCount = 0;
    let droppedCount = 0;
    let totalPatches = 0;
    let totalPromptTokens = 0;
    let totalCompletionTokens = 0;
    let totalCostUsd = 0;
    let nextIdx = 0;

    async function worker() {
      while (nextIdx < queue.length) {
        const myIdx = nextIdx++;
        const [traceId, rec, file] = queue[myIdx];
        const events = parseJsonl(fs.readFileSync(file, 'utf8'));
        try {
          const res = await surgicalReviewTrace(traceId, events, rec, policy, { model, publicRepos });
          rec.surgicalReview = {
            model: res.model,
            preparedHash: rec.preparedHash,
            verdict: res.verdict,
            reason: res.reason,
            patchCount: res.patchCount,
            usage: res.usage,
            at: new Date().toISOString(),
          };
          // Mark triage review findings on this trace as resolved by surgical review
          for (const f of rec.findings ?? []) {
            if (f.source === 'raven-1' || f.source === 'jev' || f.source === 'openai-compat') {
              f.status = 'allowed';
              f.decisionReason = `Surgical review (${res.verdict}): ${res.reason}`;
            }
          }
          // Merge any surgical patches and their decisions
          for (const [h, d] of Object.entries(res.decisions)) {
            state.decisions[h] = d;
          }
          const retained = (rec.findings ?? []).filter((f) => f.source !== 'surgical');
          rec.findings = mergeFindings(retained, res.findings, state.decisions);

          if (res.verdict === 'clean') cleanCount++;
          else if (res.verdict === 'patch') patchedCount++;
          else if (res.verdict === 'drop_session') droppedCount++;
          totalPatches += res.patchCount;
          totalPromptTokens += res.usage?.prompt_tokens ?? 0;
          totalCompletionTokens += res.usage?.completion_tokens ?? 0;
          totalCostUsd += res.usage?.cost ?? 0;
          processed++;
        } catch (err) {
          errors++;
          rec.surgicalReviewError = { message: String(err?.message ?? err), at: new Date().toISOString() };
          process.stderr.write(`[surgical-review error] ${traceId}: ${err?.message ?? err}\n`);
        }
        if ((processed + errors) % 15 === 0) {
          saveState(workspaceDir, state);
          process.stderr.write(`[surgical-review] ${processed + errors}/${queue.length} done (clean=${cleanCount} patch=${patchedCount} drop=${droppedCount} err=${errors} $${totalCostUsd.toFixed(3)})\n`);
        }
      }
    }

    await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, queue.length)) }, () => worker()));
    saveState(workspaceDir, state);
    out(
      {
        model,
        processed,
        skippedCached,
        errors,
        cleanCount,
        patchedCount,
        droppedCount,
        totalPatches,
        totalPromptTokens,
        totalCompletionTokens,
        totalCostUsd: Number(totalCostUsd.toFixed(4)),
      },
      flags,
    );
    return errors > 0 ? 1 : 0;
  }

  if (command === 'findings') {
    let groups = groupFindings(state);
    if (flags['open-only']) groups = groups.filter((g) => g.status === 'open');
    const limit = flags.limit ? Number(flags.limit) : 100;
    out({ totalGroups: groups.length, shown: Math.min(groups.length, limit), groups: groups.slice(0, limit) }, flags);
    return 0;
  }

  if (command === 'resolve') {
    const decision = flags.decision;
    const reason = flags.reason || 'Resolved via CLI';

    if (flags['auto-redact-secrets']) {
      let resolvedGroups = 0;
      for (const g of groupFindings(state)) {
        if (g.status !== 'open') continue;
        if (
          g.rule.startsWith('secret.') ||
          g.rule.startsWith('trufflehog.') ||
          g.rule.startsWith('residual.') ||
          g.rule === 'encoded.secret_or_literal'
        ) {
          state.decisions[g.evidenceHash] = {
            decision: g.suggestedAction === 'drop_block' ? 'drop_block' : 'redact_span',
            reason: `Auto-anonymised deterministic/TruffleHog finding (${g.rule})`,
            at: new Date().toISOString(),
          };
          resolvedGroups++;
        }
      }
      saveState(workspaceDir, state);
      out({ autoRedactedGroups: resolvedGroups }, flags);
      return 0;
    }

    if (!['redact', 'redact_span', 'drop_block', 'drop_session', 'allow'].includes(decision)) {
      throw new Error('--decision must be one of: redact, drop_block, drop_session, allow.');
    }
    const normalized = decision === 'redact' ? 'redact_span' : decision;
    let updated = 0;

    if (flags.hash) {
      state.decisions[flags.hash] = { decision: normalized, reason, at: new Date().toISOString() };
      updated = 1;
    } else if (flags.rule) {
      for (const g of groupFindings(state)) {
        if (g.rule === flags.rule || g.rule.startsWith(flags.rule)) {
          state.decisions[g.evidenceHash] = { decision: normalized, reason, at: new Date().toISOString() };
          updated++;
        }
      }
    } else {
      throw new Error('Specify --hash <evidenceHash>, --rule <rulePrefix>, or --auto-redact-secrets.');
    }

    saveState(workspaceDir, state);
    out({ updatedGroups: updated, decision: normalized }, flags);
    return 0;
  }

  if (command === 'review-ui') {
    const htmlPath = writeReviewHtml(workspaceDir, state);
    out({ reviewHtml: htmlPath }, flags);
    return 0;
  }

  if (command === 'stage') {
    const res = stageDataset(workspaceDir, state, {
      policy,
      repoId: flags.repo || '',
      includeSft: Boolean(flags.sft),
      dropSmoke: Boolean(flags['drop-smoke']),
      omitExternalImages: Boolean(flags['omit-external-images']),
    });
    out(
      {
        stagedRoot: res.stagedRoot,
        includedSessions: res.manifest.sessions.length,
        droppedSessions: res.manifest.dropped.length,
        totalBytes: res.manifest.sessions.reduce((s, x) => s + x.bytes, 0),
      },
      flags,
    );
    return 0;
  }

  if (command === 'verify') {
    const stagedRoot = path.join(workspaceDir, 'staged');
    const manifestPath = path.join(stagedRoot, 'manifest.json');
    if (!fs.existsSync(manifestPath)) {
      throw new Error('No staged manifest found. Run `scrub-traces stage` first.');
    }
    const manifestRaw = fs.readFileSync(manifestPath, 'utf8');
    const manifest = JSON.parse(manifestRaw);
    const stagedFilesById = {};
    for (const s of manifest.sessions) {
      stagedFilesById[s.id] = path.join(stagedRoot, s.file);
    }

    const report = verifyStagedTraces({
      stagedFilesById,
      state,
      profile,
      policy,
      allowUnreviewedImages: Boolean(flags['allow-unreviewed-images']),
      runTrufflehog: !flags['no-trufflehog'],
    });
    const receipt = {
      ...report,
      verifiedAt: new Date().toISOString(),
      manifestHash: sha256(manifestRaw),
    };
    writeJson(path.join(stagedRoot, 'verify-receipt.json'), receipt);
    out(receipt, flags);
    return report.ok ? 0 : 1;
  }

  if (command === 'publish') {
    const res = publishToHuggingFace(workspaceDir, {
      repoId: flags.repo,
      go: Boolean(flags.go),
      commitMessage: flags.message,
    });
    out(res, flags);
    return 0;
  }

  throw new Error(`Unknown command "${command}". Run \`scrub-traces help\`.`);
}
