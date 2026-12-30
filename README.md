# scrub-traces

Fast, layered privacy triage, surgical in-place redaction, and verified Hugging Face publishing for AI agent traces.

Supports **`cloud-agents`** (SQLite export & JSONL), **Pi** (`~/.pi/agent/sessions`), **Claude Code** (`~/.claude/projects`), and **Codex** (`~/.codex/sessions`). Zero runtime npm dependencies (Node.js 22.5+). MIT licensed.

## Why this exists

Existing trace-sharing tools tend to be either too conservative (dropping an entire session whenever it contains an image or a single matched string) or too expensive (sending every chunk of every trace through a frontier LLM).

`scrub-traces` uses a **5-layer funnel** built around a practical sharing posture:
- **Keep as many traces intact as possible** — anonymise secrets and personal identifiers in place with stable typed placeholders (`[REDACTED_API_KEY_a1b2c3]`), and drop individual sensitive blocks/images rather than whole chats.
- **Off-topic ≠ sensitive** — an image or chat about planning a trip to Australia is allowed; personal contact info, booking confirmations, emails, private keys, and living-person PII are flagged.
- **Zero blind spots** — trajectory triage models like `raven-1` drop low-ranked chunks during projection, so deterministic 100%-byte scanning (TruffleHog + built-in regex/JWT/cookie/base64 checks) and optional `Jev` chunk screening cover every byte.

## The 5-layer pipeline

| Layer | What runs | Cost | Purpose |
| --- | --- | --- | --- |
| **0 · Strip & Taint Route** | Deterministic scrubber + tool/target router | $0 | Strip encrypted reasoning, `<owner-instructions>`, `<secrets>`, `<added-connectors>`, skills lists, and personal profile literals. Route into Tier A (clean sandbox), Tier B (cross-trace reads / personal / browser), Tier C (connectors / secret tools / local Mac runner). |
| **1 · 100%-Byte Scan** | TruffleHog (`--no-verification`) + built-in scanner | $0 | Scan every byte for secrets, private keys, JWTs, cookies, auth headers, non-public emails, and long base64 payloads. Group findings by `evidenceHash` so recurring fixtures are resolved once. Register deduplicated images by SHA-256 / `fileId`. |
| **2 · Semantic Triage** | `raven-1`, `Jev` (or local `Kev`/`SemIf`), or any OpenAI-compat model | ~$2–$5 / 1.5k traces | `raven-1` scores whole multi-turn trajectories with ZDR and returns exact JSONPath evidence spans. `Jev` screens large raw tool dumps without projection drops and classifies TruffleHog hits. Selects a reproducible random audit sample (default 3%) of auto-cleared traces. |
| **3 · Surgical Redact + Vision** | Span redactor + SHA-256-deduped vision + HTML batch review UI | Targeted | Anonymise exact spans (`redact_span`), replace sensitive blocks/images (`[IMAGE_REMOVED: …]`), and keep the rest of the session intact. |
| **4 · Verify & Publish** | Post-redaction TruffleHog + deterministic gate → Hugging Face | $0 | Re-scan exact staged bytes for residual secrets, literals, encrypted reasoning, or unreviewed images before publishing native HF Agent Traces (Pi v3 JSONL + manifest + dataset card + optional SFT export). |

## Quickstart

Requires Node.js >= 22.5 (for built-in `node:sqlite` and `node:test`). Optional external CLIs: [`trufflehog`](https://github.com/trufflesecurity/trufflehog) and [`hf` / `huggingface_hub`](https://huggingface.co/docs/huggingface_hub/guides/cli).

```sh
# 1. Check your environment
node bin/scrub-traces.mjs doctor

# 2. Create a private personal profile OUTSIDE git (chmod 600)
cp examples/profile.example.json ~/.config/scrub-traces/profile.json

# 3. Ingest traces (auto-detects cloud-agents SQLite, Pi, Claude Code, Codex)
node bin/scrub-traces.mjs ingest \
  --input ./sessions-export.sqlite \
  --project cloud-agents \
  --profile ~/.config/scrub-traces/profile.json \
  --workspace /tmp/trace-work

# 4. Run 100%-byte deterministic + TruffleHog scan
node bin/scrub-traces.mjs scan \
  --workspace /tmp/trace-work \
  --profile ~/.config/scrub-traces/profile.json

# 5. Run cheap semantic triage (raven-1, jev, raven-1+jev, or openai-compat)
# Pass --public-repo for repos intended to be public so raven-1 doesn't flag them as private third-party code.
OPENROUTER_API_KEY=... node bin/scrub-traces.mjs triage \
  --workspace /tmp/trace-work \
  --backend raven-1 \
  --public-repo "yourname/your-repo" \
  --concurrency 10

# 6. Inspect grouped findings & open local batch-review dashboard
node bin/scrub-traces.mjs findings --workspace /tmp/trace-work --open-only
node bin/scrub-traces.mjs review-ui --workspace /tmp/trace-work

# 7. Resolve findings (anonymise secrets in place, or resolve specific hashes/rules)
node bin/scrub-traces.mjs resolve --workspace /tmp/trace-work --auto-redact-secrets
node bin/scrub-traces.mjs resolve --workspace /tmp/trace-work --hash <evidenceHash> --decision allow --reason "synthetic fixture"

# 8. Stage, verify exact final bytes, and dry-run Hugging Face upload
node bin/scrub-traces.mjs stage --workspace /tmp/trace-work --repo yourname/cloud-agents-traces --drop-smoke
node bin/scrub-traces.mjs verify --workspace /tmp/trace-work --profile ~/.config/scrub-traces/profile.json
node bin/scrub-traces.mjs publish --workspace /tmp/trace-work --repo yourname/cloud-agents-traces
# Add --go once satisfied with the dry-run plan
```

## Triage Backends

- **`raven-1`** (default): Calls OpenRouter Decisions API (`https://openrouter.ai/api/v1/decisions`, model `langchain/raven-1`) with Zero Data Retention (`provider.data_collection = "deny"`). Override endpoint with `RAVEN1_ENDPOINT` (e.g. LangSmith) and key with `OPENROUTER_API_KEY`.
- **`jev`**: Calls TypeSafe System One API (`https://api.typesafe.ai/v1/systemone`, `TYPESAFE_API_KEY`) or any self-hosted compatible open-source drop-in (`Kev`, `SemIf`, `djev`) via `JEV_ENDPOINT`. Screens large raw tool outputs in chunks without projection drops and optionally triages TruffleHog hits (`--triage-hits-with-jev`).
- **`raven-1+jev`**: Runs `raven-1` on whole trajectories AND `jev` chunk screening on large raw blocks.
- **`openai-compat`**: Pluggable structured-output triage against any OpenAI-compatible server (`OPENAI_COMPAT_BASE_URL`, `OPENAI_COMPAT_API_KEY`, `OSS_TRIAGE_MODEL` — e.g. local Ollama, vLLM, Gemini Flash-Lite, Qwen).
- **Vision (`--vision`)**: Deduplicates images by SHA-256 / `fileId` and classifies each unique image via `VISION_BASE_URL` / `VISION_MODEL` (`keep`, `drop_block`, or `review`).

## Security notes

- Keep your workspace directory and `profile.json` **outside** git repositories (`chmod 700` / `chmod 600`). Workspaces hold raw traces and finding evidence.
- Automated scanners and triage models reduce review effort dramatically but are never a mathematical guarantee against every leak. Always inspect grouped findings, verify on final staged bytes, and review the random audit sample before running `publish --go`.
- If a real live credential is detected in a trace, rotate it even after anonymising the trace.

## Development

```sh
npm test
```

## License

MIT — see [LICENSE](./LICENSE).
