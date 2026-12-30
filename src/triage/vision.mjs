import fs from 'node:fs';

/**
 * Deduplicated multimodal vision triage for unique images across all traces.
 * Each unique image (by SHA-256 or fileId) is reviewed ONCE, never nuking the whole chat.
 * Decisions: "keep" | "drop_block" | "review".
 */
export async function triageImageWithVision(imageRecord, policy, options = {}) {
  const baseUrl = (options.baseUrl ?? process.env.VISION_BASE_URL ?? 'https://openrouter.ai/api/v1').replace(/\/$/, '');
  const apiKey = options.apiKey ?? process.env.VISION_API_KEY ?? process.env.OPENROUTER_API_KEY ?? '';
  const model = options.model ?? process.env.VISION_MODEL ?? 'google/gemini-2.5-flash-lite';
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  let dataUri = imageRecord.dataUri ?? null;
  if (!dataUri && imageRecord.localPath && fs.existsSync(imageRecord.localPath)) {
    const mime = imageRecord.mimeType || 'image/png';
    const b64 = fs.readFileSync(imageRecord.localPath).toString('base64');
    dataUri = `data:${mime};base64,${b64}`;
  }
  if (!dataUri && imageRecord.base64) {
    const mime = imageRecord.mimeType || 'image/png';
    dataUri = `data:${mime};base64,${imageRecord.base64}`;
  }

  if (!dataUri) {
    return {
      decision: 'review',
      reason: 'External image reference not downloaded locally; fetch bytes or drop_block before publish.',
      model: 'none',
    };
  }

  const rubric = policy?.visionRubric ?? {};
  const prompt = [
    'Classify this image from an AI agent trace for public Hugging Face sharing.',
    'Content that is merely off-topic (e.g. planning a trip to Australia, restaurant/map/UI screenshot without personal PII) is NOT sensitive.',
    `KEEP: ${rubric.keep ?? 'Code, terminal, public web pages, diagrams, non-sensitive off-topic images.'}`,
    `DROP_BLOCK: ${rubric.drop_block ?? 'Personal emails, private messages, phone numbers, addresses, booking confirmations, payment cards, cookies, passwords, private photos of living people.'}`,
    `REVIEW: ${rubric.review ?? 'Uncertain cases.'}`,
    'Return ONLY JSON: {"decision":"keep"|"drop_block"|"review","reason":"short plain-English category, never transcribe private values"}.',
  ].join('\n');

  const res = await fetchFn(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
    },
    body: JSON.stringify({
      model,
      temperature: 0,
      response_format: { type: 'json_object' },
      messages: [
        {
          role: 'user',
          content: [
            { type: 'text', text: prompt },
            { type: 'image_url', image_url: { url: dataUri } },
          ],
        },
      ],
    }),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`Vision triage HTTP ${res.status}: ${errText.slice(0, 400)}`);
  }

  const data = await res.json();
  const parsed = JSON.parse(data?.choices?.[0]?.message?.content ?? '{}');
  const decision = ['keep', 'drop_block', 'review'].includes(parsed.decision) ? parsed.decision : 'review';
  return {
    decision,
    reason: parsed.reason || 'Classified by vision triage.',
    model,
  };
}
