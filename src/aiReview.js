/**
 * Structured Stage 3 AI Triage Engine (OpenAI gpt-6-luna default).
 *
 * Design notes:
 * - Clubs all scoped high/critical risk slices into ONE single structured JSON call
 *   to eliminate repeated system-prompt token overhead and keep latency ~2-4s.
 * - Uses strict JSON schema output so the UI renders actionable per-finding
 *   verdict cards (real_risk / false_positive / needs_review + drop-in fix).
 * - NOTE on Batch API: OpenAI Batch API offers 50% off but runs asynchronously
 *   (up to 24h). At gpt-6-luna rates ($0.10/$0.50 per 1M tokens), a single
 *   clubbed sweep costs ~$0.0008, so real-time beats 24h wait for instant checkout.
 */

export const DEFAULT_OPENAI_MODEL = process.env.OPENAI_MODEL || 'gpt-6-luna';

const SYSTEM_PROMPT = [
  'You are a senior application security engineer performing a pre-launch code audit.',
  'Analyze the flagged code slices provided by a deterministic static scanner.',
  'For each flagged issue:',
  '- Decide whether it is a real_risk, false_positive, or needs_review.',
  '- Give a crisp 1-sentence plain-English impact explanation (no fluff, no em dashes).',
  '- Provide the minimal drop-in replacement fixCode when actionable (or empty string if none).',
  'Be strict, concise, and practical. Return valid JSON matching the requested schema.',
].join('\n');

const REVIEW_SCHEMA = {
  name: 'shipsweep_ai_review',
  strict: true,
  schema: {
    type: 'object',
    additionalProperties: false,
    required: ['summary', 'findings'],
    properties: {
      summary: { type: 'string' },
      findings: {
        type: 'array',
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['file', 'line', 'verdict', 'severity', 'impact', 'fixCode', 'explanation'],
          properties: {
            file: { type: 'string' },
            line: { type: 'integer' },
            verdict: { type: 'string', enum: ['real_risk', 'false_positive', 'needs_review'] },
            severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
            impact: { type: 'string' },
            fixCode: { type: 'string' },
            explanation: { type: 'string' },
          },
        },
      },
    },
  },
};

export function isServerAiEnabled() {
  return Boolean(process.env.OPENAI_API_KEY);
}

export async function runStructuredAiReview({ promptPack, apiKey, model = DEFAULT_OPENAI_MODEL, maxOutputTokens = 6000 }) {
  const key = (apiKey || process.env.OPENAI_API_KEY || '').trim();
  if (!key) {
    throw new Error('Detailed AI Review is temporarily unavailable. Please try again later.');
  }

  const isReasoningModel = /^(?:o1|o3|o4|gpt-5|gpt-6)/i.test(model);
  const body = {
    model,
    max_completion_tokens: maxOutputTokens,
    ...(isReasoningModel ? { reasoning_effort: process.env.OPENAI_REASONING_EFFORT || 'low' } : {}),
    response_format: {
      type: 'json_schema',
      json_schema: REVIEW_SCHEMA,
    },
    messages: [
      { role: 'system', content: SYSTEM_PROMPT },
      { role: 'user', content: promptPack },
    ],
  };

  if (process.env.OPENAI_SERVICE_TIER) {
    body.service_tier = process.env.OPENAI_SERVICE_TIER;
  }

  const res = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${key}`,
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(45_000),
  });

  const data = await res.json();
  if (!res.ok) {
    console.error(`[ShipSweep AI] Upstream error HTTP ${res.status}:`, data?.error?.message || 'unknown');
    if (res.status === 401 || res.status === 403) {
      throw new Error('AI API key was rejected. Check your key and try again.');
    }
    if (res.status === 429) {
      throw new Error('AI engine rate limit reached. Please retry in a moment.');
    }
    throw new Error(`AI stage request failed (HTTP ${res.status}). Please try again.`);
  }

  const rawContent = data.choices?.[0]?.message?.content || '';
  let structured = null;
  try {
    structured = JSON.parse(rawContent);
  } catch {
    structured = null;
  }

  return {
    structured,
    raw: rawContent,
    model,
    usage: data.usage || null,
  };
}
