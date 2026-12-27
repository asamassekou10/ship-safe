import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { createProvider } from '../providers/llm-provider.js';

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

/** Run every request path a provider has and return the headers each one sent. */
async function sentHeaders(provider) {
  const sent = [];
  globalThis.fetch = async (_url, init) => {
    sent.push(new Headers(init.headers));
    return new Response(init.body.includes('"stream":true') ? 'data: [DONE]\n\n' : '{"choices":[]}');
  };
  await provider.complete('system', 'user');
  await provider.completeWithTools('system', 'user', 'report', { type: 'object' });
  for await (const _token of provider.stream('system', 'user')) { /* drain */ }
  assert.equal(sent.length, 3);
  return sent;
}

describe('X-Pplx-Integration header', () => {
  it('is sent on every kind of request to Perplexity', async () => {
    for (const headers of await sentHeaders(createProvider('perplexity', 'test-key'))) {
      assert.equal(headers.get('x-pplx-integration'), 'ship-safe');
      assert.equal(headers.get('authorization'), 'Bearer test-key');
      assert.equal(headers.get('content-type'), 'application/json');
    }
  });

  it('is not sent to other providers or to lookalike hosts', async () => {
    const others = [
      createProvider('groq', 'test-key'),
      createProvider('deepseek', 'test-key'),
      createProvider('perplexity', 'test-key', { baseUrl: 'https://api.perplexity.ai.example.com/chat/completions' }),
      createProvider('perplexity', 'test-key', { baseUrl: 'https://example.com/api.perplexity.ai' }),
    ];
    for (const provider of others) {
      for (const headers of await sentHeaders(provider)) {
        assert.equal(headers.has('x-pplx-integration'), false, provider.baseUrl);
        assert.equal(headers.get('authorization'), 'Bearer test-key');
      }
    }
  });
});
