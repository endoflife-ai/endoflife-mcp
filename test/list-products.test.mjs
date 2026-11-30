// Offline test for list_products when /v1/products is refused (2026-10-28 readout:
// 16 calls in 30 days answered "Could not fetch product list"). The product list
// is public, so a refused API call falls back to the site's scanner-db.json.
// Run: npm test (in mcp-server/)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index.js';

const fetched = [];
globalThis.fetch = async (u) => {
  const url = String(u && u.url ? u.url : u);
  fetched.push(url);
  if (url.endsWith('/scanner-db.json')) {
    return new Response(JSON.stringify({ products: { nodejs: {}, postgresql: {}, python: {} } }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }
  throw new Error(`unexpected network call: ${url}`);
};

const env = {
  API: {
    async fetch() {
      return new Response(JSON.stringify({ error: 'Rate limit exceeded. Anonymous access allows 50 requests per day.' }), { status: 429, headers: { 'Content-Type': 'application/json' } });
    },
  },
};

async function call(name, args) {
  const req = new Request('https://mcp.endoflife.ai/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.9' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  const res = await worker.fetch(req, env);
  return (await res.json()).result;
}

test('list_products: API refuses (429), the list comes from the site and the query still filters', async () => {
  const out = await call('list_products', { query: 'post' });
  assert.equal(out.isError, undefined, out.content && out.content[0].text);
  assert.deepEqual(out.structuredContent.products, ['postgresql']);
  assert.ok(fetched.some((u) => u.endsWith('/scanner-db.json')), 'site feed was read');
});
