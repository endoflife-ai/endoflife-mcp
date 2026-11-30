// Offline test for versions the API refuses on purpose (2026-11-27 readout:
// "mssqlserver 2016" and "sql server 2016" from real callers got "No data ...
// Did you mean <other products>"). The API answers 404 with a reason and the
// candidate release lines; the tool must pass them through, and HEAD on the
// root must answer 200 (marketplace link checkers probe with HEAD).
// Run: npm test (in mcp-server/)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index.js';

const split = {
  error: 'Version "2016" not found for "mssqlserver"',
  reason: 'Version line is split into several cycles',
  candidates: ['13.0', '13.0-sp1', '13.0-sp2', '13.0-sp3', '13.0-sp3-acp'],
  newest: '13.0-sp3-acp',
};

const env = {
  API: {
    async fetch(u) {
      const url = String(u && u.url ? u.url : u);
      if (url.includes('/2016')) return new Response(JSON.stringify(split), { status: 404, headers: { 'Content-Type': 'application/json' } });
      if (url.includes('/v1/products')) return new Response(JSON.stringify({ products: ['mssqlserver', 'python'] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      return new Response(JSON.stringify({ error: 'Product not found' }), { status: 404, headers: { 'Content-Type': 'application/json' } });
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
  const j = await res.json();
  return j.result.content[0].text;
}

test('check_eol passes the split-line candidates through', async () => {
  const text = await call('check_eol', { product: 'mssqlserver', version: '2016' });
  assert.match(text, /split into several cycles/);
  assert.match(text, /13\.0-sp3/);
  assert.match(text, /SQL Server 2016/);
  assert.doesNotMatch(text, /Did you mean/);
});

test('get_risk_score passes the split-line candidates through', async () => {
  const text = await call('get_risk_score', { product: 'sql server', version: '2016' });
  assert.match(text, /13\.0-sp1/);
});

test('an unknown product still gets the not-found answer', async () => {
  const text = await call('check_eol', { product: 'nosuchthing', version: '1' });
  assert.match(text, /No data for nosuchthing 1/);
});

test('HEAD on the root answers 200 with no body', async () => {
  const res = await worker.fetch(new Request('https://mcp.endoflife.ai/', { method: 'HEAD' }), env);
  assert.equal(res.status, 200);
  assert.equal((await res.text()).length, 0);
});
