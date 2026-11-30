// Offline tests for check_sbom and scan_stack (audit 2026-10-10, P2 and P3).
// No network: the API is reached only through a mocked service binding
// (env.API.fetch) and global fetch throws if anything else is called.
// Run: npm test (in mcp-server/), or node --test mcp-server/test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index.js';

globalThis.fetch = async (u) => { throw new Error(`unexpected network call: ${u}`); };

const COMPONENTS = [
  ['python', '3.12.4'], ['python', '3.8.18'], ['php', '7.4.33'], ['mysql', '8.0.36'], ['tomcat', '9.0.85'],
  ['spring-boot', '2.7.18'], ['ubuntu', '20.04'], ['postgresql', '9.6.24'], ['nodejs', '18.19.0'], ['openssl', '3.0.13'],
];
const SBOM = {
  bomFormat: 'CycloneDX', specVersion: '1.5',
  components: COMPONENTS.map(([name, version]) => ({ type: 'library', name, version })),
};
const family = (v) => v.split('.').slice(0, 2).join('.');

function mockApi(handler) {
  const calls = [];
  return {
    calls,
    env: {
      API: {
        async fetch(req) {
          const url = new URL(req.url);
          const body = req.method === 'POST' ? JSON.parse(await req.text()) : null;
          calls.push({ path: url.pathname, method: req.method, headers: Object.fromEntries(req.headers), body });
          const [status, data] = handler(url.pathname, body, calls.length);
          return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
        },
      },
    },
  };
}

// What the API's /v1/sbom answers: every component resolved by name, scored up to cap.
function sbomAnswer(body, cap, tier) {
  const comps = body.sbom.components;
  const results = comps.slice(0, cap).map((c) => ({
    product: c.name, version: family(c.version), status: 'eol', score: 70, grade: 'D',
    component: `${c.name}@${c.version}`, matched_by: 'name',
  }));
  return {
    format: 'cyclonedx', spec_version: '1.5', components: comps.length, matched: comps.length,
    matched_by: { purl: 0, name: comps.length, model: 0 }, scored: results.length, scoring_cap: cap,
    summary: { past_eol: results.length, kev_exposed: 0 }, results, unmatched: [], unmatched_count: 0,
    note: 'api note', tier, kev_catalog: { version: 'x' }, docs: 'https://endoflife.ai/api#sbom',
  };
}

async function call(env, name, args, headers = {}) {
  const req = new Request('https://mcp.endoflife.ai/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.9', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  const res = await worker.fetch(req, env);
  const msg = await res.json();
  return msg.result;
}

test('10-component CycloneDX SBOM: one /v1/sbom request carrying all 10, versions intact, mapped back', async () => {
  const api = mockApi((path, body) => (path === '/v1/sbom' ? [200, sbomAnswer(body, 50, 'pro')] : [500, { error: 'unexpected ' + path }]));
  const out = await call(api.env, 'check_sbom', { sbom: JSON.stringify(SBOM) }, { 'X-API-Key': 'eol_test_key' });
  assert.equal(out.isError, undefined);
  assert.equal(api.calls.length, 1, 'exactly one API call');
  const c = api.calls[0];
  assert.equal(c.path, '/v1/sbom');
  assert.equal(c.method, 'POST');
  assert.equal(c.body.sbom.components.length, 10);
  assert.deepEqual(c.body.sbom.components.map((x) => x.version), COMPONENTS.map(([, v]) => v), 'versions sent verbatim, minor and patch kept');
  assert.equal(c.headers['x-api-key'], 'eol_test_key');
  assert.equal(c.headers['x-eol-client'], 'mcp');
  assert.equal(c.headers['x-eol-client-ip'], '203.0.113.9');
  const s = out.structuredContent;
  assert.equal(s.format, 'cyclonedx');
  assert.equal(s.components, 10);
  assert.equal(s.matched, 10);
  assert.equal(s.scored, 10);
  assert.equal(s.not_scored_count, 0);
  assert.equal(s.results.length, 10);
  assert.equal(s.limit_note, undefined);
  assert.equal(s.batch_error, null);
  assert.deepEqual(s.results.map((r) => r.version), ['3.12', '3.8', '7.4', '8.0', '9.0', '2.7', '20.04', '9.6', '18.19', '3.0']);
  assert.ok(s.results.some((r) => r.version === '3.8') && s.results.some((r) => r.version === '3.12'), 'python 3.8 and 3.12 not merged');
  assert.equal(s.product_url, 'https://endoflife.ai/scanner');
  assert.equal(s.source.url, 'https://endoflife.ai/scanner');
});

test('keyless call over the tier cap: capped results plus a note of how many were not checked', async () => {
  const api = mockApi((path, body) => [200, sbomAnswer(body, 5, 'anon')]);
  const out = await call(api.env, 'check_sbom', { sbom: SBOM });
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].headers['x-api-key'], undefined);
  const s = out.structuredContent;
  assert.equal(s.results.length, 5);
  assert.equal(s.scored, 5);
  assert.equal(s.scoring_cap, 5);
  assert.equal(s.not_scored_count, 5);
  assert.match(s.limit_note, /Scored 5 of 10 matched components/);
  assert.match(s.limit_note, /5 matched component\(s\) were not checked/);
  assert.match(s.limit_note, /X-API-Key/);
  assert.match(s.limit_note, /api\?utm_source=mcp#get-key/);
});

test('403 from the API: a note, not an empty silent result', async () => {
  const api = mockApi(() => [403, { error: 'Batch limit is 5 products for Free tier.' }]);
  const out = await call(api.env, 'check_sbom', { sbom: SBOM });
  assert.ok(!out.isError, 'not a bare error');
  const s = out.structuredContent;
  assert.equal(s.limit_reached, true);
  assert.equal(s.http_status, 403);
  assert.match(s.limit_note, /Nothing was checked/);
  assert.match(s.limit_note, /Batch limit is 5/);
  assert.match(s.limit_note, /get-key/);
  assert.ok(s.note.length > 0);
});

test('429 rate limit: a note with how to get more', async () => {
  const api = mockApi(() => [429, { error: 'Rate limit exceeded. Anonymous access allows 50 requests per day.' }]);
  const out = await call(api.env, 'check_sbom', { sbom: SBOM });
  assert.ok(!out.isError);
  assert.match(out.structuredContent.limit_note, /Rate limit exceeded/);
});

test('invalid SBOM JSON never reaches the API', async () => {
  const api = mockApi(() => [500, {}]);
  const out = await call(api.env, 'check_sbom', { sbom: '{not json' });
  assert.equal(out.isError, true);
  assert.equal(api.calls.length, 0);
});

test('scan_stack over the batch limit: first N scored, rest listed as not checked', async () => {
  const items = COMPONENTS.map(([product, version]) => ({ product, version }));
  const api = mockApi((path, body) => {
    if (body.products.length > 5) return [403, { error: 'Batch limit is 5 products for Free tier. Upgrade for larger batches (Starter: 25, Pro: 50).' }];
    return [200, { count: body.products.length, results: body.products.map((p) => ({ product: p.slug, version: family(p.version) })), tier: 'anon' }];
  });
  const out = await call(api.env, 'scan_stack', { items });
  assert.ok(!out.isError);
  assert.equal(api.calls.length, 2);
  assert.equal(api.calls[1].body.products.length, 5);
  assert.equal(api.calls[1].body.products[0].version, '3.12.4', 'version passed unchanged');
  const s = out.structuredContent;
  assert.equal(s.results.length, 5);
  assert.equal(s.requested, 10);
  assert.equal(s.not_checked_count, 5);
  assert.equal(s.not_checked[0].product, 'spring-boot');
  assert.match(s.limit_note, /Scored the first 5 of 10 items/);
});

test('scan_stack within the limit: one call, API answer unchanged', async () => {
  const api = mockApi((path, body) => [200, { count: body.products.length, results: [], tier: 'anon' }]);
  const out = await call(api.env, 'scan_stack', { items: [{ product: 'python', version: '3.12' }] });
  assert.equal(api.calls.length, 1);
  assert.equal(out.structuredContent.limit_note, undefined);
});
