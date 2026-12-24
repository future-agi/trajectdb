import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const htmlPath = path.resolve(__dirname, '..', 'index.html');
const html = fs.readFileSync(htmlPath, 'utf8');

function extractBlock(startMarker, endMarker) {
  const s = html.indexOf(startMarker);
  assert.notEqual(s, -1, `missing start marker: ${startMarker}`);
  const e = html.indexOf(endMarker, s);
  assert.notEqual(e, -1, `missing end marker: ${endMarker}`);
  return html.slice(s, e);
}

const runQueryBlock = extractBlock('  async function runQueryRaw(', '  // ── Profiles & Connection Heartbeat');
const refreshCatalogBlock = extractBlock('  async function refreshCatalog()', '  async function ensureColumns(');

function buildHarness(apiImpl) {
  const elements = new Map();
  const $ = (id) => {
    if (!elements.has(id)) elements.set(id, { innerHTML: '', textContent: '', value: '' });
    return elements.get(id);
  };
  const calls = [];
  const toasts = [];
  const state = {
    activeDb: 'analytics',
    databases: ['analytics', 'default'],
    tables: [],
    columnsByTable: {},
  };
  const esc = (s) =>
    String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  const sandbox = {
    state,
    $,
    esc,
    performance: { now: () => 0 },
    toast: (msg, kind) => toasts.push({ msg, kind }),
    renderTree: () => {},
    populateImportTables: () => {},
    apiFetch: async (reqPath, opts) => {
      calls.push({ reqPath, opts });
      return apiImpl(reqPath, opts);
    },
  };
  vm.runInNewContext(
    `${runQueryBlock}\n${refreshCatalogBlock}\nthis.api = { runQueryRaw, refreshCatalog };`,
    sandbox,
  );
  return { elements, calls, toasts, state, api: sandbox.api, $ };
}

// 1. Transient failure (503 / 429 / proxy 502) during catalog refresh must NOT switch activeDb to 'default'.
{
  let failDatabases = true;
  const h = buildHarness(async (reqPath, opts) => {
    const sql = JSON.parse(opts.body || '{}').sql || '';
    if (/system\.databases/i.test(sql)) {
      if (failDatabases) throw new Error('HTTP 503 Service Unavailable');
      return { columns: ['name'], rows: [['analytics'], ['default']] };
    }
    if (/system\.tables|SHOW TABLES/i.test(sql)) {
      if (failDatabases) throw new Error('HTTP 503 Service Unavailable');
      return {
        columns: ['name', 'database', 'engine', 'total_rows', 'total_bytes'],
        rows: [['events', 'analytics', 'MergeTree', 10, 1024]],
      };
    }
    if (/system\.columns/i.test(sql)) {
      return { columns: ['table', 'name', 'type'], rows: [] };
    }
    return { columns: ['ok'], rows: [[1]] };
  });

  await h.api.refreshCatalog();
  assert.equal(
    h.state.activeDb,
    'analytics',
    `transient failure must keep activeDb='analytics', got '${h.state.activeDb}'`,
  );
  assert.deepEqual(Array.from(h.state.databases), ['analytics', 'default']);
  assert.ok(
    h.$('db-select').innerHTML.includes('value="analytics" selected'),
    `dropdown must keep analytics selected: ${h.$('db-select').innerHTML}`,
  );

  // Server recovers; subsequent refresh and user query must still target 'analytics'.
  failDatabases = false;
  await h.api.refreshCatalog();
  assert.equal(h.state.activeDb, 'analytics');

  h.calls.length = 0;
  await h.api.runQueryRaw('DELETE FROM events WHERE id < 100');
  assert.equal(h.calls.length, 1);
  assert.equal(
    h.calls[0].reqPath,
    '/api/v1/query?database=analytics',
    `subsequent query must still target analytics, got ${h.calls[0].reqPath}`,
  );
}

// 2. First refresh failure right after connecting to profile database 'analytics' (when state.databases
//    only holds initial ['default']) must still preserve state.activeDb = 'analytics'.
{
  const h = buildHarness(async () => {
    throw new Error('HTTP 429 Too Many Requests');
  });
  h.state.databases = ['default'];
  h.state.activeDb = 'analytics';

  await h.api.refreshCatalog();
  assert.equal(h.state.activeDb, 'analytics');
  assert.ok(
    h.$('db-select').innerHTML.includes('value="analytics" selected'),
    `dropdown must retain analytics option during initial failure: ${h.$('db-select').innerHTML}`,
  );
}

// 3. Positive control: when system.databases SUCCEEDS and confirms 'analytics' no longer exists,
//    Studio switches to the first available database and notifies the user with a toast.
{
  const h = buildHarness(async (reqPath, opts) => {
    const sql = JSON.parse(opts.body || '{}').sql || '';
    if (/system\.databases/i.test(sql)) {
      return { columns: ['name'], rows: [['default'], ['staging']] };
    }
    if (/system\.tables/i.test(sql)) {
      return { columns: ['name', 'database', 'engine'], rows: [] };
    }
    if (/system\.columns/i.test(sql)) {
      return { columns: ['table', 'name', 'type'], rows: [] };
    }
    return { columns: [], rows: [] };
  });

  await h.api.refreshCatalog();
  assert.equal(h.state.activeDb, 'default');
  assert.deepEqual(Array.from(h.state.databases), ['default', 'staging']);
  assert.ok(
    h.toasts.some((t) => t.msg.includes('analytics') && t.msg.includes('default')),
    `expected user notification when active database disappears, got: ${JSON.stringify(h.toasts)}`,
  );
}

console.log('test_studio_catalog_refresh_active_db.mjs: PASS');
