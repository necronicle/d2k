/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

"use strict";
// Поле 04.12.2026: коробка в снимке — только сводка, привязки приходят
// страницей из каталога. Здесь проверяется настоящий путь целиком:
// браузер → C-панель → catalog.json, с лимитом 25 и подгрузкой «ещё».
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'd2k-paged-browser-'));
const chromeArgs = ['--headless', '--no-first-run', '--hide-scrollbars',
  '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank'];
if (process.env.D2K_CHROME_NO_SANDBOX === '1') chromeArgs.unshift('--no-sandbox');
const chrome = spawn(process.env.CHROME_BIN || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  chromeArgs, { stdio: ['ignore', 'ignore', 'pipe'] });
let chromeError = '';
chrome.on('error', (e) => { chromeError += e.message; });
chrome.stderr.on('data', (d) => { chromeError = (chromeError + d.toString()).slice(-4000); });

const now = Date.now(), iso = (s) => new Date(now - s * 1000).toISOString();
const bindings = [];
for (let i = 0; i < 30; i++) {
  bindings.push({
    kind: 'name', target: 'page-' + String(i).padStart(2, '0') + '.example',
    plan_id: 'plan-page', level: 3, confirmed: iso(100 + i), successes: i % 4,
    enabled: true, transport: 6, family: i % 5 === 0 ? 6 : 4, shape: 1
  });
}
const catalog = {
  schema: 1, updated: iso(0), boxes: [
    { id: 'box-page', created: iso(3600), updated: iso(60),
      fingerprint: { method: 2, signals: [{ kind: 'rst', ttl: 127, ttl_delta: -4, tos: 136, ipid: 1, volume: 0, seen: 3 }] },
      plans: [{ id: 'plan-page', proto: 'tls', text: 'd2k-plan 1 1\nproto tcp tls\nsplit payload_start +1\n',
        added: iso(3000), successes: 4, enabled: true }],
      bindings: bindings },
    { id: 'box-empty-page', created: iso(3600), updated: iso(60),
      fingerprint: { method: 2, signals: [] }, plans: [], bindings: [] }
  ],
  domain_groups: []
};
const knowledge = {
  schema: 2, linked: true, searches: [], groups: [], probes_used: 0,
  /* Снимок «перерос предел»: экран обязан показать итоги и причину. */
  snapshot_too_large: true, snapshot_bytes: 1093015, snapshot_limit: 1048576,
  newchain_count: 1,
  boxes: [
    { id: 'box-page', name: 'подделанный сброс', created: iso(3600), updated: iso(60),
      binding_count: 30, plan_count: 1, v6: true, recheck: 0, disabled: 0, protocols: [1],
      signals: [{ kind: 'rst', human: 'подделанный сброс', seen: 3 }] },
    { id: 'box-empty-page', name: 'box-empty-page', created: iso(3600), updated: iso(60),
      binding_count: 0, plan_count: 0, v6: false, recheck: 0, disabled: 0, protocols: [],
      signals: [] }
  ]
};

let ws;
async function main() {
  let port;
  for (let i = 0; i < 100; i++) {
    try { port = fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0]; break; }
    catch (e) { await new Promise((r) => setTimeout(r, 100)); }
  }
  if (!port) throw Error('Headless browser unavailable: ' + chromeError);
  const tab = await (await fetch('http://127.0.0.1:' + port + '/json/new?about:blank', { method: 'PUT' })).json();
  ws = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
  let id = 0;
  const pending = new Map(), exceptions = [];
  ws.onmessage = (e) => {
    const x = JSON.parse(e.data);
    if (x.id) { const p = pending.get(x.id); pending.delete(x.id); x.error ? p.reject(x.error) : p.resolve(x.result); }
    else if (x.method === 'Runtime.exceptionThrown') exceptions.push(x.params.exceptionDetails);
  };
  const call = (method, params = {}) => new Promise((resolve, reject) => {
    pending.set(++id, { resolve, reject }); ws.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async (expression) => {
    const r = await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw Error(JSON.stringify(r.exceptionDetails));
    return r.result.value;
  };
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const until = async (expr, msg) => {
    for (let i = 0; i < 200; i++) { if (await evaluate(expr)) return; await wait(50); }
    throw Error(msg);
  };
  await call('Page.enable');
  await call('Runtime.enable');
  const newchain = { schema: 2, count: 1, bindings: [{ name: 'chain.example', source: 'client',
    knowledge: 1, box: 1, family: 4, protocol: 'TLS1.3', last_success_ms: Date.now() }] };
  const panel = await require('./browser-c-fixture.cjs')({ knowledge }, { catalog, newchain });
  try {
    await call('Page.navigate', { url: panel.url });
    await until('document.querySelectorAll(".crate").length===2', 'both summary boxes must render');
    assert.equal(await evaluate('document.querySelector(".crate-label").textContent.includes("30")'), true,
      'summary box must show its binding count without reading the catalog');
    assert.equal(await evaluate('document.body.textContent.includes("Нет свежего снимка")'), false,
      'a summary snapshot is not a missing snapshot');
    assert.equal(await evaluate('document.querySelector(".box-summary-note")!==null'), true,
      'an oversized snapshot must explain itself instead of showing emptiness');
    assert.match(await evaluate('document.querySelector(".box-summary-note").textContent'), /Список коробок неполон/);
    await until('document.querySelector(".newchain-bindings")!==null', 'new chain list must load separately');
    assert.equal(await evaluate('document.querySelector(".newchain-bindings").textContent.includes("chain.example")'), true);

    await evaluate('document.querySelector(".crate-lid").click()');
    await until('document.querySelectorAll(".bindings tbody tr").length===25',
      'first page must render exactly 25 rows');
    assert.equal(await evaluate('document.querySelector(".box-more")!==null'), true,
      'a box with 30 bindings must offer to load more');
    assert.equal(await evaluate('document.querySelector(".bindings").textContent.includes("page-24.example")'), true);

    await evaluate('document.querySelector(".box-more").click()');
    await until('document.querySelectorAll(".bindings tbody tr").length===30',
      'continuation must append the remaining five rows');
    assert.equal(await evaluate('document.querySelector(".box-more")===null'), true,
      'no leftover "load more" when the page is the last one');
    assert.equal(await evaluate('document.querySelector(".bindings").textContent.includes("page-29.example")'), true);
    assert.deepEqual(exceptions, []);
    console.log('Paged catalog: summary snapshot, first page, continuation PASS');
  } finally {
    await panel.close();
  }
}
main().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => {
  try { ws && ws.close(); } catch (e) {}
  chrome.kill('SIGTERM');
  try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch (e) {}
});
