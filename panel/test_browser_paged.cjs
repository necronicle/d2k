/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

"use strict";
// Поле 04.12.2026, ревью Астры. Тест идёт настоящим путём: браузер →
// C-панель → /api/status и /api/catalog/*, без подставленного
// snapshot_too_large. Переросший снимок — реальный файл > 1 МиБ (старый
// формат с полными привязками), лицо семейства — непустые groups с именами
// доказательств и исключений из catalog.json, новая цепочка — отдельный
// файл рядом со снимком. Отдельно проверяются отказ чтения каталога
// (EACCES) и повтор сорванного продолжения.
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
const group = { suffix: 'example.com', plan_id: 'plan-page', transport: 6,
  family: 4, shape: 1, probe_path: '/', ech_origin: '' };
const plans = [];
for (let i = 0; i < 11; i++) {
  plans.push({ id: i ? 'plan-page-' + i : 'plan-page', proto: 'tls',
    text: 'd2k-plan 1 1\nproto tcp tls\nsplit payload_start +' + (i + 1) + '\n',
    added: iso(3000), successes: 4, enabled: true });
}
const catalog = {
  schema: 1, updated: iso(0), boxes: [
    { id: 'box-page', created: iso(3600), updated: iso(60),
      fingerprint: { method: 2, signals: [{ kind: 'rst', ttl: 127, ttl_delta: -4, tos: 136, ipid: 1, volume: 0, seen: 3 }] },
      plans: plans,
      bindings: bindings },
    { id: 'box-empty-page', created: iso(3600), updated: iso(60),
      fingerprint: { method: 2, signals: [] }, plans: [], bindings: [] }
  ],
  domain_groups: [{ ...group, evidence_count: 2 }],
  domain_observations: [
    { name: 'a.example.com', plan_id: 'plan-page', ...group, evidence: 1, at: iso(300) },
    { name: 'deep.example.com', plan_id: 'plan-page', ...group, evidence: 1, at: iso(200) },
    { name: 'b.example.com', plan_id: 'plan-page', ...group, evidence: 2, at: iso(100) },
    ...Array.from({ length: 50 }, (_, i) => ({
      name: 'ex-' + String(i + 1).padStart(2, '0') + '.example.com',
      plan_id: 'plan-page', ...group, evidence: 2, at: iso(100 + i)
    }))
  ]
};
const knowledge = {
  schema: 2, linked: true, searches: [], probes_used: 0, newchain_count: 1,
  groups: [{ ...group, evidence_count: 2, exceptions_count: 51, active: true }],
  boxes: [
    { id: 'box-page', name: 'подделанный сброс', created: iso(3600), updated: iso(60),
      binding_count: 30, plan_count: 11, v6: true, recheck: 0, disabled: 0, protocols: [1],
      signals: [{ kind: 'rst', human: 'подделанный сброс', seen: 3 }] },
    { id: 'box-empty-page', name: 'box-empty-page', created: iso(3600), updated: iso(60),
      binding_count: 0, plan_count: 0, v6: false, recheck: 0, disabled: 0, protocols: [],
      signals: [] }
  ]
};
const newchain = { schema: 2, count: 1, bindings: [{ name: 'chain.example', source: 'client',
  knowledge: 1, box: 1, family: 4, protocol: 'TLS1.3', last_success_ms: Date.now() }] };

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

  // 1. Обычный снимок: настоящий /api/status, семейства с именами,
  //    новая цепочка отдельным файлом, страница и повтор после отказа.
  const panel = await require('./browser-c-fixture.cjs')({ knowledge }, { catalog, newchain });
  try {
    const liveStatus = await (await fetch(panel.url + 'api/status')).json();
    assert.equal(!!liveStatus.knowledge.snapshot_too_large, false,
      'normal snapshot must not be flagged as oversized by the server');
    assert.equal(liveStatus.knowledge.groups.length, 1,
      'status must carry the family summary');
    assert.equal(liveStatus.knowledge.newchain_count, 1,
      'status must carry the new chain count');

    await call('Page.navigate', { url: panel.url });
    await until('document.querySelectorAll(".crate").length===2', 'both summary boxes must render');
    assert.equal(await evaluate('document.querySelector(".crate-label").textContent.includes("30")'), true,
      'summary box must show its binding count without reading the catalog');
    assert.equal(await evaluate('document.body.textContent.includes("Нет свежего снимка")'), false);
    assert.equal(await evaluate('document.querySelector(".box-summary-note")===null'), true,
      'normal snapshot must not show the oversized banner');
    await until('document.querySelector(".newchain-bindings")!==null', 'new chain list must load separately');
    assert.equal(await evaluate('document.querySelector(".newchain-bindings").textContent.includes("chain.example")'), true);

    // Раскрытие семейства: имена доказательств и исключений приходят из
    // catalog.json, а не из снимка. Сначала подсовываем IPv6-семейство с тем
    // же суффиксом: панель обязана отвергнуть чужие строки, а две ошибки
    // двух списков — жить раздельно и повторяться раздельно.
    const foreign = JSON.parse(JSON.stringify(catalog));
    foreign.domain_groups[0].family = 6;
    foreign.domain_observations.forEach((o) => { o.family = 6; });
    fs.writeFileSync(panel.catalogPath, JSON.stringify(foreign));
    await evaluate('document.querySelector(".ftag-fold").click()');
    await until('document.querySelectorAll(".ftag-tree .box-more").length===2',
      'both family lists must report their own error');
    assert.equal(await evaluate('document.querySelector(".ftag-tree").textContent.includes("a.example.com")'), false,
      'an IPv6 family with the same suffix must not leak names into the IPv4 card');
    assert.equal(await evaluate('document.querySelector(".ftag-tree").textContent.includes("b.example.com")'), false);
    fs.writeFileSync(panel.catalogPath, JSON.stringify(catalog));
    await evaluate('Array.from(document.querySelectorAll(".ftag-tree .box-more")).find(b=>b.textContent.trim()==="Повторить").click()');
    await until('document.querySelector(".ftag-tree").textContent.includes("a.example.com")',
      'evidence retry must load the correct family');
    assert.equal(await evaluate('document.body.textContent.includes("Не удалось прочитать имена из каталога")'), true,
      'retrying evidence must keep the exceptions error visible');
    await evaluate('Array.from(document.querySelectorAll(".ftag-tree .box-more")).find(b=>b.textContent.trim()==="Повторить").click()');
    await until('document.querySelector(".ftag-tree").textContent.includes("b.example.com")',
      'exception retry must load the correct family');
    assert.equal(await evaluate('document.body.textContent.includes("Не удалось прочитать имена из каталога")'), false);
    assert.equal(await evaluate('document.querySelector(".ftag-tree").textContent.includes("deep.example.com")'), true);
    assert.match(await evaluate('document.querySelector(".ftag-tree").textContent'), /напрямую работает/);
    assert.equal(await evaluate('document.querySelectorAll(".ftag-tree .ex").length'), 50);
    /* Ошибка на ВТОРОЙ странице исключений: строки остаются, ошибка видна,
       а повтор при раскрытии продолжает с offset 50, а не с нуля. */
    fs.chmodSync(panel.catalogPath, 0o000);
    await evaluate('Array.from(document.querySelectorAll("button")).find(b=>b.textContent.includes("Показать ещё")).click()');
    await until('document.body.textContent.includes("Не удалось прочитать имена из каталога")',
      'a second family page failure must be visible');
    assert.equal(await evaluate('document.querySelectorAll(".ftag-tree .ex").length'), 50);
    fs.chmodSync(panel.catalogPath, 0o644);
    await evaluate('document.querySelector(".ftag-fold").click()');
    await evaluate('document.querySelector(".ftag-fold").click()');
    await until('document.querySelectorAll(".ftag-tree .ex").length===51',
      'reopening the family must resume the failed page from its offset');
    assert.equal(await evaluate('document.body.textContent.includes("Не удалось прочитать имена из каталога")'), false);

    await evaluate('document.querySelector(".crate-lid").click()');
    await until('document.querySelectorAll(".bindings tbody tr").length===25',
      'first page must render exactly 25 rows');
    assert.equal(await evaluate('document.querySelector(".box-more")!==null'), true);
    assert.equal(await evaluate('document.querySelector(".bindings").textContent.includes("page-24.example")'), true);

    // Планы: отдельная страница и отдельный повтор после EACCES. Ошибка
    // не должна исчезать от запроса привязок, а повтор — читать не тот раздел.
    assert.equal(await evaluate('document.querySelectorAll(".plan").length'), 10);
    fs.chmodSync(panel.catalogPath, 0o000);
    await evaluate('Array.from(document.querySelectorAll("button")).find(b=>b.textContent.includes("Показать ещё планы")).click()');
    await until('document.body.textContent.includes("Не удалось прочитать планы из каталога")',
      'a plans read failure must be shown');
    assert.equal(await evaluate('document.querySelectorAll(".plan").length'), 10);
    fs.chmodSync(panel.catalogPath, 0o644);
    await evaluate('Array.from(document.querySelectorAll("button")).find(b=>b.textContent.trim()==="Повторить").click()');
    await until('document.querySelectorAll(".plan").length===11',
      'plans retry must load the plans page, not bindings');
    assert.equal(await evaluate('document.body.textContent.includes("Не удалось прочитать планы из каталога")'), false);

    // Отказ чтения каталога: уже прочитанное остаётся, экран говорит об
    // ошибке, а не «целей нет». Затем повтор возвращает остаток.
    fs.chmodSync(panel.catalogPath, 0o000);
    await evaluate('document.querySelector(".box-more").click()');
    await until('document.body.textContent.includes("Не удалось прочитать привязки из каталога")',
      'a read failure must be shown, not swallowed');
    assert.equal(await evaluate('document.querySelectorAll(".bindings tbody tr").length'), 25,
      'a failed continuation must keep the rows already read');
    fs.chmodSync(panel.catalogPath, 0o644);
    await evaluate('Array.from(document.querySelectorAll("button")).find(b=>b.textContent.trim()==="Повторить").click()');
    await until('document.querySelectorAll(".bindings tbody tr").length===30',
      'retry after a failed continuation must append the remaining rows');
    assert.equal(await evaluate('document.querySelector(".bindings").textContent.includes("page-29.example")'), true);
    assert.deepEqual(exceptions, []);
  } finally {
    await panel.close();
  }

  // 2. Настоящий переросший снимок: файл > 1 МиБ на диске, без
  //    snapshot_too_large в данных. Панель обязана определить это по размеру.
  const big = await require('./browser-c-fixture.cjs')({ knowledge: { schema: 2, linked: true, boxes: [], groups: [], searches: [] } },
    { catalog, oversizedLive: { boxId: 'box-huge', count: 1200 } });
  try {
    const size = fs.statSync(big.livePath).size;
    assert.ok(size > 1024 * 1024, 'fixture must write a real snapshot over 1 MiB, got ' + size);
    const status = await (await fetch(big.url + 'api/status')).json();
    assert.equal(status.knowledge.snapshot_too_large, true,
      'the server must flag the oversized file itself');
    assert.ok(status.knowledge.snapshot_bytes > 1024 * 1024, 'snapshot_bytes must be the real file size');
    assert.equal(status.knowledge.boxes_truncated, false,
      'the summary of this file is complete, not truncated');
    assert.equal(status.knowledge.boxes.length, 1);
    assert.equal(status.knowledge.boxes[0].id, 'box-huge');
    assert.equal(status.knowledge.boxes[0].binding_count, 1200);

    await call('Page.navigate', { url: big.url });
    await until('document.querySelectorAll(".crate").length===1', 'summary box from a real oversized snapshot');
    assert.equal(await evaluate('document.querySelector(".crate-label").textContent.includes("1200")'), true);
    await until('document.querySelector(".box-summary-note")!==null', 'oversized banner must appear');
    const note = await evaluate('document.querySelector(".box-summary-note").textContent');
    assert.match(note, /Снимок перерос предел/);
    assert.doesNotMatch(note, /неполон/);
    assert.equal(await evaluate('document.body.textContent.includes("Каталог пуст")'), false,
      'an oversized snapshot must not look like an empty catalog');
    assert.equal(await evaluate('document.body.textContent.includes("Нет свежего снимка")'), false);
    assert.deepEqual(exceptions, []);
    console.log('Paged catalog: real status, families, new chain, EACCES and retry, real oversized snapshot PASS');
  } finally {
    await big.close();
  }
}
main().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => {
  try { ws && ws.close(); } catch (e) {}
  chrome.kill('SIGTERM');
  try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch (e) {}
});
