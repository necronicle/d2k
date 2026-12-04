/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

"use strict";
// Поле 04.12.2026: формат снимка сменился. Проверяются обе стороны:
//   * старая панель + новый снимок — старая читает boxes[].bindings и plans;
//     их больше нет, но данные, на которые она опирается, остаются, и она
//     показывает упрощённый вид, а не падает;
//   * новая панель + старый снимок — привязки лежат прямо в коробке, запрос
//     страницы не нужен, вид прежний.
const assert = require('node:assert/strict');
const ui = require('../internal/web/assets/panel.js');

const snapshot = (over) => ({ engine_running: true, controller_running: true, live_fresh: true, mode: 'apply', ...over });

/* Представление старой панели: ровно те обращения к снимку, которые она
   делала (list(), signals, plans, bindings). Если новый снимок ломает
   какой-то из них — здесь будет исключение, а не тихая пустота на роутере. */
function legacyBoxCard(b, i) {
  const list = (v) => (Array.isArray(v) ? v : []);
  const sigs = list(b.signals);
  const first = sigs.length ? String(sigs[0].human || sigs[0].kind) : 'приметы не записаны';
  const binds = list(b.bindings);
  const plans = list(b.plans);
  const protos = {};
  binds.forEach((bd) => { protos[String(bd.shape) + '/' + String(bd.transport)] = true; });
  if (b.family === 6) protos.v6 = true;
  const when = Date.parse(b.updated);
  return {
    title: 'Коробка ' + (i + 1),
    id: String(b.id),
    first: first,
    total: binds.length,
    planCount: plans.length,
    protos: Object.keys(protos),
    updatedKnown: isFinite(when)
  };
}

// 1. Новый снимок (сводка): старая панель не падает и видит коробки.
{
  const knowledge = {
    linked: true, catalog_at: '/opt/d2k/state/catalog.json',
    boxes: [{
      id: 'box-a', name: 'подделанный сброс, TTL 127', binding_count: 420, plan_count: 2,
      created: '2026-12-01T00:00:00Z', updated: '2026-12-04T00:00:00Z',
      signals: [{ kind: 'rst', human: 'подделанный сброс, TTL 127', seen: 9 }]
    }],
    groups: [], searches: []
  };
  const cards = knowledge.boxes.map(legacyBoxCard);
  assert.equal(cards.length, 1, 'old panel must still see the box');
  assert.equal(cards[0].title, 'Коробка 1');
  assert.equal(cards[0].first, 'подделанный сброс, TTL 127');
  /* Старая панель показывает 0 целей и 0 планов — это УПРОЩЁННЫЙ вид
     смешанной установки, а не верный счёт. Поэтому тест не закрепляет
     «0 — правильно»: он проверяет, что старый код не падает, а истинные
     числа лежат в снимке для панели schema 2. Смешанная установка —
     переходное состояние: выпуск обновляет панель и движок вместе. */
  assert.equal(cards[0].total, 0, 'legacy reader cannot see names in schema 2');
  assert.equal(cards[0].planCount, 0, 'legacy reader cannot see plans in schema 2');
  assert.equal(knowledge.boxes[0].binding_count, 420, 'true target count is still present');
  assert.equal(knowledge.boxes[0].plan_count, 2, 'true plan count is still present');
  assert.doesNotThrow(() => JSON.stringify(knowledge));
}

// 2. Новая панель + старый снимок: привязки и планы прямо в коробке.
{
  const knowledge = {
    linked: true,
    boxes: [{
      id: 'box-old', created: '2026-12-01T00:00:00Z', updated: '2026-12-04T00:00:00Z',
      signals: [{ kind: 'silent', human: 'ответа на приветствие не было', seen: 2 }],
      plans: [{ id: 'p1', proto: 'tls', text: 'd2k-plan 1 1', successes: 1, enabled: true }],
      bindings: [{ target: 'old.example', family: 4, transport: 6, shape: 1, level: 3,
        level_name: 'обмен прошёл', successes: 2, confirmed: '2026-12-03T00:00:00Z', enabled: true }]
    }]
  };
  const m = ui.model({ snapshot: snapshot(), knowledge: knowledge });
  assert.equal(m.boxes.length, 1);
  assert.equal(ui.boxNeedsPage(m.boxes[0]), false, 'old snapshot needs no page request');
  assert.equal(m.boxes[0].bindings.length, 1);
  assert.equal(m.boxes[0].plans.length, 1);
  assert.equal(m.truncated, false);
}

// 3. Новая панель + новый снимок: сводка и запрос страницы.
{
  const knowledge = {
    schema: 2, linked: true,
    boxes: [{ id: 'box-new', name: 'сброс', binding_count: 500, plan_count: 3,
      created: '2026-12-01T00:00:00Z', updated: '2026-12-04T00:00:00Z',
      protocols: [1, 3], v6: true, recheck: 2, disabled: 1,
      signals: [{ kind: 'rst', human: 'сброс', seen: 4 }] }]
  };
  const m = ui.model({ snapshot: snapshot(), knowledge: knowledge });
  assert.equal(m.boxes.length, 1);
  assert.equal(ui.boxNeedsPage(m.boxes[0]), true);
  assert.equal(m.boxes[0].binding_count, 500);
  const app = new ui.App({ getElementById() { return null; } }, {});
  assert.equal(app.boxPageUrl(m.boxes[0], 0, 0),
    '/api/catalog/box?offset=0&limit=25&id=box-new');
  assert.equal(app.boxPageUrl(m.boxes[0], 3, 50),
    '/api/catalog/box?offset=50&limit=25&id=box-new');
  assert.equal(app.boxPageUrl({ id: '' }, 3, 0),
    '/api/catalog/box?offset=0&limit=25&index=3');
}

// 4. Слишком большой снимок: новая панель говорит правду, старая — не падает.
{
  const knowledge = { linked: true, snapshot_too_large: true, snapshot_bytes: 1093015,
    snapshot_limit: 1048576, boxes: [{ id: 'box-a', binding_count: 129 }] };
  const m = ui.model({ snapshot: snapshot(), knowledge: knowledge });
  assert.equal(m.truncated, true);
  assert.match(m.headline.join('') + m.state, /Снимок/);
  assert.doesNotThrow(() => knowledge.boxes.map(legacyBoxCard));
}

console.log('panel compatibility: old/new snapshot and panel contracts PASS');
