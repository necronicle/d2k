/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* D2K — локальная панель. Состояние движка, управление службами и обновления.
   Данные из сети попадают в DOM исключительно через textContent. */
(function (global) {
  "use strict";

  var POLL_MS = 2000;
  var IDLE_POLL_MS = 6000;
  var UPDATE_IDLE_POLL_MS = 60000;
  var STALE_MS = 9000;

  /* ─── Словарь ─── */

  var SHAPES = { 0: "", 1: "TLS 1.3", 2: "TLS 1.2", 3: "QUIC", 4: "любая форма", 5: "голос", 6: "TLS 1.3 + ECH" };
  var MODES = { apply: "применение", observe: "наблюдение", off: "выключен" };

  var TRACK = [
    { label: "Очередь", phases: ["ожидает безопасного слота замера", "заводим поиск"] },
    { label: "Форма", phases: ["ждём форму приветствия"] },
    { label: "Распознаём", phases: ["распознаём поведение"] },
    { label: "Свойства", phases: ["спрашиваем коробку о свойствах"] },
    { label: "Синтез", phases: ["выводим планы"] },
    { label: "Проверка", phases: ["проверяем готовое узнанной коробки", "проверяем выведенный план"] },
    { label: "Наблюдение", phases: ["подтверждено, смотрим живой трафик"] }
  ];
  var VOICE_TRACK = [
    { label: "Замер голоса", phases: ["измеряем живой голосовой поток"] },
    { label: "Приём стоит", phases: ["приём голоса стоит, ждём разговора"] },
    { label: "Ждём ответа", phases: ["приём применился к разговору, ждём ответа сервера"] }
  ];

  function plural(n, one, few, many) {
    var m10 = n % 10, m100 = n % 100;
    if (m10 === 1 && m100 !== 11) return one;
    if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
    return many;
  }
  function count(n, one, few, many) { return n + " " + plural(n, one, few, many); }

  function num(v) { return typeof v === "number" && isFinite(v) ? v : null; }
  function list(v) { return Array.isArray(v) ? v : []; }
  function str(v) { return v === undefined || v === null ? "" : String(v); }

  function shapeLabel(shape, transport, target) {
    if (shape === 5 && target && target !== "@discord-voice") return "STUN";
    var s = SHAPES[shape];
    if (s) return s;
    if (transport === 17) return "UDP";
    if (transport === 6) return "TCP";
    return "протокол не указан";
  }
  function familyLabel(f) { return f === 6 ? "IPv6" : f === 4 ? "IPv4" : "IP?"; }
  function targetLabel(t) {
    if (t === "@discord-voice") return "Голос Discord";
    return str(t) || "цель без имени";
  }

  function trackFor(phase) {
    var tracks = [TRACK, VOICE_TRACK];
    for (var t = 0; t < tracks.length; t++) {
      for (var i = 0; i < tracks[t].length; i++) {
        if (tracks[t][i].phases.indexOf(phase) >= 0) return { steps: tracks[t], at: i, voice: t === 1 };
      }
    }
    return null;
  }

  function parseTime(iso) {
    var t = Date.parse(iso);
    return isFinite(t) && t > 86400000 ? t : null;
  }

  function duration(ms) {
    var s = Math.max(0, Math.floor(ms / 1000));
    if (s < 60) return s + " с";
    var m = Math.floor(s / 60);
    if (m < 60) return m + " мин " + (s % 60 < 10 ? "0" : "") + (s % 60) + " с";
    var h = Math.floor(m / 60);
    if (h < 48) return h + " ч " + (m % 60) + " мин";
    return Math.floor(h / 24) + " дн " + (h % 24) + " ч";
  }
  function clock(ms) {
    var s = Math.max(0, Math.floor(ms / 1000));
    var m = Math.floor(s / 60), h = Math.floor(m / 60);
    var pad = function (x) { return (x < 10 ? "0" : "") + x; };
    return (h ? h + ":" + pad(m % 60) : m) + ":" + pad(s % 60);
  }
  function ago(ms) {
    if (ms < 45000) return "только что";
    return duration(ms).replace(/ \d+ с$/, "").replace(/ 0 (мин|ч)$/, "") + " назад";
  }
  function localTime(t) {
    try {
      return new Date(t).toLocaleString("ru-RU", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    } catch (e) { return new Date(t).toISOString(); }
  }

  /* Краткая выжимка плана — только директивы, без полезной нагрузки. */
  function planGist(text) {
    var skip = { "d2k-plan": 1, id: 1, proto: 1, payload: 1, wire: 1, input: 1 };
    return str(text).split("\n").map(function (line) { return line.trim(); }).filter(function (line) {
      return line && !skip[line.split(/\s+/)[0]];
    }).map(function (line) {
      var parts = line.split(/\s+/);
      return parts.length > 3 ? parts.slice(0, 3).join(" ") + "…" : line;
    }).join(" · ");
  }

  /* Предел одновременных замеров считает движок по нагрузке роутера:
     от 1 на слабом до десятков на мощном. До 16 — клетками, больше — шкалой. */
  function slotsView(meas) {
    var limit = Math.max(0, Math.round(num(meas && meas.limit) || 0));
    var active = Math.max(0, Math.round(num(meas && meas.active) || 0));
    var queued = Math.max(0, Math.round(num(meas && meas.queued) || 0));
    var measured = num(meas && meas.free_pct) !== null;
    return {
      kind: limit <= 16 ? "cells" : "bar",
      limit: limit, active: active, queued: queued,
      short: measured ? "предел по нагрузке роутера" : "предел по умолчанию",
      note: measured
        ? "Сколько замеров идёт одновременно, решает движок: предел снижается, когда роутеру не хватает процессора, памяти или conntrack, и растёт, когда есть запас и очередь."
        : "Данных о нагрузке роутера нет — движок держит предел по умолчанию."
    };
  }

  function normName(n) { return str(n).toLowerCase().replace(/\.$/, ""); }

  /* Привязка, уже покрытая применяемым семейством, не дублируется как отдельный результат.
     Исключения семейства остаются видимыми. */
  function coveredBy(binding, groups) {
    if (binding.kind && binding.kind !== "name") return null;
    var name = normName(binding.target);
    for (var i = 0; i < groups.length; i++) {
      var g = groups[i];
      var suffix = normName(g.suffix);
      if (!g.active || (binding.transport || 6) !== g.transport || (binding.family || 4) !== g.family ||
          (binding.shape || 0) !== g.shape ||
          (binding.probe_path || "/") !== (g.probe_path || "/") ||
          (binding.ech_origin || "") !== (g.ech_origin || "")) continue;
      if (name !== suffix && name.slice(-suffix.length - 1) !== "." + suffix) continue;
      var excepted = list(g.exceptions).some(function (ex) {
        return normName(ex && typeof ex === "object" ? ex.name : ex) === name;
      });
      if (!excepted) return g;
    }
    return null;
  }

  /* ─── Модель: что можно честно утверждать по снимку ─── */

  var FLOW_STATES = [
    ["moving", "Есть обмен", "Подтверждён ответ на сетевом уровне."],
    ["active", "Есть входящие", "Входящие пакеты есть, обмен данными ещё не подтверждён."],
    ["stalled", "Пауза", "Обмен приостановился. Причина пока неизвестна."],
    ["idle", "Простой", "Сейчас нет активности."],
    ["no_data", "Нет данных", "Нет показаний счётчиков соединения."],
    ["pending", "Без оценки", "Есть только первый отсчёт. Изменение пока неизвестно."]
  ];

  function amount(v) { return num(v) !== null && v >= 0 ? v : null; }
  function percent(v) { return amount(v) !== null && v <= 100 ? v : null; }

  // Один элемент flow_health — цель в конкретном контексте. В ней могут
  // одновременно быть потоки нескольких состояний. Сеть целиком здесь не видна.
  function flowView(m) {
    if (!m.linked || !Array.isArray(m.k.flow_health)) return null;
    var rows = [], total = 0, speed = 0, measured = false;
    var counts = { moving: 0, active: 0, stalled: 0, idle: 0, no_data: 0, pending: 0 };
    m.k.flow_health.forEach(function (r) {
      if (!r || amount(r.flows) === null) return;
      total += r.flows;
      // FW_UNKNOWN входит в flows, но не выводится отдельным счётчиком.
      // Вычитать оценки можно только при полном и согласованном наборе.
      var pending = r.flows;
      FLOW_STATES.forEach(function (state) {
        var k = state[0];
        if (k === "pending") return;
        if (amount(r[k]) === null) { pending = null; counts[k] = null; }
        else {
          if (pending !== null) pending -= r[k];
          if (counts[k] !== null) counts[k] += r[k];
        }
      });
      if (amount(pending) === null) counts.pending = pending = null;
      else if (counts.pending !== null) counts.pending += pending;
      var rate = amount(r.in_kBps);
      if (pending !== null && pending + r.no_data === r.flows) {
        rate = null; // Пока нечего сравнивать, нулевая скорость тоже недоказуема.
      } else if (rate === null) speed = null;
      else if (speed !== null) { speed += rate; measured = true; }
      rows.push(Object.assign({}, r, { pending: pending, in_kBps: rate }));
    });
    if (!measured) speed = null;
    return { total: total, rows: rows, speed: speed, counts: counts };
  }

  function metrics(m) {
    var live = m.linked ? m.k : {}, r = live.measurements || {};
    var free = percent(r.free_pct), total = amount(r.mem_total_mb), available = amount(r.mem_avail_mb);
    return {
      cpu: free === null ? null : 100 - free, cores: amount(r.cores),
      memory: total && available !== null && available <= total ? total - available : null,
      total: total, conntrack: percent(r.conntrack_pct), limiter: str(r.limited_by),
      slots: amount(r.limit) && amount(r.active) !== null ? slotsView(r) : null,
      targets: m.catalog ? amount(m.k.targets) : null, confirms: amount(live.confirms),
      probes: amount(live.probes_used), unfit: amount(live.client_unfit)
    };
  }

  function model(status, received, now) {
    var snap = (status && status.snapshot) || {};
    var k = (status && status.knowledge) || {};
    var fresh = snap.live_fresh !== false;
    var linked = !!k.linked && fresh && !!snap.engine_running && snap.controller_running !== false;
    var engine = !!snap.engine_running;
    var searches = linked ? list(k.searches) : [];
    var QUEUED = "ожидает безопасного слота замера";
    var active = searches.filter(function (s) { return s.phase !== "подтверждено, смотрим живой трафик"; });
    var m = {
      snap: snap, k: k, linked: linked, engine: engine,
      fresh: fresh, linkUnknown: engine && snap.controller_running !== false && !fresh,
      searches: searches, hunting: active.length,
      measuring: active.filter(function (s) { return s.phase !== QUEUED; }).length,
      watching: searches.filter(function (s) { return s.phase === "подтверждено, смотрим живой трафик"; }),
      running: searches.filter(function (s) { return s.phase !== QUEUED; }),
      queued: searches.filter(function (s) { return s.phase === QUEUED; }),
      groups: list(k.groups), boxes: list(k.boxes),
      mode: str(snap.mode) || "observe"
    };

    m.catalog = snap.catalog_available === true ||
      (snap.catalog_available !== false && (Array.isArray(k.boxes) || Array.isArray(k.groups))) ||
      !!(m.boxes.length || m.groups.length);
    m.stats = metrics(m);
    m.flows = flowView(m);
    if (!engine) {
      m.tone = "bad"; m.lamp = "bad";
      m.headline = ["Движок ", "остановлен"];
      m.state = "Движок остановлен";
      m.lede = m.snap.mode === "off"
        ? "В конфигурации задан режим MODE=off. Трафик не читается и обходы не применяются."
        : "Подбор и применение обходов приостановлены." + (m.catalog ? " Сохранённые решения доступны в каталоге." : "");
    } else if (snap.controller_running === false) {
      m.tone = "bad"; m.lamp = "bad";
      m.headline = ["Контроллер ", "остановлен"];
      m.state = "Контроллер остановлен";
      m.lede = "Движок запущен. Без контроллера подбор недоступен.";
    } else if (m.linkUnknown) {
      m.tone = "warn"; m.lamp = "warn";
      m.headline = ["Нет свежего ", "снимка"];
      m.state = "Нет свежего снимка движка";
      m.lede = "Локальная панель работает. Контроллер пока не передал свежие данные.";
    } else if (!linked) {
      m.tone = "bad"; m.lamp = "warn";
      m.headline = ["Нет связи ", "с датапатом"];
      m.state = "Движок запущен, связи с датапатом нет";
      m.lede = (k.link_note ? "Причина: " + k.link_note + ". " : "") +
        "Контроллер не получает данных о трафике. Состояние поисков и обходов неизвестно.";
    } else if (m.hunting > 0) {
      m.tone = "live"; m.lamp = "live";
      m.headline = [figure(m.hunting) + " ", plural(m.hunting, "поиск", "поиска", "поисков")];
      m.state = "Движок работает, идёт подбор";
      var work = [];
      if (m.measuring) work.push(count(m.measuring, "цель", "цели", "целей") + " в работе");
      if (m.queued.length) work.push(m.queued.length + " в очереди");
      m.work = work;
      m.lede = work.join(" · ");
    } else if (m.watching.length) {
      m.tone = "ok"; m.lamp = "ok";
      m.headline = ["Идёт ", "наблюдение"];
      m.state = "Движок работает, идёт наблюдение";
      m.lede = "Подбор завершён. D2K следит за обменом на реальных соединениях.";
    } else {
      m.tone = "ok"; m.lamp = "ok";
      m.headline = ["Поисков ", "нет"];
      m.state = "Движок работает";
      m.lede = "D2K начнёт подбор, когда подтвердит блокировку.";
    }
    /* uptime_seconds — время работы процесса панели, а не движка. */
    m.panelUptime = num(snap.uptime_seconds);
    m.stateDetail = "режим: " + (MODES[m.mode] || m.mode);
    return m;
  }

  /* ─── Движение ───
     GSAP — локальный /assets/gsap.js. Без него (или при «уменьшить движение»)
     панель полностью работает: состояния выставляются сразу, без переходов. */

  var Motion = (function () {
    var g = global && global.gsap;
    var doc = global && global.document;
    var mq = global && global.matchMedia ? global.matchMedia("(prefers-reduced-motion: reduce)") : null;
    if (g) {
      var plugins = [global.Flip, global.MotionPathPlugin, global.DrawSVGPlugin, global.MorphSVGPlugin,
        global.ScrollToPlugin, global.SplitText, global.CustomEase, global.CustomWiggle].filter(Boolean);
      if (plugins.length) g.registerPlugin.apply(g, plugins);
      if (global.CustomEase) global.CustomEase.create("d2k", ".16,1,.3,1");
      g.defaults({ ease: global.CustomEase ? "d2k" : "power3.out", duration: 0.5 });
      if (global.CustomWiggle) global.CustomWiggle.create("d2kShake", { wiggles: 5, type: "easeOut" });
      if (doc && doc.documentElement) doc.documentElement.classList.add("has-gsap");
    }
    function on() { return !!g && !(mq && mq.matches); }
    /* Перестроения раскладки (Flip) при смене размера окна завершаются сразу:
       иначе зафиксированные на время анимации размеры вылезают за новый край. */
    var live = [];
    function track(anim) {
      if (anim) { live.push(anim); anim.eventCallback("onComplete", function () { live.splice(live.indexOf(anim), 1); }); }
      return anim;
    }
    if (g && global.addEventListener) global.addEventListener("resize", function () {
      live.splice(0).forEach(function (a) { a.progress(1); });
    });
    return { g: g, on: on, Flip: global && global.Flip, track: track };
  })();

  /* ─── DOM ─── */

  var SVG = "http://www.w3.org/2000/svg";
  var ICONS = {
    play: "M8 5.5v13l10.5-6.5z",
    stop: "M7 5.5h10A1.5 1.5 0 0 1 18.5 7v10a1.5 1.5 0 0 1-1.5 1.5H7A1.5 1.5 0 0 1 5.5 17V7A1.5 1.5 0 0 1 7 5.5Z",
    restart: "M20.5 13a8.5 8.5 0 1 1-2.4-7L21 9M21 3v6h-6",
    reapply: "M4 7h11M4 12h16M4 17h9M17 15l3 2-3 2",
    erase: "M3.5 6h17M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7",
    check: "M5 12.5l4.5 4.5L19 7.5",
    cross: "M6.5 6.5l11 11M17.5 6.5l-11 11",
    dash: "M6 12h12",
    send: "m21 3-6 18-4.6-7.4L3 9zM10.4 13.6 21 3",
    find: "M17.4 10.4a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 5.6 5.6",
    grid: "M5 3h4a1 1 0 0 1 1 1v6H3V5a2 2 0 0 1 2-2Zm10 0h4a2 2 0 0 1 2 2v5h-7V4a1 1 0 0 1 1-1ZM3 14h7v6a1 1 0 0 1-1 1H5a2 2 0 0 1-2-2Zm11 0h7v5a2 2 0 0 1-2 2h-4a1 1 0 0 1-1-1Z",
    pulse: "M2 12h5l3-9 4 18 3-9h5",
    stack: "M2.3 7 12 2l9.7 5L12 12 2.3 7ZM2.3 12l9.7 5 9.7-5M2.3 17l9.7 5 9.7-5",
    family: "M4 3h6v5H4zM7 8v10h7M7 12h7M14 9.5h6v5h-6zM14 16h6v5h-6z",
    box: "m12 2 9 5v10l-9 5-9-5V7Zm0 20V12m9-5-9 5-9-5m4.5-2.5 9 5",
    scope: "M4 3v5a6 6 0 0 0 12 0V3m-12 0h2m10 0h-2m-4 11v2a5 5 0 0 0 10 0v-3m2-2a2 2 0 1 0-4 0 2 2 0 1 0 4 0Z",
    sliders: "M3 7h4m5 0h9M3 17h9m5 0h4M12 7a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Zm5 10a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Z",
    update: "M4 10a8 8 0 0 1 14.5-3L21 10m0-5v5h-5M3 14l2.5 3A8 8 0 0 0 20 14M3 19v-5h5",
    download: "M12 3v12m-5-5 5 5 5-5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4",
    more: "M5 12a.9.9 0 1 0-1.8 0A.9.9 0 1 0 5 12Zm7.9 0a.9.9 0 1 0-1.8 0 .9.9 0 1 0 1.8 0Zm7.9 0a.9.9 0 1 0-1.8 0 .9.9 0 1 0 1.8 0Z",
    router: "M4 12h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2Zm2 4h.05M10 16h.05M14 16h4M6 12V4m12 8V4",
    sun: "M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4M17.6 17.6 19 19M5 19l1.4-1.4M17.6 6.4 19 5",
    screen: "M4 4h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Zm8 14v3m-4 0h8",
    moon: "M20.9 14.5A9 9 0 0 1 9.5 3.1a9.1 9.1 0 1 0 11.4 11.4Z",
    info: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 16v-5m0-3.2v.05",
    arrow: "M4 12h16m-6-6 6 6-6 6",
    corner: "M5 19 19 5M7 5h12v12",
    right: "m9 6 6 6-6 6",
    down: "m6 9 6 6 6-6",
    clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 7v5l3 2",
    sense: "M2 10v4m4-8v12m4-15v18m4-14v10m4-8v6m4-4v2",
    synth: "M3 4h2.2c4.4 0 4 8 8.8 8h7M3 20h2.2c4.4 0 4-8 8.8-8M3 12h8m6-4 4 4-4 4",
    verify: "M8 3H5a2 2 0 0 0-2 2v3m13-5h3a2 2 0 0 1 2 2v3M3 16v3a2 2 0 0 0 2 2h3m8 0h3a2 2 0 0 0 2-2v-3M7 12h10m-3-3 3 3-3 3",
    watch: "M2 12S5.5 5.5 12 5.5 22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0",
    globe: "M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM3 12h18M12 2.5c-5 4-5 15 0 19 5-4 5-15 0-19Z",
    cpu: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
    ram: "M2 6h20v11H2zM6 10v3m4-3v3m4-3v3m4-3v3M5 17v2m5-2v2m4-2v2m5-2v2",
    network: "M8.5 3h7v5h-7zM2 16h7v5H2zm13 0h7v5h-7zm-3-8v4m-6.5 4v-4h13v4",
    gauge: "M3.9 18.5a10 10 0 1 1 16.2 0H3.9ZM12 14l4.2-5.2M5 13h1m6-7v1m6 6h1"
  };

  function el(doc, tag, cls, text) {
    var n = doc.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) {
      var c = arguments[i];
      if (c === null || c === undefined || c === false) continue;
      parent.appendChild(typeof c === "string" ? parent.ownerDocument.createTextNode(c) : c);
    }
    return parent;
  }
  function icon(doc, name) {
    var s = doc.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("aria-hidden", "true");
    var p = doc.createElementNS(SVG, "path");
    p.setAttribute("d", ICONS[name]);
    s.appendChild(p);
    return s;
  }
  function tag(doc, text, tone) {
    var t = el(doc, "span", "tag", text);
    if (tone) t.setAttribute("data-tone", tone);
    return t;
  }

  /* Раздел перерисовывается, только если изменились его данные: так не теряются
     раскрытые подробности, фокус и выделение текста. */
  function section(node, key, build, query) {
    if (node.__d2kKey === key) return false;
    var focus = node.ownerDocument.activeElement, target = node.contains(focus) && focus.closest("[data-key]");
    var folds = new Map();
    node.querySelectorAll("details[data-key]").forEach(function (d) { folds.set(d.dataset.key, d.open); });
    // У отфильтрованного списка своё состояние. Вернём раскрытые вручную
    // коробки и планы после очистки фильтра. Опрос не меняет выбор читателя.
    if (query !== node.__query) {
      if (!node.__query) node.__unfiltered = folds;
      folds = query ? new Map() : node.__unfiltered || new Map();
      if (!query) node.__unfiltered = null;
      node.__query = query;
    }
    var fresh = build();
    if (Motion.g) {
      var gone = node.querySelectorAll("[style]");
      if (gone.length) Motion.g.killTweensOf(gone);
      node.querySelectorAll(".crate").forEach(function (el) { if (el.__tl) el.__tl.kill(); });
    }
    node.replaceChildren.apply(node, fresh);
    // Сначала вернуть отложенное содержимое, затем раскрытые внутри планы.
    node.querySelectorAll(".crate").forEach(function (c) {
      if (folds.has(c.dataset.key)) c.open = folds.get(c.dataset.key);
      if (c.open) c.__populate();
    });
    node.querySelectorAll("[data-key]").forEach(function (d) {
      if (d.tagName === "DETAILS" && folds.has(d.dataset.key)) d.open = folds.get(d.dataset.key);
      if (target && target.dataset.key === d.dataset.key) {
        var replacement = d.tagName === focus.tagName ? d : d.querySelector(focus.tagName);
        if (replacement) replacement.focus({ preventScroll: true });
      }
    });
    node.__d2kKey = key;
    return true;
  }
  function App(doc, win) {
    this.doc = doc;
    this.win = win;
    this.status = null;
    this.catalogRevision = null;
    this.lastPoll = 0;
    this.lastUpdatePoll = null;
    this.received = 0;
    this.samples = [];
    this.lastOk = 0;
    this.failed = false;
    this.pending = null;
    this.armed = null;
    this.filter = "";
    this.protocol = "";
    this.flowState = "";
    this.flash = null;
    this.$ = function (id) { return doc.getElementById(id); };
  }

  // Местный календарь пользователя, как и время снимка в шапке.
  // Оформление не зависит от сети и не меняет сохранённую тему.
  App.prototype.updateSeason = function (date) {
    var month = date.getMonth(), day = date.getDate();
    var winter = (month === 11 && day >= 25) || (month === 0 && day <= 10);
    if (this.winter === winter || !this.doc.documentElement) return;
    this.winter = winter;
    this.doc.documentElement.toggleAttribute("data-new-year", winter);
  };

  App.prototype.trackMastHeight = function () {
    var doc = this.doc, win = this.win;
    var mast = doc.querySelector && doc.querySelector(".mast");
    var root = doc.documentElement;
    if (!mast || !root || !root.style || !root.style.setProperty) return;
    var update = function () {
      root.style.setProperty("--mast-offset", Math.ceil(mast.getBoundingClientRect().height) + "px");
    };
    update();
    if (win.ResizeObserver) {
      this.mastObserver = new win.ResizeObserver(update);
      this.mastObserver.observe(mast);
    } else { win.addEventListener("resize", update); }
  };

  App.prototype.start = function () {
    var self = this, doc = this.doc, win = this.win;
    this.updateSeason(new Date());
    this.trackMastHeight();
    if (doc.documentElement) this.setupShell();
    var input = this.$("filter");
    input.addEventListener("input", function () {
      self.filter = input.value.trim().toLowerCase();
      self.renderCatalog();
    });
    doc.addEventListener("visibilitychange", function () {
      if (doc.hidden) {
        self.loadInterrupted = true;
        self.stopAutoMotion();
        if (Motion.g) Motion.g.killTweensOf(self.$("update-state"));
        var state = self.$("update-state");
        if (state && state.style) { state.style.opacity = ""; state.style.transform = ""; }
      } else {
        self.updateSeason(new Date());
        self.poll();
        self.pollUpdates();
      }
    });
    this.poll();
    this.initPolicies();
    this.initUpdates();
    this.checkUpdates(false);
    win.setInterval(function () { if (!doc.hidden) self.poll(true); }, POLL_MS);
    win.setInterval(function () { if (!doc.hidden) self.pollUpdates(true); }, POLL_MS);
    win.setInterval(function () { self.tick(); }, 1000);
  };

  App.prototype.poll = function (scheduled) {
    var self = this;
    if (this.inflight) return;
    var idle = this.m && !this.m.hunting &&
      (!this.m.snap.engine_running || this.m.linked) &&
      this.m.snap.control_state !== "running" && !this.pending && !this.failed;
    if (scheduled && idle && Date.now() - this.lastPoll < IDLE_POLL_MS) return;
    this.lastPoll = Date.now();
    this.inflight = true;
    if (this.doc.documentElement) this.$("refresh").setAttribute("aria-busy", "true");
    var ctrl = typeof AbortController === "function" ? new AbortController() : null;
    var timer = this.win.setTimeout(function () { if (ctrl) ctrl.abort(); }, 5000);
    var url = "/api/status" + (this.catalogRevision ? "?catalog_revision=" + encodeURIComponent(this.catalogRevision) : "");
    this.win.fetch(url, { cache: "no-store", signal: ctrl ? ctrl.signal : undefined })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(function (data) {
        if (data.catalog_unchanged === true) {
          if (!self.status || !self.status.knowledge || !data.knowledge ||
              !data.catalog_revision || data.catalog_revision !== self.status.catalog_revision) {
            throw new Error("catalog cache mismatch");
          }
          data.knowledge.boxes = self.status.knowledge.boxes;
          data.knowledge.groups = self.status.knowledge.groups;
        }
        self.catalogRevision = typeof data.catalog_revision === "string" ? data.catalog_revision : null;
        self.status = data;
        self.received = Date.now();
        self.lastOk = self.received;
        self.failed = false;
        self.render();
      })
      .catch(function () {
        self.catalogRevision = null;
        self.loadInterrupted = true;
        self.failed = true;
        self.renderNotice();
      })
      .then(function () {
        self.win.clearTimeout(timer);
        self.inflight = false;
        if (self.doc.documentElement) self.$("refresh").removeAttribute("aria-busy");
      });
  };

  /* Автообновление: состояние — файл d2k-update.sh (GET /api/update), действия —
     команды службы, как у кнопок движка. Установка перезапускает и панель. */
  function scheduleDial(doc) {
    var svg = svgEl(doc, "svg", {viewBox: "0 0 440 230", "aria-hidden": "true"}, "drawing");
    var defs = svg.appendChild(svgEl(doc, "defs", {}));
    var cycle = svgPaint(defs, "dial-rim", ["#5287de","#a18bd2","#f6ba5a","#e98961","#5876c0"]);
    function point(r, h) {
      var a = Math.PI * h / 24;
      return [(220 - Math.cos(a) * r).toFixed(2), (206 - Math.sin(a) * r).toFixed(2)].join(" ");
    }
    function arc(r, begin, end) {
      return "M" + point(r, begin) + "A" + r + " " + r + " 0 0 1 " + point(r, end);
    }
    plate(svg, arc(145,0,24), "none", "var(--line)", 1.25);
    plate(svg, arc(170,0,24), "none", "var(--line)", 2.5);
    plate(svg, arc(170,0,24), "none", cycle, 2.5).setAttribute("class","dial-rim");
    for (var side = 0; side < 2; side++) {
      var part = plate(svg, arc(170,0,24), "none", cycle, 2.5);
      part.setAttribute("class", "dial-lit");
      part.setAttribute("pathLength", 180);
      part.setAttribute("opacity", 0);
    }
    var small = "", large = "";
    for (var i = 0; i <= 144; i++) {
      var major = i % 6 === 0;
      var tick = "M" + point(major ? 148 : 158,i/6) + "L" + point(165,i/6);
      if (major) large += tick; else small += tick;
      if (i % 18 === 0) {
        var xy = point(192,i/6).split(" ");
        var t = svgEl(doc, "text", {x:xy[0],y:+xy[1]+5,"text-anchor":"middle",fill:"var(--muted)"});
        t.textContent = String(i/6).padStart(2,"0");
        svg.appendChild(t);
      }
    }
    plate(svg, small,"none","var(--quiet)",1).setAttribute("opacity",".65");
    plate(svg, large,"none","var(--muted)",1.45);
    var range = svg.appendChild(svgEl(doc, "g", {}, "dial-window"));
    plate(range, arc(174,3,5) + "L" + point(126,5) + "A126 126 0 0 0 " + point(126,3) + "Z",
      "var(--signal)").setAttribute("opacity",".22");
    plate(range,arc(170,3,5),"none","var(--signal)",5.5);
    [3,5].forEach(function (h) { plate(range, "M" + point(126,h) + "L" + point(176,h), "none","var(--signal)",2); });
    var travel = plate(svg,arc(142,0,24),"none","var(--signal)",2.2);
    travel.setAttribute("class", "dial-delta");
    travel.setAttribute("pathLength", 1440);
    var saved = svg.appendChild(svgEl(doc,"g",{}, "dial-mark"));
    plate(saved,"M43 206H88", "none","var(--muted)",2);
    saved.appendChild(svgEl(doc,"circle",{cx:50,cy:206,r:5,fill:"var(--muted)",stroke:"var(--canvas)","stroke-width":2}));
    var hand = svg.appendChild(svgEl(doc,"g",{}, "dial-hand"));
    plate(hand,"M50 206H92", "none","var(--signal)",3).setAttribute("stroke-linecap", "round");
    var grip = hand.appendChild(svgEl(doc,"g",{transform:"translate(50 206)"}, "dial-grip"));
    grip.appendChild(svgEl(doc,"circle",{r:18,fill:"var(--signal)",opacity:".16"}));
    grip.appendChild(svgEl(doc,"circle",{r:10,fill:"var(--signal)",stroke:"var(--canvas)","stroke-width":2}));
    grip.appendChild(svgEl(doc,"circle",{r:3.5,fill:"var(--canvas)"}));
    // Огоньки идут по окружности шкалы. Обрезаем их шлейф у отметок 00 и 24.
    var glow = svgPaint(defs, "dial-halo", [["var(--dial-light)",.85],["var(--dial-light)",.24,.38],["var(--dial-light)",0]], "radial");
    var streak = svgPaint(defs, "dial-tail", [["var(--dial-light)",0],["var(--dial-light)",.5,.65],["var(--dial-light)",1]], "down");
    var limit = defs.appendChild(svgEl(doc, "clipPath", {id:"dial-limits"}));
    limit.appendChild(svgEl(doc,"rect",{width:440,height:207}));
    var lights = svg.appendChild(svgEl(doc, "g", {"clip-path":"url(#dial-limits)"}, "dial-lights"));
    for (var k = 0; k < 2; k++) {
      var ray = lights.appendChild(svgEl(doc, "g", {opacity:0}, "dial-ray"));
      var star = ray.appendChild(svgEl(doc, "g", {transform:"translate(50 206)"}));
      plate(star, "M0 0A170 170 0 0 1 7.4 -49.6", "none", streak, 3.4).setAttribute("class","dial-tail");
      star.appendChild(svgEl(doc, "circle", {r:16,fill:glow}));
      star.appendChild(svgEl(doc, "circle", {r:3.1,fill:"var(--dial-light)"}));
      star.appendChild(svgEl(doc, "circle", {r:1.9,fill:"#fffdf3"}));
    }

    // Зона жеста перекрывает шкалу и деления, центр оставляем для прокрутки.
    var touch = plate(svg,"M50 219V206A170 170 0 0 1 390 206V219","none","transparent",76);
    touch.setAttribute("class", "dial-touch");
    return svg;
  }

  function releaseDrawing(doc) {
    var svg = svgEl(doc,"svg",{viewBox:"0 -24 160 170","aria-hidden":"true"},"drawing");
    var defs = svg.appendChild(svgEl(doc,"defs",{}));
    var face = svgPaint(defs,"release-face",["#d3dce7","#8391a1","#c6d4e3","#66778b"],"diag");
    var base = svgPaint(defs,"release-base",["#3e4958","#222d37","#101621"],"down");
    var label = svgPaint(defs,"release-label",["#414a59","#171d28"],"diag");
    var edge = svgPaint(defs,"release-edge",["#465362","#adbcd1","#7c8a9b"],"down");
    var amber = svgPaint(defs,"release-contacts",["#e6a051","#ffd895","#c97731"],"down");
    var glow = svgPaint(defs,"release-halo",[["var(--signal)",.25],["var(--signal)",0]],"radial");
    var sweep = svgPaint(defs,"release-reader",[["#8fcfff",0],["#8fcfff",.3,.8],["#d7f8ff",.98,.92],["#8fcfff",0]],"down");
    svg.appendChild(svgEl(doc,"ellipse",{cx:79,cy:56,rx:91,ry:74,fill:glow},"release-aura"));
    var clip = defs.appendChild(svgEl(doc,"clipPath",{id:"release-mask"}));
    plate(clip,"M4 1H91L106 17V109L101 115H3L0 112V5Z","#fff");
    // Карта шириной с прорезь. Нижний край скрыт за передней
    // кромкой считывателя при любом положении анимации.
    var slot = defs.appendChild(svgEl(doc, "clipPath", {id:"release-slot"}));
    plate(slot, "M0-50H160V80L0 103.67Z", "#fff");
    var tray = svg.appendChild(svgEl(doc,"g",{}));
    var opening = svg.appendChild(svgEl(doc,"g",{"clip-path":"url(#release-slot)"}));
    var cradle = opening.appendChild(svgEl(doc,"g",{},"release-carrier"));
    var cart = cradle.appendChild(svgEl(doc,"g",{transform:"matrix(.82 -.12 0 .94 33 23)"}, "cartridge"));
    plate(cart,"M1 5L-5 8L-5 112L1 119H105L111 113V20L93 2Z",base,"#748393",1);
    plate(cart,"M4 1H91L106 17V109L101 115H3L0 112V5Z",face,"#d4dde5",1);
    plate(cart,"M9 2H86L96 14V67H9Z",label,"#536071",.9);
    plate(cart,"M9 2H21V67H9Z","#f26839");
    cart.appendChild(svgEl(doc,"use",{href:"#d2k-glyph",color:"#f7f9ff",transform:"translate(26 21) scale(.72)"}));
    plate(cart,"M34 52H62M67 52h4m3 0h1m3 0h9", "none","#93a1b2",1.7);
    plate(cart,"M12 76H96L94 109H13Z",label,"#d1d9e4",1);
    for (var x=18;x<92;x+=8) {
      cart.appendChild(svgEl(doc,"rect",{x:x-2.65,y:84,width:5.3,height:20,rx:.6,fill:amber}));
      var pin = plate(cart,"M"+x+" 84v20","none","#fff6ce",5.3);
      pin.setAttribute("class","release-pin");
      pin.style.setProperty("--wait", (x-18)*8 + "ms");
    }
    var lens = cart.appendChild(svgEl(doc,"g",{"clip-path":"url(#release-mask)"}));
    lens.appendChild(svgEl(doc,"rect",{x:0,y:-30,width:106,height:30,fill:sweep},"release-scan"));
    plate(tray,"M11 93L125 76L143 90V123L32 140L11 127Z",base,"#79889d",.9);
    plate(tray,"M11 93L125 76L143 90L32 107Z",edge);
    plate(tray,"M24 93L121 79L128 85L32 99Z","#121821");
    plate(tray,"M32 107L143 90V123L32 140Z",label,"#758394",.8);
    plate(tray,"M32 107L143 90","none","#d6e1f2",1.5);
    plate(tray,"M42 121l21-3m5-.8 5-.7","none","currentColor",3).setAttribute("class","release-led");
    // Оставляем место для круглых концов на ребре. Ограничиваем и свечение
    // после фильтра, в том числе вдоль скошенного правого угла.
    var rim = defs.appendChild(svgEl(doc,"clipPath",{id:"release-rim"}));
    plate(rim,"M32.5 90.5L125 76.6L142.5 90.2V122.6L32.5 139.5Z","#fff");
    var strip = tray.appendChild(svgEl(doc,"g",{"clip-path":"url(#release-rim)"}));
    var rail = plate(strip,"M34.5 106.62L140.5 90.38","none","currentColor",2.5);
    rail.setAttribute("class","release-pulse");
    rail.setAttribute("pathLength",1000);
    for(var j=0;j<7;j++) plate(tray,"M"+(101+j*5)+" "+(108-j*.76)+"v12","none","#0a111a",2.4);
    return svg;
  }

  function scheduleMinutes(time) {
    return validUpdateTime(time) ? Number(time.slice(0, 2)) * 60 + Number(time.slice(3)) : 240;
  }

  function formatMinutes(minutes) {
    return String(Math.floor(minutes / 60)).padStart(2, "0") + ":" + String(minutes % 60).padStart(2, "0");
  }

  // Деления 00 и 24 ограничивают сутки роутера. Правая граница
  // выбирает последнюю минуту этих суток. Часовой пояс браузера не нужен.
  function minuteAt(x, y) {
    var angle = Math.atan2(Math.max(0, 206 - y), 220 - x);
    var m = Math.round(angle * 1440 / Math.PI);
    // Один экранный пиксель на узком циферблате даёт несколько минут.
    // Клавиатура и точный ввод работают без привязки к делениям.
    var hour = Math.round(m / 60) * 60;
    if (Math.abs(hour - m) <= 5) m = hour;
    return Math.min(1439, Math.max(0, m));
  }

  // Поле и шкала редактируют один черновик. Опрос меняет только
  // подтверждённую отметку. Команда отправляется кнопкой сохранения.
  App.prototype.showTime = function () {
    var input = this.$("update-time"), track = this.$("schedule-track");
    if (!input) return;
    var raw = (this.updateStatus || {}).auto_time;
    var saved = validUpdateTime(raw) ? raw : "";
    var draft = validUpdateTime(input.value) && input.value !== saved;
    if (saved && input.value === saved) this.timeEdited = false;
    var cancel = this.$("update-time-revert");
    this.$("update-time-save").disabled = input.disabled || !draft;
    this.$("update-time-default").hidden = !saved || draft;
    this.$("update-time-default").disabled = input.disabled;
    if (cancel) {
      cancel.hidden = !draft;
      cancel.disabled = input.disabled;
    }
    if (!track) return;
    var dial = this.$("schedule-dial");
    if (!dial) return;
    var notice = this.$("time-confirm");
    if (this.confirmedTime !== saved || draft) this.confirmedTime = null;
    if (notice) write(notice, this.confirmedTime === saved ? "Сохранено" : "");
    var pinned = scheduleMinutes(saved), value = draft ? scheduleMinutes(input.value) : pinned;
    var disabled = track.hidden || input.disabled;
    var sending = this.updatePending && this.updatePending.action.indexOf("time-") === 0;
    track.setAttribute("data-draft", String(draft));
    track.style.setProperty("--choice", value / 8 + "deg");
    track.style.setProperty("--delta", Math.abs(value - pinned));
    track.style.setProperty("--start", -Math.min(value, pinned));
    write(this.$("dial-draft"), sending ? "Сохраняем…" : "Не сохранено");
    write(this.$("dial-preview"), draft ? input.value : "");
    dial.tabIndex = disabled ? -1 : 0;
    dial.setAttribute("aria-disabled", String(disabled));
    dial.setAttribute("aria-valuenow", value);
    dial.setAttribute("aria-valuetext", draft ? input.value + ", не сохранено" :
      saved || "С 03:00 до 05:00. Выберите точное время");
  };

  App.prototype.setupTimeDial = function (dial, time) {
    var app = this, drag = null, doc = dial.ownerDocument;
    function edit(value) {
      if (time.value === value) return;
      time.value = value;
      app.timeEdited = true;
      app.showTime();
    }
    function reset() {
      var value = (app.updateStatus || {}).auto_time;
      time.value = validUpdateTime(value) ? value : "";
      app.timeEdited = false;
      app.showTime();
    }
    function aim(e) {
      var r = drag.bounds;
      if (!r.width || !r.height || time.disabled) return;
      var x = (e.clientX - r.left) * 440 / r.width;
      var y = (e.clientY - r.top) * 230 / r.height;
      if (Math.hypot(x - 220, Math.max(0, 206 - y)) > 35) edit(formatMinutes(minuteAt(x, y)));
    }
    function finish(undo) {
      var previous = drag;
      if (!previous) return;
      drag = null;
      doc.removeEventListener("pointermove", move, true);
      doc.removeEventListener("pointerup", release, true);
      doc.removeEventListener("pointercancel", cancel, true);
      app.win.removeEventListener("blur", leave);
      dial.removeAttribute("data-drag");
      if (dial.hasPointerCapture(previous.id)) dial.releasePointerCapture(previous.id);
      if (undo) {
        time.value = previous.value;
        app.timeEdited = previous.edited;
        app.showTime();
      }
    }
    dial.addEventListener("pointerdown", function (e) {
      if (time.disabled || drag || e.button !== 0 || !e.isPrimary || !e.target.closest(".dial-touch")) return;
      e.preventDefault();
      dial.focus({preventScroll:true});
      drag = { id:e.pointerId, value:time.value, edited:app.timeEdited, bounds:dial.getBoundingClientRect() };
      // Захват может пропасть и без pointercancel. До отпускания
      // следим за этим указателем на документе, включая выход за дугу.
      doc.addEventListener("pointermove", move, true);
      doc.addEventListener("pointerup", release, true);
      doc.addEventListener("pointercancel", cancel, true);
      app.win.addEventListener("blur", leave);
      dial.setPointerCapture(e.pointerId);
      dial.setAttribute("data-drag","true");
      aim(e);
    });
    function move(e) {
      if (e.pointerId !== drag.id) return;
      if (e.pointerType === "mouse" && !(e.buttons & 1)) finish(false);
      else aim(e);
    }
    function release(e) {
      if (e.pointerId !== drag.id) return;
      aim(e);
      finish(false);
    }
    function cancel(e) { if (e.pointerId === drag.id) finish(true); }
    function leave() { finish(false); }
    dial.addEventListener("keydown", function (e) {
      if (time.disabled || e.altKey || e.metaKey || e.ctrlKey) return;
      if (e.key === "Escape") {
        e.preventDefault();
        if (drag) finish(true); else reset();
        return;
      }
      if (drag) return;
      var current = scheduleMinutes(time.value);
      var step = e.shiftKey ? 15 : 1;
      var move = { ArrowRight:step, ArrowUp:step, ArrowLeft:-step, ArrowDown:-step,
        PageUp:60, PageDown:-60, Home:-current, End:1439-current };
      if (!Object.prototype.hasOwnProperty.call(move, e.key)) return;
      e.preventDefault();
      edit(formatMinutes(Math.min(1439,Math.max(0,current+move[e.key]))));
    });
    this.$("update-time-revert").addEventListener("click", function () {
      reset();
      dial.focus({preventScroll:true});
    });
  };

  App.prototype.initUpdates = function () {
    var self = this;
    if (!this.$("updates-body") || this.updatesInitialized) return;
    this.updatesInitialized = true;
    var dial = this.$("schedule-dial"), artwork = this.$("release-art");
    if (dial) dial.appendChild(scheduleDial(this.doc));
    if (artwork) {
      artwork.appendChild(releaseDrawing(this.doc));
      watchArt(artwork);
    }
    this.$("update-check").addEventListener("click", function () { return self.checkUpdates(true); });
    this.$("update-install").addEventListener("click", function () {
      if (self.$("update-install").disabled) return;
      return self.updateCommand("install");
    });
    this.$("update-auto").addEventListener("change", function () {
      return self.updateCommand(self.$("update-auto").checked ? "auto-on" : "auto-off");
    });
    var time = this.$("update-time");
    if (time) {
      if (dial) this.setupTimeDial(dial, time);
      time.addEventListener("input", function () {
        self.timeEdited = true;
        self.showTime();
      });
      this.$("update-time-save").addEventListener("click", function () {
        if (validUpdateTime(time.value)) return self.updateCommand("time-" + time.value);
      });
      this.$("update-time-default").addEventListener("click", function () {
        return self.updateCommand("time-default");
      });
    }
  };

  var POLICY_APPLIED = "Выбранная политика применена к движку.";

  function policyView(data, id, except, phase) {
    if (!data || typeof id !== "string") return null;
    if (!id && typeof data.selected_id !== "string" && phase !== "draft") return null;
    var group = id && list(data.policies).find(function (p) { return p.id === id; });
    if (id && !group) return null;
    var match = id === data.selected_id && (!id || !!data.exclude === except);
    var state = phase || (!match ? "draft" : data.applied === true ? "applied" : "saved");
    var name = id && (str(group.name) || id), rest = "Остальные устройства";
    return { state: state, selection: !id ? "all" : except ? "except" : "only",
      through: !id ? "Все устройства" : except ? rest : name,
      outside: !id ? "" : except ? name : rest };
  }

  App.prototype.drawPolicy = function () {
    var area = this.$("policy-map");
    if (!area || !area.dataset) return;
    var phase = this.policyBusy ? "waiting" : this.policyPhase;
    var select = this.$("policy-select");
    var scope = policyView(this.policyData, select.selectedIndex === -1 ? null : select.value, this.$("policy-mode").value === "except", phase);
    area.hidden = !scope;
    if (scope && scope.state === "applied") {
      var status = POLICY_APPLIED;
      if (this.lost || (this.m && !this.m.linked)) {
        // Новый снимок не подтверждает, какую политику применил движок.
        // Снять пометку можно по следующему ответу /api/policies.
        this.policyPhase = scope.state = "saved";
        status = "Политика сохранена. Обновите список, чтобы проверить её применение к движку.";
      } else if (!this.m) {
        scope.state = "waiting";
        status = "Ожидаем снимок движка…";
      }
      if (this.policyData.controls_enabled) write(this.$("policy-status"), status);
    }
    var form = this.$("policy-form"), badge = this.$("policy-preview");
    var label = scope && { draft: "Не сохранено", waiting: "Ожидание", saved: "В настройках", unknown: "Не подтверждено" }[scope.state];
    badge.hidden = !label;
    write(badge, label || "");
    if (!scope) { form.removeAttribute("data-state"); return; }
    var art = this.$("policy-art");
    if (!art.firstChild) {
      art.appendChild(policyDrawing(this.doc));
      watchArt(art);
    }
    var old = area.dataset.selection, oldGroup = this.$("policy-through").textContent;
    form.dataset.state = area.dataset.state = scope.state;
    area.dataset.selection = scope.selection;
    write(this.$("policy-through"), scope.through);
    write(this.$("policy-outside"), scope.outside);
    this.$("outside-row").hidden = !scope.outside;
    if (old && (scope.selection !== old || scope.through !== oldGroup) && Motion.on() && this.page === "policies") {
      // При изменении маршрута начинаем с контактов устройств, без
      // остатка импульса от предыдущего выбора на выходе платы.
      if (art.getAnimations) art.getAnimations({subtree:true}).forEach(function (a) {
        if (/^board-/.test(a.animationName)) a.currentTime = 0;
      });
    }
  };

  // Вне экрана не перерисовываем декоративные слои платы и картриджа.
  function watchArt(node) {
    if (!global.IntersectionObserver) return;
    var view = new global.IntersectionObserver(function (entries) {
      node.toggleAttribute("data-away", !entries[entries.length - 1].isIntersecting);
    });
    view.observe(node);
  }

  // Две условные группы устройств. Верхняя обозначает выбранную политику,
  // нижняя — остальные устройства. Числа подключённых клиентов в снимке нет.
  function policyDrawing(doc) {
    var svg = svgEl(doc, "svg", { viewBox: "0 0 470 200", "aria-hidden": "true" }, "drawing");
    var defs = svg.appendChild(svgEl(doc, "defs", {}));
    var metal = svgPaint(defs, "pcb-metal", ["#505a67","#c2cdda","#eef4fb","#738294","#b8c5d8"],"diag");
    var lid = svgPaint(defs, "pcb-lid", ["#5c6876","#2a3039","#161c25","#2e3741"],"diag");
    var glass = svgPaint(defs, "pcb-screen", ["#142131","#384960","#1e2632"],"diag");
    var cobalt = svgPaint(defs, "pcb-net", ["#e0f3ff","#609fe5","#6e6da5"],"diag");
    var glow = svgPaint(defs, "pcb-glow", [["var(--signal)",.2],["var(--signal)",0]],"radial");
    function rect(parent, x,y,w,h,r,fill,edge) {
      parent.appendChild(svgEl(doc, "rect", { x:x,y:y,width:w,height:h,rx:r,fill:fill,stroke:edge || "none" }));
    }
    // Трассы заканчиваются у соответствующего контакта платы.
    var lines = [
      ["in-a", "M88 48H129Q137 48 144 55L157 68Q164 75 173 75H201"],
      ["in-b", "M88 151H129Q137 151 144 144L157 131Q164 124 173 124H201"],
      ["out-a", "M88 48H110Q120 48 126 42L145 23Q151 17 162 17H341Q350 17 356 24L410 78"],
      ["out-b", "M88 151H110Q120 151 126 157L145 176Q151 182 162 182H341Q350 182 356 175L410 121"],
      ["result", "M307 100H394"]
    ];
    lines.forEach(function (entry) {
      var rail = svg.appendChild(svgEl(doc, "g", {}, "policy-rail " + entry[0]));
      [-4,0,4].forEach(function (dy) {
        var line = plate(rail, entry[1], "none", "currentColor", dy ? .85 : 2);
        line.setAttribute("transform", "translate(0 " + dy + ")");
        line.setAttribute("class", "selected-trace");
      });
      ["board-light", "board-tip"].forEach(function (name) {
        var pulse = plate(rail, entry[1], "none", "currentColor", name === "board-tip" ? 3 : 3.8);
        pulse.setAttribute("pathLength", 1000);
        pulse.setAttribute("class", name);
      });
    });

    // Корпус дисплея и переносное устройство.
    var pc = svg.appendChild(svgEl(doc,"g",{}, "device desktop"));
    plate(pc,"M39 62H59L61 75H70V78H27V75H37Z",metal);
    rect(pc,7,18,84,49,4,metal,"#6c7786");
    rect(pc,9,20,80,44,3,"#141a21");
    rect(pc,11,22,76,40,1,glass);
    var phone = svg.appendChild(svgEl(doc,"g",{}, "device handset"));
    rect(phone,21,107,58,81,7,metal,"#616e7f");
    rect(phone,23,109,54,77,6,"#151c26");
    rect(phone,25,111,50,73,5,glass);
    rect(phone,43,113,14,3,1.5,"#12161e");
    rect(phone,41,180,18,1.5,1,"#9aafc7");
    [pc,phone].forEach(function (device, i) {
      var waves = device.appendChild(svgEl(doc, "g", { transform: i ? "translate(28 142) scale(.58 .87)" : "translate(12 35)" }));
      var layer = waves.appendChild(svgEl(doc, "g", {}, "board-wave"));
      for (var j=0;j<9;j++) {
        var y = j * 2;
        plate(layer,"M1 " + y + "C23 " + (y+17) + " 36 " + (23-y*2) + " 73 " + y, "none", "currentColor", 1);
      }
      var y0 = i ? 151 : 48;
      device.appendChild(svgEl(doc,"circle",{ cx:91,cy:y0,r:4.7,fill:"var(--canvas)",stroke:"currentColor","stroke-width":1.5 }));
      device.appendChild(svgEl(doc,"circle",{ cx:91,cy:y0,r:2.2,fill:"currentColor" }));
    });

    svg.appendChild(svgEl(doc,"circle",{cx:254,cy:100,r:85,fill:glow}, "board-aura"));
    var chip = svg.appendChild(svgEl(doc,"g",{transform:"translate(254 100)"}));
    for (var side=0; side<4; side++) {
      var pins = chip.appendChild(svgEl(doc,"g",{transform:"rotate(" + side*90 + ")"}));
      for (var x=-36;x<=36;x+=6) rect(pins,x-1.6,-55,3.2,11,1,metal);
    }
    var contacts = chip.appendChild(svgEl(doc,"g",{},"board-contacts"));
    plate(contacts, "M-55-24h11","none","var(--pass)",3.4).setAttribute("class","in-a");
    plate(contacts, "M-55 24h11","none","var(--pass)",3.4).setAttribute("class","in-b");
    plate(contacts, "M44 0h11","none","var(--pass)",3.4);
    rect(chip,-47,-47,94,94,7,"#10161e","#818da1");
    rect(chip,-43,-43,86,86,5,lid,"#303846");
    rect(chip,-39,-39,78,78,3,lid,"#56606d");
    chip.appendChild(svgEl(doc,"use",{href:"#d2k-glyph",color:"#f7fafc",transform:"translate(-31 -11) scale(.7)"}));
    plate(chip,"M-29 25h10m4 0h5", "none", "var(--signal)", 2.3);
    plate(chip,"M-29-28h6m3 0h3m2 0h3m26 53h13", "none", "#93a2b4",1.35);

    var globe = svg.appendChild(svgEl(doc, "g", { transform: "translate(430 100) rotate(-19)", fill:"none", stroke:cobalt,"stroke-width":1.3 }));
    globe.appendChild(svgEl(doc,"circle",{cx:0,cy:0,r:34,fill:"var(--canvas)","stroke-width":2.5}));
    // Меридианы на видимой полусфере. При остановке остаётся готовая сетка.
    [-.76,-.38,0,.38,.76].forEach(function (k, i) {
      var meridian = plate(globe,"M0-34A34 34 0 0 1 0 34","none",cobalt,1.25);
      meridian.setAttribute("class", "meridian");
      meridian.setAttribute("transform","scale(" + k + " 1)");
      meridian.style.setProperty("--longitude", -i * 2.8 + "s");
    });
    plate(globe,"M-34 0H34M-29-17Q0-7 29-17M-29 17Q0 7 29 17M-19-28Q0-22 19-28M-19 28Q0 22 19 28","none",cobalt,1.25);
    globe.appendChild(svgEl(doc, "circle", {r:34, stroke:"var(--thread-1)","stroke-width":2.2}, "board-receive"));
    return svg;
  }

  App.prototype.initPolicies = function () {

    var self = this, form = this.$("policy-form");
    if (!form) return;
    form.addEventListener("submit", function (e) { e.preventDefault(); self.applyPolicy(); });
    function edited() {
      self.policyPhase = "draft";
      if (!self.$("policy-select").value) self.$("policy-mode").value = "only";
      self.$("policy-status").textContent = "Изменения не сохранены. Чтобы применить выбор, нажмите «Сохранить и применить».";
      self.renderPolicyControls();
    }
    this.$("policy-select").addEventListener("change", edited);
    this.$("policy-mode").addEventListener("change", edited);
    this.$("policy-refresh").addEventListener("click", function () { self.loadPolicies(); });
    this.loadPolicies();
  };

  App.prototype.renderPolicyControls = function () {
    if (!this.$("policy-form")) return;
    var s = this.m && this.m.snap || {}, busy = !!this.policyBusy || s.control_state === "running" || !!this.pending;
    this.$("policy-select").disabled = busy || !this.policyData || !this.policyData.controls_enabled;
    var select = this.$("policy-select");
    this.$("policy-mode-field").hidden = !select.value;
    this.$("policy-mode").disabled = select.disabled || !select.value;
    this.$("policy-apply").disabled = busy || !this.policyData || !this.policyData.controls_enabled || s.mode === "off";
    this.$("policy-refresh").disabled = busy;
    this.$("policy-form").setAttribute("aria-busy", this.policyBusy ? "true" : "false");
    this.drawPolicy();
  };

  App.prototype.loadPolicies = function (requestedId) {
    var self = this, watch = typeof requestedId === "string";
    if (!this.$("policy-form") || this.policyLoading) return Promise.resolve();
    this.policyLoading = true;
    if (!watch) { this.policyBusy = true; this.$("policy-status").textContent = "Получаем политики роутера…"; }
    this.renderPolicyControls();
    return this.updateRequest("/api/policies", false).then(function (reply) {
      if (!reply.ok || !Array.isArray(reply.data.policies)) throw Error(reply.data.message || "Не удалось прочитать политики. Обновите список.");
      var data = reply.data;
      self.policyData = data;
      var changed = watch && (typeof data.selected_id !== "string" || (data.exclude ? "!" : "") + data.selected_id !== requestedId);
      self.policyPhase = changed || (watch && data.apply_state !== "done") ? "saved" : "";
      if (!watch || changed) {
        var select = self.$("policy-select");
        while (select.firstChild) select.removeChild(select.firstChild);
        function option(value, text) { var o = self.doc.createElement("option"); o.value = value; o.textContent = text; select.appendChild(o); }
        option("", "Все устройства");
        var found = typeof data.selected_id === "string";
        data.policies.forEach(function (p) { option(p.id, p.name === p.id ? p.name : p.name + " (" + p.id + ")"); });
        if (!found) option(data.selected, "Недоступная или неоднозначная политика: " + data.selected);
        select.value = found ? data.selected_id : data.selected;
        self.$("policy-mode").value = data.exclude ? "except" : "only";
        self.$("policy-status").textContent = !found ? "Сохранённая политика не найдена или неоднозначна. D2K не должен обрабатывать устройства; выберите существующую политику." : !data.controls_enabled ? "Панель работает только для просмотра." : data.applied === true ? POLICY_APPLIED : "Выбор прочитан из конфигурации. Применение к движку пока не подтверждено.";
      }
      if (changed) {
        self.policyBusy = false;
        self.$("policy-status").textContent = "Сохранённый выбор изменился во время применения. Список обновлён.";
      } else if (watch) {
        if (data.apply_state === "running") {
          if (Date.now() > self.policyDeadline) throw Error("Политика сохранена, но результат применения пока неизвестен. Обновите список и проверьте диагностику.");
          self.win.setTimeout(function () { self.loadPolicies(requestedId); }, 1000);
          return;
        }
        self.policyBusy = false;
        self.$("policy-status").textContent = data.apply_state === "done" && data.applied === true ? POLICY_APPLIED : data.apply_state === "failed" || data.apply_state === "timeout" ? "Политика сохранена, но перезапуск завершился ошибкой. Повторите применение и проверьте диагностику." : "Политика сохранена; применение к движку пока не подтверждено. Повторите применение или проверьте диагностику.";
      } else self.policyBusy = false;
    }).catch(function (error) {
      self.policyBusy = false;
      self.policyPhase = "unknown";
      if (!watch) self.policyData = null;
      self.$("policy-status").textContent = error.name === "TypeError" || error.name === "AbortError" ? "Нет связи с панелью. Обновите список и повторите попытку." : error.message || "Не удалось прочитать политики. Обновите список.";
    }).finally(function () { self.policyLoading = false; self.renderPolicyControls(); });
  };

  App.prototype.applyPolicy = function () {
    var self = this;
    if (this.$("policy-apply").disabled) return Promise.resolve();
    var id = this.$("policy-select").value;
    if (id && this.$("policy-mode").value === "except") id = "!" + id;
    this.policyBusy = true;
    this.$("policy-status").textContent = "Сохраняем политику и перезапускаем движок…";
    this.renderPolicyControls();
    return this.updateRequest("/api/policies", true, { "X-D2K-Policy": id }).then(function (reply) {
      if (!reply.ok) throw Error(reply.data.message || "Не удалось применить политику. Обновите список и повторите попытку.");
      self.policyDeadline = Date.now() + 65000;
      self.$("policy-status").textContent = "Политика сохранена. Ожидаем применения к движку…";
      self.win.setTimeout(function () { self.loadPolicies(id); }, 500);
    }).catch(function (error) {
      self.policyBusy = false;
      self.policyPhase = "unknown";
      self.$("policy-status").textContent = error.name === "TypeError" || error.name === "AbortError" ? "Результат сохранения неизвестен. Обновите список перед повтором." : error.message || "Не удалось применить политику. Повторите попытку.";
      self.renderPolicyControls();
    });
  };

  App.prototype.updateRequest = function (path, post, headers) {
    var win = this.win, ctrl = typeof AbortController === "function" ? new AbortController() : null;
    var timer = win.setTimeout(function () { if (ctrl) ctrl.abort(); }, 5000);
    return win.fetch(path, {
      headers: post ? Object.assign({}, headers, { "X-D2K-Panel": "1" }) : headers, method: post ? "POST" : "GET", cache: "no-store", credentials: "same-origin",
      signal: ctrl ? ctrl.signal : undefined
    }).then(function (r) {
      return r.json().then(function (data) { return { ok: r.ok, code: r.status, data: data || {} }; },
        function () { return { ok: false, code: r.status, data: {} }; });
    }).finally(function () { win.clearTimeout(timer); });
  };

  /* Без нажатия — только прочитать состояние: проверка по сети идёт ночью. */
  App.prototype.checkUpdates = function (force) {
    return force ? this.updateCommand("check") : this.pollUpdates();
  };

  function validUpdateTime(value) {
    return /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(value);
  }

  App.prototype.stopAutoMotion = function () {
    if (!this.autoMotion) return;
    this.autoMotion.forEach(function (effect) { effect.cancel(); });
    this.autoMotion = null;
  };

  // Запускается только после ответа службы с новым режимом. Два огонька
  // выходят из выбранного часа или одновременно возвращаются к нему.
  App.prototype.showAutoMotion = function (on) {
    var dial = this.$("schedule-dial");
    if (!dial || !dial.animate || !Motion.on() || this.doc.hidden || this.page !== "updates") return;
    var angle = Number(dial.getAttribute("aria-valuenow")) / 8;
    var reach = Math.max(angle, 180 - angle), duration = 980;
    var effects = this.autoMotion = [], easing = "cubic-bezier(.34,.08,.36,1)";
    var arcs = dial.querySelectorAll(".dial-lit");
    if (on) effects.push(dial.querySelector(".dial-rim").animate([{opacity:.37},{opacity:.37}],duration));
    dial.querySelectorAll(".dial-ray").forEach(function (ray, i) {
      var end = i * 180, distance = Math.abs(end - angle);
      if (distance < 1) return;
      var ms = duration * Math.sqrt(distance / reach);
      // Длина полуокружности нормирована до 180. Граница яркого участка
      // проходит тот же угол с тем же ускорением, что и огонёк.
      function arcFrame(size, offset) {
        return { strokeDasharray: size + "px 360px", strokeDashoffset: ((i ? 0 : size) - angle) + "px",
          opacity: 1, offset: offset, easing: easing };
      }
      var frames = [arcFrame(on ? 0 : distance, 0), arcFrame(on ? distance : 0, 1)];
      if (ms < duration) frames.splice(1, 0, arcFrame(distance, on ? ms / duration : 1 - ms / duration));
      effects.push(arcs[i].animate(frames, duration));
      effects.push(ray.animate([
        { transform: "rotate(" + (on ? angle : end) + "deg)", opacity: 0 },
        { opacity: 1, offset: .045 },
        { opacity: 1, offset: .965 },
        { transform: "rotate(" + (on ? end : angle) + "deg)", opacity: 0 }
      ], { duration: ms, delay: on ? 0 : duration - ms, easing: easing }));
    });
    effects.push(dial.querySelector(".dial-grip circle").animate([
      { scale: "1", opacity: .43 }, { scale: "2", opacity: 0 }
    ], { duration: 630, delay: on ? 0 : duration - 140, easing: "ease-out" }));
    effects.push(this.$("dial-mode").animate([
      { transform: "translateY(" + (on ? 4 : -4) + "px)", opacity: .35 },
      { transform: "translateY(0)", opacity: 1 }
    ], { duration: 360, easing: "ease-out" }));
  };

  function installElapsed(pending) {
    return "Прошло " + clock(Date.now() - pending.at);
  }

  App.prototype.updateCommand = function (action) {
    var self = this;
    if (!this.$("updates-body") || this.updatePending) return Promise.resolve();
    this.stopAutoMotion();
    this.updatePending = { action: action, at: Date.now(), before: this.updateStatus || {} };
    this.updateMessage("");
    this.renderUpdates(this.updateStatus);
    return this.updateRequest("/api/control/update-" + action, true).then(function (reply) {
      if (!reply.ok) {
        self.updatePending = null;
        self.updateMessage(reply.code === 409 ? "Служба выполняет другую команду. Повторите через минуту." :
          reply.code === 403 ? "Управление разрешено только с этой панели." : "Команда не выполнена.", action);
      }
    }).catch(function () {
      /* Ответ на установку теряется законно: панель перезапускается. */
      if (action !== "install") { self.updatePending = null; self.updateMessage("Нет связи с панелью. Повторите позже.", action); }
    }).finally(function () {
      self.renderUpdates(self.updateStatus);
      return self.pollUpdates();
    });
  };

  App.prototype.updateMessage = function (text, action) {
    // У переключателя свой статус под шкалой. Текст над часами сдвигал
    // тумблер и всю анимацию на узком экране.
    var target = /^auto-/.test(action) ? "auto-error" : "update-action";
    ["update-action", "auto-error"].forEach(function (id) {
      var node = this.$(id);
      if (!node) return;
      node.textContent = id === target ? text : "";
      node.hidden = !node.textContent;
    }, this);
  };

  App.prototype.pollUpdates = function (scheduled) {
    var self = this;
    if (this.doc.hidden || this.updateInflight || !this.$("updates-body")) return Promise.resolve();
    /* В простое достаточно минуты; команды, работа службы и восстановление
       связи требуют быстрого опроса. Явное обновление не ждёт таймера. */
    var idle = !this.updatePending && !this.updateFailed &&
      !(this.updateStatus && this.updateStatus.busy);
    if (scheduled && idle && this.lastUpdatePoll !== null &&
        Date.now() - this.lastUpdatePoll < UPDATE_IDLE_POLL_MS) return Promise.resolve();
    this.lastUpdatePoll = Date.now();
    this.updateInflight = true;
    return this.updateRequest("/api/update").then(function (reply) {
      if (!reply.ok) throw new Error("HTTP " + reply.code);
      var s = reply.data, pending = self.updatePending, autoChanged = false;
      self.updateFailed = false;
      self.updateStatus = s;
      /* Сравниваем результаты самого роутера. Часы браузера могут расходиться
         с его часами, а при обновлении старой версии ещё нет счётчиков. */
      if (pending && !s.busy) {
        var done = true;
        if (pending.action === "install" || pending.action === "check") {
          var stamp = pending.action === "install" ? "last_utc" : "checked_utc";
          var seq = pending.action + "_seq";
          done = num(s[stamp]) > 0 && (num(s[stamp]) !== num(pending.before[stamp]) ||
            (num(s[seq]) || 0) !== (num(pending.before[seq]) || 0));
        }
        if (pending.action.indexOf("auto-") === 0) {
          done = !s.absent && s.auto === (pending.action === "auto-on");
          autoChanged = done && pending.before.auto !== s.auto;
          if (!done && Date.now() - pending.at > 15000) {
            self.updateMessage("Служба не подтвердила изменение. Проверьте настройку ещё раз.", pending.action);
            self.updatePending = null;
          }
        }
        if (pending.action.indexOf("time-") === 0) {
          var target = pending.action === "time-default" ? "" : pending.action.slice(5);
          done = s.auto_time === target;
          if (done) {
            self.timeEdited = false;
            self.confirmedTime = target;
          } else if (Date.now() - pending.at > 15000) {
            self.updateMessage("Не удалось сохранить расписание. Попробуйте ещё раз.");
            self.updatePending = null;
          }
        }
        if (done || Date.now() - pending.at > 15 * 60000) self.updatePending = null;
      }
      self.renderUpdates(s);
      if (autoChanged) self.showAutoMotion(s.auto);
    }).catch(function () {
      self.updateFailed = true;
      self.renderUpdates(self.updateStatus);
    }).finally(function () { self.updateInflight = false; });
  };

  App.prototype.renderUpdates = function (status) {
    if (!this.$("updates-body")) return;
    if (status) this.updateStatus = status;
    var self = this, s = status || {}, pending = this.updatePending;
    var absent = !!s.absent, latest = s.latest || null, current = str(s.current);
    var busy = str(s.busy), action = busy === "installing" ? "install" : busy === "checking" ? "check" : pending && pending.action;
    var newer = latest && latest.release_id && latest.release_id !== current;
    var failedInstall = s.last_ok === false && num(s.last_utc) > 0 && str(s.last_release) && num(s.last_utc) >= num(s.checked_utc) - 5;
    var tone = "", reason = "", text;
    if (absent) { text = "Автообновление не подключено"; reason = "Для этой установки обновление доступно только через установщик."; }
    else if (action === "check") text = "Проверяем обновления…";
    else if (action === "install") {
      // Новая панель отвечает до конца проверки служб. Пока busy не снят,
      // установщик ещё может вернуть прежнюю версию.
      var snap = this.status && this.status.snapshot;
      text = "Устанавливаем обновление…";
      if (this.updateFailed) reason = "Связь с панелью прервалась. Подключимся автоматически.";
      else if (busy === "installing" && newer && latest.version && snap && snap.version === latest.version &&
          !this.failed && Date.now() - this.received < STALE_MS && (!pending || this.received >= pending.at)) {
        text = "Новая панель на связи";
        reason = "Ждём результата проверки служб. Обычно она занимает около минуты.";
      } else reason = "Панель подключится сама. После перезапуска проверка служб займёт около минуты.";
    }
    else if (this.updateFailed) {
      text = "Нет связи со службой обновлений";
      tone = "warn";
      reason = status ? "Показаны последние полученные данные." : "Ждём ответа панели.";
    }
    else if (s.never) text = "Обновления ещё не проверялись";
    else if (failedInstall) { text = "Не удалось установить обновление"; tone = "warn"; reason = str(s.last_message); }
    else if (s.check_ok === false) { text = "Не удалось проверить обновления"; tone = "warn"; reason = str(s.check_error); }
    else if (newer) text = "Доступна версия " + (str(latest.version) || latest.release_id);
    else if (latest && current && latest.release_id === current && s.check_ok === true) text = "Установлена последняя версия";
    else { text = "Последняя версия неизвестна"; tone = "warn"; }
    function write(id, value) { var node = self.$(id); if (node.textContent !== value) node.textContent = value; return node; }
    var body = this.$("updates-body");
    if (body.setAttribute) body.setAttribute("data-mode", absent ? "absent" : "ready");
    body.setAttribute("data-release", action === "install" ? "busy" : newer && !tone ? "new" : "idle");
    var check = action === "check";
    var confirmed = current && latest && latest.release_id === current && s.check_ok === true;
    body.setAttribute("data-job", action === "install" ? "install" : check ? "check" :
      tone ? "error" : confirmed ? "current" : "ready");
    // Сканирование отмечает начало проверки. Оно не задерживает ответ
    // службы и не выдаёт движение считывателя за процент установки.
    if (check && !body.__checking && Motion.on() && this.page === "updates") {
      var scan = body.querySelector(".release-scan");
      if (scan && scan.animate) {
        if (scan.__read) scan.__read.cancel();
        scan.__read = scan.animate([
          { transform:"translateY(0)",opacity:0 },
          { transform:"translateY(13px)",opacity:1,offset:.12 },
          { transform:"translateY(104px)",opacity:1,offset:.84 },
          { transform:"translateY(144px)",opacity:0 }
        ], { duration:1050, easing:"ease-in-out" });
      }
    }
    body.__checking = check;
    if (this.$("update-current-label")) write("update-current-label",
      action === "install" && newer ? "Версия до обновления" : "Установленная версия");
    reading(this.$("update-current"), absent ? "без автообновления" : current || "не определена");
    var state = this.$("update-state"), changed = state.textContent !== text;
    write("update-state", text);
    if (state.parentElement) state.parentElement.setAttribute("data-tone", tone);
    var lamp = this.$("update-lamp");
    if (lamp) lamp.setAttribute("data-tone", tone || (!absent && !action && s.check_ok === true && !newer ? "ok" : "idle"));
    if (changed && !this.doc.hidden && this.page === "updates" && Motion.on()) {
      Motion.g.killTweensOf(state);
      Motion.g.fromTo(state, { opacity: .55, y: 3 }, { opacity: 1, y: 0, duration: .2, clearProps: "opacity,transform" });
    }
    write("update-reason", reason).hidden = !reason;
    write("update-checked", pending && pending.action === "install" ? installElapsed(pending) :
      num(s.checked_utc) > 0 ? "проверено " + localTime(num(s.checked_utc) * 1000) : "проверки ещё не было");
    this.$("update-release").hidden = !newer;
    write("update-version", newer ? "Что изменилось в " + (str(latest.version) || latest.release_id) : "");
    write("update-notes-text", str(latest && latest.notes) || "Описание изменений не опубликовано.");
    var install = this.$("update-install");
    install.hidden = !newer;
    install.disabled = !!action || absent || !!this.updateFailed;
    write("update-install", newer && str(latest.release_id) === str(s.bad_release) ? "Повторить установку вручную" : "Установить сейчас");
    this.$("update-check").disabled = !!action || absent || !!this.updateFailed;
    this.$("update-check").setAttribute("data-variant", "ghost");
    write("update-warning", !newer ? "" : action === "install" ? "Закрытие вкладки не отменяет установку." :
      "Службы кратковременно перезапустятся. Закрытие вкладки не отменяет установку.").hidden = !newer;
    this.$("update-progress").hidden = true;
    write("update-progress-text", "").hidden = true;
    var auto = this.$("update-auto");
    var waiting = !!(pending && /^auto-/.test(pending.action));
    if (!waiting) auto.checked = !absent && !!status && s.auto !== false;
    auto.setAttribute("aria-busy", String(waiting));
    auto.disabled = !status || absent || !!action || !!pending || !!this.updateFailed;
    var saved = validUpdateTime(s.auto_time) ? s.auto_time : "";
    var time = this.$("update-time");
    if (time) {
      if (!this.timeEdited && time.value !== saved) time.value = saved;
      time.disabled = auto.disabled;
    }
    var track = this.$("schedule-track");
    if (track) {
      // Сохранённое расписание остаётся видимым до подтверждения нового.
      track.hidden = !status || absent || !!self.updateFailed;
      if (!track.hidden) {
        var minutes = saved ? Number(saved.slice(0, 2)) * 60 + Number(saved.slice(3)) : 180;
        // 1440 минут на полуокружности. Полночь находится на левом краю.
        track.style.setProperty("--bearing", minutes / 8 + "deg");
        write("dial-time", saved || "03:00–05:00");
        var enabled = (waiting && pending.before || s).auto !== false;
        track.setAttribute("data-auto", enabled ? "on" : "off");
        write("dial-mode", waiting ? "Ждём подтверждения…" : enabled ? "Проверка и установка" : "Только проверка");
        track.setAttribute("data-exact", String(!!saved));
      }
    }
    this.showTime();
    // Полная фраза сохраняется для чтения с экрана и используется вместо шкалы при отсутствии данных.
    this.$("update-schedule").className = track && !track.hidden ? "visually-hidden" : "";
    write("update-schedule", !status ? "Нет данных о расписании" : absent ? "Автообновление недоступно" :
      waiting ? "Ждём подтверждения от службы…" :
      (s.auto === false ? "Только проверка" : "Проверка и установка") +
      (saved ? " в " + saved : " с 03:00 до 05:00") + " по времени роутера");
    var result = !absent && action !== "install" && num(s.last_utc) > 0 && str(s.last_message) ?
      "Последний результат: " + str(s.last_message) + " · " + localTime(num(s.last_utc) * 1000) : "";
    write("update-result", result).hidden = !result;
    var nav = write("nav-updates", absent ? "" : action ? "…" : tone ? "!" : newer ? "новая" : "");
    nav.setAttribute("data-tone", tone || "idle");
  };

  App.prototype.serverNow = function () {
    var taken = this.status && parseTime(this.status.snapshot && this.status.snapshot.taken);
    return taken ? taken + (Date.now() - this.received) : Date.now();
  };

  var CONTROL_RESULT = {
    done: { tone: "ok", text: "Команда службы выполнена." },
    failed: { tone: "bad", text: "Команда службы завершилась ошибкой." },
    timeout: { tone: "bad", text: "Команда службы не завершилась вовремя и была прервана." }
  };

  App.prototype.render = function () {
    var m = model(this.status, this.received, Date.now());
    var cs = str(m.snap.control_state);
    if (this.lastControl === "running" && CONTROL_RESULT[cs]) {
      this.flash = { tone: CONTROL_RESULT[cs].tone, text: CONTROL_RESULT[cs].text, what: this.lastAction || "", at: Date.now() };
    }
    this.lastControl = cs;
    this.m = m;
    this.renderMast(m);
    this.renderNotice();
    this.renderNow(m);
    if (this.page === "catalog") this.renderCatalog();
    this.renderPolicyControls();
    if (this.page === "telegram") this.renderTelegram(m);
    if (this.page === "diagnostics") this.renderDiagnostics(m);
    this.renderNav(m);
    if (this.page === "flows") this.renderFlows(m);
  };

  /* ─── Мачта ─── */

  App.prototype.renderMast = function (m) {
    var doc = this.doc;
    var host = this.$("host");
    write(host, (this.win.location && this.win.location.host) || str(m.snap.panel_listen));
    host.title = host.textContent;
    var access = this.$("keen-access"), toggle = this.$("keen-only"), self = this;
    if (access && toggle && !this.accessBusy) {
      access.hidden = !m.snap.keendns;
      toggle.checked = !!m.snap.keendns_only;
      toggle.disabled = access.hidden;
      toggle.onchange = function () {
        var restrict = toggle.checked, result = self.$("keen-result");
        self.accessBusy = toggle.disabled = true;
        result.textContent = "Сохранение…";
        self.updateRequest("/api/access?" + (restrict ? "restrict" : "open"), true)
          .then(function (reply) {
            if (!reply.ok || !reply.data.ok) throw new Error();
            self.m.snap.keendns_only = restrict;
            result.textContent = restrict ? "Прямой вход закрыт." : "Прямой вход из домашней сети открыт без пароля.";
          }).catch(function () {
            toggle.checked = !restrict;
            result.textContent = "Сохранение не подтверждено. Обновите страницу.";
          }).finally(function () { self.accessBusy = toggle.disabled = false; self.poll(); });
      };
    }
    var state = this.$("engine-state");
    var lamp = state.querySelector(".lamp");
    lamp.setAttribute("data-tone", m.lamp);
    var text = state.querySelector(".mast-state-text");
    /* Живой регион трогаем только при смене текста: иначе диктор повторяет его на каждом опросе. */
    var status = m.linked ? "Движок работает" : m.state;
    var stateKey = status + "|" + m.stateDetail;
    if (text.__d2kKey !== stateKey) {
      text.__d2kKey = stateKey;
      text.replaceChildren(doc.createTextNode(status), el(doc, "small", "", m.stateDetail));
    }
    doc.title = (m.hunting ? "● " : "") + "D2K — " + m.state;
    this.renderActions();
  };

  App.prototype.renderActions = function () {
    var doc = this.doc, m = this.m;
    var box = this.$("engine-actions");
    if (!m) return;
    var snap = m.snap;
    var busy = snap.control_state === "running" || !!this.pending;
    var key = JSON.stringify([snap.controls_enabled, m.engine, busy, this.pending, this.armed, snap.mode]);
    if (box.__d2kKey === key) return;
    box.__d2kKey = key;
    var focused = doc.activeElement && box.contains(doc.activeElement) ? doc.activeElement.getAttribute("data-control") : null;
    var buttons = [];
    if (!snap.controls_enabled) {
      buttons.push(el(doc, "span", "tag", "Управление отключено в конфигурации"));
    } else {
      if (m.engine) {
        if (this.armed === "stop") {
          buttons.push(this.button("stop", "Остановить движок?", "stop", "confirm", busy));
          buttons.push(this.button("cancel", "Отмена", null, "ghost", false));
        } else {
          /* «Очистить подобранное» стоит там, где прежде была «Восстановить
             правила»: правила и без кнопки ставит сторож (S99d2k heal каждые
             60 с), а снять найденное замером руками было нечем. Вариант
             danger, и нажатие само ничего не делает — спрашивает диалог. */
          buttons.push(this.button("clear-found", "Очистить подобранное", "erase", "danger", busy, "Очистить"));
          buttons.push(this.button("restart", "Перезапустить", "restart", null, busy));
          buttons.push(this.button("stop", "Остановить", "stop", "danger", busy));
        }
      } else {
        buttons.push(this.button("start", "Запустить движок", "play", "primary", busy || snap.mode === "off"));
      }
    }
    var flipState = Motion.on() && Motion.Flip && box.children.length ? Motion.Flip.getState(box.children) : null;
    var oldIcons = {};
    for (var oi = 0; oi < box.children.length; oi++) {
      var op = box.children[oi].querySelector && box.children[oi].querySelector("svg path");
      if (op) oldIcons[box.children[oi].getAttribute("data-flip-id")] = op.getAttribute("d");
    }
    box.replaceChildren.apply(box, buttons);
    if (flipState) {
      /* Кнопки перетекают: «Остановить» ↔ «Остановить движок?», «стоп» ↔ «запуск». */
      Motion.track(Motion.Flip.from(flipState, {
        targets: box.children, duration: 0.45, ease: "power3.inOut", scale: false, simple: true,
        onEnter: function (els) { return Motion.g.fromTo(els, { autoAlpha: 0, scale: 0.85 }, { autoAlpha: 1, scale: 1, duration: 0.35, clearProps: "transform,opacity,visibility" }); }
      }));
      if (global.MorphSVGPlugin) {
        for (var ni = 0; ni < box.children.length; ni++) {
          var np = box.children[ni].querySelector && box.children[ni].querySelector("svg path");
          var was = oldIcons[box.children[ni].getAttribute("data-flip-id")];
          if (np && was && was !== np.getAttribute("d")) Motion.g.from(np, { morphSVG: was, duration: 0.5, ease: "power2.inOut" });
        }
      }
    }
    if (focused) {
      var again = box.querySelector('[data-control="' + focused + '"]') || box.querySelector("button");
      if (again) again.focus();
    }
  };

  App.prototype.button = function (action, label, iconName, variant, disabled, shortLabel) {
    var self = this, doc = this.doc;
    var b = el(doc, "button", "btn");
    b.type = "button";
    b.setAttribute("data-control", action);
    b.setAttribute("data-flip-id", action === "start" || action === "stop" ? "power" : action);
    if (variant) b.setAttribute("data-variant", variant);
    if (this.pending === action) b.setAttribute("data-busy", "true");
    if (iconName) add(b, icon(doc, this.pending === action ? "restart" : iconName));
    if (shortLabel) {
      add(b, el(doc, "span", "btn-label-long", label));
      b.setAttribute("aria-label", label);
    } else {
      add(b, el(doc, "span", "", label));
    }
    b.setAttribute("aria-label", label);
    b.title = label;
    if (disabled) b.disabled = true;
    b.addEventListener("click", function () { self.act(action); });
    return b;
  };

  var ENDPOINTS = {
    start: "start", stop: "stop", restart: "restart", "clear-found": "clear-found",
    "telegram-enable": "telegram-enable", "telegram-disable": "telegram-disable"
  };

  /* ОПЕРАЦИИ, КОТОРЫЕ СПРАШИВАЮТ ДИАЛОГОМ.
     Второго нажатия кнопки (приём «Остановить движок?») здесь мало: то
     нажатие защищает от промаха, а здесь надо сказать, ЧТО именно исчезнет и
     что обратно это не вернуть. В подпись кнопки такой текст не влезает. */
  var CONFIRM = {
    "clear-found": {
      title: "Очистить подобранное?",
      text: "Это сотрёт всё, что движок подобрал замером: подтверждённые планы, "
          + "привязки имён к адресам и каталог коробок. Восстановить нельзя — "
          + "подбор начнётся с нуля, и на каждый сайт его придётся пройти заново. "
          + "Точно очищаем?",
      yes: "Очистить"
    }
  };

  /* Спрашивает и зовёт done() только на согласие. Нативный <dialog> даёт Esc,
     ::backdrop и ловушку фокуса; где его нет — обычный confirm(), потому что
     необратимая операция обязана спросить ХОТЬ ЧЕМ-ТО, а не пройти молча. */
  App.prototype.ask = function (what, done) {
    var doc = this.doc, dlg = this.$("ask");
    if (!dlg || typeof dlg.showModal !== "function") {
      if (this.win.confirm(what.title + "\n\n" + what.text)) done();
      return;
    }
    var title = this.$("ask-title"), text = this.$("ask-text");
    if (title) title.textContent = what.title;
    if (text) text.textContent = what.text;
    var yes = dlg.querySelector('[data-ask="yes"]');
    var no = dlg.querySelector('[data-ask="no"]');
    if (yes) yes.replaceChildren(doc.createTextNode(what.yes));
    var agreed = false;
    function close() { agreed = false; dlg.close(); }
    function accept() { agreed = true; dlg.close(); }
    /* Слушатели снимаются на закрытии: диалог один на все операции, и
       оставленный слушатель применил бы прошлое согласие к новой. */
    function onClose() {
      if (yes) yes.removeEventListener("click", accept);
      if (no) no.removeEventListener("click", close);
      dlg.removeEventListener("close", onClose);
      if (agreed) done();
    }
    if (yes) yes.addEventListener("click", accept);
    if (no) no.addEventListener("click", close);
    dlg.addEventListener("close", onClose);
    dlg.showModal();
    if (no && no.focus) no.focus();   /* фокус на отказе, не на необратимом */
  };

  /* Неудавшаяся команда — короткое покачивание её кнопки рядом с текстом ошибки. */
  App.prototype.shake = function (action) {
    if (!Motion.on()) return;
    var b = this.doc.querySelector('[data-control="' + action + '"]');
    if (b) Motion.g.fromTo(b, { x: 0 }, { x: 7, duration: 0.6, ease: global.CustomWiggle ? "d2kShake" : "power1.inOut", clearProps: "transform" });
  };

  App.prototype.act = function (action, confirmed) {
    var self = this;
    if (action === "cancel") { this.armed = null; this.renderActions(); return; }
    if (CONFIRM[action] && !confirmed) {
      if (this.pending) return;
      this.ask(CONFIRM[action], function () { self.act(action, true); });
      return;
    }
    if (action === "stop" && this.armed !== "stop") {
      this.armed = "stop";
      this.renderActions();
      this.win.setTimeout(function () { if (self.armed === "stop") { self.armed = null; self.renderActions(); } }, 6000);
      return;
    }
    this.armed = null;
    if (!ENDPOINTS[action] || this.pending) return;
    this.pending = action;
    this.renderActions();
    if (this.page === "telegram") this.renderTelegram(this.m, true);
    this.updateRequest("/api/control/" + ENDPOINTS[action], true)
      .then(function (reply) {
        var body = reply.data;
        if (body.action) self.lastAction = str(body.action);
        if (!reply.ok) self.shake(action);
        self.flash = {
          tone: reply.ok ? "info" : "bad",
          text: str(body.message) || (reply.ok ? "Команда принята" : "Команда не подтверждена (HTTP " + reply.code + ")"),
          what: str(body.action),
          at: Date.now()
        };
      })
      .catch(function () {
        self.shake(action);
        self.flash = { tone: "bad", text: "Панель не ответила на команду. Состояние ниже — последнее полученное.", at: Date.now() };
      })
      .then(function () {
        self.pending = null;
        if (self.flash && self.flash.tone === "bad") {
          self.renderActions();
          if (self.page === "telegram") self.renderTelegram(self.m);
        }
        self.renderNotice();
        self.poll();
        self.win.setTimeout(function () { self.poll(); }, 800);
      });
  };

  /* ─── Уведомление ─── */

  App.prototype.renderNotice = function () {
    var doc = this.doc, n = this.$("notice");
    var parts = null, tone = null;
    var now = Date.now();
    var stale = this.lastOk && now - this.lastOk > STALE_MS;
    var lost = !!(this.failed && (stale || !this.lastOk));
    if (this.lost !== lost) {
      this.lost = lost;
      doc.body.setAttribute("data-stale", String(lost));
      if (this.orbit) this.orbit.sync();
      if (lost) {
        if (this.policyData) this.drawPolicy();
        doc.title = "D2K — Нет ответа от панели";
        var state = this.$("engine-state").querySelector(".mast-state-text");
        state.__d2kKey = null;
        state.replaceChildren(doc.createTextNode("Нет ответа от панели"), el(doc, "small", "", "Повторяем запрос…"));
      }
      var scene = this.$("telegram-body");
      if (scene.__sceneState) tunnelMotion(scene, scene.__sceneState, "");
    }
    if (this.failed && !this.lastOk) {
      write(this.$("now-title"), "Нет ответа от панели");
      write(this.$("now-lede"), "Ожидаем данные роутера.");
      this.$("activity").hidden = this.$("resources").hidden = true;
      write(this.$("tg-short"), "Нет данных");
      write(this.$("telegram-body"), "Состояние туннеля неизвестно.");
      tone = "bad"; parts = [el(doc, "b", "", "Панель не получает состояние."), " Повторяем запрос каждые две секунды."];
    } else if (this.failed && stale) {
      tone = "bad";
      parts = [el(doc, "b", "", "Нет ответа от панели."), " Последний снимок получен " + localTime(this.lastOk) + "."];
    } else if (this.m && this.m.snap.control_state === "running" && !(this.flash && now - this.flash.at < 1500)) {
      tone = "info"; parts = [el(doc, "b", "", "Выполняется команда службы."), " Управление станет доступно, когда она завершится."];
    } else if (this.flash && now - this.flash.at < 8000) {
      tone = this.flash.tone;
      parts = [this.flash.what ? el(doc, "b", "", this.flash.what + ".") : null, " " + this.flash.text];
    }
    if (!parts) {
      if (n.hidden || n.__closing) return;
      if (Motion.on()) {
        n.__closing = true;
        Motion.g.to(n, { height: 0, paddingTop: 0, paddingBottom: 0, autoAlpha: 0, duration: 0.3, ease: "power2.in", onComplete: function () {
          n.__closing = false; n.hidden = true; n.replaceChildren(); Motion.g.set(n, { clearProps: "all" });
        } });
      } else { n.hidden = true; n.replaceChildren(); }
      return;
    }
    var key = tone + "|" + parts.map(function (x) { return x && x.textContent !== undefined ? x.textContent : String(x); }).join("");
    if (key === n.__d2kKey && !n.hidden && !n.__closing) return;
    n.__d2kKey = key;
    var appearing = n.hidden || n.__closing;
    if (n.__closing) { Motion.g.killTweensOf(n); n.__closing = false; Motion.g.set(n, { clearProps: "all" }); }
    n.hidden = false;
    n.setAttribute("data-tone", tone);
    n.replaceChildren();
    add.apply(null, [n].concat(parts));
    if (appearing && Motion.on()) Motion.g.from(n, { height: 0, paddingTop: 0, paddingBottom: 0, autoAlpha: 0, duration: 0.4, clearProps: "all" });
  };

  /* Длина внешней дуги кодирует долю потоков. Четыре показанные цели
     совпадают со строками справа, остаток всегда серый. Блики на линиях
     показывают наличие приёма, это не счётчик пакетов и не хронология. */
  function trafficBands(f, previous) {
    if (!f || !f.total) return [];
    var rows = f.rows.slice().sort(bySpeed), used = new Set();
    // Порядок списка зависит от скорости. Цвет и положение на окружности
    // принадлежат цели, пока она среди четырёх показанных контекстов.
    var bands = rows.slice(0, 4).map(function (r) {
      var key = flowKey(r);
      var old = previous && previous.find(function (b) { return b.key === key && !used.has(b.slot); });
      if (old) used.add(old.slot);
      return { key: key, row: r, slot: old ? old.slot : -1, flows: r.flows, rate: r.in_kBps || 0 };
    });
    bands.forEach(function (b) {
      if (b.slot >= 0) return;
      var slot = 0;
      while (used.has(slot)) slot++;
      used.add(slot);
      b.slot = slot;
    });
    if (rows.length > 4) {
      var rest = { slot: 4, flows: 0, rate: 0, members: [] };
      for (var i = 4; i < rows.length; i++) {
        rest.members.push({ key: flowKey(rows[i]), flows: rows[i].flows });
        rest.flows += rows[i].flows;
        rest.rate += rows[i].in_kBps || 0;
      }
      // Состав большого пучка не зависит от сортировки по скорости.
      rest.members.sort(function (a, b) { return a.key < b.key ? -1 : a.key > b.key ? 1 : 0; });
      bands.push(rest);
    }
    var start = 0;
    bands.slice().sort(function (a, b) { return a.slot - b.slot; }).forEach(function (b) {
      b.start = start / f.total;
      b.share = b.flows / f.total;
      start += b.flows;
    });
    return bands;
  }

  // Геометрия в системе координат 480 × 436. У каждой из пяти цветовых
  // дорожек своя фаза. Стоимость кадра не зависит от размера каталога.
  function orbitPainter(canvas) {
    var g = canvas.getContext("2d");
    if (!g) return null;
    var tau = Math.PI * 2, points = 144, bands = [], colors = [], dark, scale;
    var x = [], y = [], inner = [], edge = [], lanes = [], depth;
    var shiftX = [], shiftY = [], tiltX = 0, tiltY = 0, aimX = 0, aimY = 0;
    for (var i = 0; i <= points; i++) {
      var a = tau * i / points;
      x.push(Math.cos(a)); y.push(Math.sin(a));
    }
    function size(w, h, dpr) {
      var width = Math.round(w * Math.min(dpr || 1, 2));
      var height = Math.round(h * Math.min(dpr || 1, 2));
      if (!width || !height) return;
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width; canvas.height = height;
      }
      scale = Math.min(width / 480, height / 436);
      // На телефоне подпись занимает большую часть диаметра.
      depth = 55 - 12 * Math.min(1, Math.max(0, (270 - w) / 115));
      g.setTransform(scale, 0, 0, scale, width / 2, height / 2);
    }
    function ink(style) {
      dark = style.colorScheme === "dark";
      for (var n = 0; n < 5; n++) colors[n] = style.getPropertyValue("--thread-" + n).trim();
    }
    // Выбираем по фактически нарисованной дуге, включая переход между
    // двумя долями. В центре остаётся общий счётчик.
    function point(xp, yp, moving) {
      aimX = moving ? xp / 218 : 0;
      aimY = moving ? yp / 218 : 0;
      var radius = Math.hypot(xp, yp), angle = (Math.atan2(yp, xp) / tau + 1) % 1;
      if (radius < 78 || radius > 216) return -1;
      var pick = -1, nearest = 11;
      for (var i = 0; i < bands.length; i++) {
        var b = bands[i];
        if (!b.row) continue;
        if (radius >= 179) {
          var fraction = (angle + .25) % 1;
          var arc = lanes[b.slot];
          if (fraction >= arc.start && fraction < arc.start + arc.share) return i;
        } else {
          var lane = lanes[b.slot], n = Math.round(angle * points);
          if (!lane || !lane.spine) continue;
          var delta = Math.abs(lane.spine[n] - radius);
          if (delta < nearest) { nearest = delta; pick = i; }
        }
      }
      return pick;
    }
    function dial(active, dt) {
      g.globalCompositeOperation = "source-over";
      g.globalAlpha = .32;
      g.strokeStyle = colors[4];
      g.lineWidth = 1;
      g.beginPath();
      for (var j = 0; j < 96; j++) {
        var cs = Math.cos(j * tau / 96), sn = Math.sin(j * tau / 96), r = j % 8 === 0 ? 213 : 209;
        g.moveTo(206 * cs, 206 * sn); g.lineTo(r * cs, r * sn);
      }
      g.stroke();
      if (!bands.length) return;
      var start = 0, blend = 1 - Math.exp(-dt * 3.4);
      lanes.forEach(function (lane) {
        var target = lane.band ? lane.band.share : 0;
        lane.start = start;
        lane.share += (target - lane.share) * blend;
        start += lane.share;
        if (lane.share < .00001) return;
        var from = lane.start * tau - Math.PI / 2, arc = lane.share * tau;
        var space = Math.min(.015, arc * .1, (tau - arc) * .1);
        var selected = bands[active] === lane.band;
        g.strokeStyle = colors[lane.slot]; g.globalAlpha = active < 0 || selected ? .95 : .18;
        g.lineWidth = selected ? 4.5 : 2;
        g.beginPath(); g.arc(0, 0, 199, from + space, from + arc - space); g.stroke();
      });
    }

    // В снимке есть контекст и число соединений в нём, но нет отдельных
    // идентификаторов TCP. Сохраняем первые min(было, стало) нитей контекста.
    // Девять тонких направляющих сохраняют рисунок даже у одиночной цели.
    var live = new Map(), changing = false, time = 0;
    var guides = 9, limit = 57, softFront = 8;
    function curve() {
      return { inner: [], edge: [], shiftX: [], shiftY: [] };
    }
    function use(c) {
      inner = c.inner; edge = c.edge; shiftX = c.shiftX; shiftY = c.shiftY;
    }
    function makeLane(b, rate) {
      return { slot: b.slot, start: 0, share: 0, strands: [], curve: curve(), travel: 0, velocity: pace(rate),
        strength: Math.sqrt(b.share), light: 1, reception: 0 };
    }
    function position(lane) {
      // Сохраняем поперечное положение живых и догорающих нитей.
      // Сначала заполняем сетку через один, затем её промежутки.
      var i = lane.cursor, v;
      do {
        var grid = i < 29 ? (14 + 11 * i) % 29 * 2 : (11 * (i - 29) % 28) * 2 + 1;
        v = i < limit ? grid / 56 : (i * .61803398875) % 1;
        i++;
      } while (lane.used.has(v));
      lane.cursor = i;
      lane.used.add(v);
      return v;
    }
    function ignite(s, add, lane) {
      var n = add ? lane.added++ : lane.removed++;
      if (!s.length || s.length === 1) s.start = (.16 + lane.slot * .241 + lane.travel) % 1;
      // При развороте огня сохраняем форму незамкнутого конца, даже
      // если в убывающем пучке ведущей оказалась другая нить.
      var front = s.motion ? s.motion.front : add && n ? softFront : 0;
      s.motion = { add: add, span: s.length, lead: !n, front: front, age: -Math.min(.4, .055 * n) };
      changing = true;
    }
    function update(list, animate) {
      var first = !bands.length;
      bands = list;
      var next = new Map(), wanted = new Map();
      var reference = list.find(function (b) { return b.rate > 0; });
      lanes.forEach(function (lane) { lane.band = null; });
      list.forEach(function (b) {
        var lane = lanes[b.slot] || (lanes[b.slot] = makeLane(b, b.rate || (reference && reference.rate) || 0));
        lane.band = b;
        for (var i = 0; i < guides; i++) wanted.set("guide:" + b.slot + ":" + i, lane);
        var room = limit;
        (b.members || [b]).some(function (r) {
          var count = Math.min(room, r.flows);
          for (var j = 0; j < count; j++) wanted.set(r.key + ":" + j, lane);
          room -= count;
          return !room;
        });
      });
      lanes.forEach(function (lane) {
        if (!animate || first) lane.share = lane.band ? lane.band.share : 0;
        lane.used = new Set();
        lane.cursor = lane.added = lane.removed = 0;
        lane.guide = null;
        var kept = 0;
        lane.strands.forEach(function (s) {
          if (s.key && wanted.get(s.key) !== lane) {
            if (wanted.has(s.key)) return; // Переносим в другой пучок ниже.
            if (!animate || !s.length) return;
            s.key = null;
            ignite(s, false, lane);
          }
          if (!s.key && !animate) return;
          lane.used.add(s.v);
          lane.strands[kept++] = s;
        });
        lane.strands.length = kept;
      });
      wanted.forEach(function (lane, key) {
        var s = live.get(key);
        if (!s) {
          var v = position(lane);
          s = { key: key, lane: lane, v: v, bright: v * 4 % 1 === 0,
            gain: .35 + 1.36 * lane.strength, start: 0, length: animate ? 0 : 1 };
          s.alpha = .15 + .225 * v + (s.bright ? .24 : 0);
          if (animate) ignite(s, true, lane);
          lane.strands.push(s);
        } else if (s.lane !== lane) {
          // Изменилось место в списке скоростей, соединение осталось.
          if (animate && s.lane.spine) s.from = { lane: s.lane, v: s.v, age: 0 };
          s.lane = lane;
          s.v = position(lane);
          lane.strands.push(s);
        }
        if (!lane.guide) lane.guide = s;
        next.set(key, s);
      });
      live = next;
      if (!animate) settle();
    }
    function settle() {
      changing = false;
      lanes.forEach(function (lane) {
        lane.strands = lane.strands.filter(function (s) { return s.key; });
        lane.strands.forEach(function (s) { s.length = 1; s.motion = s.from = null; });
        lane.share = lane.band ? lane.band.share : 0;
        if (lane.band) lane.strength = Math.sqrt(lane.share);
        lane.reception = lane.band && lane.band.rate > 0 ? 1 : 0;
      });
    }
    // Все три движения используют одно и то же приращение в долях оборота.
    function pace(rate) {
      return (.045 + Math.min(.11, Math.log1p(rate) * .011)) * .82;
    }
    function advance(s, dt, step) {
      var m = s.motion;
      if (!m) return;
      // Край под ушедшим огоньком смягчается сразу. Задержка пучка
      // относится только к движению огня вдоль нити.
      if (!m.add) {
        var width = m.lead ? 2.8 : softFront;
        if (m.front < width) m.front = Math.min(width, m.front + step * points * 1.2);
      }
      m.age += dt;
      if (m.age < dt && dt) step *= Math.max(0, m.age / dt);
      var remaining = m.add ? 1 - s.length : s.length;
      if (step >= remaining) {
        s.length = m.add ? 1 : 0;
        s.motion = null;
        return;
      }
      if (m.add) s.length += step;
      else {
        if (m.span === 1) s.start = (s.start + step) % 1;
        s.length -= step;
      }
      changing = true;
    }
    // Одна и та же интерполяция для штриха, огонька и обеих кромок хвоста.
    var px, py, tx = [], ty = [], backX = [], backY = [];
    function sample(n, v) {
      var i = Math.floor(n), t = n - i, a = i % points, b = a + 1;
      var ra = inner[a] + (edge[a] - inner[a]) * v;
      var rb = inner[b] + (edge[b] - inner[b]) * v;
      px = (x[a] * ra + shiftX[a]) * (1 - t) + (x[b] * rb + shiftX[b]) * t;
      py = (y[a] * ra + shiftY[a]) * (1 - t) + (y[b] * rb + shiftY[b]) * t;
    }
    function coord(n, v, line) {
      sample(n, v);
      if (line) g.lineTo(px, py);
      else g.moveTo(px, py);
      if (line === undefined) return [px, py];
    }
    // Мягкий конец идёт по тем же точкам, что и основная нить. Толщина
    // остаётся постоянной даже на телефоне, плавно меняется только свет
    // внутри короткого штриха. На стыке берём яркость градиента пучка.
    var hex = [];
    for (var h = 0; h < 256; h++) hex.push(h.toString(16).padStart(2, "0"));
    function soften(thin, full, s, color) {
      sample(thin, s.v);
      var ax = px, ay = py;
      sample(full, s.v);
      var axis = s.from || s.lane;
      var dx = axis.dx, dy = axis.dy;
      var u = Math.max(0, Math.min(1, .5 + (px * dx + py * dy) / (286 * (dx * dx + dy * dy || 1))));
      var low = dark ? 102 : 147;
      var light = u < .6 ? low + (217 - low) * u / .6 : 217 + 38 * (u - .6) / .4;
      var ramp = g.createLinearGradient(ax, ay, px, py);
      ramp.addColorStop(0, color + "00");
      ramp.addColorStop(.18, color + hex[Math.round(light * .06)]);
      ramp.addColorStop(.5, color + hex[Math.round(light * .48)]);
      ramp.addColorStop(.82, color + hex[Math.round(light * .94)]);
      ramp.addColorStop(1, color + hex[Math.round(light)]);
      var lo = Math.min(thin, full), hi = Math.max(thin, full);
      g.strokeStyle = ramp;
      g.beginPath();
      coord(lo, s.v, false);
      for (var n = Math.floor(lo) + 1; n < hi; n++) coord(n, s.v, true);
      coord(hi, s.v, true);
      g.stroke();
    }
    function ember(n, v, dir, color, power, strength) {
      if (power < .005) return;
      var r = 1.25 + strength * 1.28;
      g.beginPath();
      var at = coord(n, v);
      var halo = g.createRadialGradient(at[0], at[1], 0, at[0], at[1], r * 7);
      halo.addColorStop(0, color);
      halo.addColorStop(.2, color + "8f");
      halo.addColorStop(.52, color + "2b");
      halo.addColorStop(1, color + "00");
      g.fillStyle = halo;
      g.globalAlpha = Math.min(1, power * (dark ? .83 : .45));
      g.fillRect(at[0]-r*7, at[1]-r*7, r*14, r*14);
      if (dir) {
        g.lineWidth = 1.45;
        for (var h = 0; h < 7; h++) {
          g.beginPath();
          coord(n + points - h * dir, v, false);
          coord(n + points - (h + 1) * dir, v, true);
          g.strokeStyle = h < 2 && dark ? "#fff1db" : color;
          g.globalAlpha = Math.min(1, power * (1 - h / 7) * .82);
          g.stroke();
        }
      }
      g.globalAlpha = Math.min(1, power);
      g.fillStyle = dark ? "#fffbec" : color;
      g.beginPath(); g.arc(at[0], at[1], r, 0, tau); g.fill();
    }
    function gradient(color, dx, dy) {
      var shade = g.createLinearGradient(-143 * dx, -143 * dy, 143 * dx, 143 * dy);
      shade.addColorStop(0, color + (dark ? "66" : "93"));
      shade.addColorStop(.6, color + "d9");
      shade.addColorStop(1, color);
      return shade;
    }
    var bridge = curve();
    function bend(s, dt) {
      var from = s.from, dest = s.lane;
      if (!from) return;
      from.age += dt;
      var t = Math.min(1, from.age / 1.2);
      if (t === 1) { s.from = null; return; }
      t = t * t * (3 - 2 * t);
      var old = from.lane, a = old.curve, b = dest.curve;
      var one = colors[old.slot], two = colors[dest.slot], color = "#";
      for (var j = 1; j < 7; j += 2) {
        var c = parseInt(one.slice(j, j + 2), 16), d = parseInt(two.slice(j, j + 2), 16);
        color += Math.round(c + (d - c) * t).toString(16).padStart(2, "0");
      }
      from.color = color;
      from.dx = old.dx * (1-t) + dest.dx * t;
      from.dy = old.dy * (1-t) + dest.dy * t;
      from.shade = gradient(color, from.dx, from.dy);
      use(bridge);
      for (var i = 0; i <= points; i++) {
        var r = a.inner[i] + (a.edge[i] - a.inner[i]) * from.v;
        var q = b.inner[i] + (b.edge[i] - b.inner[i]) * s.v;
        inner[i] = edge[i] = r + (q - r) * t;
        shiftX[i] = a.shiftX[i] + (b.shiftX[i] - a.shiftX[i]) * t;
        shiftY[i] = a.shiftY[i] + (b.shiftY[i] - a.shiftY[i]) * t;
      }
    }
    function drawStrands(lane, dt) {
      var fade = lane.light * (dark ? 1 : 1.29);
      var color = colors[lane.slot], kept = 0;
      use(lane.curve);
      lane.strands.forEach(function (s) {
        advance(s, dt, lane.step);
        if (!s.length && !s.motion) return;
        lane.strands[kept++] = s;
        if (!s.length) return;
        if (s.from) bend(s, dt);
        var v = s.v, lo = s.start * points, end = lo + s.length * points;
        g.globalAlpha = Math.min(1, fade * s.gain * s.alpha);
        g.lineWidth = s.bright ? .95 : .68;
        var ink = s.from ? s.from.color : color;
        var m = s.motion;
        if (m && s.length < 1) {
          // У замкнутой нити движется начало, при росте и развороте — конец.
          // Оба края раскрываются вместе с разрывом. В конце сгорания
          // переходы укорачиваются, оставляя середину прежней яркости.
          var gap = (1 - s.length) * points, span = end - lo;
          var tail = Math.min(14, span * .58, gap * 1.6);
          var front = Math.min(m.front, span * .34, gap * 1.2);
          var left = m.span === 1 ? front : tail;
          var right = m.span === 1 ? tail : front;
          if (left) soften(lo, lo + left, s, ink);
          if (right) soften(end, end - right, s, ink);
          lo += left;
          end -= right;
        }
        g.strokeStyle = s.from ? s.from.shade : lane.shade;
        g.beginPath();
        var first = 0, last = points;
        if (s.length < 1) {
          coord(lo, v, false);
          first = Math.floor(lo) + 1;
          last = Math.ceil(end) - 1;
        }
        for (var j = first; j <= last; j++) {
          var i = j % points;
          var r = inner[i] + (edge[i] - inner[i]) * v;
          g.lineTo(x[i] * r + shiftX[i], y[i] * r + shiftY[i]);
        }
        if (s.length < 1) coord(end, v, true);
        g.stroke();
        if (m && m.lead && m.age > 0) tip(s, ink, lane);
        if (s.from) use(lane.curve);
      });
      lane.strands.length = kept;
    }
    function tip(s, color, lane) {
      var m = s.motion, t = m.age;
      // Меняется только свет самого огонька. Оставшаяся нить сохраняет цвет.
      var left = m.add ? 1 - s.length : s.length;
      var power = Math.min(1, t / .12, left / (lane.velocity * .24)) * lane.light;
      var forward = !m.add && m.span === 1;
      var head = (s.start + (forward ? 0 : s.length)) * points;
      var distance = Math.abs(m.span - s.length) * points;
      var heat = Math.exp(-Math.pow((t - .1) / .096, 2));
      var tail = Math.min(.77, distance / 14);
      ember(head, s.v, m.add || forward ? tail : -tail, color, power, .92 + heat);
    }

    function shape(lane, dt, focus) {
      var k = lane.slot, b = lane.band;
      var on = b && b.rate > 0;
      var intensity = focus < 0 ? 1 : (k === focus ? 1.4 : .12);
      var blend = 1 - Math.exp(-dt * 2.1);
      if (b) lane.strength += (Math.sqrt(b.share) - lane.strength) * blend;
      if (on) lane.velocity += (pace(b.rate) - lane.velocity) * blend;
      lane.light += (intensity - lane.light) * (dt ? 1 - Math.exp(-dt * 10) : 1);
      lane.reception += ((on ? 1 : 0) - lane.reception) * (1 - Math.exp(-dt * 5));
      lane.step = dt * lane.velocity;
      lane.travel = (lane.travel + lane.step) % 1;
      var t = time, drift = 2.05 * k + t * .28;
      if (!lane.spine) lane.spine = [];
      use(lane.curve);
      var dx = lane.dx = Math.cos(drift * .68), dy = lane.dy = Math.sin(drift * .68);
      var width = 12 + lane.strength * 29;
      for (var n = 0; n <= points; n++) {
        var a = tau * n / points;
        var radius = 19 * Math.cos(2 * a + drift) + 10 * Math.sin(3 * a - drift * .4 + k);
        var spread = width * (.27 + .83 * Math.sin(2 * a - k * 1.3 + t * .19));
        // Оставляем место для подписи и внешней дуги даже у одной цели.
        // Плоскости пучков наклонены по-разному. Рисунок сдвигается
        // пропорционально глубине, шкала и надпись остаются на месте.
        var z = dx * x[n] + dy * y[n], parallax = 10 * z + 2;
        var lens = 1 + z * .044;
        shiftX[n] = tiltX * parallax;
        shiftY[n] = tiltY * parallax;
        inner[n] = (188 - depth + depth * Math.tanh((radius - spread) / 53)) * lens;
        edge[n] = (188 - depth + depth * Math.tanh((radius + spread) / 53)) * lens;
        var mid = (inner[n] + edge[n]) * .5;
        lane.spine[n] = mid + shiftX[n] * x[n] + shiftY[n] * y[n];
      }
      lane.shade = gradient(colors[k], dx, dy);
    }
    function particles(lane) {
      if (!lane.guide || lane.reception < .003) return;
      var k = lane.slot, guide = lane.guide, color = colors[k];
      // Короткие следы на тех же кривых. Время не зависит от частоты экрана.
      g.strokeStyle = color;
      var sparks = 3 + 11 * lane.strength;
      for (var j = 0; j < sparks; j++) {
        var position = (.17 + .618 * j + k * .37 + lane.travel) % 1;
        var alpha = lane.light * lane.reception * Math.min(1, sparks - j);
        // На первом обороте проявляем блики лишь на готовом участке,
        // без одновременного скачка всех частиц при замыкании.
        if (guide.length < 1) {
          var along = (position - guide.start + 1) % 1;
          var room = Math.max(guide.length - .94, Math.min(along, guide.length - along));
          if (room <= 0) continue;
          alpha *= Math.min(1, room / .06);
        }
        var offset = position * points;
        var line = (.23 + j * .396) % 1;
        var px, py;
        for (var h = 8; h >= 0; h--) {
          var step = (offset + points - h * .8) % points, ix = Math.floor(step), fraction = step - ix;
          var rad = inner[ix] * (1 - line) + edge[ix] * line;
          var next = inner[ix+1] * (1 - line) + edge[ix+1] * line;
          var u = (x[ix] * rad + shiftX[ix]) * (1 - fraction) + (x[ix+1] * next + shiftX[ix+1]) * fraction;
          var v2 = (y[ix] * rad + shiftY[ix]) * (1 - fraction) + (y[ix+1] * next + shiftY[ix+1]) * fraction;
          if (h < 8) {
            g.globalAlpha = Math.min(1, alpha * (8 - h) * (8 - h) / 64);
            g.lineWidth = 1.25;
            g.beginPath(); g.moveTo(px, py); g.lineTo(u, v2); g.stroke();
          }
          px = u; py = v2;
        }
        g.fillStyle = dark ? "#fff8ed" : color;
        g.beginPath(); g.arc(px, py, j % 3 === 0 ? 1.75 : 1.13, 0, tau); g.fill();
      }
    }

    function paint(dt, focus) {
      if (!scale) return;
      var blend = 1 - Math.exp(-dt * 8);
      tiltX += (aimX - tiltX) * blend;
      tiltY += (aimY - tiltY) * blend;
      g.clearRect(-canvas.width / scale, -canvas.height / scale, 2 * canvas.width / scale, 2 * canvas.height / scale);
      dial(focus, dt);
      if (!bands.length) {
        g.strokeStyle = colors[4]; g.globalAlpha = .25;
        g.beginPath(); g.arc(0, 0, 199, 0, tau); g.stroke();
      }
      g.globalCompositeOperation = dark ? "lighter" : "source-over";
      changing = false;
      time += dt;
      var chosen = bands[focus] ? bands[focus].slot : -1;
      for (var j = 0; j < lanes.length; j++) {
        if (lanes[j] && lanes[j].strands.length) shape(lanes[j], dt, chosen);
      }
      // Порядок рисования постоянный, даже когда поменялись места в списке.
      for (var k = lanes.length - 1; k >= 0; k--) {
        var lane = lanes[k];
        if (!lane || !lane.strands.length) continue;
        drawStrands(lane, dt);
        particles(lane);
      }
    }
    return { size: size, ink: ink, update: update, paint: paint, point: point,
      busy: function () { return changing; }, settle: settle };
  }
  App.prototype.setupOrbit = function () {
    var app = this, win = app.win, doc = app.doc;
    var host = app.$("orbit"), rows = app.$("top-flows"), canvas = app.$("signal");
    var painter = canvas.getContext && orbitPainter(canvas);
    var hero = app.$("hero"), readout = app.$("orbit-value");
    var frame = 0, last = null, visible = true, focus = -1;
    var bands = [], data, hover, dirty = true, flowing = false;

    function paint(dt) {
      if (!painter || app.page !== "now" || !visible || doc.hidden) return;
      painter.paint(dt, focus);
      dirty = false;
    }
    function run(now) {
      // Одна отрисовка на кадр, включая последние доли оборота при остановке.
      paint(last === null ? 0 : Math.min(now - last, 34) / 1000);
      last = now;
      if (flowing || painter.busy()) frame = win.requestAnimationFrame(run);
      else { frame = 0; last = null; sync(); }
    }
    function allowed() {
      return painter && Motion.on() && !app.lost && visible && !doc.hidden && app.page === "now";
    }
    function sync() {
      var can = allowed();
      if (painter && !Motion.on() && painter.busy()) {
        painter.settle();
        dirty = true;
      }
      if (hero.dataset.traffic === "closing" && (!painter || !painter.busy())) hero.dataset.traffic = "none";
      var playing = can && (flowing || painter.busy());
      host.dataset.motion = playing ? "live" : "still";
      if (playing && !frame) frame = win.requestAnimationFrame(run);
      if (!playing && frame) {
        win.cancelAnimationFrame(frame);
        frame = 0;
        last = null;
      }
      if (!playing && dirty) paint(0);
    }
    function read() {
      var prev = focus;
      var chosen = hover || (rows.contains(doc.activeElement) ? doc.activeElement : null);
      focus = chosen ? Array.prototype.indexOf.call(rows.children, chosen) : -1;
      var item = focus >= 0 && data && data.rows.length ? bands[focus] : null;
      if (!item) focus = -1;
      var rate = item ? chosen.__rate : data && data.speed;
      var label = item ? count(item.flows, "поток", "потока", "потоков") : "Входящие";
      if (!data || !data.total) label = !data ? "Нет данных" : "Нет потоков";
      var parts = speed(rate).split(" ");
      var caption = app.$("orbit-caption");
      write(caption, label);
      caption.dataset.long = String(label.length > 11);
      write(readout, parts[0]);
      readout.style.setProperty("--digits", parts[0].length);
      write(app.$("orbit-unit"), parts[1] || "");
      host.style.setProperty("--selected", item ? "var(--thread-" + item.slot + ")" : "var(--ink)");
      if (prev !== focus) dirty = true;
      if (dirty && !frame) paint(0);
    }
    function layout() {
      if (painter && app.page === "now") {
        painter.size(canvas.clientWidth, canvas.clientHeight, win.devicePixelRatio);
        painter.ink(win.getComputedStyle(canvas));
        dirty = true;
      }
      sync();
    }
    function point(e) {
      hover = e.type === "pointerleave" || e.pointerType === "touch" ? null : e.target.closest(".flow-preview");
      read();
    }
    function aim(event) {
      if (!painter || !bands.length) return -1;
      var rect = canvas.getBoundingClientRect(), unit = Math.min(rect.width / 480, rect.height / 436);
      if (!unit) return -1;
      return painter.point((event.clientX - rect.left - rect.width/2) / unit,
        (event.clientY - rect.top - rect.height/2) / unit, !!frame);
    }
    var pointed, pressed;
    function showPoint(item) {
      if (pointed === item) return;
      if (pointed) pointed.removeAttribute("data-pointed");
      pointed = item || null;
      if (pointed) pointed.setAttribute("data-pointed", "");
      host.classList.toggle("can-select", !!item);
      hover = pointed;
      read();
    }
    host.addEventListener("pointerdown", function (e) {
      pressed = { item: pointed || rows.children[aim(e)] };
    });
    host.addEventListener("pointercancel", function () { pressed = null; });
    host.addEventListener("pointermove", function (e) {
      if (!e.buttons) pressed = null;
      if (e.pointerType !== "touch" && !pressed) showPoint(rows.children[aim(e)] || null);
    });
    host.addEventListener("pointerleave", function () {
      if (painter) painter.point(0, 0, false);
      showPoint(null);
    });
    host.addEventListener("click", function (e) {
      // Нить за время чтения подписи уже могла уйти из-под курсора.
      // Сохраняем выбор и при перестановке строк между касанием и отпусканием.
      if (!bands.length) return;
      var selected = pressed ? pressed.item : pointed || rows.children[aim(e)];
      pressed = null;
      if (!selected || !rows.contains(selected)) return;
      showPoint(null);
      app.followFlow(selected, { left: e.clientX, top: e.clientY });
    });
    rows.addEventListener("pointerover", point);
    rows.addEventListener("pointerleave", point);
    rows.addEventListener("focusin", function () { hover = null; read(); });
    rows.addEventListener("focusout", function () { win.queueMicrotask(read); });
    doc.addEventListener("visibilitychange", sync);
    if (win.ResizeObserver) {
      this.plotSize = new win.ResizeObserver(layout);
      this.plotSize.observe(canvas);
    } else win.addEventListener("resize", layout);
    if (win.IntersectionObserver) {
      this.plotViewport = new win.IntersectionObserver(function (entries) {
        visible = entries[entries.length - 1].isIntersecting;
        sync();
      });
      this.plotViewport.observe(canvas);
    }
    if (!painter) host.classList.add("no-canvas");
    this.orbit = {
      layout: layout, sync: sync,
      update: function (f, stopped) {
        data = f;
        var next = app.threads;
        // На телефоне пустая сфера скрыта через display:none. При возврате
        // потоков не ждём запоздалый IntersectionObserver, иначе первый кадр
        // уже замкнёт все нити. Читаем геометрию только при возврате.
        if (!visible && !bands.length && next.length && app.page === "now" && !doc.hidden) {
          var rect = canvas.getBoundingClientRect();
          visible = rect.width > 0 && rect.bottom > 0 && rect.top < win.innerHeight;
        }
        if (bands.length !== next.length || next.some(function (b, i) {
          var old = bands[i];
          return old.key !== b.key || old.slot !== b.slot || old.flows !== b.flows || (old.rate > 0) !== (b.rate > 0);
        })) dirty = true;
        bands = next;
        flowing = bands.length > 0;
        // Потеря связи не означает остановку. Без свежих данных сразу
        // снимаем показания, не проигрывая завершение соединений.
        if (painter) painter.update(bands, Motion.on() && !app.lost && (stopped || !!f));
        if (!bands.length) {
          pressed = null;
          if (painter && painter.busy()) hero.dataset.traffic = "closing";
        }
        if (pointed && (!bands.length || !rows.contains(pointed))) showPoint(null);
        if (!bands.length || !rows.contains(hover)) hover = null;
        read();
        sync();
      }
    };
    layout();
  };
  App.prototype.renderNow = function (m) {
    var self = this, doc = this.doc, title = this.$("now-title"), hero = title.closest(".hero");
    if (title.textContent !== m.headline.join("")) {
      title.replaceChildren(doc.createTextNode(m.headline[0]), el(doc, "em", "", m.headline[1]));
      if (Motion.on() && this.page === "now") {
        Motion.g.fromTo(title, { y: 4, opacity: .6 }, { y: 0, opacity: 1, duration: .24, clearProps: "transform,opacity", overwrite: true });
      }
    }
    hero.dataset.tone = m.tone;
    write(this.$("now-caption"), m.linked ? "Подбор обходов" : "Состояние движка");
    var stats = this.$("stats");
    stats.hidden = !m.linked;
    var widest = Math.max(m.stats.targets, m.stats.probes, m.stats.confirms);
    stats.dataset.digits = widest >= 10000000 ? "large" : widest >= 10000 ? "medium" : "small";
    this.$("review-link").hidden = m.linked;
    var lede = this.$("now-lede");
    if (m.work && m.work.length === 2 && lede.textContent !== m.lede) {
      var lines = m.work;
      lede.replaceChildren(doc.createTextNode(lines[0]), el(doc, "span", "divider", " · "), el(doc, "span", "waiting", lines[1]));
    } else write(lede, m.lede);
    ["confirms", "probes", "targets"].forEach(function (id) {
      reading(self.$(id), figure(m.stats[id]));
    });
    var link = this.$("client-unfit");
    link.hidden = !m.stats.unfit;
    if (!link.hidden) write(link, "План не подошёл клиенту " + count(m.stats.unfit, "раз", "раза", "раз") + " →");
    this.renderResources(m);
    this.renderHealth(m);
    this.renderSearches(m);
    this.threads = trafficBands(m.flows, this.threads);
    this.renderPreview(m);
    if (this.orbit) this.orbit.update(m.flows, m.snap.engine_running === false);
  };

  App.prototype.renderHealth = function (m) {
    var doc = this.doc, s = m.snap;
    // При отсутствии поисков не повторяем крупный заголовок в пустой карточке.
    this.$("activity").hidden = !m.searches.length && !m.stats.unfit;
    this.$("health").hidden = m.searches.length > 0;
    this.$("resources").hidden = !m.linked;
    if (m.searches.length) return;
    section(this.$("health-body"), JSON.stringify([m.engine, s.controller_running, m.linked, m.linkUnknown,
      s.live_fresh, s.config_exists, s.unknown_keys]), function () {
      var entries = [];
      function item(name, ok, yes, no, unknown) {
        var description = el(doc, "dd", "", unknown ? "Нет данных" : ok ? yes : no);
        description.dataset.tone = unknown ? "idle" : ok ? "ok" : "warn";
        entries.push(add(el(doc, "div"), el(doc, "dt", "", name), description));
      }
      item("Движок", m.engine, "Запущен", "Остановлен");
      item("Контроллер", s.controller_running, "Запущен", "Остановлен", typeof s.controller_running !== "boolean");
      item("Связь с датапатом", m.linked, "Есть связь", "Нет связи", m.linkUnknown || !m.engine || !s.controller_running);
      item("Снимок контроллера", s.live_fresh, "Свежий", "Нет свежего снимка", !m.engine || !s.controller_running);
      if (typeof s.config_exists === "boolean") item("Конфигурация", s.config_exists, "Загружена", "По умолчанию");
      return entries;
    });
  };

  function figure(v) {
    return amount(v) === null ? "—" : String(v).replace(/\B(?=(\d{3})+(?!\d))/g, " ");
  }

  // Последняя минута в памяти открытой панели. Время на оси соответствует
  // времени снимка. Повторное получение снимка в ту же секунду уточняет точку.
  var HISTORY_MS = 60000;
  function loadSamples(samples, time, stats, interrupted) {
    var prev = samples[samples.length - 1];
    var at = Math.floor(time / 1000) * 1000;
    if (prev && prev.at > at) { samples = []; prev = null; }
    var next = samples.filter(function (s) { return s.at < at && at - s.at <= HISTORY_MS; });
    next.push({
      at: at,
      gap: !!interrupted || !!(prev && (at - prev.at > STALE_MS || (prev.at === at && prev.gap))),
      cpu: stats.cpu, network: stats.conntrack,
      ram: stats.total && stats.memory !== null ? 100 * stats.memory / stats.total : null
    });
    return next;
  }

  function loadTrace(samples, kind) {
    var end = samples[samples.length - 1].at, line = "", low = 100, high = 0;
    var join = false, segments = 0, n = 0;
    samples.forEach(function (s) {
      var pct = percent(s[kind]);
      if (pct === null) { join = false; return; }
      if (s.gap) join = false;
      if (!join) segments++;
      var x = 158 - (end - s.at) * 156 / HISTORY_MS;
      line += (join ? "L" : "M") + x.toFixed(1) + " " + (23 - .2 * pct).toFixed(2);
      if (!join) line += "h.01"; // Одиночная точка после разрыва.
      join = true;
      low = Math.min(low, pct);
      high = Math.max(high, pct);
      n++;
    });
    return { d: line, segments: segments, count: n, min: Math.round(low), max: Math.round(high) };
  }

  function updateTrace(row, samples, visible) {
    var kind = row.dataset.meter;
    if (!samples.length || kind === "gauge" || !kind) return;
    var doc = row.ownerDocument, label = row.firstElementChild;
    var svg = label.querySelector(".load-history");
    if (!svg) {
      svg = svgEl(doc, "svg", { viewBox: "0 0 160 26", preserveAspectRatio: "none", role: "img" }, "load-history");
      svg.appendChild(svgEl(doc, "path", { d: "M2 23H158M2 3V23M41 20V23M80 20V23M119 20V23" }, "history-axis"));
      svg.appendChild(svgEl(doc, "path", {}, "history-line"));
      svg.appendChild(svgEl(doc, "path", {}, "history-now"));
      label.insertBefore(svg, label.querySelector("strong"));
    }
    var trace = loadTrace(samples, kind), at = samples[samples.length-1].at;
    var path = svg.querySelector(".history-line");
    var delta = at - svg.__at;
    svg.__at = at;
    var info = "Последняя минута · " + count(trace.count, "снимок", "снимка", "снимков") +
      " · " + trace.min + (trace.max === trace.min ? "" : "–" + trace.max) + "%";
    svg.setAttribute("aria-label", info);
    label.title = info;
    if (path.getAttribute("d") === trace.d) return;
    path.setAttribute("d", trace.d);
    svg.lastElementChild.setAttribute("d", "M158 " + (23 - samples[samples.length - 1][kind] * .2).toFixed(2) + "h.01");
    if (visible && Motion.on() && path.animate && delta > 0 && delta <= STALE_MS &&
        !samples[samples.length - 1].gap) {
      path.animate([{ transform: "translateX(" + (delta * 97.5 / HISTORY_MS) + "%)" },
        { transform: "translateX(0)" }], { duration: 360, easing: "cubic-bezier(.2,.7,.2,1)" });
    }
  }

  App.prototype.renderResources = function (m) {
    var doc = this.doc, host = this.$("slots"), s = m.stats, sv = s.slots;
    var at = parseTime(m.snap.taken) || this.received;
    this.samples = m.linked ? loadSamples(this.samples, at, s, this.loadInterrupted) : [];
    this.loadInterrupted = false;
    var samples = this.samples, show = this.page === "now" && !doc.hidden;
    var key = JSON.stringify([m.linked, sv, s.cpu, s.cores, s.memory, s.total, s.conntrack, s.limiter, at]);
    if (host.__d2kKey === key) return;
    var rows = [];
    // У показателей разная частота изменений. Сохраняем подписи и шкалы
    // на месте, даже когда меняется нагрузка или лимит одновременных замеров.
    function gauge(kind, name, value, share, cells) {
      var row = host.querySelector('[data-meter="' + kind + '"]');
      if (!row) {
        row = el(doc, "div", "meter");
        row.dataset.meter = kind;
        var label = el(doc, "div", "meter-name");
        add(label, icon(doc, kind), el(doc, "span", "", name), el(doc, "strong"));
        var bar = el(doc, "div");
        bar.setAttribute("aria-hidden", "true");
        add(row, label, bar);
      }
      write(row.querySelector("strong"), value);
      updateTrace(row, samples, show);
      var scale = row.children[1];
      if (cells) {
        if (scale.className !== "slot-cells") {
          scale.replaceChildren();
          scale.className = "slot-cells";
        }
        while (scale.childElementCount > cells.limit) scale.lastChild.remove();
        for (var i = 0; i < cells.limit; i++) {
          var cell = scale.children[i] || scale.appendChild(el(doc, "span", "slot-cell"));
          cell.dataset.on = String(i < cells.active);
        }
      } else {
        if (scale.className !== "meter-track") {
          scale.replaceChildren(el(doc, "span", "meter-fill"));
          scale.className = "meter-track";
        }
        scale.firstChild.style.width = Math.min(100, share * 100) + "%";
      }
      rows.push(row);
      return row;
    }
    if (sv) {
      var slots = gauge("gauge", "Замеры", figure(sv.active) + " из " + figure(sv.limit), sv.active / sv.limit, sv.kind === "cells" ? sv : null);
      slots.title = sv.note;
      var hint = [], text = slots.querySelector("small");
      if (sv.queued > 0) hint.push("В очереди " + sv.queued);
      if (s.limiter) hint.push("Ограничение — " + s.limiter);
      else if (sv.short === "предел по умолчанию") hint.push("Предел по умолчанию");
      if (hint.length) write(text || slots.appendChild(el(doc, "small")), hint.join(" · "));
      else if (text) text.remove();
    }
    if (s.cpu !== null) {
      var cpu = gauge("cpu", "Процессор", s.cpu + "%", s.cpu / 100);
      cpu.title = "Свободно " + (100 - s.cpu) + "%" + (s.cores ? " · " + count(s.cores, "ядро", "ядра", "ядер") : "");
    }
    if (s.memory !== null) gauge("ram", "Память", figure(s.memory) + " / " + figure(s.total) + " МБ", s.memory / s.total);
    if (s.conntrack !== null) gauge("network", "Conntrack", s.conntrack + "%", s.conntrack / 100);
    if (!rows.length) rows.push(el(doc, "p", "empty", m.linked ? "Контроллер не передал показания." : "Текущие показатели недоступны."));
    Array.from(host.children).forEach(function (row) { if (rows.indexOf(row) === -1) row.remove(); });
    rows.forEach(function (row, i) {
      if (host.children[i] !== row) host.insertBefore(row, host.children[i] || null);
    });
    host.__d2kKey = key;
  };
  function address(s) {
    if (!s.ip) return "";
    return (s.family === 6 ? "[" + s.ip + "]" : s.ip) + (s.port ? ":" + s.port : "");
  }

  function context(s) {
    return shapeLabel(s.shape, s.transport, s.target) + " · " + familyLabel(s.family);
  }

  function emptyState(doc, name, title, note) {
    var p = el(doc, "div", "quiet");
    add(p, icon(doc, name), el(doc, "b", "", title), el(doc, "span", "", note));
    return p;
  }

  // Опрос может попасть между pointerdown и pointerup. Пока цель остаётся
  // на месте, её кнопка должна быть тем же DOM-узлом, даже если счётчики выросли.
  function updateRows(host, fill) {
    var before = new Map(), used = new Set(), order = [];
    var focus = host.ownerDocument.activeElement;
    Array.from(host.children).forEach(function (item) { before.set(item.__key, item); });
    fill(function (key, create) {
      // Независимые поиски одного узла в одном контексте могут совпадать по ключу.
      var suffix = 0, id = key;
      while (used.has(id)) id = key + ":" + (++suffix);
      used.add(id);
      var n = before.get(id) || create();
      n.__key = id;
      order.push(n);
      return n;
    });
    before.forEach(function (item, key) { if (!used.has(key)) item.remove(); });
    order.forEach(function (item, i) {
      if (host.children[i] !== item) host.insertBefore(item, host.children[i] || null);
    });
    // insertBefore может сбросить фокус при пересортировке по скорости.
    if (focus !== host.ownerDocument.activeElement && host.contains(focus)) focus.focus({ preventScroll: true });
  }

  App.prototype.renderSearches = function (m) {
    var self = this, doc = this.doc, host = this.$("searches");
    this.$("details-all").hidden = m.running.length < 2;
    if (!m.linked || !m.searches.length) {
      if (host.children.length) host.replaceChildren();
      return;
    }
    // При подтверждении текущая цель меняет раздел. Позиции нужны только
    // в момент перестройки списка, без чтения геометрии при каждом снимке.
    var positions = new Map();
    if (this.page === "now" && Motion.on() && host.__observers !== m.watching.length) {
      Array.from(host.children).forEach(function (node) {
        if (node.animate) positions.set(node, node.getBoundingClientRect().top);
      });
    }
    host.__observers = m.watching.length;
    updateRows(host, function (row) {
      function active(s) {
        var id = JSON.stringify([s.target, s.family, s.transport, s.shape, s.ip, s.port, s.since]);
        var li = row(id, function () { return self.searchRow(); });
        self.updateSearch(li, s);
      }
      m.running.forEach(function (s) { if (m.watching.indexOf(s) < 0) active(s); });
      if (m.queued.length) {
        var queue = row("queue", function () { return el(doc, "li", "queue"); });
        self.updateQueue(queue, m.queued);
      }
      if (m.watching.length) {
        row("watch", function () { return el(doc, "li", "watch-head", "Наблюдение после подтверждения"); });
        m.watching.forEach(active);
      }
    });
    positions.forEach(function (y, node) {
      if (!host.contains(node)) return;
      var delta = y - node.getBoundingClientRect().top;
      if (Math.abs(delta) < 1 || Math.abs(delta) > self.win.innerHeight) return;
      node.animate([{ transform: "translateY(" + delta + "px)", opacity: .42 },
        { transform: "translateY(0)", opacity: 1 }],
        { duration: 435, easing: "cubic-bezier(.2,.76,.24,1)" });
    });
    this.updateWaits();
    this.syncDetails();
  };

  App.prototype.syncDetails = function () {
    var all = this.$("details-all");
    var open = !this.$("searches").querySelector(".search details:not([open])");
    all.setAttribute("aria-expanded", String(open));
    write(all, open ? "Свернуть все" : "Развернуть все");
  };

  App.prototype.updateQueue = function (li, queued) {
    var doc = this.doc;
    section(li, JSON.stringify(queued), function () {
      var ul = el(doc, "ul", "queue-list");
      queued.forEach(function (s) {
        var name = el(doc, "span", "queue-target", targetLabel(s.target));
        var wait = el(doc, "span", "queue-wait");
        wait.__since = parseTime(s.since);
        add(name, el(doc, "small", "", context(s) + (s.ip ? " · " + address(s) : "")));
        ul.appendChild(add(el(doc, "li"), icon(doc, "clock"), name, wait));
      });
      return [el(doc, "p", "queue-head", "В очереди на замер · " + queued.length), ul];
    });
  };

  App.prototype.updateWaits = function () {
    var now = this.serverNow();
    this.$("searches").querySelectorAll(".queue-wait").forEach(function (w) {
      write(w, w.__since ? clock(now - w.__since) : "—");
    });
  };

  App.prototype.searchRow = function () {
    var doc = this.doc, self = this, li = el(doc, "li", "search");
    var fold = el(doc, "details"), head = el(doc, "summary", "search-head");
    var what = el(doc, "span", "search-what"), how = el(doc, "span", "search-how");
    var body = el(doc, "div", "search-details");
    var p = li.__parts = {
      symbol: el(doc, "span", "target-icon"),
      target: el(doc, "strong", "search-target"),
      meta: el(doc, "span", "search-meta"),
      clock: el(doc, "span", "search-clock"),
      current: el(doc, "span", "search-current"),
      phase: el(doc, "p", "search-phase"),
      question: el(doc, "p", "search-question"),
      more: el(doc, "p", "search-more"),
      track: el(doc, "span", "track"),
      steps: el(doc, "ol", "steps")
    };
    p.track.setAttribute("aria-hidden", "true");
    add(head, p.symbol,
      add(what, p.target, p.meta), add(how, p.current, p.track), p.clock, icon(doc, "down"));
    add(body, p.phase, p.question, p.more, p.steps);
    fold.addEventListener("toggle", function () { self.syncDetails(); });
    return add(li, add(fold, head, body));
  };

  App.prototype.updateSearch = function (li, s) {
    var doc = this.doc, p = li.__parts, key = JSON.stringify(s);
    li.__since = parseTime(s.since);
    this.updateClock(li);
    if (li.__data === key) return;
    li.__data = key;
    write(p.target, targetLabel(s.target));
    write(p.meta, context(s));
    var phase = str(s.phase) || "этап не указан";
    var label = phase.charAt(0).toUpperCase() + phase.slice(1);
    write(p.phase, label + (s.candidate ? " — " + s.candidate : ""));
    p.question.hidden = s.phase !== TRACK[2].phases[0] || !str(s.question);
    write(p.question, p.question.hidden ? "" : "Вопрос коробке: " + str(s.question));
    var meta = [];
    if (s.ip) meta.push(el(doc, "span", "mono", address(s)));
    if (num(s.attempts)) meta.push(el(doc, "span", "", count(s.attempts, "план", "плана", "планов")));
    if (num(s.probes)) meta.push(el(doc, "span", "", count(s.probes, "зонд", "зонда", "зондов")));
    if (s.source) meta.push(el(doc, "span", "", s.source));
    p.more.hidden = !meta.length;
    p.more.replaceChildren.apply(p.more, meta);
    var tr = trackFor(s.phase);
    var glyph = !tr ? "globe" : tr.voice ? "pulse" :
      ["clock", "find", "sense", "sliders", "synth", "verify", "watch"][tr.at];
    var lastPhase = p.current.textContent;
    if (li.dataset.phase !== glyph) {
      li.dataset.phase = glyph;
      p.symbol.replaceChildren(icon(doc, glyph));
    }
    li.dataset.done = String(!!tr && !tr.voice && tr.at === TRACK.length - 1);
    p.track.hidden = p.steps.hidden = !tr;
    write(p.current, tr ? tr.steps[tr.at].label : label);
    if (!tr) { p.track.replaceChildren(); p.steps.replaceChildren(); return; }
    if (this.page === "now" && lastPhase && lastPhase !== p.current.textContent && Motion.on() && li.animate) {
      p.current.animate([{ opacity: .2, transform: "translateY(5px)" },
        { opacity: 1, transform: "translateY(0)" }], { duration: 325, easing: "ease-out" });
      p.symbol.animate([{ transform: "scale(.78)" }, { transform: "scale(1.12)", offset: .55 },
        { transform: "scale(1)" }], { duration: 370, easing: "ease-out" });
      if (li.dataset.done === "true") {
        li.animate([{ backgroundColor: "transparent" },
          { backgroundColor: "var(--confirmed)", offset: .3 },
          { backgroundColor: "transparent" }], { duration: 1640 });
      }
    }
    // Это положение текущего этапа в схеме. Готовый план может
    // попасть на проверку сразу, без собственной стадии синтеза.
    p.track.style.setProperty("--phase", (tr.at + .5) * 100 / tr.steps.length + "%");
    if (p.track.children.length !== tr.steps.length) {
      p.track.replaceChildren();
      p.steps.replaceChildren();
      tr.steps.forEach(function (step) {
        p.track.appendChild(el(doc, "span", "track-step", step.label));
        p.steps.appendChild(el(doc, "li", "", step.label));
      });
    }
    tr.steps.forEach(function (_, i) {
      var status = i === tr.at ? "now" : i < tr.at ? "before" : "after";
      p.track.children[i].dataset.state = p.steps.children[i].dataset.state = status;
      if (i === tr.at) p.steps.children[i].setAttribute("aria-current", "step");
      else p.steps.children[i].removeAttribute("aria-current");
    });
  };

  App.prototype.updateClock = function (li) {
    var clockNode = li.__parts.clock;
    write(clockNode, li.__since ? clock(this.serverNow() - li.__since) : "—");
    clockNode.title = li.__since ? "С " + localTime(li.__since) : "";
  };

  App.prototype.tick = function () {
    if (this.doc.hidden) return;
    this.updateSeason(new Date());
    this.renderNotice();
    if (this.page === "updates" && this.updatePending && this.updatePending.action === "install")
      write(this.$("update-checked"), installElapsed(this.updatePending));
    if (!this.m || this.page !== "now" || this.lost) return;
    var rows = this.$("searches").children;
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].__parts) this.updateClock(rows[i]);
      else if (rows[i].__key === "queue") this.updateWaits();
    }
  };
  /* Потоки. Отбор и сортировка работают только с последним снимком в памяти. */
  function speed(v) {
    if (amount(v) === null) return "—";
    return v < 1000 ? figure(v) + " кБ/с" : (v / 1000).toLocaleString("ru-RU", { maximumFractionDigits: 2 }) + " МБ/с";
  }

  function bytes(v) {
    if (amount(v) === null) return "—";
    var units = ["Б", "кБ", "МБ", "ГБ", "ТБ"], i = 0;
    while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
    return v.toLocaleString("ru-RU", { maximumFractionDigits: 1 }) + " " + units[i];
  }

  function bySpeed(a, b) {
    return (amount(b.in_kBps) === null ? -1 : b.in_kBps) - (amount(a.in_kBps) === null ? -1 : a.in_kBps);
  }

  function flowKey(r) {
    return "flow:" + JSON.stringify([r.target, r.transport, r.family, r.port, r.known_service]);
  }

  function flowName(doc, r, app) {
    var lookup = app && !!r.target;
    var host = el(doc, lookup ? "button" : "span", "flow-name");
    var meta = context(r) + (r.port ? " · " + r.port : "");
    if (r.known_service && r.known_service !== r.target) meta += " · " + str(r.known_service);
    var name = el(doc, "b", "", targetLabel(r.target));
    if (lookup) {
      host.type = "button";
      host.classList.add("target-lookup");
      host.dataset.key = flowKey(r);
      host.title = "Найти цель в каталоге";
      host.setAttribute("aria-label", host.title + " · " + name.textContent + " · " + meta);
      name.appendChild(icon(doc, "corner"));
      host.addEventListener("click", function () {
        // Адреса из снимка не переносим в историю браузера.
        app.$("filter").value = str(r.target);
        app.filter = app.$("filter").value.trim().toLowerCase();
        app.$("protocol").value = app.protocol = "";
        app.go("catalog");
      });
    }
    return add(host, name, el(doc, "small", "", meta));
  }

  App.prototype.selectFlows = function (name) {
    this.flowState = "";
    this.$("flow-filter").value = name || "";
    this.flowOrigin = null;
  };

  App.prototype.followFlow = function (button, origin) {
    var band = this.threads.find(function (b) { return b.key === button.__key; });
    if (!band) return;
    if (!origin) {
      var from = button.getBoundingClientRect();
      origin = { left: from.left + 5, top: from.top + from.height / 2 };
    }
    this.selectFlows(band.row.target);
    this.flowOrigin = { key: band.key, slot: band.slot };
    this.go("flows");
    var dest = this.$("flow-rows").querySelector("[data-origin]");
    if (!dest) return;
    var name = dest.querySelector(".flow-name");
    if (name.getBoundingClientRect().bottom > this.win.innerHeight - 72) {
      name.scrollIntoView({ block: "center" });
    }
    if (!Motion.on() || !name.animate) return;
    // Та же цветная точка покидает дугу или строку обзора и приходит к
    // точному контексту в таблице. Переход не задерживает управление.
    var to = name.getBoundingClientRect();
    var dx = origin.left - to.left - 5, dy = origin.top - to.top - to.height / 2;
    var dot = dest.querySelector(".thread-pin");
    dot.animate([
      { transform: "translate(" + dx + "px," + dy + "px) scale(1.35)", opacity: .55 },
      { transform: "translate(0,0) scale(1.2)", offset: .78, opacity: 1 },
      { transform: "scale(1)" }
    ], { duration: 435, easing: "cubic-bezier(.26,.72,.18,1)" });
    dest.animate([{ backgroundColor: "transparent" },
      { backgroundColor: "var(--wash)", offset: .45 },
      { backgroundColor: "transparent" }], { duration: 1200 });
  };

  App.prototype.renderPreview = function (m) {
    var self = this, doc = this.doc, sectionNode = this.$("traffic-preview"), f = m.flows;
    sectionNode.hidden = !f || !f.total || !f.rows.length;
    this.$("mobile-traffic").hidden = sectionNode.hidden;
    var hero = this.$("hero");
    if (!sectionNode.hidden || hero.dataset.traffic !== "closing") {
      hero.dataset.traffic = sectionNode.hidden ? "none" : "present";
    }
    if (sectionNode.hidden) {
      var previous = this.$("top-flows");
      if (previous.childElementCount) { previous.replaceChildren(); previous.__d2kKey = null; }
      return;
    }
    var total = count(f.total, "поток", "потока", "потоков");
    write(this.$("mobile-count"), total);
    write(this.$("traffic-title"), total);
    var rows = this.threads.slice(0, 4).map(function (b) { return b.row; });
    var max = amount(rows[0].in_kBps);
    var host = this.$("top-flows"), key = JSON.stringify(rows);
    if (host.__d2kKey === key) return;
    updateRows(host, function (row) {
      rows.forEach(function (r, rank) {
        var item = row(flowKey(r), function () {
          var button = el(doc, "button", "flow-preview");
          button.type = "button";
          button.title = "Показать потоки цели";
          button.addEventListener("click", function () { self.followFlow(button); });
          var bar = el(doc, "span", "share");
          bar.setAttribute("aria-hidden", "true");
          return add(button, flowName(doc, r), add(bar, el(doc, "span")), el(doc, "span", "rate"));
        });
        item.__rate = r.in_kBps;
        item.style.setProperty("--thread", "var(--thread-" + self.threads[rank].slot + ")");
        item.title = "Показать потоки цели · " + count(r.flows, "поток", "потока", "потоков");
        item.querySelector(".share span").style.width = (max && amount(r.in_kBps) !== null ? 100 * r.in_kBps / max : 0) + "%";
        write(item.querySelector(".rate"), speed(r.in_kBps));
      });
    });
    host.__d2kKey = key;
  };

  function flowStates(doc, r) {
    var states = el(doc, "div", "states");
    FLOW_STATES.forEach(function (s) {
      if (!amount(r[s[0]])) return;
      var state = el(doc, "span", "state", s[1] + " · " + figure(r[s[0]]));
      state.dataset.kind = s[0];
      state.title = s[2];
      states.appendChild(state);
    });
    if (!states.children.length) states.textContent = "—";
    return states;
  }

  // Поперечное сечение пучка у входа пропорционально числу потоков.
  // Для большого снимка уплотняем только рисунок, а не показания легенды.
  function flowBundles(f) {
    if (!f || !amount(f.total)) return null;
    var at = 0, out = [];
    for (var i = 0; i < FLOW_STATES.length; i++) {
      var kind = FLOW_STATES[i][0], n = amount(f.counts[kind]);
      if (n === null || !Number.isInteger(n)) return null;
      var start = at / f.total;
      at += n;
      out.push({ kind: kind, start: start, end: at / f.total,
        lines: n ? Math.max(1, Math.round(n * Math.min(1, 56 / f.total))) : 0 });
    }
    return at === f.total ? out : null;
  }

  // Сама кривая обрезает штрих, когда он уходит за конец пути.
  // Головка и хвост идут с одной скоростью, свет остаётся в точке.
  function traceBundle(group, button, delay) {
    if (!Motion.on() || !group.animate) return;
    var dot = button.querySelector(".flow-sink");
    // Переход с нити на её кнопку не прерывает уже начатый пролёт.
    if (dot.__run && dot.__run.playState === "running" && !dot.__run.effect.getTiming().delay) return;
    var timing = { duration: 1120, delay: delay || 0 };
    group.querySelectorAll(".flow-glint, .flow-tip").forEach(function (path) {
      if (path.__run) path.__run.cancel();
      var size = path.classList.contains("flow-tip") ? 6 : 68;
      path.__run = path.animate([
        { strokeDashoffset: size + "px", opacity: 0, offset: 0 },
        { strokeDashoffset: (size - 65) + "px", opacity: 1, offset: .075 },
        { strokeDashoffset: (size - 1000) + "px", opacity: 1, offset: .82 },
        { strokeDashoffset: (size - 1100) + "px", opacity: 1, offset: .90 },
        { strokeDashoffset: (size - 1100) + "px", opacity: 0, offset: 1 }
      ], timing);
    });
    if (dot.__run) dot.__run.cancel();
    dot.__run = dot.animate([
      { opacity: 0, transform: "translateX(-2px) scale(.5)", offset: .806 },
      { opacity: .96, transform: "scale(.82)", offset: .820 },
      { opacity: 1, transform: "scale(1)", offset: .85, easing: "ease-out" },
      { opacity: 0, transform: "scale(.45)", offset: 1 }
    ], timing);
  }

  function paintBundles(host, f, selected) {
    var doc = host.ownerDocument, bundles = flowBundles(f);
    host.hidden = !bundles;
    if (!bundles) return;
    host.style.setProperty("--total", f.total);
    var rows = f.counts.pending || selected === "pending" ? 6 : 5;
    var key = JSON.stringify([f.counts,rows]);
    if (host.__layout !== key) {
      var height = 40 * rows;
      var svg = host.firstChild;
      if (!svg) {
        svg = svgEl(doc, "svg", { preserveAspectRatio: "none", "aria-hidden": "true" }, "drawing");
        var defs = svg.appendChild(svgEl(doc, "defs", {}));
        bundles.forEach(function (b, index) {
          svgPaint(defs, "thread-" + index, [["var(--key)", .48], ["var(--key)", 1, .28],
            ["var(--key)", .58, .65], ["var(--key)", .95]]);
          defs.lastChild.dataset.kind = b.kind;
        });
        host.appendChild(svg);
      }
      svg.setAttribute("viewBox", "0 0 640 " + height);
      bundles.forEach(function (b, index) {
        var group = svg.querySelector('g[data-kind="' + b.kind + '"]');
        var button = host.parentNode.querySelector('.legend [data-kind="' + b.kind + '"]');
        if (!b.lines) {
          if (group) {
            group.remove();
            button.classList.remove("traced");
            var dot = button.querySelector(".flow-sink");
            if (dot.__run) dot.__run.cancel();
          }
          return;
        }
        // Меняем число нитей и форму пучка на месте. Свежий снимок
        // не обрывает подсветку и не воспроизводит появление всей схемы.
        if (!group) {
          group = svgEl(doc, "g", { "data-kind": b.kind });
          var ray = plate(group, "", "none", "var(--key)", 2.7);
          var tip = plate(group, "", "none", "var(--ink)", 3.1);
          ray.setAttribute("class", "flow-glint");
          tip.setAttribute("class", "flow-tip");
          ray.setAttribute("pathLength", 1000);
          tip.setAttribute("pathLength", 1000);
          var hit = plate(group, "", "none", "transparent", 19);
          hit.setAttribute("class", "flow-hit");
          group.addEventListener("click", function () { button.click(); });
          group.addEventListener("pointerenter", function () { button.classList.add("traced"); traceBundle(group, button); });
          group.addEventListener("pointerleave", function () { button.classList.remove("traced"); });
          group.__strokes = [];
          var before = bundles.slice(index + 1).map(function (next) {
            return svg.querySelector('g[data-kind="' + next.kind + '"]');
          }).find(Boolean);
          svg.insertBefore(group, before || null);
        }
        var dest = index * 40 + 20, strokes = group.__strokes;
        var n = b.lines, extent = Math.min(26, (n - 1) * 4);
        var arc = "";
        while (strokes.length > n) strokes.pop().remove();
        for (var j = 0; j < n; j++) {
          var k = (j + .5) / n, shift = k - .5;
          var start = height * (.26 + .48 * (b.start + k * (b.end - b.start)));
          var bend = height * .5 + (start - height * .5) * .55;
          var end = dest + shift * extent;
          var path = "M0 " + start + "C130 " + start + " 146 " + (bend + 11) + " 238 " + bend +
            "S425 " + (end - shift * 55) + " 522 " + end + "S617 " + dest + " 640 " + dest;
          if (j === Math.floor(n / 2)) arc = path;
          if (!strokes[j]) {
            var line = svgEl(doc, "path", { fill: "none", stroke: "url(#thread-" + index + ")" });
            strokes.push(group.insertBefore(line, group.querySelector(".flow-glint")));
          }
          strokes[j].setAttribute("d", path);
          strokes[j].setAttribute("stroke-width", n > 5 ? 1.1 : 1.65);
        }
        group.querySelectorAll(".flow-glint, .flow-tip, .flow-hit").forEach(function (path) { path.setAttribute("d", arc); });
        group.lastChild.setAttribute("stroke-width", Math.max(19, extent));
        if (!host.__layout && index < 2) traceBundle(group, button, 160 + index * 180);
      });
      host.__layout = key;
    }
    host.querySelectorAll("g").forEach(function (g) {
      g.dataset.dim = String(!!selected && g.dataset.kind !== selected);
      g.classList.toggle("picked", g.dataset.kind === selected);
    });
  }

  App.prototype.renderFlows = function (m) {
    var self = this, doc = this.doc, f = m.flows;
    var header = this.$("flow-summary"), host = this.$("flow-rows");
    var limit = this.$("flow-limit");
    limit.hidden = !f || !amount(m.k.flow_watch_full);
    if (!limit.hidden) write(limit, "Случаев, когда не хватило места для наблюдения за потоком, — " + figure(m.k.flow_watch_full) + ".");
    var empty = !f || !f.rows.length;
    this.$("flow-tools").hidden = host.hidden = empty;
    if (empty) {
      this.$("flow-result").hidden = true;
      section(header, "empty:" + !!f + m.state, function () {
        return [emptyState(doc, "pulse", f ? "Пока нет наблюдений" : "Потоки недоступны",
          f ? "Здесь появятся соединения, о которых сообщит контроллер." :
            m.linked ? "В снимке нет сведений о потоках." : m.state + ".")];
      });
      host.replaceChildren();
      host.__d2kKey = null;
      return;
    }
    // Постоянные кнопки легенды сохраняют фокус при каждом новом снимке.
    if (header.__d2kKey !== "flows") {
      var head = el(doc, "div", "flow-head");
      add(head, el(doc, "h2"), el(doc, "span", "flow-in", "Входящие"), el(doc, "strong"),
        el(doc, "p", "flow-about", "Скорость и объём — с IP-заголовками."));
      var strip = el(doc, "div", "flow-strip"), options = el(doc, "div", "legend");
      strip.setAttribute("aria-hidden", "true");
      options.setAttribute("role", "group");
      options.setAttribute("aria-label", "Показать цели с выбранным состоянием");
      FLOW_STATES.forEach(function (s) {
        var button = el(doc, "button", "state", s[1]);
        button.type = "button";
        button.title = s[2];
        button.dataset.kind = s[0];
        button.appendChild(el(doc, "span", "flow-sink")).setAttribute("aria-hidden", "true");
        button.appendChild(el(doc, "b"));
        button.addEventListener("click", function () {
          self.flowState = self.flowState === s[0] ? "" : s[0];
          self.renderFlows(self.m);
        });
        options.appendChild(button);
        function highlight(on) {
          var line = strip.querySelector('g[data-kind="' + s[0] + '"]');
          if (!line) return;
          if (on && !line.classList.contains("traced")) traceBundle(line, button);
          line.classList.toggle("traced", on);
        }
        button.addEventListener("pointerenter", function () { highlight(true); });
        button.addEventListener("pointerleave", function () { highlight(false); });
        button.addEventListener("focus", function () { highlight(true); });
        button.addEventListener("blur", function () { highlight(false); });
      });
      var note = el(doc, "div", "state-note");
      var all = add(el(doc, "button", "text-button", "Все состояния"), icon(doc, "cross"));
      all.type = "button";
      all.dataset.kind = "";
      all.addEventListener("click", function () {
        var last = options.querySelector('[aria-pressed="true"]');
        self.flowState = "";
        self.renderFlows(self.m);
        if (last && !last.hidden) last.focus({preventScroll:true});
        else self.$("flow-filter").focus({preventScroll:true});
      });
      add(note, el(doc,"p"), all);
      var scene = add(el(doc, "div", "flow-scene"), head, strip,
        el(doc, "p", "incomplete-flow", "Для распределения нужны все счётчики состояний."), options);
      header.replaceChildren(scene, note);
      header.__d2kKey = "flows";
    }
    reading(header.querySelector("h2"), count(f.total, "поток", "потока", "потоков"));
    reading(header.querySelector(".flow-head strong"), speed(f.speed));
    var hint = "";
    paintBundles(header.querySelector(".flow-strip"), f, this.flowState);
    header.querySelectorAll(".legend button").forEach(function (button) {
      var kind = button.dataset.kind;
      button.hidden = kind === "pending" && !f.counts.pending && kind !== self.flowState;
      reading(button.lastChild, figure(f.counts[kind]));
      button.setAttribute("aria-pressed", String(kind === self.flowState));
      if (kind && kind === self.flowState) hint = button.title + " В строке показаны все потоки этой цели в том же контексте.";
    });
    var note = header.querySelector(".state-note");
    note.hidden = !hint;
    write(note.firstChild, hint);
    var query = normName(this.$("flow-filter").value.trim()), order = this.$("flow-order").value;
    var rows = f.rows.filter(function (r) {
      if (self.flowState && !amount(r[self.flowState])) return false;
      return !query || normName(r.target).includes(query) || normName(r.known_service).includes(query);
    });
    this.$("flow-result").hidden = !(query || this.flowState);
    write(this.$("flow-count"), "Показано " + figure(rows.length) + " из " + figure(f.rows.length) +
      plural(f.rows.length, " строки", " строк", " строк"));
    rows.sort(function (a, b) {
      if (order === "size") return (b.bytes_in || 0) - (a.bytes_in || 0);
      if (order === "name") return str(a.target).localeCompare(str(b.target));
      return bySpeed(a, b);
    });
    var key = JSON.stringify([rows, this.flowOrigin, this.flowState, f.speed]);
    if (host.__d2kKey === key) return;
    if (!rows.length) {
      host.replaceChildren(emptyState(doc, "find", "Совпадений нет", "Измените запрос или выберите другое состояние."));
      host.__d2kKey = key;
      return;
    }
    var tbody = host.querySelector("tbody");
    if (!tbody) {
      var table = el(doc, "table", "flow-table"), tr = el(doc, "tr");
      tbody = el(doc, "tbody");
      table.setAttribute("aria-label", "Наблюдаемые соединения");
      ["Цель", "Состояние потоков", "Входящие", "Получено"].forEach(function (label) {
        var th = el(doc, "th", "", label);
        th.scope = "col";
        tr.appendChild(th);
      });
      host.replaceChildren(add(table, add(el(doc, "thead"), tr), tbody));
    }
    updateRows(tbody, function (row) {
      rows.forEach(function (r) {
        var item = row(flowKey(r), function () {
          return add(el(doc, "tr"), add(el(doc, "td"), flowName(doc, r, self)), el(doc, "td"),
            el(doc, "td", "rate"), el(doc, "td", "volume"));
        });
        if (self.flowOrigin && self.flowOrigin.key === flowKey(r)) {
          if (!item.hasAttribute("data-origin")) {
            var pin = el(doc, "span", "thread-pin");
            pin.setAttribute("aria-hidden", "true");
            item.querySelector(".flow-name").prepend(pin);
            item.setAttribute("data-origin", "");
          }
          item.style.setProperty("--thread", "var(--thread-" + self.flowOrigin.slot + ")");
        } else if (item.hasAttribute("data-origin")) {
          item.removeAttribute("data-origin");
          item.style.removeProperty("--thread");
          item.querySelector(".thread-pin").remove();
        }
        var states = FLOW_STATES.map(function (s) { return r[s[0]]; }).join("|");
        if (states !== item.__states) {
          item.cells[1].replaceChildren(flowStates(doc, r));
          item.__states = states;
        }
        item.querySelectorAll(".state").forEach(function (tag) {
          tag.classList.toggle("match", tag.dataset.kind === self.flowState);
        });
        var rate = item.cells[2];
        var portion = f.speed > 0 && r.in_kBps > 0 ? Math.min(1, r.in_kBps / f.speed) : 0;
        rate.style.setProperty("--portion", portion);
        write(rate, speed(r.in_kBps));
        write(item.cells[3], bytes(r.bytes_in));
      });
    });
    host.__d2kKey = key;
  };

  /* Общее поле поиска для семейств и конкретных целей. */
  function protocolOf(r) {
    return str(r.protocol) || shapeLabel(r.shape, r.transport, r.target);
  }

  function exceptionName(e) { return str(e && typeof e === "object" ? e.name : e); }

  App.prototype.matches = function (target) {
    if (!this.filter) return true;
    var value = normName(target);
    return value.includes(this.filter) || value + "." === this.filter;
  };

  App.prototype.matchFamily = function (g) {
    if (this.protocol && protocolOf(g) !== this.protocol) return "";
    var self = this, name = normName(this.filter), suffix = normName(g.suffix);
    if (!name || this.matches(g.suffix)) return "listed";
    // Одного суффикса недостаточно, чтобы приписать цели применение плана.
    if (list(g.exceptions).some(function (x) { return normName(exceptionName(x)) === name; })) return "exception";
    if (list(g.evidence).some(function (d) { return self.matches(d); }) ||
        list(g.exceptions).some(function (x) { return self.matches(exceptionName(x)); })) return "listed";
    return suffix && name.endsWith("." + suffix) ? "suffix" : "";
  };

  App.prototype.renderCatalog = function () {
    var m = this.m;
    if (!m) return;
    var self = this, doc = this.doc;
    var key = JSON.stringify([this.filter, this.protocol, m.linked, m.catalog, m.k.newchain_bindings,
      this.catalogRevision || [m.groups, m.boxes]]);
    if (key === this.catalogKey) return;
    var query = this.filter || this.protocol ? JSON.stringify([this.filter, this.protocol]) : "";
    var note = this.$("catalog-note");
    note.hidden = m.linked && m.catalog;
    write(note, !m.catalog ? "Каталог недоступен. Панель не получила сохранённые решения." :
      !m.linked ? "Показан сохранённый каталог. Применение планов сейчас не подтверждено." : "");
    var protocols = new Set(), owners = new Map();
    m.groups.forEach(function (g) { protocols.add(protocolOf(g)); });
    m.boxes.forEach(function (b, i) {
      list(b.plans).forEach(function (p) {
        if (!owners.has(p.id)) owners.set(p.id, []);
        owners.get(p.id).push({ id: str(b.id), n: i + 1 });
      });
      list(b.bindings).forEach(function (bd) { protocols.add(protocolOf(bd)); });
    });
    list(m.k.newchain_bindings).forEach(function (b) { protocols.add(protocolOf(b)); });
    if (this.protocol) protocols.add(this.protocol);
    var select = this.$("protocol"), names = Array.from(protocols).sort();
    if (section(select, JSON.stringify(names), function () {
      var all = el(doc, "option", "", "Все протоколы");
      all.value = "";
      return [all].concat(names.map(function (name) { return el(doc, "option", "", name); }));
    })) select.value = this.protocol;
    var families = [];
    m.groups.forEach(function (g) {
      var match = self.matchFamily(g);
      if (match) families.push({ group: g, match: match });
    });
    this.renderFamilies(m, families, owners, key, query);
    var bindings = this.renderBoxes(m, key, query);
    this.$("filter-result").hidden = !query;
    this.catalogKey = key;
    var countNode = this.$("filter-count");
    write(countNode, (this.filter || this.protocol) && m.catalog ?
      "Найдено " + count(families.length, "семейство", "семейства", "семейств") +
      ", " + count(bindings, "цель", "цели", "целей") : "");
  };

  App.prototype.renderFamilies = function (m, groups, owners, key, query) {
    var doc = this.doc, self = this;
    section(this.$("families-body"), key, function () {
      if (!m.catalog) return [el(doc, "p", "empty", "Нет данных о семействах.")];
      if (!m.groups.length) return [el(doc, "p", "empty",
        "Семейство появится, когда D2K подтвердит один план на нескольких доменах одного суффикса.")];
      if (!groups.length) return [el(doc, "p", "empty", "Подходящих семейств нет.")];
      return groups.map(function (entry) {
        var g = entry.group;
        var active = !!(m.linked && g.active);
        var wrap = el(doc, "div", "ftag-wrap");
        var fold = el(doc, "details", "family");
        fold.dataset.key = "family:" + JSON.stringify([g.suffix, g.family, g.transport, g.shape, g.probe_path || "/", g.ech_origin || ""]);
        var head = el(doc, "summary");
        var name = el(doc, "span", "ftag-name");
        var suffix = el(doc, "b");
        add(suffix, el(doc, "span", "", "*."), str(g.suffix));
        add(name, suffix, el(doc, "small", "", context(g)));
        var ev = list(g.evidence), dead = new Map();
        list(g.exceptions).forEach(function (x) {
          var nm = exceptionName(x);
          if (!nm) return;
          if (dead.has(nm)) { dead.get(nm).n++; return; }
          dead.set(nm, { name: nm, reason: str(x && x.reason) || "Общий план не подошёл", n: 1 });
        });
        var proof = el(doc, "span", "ftag-proof",
          count(amount(g.evidence_count) === null ? ev.length : g.evidence_count, "домен", "домена", "доменов"));
        if (dead.size) proof.appendChild(el(doc, "small", "", count(dead.size, "исключение", "исключения", "исключений")));
        var state = tag(doc, active ? "Применяется" : "Не подтверждено", active ? "ok" : "mute");
        if (entry.match === "exception") state = tag(doc, "Исключение", "warn");
        if (entry.match === "suffix") state = tag(doc, "По суффиксу", "mute");
        add(head, icon(doc, "down"), name, proof);
        var more = el(doc, "div", "ftag-more");
        if (entry.match === "suffix") more.appendChild(el(doc, "p", "suffix-note",
          "Совпал суффикс имени. Применимость плана к этому соединению зависит от его протокола и контекста."));
        if (g.ech_origin) more.appendChild(el(doc, "p", "", "ECH · " + g.ech_origin));
        if (g.probe_path && g.probe_path !== "/") more.appendChild(el(doc, "p", "", "Путь · " + g.probe_path));
        if (g.plan_id) more.appendChild(add(el(doc, "p"), "План ", el(doc, "code", "", g.plan_id)));
        if (ev.length) {
          more.appendChild(el(doc, "h3", "", "Подтверждено на доменах"));
          var names = el(doc, "ul", "evidence");
          ev.forEach(function (host) { names.appendChild(el(doc, "li", "", host)); });
          more.appendChild(names);
        }
        if (dead.size) {
          more.appendChild(el(doc, "h3", "", "Исключения"));
          dead.forEach(function (x) {
            add(more, add(el(doc, "p", "except"), el(doc, "b", "", x.name), " — " + x.reason +
              (x.n > 1 ? " (планов " + x.n + ")" : "")));
          });
        }
        if (!more.childNodes.length) more.appendChild(el(doc, "p", "", "В снимке нет подробностей."));
        fold.open = !!self.filter && !self.matches(g.suffix);
        add(wrap, add(fold, head, more));
        var links = add(el(doc, "div", "ftag-boxes"), state);
        if (g.plan_id && owners.has(g.plan_id)) {
          owners.get(g.plan_id).forEach(function (o) {
            var button = el(doc, "button", "ftag-box text-button", "Коробка " + o.n);
            button.type = "button";
            button.dataset.key = "owner:" + fold.dataset.key + ":" + o.id;
            button.style.setProperty("--wire", "var(--thread-" + ((o.n - 1) % 4) + ")");
            button.appendChild(icon(doc, "arrow"));
            button.addEventListener("click", function () { self.showBox(o.id); });
            links.appendChild(button);
          });
        } else links.appendChild(el(doc, "small", "", "Нет связи с коробкой"));
        return add(wrap, links);
      });
    }, query);
  };

  App.prototype.showBox = function (id) {
    var body = this.$("boxes-body");
    function find() {
      return Array.from(body.querySelectorAll(".crate")).find(function (c) { return c.dataset.key === "box:" + id; });
    }
    var crate = find();
    if (!crate) {
      // Например, имя найдено только в исключениях, без индивидуальной привязки.
      this.$("filter").value = this.filter = "";
      this.$("protocol").value = this.protocol = "";
      this.renderCatalog();
      crate = find();
    }
    if (!crate) return;
    if (this.path === "families") this.go("boxes");
    if (!crate.open) {
      crate.__populate();
      if (Motion.on()) crateToggle(crate); else crate.open = true;
    }
    var lid = crate.querySelector(".crate-lid");
    lid.focus({ preventScroll: true });
    crate.scrollIntoView({ block: "start", behavior: Motion.on() ? "smooth" : "auto" });
  };

  // В навигаторе сохраняем номера из полного каталога, в том числе
  // после фильтра. Высота слоя относится только к показанным целям.
  function rackUnit(doc, index, n, max) {
    var number = index + 1;
    var button = el(doc, "button", "rack-unit");
    button.type = "button";
    button.setAttribute("aria-label", "Коробка " + number + " · " + count(n, "цель", "цели", "целей"));
    button.style.setProperty("--wire", "var(--thread-" + (index % 4) + ")");
    var svg = svgEl(doc, "svg", { viewBox: "0 0 118 130", "aria-hidden": "true" }, "drawing");
    var defs = svg.appendChild(svgEl(doc, "defs", {})), id = "rack-" + index;
    var ink = "var(--wire)";
    var glow = svgPaint(defs, id + "-core", [[ink,.08],[ink,.88,"52%"],[ink,.22]]);
    var upper = svgPaint(defs, id + "-roof", ["#f7fbff","#a1adba","#657385"], "diag");
    var left = svgPaint(defs, id + "-shell", ["#4a596c","#263242","#202a39"]);
    var pitch = max > 0 ? 61 / max : 0, high = pitch * n;
    // Точка опоры общая. Грани и отметки делений поднимаются вместе.
    var housing = svg.appendChild(svgEl(doc, "g", { transform: "translate(59 93)" }));
    var bezel = "M-47 0L0-21 47 0 0 21Z";
    plate(housing, "M-57 5L0-20 57 5 0 31Z", "var(--line)");
    plate(housing, "M-51 5L0-18 51 5 0 28Z", "#222d39");
    plate(housing, "M-51 5L0 28 51 5V10L0 33 -51 10Z", "#131923", "#485567", .7);
    plate(housing, "M-48 8L-15 23M-9 25L-4 27", "none", ink, 1.5);
    // Общая кромка скрывает ещё не поднятые деления. Высота крышки
    // и делений меняется вместе, сами грани не растягиваются.
    var well = defs.appendChild(svgEl(doc, "clipPath", { id: id + "-well" }));
    plate(well, "M-54-106H54V-1L0 23 -54-1Z", "#fff");
    var slot = housing.appendChild(svgEl(doc, "g", { "clip-path": "url(#" + id + "-well)" }));
    var layers = slot.appendChild(svgEl(doc, "g", {}, "rack-layers"));
    layers.style.setProperty("--rise", high + "px");
    var y = -high;
    if (n) {
      plate(layers, "M-47 " + y + "l47 21 47-21V2L0 23 -47 2Z", "#101a28");
      plate(layers, "M-47 " + y + "l47 21V23L-47 2Z", left);
      plate(layers, "M-47 " + y + "l47 21 47-21V2L0 23 -47 2Z", glow).setAttribute("opacity", ".65");
      // На плотной шкале число рисок ограничено шагом, значения всегда точны.
      var stride = Math.max(1, Math.ceil(max / 10));
      for (var i = 0; i < n; i += stride) {
        var at = -i * pitch;
        plate(layers, "M-47 " + at + "l47 21 47-21", "none", "#111923", 2.7);
        plate(layers, "M-47 " + (at + .4) + "l47 21 47-21", "none", ink, 1.2);
      }
    }
    var top = layers.appendChild(svgEl(doc, "g", { transform: "translate(0 " + y + ")" }, "rack-top"));
    plate(top, "M-47 -4L0 17 47 -4V0L0 21 -47 0Z", left, "#75808e", .6);
    plate(top, bezel, upper, "#e4e9ee", .8).setAttribute("transform", "translate(0 -4)");
    plate(top, "M-31-7L-7-18M-26-5L-2-16M25-2L5 7M29 0L9 9", "none", "#4c5d6e", .9);
    plate(top, "M-15-4L0-11 15-4 0 3Z", "#1a2634", "#f2f6fc", .8);
    plate(top, "M-8-4L0-7.6 8-4 0-.4Z", ink);
    plate(top, "M-39 2L-29 6.5", "none", ink, 2);
    var no = el(doc, "span", "rack-no", String(number).padStart(2, "0"));
    return add(button, svg, no, el(doc, "b", "", count(n, "цель", "цели", "целей")));
  }

  App.prototype.boxIndex = function (found, query) {
    var self = this, area = this.$("box-index"), rack = this.$("rack"), size = 6;
    area.hidden = !found.length || this.path === "families";
    if (!found.length) {
      rack.replaceChildren();
      rack.__d2kKey = null;
      this.$("rack-prev").onclick = this.$("rack-next").onclick = null;
      return;
    }
    if (area.__query !== query) { area.__query = query; this.rackPage = 0; }
    var units = found.map(function (x) { return { id: str(x.box.id), index: x.index, n: x.matches.length }; });
    var max = 0, sum = 0;
    units.forEach(function (u) { sum += u.n; max = Math.max(max, u.n); });
    reading(this.$("rack-total"), count(sum, "цель", "цели", "целей"));
    write(this.$("rack-size"), "в " + found.length + plural(found.length, " коробке", " коробках", " коробках"));
    var prev = this.$("rack-prev"), next = this.$("rack-next");
    var pages = Math.ceil(units.length / size);
    prev.parentNode.hidden = pages < 2;
    function draw(page) {
      self.rackPage = Math.min(pages - 1, Math.max(0, page));
      var start = self.rackPage * size, slice = units.slice(start, start + size);
      write(self.$("rack-page"), (self.rackPage + 1) + " / " + pages);
      prev.disabled = !start;
      next.disabled = self.rackPage + 1 === pages;
      section(rack, JSON.stringify([max,slice]), function () {
        var visible = new Set(Array.from(rack.children, function (b) { return b.dataset.key; }));
        return slice.map(function (u, place) {
          var button = rackUnit(self.doc, u.index, u.n, max);
          button.dataset.key = "unit:" + u.id;
          if (!visible.has(button.dataset.key) && u.n) {
            button.classList.add("arrive");
            button.style.setProperty("--wait", 75 * place + "ms");
          }
          button.addEventListener("click", function () { self.showBox(u.id); });
          return button;
        });
      });
    }
    prev.onclick = function () { draw(self.rackPage - 1); if (prev.disabled) next.focus({ preventScroll: true }); };
    next.onclick = function () { draw(self.rackPage + 1); if (next.disabled) prev.focus({ preventScroll: true }); };
    draw(this.rackPage || 0);
  };

  App.prototype.renderBoxes = function (m, key, query) {
    var doc = this.doc, self = this, count = 0, body = this.$("boxes-body");
    section(body, key, function () {
      if (!m.catalog) { self.boxIndex([], query); return [el(doc, "p", "empty", "Нет данных о коробках.")]; }
      var out = [], filtering = self.filter || self.protocol;
      var chain = list(m.k.newchain_bindings).filter(function (b) {
        return self.matches(b.name) && (!self.protocol || protocolOf(b) === self.protocol);
      });
      if (chain.length) {
        var block = el(doc, "section", "newchain-bindings");
        block.appendChild(el(doc, "h3", "", "Привязки новой цепочки · " + chain.length));
        count += chain.length;
        chain.forEach(function (b) {
          var source = b.source === "own" ? "своё знание" : b.source === "questions" ? "вопросы" : "источник не указан";
          var success = b.last_success_ms ? localTime(b.last_success_ms) : "не указан";
          add(block, add(el(doc, "p"), el(doc, "b", "", b.name), " · " + protocolOf(b) + " · " + familyLabel(b.family) +
            " · " + source + " · K" + b.knowledge + " / B" + b.box + " · последний успех " + success));
        });
        out.push(block);
      }
      var found = [];
      m.boxes.forEach(function (b, bi) {
        var binds = list(b.bindings), matches = !filtering ? binds : binds.filter(function (bd) {
          return self.matches(bd.target) && (!self.protocol || protocolOf(bd) === self.protocol);
        });
        if (filtering && !matches.length) return;
        count += matches.length;
        found.push({ box: b, index: bi, matches: matches, total: binds.length });
      });
      self.boxIndex(found, query);
      // При широком запросе достаточно сводок. Если нашли ровно одну цель
      // или ввели имя целиком, показываем её сразу во всех точных контекстах.
      found.forEach(function (x) {
        var crate = self.boxNode(x.box, x.index, x.matches, x.total);
        if (self.filter && (count === 1 || x.matches.every(function (r) {
          return normName(r.target) === normName(self.filter);
        }))) crate.open = true;
        out.push(crate);
      });
      if (!out.length) out.push(el(doc, "p", "empty", filtering ? "Подходящих целей нет." :
        "Первая коробка появится, когда D2K измерит блокировку и подберёт обход."));
      return out;
    }, query);
    return count;
  };
  function svgEl(doc, tag, attrs, cls) {
    var n = doc.createElementNS(SVG, tag);
    for (var k in attrs) n.setAttribute(k, attrs[k]);
    if (cls) n.setAttribute("class", cls);
    return n;
  }

  /* Три слоя модуля остаются на одной оси. Верхняя плита и плата
     расходятся по высоте синхронно с раскрытием данных коробки. */
  function spreadBox(svg, t) {
    svg.__cover.setAttribute("transform", "translate(0 " + (15 * (1 - t)).toFixed(2) + ")");
    svg.__board.setAttribute("transform", "translate(0 " + (6 * (1 - t)).toFixed(2) + ")");
  }

  function crateIcon(doc, index) {
    var svg = svgEl(doc, "svg", { viewBox: "0 0 78 78", "aria-hidden": "true" }, "crate-icon");
    var defs = svg.appendChild(svgEl(doc, "defs", {}));
    var id = "case-" + index + "-";
    var face = svgPaint(defs, id + "face", ["#84909d", "#59616d", "#303844"], "diag");
    var side = svgPaint(defs, id + "side", ["#434e5b", "#171e26"], "diag");
    var top = svgPaint(defs, id + "lid", ["#e7ebf0", "#a5afbc", "#677485"], "diag");
    var accent = "var(--thread-" + (index % 4) + ")";
    var core = svgPaint(defs, id + "core", [accent, "#f4fbff", accent], "diag");
    function layer(y, h, lid, fillL, fillR) {
      var g = svgEl(doc, "g", {});
      plate(g, "M4 " + y + "l35 17v" + h + "L4 " + (y+h) + "Z", fillL, "#252c37", .65);
      plate(g, "M39 " + (y+17) + "L74 " + y + "v" + h + "l-35 17Z", fillR, "#19202a", .65);
      plate(g, "M4 " + y + "l35-17 35 17-35 17Z", lid, "#c0cad8", .65);
      return svg.appendChild(g);
    }
    var base = layer(43, 12, "#38414f", face, side);
    for (var i = 0; i < 7; i++) {
      plate(base, "M" + (45 + i*4) + " " + (60 - i*1.94) + "v5", "none", "#0e131b", 1.6);
    }
    plate(base, "M9 50l23 11", "none", "#1d2630", 3);
    plate(base, "M10 50.5l5 2.4M18 54.3l3 1.5", "none", accent, 1.8);
    svg.__board = layer(34, 2.7, "#293340", core, accent);
    plate(svg.__board, "M23 34l16-8 16 8-16 8Z", accent, "#f7fbff", .9);
    plate(svg.__board, "M29 34l10-5 10 5-10 5Z", "#333c46");
    var lid = svg.__cover = layer(19, 6.8, top, face, side);
    // Дорожки на верхней грани различают соседние записи каталога.
    var mask = svgEl(doc, "g", { transform: "matrix(1 .486 -1 .486 39 2)" });
    var traces = [
      "M5 11H12L17 16H29M5 17H10L17 24H29",
      "M5 8H13V16H29M5 16H9V25H29",
      "M5 9H16V26H29M5 24H10V15M22 21V9H29",
      "M5 11H12L17 16H22L26 12H30M5 25H11L16 20H28",
      "M6 8V14H13V21H28M6 26H19V12H29"
    ];
    plate(mask, traces[index % traces.length], "none", "#3a4551", 2.2);
    plate(mask, "M3 4H31V31H3Z", "none", "#596a7a", .65);
    plate(mask, "M23 4H31V9H23Z", accent);
    lid.appendChild(mask);
    plate(lid, "M4 19L39 36 74 19", "none", "#ecf5fc", 1);
    spreadBox(svg, 0);
    return svg;
  }
  /* Крышка и содержимое открываются синхронно. Можно сразу сменить направление. */
  function crateTimeline(crate) {
    var g = Motion.g, body = crate.querySelector(".crate-body"), svg = crate.querySelector(".crate-icon");
    var position = { lift: 0 }, cs = global.getComputedStyle(body);
    var done = function () {
      g.set(body, { clearProps: "all" });
      crate.__tl = null;
      spreadBox(svg, crate.open ? 1 : 0);
    };
    var tl = g.timeline({ paused: true, defaults: { ease: "power3.out" }, onComplete: done,
      onReverseComplete: function () { crate.open = false; done(); } });
    tl.fromTo(position, { lift: 0 }, { lift: 1, duration: .38,
      onUpdate: function () { spreadBox(svg, position.lift); } }, 0)
      .fromTo(body, { height: 0, paddingTop: 0, paddingBottom: 0, overflow: "hidden", opacity: 0 },
        { height: "auto", paddingTop: cs.paddingTop, paddingBottom: cs.paddingBottom, opacity: 1, duration: .36 }, 0);
    return tl;
  }
  function crateToggle(crate) {
    var tl = crate.__tl;
    if (tl && tl.isActive()) {
      /* Разворот на ходу: та же сцена в обратную сторону с текущего кадра. */
      tl.timeScale(tl.reversed() ? 1 : 1.6).reversed(!tl.reversed());
      return;
    }
    if (tl) tl.kill();
    if (!crate.open) {
      crate.open = true;
      crate.__tl = crateTimeline(crate);
      crate.__tl.timeScale(1).play(0);
    } else {
      crate.__tl = crateTimeline(crate);
      crate.__tl.progress(1).timeScale(1.6).reverse();
    }
  }

  function boxFacts(binds) {
    var protos = {}, v6 = false, recheck = 0, off = 0;
    binds.forEach(function (bd) {
      protos[shapeLabel(bd.shape, bd.transport, bd.target)] = true;
      if (bd.family === 6) v6 = true;
      if (bd.recheck) recheck++;
      if (bd.enabled === false) off++;
    });
    return { protos: Object.keys(protos), v6: v6, recheck: recheck, off: off };
  }

  App.prototype.boxNode = function (b, bi, matches, total) {
    var doc = this.doc, self = this;
    var crate = el(doc, "details", "crate");
    crate.dataset.key = "box:" + str(b.id);
    // Таблицы целей и полные тексты планов создаём только при раскрытии.
    crate.__populate = function () {
      if (crate.children.length > 1) return;
      crate.appendChild(self.boxContent(b, matches, total));
    };
    crate.addEventListener("toggle", function () {
      if (crate.open) crate.__populate();
      if (!crate.__tl) spreadBox(crate.querySelector(".crate-icon"), crate.open ? 1 : 0);
    });
    var lid = el(doc, "summary", "crate-lid");
    var head = el(doc, "div", "crate-head");
    var sigs = list(b.signals);
    var first = sigs.length ? (str(sigs[0].human) || str(sigs[0].kind)) : "приметы не записаны";
    add(head, el(doc, "h3", "crate-name", "Коробка " + (bi + 1)),
      el(doc, "p", "crate-signal", first + (sigs.length > 1 ? " · ещё " + (sigs.length - 1) : "")));
    var facts = boxFacts(matches);
    var meta = el(doc, "div", "crate-meta");
    facts.protos.forEach(function (p) { meta.appendChild(tag(doc, p)); });
    if (facts.v6) meta.appendChild(tag(doc, "IPv6"));
    if (facts.recheck) meta.appendChild(tag(doc, "перепроверяется: " + facts.recheck, "live"));
    var updated = parseTime(b.updated);
    if (updated) meta.appendChild(el(doc, "span", "crate-when", "обновлена " + ago(this.serverNow() - updated)));
    head.appendChild(meta);
    var label = el(doc, "div", "crate-label");
    var nPlans = list(b.plans).length;
    add(label,
      el(doc, "code", "crate-id", str(b.id)),
      el(doc, "strong", "", matches.length < total ? matches.length + " из " + total : String(total)),
      el(doc, "span", "", (matches.length < total ? plural(total, "цели", "целей", "целей") :
        plural(total, "цель", "цели", "целей")) + " · " + count(nPlans, "план", "плана", "планов")));
    add(lid, crateIcon(doc, bi), head, label, icon(doc, "down"));
    lid.addEventListener("click", function (e) {
      crate.__populate();
      if (!Motion.on()) return;
      e.preventDefault();
      crateToggle(crate);
    });
    crate.appendChild(lid);
    return crate;
  };

  App.prototype.boxContent = function (b, matches, total) {
    var doc = this.doc, visible = [], covered = [], m = this.m, sigs = list(b.signals);
    matches.forEach(function (bd) {
      var g = m.linked ? coveredBy(bd, m.groups) : null;
      (g ? covered : visible).push({ bd: bd, g: g });
    });
    var art = el(doc, "div", "box crate-body");
    var aside = el(doc, "div", "box-aside");
    var self = this;
    var dates = [];
    var created = parseTime(b.created), updated = parseTime(b.updated);
    if (created) dates.push("найдена " + localTime(created));
    if (updated && updated !== created) dates.push("обновлена " + localTime(updated));
    if (dates.length) aside.appendChild(el(doc, "p", "box-dates", dates.join(" · ")));

    var sigWrap = el(doc, "div");
    sigWrap.appendChild(el(doc, "h4", "", "Поведение"));
    if (sigs.length) {
      var sl = el(doc, "ul", "signal-list");
      sigs.forEach(function (s) {
        var li = el(doc, "li", "", str(s.human) || str(s.kind));
        if (num(s.seen)) li.appendChild(el(doc, "small", "", "×" + s.seen));
        sl.appendChild(li);
      });
      sigWrap.appendChild(sl);
    } else {
      sigWrap.appendChild(el(doc, "p", "box-dates", "Приметы не записаны"));
    }
    aside.appendChild(sigWrap);

    var plansWrap = el(doc, "div");
    plansWrap.appendChild(el(doc, "h4", "", "Планы"));
    var plans = el(doc, "div", "plans");
    list(b.plans).forEach(function (p, pi) {
      var d = el(doc, "details", "plan");
      d.setAttribute("data-key", "plan:" + str(b.id) + ":" + (p.id || pi));
      d.setAttribute("data-enabled", String(p.enabled !== false));
      var sum = el(doc, "summary");
      add(sum,
        tag(doc, str(p.proto).toUpperCase() || "—"),
        el(doc, "span", "plan-gist", str(p.human) || planGist(p.text) || str(p.id)),
        el(doc, "span", "plan-wins", count(num(p.successes) || 0, "успех", "успеха", "успехов")));
      var pre = el(doc, "pre", "", (p.id ? "# " + p.id + (p.enabled === false ? " (выключен)" : "") + "\n" : "") + str(p.text));
      pre.tabIndex = 0;
      pre.setAttribute("aria-label", "Текст плана " + (str(p.id) || String(pi + 1)));
      add(d, sum, pre);
      plans.appendChild(d);
    });
    if (!list(b.plans).length) plans.appendChild(el(doc, "p", "box-dates", "Планов нет"));
    plansWrap.appendChild(plans);
    aside.appendChild(plansWrap);

    var main = el(doc, "div");
    main.appendChild(el(doc, "h4", "", matches.length !== total ? "Найдено " + matches.length + " из " + total :
      count(total, "цель", "цели", "целей")));
    if (visible.length) {
      var table = el(doc, "table", "bindings");
      var cg = el(doc, "colgroup");
      ["c-target", "c-proto", "c-level", "c-wins", "c-when"].forEach(function (c) { cg.appendChild(el(doc, "col", c)); });
      table.appendChild(cg);
      var thead = el(doc, "thead"), hr = el(doc, "tr");
      ["Цель", "Протокол", "Доказательство", "Успехи", "Подтверждено"].forEach(function (h) { hr.appendChild(el(doc, "th", "", h)); });
      thead.appendChild(hr);
      var tb = el(doc, "tbody");
      var now = self.serverNow();
      visible.sort(function (a, c) { return (parseTime(c.bd.confirmed) || 0) - (parseTime(a.bd.confirmed) || 0); });
      visible.forEach(function (v) {
        var bd = v.bd;
        var tr = el(doc, "tr");
        tr.setAttribute("data-enabled", String(bd.enabled !== false));
        var t = el(doc, "td", "t", targetLabel(bd.target));
        if (bd.kind === "addr") t.appendChild(el(doc, "small", "", "адрес"));
        var proto = el(doc, "td", "n c-proto", shapeLabel(bd.shape, bd.transport, bd.target) + " · " + familyLabel(bd.family));
        var lv = el(doc, "td", "c-level");
        add(lv, tag(doc, str(bd.level_name) || "не измерено", (bd.level || 0) >= 3 ? "ok" : (bd.level || 0) > 0 ? "warn" : "mute"));
        if (bd.recheck) add(lv, " ", tag(doc, "перепроверяется", "live"));
        if (bd.enabled === false) add(lv, " ", tag(doc, "выключено", "mute"));
        var nw = num(bd.successes) || 0;
        var wins = el(doc, "td", "n c-wins", String(nw));

        var c = parseTime(bd.confirmed);
        var when = el(doc, "td", "n c-when", c ? ago(now - c) : "—");
        if (c) when.title = localTime(c);
        proto.setAttribute("data-tail", count(nw, "успех", "успеха", "успехов") + " · " + (c ? ago(now - c) : "время неизвестно"));
        add(tr, t, proto, lv, wins, when);
        tb.appendChild(tr);
      });
      add(table, thead, tb);
      main.appendChild(table);
    } else if (!covered.length) {
      main.appendChild(el(doc, "p", "box-dates", "Привязанных целей нет"));
    }
    if (covered.length) {
      var det = el(doc, "details", "covered");
      det.setAttribute("data-key", "covered:" + str(b.id));
      if (this.filter) det.open = true;
      det.appendChild(el(doc, "summary", "",
        (visible.length ? "Ещё " : "") + count(covered.length, "цель покрыта", "цели покрыты", "целей покрыты") + " семействами"));
      var ul = el(doc, "ul");
      covered.forEach(function (v) {
        ul.appendChild(el(doc, "li", "", targetLabel(v.bd.target) + " → *." + v.g.suffix + " · " + context(v.bd)));
      });
      det.appendChild(ul);
      main.appendChild(det);
    }
    add(art, aside, main);
    return art;
  };

  /* ─── Telegram ─── */

  var TG = {
    connected: { word: "Подключён", lamp: "ok", note: "Туннель установлен и держит соединение с ретранслятором." },
    connecting: { word: "Подключается", lamp: "warn", note: "Служба запущена и устанавливает соединение с ретранслятором." },
    stopped: { word: "Остановлен", lamp: "idle", note: "Служба не запущена." },
    not_configured: { word: "Не настроен", lamp: "idle", note: "В конфигурации не заданы TG_RELAY_URL и TG_RELAY_SECRET (или порт записи). Без них туннель не включить." }
  };

  /* Туннель: роутер слева, ретранслятор справа. Сцена строится один раз и живёт
     между состояниями, чтобы переходы шли из того, что уже на экране. */
  var TUN = { ribs: [150, 200, 250, 300, 350, 400, 450, 500], inX: 92, outX: 548, routerX: 112, poolOut: 7, poolBack: 9 };

  /* Слои рисунка живут в системе координат SVG. Масштаб меняется вместе
     с макетом, а индикаторы остаются узлами действующей сцены. */
  function svgPaint(defs, name, stops, direction) {
    var radial = direction === "radial";
    var props = radial ? { id: name } : { id: name, x1: 0, y1: 0, x2: direction === "down" ? 0 : 1, y2: direction === "down" || direction === "diag" ? 1 : 0 };
    var gradient = svgEl(defs.ownerDocument, radial ? "radialGradient" : "linearGradient", props);
    stops.forEach(function (value, i) {
      var stop = typeof value === "string" ? [value] : value;
      gradient.appendChild(svgEl(defs.ownerDocument, "stop", {
        offset: stop[2] == null ? i / (stops.length - 1) : stop[2], "stop-color": stop[0],
        "stop-opacity": stop[1] == null ? 1 : stop[1]
      }));
    });
    defs.appendChild(gradient);
    return "url(#" + name + ")";
  }

  function plate(parent, d, fill, edge, width) {
    var path = svgEl(parent.ownerDocument, "path", { d: d, fill: fill });
    if (edge) {
      path.setAttribute("stroke", edge);
      path.setAttribute("stroke-width", width || .45);
    }
    return parent.appendChild(path);
  }

  function drawRouter(router, defs) {
    var doc = router.ownerDocument;
    var shade = svgPaint(defs, "rt-shade", [["#050710", .72], ["#050710", 0]], "radial");
    var shell = svgPaint(defs, "rt-shell", ["#f2f5f9", "#b7c1cd", "#8993a3"], "diag");
    var rail = svgPaint(defs, "rt-rail", ["#5d6571", "#343a44", "#242930", "#191d23"], "down");
    var surround = svgPaint(defs, "rt-edge", ["#f3f7fa", "#7d8594", "#565c69"]);
    var aerial = svgPaint(defs, "rt-aerial", ["#868e96", "#e0e6ed", "#9ca6b2", "#545b67"]);
    var ember = svgPaint(defs, "rt-ember", [["var(--thread-0)", .6], ["var(--thread-0)", 0]], "radial");
    router.appendChild(svgEl(doc, "ellipse", { cx: 44, cy: 101, rx: 51, ry: 8, fill: shade }));
    [[21, -9], [79, 7]].forEach(function (a) {
      var x = a[0], stem = svgEl(doc, "g", { transform: "translate(" + x + " 64) rotate(" + a[1] + ")" });
      plate(stem, "M-1.8 3V-32Q-1.8-34 0-34Q1.8-34 1.8-32V3Z", aerial, "#737b86", .3);
      plate(stem, "M-2.3 2V-6L-1.7-8H1.7L2.3-6V2Z", surround);
      plate(stem, "M-1.9-7H1.9M-2.1-5.8H2.1", "none", "#464f60", .65);
      router.appendChild(stem);
      var tip = x + 33 * Math.sin(a[1] * Math.PI / 180);
      [5, 9].forEach(function (r) {
        router.appendChild(svgEl(doc, "path", { d: "M" + (tip-r) + " " + (29-r*.6) + "q" + r + " " + -r + " " + 2*r + " 0" }, "tun-wave"));
      });
    });
    plate(router, "M7 97H16V101H7ZM57 97H66V101H57Z", "#141820", "#555967");
    plate(router, "M3 79H70L88 63V80Q88 83 85 86L71 99H6Q2 99 2 95Z", rail, "#777f89");
    plate(router, "M70 81L88 65V81Q88 84 85 86L71 98Z", "#232935");
    plate(router, "M2 79Q2 77 5 74L19 61Q21 59 25 59H84Q88 59 88 63V67L71 84H2Z", surround, "#858e9a");
    plate(router, "M2.5 78Q2.5 76.8 5 74L19.5 61Q21 59.5 25 59.5H84Q89 60 86.5 63L71 78Q69.7 79.2 67 79.2H5Q2.5 79.2 2.5 78Z", shell, "#f3f6ff", .6);
    plate(router, "M3 79H67Q69 79 71 78L87 63", "none", "#fff", .7);
    plate(router, "M3 83H69L87.5 65.5", "none", "#464c58", .8);
    // Марка D2K нанесена в плоскости крышки.
    var logo = svgEl(doc, "g", { transform: "matrix(.28 0 -.26 .246 35.3 66)", "fill-rule": "evenodd" });
    plate(logo, "M0 0h13c9 0 14 5 14 13S22 26 13 26H0V10h7.4v10H13c4 0 6.4-2.4 6.4-7S17 6 13 6H0Z", "#3f4754");
    plate(logo, "M29 8.5C29 2.6 33.4-.5 40.7-.5 48-.5 52 2.8 52 8.2c0 4.2-2.8 6.6-7.2 8.4l-7.6 3.3H52V26H29v-5c0-3.9 2.9-6 6.9-7.7l5.8-2.4c2-.9 2.8-1.6 2.8-2.8 0-1.7-1.4-2.8-4.1-2.8-2.8 0-4.2 1.1-4.2 3.2Z", "#e45b32");
    plate(logo, "M55 0h7.4v10.4L72.6 0h9L69.9 11.6 82 26h-9.5l-7.9-9.5-2.2 2.1V26H55Z", "#3f4754");
    router.appendChild(logo);
    for (var n = 0; n < 2; n++) {
      var vents = svgEl(doc, "g", { transform: "translate(" + (n ? 71 : 26) + " 63.6)" });
      for (var v = 0; v < 6; v++) plate(vents, "M" + v*1.7 + " 0l-12.6 12", "none", "#6e7989", .55);
      router.appendChild(vents);
    }
    var ports = svgEl(doc, "g", { transform: "matrix(1 0 0 1 34 88)" });
    for (var i = 0; i < 3; i++) {
      var slot = svgEl(doc, "g", { transform: "translate(" + i*11.4 + " 0)" });
      plate(slot, "M0 0H8.7V6H0Z", "#10141c", i ? "#636b77" : "#ffa272", .55);
      plate(slot, "M1 1H7.7V4H6V5.1H2.7V4H1Z", "#06080d");
      plate(slot, "M2 .9v1M3.2 .9v1M4.4 .9v1M5.6 .9v1M6.8 .9v1", "none", "#b49872", .47);
      ports.appendChild(slot);
    }
    router.appendChild(ports);
    ["pwr", "tx", "rx"].forEach(function (key, i) {
      var x = 9+i*5.8;
      router.appendChild(svgEl(doc, "circle", { cx: x, cy: 91, r: 1.7, fill: "#11141a" }));
      router.appendChild(svgEl(doc, "circle", { cx: x, cy: 91, r: 1.03 }, "tun-led led-"+key));
    });
    router.appendChild(svgEl(doc, "ellipse", { cx: 85, cy: 78, rx: 10, ry: 6, fill: ember }, "tun-socket"));
  }

  function drawPlane(plane, defs) {
    var glow = svgPaint(defs, "tg-air", [["#309df3", .22], ["#309df3", 0]], "radial");
    var left = svgPaint(defs, "tg-left", ["#5aaff4", "#bee8ff", "#f2fbff"], "diag");
    var wing = svgPaint(defs, "tg-wing", ["#f9fdff", "#9adbff", "#51aaf0", "#2585d5"], "diag");
    var keel = svgPaint(defs, "tg-keel", ["#4c96da", "#1a579f", "#133970"], "down");
    var fold = svgPaint(defs, "tg-fold", ["#3a91dc", "#195a9a"], "diag");
    plane.appendChild(svgEl(plane.ownerDocument, "ellipse", { cx: 45, cy: 76, rx: 49, ry: 46, fill: glow }));
    // Одна точка схода для сгибов бумажного самолёта.
    plate(plane, "M24 81L84 43 30 104Z", fold);
    plate(plane, "M34 87L30 104 46 91Z", keel);
    plate(plane, "M4 74L82 42Q85 41 84 44L25 81.8 4 76Q1 75 4 74Z", left, "#82bff0", .48);
    plate(plane, "M34 86L83 42.2Q85 41.5 84.5 44L69 108Q68.4 111 65.5 109L34 87.2Z", wing, "#5fafe9", .44);
    plate(plane, "M34 86L83.5 42.4 38 86.2 68.1 109.4Z", "#e1f6ff");
    plate(plane, "M25 81.4L82.5 43.2M6 73.8L82 42.5", "none", "#fff", .65);
    plate(plane, "M30 104L34 86 35.7 88.4Z", "#7abef9");
  }

  function lightInk(defs, id, colour) {
    svgPaint(defs, id + "-tail", [[colour, 0], [colour, .35, .48], [colour, 1, .89], ["#fff", .94]]);
    svgPaint(defs, id + "-halo", [[colour, .76], [colour, .2, .4], [colour, 0]], "radial");
  }

  function impulse(doc, ink, cls) {
    // Ось светового фронта имеет свой центр вращения на линии пути.
    var node = svgEl(doc, "g", {}, cls);
    var trail = svgEl(doc, "g", {}, "wake");
    plate(trail, "M-40 0Q-7-.55 0-1.12L0 1.12Q-8 .55-40 0Z", "url(#" + ink + "-tail)");
    node.appendChild(trail);
    node.appendChild(svgEl(doc, "ellipse", { cx: -1.7, cy: 0, rx: 12, ry: 6.5, fill: "url(#" + ink + "-halo)" }));
    node.appendChild(svgEl(doc, "ellipse", { cx: 0, cy: 0, rx: 2.65, ry: 1.95, fill: "var(--ray)" }));
    node.appendChild(svgEl(doc, "ellipse", { cx: .25, cy: 0, rx: 1.55, ry: .91, fill: "#fff" }));
    // Фиксированные границы для alignOrigin при изменении длины шлейфа.
    plate(node, "M-48 0H48", "none");
    return node;
  }

  function tunnelLayout(doc, svg, link, left, right) {
    var screen = doc.defaultView.matchMedia("(max-width: 680px)");
    var place = function () {
      var phone = screen.matches;
      svg.setAttribute("viewBox", phone ? "0 0 360 235" : "0 0 640 150");
      link.setAttribute("transform", phone ?
        "translate(180 117) rotate(-28) scale(.408 .78) translate(-320 -75)" :
        "translate(40 0) scale(.875 1)");
      left.setAttribute("transform", phone ? "translate(2 105) scale(.84)" : "translate(2 0)");
      right.setAttribute("transform", phone ? "translate(280 -13) scale(.865)" : "translate(550 0)");
    };
    place();
    screen.addEventListener("change", place);
  }

  /* Делим исходную кривую пополам по де Кастельжо. Обе половины в одном
     path сохраняют общий градиент. В собранном виде возвращаем точный
     исходный путь для DrawSVG. Между переключениями нет записей в SVG. */
  function tunnelFold(svg, p) {
    if (svg.__fold === p) return;
    svg.__fold = p;
    var state = p === 1 ? "apart" : p === 0 ? "whole" : "moving";
    if (svg.dataset.link !== state) svg.dataset.link = state;
    function mix(a, b, t) { return Math.round((a + (b - a) * t) * 100) / 100; }
    var ends = svg.querySelector(".tun-ends");
    ends.setAttribute("opacity", Math.min(1, p * 16) * (1 - .83 * p));
    svg.querySelectorAll(".tun-wall").forEach(function (node) {
      var w = node.__curve;
      if (!p) { node.setAttribute("d", w.d); return; }
      var t = p + (0.5 - w.u) * p * (1 - p);
      var pinch = 1 - Math.pow(1 - t, 3);
      var mid = (2 * w.y + 3 * (w.a + w.b)) / 8;
      var x = mix(320, 213 - 8 * Math.abs(2 * w.u - 1), t);
      var y = mix(mid, 75 + w.side * .35, pinch);
      // Искра скользит по концу средней нити на каждом краю разрыва.
      if (w.u === 7 / 15) {
        var index = w.side < 0 ? 0 : 2;
        ends.children[index].setAttribute("transform", "translate(" + x + " " + y + ")");
        ends.children[index + 1].setAttribute("transform", "translate(" + (640 - x) + " " + y + ")");
      }
      var c1 = mix((w.x + 236) / 2, 139, t);
      var c2 = mix((w.x + 876) / 4, 150, t);
      function half(right, a, b) {
        var y1 = mix((w.y + a) / 2, w.y, t);
        var y2 = mix((w.y + 2 * a + b) / 4, 75 + w.side * (1 - 7 * w.u), pinch);
        return "M" + (right ? 640 - w.x : w.x) + " " + w.y +
          "C" + (right ? 640 - c1 : c1) + " " + y1 + " " + (right ? 640 - c2 : c2) +
          " " + y2 + " " + (right ? 640 - x : x) + " " + y;
      }
      node.setAttribute("d", half(false, w.a, w.b) + half(true, w.b, w.a));
    });
  }

  function tunnelScene(doc) {
    var fig = el(doc, "figure", "tunnel-scene");
    var s = svgEl(doc, "svg", { "aria-hidden": "true", viewBox: "0 0 640 150", preserveAspectRatio: "xMidYMid meet" }, "tun");
    var link = svgEl(doc, "g", {}, "tun-conduit");
    var g = function (cls, parent) { var x = svgEl(doc, "g", {}, cls); (parent || link).appendChild(x); return x; };
    /* Тёплые и холодные дорожки совпадают с направлениями запроса и
       ответа. Схема показывает состояние канала, не измеренный трафик. */
    var defs = svgEl(doc, "defs", {});
    var mesh = svgEl(doc, "linearGradient", { id: "tun-ink", x1: 0, y1: 0, x2: 1, y2: 0 });
    [[0, 0], [.32, 3], [.75, 2], [1, 1]].forEach(function (stop) {
      mesh.appendChild(svgEl(doc, "stop", { offset: stop[0], "stop-color": "var(--thread-" + stop[1] + ")" }));
    });
    add(s, add(defs, mesh), link);
    var tube = g("tun-tube"), lit = g("tun-lit");
    // Плавное сужение между входами. Число линий не зависит от счётчиков.
    [-1, 1].forEach(function (side) {
      for (var i = 0; i <= 15; i++) {
        var u = i / 15;
        var height = side * (19 + u * 26);
        var y = 75 + height;
        var y1 = 75 + side * (38 - u * 18), y2 = 75 + side * (17 + u * 15);
        var cap = 20 * Math.sqrt(1 - Math.pow(height / 45, 2));
        var d = "M" + (92 - cap) + " " + y + "C236 " + y1 + " 404 " + y2 + " " + (548 + cap) + " " + y;
        var wall = svgEl(doc, "path", { d: d }, "tun-wall");
        tube.appendChild(wall);
        wall.__curve = { d: d, side: side, u: u, x: 92 - cap, y: y, a: y1, b: y2 };
      }
    });
    TUN.ribs.forEach(function (x) {
      var t = (x - TUN.inX) / (TUN.outX - TUN.inX);
      var radius = 45 - 55 * t * (1-t);
      var d = "M" + x + " " + (75 - radius) + "a" + radius * .41 + " " + radius + " 0 0 1 0 " + 2 * radius;
      tube.appendChild(svgEl(doc, "path", { d: d }, "tun-rib"));
      lit.appendChild(svgEl(doc, "path", { d: d }, "tun-rib-lit"));
    });
    /* Порталы: зев, его подсветка и кольцо рукопожатия. */
    var inP = g("tun-portal tun-in");
    inP.appendChild(svgEl(doc, "ellipse", { cx: TUN.inX, cy: 75, rx: 20, ry: 45 }, "tun-mouth"));
    inP.appendChild(svgEl(doc, "ellipse", { cx: TUN.inX, cy: 75, rx: 20, ry: 45 }, "tun-mouth-lit"));
    inP.appendChild(svgEl(doc, "ellipse", { cx: TUN.inX, cy: 75, rx: 20, ry: 45 }, "tun-ring tun-ring-in"));
    var outP = g("tun-portal tun-out");
    outP.appendChild(svgEl(doc, "ellipse", { cx: TUN.outX, cy: 75, rx: 20, ry: 45 }, "tun-mouth"));
    outP.appendChild(svgEl(doc, "ellipse", { cx: TUN.outX, cy: 75, rx: 20, ry: 45 }, "tun-mouth-lit"));
    lightInk(defs, "tun-sent", "var(--thread-0)");
    lightInk(defs, "tun-return", "var(--thread-1)");
    lightInk(defs, "tun-call", "var(--warn)");
    var ends = g("tun-ends");
    ["tun-sent", "tun-return", "tun-sent", "tun-return"].forEach(function (ink) {
      var tip = g("tun-tip", ends);
      tip.appendChild(svgEl(doc, "ellipse", { rx: 13, ry: 9, fill: "url(#" + ink + "-halo)" }));
      tip.appendChild(svgEl(doc, "circle", { r: 1.4, fill: "#fff9ed" }));
    });
    var routes = g("tun-routes");
    routes.appendChild(svgEl(doc, "path", { d: "M53 74C73 73 75 62 96 62H540C558 62 566 74 587 74", id: "tun-route-out" }, "tun-route"));
    routes.appendChild(svgEl(doc, "path", { d: "M587 78C566 78 558 88 540 88H96C75 88 73 80 53 80", id: "tun-route-back" }, "tun-route"));
    var traffic = g("tun-traffic"), i;
    for (i = 0; i < TUN.poolOut; i++) traffic.appendChild(impulse(doc, "tun-sent", "pkt pkt-out"));
    for (i = 0; i < TUN.poolBack; i++) traffic.appendChild(impulse(doc, "tun-return", "pkt pkt-back"));
    traffic.appendChild(impulse(doc, "tun-call", "tun-probe"));
    traffic.appendChild(impulse(doc, "tun-return", "tun-reply"));
    var still = g("tun-still"), flow = g("tun-still-flow", still);
    function frozen(parent, x, lane, ink) {
      var node = impulse(doc, ink, "pkt-still" + (lane < 0 ? " pkt-still-back" : ""));
      node.setAttribute("transform", "translate(" + x + " " + (lane < 0 ? 88 : 62) + ") scale(" + lane + " 1)");
      parent.appendChild(node);
    }
    [198, 401, 458].forEach(function (x) { frozen(flow, x, 1, "tun-sent"); });
    [137, 269, 337].forEach(function (x) { frozen(flow, x, -1, "tun-return"); });
    frozen(g("tun-still-probe", still), 217, 1, "tun-call");
    var left = g("tun-source", s), right = g("tun-destination", s);
    drawRouter(g("tun-node tun-router", left), defs);
    drawPlane(g("tun-node tun-relay", right), defs);
    right.appendChild(svgEl(doc, "circle", { cx: 45, cy: 75, r: 39 }, "tun-ring tun-ring-relay"));
    tunnelLayout(doc, s, link, left, right);
    fig.appendChild(s);
    var labels = el(doc, "figcaption", "tun-labels");
    var legend = el(doc, "span", "tun-legend");
    add(legend, el(doc, "span", "sent", "Запрос"), el(doc, "span", "received", "Ответ"));
    add(labels, el(doc, "span", "", "Этот роутер"), legend, el(doc, "span", "", "Ретранслятор"));
    fig.setAttribute("aria-label", "Схема состояния туннеля");
    fig.appendChild(labels);
    return fig;
  }

  /* Расписание живого трафика на кольце длиной period секунд: запрос уходит,
     пачка ответов разного размера возвращается, паузы неровные. Каждый пакет
     получает элемент пула, не занятый на кольце, поэтому петля бесшовна. */
  function tunnelTraffic(seed, period) {
    var a = seed >>> 0;
    var r = function () {
      a = (a + 0x6D2B79F5) >>> 0;
      var t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    var out = [], back = [], t = 0.1;
    while (t < period) {
      var d = 2.3 + r() * 0.45;
      out.push({ t: t, w: 12 + r() * 6, d: d });
      var n = 1 + Math.floor(Math.pow(r(), 1.7) * 4), at = t + d + 0.08 + r() * 0.12;
      for (var i = 0; i < n; i++) {
        var bw = 16 + r() * 16;
        back.push({ t: at, w: bw, d: 2.5 + (bw - 16) / 16 * 0.5 + r() * 0.25 });
        at += 0.13 + r() * 0.22;
      }
      if (r() < 0.3) out.push({ t: t + 0.35 + r() * 0.3, w: 9, d: 2.2 + r() * 0.3 });
      t += 0.5 + r() * 1.2 + (r() < 0.15 ? 1.1 : 0);
    }
    var place = function (list, pool) {
      var slots = [], placed = [];
      list.forEach(function (p) { p.t = p.t % period; });
      list.sort(function (x, y) { return x.t - y.t; });
      var clash = function (x, y) {
        var gap = 0.06;
        return ((x.t - y.t + period) % period) < y.d + gap || ((y.t - x.t + period) % period) < x.d + gap;
      };
      list.forEach(function (p) {
        for (var s = 0; s < pool; s++) {
          var busy = slots[s] || (slots[s] = []);
          if (busy.some(function (q) { return clash(p, q); })) continue;
          busy.push(p); p.slot = s; placed.push(p); return;
        }
      });
      return placed;
    };
    var po = place(out, TUN.poolOut), pb = place(back, TUN.poolBack);
    return { period: period, out: po, back: pb, dropped: out.length + back.length - po.length - pb.length };
  }

  /* Что CSS показывает в каждом состоянии и от чего отталкиваются переходы. */
  var TUN_LOOK = {
    connected: { tube: 1, ribs: 1, relay: 1, pwr: 1, tx: 0.3, rx: 0.3 },
    connecting: { tube: 1, ribs: 0.5, relay: 0.7, pwr: 1, tx: 0.2, rx: 0.5 },
    stopped: { tube: 0.68, ribs: 0, relay: 0.6, pwr: 0.8, tx: 1, rx: 1 },
    not_configured: { tube: 1, ribs: 1, relay: 0.4, pwr: 1, tx: 1, rx: 1 }
  };

  /* Оснастка сцены: элементы и «свет», который каждый кадр читает положение
     пакетов и подсвечивает рёбра, зевы и огни роутера рядом с ними. */
  function tunnelRig(svg) {
    var g = Motion.g;
    var q = function (sel) { return [].slice.call(svg.querySelectorAll(sel)); };
    var R = {
      svg: svg, ribs: q(".tun-rib"), lit: q(".tun-rib-lit"), walls: q(".tun-wall"), tube: svg.querySelector(".tun-tube"),
      mouths: q(".tun-mouth"), mouthLit: q(".tun-mouth-lit"), out: svg.querySelector(".tun-out"),
      ringIn: svg.querySelector(".tun-ring-in"), ringRelay: svg.querySelector(".tun-ring-relay"),
      relay: svg.querySelector(".tun-relay"), waves: q(".tun-wave"),
      led: { pwr: svg.querySelector(".led-pwr"), tx: svg.querySelector(".led-tx"), rx: svg.querySelector(".led-rx") },
      pktOut: q(".pkt-out"), pktBack: q(".pkt-back"), probe: svg.querySelector(".tun-probe"), reply: svg.querySelector(".tun-reply"),
      boost: TUN.ribs.map(function () { return { v: 0 }; }),
      G: { pwr: 1, tx: 0.3, rx: 0.3, link: 0, mIn: 0, mOut: 0, fold: svg.__fold }
    };
    R.movers = R.pktOut.map(function (e) { return { el: e, lane: 1 }; })
      .concat(R.pktBack.map(function (e) { return { el: e, lane: -1 }; }))
      .concat([{ el: R.probe, lane: 1 }, { el: R.reply, lane: -1 }]);
    var lights = R.lit.concat(R.mouthLit, [R.led.pwr, R.led.tx, R.led.rx]);
    var set = lights.map(function (e) { return g.quickSetter(e, "opacity"); });
    var last = lights.map(function () { return -1; });
    var inf = new Array(lights.length);
    var nr = TUN.ribs.length;
    var hues = new Array(nr);
    R.glow = function () {
      var i, G = R.G;
      tunnelFold(svg, G.fold);
      for (i = 0; i < inf.length; i++) inf[i] = 0;
      var tx = 0, rx = 0;
      for (var m = 0; m < R.movers.length; m++) {
        var e = R.movers[m].el;
        var o = +g.getProperty(e, "opacity");
        if (!(o > 0.02)) continue;
        var x = +g.getProperty(e, "x");
        var wv = o * (R.movers[m].lane === 1 ? .96 : 1.12);
        for (i = 0; i < nr; i++) {
          var d = Math.abs(x - TUN.ribs[i]);
          if (d >= 46) continue;
          var power = (1 - d / 46) * wv;
          if (power <= inf[i]) continue;
          inf[i] = power;
          if (hues[i] !== R.movers[m].lane) {
            hues[i] = R.movers[m].lane;
            R.lit[i].classList.toggle("returning", hues[i] < 0);
          }
        }
        var di = Math.abs(x - TUN.inX), dout = Math.abs(x - TUN.outX);
        if (di < 44) inf[nr] = Math.max(inf[nr], (1 - di / 44) * wv);
        if (dout < 44) inf[nr + 1] = Math.max(inf[nr + 1], (1 - dout / 44) * wv);
        if (x < TUN.routerX) { if (R.movers[m].lane > 0) tx = Math.max(tx, o); else rx = Math.max(rx, o); }
      }
      for (i = 0; i < nr; i++) inf[i] = Math.max(R.boost[i].v, inf[i] * 0.85);
      inf[nr] = Math.max(G.mIn, inf[nr] * 0.9);
      inf[nr + 1] = Math.max(G.mOut, inf[nr + 1] * 0.9);
      inf[nr + 2] = G.pwr;
      inf[nr + 3] = Math.max(G.tx, G.link, tx);
      inf[nr + 4] = Math.max(G.rx, rx);
      for (i = 0; i < lights.length; i++) {
        var v = Math.round(Math.min(1, inf[i]) * 100) / 100;
        if (v !== last[i]) { last[i] = v; set[i](v); }
      }
    };
    R.reset = function () {
      last = lights.map(function () { return -1; });
    };
    return R;
  }

  var TUN_PATH = {
    out: { path: "#tun-route-out", align: "#tun-route-out", alignOrigin: [0.5, 0.5], autoRotate: true },
    back: { path: "#tun-route-back", align: "#tun-route-back", alignOrigin: [0.5, 0.5], autoRotate: true }
  };
  function tunPath(lane, start, end) {
    var p = Object.assign({}, TUN_PATH[lane]);
    if (start !== undefined) p.start = start;
    if (end !== undefined) p.end = end;
    return p;
  }

  /* Гасим последние импульсы. При включении ждём стыковки до первого вызова. */
  function tunnelLeave(tl, R, from, st) {
    var g = Motion.g, end = 0, closing = st === "stopped";
    var live = R.movers.filter(function (m) { return +g.getProperty(m.el, "opacity") > 0.02; });
    if (live.length) {
      tl.to(live.map(function (m) { return m.el; }), {
        x: function (i) { return "+=" + live[i].lane * (40 + i * 6); }, autoAlpha: 0,
        duration: closing ? 0.36 : 0.55, ease: "power2.in", stagger: closing ? 0.014 : 0.025
      }, 0);
      end = closing ? tl.duration() : 0.45;
    }
    tl.to(R.boost, { v: 0, duration: 0.4, ease: "power2.out" }, 0);
    tl.to(R.waves, { autoAlpha: 0, duration: 0.25 }, 0)
      .set([R.ringIn, R.ringRelay], { clearProps: "transform,opacity,visibility" }, 0);
    var to = TUN_LOOK[st], was = TUN_LOOK[from];
    tl.to(R.G, { pwr: to.pwr, tx: to.tx, rx: to.rx, link: 0, mIn: 0, mOut: 0, duration: 0.5, ease: "power2.out" }, 0.1);
    var at = closing ? end : 0;
    if (closing || R.G.fold > 0) {
      // При быстром развороте продолжаем от текущей формы, включая входную прорисовку.
      g.set(R.walls.concat(R.ribs), { clearProps: "strokeDasharray,strokeDashoffset" });
      g.set(R.mouths, { clearProps: "transform,opacity,visibility" });
      var duration = closing ? 0.96 : 0.82;
      tl.to(R.G, { fold: closing ? 1 : 0, duration: duration, ease: "sine.inOut" }, at);
      end = Math.max(end, at + duration);
    }
    if (was && st !== "not_configured") {
      /* CSS уже показывает новое состояние; держим старый вид и уводим к новому. */
      tl.fromTo([R.tube, R.out], { opacity: was.tube }, { opacity: to.tube, duration: 0.7, ease: "power2.inOut", clearProps: "opacity" }, 0.15);
      tl.fromTo(R.relay, { opacity: was.relay }, { opacity: to.relay, duration: 0.7, ease: "power2.inOut", clearProps: "opacity" }, 0.15);
      tl.fromTo(R.ribs, { opacity: was.ribs }, { opacity: to.ribs, duration: 0.28, clearProps: "opacity" }, closing ? at : R.G.fold > 0 ? 0.63 : 0.1);
    }
    return end;
  }

  /* Свод прорисовывается от входа к выходу: первый показ и выход из наброска. */
  function tunnelDrawIn(tl, R, at) {
    /* clearProps внутри твина DrawSVG не срабатывает (плагин пишет после очистки):
       штрих снимается отдельной установкой в конце. */
    tl.fromTo(R.walls, { drawSVG: "0% 0%" }, { drawSVG: "0% 100%", duration: 0.9, ease: "power2.inOut" }, at)
      .fromTo(R.ribs, { drawSVG: "50% 50%" }, { drawSVG: "0% 100%", duration: 0.45, stagger: 0.07, ease: "power2.out" }, at + 0.15)
      .set(R.walls.concat(R.ribs), { clearProps: "strokeDasharray,strokeDashoffset" }, at + 1.15)
      .fromTo(R.mouths, { scaleY: 0.2, autoAlpha: 0, transformOrigin: "50% 50%" }, { scaleY: 1, autoAlpha: 1, duration: 0.6, stagger: 0.35, ease: "back.out(1.8)", clearProps: "transform,opacity,visibility" }, at);
    return at + 0.9;
  }

  /* Рукопожатие: вызов доходит до ретранслятора, тот отвечает, ответ
     возвращается — и туннель «открывается»: рёбра загораются по очереди. */
  function tunnelHandshake(tl, R, at) {
    var g = Motion.g;
    tl.fromTo(R.waves, { autoAlpha: 0.9, scale: 0.6, transformOrigin: "50% 100%" },
      { autoAlpha: 0, scale: 1.3, duration: 0.7, stagger: 0.08, ease: "power2.out", immediateRender: false }, at)
      .set(R.probe, { autoAlpha: 1 }, at + 0.1)
      .to(R.probe, { motionPath: tunPath("out", 0, 1), duration: 0.95, ease: "power2.inOut" }, at + 0.1)
      .to(R.probe, { autoAlpha: 0, scale: 2.2, transformOrigin: "50% 50%", duration: 0.25, ease: "power2.out" }, at + 1.02)
      .fromTo(R.ringRelay, { scale: 1, autoAlpha: 0.9, transformOrigin: "50% 50%" }, { scale: 1.55, autoAlpha: 0, duration: 0.8, ease: "power2.out", immediateRender: false }, at + 1.02)
      .fromTo(R.relay, { scale: 1, transformOrigin: "50% 50%" }, { scale: 1.08, duration: 0.14, yoyo: true, repeat: 1, ease: "power2.out", immediateRender: false }, at + 1.02)
      .to(R.G, { mOut: 1, duration: 0.15 }, at + 1.0)
      .to(R.G, { mOut: 0, duration: 0.7, ease: "power2.out" }, at + 1.2)
      .set(R.reply, { autoAlpha: 1, scale: 1 }, at + 1.1)
      .to(R.reply, { motionPath: tunPath("back", 0, 1), duration: 0.8, ease: "power2.inOut" }, at + 1.1)
      .to(R.reply, { autoAlpha: 0, duration: 0.2 }, at + 1.82)
      .set([R.probe, R.reply], { clearProps: "transform", autoAlpha: 0 }, at + 2.1)
      .fromTo(R.ringIn, { scale: 1, autoAlpha: 0.9, transformOrigin: "50% 50%" }, { scale: 1.4, autoAlpha: 0, duration: 0.7, ease: "power2.out", immediateRender: false }, at + 1.85)
      .to(R.G, { mIn: 1, duration: 0.12 }, at + 1.85)
      .to(R.G, { mIn: 0, duration: 0.8, ease: "power2.out" }, at + 2.0)
      .fromTo(R.G, { tx: 1, rx: 1 }, { tx: TUN_LOOK.connected.tx, rx: TUN_LOOK.connected.rx, duration: 0.6, immediateRender: false }, at + 1.9);
    var open = at + 1.9;
    R.boost.forEach(function (b, i) {
      tl.to(b, { v: 1, duration: 0.12, ease: "power2.out" }, open + i * 0.06)
        .to(b, { v: 0, duration: 0.6, ease: "power2.in" }, open + i * 0.06 + 0.14);
    });
    tl.fromTo(R.ribs, { drawSVG: "50% 50%", opacity: 0.5 }, { drawSVG: "0% 100%", opacity: 1, duration: 0.4, stagger: 0.06, ease: "power2.out", immediateRender: false }, open)
      .set(R.ribs, { clearProps: "strokeDasharray,strokeDashoffset,opacity" }, open + 0.9);
    void g;
    return open + 0.35;
  }

  /* Подключён: схема обмена на бесшовном кольце,
     первый круг начинается с пустого туннеля, дальше крутится окно второго круга. */
  function tunnelTrafficLoop(tl, R, at) {
    var g = Motion.g;
    var plan = tunnelTraffic(0xD2C7, 12), L = plan.period;
    var loop = g.timeline({ paused: true });
    var launch = function (p, el, lane, off) {
      var t = p.t + off, op = lane === "out" ? 1 : .94;
      loop.set(el.firstElementChild, { attr: { transform: "scale(" + (.45 + p.w / 46) + " 1)" } }, t)
        .to(el, { motionPath: tunPath(lane, 0, 1), duration: p.d, ease: "sine.inOut" }, t)
        .fromTo(el, { autoAlpha: 0 }, { autoAlpha: op, duration: 0.22, ease: "none", immediateRender: false }, t)
        .to(el, { autoAlpha: 0, duration: 0.28, ease: "none" }, t + p.d - 0.28);
    };
    [0, L].forEach(function (off) {
      plan.out.forEach(function (p) { launch(p, R.pktOut[p.slot], "out", off); });
      plan.back.forEach(function (p) { launch(p, R.pktBack[p.slot], "back", off); });
    });
    tl.add(loop.tweenFromTo(0, L, { ease: "none" }), at)
      .add(loop.tweenFromTo(L, 2 * L, { ease: "none", repeat: -1 }), at + L);
    // tweenFromTo управляет временем отдельной шкалы. Саму шкалу надо снять
    // с глобальной сцены при переходе к статичному кадру и выходе из connected.
    return loop;
  }

  /* Подключается: роутер зовёт, вызов уходит в туннель и гаснет без ответа;
     попытки повторяются с растущей паузой и каждый раз заходят дальше. */
  function tunnelSearchLoop(tl, R, at) {
    var g = Motion.g;
    var loop = g.timeline({ repeat: -1 });
    [[0, 0.42], [1.7, 0.58], [3.9, 0.74]].forEach(function (a) {
      var t = a[0], reach = a[1], d = 0.7 + reach * 1.1;
      loop.to(R.G, { link: 1, duration: 0.1, ease: "power2.out" }, t)
        .to(R.G, { link: 0, duration: 0.7, ease: "power2.in" }, t + 0.12)
        .fromTo(R.waves, { autoAlpha: 0.85, scale: 0.6, transformOrigin: "50% 100%" },
          { autoAlpha: 0, scale: 1.35, duration: 0.8, stagger: { each: 0.1, from: "start" }, ease: "power2.out", immediateRender: false }, t)
        .to(R.probe, { motionPath: tunPath("out", 0, reach), duration: d, ease: "power2.out" }, t + 0.15)
        .fromTo(R.probe, { autoAlpha: 0, scale: 1 }, { autoAlpha: 1, duration: 0.15, immediateRender: false }, t + 0.15)
        .to(R.probe, { autoAlpha: 0, scale: 0.4, transformOrigin: "50% 50%", duration: 0.45, ease: "power2.in" }, t + 0.15 + d - 0.35);
    });
    loop.to({}, { duration: 1.4 });
    tl.add(loop, at)
      /* Ретранслятор ещё не ответил: его пунктирное кольцо медленно «ищет». */
      .fromTo(R.ringRelay, { rotation: 0, transformOrigin: "50% 50%" }, { rotation: 360, duration: 14, ease: "none", repeat: -1, immediateRender: false }, at);
  }

  /* Петля туннеля живёт, только пока он на экране и вкладка видна:
     SVG анимируется в основном потоке, и бесконечная петля за кадром — чистый расход. */
  function tunnelMotion(body, st, prev) {
    var g = Motion.g;
    if (body.__tl) { body.__tl.kill(); body.__tl = null; }
    if (body.__traffic) { body.__traffic.kill(); body.__traffic = null; }
    if (g && body.__tick) { g.ticker.remove(body.__tick); body.__tick = null; }
    var svg = body.querySelector(".tun");
    var allowed = Motion.on() && body.ownerDocument.body.dataset.stale !== "true";
    var stopped = st === "stopped";
    function still() {
      if (body.__tick) { g.ticker.remove(body.__tick); body.__tick = null; }
      // Шкалу ведём вручную. По завершении размыкания снимаем её и последние импульсы с общей шкалы.
      if (body.__tl) body.__tl.kill();
      body.__tl = null;
      if (svg) tunnelFold(svg, stopped ? 1 : 0);
      var animated = g && svg && svg.querySelectorAll("[style], [data-svg-origin]");
      if (animated && animated.length) g.set(animated, { clearProps: "all" });
      body.__rig = null;
      body.setAttribute("data-motion", "still");
    }
    if (!allowed || !svg || (stopped && (!prev || prev === "not_configured"))) {
      still();
      tunnelWatch(body);
      return;
    }
    if (!prev) tunnelFold(svg, 0);
    body.setAttribute("data-motion", "live");
    var R = body.__rig && body.__rig.svg === svg ? body.__rig : (body.__rig = tunnelRig(svg));
    R.reset();
    var tl = g.timeline({ paused: true, onUpdate: R.glow });
    var at = prev ? tunnelLeave(tl, R, prev, st) : 0;
    if (!prev) {
      var look = TUN_LOOK[st];
      g.set(R.G, { pwr: look.pwr, tx: look.tx, rx: look.rx, link: 0, mIn: 0, mOut: 0 });
    }
    if (st === "connected") {
      if (!prev || prev === "not_configured") at = tunnelDrawIn(tl, R, at);
      if (prev) at = tunnelHandshake(tl, R, at);
      body.__traffic = tunnelTrafficLoop(tl, R, at);
    } else if (st === "connecting") {
      if (!prev || prev === "not_configured") at = tunnelDrawIn(tl, R, at);
      tunnelSearchLoop(tl, R, at + 0.2);
    } else if (stopped) {
      tl.eventCallback("onComplete", still);
    } else {
      /* Не настроен: набросок проступает карандашом; на месте ретранслятора — призрак. */
      var sketch = [R.tube, R.out, svg.querySelector(".tun-in"), R.relay];
      if (prev) { tl.to(sketch, { autoAlpha: 0, duration: 0.35, ease: "power2.in" }, 0); at = Math.max(at, 0.4); }
      tl.fromTo(sketch, { autoAlpha: 0, y: 4 }, { autoAlpha: function (i) { return i === 3 ? 0.4 : 1; }, y: 0, duration: 0.6, stagger: 0.12, ease: "power2.out", immediateRender: !prev }, at)
        .set(sketch, { clearProps: "transform,opacity,visibility" }, at + 1.1)
        .fromTo(R.relay, { opacity: 0.4 }, { opacity: 0.22, duration: 2.2, ease: "sine.inOut", yoyo: true, repeat: -1, immediateRender: false }, at + 1.15);
    }
    body.__tl = tl;
    tunnelWatch(body);
  }

  function tunnelWatch(body) {
    var win = global;
    var sync = function () {
      var visible = body.__onscreen !== false && !(win.document && win.document.hidden);
      body.setAttribute("data-onscreen", String(visible));
      if (body.__tl) {
        // Рисуем на каждом такте браузера, пока схема видна.
        var tl = body.__tl, g = Motion.g;
        tl.pause();
        if (body.__tick) { g.ticker.remove(body.__tick); body.__tick = null; }
        if (visible) {
          var last = g.ticker.time;
          body.__tick = function (time) {
            tl.time(tl.time() + Math.max(0, Math.min(time - last, .034)));
            last = time;
          };
          g.ticker.add(body.__tick);
        }
      }
    };
    if (!body.__io && typeof win.IntersectionObserver === "function") {
      body.__io = new win.IntersectionObserver(function (entries) {
        body.__onscreen = entries[entries.length - 1].isIntersecting;
        sync();
      });
      body.__io.observe(body);
      win.document.addEventListener("visibilitychange", sync);
    }
    sync();
  }

  App.prototype.renderTelegram = function (m, force) {
    var doc = this.doc, self = this;
    if (!m) return;
    var snap = m.snap;
    var st = TG[snap.telegram_status] ? snap.telegram_status : (snap.telegram_configured ? "stopped" : "not_configured");
    var info = TG[st];
    var busy = snap.control_state === "running" || !!this.pending;
    var body = this.$("telegram-body");
    var key = JSON.stringify([st, snap.telegram_enabled, snap.telegram_configured, snap.controls_enabled, busy, this.pending]);
    if (!force && body.__d2kKey === key) return;
    var focused = doc.activeElement && body.contains(doc.activeElement) ? doc.activeElement : null;
    body.__d2kKey = key;
    var state = el(doc, "div", "tunnel-state");
    var lamp = el(doc, "span", "lamp");
    lamp.setAttribute("data-tone", info.lamp);
    add(state, lamp, el(doc, "span", "tunnel-word", info.word));
    var actions = el(doc, "div", "tunnel-actions");
    if (snap.controls_enabled) {
      if (snap.telegram_enabled) {
        actions.appendChild(this.button("telegram-disable", "Выключить туннель", "stop", null, busy));
      } else {
        actions.appendChild(this.button("telegram-enable", "Включить туннель", "send", "primary", busy || !snap.telegram_configured));
      }
    }
    var note = info.note;
    if (snap.telegram_enabled && st === "stopped") note = "Туннель включён в конфигурации, но служба не запущена.";
    body.setAttribute("data-state", st);
    /* Сцена одна на все состояния: смена состояния — переход на том же рисунке. */
    var prevState = body.__sceneState || "";
    var scene = body.__scene || (body.__scene = tunnelScene(doc));
    body.replaceChildren(state, actions, scene, el(doc, "p", "tunnel-note", note));
    if (prevState !== st) {
      body.__sceneState = st;
      tunnelMotion(body, st, prevState);
    }
    if (focused) {
      var again = body.contains(focused) ? focused : body.querySelector("[data-control]");
      if (again) again.focus({ preventScroll: true });
    }
    void self;
  };

  /* Эти записи объясняют решение прибора. Обмен не доказывает успешную
     загрузку в приложении, а отсутствие вывода не доказывает блокировку. */
  App.prototype.renderObservations = function (m) {
    var doc = this.doc, host = this.$("observations");
    var unknown = m.linked ? list(m.k.unknown) : [];
    var results = m.linked ? list(m.k.plan_results) : [];
    section(host, JSON.stringify([unknown, results]), function () {
      var blocks = [];
      function block(key, label, note, items) {
        if (!items.length) return;
        var d = el(doc, "details", "surface observed");
        d.dataset.key = key;
        var rows = el(doc, "ul");
        items.forEach(function (r) {
          var desc = el(doc, "div");
          if (key === "results") {
            add(desc, el(doc, "b", "", r.level || "Уровень обмена неизвестен"),
              el(doc, "small", "", "Ответы · " + figure(r.answered) + "   Подозрения · " + figure(r.suspected)),
              r.plan_id ? el(doc, "code", "", r.plan_id) : null);
          } else {
            add(desc, el(doc, "b", "", r.why || r.reason || "Причина неизвестна"),
              el(doc, "small", "", "Наблюдения · " + figure(r.count)));
          }
          var last = parseTime(r.last);
          if (last) desc.appendChild(el(doc, "small", "", "Последнее наблюдение · " + localTime(last)));
          rows.appendChild(add(el(doc, "li"), flowName(doc, r), desc));
        });
        blocks.push(add(d, el(doc, "summary", "", label + " · " + figure(items.length)),
          add(el(doc, "div"), el(doc, "p", "", note), rows)));
      }
      block("unknown", "Цели без вывода", "Данных пока недостаточно, чтобы подтвердить блокировку или подобрать решение.", unknown);
      block("results", "Обмен после применения плана", "Здесь видны ответы на сетевом уровне. Полную загрузку в приложении они не подтверждают.", results);
      return blocks;
    });
  };
  function stageModule(doc, key, pos) {
    var svg = svgEl(doc, "svg", { viewBox: "0 0 100 90", "aria-hidden": "true" }, "drawing");
    var defs = svg.appendChild(svgEl(doc,"defs",{})), id = "module-" + pos;
    var cap = svgPaint(defs,id+"-cap",["#556474","#2f3945","#121922"],"diag");
    var edge = svgPaint(defs,id+"-edge",["#8191a1","#354352","#151d29"],"down");
    // Корпус, световод и гравировка на верхней грани модуля.
    var block = svg.appendChild(svgEl(doc, "g", {}, "stage-block"));
    plate(block,"M9 46L50 24 91 46V61L50 83 9 61Z",edge,"#687786",.7);
    plate(block,"M9 46L50 68 91 46V53L50 75 9 53Z","var(--trace)");
    plate(block,"M9 48L50 70V83L9 61Z","#2e3743");
    plate(block,"M50 70L91 48V61L50 83Z","#171e29");
    plate(block,"M12 53L33 64", "none","var(--trace)",2.5);
    plate(block,"M62 67L87 54","none","#070e19",3);
    for (var i=0;i<5;i++) plate(block,"M"+(65+i*5)+" "+(62-i*2.5)+"v7","none","#475769",1);
    plate(block,"M9 34L50 12 91 34V45L50 67 9 45Z",edge,"#627388",.7);
    plate(block,"M9 34L50 12 91 34 50 56Z",cap,"#a0aebd",1);
    plate(block,"M15 34L50 15 85 34 50 53Z","none","#7f8994",.6);
    var glyph = {
      config: "M2 5h6m4 0h10M8 3h4v4H8zM2 12h12m4 0h4m-8-2h4v4h-4zM2 19h3m4 0h13M5 17h4v4H5z",
      capture: "M3 16v6h18v-6M12 1v14m-6-6 6 6 6-6",
      flow: ICONS.pulse, plan: "M7 3l14 9-14 9Z",
      boxes: ICONS.stack, panel: "M2 3h20v14H2zM8 21h8M12 17v4M6 7h12"
    };
    var g = block.appendChild(svgEl(doc,"g",{transform:"matrix(1.04 .56 -1.04 .56 50 20.6)","stroke-linejoin":"round","stroke-linecap":"round"}));
    plate(g, Object.prototype.hasOwnProperty.call(glyph,key) ? glyph[key] : ICONS.cpu,"none","var(--trace)",2.15);
    return svg;
  }

  // При открытии выделяем первую проблему, затем пробел в измерениях.
  // Не меняем ручной выбор на каждом опросе, пока набор состояний прежний.
  App.prototype.stageBoard = function (snap) {
    var self = this, doc = this.doc, stages = list(snap.stages), absent = list(snap.absent);
    var board = el(doc, "section", "stage-board");
    var head = add(el(doc, "header"), el(doc, "h2", "", "Цепочка движка"));
    var firstFailure = stages.findIndex(function (s) { return s.built === false; });
    var unknown = stages.findIndex(function (s) { return typeof s.built !== "boolean"; });
    var signature = JSON.stringify(stages.map(function (s) { return [s.key || s.title, s.built]; }));
    if (signature !== this.stageSignature) {
      this.stageSignature = signature;
      this.selectedStage = firstFailure >= 0 ? firstFailure : Math.max(0, unknown);
    }
    var rail = el(doc, "ol", "stages"), info = el(doc, "div", "stage-reading");
    info.id = "stage-detail";
    info.setAttribute("role","status");
    var controls = [];
    function inspect(i) {
      self.selectedStage = i;
      var s = stages[i];
      controls.forEach(function (button,n) { button.setAttribute("aria-pressed",String(i === n)); });
      info.setAttribute(typeof s.built === "boolean" ? "data-ok" : "data-absent",
        typeof s.built === "boolean" ? String(s.built) : "true");
      info.removeAttribute(typeof s.built === "boolean" ? "data-absent" : "data-ok");
      var mark = icon(doc, s.built === true ? "check" : s.built === false ? "cross" : "dash");
      info.replaceChildren(mark, add(el(doc,"p"), el(doc,"b","",str(s.title)), " · ", str(s.detail) || "Нет подробностей."));
    }
    stages.forEach(function (s,i) {
      var li = el(doc,"li"), key = s.key || String(i);
      li.dataset.stage = key;
      li.style.setProperty("--hop", i);
      if (typeof s.built === "boolean") li.dataset.ok = String(s.built);
      else li.dataset.absent = "true";
      var button = el(doc,"button");
      button.type = "button";
      button.dataset.key = "stage:" + key;
      button.setAttribute("aria-controls",info.id);
      var mark = s.built === true ? "check" : s.built === false ? "cross" : "dash";
      var state = s.built === true ? "В норме" : s.built === false ? "Проблема" : "Нет данных";
      add(button, stageModule(doc,key,i), el(doc,"b","",str(s.title)),
        add(el(doc,"span","stage-state"), icon(doc,mark), state));
      controls.push(button);
      button.addEventListener("click",function () {
        if (i === self.selectedStage) return;
        inspect(i);
        if (Motion.on() && info.animate) info.animate([{opacity:.5, transform:"translateY(3px)"},{opacity:1, transform:"none"}],{duration:210,easing:"ease-out"});
      });
      rail.appendChild(add(li,button));
    });
    if (stages.length) {
      inspect(this.selectedStage);
      add(board, head, rail, info);
    } else add(board, head, el(doc,"p","empty","Сведений о цепочке нет."));
    if (absent.length) {
      var blind = el(doc,"ul","unmeasured");
      absent.forEach(function (s) {
        var row = el(doc,"li");
        row.dataset.absent = "true";
        blind.appendChild(add(row,icon(doc,"info"),add(el(doc,"p"),el(doc,"b","",str(s.title) + " — не измеряется."), " ", str(s.detail))));
      });
      board.appendChild(blind);
    }
    return board;
  };
  App.prototype.renderDiagnostics = function (m) {
    var doc = this.doc;
    var snap = m.snap;
    var body = this.$("diagnostics-body");
    var col = this.$("colophon");
    var meas = m.k.measurements || {};
    var key = JSON.stringify([snap.config_path, snap.config_exists, snap.mode, snap.state_dir,
      snap.state_dir_note, snap.queue_num, snap.unknown_keys, snap.engine_running, snap.controller_running,
      snap.live_fresh, m.linked, m.k.catalog_at, m.stats.unfit, meas.cores, snap.controls_enabled, snap.control_state, m.panelUptime !== null]);
    var self = this, right = this.$("diagnostic-facts");
    section(body, JSON.stringify([snap.stages, snap.absent]), function () { return [self.stageBoard(snap)]; });
    section(right, key, function () {
      var heading = el(doc, "h2", "", "Запуск и настройки");
      var dl = el(doc, "dl", "facts");
      function fact(label, value, tone, mono) {
        var dd = el(doc, "dd", mono ? "mono" : "", value);
        if (tone) dd.setAttribute("data-tone", tone);
        add(dl, el(doc, "dt", "", label), dd);
        return dd;
      }
      fact("Режим", (MODES[snap.mode] || str(snap.mode) || "не указан") + (snap.mode ? " (MODE=" + snap.mode + ")" : ""));
      fact("Движок", snap.engine_running ? "процесс запущен" : "процесс не найден", snap.engine_running ? null : "bad");
      fact("Контроллер", snap.controller_running ? "процесс запущен" : "процесс не найден", snap.controller_running ? null : "bad");
      fact("Управление", snap.controls_enabled
        ? "включено; команды принимаются только со страницы этой панели"
        : "отключено в конфигурации", null);
      var last = { idle: "", running: "выполняется", done: "выполнена", failed: "завершилась ошибкой", timeout: "не завершилась вовремя" }[str(snap.control_state)];
      if (last) fact("Последняя команда", last, snap.control_state === "failed" || snap.control_state === "timeout" ? "warn" : null);
      if (m.panelUptime !== null) fact("Панель запущена", "").id = "panel-uptime";
      fact("Связь с датапатом", m.linkUnknown ? "нет свежих данных" : m.linked ? "есть" : "нет", m.linkUnknown ? "warn" : m.linked ? null : "bad");
      fact("Снимок движка", snap.live_fresh ? "свежий" : "устарел или отсутствует", snap.live_fresh ? null : "warn");
      fact("Конфигурация", str(snap.config_path) + (snap.config_exists ? "" : " — файла нет, действуют умолчания"),
        snap.config_exists ? null : "warn", true);
      fact("Каталог состояния", str(snap.state_dir) + " — " + str(snap.state_dir_note), null, true);
      if (m.k.catalog_at) fact("Файл каталога", str(m.k.catalog_at), null, true);
      if (num(snap.queue_num) !== null) fact("Очередь NFQUEUE", String(snap.queue_num), null, true);
      if (m.stats.unfit !== null) fact("План не подошёл клиенту", figure(m.stats.unfit), m.stats.unfit ? "warn" : null);
      var unknown = list(snap.unknown_keys);
      if (unknown.length) fact("Непонятные ключи", unknown.join(", ") + " — эта сборка их не читает", "warn", true);
      return [heading, dl];
    });
    this.renderObservations(m);
    var uptime = this.$("panel-uptime");
    if (uptime) write(uptime, duration(m.panelUptime * 1000) + " назад");
    col.replaceChildren();
    add(col,
      el(doc, "span", "", "D2K " + str(snap.version) + (snap.dirty ? " (изменённая сборка)" : "")),
      snap.commit ? el(doc, "span", "mono", str(snap.commit).slice(0, 12)) : null,
      parseTime(snap.built) ? el(doc, "span", "", "собран " + localTime(parseTime(snap.built))) : null,
      parseTime(snap.taken) ? el(doc, "span", "", "снимок " + localTime(parseTime(snap.taken))) : null);
  };

  /* Переходы внутри одной локальной страницы. Фильтры и черновики
     настроек остаются в DOM, в адрес попадает только имя раздела. */
  var PAGES = {
    now: "Обзор", flows: "Потоки", catalog: "Каталог",
    policies: "Политики и доступ", telegram: "Telegram-туннель",
    updates: "Обновления", diagnostics: "Диагностика"
  };

  // Значение остаётся текстом снимка во время отклика. Не интерполируем
  // показания и не запускаем анимацию, когда данные не менялись.
  function reading(node, value) {
    if (node.textContent === value) return;
    var before = node.textContent;
    write(node, value);
    if (!before || before === "—" || value === "—" || !node.animate || !Motion.on() ||
        node.ownerDocument.hidden || node.closest("[hidden]")) return;
    if (node.__read) node.__read.cancel();
    node.__read = node.animate([{ opacity: .65, transform: "translateY(2px)" },
      { opacity: 1, transform: "none" }], { duration: 215, easing: "cubic-bezier(.2,.75,.25,1)" });
  }

  function write(node, value) {
    if (node.textContent !== value) node.textContent = value;
  }

  function routeOf(hash) {
    var path = str(hash).replace(/^#/, "");
    return Object.prototype.hasOwnProperty.call(PAGES, path) ||
      ["families", "boxes", "keen-access"].indexOf(path) >= 0 ? path : "now";
  }

  App.prototype.go = function (path, options) {
    var win = this.win, doc = this.doc, old = this.path;
    options = options || {};
    path = routeOf(path);
    var tab = path === "boxes" || path === "families";
    var page = tab ? "catalog" : path === "keen-access" ? "policies" : path;
    var menu = this.$("menu");
    if (menu.open) menu.close();
    if (old && path !== old) {
      this.scroll[old] = this.scroller.scrollTop;
      if (!options.history) win.history.pushState(null, "", "#" + path);
      if (this.armed) { this.armed = null; this.renderActions(); }
    }
    if (page !== "updates") this.stopAutoMotion();
    var sameCatalog = page === "catalog" && this.page === page;
    this.path = path;
    this.page = page;
    doc.body.dataset.view = page;
    doc.querySelectorAll("[data-page]").forEach(function (n) { n.hidden = n.dataset.page !== page; });
    doc.querySelectorAll("[data-cat]").forEach(function (n) {
      if (n.dataset.cat === path) {
        n.setAttribute("aria-current", "page");
        slideSelection(n);
      }
      else n.removeAttribute("aria-current");
    });
    this.$("boxes").hidden = path === "families";
    this.$("families").hidden = path === "boxes";
    this.$("box-index").hidden = path === "families" || !this.$("rack").children.length;
    write(this.$("page-title"), PAGES[page]);
    var stamp = this.$(page === "now" ? "stamp" : "page-head");
    if (!stamp.contains(this.$("snapshot"))) stamp.appendChild(this.$("snapshot"));
    if (this.orbit) this.orbit.layout();

    var marker = this.marker, start = marker.getBoundingClientRect(), current;
    doc.querySelectorAll("[data-nav]").forEach(function (n) {
      if (n.dataset.nav === page) { current = n; n.setAttribute("aria-current", "page"); }
      else n.removeAttribute("aria-current");
    });
    var secondary = this.$("secondary").contains(current);
    this.$("more").classList.toggle("selected", secondary);
    var anchor = this.small.matches && secondary ? this.$("more") : current;
    if (marker.parentNode !== anchor) {
      anchor.prepend(marker);
      if (Motion.on() && start.width && !options.resize) {
        var end = marker.getBoundingClientRect();
        Motion.g.fromTo(marker, { x: start.left - end.left, scaleX: start.width / end.width, transformOrigin: "0 50%" }, {
          x: 0, scaleX: 1, duration: 0.32, clearProps: "transform", ease: "power3.out", overwrite: true
        });
      }
    }
    if (this.m) {
      if (page === "flows") this.renderFlows(this.m);
      if (page === "catalog") this.renderCatalog();
      if (page === "telegram") this.renderTelegram(this.m);
      if (page === "diagnostics") this.renderDiagnostics(this.m);
      if (page === "now") this.tick();
    }
    if (options.resize) return;
    if (!sameCatalog || options.history || options.search) {
      this.scroller.scrollTo(0, options.history ? this.scroll[path] || 0 : 0);
      if (old && !options.search) this.$("page-title").focus({ preventScroll: true });
    }
    if (options.search) this.$("filter").focus();
    if (path === "keen-access" && !this.$("keen-access").hidden) this.$("keen-access").scrollIntoView();
  };

  // Переносим только подложку выбранной вкладки. Подписи и фокус не двигаются.
  function slideSelection(active) {
    var group = active.parentNode;
    if (!group.__slider) group.__slider = el(active.ownerDocument, "span", "choice-slider");
    var marker = group.__slider;
    if (marker.parentNode === active) return;
    var previous = marker.parentNode && marker.getBoundingClientRect();
    if (marker.__flight) marker.__flight.cancel();
    marker.setAttribute("aria-hidden", "true");
    active.prepend(marker);
    if (!previous || !previous.width || !Motion.on() || !marker.animate) return;
    var current = marker.getBoundingClientRect();
    if (!current.width) return;
    marker.__flight = marker.animate([
      { transform: "translateX(" + (previous.left - current.left) + "px) scaleX(" + previous.width / current.width + ")" },
      { transform: "none" }
    ], { duration: 270, easing: "cubic-bezier(.22,.8,.22,1)" });
  }

  App.prototype.theme = function (choice) {
    if (choice !== "light" && choice !== "dark") choice = "auto";
    this.doc.documentElement.dataset.theme = choice;
    if (this.orbit) this.orbit.layout();
    this.doc.querySelectorAll("[data-theme-choice]").forEach(function (button) {
      button.setAttribute("aria-pressed", String(choice === button.dataset.themeChoice));
      if (choice === button.dataset.themeChoice) slideSelection(button);
    });
  };

  App.prototype.setupShell = function () {
    var self = this, doc = this.doc, win = this.win;
    doc.querySelectorAll("[data-icon]").forEach(function (n) { n.appendChild(icon(doc, n.dataset.icon)); });
    var saved;
    try { saved = win.localStorage.getItem("d2k-theme"); } catch (_) { /* Хранилище может быть отключено. */ }
    var appearance = win.matchMedia("(prefers-color-scheme: dark)");
    function systemTheme() {
      doc.documentElement.toggleAttribute("data-night", appearance.matches);
      if (self.orbit) self.orbit.layout();
    }
    appearance.addEventListener("change", systemTheme);
    win.matchMedia("(prefers-reduced-motion: reduce)").addEventListener("change", function () {
      self.stopAutoMotion();
      if (self.orbit) self.orbit.sync();
      var body = self.$("telegram-body");
      if (body.__sceneState) tunnelMotion(body, body.__sceneState, "");
    });
    systemTheme();
    this.theme(saved || "dark");
    doc.querySelectorAll("[data-theme-choice]").forEach(function (button) {
      button.addEventListener("click", function () {
        self.theme(button.dataset.themeChoice);
        try { win.localStorage.setItem("d2k-theme", button.dataset.themeChoice); } catch (_) {}
      });
    });
    var menu = this.$("menu"), more = this.$("more");
    // В узком окне сначала идёт текущий поиск. Порядок табуляции
    // и чтения следует за раскладкой, ссылки и кнопки остаются прежними.
    var compact = win.matchMedia("(max-width: 963px)");
    function placeTraffic() {
      var section = self.$("traffic-preview"), focused = doc.activeElement;
      if (compact.matches) self.$("activity-column").insertBefore(section, self.$("health"));
      else self.$("hero").appendChild(section);
      if (focused !== doc.activeElement && section.contains(focused)) focused.focus({preventScroll:true});
    }
    placeTraffic();
    compact.addEventListener("change", placeTraffic);
    this.small = win.matchMedia("(max-width: 860px)");
    var standalone = win.navigator.standalone === true || win.matchMedia("(display-mode: standalone)").matches;
    this.scroll = Object.create(null);
    this.marker = el(doc, "span", "index-marker");
    this.marker.setAttribute("aria-hidden", "true");
    function layout() {
      if (menu.open) menu.close();
      var previous = self.scroller, top = previous && previous.scrollTop;
      var docked = standalone && self.small.matches;
      doc.documentElement.toggleAttribute("data-standalone", docked);
      self.scroller = docked ? self.$("app") : doc.scrollingElement;
      self.$(self.small.matches ? "menu-links" : "index").appendChild(self.$("secondary"));
      self.$("filter").placeholder = self.small.matches ? "Поиск" : "Домен или IP-адрес";
      self.$("flow-filter").placeholder = self.small.matches ? "Поиск" : "Имя, адрес или служба";
      self.go(win.location.hash, { history: true, resize: !!self.path });
      if (previous && previous !== self.scroller) self.scroller.scrollTop = top;
    }
    if ("scrollRestoration" in win.history) win.history.scrollRestoration = "manual";
    layout();
    this.small.addEventListener("change", layout);
    more.addEventListener("click", function () {
      menu.showModal();
      more.setAttribute("aria-expanded", "true");
    });
    this.$("menu-close").addEventListener("click", function () { menu.close(); });
    menu.addEventListener("click", function (e) {
      if (e.target === menu && e.clientY < menu.getBoundingClientRect().top) menu.close();
    });
    menu.addEventListener("close", function () { more.setAttribute("aria-expanded", "false"); });
    doc.addEventListener("click", function (e) {
      var a = e.target.closest("a[href^='#']");
      if (!a || e.defaultPrevented || e.ctrlKey || e.shiftKey || e.metaKey || e.altKey || e.button !== 0) return;
      e.preventDefault();
      if (a.hash === "#app") { self.$("app").focus(); return; }
      if (a.id === "all-flows" || a.id === "mobile-traffic") self.selectFlows("");
      self.go(a.hash);
    });
    function restore() {
      if (routeOf(win.location.hash) !== self.path) self.go(win.location.hash, { history: true });
    }
    win.addEventListener("popstate", restore);
    win.addEventListener("hashchange", restore);
    this.$("jump").addEventListener("click", function () { self.go("catalog", { search: true }); });
    this.$("refresh").addEventListener("click", function () {
      self.poll();
      if (self.page === "updates") self.pollUpdates();
    });
    var help = this.$("help"), note = this.$("help-text");
    help.addEventListener("click", function () {
      note.hidden = !note.hidden;
      help.setAttribute("aria-expanded", String(!note.hidden));
    });
    this.$("details-all").addEventListener("click", function () {
      var open = this.getAttribute("aria-expanded") !== "true";
      self.$("searches").querySelectorAll(".search details").forEach(function (d) { d.open = open; });
      self.syncDetails();
    });
    this.$("flow-filter").addEventListener("input", function () {
      self.flowOrigin = null;
      if (self.m) self.renderFlows(self.m);
    });
    this.$("flow-order").addEventListener("change", function () { if (self.m) self.renderFlows(self.m); });
    this.$("reset-flows").addEventListener("click", function () {
      self.selectFlows("");
      self.renderFlows(self.m);
      self.$("flow-filter").focus();
    });
    this.$("reset-filter").addEventListener("click", function () {
      self.$("filter").value = self.filter = "";
      self.$("protocol").value = self.protocol = "";
      self.renderCatalog();
      self.$("filter").focus();
    });
    this.$("protocol").addEventListener("change", function () {
      self.protocol = this.value;
      self.renderCatalog();
    });
    doc.addEventListener("keydown", function (e) {
      if (menu.open || self.$("ask").open || e.defaultPrevented || e.isComposing) return;
      if (e.key === "Escape" && self.armed) { self.armed = null; self.renderActions(); }
      if (e.key !== "/" || e.ctrlKey || e.altKey || e.metaKey || e.target.closest("input, select, textarea, [contenteditable]")) return;
      e.preventDefault();
      if (self.page === "flows" && !self.$("flow-tools").hidden) self.$("flow-filter").focus();
      else self.go("catalog", { search: true });
    });
    this.setupOrbit();
  };

  App.prototype.renderNav = function (m) {
    var set = function (id, text, tone) {
      var n = this.$(id);
      write(n, text);
      if (tone) n.setAttribute("data-tone", tone); else n.removeAttribute("data-tone");
    }.bind(this);
    set("nav-now", m.linked && m.hunting ? String(m.hunting) : "");
    set("nav-families", m.catalog ? String(m.groups.length) : "—");
    set("nav-boxes", m.catalog ? String(m.boxes.length) : "—");
    var tg = TG[m.snap.telegram_status] || TG.not_configured;
    set("nav-telegram", "", tg.lamp);
    this.$("nav-telegram").title = tg.word;
    set("tg-short", tg.word, tg.lamp);
    set("build", "D2K " + (str(m.snap.version) || "—"));
    var bad = list(m.snap.stages).filter(function (s) { return s.built === false; }).length;
    set("nav-diagnostics", bad ? String(bad) : "", bad ? "warn" : null);
    this.$("preview").hidden = !m.snap.preview;
    var taken = parseTime(m.snap.taken);
    if (taken) {
      var stamp = new Date(taken);
      var t = this.$("snapshot-time");
      t.dateTime = stamp.toISOString();
      write(t, stamp.toLocaleTimeString("ru-RU", {hour:"2-digit", minute:"2-digit", second:"2-digit"}));
      t.title = "Снимок панели " + localTime(taken);
    } else set("snapshot-time", "");
  };
  var api = {
    model: model, coveredBy: coveredBy, slotsView: slotsView, trackFor: trackFor, shapeLabel: shapeLabel,
    planGist: planGist, plural: plural, duration: duration, trafficBands: trafficBands,
    policyView: policyView, flowBundles: flowBundles, loadSamples: loadSamples, loadTrace: loadTrace, tunnelTraffic: tunnelTraffic, orbitPainter: orbitPainter, App: App
  };
  if (typeof module === "object" && module.exports) module.exports = api;
  if (global && global.document && global.document.getElementById) {
    var boot = function () { new App(global.document, global).start(); };
    if (global.document.readyState === "loading") global.document.addEventListener("DOMContentLoaded", boot);
    else boot();
  }
})(typeof window !== "undefined" ? window : this);
