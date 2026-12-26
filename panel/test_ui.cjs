/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

"use strict";
// Смысловые правила панели без браузера: что можно утверждать по снимку.
const assert = require('node:assert/strict');
const ui = require('../internal/web/assets/panel.js');

const snap = (over) => ({ engine_running: true, controller_running: true, live_fresh: true, mode: 'apply', ...over });

// Границы местной даты, в том числе повторный сезон в той же вкладке.
{
  const changes=[];
  const app = new ui.App({ documentElement: {
    toggleAttribute(key, value) { assert.equal(key, 'data-new-year'); changes.push(value); }
  } }, {});
  for(const year of [2026,2027,2028]){
    app.updateSeason(new Date(year,11,24,23,59,59,999));
    app.updateSeason(new Date(year,11,25));
    app.updateSeason(new Date(year,11,31,23,59,59));
    app.updateSeason(new Date(year+1,0,1));
    app.updateSeason(new Date(year+1,0,10,23,59,59,999));
    app.updateSeason(new Date(year+1,0,11));
    app.updateSeason(new Date(year+1,5,1));
  }
  assert.deepEqual(changes,[false,true,false,true,false,true,false],
    'season changes once at either boundary and leaves the chosen theme alone');
}

// Нет связи с датапатом — это отсутствие измерения, а не «ноль поисков».
{
  const m = ui.model({ snapshot: snap(), knowledge: { linked: false, link_note: 'движок не отдаёт состояние', searches: [{ target: 'x' }] } });
  assert.equal(m.linked, false);
  assert.deepEqual(m.searches, [], 'unlinked snapshot must not show searches as measured');
  assert.match(m.headline.join(''), /Нет связи/);
  assert.match(m.lede, /Состояние поисков и обходов неизвестно/);
  assert.doesNotMatch(m.lede, /0 поисков|поисков нет/i);
  assert.match(m.lede, /движок не отдаёт состояние/);
}
// Остановленный движок не выдаётся за работающий, даже если в снимке остались поиски.
{
  const m = ui.model({ snapshot: snap({ engine_running: false }), knowledge: { linked: false, searches: [] } });
  assert.match(m.headline.join(''), /остановлен/);
  assert.equal(m.lamp, 'bad');
}
// MODE=off объясняется словами конфигурации.
{
  const m = ui.model({ snapshot: snap({ engine_running: false, mode: 'off' }), knowledge: {} });
  assert.match(m.lede, /MODE=off/);
}
// Работающий трафик без блокировок — «поисков нет», без утверждения, что интернет работает.
{
  const m = ui.model({ snapshot: snap(), knowledge: { linked: true, searches: [] } });
  assert.equal(m.hunting, 0);
  assert.doesNotMatch(m.lede + m.headline.join(''), /интернет работает|всё работает|сайты доступны/i);
}
// Подтверждённая задача, которая лишь наблюдает трафик, не считается идущим поиском.
{
  const m = ui.model({ snapshot: snap(), knowledge: { linked: true, searches: [
    { target: 'a', phase: 'распознаём поведение' },
    { target: 'b', phase: 'подтверждено, смотрим живой трафик' },
  ] } });
  assert.equal(m.hunting, 1);
  assert.match(m.headline.join(''), /1 поиск$/);
}
// Устаревший снимок отмечается, а не выдаётся за текущий.
{
  const m = ui.model({ snapshot: snap({ live_fresh: false }), knowledge: { linked: true } });
  assert.equal(m.lamp, 'warn');
  assert.match(m.state, /снимка/i);
  assert.match(m.headline.join(''), /снимка/i);
  assert.equal(m.linked, false);
  assert.equal(m.linkUnknown, true);
  const stopped = ui.model({ snapshot: snap({ controller_running: false, live_fresh: false }), knowledge: { linked: false } });
  assert.match(stopped.headline.join(''), /контроллер/i);
  assert.equal(stopped.linkUnknown, false);
}
// Мусор вместо массивов не роняет модель.
{
  const m = ui.model({ snapshot: {}, knowledge: { linked: true, groups: { invalid: true }, boxes: 'x', searches: null } });
  assert.deepEqual(m.groups, []);
  assert.deepEqual(m.boxes, []);
  assert.deepEqual(ui.model(null).searches, []);
}

// uptime_seconds — время работы процесса панели, не движка: рядом с состоянием движка его нет.
{
  const m = ui.model({ snapshot: snap({ uptime_seconds: 10 }), knowledge: { linked: true } });
  assert.doesNotMatch(m.stateDetail, /10 с/, 'panel uptime must not be shown as engine uptime');
  assert.match(m.stateDetail, /режим: применение/);
  assert.equal(m.panelUptime, 10);
}
// Поиски в очереди замера отделены от идущих замеров.
{
  const m = ui.model({ snapshot: snap(), knowledge: { linked: true, searches: [
    { target: 'a', phase: 'распознаём поведение' },
    { target: 'b', phase: 'ожидает безопасного слота замера' },
    { target: 'c', phase: 'ожидает безопасного слота замера' },
  ] } });
  assert.equal(m.hunting, 3);
  assert.deepEqual(m.running.map(s => s.target), ['a']);
  assert.deepEqual(m.queued.map(s => s.target), ['b', 'c']);
  assert.equal(m.lede, '1 цель в работе · 2 в очереди');
}

// Шкала фаз: этапы оригинала распознаются целиком, голос — своей шкалой, неизвестное — без шкалы.
assert.equal(ui.trackFor('распознаём поведение').at, 2);
assert.equal(ui.trackFor('проверяем готовое узнанной коробки').at, 5);
assert.equal(ui.trackFor('проверяем выведенный план').at, 5);
assert.equal(ui.trackFor('выводим планы').steps[4].label, 'Синтез');
assert.equal(ui.trackFor('проверяем готовое узнанной коробки').steps[5].label, 'Проверка');
assert.equal(ui.trackFor('подтверждено, смотрим живой трафик').steps[6].label, 'Наблюдение');
assert.equal(ui.trackFor('подтверждено, смотрим живой трафик').at, 6);
assert.equal(ui.trackFor('приём голоса стоит, ждём разговора').voice, true);
assert.equal(ui.trackFor('новый этап из будущей сборки'), null);

// Протоколы и семейства адресов не сливаются.
assert.equal(ui.shapeLabel(1, 6), 'TLS 1.3');
assert.equal(ui.shapeLabel(2, 6), 'TLS 1.2');
assert.equal(ui.shapeLabel(3, 17), 'QUIC');
assert.equal(ui.shapeLabel(5, 17, '74.125.250.129'), 'STUN');
assert.equal(ui.shapeLabel(5, 17, '@discord-voice'), 'голос');
assert.equal(ui.shapeLabel(6, 6), 'TLS 1.3 + ECH');
assert.equal(ui.shapeLabel(0, 17), 'UDP', 'unknown shape must not be guessed as QUIC');
assert.equal(ui.shapeLabel(undefined, undefined), 'протокол не указан');

// Покрытие семейством: только активное семейство, тот же протокол/IP/путь, не исключение, только имена.
{
  const g = { suffix: 'example.com', active: true, transport: 6, family: 4, shape: 1, probe_path: '/', ech_origin: '',
    exceptions: [{ name: 'skip.example.com' }] };
  const b = (over) => ({ target: 'a.example.com', kind: 'name', transport: 6, family: 4, shape: 1, ...over });
  assert.equal(ui.coveredBy(b(), [g]), g);
  assert.equal(ui.coveredBy(b({ target: 'example.com.' }), [g]), g, 'trailing dot and apex match');
  assert.equal(ui.coveredBy(b({ target: 'notexample.com' }), [g]), null, 'suffix must match on a label boundary');
  assert.equal(ui.coveredBy(b({ target: 'skip.example.com' }), [g]), null, 'exceptions stay visible');
  assert.equal(ui.coveredBy(b({ family: 6 }), [g]), null, 'IPv6 is a different context');
  assert.equal(ui.coveredBy(b({ shape: 2 }), [g]), null, 'TLS 1.2 is a different context');
  assert.equal(ui.coveredBy(b({ transport: 17, shape: 3 }), [g]), null, 'QUIC is a different context');
  assert.equal(ui.coveredBy(b({ kind: 'addr', target: '1.2.3.4' }), [g]), null, 'addresses are never folded into names');
  assert.equal(ui.coveredBy(b(), [{ ...g, active: false }]), null, 'inactive family must not hide hosts');
  assert.equal(ui.coveredBy(b({ probe_path: '/x' }), [g]), null);
}

// Выжимка плана не показывает полезную нагрузку.
{
  const gist = ui.planGist('d2k-plan 1 1\nid 00\nproto tcp tls\npayload 1 0f0f0f0f\nsplit payload_start +1\norder reverse\n');
  assert.equal(gist, 'split payload_start +1 · order reverse');
}

assert.equal(ui.plural(1, 'поиск', 'поиска', 'поисков'), 'поиск');
assert.equal(ui.plural(3, 'поиск', 'поиска', 'поисков'), 'поиска');
assert.equal(ui.plural(11, 'поиск', 'поиска', 'поисков'), 'поисков');
assert.equal(ui.plural(22, 'поиск', 'поиска', 'поисков'), 'поиска');
assert.equal(ui.duration(3725000), '1 ч 2 мин');

// Предел замеров — живой, от 1 до десятков: клетки до 16, дальше шкала; подпись честно говорит, откуда предел.
{
  const weak = ui.slotsView({ active: 1, limit: 1, queued: 3, free_pct: 12, cores: 1 });
  assert.equal(weak.kind, 'cells'); assert.equal(weak.limit, 1); assert.equal(weak.queued, 3);
  assert.equal(weak.short, 'предел по нагрузке роутера');
  const strong = ui.slotsView({ active: 23, limit: 40, queued: 0, free_pct: 80, cores: 4 });
  assert.equal(strong.kind, 'bar', 'dozens of slots are shown as a share, not as 16 capped cells');
  assert.equal(strong.limit, 40);
  const blind = ui.slotsView({ active: 0, limit: 2, queued: 0, free_pct: null, cores: null });
  assert.equal(blind.short, 'предел по умолчанию');
  assert.match(blind.note, /Данных о нагрузке/);
}
// Трафик туннеля: не метроном, а запросы с пачками ответов разного размера; петля бесшовна.
{
  const plan = ui.tunnelTraffic(0xD2C7, 12);
  assert.deepEqual(ui.tunnelTraffic(0xD2C7, 12), plan, 'the schedule is deterministic');
  assert.equal(plan.dropped, 0, 'every packet gets a pool element');
  assert.ok(plan.out.length >= 8 && plan.back.length >= 8, 'both lanes carry traffic');
  for (const lane of [plan.out, plan.back]) {
    const gaps = lane.slice(1).map((p, i) => +(p.t - lane[i].t).toFixed(2));
    assert.ok(new Set(gaps).size > lane.length / 2, 'launch spacing varies');
    assert.ok(Math.max(...lane.map(p => p.w)) - Math.min(...lane.map(p => p.w)) > 5, 'packet sizes vary');
    for (const a of lane) for (const b of lane) {
      if (a === b || a.slot !== b.slot) continue;
      const ahead = (b.t - a.t + plan.period) % plan.period;
      assert.ok(ahead >= a.d, 'a pool element is never reused before its packet lands, across the loop seam too');
    }
  }
  const backMean = plan.back.reduce((s, p) => s + p.w, 0) / plan.back.length;
  const outMean = plan.out.reduce((s, p) => s + p.w, 0) / plan.out.length;
  assert.ok(backMean > outMean, 'responses are larger than requests');
}
// Цвет и угол целевой дуги остаются за контекстом при смене порядка скоростей.
{
  const rows = [0, 1, 2, 3, 4, 5].map(i => ({
    target: 'media.example', transport: i % 2 ? 17 : 6, family: 4, port: 440 + i,
    in_kBps: 600 - i * 70, flows: 1
  }));
  const f = { total: 6, rows };
  const before = ui.trafficBands(f);
  rows[1].in_kBps = 990;
  const swapped = ui.trafficBands(f, before);
  assert.equal(swapped[0].key, before[1].key);
  assert.equal(swapped[0].slot, before[1].slot);
  assert.equal(swapped[0].start, before[1].start);
  assert.equal(swapped[1].slot, before[0].slot);
  assert.equal(swapped[4].flows, 2);
  rows[5].in_kBps = 1100;
  const next = ui.trafficBands(f, swapped);
  assert.equal(next[0].slot, swapped[3].slot, 'only the departed target releases its colour');
  assert.equal(new Set(next.map(b => b.slot)).size, 5);
  assert.equal(next[1].slot, swapped[0].slot);
  assert.deepEqual(ui.trafficBands(null, next), []);
}
// История нагрузки существует только в памяти страницы. Не соединяем
// пропуски линией и не достраиваем время до первого снимка.
{
  const stats = { cpu: 32, memory: 128, total: 256, conntrack: 0 };
  let series = ui.loadSamples([], 100000, stats);
  assert.equal(series.length, 1);
  assert.equal(series[0].network, 0);
  assert.equal(series[0].ram, 50);
  series = ui.loadSamples(series, 100100, { ...stats, cpu: 37 });
  assert.equal(series.length, 1, 'one point per second');
  assert.equal(series[0].cpu, 37);
  series = ui.loadSamples(series, 102000, { ...stats, cpu: null, memory: null });
  assert.equal(series[1].cpu, null);
  assert.equal(series[1].ram, null);
  series = ui.loadSamples(series, 104000, stats);
  assert.equal(ui.loadTrace(series, 'cpu').segments, 2, 'a missing CPU sample breaks only its line');
  assert.equal(ui.loadTrace(series, 'ram').segments, 2);
  assert.equal(ui.loadTrace(series, 'network').segments, 1);
  series = ui.loadSamples(series, 106000, stats, true);
  series = ui.loadSamples(series, 118000, stats);
  assert.equal(ui.loadTrace(series, 'network').segments, 3, 'a failed request and a long gap break all lines');
  series = ui.loadSamples(series, 170000, stats);
  assert.equal(series.length, 2, 'only the last minute');
  assert.equal(ui.loadSamples(series, 50000, stats).length, 1, 'controller time moves back');
}
// Свежие показания и сохранённый каталог могут существовать независимо.
{
  const data = (over, k) => ui.model({ snapshot:snap(over), knowledge:{linked:true, searches:[], ...k} });
  const meas = {active:0,limit:32,queued:0,free_pct:81,cores:4,mem_avail_mb:112,mem_total_mb:256,conntrack_pct:0};
  const m = data({catalog_available:false}, {measurements:meas,targets:0,confirms:0});
  assert.equal(m.catalog, false);
  assert.equal(m.stats.targets, null);
  assert.equal(m.stats.confirms, 0);
  assert.equal(m.stats.probes, null);
  assert.equal(m.stats.cpu, 19);
  assert.equal(m.stats.memory, 144);
  assert.equal(m.stats.conntrack, 0);
  assert.equal(m.stats.slots.limit, 32);
  const stale = data({live_fresh:false,catalog_available:true}, {measurements:meas,targets:6,confirms:12});
  assert.equal(stale.stats.targets,6);
  for (const k of ['cpu','memory','conntrack','slots','confirms','probes']) assert.equal(stale.stats[k],null,k);
  const missing = data({}, {measurements:{limit:1,free_pct:null,mem_total_mb:256,mem_avail_mb:null}});
  for (const k of ['cpu','memory','conntrack','slots']) assert.equal(missing.stats[k],null,k);
  assert.equal(data({}, {measurements:{free_pct:110,conntrack_pct:-1}}).stats.cpu,null);
}
// Поиск и наблюдение после подтверждения не объединяются, даже при одном имени.
{
  const searching = {target:'x.example',phase:'проверяем выведенный план'};
  const watched = {target:'x.example',phase:'подтверждено, смотрим живой трафик'};
  const m = ui.model({snapshot:snap(),knowledge:{linked:true,searches:[searching,watched]}});
  assert.equal(m.hunting,1);
  assert.deepEqual(m.watching,[watched]);
  assert.equal(m.measuring,1);
  const watchOnly = ui.model({snapshot:snap(),knowledge:{linked:true,searches:[watched]}});
  assert.equal(watchOnly.hunting,0);
  assert.match(watchOnly.headline.join(''),/наблюдение/i);
  assert.doesNotMatch(watchOnly.lede,/успешно|сайт доступен|подбор идёт/i);
  const plural = ui.model({snapshot:snap(),knowledge:{linked:true,searches:[searching,searching,searching,searching,searching]}});
  assert.equal(plural.headline.join(''),'5 поисков');
}
// В поиске по имени различаем явное упоминание и совпадение по суффиксу.
{
  const app = new ui.App({}, {});
  const group = {suffix:'one.example', transport:6, family:4, shape:1, evidence:['a.one.example'], exceptions:[{name:'skip.one.example'}]};
  app.filter = 'skip.one.example';
  assert.equal(app.matchFamily(group),'exception');
  app.filter = 'a.one.example';
  assert.equal(app.matchFamily(group),'listed');
  app.filter = 'other.one.example';
  assert.equal(app.matchFamily(group),'suffix');
  app.filter = 'otherone.example';
  assert.equal(app.matchFamily(group),'');
  app.filter = 'other.one.example';
  app.protocol = 'QUIC';
  assert.equal(app.matchFamily(group),'');
}
// В одном контексте бывают потоки с разным состоянием. Паузы и отсутствие данных
// не приравниваются к блокировке. Если нет наблюдения, суммарной скорости нет.
{
  const rows = [
    {target:'one.example',transport:6,family:4,flows:4,moving:2,stalled:1,idle:1,no_data:0,active:0,in_kBps:123,bytes_in:4096},
    {target:'one.example',transport:17,family:6,flows:2,moving:0,stalled:0,idle:0,no_data:1,active:1,in_kBps:7,bytes_in:128},
  ];
  const flows = (r,linked=true) => ui.model({snapshot:snap(),knowledge:{linked,searches:[],flow_health:r}}).flows;
  const f = flows(rows);
  assert.equal(f.total,6);
  assert.equal(f.speed,130);
  assert.equal(f.rows.length,2);
  assert.deepEqual(f.counts, {moving:2,active:1,stalled:1,idle:1,no_data:1,pending:0});
  // Контроллер считает FW_UNKNOWN в flows, но не включает ни в одну из пяти оценок.
  const baseline = flows([{...rows[1],flows:2,active:0,no_data:0,in_kBps:0}]);
  assert.equal(baseline.counts.pending,2);
  assert.equal(baseline.rows[0].pending,2);
  assert.equal(baseline.speed,null,'a first reading cannot establish transfer speed');
  assert.equal(flows([{...rows[0],flows:5}]).counts.pending,1);
  assert.equal(flows([{...rows[0],moving:null}]).counts.pending,null,'do not infer counts from missing counters');
  assert.equal(flows([{...rows[0],flows:2}]).counts.pending,null,'inconsistent counters cannot produce a negative count');
  assert.equal(flows(rows,false),null);
  assert.equal(flows(null),null);
  assert.equal(flows([]).total,0);
  assert.equal(flows([]).speed,null);
  assert.equal(flows([{...rows[0],in_kBps:null}]).speed,null);
  assert.equal(flows([{...rows[0],in_kBps:0}]).speed,0);
}
// Раскладка нитей зависит от полного распределения. Неполный набор не дорисовываем.
{
  const counts={moving:16,active:1,stalled:2,idle:1,no_data:1,pending:1};
  const make=(total,over={})=>ui.flowBundles({total,counts:{...counts,...over}});
  const bands=make(22);
  assert.deepEqual(bands.map(x=>x.kind),Object.keys(counts));
  assert.deepEqual(bands.map(x=>x.lines),Object.values(counts));
  assert.equal(bands[0].start,0);
  assert.equal(bands[5].end,1);
  for (let i=1;i<bands.length;i++) assert.equal(bands[i].start,bands[i-1].end);
  assert.equal(make(22,{moving:null}),null);
  assert.equal(make(0),null);
  assert.equal(make(21),null);
  assert.equal(make(22,{active:-1,stalled:4}),null);
  assert.equal(make(22,{pending:0,no_data:2}).at(-1).lines,0);
  const large=make(100006,{moving:100000});
  assert.ok(large[0].lines<100);
  assert.equal(large[0].end,100000/100006);
}
// Схема политики должна отличать выбор, запись и подтверждение.
{
  const data={policies:[{id:"p",name:"Work <devices>"}], selected_id:"p", exclude:false, applied:true};
  const read=(id,ex,phase,over)=>ui.policyView({...data,...over},id,ex,phase);
  assert.deepEqual(read("p",false),{selection:"only",state:"applied",through:"Work <devices>",outside:"Остальные устройства"});
  assert.deepEqual(read("p",true,"draft"),{selection:"except",state:"draft",through:"Остальные устройства",outside:"Work <devices>"});
  assert.equal(read("p",true).state,"draft");
  assert.equal(read("",true,"draft").selection,"all");
  assert.equal(read("p",false,"waiting").state,"waiting");
  assert.equal(read("p",false,"unknown").state,"unknown");
  assert.equal(read("p",false,null,{applied:false}).state,"saved");
  assert.equal(read("missing",false),null);
  for (const phase of [null,"waiting","saved","unknown"]) {
    assert.equal(read("",false,phase,{selected_id:null}),null,"missing policy must not appear as all devices");
  }
  assert.equal(read("",false,"draft",{selected_id:null}).selection,"all","explicit choice is visible");
  assert.equal(read(null,false,"waiting"),null,"no selected option is different from all devices");
  assert.equal(ui.policyView(null,"",false),null);
}
// Фактические штрихи холста. Угасание должно закончиться, даже если
// снимок уже пуст. Счётчик и интерактивные дуги относятся к новому снимку.
{
  const blank=()=>{};
  let vertices,strokes,points,heads,dots,lines,firstVertex,arcs,tails,begin,end,halos;
  const brush={setTransform:blank,save:blank,restore:blank,closePath:blank,fillRect:blank,fill:blank,
    clearRect(){strokes=[];points=0;halos=0;heads=[];dots=[];lines=[];arcs=[];tails=[];},
    beginPath(){vertices=0;},moveTo(x,y){begin=[x,y];},
    lineTo(x,y){if(!vertices)firstVertex=[x,y];end=[x,y];vertices++;},
    arc(x,y,r,from,to){
      if(r===199)arcs.push(to-from);
      if(r>=8)return;
      points++;
      (r>1.8?heads:dots).push(Math.atan2(y,x)/(2*Math.PI));
    },stroke(){
      if(vertices>0&&vertices!==96)strokes.push(vertices);
      if(this.strokeStyle?.linear&&vertices>0){
        const {stops}=this.strokeStyle;
        if(stops[0].alpha===0){
          const {thin,full}=this.strokeStyle;
          const direction=thin[0]===begin[0]&&thin[1]===begin[1]?'start':'end';
          assert.deepEqual(direction==='start'?end:begin,full);
          assert.deepEqual(direction==='start'?begin:end,thin);
          tails.push({vertices,stops,direction});
        }
        else lines.push({vertices,alpha:this.globalAlpha,at:firstVertex});
      }
    },
    createLinearGradient(x1,y1,x2,y2){return {linear:true,thin:[x1,y1],full:[x2,y2],stops:[],addColorStop(t,color){
      this.stops.push({t,alpha:color.length===9?parseInt(color.slice(-2),16):255});
    }};},
    createRadialGradient(){halos++;return {addColorStop:blank};}};
  const painter=ui.orbitPainter({getContext:()=>brush});
  painter.size(480,436,2);
  painter.ink({colorScheme:"dark",getPropertyValue:()=>"#ff7449"});
  const band=(flows,key="a")=>[{slot:0,share:1,start:0,rate:0,row:{},key,flows}];
  const step=(n=1)=>{while(n-->0)painter.paint(1/60,-1);return strokes.filter(n=>n>140).length;};
  // Сравнение пройденной дуги с живой частицей того же пучка.
  // Вторая половина замера проходит после смены скорости и свежих снимков.
  const moving=(n,rate)=>[{...band(n)[0],rate}];
  const distance=(a,b)=>(b-a+1)%1;
  // При открытии три цели по 20 потоков дают три ведущих огонька.
  // Последующие снимки не запускают рост заново.
  const opening=[0,1,2].map(slot=>({slot,key:'group'+slot,flows:20,rate:4570,share:1/3}));
  painter.update(opening,true);step(48);
  assert.equal(halos,3,'one leading light per growing bundle on entry');
  assert.equal(heads.length,halos);
  assert(lines.length>=60&&tails.length===2*lines.length-heads.length,
    'both ends of the following strands taper behind their leader');
  const entry=lines.map(l=>l.vertices);
  painter.update(opening,true);painter.paint(0,-1);
  assert.deepEqual(lines.map(l=>l.vertices),entry,'refresh preserves the drawn distance');
  assert.equal(heads.length,3);
  painter.update([],false);
  painter.update(moving(41,4570),false);step();
  const steady=lines;
  painter.update(moving(41,0),true);step(90);
  assert.deepEqual(lines.map(l=>l.alpha),steady.map(l=>l.alpha),'zero rate must not dim any strand');
  assert.notDeepEqual(lines[0].at,steady[0].at,'the orbit keeps moving at zero rate');
  assert(!painter.busy(),'a change in measured speed is not a change in strands');
  painter.update(moving(42,0),true);step(60);
  assert.equal(lines.length,steady.length+1,'41 to 42 starts exactly one extra strand');
  assert.equal(lines.filter(l=>l.vertices<144).length,1);
  const grouped=Array.from({length:6},(_,i)=>({target:String(i),flows:i===5?11:1,in_kBps:60-i}));
  let bands=ui.trafficBands({rows:grouped,total:16});
  painter.update(bands,false);step();
  const settled=lines.length,oldArc=Math.min(...arcs);
  grouped[5].in_kBps=600;
  bands=ui.trafficBands({rows:grouped,total:16},bands);
  painter.update(bands,true);step(12);
  assert.equal(lines.filter(l=>l.vertices>=144).length,settled,'rank changes keep every existing strand whole');
  assert(!heads.length,'the top four changing is not a birth or a death');
  // Дуга с долей 11/16 должна двигаться вместе с перенесёнными нитями.
  assert(Math.max(...arcs)<.70*2*Math.PI&&Math.max(...arcs)>.4*2*Math.PI&&arcs[3]>oldArc,
    'the dial shifts continuously with the former fourth and fifth groups');
  step(120);
  assert(Math.abs(arcs[3]-(11/16*2*Math.PI-.03))<.01,'dial reaches the new proportion');
  assert.equal(painter.point(196,0,false),0,'dial hit testing follows the displayed target');
  grouped[4].target='other';
  painter.update(ui.trafficBands({rows:grouped,total:16},bands),true);step(42);
  assert.equal(lines.filter(l=>l.vertices<144).length,2,'replacement in the remainder starts one line and burns one');
  painter.update(moving(11,4570),false);step();
  painter.update(moving(12,4570),true);step(15);
  assert.equal(tails.length,1,'only a growing strand has a tapered start');
  const startLight=heads[0],startDot=dots[2];
  for(const rate of [4570,170,170,920]) {
    painter.update(moving(12,rate),true);
    step(30);
    assert(heads.length===1&&dots.length>2,'the light travels alongside the particles');
    assert(Math.abs(distance(startLight,heads[0])-distance(startDot,dots[2]))<.001,
      'new line advances at the particle speed across samples');
  }
  const {vertices:span,stops}=tails[0];
  assert(span>=8&&stops.length>=4&&stops[0].alpha===0&&stops.at(-1).alpha>=102,
    'the soft tail follows the bend from zero to the brightness of the strand');
  assert(stops.every(({t,alpha},j)=>!j||(t>stops[j-1].t&&alpha>stops[j-1].alpha)),
    'the light increases smoothly towards the strand');
  step(1100);
  assert.equal(tails.length,0,'no seam on completed strands');
  assert(!painter.busy());
  painter.update(moving(11,920),true);painter.paint(0,-1);
  assert.equal(tails.length,0,'the closed line has no cut before the first step');
  step(15);
  assert.deepEqual(tails.map(t=>t.direction),['start','end'],'both ends of the opening ring must be soft');
  assert(tails.every(t=>t.vertices<=8),'the fades start short as the ring opens');
  const ends=heads.slice(),dot=dots[2];
  step(120);
  assert.equal(heads.length,1,'one fuse travels the whole length');
  assert(tails.some(t=>t.vertices>10),'the free end follows the curve away from the spark');
  assert(tails.every(t=>t.stops[0].alpha===0&&t.stops.at(-1).alpha>=102));
  const burned=distance(ends[0],heads[0]);
  assert(Math.abs(burned-distance(dot,dots[2]))<.001,'burn front advances at the particle speed');
  const hot=lines.find(l=>l.vertices<144).alpha;
  for(let i=0;i<1800&&lines.some(l=>l.vertices<144);i++){
    assert.equal(lines.find(l=>l.vertices<144).alpha,hot,'burning only shortens the line, even at its tip');
    assert.deepEqual(tails.map(t=>t.direction),['start','end'],'both ends taper until the last step');
    step();
  }
  assert(!painter.busy(),'the fuse reaches the very end');
  painter.update([],true);step(130);
  assert(painter.busy()&&strokes.length>0,'still burning after two seconds without live traffic');
  assert.equal(heads.length,1,'one spark for the whole bundle on stop');
  assert.equal(tails.length,2*lines.length,'two tapered ends per burning strand');
  assert(tails.every((t,i)=>t.direction===(i%2?'end':'start')),'no sharp cuts in a stopped bundle');
  step(1200);assert(!painter.busy()&&!strokes.length,'the last known speed completes the stop');
  // Возвращение до конца выгорания не оживляет старую нить.
  painter.update(moving(1,920),true);step(190);
  painter.update([],true);step(64);
  const rim=heads[0],before=Math.max(...strokes);
  painter.update(moving(1,920),true);step();
  assert(heads.some(h=>Math.abs(rim-h)<.005),'old fuse keeps travelling');
  assert(Math.abs(before-Math.max(...strokes))<=1,'burnout is not reset');
  step(12);
  assert(lines.some(l=>l.vertices<6)&&lines.some(l=>l.vertices>10),'new line begins at zero beside the burning one');
  painter.update(band(1),false);
  const first=step();
  assert(first>0&&!painter.busy());
  painter.update(band(8),true);
  step(120);
  assert(strokes.some(n=>n>3&&n<140)&&points>0,"the new strand is traced by a light");
  assert.equal(step(),first,"old strands remain intact");
  assert.equal(tails.length,13,"seven soft tails, six soft tips and one guiding light");
  const finish=()=>{for(let i=0;i<1800&&painter.busy();i++)step();return step();};
  const grown=finish();
  assert(grown>first&&!painter.busy());
  painter.update(band(8),true);assert(!painter.busy(),"unchanged sample");
  painter.update(band(1),true);step(120);
  assert.equal(step(),first);
  assert(points>=1&&strokes.some(n=>n>2&&n<140),"a moving burn front");
  assert.equal(finish(),first);
  painter.update(band(8),true);step(180);
  const openEnds=tails;
  painter.update(band(3),true);painter.paint(0,-1);
  assert.deepEqual(tails,openEnds,"reversing an unfinished bundle must not expose a hard edge");
  step(36);
  assert.equal(tails.length,openEnds.length,"the ends stay soft while the lights turn back");
  painter.update(band(1),false);step();
  painter.update(band(2),true);step(180);
  const justDrawn=tails;
  painter.update([],true);painter.paint(0,-1);
  assert.deepEqual(tails,justDrawn,'changing direction does not move the open end');
  step(2);
  assert.deepEqual(tails.map(t=>t.direction),['start','end','start','end'],
    'the growing strand loses its hard edge immediately, even before its turn to burn');
  painter.update(band(1),false);step();
  painter.update(band(1,"new"),true);
  assert(painter.busy(),"a reused colour has a new identity");
  step(12);painter.update([],true);step(19);
  assert(painter.busy()&&strokes.length>0);
  assert.equal(painter.point(196,0,false),-1);
  finish();
  assert.equal(strokes.length,0);assert(!painter.busy());
  painter.update([{...band(3)[0],rate:200}],false);
  step();assert(points>0,"completed strands keep carrying traffic");
  painter.update(band(999999),true);step(9);
  painter.settle();assert(!painter.busy());
  assert(step()<100,"a large number of flows has a bounded representation");
  painter.update([],false);step();
  assert(!painter.busy()&&!strokes.length,"no transition when motion is disabled");
}

console.log('panel model: all checks passed');
