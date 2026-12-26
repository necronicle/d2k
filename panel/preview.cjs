/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

"use strict";
// Демонстрационный API на 127.0.0.1. Никаких команд роутеру и внешних запросов.
// node panel/preview.cjs, D2K_PREVIEW_PORT меняет порт только локального стенда.
// D2K_PREVIEW_STATUS=file.json берёт снимок из файла. D2K_PREVIEW_NO_SEARCHES=1
// убирает демонстрационные поиски. По умолчанию они заменяют поиски снимка.
// D2K_PREVIEW_LIVE=1 воспроизводит переменные синтетические данные.
// К снимку из файла режим не применяется. Файл не отдаётся как статика.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const assets = path.resolve(__dirname, '../internal/web/assets');

function createDemo(capture, idle, live = false) {
  const start = Date.now();
  const iso = seconds => new Date(start - seconds * 1000).toISOString();
  const now = () => Math.floor(Date.now() / 1000);
  const actions = [];
  const searches = [
    {target:'cdn.orbit.example',family:4,transport:6,ip:'192.0.2.28',port:443,phase:'распознаём поведение',
      question:'получен ли ответ на приветствие',since:iso(18),attempts:0,probes:5},
    {target:'video.atlas.example',family:6,transport:17,ip:'2001:db8::45',port:443,phase:'проверяем выведенный план',
      source:'выведен из замера',candidate:'план поставлен',since:iso(54),attempts:2,probes:8},
    {target:'img.north.example',family:4,transport:6,ip:'192.0.2.72',port:443,
      phase:'ожидает безопасного слота замера',since:iso(4),attempts:0,probes:0}
  ];
  const groups = [], boxes = [];
  function box(i, suffix, shape, family, human, other, except) {
    const transport = shape === 3 || shape === 5 ? 17 : 6;
    const plan = 'demo-p0' + i, proto = transport === 6 ? 'tcp' : 'udp';
    const evidence = [i === 3 ? 'media' : 's1','s2','s3'].map(n => n + '.' + suffix);
    if (i <= 3) groups.push({
      suffix, active:true, shape, family, transport, evidence_count:evidence.length, evidence,
      plan_id:plan, exceptions:except ? [{name:except, reason:'Общий план не подошёл'}] : []
    });
    const hosts = i <= 3 ? [...evidence, ...other] : other;
    boxes.push({
      id:'demo-b0' + i, created:iso(86400 * i), updated:iso(230 * i),
      signals:[{human, seen:i + 1}],
      plans:[{id:plan, proto, successes:12 * i, enabled:true, human:'План по результатам замера',
        text:'d2k-plan 1 1\nid ' + plan + '\nproto ' + proto + '\n# Демонстрационные данные'}],
      bindings:hosts.map((target,n) => ({
        target, family, shape, transport, kind:target.includes('example') ? 'name' : 'addr',
        level:3,level_name:'обмен прошёл',successes:2 + n,confirmed:iso(230 * i + n * 61),enabled:true,recheck:i === 2 && n === 3
      }))
    });
  }
  box(1,'atlas.example',1,4,'Нет ответа на приветствие',['static.delta.example','api.orbit.example','direct.atlas.example'],'direct.atlas.example');
  box(2,'orbit.example',3,6,'Ответ обрывается после первых пакетов',['play.north.example','2001:db8::7']);
  box(3,'river.example',2,4,'Соединение сброшено после приветствия',['news.south.example','cdn.south.example']);
  box(4,'',6,6,'Приём останавливается после рукопожатия',['cdn.river.example','s1.atlas.example','files.atlas.example']);
  box(5,'',5,4,'Запрос остался без ответа',['192.0.2.14','192.0.2.17']);
  const flows = [
    ['media.river.example',6,4,9,1,0,1,0,4570,144510000],
    ['edge.atlas.example',17,6,4,0,1,0,0,1930,12075012],
    ['files.orbit.example',6,6,2,0,0,1,0,874,9219856],
    ['192.0.2.14',17,4,1,0,0,0,0,47,485406],
    ['stream.north.example',17,4,0,0,1,0,0,0,16528],
    ['assets.delta.example',6,4,0,0,0,0,1,0,0]
  ].map(([target,transport,family,moving,active,stalled,idle,no_data,in_kBps,bytes_in]) => ({
    target,transport,family,port:target==='192.0.2.14'?3478:443,flows:moving+active+stalled+idle+no_data,
    moving,active,stalled,idle,no_data,in_kBps,bytes_in,passive:0
  }));
  const update = {
    current:'demo-1',check_ok:true,checked_utc:now()-14400,check_seq:1,auto:true,auto_time:'',
    latest:{release_id:'demo-2',version:'demo-2',notes:'Пример нового выпуска для локальной проверки панели.\nУстановка изменит только состояние этого стенда.'}
  };
  const policies = {
    selected_id:'',exclude:false,controls_enabled:true,applied:true,apply_state:'done',
    policies:[{id:'Policy1',name:'Домашняя сеть'},{id:'Policy2',name:'Гости'}]
  };
  const snapshot = capture ? {...capture.snapshot} : {
    mode:'apply',engine_running:true,controller_running:true,live_fresh:true,catalog_available:true,controls_enabled:true,control_state:'idle',
    telegram_enabled:true,telegram_configured:true,telegram_status:'connected',version:'demo-1',
    queue_num:100,config_path:'/opt/etc/d2k/config',config_exists:true,state_dir:'/opt/var/lib/d2k',state_dir_note:'локальный стенд',
    keendns:true,keendns_only:true,
    absent:[{title:'Полнота наблюдения',detail:'Число пакетов, не попавших в очередь, неизвестно.'}]
  };
  snapshot.preview = true;
  const knowledge = capture ? {...capture.knowledge} : {
    linked:true,targets:boxes.reduce((n,b)=>n+b.bindings.length,0),confirms:128,probes_used:346,client_unfit:0,
    catalog_at:'/opt/var/lib/d2k/catalog',groups,boxes,
    measurements:{active:idle?0:2,queued:idle?0:1,limit:6,cores:4,free_pct:73,
      mem_avail_mb:314,mem_total_mb:512,conntrack_pct:13,limited_by:null},
    flow_health:flows,
    unknown:[{target:'status.north.example',family:6,transport:6,port:443,why:'Нет данных для сравнения',last:iso(48),count:1}],
    plan_results:[{target:'s1.atlas.example',transport:6,family:4,port:443,plan_id:'demo-p01',level:'Есть ответ',answered:3,suspected:0,last:iso(65)}]
  };
  knowledge.searches = idle ? [] : searches;

  // Время меняет данные только при чтении демонстрационного API.
  // Таймеров, дополнительных запросов и генерации событий в панели нет.
  const baseRate = flows.map(x=>x.in_kBps);
  // В живом демо группы сохраняются на несколько снимков, чтобы
  // успеть увидеть полный оборот добавленных нитей.
  // Снимки из файла и обычная статичная демонстрация не меняются.
  const changes = [[0,3,3,5,5,1,1,0,-3,-3,0,0], [0,0,2,2,2,2,0,0,0,2,2,0],
    [0,0,0,0,2,2,2,0,0,0,0,0]];
  const baseCounts = flows.map(x=>({total:x.flows,moving:x.moving}));
  const steps = ['распознаём поведение','спрашиваем коробку о свойствах','выводим планы',
    'проверяем выведенный план','подтверждено, смотрим живой трафик'];
  let previous = 0;
  function sample() {
    const t = Math.floor((Date.now()-start)/1000);
    const dt = Math.max(0,t - previous);
    previous = t;
    if (!snapshot.engine_running || !snapshot.live_fresh || !knowledge.linked) return;
    knowledge.flow_health.forEach((flow,i)=>{
      if (!baseRate[i]) return;
      if (changes[i]) {
        const delta = changes[i][Math.floor(t / 4) % changes[i].length];
        flow.flows = baseCounts[i].total + delta;
        flow.moving = baseCounts[i].moving + delta;
      }
      const scale = 1 + .18 * Math.sin(t * (.64+i*.17)) + .11 * Math.sin(t * (.21+i*.09));
      flow.in_kBps = Math.round(baseRate[i] * scale);
      flow.bytes_in += 1000 * flow.in_kBps * dt;
    });
    const job = knowledge.searches[0], slots = knowledge.measurements;
    slots.free_pct = Math.round(73 + 9 * Math.sin(t * .7) + 4 * Math.sin(t * .3));
    slots.mem_avail_mb = Math.round(314 + 7 * Math.sin(t * .17));
    if (knowledge.searches.length === 3) {
      const cycle = Math.floor(t / 24);
      const stage = Math.min(4, Math.floor((t % 24) / 4));
      job.phase = steps[stage];
      job.probes = 5 + 2 * Math.min(stage,3);
      job.attempts = stage >= 3 ? 1 : 0;
      job.since = iso(cycle ? -cycle * 24 : 18);
      slots.active = stage === 4 ? 1 : 2;
      knowledge.probes_used = 346 + cycle * 6 + job.probes - 5;
      knowledge.confirms = 128 + cycle + Number(stage === 4);
    }
  }

  function handle(url, method, headers) {
    const u = new URL(url, 'http://localhost');
    if (u.pathname === '/api/status') {
      snapshot.taken = new Date().toISOString();
      if (!capture) {
        if (live) sample();
        snapshot.uptime_seconds = 13026 + Math.floor((Date.now()-start)/1000);
        const connected = snapshot.engine_running && snapshot.controller_running && snapshot.live_fresh && knowledge.linked;
        const state = snapshot.engine_running && snapshot.controller_running && !snapshot.live_fresh ? null : !!connected;
        const missing = state === null ? 'Нет свежего снимка контроллера.' : 'Нет связи с датапатом.';
        snapshot.stages = [
          {key:'config', title:'Конфигурация',built:true,detail:'Настройки прочитаны.'},
          {key:'capture',title:'Чтение пакетов',built:state,detail:connected?'Контроллер получает события датапата.':missing},
          {key:'flow',title:'Состояние потоков',built:state,detail:connected?'Датапат ведёт учёт соединений.':missing},
          {key:'plan',title:'Исполнение планов',built:state,detail:connected?'Движок выполняет планы на живых соединениях.':missing},
          {key:'boxes',title:'Каталог коробок',built:snapshot.catalog_available,detail:snapshot.catalog_available?'Каталог открыт.':'Каталог недоступен.'},
          {key:'panel',title:'Панель',built:true,detail:'Показывает этот снимок.'}
        ];
      }
      return {snapshot,knowledge};
    }
    if (u.pathname === '/api/update') return update;
    if (u.pathname === '/api/policies') {
      if (method === 'POST') {
        const value = headers['x-d2k-policy'] || '';
        policies.exclude = value.startsWith('!');
        policies.selected_id = value.replace(/^!/, '');
      }
      return policies;
    }
    if (u.pathname === '/api/access' && method === 'POST') {
      snapshot.keendns_only = u.search === '?restrict';
      return {ok:true};
    }
    if (u.pathname === '/api/diagnostics' && method === 'POST') {
      return 'D2K — демонстрация. Данных с роутера нет.\n' + snapshot.taken + '\n';
    }
    if (u.pathname.startsWith('/api/control/') && method === 'POST') {
      const action = u.pathname.slice('/api/control/'.length);
      actions.push(action);
      if (action === 'stop') snapshot.engine_running = false;
      if (action === 'start' || action === 'restart') snapshot.engine_running = true;
      if (action === 'clear-found') Object.assign(knowledge,{groups:[],boxes:[],targets:0,newchain_bindings:[]});
      if (action === 'telegram-disable') Object.assign(snapshot,{telegram_enabled:false,telegram_status:'stopped'});
      if (action === 'telegram-enable') Object.assign(snapshot,{telegram_enabled:true,telegram_status:'connected'});
      if (action === 'update-check') { update.checked_utc = now(); update.check_seq++; }
      if (action === 'update-auto-on' || action === 'update-auto-off') update.auto = action.endsWith('-on');
      if (action.startsWith('update-time-')) update.auto_time = action.endsWith('-default') ? '' : action.slice(12);
      if (action === 'update-install') {
        update.current = snapshot.version = update.latest.release_id;
        update.last_release = update.current;
        update.last_utc = now(); update.last_ok = true;
        update.last_message = 'Выпуск установлен на демонстрационном стенде.';
      }
      return {ok:true,message:'Команда выполнена на демонстрационном стенде.'};
    }
    if (u.pathname === '/__test/actions') return actions;
    if (u.pathname === '/__test/phase' && method === 'POST') {
      const target = knowledge.searches.find(x=>x.target === u.searchParams.get('target'));
      if (target) {
        target.phase = u.searchParams.get('phase');
        return {ok:true};
      }
    }
    return null;
  }
  return {handle, snapshot, knowledge};
}

module.exports = createDemo;

if (require.main === module) {
  const source = process.env.D2K_PREVIEW_STATUS;
  const demo = createDemo(source && JSON.parse(fs.readFileSync(source,'utf8')), !!process.env.D2K_PREVIEW_NO_SEARCHES, process.env.D2K_PREVIEW_LIVE === '1');
  const server = http.createServer((req,res) => {
    const url = new URL(req.url,'http://localhost');
    if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/__test/')) {
      const result = demo.handle(req.url, req.method, req.headers);
      if (result === null) { res.writeHead(404); return res.end(); }
      const plain = typeof result === 'string';
      res.setHeader('Content-Type', (plain ? 'text/plain' : 'application/json') + '; charset=utf-8');
      return res.end(plain ? result : JSON.stringify(result));
    }
    let relative = url.pathname === '/' ? 'index.html' : url.pathname.replace(/^\/assets\//,'');
    if (/^(onest\.woff2|jbmono\.woff2)$/.test(relative)) relative = 'fonts/' + relative;
    const file = path.resolve(assets,relative);
    if (!file.startsWith(assets + path.sep)) { res.writeHead(403); return res.end(); }
    fs.readFile(file,(error,data) => {
      if (error) { res.writeHead(404); return res.end(); }
      const types = {'.html':'text/html; charset=utf-8','.css':'text/css','.js':'text/javascript','.woff2':'font/woff2','.svg':'image/svg+xml'};
      res.setHeader('Content-Type',types[path.extname(file)] || 'application/octet-stream');
      res.setHeader('Content-Security-Policy',"default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; script-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
      res.end(data);
    });
  });
  server.listen(Number(process.env.D2K_PREVIEW_PORT) || 55941,'127.0.0.1', () =>
    console.log('Демонстрация на локальном стенде http://127.0.0.1:' + server.address().port + '/'));
}
