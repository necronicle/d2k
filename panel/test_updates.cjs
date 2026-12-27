/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

"use strict";
// Раздел «Обновления»: состояние из d2k-update.sh (state/update.json) и
// команды службы /api/control/update-*; без роутера.
const assert = require('node:assert/strict');
const { App } = require('../internal/web/assets/panel.js');
const ids = ['updates-body','nav-updates','update-current-label','update-current','update-state','update-reason','update-checked','update-release','update-version','update-notes','update-notes-text','update-progress','update-progress-text','update-check','update-install','update-warning','update-auto','update-schedule','update-time','update-time-save','update-time-default','update-result','update-action','auto-error','update-lamp','schedule-track','dial-time','dial-mode','dial-preview','dial-draft','update-time-revert','time-confirm'];
function fixture(reply) {
  const nodes = Object.fromEntries(ids.map(id => [id, {textContent:'',hidden:false,disabled:false,checked:false,style:{setProperty(k,v){this[k]=v;}},attrs:{},listeners:{},parentElement:{setAttribute(){}},setAttribute(k,v){this.attrs[k]=v;},getAttribute(k){return this.attrs[k];},addEventListener(k,v){this.listeners[k]=v;}}]));
  const requests = [];
  const document = {hidden:false,getElementById:id=>nodes[id]};
  const window = {setTimeout,clearTimeout,fetch:async (url,opts={})=>{requests.push({url,method:opts.method});return reply(url,opts);}};
  const app = new App(document, window);
  app.initUpdates();
  return {app,nodes,requests,window};
}
const now = Math.floor(Date.now() / 1000);
function state(over={}) {
  return {busy:'',current:'r1',arch:'arm64',auto:true,checked_utc:now-60,check_ok:true,check_error:'',
    latest:{release_id:'r2',version:'06.10.2026',notes:'<img src=x onerror=alert(1)>',assets:{arm64:{sha256:'a'.repeat(64)}}},
    last_utc:0,last_ok:false,last_release:'',last_message:'',bad_release:'',...over};
}
const json = (data, status=200) => ({ok:status<300,status,json:async()=>data});

(async () => {
  {
    let saved = "08:09";
    const {app,nodes,requests} = fixture((url) => {
      if (url.includes('update-time-')) saved = url.endsWith('default') ? '' : '00:00';
      return json(state({auto_time:saved}));
    });
    const input = nodes['update-time'];
    const dial = nodes['schedule-dial'] = {...input,attrs:{},listeners:{},focus(){}};
    app.setupTimeDial(dial,input);
    const key = (key,shiftKey=false)=>dial.listeners.keydown({key,shiftKey,preventDefault(){}});
    await app.pollUpdates();
    assert.equal(input.value,'08:09');
    assert.equal(dial.getAttribute('aria-valuenow'),489);
    key('End');
    assert.equal(input.value,'23:59');
    key('Home');
    key('ArrowUp',true);
    assert.equal(input.value,'00:15');
    key('Escape');
    assert.equal(input.value,'08:09');
    key('ArrowLeft');
    assert.equal(input.value,'08:08');
    nodes['update-time-revert'].listeners.click();
    assert.equal(input.value,'08:09');
    assert.equal(nodes['updates-body'].getAttribute('data-release'),'new');
    input.value='00:00';input.listeners.input();
    await app.pollUpdates();
    assert.equal(input.value,'00:00');
    const track=nodes['schedule-track'];
    assert.equal(track.getAttribute('data-exact'),'true');
    assert.equal(nodes['dial-time'].textContent,'08:09');
    assert.equal(nodes['dial-preview'].textContent,'00:00');
    assert.equal(track.getAttribute('data-draft'),'true');
    assert.equal(dial.getAttribute('aria-valuenow'),0);
    assert.equal(requests.filter(r=>r.method==='POST').length,0,'editing and canceling are local');
    assert.equal(track.style['--bearing'],(8*60+9)/8+'deg','the draft must not move the saved marker');
    await nodes['update-time-save'].listeners.click();
    assert(requests.some(r=>r.method==='POST' && r.url==='/api/control/update-time-00:00'));
    assert.match(nodes['update-schedule'].textContent,/00:00/);
    assert.equal(track.style['--bearing'],'0deg');
    assert.equal(nodes['dial-time'].textContent,'00:00');
    assert.equal(track.getAttribute('data-draft'),'false');
    assert.equal(requests.filter(r=>r.method==='POST').length,1);
    assert.equal(nodes['time-confirm'].textContent,'Сохранено');
    assert.equal(nodes['update-action'].hidden,true,'time confirmation must not add a paragraph above the dial');
    await nodes['update-time-default'].listeners.click();
    assert.match(nodes['update-schedule'].textContent,/03:00 до 05:00/);
    assert.equal(track.getAttribute('data-exact'),'false');
    assert.equal(track.style['--bearing'],'22.5deg');
    assert.equal(nodes['dial-time'].textContent,'03:00–05:00');
    assert.equal(input.value,'','the default window is not a fixed 03:00 appointment');
    assert.equal(nodes['update-time-save'].disabled,true);
    assert.equal(nodes['time-confirm'].textContent,'Сохранено');
    key('PageUp');
    assert.equal(nodes['time-confirm'].textContent,'');
  }
  // Потеря захвата без pointercancel не означает отмену. Следующий
  // участок жеста может пройти вне шкалы. Координаты берём от её начала.
  {
    const {app,nodes,requests} = fixture(()=>json(state({auto_time:'04:00'})));
    const events = new Map();
    const handlers = {
      addEventListener(name,fn){ events.set(name,fn); },
      removeEventListener(name,fn){ assert.equal(events.get(name),fn);events.delete(name); }
    };
    Object.assign(app.win,handlers);
    const input = nodes['update-time'];
    let top=0, captured=false;
    const dial=nodes['schedule-dial']={...input,attrs:{},listeners:{},ownerDocument:handlers,
      focus(){},setPointerCapture(){captured=true;},hasPointerCapture(){return captured;},
      releasePointerCapture(){captured=false;},removeAttribute(name){delete this.attrs[name];},
      getBoundingClientRect(){return {left:0,top,width:440,height:230};}};
    app.setupTimeDial(dial,input);
    await app.pollUpdates();
    const contact={pointerId:17,pointerType:'mouse',button:0,buttons:1,isPrimary:true,
      preventDefault(){},target:{closest:()=>true},clientX:73,clientY:121};
    dial.listeners.pointerdown(contact);
    events.get('pointermove')({...contact,clientX:220,clientY:36});
    assert.equal(input.value,'12:00');
    captured=false;
    dial.listeners.lostpointercapture?.(contact);
    await app.pollUpdates();
    assert.equal(input.value,'12:00');
    top=51;
    events.get('pointermove')({...contact,pointerId:23});
    assert.equal(input.value,'12:00','ignore a second pointer');
    events.get('pointerup')({...contact,clientX:340,clientY:86,buttons:0});
    assert.equal(input.value,'18:00');
    assert.equal(nodes['dial-time'].textContent,'04:00');
    assert.equal(events.size,0,'end gesture tracking on release');
    top=0;
    dial.listeners.pointerdown(contact);
    events.get('pointercancel')(contact);
    assert.equal(input.value,'18:00','native cancellation restores the draft before this gesture');
    assert.equal(events.size,0);
    assert(!requests.some(r=>r.method==='POST'));
  }
  // Время проверки и повторное чтение не должны изображать установку.
  {
    const {app,nodes} = fixture(() => json(state()));
    for (const action of ['check','time-16:30','auto-on','auto-off','install']) {
      app.updatePending = {action,at:Date.now()};
      app.renderUpdates(state());
      assert.equal(nodes['updates-body'].getAttribute('data-release'),action==='install'?'busy':'new',action);
    }
  }
  // В простое — один запрос в минуту; действия и восстановление остаются быстрыми.
  {
    const realNow = Date.now;
    let clock = 100000, busy = '', down = false;
    Date.now = () => clock;
    try {
      const {app,requests} = fixture(() => {
        if (down) throw Error('panel unavailable');
        return json(state({busy}));
      });
      await app.pollUpdates();
      for (let i = 0; i < 29; i++) { clock += 2000; await app.pollUpdates(true); }
      assert.equal(requests.length, 1, 'idle ticks must not fetch unchanged update state');
      clock += 2000; await app.pollUpdates(true);
      assert.equal(requests.length, 2, 'idle state refreshes after sixty seconds');
      await app.pollUpdates();
      assert.equal(requests.length, 3, 'explicit refresh bypasses the idle interval');
      busy = 'checking'; await app.pollUpdates();
      clock += 2000; await app.pollUpdates(true);
      assert.equal(requests.length, 5, 'background check retains fast polling');
      busy = 'installing'; await app.pollUpdates();
      clock += 2000; await app.pollUpdates(true);
      assert.equal(requests.length, 7, 'installation retains fast polling');
      busy = ''; await app.pollUpdates();
      app.updatePending = {action:'check',at:clock};
      clock += 2000; await app.pollUpdates(true);
      assert.equal(requests.length, 9, 'pending command retains fast polling before busy is visible');
      app.updatePending = null;
      down = true; await app.pollUpdates();
      down = false; clock += 2000; await app.pollUpdates(true);
      assert.equal(requests.length, 11, 'failed fetch recovers on the next fast tick');
      clock += 2000; await app.pollUpdates(true);
      assert.equal(requests.length, 11, 'successful recovery returns to idle polling');
      app.doc.hidden = true; clock += 60000; await app.pollUpdates(true);
      assert.equal(requests.length, 11, 'hidden tab does not poll');
      app.doc.hidden = false; await app.pollUpdates();
      assert.equal(requests.length, 12, 'visible tab can refresh immediately');
      app.updateInflight = true; await app.pollUpdates();
      assert.equal(requests.length, 12, 'inflight request cannot be duplicated');
    } finally { Date.now = realNow; }
  }
  // Отсутствующая утилита и ещё не проверявшееся состояние тоже не требуют частого опроса.
  for (const reply of [{absent:true}, {never:true}]) {
    const {app,requests} = fixture(() => json(reply));
    await app.pollUpdates();
    await app.pollUpdates(true);
    assert.equal(requests.length, 1, 'absent/never state remains idle');
    await app.pollUpdates();
    assert.equal(requests.length, 2, 'explicit refresh also works without update history');
  }
  // Новый выпуск: кнопка, заметки как текст, тумблер по состоянию.
  {
    const {app,nodes} = fixture(() => json(state()));
    await app.pollUpdates();
    assert.equal(nodes['update-state'].textContent, 'Доступна версия 06.10.2026');
    assert.equal(nodes['update-install'].hidden, false);
    assert.equal(nodes['update-install'].disabled, false);
    assert.equal(nodes['update-notes-text'].textContent, '<img src=x onerror=alert(1)>');
    assert.equal(nodes['update-current'].textContent, 'r1', 'подпись «Версия» уже в разметке');
    assert.equal(nodes['update-auto'].checked, true);
    assert.equal(nodes['nav-updates'].textContent, 'новая');
  }
  // Установлена последняя: зелёная лампа, кнопки установки нет.
  {
    const {app,nodes} = fixture(() => json(state({current:'r2'})));
    await app.pollUpdates();
    assert.equal(nodes['update-state'].textContent, 'Установлена последняя версия');
    assert.equal(nodes['update-install'].hidden, true);
    assert.equal(nodes['update-lamp'].attrs['data-tone'], 'ok');
  }
  // Ошибки проверки и установки объясняются словами утилиты.
  {
    const {app,nodes} = fixture(() => json(state({check_ok:false,check_error:'подпись выпуска не сошлась'})));
    await app.pollUpdates();
    assert.equal(nodes['update-state'].textContent, 'Не удалось проверить обновления');
    assert.equal(nodes['update-reason'].textContent, 'подпись выпуска не сошлась');
  }
  {
    const {app,nodes} = fixture(() => json(state({last_utc:now,last_ok:false,last_release:'r2',bad_release:'r2',
      last_message:'выпуск r2 не прошёл проверку; возвращена прежняя версия'})));
    await app.pollUpdates();
    assert.equal(nodes['update-state'].textContent, 'Не удалось установить обновление');
    assert.match(nodes['update-reason'].textContent, /возвращена прежняя версия/);
    assert.equal(nodes['update-install'].textContent, 'Повторить установку вручную');
    assert.match(nodes['update-result'].textContent, /^Последний результат: выпуск r2/);
  }
  // Старое состояние службы ещё не подтверждает сохранение переключателя.
  {
    let saved = true;
    const {app,nodes,requests} = fixture(() => json(state({auto:saved, auto_time:"23:59"})));
    const transitions = [];
    app.showAutoMotion = on => transitions.push(on);
    await app.pollUpdates();
    const title = nodes['update-state'].textContent;
    nodes['update-auto'].checked = false;
    await nodes['update-auto'].listeners.change();
    assert.equal(nodes['update-auto'].disabled,true);
    assert.equal(nodes['update-auto'].checked,false);
    assert.equal(nodes['schedule-track'].hidden,false,'the dial stays in place while the service answers');
    assert.equal(nodes['update-auto'].getAttribute('aria-busy'),'true');
    assert.equal(nodes['schedule-track'].getAttribute('data-auto'),'on','no change until confirmed');
    assert.match(nodes['update-schedule'].textContent,/Ждём подтверждения/);
    assert.equal(nodes['update-state'].textContent,title,'no wrapping title above the dial on mobile');
    assert.equal(nodes['update-install'].disabled,true);
    await app.pollUpdates();
    assert.deepEqual(transitions,[],'a stale reply cannot start the animation');
    saved = false;
    await app.pollUpdates();
    assert.equal(nodes['update-auto'].disabled,false);
    assert.match(nodes['update-schedule'].textContent,/Только проверка/);
    assert.equal(nodes['dial-mode'].textContent,'Только проверка');
    assert.equal(nodes['schedule-track'].getAttribute('data-auto'),'off');
    assert.equal(nodes['update-auto'].getAttribute('aria-busy'),'false');
    assert.equal(nodes['update-action'].hidden,true,'a second confirmation above the dial shifts it on mobile');
    assert.equal(requests.filter(r=>r.method==='POST').length,1);
    await app.pollUpdates();
    assert.deepEqual(transitions,[false],'a repeated status must not play the transition twice');
    nodes['update-auto'].checked = true;
    await nodes['update-auto'].listeners.change();
    saved = true;
    await app.pollUpdates();
    assert.deepEqual(transitions,[false,true]);
    assert.equal(nodes['dial-time'].textContent,'23:59');
    assert.equal(nodes['schedule-track'].getAttribute('data-auto'),'on');
    nodes['update-auto'].checked = false;
    await nodes['update-auto'].listeners.change();
    app.updatePending.at -= 16000;
    await app.pollUpdates();
    assert.deepEqual(transitions,[false,true],'a timeout must not play the transition');
    assert.equal(nodes['update-auto'].checked,true);
    assert.match(nodes['auto-error'].textContent,/не подтвердила/);
    assert.equal(nodes['update-action'].hidden,true);
  }
  // При первой потере связи режим и время ещё неизвестны.
  {
    const {app,nodes} = fixture(() => { throw Error('offline'); });
    await app.pollUpdates();
    assert.match(nodes['update-state'].textContent,/Нет связи/);
    assert.doesNotMatch(nodes['update-schedule'].textContent,/03:00|установка|Только проверка/);
    assert.equal(nodes['schedule-track'].hidden,true,'no scheduled check may be inferred without a response');
    assert.equal(nodes['update-auto'].disabled,true);
    assert.equal(nodes['update-time'].disabled,true);
  }
  {
    const {app,nodes} = fixture(() => json(state({latest:null})));
    await app.pollUpdates();
    assert.doesNotMatch(nodes['update-state'].textContent,/последняя версия/);
    assert.notEqual(nodes['update-lamp'].attrs['data-tone'],'ok');
  }
  // Нет утилиты — «не подключено», действия выключены; не проверялось — сказано.
  {
    const {app,nodes} = fixture(() => json({absent:true}));
    await app.pollUpdates();
    assert.equal(nodes['update-state'].textContent, 'Автообновление не подключено');
    assert.equal(nodes['update-check'].disabled, true);
    assert.equal(nodes['update-auto'].disabled, true);
    assert.equal(nodes['update-auto'].checked, false, 'missing utility must not look enabled');
    assert.equal(nodes['updates-body'].attrs['data-mode'], 'absent');
  }
  {
    let available = true;
    const {app,nodes} = fixture(() => {
      if (!available) throw Error('offline');
      return json(state());
    });
    await app.pollUpdates();
    available = false;
    await app.pollUpdates();
    assert.match(nodes['update-state'].textContent,/Нет связи/);
    assert.equal(nodes['update-install'].disabled, true, 'a stale release must not be offered for installation');
    assert.equal(nodes['update-auto'].disabled, true);
    available = true;
    await app.pollUpdates();
    assert.equal(nodes['update-install'].disabled, false);
    assert.equal(nodes['update-auto'].disabled, false);
  }
  {
    const {app,nodes} = fixture(() => json({never:true}));
    await app.pollUpdates();
    assert.equal(nodes['update-state'].textContent, 'Обновления ещё не проверялись');
    assert.equal(nodes['update-auto'].disabled, false, 'тумблер доступен до первой проверки');
  }
  // Проверка: POST команды службы, «проверяем…» до свежего checked_utc.
  {
    let checked = now - 3600, busy = '';
    const {app,nodes,requests} = fixture((url,opts) => opts.method === 'POST' ? json({ok:true},202) :
      json(state({checked_utc:checked,busy})));
    await app.pollUpdates();
    busy = 'checking';
    await nodes['update-check'].listeners.click();
    assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.url), ['/api/control/update-check']);
    assert.equal(nodes['update-state'].textContent, 'Проверяем обновления…');
    assert.equal(nodes['update-check'].disabled, true);
    busy = ''; await app.pollUpdates();
    assert.equal(nodes['update-state'].textContent, 'Проверяем обновления…', 'старый результат не завершает проверку');
    checked = now + 1; await app.pollUpdates();
    assert.equal(nodes['update-state'].textContent, 'Доступна версия 06.10.2026');
  }
  // Часы роутера могут отставать, спешить или дать ту же секунду.
  for (const offset of [-120, 120, 0]) {
    let checked = now + offset, seq = 3;
    const {app,nodes} = fixture((url,opts) => opts.method === 'POST' ? json({ok:true},202) :
      json(state({checked_utc:checked,check_seq:seq})));
    await app.pollUpdates();
    await nodes['update-check'].listeners.click();
    assert.equal(nodes['update-install'].disabled, true, 'старый ответ не завершает проверку');
    if (offset) checked++;
    else seq++;
    await app.pollUpdates();
    assert.equal(nodes['update-install'].disabled, false, 'после проверки установка доступна');
  }
  // Установка: потерянный ответ (панель перезапускается) — не ошибка, ждём итога.
  {
    let last = 0, current = 'r1', down = false;
    const {app,nodes,requests} = fixture((url,opts) => {
      if (opts.method === 'POST') throw Error('panel restarting');
      if (down) throw Error('panel restarting');
      return json(state({current,last_utc:last,last_ok:last>0,last_release:last?'r2':'',last_message:last?'установлен выпуск r2':''}));
    });
    await app.pollUpdates();
    await nodes['update-install'].listeners.click();
    assert.match(nodes['update-state'].textContent, /^Устанавливаем обновление/);
    assert.equal(nodes['update-action'].hidden, true, 'потерянный ответ на установку не показан ошибкой');
    down = true; await app.pollUpdates();
    assert.match(nodes['update-state'].textContent, /^Устанавливаем обновление/);
    down = false; last = now - 120; current = 'r2'; await app.pollUpdates();
    assert.equal(nodes['update-state'].textContent, 'Установлена последняя версия');
    assert.equal(requests.filter(r=>r.method==='POST').length, 1, 'установка не отправляется повторно');
  }
  // Панель нового выпуска уже доступна, пока обновлятор ещё может вернуть прежний.
  for (const success of [true, false]) {
    const realNow = Date.now;
    let seconds = 0, down = false, busy = '', result = {};
    Date.now = () => (now + seconds) * 1000;
    try {
      const {app,nodes,requests} = fixture((url,opts) => {
        if (opts.method === 'POST') { busy = 'installing'; return json({ok:true},202); }
        if (down) throw Error('restarting');
        return json(state({busy,install_seq:15,last_utc:now-7200,last_ok:true,
          last_release:'r1',last_message:'установлен выпуск r1',...result}));
      });
      app.page = 'updates';
      app.renderNotice = () => {};
      app.status = {snapshot:{version:'предыдущая'}};
      await app.pollUpdates();
      await nodes['update-install'].listeners.click();
      assert.match(nodes['update-reason'].textContent,/минут/);
      assert.equal(nodes['update-current-label'].textContent,'Версия до обновления');
      seconds = 20; down = true; await app.pollUpdates(true);
      assert.match(nodes['update-reason'].textContent,/подключим|связь/i);
      seconds = 51; down = false; await app.pollUpdates(true);
      assert.doesNotMatch(nodes['update-state'].textContent,/Новая панель/);
      app.status.snapshot.version = state().latest.version;
      app.received = Date.now() - 30000;
      await app.pollUpdates(true);
      assert.doesNotMatch(nodes['update-state'].textContent,/Новая панель/,'устаревший снимок');
      app.received = Date.now();
      await app.pollUpdates(true);
      assert.match(nodes['update-state'].textContent,/Новая панель на связи/);
      assert.match(nodes['update-reason'].textContent,/проверки служб/);
      assert.doesNotMatch(nodes['update-warning'].textContent,/перезапустятся/);
      assert.equal(nodes['update-result'].hidden,true,'прошлый результат не относится к этой установке');
      assert.equal(nodes['update-current'].textContent,'r1');
      const count = requests.length;
      seconds = 83; app.tick();
      assert.match(nodes['update-checked'].textContent,/1:23/);
      assert.equal(requests.length,count,'секундомер не опрашивает роутер');
      assert.equal(nodes['update-install'].disabled,true);
      assert.equal(nodes['update-check'].disabled,true);
      seconds = 114; busy = '';
      result = {current:success?'r2':'r1',last_ok:success,last_utc:now+seconds,
        last_release:'r2',install_seq:16,last_message:success?'установлен выпуск r2':'возвращена прежняя версия'};
      await app.pollUpdates(true);
      assert.equal(nodes['update-state'].textContent,success?'Установлена последняя версия':'Не удалось установить обновление');
      assert.equal(nodes['update-current-label'].textContent,'Установленная версия');
      assert.equal(nodes['update-current'].textContent,result.current);
      assert.equal(nodes['update-check'].disabled,false);
      assert.equal(nodes['update-result'].hidden,false);
      if (!success) assert.equal(nodes['update-reason'].textContent,result.last_message);
      seconds++; app.tick();
      assert.match(nodes['update-checked'].textContent,/^проверено/);
      assert.equal(requests.filter(r=>r.method==='POST').length,1);
    } finally { Date.now = realNow; }
  }
  // Отказ службы объясняется, тумблер шлёт on/off.
  {
    const {app,nodes,requests} = fixture((url,opts) => opts.method === 'POST' ? json({ok:false},409) : json(state()));
    const transitions = [];
    app.showAutoMotion = on => transitions.push(on);
    await app.pollUpdates();
    nodes['update-auto'].checked = false;
    await nodes['update-auto'].listeners.change();
    assert.equal(requests.filter(r=>r.method==='POST')[0].url, '/api/control/update-auto-off');
    assert.match(nodes['auto-error'].textContent, /другую команду/);
    assert.equal(nodes['update-action'].hidden,true);
    assert.deepEqual(transitions,[]);
    assert.equal(nodes['update-auto'].checked,true);
    assert.equal(nodes['schedule-track'].getAttribute('data-auto'),'on');
  }
  console.log('panel updates: state file, commands, install restart, toggle: PASS');
})().catch(error => { console.error(error); process.exit(1); });
