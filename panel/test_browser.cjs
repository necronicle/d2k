/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

"use strict";
// Браузер → настоящий C-сервер панели (HTTP, CSP, API) → изолированная запись команд службы.
// Ни роутера, ни /opt: всё во временном каталоге.
const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {spawn}=require('node:child_process');
const profile=fs.mkdtempSync(path.join(os.tmpdir(),'d2k-browser-'));
const chromeArgs=['--headless','--no-first-run','--hide-scrollbars','--remote-debugging-port=0','--user-data-dir='+profile,'about:blank'];
// The isolated GitHub runner restricts Chrome's user namespace sandbox.
if(process.env.D2K_CHROME_NO_SANDBOX==='1')chromeArgs.unshift('--no-sandbox');
let chromeError='';
const chrome=spawn(process.env.CHROME_BIN || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
 chromeArgs,{stdio:['ignore','ignore','pipe']});
chrome.on('error',e=>{chromeError+=e.message;});
chrome.stderr.on('data',data=>{chromeError=(chromeError+data.toString()).slice(-4000);});
const now=Date.now(),iso=s=>new Date(now-s*1000).toISOString();
const fixture={knowledge:{
 searches:[
  {target:'rutracker.org',family:4,transport:6,ip:'104.21.32.39',port:443,phase:'распознаём поведение',since:iso(40),attempts:0,probes:5,candidate:'',source:'',question:'принимает ли ответ на усечённое приветствие'},
  {target:'video.example',family:6,transport:17,ip:'2001:db8::5',port:443,phase:'проверяем готовое узнанной коробки',since:iso(200),attempts:1,probes:3,candidate:'план поставлен',source:'готовый план узнанной коробки'},
  {target:'queued.example',family:4,transport:6,ip:'192.0.2.7',port:443,phase:'ожидает безопасного слота замера',since:iso(20),attempts:0,probes:0,candidate:'',source:''}
 ],
 groups:[{suffix:'example.com',transport:6,family:4,shape:1,evidence_count:3,plan_id:'plan-a',probe_path:'/',ech_origin:'',active:true,
  evidence:['a.example.com','b.example.com','c.example.com'],exceptions:[{name:'skip.example.com'}]}],
 boxes:[{id:'box-a',created:iso(3600),updated:iso(60),signals:[{kind:'silent',human:'ответа на приветствие не было',seen:3}],
  plans:[{id:'plan-a',proto:'tls',successes:4,enabled:true,human:'',text:'d2k-plan 1 1\nproto tcp tls\nsplit payload_start +1\norder reverse\n'}],
  bindings:[
   {target:'<img src=x onerror=alert(1)>',family:4,transport:6,shape:1,kind:'name',level:2,level_name:'сервер ответил',successes:1,confirmed:iso(90),enabled:true,recheck:false},
   {target:'a.example.com',family:4,transport:6,shape:1,kind:'name',level:3,level_name:'обмен прошёл',successes:2,confirmed:iso(120),enabled:true,recheck:false},
   {target:'a.example.com',family:6,transport:6,shape:1,kind:'name',level:3,level_name:'обмен прошёл',successes:1,confirmed:iso(130),enabled:true,recheck:true},
   {target:'skip.example.com',family:4,transport:6,shape:1,kind:'name',level:3,level_name:'обмен прошёл',successes:1,confirmed:iso(140),enabled:true,recheck:false}
  ]}],
 flow_health:[
  {target:"video.example",transport:6,port:443,family:4,flows:4,moving:2,active:1,stalled:1,idle:0,no_data:0,in_kBps:1354,bytes_in:8796543},
  {target:"stream.example",transport:17,port:443,family:6,flows:3,moving:1,active:0,stalled:0,idle:1,no_data:0,in_kBps:234,bytes_in:356781},
 ],
 measurements:{active:2,limit:4,queued:1,cores:2,free_pct:80,mem_total_mb:256,mem_avail_mb:165,conntrack_pct:16},targets:4,confirms:148878,probes_used:3772394,client_unfit:0}};
let ws;
async function main(){
 let port;
 for(let i=0;i<100;i++){try{port=fs.readFileSync(path.join(profile,'DevToolsActivePort'),'utf8').split('\n')[0];break}catch{}await new Promise(r=>setTimeout(r,100))}
 if(!port)throw Error('Headless browser unavailable: '+chromeError);
 const tab=await(await fetch('http://127.0.0.1:'+port+'/json/new?about:blank',{method:'PUT'})).json();
 ws=new WebSocket(tab.webSocketDebuggerUrl);await new Promise((r,j)=>{ws.onopen=r;ws.onerror=j});
 let id=0;const pending=new Map(),exceptions=[],dialogs=[];
 ws.onmessage=e=>{const x=JSON.parse(e.data);if(x.id){const p=pending.get(x.id);pending.delete(x.id);x.error?p.reject(x.error):p.resolve(x.result)}
 else if(x.method==='Page.javascriptDialogOpening'){dialogs.push(x.params.message);call('Page.handleJavaScriptDialog',{accept:true})}
 else if(x.method==='Runtime.exceptionThrown')exceptions.push(x.params.exceptionDetails)};
 const call=(method,params={})=>new Promise((resolve,reject)=>{pending.set(++id,{resolve,reject});ws.send(JSON.stringify({id,method,params}))});
 const evaluate=async(expression)=>{const r=await call('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value};
 const wait=ms=>new Promise(r=>setTimeout(r,ms));
 const until=async(expr,msg,ms=8000)=>{for(let i=0;i<ms;i+=50){if(await evaluate(expr))return;await wait(50)}throw Error(msg)};
 await call('Page.enable');await call('Runtime.enable');
 const out=process.env.D2K_CAPTURE_DIR;
 const panel=await require('./browser-c-fixture.cjs')(fixture);
 try{
  await call('Emulation.setDeviceMetricsOverride',{width:1440,height:900,deviceScaleFactor:1,mobile:false});
  await call('Page.navigate',{url:panel.url+'#now'});
  await until('document.querySelectorAll(".search").length===2','C API must populate the live searches');
  await evaluate('document.fonts.ready');
  assert.equal(await evaluate('document.fonts.check("700 24px Onest")'),true,'C CSP must load the bundled text face');
  // В открытой панели меняем только локальную календарную дату.
  // Часы запросов и отметки снимков идут как обычно.
  const winter='document.documentElement.hasAttribute("data-new-year")';
  const geometry=`['.mark','#signal','#engine-state','.mast-actions button','#now-title'].map(selector=>{
    const {x,y,width,height}=document.querySelector(selector).getBoundingClientRect();
    return [x,y,width,height];
  })`;
  await evaluate(`(()=>{
    const Native=Date;
    window.testDate=(year,month,day)=>{ window.Date=class extends Native{
      constructor(...args){super(...(args.length?args:[year,month-1,day]))}
    }};
    window.restoreDate=()=>{window.Date=Native;delete window.testDate;delete window.restoreDate};
    testDate(2026,12,24);
  })()`);
  try {
    await until('!'+winter,'ordinary day before the holidays');
    const ordinary=await evaluate(geometry);
    const theme=await evaluate('document.documentElement.dataset.theme');
    await evaluate('window.testDate(2026,12,25)');
    await until(winter,'December 25 activates the decorations without navigation');
    assert.deepEqual(await evaluate(geometry),ordinary,'no change to data or command layout');
    assert.equal(await evaluate(`[...document.querySelectorAll('.holiday')].every(n=>
      n.getClientRects().length&&n.getAttribute('aria-hidden')==='true'&&getComputedStyle(n).pointerEvents==='none')`),
      true,'decoration stays out of assistive technology and user input');
    await evaluate('window.testDate(2027,1,11)');
    await until('!'+winter,'January 11 restores the ordinary panel');
    assert.equal(await evaluate(`[...document.querySelectorAll('.holiday')].some(n=>n.getClientRects().length)`),
      false,'no holiday artwork after the season');
    assert.deepEqual(await evaluate(geometry),ordinary);
    assert.equal(await evaluate('document.documentElement.dataset.theme'),theme,'unchanged theme');
  } finally { await evaluate('window.restoreDate()'); }
  const show = async view => {
    const link = 'document.querySelector("[data-nav=' + view + ']")';
    if (!await evaluate(link+'.getClientRects().length')) await evaluate('document.getElementById("more").click()');
    assert.ok(await evaluate(link+'.getClientRects().length'), 'visible link to '+view);
    await evaluate(link+'.click()');
    await until('document.body.dataset.view==="'+view+'" && !document.querySelector("#menu").open','navigation to '+view);
    assert.equal(await evaluate('document.querySelectorAll("[data-page]:not([hidden])").length'),1);
    assert.equal(await evaluate('document.querySelector("[data-page]:not([hidden])").id'),view);
    assert.equal(await evaluate('location.hash'),'#'+view);
  };
  assert.equal(await evaluate('document.querySelectorAll(".crate").length'),0,'the overview defers catalog construction');
  assert.equal(await evaluate('document.querySelector(".tun")'),null,'defer the tunnel scene until it is visible');
  await show('updates');
  assert.equal(await evaluate(`(() => {
    const body = document.querySelector('#updates-body'), mode = body.dataset.mode;
    // У стенда нет службы обновлений, поэтому показываем рисунок на время замера.
    body.dataset.mode = 'ready';
    try {
      const pulse = body.querySelector('.release-pulse');
      const a = pulse.getPointAtLength(0), b = pulse.getPointAtLength(pulse.getTotalLength());
      const radius = parseFloat(getComputedStyle(pulse).strokeWidth)/2;
      const clip = pulse.parentElement.getAttribute('clip-path');
      const mask = clip && document.querySelector(clip.slice(4,-1) + ' path');
      const inside = (x,y) => mask.isPointInFill(new DOMPoint(x,y));
      // Верхнее ребро от (32,107) до (143,90), справа скос корпуса.
      return a.x-radius >= 32 && b.x+radius <= 143 && !!mask &&
        inside(a.x,a.y) && inside(b.x,b.y) &&
        !inside(31,107) && !inside(144,90) && !inside(142,88);
    } finally { body.dataset.mode = mode; }
  })()`),true,'the update light and its glow stay inside both corners of the reader');
  await show('policies');
  assert.equal(await evaluate('document.querySelector("#orbit").dataset.motion'),'still','leave the overview without a background animation');
  await until('document.querySelector("#policy-select").options.length===3','C API must populate policies');
  assert.equal(await evaluate('document.querySelector("#policy-select").options[1].textContent'),'Work <devices> (Policy7)');
  assert.equal(await evaluate('document.querySelector("#policies img")'),null,'policy label must remain plain text');
  await evaluate('document.querySelector("#policy-select").focus()');
  await call('Input.dispatchKeyEvent',{type:'keyDown',key:'w',code:'KeyW',windowsVirtualKeyCode:87});
  await call('Input.dispatchKeyEvent',{type:'char',text:'w',key:'w',code:'KeyW',windowsVirtualKeyCode:87});
  await call('Input.dispatchKeyEvent',{type:'keyUp',key:'w',code:'KeyW',windowsVirtualKeyCode:87});
  assert.equal(await evaluate('document.querySelector("#policy-select").value'),'Policy7','native select supports keyboard');
  assert.equal(await evaluate('document.querySelector("#policy-through").textContent'),'Work <devices>','show the actual policy label as text');
  assert.equal(await evaluate('document.querySelector("#policy-map").dataset.state'),'draft');
  const litRails = () => evaluate(`[...document.querySelectorAll('.policy-rail')].filter(g =>
    g.getClientRects().length && g.querySelector('.board-light').getAnimations().length).map(g=>g.classList.item(1))`);
  assert.deepEqual(await litRails(),['in-a','out-b','result'],'preview follows the selected policy');
  await evaluate('document.querySelector("#policy-form").requestSubmit()');
  assert.equal(await evaluate('document.querySelector("#policy-apply").disabled'),true,'prevent duplicate policy save while applying');
  await panel.waitFor('engine-restart');
  await until('!document.querySelector("#policy-apply").disabled','policy action must finish');
  assert.equal(panel.policy(),'Policy7','real C API must atomically persist selected policy');
  assert.match(await evaluate('document.querySelector("#policy-status").textContent'),/не подтверждено/,'without Linux proc evidence do not claim application');
  assert.equal(await evaluate('document.querySelector("#policy-map").dataset.state'),'saved','saved alone is not evidence of application');
  panel.policyFail(true);
  await evaluate('document.querySelector("#policy-select").value="D2Ktest";document.querySelector("#policy-form").requestSubmit()');
  await until('document.querySelector("#policy-status").textContent.includes("ошибкой")','failed restart must show saved but not applied');
  assert.equal(panel.policy(),'D2Ktest');
  assert.equal(await evaluate('document.querySelector("#policy-select").value'),'D2Ktest','error must preserve choice');
  panel.policyFail(false);
  await evaluate('document.querySelector("#policy-refresh").click()');
  await until('document.querySelector("#policy-status").textContent.includes("прочитан")','refresh must resolve saved internal policy ID');
  assert.equal(await evaluate('document.querySelector("#policy-select").value'),'D2Ktest');
  assert.equal(await evaluate('document.querySelector("#policy-select").selectedOptions[0].textContent'),'D2Ktest','internal name without description must not be duplicated');
  await evaluate('document.querySelector("#policy-mode").value="except";document.querySelector("#policy-mode").dispatchEvent(new Event("change"))');
  assert.deepEqual(await litRails(),['in-b','out-a','result'],'exclude reverses the two paths');
  assert.match(await evaluate('document.querySelector("#policy-status").textContent'),/не сохранены/);
  await evaluate('document.querySelector("#policy-form").requestSubmit()');
  await until('!document.querySelector("#policy-apply").disabled','exclusion action must finish');
  await evaluate('document.querySelector("#policy-mode").value="only";document.querySelector("#policy-refresh").click()');
  await until('document.querySelector("#policy-mode").value==="except"','exclusion must survive reload');
  if(out) {
    for(const [name,width,height] of [['desktop',1440,900],['mobile',390,844]]) {
      await call('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:width<600});
      await evaluate('document.querySelector("#policies").scrollIntoView()');await wait(150);
      assert.equal(await evaluate('document.documentElement.scrollWidth<=innerWidth'),true,'policy controls must fit '+name);
      assert.equal(await evaluate('getComputedStyle(document.querySelector("#policy-select")).minHeight'),'48px');
      const capture=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(out,'policy-'+name+'.png'),Buffer.from(capture.data,'base64'));
    }
    await call('Emulation.setDeviceMetricsOverride',{width:1440,height:900,deviceScaleFactor:1,mobile:false});await evaluate('scrollTo(0,0)');
  }
  await show('now');
  if(process.env.D2K_POLICY_ONLY){console.log('Policy browser + C API: native keyboard, safe labels, save, loading, failed apply, desktop/mobile PASS');return;}
  async function checkLayout(){
  // Раскладка на ширинах содержимого.
  for(const [name,width,height] of [['narrow',320,740],['phone',390,844],['compact-boundary',640,1020],['overlap-regression',649,1020],['small-tablet',650,1020],['chrome-report',678,1020],['mid-tablet',700,1020],['tablet',768,1024],['tablet-boundary',820,1020],['full-label-boundary',821,1020],['status-regression',854,1020],['large-tablet',971,1020],['nav-boundary',1080,1020],['laptop',1280,800],['wide',1920,1080]]){
   if(process.env.D2K_BASELINE_OVERLAP==='1'&&width!==649)continue;
   await call('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:width<600});
   await evaluate('scrollTo(0,0)');await wait(120);
   const state=await evaluate(`(()=>{
    const buttons=[...document.querySelectorAll("#engine-actions [data-control]")];
    const brand=[...document.querySelectorAll(".mast-id .mark, .mast-id .wordmark")].map(x=>x.getBoundingClientRect());
    const range=document.createRange();range.selectNodeContents(document.querySelector(".mast-state-text"));
    const protectedRects=brand.concat([...range.getClientRects()]);
    const intersects=(a,b)=>a.left<b.right&&a.right>b.left&&a.top<b.bottom&&a.bottom>b.top;
    return {overflow:document.documentElement.scrollWidth>innerWidth,
     bad:buttons.filter(x=>{const r=x.getBoundingClientRect();return r.left<0||r.right>innerWidth||r.top<0||r.height<44||r.width<44}).map(x=>x.dataset.control),
     overlaps:buttons.filter((x,i)=>protectedRects.some(r=>intersects(x.getBoundingClientRect(),r))||buttons.slice(i+1).some(y=>intersects(x.getBoundingClientRect(),y.getBoundingClientRect()))).map(x=>x.dataset.control)};
   })()`);
   console.log('layout',name,JSON.stringify(state));
   if(state.overflow)console.log('overflow by',await evaluate('[...document.body.querySelectorAll("*")].filter(x=>{const r=x.getBoundingClientRect();return r.width&&r.right>innerWidth+1}).map(x=>x.tagName+"."+(x.getAttribute("class")||"")+" right="+Math.round(x.getBoundingClientRect().right)+" style="+(x.getAttribute("style")||"")).slice(0,8)'));
   if(out){const s=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(out,'panel-'+name+'.png'),Buffer.from(s.data,'base64'))}
   assert.equal(state.overflow,false,name+' horizontal overflow');
   if(width<=390) assert.ok(await evaluate('document.querySelector(".search-head").getBoundingClientRect().bottom <= document.querySelector(".index").getBoundingClientRect().top'),name+' first search visible above navigation');
   assert.ok(await evaluate('[...document.querySelectorAll("#stats dd")].every(n=>n.getBoundingClientRect().height<=parseFloat(getComputedStyle(n).lineHeight)+2 && n.scrollWidth<=n.clientWidth+1)'),name+' counters stay readable on one line');
   assert.ok(await evaluate('document.getElementById("page-title").getBoundingClientRect().top>=document.getElementById("mast").getBoundingClientRect().bottom'),name+' page title below controls');
   assert.deepEqual(state.bad,[],name+' engine controls must be visible 44px targets in the masthead');
   assert.deepEqual(state.overlaps,[],name+' controls must not overlap the brand, engine status or one another');
   await evaluate('scrollTo(0,400)');await wait(120);
   const sticky=await evaluate(`(()=>{const mast=document.querySelector(".mast").getBoundingClientRect();const index=document.querySelector(".index").getBoundingClientRect();return {mastBottom:mast.bottom,indexTop:index.top};})()`);
   if(out){const s=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(out,'panel-'+name+'-scrolled.png'),Buffer.from(s.data,'base64'))}
   console.log('sticky',name,JSON.stringify(sticky));
   assert(sticky.indexTop>=sticky.mastBottom-1,name+' sticky index must stay below the masthead');
   await evaluate('scrollTo(0,0)');await wait(120);
  }
  }
  async function checkTunnelLabels(){
   assert.equal(await evaluate('document.querySelectorAll(".tunnel-scene button, .tunnel-scene [role=button]").length'),0,
    'the tunnel drawing has no pause button');
   assert.ok(await evaluate(`(()=>{
    const labels=document.querySelector(".tun-labels").getBoundingClientRect();
    const legend=document.querySelector(".tun-legend").getBoundingClientRect();
    return legend.width>0 && Math.abs(legend.x+legend.width/2-labels.x-labels.width/2)<1;
   })()`),'request and response are centered under the tunnel');
  }
  async function checkHomeScreen(){
   // Имитируем только признак запуска с ярлыка iOS. При прокрутке документа
   // WebKit может рисовать закреплённые панели в стороне от их DOM-координат.
   await show('now');
   await call('Emulation.setDeviceMetricsOverride',{width:393,height:852,deviceScaleFactor:1,mobile:true});
   await call('Page.addScriptToEvaluateOnNewDocument',{source:'Object.defineProperty(navigator,"standalone",{value:true})'});
   await call('Page.reload');
   await until('navigator.standalone && document.querySelectorAll(".search").length===2','home screen startup');
   await evaluate('document.fonts.ready');
   await show('diagnostics');
   await until('document.querySelector("#diagnostic-facts dd")','diagnostics ready');
   const scrollToRow=async id=>evaluate(`document.getElementById("${id}").scrollIntoView({block:"center"})`);
   const checkDock=async()=>{
    const position=await evaluate(`(()=>{
     const rect=id=>document.getElementById(id).getBoundingClientRect();
     const mast=rect("mast"),main=rect("app"),dock=rect("index");
     return {windowY:scrollY,contentY:document.getElementById("app").scrollTop,
      top:mast.top,bottom:innerHeight-dock.bottom,above:main.top-mast.bottom,below:dock.top-main.bottom};
    })()`);
    assert.equal(position.windowY,0,'home screen scrolling must not move the window behind the menu');
    assert.ok(position.contentY>0,'diagnostic rows must scroll between the two bars');
    for(const edge of ['top','bottom','above','below'])assert.ok(Math.abs(position[edge])<1,edge+' gap at '+JSON.stringify(position));
    return position.contentY;
   };
   await scrollToRow('colophon');
   const end=await checkDock();
   await scrollToRow('diagnostic-download');
   const logs=await checkDock();
   assert.ok(logs<end,'reverse scrolling reaches the logs');
   await show('flows');
   assert.equal(await evaluate('document.getElementById("app").scrollTop'),0,'new page starts at the top');
   await evaluate('history.back()');
   await until('document.body.dataset.view==="diagnostics"','back to diagnostics');
   assert.equal(await checkDock(),logs,'back restores the log position');
   await show('telegram');
   await checkTunnelLabels();
  }
  if(process.env.D2K_LAYOUT_ONLY){await checkLayout();await checkHomeScreen();return;}
  assert.match(await evaluate('document.querySelector("#now-title").textContent'),/^3 поиска$/);
  assert.equal(await evaluate('document.querySelectorAll(".queue-list li").length'),1,'queued searches are listed compactly');
  assert.match(await evaluate('document.querySelector("#engine-state").textContent.trim()'),/^Движок работаетрежим: применение$/,
    'panel process uptime must not be shown as engine uptime');

  // Обзор и подробности используют один и тот же снимок.
  assert.match(await evaluate('document.querySelector("#slots").textContent'),/Процессор20%/);
  assert.match(await evaluate('document.querySelector("#slots").textContent'),/91 \/ 256 МБ/);
  assert.equal(await evaluate('document.getElementById("orbit-motion")'),null,'no pause button on the overview');
  // Частоту задаёт браузер. При новом значении скорости движущаяся точка
  // не должна менять пройденный путь задним числом.
  await until('document.querySelector("#orbit").dataset.motion==="live"','active traffic starts the drawing');
  // Для проверки непрерывности частиц берём уже собранные нити.
  await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
  await until('document.querySelector("#orbit").dataset.motion==="still"','settle the first sample');
  await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'no-preference'}]});
  await until('document.querySelector("#orbit").dataset.motion==="live"','resume from the same sample');
  await evaluate(`(()=>{
    const g=document.querySelector('#signal').getContext('2d'), arc=g.arc, clear=g.clearRect;
    const check=window.traceOrbit={count:0,ticks:0,jump:0};
    let last,first;
    g.clearRect=function(...args){first=true;return clear.apply(this,args)};
    g.arc=function(x,y,r,...args){
      if(first && r<3){
        check.count++;first=false;
        if(last) check.jump=Math.max(check.jump,Math.hypot(x-last.x,y-last.y));
        last={x,y};
      }
      return arc.call(this,x,y,r,...args);
    };
    const tick=()=>{check.ticks++;check.id=requestAnimationFrame(tick)};
    check.id=requestAnimationFrame(tick);
    check.stop=()=>{cancelAnimationFrame(check.id);delete g.arc;delete g.clearRect;
      const {count,ticks,jump}=check;delete window.traceOrbit;return {count,ticks,jump}};
  })()`);
  await until('window.traceOrbit.ticks>=20','gather initial frames');
  const initialRate=await evaluate('document.querySelector("#top-flows .rate").textContent');
  fixture.knowledge.flow_health[0].in_kBps+=4500;
  fixture.knowledge.flow_health[1].in_kBps+=3100;
  await until('document.querySelector("#top-flows .rate").textContent!=='+JSON.stringify(initialRate),'fresh speed');
  await wait(150);
  const orbit=await evaluate('traceOrbit.stop()');
  console.log('orbit',orbit);
  assert.ok(Math.abs(orbit.count-orbit.ticks)<=1,'one drawing for each browser frame, including a fresh snapshot');
  assert.ok(orbit.jump<9,'no jump between frames on speed change');
  // Потоки остаются открытыми. Нулевой приём не замораживает рисунок.
  const savedRates=fixture.knowledge.flow_health.map(r=>r.in_kBps);
  fixture.knowledge.flow_health.forEach(r=>{r.in_kBps=0;});
  await until('document.querySelector("#orbit-value").textContent==="0"','idle sample displayed');
  await wait(320);
  assert.equal(await evaluate('document.querySelector("#orbit").dataset.motion'),'live','idle threads keep moving');
  const moving=await evaluate(`new Promise(done=>{
    const canvas=document.querySelector('#signal'),before=canvas.toDataURL();
    setTimeout(()=>done(before!==canvas.toDataURL()),250);
  })`);
  assert.ok(moving,'canvas changes while the measured speed is zero');
  fixture.knowledge.flow_health.forEach((r,i)=>{r.in_kBps=savedRates[i];});
  await until('document.querySelector("#orbit-value").textContent!=="0"','traffic returns');
  await evaluate('document.querySelector("#top-flows .flow-preview").focus()');
  assert.equal(await evaluate('document.querySelector("#orbit-caption").textContent'),'4 потока');
  await evaluate('document.activeElement.blur()');
  // Между нажатием и отпусканием кнопки может прийти снимок с другой скоростью.
  async function clickThroughSample(selector,rateSelector) {
    const target='document.querySelector('+JSON.stringify(selector)+')';
    const rate='document.querySelector('+JSON.stringify(rateSelector)+').textContent';
    await evaluate(target+'.scrollIntoView({block:"center",behavior:"instant"})');
    await wait(250);
    const pos=await evaluate('(()=>{const r='+target+'.getBoundingClientRect();return {x:r.left+20,y:r.top+r.height/2}})()');
    const current=await evaluate(rate);
    await call('Input.dispatchMouseEvent',{...pos,type:'mousePressed',button:'left',clickCount:1});
    fixture.knowledge.flow_health[0].in_kBps+=500;
    await until(rate+'!=='+JSON.stringify(current),'the next flow sample must reach the browser');
    await call('Input.dispatchMouseEvent',{...pos,type:'mouseReleased',button:'left',clickCount:1});
  }
  const threadColour=await evaluate('getComputedStyle(document.querySelector("#top-flows .flow-preview")).getPropertyValue("--thread")');
  await clickThroughSample('#top-flows .flow-preview','#top-flows .rate');
  assert.equal(await evaluate('location.hash'),'#flows','jump from an observed target without putting its name in the URL');
  assert.equal(await evaluate('document.querySelector("#flow-filter").value'),'video.example');
  assert.equal(await evaluate('document.querySelectorAll(".flow-table tbody tr").length'),1);
  assert.equal(await evaluate('getComputedStyle(document.querySelector(".flow-table [data-origin]")).getPropertyValue("--thread")'),threadColour,'preserve the colour of the selected context');
  await evaluate('document.querySelector("#reset-flows").click()');
  assert.equal(await evaluate('document.querySelectorAll(".flow-table [data-origin]").length'),0,'the selection ends when the filter is reset');
  assert.equal(await evaluate('document.querySelector(".flow-summary h2").textContent'),'7 потоков');
  assert.match(await evaluate('document.querySelector(".legend [data-kind=pending]").textContent'),/Без оценки1/);
  assert.equal(await evaluate('document.querySelector(".flow-strip").hidden'),false);
  assert.equal(await evaluate('document.querySelector(".flow-strip").style.getPropertyValue("--total")'),'7');
  assert.deepEqual(await evaluate('[...document.querySelectorAll(".flow-strip g[data-kind]")].map(g=>g.dataset.kind)'),
    ['moving','active','stalled','idle','pending'],'skip states with a zero count');
  // A wrapped heading can be taller than the five or six legend rows.
  assert.equal(await evaluate(`(() => {
    const h = document.querySelector('.flow-head h2'), original = h.textContent;
    h.textContent = '9 845 потоков';
    try {
      return [...document.querySelectorAll('.flow-strip g[data-kind]')].every(g => {
        const b = document.querySelector('.legend [data-kind="'+g.dataset.kind+'"]'), r = b.getBoundingClientRect();
        const dot = getComputedStyle(b,'::before');
        const x = r.left + parseFloat(getComputedStyle(b).paddingLeft) + parseFloat(dot.marginLeft) + parseFloat(dot.width)/2;
        return [...g.querySelectorAll('path')].every(line => {
          const tip = line.getPointAtLength(line.getTotalLength()).matrixTransform(line.getScreenCTM());
          return Math.abs(tip.x-x) < .6 && Math.abs(tip.y-r.top-r.height/2) < .6;
        });
      });
    } finally { h.textContent = original; }
  })()`),true,'all strands must meet the centre of their legend dot');
  assert.equal(await evaluate(`(() => {
    document.querySelector('.legend [data-kind=moving]').focus();
    const line = document.querySelector('.flow-strip [data-kind=moving] .flow-glint');
    const tip = document.querySelector('.flow-strip [data-kind=moving] .flow-tip');
    const dot = document.querySelector('.legend [data-kind=moving] .flow-sink');
    const runs = [line,tip,dot].map(el=>el.getAnimations()[0]);
    const sample = fraction => {
      for (const a of runs) {
        const {duration,delay} = a.effect.getTiming();
        a.currentTime = fraction*duration + delay;
      }
      const tail = getComputedStyle(line), head = getComputedStyle(tip);
      return {end:parseFloat(head.strokeDasharray)-parseFloat(head.strokeDashoffset),
        start:-parseFloat(tail.strokeDashoffset), brightness:+tail.opacity, glow:+getComputedStyle(dot).opacity};
    };
    const contact = sample(.82), entering = sample(.85), inside = sample(.89), rest = sample(.99);
    return getComputedStyle(tip).vectorEffect === 'none' &&
      Math.abs(contact.end-tip.pathLength.baseVal)<.05 && contact.glow>.8 &&
      entering.start>contact.start && entering.start<1000 && entering.brightness===1 &&
      inside.start>=1000 && inside.glow>.2 && rest.glow<.05;
  })()`),true,'the tail enters the point at full brightness, then the point settles');
  await evaluate('document.querySelector(".flow-strip [data-kind=pending] .flow-hit").dispatchEvent(new MouseEvent("click",{bubbles:true}))');
  assert.match(await evaluate('document.querySelector(".flow-table tbody").textContent'),/stream.example/);
  assert.equal(await evaluate('document.querySelector(".legend [aria-pressed=true]").dataset.kind'),'pending');
  await evaluate('document.querySelector(".state-note button").click()');
  assert.equal(await evaluate('document.activeElement.dataset.kind'),'pending','the reset returns keyboard focus to the legend');
  assert.equal(await evaluate('document.querySelectorAll(".flow-table tbody tr").length'),2);
  await evaluate('document.querySelector(".legend [data-kind=stalled]").click()');
  assert.equal(await evaluate('document.querySelector(".flow-strip [data-dim=false]").dataset.kind'),'stalled');
  assert.equal(await evaluate('document.querySelectorAll(".flow-table tbody tr").length'),1);
  assert.match(await evaluate('document.querySelector(".flow-table tbody").textContent'),/video.example/);
  await clickThroughSample('.flow-table .target-lookup','.flow-table .rate');
  assert.equal(await evaluate('location.hash'),'#catalog');
  assert.equal(await evaluate('document.querySelector("#filter").value'),'video.example');
  await evaluate('document.querySelector("#reset-filter").click()');
  await show('flows');
  await evaluate('document.querySelector(".legend [data-kind=stalled]").click()');
  await show('catalog');
  assert.deepEqual(await evaluate('[...document.querySelectorAll(".crate")].map(c=>c.open)'),[false],'boxes start collapsed');
  assert.equal(await evaluate('document.querySelectorAll("#rack .rack-unit").length'),1,'there is one shortcut per matching box');
  assert.equal(await evaluate('document.querySelector(".crate-body")'),null,'closed boxes defer tables and plans');
  await evaluate('document.querySelector(".crate-lid").click()');
  await until('document.querySelector(".crate").open&&!gsap.isTweening(document.querySelector(".crate-body"))','open first box to read its bindings');
  // Данные из сети — только текст.
  assert.equal(await evaluate('document.body.textContent.includes("<img src=x onerror=alert(1)>")'),true,'network names are shown literally');
  assert.equal(await evaluate('[...document.images].some(i=>i.getAttribute("src")==="x")'),false,'network names never become elements');
  assert.deepEqual(dialogs,[]);

  // Семейство сворачивает покрытые имена, но не исключения и не другой IP-контекст.
  const rows=await evaluate('[...document.querySelectorAll(".bindings tbody tr")].map(r=>r.querySelector(".t").textContent+"|"+r.querySelector(".n").textContent)');
  assert.ok(rows.includes('skip.example.com|TLS 1.3 · IPv4'),'family exception stays visible');
  assert.ok(rows.includes('a.example.com|TLS 1.3 · IPv6'),'IPv6 context stays visible');
  assert.ok(!rows.includes('a.example.com|TLS 1.3 · IPv4'),'covered IPv4 name is folded into the family');
  assert.match(await evaluate('document.querySelector(".covered summary").textContent'),/1 цель покрыта/);

  await evaluate('document.querySelector(".crate-lid").click()');
  await until('!document.querySelector(".crate").open','box closes before leaving the catalog');
  await show('telegram');
  assert.match(await evaluate('document.querySelector(".crate-label").textContent'),/4цели · 1 план/);
  assert.equal(await evaluate('document.querySelector("#telegram-body").dataset.state'),'connected');
  assert.equal(await evaluate('!!document.querySelector("#telegram-body .tun")'),true,'tunnel drawing is present');

  // Туннель: одна сцена на все состояния, переходы идут на ней же; каждое состояние читается.
  await evaluate('document.querySelector("#telegram").scrollIntoView({block:"center"})');
  const shots=process.env.D2K_TUNNEL_SHOTS;
  if(shots)fs.mkdirSync(shots,{recursive:true});
  const tunnelShot=async name=>{if(!shots)return;
   const b=await evaluate('(()=>{const r=document.querySelector("#telegram-body").getBoundingClientRect();return {x:r.x+scrollX,y:r.y+scrollY,width:r.width,height:r.height}})()');
   const s=await call('Page.captureScreenshot',{format:'png',clip:{...b,scale:2}});fs.writeFileSync(path.join(shots,name+'.png'),Buffer.from(s.data,'base64'))};
  const tunnelState=async st=>{
   panel.telegram(st);
   try { await until('document.querySelector("#telegram-body").dataset.state==="'+st+'"','tunnel must reach '+st); }
   catch(e) {
    console.error('last relay state',await evaluate(`({
     scene:document.querySelector("#telegram-body").dataset.state,
     stale:document.body.dataset.stale, hidden:document.hidden, route:document.body.dataset.view,
     last:document.getElementById("snapshot-time").dateTime,
     statusRequests:performance.getEntriesByType("resource").filter(r=>r.name.includes("/api/status")).length
    })`), 'browser errors', exceptions.length);
    throw e;
   }
  };
  const visiblePkts='[...document.querySelectorAll("#telegram-body .pkt")].filter(p=>+gsap.getProperty(p,"opacity")>0.5)';
  const packetTweens='gsap.globalTimeline.getChildren(true,true,false).filter(t=>t.targets().some(el=>el.classList?.contains("pkt"))).length';
  await evaluate('window.tunScene=document.querySelector("#telegram-body .tun")');
  assert.equal(await evaluate('document.querySelector("#telegram-body").dataset.motion'),'live','tunnel runs its scene');
  await until(visiblePkts+'.length>=2','connected tunnel carries live traffic');
  await checkTunnelLabels();
  const widths=new Set();
  const visibleLengths=visiblePkts+`.map(packet=>{
   const wake=packet.querySelector(".wake");
   const scale=wake.transform.baseVal.getItem(0).matrix.a;
   return Math.round(wake.getBBox().width*scale);
  })`;
  for(let i=0;i<24;i++){
   (await evaluate(visibleLengths)).forEach(width=>widths.add(width));
   await wait(150);
  }
  assert.ok(widths.size>=4,'the visible lengths of the light trails vary: '+[...widths]);
  await tunnelShot('1-connected');
  await tunnelState('stopped');
  await wait(650);await tunnelShot('2-connected-to-stopped');
  assert.equal(await evaluate('document.querySelector(".tun-gate")'),null,'no gate over the inlet');
  await until('document.querySelector(".tun").dataset.link==="apart"','both halves retract');
  const severed='[...document.querySelectorAll(".tun-wall")].filter(w=>w.getAttribute("d").split("M").length===3).length';
  assert.equal(await evaluate(severed),32,'each wall is split into two paths');
  assert.equal(await evaluate('!!document.querySelector("#telegram-body").__tick'),false,'the stopped scene releases the clock');
  assert.equal(await evaluate(packetTweens),0,'the stopped scene releases the final packet animations');
  assert.equal(await evaluate('getComputedStyle(document.querySelector(".tun-routes")).opacity'),'0','no path across the cut');
  await until(visiblePkts+'.length===0','traffic drains when the tunnel stops');
  await wait(400);await tunnelShot('3-stopped');
  await tunnelState('connecting');
  await until('+gsap.getProperty(document.querySelector(".tun-probe"),"opacity")>0.5','connecting tunnel sends a call');
  assert.equal(await evaluate('document.querySelector(".tun").dataset.link'),'whole','joined before the call');
  assert.equal(await evaluate(severed),0,'restore the continuous path before the call');
  await wait(300);await tunnelShot('4-connecting');
  assert.equal(await evaluate(visiblePkts+'.length'),0,'no traffic before the relay answers');
  await tunnelState('connected');
  await wait(1050);await tunnelShot('5-handshake-relay-answers');
  await wait(1300);await tunnelShot('6-handshake-tunnel-opens');
  await until(visiblePkts+'.length>=1','traffic starts after the handshake');
  await wait(1500);await tunnelShot('7-connected-flow');
  await tunnelState('not_configured');
  await wait(2200);await tunnelShot('8-not-configured');
  assert.notEqual(await evaluate('getComputedStyle(document.querySelector(".tun-wall")).strokeDasharray'),'none','sketch is dotted again after transitions');
  assert.equal(await evaluate('window.tunScene===document.querySelector("#telegram-body .tun")'),true,'state changes animate the same drawing');
  await tunnelState('connected');

  await show('catalog');
  // GSAP загружен с роутера под CSP; коробка открывается сценой и закрывается обратно.
  assert.equal(await evaluate('typeof gsap==="object"&&typeof Flip==="function"&&document.documentElement.classList.contains("has-gsap")'),true,'GSAP must load from the panel itself');
  await evaluate('document.querySelector(".crate-lid").click()');
  await until('document.querySelector(".crate").open&&!gsap.isTweening(document.querySelector(".crate-body"))','crate opens through its timeline');
  await wait(400);
  assert.equal(await evaluate('getComputedStyle(document.querySelector(".crate-body")).height!=="0px"'),true,'opened crate shows its contents');
  await evaluate('document.querySelector(".crate-lid").click()');
  await until('!document.querySelector(".crate").open','crate closes after its reverse timeline');
  assert.equal(await evaluate('document.querySelector(".crate-body").getAttribute("style")||""'),'','animation leaves no inline styles behind');

  // Бирка семейства ведёт к коробке с её планом: прокрутка и раскрытие.
  assert.equal(await evaluate('document.querySelectorAll(".ftag-wrap").length'),1,'family is drawn as a tag');
  await evaluate('document.querySelector(".ftag-box").click()');
  await until('document.querySelector(".crate").open&&!gsap.isTweening(window)','family tag link opens its box');
  await evaluate('document.querySelector(".crate-lid").click()');
  await until('!document.querySelector(".crate").open','box closes again');
  assert.equal(await evaluate('!!document.querySelector(".index-marker")&&getComputedStyle(document.querySelector(".index-marker")).display'),'block','navigation marker is present');
  assert.match(await evaluate('document.title'),/^(● )?D2K — Движок работает, идёт подбор$/,'title carries the engine state and no theme name');
  assert.equal(await evaluate('document.body.textContent.includes("Ведомость")'),false,'the theme name is not shown in the interface');

  // Опрос не сбрасывает раскрытые подробности, фокус и фильтр.
  await evaluate('document.querySelector(".plan").open=true');
  await evaluate('document.querySelector("[data-control=restart]").focus();window.restartBefore=document.querySelector("[data-control=restart]")');
  const polls='performance.getEntriesByType("resource").filter(e=>new URL(e.name).pathname==="/api/status").length';
  const before=await evaluate(polls);
  /* В простое опрос раз в 6 с (PR #18): два опроса — до 12 с, ждём 15. */
  for(let i=0;;i++){if(await evaluate(polls+'>='+(before+2)))break;if(i>=300)throw Error('panel must keep polling');await wait(50)}
  assert.equal(await evaluate('document.querySelector(".plan").open'),true,'open plan survives polling');
  assert.equal(await evaluate('document.activeElement===window.restartBefore'),true,'focused control is not replaced by a poll');
  await evaluate('(()=>{const i=document.querySelector("#filter");i.value="skip";i.dispatchEvent(new Event("input"))})()');
  assert.match(await evaluate('document.querySelector("#filter-count").textContent'),/1 цель/);
  assert.equal(await evaluate('document.querySelector(".crate").open'),true,'a single target match opens its box');
  await evaluate('(()=>{const i=document.querySelector("#filter");i.value="example";i.dispatchEvent(new Event("input"))})()');
  assert.equal(await evaluate('document.querySelector(".bindings")'),null,'a broad search defers tables until expanded');
  await evaluate('document.querySelector("#reset-filter").click()');
  assert.equal(await evaluate('document.activeElement.id'),'filter','clearing the filters keeps focus in search');
  assert.equal(await evaluate('document.querySelector(".crate").open'),false,'an automatic reveal should not linger when the query is cleared');
  await evaluate('(()=>{const i=document.querySelector("#filter");i.value="SKIP.example.com.";i.dispatchEvent(new Event("input"))})()');
  assert.match(await evaluate('document.querySelector(".bindings .t").textContent'),/skip\.example\.com/);
  await evaluate('(()=>{const i=document.querySelector("#filter");i.value="";i.dispatchEvent(new Event("input"))})()');

  await show('now');
  await evaluate('document.querySelector(".search-head").click()');
  assert.ok(await evaluate('document.querySelector(".search-question").getClientRects().length>0'),'the live question is visible in the expanded row');
  // Шкала фаз совпадает с этапом оригинала.
  assert.equal(await evaluate('document.querySelector(".search .track-step[data-state=now]").textContent'),'Распознаём');

  // Карточка этапа «Распознаём»: последний вопрос и счётчик зондов, без устаревшего источника.
  assert.equal(await evaluate('document.querySelector(".search .search-question").textContent'),'Вопрос коробке: принимает ли ответ на усечённое приветствие');
  assert.equal(await evaluate('document.querySelector(".search .search-question").hidden'),false);
  assert.match(await evaluate('document.querySelector(".search").textContent'),/5 зондов/);
  assert.doesNotMatch(await evaluate('document.querySelector(".search").textContent'),/выведен из замера/);
  assert.equal(await evaluate('[...document.querySelectorAll(".search")].filter(x=>!x.querySelector(".search-question").hidden).length'),1,'question only on the classifier card');

  // Обновившийся снимок меняет цифры, не сбрасывая читаемый поиск и фокус.
  await evaluate('window.cpuMeter=document.querySelector("[data-meter=cpu]");window.searchHead=document.querySelector(".search-head");searchHead.focus()');
  fixture.knowledge.measurements.free_pct=45;
  fixture.knowledge.searches[0].probes=7;
  await until('document.querySelector("[data-meter=cpu] strong").textContent==="55%"','a fresh CPU sample should replace the old value');
  assert.equal(await evaluate('window.cpuMeter===document.querySelector("[data-meter=cpu]")'),true,'the same gauge displays the new value');
  assert.equal(await evaluate('document.activeElement===window.searchHead && window.searchHead.closest("details").open'),true,'poll keeps the current search open and focused');
  assert.match(await evaluate('document.querySelector(".search").textContent'),/7 зондов/);

  await checkLayout();
  await call('Emulation.setDeviceMetricsOverride',{width:1440,height:900,deviceScaleFactor:1,mobile:false});

  // Остановка требует подтверждения; все шесть команд доходят до службы.
  await evaluate('document.querySelector("[data-control=stop]").click()');
  assert.equal(await evaluate('document.querySelector("[data-control=stop]").textContent'),'Остановить движок?','stop needs an explicit second press');
  await evaluate('document.querySelector("[data-control=cancel]").click()');

  // ОЧИСТКА ПОДОБРАННОГО СПРАШИВАЕТ ДИАЛОГОМ, И ОТКАЗ ЕЁ ОТМЕНЯЕТ.
  // Одно нажатие не должно доходить до службы: операция необратима, а текст
  // предупреждения обязан быть на экране и называть, что именно исчезнет.
  await until('!!document.querySelector("[data-control=clear-found]:not([disabled])")','clear-found control must be offered');
  await evaluate('document.querySelector("[data-control=clear-found]").click()');
  assert.equal(await evaluate('document.querySelector("#ask").open'),true,'clearing must ask in a dialog');
  const askText=await evaluate('document.querySelector("#ask-text").textContent');
  for(const must of ['Восстановить нельзя','подтверждённые планы','Точно очищаем?'])
   assert.ok(askText.includes(must),'the warning must say "'+must+'", got: '+askText);
  assert.equal(await evaluate('document.activeElement.dataset.ask'),'no','focus must start on the refusal, not on the irreversible button');
  await evaluate('document.querySelector("#ask [data-ask=no]").click()');
  assert.equal(await evaluate('document.querySelector("#ask").open'),false,'refusing must close the dialog');
  assert.equal(panel.seen('clear-found'),false,'a refused confirmation must not reach the service');

  for(const [action,command,presses] of [['stop','engine-stop',2],['start','engine-start',1],['restart','engine-restart',1],['clear-found','clear-found',1],['telegram-disable','telegram-disable',1],['telegram-enable','telegram-enable',1]]){
   if (action==='telegram-disable') await show('telegram');
   await until('!!document.querySelector("[data-control='+action+']:not([disabled])")',action+' control must become available');
   for(let i=0;i<presses;i++)await evaluate('document.querySelector("[data-control='+action+']").click()');
   if(action==='clear-found'){
    assert.equal(await evaluate('document.querySelector("#ask").open'),true,'clearing must ask every time, not only once');
    await evaluate('document.querySelector("#ask [data-ask=yes]").click()');
   }
   await panel.waitFor(command);
   if(action==='stop'){
    await until('/остановлен/.test(document.querySelector("#now-title").textContent)','stopped engine must be stated');
    const s=await(await fetch(panel.url+'api/status')).json();
    assert.equal(s.snapshot.telegram_enabled,true,'stopping the engine leaves the tunnel alone');
    await wait(1800);
    assert.equal(await evaluate('document.querySelector("#hero").dataset.traffic==="closing"&&+getComputedStyle(document.querySelector("#orbit")).opacity>.9'),true,'slow burnout remains visible across the next poll');
    await until('document.querySelector("#hero").dataset.traffic==="none"&&document.querySelector("#orbit").dataset.motion==="still"','burnout completes at particle speed',20000);
    // На телефоне остановленная сфера скрыта. Возвращение видимости и
    // первый снимок потоков не должны пропускать прорисовку огоньком.
    await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
    await evaluate('scrollTo(0,0)');
    await until('!document.querySelector("#signal").getClientRects().length','mobile empty state');
    await evaluate(`(()=>{
      const g=document.querySelector("#signal").getContext("2d"), halo=g.createRadialGradient;
      window.ignited=false;
      g.createRadialGradient=function(...a){window.ignited=true;return halo.apply(this,a)};
    })()`);
    await wait(120);
   }
   if(action==='start'){
    await until('window.ignited','restart traces the new strands on a phone');
    await evaluate('delete document.querySelector("#signal").getContext("2d").createRadialGradient');
    await call('Emulation.setDeviceMetricsOverride',{width:1440,height:900,deviceScaleFactor:1,mobile:false});
   }
   if(action==='telegram-disable'){
    await until('document.querySelector("#telegram-body").dataset.state==="stopped"','tunnel drawing must show the stopped state');
    await until('!!document.querySelector("[data-control=telegram-enable]")','tunnel must offer enabling after disable');
    const s=await(await fetch(panel.url+'api/status')).json();
    assert.equal(s.snapshot.engine_running,true,'the tunnel toggle leaves the engine alone');
   }
  }

  // Потеря API: последний снимок приглушён и честно подписан.
  await call('Network.enable');
  await call('Network.setBlockedURLs',{urls:[panel.url+'api/status']});
  await wait(11500);
  assert.equal(await evaluate('document.body.dataset.stale'),'true','lost API must mark the snapshot stale');
  assert.match(await evaluate('document.querySelector("#notice").textContent'),/Нет ответа от панели/);
  assert.match(await evaluate('document.querySelector("#engine-state").textContent'),/Нет ответа/);
  assert.equal(await evaluate('document.querySelector("#telegram-body").dataset.motion'),'still','a lost API must not simulate fresh activity');
  await call('Network.setBlockedURLs',{urls:[]});
  await until('document.body.dataset.stale==="false"','recovered API must clear the stale mark');
  await until('document.querySelector("#telegram-body").dataset.motion==="live"','recover tunnel animation on fresh status');
  // «Уменьшить движение» действует и в уже открытой вкладке.
  await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
  await until('document.querySelector("#telegram-body").dataset.motion==="still"','respect reduced motion changes in an open tab');
  assert.equal(await evaluate(packetTweens),0,'reduced motion releases all packet animations');
  await call('Page.reload');
  await until('document.querySelectorAll(".search").length===2','reduced-motion page renders');
  await show('catalog');
  await evaluate('document.querySelector(".crate-lid").click()');
  assert.equal(await evaluate('document.querySelector(".crate").open'),true,'reduced motion opens the crate natively at once');
  assert.equal(await evaluate('gsap.globalTimeline.getChildren(true,true,false).filter(t=>t.isActive()).length'),0,'reduced motion runs no tweens');
  await show('telegram');
  assert.equal(await evaluate('document.querySelector("#telegram-body").dataset.motion'),'still','reduced motion shows a still tunnel frame');
  await checkTunnelLabels();
  assert.equal(await evaluate('getComputedStyle(document.querySelector(".tun-still-flow")).display'),'inline','the still frame still shows traffic');
  if(process.env.D2K_TUNNEL_SHOTS){await evaluate('document.querySelector("#telegram").scrollIntoView({block:"center"})');await wait(200);
   const b=await evaluate('(()=>{const r=document.querySelector("#telegram-body").getBoundingClientRect();return {x:r.x+scrollX,y:r.y+scrollY,width:r.width,height:r.height}})()');
   const s=await call('Page.captureScreenshot',{format:'png',clip:{...b,scale:2}});fs.writeFileSync(path.join(process.env.D2K_TUNNEL_SHOTS,'9-reduced-motion-connected.png'),Buffer.from(s.data,'base64'))}
  await call('Emulation.setEmulatedMedia',{features:[]});
  await show('diagnostics');
  assert.equal(await evaluate('document.querySelectorAll(".stages button").length'),6);
  await evaluate('document.querySelector(".stages [data-stage=panel] button").click()');
  assert.match(await evaluate('document.querySelector("#stage-detail").textContent'),/Показывает этот снимок/);
  assert.match(await evaluate('document.querySelector(".unmeasured").textContent'),/не измеряется/);
  await call('Page.setDownloadBehavior',{behavior:'allow',downloadPath:profile});
  await evaluate('document.querySelector("#diagnostic-download").click()');
  await until('document.querySelector("#diagnostic-status").textContent.includes("передан")','log download');
  const download=path.join(profile,'d2k-logs.txt');
  for(let i=0;i<50 && !fs.existsSync(download);i++) await wait(100);
  assert.match(fs.readFileSync(download,'utf8'),/router_at_download[\s\S]*d2kc\.log/);
  await checkHomeScreen();
  assert.deepEqual(exceptions,[]);
  console.log('Browser + C panel: rendering, honesty, polling, layout and all six commands passed.');
 }finally{await panel.close()}
}
main().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>{if(ws)ws.close();chrome.kill()});
