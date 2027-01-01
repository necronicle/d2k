#!/usr/bin/env node
/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

// files/d2k-update.sh: подпись выпуска, установка из архива выпуска,
// проверка служб, возврат прежней версии при отказе.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const updater = path.resolve(__dirname, '../files/d2k-update.sh');
const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'd2k-update-test.')));
const feed = path.join(tmp, 'feed');
const stub = path.join(tmp, 'stub');
const dir = path.join(tmp, 'opt/d2k');
const sbin = path.join(tmp, 'opt/sbin');
const init = path.join(tmp, 'S99d2k');
const initLog = path.join(tmp, 'init.log');
for (const d of [feed, stub, dir, sbin, path.join(dir, 'state'), path.join(dir, 'run'), path.join(dir, 'panel')]) fs.mkdirSync(d, { recursive: true });

// OpenSSL 3: pkeyutl -rawin для Ed25519 (у macOS свой LibreSSL без него).
const openssl = ['/opt/homebrew/opt/openssl@3/bin/openssl', '/usr/local/opt/openssl@3/bin/openssl', '/usr/bin/openssl']
  .find(p => fs.existsSync(p) && /OpenSSL 3/.test(execFileSync(p, ['version']).toString()));
assert(openssl, 'нужен OpenSSL 3');
fs.symlinkSync(openssl, path.join(stub, 'openssl'));
// curl: адрес → файл из feed/, как отдал бы GitHub.
fs.writeFileSync(path.join(stub, 'curl'), `#!/bin/sh
out=; url=; proxy=
while [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift 2 ;; --proxy) proxy=$2; shift 2 ;; --proto|--max-time|--connect-timeout) shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac; done
# Попытка через проводник на VPS — в свой журнал; GATE_DOWN=1 её роняет.
if [ -n "$proxy" ]; then echo "$proxy $url" >> "${feed}/../gate.log"; [ -z "\${GATE_DOWN:-}" ] || exit 7; fi
f="${feed}/\${url#https://example.test/}"
[ -f "$f" ] || exit 22
if [ "\${HOLD_FETCH:-0}" = 1 ]; then
    HOLD_FETCH=0 sh "${updater}" check > /dev/null 2>&1 && exit 90
    HOLD_FETCH=0 sh "${updater}" install > /dev/null 2>&1 && exit 91
    HOLD_FETCH=0 sh "${updater}" auto off > /dev/null 2>&1 && exit 92
    echo locked > "${tmp}/concurrent"
fi
cp "$f" "$out" || exit 1
if [ "\${INTERRUPT_FETCH:-0}" = 1 ]; then kill -TERM "$PPID"; fi
`, { mode: 0o755 });
// Assert the ordering at the actual rollback archive creation.
fs.writeFileSync(path.join(stub, 'tar'), `#!/bin/sh
if [ "$1" = -cf ] && [ -f "$(dirname "$2")/release.tar.gz" ]; then
    echo "download still present during backup" >&2
    exit 1
fi
if [ "$1" = -cf ] && [ -n "\${BACKUP_FAULT:-}" ]; then
    echo partial > "$2"
    [ "$BACKUP_FAULT" != kill ] || kill -KILL "$(cat "$(dirname "$2")/lock/pid")"
    exit 1
fi
exec /usr/bin/tar "$@"
`, { mode: 0o755 });
fs.writeFileSync(path.join(stub, 'rm'), `#!/bin/sh
for item in "$@"; do
    [ -e "$item" ] || continue
    case "\${FAIL_CLEANUP:-}/\${item##*/}" in
        backup/previous.tar|backup/previous.tar.retired|staging/health.after|unpacked/release) exit 1 ;;
    esac
done
exec /bin/rm "$@"
`, { mode: 0o755 });
fs.writeFileSync(init, `#!/bin/sh\necho "$1" >> "${initLog}"\nif [ "$1" = stop ] && [ -f "${tmp}/installer-path" ]; then\n    stage=$(dirname "$(dirname "$(cat "${tmp}/installer-path")")")\n    [ ! -d "$stage" ] || echo "$stage" > "${tmp}/bad-rollback-footprint"\nfi\n[ "$1" != stop ] || [ "\${FAIL_STOP:-0}" != 1 ]\n`, { mode: 0o755 });

const keyPem = path.join(tmp, 'key.pem');
execFileSync(openssl, ['genpkey', '-algorithm', 'ED25519', '-out', keyPem]);
const pub = execFileSync(openssl, ['pkey', '-in', keyPem, '-pubout']).toString()
  .split('\n').filter(l => l && !l.startsWith('-----')).join('');

// Живой «процесс службы» для проверки после установки.
const live = spawnSync('/bin/sh', ['-c', 'sleep 300 >/dev/null 2>&1 & echo $!'], { encoding: 'utf8' }).stdout.trim();
const liveController = spawnSync('/bin/sh', ['-c', 'sleep 300 >/dev/null 2>&1 & echo $!'], { encoding: 'utf8' }).stdout.trim();
const dead = '999999';

// Выпуск: архив с «установщиком», который заменяет файлы и пишет pid-файлы.
function release(id, { installOk = true, pid = live, verifiedWorkspace = false } = {}) {
  const src = path.join(tmp, 'src-' + id);
  fs.mkdirSync(path.join(src, 'scripts'), { recursive: true });
  fs.writeFileSync(path.join(src, 'scripts/install.sh'), `#!/bin/sh
[ "$(LC_ALL=C ls -ldn "$D2K_LOCAL" | cut -c1-10)" = drwx------ ] || exit 1
${verifiedWorkspace ? '# D2K verified update workspace v1\n[ "$1" = --verified-update ] && [ "$2" = "$PPID" ] || exit 1' : '[ "$#" -eq 0 ] || exit 1'}
printf '%s\\n' "$0" > "${tmp}/installer-path"
printf '%s\\n' "$D2K_RELEASE_ID" > "${dir}/release-id"
printf 'binary ${id}\\n' > "${sbin}/d2kd"
printf 'controller ${id}\\n' > "${sbin}/d2kc"
printf 'shadow ${id}\\n' > "${sbin}/d2kshadow"
printf 'fetch ${id}\\n' > "${sbin}/d2kfetch"
printf 'panel ${id}\\n' > "${dir}/panel/index.html"
printf 'handler ${id}\\n' > "${dir}/files/d2k.uc"
printf 'menu ${id}\\n' > "${dir}/files/luci-app-d2k.json"
echo ${pid} > "${dir}/run/d2kd.pid"; echo ${pid === dead ? dead : liveController} > "${dir}/run/d2k.pid"
if [ "\${KILL_INSTALL:-0}" = 1 ]; then
    kill -KILL "$PPID"
    if [ "\${HOLD_ORPHAN:-0}" = 1 ]; then
        sh "${updater}" check >/dev/null 2>&1 && exit 93
        [ -d "$D2K_LOCAL/scripts" ] && echo protected > "${tmp}/orphan-result"
    fi
fi
exit ${installOk ? 0 : 1}
`);
  fs.mkdirSync(path.join(feed, id), { recursive: true });
  const tar = path.join(feed, id, 'd2k-arm64.tar.gz');
  execFileSync('tar', ['-czf', tar, '-C', src, 'scripts']);
  const sum = execFileSync(openssl, ['dgst', '-sha256', '-r', tar]).toString().split(' ')[0];
  const latest = path.join(feed, 'latest/latest.json');
  fs.mkdirSync(path.dirname(latest), { recursive: true });
  fs.writeFileSync(latest, JSON.stringify({ release_id: id, version: id, notes: 'Новое "в" выпуске', assets: { arm64: { sha256: sum } } }) + '\n');
  execFileSync(openssl, ['pkeyutl', '-sign', '-inkey', keyPem, '-rawin', '-in', latest, '-out', latest + '.sig']);
}

const proc = path.join(tmp, 'proc'), runtime = path.join(tmp, 'runtime');
fs.mkdirSync(path.join(proc, 'sys/kernel/random'), { recursive: true });
fs.mkdirSync(runtime);
fs.writeFileSync(path.join(proc, 'sys/kernel/random/boot_id'), 'test-boot\n');
fs.writeFileSync(path.join(proc, 'uptime'), '100.00 0\n');
const heartbeat = path.join(tmp, 'heartbeat.cjs');
fs.writeFileSync(heartbeat, `
const fs = require('node:fs'), path = require('node:path');
const dir=${JSON.stringify(dir)}, proc=${JSON.stringify(proc)}, runtime=${JSON.stringify(runtime)}, sbin=${JSON.stringify(sbin)};
const stage=path.dirname(path.dirname(fs.readFileSync(${JSON.stringify(path.join(tmp,'installer-path'))},'utf8').trim()));
if (fs.existsSync(stage) || !fs.existsSync(path.join(path.dirname(stage),'previous.tar'))) {
 fs.writeFileSync(${JSON.stringify(path.join(tmp, 'bad-health-footprint'))},stage);
}
const mode=process.env.HEALTH_FAULT || '';
const clock=path.join(runtime,'waited');
const pause=Number(process.argv[2]);
const waited=pause ? Number(fs.readFileSync(clock,'utf8'))+pause : 0;
fs.writeFileSync(clock,String(waited));
if(waited>10) process.exit(1);
const release=fs.readFileSync(path.join(dir,'release-id'),'utf8').trim();
const services=[['d2kd','d2kd.pid'],['d2kc','d2k.pid']];
if(mode==='panel-ok') services.push(['d2kpanel','d2k-panel.pid']);
if(mode==='tg-ok'||mode==='tg-stalled') services.push(['d2ktg','d2ktg.pid']);
for (const [name,pidfile] of services) {
 if(name==='d2kpanel'||name==='d2ktg'){
   fs.writeFileSync(path.join(dir,'run',pidfile),String(${process.pid}));
   fs.writeFileSync(path.join(sbin,name),name);
 }
 const pid=fs.readFileSync(path.join(dir,'run',pidfile),'utf8').trim();
 fs.mkdirSync(path.join(proc,pid),{recursive:true});
 const ticks=mode==='restart' && name==='d2kc' && waited>=4 ? 100 : 99;
 fs.writeFileSync(path.join(proc,pid,'stat'),pid+' ('+name+') S '+Array(18).fill('0').join(' ')+' '+ticks+'\\n');
 const exe=path.join(proc,pid,'exe');try {fs.unlinkSync(exe);} catch {}
 fs.symlinkSync(path.join(sbin,name),exe);
 const file=path.join(runtime,name+'.health');
 let stamp=99000;try {stamp=Math.max(99000,Number(fs.readFileSync(file,'utf8').split(' ')[3])+1);} catch {}
 if(mode==='stalled'||(mode==='tg-stalled'&&name==='d2ktg'))stamp=99000;
 if(name==='d2kd' && (mode==='delayed'||mode==='regression')) {
   stamp=waited===0 ? 99000 : 101000;
   if(mode==='regression' && waited>=4) stamp--;
 }
 if(name==='d2kc' && ['delayed','restart','frozen','backwards','regression'].includes(mode)) {
   stamp=99000;
   if((mode==='delayed'||mode==='regression') && waited>=4) stamp+=3197;
   if(mode==='restart' && waited>=4) stamp+=4000;
   if(mode==='backwards' && waited) stamp--;
 }
 if(mode==='stale')stamp=1;
 if(mode==='exe') { fs.unlinkSync(exe); fs.symlinkSync(path.join(dir,'config'),exe); }
 const start=mode==='incarnation'?98:ticks;
 const peer=mode==='peer'?'wrong':release;
 const rid=mode==='release'?'old':release;
 const boot=mode==='boot'?'old-boot':'test-boot';
 const wire=mode==='wire' && name==='d2kc'?27:28;
 const ready=mode==='ready'?0:1;
 fs.writeFileSync(file,'D2KH1 '+pid+' '+start+' '+stamp+' '+boot+' '+rid+' '+wire+' '+(name==='d2kc'?peer:'-')+' '+(name==='d2kc'?1:0)+' '+ready+' 0\\n');
}
`);
fs.writeFileSync(path.join(stub,'sleep'), '#!/bin/sh\n[ "$1" != 1 ] || exec /bin/sleep "$@"\nexec '+JSON.stringify(process.execPath)+' '+JSON.stringify(heartbeat)+' "$1"\n', {mode:0o755});

const env = {
  ...process.env, D2K_PROC_DIR: proc, D2K_RUNTIME_DIR: runtime, D2K_STUB_PATH: stub, D2K_DIR: dir, D2K_SBIN: sbin, D2K_INIT: init,
  D2K_NDM_HOOK: path.join(tmp, 'ndm-hook'), D2K_UPDATE_KEY: pub, D2K_UPDATE_HEALTH_WAIT: '0',
  D2K_UPDATE_LATEST: 'https://example.test/latest', D2K_UPDATE_DOWNLOAD: 'https://example.test',
};
const run = (...args) => spawnSync('/bin/sh', [updater, ...args], { env, encoding: 'utf8' });
const withEnv = (extra, ...args) => spawnSync('/bin/sh', [updater, ...args],
  { env: { ...env, ...extra }, encoding: 'utf8' });
const work = path.join(dir, '.update');
function assertClean(root = work, keep = []) {
  assert.deepEqual(fs.readdirSync(root).sort(), ['latest.json', ...keep].sort());
}
const state = () => JSON.parse(fs.readFileSync(path.join(dir, 'state/update.json'), 'utf8'));
const read = p => fs.readFileSync(p, 'utf8');

try {
  fs.writeFileSync(path.join(dir, 'release-arch'), 'arm64\n');
  fs.writeFileSync(path.join(dir, 'release-id'), 'r1\n');
  fs.writeFileSync(path.join(dir, 'config'), 'MODE=apply\nPANEL_LISTEN=\n');
  const knowledge = '{"domain_observations":[{"proof":"keep"}],"boxes":[{"bindings":["keep"]}]}';
  fs.writeFileSync(path.join(dir, 'state/catalog.json'), knowledge);
  fs.writeFileSync(path.join(dir, 'state/dns-cache'), 'preserve-dns');
  fs.writeFileSync(path.join(sbin, 'd2kd'), 'binary r1\n');
  fs.writeFileSync(path.join(sbin, 'd2kc'), 'controller r1\n');
  fs.writeFileSync(path.join(dir, 'panel/index.html'), 'panel r1\n');
  fs.mkdirSync(path.join(dir, 'files'));
  const handler = path.join(tmp, 'd2k.uc'), menu = path.join(tmp, 'luci-app-d2k.json');
  for (const link of [handler, menu]) fs.symlinkSync(path.join(dir, 'files', path.basename(link)), link);

  // Проверка: подписанный выпуск виден, поддельный — нет.
  release('r2');
  const otherWork = path.join(tmp, 'unrelated');
  fs.mkdirSync(path.join(otherWork, 'release'), { recursive: true });
  const sentinel = path.join(otherWork, 'release', 'retain');
  fs.writeFileSync(sentinel, 'owner');
  fs.symlinkSync(otherWork, work);
  assert.notEqual(run('check').status, 0);
  assert.notEqual(run('install').status, 0);
  const guardStub = path.join(tmp, 'guard-stub');
  fs.mkdirSync(guardStub);
  fs.writeFileSync(path.join(guardStub, 'date'), '#!/bin/sh\n[ "$1" = +%Y%m%d%H%M ] && echo 202612140300 || exec /bin/date "$@"\n', { mode: 0o755 });
  const runNight = () => spawnSync('/bin/sh', [updater, 'run'], {
    env: { ...env, D2K_STUB_PATH: guardStub + ':' + stub }, timeout: 2000, encoding: 'utf8',
  });
  assert.equal(runNight().status, 1);
  assert.deepEqual(fs.readdirSync(otherWork), ['release']);
  assert.equal(read(sentinel), 'owner');
  fs.unlinkSync(work);
  fs.mkdirSync(work, { mode: 0o755 });
  fs.symlinkSync(sentinel, path.join(work, 'night'));
  assert.equal(runNight().status, 1);
  assert.equal(read(sentinel), 'owner');
  fs.unlinkSync(path.join(work, 'night'));
  fs.chmodSync(work, 0o777);
  assert.notEqual(run('check').status, 0);
  fs.chmodSync(work, 0o755);
  fs.writeFileSync(path.join(guardStub, 'ls'), '#!/bin/sh\necho "drwxr-xr-x 2 4294967294 0 64 Jan 1 00:00 work"\n', { mode: 0o755 });
  fs.writeFileSync(path.join(stub, 'stat'), '#!/bin/sh\nexit 127\n', { mode: 0o755 });
  assert.notEqual(withEnv({ D2K_STUB_PATH: guardStub + ':' + stub }, 'check').status, 0);
  assert.deepEqual(fs.readdirSync(work), []);

  // A numeric suffix alone does not identify a stale updater claim.
  const unrelatedClaim = path.join(work, 'lock.' + dead);
  fs.mkdirSync(unrelatedClaim);
  fs.writeFileSync(path.join(unrelatedClaim, 'installer'), dead);
  assert.equal(run('check').status, 0);
  assert.equal(read(path.join(unrelatedClaim, 'installer')), dead);
  fs.rmSync(unrelatedClaim, { recursive: true });
  fs.writeFileSync(path.join(work, 'owner-file'), 'keep');
  assertClean(work, ['owner-file']);
  const priorCheck = state().check_seq;
  assert.ok(Number.isInteger(priorCheck));
  assert.equal(withEnv({ HOLD_FETCH: '1' }, 'check').status, 0);
  assert.equal(state().check_seq, priorCheck + 1);
  assert.equal(read(path.join(tmp, 'concurrent')), 'locked\n');
  assert.notEqual(withEnv({ INTERRUPT_FETCH: '1' }, 'check').status, 0);
  assertClean(work, ['owner-file']);
  fs.unlinkSync(path.join(work, 'owner-file'));
  const legacyLock = path.join(work, 'lock');
  fs.mkdirSync(legacyLock);
  fs.writeFileSync(path.join(legacyLock, 'pid'), live);
  fs.mkdirSync(path.join(work, 'release'));
  assert.notEqual(run('check').status, 0);
  assert.notEqual(run('install').status, 0);
  assert.equal(read(path.join(legacyLock, 'pid')), live);
  assert(fs.existsSync(path.join(work, 'release')));
  fs.writeFileSync(path.join(legacyLock, 'pid'), dead);
  assert.equal(run('check').status, 0);
  assertClean();
  let s = state();
  assert.equal(s.check_ok, true); assert.equal(s.current, 'r1'); assert.equal(s.latest.release_id, 'r2');
  assert.equal(s.latest.notes, 'Новое "в" выпуске');
  fs.appendFileSync(path.join(feed, 'latest/latest.json'), ' ');
  assert.notEqual(run('check').status, 0, 'подделанный latest.json принят');
  s = state();
  assertClean();
  assert.equal(s.check_ok, false); assert.match(s.check_error, /подпись/);
  assert.equal(s.latest.release_id, 'r2', 'прежние проверенные сведения потеряны');

  // Успешная установка: стоит новая версия, копии прежней не остаётся.
  release('r2');
  assert.notEqual(withEnv({ BACKUP_FAULT: 'error' }, 'install').status, 0);
  assertClean();
  assert.equal(withEnv({ BACKUP_FAULT: 'kill' }, 'install').signal, 'SIGKILL');
  assert.equal(read(path.join(sbin, 'd2kd')), 'binary r1\n');
  assert.equal(run('install').status, 0, read(path.join(dir, 'log/update.log')));
  assert.equal(read(path.join(runtime,'waited')), '2');
  assert(!fs.existsSync(path.join(tmp, 'bad-health-footprint')), 'health must run with only the rollback archive');
  s = state();
  assert.equal(s.last_ok, true); assert.equal(s.current, 'r2'); assert.equal(s.busy, '');
  assert.equal(read(path.join(sbin, 'd2kd')), 'binary r2\n');
  assert.equal(read(handler), 'handler r2\n');
  assert.equal(read(menu), 'menu r2\n');
  assert.equal(read(path.join(sbin, 'd2kfetch')), 'fetch r2\n', 'прибор возвращается вместе с контроллером');
  assert(!fs.existsSync(path.join(dir, '.update/previous.tar')), 'копия прежней версии осталась');
  assert(!fs.existsSync(path.join(dir, '.update/release')), 'распакованный выпуск остался');
  assert.equal(run('install').status, 0, 'повтор того же выпуска не сводится к «уже установлен»');
  assert(read(path.join(tmp, 'installer-path')).startsWith(path.join(dir, '.update') + '/'), 'Keenetic: рабочий каталог — /opt/d2k/.update');


  for (const failure of ['backup', 'staging', 'unpacked']) {
    const id = 'clean-' + failure;
    release(id);
    const history = fs.existsSync(initLog) ? read(initLog) : '';
    assert.notEqual(withEnv({ FAIL_CLEANUP: failure }, 'install').status, 0);
    assert.equal(state().current, id);
    assert.equal(state().last_ok, false);
    assert.match(state().last_message, /очист/);
    assert.equal(fs.existsSync(initLog) ? read(initLog) : '', history, 'cleanup failure triggered rollback');
    assert.equal(run('install').status, 0);
    assertClean();
  }
  release('r2-retry', { verifiedWorkspace: true });
  assert.equal(withEnv({ KILL_INSTALL: '1', HOLD_ORPHAN: '1' }, 'install').signal, 'SIGKILL');
  for (let i = 0; i < 50 && !fs.existsSync(path.join(tmp, 'orphan-result')); i++) {
    spawnSync('/bin/sleep', ['0.05']);
  }
  assert.equal(read(path.join(tmp, 'orphan-result')), 'protected\n');
  assert(fs.existsSync(path.join(work, 'previous.tar')));
  assert.equal(run('install').status, 0);
  assertClean();
  release('r2');
  assert.equal(run('install').status, 0);

  const updateLog = path.join(dir, 'log/update.log');
  const offset = read(updateLog).length;
  release('delayed');
  assert.equal(withEnv({HEALTH_FAULT:'delayed'}, 'install').status, 0, 'late controller heartbeat triggered rollback');
  assert.equal(state().current, 'delayed');
  assert.equal(state().bad_release, '');
  assert.equal(read(path.join(runtime,'waited')), '4');
  const delayedLog = read(updateLog).slice(offset);
  assert.match(delayedLog, /d2kc.*не обновился heartbeat за 2 с/);
  assert.deepEqual([...delayedLog.matchAll(/d2kc pid=\d+ start=99 heartbeat=(\d+) wire=28/g)].map(m => m[1]),
    ['99000', '99000', '102197'], 'retain validated samples after cleanup');
  assertClean();
  release('r2');
  assert.equal(run('install').status, 0);

  for (const [fault, reason, waited] of [
    ['regression', /d2kd.*heartbeat.*назад/, 4],
    ['frozen', /d2kc.*heartbeat.*10 с/, 10],
    ['restart', /d2kc.*процесс/, 4],
    ['backwards', /d2kc.*heartbeat.*назад/, 2]
  ]) {
    release('bad-' + fault);
    const from = read(updateLog).length;
    assert.notEqual(withEnv({HEALTH_FAULT:fault}, 'install').status, 0);
    assert.equal(read(path.join(runtime,'waited')), String(waited));
    assert.equal(state().current, 'r2');
    assert.equal(state().bad_release, 'bad-' + fault);
    assert.equal(read(handler), 'handler r2\n', 'rollback must restore the LuCI handler');
    assert.equal(read(menu), 'menu r2\n', 'rollback must restore the LuCI menu');
    assert.match(state().last_message, reason);
    assert.match(read(updateLog).slice(from), reason);
    const result = state().last_message;
    assert.equal(run('check').status, 0);
    assert.equal(state().last_message, result, 'manual check must preserve the rollback reason');
    assertClean();
  }

  for (const [fault, reason] of [
    ['stale', /d2kd.*heartbeat.*10 с/], ['stalled', /d2kd.*heartbeat.*10 с/],
    ['incarnation', /d2kd.*другого процесса/], ['release', /d2kd.*версия службы/],
    ['peer', /d2kc.*версия датапата/], ['exe', /d2kd.*хеш/],
    ['boot', /d2kd.*загрузки/], ['wire', /d2kc.*протокола/], ['ready', /d2kd.*не готова/]
  ]) {
    release('bad-' + fault);
    const outcome = spawnSync('/bin/sh', [updater, 'install'], { env: { ...env, HEALTH_FAULT: fault }, encoding: 'utf8' });
    assert.notEqual(outcome.status, 0, 'unhealthy live PID accepted: ' + fault);
    assert.equal(state().current, 'r2', 'unhealthy release must roll back');
    assert.match(state().last_message, reason, fault);
  }

  for (const [label, config] of [
    ['default-panel', 'MODE=apply\n'],
    ['panel', 'MODE=apply\nPANEL_LISTEN=192.168.1.1:8090\n'],
    ['spaced-panel', "MODE=apply\n  PANEL_LISTEN='192.168.1.1:8090' # enabled\n"],
    ['panel-with-tg', 'MODE=apply\nTG_ENABLED=1\n']
  ]) {
    fs.writeFileSync(path.join(dir, 'config'), config);
    release('missing-optional-' + label);
    assert.notEqual(run('install').status, 0, 'missing enabled panel must roll back: ' + label);
    assert.match(state().last_message, /d2kpanel.*PID/);
    assert.equal(state().current, 'r2');
    fs.writeFileSync(path.join(dir, 'config'), 'MODE=apply\nPANEL_LISTEN=\n');
  }

  // Telegram has its own watchdog. Its absence must not block a repair release.
  for (const [label, setting] of [
    ['panel-ok', 'TG_ENABLED=1'],
    ['missing-tg', 'PANEL_LISTEN=\n  TG_ENABLED=1 # enabled'],
    ['tg-stalled', 'PANEL_LISTEN=\nTG_ENABLED=1'],
    ['tg-ok', 'PANEL_LISTEN=\nTG_ENABLED=1']
  ]) {
    const config = 'MODE=apply\n' + setting + '\n';
    fs.writeFileSync(path.join(dir,'config'), config);
    const id = 'optional-' + label;
    release(id);
    const log = path.join(dir,'log/update.log'), offset = read(log).length;
    assert.equal(withEnv({HEALTH_FAULT:label},'install').status, 0, 'tunnel rolled back ' + id);
    assert.equal(state().current, id);
    assert.equal(state().last_ok, true);
    assert.equal(state().bad_release, '');
    assert.equal(read(path.join(dir,'config')), config);
    assert.equal(/предупреждение.*d2ktg/.test(read(log).slice(offset)), label !== 'tg-ok', label);
    assertClean();
  }
  fs.writeFileSync(path.join(dir,'config'), 'MODE=apply\nPANEL_LISTEN=\n');
  release('r2');
  assert.equal(run('install').status, 0);

  release('bad-stop');
  assert.notEqual(spawnSync('/bin/sh', [updater, 'install'], {
    env: { ...env, HEALTH_FAULT: 'stale', FAIL_STOP: '1' }, encoding: 'utf8'
  }).status, 0);
  assert.equal(read(path.join(sbin, 'd2kd')), 'binary bad-stop\n', 'failed rollback stop must not overwrite running files');
  assert(fs.existsSync(path.join(dir, '.update/previous.tar')), 'failed stop must retain rollback archive');
  const backup = fs.readFileSync(path.join(work, 'previous.tar'));
  assert.notEqual(withEnv({ HEALTH_FAULT: 'stale', FAIL_STOP: '1' }, 'install').status, 0,
    'same release with pending rollback must pass health');
  assert.deepEqual(fs.readFileSync(path.join(work, 'previous.tar')), backup);
  release('bad-retry', { installOk: false });
  assert.notEqual(withEnv({ FAIL_STOP: '1' }, 'install').status, 0);
  assert.deepEqual(fs.readFileSync(path.join(work, 'previous.tar')), backup, 'last usable rollback replaced');
  assert.notEqual(run('install', 'manual').status, 0);
  assert.equal(read(path.join(sbin, 'd2kshadow')), 'shadow r2\n');
  assertClean();

  // Отказ установщика: прежняя версия возвращается целиком.
  release('r3', { installOk: false });
  fs.writeFileSync(initLog, '');
  assert.notEqual(run('install').status, 0);
  s = state();
  assert.equal(s.last_ok, false); assert.equal(s.bad_release, 'r3'); assert.equal(s.current, 'r2');
  assert.match(s.last_message, /установщик.*код 1/);
  assert.equal(read(path.join(sbin, 'd2kd')), 'binary r2\n');
  assert.equal(read(path.join(sbin, 'd2kfetch')), 'fetch r2\n', 'прибор возвращается вместе с контроллером');
  assert.equal(read(path.join(dir, 'panel/index.html')), 'panel r2\n');
  assert.deepEqual(read(initLog).trim().split('\n'), ['stop', 'start']);
  assert(!fs.existsSync(path.join(dir, '.update/previous.tar')));

  // Служба умерла после установки — тоже возврат.
  release('r4', { pid: dead });
  assert.notEqual(run('install').status, 0);
  assert.equal(state().bad_release, 'r4'); assert.equal(read(path.join(sbin, 'd2kd')), 'binary r2\n');
  assert.match(state().last_message, /d2kd.*999999/);
  assert.equal(read(path.join(sbin, 'd2kfetch')), 'fetch r2\n', 'прибор возвращается вместе с контроллером');

  // Не прошедший проверку выпуск ночью не ставится, вручную — да.
  release('r4');
  assert.notEqual(run('install').status, 0, 'ночная установка повторила плохой выпуск');
  assert.equal(read(path.join(sbin, 'd2kd')), 'binary r2\n');
  assert.equal(read(path.join(sbin, 'd2kfetch')), 'fetch r2\n', 'прибор возвращается вместе с контроллером');
  assert.equal(run('install', 'manual').status, 0);
  assert.equal(state().current, 'r4');

  // Тумблер пишет AUTOUPDATE в config и не трогает прочее.
  assert.equal(run('auto', 'off').status, 0);
  assert.equal(state().auto, false);
  assert.equal(read(path.join(dir, 'config')), 'MODE=apply\nPANEL_LISTEN=\nAUTOUPDATE=0\n');
  assert.equal(run('auto', 'on').status, 0);
  assert.equal(read(path.join(dir, 'config')), 'MODE=apply\nPANEL_LISTEN=\nAUTOUPDATE=1\n');
  assert.equal(state().auto, true);
  for (const value of ['24:00','9:02','00:60','01:00x','']) assert.notEqual(run('time',value).status,0);
  assert.equal(run('time','23:59').status,0);
  assert.equal(state().auto_time,'23:59');
  assert.equal(run('time','default').status,0);
  assert.equal(state().auto_time,'');
  // Тумблер выключает ночную установку и у УЖЕ ИДУЩЕГО цикла (поле 10.10.2026):
  // run читал AUTOUPDATE один раз при старте, и «auto off» без перезапуска
  // цикла не мешал ночью поставить выпуск. Час — из файла, запуск установки —
  // запись вызова start-stop-daemon.
  {
    const clock = path.join(tmp, 'clock'); fs.mkdirSync(clock);
    const hour = path.join(tmp, 'hour'); fs.writeFileSync(hour, '202612141200\n');
    const ssd = path.join(tmp, 'ssd.log');
    fs.writeFileSync(path.join(clock, 'date'),
      `#!/bin/sh\n[ "$1" = +%Y%m%d%H%M ] && exec cat "${hour}"\nexec /bin/date "$@"\n`, { mode: 0o755 });
    fs.writeFileSync(path.join(clock, 'start-stop-daemon'),
      `#!/bin/sh
echo "$*" >> "${ssd}"
case $(wc -l < "${ssd}" | tr -d ' ') in
  1) echo 202612150810 > "${hour}"; exit 1 ;;
  2) exit 0 ;; # daemon detached, but exec failed
esac
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done
shift
exec /bin/sh "${updater}" "$@"
`, { mode: 0o755 });
    const nightEnv = { ...env, D2K_STUB_PATH: `${clock}:${stub}`, D2K_UPDATE_TICK: '1' };
    const wait = ms => spawnSync('/bin/sleep', [String(ms / 1000)]);
    const stale = path.join(work, 'health.after');
    const retained = path.join(work, 'previous.tar');
    const nightPath = path.join(work, 'night');
    const trustedLatest = read(path.join(work, 'latest.json'));
    const gateBeforeCleanup = read(path.join(tmp, 'gate.log'));
    fs.writeFileSync(stale, 'legacy health');
    fs.writeFileSync(retained, 'needed rollback');
    fs.writeFileSync(nightPath, 'yesterday');
    fs.mkdirSync(legacyLock);
    fs.writeFileSync(path.join(legacyLock, 'pid'), live);
    const startLoop = () => require('node:child_process').spawn('/bin/sh', [updater, 'run'], { env: nightEnv, stdio: 'ignore' });
    let loop = startLoop();
    try {
      wait(1200);
      assert.equal(read(stale), 'legacy health', 'legacy installer is still active');
      fs.rmSync(legacyLock, { recursive: true });
      // The cleanup child unlinks health.after before it releases both locks.
      // The next command must still succeed on its first attempt.
      const cleanupBusy = () => fs.readdirSync(work).some(name => /^lock(?:\.\d+)?$/.test(name));
      for (let i = 0; i < 20 && (fs.existsSync(stale) || cleanupBusy()); i++) wait(100);
      assert(!fs.existsSync(stale), 'scheduler must clean legacy staging on the next tick');
      assert(!cleanupBusy(), 'scheduler cleanup must release its claim before auto off');
      assert.equal(read(retained), 'needed rollback');
      assert.equal(read(nightPath), 'yesterday');
      assert.equal(read(path.join(work, 'latest.json')), trustedLatest);
      assert.equal(read(path.join(tmp, 'gate.log')), gateBeforeCleanup, 'startup cleanup downloaded a manifest');
      fs.unlinkSync(retained);
      fs.unlinkSync(nightPath);
      assert.equal(spawnSync('/bin/sh', [updater, 'auto', 'off'], { env: nightEnv }).status, 0);
      fs.writeFileSync(hour, '202612140300\n');
      for (let i = 0; i < 40 && !fs.existsSync(path.join(dir, '.update/night')); i++) wait(250);
      wait(1500);
      assert(fs.existsSync(path.join(dir, '.update/night')), 'ночной цикл не дошёл до окна 03:00');
      assert(!fs.existsSync(ssd), 'auto off не остановил ночную установку у идущего цикла');
      assert.match(read(path.join(dir, 'log/update.log')), /проверка: последний выпуск/,
        'при выключенной установке цикл не сделал ночную проверку');
      for (let i=0; i<30 && state().busy; i++) wait(100);
      assert.equal(run('time','08:09').status,0);
      assert.equal(run('auto','on').status,0);
      assert.equal(state().auto_time,'08:09');
      fs.writeFileSync(hour,'202612150308\n');wait(1400);
      assert(!fs.existsSync(ssd));
      const before = state().install_seq;
      fs.writeFileSync(hour,'202612150809\n');
      for(let i=0;i<30 && !fs.existsSync(ssd);i++)wait(100);
      assert.equal(read(nightPath).trim(),'20261214','отказ запуска не должен занимать день');
      for(let i=0;i<70 && state().install_seq===before;i++)wait(100);
      wait(1200);
      assert.equal(read(ssd).trim().split('\n').length,3);
      assert.equal(read(nightPath).trim(),'20261215');
      assert.equal(state().install_seq,before+1);
      assert.match(read(path.join(dir,'log/update.log')), /не удалось запустить автообновление/);
      // A delayed duplicate must not repeat the installation after the lock is free.
      const args = read(ssd).trim().split('\n').at(-1).split(' -- ')[1].split(' ');
      assert.equal(spawnSync('/bin/sh',[updater,...args],{env:nightEnv}).status,0);
      assert.equal(state().install_seq,before+1);
      assert.equal(run('time','default').status,0);
      // A busy updater must not consume the default window, even after a restart.
      fs.mkdirSync(legacyLock);
      fs.writeFileSync(path.join(legacyLock,'pid'),live);
      fs.writeFileSync(hour,'202612160315\n');
      for(let i=0;i<40 && read(ssd).trim().split('\n').length<4;i++)wait(100);
      assert(read(ssd).trim().split('\n').length>=4);
      wait(300);
      assert.equal(read(nightPath).trim(),'20261215');
      loop.kill('SIGTERM');
      wait(1200);
      fs.rmSync(legacyLock,{recursive:true});
      loop = startLoop();
      for(let i=0;i<70 && state().install_seq===before+1;i++)wait(100);
      assert.equal(read(nightPath).trim(),'20261216');
      assert.equal(state().install_seq,before+2);
      for(let i=0;i<30 && fs.lstatSync(legacyLock,{throwIfNoEntry:false});i++)wait(100);
    } finally {
      loop.kill('SIGTERM');
    }
    assert.equal(run('auto', 'on').status, 0);
  }
  // OpenWrt без USB (07.10.2026): /opt — флеш корня. Архив, распаковка и
  // копия прежней версии (~20 МБ) — в RAM, а не на флеш.
  {
    const ram = path.join(tmp, 'ram');
    const owrtRelease = path.join(tmp, 'openwrt_release'); fs.writeFileSync(owrtRelease, "DISTRIB_ID='OpenWrt'\n");
    const dfStub = path.join(tmp, 'dfstub'); fs.mkdirSync(dfStub);
    const df = (mnt) => fs.writeFileSync(path.join(dfStub, 'df'), `#!/bin/sh\necho 'Filesystem 1024-blocks Used Available Capacity Mounted on'\necho "/dev/root 100 10 90 10% ${mnt}"\n`, { mode: 0o755 });
    const owrt = { ...env, D2K_STUB_PATH: `${dfStub}:${stub}`, D2K_OPENWRT_RELEASE: owrtRelease, D2K_UPDATE_RAM: ram };
    df('/');
    release('r5');
    assert.equal(spawnSync('/bin/sh', [updater, 'install'], { env: owrt, encoding: 'utf8' }).status, 0);
    assert(read(path.join(tmp, 'installer-path')).startsWith(ram + '/'), 'OpenWrt без USB: выпуск должен распаковываться в RAM');
    assert(!fs.existsSync(path.join(ram, 'previous.tar')) && !fs.existsSync(path.join(ram, 'release')), 'в RAM не осталось копий');
    assertClean(ram);
    df('/opt');
    release('r6');
    assert.equal(spawnSync('/bin/sh', [updater, 'install'], { env: owrt, encoding: 'utf8' }).status, 0);
    assert(read(path.join(tmp, 'installer-path')).startsWith(path.join(dir, '.update') + '/'), 'OpenWrt с USB под /opt: рабочий каталог на USB');
  }
  // Проводник на VPS: проверка выпуска сперва идёт через него, а когда он
  // недоступен — напрямую, без отказа.
  const gateLog = path.join(feed, '..', 'gate.log');
  fs.rmSync(gateLog, { force: true });
  assert.equal(run('check').status, 0);
  assert.match(read(gateLog), /^http:\/\/109\.120\.146\.246:9444 https:\/\/example\.test\/.*latest\.json$/m,
    'перечень выпуска сперва через проводник');
  fs.rmSync(gateLog, { force: true });
  assert.equal(spawnSync('/bin/sh', [updater, 'check'], { env: { ...env, GATE_DOWN: '1' }, encoding: 'utf8' }).status, 0,
    'упавший проводник не мешает проверке выпуска');
  assert.equal(state().check_ok, true);
  assert.match(read(gateLog), /latest\.json/, 'попытка через проводник была и при его отказе');
  assert.equal(spawnSync('/bin/sh', [updater, 'check'], { env: { ...env, D2K_GATE: '' }, encoding: 'utf8' }).status, 0);
  assert.equal(read(path.join(dir, 'state/catalog.json')), knowledge);
  assert.equal(read(path.join(dir, 'state/dns-cache')), 'preserve-dns');
  assert(!fs.existsSync(path.join(tmp, 'bad-health-footprint')));
  assert(!fs.existsSync(path.join(tmp, 'bad-rollback-footprint')));
  console.log('d2k-update: heartbeat identity/progress, stop failure, knowledge retention, signature, install, health rollback, bad release, toggle, VPS gate: PASS');
} finally {
  try { process.kill(Number(live)); } catch (_) {}
  try { process.kill(Number(liveController)); } catch (_) {}
  if (!process.env.KEEP) fs.rmSync(tmp, { recursive: true, force: true }); else console.log(tmp);
}
