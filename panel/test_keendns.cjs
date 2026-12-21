/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
const assert = require('node:assert/strict');
const net = require('node:net');
const fs = require('node:fs');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const dir = fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(), 'd2k-kdns-'));
const name = 'd2k.home.keenetic.pro';
const origin = 'https://' + name;
async function reserve() {
  const server = net.createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server;
}
function request(port, host, source, path = '/api/control/stop', extra = '') {
  return new Promise((resolve, reject) => {
    const s = net.createConnection(port, '127.0.0.1');
    s.setTimeout(2000, () => s.destroy(new Error('timeout')));
    let reply = '';
    s.on('error', reject);
    s.on('data', data => { reply += data; });
    s.on('end', () => resolve(Number(reply.split(' ')[1])));
    s.on('connect', () => s.write((source === null ? 'GET ' : 'POST ') + path +
      ' HTTP/1.1\r\nHost: ' + host + '\r\n' + (source ? 'Origin: ' + source + '\r\n' : '') +
      extra + 'Content-Length: 0\r\n\r\n'));
  });
}
async function main() {
  const a = await reserve(), b = await reserve();
  const lan = a.address().port, remote = b.address().port;
  a.close(); b.close();
  fs.writeFileSync(dir + '/stub', '#!/bin/sh\necho "$1" >> "$0.calls"\n', {mode: 0o700});
  fs.writeFileSync(dir+'/ndmc', '#!/bin/sh\ncat "$0.rules"\n',{mode:0o700});
  const rules = (port,auth) => 'ip http proxy d2k\n    upstream http 127.0.0.1 '+port+'\n    domain ndns\n'+(auth?'    auth\n':'')+'!\n';
  fs.writeFileSync(dir+'/ndmc.rules',rules(remote,true));
  for (const value of ['', '*.' + name, name]) {
    fs.writeFileSync(dir + '/config', 'PANEL_LISTEN=127.0.0.1:' + lan + '\n' +
      (value ? 'PANEL_KEENDNS=' + value + ':' + remote + '\n' : ''));
    const child = spawn('./d2kpanel', ['serve','--config',dir+'/config','--service',dir+'/stub',
      '--state-dir',dir,'--assets','../internal/web/assets'], {stdio:'inherit',env:{...process.env,PATH:dir+':'+process.env.PATH}});
    try {
      for (let i=0; i<50; ++i) {
        try { assert.equal(await request(lan,'localhost',null,'/'),200); break; }
        catch(e) { if (e.code !== 'ECONNREFUSED' || i===49) throw e; }
        await new Promise(r=>setTimeout(r,30));
      }
      assert.equal(await request(lan,name,origin),403);
      if (value !== name) {
        await assert.rejects(request(remote,name,null,'/'),{code:'ECONNREFUSED'});
        continue;
      }
      const proof='X-D2K-Panel: 1\r\nSec-Fetch-Site: same-origin\r\n';
      const access='/api/access?restrict';
      assert.equal(await request(remote,name,'',access,proof),200);
      assert.equal(await request(lan,'localhost',null,'/api/status'),403);
      assert.equal(await request(remote,name,origin,'/api/access?open'),200);
      assert.equal(await request(lan,'localhost',null,'/api/status'),200);
      assert.equal(await request(remote,name,'',access,proof+'Sec-Fetch-Site: cross-site\r\n'),403);
      assert.equal(await request(remote,name,'',access,'Sec-Fetch-Site: cross-site\r\nX-D2K-Panel: 1\r\n'),403);
      assert.equal(await request(remote,name,origin+'.invalid',access,proof),403);
      fs.writeFileSync(dir+'/ndmc.rules',rules(remote,false));
      assert.equal(await request(remote,name,null,'/'),403);
      fs.writeFileSync(dir+'/ndmc.rules',rules(remote,true));
      assert.equal(await request(remote,name,null,'/'),200);
      assert.equal(await request(remote,'127.0.0.1:'+remote,null,'/api/status'),200);
      assert.equal(await request(remote,name+'.invalid',null,'/'),403);
      for (const p of ['/api/control/stop','/api/policies','/api/diagnostics?download']) {
        for (const o of ['', 'null','http://'+name,origin+'.invalid',origin+':444'])
          assert.equal(await request(remote,name,o,p,'X-Forwarded-Proto: https\r\n'),403);
      }
      assert.equal(await request(remote,name,origin,undefined,'Origin: https://other.invalid\r\n'),403);
      assert.equal(await request(remote,name,origin,undefined,'Host: other.invalid\r\n'),403);
      assert.equal(fs.existsSync(dir + '/stub.calls'), false);
      assert.equal(await request(remote,name,origin),202);
      for (let i=0; i<50 && !fs.existsSync(dir + '/stub.calls'); ++i)
        await new Promise(r=>setTimeout(r,30));
      assert.equal(fs.readFileSync(dir + '/stub.calls','utf8').trim(),'engine-stop');
      assert.equal(await request(lan,name,origin),403);
    } finally {
      if (child.exitCode === null) { const done = once(child,'exit'); child.kill(); await done; }
    }
  }
  // Same port, separate address. No PANEL_KEENDNS and no LAN exposure in CI.
  fs.writeFileSync(dir+'/config','PANEL_LISTEN=[::1]:'+lan+'\n');
  fs.writeFileSync(dir+'/ndmc.rules',rules(lan,true));
  const child=spawn('./d2kpanel',['serve','--config',dir+'/config','--service',dir+'/stub',
    '--state-dir',dir,'--assets','../internal/web/assets'],{stdio:'inherit',env:{...process.env,PATH:dir+':'+process.env.PATH}});
  try {
    for(let i=0;i<50;i++) {
      try { assert.equal(await request(lan,name,null,'/'),200); break; }
      catch(e) { if(e.code!=='ECONNREFUSED'||i===49) throw e; }
      await new Promise(r=>setTimeout(r,30));
    }
    const proof='X-D2K-Panel: 1\r\nSec-Fetch-Site: same-origin\r\n';
    const access='/api/access?open';
    assert.equal(await request(lan,name,origin,access),200);
    assert.equal(await request(lan,'127.0.0.1:'+lan,origin,access,proof),200);
    for (const port of ['8443','5083','5443','65083']) {
      const external = name + ':' + port;
      assert.equal(await request(lan,external,null,'/'),200);
      assert.equal(await request(lan,external,'https://'+external,access,proof),200);
      assert.equal(await request(lan,'127.0.0.1:'+lan,'https://'+external,access,proof),200);
    }
    assert.equal(await request(lan,name+':8443',origin+':5443',access,proof),403);
    assert.equal(await request(lan,name+':8443',origin,access,proof),403);
    assert.equal(await request(lan,'127.0.0.1:'+lan,origin+':8443',access),403);
    for (const suffix of [':0',':444',':8443:443',':8443/path',':8443@other.invalid'])
      assert.equal(await request(lan,'127.0.0.1:'+lan,origin+suffix,access,proof),403);
    assert.equal(await request(lan,name,'',access,proof),200);
    assert.equal(await request(lan,name,'https://other.home.keenetic.pro',access,proof),403);
    assert.equal(await request(lan,name,'null',access,proof),403);
    assert.equal(await request(lan,name,'',access),403);
    assert.equal(await request(lan,name+'.invalid',null,'/'),403);
    fs.writeFileSync(dir+'/ndmc.rules',rules(remote,true)+rules(lan,false));
    assert.equal(await request(lan,name,null,'/api/status'),403);
  } finally {
    if (child.exitCode===null) {const done=once(child,'exit');child.kill();await done;}
  }
  // Main listener, no dedicated proxy socket. Restrict ordinary LAN access.
  fs.writeFileSync(dir+'/config.keendns-only','');
  fs.writeFileSync(dir+'/config','PANEL_LISTEN=0.0.0.0:'+lan+'\n');
  fs.writeFileSync(dir+'/ndmc.rules',rules(lan,true));
  const auto=spawn('./d2kpanel',['serve','--config',dir+'/config','--service',dir+'/stub',
    '--state-dir',dir,'--assets','../internal/web/assets'],{stdio:'inherit',env:{...process.env,PATH:dir+':'+process.env.PATH}});
  try {
    const backend='127.0.0.1:'+lan;
    for(let i=0;i<50;i++) {
      try { assert.equal(await request(lan,backend,null,'/'),200); break; }
      catch(e) { if(e.code!=='ECONNREFUSED'||i===49) throw e; }
      await new Promise(r=>setTimeout(r,30));
    }
    const status=await (await fetch('http://'+backend+'/api/status')).json();
    assert.equal(status.snapshot.keendns,true);
    assert.equal(status.snapshot.keendns_only,true);
    const proof='X-D2K-Panel: 1\r\nSec-Fetch-Site: same-origin\r\n';
    assert.equal(await request(lan,backend,origin,'/api/control/update-check',proof),202);
    fs.writeFileSync(dir+'/ndmc.rules',rules(lan,false));
    assert.equal(await request(lan,backend,origin,'/api/control/update-check',proof),403);
    assert.equal(await request(lan,backend,null,'/api/status'),403);
  } finally {
    if (auto.exitCode===null) {const done=once(auto,'exit');auto.kill();await done;}
  }
}
main().finally(()=>fs.rmSync(dir,{recursive:true,force:true}));
