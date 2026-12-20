/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

"use strict";
const assert=require("node:assert/strict");
const vm=require("node:vm"),fs=require("node:fs");
const src=fs.readFileSync(__dirname+"/../internal/web/assets/diagnostics.js","utf8");
async function test() {
  let click,downloads=0,requests=0;
  const button={addEventListener:(event,fn)=>{click=fn;}}, status={};
  const document={
    getElementById:id=>id==="diagnostic-download"?button:status,
    body:{appendChild(){}},
    createElement:()=>({click(){assert.equal(this.download,"d2k-logs.txt");downloads++;},remove(){}})
  };
  vm.runInNewContext(src,{document,URL,setTimeout:fn=>fn(),fetch:async(url,o)=>{
    assert.equal(url,"/api/diagnostics?download");
    assert.equal(o.headers["X-D2K-Panel"],"1");
    assert.equal(o.method,"POST");
    requests++;
    if(requests===2) throw new Error("disconnect");
    return new Response(requests===1?"data":"<html>",{headers:{"Content-Type":requests===1?"text/plain":"text/html"}});
  }});
  assert.equal(requests,0);
  await Promise.all([click(),click()]);
  assert.equal(downloads,1);
  for(let i=0;i<2;i++){
    await click();
    assert.match(status.textContent,/Не удалось/);
    assert.equal(button.disabled,false);
    assert.equal(downloads,1);
  }
  console.log("log download UI PASS");
}
test().catch(e=>{console.error(e);process.exitCode=1;});
