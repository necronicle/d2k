/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { spawn } = require('node:child_process');

const controller = process.env.D2K_TEST_BINARY || path.resolve(__dirname, '../core/d2kc');
const runner = process.env.D2K_TEST_RUNNER || '';
const runnerArgs = (process.env.D2K_TEST_RUNNER_ARGS || '').split(/\s+/).filter(Boolean);

let VALID = 0;
const releaseId = process.env.D2K_TEST_RELEASE_ID || 'dev';

async function trial(version, legacy = false, peerRelease = releaseId) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'd2k-greet-'));
  const socket = path.join(dir, 'ctl.sock');
  let peer, child, deadline;
  let prematureBytes = 0;
  const server = net.createServer(connection => {
    peer = connection;
    connection.on('error', () => {});
    connection.on('data', b => { prematureBytes += b.length; });
    if (version !== null) {
      const keySize = legacy ? 13 : 38;
      const release = Buffer.from(legacy ? '' : peerRelease);
      const frame = Buffer.alloc(6 + keySize + 6 + (legacy ? 0 : 1 + release.length));
      frame.writeUInt32BE(frame.length - 4, 0);
      frame.writeUInt16BE(0x000A, 4); // D2K_EV_PROTO (checked against the header below)
      if (!legacy) frame[6] = 4;
      frame.writeUInt16BE(version, 6 + keySize);
      frame.writeUInt32BE(8192, 8 + keySize);
      if (!legacy) {
        frame[12 + keySize] = release.length;
        release.copy(frame, 13 + keySize);
      }
      connection.write(frame);
    }
  });
  try {
    await new Promise(resolve => server.listen(socket, resolve));
    const args = ['--control', socket, '--catalog', path.join(dir, 'catalog.json')];
    child = runner
      ? spawn(runner, [...runnerArgs, controller, ...args])
      : spawn(controller, args);
    let output = '';
    child.stdout.on('data', b => { output += b; });
    child.stderr.on('data', b => { output += b; });
    const result = await new Promise(resolve => {
      deadline = setTimeout(() => {
        child.kill('SIGTERM');
        resolve({ timeout: true });
      }, 3500);
      child.on('close', code => resolve({ code }));
    });
    clearTimeout(deadline);
    if (version === VALID && !legacy && peerRelease === releaseId) {
      assert.equal(result.timeout, true, `valid peer rejected: ${output}`);
      assert.match(output, /d2kc: запущен/, `controller stayed alive without completing startup: ${output}`);
    } else {
      assert.equal(result.timeout, undefined, `controller accepted missing/incompatible greeting: ${output}`);
      assert.equal(result.code, 1, output);
    }
    assert.equal(prematureBytes, 0, 'commands must not precede protocol validation');
  } finally {
    clearTimeout(deadline);
    if (child && child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await new Promise(resolve => child.once('close', resolve));
    }
    if (peer) peer.destroy();
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

(async () => {
  const headerPath = process.env.D2K_PROTOCOL_HEADER ||
    path.resolve(__dirname, '../datapath/include/d2k_ctl.h');
  const header = fs.readFileSync(headerPath, 'utf8');
  assert.match(header, /#define D2K_EV_PROTO\s+0x000A/);
  // Действующая версия — из заголовка, а не числом в тесте: тест с
  // зашитой «4» отвергал собственный датапат с версии 5.
  const versionPath = process.env.D2K_VERSION_HEADER ||
    path.resolve(path.dirname(headerPath), '../../runtime/d2k_protocol.h');
  // Older release fixtures kept the definition in the event header.
  const versionPattern = /#define D2K_CTL_PROTO_VERSION\s+(\d+)/;
  const m = header.match(versionPattern) ||
    fs.readFileSync(versionPath, 'utf8').match(versionPattern);
  assert.ok(m, 'D2K_CTL_PROTO_VERSION not found');
  VALID = Number(m[1]);
  await trial(null);
  await trial(VALID - 1);
  await trial(VALID - 1, true);
  await trial(VALID, false, 'wrong-release');
  await trial(VALID);
  console.log('controller refuses silent and incompatible datapaths before any command: pass');
})().catch(e => { console.error(e); process.exitCode = 1; });
