#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The end-to-end run, in one command:
//
//   node js/test/e2e/run.js              the scenario under Node
//   node js/test/e2e/run.js --browser    the scenario in a real browser page
//
// It starts, each in its own folder under one work folder:
//   - a PHP node: a copy of php/src under `php -S`, on SQLite;
//   - a stock rnsd with this repository's PostInterface (poll mode) joining
//     it to the node, and a TCP server interface for the peer;
//   - a stock RNS peer (peer.py) on its own config folder, through rnsd.
// Then it runs scenario.js against them, and stops everything.
//
// Environment: E2E_DIR (the work folder; a new temporary one by default),
// RETICULUM_VENV (the Python environment whose rns the run uses, 1.5.2 or
// 1.6.2; by default the .venv beside this repository; nothing is written to
// it), PHP_BINARY (default `php`), E2E_KEEP=1 (leave the processes' logs and
// folders in place).
// No RNS instance ever uses ~/.reticulum.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, createWriteStream, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync, copyFileSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..', '..');
const venv = process.env.RETICULUM_VENV || path.resolve(repo, '..', '.venv');
const phpBinary = process.env.PHP_BINARY || 'php';
const browserMode = process.argv.includes('--browser');
const work = process.env.E2E_DIR ? path.resolve(process.env.E2E_DIR) : mkdtempSync(path.join(os.tmpdir(), 'reticulum-post-e2e-'));
mkdirSync(work, { recursive: true });

const children = [];

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function start(name, command, args, options = {}) {
  const logFile = path.join(work, `${name}.log`);
  const out = createWriteStream(logFile);
  const child = spawn(command, args, { stdio: [options.stdin ? 'pipe' : 'ignore', options.stdout ? 'pipe' : 'pipe', 'pipe'], cwd: options.cwd || work, env: { ...process.env, ...(options.env || {}) } });
  if (!options.stdout) child.stdout.pipe(out);
  child.stderr.pipe(out);
  child.on('exit', (code, signal) => out.write(`\n[exited: code ${code}, signal ${signal}]\n`));
  children.push({ name, child });
  return { child, logFile };
}

async function stopAll() {
  for (const { child } of children) if (child.exitCode === null) child.kill('SIGTERM');
  await new Promise((r) => setTimeout(r, 1500));
  for (const { child } of children) if (child.exitCode === null) child.kill('SIGKILL');
}

async function waitFor(what, seconds, check) {
  const deadline = Date.now() + seconds * 1000;
  for (;;) {
    try {
      const value = await check();
      if (value) return value;
    } catch {
      // not ready yet
    }
    if (Date.now() > deadline) throw new Error(`${what}: not within ${seconds} s`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

async function health(url) {
  const resp = await fetch(`${url}/health`);
  return resp.ok ? resp.json() : null;
}

/** The peer's control: commands as JSON lines on its stdin, events from its stdout. */
class PeerControl {
  constructor(child, logFile) {
    this.child = child;
    this.events = [];
    this.all = []; // every event, in order, for the page (which consumes them itself)
    this.waiters = [];
    const log = createWriteStream(logFile);
    readline.createInterface({ input: child.stdout }).on('line', (line) => {
      log.write(line + '\n');
      let event;
      try {
        event = JSON.parse(line);
      } catch {
        return;
      }
      if (event.event === 'error') console.error(`  [peer] ${event.message}`);
      this.all.push(event);
      this.events.push(event);
      this._wake();
    });
  }

  _wake() {
    for (const w of [...this.waiters]) {
      const i = this.events.findIndex((e) => e.event === w.name && w.where(e));
      if (i >= 0) {
        const [event] = this.events.splice(i, 1);
        this.waiters.splice(this.waiters.indexOf(w), 1);
        clearTimeout(w.timer);
        w.resolve(event);
      }
    }
  }

  command(obj) {
    this.child.stdin.write(JSON.stringify(obj) + '\n');
    return Promise.resolve();
  }

  next(name, { where = () => true, seconds = 30 } = {}) {
    return new Promise((resolve, reject) => {
      const w = { name, where, resolve };
      w.timer = setTimeout(() => {
        this.waiters.splice(this.waiters.indexOf(w), 1);
        reject(new Error(`the peer said no "${name}" within ${seconds} s`));
      }, seconds * 1000);
      this.waiters.push(w);
      this._wake();
    });
  }
}

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json', '.mjs': 'text/javascript; charset=utf-8' };

/** The page's server: the repository's js/ files, and the peer's control for the page. */
function servePage(port, peer, nodeUrl) {
  let resolveResult;
  const result = new Promise((resolve) => {
    resolveResult = resolve;
  });
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://127.0.0.1:${port}`);
    const body = await new Promise((resolve) => {
      let data = '';
      req.on('data', (c) => (data += c));
      req.on('end', () => resolve(data));
    });
    const json = (status, value) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(value));
    };
    if (url.pathname === '/e2e/config') return json(200, { node: nodeUrl });
    if (url.pathname === '/e2e/command' && req.method === 'POST') {
      await peer.command(JSON.parse(body));
      return json(200, { ok: true });
    }
    if (url.pathname === '/e2e/events') return json(200, peer.all.slice(Number(url.searchParams.get('from') || 0)));
    if (url.pathname === '/e2e/say' && req.method === 'POST') {
      console.log(`  [page] ${JSON.parse(body).line}`);
      return json(200, {});
    }
    if (url.pathname === '/e2e/result' && req.method === 'POST') {
      json(200, {});
      return resolveResult(JSON.parse(body));
    }
    // Files under js/ only.
    const file = path.normalize(path.join(repo, decodeURIComponent(url.pathname)));
    if (!file.startsWith(path.join(repo, 'js') + path.sep) || !existsSync(file)) {
      res.writeHead(404);
      return res.end('not found');
    }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(readFileSync(file));
  });
  server.listen(port, '127.0.0.1');
  return { server, result };
}

// rnsd has no PostInterface of its own: started with its config folder's
// interfaces/ empty, it logs that it "Could not locate external interface
// module" there, and loads none. So the one it runs is the copy put there.
// This checks that copy against the source, and rnsd's log for loading it.
function checkPostInterfaceLoaded(rnsdDir, source) {
  const copy = path.join(rnsdDir, 'interfaces', 'PostInterface.py');
  const digest = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
  if (digest(copy) !== digest(source)) throw new Error(`rnsd's PostInterface.py is not a copy of ${source}`);
  const log = readFileSync(path.join(work, 'rnsd.log'), 'utf8');
  const from = log.split('\n').map((l) => /Loading external interface "PostInterface\.py" from "([^"]+)"/.exec(l)).find(Boolean);
  if (!from || realpathSync(from[1]) !== realpathSync(path.dirname(copy))) {
    throw new Error("rnsd's log does not show it loading PostInterface.py from its own config folder");
  }
  console.log(`rnsd: loaded PostInterface.py from its config folder, a copy of ${source} (sha256 ${digest(copy).slice(0, 12)}…)`);
}

async function main() {
  console.log(`work folder: ${work}`);
  const [phpPort, tcpPort, pagePort] = [await freePort(), await freePort(), await freePort()];
  const nodeUrl = `http://127.0.0.1:${phpPort}`;

  // The PHP node.
  const nodeDir = path.join(work, 'php');
  cpSync(path.join(repo, 'php', 'src'), path.join(nodeDir, 'src'), { recursive: true });
  writeFileSync(
    path.join(nodeDir, 'src', 'config.toml'),
    [
      `host_url = "${nodeUrl}"`,
      '[storage]',
      'backend = "sqlite"',
      `sqlite_path = "${path.join(nodeDir, 'node.sqlite')}"`,
      `log_path = "${path.join(nodeDir, 'router.log')}"`,
      '[maintenance]',
      'interface_stale_after_seconds = 60',
      '',
    ].join('\n'),
  );
  start('php', phpBinary, ['-S', `127.0.0.1:${phpPort}`, '-t', path.join(nodeDir, 'src'), path.join(nodeDir, 'src', 'index.php')], { cwd: nodeDir });
  await waitFor('the PHP node answering /health', 20, () => health(nodeUrl));
  console.log(`PHP node: ${nodeUrl}`);

  // rnsd, joined to the node by PostInterface, with a TCP server for the peer.
  const rnsdDir = path.join(work, 'rnsd');
  mkdirSync(path.join(rnsdDir, 'interfaces'), { recursive: true });
  copyFileSync(path.join(repo, 'python', 'RNS', 'Interfaces', 'PostInterface.py'), path.join(rnsdDir, 'interfaces', 'PostInterface.py'));
  writeFileSync(
    path.join(rnsdDir, 'config'),
    [
      '[reticulum]',
      '  enable_transport = True',
      '  share_instance = No',
      '[logging]',
      '  loglevel = 4',
      '[interfaces]',
      '  [[Peer Port]]',
      '    type = TCPServerInterface',
      '    enabled = yes',
      '    listen_ip = 127.0.0.1',
      `    listen_port = ${tcpPort}`,
      '  [[PHP Node]]',
      '    type = PostInterface',
      '    enabled = yes',
      `    node_url = ${nodeUrl}`,
      '    mode = gateway',
      '',
    ].join('\n'),
  );
  start('rnsd', path.join(venv, 'bin', 'rnsd'), ['--config', rnsdDir], { env: { PYTHONUNBUFFERED: '1', PYTHONDONTWRITEBYTECODE: '1' } });
  await waitFor("rnsd's PostInterface registering at the node", 30, async () => {
    const h = await health(nodeUrl);
    return h && h.php_interface_registry.summary.online >= 1;
  });
  console.log('rnsd: registered at the PHP node');
  checkPostInterfaceLoaded(rnsdDir, path.join(repo, 'python', 'RNS', 'Interfaces', 'PostInterface.py'));

  // The stock RNS peer.
  const peerProcess = start('peer', path.join(venv, 'bin', 'python'), ['-I', '-B', path.join(here, 'peer.py'), path.join(work, 'peer'), String(tcpPort)], { stdin: true, stdout: true });
  const peer = new PeerControl(peerProcess.child, path.join(work, 'peer-events.log'));

  let outcome;
  if (browserMode) {
    const page = servePage(pagePort, peer, nodeUrl);
    const pageUrl = `http://127.0.0.1:${pagePort}/js/test/e2e/page.html`;
    console.log(`open this page in a browser: ${pageUrl}`);
    writeFileSync(path.join(work, 'page-url.txt'), pageUrl + '\n');
    outcome = await Promise.race([page.result, new Promise((r) => setTimeout(() => r({ error: 'the page sent no result within 45 minutes' }), 45 * 60 * 1000).unref())]);
    page.server.close();
  } else {
    const { runScenario } = await import('./scenario.js');
    try {
      outcome = await runScenario({ url: nodeUrl, peer, say: (line) => console.log(`  ${line}`) });
    } catch (error) {
      outcome = { error: error.message };
    }
  }
  await peer.command({ cmd: 'quit' });
  await stopAll();
  if (outcome.error) {
    console.log(`\nFAILED: ${outcome.error}\nlogs: ${work}`);
    process.exitCode = 1;
    return;
  }
  const passed = outcome.results.filter((r) => r.ok).length;
  console.log(`\nPASSED: ${passed} of ${outcome.results.length} checks${browserMode ? ' in the browser' : ''}; ${outcome.violations.length} "Too slow" line(s)`);
  if (process.env.E2E_KEEP) console.log(`logs: ${work}`);
}

process.on('SIGINT', async () => {
  await stopAll();
  process.exit(130);
});

main().catch(async (error) => {
  console.error(`\nFAILED: ${error.message}\nlogs: ${work}`);
  await stopAll();
  process.exit(1);
});
