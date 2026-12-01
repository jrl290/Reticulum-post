#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Copies the parts of @noble/curves that X25519 and Ed25519 need, with the
// parts of @noble/hashes they use, into reticulum/vendor/ (RETICULUM_BEHAVIOUR.md
// §2.2), and writes reticulum/vendor/noble.json, which pins every file.
//
//   npm pack @noble/curves@1.9.7 @noble/hashes@1.8.0
//   mkdir curves hashes
//   tar -xzf noble-curves-1.9.7.tgz -C curves
//   tar -xzf noble-hashes-1.8.0.tgz -C hashes
//   node tools/vendor_noble.mjs curves/package hashes/package          # write
//   node tools/vendor_noble.mjs curves/package hashes/package --check  # compare
//
// The files are the packages' own ES modules (esm/), byte for byte, with one
// change: the imports that name @noble/hashes by package name are made
// relative, because a module worker has no import map to resolve a package
// name. Each changed import is listed in noble.json.

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CURVES_VERSION = '1.9.7';
const HASHES_VERSION = '1.8.0';
// The npm tarballs' integrity, as npm publishes it (`npm view <package>@<version> dist.integrity`).
const CURVES_INTEGRITY = 'sha512-gbKGcRUYIjA3/zCCNaWDciTMFI0dCkvou3TL8Zmy5Nc7sJ47a0jtOeZoTaMxkuqRo9cRhjOdZJXegxYE5FN/xw==';
const HASHES_INTEGRITY = 'sha512-jCs9ldd7NwzpgXDIf6P3+NrHh9/sD6CQdxHyjQI+h/6rDNo88ypBxxz45UDuZHz9r3tNz7N/VInSVoVdtXEI4A==';
const VENDOR = join(dirname(fileURLToPath(import.meta.url)), '..', 'reticulum', 'vendor');

// What ed25519.js imports, and what those import in turn.
const FILES = {
  'noble-curves': ['ed25519.js', 'utils.js', 'abstract/curve.js', 'abstract/edwards.js', 'abstract/hash-to-curve.js', 'abstract/modular.js', 'abstract/montgomery.js'],
  'noble-hashes': ['sha2.js', '_md.js', '_u64.js', 'utils.js', 'crypto.js'],
};

// Every import that names a package, and the file it becomes. @noble/hashes'
// own `@noble/hashes/crypto` is its browser module, `crypto.js` (its package
// map gives `cryptoNode.js` to Node, which has `globalThis.crypto` too).
const REWRITES = {
  'noble-curves/ed25519.js': { '@noble/hashes/sha2.js': '../noble-hashes/sha2.js', '@noble/hashes/utils.js': '../noble-hashes/utils.js' },
  'noble-curves/utils.js': { '@noble/hashes/utils.js': '../noble-hashes/utils.js' },
  'noble-hashes/utils.js': { '@noble/hashes/crypto': './crypto.js' },
};

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function packageOf(dir, name, version) {
  const meta = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  if (meta.name !== name || meta.version !== version) throw new Error(`${dir} is ${meta.name}@${meta.version}, not ${name}@${version}`);
  if (meta.license !== 'MIT') throw new Error(`${name}@${version} is not under the MIT licence`);
  return meta;
}

// The import specifiers a module names, from its import and export-from
// statements, which noble's build puts each on a line of its own.
export function importsOf(text) {
  const found = [];
  for (const line of text.split('\n')) {
    const m = /^(?:import|export)\b[^'"]*\bfrom\s*(['"])([^'"]+)\1/.exec(line) || /^import\s*(['"])([^'"]+)\1/.exec(line);
    if (m) found.push(m[2]);
  }
  return found;
}

function vendoredText(source, path) {
  let text = source;
  const rewrites = REWRITES[path] || {};
  for (const [from, to] of Object.entries(rewrites)) {
    const lines = text.split('\n');
    let changed = 0;
    for (let i = 0; i < lines.length; i += 1) {
      if (!/^(?:import|export)\b/.test(lines[i])) continue;
      for (const q of ["'", '"']) {
        if (lines[i].includes(`${q}${from}${q}`)) {
          lines[i] = lines[i].replace(`${q}${from}${q}`, `${q}${to}${q}`);
          changed += 1;
        }
      }
    }
    if (!changed) throw new Error(`${path} has no import of ${from}`);
    text = lines.join('\n');
  }
  const left = importsOf(text).filter((s) => !s.startsWith('./') && !s.startsWith('../'));
  if (left.length) throw new Error(`${path} still imports ${left.join(', ')}`);
  return text;
}

function build(curvesDir, hashesDir) {
  const curves = packageOf(curvesDir, '@noble/curves', CURVES_VERSION);
  packageOf(hashesDir, '@noble/hashes', HASHES_VERSION);
  if (curves.dependencies?.['@noble/hashes'] !== HASHES_VERSION) throw new Error(`@noble/curves@${CURVES_VERSION} asks for @noble/hashes ${curves.dependencies?.['@noble/hashes']}`);
  const out = new Map();
  const manifest = {
    about: 'The parts of @noble/curves that X25519 and Ed25519 need, and the parts of @noble/hashes they use (RETICULUM_BEHAVIOUR.md §2.2). Made by tools/vendor_noble.mjs from the packages\' esm/ folders; only the imports listed under `changed` differ from them.',
    packages: {
      '@noble/curves': { version: CURVES_VERSION, licence: 'MIT', tarball: CURVES_INTEGRITY, folder: 'noble-curves' },
      '@noble/hashes': { version: HASHES_VERSION, licence: 'MIT', tarball: HASHES_INTEGRITY, folder: 'noble-hashes' },
    },
    files: {},
    changed: {},
  };
  for (const [folder, dir] of [['noble-curves', curvesDir], ['noble-hashes', hashesDir]]) {
    for (const name of FILES[folder]) {
      const path = `${folder}/${name}`;
      const source = readFileSync(join(dir, 'esm', name), 'utf8');
      const text = vendoredText(source, path);
      out.set(path, text);
      manifest.files[path] = sha256(Buffer.from(text));
      if (text !== source) manifest.changed[path] = { upstreamSha256: sha256(Buffer.from(source)), imports: REWRITES[path] };
    }
    const licence = readFileSync(join(dir, 'LICENSE'));
    out.set(`${folder}/LICENSE`, licence.toString('utf8'));
    manifest.files[`${folder}/LICENSE`] = sha256(licence);
  }
  // Every relative import resolves to a file copied here.
  for (const [path, text] of out) {
    if (!path.endsWith('.js')) continue;
    for (const spec of importsOf(text)) {
      const target = new URL(spec, `file:///v/${path}`).pathname.slice(3);
      if (!out.has(target)) throw new Error(`${path} imports ${spec}, which is not copied`);
    }
  }
  out.set('noble.json', `${JSON.stringify(manifest, null, 2)}\n`);
  return out;
}

function main() {
  const args = process.argv.slice(2);
  const check = args.includes('--check');
  const [curvesDir, hashesDir] = args.filter((a) => a !== '--check');
  if (!curvesDir || !hashesDir) {
    console.error('usage: node tools/vendor_noble.mjs <@noble/curves package folder> <@noble/hashes package folder> [--check]');
    process.exit(2);
  }
  const out = build(curvesDir, hashesDir);
  let differ = 0;
  for (const [path, text] of out) {
    const target = join(VENDOR, path);
    if (check) {
      if (!existsSync(target) || readFileSync(target, 'utf8') !== text) {
        console.error(`differs: reticulum/vendor/${path}`);
        differ += 1;
      }
      continue;
    }
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, text);
  }
  if (check) {
    console.log(differ ? `${differ} file(s) differ` : `reticulum/vendor/ matches @noble/curves@${CURVES_VERSION} and @noble/hashes@${HASHES_VERSION}`);
    process.exit(differ ? 1 : 0);
  }
  console.log(`wrote ${out.size} files to reticulum/vendor/`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
