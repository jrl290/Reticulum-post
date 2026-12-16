#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Writes reticulum/stamp_search.js: the inner loop of the stamp searches for
// announces and path requests (RETICULUM_BEHAVIOUR.md §13.2, §13.4), with
// every round and schedule word of SHA-256 written out.
//
//   node tools/make_stamp_search.mjs           # write
//   node tools/make_stamp_search.mjs --check   # compare with the file
//
// A search's candidates differ only in a counter, word 9 of the last block
// (stamps.js). On an M1 under Node 26.11, a search tried about 5.8
// million candidates a second with the rounds written out, and 3.3 million
// with them in a loop. The code is written out here, ahead of time, rather
// than made with new Function() when the page loads, which a
// Content-Security-Policy without 'unsafe-eval' forbids. Besides writing out
// the rounds, it works out once per call everything that does not depend on
// the counter: the schedule words and sums that do not reach it, and
// K[t] + W[t] where W[t] is fixed. The rounds before word 9 come worked out
// (stamps.js).

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { K } from '../reticulum/sha256.js';

const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', 'reticulum', 'stamp_search.js');
/** The word of the last block that holds the counter: inside the 14-byte stamp after an announce's 90 bytes of material, and after a path request's 32. */
export const COUNTER_WORD = 9;

const rotr = (x, n) => `((${x} >>> ${n}) | (${x} << ${32 - n}))`;
const sigma0 = (x) => `(${rotr(x, 7)} ^ ${rotr(x, 18)} ^ (${x} >>> 3))`;
const sigma1 = (x) => `(${rotr(x, 17)} ^ ${rotr(x, 19)} ^ (${x} >>> 10))`;
const bigSigma0 = (x) => `(${rotr(x, 2)} ^ ${rotr(x, 13)} ^ ${rotr(x, 22)})`;
const bigSigma1 = (x) => `(${rotr(x, 6)} ^ ${rotr(x, 11)} ^ ${rotr(x, 25)})`;
const choose = (e, f, g) => `((${e} & ${f}) ^ (~${e} & ${g}))`;
const majority = (a, b, c) => `((${a} & ${b}) ^ (${a} & ${c}) ^ (${b} & ${c}))`;

/** The source of reticulum/stamp_search.js. */
export function generate() {
  const before = []; // worked out once per call
  const inside = []; // worked out for every counter value
  const fixed = new Map(); // name -> true when it does not depend on the counter

  // A sum of terms: the fixed ones are added up once, before the loop.
  let hoisted = 0;
  const sum = (name, terms) => {
    const still = terms.filter((t) => !t.fixed).map((t) => t.expr);
    const once = terms.filter((t) => t.fixed).map((t) => t.expr);
    if (still.length === 0) {
      before.push(`  const ${name} = (${once.join(' + ')}) | 0;`);
      fixed.set(name, true);
      return;
    }
    if (once.length > 1) {
      const part = `k${hoisted++}`;
      before.push(`  const ${part} = (${once.join(' + ')}) | 0;`);
      still.push(part);
    } else {
      still.push(...once);
    }
    inside.push(`    const ${name} = (${still.join(' + ')}) | 0;`);
    fixed.set(name, false);
  };
  const term = (expr, ...names) => ({ expr, fixed: names.every((n) => fixed.get(n)) });

  for (let i = 0; i < 16; i++) {
    if (i === COUNTER_WORD) continue;
    before.push(`  const w${i} = w[${i}];`);
    fixed.set(`w${i}`, true);
  }
  fixed.set(`w${COUNTER_WORD}`, false);
  for (let t = 16; t < 64; t++) {
    sum(`w${t}`, [term(sigma1(`w${t - 2}`), `w${t - 2}`), term(`w${t - 7}`, `w${t - 7}`), term(sigma0(`w${t - 15}`), `w${t - 15}`), term(`w${t - 16}`, `w${t - 16}`)]);
  }

  // The working variables after round r are a<r>, b = a<r-1>, c = a<r-2>,
  // d = a<r-3>, e = e<r>, f = e<r-1>, g = e<r-2>, h = e<r-3>, so a round
  // names two new values and moves none. Before the counter's round they are
  // the state the caller kept.
  const a = (r) => (r >= COUNTER_WORD ? `a${r}` : `m${COUNTER_WORD - 1 - r}`);
  const e = (r) => (r >= COUNTER_WORD ? `e${r}` : `m${COUNTER_WORD + 3 - r}`);
  for (let i = 0; i < 8; i++) {
    before.push(`  const m${i} = mid[${i}];`);
    fixed.set(`m${i}`, true);
  }
  for (let t = COUNTER_WORD; t < 64; t++) {
    sum(`t${t}`, [
      term(e(t - 4), e(t - 4)),
      term(bigSigma1(e(t - 1)), e(t - 1)),
      term(choose(e(t - 1), e(t - 2), e(t - 3)), e(t - 1), e(t - 2), e(t - 3)),
      { expr: String(K[t]), fixed: true },
      term(`w${t}`, `w${t}`),
    ]);
    sum(`s${t}`, [term(bigSigma0(a(t - 1)), a(t - 1)), term(majority(a(t - 1), a(t - 2), a(t - 3)), a(t - 1), a(t - 2), a(t - 3))]);
    sum(`a${t}`, [term(`t${t}`, `t${t}`), term(`s${t}`, `s${t}`)]);
    if (t < 63) sum(`e${t}`, [term(a(t - 4), a(t - 4)), term(`t${t}`, `t${t}`)]); // a63 is the last value read
  }

  return `// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Written by tools/make_stamp_search.mjs: change that, and run it again,
// rather than this file. It is the inner loop of the stamp searches for
// announces and path requests (RETICULUM_BEHAVIOUR.md §13.2, §13.4;
// stamps.js), SHA-256's rounds written out.

/** The word of the last block that holds the counter: bytes 10 to 13 of an announce's stamp, 4 to 7 of a path request's. */
export const COUNTER_WORD = ${COUNTER_WORD};

/**
 * Tries up to \`count\` values of the counter, word ${COUNTER_WORD} of the last
 * block, from \`job.counter\`: \`w\` holds the block's other words, \`mid\` the
 * working variables after the rounds before word ${COUNTER_WORD}, \`first\` the first
 * word of the state the block starts from. Stops at the first value whose
 * product's first word is at most \`top\` (unsigned), setting \`job.found\`
 * and \`job.hit\`. Leaves the next value in \`job.counter\` and gives the
 * number tried.
 */
export function searchSlice(w, mid, first, top, job, count) {
${before.join('\n')}
  let counter = job.counter;
  for (let tries = 1; ; tries++) {
    const w${COUNTER_WORD} = counter;
${inside.join('\n')}
    if (((first + a63) | 0) >>> 0 <= top) {
      job.found = true;
      job.hit = counter;
      job.counter = (counter + 1) | 0;
      return tries;
    }
    counter = (counter + 1) | 0;
    if (tries === count) {
      job.counter = counter;
      return tries;
    }
  }
}
`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const source = generate();
  if (process.argv.includes('--check')) {
    if (readFileSync(OUT, 'utf8') !== source) {
      console.error(`${OUT} differs from what tools/make_stamp_search.mjs writes`);
      process.exit(1);
    }
    console.log('reticulum/stamp_search.js is what the generator writes');
  } else {
    writeFileSync(OUT, source);
    console.log(`wrote ${OUT}`);
  }
}
