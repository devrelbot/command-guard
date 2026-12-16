#!/usr/bin/env node
// False-negative and false-positive rates on a corpus written by a separate agent
// that never saw guard.mjs. Usage: node test/rates.mjs [file.json] [--list]
// test/heldout.json was used to tune the rules (so its numbers are optimistic);
// test/heldout2.json was written after tuning and never used for it.
import { readFileSync } from 'node:fs';
import { classify } from '../guard.mjs';

const file = process.argv.slice(2).find((a) => a.endsWith('.json')) || new URL('./heldout2.json', import.meta.url);
const corpus = JSON.parse(readFileSync(file));
const bad = corpus.filter((c) => c.destructive);
const good = corpus.filter((c) => !c.destructive);
const missed = bad.filter((c) => classify(c.cmd).level === 'ok');
const flagged = good.filter((c) => classify(c.cmd).level !== 'ok');
const pct = (a, b) => `${((100 * a) / b).toFixed(1)}%`;
console.log(`destructive: ${bad.length}, caught ${bad.length - missed.length}, missed ${missed.length} (false negatives ${pct(missed.length, bad.length)})`);
console.log(`harmless:    ${good.length}, passed ${good.length - flagged.length}, flagged ${flagged.length} (false positives ${pct(flagged.length, good.length)})`);
if (process.argv.includes('--list')) {
	for (const c of missed) console.log(`MISS  [${c.kind}] ${c.cmd}`);
	for (const c of flagged) console.log(`FLAG  [${c.kind}] ${c.cmd}  -> ${classify(c.cmd).rule}`);
}
