#!/usr/bin/env node
// Check a command by hand: node cli.mjs 'git push --force origin main'
// Prints the level and reason; exits 0 for ok, 1 for ask, 2 for deny.
import { classify } from './guard.mjs';

const cmd = process.argv.slice(2).join(' ');
if (!cmd) { console.error("usage: node cli.mjs '<command>'"); process.exit(64); }
const r = classify(cmd);
console.log(r.level === 'ok' ? 'ok' : `${r.level} (${r.rule}): ${r.reason}`);
process.exit({ ok: 0, ask: 1, deny: 2 }[r.level]);
