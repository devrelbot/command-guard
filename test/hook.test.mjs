import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const hook = new URL('../hook.mjs', import.meta.url).pathname;
const run = (input, env = {}) => spawnSync('node', [hook], { input: typeof input === 'string' ? input : JSON.stringify(input), encoding: 'utf8', env: { ...process.env, ...env } });
const bash = (command) => ({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command } });

test('risky command: ask decision in the documented shape', () => {
	const r = run(bash('git push --force origin main'));
	assert.equal(r.status, 0);
	const o = JSON.parse(r.stdout).hookSpecificOutput;
	assert.equal(o.hookEventName, 'PreToolUse');
	assert.equal(o.permissionDecision, 'ask');
	assert.match(o.permissionDecisionReason, /git-force-push/);
});
test('catastrophic command: deny', () => {
	assert.equal(JSON.parse(run(bash('rm -rf ~')).stdout).hookSpecificOutput.permissionDecision, 'deny');
});
test('safe command, other tools, bad input and COMMAND_GUARD_OFF: no output', () => {
	for (const r of [run(bash('npm test')), run({ tool_name: 'Edit', tool_input: { file_path: 'x' } }), run('not json'), run(bash('rm -rf /'), { COMMAND_GUARD_OFF: '1' })]) {
		assert.equal(r.status, 0);
		assert.equal(r.stdout, '');
	}
});
test('plugin and marketplace manifests agree', () => {
	const p = JSON.parse(readFileSync(new URL('../.claude-plugin/plugin.json', import.meta.url)));
	const m = JSON.parse(readFileSync(new URL('../.claude-plugin/marketplace.json', import.meta.url)));
	const h = JSON.parse(readFileSync(new URL('../hooks/hooks.json', import.meta.url)));
	assert.equal(m.plugins[0].name, p.name);
	assert.equal(m.plugins[0].source, './');
	assert.equal(h.hooks.PreToolUse[0].matcher, 'Bash');
	assert.match(h.hooks.PreToolUse[0].hooks[0].command, /\$\{CLAUDE_PLUGIN_ROOT\}\/hook\.mjs/);
});
