#!/usr/bin/env node
// Claude Code PreToolUse hook: reads the hook input on stdin and, for a risky
// Bash command, prints a decision ("ask" or "deny") with the reason.
// Safe commands print nothing, so Claude Code's normal permission flow decides.
// Set COMMAND_GUARD_OFF=1 to turn it off for a session.
import { classify } from './guard.mjs';

let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { input += c; });
process.stdin.on('end', () => {
	if (process.env.COMMAND_GUARD_OFF === '1') return;
	let data;
	try { data = JSON.parse(input); } catch { return; } // not hook input: stay out of the way
	if (data.tool_name !== 'Bash') return;
	const r = classify(data.tool_input?.command);
	if (r.level === 'ok') return;
	process.stdout.write(JSON.stringify({
		hookSpecificOutput: {
			hookEventName: 'PreToolUse',
			permissionDecision: r.level,
			permissionDecisionReason: `command-guard (${r.rule}): this command ${r.reason}.${r.level === 'deny' ? ' Blocked; run it yourself if you really mean it.' : ' Check it before allowing.'}`,
		},
	}) + '\n');
});
