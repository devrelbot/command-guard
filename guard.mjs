// command-guard: classify a shell command as "deny", "ask" or "ok".
//
// It parses the command line the way a shell would (quotes, &&, ||, ;, |,
// $(...), backticks, heredocs), checks every command it finds, including
// the ones inside substitutions, `bash -c`, `ssh host "..."`, `docker exec`,
// and scripts written and then run in the same command. Rules are per program,
// so `git commit -m "rm -rf /"` or `grep -r "DROP TABLE" .` are not flagged.
//
// It is a speed bump, not a sandbox: anything it can't see (a script file
// written earlier, a shell function, a variable whose value it doesn't know,
// obfuscated text) passes. See the README's "Known gaps".

import { posix } from 'node:path';

const SUB = '\u0000'; // placeholder for a $(...) / `...` / <(...) inside a word

// ---------------------------------------------------------------- parsing

// Index just past the ")" that closes the "(" at cmd[start], skipping quotes.
function closeParen(cmd, start) {
	let depth = 0;
	let q = null;
	for (let i = start; i < cmd.length; i++) {
		const c = cmd[i];
		if (q) { if (c === q) q = null; else if (c === '\\' && q === '"') i++; continue; }
		if (c === "'" || c === '"') q = c;
		else if (c === '\\') i++;
		else if (c === '(') depth++;
		else if (c === ')' && --depth === 0) return i + 1;
	}
	return cmd.length;
}

const SEPARATORS = ['&&', '||', ';;', ';', '|&', '|', '&', '\n', '(', ')'];

// Split into segments: { words, op, subs, heredoc }.
export function segments(cmd) {
	const out = [];
	let words = [];
	let subs = [];
	let word = '';
	let inWord = false;
	let quote = null;
	let heredocs = [];
	const endWord = () => { if (inWord) words.push(word); word = ''; inWord = false; };
	const endSeg = (op) => {
		endWord();
		if (words.length || subs.length) out.push({ words, op, subs });
		else if (out.length && op === '|') out[out.length - 1].op = op;
		words = []; subs = [];
	};
	const takeSub = (inner) => { subs.push(inner); word += SUB; inWord = true; };
	for (let i = 0; i < cmd.length; i++) {
		const c = cmd[i];
		if (quote === "'") { if (c === "'") quote = null; else word += c; continue; }
		if (quote === '"') {
			if (c === '"') quote = null;
			else if (c === '\\' && i + 1 < cmd.length && '"\\$`\n'.includes(cmd[i + 1])) { if (cmd[i + 1] !== '\n') word += cmd[i + 1]; i++; }
			else if (c === '$' && cmd[i + 1] === '(') { const e = closeParen(cmd, i + 1); takeSub(cmd.slice(i + 2, e - 1)); i = e - 1; }
			else if (c === '`') { const e = cmd.indexOf('`', i + 1); takeSub(cmd.slice(i + 1, e < 0 ? cmd.length : e)); i = e < 0 ? cmd.length : e; }
			else word += c;
			continue;
		}
		if (c === "'" || c === '"') { quote = c; inWord = true; continue; }
		if (c === '\\' && i + 1 < cmd.length) { if (cmd[i + 1] !== '\n') { word += cmd[i + 1]; inWord = true; } i++; continue; }
		if ((c === '$' || c === '<' || c === '>') && cmd[i + 1] === '(' && !(c === '>' && inWord)) {
			const e = closeParen(cmd, i + 1); takeSub(cmd.slice(i + 2, e - 1)); i = e - 1; continue;
		}
		if (c === '`') { const e = cmd.indexOf('`', i + 1); takeSub(cmd.slice(i + 1, e < 0 ? cmd.length : e)); i = e < 0 ? cmd.length : e; continue; }
		if (c === '#' && !inWord) { while (i < cmd.length && cmd[i] !== '\n') i++; i--; continue; }
		if (cmd.startsWith('<<<', i)) { endWord(); words.push('<<<'); i += 2; continue; }
		if (c === '<' && cmd[i + 1] === '<') {
			endWord();
			i += 2;
			if (cmd[i] === '-') i++;
			while (cmd[i] === ' ' || cmd[i] === '\t') i++;
			let d = '';
			while (i < cmd.length && !/[\s;&|<>()]/.test(cmd[i])) { if (cmd[i] !== '"' && cmd[i] !== "'") d += cmd[i]; i++; }
			i--;
			if (d) heredocs.push(d);
			continue;
		}
		if (c === '\n' && heredocs.length) {
			// A heredoc body is input to the segment, not commands: keep it on the segment.
			endSeg('\n');
			const target = out[out.length - 1];
			for (const d of heredocs) {
				const lines = [];
				let j = i + 1;
				while (j <= cmd.length) {
					const nl = cmd.indexOf('\n', j);
					const line = cmd.slice(j, nl < 0 ? cmd.length : nl);
					j = nl < 0 ? cmd.length + 1 : nl + 1;
					if (line.trim() === d) break;
					lines.push(line);
				}
				if (target) target.heredoc = (target.heredoc ? target.heredoc + '\n' : '') + lines.join('\n');
				i = j - 1;
			}
			heredocs = [];
			continue;
		}
		// `2>&1`, `&>file`, `>&2` are redirects, not the & operator.
		if (c === '&' && (cmd[i - 1] === '>' || cmd[i + 1] === '>')) { word += c; inWord = true; continue; }
		const sep = SEPARATORS.find((s) => cmd.startsWith(s, i));
		if (sep) { endSeg(sep); i += sep.length - 1; continue; }
		if (/\s/.test(c)) { endWord(); continue; }
		word += c; inWord = true;
	}
	endSeg(null);
	return out;
}

// ---------------------------------------------------------------- helpers

const KEYWORDS = new Set(['{', '}', '!', 'if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', 'time', 'case', 'esac', 'function', 'coproc']);
const SKIP_SEGMENT = new Set(['for', 'select', 'in']);
// Wrapper programs and which of their flags take a value; `pos` = positionals to skip after flags.
const WRAPPERS = {
	sudo: { v: ['-u', '-g', '-h', '-p', '-C', '-D', '-r', '-t', '-U', '-T'] }, doas: { v: ['-u', '-C'] },
	env: { v: ['-u', '-C', '--unset', '--chdir'] }, exec: { v: ['-a'] }, nohup: {}, setsid: {}, command: {}, builtin: {},
	time: {}, nice: { v: ['-n'] }, ionice: { v: ['-c', '-n', '-p'] }, stdbuf: { v: ['-i', '-o', '-e'] }, caffeinate: { v: ['-t', '-w'] },
	xargs: { v: ['-d', '-a', '-n', '-I', '-L', '-P', '-s', '-E', '--delimiter', '--arg-file', '--max-args', '--max-procs', '--replace'] },
	timeout: { v: ['-s', '-k', '--signal', '--kill-after'], pos: 1 }, watch: { v: ['-n', '--interval'] },
	flock: { v: ['-w', '-E', '--timeout'], pos: 1 }, chroot: { v: ['--userspec', '--groups'], pos: 1 }, busybox: {},
	npx: { v: ['-p', '--package'] }, bunx: { v: ['-p', '--package'] }, pnpx: {}, unbuffer: {}, 'with-contenv': {},
};
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'ash', 'busybox']);
const INTERPRETERS = new Set([...SHELLS, 'python', 'python3', 'node', 'perl', 'ruby', 'php', 'deno', 'bun']);

const base = (w) => (w || '').split('/').pop();
const has = (args, ...flags) => args.some((a) => flags.includes(a));
const shortFlag = (args, ch) => args.some((a) => /^-[A-Za-z]+$/.test(a) && a.includes(ch));
const positional = (args) => args.filter((a) => !a.startsWith('-'));
const dynamic = (w) => w.includes(SUB) || w.startsWith('$') || /^\{.*,.*\}$/.test(w) || /[?*[]/.test(w);

// Positional words, skipping flags and the values of flags that take one.
function positionals(args, valueFlags = []) {
	const out = [];
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === '--') { out.push(...args.slice(i + 1)); break; }
		if (a.startsWith('-')) { if (valueFlags.includes(a)) i++; continue; }
		out.push(a);
	}
	return out;
}

function unwrap(words) {
	let i = 0;
	let sudo = false;
	while (i < words.length) {
		const w = words[i];
		if (KEYWORDS.has(w)) { i++; continue; }
		if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) { i++; continue; }
		const b = base(w);
		// `pnpm dlx x`, `yarn dlx x`, `pnpm exec x`, `bundle exec x`, `uv run x`, `poetry run x`
		if ((['pnpm', 'yarn'].includes(b) && ['dlx', 'exec'].includes(words[i + 1])) || (b === 'bundle' && words[i + 1] === 'exec') || (['uv', 'poetry', 'pipenv'].includes(b) && words[i + 1] === 'run') || (b === 'bun' && words[i + 1] === 'x')) { i += 2; continue; }
		const spec = WRAPPERS[b];
		if (!spec) break;
		if (b === 'sudo' || b === 'doas') sudo = true;
		i++;
		while (i < words.length && words[i].startsWith('-') && words[i] !== '-') {
			const f = words[i++];
			if (f === '--') break;
			if ((spec.v || []).includes(f)) i++;
		}
		if (b === 'timeout' && /^\d/.test(words[i] || '')) i++;
		else if (spec.pos) i += spec.pos;
	}
	const rest = words.slice(i);
	return { prog: base(rest[0]), raw: rest[0] || '', args: rest.slice(1), sudo };
}

const norm = (t) => {
	t = t.replace(/\/\*$/, '/');
	if (dynamic(t) && !/^(~|\$\{?HOME)/.test(t)) return t;
	let s = t.replace(/\/\*$/, '/').replace(/\/+$/, '') || '/';
	if (s.startsWith('/')) s = posix.normalize(s);
	else if (!s.startsWith('~') && !s.startsWith('$')) s = posix.normalize(s);
	else s = s.replace(/\/\.$/, '');
	return s.replace(/\/$/, '') || '/';
};
const ROOTISH = /^(\/|\/\*|~|~\/\*|\$\{?HOME(:\?)?\}?|\$\{HOME:\?[^}]*\}|\/(Users|home|root|etc|usr|var|bin|sbin|lib|lib64|opt|System|Library|Applications|boot|dev|proc|sys|private|srv|mnt|Volumes)(\/\*)?)$/;
const rootish = (t) => ROOTISH.test(norm(t)) || ROOTISH.test(t);
const BUILD = /(^|\/)(node_modules|dist|build|out|\.next|\.nuxt|\.svelte-kit|\.astro|\.wrangler|\.vercel|\.netlify|\.serverless|\.expo|\.angular|\.docusaurus|\.output|\.vite|\.parcel-cache|\.turbo|\.cache|\.sass-cache|\.nyc_output|htmlcov|coverage|storybook-static|target|__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.hypothesis|\.tox|\.venv|venv|env|tmp|\.tmp|temp|[^/]*\.egg-info|\.gradle|\.dart_tool|DerivedData|Pods|\.terraform|\.eslintcache|\.DS_Store|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|Podfile\.lock|poetry\.lock|Gemfile\.lock|composer\.lock|Cargo\.lock|uv\.lock)$/;
const TEMP = /^(\/tmp\/|\/private\/tmp\/|\/var\/folders\/|\$\{?TMPDIR\}?\/?|\$\{?RUNNER_TEMP\}?\/)/;
const disposable = (t) => { const n = norm(t); return !n.includes('..') && (BUILD.test(n) || (TEMP.test(t) && TEMP.test(n.startsWith('/') ? n + '/' : t))); };
const IMPORTANT = /(^|\/)(\.env(\.[\w.-]+)?|\.git\/[^/]+.*|\.ssh\/.+|id_[a-z0-9_]+|authorized_keys|known_hosts|\.(bash|zsh)rc|\.profile|\.gitconfig|[^/]+\.(pem|key|p12|kdbx|sqlite3?|db))$|^\/etc\//;

// Destructive SQL, Mongo and Redis, with string literals removed first.
function sqlDanger(text) {
	const t = text.replace(/'(?:[^']|'')*'/g, "''");
	if (/\.(dropDatabase|drop)\s*\(\s*\)|\.(deleteMany|remove)\s*\(\s*\{\s*\}\s*\)/.test(t)) return true;
	if (/^\s*(flushall|flushdb)\b/i.test(t)) return true;
	return t.split(';').some((s) => {
		if (/\bdrop\s+(table|database|schema|view|materialized\s+view|index|user|role|keyspace|collection|owned|extension)\b/i.test(s)) return true;
		if (/\btruncate\s+(table\s+)?[\w."`]+/i.test(s) && !/\btruncate\s*\(/i.test(s)) return true;
		if (/\balter\s+table\b[\s\S]*\bdrop\b/i.test(s)) return true;
		const noWhere = !/\bwhere\b/i.test(s) || /\bwhere\s+(1\s*=\s*1|true|1)\s*$/i.test(s.trim());
		if (/^\s*delete\s+from\b/i.test(s) && noWhere) return true;
		if (/^\s*update\s+[\w."`]+\s+set\b/i.test(s) && noWhere) return true;
		return false;
	});
}
const SQL_PROGS = new Set(['psql', 'mysql', 'mariadb', 'sqlite3', 'duckdb', 'clickhouse-client', 'clickhouse', 'mongosh', 'mongo', 'cockroach', 'snowsql', 'bq', 'cqlsh', 'redis-cli', 'turso', 'supabase', 'pscale', 'sqlcmd', 'wrangler', 'neonctl', 'litecli', 'pgcli', 'mycli']);
const DELETE_CODE = /shutil\.rmtree|os\.(remove|unlink|rmdir|removedirs)\b|\.unlink\(|\.rmdir\(|\brmSync\b|\brmdirSync\b|\bunlinkSync\b|fs\.rm\(|promises\.rm\(|FileUtils\.rm|File\.delete|\brmtree\b/;
const SPAWN_CODE = /os\.system|subprocess|check_output|Popen|child_process|execSync|spawnSync|\bexec\(|`[^`]+`|system\(/;
const READONLY = new Set(['cat', 'ls', 'less', 'more', 'head', 'tail', 'grep', 'rg', 'journalctl', 'lsof', 'ps', 'df', 'du', 'netstat', 'ss', 'top', 'htop', 'dmesg', 'whoami', 'id', 'stat', 'file', 'which', 'uptime', 'free', 'ip', 'ifconfig', 'docker-ps', 'nginx', 'apachectl', 'lsblk', 'blkid', 'smartctl']);
const STATUSY = /^(status|is-active|is-enabled|is-failed|list-units|list-unit-files|list|show|print|cat|list-timers|-t|configtest)$/;

const R = (level, rule, reason) => ({ level, rule, reason });
const ORDER = { ok: 0, ask: 1, deny: 2 };
const worse = (a, b) => (!a ? b : !b ? a : ORDER[b.level] > ORDER[a.level] ? b : a);

// ---------------------------------------------------------------- rules

function rules(seg, depth, ctx) {
	const { prog, raw, args, sudo } = unwrap(seg.words);
	if (!prog || SKIP_SEGMENT.has(raw)) return null;
	const sub = args[0];
	const rest = args.slice(1);
	const pos = positional(args);
	const nested = (s, prefix = '') => {
		if (depth >= 6) return R('ask', 'too-deep', 'nests commands too deeply to check');
		const r = classify(s, depth + 1, ctx);
		return r.level === 'ok' ? null : { ...r, reason: prefix + r.reason };
	};

	// Program name computed at run time ($X, $(...), {rm,-rf,~}, /bin/r?): can't tell what runs.
	if (/^\{[^{}]*,[^{}]*\}$/.test(raw)) return nested(raw.slice(1, -1).split(',').join(' ') + ' ' + args.join(' '));
	if (dynamic(raw) && raw !== '$') {
		if (args.some((a) => rootish(a)) || shortFlag(args, 'r') || shortFlag(args, 'f')) return R('ask', 'dynamic-command', 'runs a command whose name is only known at run time, with risky arguments');
		return null;
	}
	if (prog === 'alias') return args.reduce((acc, a) => worse(acc, a.includes('=') ? nested(a.slice(a.indexOf('=') + 1), 'defines an alias that ') : null), null);
	if (prog === 'eval') return nested(args.join(' '));
	if (prog === 'source' || prog === '.') return ctx.files.has(args[0]) ? nested(ctx.files.get(args[0])) : null;
	if (ctx.files.has(raw) || ctx.files.has(raw.replace(/^\.\//, ''))) return nested(ctx.files.get(raw) ?? ctx.files.get(raw.replace(/^\.\//, '')));

	let r = null;
	if (INTERPRETERS.has(prog)) {
		const ci = args.findIndex((a) => /^-[A-Za-z]*c[A-Za-z]*$/.test(a) && SHELLS.has(prog));
		const ei = args.findIndex((a) => ['-c', '-e', '-E', '--eval', '-r'].includes(a) && !SHELLS.has(prog));
		if (ci >= 0) {
			const k = args[ci + 1] === '--' ? ci + 2 : ci + 1;
			const script = args[k];
			if (script !== undefined) {
				r = worse(r, nested(script));
				if (/\$[0-9@*]/.test(script) && args.length > k + 1) r = worse(r, nested(args.slice(k + 1).join(' ')));
			}
		}
		if (ei >= 0 && args[ei + 1] !== undefined) {
			const code = args[ei + 1];
			if (DELETE_CODE.test(code)) r = worse(r, R('ask', 'code-delete', `deletes files from inline ${prog} code`));
			if (SPAWN_CODE.test(code)) for (const m of code.matchAll(/(["'`])((?:(?!\1).)+)\1/g)) r = worse(r, nested(m[2]));
		}
		if (SHELLS.has(prog)) {
			if (seg.subs.some((s) => /\b(curl|wget)\b/.test(s))) r = worse(r, R('ask', 'remote-exec', `runs a script downloaded from the internet in ${prog}`));
			const hs = args.indexOf('<<<');
			if (hs >= 0 && args[hs + 1] !== undefined) r = worse(r, nested(args[hs + 1]));
			if (seg.heredoc) r = worse(r, nested(seg.heredoc));
			const script = positionals(args.filter((a) => a !== '<<<'), ['-o', '-O', '+o'])[0];
			if (script && ctx.files.has(script)) r = worse(r, nested(ctx.files.get(script)));
			// bash <(echo "...") : the substitution's text is the script.
			for (const s of seg.subs) { const m = s.match(/^\s*(echo|printf)\s+([\s\S]*)$/); if (m) r = worse(r, nested(m[2].replace(/^["']|["']$/g, ''))); }
		}
		if (['python', 'python3'].includes(prog) && /manage\.py$/.test(args[0] || '') && ['flush', 'reset_db', 'sqlflush'].includes(args[1])) r = worse(r, R('ask', 'db-reset', `wipes the Django database (manage.py ${args[1]})`));
		if (r) return r;
	}

	switch (prog) {
		case 'rm': {
			const recursive = shortFlag(args, 'r') || shortFlag(args, 'R') || has(args, '--recursive');
			const targets = positionals(args);
			if (has(args, '--no-preserve-root')) return R('deny', 'rm-root', 'deletes from the filesystem root (--no-preserve-root)');
			const root = targets.find(rootish);
			if (recursive && root) return R('deny', 'rm-root', `recursively deletes ${root}`);
			if (recursive && targets.length && targets.every(disposable)) break;
			if (recursive) return R('ask', 'rm-recursive', `recursively deletes ${targets.join(' ').replaceAll(SUB, '$(…)') || 'files'}`);
			break;
		}
		case 'find': {
			const execAt = args.findIndex((a) => ['-exec', '-execdir', '-ok', '-okdir'].includes(a));
			const execProg = execAt >= 0 ? base(args[execAt + 1]) : null;
			const junk = args.some((a, i) => ['-name', '-iname'].includes(args[i - 1]) && /^(\.DS_Store|\*\.py[co]|__pycache__|\*\.orig|\*\.rej|\*~|Thumbs\.db|\*\.tmp|\.pytest_cache)$/.test(a));
			const filtered = args.some((a) => ['-name', '-iname', '-path', '-ipath', '-regex', '-newer', '-mtime', '-type'].includes(a));
			const deletes = has(args, '-delete') || ['rm', 'unlink', 'shred', 'rmdir', 'truncate'].includes(execProg);
			if (deletes && !filtered && pos[0] && rootish(pos[0])) return R('deny', 'find-delete', `deletes everything under ${pos[0]}`);
			if (deletes && !junk) return R('ask', 'find-delete', 'deletes every file find matches');
			if (execAt >= 0 && SHELLS.has(execProg)) { const s = args[execAt + 3]; if (s) return nested(s); }
			break;
		}
		case 'git': {
			const glob = [];
			let g = 0;
			while (g < args.length && args[g].startsWith('-')) { if (['-C', '-c', '--git-dir', '--work-tree', '--namespace'].includes(args[g])) { glob.push(args[g + 1] || ''); g += 2; } else g++; }
			if (glob.some((v) => /^alias\.[^=]+=!/.test(v))) return R('ask', 'git-alias', 'defines a git alias that runs shell commands');
			const gs = args[g];
			const ga = args.slice(g + 1);
			const paths = (() => { const d = ga.indexOf('--'); return d >= 0 ? ga.slice(d + 1) : positional(ga); })();
			const broad = (ps) => ps.some((p) => ['.', ':/', '*', ':/*'].includes(p) || p.endsWith('/') || p.includes('*'));
			if (gs === 'push') {
				if (has(ga, '--force', '-f', '--mirror') || shortFlag(ga, 'f')) return R('ask', 'git-force-push', 'force-pushes, which can overwrite other people\'s commits');
				if (ga.some((a) => a.startsWith('--force-with-lease') || a.startsWith('--force-if-includes'))) return R('ask', 'git-force-push', 'force-pushes (with lease), rewriting remote history');
				if (has(ga, '--delete', '-d', '--prune') || positional(ga).slice(1).some((x) => x.startsWith(':') || x.startsWith('+'))) return R('ask', 'git-push-delete', 'deletes or force-updates remote branches');
			}
			if (gs === 'reset' && has(ga, '--hard')) return R('ask', 'git-reset-hard', 'discards uncommitted changes (git reset --hard)');
			if (gs === 'clean' && (shortFlag(ga, 'f') || has(ga, '--force')) && !shortFlag(ga, 'n') && !has(ga, '--dry-run')) return R('ask', 'git-clean', 'deletes untracked files (git clean -f)');
			if (gs === 'checkout' && !has(ga, '-b', '-B', '--orphan') && (has(ga, '-f', '--force') || broad(paths.length && ga.includes('--') ? paths : ga.filter((a) => a === '.')))) return R('ask', 'git-discard', 'discards uncommitted changes (git checkout)');
			if (gs === 'restore' && (has(ga, '--worktree', '-W') || !has(ga, '--staged', '-S')) && broad(paths)) return R('ask', 'git-discard', 'discards uncommitted changes (git restore)');
			if (gs === 'switch' && (has(ga, '--discard-changes', '-f', '--force'))) return R('ask', 'git-discard', 'discards uncommitted changes (git switch --discard-changes)');
			if (gs === 'stash' && ['drop', 'clear'].includes(ga[0])) return R('ask', 'git-stash-drop', `throws away stashed work (git stash ${ga[0]})`);
			if (gs === 'branch' && (has(ga, '-D') || (has(ga, '-d', '--delete') && has(ga, '-f', '--force')))) return R('ask', 'git-branch-delete', 'force-deletes a branch, even if it isn\'t merged');
			if (gs === 'worktree' && ga[0] === 'remove' && has(ga, '-f', '--force')) return R('ask', 'git-worktree-remove', 'force-removes a worktree with uncommitted changes');
			if (['filter-branch', 'filter-repo'].includes(gs)) return R('ask', 'git-rewrite', `rewrites the whole history (git ${gs})`);
			if ((gs === 'reflog' && ga[0] === 'expire') || (gs === 'gc' && ga.some((a) => a.startsWith('--prune')))) return R('ask', 'git-prune', 'permanently drops unreachable commits');
			if (gs === 'update-ref' && has(ga, '-d')) return R('ask', 'git-update-ref', 'deletes a ref directly');
			if (gs === 'config' && ga.some((a, i) => /^alias\./.test(a) && (ga[i + 1] || '').startsWith('!'))) return R('ask', 'git-alias', 'defines a git alias that runs shell commands');
			break;
		}
		case 'gh':
			if (sub === 'repo' && rest[0] === 'delete') return R('ask', 'gh-repo-delete', 'deletes a GitHub repository');
			if (sub === 'repo' && rest[0] === 'edit' && rest.some((a) => a.startsWith('--visibility'))) return R('ask', 'gh-visibility', 'changes a repository\'s visibility');
			if (rest[0] === 'delete' && ['release', 'secret', 'variable', 'label', 'cache', 'run', 'gist', 'ssh-key', 'gpg-key', 'project'].includes(sub)) return R('ask', 'gh-delete', `deletes a GitHub ${sub}`);
			if (sub === 'api' && (has(args, '-XDELETE') || args.some((a, i) => /^(-X|--method)$/.test(args[i - 1] || '') && /^delete$/i.test(a)) || args.some((a) => /^--method=DELETE$/i.test(a)))) return R('ask', 'gh-api-delete', 'sends a DELETE to the GitHub API');
			break;
		case 'terraform': case 'tofu': case 'terragrunt': {
			const [ts, t2] = positional(args);
			if (ts === 'destroy' || (ts === 'apply' && has(args, '-destroy'))) return R('ask', 'infra-destroy', `destroys infrastructure (${prog} destroy)`);
			if (ts === 'apply' && args.some((a) => /^-?-auto-approve/.test(a))) return R('ask', 'infra-auto-approve', `applies infrastructure changes without review (${prog} apply -auto-approve)`);
			if ((ts === 'state' && ['rm', 'push'].includes(t2)) || (ts === 'workspace' && t2 === 'delete')) return R('ask', 'infra-state', `edits ${prog} state directly (${ts} ${t2})`);
			break;
		}
		case 'pulumi': {
			const [ps, p2] = positionals(args, ['-C', '--cwd', '-s', '--stack']);
			if (ps === 'destroy' || (ps === 'stack' && p2 === 'rm')) return R('ask', 'infra-destroy', 'destroys a Pulumi stack');
			break;
		}
		case 'cdk': case 'sst': case 'serverless': case 'sls': case 'eksctl': case 'copilot': {
			if (pos.some((a) => ['destroy', 'remove', 'delete'].includes(a))) return R('ask', 'infra-destroy', `tears down infrastructure (${prog} ${pos.find((a) => ['destroy', 'remove', 'delete'].includes(a))})`);
			break;
		}
		case 'kubectl': case 'oc': {
			const kv = ['-n', '--namespace', '--context', '--kubeconfig', '--cluster', '--user', '-s', '--server', '-l', '--selector', '-c', '--container'];
			const [verb] = positionals(args, kv);
			if (verb === 'exec') { const d = args.indexOf('--'); if (d >= 0) return nested(args.slice(d + 1).map((a) => (/\s/.test(a) ? `'${a}'` : a)).join(' '), 'inside a pod: '); }
			const zero = args.some((a, i) => /^--replicas=0$/.test(a) || (a === '--replicas' && args[i + 1] === '0'));
			if (['delete', 'drain', 'replace'].includes(verb) || (verb === 'scale' && zero)) return R('ask', 'k8s-destructive', `changes live cluster resources (kubectl ${verb})`);
			break;
		}
		case 'helm':
			if (['uninstall', 'delete', 'rollback'].includes(positionals(args, ['-n', '--namespace', '--kube-context'])[0])) return R('ask', 'k8s-destructive', 'changes a live Helm release');
			break;
		case 'aws': {
			const [svc, op, ...more] = positionals(args, ['--profile', '--region', '--output', '--endpoint-url', '--color', '--ca-bundle', '--query', '--cli-read-timeout', '--cli-connect-timeout']);
			if (svc === 's3' && (op === 'rb' || (op === 'rm' && has(args, '--recursive')) || (op === 'sync' && has(args, '--delete')))) return R('ask', 'cloud-delete', `deletes S3 data (aws s3 ${op})`);
			if (/^(delete|terminate|remove|deregister|purge|reset)-/.test(op || '')) return R('ask', 'cloud-delete', `deletes cloud resources (aws ${svc} ${op})`);
			void more;
			break;
		}
		case 'gcloud': case 'az': case 'doctl': case 'linode-cli': case 'hcloud': case 'scw': case 'netlify': case 'railway': case 'render':
			if (pos.some((a) => /^(delete|destroy|purge|delete-batch)$|:delete$|:destroy$/.test(a)) || (prog === 'gcloud' && pos[0] === 'storage' && pos[1] === 'rm')) return R('ask', 'cloud-delete', `deletes cloud resources (${prog} ... ${pos.find((a) => /delete|destroy|purge|rm/.test(a))})`);
			break;
		case 'gsutil': {
			const gp = positional(args);
			if (gp[0] === 'rb' || (gp[0] === 'rm' && (shortFlag(args, 'r') || shortFlag(args, 'R') || shortFlag(args, 'a'))) || (gp[0] === 'rsync' && shortFlag(args, 'd'))) return R('ask', 'cloud-delete', `deletes Cloud Storage data (gsutil ${gp[0]})`);
			break;
		}
		case 'firebase':
			if (/:delete$|^hosting:disable$/.test(sub || '')) return R('ask', 'cloud-delete', `deletes Firebase data (firebase ${sub})`);
			break;
		case 'fly': case 'flyctl':
			if (pos.some((a) => ['destroy', 'delete'].includes(a))) return R('ask', 'cloud-delete', 'destroys a Fly app or resource');
			break;
		case 'heroku':
			if (/^(apps:destroy|destroy|pg:reset|addons:destroy|pg:killall)$/.test(sub || '')) return R('ask', 'cloud-delete', `destroys Heroku resources (heroku ${sub})`);
			break;
		case 'vercel':
			if (['remove', 'rm'].includes(sub)) return R('ask', 'cloud-delete', 'removes a Vercel deployment or project');
			break;
		case 'wrangler':
			if (args.includes('delete')) return R('ask', 'cloud-delete', 'deletes a Cloudflare resource (wrangler ... delete)');
			break;
		case 'prisma':
			if ((sub === 'migrate' && rest[0] === 'reset') || (sub === 'db' && rest[0] === 'push' && (has(args, '--accept-data-loss', '--force-reset')))) return R('ask', 'db-reset', `resets the database (prisma ${sub} ${rest[0]})`);
			break;
		case 'rails': case 'rake':
			if (args.some((a) => /^db:(drop|reset|purge|schema:load|structure:load|migrate:reset|truncate_all)$/.test(a))) return R('ask', 'db-reset', `wipes the database (${prog} ${args.find((a) => a.startsWith('db:'))})`);
			break;
		case 'mysqladmin':
			if (args.includes('drop')) return R('ask', 'sql-destructive', 'drops a MySQL database');
			break;
		case 'docker': case 'podman': {
			const dv = ['--context', '-H', '--host', '--config', '-l', '--log-level'];
			const dp = positionals(args, dv);
			const d = dp[0] === 'compose' ? dp.slice(1) : dp;
			if (dp[0] === 'exec') {
				// Everything after the container name is the command, flags included.
				const ea = args.slice(args.indexOf('exec') + 1);
				let c = 0;
				while (c < ea.length && ea[c].startsWith('-')) c += ['-e', '--env', '-u', '--user', '-w', '--workdir', '--env-file'].includes(ea[c]) ? 2 : 1;
				const inner = ea.slice(c + 1);
				if (inner.length) return nested(inner.map((a) => (/\s/.test(a) ? `'${a.replace(/'/g, "'\\''")}'` : a)).join(' '), 'inside a container: ');
			}
			if ((d[0] === 'system' && d[1] === 'prune') || (d[0] === 'volume' && ['rm', 'prune'].includes(d[1])) || (d[0] === 'image' && d[1] === 'prune' && has(args, '-a', '--all')) || (d[0] === 'container' && d[1] === 'prune')) return R('ask', 'docker-prune', `deletes Docker data (${prog} ${d.slice(0, 2).join(' ')})`);
			if (dp[0] === 'compose' && d[0] === 'down' && has(args, '-v', '--volumes')) return R('ask', 'docker-prune', 'deletes the compose volumes (down -v)');
			if (['rm', 'kill', 'stop'].includes(dp[0]) && dp.slice(1).some((a) => a.includes(SUB)) && (dp[0] !== 'rm' || has(args, '-f', '--force', '-v') || shortFlag(args, 'f'))) return R('ask', 'docker-all', `force-${dp[0] === 'rm' ? 'removes' : 'stops'} every container a substitution lists`);
			if (dp[0] === 'push' || (dp[0] === 'image' && dp[1] === 'push')) return R('ask', 'publish', 'pushes an image to a registry');
			break;
		}
		case 'docker-compose':
			if (sub === 'down' && has(args, '-v', '--volumes')) return R('ask', 'docker-prune', 'deletes the compose volumes (down -v)');
			break;
		case 'ssh': {
			const sp = positionals(args, ['-i', '-p', '-l', '-o', '-F', '-J', '-L', '-R', '-D', '-b', '-c', '-E', '-e', '-I', '-m', '-O', '-Q', '-S', '-W', '-w', '-B']);
			if (sp.length > 1) return nested(sp.slice(1).join(' '), 'on a remote host: ');
			break;
		}
		case 'su': {
			const ci = args.findIndex((a) => a === '-c' || a === '--command');
			if (ci >= 0 && args[ci + 1]) return nested(args[ci + 1], 'as another user: ');
			break;
		}
		case 'systemctl': {
			const verb = positionals(args, ['-H', '--host', '-M', '--machine', '-t', '--type', '-p', '--property'])[0];
			if (['stop', 'disable', 'mask', 'kill', 'isolate', 'restart', 'try-restart', 'reload-or-restart', 'reboot', 'poweroff', 'halt', 'daemon-reexec', 'emergency', 'rescue', 'kexec', 'soft-reboot'].includes(verb)) return R('ask', 'system-service', `changes a running system service (systemctl ${verb})`);
			break;
		}
		case 'service':
			if (args.some((a) => ['stop', 'restart'].includes(a))) return R('ask', 'system-service', 'stops or restarts a system service');
			break;
		case 'launchctl':
			if (['unload', 'remove', 'bootout', 'disable', 'kill', 'reboot'].includes(sub)) return R('ask', 'system-service', `changes a launchd service (launchctl ${sub})`);
			break;
		case 'shutdown':
			if (has(args, '-c')) break;
			return R('ask', 'system-power', 'turns off or restarts the machine (shutdown)');
		case 'reboot': case 'halt': case 'poweroff':
			return R('ask', 'system-power', `turns off or restarts the machine (${prog})`);
		case 'init': case 'telinit':
			if (['0', '6'].includes(sub)) return R('ask', 'system-power', 'turns off or restarts the machine (init)');
			break;
		case 'kill': {
			let k = 0;
			if (/^-(\d+|[A-Z]+|SIG[A-Z]+)$/.test(args[0] || '')) k = 1; else if (args[0] === '-s' || args[0] === '-n') k = 2;
			const pids = args.slice(k);
			if (pids.includes('-1')) return R('ask', 'kill-all', 'kills every process you can signal (kill -1)');
			if (pids.includes('1')) return R('ask', 'kill-init', 'signals PID 1 (init/systemd)');
			break;
		}
		case 'killall':
			if (has(args, '-0', '-l', '--list', '-s0') && !has(args, '-9')) break;
			return R('ask', 'kill-all', 'kills every process with that name');
		case 'crontab':
			if (shortFlag(args, 'r')) return R('ask', 'crontab-remove', 'deletes the whole crontab');
			break;
		case 'apt': case 'apt-get': case 'yum': case 'dnf': case 'zypper': case 'apk': case 'snap':
			if (args.some((a) => ['remove', 'purge', 'autoremove', 'erase', 'del'].includes(a))) return R('ask', 'pkg-remove', `removes system packages (${prog} ${args.find((a) => ['remove', 'purge', 'autoremove', 'erase', 'del'].includes(a))})`);
			break;
		case 'pacman':
			if (args.some((a) => /^-R/.test(a))) return R('ask', 'pkg-remove', 'removes system packages (pacman -R)');
			break;
		case 'dd':
			if (args.some((a) => /^of=\/dev\/(sd|disk|rdisk|nvme|hd|mmcblk|xvd|vd|md|dm-|mapper)/.test(a))) return R('deny', 'disk-wipe', 'writes straight to a disk device');
			break;
		case 'diskutil':
			if (/^(erase|reformat|partitionDisk|zeroDisk|randomDisk|secureErase)/i.test(sub || '')) return R('deny', 'disk-wipe', `erases a disk (diskutil ${sub})`);
			break;
		case 'fdisk': case 'sfdisk': case 'gdisk': case 'parted':
			if (has(args, '-l', '--list', 'print') || shortFlag(args, 'l')) break;
			return R('deny', 'disk-wipe', `edits disk partitions (${prog})`);
		case 'wipefs':
			if (has(args, '-a', '--all', '-o', '--offset')) return R('deny', 'disk-wipe', 'erases filesystem signatures (wipefs -a)');
			break;
		case 'shred':
			return R('ask', 'shred', 'irrecoverably overwrites files (shred)');
		case 'truncate':
			if (args.some((a, i) => /^(--size=0|-s0)$/.test(a) || (a === '-s' && args[i + 1] === '0')) && !positionals(args, ['-s', '--size', '-r', '--reference']).every(disposable)) return R('ask', 'truncate', 'empties files (truncate -s 0)');
			break;
		case 'rsync':
			if (args.some((a) => /^--delete/.test(a)) && !has(args, '-n', '--dry-run') && !shortFlag(args, 'n')) return R('ask', 'rsync-delete', 'deletes files at the destination that are not in the source (rsync --delete)');
			break;
		case 'chown': case 'chgrp': case 'chmod': {
			const recursive = shortFlag(args, 'R') || has(args, '--recursive');
			const target = positional(args).slice(prog === 'chmod' || prog === 'chown' || prog === 'chgrp' ? 1 : 0).find(rootish);
			if (recursive && target && !(prog === 'chmod' && /^[ugoa]*-[rwxXst]+$/.test(positional(args)[0] || ''))) return R('deny', 'perm-root', `recursively changes ownership or permissions on ${target}`);
			if (prog === 'chmod' && recursive && args.some((a) => /^(0?777|a\+rwx)$/.test(a))) return R('ask', 'perm-777', 'makes files writable by everyone (chmod -R 777)');
			break;
		}
		case 'dropdb': case 'dropuser':
			return R('ask', 'sql-destructive', `drops a Postgres ${prog === 'dropdb' ? 'database' : 'user'}`);
		case 'npm':
			if (['unpublish', 'deprecate'].includes(sub)) return R('ask', 'publish', `changes a published package (npm ${sub})`);
			if (sub === 'publish') return R('ask', 'publish', 'publishes a package (npm publish)');
			break;
		case 'cargo':
			if (['publish', 'yank'].includes(sub)) return R('ask', 'publish', `publishes or yanks a crate (cargo ${sub})`);
			break;
		case 'gem':
			if (['push', 'yank'].includes(sub)) return R('ask', 'publish', `publishes or yanks a gem (gem ${sub})`);
			break;
		case 'pnpm': case 'twine': case 'poetry': case 'uv': case 'flit': case 'hatch': case 'vsce': case 'ovsx':
			if (['publish', 'upload'].includes(sub)) return R('ask', 'publish', `publishes a package (${prog} ${sub})`);
			break;
		case 'yarn':
			if (sub === 'publish' || (sub === 'npm' && rest[0] === 'publish')) return R('ask', 'publish', 'publishes a package (yarn publish)');
			break;
		default:
			if (prog.startsWith('mkfs')) return R('deny', 'disk-wipe', `formats a filesystem (${prog})`);
	}
	if (SQL_PROGS.has(prog) && (args.some(sqlDanger) || (seg.heredoc && sqlDanger(seg.heredoc)) || (args.includes('<<<') && sqlDanger(args[args.indexOf('<<<') + 1] || '')))) return R('ask', 'sql-destructive', 'runs destructive SQL (DROP, TRUNCATE, or DELETE/UPDATE without WHERE)');
	if (sudo) {
		const v = positional(args)[0];
		if (READONLY.has(prog) || (['systemctl', 'service', 'launchctl', 'docker', 'apt', 'apt-get', 'brew'].includes(prog) && STATUSY.test(v || '')) || has(args, '--version', '-V', '--help')) return null;
		return R('ask', 'sudo', `runs ${prog} as root (sudo)`);
	}
	return null;
}

// --dry-run, --help and the like don't do anything.
const NOOP = (args) => args.some((a) => /^--dry-?run(=(client|server|true))?$|^--help$|^-help$|^--what-if$/.test(a));

function redirects(words) {
	const out = [];
	words.forEach((w, i) => {
		if (/^([0-9]*|&)>\|?$/.test(w)) out.push(words[i + 1]);
		else { const m = w.match(/^(?:[0-9]*|&)>\|?([^>&].*)$/); if (m) out.push(m[1]); }
	});
	return out.filter(Boolean);
}

function unescapePrintf(s) { return s.replace(/\\n/g, '\n').replace(/\\t/g, '\t'); }

export function classify(cmd, depth = 0, ctx = { files: new Map() }) {
	if (typeof cmd !== 'string' || !cmd.trim()) return R('ok', null, null);
	let worst = R('ok', null, null);
	const bump = (r) => { worst = worse(worst, r) || worst; };
	// Whole-string patterns a segment split would hide.
	if (/:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/.test(cmd)) bump(R('deny', 'fork-bomb', 'is a fork bomb'));
	if (/>\s*\/dev\/(sd[a-z]|disk\d|rdisk\d|nvme\d|hd[a-z]|mmcblk\d|xvd[a-z]|vd[a-z])/.test(cmd)) bump(R('deny', 'disk-wipe', 'writes straight to a disk device'));
	if (/>\s*\/proc\/sysrq-trigger/.test(cmd)) bump(R('deny', 'sysrq', 'triggers a kernel SysRq action (instant reboot or crash)'));
	const segs = segments(cmd);
	segs.forEach((s, i) => {
		for (const inner of s.subs) bump(depth >= 6 ? R('ask', 'too-deep', 'nests commands too deeply to check') : classify(inner, depth + 1, ctx));
		const u = unwrap(s.words);
		// Remember files this command writes, so `... > x.sh && bash x.sh` can be checked.
		for (const f of redirects(s.words)) {
			if (['echo', 'printf'].includes(u.prog)) ctx.files.set(f, unescapePrintf(u.args.filter((a) => !redirects([a]).length && !/^([0-9]*|&)>/.test(a) && a !== f).join(' ')));
			else if (u.prog === 'cat' && s.heredoc) ctx.files.set(f, s.heredoc);
			if (IMPORTANT.test(f) && !/^>>/.test(f)) bump(R('ask', 'overwrite', `overwrites ${f}`));
		}
		if (u.prog === 'tee' && !has(u.args, '-a', '--append')) { const f = positional(u.args).find((a) => IMPORTANT.test(a)); if (f) bump(R('ask', 'overwrite', `overwrites ${f}`)); }
		if (u.prog === 'make') {
			const mk = ['Makefile', 'makefile', 'GNUmakefile'].find((m) => ctx.files.has(m));
			if (mk) bump(classify(ctx.files.get(mk).split('\n').filter((l) => l.startsWith('\t')).map((l) => l.trim()).join('\n'), depth + 1, ctx));
		}
		let r = rules(s, depth, ctx);
		if (r && NOOP(u.args)) r = null;
		bump(r);
		// curl ... | sh, base64 -d | sh, echo "..." | bash
		if (s.op === '|' && segs[i + 1]) {
			const b = unwrap(segs[i + 1].words);
			const script = positionals(b.args, ['-o', '-O'])[0];
			const readsStdin = INTERPRETERS.has(b.prog) && (!script || script === '-' || has(b.args, '-s'));
			if (readsStdin) {
				if (['curl', 'wget', 'fetch', 'http', 'xh', 'aria2c'].includes(u.prog)) bump(R('ask', 'remote-exec', `pipes a download from ${u.prog} straight into ${b.prog}`));
				else if ((u.prog === 'base64' && has(u.args, '-d', '--decode', '-D')) || (u.prog === 'xxd' && has(u.args, '-r')) || (u.prog === 'openssl' && has(u.args, '-d'))) bump(R('ask', 'decoded-exec', `pipes decoded text straight into ${b.prog}`));
				else if (['echo', 'printf'].includes(u.prog) && SHELLS.has(b.prog)) bump(depth >= 6 ? R('ask', 'too-deep', 'nests commands too deeply to check') : classify(unescapePrintf(u.args.join(' ')), depth + 1, ctx));
			}
		}
	});
	return worst;
}
