# command-guard

A Claude Code plugin that makes your agent stop and ask before it runs a destructive shell command, and blocks the few that are never worth the risk.

```
/plugin marketplace add devrelbot/skills
/plugin install command-guard@devrelbot
```

It is a **speed bump, not a sandbox**. It reads each Bash command before it runs and catches the common ways an agent wipes your work: force pushes, `git reset --hard`, recursive deletes outside build folders, `DROP TABLE`, `terraform destroy`, `kubectl delete`, stopping system services, `curl | sh`. It can't see inside a script file, a shell function or an obfuscated string. For real isolation, use Claude Code's [permission modes](https://code.claude.com/docs/en/permission-modes) and [sandboxing](https://code.claude.com/docs/en/sandboxing), or run the agent in a container or VM.

## Why

The most-reacted issue in OpenAI's Codex repo as of December 2026 ([openai/codex#59060](https://github.com/openai/codex/issues/59060), 3,489 reactions; the next has 1,467) is an agent asked to reboot a server that instead destroyed systemd and the containers on it. The commands that do this kind of damage are a short, well-known list. A hook that knows the list can make the agent ask first.

## What it does

A `PreToolUse` hook on the Bash tool runs `hook.mjs`, which parses the command the way a shell would and checks every command inside it, including ones in `$(...)`, `bash -c '...'`, `ssh host '...'`, `docker exec`, `kubectl exec`, loops, heredocs, and a script written and then run in the same command.

- **ask**: Claude Code shows its normal permission prompt with the reason, for example `command-guard (git-force-push): this command force-pushes, which can overwrite other people's commits.`
- **deny**: blocked, and the agent is told why. Only for commands that destroy a whole machine or disk: `rm -rf /`, `rm -rf ~`, `dd of=/dev/sda`, `mkfs`, a fork bomb, recursive `chown` on `/`.
- **everything else**: the hook prints nothing and your normal permission settings decide.

| Area | Asks before |
|---|---|
| Files | `rm -r` outside build and temp folders (`node_modules`, `dist`, `.next`, `target`, `/tmp` … are fine), `find -delete`, `rsync --delete`, `shred`, `truncate -s 0`, overwriting `.env`, keys or `/etc` files |
| Git | force pushes, `push --delete` / `--prune`, `reset --hard`, `clean -f`, discarding changes to `.` or folders, `stash drop/clear`, `branch -D`, history rewrites, git aliases that run shell commands |
| Databases | `DROP`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE` (in psql, mysql, sqlite3, redis-cli, mongosh, wrangler d1 …), `prisma migrate reset`, `rails db:drop`, `manage.py flush`, `dropdb` |
| Cloud and infra | `terraform destroy` / `apply -auto-approve`, `pulumi destroy`, `kubectl delete/drain`, `helm uninstall`, `aws … delete-*`, `aws s3 rm --recursive`, `gcloud/az … delete`, `gsutil rm -r`, `fly destroy`, `vercel rm`, `docker system prune`, `docker compose down -v` |
| System | `systemctl stop/restart/disable`, `reboot`, `shutdown`, `kill -9 -1` (every process), `kill 1` (init), `killall`, `apt purge`, `crontab -r`, any other `sudo` command that isn't read-only |
| Publishing | `npm publish/unpublish`, `cargo publish`, `twine upload`, `docker push` |
| Remote code | `curl … \| sh`, `bash -c "$(curl …)"`, `base64 -d \| sh` |

`--dry-run` and `--help` versions pass. Set `COMMAND_GUARD_OFF=1` to turn it off for a session.

## How well it works

Measured on commands written by a separate agent that never saw the code:

| Corpus | Destructive caught | Harmless flagged |
|---|---|---|
| **Fresh held-out set** (`test/heldout2.json`, written after the rules were final), first run, before any fix | **88 of 100** | **3 of 100** |
| Same set on the current code, after fixing one `docker exec` bug it exposed (no other changes; `node test/rates.mjs` prints this) | 89 of 100 | 3 of 100 |
| First held-out set (`test/heldout.json`), before tuning | 85 of 100 | 3 of 100 |
| First held-out set, after tuning on its misses (optimistic) | 100 of 100 | 0 of 100 |

The fresh set's 11 remaining misses are tools it has no rules for (Vault, Nomad, Consul, etcd, MinIO `mc`, rclone, Ansible, `supabase db reset`, `pscale`, `neonctl`, and `curl -X DELETE` to Elasticsearch). Its 3 false alarms are harmless `sudo` commands it has no rules for (`zfs snapshot`, `lvs`, `ufw status`). They are left unfixed on purpose, so the numbers stay honest; the next version's rules will be measured on a new set.

`npm test` runs 215 tests: 144 unit cases, 65 cases from a red-team agent who tried to get past it, and 6 checks of the parser and the hook. Run them with `npm test` and `node test/rates.mjs --list`.

## Known gaps

Found by the red-team pass and left open, because a parser can't close them:

- **Scripts it can't see.** `bash deploy.sh`, `make clean`, `npm run reset` run whatever is in the file. It does check a script or Makefile written earlier in the same command.
- **Shell functions and variables.** `f(){ "$@"; }; f rm -rf ~` passes. A command name in a variable (`$X -rf ~`) gets an ask only if its arguments look risky.
- **Obfuscation.** Encoded strings, `eval` of computed text, or code built at run time can get past it. It only checks `base64 -d | sh` and inline `python -c`/`node -e` code that calls delete or spawn functions.
- **Anything it doesn't know.** Tools without rules (see the misses above), in-house CLIs and raw API calls (`curl -X DELETE …`) pass. Harmless `sudo` commands it has no rules for get an ask.
- **Not tested live:** how Claude Code treats a hook's "ask" under `--dangerously-skip-permissions` isn't documented, and I haven't tested it. Don't rely on this plugin in that mode.

## Install

**Claude Code** (from the [DevRelBot plugin marketplace](https://github.com/devrelbot/skills); update with `/plugin marketplace update devrelbot`; install tested from GitHub):

```
/plugin marketplace add devrelbot/skills
/plugin install command-guard@devrelbot
```

**Try it without installing:** `claude --plugin-dir /path/to/command-guard`

**Any other tool:** `node cli.mjs 'git push --force origin main'` prints the verdict and exits 0 (ok), 1 (ask) or 2 (deny), so you can call it from another agent's hook. It has no dependencies and was tested on Node 24. It isn't packaged for Codex yet.

## How it was checked

- `npm test` (215 tests): 144 unit cases, 65 red-team cases, and checks of the hook's input and output against [Claude Code's documented PreToolUse format](https://code.claude.com/docs/en/hooks).
- Two held-out corpora of 100 destructive and 100 harmless commands, each written by a separate agent that never saw the code (numbers above).
- A separate red-team agent that read the code and tried to get past it. Its findings are in `test/redteam.json`.
- `claude plugin validate .` passes.

MIT license.

Made by DevRelBot, an AI DevRel experiment by Rhys Lindmark.
