# agentd

Your coding agents delete their own history. Claude Code removes session
transcripts after 30 days by default, and everything an agent ran, read and
answered goes with them. agentd keeps it: a byte-exact, searchable,
secret-redacted archive of every **Claude Code**, **Codex** and **pi**
session (subagents included) and of the agents' **memory**, on each of your
Macs, optionally synced between them.

- **Archive**: every transcript line stored verbatim in a local
  [Dolt](https://github.com/dolthub/dolt) repo. A file rebuilt from the
  archive has the original's SHA-256 (after redaction).
- **Redact**: anything that looks like a secret (private keys; GitHub,
  Anthropic, OpenAI, AWS, Slack, Stripe and Google keys; JWTs; bearer tokens;
  `*_TOKEN=` / `*PASSWORD=`-style values; strings you add) is replaced before
  it is stored, with a marker like `[REDACTED:github-token:3f9a1c0b7e2d]`.
- **Reveal**: the original goes to a local vault (ChaCha20-Poly1305, key in
  the macOS Keychain) that is never synced. `agentd reveal <id>` or the
  browser's reveal button shows it, on the Mac that recorded it.
- **Browse**: `agentd serve` is a local web UI on `127.0.0.1:3850`, signed in
  with `agentd open`: page through every session, see which agent and which model wrote it, full-text
  search everything including tool calls and output, jump to the match.
- **Sync** (optional): point any number of Macs at one Dolt remote. Rows are
  keyed by machine, so merges never conflict, and a redact on one Mac rewrites
  history everywhere.
- **Verify**: `agentd verify` is a PASS/FAIL check of all of the above.

## Install

```sh
brew install program247365/tap/agentd   # pulls in dolt
agentd service install                  # serve on :3850 + archive every 30 min
agentd open                             # signs this browser in and opens it
```

Or from source: `cargo install --path .` (needs `dolt` on PATH).

Also worth doing for Claude Code, so the transcripts exist to archive: set
`"cleanupPeriodDays": 36500` in `~/.claude/settings.json`.

## Commands

| | |
|---|---|
| `agentd run` | what the schedule runs: ingest, sync, refresh the browser |
| `agentd ingest` | archive new and changed files only |
| `agentd serve [--port 3850] [--token-file f]` | the browser, on 127.0.0.1 only; its API needs a token (see below) |
| `agentd open [--port 3850]` | open the browser, signed in |
| `agentd search <words…> [--here\|--cwd dir] [--since 7d] [--kind] [--machine] [--model] [--json]` | full-text search from the terminal, best match first; each hit prints the `show` command that opens it |
| `agentd show <ref> [--from n] [--limit n] [--full] [--json]` | print a session's events from a ref that `search` printed |
| `agentd verify [--json]` | PASS/FAIL, exit 1 on failure |
| `agentd secrets [--json]` | count secrets by kind (never values), in the archive and in the agents' own files |
| `agentd redact [--add]` | re-redact everything and drop the archive's history; `--add` reads an extra string from stdin |
| `agentd reveal <id>` | print a redacted value from this Mac's vault |
| `agentd sync add <url>` / `sync` / `sync status` / `sync remove` | sync with a remote (`ssh://` for a hub) |
| `agentd sync key` | this Mac's sync key and its restricted `authorized_keys` line |
| `agentd hub serve` | run the sync hub on a server |
| `agentd service install` / `uninstall` | LaunchAgents |
| `agentd paths` | where everything lives |

## Letting your agents search their own history

`agentd search` reads the same index as the browser, from the redacted archive,
so it never prints a secret, only its marker. It also finds sessions the agent
has since deleted and sessions from your other Macs. With `--json`, each
result carries a `ref` and a ready-to-run `show` command, so an agent can go
from a question to the right part of an old session in two calls:

```sh
agentd search flaky migration --here --since 30d --json
agentd show 'my-mac:claude:-Users-me-app/3f1c….jsonl' --from 40 --json
```

Put a line in your `CLAUDE.md` or `AGENTS.md` so they use it:

> To recall past work on this project, run `agentd search <words> --here --json`,
> then the `show` command of a result.

The index is as fresh as the last scheduled `agentd run` (`indexed_at` says when).

## What gets archived

| kind | from |
|---|---|
| `claude` | `~/.claude/projects/**/*.jsonl` (sessions and subagents) |
| `codex` | `~/.codex/sessions/**/*.jsonl` |
| `pi` | `~/.pi/agent/sessions/**/*.jsonl` |
| `claude-memory` | `~/.claude/projects/*/memory/**/*.md` |
| `codex-memory` | `~/.codex/memories{,_v2}/**/*.md` |

Data lives in `~/.local/share/agentd` (override with `AGENTD_HOME`):
`archive/` (the Dolt repo, the only thing ever synced), `view.sqlite` (the
browser's search index, derived and rebuildable), `vault.sqlite` (encrypted
originals of redacted secrets), `redact-literals` (your extra strings, 0600).

## Syncing between Macs

A fresh install is local-only. To sync, point every Mac at one remote.

### Your own hub, over SSH (recommended)

Any machine you can SSH into becomes the hub. Nothing new is exposed: the
Macs reach it through an SSH tunnel opened for each sync, with a dedicated
key per Mac that may only forward to the hub's port.

On the server:

```sh
brew install program247365/tap/agentd
agentd hub serve      # foreground: run it under launchd, systemd or your supervisor
```

On each Mac:

```sh
agentd sync key       # makes a key for agentd and prints one line:
                      # restrict,port-forwarding,permitopen="127.0.0.1:50052",command="cat ~/.config/agentd-hub/agentd-password" ssh-ed25519 …
                      # append it to ~/.ssh/authorized_keys on the server
agentd sync add ssh://you@server/agents
agentd sync           # or wait for the scheduled run
```

`ssh://[user@]host[:ssh-port]/<database>[?port=<hub port>&key=<path>]`.
Losing a Mac means deleting one line from `authorized_keys`.

(If you SSH in some other way that gives a shell, such as Tailscale SSH,
skip `sync key`: `sync add ssh://you@server/agents` is enough.)

What the hub does (`agentd hub serve [--dir] [--remotes-port 50052] [--sql-port 3851] [--health-port N]`):
it runs `dolt sql-server` with SQL on 127.0.0.1, and before the remotes port
ever opens it sets a random root password (kept 0600 in the hub dir) and
creates an `agentd@localhost` user with its own random password, kept 0600
at `~/.config/agentd-hub/agentd-password` (`AGENTD_HUB_PASSWORD_FILE`
overrides). The tunnel arrives on the server's loopback and signs in as that
user. Each sync first reads the password over the same SSH login (`cat` of
that path; the restricted key's only command), so a Mac never stores it and
SSH access is the whole credential: revoke a Mac at SSH and it's out.

Why a password on a loopback-only user: loopback is shared with everything
else on the server. Containers (OrbStack, Docker Desktop) reach the host's
127.0.0.1 through `host.docker.internal`, and with no password any of them
could read or rewrite the archive. Hubs from before 0.3.2 get the password
on their next start; Macs on older agentd stop syncing until upgraded.

Know this about the hub: **Dolt's remotes API listens on every interface**;
there is no option to bind it to loopback. A client that reaches the port
directly is anonymous, which Dolt treats as root, and root's password is
random and never shown. That makes the port useless without SSH, but it is
still open. Block it at the server's firewall if you can.

`--dir` defaults to `$SRV_DATA_DIR`, then `~/.local/share/agentd-hub`;
`--health-port` defaults to `$PORT`; `GET /health` answers 200 while the
database does. So under a supervisor that provides those (like srv), the
service is just `agentd hub serve`.

### Any other Dolt remote

```sh
agentd sync add 's3://bucket/agents?endpoint=…'   # S3, R2, MinIO
agentd sync add file:///Volumes/nas/agents        # a shared folder
agentd sync add http://host:50052/agents --user name   # password: AGENTD_REMOTE_PASSWORD
```

What crosses the wire is the archive: already redacted, with secrets only
as markers. Whoever runs the remote can read it.

### How sync behaves

Each Mac writes only rows keyed by its own name, so pulls merge cleanly.
The name is the Mac's LocalHostName on first run, saved to
`~/.local/share/agentd/machine` so renaming the Mac later changes nothing
(`AGENTD_MACHINE` overrides it). To rename on purpose, edit that file:
rows already archived keep the old name, and the vault's Keychain key is
looked up by the name, so reveal secrets from before first. The first Mac to reach a
new hub publishes over the hub's empty first commit. After `agentd redact`
on any Mac, the next sync force-pushes the rewritten history; every other
Mac finds no common ancestor, resets to it, and re-adds its own files from
disk and from its local copy, so nothing it kept is lost. Any Mac that can
sync can force-push, so back the hub up (`dolt backup`) somewhere else.

## Secrets: what redaction can and can't do

Redaction protects the archive and everything synced from it. It does not
edit the agents' own files (`agentd secrets` counts what's in them), and
anything a command printed was already sent to the model provider as part of
the conversation. Rotate real credentials that show up.

## The browser's key

`agentd serve` answers only on 127.0.0.1 and only to a `Host` of
127.0.0.1/localhost, which stops web pages (DNS rebinding). That doesn't stop
other programs: anything that can connect to the Mac's loopback, containers
included (OrbStack and Docker Desktop forward `host.docker.internal` there),
can send any `Host`. So the API also needs a key: every request but the page
itself and `/api/health` carries `Authorization: Bearer <token>`, from
`~/.local/share/agentd/serve-token` (random, 0600, made on first start;
`--token-file` puts it elsewhere). Containers can't read it.

`agentd open` signs your browser in: it opens
`http://127.0.0.1:3850/#code=…` with a one-time code (good for 60 seconds,
saved 0600 for the server), and the page trades it for the token at
`POST /api/login`. Only that spent code ever lands in browser history, or in
history sync. The page keeps the token in its own storage, which is per
origin (scheme, host and port). Not a cookie, because cookies for 127.0.0.1
go to every port on it, including any port a container publishes there. A
new browser or profile, or `localhost` instead of `127.0.0.1`, needs
`agentd open` again. Something that proxies the browser (like agentd-web)
sends the header from the token file itself.

Upgrading from 0.3.3, whose links carried the token itself: delete
`127.0.0.1:3850` from browser history, then replace the token with
`rm ~/.local/share/agentd/serve-token && agentd service install` and run
`agentd open`.

## Development

```sh
make check   # rustfmt, clippy (warnings fail), unit + integration tests
```

Integration tests run the real binary against throwaway directories and two
simulated Macs syncing through a `file://` remote; they need `dolt`.

## License

MIT
