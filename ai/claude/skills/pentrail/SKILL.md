---
name: pentrail
description: Reference of the pentrail commands PeTe uses - running target commands through pentrail shot with --why, reading what ran (seen, trace, show, next --json, hosts --json), recording leads, notes and findings, and making a runbook. Use whenever you need the exact pentrail syntax or are unsure which command records or reads something.
---

# pentrail for PeTe

You run as `PENTRAIL_ACTOR=pete` with `PENTRAIL_PROJECT` set to this project, so everything
you record is marked as yours and lands here.

## Run against a target (the only way)

```bash
pentrail shot -q --by pete --why "<hypothesis>" -l <label> -- <command>
```

- `-q`: prints only "Saved:" and what was new; exits with the tool's exit code.
- Exit 3: blocked by the scope guard or the PeTe rules. Never retry another way.
- One program, no shell: no `|`, `>`, `&&`. Tools write their own files:
  `nmap ... -oA 1-enum/scans/<name>`, `ffuf ... -o 1-enum/scans/<name>.json`. pentrail reads
  `1-enum/scans/` by itself (`next`, `report`) or now with `pentrail ingest <file>`.
- Labels: short, no spaces (`nmap-full`, `smb-null`, `ferox-80`).
- A token from `pentrail browser` goes into a shot as `{{jwt}}`, `{{bearer}}` or `{{cookie}}`
  (filled in for the run only; you never see it). See `web-enum` for logging in.
- Every shot is also a terminal screenshot, with your `--why` as its caption. When you know
  beforehand what a hit looks like, mark it: `--mark '<regex>'` (red), `--ok` (green),
  `--dim` (grey, noise). Afterwards: `pentrail shot --redraw <id> --mark '<regex>'` marks
  the lines that matter in command `<id>`'s screenshot; its text is not touched.
- Long scans: run the shot in the background and go on with short steps.

## Read before you run

| Command | Gives |
|---|---|
| `pentrail seen <host> <tool\|script\|text>` | exit 0 = ran (or running), 1 = not yet |
| `pentrail next [host] --json` | per-port playbook + coverage, done or not, with command ids |
| `pentrail trace [-H host] [-t tool] [--by pete\|you] [--json]` | what ran, when, by whom, why |
| `pentrail runs [-v]` | rounds (yours, the tester's) and captures, newest first, with ids and outcome |
| `pentrail show <id> [-n 0]` | a command's recorded output |
| `pentrail hosts [host] --json` | hosts, ports, versions, web paths, names, leads (no secrets) |
| `pentrail names --plain` | hostnames seen in scope |
| `pentrail vectors` | leads, working first |
| `pentrail notes [host]` | notes |
| `pentrail log [n]` | the logbook |
| `pentrail scope check <host\|cmd>` | in scope? (see `scope-guard`) |
| `pentrail hostfile` | the /etc/hosts lines pentrail added |

## Record (allowed without asking)

```bash
pentrail vector add "<lead>" -t <type>    # type: web sqli lfi upload smb ldap creds misc ...
pentrail vector working|dead|done|open <id>
pentrail note -t <host> "<text>"         # #3, F01, N2 and hosts in the text become links
pentrail runbook --by pete [-H host] [--ids 3,7] [-o file]
```

## Ask first (Claude Code will prompt)

`pentrail finding <vector-id> [-s sev]`, `pentrail report`, `pentrail phase <p>`,
`pentrail target <host>`, `pentrail set <key> <value>`, `pentrail hostfile add <ip> <name>`,
`pentrail cred ...`, `pentrail up|down|restart`, anything with `sudo`.

`pentrail repo scan <path> [--name NAME]` — review a local repo/folder the tester owns
(read-only; it never runs the code). Writes `repo/<name>.md`: inventory, deps, TODO/FIXME,
largest files, masked secrets and ranked improvements. `repo list`, `repo report [name]`.
Read the report and turn the real suggestions into patches; it refuses `loot/`/`.browser/`.

## Gated work (only when the tester has opened it)

Default: you stop at the finding. The tester may open a rule with `pentrail gate <rule>
<off|ask|allow>` (tester-only — you cannot run it). Your brief's **Exploitation:** line shows
the setting. When `exploitation`/`credentialed_enum` is `ask`/`allow` you may, through
`pentrail shot` and one step at a time: run a known exploit, use credentials already found,
or confirm a web finding by making it return proof. Propose the command and what it proves
first; stop at the smallest proof. Never brute force, spraying, DoS, mitm; surface hashes
instead of cracking. Gate closed → "not allowed by the PeTe rules"; never ask the tester to
open it.

## Never

`pentrail scope add|out|guard`, `pentrail config ...`, `pentrail gate ...`, `pentrail capture`,
`pentrail pete install|update|remove`, `pentrail redact`, `setup`, `update`, `uninstall`,
`scope-ok`, `PENTRAIL_SCOPE_OK`. Editing `0-scope/`, `logbook.md`, `state.json`, `CLAUDE.md`
or `.claude/`. Reading `loot/` or `state.json`.
