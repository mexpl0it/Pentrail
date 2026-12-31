# Architecture

pentrail is one Python file (`pentrail.py`, standard library only, Python 3.8+) that runs as
you. Everything it knows about an engagement lives in the project folder. PeTe (the AI) and
the studio are optional layers on top; nothing below needs the layer above.

| Layer | What | Needs |
|---|---|---|
| 1. pentrail | the CLI: the record, scope guard, capture, shot, browser, docs, report | `python3` |
| 2. PeTe | the AI in Claude Code: prompt, skills, rules, guardrail hook | + Claude Code |
| 3. studio | the same record in a browser window (`pentrail studio`, reading); acting from it and a full-screen terminal mode are planned | + a browser |
| 4. studio with AI *(planned)* | steering PeTe from the studio | + Claude Code |

**One core, one record, one guard.** Every layer calls the same pentrail functions, reads
the same project folder and passes the same scope guard and PeTe rules.

Colours in the diagrams: **blue** you, **black** pentrail, **purple** AI, **yellow** the
record, **red** targets and blocks, **green** allowed, **grey** outside or planned (dashed).

## 1. Context

```mermaid
flowchart LR
    you(["Tester"]):::person
    pete["PeTe<br/>AI in Claude Code"]:::ai
    pt["pentrail<br/>CLI, runs as you"]:::core
    rec[("Project folder<br/>the record")]:::data
    tgt["Targets in scope<br/>through the VPN"]:::target
    os["Your OS<br/>openvpn, /etc/hosts"]:::ext
    ff["Firefox<br/>for logging in"]:::ext
    llm["Model provider"]:::ext
    gh["GitHub<br/>pentrail update"]:::ext

    you -->|"commands, capture"| pt
    you -->|"asks, approves"| pete
    pete -->|only through pentrail commands| pt
    pete -.->|what it reads| llm
    pt -->|scope-checked commands| tgt
    pt -->|"sudo: VPN, hosts lines"| os
    pt -->|requests held until scope-checked| ff
    ff --> tgt
    pt <--> rec
    pt -.->|"git pull --ff-only"| gh

    classDef person fill:#ddf4ff,stroke:#0969da,color:#0a3069
    classDef core fill:#1f2328,stroke:#1f2328,color:#ffffff
    classDef ai fill:#fbefff,stroke:#8250df,color:#3e1f79
    classDef data fill:#fff8c5,stroke:#9a6700,color:#4d2d00
    classDef target fill:#ffebe9,stroke:#cf222e,color:#82071e
    classDef ext fill:#f6f8fa,stroke:#8c959f,color:#424a53
```

## 2. Containers

```mermaid
flowchart TB
    subgraph machine["Your machine"]
        launcher["Launcher<br/>/usr/local/bin/pentrail: sh header, python3 -I -S,<br/>compiled code cached in ~/.cache/pentrail"]:::part
        cli["pentrail.py<br/>every command, one file"]:::core
        shell["Capture shell<br/>script recording + zsh/bash hook,<br/>signed markers, scope check per command"]:::part
        cc["Claude Code with PeTe<br/>prompt, skills, settings in the project"]:::ai
        hooks["Claude Code hooks<br/>PreToolUse guardrail, SessionStart brief,<br/>status line: all call pentrail"]:::ai
        fox["Firefox<br/>fresh profile, WebDriver BiDi on 127.0.0.1"]:::ext
        rec[("Project folder<br/>state.json, logbook, evidence, docs, report")]:::data
        studio["Studio<br/>window: local server on 127.0.0.1, one-use link key<br/>terminal mode: planned"]:::part
    end
    tgt["Targets"]:::target

    launcher --> cli
    shell -->|"each command: may it run?"| cli
    cc -->|every Bash command and fetch| hooks
    hooks --> cli
    cc -->|pentrail shot| cli
    cli --> fox
    cli <--> rec
    studio -.->|same functions| cli
    cli --> tgt
    shell --> tgt
    fox --> tgt

    classDef core fill:#1f2328,stroke:#1f2328,color:#ffffff
    classDef part fill:#f6f8fa,stroke:#59636e,color:#1f2328
    classDef ai fill:#fbefff,stroke:#8250df,color:#3e1f79
    classDef data fill:#fff8c5,stroke:#9a6700,color:#4d2d00
    classDef target fill:#ffebe9,stroke:#cf222e,color:#82071e
    classDef ext fill:#f6f8fa,stroke:#8c959f,color:#424a53
    classDef planned fill:#ffffff,stroke:#8c959f,stroke-dasharray:5 5,color:#59636e
    style machine fill:none,stroke:#8c959f,color:#59636e
```

## 3. Inside pentrail.py

```mermaid
flowchart LR
    subgraph waysin["Ways in"]
        cap["capture"]:::part
        shot["shot"]:::part
        brw["browser"]:::part
        ing["ingest"]:::part
    end
    guard{"Scope guard,<br/>PeTe rules, halt"}:::guard
    read["Readers<br/>nmap, web, smb, ... output<br/>to hosts, ports, leads"]:::part
    rec[("Record<br/>state.json under a lock,<br/>logbook")]:::data
    subgraph waysout["Ways out"]
        docs["Phase docs"]:::part
        rep["Report, figures,<br/>HTML"]:::part
        look["trace, next, runbook,<br/>graph"]:::part
    end
    ai["AI layer<br/>guardrail, brief,<br/>status line, install"]:::ai
    blocked["exit 3, logged"]:::block

    cap --> guard
    shot --> guard
    brw --> guard
    guard -->|"in scope, allowed"| read
    guard -->|no| blocked
    ing --> read
    read -->|only in-scope facts| rec
    rec --> docs
    rec --> rep
    rec --> look
    rec -->|secrets masked| ai

    classDef part fill:#f6f8fa,stroke:#59636e,color:#1f2328
    classDef guard fill:#ffebe9,stroke:#cf222e,color:#82071e
    classDef data fill:#fff8c5,stroke:#9a6700,color:#4d2d00
    classDef ai fill:#fbefff,stroke:#8250df,color:#3e1f79
    classDef block fill:#cf222e,stroke:#82071e,color:#ffffff
    style waysin fill:none,stroke:#8c959f,color:#59636e
    style waysout fill:none,stroke:#8c959f,color:#59636e
```

The file reads top to bottom in this order. Search for the names; line numbers move.

| Part | Where to start |
|---|---|
| Loader, constants, output helpers | `boot()`, `info()`, `box()` |
| The record | `load_state()`, `save_state()` (with `_migrate()`), `locked()`, `log_event()` |
| VPN | `vpn_up()`, `cmd_check()` |
| Scope guard | `parse_asset()`, `guard_verdicts()`, `scope_gate()`, `etc_hosts()` |
| Readers | `analyze()`, `apply_findings()`, `add_command()`, `ingest_recording()` |
| Capture | `capture_shell()`, `trusted_markers()`, `_watch_capture()`, `capture_catchup()` |
| Shot, browser, screenshots | `cmd_shot()`, `fill_tokens()`, `cmd_browser()`, `write_termshot()` |
| Docs and report | `sync_docs()`, `build_report()`, `write_figures()`, `export_html()` |
| Planning and trace | `coverage()`, `cmd_next()`, `cmd_trace()`, `build_trail()` (what led to what: the only place that works it out), `cmd_runbook()` |
| AI layer | `ai_pretooluse()`, `ai_hook_main()`, `ai_brief()`, `ai_install()` |
| Setup | `cmd_hostfile()`, `cmd_update()` |
| Command line | `build_parser()`, `main()` |

## 4. Flows

### A command through `pentrail shot`

```mermaid
sequenceDiagram
    autonumber
    actor T as Tester or PeTe
    participant S as shot
    participant G as Scope guard and rules
    participant X as The tool
    participant R as Record
    T->>S: pentrail shot -- nmap -sV 10.10.10.5
    S->>G: halted? every host in scope? tool allowed for this actor?
    alt blocked
        G-->>T: exit 3, reason, logbook line
    else allowed
        S->>X: run it, output streamed and kept
        X-->>S: output
        S->>R: your secrets scrubbed, evidence text and screenshot
        S->>R: readers add in-scope hosts, ports, leads
        S->>R: command recorded with who and why, docs updated
        S-->>T: exit code of the tool
    end
```

### A capture

```mermaid
sequenceDiagram
    actor T as Tester
    participant H as Shell hook
    participant P as pentrail
    participant L as Recording
    T->>P: pentrail capture
    P->>L: start script, new random key for this capture
    loop every command you type
        H->>P: may this run? (every host checked)
        alt out of scope
            P-->>H: no, nothing runs, the line stays in your history
        else in scope
            H->>L: begin marker signed with the key, then the output
            H->>L: end marker with the exit code
        end
    end
    P->>L: read live, unsigned markers are plain text
    P->>P: each command to the record, as in shot
```

### A PeTe step

```mermaid
sequenceDiagram
    participant C as Claude Code with PeTe
    participant H as Guardrail hook
    participant S as pentrail shot
    actor T as Tester
    C->>H: Bash: pentrail shot --by pete --why "..." -- tool host
    H->>H: halted? secret store? protected command? scope? PeTe rules?
    alt deny
        H-->>C: refused with the reason, logged
    else ask
        H-->>T: Claude Code asks you
        T-->>C: yes or no
    else allow
        H-->>C: runs
    end
    C->>S: the command
    S->>S: scope and rules checked again, recorded as PeTe's with its why
    Note over T: pentrail trace --by pete shows all of it, with each why
```

## 5. The project folder

```
~/pentests/<name>/            mode 700
├── state.json                the record: hosts, ports, commands, leads, findings, creds
├── logbook.md                what happened, when, by whom
├── notes.md
├── 0-scope/scope.md          scope, guard mode, PeTe rules
├── 1-enum/                   enum.md, evidence/ (recordings, shots, screenshots), scans/
├── 2-foothold/  3-privesc/  4-lateral/
├── 5-report/                 report.md, report.html, findings/
├── loot/                     credentials, tokens.env (mode 600)
├── .browser/                 Firefox profile while a browser session runs
└── CLAUDE.md, .claude/       PeTe, once installed
```

`state.json` changes only through pentrail, under a lock. The docs are generated from it.

## 6. The studio

```mermaid
flowchart LR
    win["Window<br/>in your browser"]:::part
    tui["Terminal mode<br/>full screen"]:::planned
    srv["pentrail studio<br/>local only, 127.0.0.1, one-use link key"]:::part
    core["pentrail functions<br/>the commands with --json"]:::core
    rec[("Record")]:::data
    cc["Claude Code with PeTe"]:::ai
    win <-->|HTTP and live events| srv
    tui --> core
    srv --> core
    core <--> rec
    srv -->|your answers, in the record| rec
    tui -.->|steer PeTe| cc
    cc -->|pentrail shot| core

    classDef planned fill:#ffffff,stroke:#8c959f,stroke-dasharray:5 5,color:#59636e
    classDef part fill:#f6f8fa,stroke:#59636e,color:#1f2328
    classDef core fill:#1f2328,stroke:#1f2328,color:#ffffff
    classDef data fill:#fff8c5,stroke:#9a6700,color:#4d2d00
    classDef ai fill:#fbefff,stroke:#8250df,color:#3e1f79
```

The window is there (`pentrail studio`): it reads the record and acts on it, as you. Every
screen is a command's `--json`; every action is a command you could type, built from checked
fields into argv (never a shell), shown before it runs when it stops, narrows or widens
something, and recorded as "you (studio)". A live events stream tells the window when the
record changed. PeTe waiting for an answer reads it from the record, so a yes in the window
reaches it the same way as `pentrail approve`. The terminal mode comes next.

- **The CLI first.** A feature lands as a pentrail command (with `--json`); the studio's
  window and terminal mode are views of those commands. What the CLI cannot do, they cannot
  either.
- **Nothing new to install.** The server is the standard library and loads only when the
  studio starts, so the CLI and the hooks stay fast. The window is a Next.js site (React,
  TypeScript) in `studio/`, built ahead into static files (`studio/dist/`) that come with
  pentrail: you need no Node; only rebuilding it does (`scripts/build-studio.sh`).
- **AI is optional.** Everything PeTe does has a way by hand.
- **The window is the tester's.** Actions take a same-origin JSON POST with the cookie the
  one-use link bought; the guardrail keeps agents away from the studio's port and the
  browser's profile (THREAT-MODEL.md, T8).

## Rules that keep it this way

- Standard library only, Python 3.8 syntax.
- The record changes only under `locked()`, then `save_state()`; events go to `log_event()`.
- Secrets: `redact_text()` before anything is stored, `mask_secrets()` before an assistant
  reads anything.
- Exit 3 means blocked, and an actor never overrides the scope.
- sudo only for openvpn, `/etc/hosts` and installing the launcher.

How to work on it: [CONTRIBUTING.md](CONTRIBUTING.md). What can go wrong:
[THREAT-MODEL.md](THREAT-MODEL.md).
